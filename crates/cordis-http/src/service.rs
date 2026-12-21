//! Core `std:http` service built on `cordis-core`.
//!
//! Provides interceptable defaults, case-insensitive header merging, declarative proxy
//! registration & caching, custom response decoders, `file:` (via `cordis-fs`) and `data:`
//! URL handlers, automatic retries with `Retry-After` backoff, and context-scoped `ws()`.

use cordis_core::lock::{lock, read, write};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use cordis_core::{
    Context, CoreError, Disposable, EffectOutput, EventKey, EventOptions, FiberError, Service,
};
use cordis_fs::Fs;
use futures_util::future::BoxFuture;
use url::Url;

use crate::body::{DecodedValue, HttpRequestMeta, HttpResponse, RequestBody};
use crate::config::{
    HttpConfig, HttpHeaders, HttpIntercept, HttpProxyScope, ProxyDescriptor, ProxyResolver,
    RedirectMode, RequestConfig, ResponseType, apply_header_patch, default_validate_status,
    merge_headers, normalize_method, resolve_url, sanitize_parsed_url, sanitize_url,
};
use crate::error::{HttpError, HttpErrorCode};
use crate::events::{
    AbortController, AbortSignal, AbortSubscription, ClientWebSocket, FetchInit, HttpFetchEvent,
    HttpFetchPayload, HttpWebSocketEvent, HttpWebSocketPayload, WebSocketInit,
};
use crate::protocol::{handle_data_url, handle_file_url};
use crate::retry::{compute_backoff_delay, resolve_retry_policy};
use crate::transport::HttpTransport;

const PROXY_RESOLUTION_CACHE_LIMIT: usize = 128;
const DEFAULT_MAX_REDIRECTS: usize = 20;

static NEXT_PROXY_REGISTRATION_ID: AtomicU64 = AtomicU64::new(1);

/// Custom response decoder function registered via [`Http::decoder`].
pub type DecoderFn =
    Arc<dyn Fn(HttpResponse) -> BoxFuture<'static, Result<DecodedValue, HttpError>> + Send + Sync>;

#[derive(Clone)]
struct ProxyRegistration {
    id: u64,
    resolver: ProxyResolver,
}

#[derive(Clone)]
struct ResolvedProxyCacheEntry {
    registration_id: u64,
    scheme: String,
    proxy: ProxyDescriptor,
    scope: HttpProxyScope,
}

struct CacheNode {
    key: String,
    entry: ResolvedProxyCacheEntry,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Bounded O(1)-lookup proxy resolution cache enforcing `PROXY_RESOLUTION_CACHE_LIMIT`
/// with O(1) FIFO eviction and O(1)-per-entry scope eviction by `(registration_id, Option<scheme>)`.
struct ProxyResolutionCache {
    max_entries: usize,
    nodes: Vec<Option<CacheNode>>,
    free_slots: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    by_key: HashMap<String, usize>,
    by_scope: HashMap<u64, HashMap<String, HashSet<usize>>>,
}

impl ProxyResolutionCache {
    fn new(max_entries: usize) -> Self {
        let cap = max_entries.min(PROXY_RESOLUTION_CACHE_LIMIT);
        Self {
            max_entries,
            nodes: Vec::with_capacity(cap),
            free_slots: Vec::new(),
            head: None,
            tail: None,
            by_key: HashMap::with_capacity(cap),
            by_scope: HashMap::new(),
        }
    }

    #[inline]
    fn get(&self, proxy_agent: &str) -> Option<&ResolvedProxyCacheEntry> {
        let &slot = self.by_key.get(proxy_agent)?;
        self.nodes[slot].as_ref().map(|node| &node.entry)
    }

    fn unlink_slot(&mut self, prev: Option<usize>, next: Option<usize>) {
        match prev {
            Some(p) => {
                if let Some(prev_node) = self.nodes[p].as_mut() {
                    prev_node.next = next;
                }
            }
            None => self.head = next,
        }
        match next {
            Some(n) => {
                if let Some(next_node) = self.nodes[n].as_mut() {
                    next_node.prev = prev;
                }
            }
            None => self.tail = prev,
        }
    }

    fn remove_from_scope(&mut self, registration_id: u64, scheme: &str, slot: usize) {
        let remove_reg = if let Some(schemes) = self.by_scope.get_mut(&registration_id) {
            let remove_scheme = if let Some(slots) = schemes.get_mut(scheme) {
                slots.remove(&slot);
                slots.is_empty()
            } else {
                false
            };
            if remove_scheme {
                schemes.remove(scheme);
            }
            schemes.is_empty()
        } else {
            false
        };
        if remove_reg {
            self.by_scope.remove(&registration_id);
        }
    }

    fn remove_slot(&mut self, slot: usize, remove_scope: bool) {
        let Some(node) = self.nodes[slot].take() else {
            return;
        };
        self.unlink_slot(node.prev, node.next);
        self.by_key.remove(&node.key);
        if remove_scope {
            self.remove_from_scope(node.entry.registration_id, &node.entry.scheme, slot);
        }
        self.free_slots.push(slot);
    }

    fn insert(&mut self, proxy_agent: String, entry: ResolvedProxyCacheEntry) {
        if self.max_entries == 0 {
            return;
        }
        if let Some(&slot) = self.by_key.get(&proxy_agent) {
            let scope_change = self.nodes[slot].as_ref().and_then(|existing| {
                if existing.entry.registration_id != entry.registration_id
                    || existing.entry.scheme != entry.scheme
                {
                    Some((
                        existing.entry.registration_id,
                        existing.entry.scheme.clone(),
                    ))
                } else {
                    None
                }
            });
            if let Some((old_reg_id, old_scheme)) = scope_change {
                self.remove_from_scope(old_reg_id, &old_scheme, slot);
                self.by_scope
                    .entry(entry.registration_id)
                    .or_default()
                    .entry(entry.scheme.clone())
                    .or_default()
                    .insert(slot);
            }
            if let Some(existing) = self.nodes[slot].as_mut() {
                existing.entry = entry;
            }
            return;
        }
        while self.by_key.len() >= self.max_entries {
            let Some(oldest_slot) = self.head else {
                break;
            };
            self.remove_slot(oldest_slot, true);
        }
        let reg_id = entry.registration_id;
        let scheme = entry.scheme.clone();
        let prev = self.tail;
        let node = CacheNode {
            key: proxy_agent.clone(),
            entry,
            prev,
            next: None,
        };
        let slot = if let Some(reused) = self.free_slots.pop() {
            self.nodes[reused] = Some(node);
            reused
        } else {
            let idx = self.nodes.len();
            self.nodes.push(Some(node));
            idx
        };
        match prev {
            Some(p) => {
                if let Some(prev_node) = self.nodes[p].as_mut() {
                    prev_node.next = Some(slot);
                }
            }
            None => self.head = Some(slot),
        }
        self.tail = Some(slot);
        self.by_key.insert(proxy_agent, slot);
        self.by_scope
            .entry(reg_id)
            .or_default()
            .entry(scheme)
            .or_default()
            .insert(slot);
    }

    fn evict(&mut self, registration_id: u64, scheme: Option<&str>) {
        if let Some(scheme_name) = scheme {
            let slots = if let Some(schemes) = self.by_scope.get_mut(&registration_id) {
                let removed = schemes.remove(scheme_name);
                if schemes.is_empty() {
                    self.by_scope.remove(&registration_id);
                }
                removed
            } else {
                None
            };
            if let Some(slots) = slots {
                for slot in slots {
                    self.remove_slot(slot, false);
                }
            }
        } else if let Some(schemes) = self.by_scope.remove(&registration_id) {
            for (_, slots) in schemes {
                for slot in slots {
                    self.remove_slot(slot, false);
                }
            }
        }
    }

    fn clear(&mut self) {
        self.nodes.clear();
        self.free_slots.clear();
        self.head = None;
        self.tail = None;
        self.by_key.clear();
        self.by_scope.clear();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_key.len()
    }
}

fn normalize_proxy_descriptor(proxy: ProxyDescriptor) -> ProxyDescriptor {
    match proxy {
        ProxyDescriptor::Http { url } => {
            let normalized = Url::parse(&url).map(|u| u.to_string()).unwrap_or(url);
            ProxyDescriptor::Http { url: normalized }
        }
        other => other,
    }
}

struct SharedHttpState {
    proxies: RwLock<HashMap<String, ProxyRegistration>>,
    proxy_cache: RwLock<ProxyResolutionCache>,
    decoders: RwLock<HashMap<String, DecoderFn>>,
    transport: Arc<dyn HttpTransport>,
    builtin_fetch_hook_active: AtomicBool,
}

impl SharedHttpState {
    fn evict_proxy_cache(&self, registration_id: u64, scheme: Option<&str>) {
        write(&self.proxy_cache).evict(registration_id, scheme);
    }

    fn resolve_proxy(
        &self,
        url: &Url,
        config: &HttpConfig,
    ) -> Result<Option<(ProxyDescriptor, HttpProxyScope)>, HttpError> {
        let Some(ref proxy_agent) = config.proxy_agent else {
            return Ok(None);
        };
        if config.bypass_proxy(url) {
            return Ok(None);
        }

        let cached = read(&self.proxy_cache).get(proxy_agent).cloned();
        if let Some(entry) = cached {
            let is_valid = read(&self.proxies)
                .get(&entry.scheme)
                .is_some_and(|reg| reg.id == entry.registration_id);
            if is_valid {
                return Ok(Some((entry.proxy, entry.scope)));
            }
        }

        let proxy_url = Url::parse(proxy_agent).map_err(|_| {
            HttpError::config_error(format!("Invalid proxy URL: {}", sanitize_url(proxy_agent)))
        })?;
        let scheme = proxy_url.scheme().to_owned();
        let registration = {
            let proxies = read(&self.proxies);
            proxies.get(&scheme).cloned()
        }
        .ok_or_else(|| {
            HttpError::config_error(format!(
                "Cannot resolve proxy agent {}",
                sanitize_parsed_url(&proxy_url)
            ))
        })?;

        let proxy = normalize_proxy_descriptor((registration.resolver)(&proxy_url));
        let scope = HttpProxyScope {
            registration_id: registration.id,
            scheme: scheme.clone(),
        };
        let entry = ResolvedProxyCacheEntry {
            registration_id: registration.id,
            scheme,
            proxy: proxy.clone(),
            scope: scope.clone(),
        };

        write(&self.proxy_cache).insert(proxy_agent.clone(), entry);

        Ok(Some((proxy, scope)))
    }
}

/// Pure-Rust `std:http` service for Cordis.
#[derive(Clone)]
pub struct Http {
    ctx: Context,
    config: HttpConfig,
    shared: Arc<SharedHttpState>,
}

impl Service for Http {
    const NAME: &'static str = "std:http";
    type Metadata = HttpIntercept;

    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        if values.is_empty() {
            return self.config.clone();
        }
        let mut all = Vec::with_capacity(values.len() + 1);
        all.push(&self.config);
        all.extend(values.iter());
        HttpConfig::merge_all(all)
    }
}

impl Http {
    /// Registers the `std:http` service on `ctx` with default native `ntex` transport
    /// (configuring outbound TLS when `config.tls` is `Some(...)` on native targets)
    /// and default `cordis-fs` (mounted with `LocalFs` on `file:` on native targets).
    pub fn register(ctx: &Context, config: HttpConfig) -> Result<Self, CoreError> {
        let fs = default_fs(ctx);
        let transport = transport_for_config(&config)?;
        Self::register_with(ctx, config, fs, transport)
    }

    /// Registers `std:http` on `ctx` with an explicit [`Fs`] and [`HttpTransport`].
    pub fn register_with(
        ctx: &Context,
        mut config: HttpConfig,
        fs: Arc<Fs>,
        transport: Arc<dyn HttpTransport>,
    ) -> Result<Self, CoreError> {
        config.precompile_no_proxy();
        if !config.headers.is_empty() {
            config.headers = merge_headers([&config.headers]).to_patch();
        }
        let shared = Arc::new(SharedHttpState {
            proxies: RwLock::new(HashMap::new()),
            proxy_cache: RwLock::new(ProxyResolutionCache::new(PROXY_RESOLUTION_CACHE_LIMIT)),
            decoders: RwLock::new(HashMap::new()),
            transport: Arc::clone(&transport),
            builtin_fetch_hook_active: AtomicBool::new(true),
        });

        let service = Self {
            ctx: ctx.use_site(),
            config,
            shared: Arc::clone(&shared),
        };

        // Dispose transport & proxy cache when the defining fiber unloads.
        let shared_dispose = Arc::clone(&shared);
        ctx.fiber().effect(
            move || {
                let s = Arc::clone(&shared_dispose);
                Ok(EffectOutput::sync(move || {
                    s.builtin_fetch_hook_active.store(false, Ordering::Release);
                    write(&s.proxy_cache).clear();
                    s.transport.close();
                    Ok(())
                }))
            },
            Some("ctx.std.http.transport"),
        )?;

        // Register built-in `http` and `https` proxy descriptor resolvers.
        service.proxy(&["http", "https"], |url| ProxyDescriptor::Http {
            url: url.to_string(),
        })?;

        // Register prepended `http/fetch` handler for `file:` and `data:` URLs.
        let fs_for_hook = Arc::clone(&fs);
        ctx.events().on_cascade_async::<HttpFetchEvent, _>(
            move |payload, next| {
                let fs_inner = Arc::clone(&fs_for_hook);
                Box::pin(async move {
                    let scheme = payload.url.scheme();
                    if scheme == "http" || scheme == "https" {
                        return next().await;
                    }
                    let init = payload.init();
                    if scheme == "file" {
                        return Ok(handle_file_url(&fs_inner, &payload.url, &init).await);
                    }
                    if scheme == "data" {
                        match handle_data_url(&payload.url, &init) {
                            Ok(Some(resp)) => return Ok(Ok(resp)),
                            Ok(None) => return next().await,
                            Err(err) => return Ok(Err(err)),
                        }
                    }
                    next().await
                })
            },
            EventOptions::prepend(),
        )?;

        ctx.services().provide(Arc::new(service.clone()))?;
        Ok(service)
    }

    /// Returns a view of this `Http` service bound to a different context (for reading its intercepts/fiber).
    pub fn for_context(&self, ctx: &Context) -> Self {
        Self {
            ctx: ctx.use_site(),
            config: self.config.clone(),
            shared: Arc::clone(&self.shared),
        }
    }

    /// Derives a child `Http` client with `config` merged over this instance's defaults,
    /// sharing the same proxy registrations, proxy pool, decoders, and transport.
    pub fn extend(&self, config: HttpConfig) -> Self {
        Self {
            ctx: self.ctx.clone(),
            config: HttpConfig::merge_all([&self.config, &config]),
            shared: Arc::clone(&self.shared),
        }
    }

    /// Registers a declarative proxy descriptor resolver for one or more URL schemes (without `:`).
    ///
    /// Replacing an existing scheme evicts its cached connectors; disposing the returned
    /// [`Disposable`] (or unloading the owning fiber) evicts all connectors for this registration.
    pub fn proxy<F>(&self, schemes: &[&str], resolver: F) -> Result<Disposable, CoreError>
    where
        F: Fn(&Url) -> ProxyDescriptor + Send + Sync + 'static,
    {
        self.proxy_in(&self.ctx, schemes, resolver)
    }

    /// Registers a proxy descriptor resolver scoped to `owner_ctx`'s fiber.
    pub fn proxy_in<F>(
        &self,
        owner_ctx: &Context,
        schemes: &[&str],
        resolver: F,
    ) -> Result<Disposable, CoreError>
    where
        F: Fn(&Url) -> ProxyDescriptor + Send + Sync + 'static,
    {
        let scheme_names: Vec<String> = schemes.iter().map(|s| (*s).to_owned()).collect();
        let shared = Arc::clone(&self.shared);
        let resolver: ProxyResolver = Arc::new(resolver);

        owner_ctx.fiber().effect(
            move || {
                let id = NEXT_PROXY_REGISTRATION_ID.fetch_add(1, Ordering::Relaxed);
                let reg = ProxyRegistration {
                    id,
                    resolver: Arc::clone(&resolver),
                };

                let evicted: Vec<(u64, String)> = {
                    let mut proxies = write(&shared.proxies);
                    let mut evicted = Vec::new();
                    for key in &scheme_names {
                        if let Some(prev) = proxies.get(key)
                            && prev.id != reg.id
                        {
                            evicted.push((prev.id, key.clone()));
                        }
                        proxies.insert(key.clone(), reg.clone());
                    }
                    evicted
                };
                for (prev_id, key) in evicted {
                    shared.evict_proxy_cache(prev_id, Some(&key));
                    shared.transport.evict_proxy(prev_id, Some(&key));
                }

                let shared_dispose = Arc::clone(&shared);
                let names_dispose = scheme_names.clone();
                Ok(EffectOutput::sync(move || {
                    shared_dispose.evict_proxy_cache(id, None);
                    shared_dispose.transport.evict_proxy(id, None);
                    let mut proxies = write(&shared_dispose.proxies);
                    for key in &names_dispose {
                        if proxies.get(key).is_some_and(|cur| cur.id == id) {
                            proxies.remove(key);
                        }
                    }
                    Ok(())
                }))
            },
            Some("ctx.std.http.proxy()"),
        )
    }

    /// Registers a custom response decoder for `name`, returning a fiber-scoped [`Disposable`].
    pub fn decoder<F>(&self, name: impl Into<String>, decoder: F) -> Result<Disposable, CoreError>
    where
        F: Fn(HttpResponse) -> BoxFuture<'static, Result<DecodedValue, HttpError>>
            + Send
            + Sync
            + 'static,
    {
        let key = name.into();
        let shared = Arc::clone(&self.shared);
        let decoder: DecoderFn = Arc::new(decoder);
        self.ctx.fiber().effect(
            move || {
                write(&shared.decoders).insert(key.clone(), Arc::clone(&decoder));
                let shared_dispose = Arc::clone(&shared);
                let key_dispose = key.clone();
                Ok(EffectOutput::sync(move || {
                    write(&shared_dispose.decoders).remove(&key_dispose);
                    Ok(())
                }))
            },
            Some("ctx.std.http.decoder()"),
        )
    }

    /// Resolves effective [`HttpConfig`] by combining this client's defaults, context intercepts,
    /// and per-request overrides.
    pub fn resolve_config(&self, override_cfg: Option<&HttpConfig>) -> HttpConfig {
        let mut intercepted = self.resolve_intercept(&self.ctx);
        if let Some(ov) = override_cfg
            && !ov.is_empty()
        {
            intercepted.apply_override(ov);
        }
        intercepted
    }

    /// Sends an HTTP request and returns the raw [`HttpResponse`] (with retries, timeout, and
    /// `http/fetch` cascade support).
    pub async fn request(
        &self,
        raw_url: &str,
        req_cfg: RequestConfig,
    ) -> Result<HttpResponse, HttpError> {
        let mut config = self.resolve_config(if req_cfg.config.is_empty() {
            None
        } else {
            Some(&req_cfg.config)
        });
        if req_cfg.max_body_bytes.is_some() {
            config.max_body_bytes = req_cfg.max_body_bytes;
        }
        if req_cfg.max_sse_event_bytes.is_some() {
            config.max_sse_event_bytes = req_cfg.max_sse_event_bytes;
        }
        if req_cfg.cookie_store.is_some() {
            config.cookie_store = req_cfg.cookie_store.clone();
        }
        let url = resolve_url(raw_url, config.base_url.as_deref(), &req_cfg.params, false)?;
        let display_url = sanitize_parsed_url(&url);
        let method = normalize_method(req_cfg.method.as_deref().unwrap_or("GET"));

        if let Some(ref sig) = req_cfg.signal
            && sig.is_aborted()
        {
            return Err(HttpError::aborted(
                sig.reason().unwrap_or_else(|| "aborted".to_owned()),
            ));
        }

        let retry_policy =
            resolve_retry_policy(config.retry.as_ref(), &method, req_cfg.body.is_stream());
        let resolved_proxy = self.shared.resolve_proxy(&url, &config)?;

        let mut attempt: u32 = 0;
        loop {
            if let Some(ref sig) = req_cfg.signal
                && sig.is_aborted()
            {
                return Err(HttpError::aborted(
                    sig.reason().unwrap_or_else(|| "aborted".to_owned()),
                ));
            }

            let auto_decompress = config.effective_auto_decompress();
            let build_initial_headers = || {
                let mut headers = HttpHeaders::new();
                if !config.headers.is_empty() {
                    apply_header_patch(&mut headers, &config.headers);
                }
                if let Some(default_ct) = req_cfg.body.default_content_type()
                    && !headers.contains("content-type")
                {
                    headers.set("content-type", default_ct);
                }
                let caller_supplied_accept_encoding = headers.contains("accept-encoding");
                let caller_supplied_range = headers.contains("range");
                #[cfg(not(target_arch = "wasm32"))]
                if auto_decompress && !caller_supplied_accept_encoding && !caller_supplied_range {
                    headers.set("accept-encoding", crate::decompress::AUTO_ACCEPT_ENCODING);
                }
                let explicit_cookie = headers.contains("cookie");
                if !explicit_cookie
                    && let Some(ref store) = config.cookie_store
                    && let Some(cookie_hdr) = store.cookie_header_for_url(&url)
                {
                    headers.set("cookie", cookie_hdr);
                }
                (
                    headers,
                    explicit_cookie,
                    caller_supplied_accept_encoding,
                    caller_supplied_range,
                )
            };

            let (headers, explicit_cookie, caller_supplied_accept_encoding, caller_supplied_range) =
                build_initial_headers();

            // Combine caller signal with per-attempt timeout signal if timeout is configured.
            let attempt_signal = make_attempt_signal(req_cfg.signal.as_ref(), config.timeout);

            let effective_connect_timeout = config.connect_timeout.or_else(|| {
                let t = config.timeout?;
                match resolved_proxy.as_ref().map(|(p, _)| p) {
                    Some(ProxyDescriptor::Socks(desc)) => match desc.timeout {
                        Some(dt) if dt > 0 => Some(t.min(dt)),
                        _ => Some(t),
                    },
                    _ => Some(t),
                }
            });

            let init = FetchInit {
                method: method.clone(),
                headers,
                body: req_cfg.body.clone(),
                keep_alive: config.keep_alive,
                redirect: req_cfg.effective_redirect(&config),
                max_redirects: config.max_redirects,
                connect_timeout: effective_connect_timeout,
                headers_timeout: config.headers_timeout,
                body_timeout: config.body_timeout,
                signal: attempt_signal.as_ref().map(|s| s.signal.clone()),
                proxy: resolved_proxy.as_ref().map(|(p, _)| p.clone()),
                pinned_addrs: req_cfg.pinned_addrs.clone(),
                block_private_ips: req_cfg.block_private_ips,
            };

            let events = self.ctx.events();
            let builtin_hooks = usize::from(
                self.shared
                    .builtin_fetch_hook_active
                    .load(Ordering::Acquire),
            );
            let listener_count = events.listener_count(HttpFetchEvent::NAME);
            let can_bypass_fetch_hooks = listener_count == 0
                || (listener_count <= builtin_hooks && matches!(url.scheme(), "http" | "https"));

            let mut saved_final_cookies_direct = false;
            let attempt_result: Result<HttpResponse, HttpError> = if can_bypass_fetch_hooks {
                let initial_scope = resolved_proxy.as_ref().map(|(_, s)| s.clone());
                let direct_fut = async {
                    if init.redirect != RedirectMode::Follow {
                        let res = self
                            .shared
                            .transport
                            .fetch(url.clone(), init, initial_scope)
                            .await;
                        if let Ok(ref resp) = res
                            && let Some(ref store) = config.cookie_store
                        {
                            let set_cookies = resp.headers.get_all("set-cookie");
                            if !set_cookies.is_empty() {
                                store.store_response_cookies(&url, set_cookies);
                            }
                            saved_final_cookies_direct = true;
                        }
                        return Ok(res);
                    }

                    let max_redirects = init.max_redirects.unwrap_or(DEFAULT_MAX_REDIRECTS);
                    let mut first_init = init;
                    first_init.redirect = RedirectMode::Manual;

                    // Hop 0: move `first_init` and `initial_scope` without cloning so
                    // non-redirect responses and `max_redirects == 0` avoid redundant clones.
                    let first_response = match self
                        .shared
                        .transport
                        .fetch(url.clone(), first_init, initial_scope)
                        .await
                    {
                        Ok(resp) => resp,
                        Err(err) => return Ok(Err(err)),
                    };

                    if let Some(ref store) = config.cookie_store {
                        let set_cookies = first_response.headers.get_all("set-cookie");
                        if !set_cookies.is_empty() {
                            store.store_response_cookies(&url, set_cookies);
                        }
                    }

                    let first_is_redirect =
                        matches!(first_response.status, 301 | 302 | 303 | 307 | 308);
                    let first_location = if first_is_redirect {
                        first_response
                            .headers
                            .get("location")
                            .map(ToOwned::to_owned)
                    } else {
                        None
                    };

                    let Some(mut pending_loc) = first_location else {
                        saved_final_cookies_direct = true;
                        return Ok(Ok(first_response));
                    };

                    let mut prev_status = first_response.status;
                    first_response.cancel();
                    if max_redirects == 0 {
                        return Ok(Err(HttpError::redirect_error(
                            &method,
                            url.as_str(),
                            "too many redirects",
                        )));
                    }

                    // Reconstruct mutable redirect state only when a redirect actually occurs.
                    let (redirect_headers, mut explicit_cookie_on_origin, _, _) =
                        build_initial_headers();
                    let mut cur_url = url.clone();
                    let mut cur_init = Some(FetchInit {
                        method: method.clone(),
                        headers: redirect_headers,
                        body: req_cfg.body.clone(),
                        keep_alive: config.keep_alive,
                        redirect: RedirectMode::Manual,
                        max_redirects: config.max_redirects,
                        connect_timeout: effective_connect_timeout,
                        headers_timeout: config.headers_timeout,
                        body_timeout: config.body_timeout,
                        signal: attempt_signal.as_ref().map(|s| s.signal.clone()),
                        proxy: resolved_proxy.as_ref().map(|(p, _)| p.clone()),
                        pinned_addrs: req_cfg.pinned_addrs.clone(),
                        block_private_ips: req_cfg.block_private_ips,
                    });
                    let mut cur_scope: Option<HttpProxyScope>;
                    let mut hops = 0usize;

                    let result = loop {
                        let init_mut = cur_init.as_mut().expect("redirect init present");
                        let next_url = match cur_url.join(&pending_loc) {
                            Ok(u) => u,
                            Err(e) => {
                                break Err(HttpError::redirect_error(
                                    &init_mut.method,
                                    cur_url.as_str(),
                                    format!(
                                        "invalid redirect location {}: {e}",
                                        sanitize_url(&pending_loc)
                                    ),
                                ));
                            }
                        };
                        if next_url.origin() != cur_url.origin() {
                            init_mut.headers.remove("authorization");
                            init_mut.headers.remove("cookie");
                            init_mut.headers.remove("proxy-authorization");
                            explicit_cookie_on_origin = false;
                        }
                        if next_url.host_str() != cur_url.host_str()
                            || next_url.port_or_known_default() != cur_url.port_or_known_default()
                        {
                            init_mut.pinned_addrs = None;
                        }
                        if !explicit_cookie_on_origin && let Some(ref store) = config.cookie_store {
                            init_mut.headers.remove("cookie");
                            if let Some(cookie_hdr) = store.cookie_header_for_url(&next_url) {
                                init_mut.headers.set("cookie", cookie_hdr);
                            }
                        }
                        if prev_status == 303
                            || ((prev_status == 301 || prev_status == 302)
                                && init_mut.method == "POST")
                        {
                            init_mut.method = "GET".to_owned();
                            init_mut.body = RequestBody::Empty;
                            init_mut.headers.remove("content-length");
                            init_mut.headers.remove("content-type");
                            init_mut.headers.remove("transfer-encoding");
                        }
                        match self.shared.resolve_proxy(&next_url, &config) {
                            Ok(next_resolved) => {
                                init_mut.proxy = next_resolved.as_ref().map(|(p, _)| p.clone());
                                cur_scope = next_resolved.map(|(_, s)| s);
                            }
                            Err(err) => break Err(err),
                        }
                        cur_url = next_url;
                        hops += 1;

                        let is_final_hop = hops >= max_redirects;
                        let (hop_init, hop_scope, hop_method_for_err) = if is_final_hop {
                            let moved = cur_init.take().expect("redirect init present");
                            let m = moved.method.clone();
                            (moved, cur_scope.take(), Some(m))
                        } else {
                            (
                                cur_init.as_ref().expect("redirect init present").clone(),
                                cur_scope.clone(),
                                None,
                            )
                        };
                        let response = match self
                            .shared
                            .transport
                            .fetch(cur_url.clone(), hop_init, hop_scope)
                            .await
                        {
                            Ok(resp) => resp,
                            Err(err) => break Err(err),
                        };

                        if let Some(ref store) = config.cookie_store {
                            let set_cookies = response.headers.get_all("set-cookie");
                            if !set_cookies.is_empty() {
                                store.store_response_cookies(&cur_url, set_cookies);
                            }
                        }

                        let is_redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308);
                        let location = if is_redirect {
                            response.headers.get("location").map(ToOwned::to_owned)
                        } else {
                            None
                        };

                        let Some(loc) = location else {
                            saved_final_cookies_direct = true;
                            break Ok(response);
                        };

                        prev_status = response.status;
                        response.cancel();
                        if is_final_hop {
                            break Err(HttpError::redirect_error(
                                hop_method_for_err.as_deref().unwrap_or(&method),
                                cur_url.as_str(),
                                "too many redirects",
                            ));
                        }
                        pending_loc = loc;
                    };
                    Ok(result)
                };

                run_with_timeout(
                    direct_fut,
                    config.timeout,
                    &method,
                    &display_url,
                    req_cfg.signal.as_ref(),
                    attempt_signal.as_ref().and_then(|s| s.controller.as_ref()),
                )
                .await
            } else {
                let payload = Arc::new(HttpFetchPayload {
                    url: url.clone(),
                    init: Mutex::new(init),
                    config: config.clone(),
                });

                let shared_for_inner = Arc::clone(&self.shared);
                let resolved_proxy_for_inner = resolved_proxy.clone();
                let config_for_inner = config.clone();
                let payload_for_inner = Arc::clone(&payload);
                let saved_final_cookies = Arc::new(AtomicBool::new(false));
                let saved_final_cookies_inner = Arc::clone(&saved_final_cookies);

                let cascade_fut =
                    events.cascade_async::<HttpFetchEvent, _>(Arc::clone(&payload), move || {
                        Box::pin(async move {
                            let current_init = payload_for_inner.init();
                            let initial_scope =
                                match (&resolved_proxy_for_inner, &current_init.proxy) {
                                    (Some((orig_proxy, orig_scope)), Some(cur_proxy))
                                        if orig_proxy == cur_proxy =>
                                    {
                                        Some(orig_scope.clone())
                                    }
                                    _ => None,
                                };

                            if current_init.redirect != RedirectMode::Follow {
                                let res = shared_for_inner
                                    .transport
                                    .fetch(
                                        payload_for_inner.url.clone(),
                                        current_init,
                                        initial_scope,
                                    )
                                    .await;
                                if let Ok(ref resp) = res
                                    && let Some(ref store) = config_for_inner.cookie_store
                                {
                                    let set_cookies = resp.headers.get_all("set-cookie");
                                    if !set_cookies.is_empty() {
                                        store.store_response_cookies(
                                            &payload_for_inner.url,
                                            set_cookies,
                                        );
                                    }
                                    saved_final_cookies_inner.store(true, Ordering::Release);
                                }
                                return Ok(res);
                            }

                            // Drive RedirectMode::Follow here so every redirect hop re-evaluates
                            // `no_proxy` / `resolve_proxy(&next_url, &config)` and cookie jar state
                            // unless an `http/fetch` listener explicitly overrode `init.proxy`.
                            let max_redirects =
                                current_init.max_redirects.unwrap_or(DEFAULT_MAX_REDIRECTS);
                            let listener_overrode_proxy = current_init.proxy
                                != resolved_proxy_for_inner.as_ref().map(|(p, _)| p.clone());
                            let mut cur_url = payload_for_inner.url.clone();
                            let mut cur_init = current_init;
                            cur_init.redirect = RedirectMode::Manual;
                            let mut cur_init = Some(cur_init);
                            let mut cur_scope = initial_scope;
                            let mut explicit_cookie_on_origin = explicit_cookie;
                            let mut hops = 0usize;

                            let result = loop {
                                let is_final_hop = hops >= max_redirects;
                                let (hop_init, hop_scope, hop_method_for_err) = if is_final_hop {
                                    let moved = cur_init.take().expect("redirect init present");
                                    let m = moved.method.clone();
                                    (moved, cur_scope.take(), Some(m))
                                } else {
                                    (
                                        cur_init.as_ref().expect("redirect init present").clone(),
                                        cur_scope.clone(),
                                        None,
                                    )
                                };
                                let response = match shared_for_inner
                                    .transport
                                    .fetch(cur_url.clone(), hop_init, hop_scope)
                                    .await
                                {
                                    Ok(resp) => resp,
                                    Err(err) => break Err(err),
                                };

                                if let Some(ref store) = config_for_inner.cookie_store {
                                    let set_cookies = response.headers.get_all("set-cookie");
                                    if !set_cookies.is_empty() {
                                        store.store_response_cookies(&cur_url, set_cookies);
                                    }
                                }

                                let is_redirect =
                                    matches!(response.status, 301 | 302 | 303 | 307 | 308);
                                let location = if is_redirect {
                                    response.headers.get("location").map(ToOwned::to_owned)
                                } else {
                                    None
                                };

                                let Some(loc) = location else {
                                    saved_final_cookies_inner.store(true, Ordering::Release);
                                    break Ok(response);
                                };

                                response.cancel();
                                if is_final_hop {
                                    break Err(HttpError::redirect_error(
                                        hop_method_for_err.as_deref().unwrap_or("GET"),
                                        cur_url.as_str(),
                                        "too many redirects",
                                    ));
                                }
                                let init_mut = cur_init.as_mut().expect("redirect init present");
                                let next_url = match cur_url.join(&loc) {
                                    Ok(u) => u,
                                    Err(e) => {
                                        break Err(HttpError::redirect_error(
                                            &init_mut.method,
                                            cur_url.as_str(),
                                            format!(
                                                "invalid redirect location {}: {e}",
                                                sanitize_url(&loc)
                                            ),
                                        ));
                                    }
                                };
                                if next_url.origin() != cur_url.origin() {
                                    init_mut.headers.remove("authorization");
                                    init_mut.headers.remove("cookie");
                                    init_mut.headers.remove("proxy-authorization");
                                    explicit_cookie_on_origin = false;
                                }
                                if !explicit_cookie_on_origin
                                    && let Some(ref store) = config_for_inner.cookie_store
                                {
                                    init_mut.headers.remove("cookie");
                                    if let Some(cookie_hdr) = store.cookie_header_for_url(&next_url)
                                    {
                                        init_mut.headers.set("cookie", cookie_hdr);
                                    }
                                }
                                if response.status == 303
                                    || ((response.status == 301 || response.status == 302)
                                        && init_mut.method == "POST")
                                {
                                    init_mut.method = "GET".to_owned();
                                    init_mut.body = RequestBody::Empty;
                                    init_mut.headers.remove("content-length");
                                    init_mut.headers.remove("content-type");
                                    init_mut.headers.remove("transfer-encoding");
                                }
                                if !listener_overrode_proxy {
                                    match shared_for_inner
                                        .resolve_proxy(&next_url, &config_for_inner)
                                    {
                                        Ok(next_resolved) => {
                                            init_mut.proxy =
                                                next_resolved.as_ref().map(|(p, _)| p.clone());
                                            cur_scope = next_resolved.map(|(_, s)| s);
                                        }
                                        Err(err) => break Err(err),
                                    }
                                }
                                cur_url = next_url;
                                hops += 1;
                            };
                            Ok(result)
                        })
                    });

                let res = run_with_timeout(
                    cascade_fut,
                    config.timeout,
                    &method,
                    &display_url,
                    req_cfg.signal.as_ref(),
                    attempt_signal.as_ref().and_then(|s| s.controller.as_ref()),
                )
                .await;
                saved_final_cookies_direct = saved_final_cookies.load(Ordering::Acquire);
                res
            };

            let mut response = match attempt_result {
                Ok(resp) => resp,
                Err(err) => {
                    drop(attempt_signal);
                    let caller_aborted =
                        req_cfg.signal.as_ref().is_some_and(AbortSignal::is_aborted);
                    let retryable_err = err.code().is_some_and(HttpErrorCode::is_retryable);
                    if !caller_aborted && attempt < retry_policy.max_retries && retryable_err {
                        let wait_ms = compute_backoff_delay(attempt, &retry_policy, None);
                        sleep_with_signal(wait_ms, req_cfg.signal.as_ref()).await?;
                        attempt += 1;
                        continue;
                    }
                    return Err(err);
                }
            };

            if !saved_final_cookies_direct && let Some(ref store) = config.cookie_store {
                let set_cookies = response.headers.get_all("set-cookie");
                if !set_cookies.is_empty() {
                    let target_url = Url::parse(&response.url).unwrap_or_else(|_| url.clone());
                    store.store_response_cookies(&target_url, set_cookies);
                }
            }

            if attempt < retry_policy.max_retries
                && retry_policy.status_codes.contains(&response.status)
            {
                let wait_ms = compute_backoff_delay(
                    attempt,
                    &retry_policy,
                    response.headers.get("retry-after"),
                );
                response.cancel();
                drop(attempt_signal);
                sleep_with_signal(wait_ms, req_cfg.signal.as_ref()).await?;
                attempt += 1;
                continue;
            }

            let max_body_bytes = config.effective_max_body_bytes();
            response.apply_consumer_limits(max_body_bytes, config.effective_max_sse_event_bytes());
            #[cfg(not(target_arch = "wasm32"))]
            crate::decompress::maybe_decompress_response(
                &mut response,
                &method,
                auto_decompress,
                caller_supplied_accept_encoding,
                caller_supplied_range,
                max_body_bytes,
                config.effective_max_decompression_ratio(),
            )?;
            #[cfg(target_arch = "wasm32")]
            let _ = (
                auto_decompress,
                caller_supplied_accept_encoding,
                caller_supplied_range,
            );
            if let Some(sub) = attempt_signal.and_then(|s| s.subscription) {
                response.body.attach_abort_guard(sub);
            }
            response.meta = Some(HttpRequestMeta {
                method,
                url: display_url,
            });
            return Ok(response);
        }
    }

    async fn decode_response(
        &self,
        response: HttpResponse,
        req_cfg: &RequestConfig,
    ) -> Result<DecodedValue, HttpError> {
        let validate = req_cfg.validate_status.as_ref();
        let status_ok = match validate {
            Some(f) => f(response.status),
            None => true,
        };
        if !status_ok {
            let meta = response.meta.clone();
            let method = meta.as_ref().map(|m| m.method.clone());
            let url = meta.as_ref().map(|m| m.url.clone());
            return Err(HttpError::status_error(method, url, response));
        }

        match &req_cfg.response_type {
            None => {
                let ct = response.headers.get("content-type").unwrap_or("");
                let media_type = ct
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if media_type == "application/json" || media_type.ends_with("+json") {
                    Ok(DecodedValue::Json(response.json_bytes().await?))
                } else if media_type.starts_with("text/") {
                    Ok(DecodedValue::Text(response.text().await?))
                } else {
                    Ok(DecodedValue::Bytes(response.bytes().await?))
                }
            }
            Some(ResponseType::Json) => Ok(DecodedValue::Json(response.json_bytes().await?)),
            Some(ResponseType::Text) => Ok(DecodedValue::Text(response.text().await?)),
            Some(ResponseType::Bytes) => Ok(DecodedValue::Bytes(response.bytes().await?)),
            Some(ResponseType::Headers) => Ok(DecodedValue::Headers(response.headers)),
            Some(ResponseType::Stream) => Ok(DecodedValue::Stream(response.stream())),
            Some(ResponseType::EventStream) => {
                Ok(DecodedValue::EventStream(response.event_stream()))
            }
            Some(ResponseType::Custom(name)) => {
                let decoder = read(&self.shared.decoders).get(name).cloned();
                match decoder {
                    Some(f) => f(response).await,
                    None => Err(HttpError::config_error(format!(
                        "Unknown responseType: {name}"
                    ))),
                }
            }
        }
    }

    /// Sends an HTTP GET request with default status validation (`status < 400`) and decodes the response.
    pub async fn get(
        &self,
        url: &str,
        mut config: RequestConfig,
    ) -> Result<DecodedValue, HttpError> {
        config.method = Some("GET".to_owned());
        if config.validate_status.is_none() {
            config.validate_status = Some(Arc::new(default_validate_status));
        }
        let resp = self.request(url, config.clone()).await?;
        self.decode_response(resp, &config).await
    }

    /// Sends an HTTP DELETE request with default status validation (`status < 400`) and decodes the response.
    pub async fn delete(
        &self,
        url: &str,
        mut config: RequestConfig,
    ) -> Result<DecodedValue, HttpError> {
        config.method = Some("DELETE".to_owned());
        if config.validate_status.is_none() {
            config.validate_status = Some(Arc::new(default_validate_status));
        }
        let resp = self.request(url, config.clone()).await?;
        self.decode_response(resp, &config).await
    }

    /// Sends an HTTP POST request with `body` and default status validation (`status < 400`).
    pub async fn post(
        &self,
        url: &str,
        body: impl Into<RequestBody>,
        mut config: RequestConfig,
    ) -> Result<DecodedValue, HttpError> {
        config.method = Some("POST".to_owned());
        config.body = body.into();
        if config.validate_status.is_none() {
            config.validate_status = Some(Arc::new(default_validate_status));
        }
        let resp = self.request(url, config.clone()).await?;
        self.decode_response(resp, &config).await
    }

    /// Sends an HTTP PUT request with `body` and default status validation (`status < 400`).
    pub async fn put(
        &self,
        url: &str,
        body: impl Into<RequestBody>,
        mut config: RequestConfig,
    ) -> Result<DecodedValue, HttpError> {
        config.method = Some("PUT".to_owned());
        config.body = body.into();
        if config.validate_status.is_none() {
            config.validate_status = Some(Arc::new(default_validate_status));
        }
        let resp = self.request(url, config.clone()).await?;
        self.decode_response(resp, &config).await
    }

    /// Sends an HTTP PATCH request with `body` and default status validation (`status < 400`).
    pub async fn patch(
        &self,
        url: &str,
        body: impl Into<RequestBody>,
        mut config: RequestConfig,
    ) -> Result<DecodedValue, HttpError> {
        config.method = Some("PATCH".to_owned());
        config.body = body.into();
        if config.validate_status.is_none() {
            config.validate_status = Some(Arc::new(default_validate_status));
        }
        let resp = self.request(url, config.clone()).await?;
        self.decode_response(resp, &config).await
    }

    /// Sends an HTTP HEAD request with default status validation (`status < 400`) and returns the response headers.
    pub async fn head(
        &self,
        url: &str,
        mut config: RequestConfig,
    ) -> Result<DecodedValue, HttpError> {
        config.method = Some("HEAD".to_owned());
        if config.response_type.is_none() {
            config.response_type = Some(ResponseType::Headers);
        }
        if config.validate_status.is_none() {
            config.validate_status = Some(Arc::new(default_validate_status));
        }
        let resp = self.request(url, config.clone()).await?;
        self.decode_response(resp, &config).await
    }

    /// Opens a context-scoped WebSocket connection that closes automatically with code `1000`
    /// (`"context disposed"`) when the calling fiber is disposed.
    ///
    /// Rejects immediately with [`FiberError`] (`NOT_RUNNING`) if the calling fiber is not running,
    /// before invoking any `http/websocket` listener or opening a socket.
    pub fn ws(
        &self,
        raw_url: &str,
        override_cfg: Option<HttpConfig>,
    ) -> Result<ClientWebSocket, WsOpenError> {
        self.ws_with_init(raw_url, WebSocketInit::default(), override_cfg)
    }

    /// Opens a context-scoped WebSocket connection with explicit [`WebSocketInit`] parameters
    /// (such as `protocols`, `max_payload`, and `channel_capacity`) merged with resolved
    /// [`HttpConfig`] headers, proxy settings (`proxy_agent` / `no_proxy`), timeouts, and
    /// `http/websocket` cascade interceptors.
    pub fn ws_with_init(
        &self,
        raw_url: &str,
        mut init: WebSocketInit,
        override_cfg: Option<HttpConfig>,
    ) -> Result<ClientWebSocket, WsOpenError> {
        let config = self.resolve_config(override_cfg.as_ref());
        let url = resolve_url(raw_url, config.base_url.as_deref(), &[], true)
            .map_err(WsOpenError::Http)?;
        let config_headers = merge_headers([&config.headers]);
        let headers = if init.headers.is_empty() {
            config_headers
        } else {
            let init_patch = init.headers.to_patch();
            let cfg_patch = config_headers.to_patch();
            merge_headers([&cfg_patch, &init_patch])
        };
        let resolved_proxy = if init.proxy.is_some() {
            None
        } else {
            self.shared
                .resolve_proxy(&url, &config)
                .map_err(WsOpenError::Http)?
        };

        init.headers = headers;
        if init.proxy.is_none() {
            init.proxy = resolved_proxy.as_ref().map(|(p, _)| p.clone());
        }
        if init.timeout.is_none() {
            init.timeout = config.connect_timeout.or(config.timeout);
        }

        let socket_slot: Arc<Mutex<Option<ClientWebSocket>>> = Arc::new(Mutex::new(None));
        let error_slot: Arc<Mutex<Option<HttpError>>> = Arc::new(Mutex::new(None));

        let ctx = self.ctx.clone();
        let shared = Arc::clone(&self.shared);
        let socket_slot_eff = Arc::clone(&socket_slot);
        let error_slot_eff = Arc::clone(&error_slot);

        let disposable = self
            .ctx
            .fiber()
            .effect(
                move || {
                    let payload = HttpWebSocketPayload {
                        url: url.clone(),
                        init: Mutex::new(init.clone()),
                        config: config.clone(),
                    };
                    let res = ctx
                        .events()
                        .cascade::<HttpWebSocketEvent, _>(&payload, || {
                            let current_init = payload.init();
                            let scope = match (&resolved_proxy, &current_init.proxy) {
                                (Some((orig_p, orig_s)), Some(cur_p)) if orig_p == cur_p => {
                                    Some(orig_s.clone())
                                }
                                _ => None,
                            };
                            Ok(shared
                                .transport
                                .websocket(payload.url.clone(), current_init, scope))
                        })?;

                    match res {
                        Ok(ws) => {
                            *lock(&socket_slot_eff) = Some(ws.clone());
                            Ok(EffectOutput::sync(move || {
                                ws.close(1000, "context disposed");
                                Ok(())
                            }))
                        }
                        Err(err) => {
                            *lock(&error_slot_eff) = Some(err);
                            Ok(EffectOutput::None)
                        }
                    }
                },
                Some("new WebSocket()"),
            )
            .map_err(WsOpenError::from_core)?;

        if let Some(err) = lock(&error_slot).take() {
            let _ = disposable.dispose_sync();
            return Err(WsOpenError::Http(err));
        }

        let socket = lock(&socket_slot).take().ok_or_else(|| {
            WsOpenError::Http(HttpError::config_error("WebSocket creation failed"))
        })?;

        socket.add_close_listener(move || {
            let _ = disposable.dispose_sync();
        });

        Ok(socket)
    }
}

/// Error returned by [`Http::ws`], preserving [`FiberError`] (e.g. `NOT_RUNNING`) when called
/// on a non-running fiber.
#[derive(Debug)]
pub enum WsOpenError {
    Fiber(FiberError),
    Core(CoreError),
    Http(HttpError),
}

impl WsOpenError {
    fn from_core(err: CoreError) -> Self {
        match err {
            CoreError::Fiber(f) => Self::Fiber(f),
            other => Self::Core(other),
        }
    }
}

impl std::fmt::Display for WsOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fiber(e) => write!(f, "{e}"),
            Self::Core(e) => write!(f, "{e}"),
            Self::Http(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for WsOpenError {}

struct AttemptSignal {
    signal: AbortSignal,
    controller: Option<AbortController>,
    subscription: Option<AbortSubscription>,
}

fn make_attempt_signal(
    caller: Option<&AbortSignal>,
    timeout_ms: Option<u64>,
) -> Option<AttemptSignal> {
    match (caller, timeout_ms) {
        (None, None) => None,
        (Some(caller_sig), None) => Some(AttemptSignal {
            signal: caller_sig.clone(),
            controller: None,
            subscription: None,
        }),
        (None, Some(_)) => {
            let ctrl = AbortController::new();
            Some(AttemptSignal {
                signal: ctrl.signal(),
                controller: Some(ctrl),
                subscription: None,
            })
        }
        (Some(caller_sig), Some(_)) => {
            let ctrl = AbortController::new();
            let ctrl_clone = ctrl.clone();
            let subscription = caller_sig.on_abort_scoped(move |reason| {
                ctrl_clone.abort(reason.to_owned());
            });
            Some(AttemptSignal {
                signal: ctrl.signal(),
                controller: Some(ctrl),
                subscription: Some(subscription),
            })
        }
    }
}

async fn run_with_timeout<F>(
    fut: F,
    timeout_ms: Option<u64>,
    method: &str,
    display_url: &str,
    caller_signal: Option<&AbortSignal>,
    attempt_ctrl: Option<&AbortController>,
) -> Result<HttpResponse, HttpError>
where
    F: std::future::Future<Output = Result<Result<HttpResponse, HttpError>, CoreError>>,
{
    #[cfg(not(target_arch = "wasm32"))]
    let raw = match (timeout_ms, caller_signal) {
        (Some(ms), Some(sig)) => {
            tokio::select! {
                timed = tokio::time::timeout(std::time::Duration::from_millis(ms), fut) => {
                    match timed {
                        Ok(res) => res,
                        Err(_) => {
                            if let Some(ctrl) = attempt_ctrl {
                                ctrl.abort(format!("{method} {display_url} timed out after {ms}ms"));
                            }
                            if sig.is_aborted() {
                                return Err(HttpError::aborted(
                                    sig.reason().unwrap_or_else(|| "aborted".to_owned()),
                                ));
                            }
                            return Err(HttpError::timeout(method, display_url, ms));
                        }
                    }
                }
                reason = sig.cancelled() => {
                    if let Some(ctrl) = attempt_ctrl {
                        ctrl.abort(reason.clone());
                    }
                    return Err(HttpError::aborted(reason));
                }
            }
        }
        (Some(ms), None) => {
            match tokio::time::timeout(std::time::Duration::from_millis(ms), fut).await {
                Ok(res) => res,
                Err(_) => {
                    if let Some(ctrl) = attempt_ctrl {
                        ctrl.abort(format!("{method} {display_url} timed out after {ms}ms"));
                    }
                    return Err(HttpError::timeout(method, display_url, ms));
                }
            }
        }
        (None, Some(sig)) => {
            tokio::select! {
                res = fut => res,
                reason = sig.cancelled() => {
                    if let Some(ctrl) = attempt_ctrl {
                        ctrl.abort(reason.clone());
                    }
                    return Err(HttpError::aborted(reason));
                }
            }
        }
        (None, None) => fut.await,
    };

    #[cfg(target_arch = "wasm32")]
    let raw = {
        let _ = timeout_ms;
        if let Some(sig) = caller_signal {
            let fut = std::pin::pin!(fut);
            let cancel = sig.cancelled();
            match futures_util::future::select(fut, cancel).await {
                futures_util::future::Either::Left((res, _)) => res,
                futures_util::future::Either::Right((reason, _)) => {
                    if let Some(ctrl) = attempt_ctrl {
                        ctrl.abort(reason.clone());
                    }
                    return Err(HttpError::aborted(reason));
                }
            }
        } else {
            fut.await
        }
    };

    match raw {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(err)) => {
            if let Some(sig) = caller_signal
                && sig.is_aborted()
            {
                return Err(HttpError::aborted(
                    sig.reason().unwrap_or_else(|| "aborted".to_owned()),
                ));
            }
            if err.code().is_some() {
                Err(err)
            } else {
                Err(HttpError::network(method, display_url, Some(Arc::new(err))))
            }
        }
        Err(core_err) => {
            if let Some(sig) = caller_signal
                && sig.is_aborted()
            {
                return Err(HttpError::aborted(
                    sig.reason().unwrap_or_else(|| "aborted".to_owned()),
                ));
            }
            Err(HttpError::network(
                method,
                display_url,
                Some(Arc::new(core_err)),
            ))
        }
    }
}

async fn sleep_with_signal(ms: u64, signal: Option<&AbortSignal>) -> Result<(), HttpError> {
    if let Some(sig) = signal
        && sig.is_aborted()
    {
        return Err(HttpError::aborted(
            sig.reason().unwrap_or_else(|| "aborted".to_owned()),
        ));
    }
    if ms == 0 {
        return Ok(());
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let sleep = tokio::time::sleep(std::time::Duration::from_millis(ms));
        if let Some(sig) = signal {
            tokio::select! {
                _ = sleep => Ok(()),
                reason = sig.cancelled() => Err(HttpError::aborted(reason)),
            }
        } else {
            sleep.await;
            Ok(())
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        Ok(())
    }
}

fn default_fs(ctx: &Context) -> Arc<Fs> {
    if let Some(existing) = ctx.get_named::<Fs>("std:fs") {
        return Arc::new((*existing).clone());
    }
    let fs = Fs::new();
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Ok(guard) = fs.mount("file:", Arc::new(cordis_fs::local::LocalFs::new())) {
            guard.detach();
        }
    }
    Arc::new(fs)
}

fn transport_for_config(config: &HttpConfig) -> Result<Arc<dyn HttpTransport>, CoreError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Some(ref tls) = config.tls {
            let transport = crate::transport::NtexHttpTransport::with_tls_config(tls.clone())
                .map_err(|err| CoreError::custom(err.to_string()))?;
            return Ok(Arc::new(transport));
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = config;
    }
    Ok(default_transport())
}

fn default_transport() -> Arc<dyn HttpTransport> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Arc::new(crate::transport::NtexHttpTransport::new())
    }
    #[cfg(target_arch = "wasm32")]
    {
        Arc::new(crate::transport::WasmStubTransport)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_entry(reg_id: u64, scheme: &str, url: &str) -> ResolvedProxyCacheEntry {
        ResolvedProxyCacheEntry {
            registration_id: reg_id,
            scheme: scheme.to_owned(),
            proxy: ProxyDescriptor::Http {
                url: url.to_owned(),
            },
            scope: HttpProxyScope {
                registration_id: reg_id,
                scheme: scheme.to_owned(),
            },
        }
    }

    #[test]
    fn proxy_resolution_cache_enforces_128_cap_and_evicts_by_scope() {
        let mut cache = ProxyResolutionCache::new(PROXY_RESOLUTION_CACHE_LIMIT);
        for i in 0..PROXY_RESOLUTION_CACHE_LIMIT {
            let key = format!("http://127.0.0.1:{}", 10_000 + i);
            let scheme = if i % 2 == 0 { "http" } else { "https" };
            let reg_id = if i < 64 { 1 } else { 2 };
            cache.insert(key.clone(), make_entry(reg_id, scheme, &key));
        }
        assert_eq!(cache.len(), 128);
        assert!(cache.get("http://127.0.0.1:10000").is_some());

        // Updating an existing key does not evict anything.
        cache.insert(
            "http://127.0.0.1:10000".to_owned(),
            make_entry(1, "http", "http://127.0.0.1:10000/"),
        );
        assert_eq!(cache.len(), 128);
        assert_eq!(
            cache.get("http://127.0.0.1:10000").unwrap().proxy,
            ProxyDescriptor::Http {
                url: "http://127.0.0.1:10000/".to_owned()
            }
        );

        // Inserting a 129th distinct key evicts the oldest entry (10000).
        cache.insert(
            "http://127.0.0.1:20000".to_owned(),
            make_entry(3, "http", "http://127.0.0.1:20000/"),
        );
        assert_eq!(cache.len(), 128);
        assert!(cache.get("http://127.0.0.1:10000").is_none());
        assert!(cache.get("http://127.0.0.1:10001").is_some());
        assert!(cache.get("http://127.0.0.1:20000").is_some());

        // Evict only (reg_id = 1, scheme = "https"): 32 entries removed.
        cache.evict(1, Some("https"));
        assert_eq!(cache.len(), 96);
        assert!(cache.get("http://127.0.0.1:10001").is_none());
        assert!(cache.get("http://127.0.0.1:10002").is_some());

        // Evict all schemes for reg_id = 2: 64 entries removed.
        cache.evict(2, None);
        assert_eq!(cache.len(), 32);
        assert!(cache.get("http://127.0.0.1:10064").is_none());
        assert!(cache.get("http://127.0.0.1:20000").is_some());

        // Re-keying an existing entry to a different (registration_id, scheme) updates scope index.
        cache.insert(
            "http://127.0.0.1:20000".to_owned(),
            make_entry(99, "socks5", "http://127.0.0.1:20000/v2"),
        );
        cache.evict(3, Some("http"));
        assert!(cache.get("http://127.0.0.1:20000").is_some());
        cache.evict(99, Some("socks5"));
        assert!(cache.get("http://127.0.0.1:20000").is_none());

        // Clear resets all internal structures cleanly and allows subsequent reuse.
        cache.clear();
        assert_eq!(cache.len(), 0);
        cache.insert(
            "http://127.0.0.1:30000".to_owned(),
            make_entry(10, "http", "http://127.0.0.1:30000/"),
        );
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn resolve_proxy_normalizes_http_descriptor_and_respects_precompiled_and_mutated_no_proxy() {
        let ctx = Context::new();
        let initial_cfg = HttpConfig {
            proxy_agent: Some("myproxy://PROXY.INTERNAL:8080".to_owned()),
            no_proxy: Some(vec!["bypass.local".to_owned()]),
            ..HttpConfig::default()
        };
        let http = Http::register_with(&ctx, initial_cfg, Arc::new(Fs::new()), default_transport())
            .unwrap();
        assert!(http.config.compiled_no_proxy().is_some());

        let child = http.extend(HttpConfig {
            no_proxy: Some(vec!["child.local".to_owned()]),
            ..HttpConfig::default()
        });
        assert!(child.config.compiled_no_proxy().is_some());

        let _disp = http
            .proxy(&["myproxy"], |url| ProxyDescriptor::Http {
                url: format!("HTTP://{}:{}", url.host_str().unwrap(), url.port().unwrap()),
            })
            .unwrap();

        let target = Url::parse("https://api.example.com/v1").unwrap();
        let (proxy, _scope) = http
            .shared
            .resolve_proxy(&target, &http.config)
            .unwrap()
            .expect("should resolve proxy");
        assert_eq!(
            proxy,
            ProxyDescriptor::Http {
                url: "http://proxy.internal:8080/".to_owned()
            }
        );

        let bypassed = Url::parse("https://svc.bypass.local/").unwrap();
        assert!(
            http.shared
                .resolve_proxy(&bypassed, &http.config)
                .unwrap()
                .is_none()
        );

        // Direct mutation of no_proxy on a cloned config takes effect immediately.
        let mut mutated = http.config.clone();
        mutated
            .no_proxy
            .as_mut()
            .unwrap()
            .push("api.example.com".to_owned());
        assert!(
            http.shared
                .resolve_proxy(&target, &mutated)
                .unwrap()
                .is_none()
        );
    }
}
