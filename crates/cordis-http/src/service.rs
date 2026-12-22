//! Core `std:http` service built on `cordis-core`.

mod request;

pub use request::RequestBuilder;
use request::aborted_err;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use cordis_core::lock::{lock, read, write};
use cordis_core::{
    Context, CoreError, Disposable, EffectOutput, EventOptions, FiberError, Service,
};
use cordis_fs::Fs;
use futures_util::future::BoxFuture;
use url::Url;

use crate::body::{DecodedValue, HttpResponse};
use crate::config::{
    HttpConfig, HttpIntercept, HttpProxyScope, ProxyDescriptor, ProxyResolver, RequestConfig,
    merge_headers, resolve_url, sanitize_parsed_url, sanitize_url,
};
use crate::error::HttpError;
use crate::events::{
    AbortController, AbortSignal, ClientWebSocket, HttpFetchEvent, HttpWebSocketEvent,
    HttpWebSocketPayload, WebSocketInit,
};
use crate::protocol::{handle_data_url, handle_file_url};
use crate::transport::HttpTransport;

// ---------------------------------------------------------------------------
// Proxy resolution cache & shared state
// ---------------------------------------------------------------------------

#[doc(hidden)]
pub const PROXY_RESOLUTION_CACHE_LIMIT: usize = 128;
const DEFAULT_MAX_REDIRECTS: usize = 20;
static NEXT_PROXY_REGISTRATION_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct ProxyRegistration {
    id: u64,
    resolver: ProxyResolver,
}

#[doc(hidden)]
#[derive(Clone)]
pub struct ResolvedProxyCacheEntry {
    pub registration_id: u64,
    pub scheme: String,
    pub proxy: ProxyDescriptor,
    pub scope: HttpProxyScope,
}

struct CacheNode {
    key: String,
    entry: ResolvedProxyCacheEntry,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Bounded O(1)-lookup proxy resolution cache with O(1) FIFO eviction and scope eviction.
#[doc(hidden)]
pub struct ProxyResolutionCache {
    max_entries: usize,
    nodes: Vec<Option<CacheNode>>,
    free_slots: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    by_key: HashMap<String, usize>,
    by_scope: HashMap<u64, HashMap<String, HashSet<usize>>>,
}

impl ProxyResolutionCache {
    #[doc(hidden)]
    pub fn new(max_entries: usize) -> Self {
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

    #[doc(hidden)]
    #[inline]
    pub fn get(&self, proxy_agent: &str) -> Option<&ResolvedProxyCacheEntry> {
        self.nodes[*self.by_key.get(proxy_agent)?]
            .as_ref()
            .map(|n| &n.entry)
    }

    fn unlink_slot(&mut self, prev: Option<usize>, next: Option<usize>) {
        match prev {
            Some(p) => {
                if let Some(n) = self.nodes[p].as_mut() {
                    n.next = next;
                }
            }
            None => self.head = next,
        }
        match next {
            Some(n) => {
                if let Some(p) = self.nodes[n].as_mut() {
                    p.prev = prev;
                }
            }
            None => self.tail = prev,
        }
    }

    fn remove_from_scope(&mut self, reg_id: u64, scheme: &str, slot: usize) {
        if let Some(schemes) = self.by_scope.get_mut(&reg_id) {
            if let Some(slots) = schemes.get_mut(scheme) {
                slots.remove(&slot);
                if slots.is_empty() {
                    schemes.remove(scheme);
                }
            }
            if schemes.is_empty() {
                self.by_scope.remove(&reg_id);
            }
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

    #[doc(hidden)]
    pub fn insert(&mut self, proxy_agent: String, entry: ResolvedProxyCacheEntry) {
        if self.max_entries == 0 {
            return;
        }
        if let Some(&slot) = self.by_key.get(&proxy_agent) {
            let scope_change = self.nodes[slot].as_ref().and_then(|ex| {
                (ex.entry.registration_id != entry.registration_id
                    || ex.entry.scheme != entry.scheme)
                    .then(|| (ex.entry.registration_id, ex.entry.scheme.clone()))
            });
            if let Some((old_id, old_scheme)) = scope_change {
                self.remove_from_scope(old_id, &old_scheme, slot);
                self.by_scope
                    .entry(entry.registration_id)
                    .or_default()
                    .entry(entry.scheme.clone())
                    .or_default()
                    .insert(slot);
            }
            if let Some(ex) = self.nodes[slot].as_mut() {
                ex.entry = entry;
            }
            return;
        }
        while self.by_key.len() >= self.max_entries {
            let Some(oldest) = self.head else { break };
            self.remove_slot(oldest, true);
        }
        let (reg_id, scheme, prev) = (entry.registration_id, entry.scheme.clone(), self.tail);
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
                if let Some(pn) = self.nodes[p].as_mut() {
                    pn.next = Some(slot);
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

    #[doc(hidden)]
    pub fn evict(&mut self, registration_id: u64, scheme: Option<&str>) {
        if let Some(scheme_name) = scheme {
            let mut remove_reg = false;
            let slots = if let Some(schemes) = self.by_scope.get_mut(&registration_id) {
                let removed = schemes.remove(scheme_name);
                remove_reg = schemes.is_empty();
                removed
            } else {
                None
            };
            if remove_reg {
                self.by_scope.remove(&registration_id);
            }
            for slot in slots.into_iter().flatten() {
                self.remove_slot(slot, false);
            }
        } else if let Some(schemes) = self.by_scope.remove(&registration_id) {
            for (_, slots) in schemes {
                for slot in slots {
                    self.remove_slot(slot, false);
                }
            }
        }
    }

    #[doc(hidden)]
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.free_slots.clear();
        self.head = None;
        self.tail = None;
        self.by_key.clear();
        self.by_scope.clear();
    }

    #[doc(hidden)]
    pub fn len(&self) -> usize {
        self.by_key.len()
    }
    #[doc(hidden)]
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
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
        if let Some(entry) = read(&self.proxy_cache).get(proxy_agent).cloned()
            && read(&self.proxies)
                .get(&entry.scheme)
                .is_some_and(|r| r.id == entry.registration_id)
        {
            return Ok(Some((entry.proxy, entry.scope)));
        }
        let proxy_url = Url::parse(proxy_agent).map_err(|_| {
            HttpError::config_error(format!("Invalid proxy URL: {}", sanitize_url(proxy_agent)))
        })?;
        let scheme = proxy_url.scheme().to_owned();
        let registration = read(&self.proxies).get(&scheme).cloned().ok_or_else(|| {
            HttpError::config_error(format!(
                "Cannot resolve proxy agent {}",
                sanitize_parsed_url(&proxy_url)
            ))
        })?;
        let proxy = match (registration.resolver)(&proxy_url) {
            ProxyDescriptor::Http { url } => ProxyDescriptor::Http {
                url: Url::parse(&url).map(|u| u.to_string()).unwrap_or(url),
            },
            other => other,
        };
        let scope = HttpProxyScope {
            registration_id: registration.id,
            scheme: scheme.clone(),
        };
        write(&self.proxy_cache).insert(
            proxy_agent.clone(),
            ResolvedProxyCacheEntry {
                registration_id: registration.id,
                scheme,
                proxy: proxy.clone(),
                scope: scope.clone(),
            },
        );
        Ok(Some((proxy, scope)))
    }
}

// ---------------------------------------------------------------------------
// Runtime & timeout helpers
// ---------------------------------------------------------------------------

async fn run_with_timeout<F>(
    fut: F,
    timeout_ms: Option<u64>,
    method: &str,
    display_url: &str,
    caller_signal: Option<&AbortSignal>,
    attempt_ctrl: Option<&AbortController>,
) -> Result<HttpResponse, HttpError>
where
    F: Future<Output = Result<Result<HttpResponse, HttpError>, CoreError>>,
{
    #[cfg(not(target_arch = "wasm32"))]
    let raw = match (timeout_ms, caller_signal) {
        (Some(ms), Some(sig)) => tokio::select! {
            timed = tokio::time::timeout(std::time::Duration::from_millis(ms), fut) => match timed {
                Ok(res) => res,
                Err(_) => {
                    if let Some(c) = attempt_ctrl { c.abort(format!("{method} {display_url} timed out after {ms}ms")); }
                    return Err(if sig.is_aborted() { aborted_err(sig) } else { HttpError::timeout(method, display_url, ms) });
                }
            },
            reason = sig.cancelled() => {
                if let Some(c) = attempt_ctrl { c.abort(reason.clone()); }
                return Err(HttpError::aborted(reason));
            }
        },
        (Some(ms), None) => {
            match tokio::time::timeout(std::time::Duration::from_millis(ms), fut).await {
                Ok(res) => res,
                Err(_) => {
                    if let Some(c) = attempt_ctrl {
                        c.abort(format!("{method} {display_url} timed out after {ms}ms"));
                    }
                    return Err(HttpError::timeout(method, display_url, ms));
                }
            }
        }
        (None, Some(sig)) => tokio::select! {
            res = fut => res,
            reason = sig.cancelled() => {
                if let Some(c) = attempt_ctrl { c.abort(reason.clone()); }
                return Err(HttpError::aborted(reason));
            }
        },
        (None, None) => fut.await,
    };

    #[cfg(target_arch = "wasm32")]
    let raw = {
        let _ = timeout_ms;
        if let Some(sig) = caller_signal {
            match futures_util::future::select(std::pin::pin!(fut), sig.cancelled()).await {
                futures_util::future::Either::Left((res, _)) => res,
                futures_util::future::Either::Right((reason, _)) => {
                    if let Some(c) = attempt_ctrl {
                        c.abort(reason.clone());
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
                return Err(aborted_err(sig));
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
                return Err(aborted_err(sig));
            }
            Err(HttpError::network(
                method,
                display_url,
                Some(Arc::new(core_err)),
            ))
        }
    }
}

fn default_fs(ctx: &Context) -> Arc<Fs> {
    if let Some(existing) = ctx.get_named::<Fs>("std:fs") {
        return Arc::new((*existing).clone());
    }
    let fs = Fs::new();
    #[cfg(not(target_arch = "wasm32"))]
    if let Ok(guard) = fs.mount("file:", Arc::new(cordis_fs::local::LocalFs::new())) {
        guard.detach();
    }
    Arc::new(fs)
}

#[doc(hidden)]
pub fn default_transport() -> Arc<dyn HttpTransport> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Arc::new(crate::transport::NtexHttpTransport::new())
    }
    #[cfg(target_arch = "wasm32")]
    {
        Arc::new(crate::transport::WasmStubTransport)
    }
}

/// Custom response decoder function registered via [`Http::decoder`].
pub type DecoderFn =
    Arc<dyn Fn(HttpResponse) -> BoxFuture<'static, Result<DecodedValue, HttpError>> + Send + Sync>;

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
        HttpConfig::merge_all(std::iter::once(&self.config).chain(values.iter()))
    }
}

impl Http {
    pub fn register(ctx: &Context, config: HttpConfig) -> Result<Self, CoreError> {
        let fs = default_fs(ctx);
        #[cfg(not(target_arch = "wasm32"))]
        let transport: Arc<dyn HttpTransport> = if let Some(ref tls) = config.tls {
            Arc::new(
                crate::transport::NtexHttpTransport::with_tls_config(tls.clone())
                    .map_err(|e| CoreError::custom(e.to_string()))?,
            )
        } else {
            default_transport()
        };
        #[cfg(target_arch = "wasm32")]
        let transport = default_transport();
        Self::register_with(ctx, config, fs, transport)
    }

    #[doc(hidden)]
    pub fn config(&self) -> &HttpConfig {
        &self.config
    }

    #[doc(hidden)]
    pub fn resolve_proxy_for_config(
        &self,
        target: &Url,
        cfg: &HttpConfig,
    ) -> Result<Option<(ProxyDescriptor, HttpProxyScope)>, HttpError> {
        self.shared.resolve_proxy(target, cfg)
    }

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
            transport,
            builtin_fetch_hook_active: AtomicBool::new(true),
        });
        let service = Self {
            ctx: ctx.use_site(),
            config,
            shared: Arc::clone(&shared),
        };

        let s_disp = Arc::clone(&shared);
        ctx.fiber().effect(
            move || {
                let s = Arc::clone(&s_disp);
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        s.builtin_fetch_hook_active.store(false, Ordering::Release);
                        write(&s.proxy_cache).clear();
                        s.transport.close_async().await;
                        Ok(())
                    })
                }))
            },
            Some("ctx.std.http.transport"),
        )?;

        service.proxy(&["http", "https"], |url| ProxyDescriptor::Http {
            url: url.to_string(),
        })?;

        let fs_hook = Arc::clone(&fs);
        ctx.events().on_cascade_async::<HttpFetchEvent, _>(
            move |payload, next| {
                let fs_inner = Arc::clone(&fs_hook);
                Box::pin(async move {
                    match payload.url.scheme() {
                        "http" | "https" => next().await,
                        "file" => {
                            Ok(handle_file_url(&fs_inner, &payload.url, &payload.init()).await)
                        }
                        "data" => match handle_data_url(&payload.url, &payload.init()) {
                            Ok(Some(resp)) => Ok(Ok(resp)),
                            Ok(None) => next().await,
                            Err(err) => Ok(Err(err)),
                        },
                        _ => next().await,
                    }
                })
            },
            EventOptions::prepend(),
        )?;

        ctx.services().provide(Arc::new(service.clone()))?;
        Ok(service)
    }

    pub fn for_context(&self, ctx: &Context) -> Self {
        Self {
            ctx: ctx.use_site(),
            config: self.config.clone(),
            shared: Arc::clone(&self.shared),
        }
    }

    pub fn extend(&self, config: HttpConfig) -> Self {
        Self {
            ctx: self.ctx.clone(),
            config: HttpConfig::merge_all([&self.config, &config]),
            shared: Arc::clone(&self.shared),
        }
    }

    pub fn proxy<F: Fn(&Url) -> ProxyDescriptor + Send + Sync + 'static>(
        &self,
        schemes: &[&str],
        resolver: F,
    ) -> Result<Disposable, CoreError> {
        self.proxy_in(&self.ctx, schemes, resolver)
    }

    pub fn proxy_in<F: Fn(&Url) -> ProxyDescriptor + Send + Sync + 'static>(
        &self,
        owner_ctx: &Context,
        schemes: &[&str],
        resolver: F,
    ) -> Result<Disposable, CoreError> {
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
                    let mut ev = Vec::new();
                    for key in &scheme_names {
                        if let Some(prev) = proxies.get(key)
                            && prev.id != id
                        {
                            ev.push((prev.id, key.clone()));
                        }
                        proxies.insert(key.clone(), reg.clone());
                    }
                    ev
                };
                for (prev_id, key) in evicted {
                    shared.evict_proxy_cache(prev_id, Some(&key));
                    shared.transport.evict_proxy(prev_id, Some(&key));
                }
                let (s_disp, names_disp) = (Arc::clone(&shared), scheme_names.clone());
                Ok(EffectOutput::sync(move || {
                    s_disp.evict_proxy_cache(id, None);
                    s_disp.transport.evict_proxy(id, None);
                    let mut proxies = write(&s_disp.proxies);
                    for key in &names_disp {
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

    pub fn decoder<F>(&self, name: impl Into<String>, decoder: F) -> Result<Disposable, CoreError>
    where
        F: Fn(HttpResponse) -> BoxFuture<'static, Result<DecodedValue, HttpError>>
            + Send
            + Sync
            + 'static,
    {
        let (key, shared, dec): (_, _, DecoderFn) =
            (name.into(), Arc::clone(&self.shared), Arc::new(decoder));
        self.ctx.fiber().effect(
            move || {
                write(&shared.decoders).insert(key.clone(), Arc::clone(&dec));
                let (s_disp, k_disp) = (Arc::clone(&shared), key.clone());
                Ok(EffectOutput::sync(move || {
                    write(&s_disp.decoders).remove(&k_disp);
                    Ok(())
                }))
            },
            Some("ctx.std.http.decoder()"),
        )
    }

    pub fn resolve_config(&self, override_cfg: Option<&HttpConfig>) -> HttpConfig {
        let mut intercepted = self.resolve_intercept(&self.ctx);
        if let Some(ov) = override_cfg
            && !ov.is_empty()
        {
            intercepted.apply_override(ov);
        }
        intercepted
    }

    pub fn request_builder(
        &self,
        method: impl Into<String>,
        url: impl Into<String>,
    ) -> RequestBuilder<'_> {
        RequestBuilder {
            client: self,
            url: url.into(),
            config: RequestConfig::new().method(method),
            error: None,
        }
    }

    pub fn get(&self, url: impl Into<String>) -> RequestBuilder<'_> {
        self.request_builder("GET", url)
    }
    pub fn delete(&self, url: impl Into<String>) -> RequestBuilder<'_> {
        self.request_builder("DELETE", url)
    }
    pub fn post(&self, url: impl Into<String>) -> RequestBuilder<'_> {
        self.request_builder("POST", url)
    }
    pub fn put(&self, url: impl Into<String>) -> RequestBuilder<'_> {
        self.request_builder("PUT", url)
    }
    pub fn patch(&self, url: impl Into<String>) -> RequestBuilder<'_> {
        self.request_builder("PATCH", url)
    }
    pub fn head(&self, url: impl Into<String>) -> RequestBuilder<'_> {
        self.request_builder("HEAD", url)
    }

    pub fn ws(
        &self,
        raw_url: &str,
        override_cfg: Option<HttpConfig>,
    ) -> Result<ClientWebSocket, WsOpenError> {
        self.ws_with_init(raw_url, WebSocketInit::default(), override_cfg)
    }

    pub fn ws_with_init(
        &self,
        raw_url: &str,
        mut init: WebSocketInit,
        override_cfg: Option<HttpConfig>,
    ) -> Result<ClientWebSocket, WsOpenError> {
        let config = self.resolve_config(override_cfg.as_ref());
        let url = resolve_url(raw_url, config.base_url.as_deref(), &[], true)
            .map_err(WsOpenError::Http)?;
        let cfg_headers = merge_headers([&config.headers]);
        init.headers = if init.headers.is_empty() {
            cfg_headers
        } else {
            merge_headers([&cfg_headers.to_patch(), &init.headers.to_patch()])
        };
        let resolved_proxy = if init.proxy.is_some() {
            None
        } else {
            self.shared
                .resolve_proxy(&url, &config)
                .map_err(WsOpenError::Http)?
        };
        if init.proxy.is_none() {
            init.proxy = resolved_proxy.as_ref().map(|(p, _)| p.clone());
        }
        if init.timeout.is_none() {
            init.timeout = config.connect_timeout.or(config.timeout);
        }
        if init.tls.is_none() {
            init.tls = config.tls.clone().map(Arc::new);
        }

        let socket_slot: Arc<Mutex<Option<ClientWebSocket>>> = Arc::new(Mutex::new(None));
        let error_slot: Arc<Mutex<Option<HttpError>>> = Arc::new(Mutex::new(None));
        let (ctx, shared, s_eff, e_eff) = (
            self.ctx.clone(),
            Arc::clone(&self.shared),
            Arc::clone(&socket_slot),
            Arc::clone(&error_slot),
        );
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
                            let cur = payload.init();
                            let scope = match (&resolved_proxy, &cur.proxy) {
                                (Some((op, os)), Some(cp)) if op == cp => Some(os.clone()),
                                _ => None,
                            };
                            Ok(shared.transport.websocket(payload.url.clone(), cur, scope))
                        })?;
                    match res {
                        Ok(ws) => {
                            *lock(&s_eff) = Some(ws.clone());
                            Ok(EffectOutput::sync(move || {
                                ws.close(1000, "context disposed");
                                Ok(())
                            }))
                        }
                        Err(err) => {
                            *lock(&e_eff) = Some(err);
                            Ok(EffectOutput::None)
                        }
                    }
                },
                Some("new WebSocket()"),
            )
            .map_err(|e| match e.into_kind() {
                cordis_core::CoreErrorKind::Fiber(f) => WsOpenError::Fiber(f),
                o => WsOpenError::Core(o.into()),
            })?;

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

#[derive(Debug)]
pub enum WsOpenError {
    Fiber(FiberError),
    Core(CoreError),
    Http(HttpError),
}

impl fmt::Display for WsOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fiber(e) => write!(f, "{e}"),
            Self::Core(e) => write!(f, "{e}"),
            Self::Http(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for WsOpenError {}
