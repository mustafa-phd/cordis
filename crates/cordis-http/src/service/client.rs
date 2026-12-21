use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use cordis_core::lock::{lock, write};
use cordis_core::{
    Context, CoreError, Disposable, EffectOutput, EventOptions, FiberError, Service,
};
use cordis_fs::Fs;
use futures_util::future::BoxFuture;
use url::Url;

use crate::body::{DecodedValue, HttpResponse, RequestBody};
use crate::config::{
    HttpConfig, HttpIntercept, ProxyDescriptor, ProxyResolver, RequestConfig, ResponseType,
    merge_headers, resolve_url,
};
use crate::error::HttpError;
use crate::events::{
    ClientWebSocket, HttpFetchEvent, HttpWebSocketEvent, HttpWebSocketPayload, WebSocketInit,
};
use crate::protocol::{handle_data_url, handle_file_url};
use crate::transport::HttpTransport;

use super::proxy_cache::{
    NEXT_PROXY_REGISTRATION_ID, PROXY_RESOLUTION_CACHE_LIMIT, ProxyRegistration,
    ProxyResolutionCache, SharedHttpState,
};
use super::runtime::{default_fs, transport_for_config};

/// Custom response decoder function registered via [`Http::decoder`].
pub type DecoderFn =
    Arc<dyn Fn(HttpResponse) -> BoxFuture<'static, Result<DecodedValue, HttpError>> + Send + Sync>;

/// Pure-Rust `std:http` service for Cordis.
#[derive(Clone)]
pub struct Http {
    pub(super) ctx: Context,
    pub(super) config: HttpConfig,
    pub(super) shared: Arc<SharedHttpState>,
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

    /// Shorthand `GET` request returning a decoded [`DecodedValue`].
    pub async fn get(
        &self,
        url: &str,
        mut config: RequestConfig,
    ) -> Result<DecodedValue, HttpError> {
        config.method = Some("GET".to_owned());
        let validate_status = config.validate_status.take();
        let response_type = config.response_type.take();
        let resp = self.request(url, config).await?;
        self.decode_response(resp, validate_status, response_type)
            .await
    }

    /// Sends an HTTP DELETE request with default status validation (`status < 400`) and decodes the response.
    pub async fn delete(
        &self,
        url: &str,
        mut config: RequestConfig,
    ) -> Result<DecodedValue, HttpError> {
        config.method = Some("DELETE".to_owned());
        let validate_status = config.validate_status.take();
        let response_type = config.response_type.take();
        let resp = self.request(url, config).await?;
        self.decode_response(resp, validate_status, response_type)
            .await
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
        let validate_status = config.validate_status.take();
        let response_type = config.response_type.take();
        let resp = self.request(url, config).await?;
        self.decode_response(resp, validate_status, response_type)
            .await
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
        let validate_status = config.validate_status.take();
        let response_type = config.response_type.take();
        let resp = self.request(url, config).await?;
        self.decode_response(resp, validate_status, response_type)
            .await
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
        let validate_status = config.validate_status.take();
        let response_type = config.response_type.take();
        let resp = self.request(url, config).await?;
        self.decode_response(resp, validate_status, response_type)
            .await
    }

    /// Sends an HTTP HEAD request with default status validation (`status < 400`) and returns the response headers.
    pub async fn head(
        &self,
        url: &str,
        mut config: RequestConfig,
    ) -> Result<DecodedValue, HttpError> {
        config.method = Some("HEAD".to_owned());
        let response_type = config.response_type.take().or(Some(ResponseType::Headers));
        let validate_status = config.validate_status.take();
        let resp = self.request(url, config).await?;
        self.decode_response(resp, validate_status, response_type)
            .await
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::error::HttpErrorCode;

    fn test_http_with_echo_hook() -> Http {
        let ctx = Context::new();
        let http = Http::register(&ctx, HttpConfig::default()).unwrap();
        ctx.events()
            .on_cascade_async::<HttpFetchEvent, _>(
                |payload, _next| {
                    Box::pin(async move {
                        let init = payload.init();
                        let method = init.method.clone();
                        let url = payload.url.to_string();
                        let custom_hdr = init.headers.get("x-test").unwrap_or("").to_owned();
                        if url.contains("/status/404") {
                            return Ok(Ok(HttpResponse::new(404, "Not Found", "missing")
                                .with_header("content-type", "text/plain")));
                        }
                        let body_text = match init.body {
                            RequestBody::Empty => String::new(),
                            RequestBody::Text(text) => text,
                            RequestBody::Bytes { data, .. } => {
                                String::from_utf8_lossy(&data).into_owned()
                            }
                            _ => "<other>".to_owned(),
                        };
                        let resp_body = format!("{method}|{url}|{custom_hdr}|{body_text}");
                        Ok(Ok(HttpResponse::new(200, "OK", resp_body)
                            .with_header("content-type", "text/plain")
                            .with_header("x-method", method)))
                    })
                },
                EventOptions::prepend(),
            )
            .unwrap();
        http
    }

    #[tokio::test]
    async fn shorthand_methods_preserve_config_without_cloning() {
        let http = test_http_with_echo_hook();

        let get_res = http
            .get(
                "https://example.test/get",
                RequestConfig::new()
                    .param("a", "1")
                    .header("x-test", "hdr-get"),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap();
        assert_eq!(get_res, "GET|https://example.test/get?a=1|hdr-get|");

        let del_res = http
            .delete(
                "https://example.test/del",
                RequestConfig::new().header("x-test", "hdr-del"),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap();
        assert_eq!(del_res, "DELETE|https://example.test/del|hdr-del|");

        let post_res = http
            .post(
                "https://example.test/post",
                "post-body",
                RequestConfig::new().header("x-test", "hdr-post"),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap();
        assert_eq!(
            post_res,
            "POST|https://example.test/post|hdr-post|post-body"
        );

        let put_res = http
            .put(
                "https://example.test/put",
                "put-body",
                RequestConfig::new().header("x-test", "hdr-put"),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap();
        assert_eq!(put_res, "PUT|https://example.test/put|hdr-put|put-body");

        let patch_res = http
            .patch(
                "https://example.test/patch",
                "patch-body",
                RequestConfig::new().header("x-test", "hdr-patch"),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap();
        assert_eq!(
            patch_res,
            "PATCH|https://example.test/patch|hdr-patch|patch-body"
        );

        // HEAD defaults to ResponseType::Headers
        let head_headers = http
            .head("https://example.test/head", RequestConfig::new())
            .await
            .unwrap()
            .into_headers()
            .unwrap();
        assert_eq!(head_headers.get("x-method"), Some("HEAD"));

        // Default status validator rejects 404
        let err = http
            .get("https://example.test/status/404", RequestConfig::new())
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::StatusError));

        // Custom status validator accepts 404 and custom response_type overrides decoding
        let bytes = http
            .get(
                "https://example.test/status/404",
                RequestConfig::new()
                    .validate_status(|status| status == 404)
                    .response_type(ResponseType::Bytes),
            )
            .await
            .unwrap()
            .into_bytes()
            .unwrap();
        assert_eq!(bytes.as_ref(), b"missing");
    }
}
