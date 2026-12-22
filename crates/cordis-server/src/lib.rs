#![forbid(unsafe_code)]

//! Native Rust HTTP and WebSocket server for Cordis built on `ntex::web::HttpServer`.

pub mod accept;
pub mod body;
pub mod cookie;
pub mod error;
pub mod http_util;
pub mod multipart;
pub mod openapi;
pub mod protocol;
pub mod route;
pub mod schema;
pub mod sse;

#[cfg(feature = "acl")]
pub mod acl;
#[cfg(feature = "cors")]
pub mod cors;
#[cfg(feature = "forwarded")]
pub mod forwarded;
#[cfg(feature = "proxy")]
pub mod proxy;
#[cfg(feature = "rate-limit")]
pub mod rate_limit;
#[cfg(feature = "static-files")]
pub mod static_files;

#[cfg(not(target_arch = "wasm32"))]
pub mod compression;
#[cfg(not(target_arch = "wasm32"))]
pub mod server;
#[cfg(not(target_arch = "wasm32"))]
pub mod websocket;

pub mod events {
    use std::sync::Arc;

    use cordis_core::{AsyncCascadeMode, EventKey, SyncMode};

    use crate::body::{HttpResponseData, Request, Response};
    use crate::error::ServerError;
    use crate::protocol::RouteDescriptor;

    macro_rules! event_key {
        ($ty:ident, $name:literal, $mode:ty, $payload:ty, $output:ty) => {
            pub struct $ty;
            impl EventKey for $ty {
                const NAME: &'static str = $name;
                type Mode = $mode;
                type Payload = $payload;
                type Output = $output;
            }
        };
    }

    #[derive(Clone)]
    pub struct ServerRequestPayload {
        pub req: Request,
        pub res: Response,
    }
    event_key!(
        ServerRequestEvent,
        "server/request",
        AsyncCascadeMode,
        ServerRequestPayload,
        Result<(), ServerError>
    );

    #[derive(Clone)]
    pub struct ServerRouteCheckPayload {
        pub req: Request,
        pub route: Arc<RouteDescriptor>,
    }
    event_key!(
        ServerRouteCheckEvent,
        "server/route-check",
        SyncMode,
        ServerRouteCheckPayload,
        Option<bool>
    );

    #[derive(Clone)]
    pub struct ServerRouteRequestPayload {
        pub req: Request,
        pub res: Response,
        pub route: Arc<RouteDescriptor>,
    }
    event_key!(
        ServerRouteRequestEvent,
        "server/route-request",
        AsyncCascadeMode,
        ServerRouteRequestPayload,
        Result<Option<HttpResponseData>, ServerError>
    );

    #[derive(Clone)]
    pub struct ServerErrorPayload {
        pub error: ServerError,
        pub req: Request,
        pub res: Response,
    }
    event_key!(
        ServerErrorEvent,
        "server/error",
        AsyncCascadeMode,
        ServerErrorPayload,
        Result<(), ServerError>
    );

    #[derive(Clone)]
    pub struct ServerUpgradePayload {
        pub req: Request,
    }
    event_key!(
        ServerUpgradeEvent,
        "server/upgrade",
        AsyncCascadeMode,
        ServerUpgradePayload,
        Result<Option<HttpResponseData>, ServerError>
    );
}

pub mod health {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, RwLock};

    use cordis_core::lock::{read, write};
    use futures_util::future::BoxFuture;

    use crate::accept::negotiate_accept;
    pub use crate::protocol::{
        HealthProbeConfig, HealthReport, HealthStatus, IndicatorReport, POSTCARD_CONTENT_TYPE,
    };

    pub type HealthIndicatorFn =
        Arc<dyn Fn() -> BoxFuture<'static, Result<(), String>> + Send + Sync + 'static>;

    #[derive(Default)]
    pub struct HealthRegistry {
        next_id: AtomicU64,
        indicators: RwLock<HashMap<u64, (String, HealthIndicatorFn)>>,
    }

    impl HealthRegistry {
        pub fn new() -> Self {
            Self {
                next_id: AtomicU64::new(1),
                indicators: RwLock::new(HashMap::new()),
            }
        }

        pub fn register(&self, name: impl Into<String>, check: HealthIndicatorFn) -> u64 {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            write(&self.indicators).insert(id, (name.into(), check));
            id
        }

        pub fn unregister(&self, id: u64) -> bool {
            write(&self.indicators).remove(&id).is_some()
        }

        pub fn len(&self) -> usize {
            read(&self.indicators).len()
        }

        pub fn is_empty(&self) -> bool {
            read(&self.indicators).is_empty()
        }

        pub async fn evaluate_all(&self, timeout_ms: u64) -> HealthReport {
            #[cfg(target_arch = "wasm32")]
            let _ = timeout_ms;
            let mut snapshot: Vec<(u64, String, HealthIndicatorFn)> = read(&self.indicators)
                .iter()
                .map(|(&id, (name, check))| (id, name.clone(), Arc::clone(check)))
                .collect();
            snapshot.sort_by_key(|(id, _, _)| *id);

            let futures = snapshot.into_iter().map(|(_, name, check)| async move {
                #[cfg(not(target_arch = "wasm32"))]
                let (outcome, duration_ms) = {
                    let started = std::time::Instant::now();
                    let outcome = if timeout_ms > 0 {
                        tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), check())
                            .await
                            .unwrap_or_else(|_| Err("health indicator timed out".to_owned()))
                    } else {
                        check().await
                    };
                    (outcome, started.elapsed().as_millis() as u64)
                };
                #[cfg(target_arch = "wasm32")]
                let (outcome, duration_ms) = (check().await, 0u64);
                IndicatorReport {
                    name,
                    healthy: outcome.is_ok(),
                    message: outcome.err(),
                    duration_ms,
                }
            });

            let indicators = futures_util::future::join_all(futures).await;
            let status = if indicators.iter().all(|i| i.healthy) {
                HealthStatus::Ok
            } else {
                HealthStatus::Error
            };
            HealthReport { status, indicators }
        }
    }

    pub fn wants_postcard(accept_header: Option<&str>) -> bool {
        negotiate_accept(accept_header, &["application/json", POSTCARD_CONTENT_TYPE])
            == Some(POSTCARD_CONTENT_TYPE)
    }

    pub fn encode_health_report(
        report: &HealthReport,
        accept_header: Option<&str>,
    ) -> (&'static str, Vec<u8>) {
        if wants_postcard(accept_header) {
            (
                POSTCARD_CONTENT_TYPE,
                report.to_postcard().unwrap_or_default(),
            )
        } else {
            let bytes = crate::http_util::to_json_vec(report)
                .unwrap_or_else(|_| b"{\"status\":\"error\",\"indicators\":[]}".to_vec());
            ("application/json", bytes)
        }
    }
}

pub mod wasm {
    use std::future::Future;
    use std::sync::Arc;

    use futures_util::future::BoxFuture;

    use crate::body::{Headers, HttpResponseData, Request};
    use crate::error::ServerError;
    use crate::protocol::{HttpRequestEnvelope, HttpResponseEnvelope};

    pub type WasmPluginHandler = Arc<
        dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, ServerError>> + Send + Sync + 'static,
    >;

    pub type WasmHttpHandler = Arc<
        dyn Fn(HttpRequestEnvelope) -> BoxFuture<'static, Result<HttpResponseEnvelope, ServerError>>
            + Send
            + Sync
            + 'static,
    >;

    pub async fn build_request_envelope(req: &Request) -> Result<HttpRequestEnvelope, ServerError> {
        Ok(HttpRequestEnvelope {
            method: req.method().to_owned(),
            url: req.url().to_owned(),
            path: req.path().to_owned(),
            query: req.query().to_vec(),
            headers: req.with_headers(Headers::to_vec),
            params: req.params().named.clone(),
            body: req.bytes().await?,
        })
    }

    pub fn response_from_envelope(envelope: HttpResponseEnvelope) -> HttpResponseData {
        let mut res = HttpResponseData::new(envelope.status, envelope.body)
            .with_status_text(envelope.status_text);
        for (k, v) in envelope.headers {
            res.headers.append(k, v);
        }
        res
    }

    pub async fn encode_request_envelope(req: &Request) -> Result<Vec<u8>, ServerError> {
        build_request_envelope(req)
            .await?
            .to_postcard()
            .map_err(ServerError::from)
    }

    pub fn decode_response_envelope(bytes: &[u8]) -> Result<HttpResponseData, ServerError> {
        Ok(response_from_envelope(HttpResponseEnvelope::from_postcard(
            bytes,
        )?))
    }

    pub fn wrap_wasm_handler<F>(handler: F) -> WasmPluginHandler
    where
        F: Fn(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, ServerError>
            + Send
            + Sync
            + 'static,
    {
        let handler = Arc::new(handler);
        Arc::new(move |req_bytes: Vec<u8>| {
            let handler = Arc::clone(&handler);
            Box::pin(async move {
                handler(HttpRequestEnvelope::from_postcard(&req_bytes)?)?
                    .to_postcard()
                    .map_err(ServerError::from)
            })
        })
    }

    pub fn wrap_async_wasm_handler<F, Fut>(handler: F) -> WasmPluginHandler
    where
        F: Fn(HttpRequestEnvelope) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponseEnvelope, ServerError>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        Arc::new(move |req_bytes: Vec<u8>| {
            let handler = Arc::clone(&handler);
            Box::pin(async move {
                handler(HttpRequestEnvelope::from_postcard(&req_bytes)?)
                    .await?
                    .to_postcard()
                    .map_err(ServerError::from)
            })
        })
    }
}

#[cfg(feature = "echo")]
pub mod echo {
    use crate::HttpResponseData;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EchoConfig {}

    impl EchoConfig {
        pub const fn new() -> Self {
            Self {}
        }
        pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
            cordis_core::encode_postcard(self)
        }
        pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
            cordis_core::decode_postcard(bytes)
        }
    }

    pub fn build_echo_response(content_type: Option<&str>, body: Vec<u8>) -> HttpResponseData {
        let mut resp = HttpResponseData::new(200, body);
        if let Some(ct) = content_type
            && !ct.is_empty()
        {
            resp.headers.set("content-type", ct);
        }
        resp
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod native {
        use std::sync::Arc;

        use cordis_core::Context;

        use super::{EchoConfig, build_echo_response};
        use crate::{
            HttpMiddleware, HttpRoute, RouteOptions, Server, ServerError, WsHandler, WsRoute,
        };

        pub struct EchoHandle {
            pub http_route: Arc<HttpRoute>,
            pub ws_route: Arc<WsRoute>,
        }

        impl EchoHandle {
            pub fn dispose(&self) {
                self.http_route.dispose();
                self.ws_route.dispose();
            }
        }

        pub fn register(ctx: &Context, _config: EchoConfig) -> Result<EchoHandle, ServerError> {
            let server = ctx
                .get_named::<Server>("std:server")
                .ok_or_else(|| ServerError::internal("std:server service is not registered"))?;
            let post_handler: HttpMiddleware = Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let ct = req.header("content-type");
                    Ok(Some(build_echo_response(ct.as_deref(), req.bytes().await?)))
                })
            });
            let http_route = server.post(ctx, "", post_handler, RouteOptions::new())?;
            let ws_handler: WsHandler = Arc::new(|_req, accept| {
                Box::pin(async move {
                    let ws = accept().await?;
                    let ws_echo = ws.clone();
                    ws.on_message(move |msg| {
                        ws_echo.send(msg);
                    });
                    Ok(None)
                })
            });
            let ws_route = server.ws(ctx, "", Some(ws_handler), RouteOptions::new())?;
            Ok(EchoHandle {
                http_route,
                ws_route,
            })
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub use native::{EchoHandle, register};
}

#[cfg(not(target_arch = "wasm32"))]
pub mod inject {
    use serde::Serialize;
    use serde::de::DeserializeOwned;

    use crate::body::Headers;
    use crate::protocol::POSTCARD_CONTENT_TYPE;

    #[derive(Debug, Clone)]
    pub struct InjectRequest {
        method: String,
        url: String,
        headers: Headers,
        body: Option<Vec<u8>>,
    }

    impl InjectRequest {
        pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
            let mut url = url.into();
            if !url.starts_with('/') {
                url.insert(0, '/');
            }
            Self {
                method: method.into().to_ascii_uppercase(),
                url,
                headers: Headers::new(),
                body: None,
            }
        }

        pub fn get(url: impl Into<String>) -> Self {
            Self::new("GET", url)
        }
        pub fn post(url: impl Into<String>) -> Self {
            Self::new("POST", url)
        }
        pub fn put(url: impl Into<String>) -> Self {
            Self::new("PUT", url)
        }
        pub fn patch(url: impl Into<String>) -> Self {
            Self::new("PATCH", url)
        }
        pub fn delete(url: impl Into<String>) -> Self {
            Self::new("DELETE", url)
        }
        pub fn head(url: impl Into<String>) -> Self {
            Self::new("HEAD", url)
        }
        pub fn options(url: impl Into<String>) -> Self {
            Self::new("OPTIONS", url)
        }

        pub fn method(mut self, method: impl Into<String>) -> Self {
            self.method = method.into().to_ascii_uppercase();
            self
        }

        pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
            self.headers.append(name, value);
            self
        }

        pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
            self.body = Some(body.into());
            self
        }

        pub fn json<T: Serialize>(mut self, value: &T) -> Result<Self, String> {
            let bytes = crate::http_util::to_json_vec(value)?;
            if !self.headers.has("content-type") {
                self.headers.set("content-type", "application/json");
            }
            self.body = Some(bytes);
            Ok(self)
        }

        pub fn postcard<T: Serialize>(mut self, value: &T) -> Result<Self, postcard::Error> {
            let bytes = cordis_core::encode_postcard(value)?;
            if !self.headers.has("content-type") {
                self.headers.set("content-type", POSTCARD_CONTENT_TYPE);
            }
            self.body = Some(bytes);
            Ok(self)
        }

        pub fn method_str(&self) -> &str {
            &self.method
        }
        pub fn url(&self) -> &str {
            &self.url
        }
        pub fn headers(&self) -> &Headers {
            &self.headers
        }

        pub(crate) fn into_parts(self) -> (String, String, Headers, Option<Vec<u8>>) {
            (self.method, self.url, self.headers, self.body)
        }
    }

    #[derive(Debug, Clone)]
    pub struct InjectResponse {
        status: u16,
        status_text: String,
        headers: Headers,
        body: Vec<u8>,
    }

    impl InjectResponse {
        pub(crate) fn new(
            status: u16,
            status_text: String,
            headers: Headers,
            body: Vec<u8>,
        ) -> Self {
            Self {
                status,
                status_text,
                headers,
                body,
            }
        }
        pub fn status(&self) -> u16 {
            self.status
        }
        pub fn status_text(&self) -> &str {
            &self.status_text
        }
        pub fn headers(&self) -> &Headers {
            &self.headers
        }
        pub fn header(&self, name: &str) -> Option<String> {
            self.headers.get(name)
        }
        pub fn body(&self) -> &[u8] {
            &self.body
        }
        pub fn text(&self) -> String {
            String::from_utf8_lossy(&self.body).into_owned()
        }
        pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, postcard::Error> {
            cordis_core::decode_postcard(&self.body)
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod listen {
    use std::fmt;
    use std::io;
    use std::net::TcpListener;

    #[derive(Debug)]
    pub struct BindError {
        pub host: String,
        pub range: String,
        pub code: String,
        pub message: String,
        pub cause: io::Error,
    }

    impl BindError {
        pub fn code(&self) -> &str {
            &self.code
        }
    }

    impl fmt::Display for BindError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.message)
        }
    }

    impl std::error::Error for BindError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.cause)
        }
    }

    pub fn bind_port_range(
        host: &str,
        port: u16,
        max_port: Option<u16>,
    ) -> Result<(TcpListener, u16), BindError> {
        let listener =
            bind_port_range_with(host, port, max_port, |h, p| TcpListener::bind((h, p)))?;
        let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
        Ok((listener, bound_port))
    }

    pub fn bind_port_range_with<T, F>(
        host: &str,
        port: u16,
        max_port: Option<u16>,
        mut binder: F,
    ) -> Result<T, BindError>
    where
        F: FnMut(&str, u16) -> io::Result<T>,
    {
        let end_port = max_port.unwrap_or(port);
        let (mut current, max_u32) = (port as u32, end_port as u32);
        loop {
            let try_port = current as u16;
            match binder(host, try_port) {
                Ok(bound) => return Ok(bound),
                Err(err) => {
                    let code = match err.kind() {
                        io::ErrorKind::AddrInUse => "EADDRINUSE",
                        io::ErrorKind::PermissionDenied => "EACCES",
                        io::ErrorKind::AddrNotAvailable => "EADDRNOTAVAIL",
                        _ => "EIO",
                    };
                    if !matches!(
                        err.kind(),
                        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                    ) {
                        return Err(BindError {
                            host: host.to_owned(),
                            range: try_port.to_string(),
                            code: code.to_owned(),
                            message: format!("Failed to bind {host}:{try_port} ({code}): {err}"),
                            cause: err,
                        });
                    }
                    current += 1;
                    if current > max_u32 {
                        let range = if port == end_port {
                            port.to_string()
                        } else {
                            format!("{port}-{end_port}")
                        };
                        let hint = match err.kind() {
                            io::ErrorKind::AddrInUse => Some(
                                "Hint: choose another port, increase max_port, or stop the process using that port.",
                            ),
                            io::ErrorKind::PermissionDenied => Some(
                                "Hint: bind an unprivileged port above 1024 or check host permissions.",
                            ),
                            _ => None,
                        };
                        let message = match hint {
                            Some(h) => format!("Failed to bind {host}:{range} ({code}). {h}"),
                            None => format!("Failed to bind {host}:{range} ({code})"),
                        };
                        return Err(BindError {
                            host: host.to_owned(),
                            range,
                            code: code.to_owned(),
                            message,
                            cause: err,
                        });
                    }
                }
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod tls {
    use std::sync::Arc;

    use ntex::tls::TlsVersion;
    use ntex::tls::server::{ClientAuth, TlsServerConfig};
    use ntex::tls::x509::{Certificate, Identity};
    use rustls::NamedGroup;
    use rustls::crypto::{CryptoProvider, aws_lc_rs};

    use crate::error::ServerError;
    use crate::protocol::ServerTlsConfig;

    pub const DEFAULT_SERVER_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

    pub fn pq_crypto_provider(require_pq_kex: bool) -> Arc<CryptoProvider> {
        let mut provider = aws_lc_rs::default_provider();
        if require_pq_kex {
            provider
                .kx_groups
                .retain(|g| g.name() == NamedGroup::X25519MLKEM768);
        } else if let Some(pos) = provider
            .kx_groups
            .iter()
            .position(|g| g.name() == NamedGroup::X25519MLKEM768)
            && pos > 0
        {
            let pq = provider.kx_groups.remove(pos);
            provider.kx_groups.insert(0, pq);
        }
        Arc::new(provider)
    }

    pub fn build_ntex_tls_server_config(
        cfg: &ServerTlsConfig,
    ) -> Result<TlsServerConfig, ServerError> {
        let provider = pq_crypto_provider(cfg.require_pq_kex);
        let identity = match (&cfg.cert_chain_pem, &cfg.private_key_pem) {
            (Some(cert), Some(key)) => {
                Identity::from_pem_with_provider(cert, key, Arc::clone(&provider))
                    .map_err(|e| ServerError::internal(format!("invalid TLS PEM identity: {e}")))?
            }
            (None, None) if !cfg.cert_chain_der.is_empty() && cfg.private_key_der.is_some() => {
                let slices: Vec<&[u8]> = cfg.cert_chain_der.iter().map(Vec::as_slice).collect();
                let key = cfg.private_key_der.as_deref().unwrap_or_default();
                Identity::from_der_with_provider(&slices, key, Arc::clone(&provider))
                    .map_err(|e| ServerError::internal(format!("invalid TLS DER identity: {e}")))?
            }
            _ => {
                return Err(ServerError::internal(
                    "TLS configuration requires matching PEM (cert_chain_pem + private_key_pem) or DER (cert_chain_der + private_key_der) credentials",
                ));
            }
        };

        let alpn = if cfg.alpn_protocols.is_empty() {
            DEFAULT_SERVER_ALPN.iter().map(|p| p.to_vec()).collect()
        } else {
            cfg.alpn_protocols.clone()
        };
        let mut tls_cfg = TlsServerConfig::new(identity)
            .rustls_provider(provider)
            .alpn(alpn);
        if cfg.require_pq_kex {
            tls_cfg = tls_cfg.min_version(TlsVersion::Tls13);
        }

        let mut client_cas = Vec::new();
        for pem in &cfg.client_ca_pem {
            client_cas.extend(Certificate::from_pem_multi(pem).map_err(|e| {
                ServerError::internal(format!("invalid TLS client CA PEM certificate: {e}"))
            })?);
        }
        for der in &cfg.client_ca_der {
            client_cas.push(Certificate::from_der(der.clone()).map_err(|e| {
                ServerError::internal(format!("invalid TLS client CA DER certificate: {e}"))
            })?);
        }
        if !client_cas.is_empty() {
            tls_cfg = tls_cfg.client_auth(if cfg.require_client_cert {
                ClientAuth::Required(client_cas)
            } else {
                ClientAuth::Optional(client_cas)
            });
        } else if cfg.require_client_cert {
            return Err(ServerError::internal(
                "require_client_cert requires at least one client CA certificate",
            ));
        }
        Ok(tls_cfg)
    }
}

pub use bytes::Bytes;

pub use accept::{
    negotiate_accept, negotiate_accept_all, negotiate_encodings, negotiate_encodings_all,
};
#[cfg(not(target_arch = "wasm32"))]
pub use body::{BodyChunk, BoxChunkStream};
pub use body::{
    BoxByteStream, FinalizedBody, Headers, HttpResponseData, IncomingBody, Request, Response,
    TeeBodyStream,
};
pub use cookie::{
    CookieError, CookieOptions, CookieSigner, SameSite, format_clear_cookie, format_set_cookie,
    parse_cookie_header,
};
pub use error::{HttpError, ServerError, default_status_message};
pub use events::{
    ServerErrorEvent, ServerErrorPayload, ServerRequestEvent, ServerRequestPayload,
    ServerRouteCheckEvent, ServerRouteCheckPayload, ServerRouteRequestEvent,
    ServerRouteRequestPayload, ServerUpgradeEvent, ServerUpgradePayload,
};
pub use health::{HealthIndicatorFn, HealthRegistry, encode_health_report, wants_postcard};
pub use http_util::{JsonValue, compute_etag_bytes, is_fresh};
pub use multipart::{
    DEFAULT_MULTIPART_MAX_FILE_BYTES, DEFAULT_MULTIPART_MAX_FILE_PARTS,
    DEFAULT_MULTIPART_MAX_HEADER_BYTES, DEFAULT_MULTIPART_MAX_PARTS,
    DEFAULT_MULTIPART_MAX_TEXT_FIELD_BYTES, DEFAULT_MULTIPART_MAX_TEXT_FIELDS, FormData, FormEntry,
    Multipart, MultipartField, MultipartLimits, encode_form_data, parse_form_data,
};
pub use openapi::{OpenApiInfo, build_openapi_document_bytes, translate_route_pattern};
pub use protocol::{
    BodyLimit, CompressionConfig, CompressionEncoding, CompressionOptions, DEFAULT_BODY_LIMIT,
    DEFAULT_CLIENT_REQUEST_TIMEOUT_MS, DEFAULT_CLOSE_TIMEOUT_MS, DEFAULT_COMPRESSION_THRESHOLD,
    DEFAULT_HEALTH_INDICATOR_TIMEOUT_MS, DEFAULT_HEALTH_LIVENESS_PATH,
    DEFAULT_HEALTH_READINESS_PATH, DEFAULT_KEEP_ALIVE_MS, DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_HEADER_BYTES, DEFAULT_REFERRER_POLICY, DEFAULT_REQUEST_ID_HEADER,
    DEFAULT_REQUEST_TIMEOUT_MS, DEFAULT_WS_MAX_PAYLOAD, DEFAULT_X_CONTENT_TYPE_OPTIONS,
    DEFAULT_X_FRAME_OPTIONS, ErrorEnvelope, ErrorFormat, ForceCloseConnections, HealthProbeConfig,
    HealthReport, HealthStatus, HttpRequestEnvelope, HttpResponseEnvelope, IndicatorReport,
    POSTCARD_CONTENT_TYPE, ProblemDetails, RouteDescriptor, RouteKind, RouteOptionValue,
    RouteOptions, RoutePatternDescriptor, SecurityHeadersConfig, ServerConfig, ServerIntercept,
    ServerTlsConfig, WsAcceptOptions,
};
pub use route::{
    CompiledRoute, MAX_COMBINATIONS, RouteIndex, RouteMatch, RouteParams, RoutePath,
    decode_uri_component, is_encoded,
};
pub use schema::{CompiledRouteSchema, ResponseSchema, RouteSchema, SchemaType};
#[cfg(not(target_arch = "wasm32"))]
pub use sse::SseStream;
pub use sse::{
    DEFAULT_SSE_KEEP_ALIVE_INTERVAL, SSE_CONTENT_TYPE, SseError, SseEvent, SseKeepAlive,
};
pub use wasm::{
    WasmPluginHandler, decode_response_envelope, encode_request_envelope, wrap_async_wasm_handler,
    wrap_wasm_handler,
};

#[cfg(not(target_arch = "wasm32"))]
pub use inject::{InjectRequest, InjectResponse};
#[cfg(not(target_arch = "wasm32"))]
pub use listen::{BindError, bind_port_range, bind_port_range_with};
#[cfg(not(target_arch = "wasm32"))]
pub use server::{
    CompiledHooks, ErrorHandler, ErrorLogEntry, HttpMiddleware, HttpRoute, MethodNotAllowedHandler,
    NotFoundHandler, OnErrorHook, OnResponseHook, OnSendHook, PreHandlerHook, RequestLogEntry,
    ResponseHookInfo, RouteGroup, RouteHooks, RouteNext, Server, ServerLogger, WsAcceptFn,
    WsAcceptWithOptionsFn, WsHandler, WsOptionsHandler, WsRoute, resolve_worker_count,
};
#[cfg(not(target_arch = "wasm32"))]
pub use tls::{DEFAULT_SERVER_ALPN, build_ntex_tls_server_config, pq_crypto_provider};
#[cfg(not(target_arch = "wasm32"))]
pub use websocket::{
    DEFAULT_WS_RECV_QUEUE_CAPACITY, DEFAULT_WS_SEND_QUEUE_CAPACITY, ServerWebSocket,
    WsAssembleError, WsConfig, WsMessage, WsMessageAssembler, WsReadyState, WsRecvOverflowPolicy,
    WsSendError, format_upgrade_rejection, sanitize_ws_accept_headers,
};
