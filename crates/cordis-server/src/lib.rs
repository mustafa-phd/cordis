//! `std:server` HTTP service for Cordis.
#![forbid(unsafe_code)]

pub mod http;
pub mod middleware;
pub mod protocol;
pub mod route;
#[cfg(not(target_arch = "wasm32"))]
pub mod server;

pub mod events {
    use crate::{HttpResponseData, Request, Response, RouteDescriptor, ServerError};
    use cordis_core::{AsyncCascadeMode, EventKey, SyncMode};
    use std::sync::Arc;
    macro_rules! ev {
        ($e:ident, $n:literal, $m:ty, $o:ty, $p:ident { $($f:ident: $t:ty),* }) => {
            #[derive(Clone)] pub struct $p { $(pub $f: $t),* }
            pub struct $e;
            impl EventKey for $e { const NAME: &'static str = $n; type Mode = $m; type Payload = $p; type Output = $o; }
        };
    }
    ev!(ServerRequestEvent, "server/request", AsyncCascadeMode, Result<(), ServerError>, ServerRequestPayload { req: Request, res: Response });
    ev!(ServerRouteCheckEvent, "server/route-check", SyncMode, Option<bool>, ServerRouteCheckPayload { req: Request, route: Arc<RouteDescriptor> });
    ev!(ServerRouteRequestEvent, "server/route-request", AsyncCascadeMode, Result<Option<HttpResponseData>, ServerError>, ServerRouteRequestPayload { req: Request, res: Response, route: Arc<RouteDescriptor> });
    ev!(ServerErrorEvent, "server/error", AsyncCascadeMode, Result<(), ServerError>, ServerErrorPayload { error: ServerError, req: Request, res: Response });
}

pub mod health {
    pub use crate::protocol::{
        HealthProbeConfig, HealthReport, HealthStatus, IndicatorReport, POSTCARD_CONTENT_TYPE,
    };
    use cordis_core::lock::{read, write};
    use futures_util::future::{BoxFuture, join_all};
    use std::collections::HashMap;
    use std::sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    };

    pub type HealthIndicatorFn =
        Arc<dyn Fn() -> BoxFuture<'static, Result<(), String>> + Send + Sync + 'static>;
    #[derive(Default)]
    pub struct HealthRegistry {
        next_id: AtomicU64,
        indicators: RwLock<HashMap<u64, (String, HealthIndicatorFn)>>,
    }
    impl HealthRegistry {
        pub fn register(&self, name: impl Into<String>, check: HealthIndicatorFn) -> u64 {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
            write(&self.indicators).insert(id, (name.into(), check));
            id
        }
        pub fn unregister(&self, id: u64) -> bool {
            write(&self.indicators).remove(&id).is_some()
        }
        pub async fn evaluate_all(&self, timeout_ms: u64) -> HealthReport {
            let mut snap: Vec<_> = read(&self.indicators)
                .iter()
                .map(|(&id, (n, c))| (id, n.clone(), Arc::clone(c)))
                .collect();
            snap.sort_by_key(|x| x.0);
            let indicators = join_all(snap.into_iter().map(|(_, name, check)| async move {
                #[cfg(target_arch = "wasm32")]
                let (res, duration_ms) = {
                    let _ = timeout_ms;
                    (check().await, 0)
                };
                #[cfg(not(target_arch = "wasm32"))]
                let (res, duration_ms) = {
                    let t0 = std::time::Instant::now();
                    let r = if timeout_ms > 0 {
                        let d = std::time::Duration::from_millis(timeout_ms);
                        tokio::time::timeout(d, check())
                            .await
                            .unwrap_or_else(|_| Err("health indicator timed out".into()))
                    } else {
                        check().await
                    };
                    (r, t0.elapsed().as_millis() as u64)
                };
                IndicatorReport {
                    name,
                    healthy: res.is_ok(),
                    message: res.err(),
                    duration_ms,
                }
            }))
            .await;
            let status = if indicators.iter().all(|i| i.healthy) {
                HealthStatus::Ok
            } else {
                HealthStatus::Error
            };
            HealthReport { status, indicators }
        }
    }
    pub fn encode_health_report(r: &HealthReport, accept: Option<&str>) -> (&'static str, Vec<u8>) {
        let ct = crate::http::accept::negotiate_accept(
            accept,
            &["application/json", POSTCARD_CONTENT_TYPE],
        );
        if ct == Some(POSTCARD_CONTENT_TYPE) {
            (
                POSTCARD_CONTENT_TYPE,
                cordis_core::encode_postcard(r).unwrap_or_default(),
            )
        } else {
            (
                "application/json",
                crate::http::to_json_vec(r).unwrap_or_default(),
            )
        }
    }
}

pub mod wasm {
    use crate::{HttpRequestEnvelope, HttpResponseEnvelope, ServerError};
    use futures_util::future::BoxFuture;
    use std::sync::Arc;
    pub type WasmPluginHandler = Arc<
        dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, ServerError>> + Send + Sync + 'static,
    >;
    pub type WasmHttpHandler = Arc<
        dyn Fn(HttpRequestEnvelope) -> BoxFuture<'static, Result<HttpResponseEnvelope, ServerError>>
            + Send
            + Sync
            + 'static,
    >;
}

#[cfg(feature = "echo")]
pub mod echo {
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub struct EchoConfig {}
    impl EchoConfig {
        pub fn new() -> Self {
            Self {}
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn register(
        ctx: &cordis_core::Context,
        _: EchoConfig,
    ) -> Result<std::sync::Arc<crate::HttpRoute>, crate::ServerError> {
        let srv = ctx
            .get_named::<crate::Server>("std:server")
            .ok_or_else(|| crate::ServerError::internal("std:server not registered"))?;
        srv.all(
            ctx,
            "/*path",
            std::sync::Arc::new(|req, _, _| {
                Box::pin(async move {
                    let mut r = crate::HttpResponseData::new(200, req.bytes().await?);
                    if let Some(ct) = req.header("content-type") {
                        r.headers.set("content-type", ct);
                    }
                    Ok(Some(r))
                })
            }),
            crate::RouteOptions::new(),
        )
    }
}

pub mod inject {
    use crate::body::Headers;
    #[derive(Debug, Clone)]
    pub struct InjectRequest {
        pub method: String,
        pub url: String,
        pub headers: Headers,
        pub body: Option<Vec<u8>>,
    }
    impl InjectRequest {
        pub fn new(m: impl Into<String>, url: impl Into<String>) -> Self {
            Self {
                method: m.into().to_ascii_uppercase(),
                url: url.into(),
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
        pub fn header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
            self.headers.append(k, v);
            self
        }
        pub fn body(mut self, b: impl Into<Vec<u8>>) -> Self {
            self.body = Some(b.into());
            self
        }
    }
    #[derive(Debug, Clone)]
    pub struct InjectResponse {
        pub status: u16,
        pub status_text: String,
        pub headers: Headers,
        pub body: Vec<u8>,
    }
    impl InjectResponse {
        pub fn status(&self) -> u16 {
            self.status
        }
        pub fn body(&self) -> &[u8] {
            &self.body
        }
        pub fn text(&self) -> String {
            String::from_utf8_lossy(&self.body).into_owned()
        }
        pub fn headers(&self) -> &Headers {
            &self.headers
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod tls {
    use crate::{ServerError, ServerTlsConfig};
    use ntex::tls::{
        TlsVersion,
        server::{ClientAuth, TlsServerConfig},
        x509::{Certificate, Identity},
    };
    use rustls::{NamedGroup, crypto::aws_lc_rs};
    use std::sync::Arc;
    pub fn build_ntex_tls_server_config(
        cfg: &ServerTlsConfig,
    ) -> Result<TlsServerConfig, ServerError> {
        let mut p = aws_lc_rs::default_provider();
        if cfg.require_pq_kex {
            p.kx_groups
                .retain(|g| g.name() == NamedGroup::X25519MLKEM768);
        } else {
            p.kx_groups
                .sort_by_key(|g| g.name() != NamedGroup::X25519MLKEM768);
        }
        let (prov, err) = (Arc::new(p), |e: &dyn std::fmt::Display| {
            ServerError::internal(e.to_string())
        });
        let id = match (&cfg.cert_chain_pem, &cfg.private_key_pem) {
            (Some(c), Some(k)) => {
                Identity::from_pem_with_provider(c, k, Arc::clone(&prov)).map_err(|e| err(&e))?
            }
            (None, None) if !cfg.cert_chain_der.is_empty() && cfg.private_key_der.is_some() => {
                let s: Vec<_> = cfg.cert_chain_der.iter().map(Vec::as_slice).collect();
                let k = cfg.private_key_der.as_deref().unwrap_or_default();
                Identity::from_der_with_provider(&s, k, Arc::clone(&prov)).map_err(|e| err(&e))?
            }
            _ => return Err(ServerError::internal("TLS requires PEM or DER cert/key")),
        };
        let alpn = if cfg.alpn_protocols.is_empty() {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            cfg.alpn_protocols.clone()
        };
        let mut tc = TlsServerConfig::new(id).rustls_provider(prov).alpn(alpn);
        if cfg.require_pq_kex {
            tc = tc.min_version(TlsVersion::Tls13);
        }
        let mut cas = Vec::new();
        for pem in &cfg.client_ca_pem {
            cas.extend(Certificate::from_pem_multi(pem).map_err(|e| err(&e))?);
        }
        for der in &cfg.client_ca_der {
            cas.push(Certificate::from_der(der.clone()).map_err(|e| err(&e))?);
        }
        match (!cas.is_empty(), cfg.require_client_cert) {
            (true, true) => tc = tc.client_auth(ClientAuth::Required(cas)),
            (true, false) => tc = tc.client_auth(ClientAuth::Optional(cas)),
            (false, true) => return Err(ServerError::internal("client CA required")),
            (false, false) => {}
        }
        Ok(tc)
    }
}

pub use events::*;
pub use health::{HealthIndicatorFn, HealthRegistry};
#[cfg(not(target_arch = "wasm32"))]
pub use http::compression;
pub use http::{accept, body, body::*, cookie, sse};
pub use inject::{InjectRequest, InjectResponse};
#[cfg(feature = "acl")]
pub use middleware::acl;
#[cfg(feature = "cors")]
pub use middleware::cors;
#[cfg(feature = "forwarded")]
pub use middleware::forwarded;
#[cfg(feature = "rate-limit")]
pub use middleware::rate_limit;
#[cfg(feature = "static-files")]
pub use middleware::static_files;
pub use protocol::*;
pub use route::{
    OpenApiInfo, RouteParams, RoutePath, RouteSchema, SchemaType, build_openapi_document_bytes,
};
#[cfg(not(target_arch = "wasm32"))]
pub use server::{
    FallbackHandle, HttpMiddleware, HttpRoute, RouteGroup, RouteHooks, RouteNext, Server,
};
pub use wasm::{WasmHttpHandler, WasmPluginHandler};
