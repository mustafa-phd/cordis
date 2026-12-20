#![forbid(unsafe_code)]

//! HTTP `POST` body and WebSocket message echo middleware (`server:echo`) for `cordis-server`.
//!
//! Port of `packages/server/echo/src/index.ts`:
//! - Registers a `POST ""` route that echoes the incoming request body while preserving `content-type`
//! - Registers a `WS ""` route that echoes incoming text and binary WebSocket messages verbatim
//! - Binary `postcard` serialization for [`EchoConfig`] (`wasm32-unknown-unknown` compatible)

use cordis_server::HttpResponseData;
use serde::{Deserialize, Serialize};

/// Configuration for the `server:echo` component, serializable via `postcard`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchoConfig {}

impl EchoConfig {
    /// Creates a new default [`EchoConfig`].
    pub const fn new() -> Self {
        Self {}
    }

    /// Serializes this config to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes an [`EchoConfig`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Builds an HTTP echo response preserving `content-type` if provided.
pub fn build_echo_response(content_type: Option<&str>, body: Vec<u8>) -> HttpResponseData {
    let mut resp = HttpResponseData::new(200, body);
    if let Some(ct) = content_type {
        if !ct.is_empty() {
            resp.headers.set("content-type", ct);
        }
    }
    resp
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::sync::Arc;

    use cordis_core::Context;
    use cordis_server::{
        HttpMiddleware, HttpRoute, RouteOptions, Server, ServerError, WsHandler, WsRoute,
    };

    use crate::{build_echo_response, EchoConfig};

    /// Handle owning the registered HTTP and WebSocket echo routes.
    pub struct EchoHandle {
        pub http_route: Arc<HttpRoute>,
        pub ws_route: Arc<WsRoute>,
    }

    impl EchoHandle {
        /// Unregisters both echo routes (idempotent).
        pub fn dispose(&self) {
            self.http_route.dispose();
            self.ws_route.dispose();
        }
    }

    /// Registers the `server:echo` HTTP `POST` and WebSocket handlers on `std:server`.
    pub fn register(ctx: &Context, _config: EchoConfig) -> Result<EchoHandle, ServerError> {
        let server = ctx
            .get_named::<Server>("std:server")
            .ok_or_else(|| ServerError::internal("std:server service is not registered"))?;

        let post_handler: HttpMiddleware = Arc::new(|req, _res, _next| {
            Box::pin(async move {
                let content_type = req.header("content-type");
                let body = req.bytes().await?;
                Ok(Some(build_echo_response(content_type.as_deref(), body)))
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
pub use native::{register, EchoHandle};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postcard_roundtrip_echo_config() {
        let cfg = EchoConfig::new();
        let bytes = cfg.to_postcard().unwrap();
        let decoded = EchoConfig::from_postcard(&bytes).unwrap();
        assert_eq!(decoded, cfg);
    }

    #[test]
    fn build_echo_response_preserves_content_type_and_body() {
        let resp = build_echo_response(Some("application/json"), b"{\"a\":1}".to_vec());
        assert_eq!(resp.status, 200);
        assert_eq!(
            resp.headers.get("content-type").as_deref(),
            Some("application/json")
        );
        assert_eq!(resp.body, b"{\"a\":1}");

        let empty = build_echo_response(None, Vec::new());
        assert_eq!(empty.status, 200);
        assert_eq!(empty.headers.get("content-type"), None);
        assert!(empty.body.is_empty());
    }
}
