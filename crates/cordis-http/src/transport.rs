//! Runtime-neutral `HttpTransport` trait and native `ntex::client::Client` + `ntex::ws::WsClient`
//! transport implementation with 64-entry LRU proxy connector pooling.

use futures_util::future::BoxFuture;
use url::Url;

use crate::body::HttpResponse;
use crate::config::HttpProxyScope;
use crate::error::HttpError;
use crate::events::{ClientWebSocket, FetchInit, WebSocketInit};

#[cfg(not(target_arch = "wasm32"))]
mod client_cache;
#[cfg(not(target_arch = "wasm32"))]
mod connector;
#[cfg(not(target_arch = "wasm32"))]
mod fetch;
#[cfg(not(target_arch = "wasm32"))]
mod forward_proxy;
#[cfg(not(target_arch = "wasm32"))]
mod http1;
#[cfg(not(target_arch = "wasm32"))]
mod tls_cache;
#[cfg(not(target_arch = "wasm32"))]
mod websocket;
#[cfg(not(target_arch = "wasm32"))]
mod worker;
#[cfg(not(target_arch = "wasm32"))]
mod ws_handle;

#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub use client_cache::{LruClientCache, PinnedClientKey};
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub use connector::{INLINE_BUFFER_MAX_BYTES, PinnedTarget};
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub use forward_proxy::{
    HttpForwardProxyConn, execute_http_forward_proxy, format_chunk_header,
    serialize_forward_proxy_request_head, write_all_vectored,
};
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub use http1::{
    HTTP1_READ_CHUNK_BYTES, Http1BodyFraming, Http1ResponseHead, MAX_HTTP1_INTERIM_RESPONSES,
    read_http1_response_head, stream_http1_body,
};
#[cfg(not(target_arch = "wasm32"))]
pub use worker::NtexHttpTransport;
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub use worker::{MAX_WORKERS, MIN_WORKERS};
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub use ws_handle::{WsContinuationItem, WsContinuationReassembler};

/// Runtime-neutral HTTP and WebSocket client transport boundary.
pub trait HttpTransport: Send + Sync + 'static {
    /// Executes an outgoing HTTP request.
    fn fetch(
        &self,
        url: Url,
        init: FetchInit,
        proxy_scope: Option<HttpProxyScope>,
    ) -> BoxFuture<'static, Result<HttpResponse, HttpError>>;

    /// Opens an outgoing WebSocket connection.
    fn websocket(
        &self,
        url: Url,
        init: WebSocketInit,
        proxy_scope: Option<HttpProxyScope>,
    ) -> Result<ClientWebSocket, HttpError>;

    /// Evicts cached proxy connectors matching `registration_id` and optional `scheme`.
    fn evict_proxy(&self, _registration_id: u64, _scheme: Option<&str>) {}

    /// Closes all pooled connections and shuts down the transport.
    fn close(&self) {}

    /// Asynchronously closes all pooled connections and shuts down the transport without
    /// blocking an async executor thread.
    fn close_async(&self) -> BoxFuture<'static, ()> {
        self.close();
        Box::pin(std::future::ready(()))
    }
}

/// Stub transport used on `wasm32` targets when no custom transport is supplied.
#[cfg(target_arch = "wasm32")]
#[derive(Debug, Default)]
pub struct WasmStubTransport;

#[cfg(target_arch = "wasm32")]
impl HttpTransport for WasmStubTransport {
    fn fetch(
        &self,
        url: Url,
        init: FetchInit,
        _proxy_scope: Option<HttpProxyScope>,
    ) -> BoxFuture<'static, Result<HttpResponse, HttpError>> {
        Box::pin(async move { Err(HttpError::network(init.method, url.as_str(), None)) })
    }

    fn websocket(
        &self,
        _url: Url,
        _init: WebSocketInit,
        _proxy_scope: Option<HttpProxyScope>,
    ) -> Result<ClientWebSocket, HttpError> {
        Err(HttpError::config_error(
            "native ntex WebSocket transport is unavailable on wasm32",
        ))
    }
}
