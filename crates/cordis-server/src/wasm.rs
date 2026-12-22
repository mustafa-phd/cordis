//! WASM-only plugin route adapter operating strictly over `postcard`-encoded
//! [`HttpRequestEnvelope`] and [`HttpResponseEnvelope`] byte buffers.
//!
//! Native dynamic-library (`dylib`/`cdylib` host loading) plugins are intentionally
//! not supported; plugins communicate exclusively through binary `postcard` envelopes
//! that compile cleanly for `wasm32-unknown-unknown`.

use std::future::Future;
use std::sync::Arc;

use futures_util::future::BoxFuture;

use crate::body::{Headers, HttpResponseData, Request};
use crate::error::ServerError;
use crate::protocol::{HttpRequestEnvelope, HttpResponseEnvelope};

/// Async WASM plugin handler receiving a `postcard`-encoded [`HttpRequestEnvelope`]
/// and returning a future resolving to a `postcard`-encoded [`HttpResponseEnvelope`].
pub type WasmPluginHandler = Arc<
    dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, ServerError>> + Send + Sync + 'static,
>;

/// Async WASM plugin handler receiving a typed [`HttpRequestEnvelope`] and returning
/// a future resolving to a typed [`HttpResponseEnvelope`] without `postcard` framing.
pub type WasmHttpHandler = Arc<
    dyn Fn(HttpRequestEnvelope) -> BoxFuture<'static, Result<HttpResponseEnvelope, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Converts an incoming [`Request`] (including its body bytes and matched route params)
/// into a typed [`HttpRequestEnvelope`] without `postcard` serialization.
pub async fn build_request_envelope(req: &Request) -> Result<HttpRequestEnvelope, ServerError> {
    let body = req.bytes().await?;
    Ok(HttpRequestEnvelope {
        method: req.method().to_owned(),
        url: req.url().to_owned(),
        path: req.path().to_owned(),
        query: req.query().to_vec(),
        headers: req.with_headers(Headers::to_vec),
        params: req.params().named.clone(),
        body,
    })
}

/// Converts a typed [`HttpResponseEnvelope`] into an [`HttpResponseData`] without
/// `postcard` deserialization.
pub fn response_from_envelope(envelope: HttpResponseEnvelope) -> HttpResponseData {
    let mut res = HttpResponseData::new(envelope.status, envelope.body)
        .with_status_text(envelope.status_text);
    for (k, v) in envelope.headers {
        res.headers.append(k, v);
    }
    res
}

/// Converts an incoming [`Request`] (including its body bytes and matched route params)
/// into a `postcard`-encoded [`HttpRequestEnvelope`].
pub async fn encode_request_envelope(req: &Request) -> Result<Vec<u8>, ServerError> {
    let envelope = build_request_envelope(req).await?;
    envelope.to_postcard().map_err(ServerError::from)
}

/// Decodes a `postcard`-encoded [`HttpResponseEnvelope`] into an [`HttpResponseData`].
pub fn decode_response_envelope(bytes: &[u8]) -> Result<HttpResponseData, ServerError> {
    let envelope = HttpResponseEnvelope::from_postcard(bytes)?;
    Ok(response_from_envelope(envelope))
}

/// Helper for WASM guest crates and tests to wrap a synchronous typed Rust handler
/// into an async binary `postcard` [`WasmPluginHandler`].
pub fn wrap_wasm_handler<F>(handler: F) -> WasmPluginHandler
where
    F: Fn(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, ServerError> + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    Arc::new(move |req_bytes: Vec<u8>| {
        let handler = Arc::clone(&handler);
        Box::pin(async move {
            let req = HttpRequestEnvelope::from_postcard(&req_bytes)?;
            let res = handler(req)?;
            res.to_postcard().map_err(ServerError::from)
        })
    })
}

/// Helper to wrap an async typed Rust handler into a binary `postcard` [`WasmPluginHandler`].
pub fn wrap_async_wasm_handler<F, Fut>(handler: F) -> WasmPluginHandler
where
    F: Fn(HttpRequestEnvelope) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<HttpResponseEnvelope, ServerError>> + Send + 'static,
{
    let handler = Arc::new(handler);
    Arc::new(move |req_bytes: Vec<u8>| {
        let handler = Arc::clone(&handler);
        Box::pin(async move {
            let req = HttpRequestEnvelope::from_postcard(&req_bytes)?;
            let res = handler(req).await?;
            res.to_postcard().map_err(ServerError::from)
        })
    })
}
