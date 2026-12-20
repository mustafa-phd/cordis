//! WASM-only plugin route adapter operating strictly over `postcard`-encoded
//! [`WasmRequestEnvelope`] and [`WasmResponseEnvelope`] byte buffers.
//!
//! Native dynamic-library (`dylib`/`cdylib` host loading) plugins are intentionally
//! not supported; plugins communicate exclusively through binary `postcard` envelopes
//! that compile cleanly for `wasm32-unknown-unknown`.

use std::sync::Arc;

use crate::body::{HttpResponseData, Request};
use crate::error::ServerError;
use crate::protocol::{WasmRequestEnvelope, WasmResponseEnvelope};

/// WASM plugin handler receiving a `postcard`-encoded [`WasmRequestEnvelope`]
/// and returning a `postcard`-encoded [`WasmResponseEnvelope`].
pub type WasmPluginHandler =
    Arc<dyn Fn(Vec<u8>) -> Result<Vec<u8>, ServerError> + Send + Sync + 'static>;

/// Converts an incoming [`Request`] (including its body bytes and matched route params)
/// into a `postcard`-encoded [`WasmRequestEnvelope`].
pub async fn encode_request_envelope(req: &Request) -> Result<Vec<u8>, ServerError> {
    let body = req.bytes().await?;
    let envelope = WasmRequestEnvelope {
        method: req.method().to_owned(),
        url: req.url().to_owned(),
        path: req.path().to_owned(),
        query: req.query().to_vec(),
        headers: req.headers().to_vec(),
        params: req.params().named.clone(),
        body,
    };
    envelope.to_postcard().map_err(ServerError::from)
}

/// Decodes a `postcard`-encoded [`WasmResponseEnvelope`] into an [`HttpResponseData`].
pub fn decode_response_envelope(bytes: &[u8]) -> Result<HttpResponseData, ServerError> {
    let envelope = WasmResponseEnvelope::from_postcard(bytes)?;
    let mut res = HttpResponseData::new(envelope.status, envelope.body)
        .with_status_text(envelope.status_text);
    for (k, v) in envelope.headers {
        res.headers.append(k, v);
    }
    Ok(res)
}

/// Helper for WASM guest crates to wrap a typed Rust handler into a binary `postcard`
/// entrypoint `Fn(Vec<u8>) -> Result<Vec<u8>, ServerError>`.
pub fn wrap_wasm_handler<F>(handler: F) -> WasmPluginHandler
where
    F: Fn(WasmRequestEnvelope) -> Result<WasmResponseEnvelope, ServerError> + Send + Sync + 'static,
{
    Arc::new(move |req_bytes: Vec<u8>| {
        let req = WasmRequestEnvelope::from_postcard(&req_bytes)?;
        let res = handler(req)?;
        res.to_postcard().map_err(ServerError::from)
    })
}
