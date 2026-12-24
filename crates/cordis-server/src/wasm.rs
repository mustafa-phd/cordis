use crate::{HttpRequestEnvelope, HttpResponseEnvelope, ServerError};
use futures_util::future::BoxFuture;
use std::sync::Arc;
pub type WasmPluginHandler = Arc<dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, ServerError>> + Send + Sync + 'static>;
pub type WasmHttpHandler = Arc<dyn Fn(HttpRequestEnvelope) -> BoxFuture<'static, Result<HttpResponseEnvelope, ServerError>> + Send + Sync + 'static>;
