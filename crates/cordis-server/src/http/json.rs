use crate::{Res, ServerError};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::Write;

#[inline]
pub(crate) fn to_vec<T: Serialize + ?Sized>(value: &T) -> Res<Vec<u8>> {
  serde_json::to_vec(value).map_err(|e| ServerError::internal(e.to_string()))
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn to_writer<W: Write, T: Serialize + ?Sized>(writer: W, value: &T) -> Res<()> {
  serde_json::to_writer(writer, value).map_err(|e| ServerError::internal(e.to_string()))
}

#[inline]
pub(super) fn to_writer_sse<W: Write, T: Serialize + ?Sized>(writer: W, value: &T) -> Res<()> {
  serde_json::to_writer(writer, value).map_err(|e| ServerError::internal(format!("SSE JSON error: {e}")))
}

#[inline]
pub(crate) fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
  serde_json::from_slice(bytes).map_err(|e| e.to_string())
}
