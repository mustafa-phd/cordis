//! Built-in host service `postcard` RPC adapters for WASM plugins (`cordis:plugin@1.0.0`).
macro_rules! rpc_dispatch {
  (@arm $payload:expr, $max_bytes:expr, ($req:ident : $req_ty:ty) -> $body:expr) => {{
    let $req: $req_ty = $crate::bridges::decode_rpc_bounded(&$payload, $max_bytes)?;
    let __res = $body?;
    $crate::bridges::encode_rpc_bounded(&__res, $max_bytes)
  }};
  (@arm $payload:expr, $max_bytes:expr, ($req:ident : $req_ty:ty) => $body:expr) => {{
    let $req: $req_ty = $crate::bridges::decode_rpc_bounded(&$payload, $max_bytes)?;
    $body
  }};
  (@arm $payload:expr, $max_bytes:expr, () -> $body:expr) => {{
    let (): () = $crate::bridges::decode_rpc_bounded(&$payload, $max_bytes)?;
    let __res = $body?;
    $crate::bridges::encode_rpc_bounded(&__res, $max_bytes)
  }};
  (@arm $payload:expr, $max_bytes:expr, () => $body:expr) => {{
    let (): () = $crate::bridges::decode_rpc_bounded(&$payload, $max_bytes)?;
    $body
  }};
  ($svc:literal, $method:expr, $payload:expr, $max_bytes:expr; $( $($pat:literal)|+ ($($spec:tt)*) $arrow:tt $body:expr ),+ $(,)?) => {
    match $method {
      $( $($pat)|+ => rpc_dispatch!(@arm $payload, $max_bytes, ($($spec)*) $arrow $body), )+
      other => Err(format!("unknown {} method \"{other}\"", $svc)),
    }
  };
}
mod core_services;
pub mod fs;
pub mod kv;
#[cfg(any(feature = "bridge-server", feature = "bridge-http"))]
mod net;
#[cfg(feature = "bridge-ssr")]
pub mod ssr;
mod table;
#[cfg(feature = "bridge-timer")]
pub mod timer;
pub use core_services::{VariablesStore, env_rpc_service_with_keys, logger_rpc_service_with_sink, variables_rpc_service};
#[cfg(feature = "bridge-http")]
pub use net::http::{
  DEFAULT_MAX_DOWNLOAD_BYTES, DEFAULT_MAX_UPLOAD_BYTES, WasmHttpPolicy, http_client_rpc_service_with_limits, http_client_rpc_service_with_policy, http_client_rpc_service_with_upload_limit,
};
#[cfg(all(feature = "bridge-server", feature = "wasi-http"))]
pub use net::server::handle_wasi_http_server_request;
#[cfg(feature = "bridge-server")]
pub use net::server::{DEFAULT_MAX_INBOUND_STREAM_BYTES, ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
#[cfg(not(feature = "bridge-server"))]
#[derive(Clone, Default)]
pub struct ServerRouteRegistry;
#[cfg(not(feature = "bridge-server"))]
impl ServerRouteRegistry {
  pub fn new() -> Self {
    Self
  }
}
pub use fs::{WasmFsScope, fs_rpc_service, fs_rpc_service_with_max_dir_entries};
pub use kv::{KvStore, kv_rpc_service};
#[cfg(feature = "bridge-ssr")]
pub use ssr::{SsrBridge, ssr_rpc_service};
#[cfg(feature = "bridge-timer")]
use table::MAX_DURATION_MS;
#[cfg(any(feature = "bridge-server", feature = "bridge-ssr", feature = "bridge-timer"))]
use table::OwnedBridgeEntry;
use table::{
  BridgeCleanupTarget, BridgeQuotaReservation, OwnedBridgeTable, StreamWriteOutcome, TaskAbortGuard, postcard_varint_len, register_bridge_cleanup, remove_owned_entry, send_bounded_stream_chunk,
};
#[cfg(feature = "bridge-timer")]
pub use timer::timer_rpc_service;
#[inline]
pub fn encode_rpc_bounded<T: serde::Serialize + ?Sized>(val: &T, max_bytes: usize) -> Result<Vec<u8>, String> {
  crate::wire::codec::encode_bounded(val, max_bytes).map_err(|e| e.to_string())
}
#[inline]
pub fn decode_rpc_bounded<T: serde::de::DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T, String> {
  crate::wire::codec::decode_bounded(bytes, max_bytes).map_err(|e| e.to_string())
}
#[inline]
fn decode_rpc_borrowed<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8], max_bytes: usize) -> Result<T, String> {
  crate::wire::codec::decode_bounded_borrowed(bytes, max_bytes).map_err(|e| e.to_string())
}
#[inline]
pub(super) fn decode_postcard_str(bytes: &[u8]) -> Result<(&str, &[u8]), crate::wire::codec::GuestError> {
  use crate::wire::codec::GuestError;
  use cordis_integrity::codec::{VarintError, WireCursor, WireCursorError};
  let mut cur = WireCursor::new(bytes);
  let s = cur.read_str().map_err(|e| match e {
    WireCursorError::UnexpectedEnd | WireCursorError::BadVarint(VarintError::Eof) => GuestError::Postcard(postcard::Error::DeserializeUnexpectedEnd),
    WireCursorError::BadVarint(_) => GuestError::Postcard(postcard::Error::DeserializeBadVarint),
    WireCursorError::BadUtf8 => GuestError::Postcard(postcard::Error::DeserializeBadUtf8),
    WireCursorError::LimitExceeded { actual, max } => GuestError::PayloadTooLarge { size: actual, limit: max },
  })?;
  Ok((s, cur.remaining()))
}
#[inline]
pub(super) fn decode_postcard_single_str_bounded(payload: &[u8], max_bytes: usize) -> Result<&str, String> {
  if payload.len() > max_bytes {
    return Err(crate::wire::codec::GuestError::PayloadTooLarge { size: payload.len(), limit: max_bytes }.to_string());
  }
  let (s, tail) = decode_postcard_str(payload).map_err(|e| e.to_string())?;
  if !tail.is_empty() {
    return Err(crate::wire::codec::GuestError::TrailingBytes { remaining: tail.len() }.to_string());
  }
  Ok(s)
}
#[inline]
pub(super) fn decode_postcard_str_pair_bounded(payload: &[u8], max_bytes: usize) -> Result<(&str, &str), String> {
  if payload.len() > max_bytes {
    return Err(crate::wire::codec::GuestError::PayloadTooLarge { size: payload.len(), limit: max_bytes }.to_string());
  }
  let (first, rest) = decode_postcard_str(payload).map_err(|e| e.to_string())?;
  let (second, tail) = decode_postcard_str(rest).map_err(|e| e.to_string())?;
  if !tail.is_empty() {
    return Err(crate::wire::codec::GuestError::TrailingBytes { remaining: tail.len() }.to_string());
  }
  Ok((first, second))
}
#[inline]
pub(super) fn encode_rpc_opt_bytes_bounded(val: Option<&[u8]>, max_bytes: usize) -> Result<Vec<u8>, String> {
  match val {
    None => {
      if max_bytes < 1 {
        encode_rpc_bounded(&Option::<&[u8]>::None, max_bytes)
      } else {
        Ok(vec![0u8])
      }
    }
    Some(bytes) => {
      let total = 1usize.saturating_add(postcard_varint_len(bytes.len())).saturating_add(bytes.len());
      if total > max_bytes {
        return encode_rpc_bounded(&(Some(bytes),), max_bytes);
      }
      let mut out = Vec::with_capacity(total);
      out.push(1u8);
      cordis_integrity::codec::write_len_prefixed_bytes(&mut out, bytes);
      Ok(out)
    }
  }
}
