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
pub use timer::timer_rpc_service;

#[cfg(feature = "bridge-timer")]
use table::MAX_DURATION_MS;
#[cfg(any(feature = "bridge-server", feature = "bridge-ssr", feature = "bridge-timer"))]
use table::OwnedBridgeEntry;
use table::{
  BridgeCleanupTarget, BridgeQuotaReservation, OwnedBridgeTable, StreamWriteOutcome, TaskAbortGuard, postcard_varint_len, register_bridge_cleanup, remove_owned_entry, send_bounded_stream_chunk,
};

#[inline]
pub fn encode_rpc_bounded<T: serde::Serialize + ?Sized>(val: &T, max_bytes: usize) -> Result<Vec<u8>, String> {
  crate::wire::codec::encode_bounded(val, max_bytes).map_err(|e| e.to_string())
}

#[inline]
pub fn decode_rpc_bounded<T: serde::de::DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T, String> {
  crate::wire::codec::decode_bounded(bytes, max_bytes).map_err(|e| e.to_string())
}

#[inline]
pub(crate) fn decode_rpc_borrowed<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8], max_bytes: usize) -> Result<T, String> {
  crate::wire::codec::decode_bounded_borrowed(bytes, max_bytes).map_err(|e| e.to_string())
}

#[inline]
pub(super) fn decode_postcard_str(bytes: &[u8]) -> Option<(&str, &[u8])> {
  let first = *bytes.first()?;
  let (len, rest) = if first < 0x80 {
    (first as usize, &bytes[1..])
  } else {
    let mut val = 0usize;
    let mut shift = 0u32;
    let mut idx = 0usize;
    loop {
      let b = *bytes.get(idx)?;
      idx += 1;
      val |= ((b & 0x7f) as usize).checked_shl(shift)?;
      if b < 0x80 {
        break (val, &bytes[idx..]);
      }
      shift += 7;
      if shift >= usize::BITS {
        return None;
      }
    }
  };
  let (s_bytes, tail) = rest.split_at_checked(len)?;
  let s = std::str::from_utf8(s_bytes).ok()?;
  Some((s, tail))
}

#[inline]
pub(super) fn encode_rpc_opt_bytes_bounded(val: Option<&[u8]>, max_bytes: usize) -> Result<Vec<u8>, String> {
  match val {
    None => {
      if max_bytes < 1 {
        return encode_rpc_bounded(&Option::<&[u8]>::None, max_bytes);
      }
      Ok(vec![0u8])
    }
    Some(bytes) => {
      let mut len = bytes.len();
      let total = 1usize.saturating_add(postcard_varint_len(len)).saturating_add(len);
      if total > max_bytes {
        return encode_rpc_bounded(&(Some(bytes),), max_bytes);
      }
      let mut out = Vec::with_capacity(total);
      out.push(1u8);
      while len >= 0x80 {
        out.push((len as u8 & 0x7f) | 0x80);
        len >>= 7;
      }
      out.push(len as u8);
      out.extend_from_slice(bytes);
      Ok(out)
    }
  }
}
