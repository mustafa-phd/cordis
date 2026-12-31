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
pub use ssr::{HeadHookError, SlotRenderError, SsrBridge, ssr_rpc_service};
#[cfg(feature = "bridge-timer")]
use table::MAX_DURATION_MS;
#[cfg(any(feature = "bridge-server", feature = "bridge-ssr", feature = "bridge-timer"))]
use table::OwnedBridgeTable;
use table::{BridgeCleanupTarget, BridgeQuotaReservation, DeadlineBridgeTable, OwnedBridgeEntry, TaskAbortGuard, register_bridge_cleanup, remove_owned_entry};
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
pub(super) fn decode_rpc_borrowed<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8], max_bytes: usize) -> Result<T, String> {
  crate::wire::codec::decode_bounded_borrowed(bytes, max_bytes).map_err(|e| e.to_string())
}
#[inline]
pub(super) fn check_canonical_str_frame(raw_len: usize, parts: &[&str]) -> Result<(), String> {
  let canonical: usize = parts.iter().map(|s| cordis_integrity::postcard_varint_len(s.len()) + s.len()).sum();
  if raw_len != canonical {
    return Err("postcard codec error: non-canonical overlong varint".to_owned());
  }
  Ok(())
}
