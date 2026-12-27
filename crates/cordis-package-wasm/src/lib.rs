//! Minimal Wasmtime Component Model byte-bus host runtime for Cordis (`cordis:plugin@1.0.0`).
#![forbid(unsafe_code)]
#![recursion_limit = "256"]
#![cfg_attr(not(any(feature = "std", feature = "host", all(feature = "safe-open", not(target_arch = "wasm32")))), no_std)]
extern crate alloc;
#[cfg(feature = "host")]
macro_rules! opt_builders {
  ($($(#[$m:meta])* $fn:ident($arg:ident: $ty:ty) => $f:ident = $v:expr;)*) => {
    $($(#[$m])* pub fn $fn(mut self, $arg: $ty) -> Self { self.$f = $v; self })*
  };
}
#[allow(unused_macros)]
macro_rules! bail_if {
  ($cond:expr) => {
    if $cond {
      return;
    }
  };
  ($cond:expr, $ret:expr) => {
    if $cond {
      return $ret;
    }
  };
}
#[allow(unused_macros)]
macro_rules! when {
  ($cond:expr => $body:expr) => {
    if $cond {
      $body;
    }
  };
  (let $pat:pat = $expr:expr => $body:expr) => {
    if let $pat = $expr {
      $body;
    }
  };
}
#[allow(unused_macros)]
macro_rules! let_or {
  ($pat:pat = $expr:expr => $else:expr) => {
    let $pat = $expr else {
      $else;
    };
  };
}
#[allow(unused_macros)]
macro_rules! methods {
  () => {};
  ($(#[$m:meta])* $vis:vis fn $fn:ident(&$self:ident $(, $arg:ident: $aty:ty)*) $(-> $ret:ty)? => $body:expr; $($rest:tt)*) => {
    $(#[$m])* $vis fn $fn(&$self $(, $arg: $aty)*) $(-> $ret)? { $body }
    methods!($($rest)*);
  };
  ($(#[$m:meta])* $vis:vis const fn $fn:ident(&$self:ident $(, $arg:ident: $aty:ty)*) $(-> $ret:ty)? => $body:expr; $($rest:tt)*) => {
    $(#[$m])* $vis const fn $fn(&$self $(, $arg: $aty)*) $(-> $ret)? { $body }
    methods!($($rest)*);
  };
  ($(#[$m:meta])* $vis:vis const fn $fn:ident($self:ident $(, $arg:ident: $aty:ty)*) $(-> $ret:ty)? => $body:expr; $($rest:tt)*) => {
    $(#[$m])* $vis const fn $fn($self $(, $arg: $aty)*) $(-> $ret)? { $body }
    methods!($($rest)*);
  };
  ($(#[$m:meta])* $vis:vis const fn $fn:ident(mut $self:ident $(, $arg:ident: $aty:ty)*) $(-> $ret:ty)? => $body:expr; $($rest:tt)*) => {
    $(#[$m])* $vis const fn $fn(mut $self $(, $arg: $aty)*) $(-> $ret)? { $body }
    methods!($($rest)*);
  };
  ($(#[$m:meta])* $vis:vis fn $fn:ident(&mut $self:ident $(, $arg:ident: $aty:ty)*) $(-> $ret:ty)? => $body:expr; $($rest:tt)*) => {
    $(#[$m])* $vis fn $fn(&mut $self $(, $arg: $aty)*) $(-> $ret)? { $body }
    methods!($($rest)*);
  };
  ($(#[$m:meta])* $vis:vis fn $fn:ident($self:ident $(, $arg:ident: $aty:ty)*) $(-> $ret:ty)? => $body:expr; $($rest:tt)*) => {
    $(#[$m])* $vis fn $fn($self $(, $arg: $aty)*) $(-> $ret)? { $body }
    methods!($($rest)*);
  };
  ($(#[$m:meta])* $vis:vis fn $fn:ident(mut $self:ident $(, $arg:ident: $aty:ty)*) $(-> $ret:ty)? => $body:expr; $($rest:tt)*) => {
    $(#[$m])* $vis fn $fn(mut $self $(, $arg: $aty)*) $(-> $ret)? { $body }
    methods!($($rest)*);
  };
  ($(#[$m:meta])* $vis:vis fn $fn:ident($($arg:ident: $aty:ty),* $(,)?) $(-> $ret:ty)? => $body:expr; $($rest:tt)*) => {
    $(#[$m])* $vis fn $fn($($arg: $aty),*) $(-> $ret)? { $body }
    methods!($($rest)*);
  };
  ($(#[$m:meta])* $vis:vis const fn $fn:ident($($arg:ident: $aty:ty),* $(,)?) $(-> $ret:ty)? => $body:expr; $($rest:tt)*) => {
    $(#[$m])* $vis const fn $fn($($arg: $aty),*) $(-> $ret)? { $body }
    methods!($($rest)*);
  };
}
#[allow(unused_macros)]
macro_rules! def_enum {
  () => {};
  ($(#[$m:meta])* $vis:vis enum $name:ident { $($body:tt)* } $($rest:tt)*) => {
    $(#[$m])* $vis enum $name { $($body)* }
    def_enum!($($rest)*);
  };
  ($(#[$m:meta])* $vis:vis enum $name:ident <$lt:lifetime> { $($body:tt)* } $($rest:tt)*) => {
    $(#[$m])* $vis enum $name <$lt> { $($body)* }
    def_enum!($($rest)*);
  };
}
#[allow(unused_macros)]
macro_rules! consts {
  ($($(#[$m:meta])* $vis:vis const $name:ident : $ty:ty = $val:expr;)*) => {
    $($(#[$m])* $vis const $name: $ty = $val;)*
  };
}
#[allow(unused_macros)]
macro_rules! impl_default {
  ($ty:ty => $body:expr $(;)?) => {
    impl Default for $ty {
      fn default() -> Self {
        $body
      }
    }
  };
}
#[allow(unused_macros)]
macro_rules! def_struct {
  () => {};
  ($(#[$m:meta])* $vis:vis struct $name:ident { $($(#[$fm:meta])* $fvis:vis $f:ident : $ty:ty),* $(,)? } $($rest:tt)*) => {
    $(#[$m])* $vis struct $name { $($(#[$fm])* $fvis $f : $ty,)* }
    def_struct!($($rest)*);
  };
  ($(#[$m:meta])* $vis:vis struct $name:ident <$lt:lifetime> { $($(#[$fm:meta])* $fvis:vis $f:ident : $ty:ty),* $(,)? } $($rest:tt)*) => {
    $(#[$m])* $vis struct $name <$lt> { $($(#[$fm])* $fvis $f : $ty,)* }
    def_struct!($($rest)*);
  };
  ($(#[$m:meta])* $vis:vis struct $name:ident <$t:ident> { $($(#[$fm:meta])* $fvis:vis $f:ident : $ty:ty),* $(,)? } $($rest:tt)*) => {
    $(#[$m])* $vis struct $name <$t> { $($(#[$fm])* $fvis $f : $ty,)* }
    def_struct!($($rest)*);
  };
}
#[cfg(feature = "host")]
pub mod abi;
#[cfg(all(feature = "bridges", not(target_arch = "wasm32")))]
pub mod bridges;
#[cfg(feature = "host")]
pub mod error;
#[cfg(feature = "host")]
pub mod limits;
#[cfg(feature = "host")]
pub mod manifest;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
mod runtime;
#[cfg(all(any(feature = "bridges", feature = "wasi-cloud"), not(target_arch = "wasm32")))]
mod stores;
#[cfg(feature = "host")]
pub mod wasm_policy;
pub mod wire;
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub use cordis_fs::safe_open;
#[cfg(not(feature = "host"))]
pub use wire::HostLogLevel;
pub use wire::config::WireConfigValue;
pub use wire::services::server::{HttpRequestBodyCloseRequest, HttpRequestBodyCloseResponse, HttpRequestBodyReadRequest, HttpRequestBodyReadResponse, HttpStreamingRequestEnvelope};
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub(crate) fn normalize_confined_rel(raw_rel: &std::path::Path, path: &std::path::Path, root: &std::path::Path, kind: &str, root_label: &str) -> Result<std::path::PathBuf, WasmHostError> {
  let rel = cordis_fs::normalize_confined_rel_path(raw_rel).ok_or_else(|| WasmHostError::CapabilityDenied(format!("wasm {kind} path {} escapes {root_label} {}", path.display(), root.display())))?;
  if rel.as_os_str().is_empty() {
    return Err(WasmHostError::CapabilityDenied(format!("wasm {kind} path {} resolves to {root_label} {}", path.display(), root.display())));
  }
  Ok(rel)
}
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub mod host {
  pub use crate::runtime::{
    CapabilitySource, OutboundHostMatcher, WasmCapabilityCeilingPolicy, WasmCapabilitySet, WasmEvent, WasmRpcCallerContext, WasmRpcService, WasmStoreState, Wire, format_capability_denial,
    format_capability_denial_with_source,
  };
}
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub mod loader {
  pub use crate::runtime::{
    CompileOptions, CompiledWasmPlugin, ComponentOptions, WasmComponentWorld, WasmPluginHandle, WasmPluginHandleSlot, WasmPluginHealth, WasmPluginLoader, WasmPluginMetricsSnapshot,
    WasmPluginObserver, WasmSource, validate_fs_root, validate_wasm_component_header,
  };
  #[cfg(feature = "wasi-http")]
  pub use crate::runtime::{
    DEFAULT_MAX_HTTP_CHAIN_DEPTH, LOCAL_HTTP_SERVICE_DOMAIN, WasiHttpErrorCode, WasiHttpIncomingRequestData, WasiHttpOutboundHook, WasiHttpOutboundHookOutcome, WasiHttpOutboundHookRequest,
    WasiHttpOutboundHookResponse, WasiHttpOutgoingResponseData, WasiHttpStreamingIncomingRequest, WasiHttpStreamingOutgoingResponse, WasiHttpTrailersReceiver, ready_wasi_http_trailers_receiver,
  };
  #[cfg(any(feature = "bridges", feature = "wasi-cloud"))]
  pub use crate::stores::{KvStore, VariablesStore};
}
#[cfg(feature = "host")]
pub use abi::*;
#[cfg(feature = "host")]
pub use error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use host::*;
#[cfg(feature = "host")]
pub use limits::WasmResourceProfile;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use limits::*;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use loader::*;
#[cfg(feature = "host")]
pub use manifest::signature;
#[cfg(feature = "host")]
pub use manifest::*;
#[cfg(feature = "host")]
pub use signature::*;
#[cfg(feature = "host")]
pub use wasm_policy::{FORBIDDEN_NATIVE_EXTENSIONS, find_forbidden_native_extension, is_forbidden_native_extension, is_wasm_path, strip_query_and_fragment};
