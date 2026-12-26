//! `#![no_std]` + `alloc` WebAssembly Component Model guest SDK for Cordis (`cordis:plugin@1.0.0`).
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(all(target_arch = "wasm32", any(feature = "runtime", feature = "wasi-http", feature = "wasi-cloud"))), forbid(unsafe_code))]
#![cfg_attr(all(target_arch = "wasm32", any(feature = "runtime", feature = "wasi-http", feature = "wasi-cloud")), deny(unsafe_code))]

extern crate alloc;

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
macro_rules! methods {
  ($($(#[$m:meta])* $vis:vis fn $name:ident ($($args:tt)*) $(-> $ret:ty)? => $body:expr;)*) => {
    $($(#[$m])* $vis fn $name($($args)*) $(-> $ret)? { $body })*
  };
  ($($item:item)*) => { $($item)* };
}
#[allow(unused_macros)]
macro_rules! const_methods {
  ($($(#[$m:meta])* $vis:vis fn $name:ident ($($args:tt)*) -> $ret:ty => $body:expr;)*) => {
    $($(#[$m])* $vis const fn $name($($args)*) -> $ret { $body })*
  };
  ($($(#[$m:meta])* $vis:vis fn $name:ident ($($args:tt)*) -> $ret:ty $body:block)*) => {
    $($(#[$m])* $vis const fn $name($($args)*) -> $ret $body)*
  };
}

pub mod config;
#[cfg(feature = "runtime")]
mod host;
#[cfg(feature = "runtime")]
mod plugin;
#[cfg(feature = "runtime")]
pub mod rpc;
#[cfg(feature = "runtime")]
pub mod runtime;
pub mod wasi_cloud;
pub mod wasi_http;
mod wasi_router;

#[cfg(all(feature = "runtime", target_arch = "wasm32"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  wit_bindgen::generate!({ path: "../cordis-package-wasm/wit/plugin.wit", world: "plugin", pub_export_macro: true, export_macro_name: "export_wit_plugin" });
}

#[cfg(feature = "runtime")]
#[inline]
pub(crate) fn decode_str<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
  runtime::decode_fast(bytes).map_err(|e| e.to_string())
}
#[cfg(feature = "runtime")]
#[inline]
pub(crate) fn encode_str<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, String> {
  runtime::encode_to_vec(value).map_err(|e| e.to_string())
}

pub use alloc::{
  collections::BTreeMap,
  format,
  string::{String, ToString},
  vec,
  vec::Vec,
};
pub use codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, decode, decode_bounded, decode_bounded_with_depth, encode, encode_bounded};
pub use config::{ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WireConfigValue};
pub use cordis_package_wasm::wire::{codec, fs, services};
#[cfg(feature = "runtime")]
pub use plugin::{__apply_trait_plugin, CordisPlugin};
#[cfg(feature = "runtime")]
pub use rpc::{
  http::{HttpRequestStream, HttpResponseStream},
  kv::KvStore,
  logger::Logger,
};
#[cfg(feature = "runtime")]
pub use runtime::{
  ServiceRouter, call, call_raw, debug, emit, emit_raw, error, info, log, on, on_dispose, on_raw, provide, register_callback, register_callback_raw, trace, unregister_callback, warn,
};
pub use serde::{Deserialize, Serialize};
pub use services::logger::HostLogLevel;
pub use services::server::{
  HttpRequestBodyCloseRequest, HttpRequestBodyCloseResponse, HttpRequestBodyReadRequest, HttpRequestBodyReadResponse, HttpRequestEnvelope, HttpResponseEnvelope, HttpStreamingRequestEnvelope,
  POSTCARD_CONTENT_TYPE,
};
#[cfg(feature = "ssr")]
pub use services::ssr;
pub use services::{SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, env, http, kv, logger, server, timer, variables};

#[cfg(feature = "runtime")]
pub mod prelude {
  #[cfg(feature = "ssr")]
  pub use crate::ssr;
  pub use crate::{
    ConfigFieldSchema, ConfigFieldType, ConfigSchema, CordisPlugin, DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, Deserialize, GuestError, HostLogLevel, HttpRequestEnvelope,
    HttpRequestStream, HttpResponseEnvelope, HttpResponseStream, HttpStreamingRequestEnvelope, KvStore, Logger, MAX_CONFIG_DECODE_DEPTH, SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV,
    SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, Serialize, ServiceRouter, String, ToString, Vec, WireConfigValue, call, call_raw, debug, decode, decode_bounded,
    decode_bounded_with_depth, emit, emit_raw, encode, encode_bounded, env, error, export_http_handler, export_plugin, export_streaming_http_handler, format, fs, http, http_handler, info, kv, log,
    logger, on, on_dispose, on_raw, plugin, provide, register_callback, register_callback_raw, rpc, server, streaming_http_handler, timer, trace, unregister_callback, variables, vec, warn,
    wasi_cloud, wasi_http,
  };
}
