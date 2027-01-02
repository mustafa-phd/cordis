//! `#![no_std]` + `alloc` WebAssembly Component Model guest SDK for Cordis (`cordis:plugin@1.0.0`).
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(all(target_arch = "wasm32", any(feature = "runtime", feature = "wasi-http", feature = "wasi-cloud"))), forbid(unsafe_code))]
#![cfg_attr(all(target_arch = "wasm32", any(feature = "runtime", feature = "wasi-http", feature = "wasi-cloud")), deny(unsafe_code))]
extern crate alloc;
macro_rules! impl_status_predicates {
  ($field:ident) => {
    pub const fn is_success(&self) -> bool {
      self.$field >= 200 && self.$field < 300
    }
    pub const fn is_client_error(&self) -> bool {
      self.$field >= 400 && self.$field < 500
    }
    pub const fn is_server_error(&self) -> bool {
      self.$field >= 500 && self.$field < 600
    }
  };
}
pub mod config;
#[cfg(feature = "runtime")]
mod plugin;
#[cfg(feature = "runtime")]
pub mod rpc;
#[cfg(feature = "runtime")]
pub mod runtime;
pub mod wasi_cloud;
pub mod wasi_http;
#[cfg(feature = "std")]
pub(crate) fn read_chunked_into<E: core::fmt::Display>(buf: &mut [u8], mut next_chunk: impl FnMut(usize) -> Result<Option<Vec<u8>>, E>) -> std::io::Result<usize> {
  if buf.is_empty() {
    return Ok(0);
  }
  loop {
    match next_chunk(buf.len()).map_err(|e| std::io::Error::other(e.to_string()))? {
      Some(chunk) if chunk.is_empty() => continue,
      Some(chunk) => {
        let n = chunk.len().min(buf.len());
        buf[..n].copy_from_slice(&chunk[..n]);
        return Ok(n);
      }
      None => return Ok(0),
    }
  }
}
pub(crate) fn write_chunked_and_flush<W, E>(
  writer: &mut W, mut rem: &[u8], mut write_single: impl FnMut(&mut W, &[u8]) -> Result<usize, E>, flush: impl FnOnce(&mut W) -> Result<(), E>,
) -> Result<(), E> {
  while !rem.is_empty() {
    let n = write_single(writer, rem)?;
    rem = &rem[n..];
  }
  flush(writer)
}
#[inline]
pub(crate) fn with_fmt_str<R>(args: core::fmt::Arguments<'_>, f: impl FnOnce(&str) -> R) -> R {
  match args.as_str() {
    Some(msg) => f(msg),
    None => f(&alloc::fmt::format(args)),
  }
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http", feature = "wasi-cloud")))]
pub(crate) fn take_memory_chunk(data: &mut Vec<u8>, offset: &mut usize, max_bytes: usize) -> Option<Vec<u8>> {
  if *offset >= data.len() {
    return None;
  }
  let n = (data.len() - *offset).min(max_bytes.max(1));
  if *offset == 0 && n == data.len() {
    return Some(core::mem::take(data));
  }
  let end = *offset + n;
  let chunk = data[*offset..end].to_vec();
  *offset = end;
  Some(chunk)
}
#[cfg(all(feature = "runtime", target_arch = "wasm32"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  wit_bindgen::generate!({ path: "../cordis-package-wasm/wit/plugin.wit", world: "plugin", pub_export_macro: true, export_macro_name: "export_wit_plugin" });
}
pub use alloc::{collections::BTreeMap, format, string::String, string::ToString, vec, vec::Vec};
pub use codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, decode, decode_bounded, decode_bounded_with_depth, encode, encode_bounded};
pub use config::{ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WireConfigValue};
pub use cordis_package_wasm::wire::{codec, fs, services};
#[cfg(feature = "runtime")]
pub use plugin::{__apply_trait_plugin, ConfigEncoding, CordisPlugin};
#[cfg(feature = "runtime")]
pub use rpc::{http::HttpRequestStream, http::HttpResponseStream, kv::KvStore, logger::Logger};
#[cfg(feature = "runtime")]
pub use runtime::{
  ServiceRouter, call, call_raw, debug, emit, emit_raw, error, info, log, log_fmt, on, on_dispose, on_raw, provide, register_callback, register_callback_raw, trace, unregister_callback, warn,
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
  pub use crate::wasi_cloud::messaging::MessagingHandler;
  #[cfg(feature = "json")]
  pub use crate::wasi_http::Json;
  pub use crate::wasi_http::{
    Body, Event, Extension, Extensions, ExtractError, FromRef, FromRequest, Handler, Headers, HttpError, HttpHandler, HttpHeaders, IntoErrorResponse, IntoResponse, Method, Next, Params, Path,
    Postcard, Query, Request, Response, Router, Scheme, Sse, SseWriter, State, StreamingHttpHandler, StreamingRequest, StreamingResponse,
  };
  pub use crate::{
    ConfigEncoding, ConfigFieldSchema, ConfigFieldType, ConfigSchema, CordisPlugin, DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, Deserialize, GuestError, HostLogLevel, HttpRequestEnvelope,
    HttpRequestStream, HttpResponseEnvelope, HttpResponseStream, HttpStreamingRequestEnvelope, KvStore, Logger, MAX_CONFIG_DECODE_DEPTH, SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV,
    SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, Serialize, ServiceRouter, String, ToString, Vec, WireConfigValue, call, call_raw, debug, decode, decode_bounded,
    decode_bounded_with_depth, emit, emit_raw, encode, encode_bounded, env, error, export_http_handler, export_messaging_handler, export_plugin, export_streaming_http_handler, format, fs, http,
    http_handler, info, kv, log, log_fmt, logger, messaging_handler, on, on_dispose, on_raw, plugin, provide, register_callback, register_callback_raw, rpc, rpc_log, server, streaming_http_handler,
    timer, trace, unregister_callback, variables, vec, warn, wasi_cloud, wasi_http, wasi_log,
  };
}
