//! `#![no_std]` + `alloc` WebAssembly Component Model guest SDK for Cordis (`cordis:plugin@1.0.0`).

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(all(target_arch = "wasm32", feature = "runtime")), forbid(unsafe_code))]
#![cfg_attr(all(target_arch = "wasm32", feature = "runtime"), deny(unsafe_code))]

extern crate alloc;

pub use cordis_package_wasm::wire::{codec, fs, services};

/// `WasmConfigEntry` deserializer and configuration schema re-exports.
pub mod config {
  pub use cordis_package_wasm::wire::config::{
    ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WasmConfigEntry, WasmConfigField, WasmConfigValue, WireConfigValue, config_entry_str,
  };

  use crate::codec::GuestError;
  use alloc::{format, string::String, vec, vec::Vec};
  use serde::de::{self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};

  fn cfg_err(msg: &str) -> GuestError {
    GuestError::ConfigDecode(String::from(msg))
  }
  fn str_de(s: &str) -> de::value::StrDeserializer<'_, GuestError> {
    de::value::StrDeserializer::new(s)
  }

  struct NodeBitset(Vec<u64>);

  impl NodeBitset {
    fn new(len: usize) -> Self {
      Self(vec![0u64; len.div_ceil(64)])
    }
    fn mark(&mut self, index: usize) -> bool {
      let Some(word) = self.0.get_mut(index >> 6) else {
        return false;
      };
      let mask = 1u64 << (index & 63);
      if (*word & mask) != 0 {
        return false;
      }
      *word |= mask;
      true
    }
  }

  fn visit_node<'a>(nodes: &'a [WasmConfigValue], visited: &mut NodeBitset, idx: u32) -> Result<&'a WasmConfigValue, GuestError> {
    let (index, node) =
      usize::try_from(idx).ok().and_then(|i| nodes.get(i).map(|n| (i, n))).ok_or_else(|| GuestError::ConfigDecode(format!("config node index {idx} out of bounds (len {})", nodes.len())))?;
    if !visited.mark(index) {
      return Err(GuestError::ConfigDecode(format!("config node index {idx} already visited (shared DAG alias or cycle)")));
    }
    Ok(node)
  }

  /// Deserializes a typed plugin configuration `T` from a slice of [`WasmConfigEntry`] items.
  pub fn decode_config_entries<T: DeserializeOwned>(entries: &[WasmConfigEntry]) -> Result<T, GuestError> {
    T::deserialize(ConfigDe::Entries(entries))
  }

  enum ConfigDe<'a, 'v> {
    Entries(&'a [WasmConfigEntry]),
    Value { value: &'a WasmConfigValue, nodes: &'a [WasmConfigValue], visited: &'v mut NodeBitset, depth: usize },
  }

  impl<'a, 'v> ConfigDe<'a, 'v> {
    fn value(value: &'a WasmConfigValue, nodes: &'a [WasmConfigValue], visited: &'v mut NodeBitset, depth: usize) -> Result<Self, GuestError> {
      if depth > MAX_CONFIG_DECODE_DEPTH {
        return Err(GuestError::ConfigDecode(format!("config nesting depth exceeds maximum ({MAX_CONFIG_DECODE_DEPTH})")));
      }
      Ok(Self::Value { value, nodes, visited, depth })
    }
  }

  impl<'de> Deserializer<'de> for ConfigDe<'_, '_> {
    type Error = GuestError;
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self {
        Self::Entries(entries) => visitor.visit_map(EntriesMapAccess { entries, pending: None }),
        Self::Value { value, nodes, visited, depth } => match value {
          WasmConfigValue::Null => visitor.visit_unit(),
          WasmConfigValue::Bool(b) => visitor.visit_bool(*b),
          WasmConfigValue::Int(i) => visitor.visit_i64(*i),
          WasmConfigValue::Float(f) => visitor.visit_f64(*f),
          WasmConfigValue::String(s) => visitor.visit_str(s),
          WasmConfigValue::Array(indices) => visitor.visit_seq(ArraySeqAccess { indices, nodes, visited, depth: depth + 1 }),
          WasmConfigValue::Object(fields) => visitor.visit_map(ObjectMapAccess { fields, nodes, visited, depth: depth + 1, pending: None }),
        },
      }
    }
    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self {
        Self::Entries([]) => visitor.visit_unit(),
        Self::Entries(e) => Err(GuestError::ConfigDecode(format!("expected empty config for unit type, got {} entr{}", e.len(), if e.len() == 1 { "y" } else { "ies" }))),
        Self::Value { .. } => self.deserialize_any(visitor),
      }
    }
    fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_unit(visitor)
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self {
        Self::Entries([]) | Self::Value { value: WasmConfigValue::Null, .. } => visitor.visit_none(),
        _ => visitor.visit_some(self),
      }
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_newtype_struct(self)
    }
    fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
      match self {
        Self::Entries(_) => self.deserialize_any(visitor),
        Self::Value { value: WasmConfigValue::String(s), .. } => visitor.visit_enum(str_de(s)),
        Self::Value { value: WasmConfigValue::Object(fields), nodes, visited, depth } if fields.len() == 1 => {
          let node = visit_node(nodes, visited, fields[0].node)?;
          visitor.visit_enum(SingleFieldEnumAccess(&fields[0].key, ConfigDe::value(node, nodes, visited, depth + 1)?))
        }
        Self::Value { .. } => Err(cfg_err("expected string or single-entry object for enum")),
      }
    }
    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
      bytes byte_buf seq tuple tuple_struct map struct identifier ignored_any
    }
  }

  struct EntriesMapAccess<'a> {
    entries: &'a [WasmConfigEntry],
    pending: Option<&'a WasmConfigEntry>,
  }

  impl<'de> MapAccess<'de> for EntriesMapAccess<'_> {
    type Error = GuestError;
    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
      let Some((entry, rest)) = self.entries.split_first() else { return Ok(None) };
      self.entries = rest;
      self.pending = Some(entry);
      seed.deserialize(str_de(&entry.key)).map(Some)
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
      let entry = self.pending.take().ok_or_else(|| cfg_err("config value requested without key"))?;
      let mut visited = NodeBitset::new(entry.nodes.len());
      seed.deserialize(ConfigDe::value(&entry.value, &entry.nodes, &mut visited, 0)?)
    }
    fn size_hint(&self) -> Option<usize> {
      Some(self.entries.len())
    }
  }

  struct ObjectMapAccess<'a, 'v> {
    fields: &'a [WasmConfigField],
    nodes: &'a [WasmConfigValue],
    visited: &'v mut NodeBitset,
    depth: usize,
    pending: Option<u32>,
  }

  impl<'de> MapAccess<'de> for ObjectMapAccess<'_, '_> {
    type Error = GuestError;
    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
      let Some((field, rest)) = self.fields.split_first() else { return Ok(None) };
      self.fields = rest;
      self.pending = Some(field.node);
      seed.deserialize(str_de(&field.key)).map(Some)
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
      let node_idx = self.pending.take().ok_or_else(|| cfg_err("config value requested without key"))?;
      let node = visit_node(self.nodes, self.visited, node_idx)?;
      seed.deserialize(ConfigDe::value(node, self.nodes, self.visited, self.depth)?)
    }
    fn size_hint(&self) -> Option<usize> {
      Some(self.fields.len())
    }
  }

  struct ArraySeqAccess<'a, 'v> {
    indices: &'a [u32],
    nodes: &'a [WasmConfigValue],
    visited: &'v mut NodeBitset,
    depth: usize,
  }

  impl<'de> SeqAccess<'de> for ArraySeqAccess<'_, '_> {
    type Error = GuestError;
    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
      let Some((&idx, rest)) = self.indices.split_first() else { return Ok(None) };
      self.indices = rest;
      let node = visit_node(self.nodes, self.visited, idx)?;
      seed.deserialize(ConfigDe::value(node, self.nodes, self.visited, self.depth)?).map(Some)
    }
    fn size_hint(&self) -> Option<usize> {
      Some(self.indices.len())
    }
  }

  struct SingleFieldEnumAccess<'a, 'v>(&'a str, ConfigDe<'a, 'v>);
  impl<'a, 'v, 'de> EnumAccess<'de> for SingleFieldEnumAccess<'a, 'v> {
    type Error = GuestError;
    type Variant = ConfigDe<'a, 'v>;
    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error> {
      Ok((seed.deserialize(str_de(self.0))?, self.1))
    }
  }

  impl<'de> VariantAccess<'de> for ConfigDe<'_, '_> {
    type Error = GuestError;
    fn unit_variant(self) -> Result<(), Self::Error> {
      if matches!(self, Self::Value { value: WasmConfigValue::Null, .. }) { Ok(()) } else { Err(cfg_err("expected null for unit enum variant")) }
    }
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Self::Error> {
      seed.deserialize(self)
    }
    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_seq(visitor)
    }
    fn struct_variant<V: Visitor<'de>>(self, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_map(visitor)
    }
  }
}

#[cfg(feature = "runtime")]
fn decode_str<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
  decode(bytes).map_err(|e| e.to_string())
}

#[cfg(feature = "runtime")]
fn encode_str<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, String> {
  encode(value).map_err(|e| e.to_string())
}

#[cfg(all(feature = "runtime", target_arch = "wasm32"))]
mod host {
  use crate::HostLogLevel;
  pub(super) use crate::wit::cordis::plugin::host::{self as wit_host, call, emit, provide, subscribe};
  pub(super) fn log(level: HostLogLevel, message: &str) {
    wit_host::log(
      match level {
        HostLogLevel::Trace => wit_host::Level::Trace,
        HostLogLevel::Debug => wit_host::Level::Debug,
        HostLogLevel::Info => wit_host::Level::Info,
        HostLogLevel::Warn => wit_host::Level::Warn,
        HostLogLevel::Error => wit_host::Level::Error,
      },
      message,
    );
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod host {
  use crate::{HostLogLevel, String, Vec};
  use alloc::rc::Rc;
  use core::cell::RefCell;
  use std::thread::LocalKey;

  const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";
  fn unsupported<T>() -> Result<T, String> {
    Err(String::from(UNSUPPORTED_HOST_MSG))
  }

  type Slot<T> = RefCell<Option<T>>;
  pub(super) type CallHandler = Rc<dyn Fn(&str, &str, &[u8]) -> Result<Vec<u8>, String>>;
  pub(super) type LogHandler = Rc<dyn Fn(HostLogLevel, &str)>;
  pub(super) type SubscribeHandler = Rc<dyn Fn(&str) -> Result<(), String>>;
  pub(super) type EmitHandler = Rc<dyn Fn(&str, &[u8]) -> Result<u32, String>>;
  pub(super) type ProvideHandler = Rc<dyn Fn(&str) -> Result<(), String>>;

  std::thread_local! {
    pub(super) static CALL: Slot<CallHandler> = RefCell::new(None);
    pub(super) static LOG: Slot<LogHandler> = RefCell::new(None);
    pub(super) static SUBSCRIBE: Slot<SubscribeHandler> = RefCell::new(None);
    pub(super) static EMIT: Slot<EmitHandler> = RefCell::new(None);
    pub(super) static PROVIDE: Slot<ProvideHandler> = RefCell::new(None);
  }

  pub(super) struct SlotGuard<T: 'static>(&'static LocalKey<Slot<T>>, Option<T>);
  impl<T: 'static> Drop for SlotGuard<T> {
    fn drop(&mut self) {
      self.0.with(|c| *c.borrow_mut() = self.1.take());
    }
  }

  pub(super) fn install_slot<T: 'static>(key: &'static LocalKey<Slot<T>>, val: T) -> SlotGuard<T> {
    SlotGuard(key, key.with(|c| c.borrow_mut().replace(val)))
  }

  pub(super) fn with_slot<T: 'static, R>(key: &'static LocalKey<Slot<T>>, val: T, f: impl FnOnce() -> R) -> R {
    let _guard = install_slot(key, val);
    f()
  }

  fn run_slot<T: ?Sized + 'static, R>(key: &'static LocalKey<Slot<Rc<T>>>, f: impl FnOnce(&T) -> R) -> Option<R> {
    let h = key.with(|c| c.borrow().as_ref().map(Rc::clone))?;
    Some(f(&h))
  }

  pub(super) fn log(level: HostLogLevel, message: &str) {
    let _ = run_slot(&LOG, |h| h(level, message));
  }
  pub(super) fn subscribe(topic: &str) -> Result<(), String> {
    if let Some(res) = run_slot(&SUBSCRIBE, |h| h(topic)) {
      return res;
    }
    unsupported()
  }
  pub(super) fn emit(topic: &str, payload: &[u8]) -> Result<u32, String> {
    if let Some(res) = run_slot(&EMIT, |h| h(topic, payload)) {
      return res;
    }
    unsupported()
  }
  pub(super) fn provide(service: &str) -> Result<(), String> {
    if let Some(res) = run_slot(&PROVIDE, |h| h(service)) {
      return res;
    }
    unsupported()
  }
  pub(super) fn call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    if let Some(res) = run_slot(&CALL, |h| h(service, method, payload)) {
      return res;
    }
    unsupported()
  }
}

#[cfg(all(feature = "runtime", target_arch = "wasm32"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  wit_bindgen::generate!({ path: "../cordis-package-wasm/wit/plugin.wit", world: "plugin", pub_export_macro: true, export_macro_name: "export_wit_plugin" });
}

pub use alloc::collections::BTreeMap;
pub use alloc::string::{String, ToString};
pub use alloc::{format, vec, vec::Vec};
pub use codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, MAX_WIRE_PAYLOAD_BYTES, decode, decode_bounded, decode_bounded_with_depth, encode, encode_bounded};
pub use config::{
  ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WasmConfigEntry, WasmConfigField, WasmConfigValue, WireConfigValue, config_entry_str, decode_config_entries,
};
#[cfg(feature = "runtime")]
pub use rpc::http::{HttpRequestStream, HttpResponseStream};
#[cfg(feature = "runtime")]
pub use rpc::{kv::KvStore, logger::Logger};
#[cfg(feature = "runtime")]
pub use runtime::{
  HttpNext, HttpRouteKind, HttpRouter, HttpStreamBody, HttpStreamProducer, ServiceRouter, call, call_raw, debug, emit, emit_raw, error, info, log, on, on_dispose, on_raw, provide, register_callback,
  register_callback_raw, trace, unregister_callback, warn,
};
pub use serde::{Deserialize, Serialize};
pub use services::logger::HostLogLevel;
pub use services::server::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};
pub use services::{
  SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, env, http, kv, logger, server, ssr, timer, variables,
};

/// Guest byte-bus runtime, local callback dispatch, and declarative RPC/HTTP routers.
#[cfg(feature = "runtime")]
pub mod runtime {
  use crate::codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, decode, encode_into_bounded};
  use crate::services::SERVICE_SERVER;
  use crate::services::server::{
    HttpRequestEnvelope, HttpResponseEnvelope, HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse,
  };
  use crate::{HostLogLevel, String, ToString, Vec, decode_str, encode_str, format, host, rpc, vec};
  use alloc::{boxed::Box, sync::Arc};
  use serde::{Serialize, de::DeserializeOwned};
  use std::collections::{HashMap as Map, hash_map::Entry as MapEntry};

  /// Installs a thread-local host-call handler for native tests and restores the previous handler on exit.
  #[cfg(not(target_arch = "wasm32"))]
  #[doc(hidden)]
  pub fn with_host_call_handler<R>(handler: impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>, String> + 'static, f: impl FnOnce() -> R) -> R {
    let cell = core::cell::RefCell::new(handler);
    host::with_slot(&host::CALL, alloc::rc::Rc::new(move |s, m, p| (cell.borrow_mut())(s, m, p)), f)
  }

  /// Installs a thread-local host-log handler for native tests and restores the previous handler on exit.
  #[cfg(not(target_arch = "wasm32"))]
  #[doc(hidden)]
  pub fn with_host_log_handler<R>(handler: impl FnMut(HostLogLevel, &str) + 'static, f: impl FnOnce() -> R) -> R {
    let cell = core::cell::RefCell::new(handler);
    host::with_slot(&host::LOG, alloc::rc::Rc::new(move |lvl, msg| (cell.borrow_mut())(lvl, msg)), f)
  }

  /// Next-handler callback passed to [`HttpRouter::wrap`] middleware layers.
  pub type HttpNext<'a> = &'a mut dyn FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String>;
  /// Pull-based chunk producer for a managed streaming HTTP route.
  pub type HttpStreamProducer = Box<dyn FnMut(Option<u32>) -> Result<HttpStreamChunkResponse, String> + Send>;

  /// Kind of HTTP route registered by [`HttpRouter`].
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum HttpRouteKind {
    Buffered,
    Streaming,
  }

  struct StreamCloseGuard(Option<DisposeCallback>);
  impl Drop for StreamCloseGuard {
    fn drop(&mut self) {
      if let Some(cb) = self.0.take() {
        cb();
      }
    }
  }

  /// Streaming HTTP route response head paired with an optional pull-based chunk producer.
  pub struct HttpStreamBody {
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub initial_chunk: Vec<u8>,
    pub eof: bool,
    producer: Option<HttpStreamProducer>,
    on_close: Option<StreamCloseGuard>,
  }

  macro_rules! stream_setters {
    ($($name:ident : $ty:ty => $conv:ident;)*) => {
      $(pub fn $name(mut self, value: $ty) -> Self { self.$name = value.$conv(); self })*
    };
  }

  impl HttpStreamBody {
    /// Creates a streaming response with `status` and no initial chunk.
    pub fn new(status: u16) -> Self {
      Self { status, status_text: String::new(), headers: Vec::new(), initial_chunk: Vec::new(), eof: false, producer: None, on_close: None }
    }
    /// Creates a `200 OK` streaming response.
    pub fn ok() -> Self {
      Self::new(200)
    }
    /// Creates a `200 OK` Server-Sent Events (`text/event-stream`) streaming response.
    pub fn sse() -> Self {
      Self::ok().header("content-type", "text/event-stream; charset=utf-8").header("cache-control", "no-cache")
    }
    stream_setters! { status: u16 => into; status_text: impl Into<String> => into; initial_chunk: impl Into<Vec<u8>> => into; eof: bool => into; }
    /// Appends a response header.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
      self.headers.push((name.into(), value.into()));
      self
    }
    /// Attaches a pull-based chunk producer invoked on each host `stream_chunk` request.
    pub fn chunks<F: FnMut(Option<u32>) -> Result<HttpStreamChunkResponse, String> + Send + 'static>(mut self, producer: F) -> Self {
      self.producer = Some(Box::new(producer));
      self
    }
    /// Attaches a finite iterator of byte chunks as the pull-based chunk producer.
    ///
    /// Empty iterator chunks are skipped, and chunks larger than the host's `max_bytes`
    /// pull budget are sliced across subsequent pulls before advancing the iterator.
    pub fn from_chunks<I: IntoIterator<Item = Vec<u8>>>(self, chunks: I) -> Self
    where
      I::IntoIter: Send + 'static,
    {
      let mut iter = chunks.into_iter().filter(|c| !c.is_empty()).peekable();
      if iter.peek().is_none() {
        return self.eof(true);
      }
      let mut pending = Vec::new();
      let mut offset = 0usize;
      self.chunks(move |max_bytes| {
        if offset >= pending.len() {
          match iter.next() {
            Some(buf) => {
              pending = buf;
              offset = 0;
            }
            None => return Ok(HttpStreamChunkResponse { chunk: Vec::new(), eof: true }),
          }
        }
        let remaining = pending.len() - offset;
        let limit = max_bytes.map(|n| usize::try_from(n).unwrap_or(usize::MAX).max(1));
        if limit.is_none_or(|cap| remaining <= cap) {
          let chunk = if offset == 0 { core::mem::take(&mut pending) } else { pending[offset..].to_vec() };
          pending.clear();
          offset = 0;
          let eof = iter.peek().is_none();
          Ok(HttpStreamChunkResponse { chunk, eof })
        } else {
          let cap = limit.unwrap_or(remaining);
          let end = offset + cap;
          let chunk = pending[offset..end].to_vec();
          offset = end;
          Ok(HttpStreamChunkResponse { chunk, eof: false })
        }
      })
    }
    /// Attaches a cleanup callback invoked once when the stream ends or is dropped.
    pub fn on_close<F: FnOnce() + Send + 'static>(mut self, cb: F) -> Self {
      if let Some(mut old) = self.on_close.replace(StreamCloseGuard(Some(Box::new(cb)))) {
        old.0 = None;
      }
      self
    }
  }

  enum HttpRouteOutput {
    Buffered(HttpResponseEnvelope),
    Streaming(HttpStreamBody),
  }

  struct ActiveStream {
    producer: HttpStreamProducer,
    _on_close: Option<StreamCloseGuard>,
  }

  type EventHandler = Box<dyn FnMut(&[u8]) -> Result<(), String> + Send>;
  type RpcHandler = Box<dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send>;
  type CallbackHandler = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send>;
  type UnifiedHttpHandler = Box<dyn FnMut(HttpRequestEnvelope) -> Result<HttpRouteOutput, String> + Send>;
  type HttpMiddleware = Arc<dyn Fn(HttpRequestEnvelope, HttpNext<'_>) -> Result<HttpResponseEnvelope, String> + Send + Sync>;
  type DisposeCallback = Box<dyn FnOnce() + Send>;

  #[derive(Default)]
  struct RuntimeState {
    event_handlers: Map<String, Vec<EventHandler>>,
    callback_handlers: Map<String, Map<String, Option<CallbackHandler>>>,
    service_handlers: Map<String, RpcHandler>,
    http_route_handlers: Map<String, Option<CallbackHandler>>,
    active_streams: Map<u64, ActiveStream>,
    has_managed_streams: bool,
    next_http_route_key: u64,
    next_stream_id: u64,
    disposers: Vec<DisposeCallback>,
    encode_buf: Vec<u8>,
  }

  mod state_cell {
    use super::RuntimeState;
    use core::cell::RefCell;
    std::thread_local! { static RUNTIME: RefCell<RuntimeState> = RefCell::new(RuntimeState::default()); }
    pub(super) fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
      RUNTIME.with(|cell| f(&mut cell.borrow_mut()))
    }
  }

  fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
    state_cell::with_state(f)
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(super) struct RuntimeStateGuard(Option<RuntimeState>);

  #[cfg(not(target_arch = "wasm32"))]
  impl RuntimeStateGuard {
    pub(super) fn enter_fresh() -> Self {
      Self(Some(with_state(core::mem::take)))
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  impl Drop for RuntimeStateGuard {
    fn drop(&mut self) {
      run_disposers();
      if let Some(prev) = self.0.take() {
        with_state(|s| *s = prev);
      }
    }
  }

  fn map_upsert<V>(map: &mut Map<String, V>, key: &str, val: V) {
    if let Some(slot) = map.get_mut(key) {
      *slot = val;
    } else {
      map.insert(key.to_string(), val);
    }
  }

  /// Encodes `value` into a reusable scratch buffer (reentrancy-safe, capped at 64 KiB) and passes `&[u8]` to `f`.
  pub(super) fn with_encoded<T: Serialize + ?Sized, R>(value: &T, f: impl FnOnce(&[u8]) -> R) -> Result<R, GuestError> {
    const MAX_SCRATCH_CAP: usize = 64 * 1024;
    let mut buf = with_state(|s| core::mem::take(&mut s.encode_buf));
    let res = encode_into_bounded(value, &mut buf, DEFAULT_MAX_WIRE_PAYLOAD_BYTES).map(|()| f(&buf));
    buf.clear();
    if buf.capacity() <= MAX_SCRATCH_CAP {
      with_state(|s| {
        if s.encode_buf.capacity() < buf.capacity() {
          s.encode_buf = buf;
        }
      });
    }
    res
  }

  /// Logs a message to the host log sink.
  pub fn log(level: HostLogLevel, message: &str) {
    host::log(level, message);
  }

  macro_rules! host_log_fns {
    ($($name:ident => $level:ident;)*) => { $(pub fn $name(message: &str) { log(HostLogLevel::$level, message); })* };
  }
  host_log_fns! { trace => Trace; debug => Debug; info => Info; warn => Warn; error => Error; }

  /// Subscribes to `topic` and invokes `handler` with `postcard`-decoded payloads.
  pub fn on<T: DeserializeOwned + 'static, F: FnMut(T) -> Result<(), String> + Send + 'static>(topic: &str, mut handler: F) -> Result<(), GuestError> {
    on_raw(topic, move |payload| handler(decode_str(payload)?))
  }

  /// Subscribes to `topic` with a raw byte handler.
  pub fn on_raw<F: FnMut(&[u8]) -> Result<(), String> + Send + 'static>(topic: &str, handler: F) -> Result<(), GuestError> {
    host::subscribe(topic).map_err(GuestError::Host)?;
    with_state(|state| {
      let cb: EventHandler = Box::new(handler);
      if let Some(list) = state.event_handlers.get_mut(topic) {
        list.push(cb);
      } else {
        state.event_handlers.insert(topic.to_string(), vec![cb]);
      }
    });
    Ok(())
  }

  /// Encodes `value` with `postcard` and emits it on `topic`.
  pub fn emit<T: Serialize + ?Sized>(topic: &str, value: &T) -> Result<u32, GuestError> {
    with_encoded(value, |bytes| host::emit(topic, bytes).map_err(GuestError::Host))?
  }
  /// Emits raw bytes on `topic`.
  pub fn emit_raw(topic: &str, payload: &[u8]) -> Result<u32, GuestError> {
    host::emit(topic, payload).map_err(GuestError::Host)
  }

  /// Registers a service RPC handler on the byte-bus via `host::provide`.
  pub fn provide<F: FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send + 'static>(service: &str, handler: F) -> Result<(), GuestError> {
    host::provide(service).map_err(GuestError::Host)?;
    with_state(|state| map_upsert(&mut state.service_handlers, service, Box::new(handler)));
    Ok(())
  }

  fn typed_callback<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(
    mut handler: F,
  ) -> impl FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static {
    move |payload| encode_str(&handler(decode_str(payload)?)?)
  }

  /// Registers a typed local `(service, method)` callback without calling `host::provide`.
  pub fn register_callback<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(service: &str, method: &str, handler: F) {
    register_callback_raw(service, method, typed_callback(handler));
  }

  /// Registers a raw byte local `(service, method)` callback without calling `host::provide`.
  pub fn register_callback_raw<F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static>(service: &str, method: &str, handler: F) {
    with_state(|state| {
      let cb = Some(Box::new(handler) as CallbackHandler);
      if let Some(methods) = state.callback_handlers.get_mut(service) {
        map_upsert(methods, method, cb);
      } else {
        state.callback_handlers.insert(service.to_string(), Map::from([(method.to_string(), cb)]));
      }
    });
  }

  /// Removes a local `(service, method)` callback.
  pub fn unregister_callback(service: &str, method: &str) -> bool {
    with_state(|state| {
      let removed = state.callback_handlers.get_mut(service).and_then(|m| m.remove(method)).is_some();
      if removed && state.callback_handlers.get(service).is_some_and(Map::is_empty) {
        state.callback_handlers.remove(service);
      }
      removed
    })
  }

  /// Calls a host or guest service over the binary `postcard` byte-bus.
  pub fn call<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, GuestError> {
    decode(&with_encoded(req, |payload| host::call(service, method, payload).map_err(GuestError::Host))??)
  }
  /// Calls a host or guest service with raw bytes over the byte-bus.
  pub fn call_raw(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    host::call(service, method, payload)
  }
  /// Registers a callback to execute during `guest.dispose`.
  pub fn on_dispose<F: FnOnce() + Send + 'static>(cb: F) {
    with_state(|state| state.disposers.push(Box::new(cb)));
  }

  /// Dispatches an incoming `guest.on-event` call to registered topic handlers.
  pub fn dispatch_event(topic: &str, payload: &[u8]) -> Result<(), String> {
    let Some((key, mut handlers)) = with_state(|state| state.event_handlers.remove_entry(topic)) else {
      return Ok(());
    };
    let res = handlers.iter_mut().try_for_each(|h| h(payload));
    with_state(|state| {
      if let Some(reentrant) = state.event_handlers.get_mut(&key) {
        handlers.append(reentrant);
        *reentrant = handlers;
      } else if !handlers.is_empty() {
        state.event_handlers.insert(key, handlers);
      }
    });
    res
  }

  fn call_slot(mut slot_of: impl FnMut(&mut RuntimeState) -> Option<&mut Option<CallbackHandler>>, payload: &[u8]) -> Option<Result<Vec<u8>, String>> {
    let mut cb = with_state(|state| slot_of(state).and_then(Option::take))?;
    let res = cb(payload);
    with_state(|state| _ = slot_of(state).map(|slot| slot.get_or_insert(cb)));
    Some(res)
  }

  /// Dispatches an incoming `guest.on-call` request to a local callback or service handler.
  pub fn dispatch_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    if let Some(res) = call_slot(|s| s.callback_handlers.get_mut(service).and_then(|m| m.get_mut(method)), payload) {
      return res;
    }
    if service == SERVICE_SERVER {
      if let Some(res) = call_slot(|s| s.http_route_handlers.get_mut(method), payload) {
        return res;
      }
      match method {
        rpc::server::METHOD_STREAM_CHUNK if with_state(|s| s.has_managed_streams) => {
          let req: HttpStreamChunkRequest = decode_str(payload)?;
          let mut stream = with_state(|s| s.active_streams.remove(&req.stream_id)).ok_or_else(|| format!("unknown stream {}", req.stream_id))?;
          let resp = (stream.producer)(req.max_bytes)?;
          if !resp.eof {
            let leftover = with_state(|s| match s.active_streams.entry(req.stream_id) {
              MapEntry::Vacant(slot) => {
                slot.insert(stream);
                None
              }
              MapEntry::Occupied(_) => Some(stream),
            });
            drop(leftover);
          }
          return encode_str(&resp);
        }
        rpc::server::METHOD_STREAM_CLOSE if with_state(|s| s.has_managed_streams) => {
          let req: HttpStreamRouteCloseRequest = decode_str(payload)?;
          let closed = with_state(|s| s.active_streams.remove(&req.stream_id)).is_some();
          return encode_str(&HttpStreamRouteCloseResponse { closed });
        }
        _ => {}
      }
    }
    let (key, mut handler) = with_state(|s| s.service_handlers.remove_entry(service)).ok_or_else(|| format!("no handler registered for service \"{service}\" method \"{method}\""))?;
    let res = handler(method, payload);
    with_state(|s| {
      s.service_handlers.entry(key).or_insert(handler);
    });
    res
  }

  /// Runs all registered disposers in LIFO order and clears runtime state.
  pub fn run_disposers() {
    let RuntimeState { active_streams, disposers, .. } = with_state(core::mem::take);
    drop(active_streams);
    disposers.into_iter().rev().for_each(|cb| cb());
  }

  /// O(1) method dispatcher for a guest-provided RPC service.
  #[derive(Default)]
  pub struct ServiceRouter {
    handlers: Map<String, CallbackHandler>,
  }

  impl ServiceRouter {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn method<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(self, name: impl Into<String>, handler: F) -> Self {
      self.method_raw(name, typed_callback(handler))
    }
    pub fn method_raw<F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static>(mut self, name: impl Into<String>, handler: F) -> Self {
      self.handlers.insert(name.into(), Box::new(handler));
      self
    }
    pub fn dispatch(&mut self, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
      self.handlers.get_mut(method).map_or_else(|| Err(format!("unknown method \"{method}\"")), |h| h(payload))
    }
    pub fn register(mut self, service: &str) -> Result<(), GuestError> {
      provide(service, move |method, payload| self.dispatch(method, payload))
    }
  }

  struct HttpRouteEntry {
    kind: HttpRouteKind,
    method: String,
    path: String,
    handler: UnifiedHttpHandler,
  }

  fn join_paths(prefix: &str, path: &str) -> String {
    let mut out = String::new();
    for seg in prefix.split('/').chain(path.split('/')).filter(|s| !s.is_empty()) {
      out.push('/');
      out.push_str(seg);
    }
    if out.is_empty() {
      out.push('/');
    }
    out
  }

  fn apply_middlewares(mut routes: Vec<HttpRouteEntry>, middlewares: Vec<HttpMiddleware>) -> Vec<HttpRouteEntry> {
    for mw in middlewares.into_iter().rev() {
      for entry in &mut routes {
        let mut inner = core::mem::replace(&mut entry.handler, Box::new(|_| unreachable!()));
        let (layer, is_streaming) = (Arc::clone(&mw), entry.kind == HttpRouteKind::Streaming);
        entry.handler = Box::new(move |req| {
          let mut stashed: Option<HttpStreamBody> = None;
          let mut next = |req: HttpRequestEnvelope| match inner(req)? {
            HttpRouteOutput::Buffered(res) => Ok(res),
            HttpRouteOutput::Streaming(mut body) => {
              let head = HttpResponseEnvelope { status: body.status, status_text: core::mem::take(&mut body.status_text), headers: core::mem::take(&mut body.headers), body: Vec::new() };
              stashed = Some(body);
              Ok(head)
            }
          };
          let res = layer(req, &mut next)?;
          if !is_streaming {
            return Ok(HttpRouteOutput::Buffered(res));
          }
          let body = match stashed {
            Some(mut body) if res.body.is_empty() => {
              (body.status, body.status_text, body.headers) = (res.status, res.status_text, res.headers);
              body
            }
            _ => HttpStreamBody { status: res.status, status_text: res.status_text, headers: res.headers, initial_chunk: res.body, eof: true, producer: None, on_close: None },
          };
          Ok(HttpRouteOutput::Streaming(body))
        });
      }
    }
    routes
  }

  fn finish_stream_response(mut body: HttpStreamBody) -> HttpStreamRouteResponse {
    let stream_id = with_state(|s| {
      s.next_stream_id = s.next_stream_id.checked_add(1).unwrap_or(1);
      s.next_stream_id
    });
    let eof = body.eof || body.producer.is_none();
    if !eof && let Some(producer) = body.producer.take() {
      let on_close = body.on_close.take();
      drop(with_state(|s| s.active_streams.insert(stream_id, ActiveStream { producer, _on_close: on_close })));
    }
    HttpStreamRouteResponse { status: body.status, status_text: body.status_text, headers: body.headers, stream_id, initial_chunk: body.initial_chunk, eof }
  }

  macro_rules! http_verb_methods {
    ($($buf_fn:ident / $stream_fn:ident => $verb:literal;)*) => {
      $(
        pub fn $buf_fn<F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static>(self, path: impl Into<String>, handler: F) -> Self { self.route($verb, path, handler) }
        pub fn $stream_fn<F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamBody, String> + Send + 'static>(self, path: impl Into<String>, handler: F) -> Self { self.stream_route($verb, path, handler) }
      )*
    };
  }

  /// Declarative HTTP route builder for buffered and streaming routes on [`SERVICE_SERVER`].
  #[derive(Default)]
  pub struct HttpRouter {
    routes: Vec<HttpRouteEntry>,
    middlewares: Vec<HttpMiddleware>,
  }

  impl HttpRouter {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn route<F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static>(mut self, method: impl Into<String>, path: impl Into<String>, mut handler: F) -> Self {
      self.routes.push(HttpRouteEntry { kind: HttpRouteKind::Buffered, method: method.into(), path: path.into(), handler: Box::new(move |req| handler(req).map(HttpRouteOutput::Buffered)) });
      self
    }
    pub fn stream_route<F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamBody, String> + Send + 'static>(mut self, method: impl Into<String>, path: impl Into<String>, mut handler: F) -> Self {
      self.routes.push(HttpRouteEntry { kind: HttpRouteKind::Streaming, method: method.into(), path: path.into(), handler: Box::new(move |req| handler(req).map(HttpRouteOutput::Streaming)) });
      self
    }
    http_verb_methods! {
      get / stream_get => "GET";
      head / stream_head => "HEAD";
      post / stream_post => "POST";
      put / stream_put => "PUT";
      patch / stream_patch => "PATCH";
      delete / stream_delete => "DELETE";
      options / stream_options => "OPTIONS";
      any / stream_any => "ALL";
    }
    pub fn wrap<M: Fn(HttpRequestEnvelope, HttpNext<'_>) -> Result<HttpResponseEnvelope, String> + Send + Sync + 'static>(mut self, middleware: M) -> Self {
      self.middlewares.push(Arc::new(middleware));
      self
    }
    pub fn nest(mut self, prefix: impl AsRef<str>, sub_router: HttpRouter) -> Self {
      let prefix = prefix.as_ref();
      self.routes.extend(sub_router.into_wrapped_routes().into_iter().map(|mut entry| {
        entry.path = join_paths(prefix, &entry.path);
        entry
      }));
      self
    }
    pub fn merge(mut self, other: HttpRouter) -> Self {
      self.routes = apply_middlewares(self.routes, core::mem::take(&mut self.middlewares));
      self.routes.extend(other.into_wrapped_routes());
      self
    }
    fn into_wrapped_routes(self) -> Vec<HttpRouteEntry> {
      apply_middlewares(self.routes, self.middlewares)
    }
    pub fn register(self) -> Result<Vec<u64>, String> {
      self.register_routes_with(
        |kind, method, path, key| match kind {
          HttpRouteKind::Buffered => rpc::server::register_route(method, path, key),
          HttpRouteKind::Streaming => rpc::server::register_streaming_route(method, path, key),
        },
        rpc::server::unregister_route,
      )
    }
    pub fn register_with<R: FnMut(&str, &str, &str) -> Result<u64, String>, U: FnMut(u64) -> Result<bool, String>>(self, mut register_route: R, unregister_route: U) -> Result<Vec<u64>, String> {
      self.register_routes_with(|_, method, path, key| register_route(method, path, key), unregister_route)
    }
    pub fn register_routes_with<R: FnMut(HttpRouteKind, &str, &str, &str) -> Result<u64, String>, U: FnMut(u64) -> Result<bool, String>>(
      self, mut register_route: R, mut unregister_route: U,
    ) -> Result<Vec<u64>, String> {
      let routes = self.into_wrapped_routes();
      let has_streaming = routes.iter().any(|r| r.kind == HttpRouteKind::Streaming);
      let (mut registered_ids, mut pending) = (Vec::with_capacity(routes.len()), Vec::with_capacity(routes.len()));
      let base_key = with_state(|s| {
        let start = s.next_http_route_key;
        s.next_http_route_key = start.saturating_add(routes.len() as u64);
        start
      });
      for (offset, mut entry) in routes.into_iter().enumerate() {
        let key = format!("http:{}:{}:{}", base_key.saturating_add(offset as u64), entry.method, entry.path);
        match register_route(entry.kind, &entry.method, &entry.path, &key) {
          Ok(route_id) => {
            registered_ids.push(route_id);
            pending.push((
              key,
              Box::new(move |payload: &[u8]| match (entry.handler)(decode_str(payload)?)? {
                HttpRouteOutput::Buffered(res) => encode_str(&res),
                HttpRouteOutput::Streaming(body) => encode_str(&finish_stream_response(body)),
              }) as CallbackHandler,
            ));
          }
          Err(err) => {
            registered_ids.into_iter().rev().for_each(|id| _ = unregister_route(id));
            return Err(err);
          }
        }
      }
      with_state(|state| {
        state.has_managed_streams |= has_streaming;
        state.http_route_handlers.extend(pending.into_iter().map(|(k, cb)| (k, Some(cb))));
      });
      Ok(registered_ids)
    }
  }
}

/// Typed binary `postcard` RPC client wrappers for built-in Cordis host services.
#[cfg(feature = "runtime")]
pub mod rpc {
  use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
  };
  use serde::{Serialize, de::DeserializeOwned};

  use crate::decode_str;
  use crate::runtime::{call_raw, register_callback, unregister_callback, with_encoded};

  fn rpc_raw<Req: Serialize + ?Sized>(service: &str, method: &str, req: &Req) -> Result<Vec<u8>, String> {
    with_encoded(req, |payload| call_raw(service, method, payload)).map_err(|e| e.to_string())?
  }
  fn rpc<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, String> {
    decode_str(&rpc_raw(service, method, req)?)
  }
  fn register_and_bind(reg: Result<u64, String>, bind: impl FnOnce()) -> Result<u64, String> {
    let id = reg?;
    bind();
    Ok(id)
  }
  fn unregister_and_unbind(unreg: Result<bool, String>, service: &str, event_name: &str) -> Result<bool, String> {
    let removed = unreg?;
    if removed {
      unregister_callback(service, event_name);
    }
    Ok(removed)
  }

  macro_rules! rpc_fns {
    ($service:expr; $($rest:tt)*) => { rpc_fns!(@item $service; $($rest)*); };
    (@item $service:expr;) => {};
    (@item $service:expr; $name:ident ($($arg:ident : $ty:ty),* $(,)?) => $method:literal, $req:expr => (); $($rest:tt)*) => {
      pub fn $name($($arg: $ty),*) -> Result<(), String> { rpc_raw($service, $method, $req).map(|_| ()) }
      rpc_fns!(@item $service; $($rest)*);
    };
    (@item $service:expr; $name:ident ($($arg:ident : $ty:ty),* $(,)?) => $method:literal, $req:expr => $res:ty : $field:ident -> $out:ty; $($rest:tt)*) => {
      pub fn $name($($arg: $ty),*) -> Result<$out, String> { rpc::<_, $res>($service, $method, $req).map(|r| r.$field) }
      rpc_fns!(@item $service; $($rest)*);
    };
    (@item $service:expr; $name:ident ($($arg:ident : $ty:ty),* $(,)?) => $method:literal, $req:expr => $res:ty; $($rest:tt)*) => {
      pub fn $name($($arg: $ty),*) -> Result<$res, String> { rpc($service, $method, $req) }
      rpc_fns!(@item $service; $($rest)*);
    };
  }

  macro_rules! callback_wrappers {
    ($service:expr; $($rest:tt)*) => { callback_wrappers!(@item $service; $($rest)*); };
    (@item $service:expr;) => {};
    (@item $service:expr; on $name:ident ($req:ty) -> $res:ty; $($rest:tt)*) => {
      pub fn $name<F: FnMut($req) -> Result<$res, String> + Send + 'static>(event_name: &str, handler: F) { register_callback($service, event_name, handler); }
      callback_wrappers!(@item $service; $($rest)*);
    };
    (@item $service:expr; on $name:ident ($a:ty, $b:ty) -> $res:ty; $($rest:tt)*) => {
      pub fn $name<F: FnMut($a, $b) -> Result<$res, String> + Send + 'static>(event_name: &str, mut handler: F) { register_callback($service, event_name, move |(a, b): ($a, $b)| handler(a, b)); }
      callback_wrappers!(@item $service; $($rest)*);
    };
    (@item $service:expr; off $name:ident; $($rest:tt)*) => {
      pub fn $name(event_name: &str) -> bool { unregister_callback($service, event_name) }
      callback_wrappers!(@item $service; $($rest)*);
    };
    (@item $service:expr; fixed $on:ident / $off:ident : $method:expr, ($req:ty) -> $res:ty; $($rest:tt)*) => {
      pub fn $on<F: FnMut($req) -> Result<$res, String> + Send + 'static>(handler: F) { register_callback($service, $method, handler); }
      pub fn $off() -> bool { unregister_callback($service, $method) }
      callback_wrappers!(@item $service; $($rest)*);
    };
    (@item $service:expr; unbind $name:ident ($id:ident) => $unreg:ident; $($rest:tt)*) => {
      pub fn $name($id: u64, event_name: &str) -> Result<bool, String> { unregister_and_unbind($unreg($id), $service, event_name) }
      callback_wrappers!(@item $service; $($rest)*);
    };
    (@item $service:expr; bind $name:ident ($($arg:ident : $ty:ty),* ; $ev:ident : impl AsRef<str> $(, $tail:ident : $tail_ty:ty)*) : ($($req:ty),+) -> $res:ty => $reg:expr, $on:ident; $($rest:tt)*) => {
      pub fn $name<F: FnMut($($req),+) -> Result<$res, String> + Send + 'static>($($arg: $ty,)* $ev: impl AsRef<str>, $($tail: $tail_ty,)* handler: F) -> Result<u64, String> {
        let $ev = $ev.as_ref();
        register_and_bind($reg, || $on($ev, handler))
      }
      callback_wrappers!(@item $service; $($rest)*);
    };
  }

  /// Sandboxed virtual filesystem RPC client (`service = "fs"`).
  pub mod fs {
    use super::*;
    use crate::fs::{DirEntry, ReadDirResponse, ReadFileResponse, Stats};
    use crate::services::SERVICE_FS;
    rpc_fns! { SERVICE_FS;
      read_file(path: impl AsRef<str>) => "read_file", &(path.as_ref(),) => ReadFileResponse : data -> Vec<u8>;
      write_file(path: impl AsRef<str>, data: impl AsRef<[u8]>) => "write_file", &(path.as_ref(), data.as_ref()) => ();
      stat(path: impl AsRef<str>) => "stat", &(path.as_ref(),) => Stats;
      read_dir(path: impl AsRef<str>) => "read_dir", &(path.as_ref(),) => ReadDirResponse : entries -> Vec<DirEntry>;
      mkdir(path: impl AsRef<str>, recursive: bool) => "mkdir", &(path.as_ref(), recursive) => ();
      remove(path: impl AsRef<str>, recursive: bool, force: bool) => "remove", &(path.as_ref(), recursive, force) => ();
      rename(from: impl AsRef<str>, to: impl AsRef<str>) => "rename", &(from.as_ref(), to.as_ref()) => ();
    }
  }

  /// Outbound HTTP RPC client (`service = "http"`).
  pub mod http {
    use super::*;
    use crate::services::SERVICE_HTTP;
    use crate::services::http::{
      HttpRequest, HttpResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadRequest,
      HttpStreamReadResponse, HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteResponse,
    };
    use crate::services::server::POSTCARD_CONTENT_TYPE;

    rpc_fns! { SERVICE_HTTP;
      request(req: &HttpRequest) => "request", req => HttpResponse;
      stream_open(req: &HttpStreamOpenRequest) => "stream_open", req => HttpStreamOpenResponse;
      stream_read(stream_id: u64, max_bytes: Option<u32>) => "stream_read", &HttpStreamReadRequest { stream_id, max_bytes } => HttpStreamReadResponse;
      stream_close(stream_id: u64) => "stream_close", &HttpStreamCloseRequest { stream_id } => HttpStreamCloseResponse : closed -> bool;
      stream_request_open(req: &HttpStreamRequestOpenRequest) => "stream_request_open", req => HttpStreamRequestOpenResponse : stream_id -> u64;
      stream_write(stream_id: u64, chunk: impl AsRef<[u8]>) => "stream_write", &(stream_id, chunk.as_ref()) => HttpStreamWriteResponse : written -> u32;
      stream_finish(stream_id: u64) => "stream_finish", &HttpStreamFinishRequest { stream_id } => HttpStreamOpenResponse;
    }

    fn send_request(method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<HttpResponse, String> {
      rpc(SERVICE_HTTP, "request", &(method, url, headers, body, None::<u64>))
    }
    pub fn get(url: impl AsRef<str>) -> Result<HttpResponse, String> {
      send_request("GET", url.as_ref(), &[], &[])
    }
    pub fn post_bytes(url: impl AsRef<str>, body: impl Into<Vec<u8>>) -> Result<HttpResponse, String> {
      send_request("POST", url.as_ref(), &[], &body.into())
    }
    pub fn post_postcard<T: Serialize + ?Sized>(url: impl AsRef<str>, value: &T) -> Result<HttpResponse, String> {
      with_encoded(value, |body| send_request("POST", url.as_ref(), &[("content-type", POSTCARD_CONTENT_TYPE)], body)).map_err(|e| e.to_string())?
    }

    fn is_host_closed_stream_error(err: &str) -> bool {
      let bytes = err.as_bytes();
      [b"closed".as_slice(), b"not found", b"timed out", b"not in readable download state"].iter().any(|n| bytes.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n)))
    }

    #[derive(Debug)]
    struct StreamHandle {
      stream_id: u64,
      closed: bool,
    }
    impl StreamHandle {
      const fn new(stream_id: u64) -> Self {
        Self { stream_id, closed: false }
      }
      fn ensure_open(&self, kind: &str) -> Result<u64, String> {
        if self.closed { Err(format!("http {kind} stream is already closed")) } else { Ok(self.stream_id) }
      }
      fn take_open(&mut self, kind: &str) -> Result<u64, String> {
        let id = self.ensure_open(kind)?;
        self.closed = true;
        Ok(id)
      }
      fn close(&mut self) -> Result<bool, String> {
        if self.closed {
          return Ok(false);
        }
        self.closed = true;
        stream_close(self.stream_id)
      }
    }
    impl Drop for StreamHandle {
      fn drop(&mut self) {
        let _ = self.close();
      }
    }

    macro_rules! delegate_stream_handle {
      () => {
        pub const fn stream_id(&self) -> u64 {
          self.handle.stream_id
        }
        pub const fn is_closed(&self) -> bool {
          self.handle.closed
        }
        pub fn close(&mut self) -> Result<bool, String> {
          self.handle.close()
        }
      };
    }

    macro_rules! status_checks {
      ($($name:ident => $lo:literal..$hi:literal;)*) => { $(pub const fn $name(&self) -> bool { self.status >= $lo && self.status < $hi })* };
    }

    /// RAII guard for an outbound HTTP response stream that closes the stream on drop.
    #[derive(Debug)]
    pub struct HttpResponseStream {
      handle: StreamHandle,
      status: u16,
      headers: Vec<(String, String)>,
    }

    impl HttpResponseStream {
      pub fn open(req: &HttpStreamOpenRequest) -> Result<Self, String> {
        stream_open(req).map(Self::from_open_response)
      }
      pub fn from_open_response(resp: HttpStreamOpenResponse) -> Self {
        Self { handle: StreamHandle::new(resp.stream_id), status: resp.status, headers: resp.headers }
      }
      pub const fn from_stream_id(stream_id: u64) -> Self {
        Self { handle: StreamHandle::new(stream_id), status: 0, headers: Vec::new() }
      }
      delegate_stream_handle!();
      pub const fn status(&self) -> u16 {
        self.status
      }
      status_checks! { is_success => 200..300; is_client_error => 400..500; is_server_error => 500..600; }
      pub fn headers(&self) -> &[(String, String)] {
        &self.headers
      }
      pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
      }
      pub fn read(&mut self, max_bytes: Option<u32>) -> Result<HttpStreamReadResponse, String> {
        stream_read(self.handle.ensure_open("response")?, max_bytes).inspect(|r| self.handle.closed |= r.eof).inspect_err(|e| self.handle.closed |= is_host_closed_stream_error(e))
      }
      pub fn read_all(&mut self, max_bytes: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
          let remaining = max_bytes.saturating_sub(out.len());
          let limit = u32::try_from(remaining.saturating_add(1)).unwrap_or(u32::MAX);
          let resp = self.read(Some(limit)).inspect_err(|_| {
            let _ = self.close();
          })?;
          if resp.chunk.len() > remaining {
            let total = out.len().saturating_add(resp.chunk.len());
            let _ = self.close();
            return Err(format!("http response stream exceeded max_bytes limit ({total} > {max_bytes})"));
          }
          if out.is_empty() {
            out = resp.chunk;
          } else {
            out.extend_from_slice(&resp.chunk);
          }
          if resp.eof {
            return Ok(out);
          }
        }
      }
    }

    impl From<HttpStreamOpenResponse> for HttpResponseStream {
      fn from(resp: HttpStreamOpenResponse) -> Self {
        Self::from_open_response(resp)
      }
    }

    /// RAII guard for a streaming outbound HTTP request that closes the stream on drop.
    #[derive(Debug)]
    pub struct HttpRequestStream {
      handle: StreamHandle,
    }

    impl HttpRequestStream {
      pub fn open(req: &HttpStreamRequestOpenRequest) -> Result<Self, String> {
        stream_request_open(req).map(Self::from_stream_id)
      }
      pub const fn from_stream_id(stream_id: u64) -> Self {
        Self { handle: StreamHandle::new(stream_id) }
      }
      delegate_stream_handle!();
      pub fn write(&mut self, chunk: impl AsRef<[u8]>) -> Result<u32, String> {
        stream_write(self.handle.ensure_open("request")?, chunk)
      }
      pub fn finish(mut self) -> Result<HttpResponseStream, String> {
        stream_finish(self.handle.take_open("request")?).map(HttpResponseStream::from_open_response)
      }
    }
  }

  /// Scoped timer RPC client (`service = "timer"`).
  pub mod timer {
    use super::*;
    use crate::services::SERVICE_TIMER;
    use crate::services::timer::*;
    rpc_fns! { SERVICE_TIMER;
      schedule(req: &ScheduleTimerRequest) => "schedule", req => ScheduleTimerResponse : timer_id -> u64;
      cancel(timer_id: u64) => "cancel", &CancelTimerRequest { timer_id } => CancelTimerResponse : cancelled -> bool;
      schedule_cron(req: &ScheduleCronRequest) => "schedule_cron", req => ScheduleTimerResponse : timer_id -> u64;
      schedule_named(req: &ScheduleNamedTimerRequest) => "schedule_named", req => ScheduleTimerResponse : timer_id -> u64;
      cancel_named(name: impl AsRef<str>) => "cancel_named", &(name.as_ref(),) => CancelTimerResponse : cancelled -> bool;
      pause_named(name: impl AsRef<str>) => "pause_named", &(name.as_ref(),) => PauseNamedTimerResponse : paused -> bool;
      resume_named(name: impl AsRef<str>) => "resume_named", &(name.as_ref(),) => ResumeNamedTimerResponse : resumed -> bool;
      get_named(name: impl AsRef<str>) => "get_named", &(name.as_ref(),) => GetNamedTimerResponse : info -> Option<NamedTimerInfo>;
      list_named() => "list_named", &() => ListNamedTimersResponse : timers -> Vec<NamedTimerInfo>;
    }
  }

  /// Structured logger RPC client (`service = "logger"`).
  pub mod logger {
    use super::*;
    use crate::services::SERVICE_LOGGER;
    use crate::services::logger::{LogEntry, LogLevel};
    use serde::ser::SerializeSeq;

    rpc_fns! { SERVICE_LOGGER; log(entry: &LogEntry) => "log", entry => (); }

    fn log_borrowed<F: Serialize + ?Sized>(level: LogLevel, target: &str, message: &str, fields: &F) -> Result<(), String> {
      rpc_raw(SERVICE_LOGGER, "log", &(level, target, message, fields)).map(|_| ())
    }

    struct CombinedFields<'a, K, V>(&'a [(String, String)], &'a [(K, V)]);
    impl<K: AsRef<str>, V: AsRef<str>> Serialize for CombinedFields<'_, K, V> {
      fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len() + self.1.len()))?;
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str())).chain(self.1.iter().map(|(k, v)| (k.as_ref(), v.as_ref()))).try_for_each(|e| seq.serialize_element(&e))?;
        seq.end()
      }
    }

    macro_rules! logger_level_fns {
      ($($name:ident => $level:ident;)*) => {
        $(pub fn $name(target: impl AsRef<str>, message: impl AsRef<str>) -> Result<(), String> { log_borrowed(LogLevel::$level, target.as_ref(), message.as_ref(), &[] as &[(&str, &str)]) })*
      };
    }
    logger_level_fns! { error => Error; warn => Warn; info => Info; debug => Debug; trace => Trace; }

    macro_rules! logger_methods {
      ($($name:ident / $with_name:ident => $level:ident;)*) => {
        $(
          pub fn $name(&self, message: impl AsRef<str>) -> Result<(), String> { self.log(LogLevel::$level, message) }
          pub fn $with_name<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(&self, message: impl AsRef<str>, fields: I) -> Result<(), String> {
            self.log_with_fields(LogLevel::$level, message, fields)
          }
        )*
      };
    }

    /// Scoped handle for the Cordis structured `logger` service with a bound target and default fields.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Logger {
      target: String,
      fields: Vec<(String, String)>,
    }

    impl Logger {
      pub fn new(target: impl Into<String>) -> Self {
        Self { target: target.into(), fields: Vec::new() }
      }
      pub fn target(&self) -> &str {
        &self.target
      }
      pub fn default_fields(&self) -> &[(String, String)] {
        &self.fields
      }
      pub fn with_field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.push((key.into(), value.into()));
        self
      }
      pub fn with_fields<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, fields: I) -> Self {
        self.fields.extend(fields.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
      }
      pub fn entry(&self, level: LogLevel, message: impl Into<String>) -> LogEntry {
        LogEntry { level, target: self.target.clone(), message: message.into(), fields: self.fields.clone() }
      }
      pub fn log(&self, level: LogLevel, message: impl AsRef<str>) -> Result<(), String> {
        log_borrowed(level, &self.target, message.as_ref(), self.fields.as_slice())
      }
      pub fn log_with_fields<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(&self, level: LogLevel, message: impl AsRef<str>, fields: I) -> Result<(), String> {
        let extra: Vec<(K, V)> = fields.into_iter().collect();
        log_borrowed(level, &self.target, message.as_ref(), &CombinedFields(&self.fields, &extra))
      }
      logger_methods! { error / error_with => Error; warn / warn_with => Warn; info / info_with => Info; debug / debug_with => Debug; trace / trace_with => Trace; }
    }
  }

  macro_rules! kv_str_rpc_mod {
    ($mod_name:ident, $svc:ident, $get_res:ty, $list_res:ty) => {
      pub mod $mod_name {
        use super::*;
        use crate::services::$svc;
        rpc_fns! { $svc;
          get(key: impl AsRef<str>) => "get", &(key.as_ref(),) => $get_res : value -> Option<String>;
          list() => "list_keys", &() => $list_res : keys -> Vec<String>;
        }
      }
    };
  }
  kv_str_rpc_mod!(env, SERVICE_ENV, crate::services::env::EnvGetResponse, crate::services::env::EnvListResponse);
  kv_str_rpc_mod!(variables, SERVICE_VARIABLES, crate::services::variables::VariableGetResponse, crate::services::variables::VariableListKeysResponse);

  /// Isolated key-value storage RPC client (`service = "kv"`).
  pub mod kv {
    use super::*;
    use crate::services::SERVICE_KV;
    use crate::services::kv::{
      KvCasResult, KvCompareAndSwapResponse, KvDeleteManyResponse, KvDeleteResponse, KvExistsResponse, KvGetManyResponse, KvGetResponse, KvGetVersionedResponse, KvIncrementResponse,
      KvListKeysPageResponse, KvListKeysResponse, KvSetEntry, KvVersionedValue,
    };

    struct BorrowedStrSlice<'a, K: AsRef<str>>(&'a [K]);

    impl<K: AsRef<str>> Serialize for BorrowedStrSlice<'_, K> {
      fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for k in self.0 {
          seq.serialize_element(k.as_ref())?;
        }
        seq.end()
      }
    }

    rpc_fns! { SERVICE_KV;
      get(store: impl AsRef<str>, key: impl AsRef<str>) => "get", &(store.as_ref(), key.as_ref()) => KvGetResponse : value -> Option<Vec<u8>>;
      set(store: impl AsRef<str>, key: impl AsRef<str>, value: impl AsRef<[u8]>) => "set", &(store.as_ref(), key.as_ref(), value.as_ref()) => ();
      set_with_ttl(store: impl AsRef<str>, key: impl AsRef<str>, value: impl AsRef<[u8]>, ttl_ms: u64) => "set_with_ttl", &(store.as_ref(), key.as_ref(), value.as_ref(), ttl_ms) => ();
      delete(store: impl AsRef<str>, key: impl AsRef<str>) => "delete", &(store.as_ref(), key.as_ref()) => KvDeleteResponse : deleted -> bool;
      exists(store: impl AsRef<str>, key: impl AsRef<str>) => "exists", &(store.as_ref(), key.as_ref()) => KvExistsResponse : exists -> bool;
      list_keys(store: impl AsRef<str>) => "list_keys", &(store.as_ref(),) => KvListKeysResponse : keys -> Vec<String>;
      list_keys_prefix(store: impl AsRef<str>, prefix: impl AsRef<str>) => "list_keys_prefix", &(store.as_ref(), prefix.as_ref()) => KvListKeysResponse : keys -> Vec<String>;
      list_keys_page(store: impl AsRef<str>, prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>) => "list_keys_page", &(store.as_ref(), prefix, cursor, limit) => KvListKeysPageResponse;
      increment(store: impl AsRef<str>, key: impl AsRef<str>, delta: i64, ttl_ms: Option<u64>) => "increment", &(store.as_ref(), key.as_ref(), delta, ttl_ms) => KvIncrementResponse : value -> i64;
      get_versioned(store: impl AsRef<str>, key: impl AsRef<str>) => "get_versioned", &(store.as_ref(), key.as_ref()) => KvGetVersionedResponse : entry -> Option<KvVersionedValue>;
      compare_and_swap(store: impl AsRef<str>, key: impl AsRef<str>, expected_version: Option<u64>, value: impl AsRef<[u8]>, ttl_ms: Option<u64>) => "compare_and_swap", &(store.as_ref(), key.as_ref(), expected_version, value.as_ref(), ttl_ms) => KvCompareAndSwapResponse : result -> KvCasResult;
      get_many(store: impl AsRef<str>, keys: &[impl AsRef<str>]) => "get_many", &(store.as_ref(), BorrowedStrSlice(keys)) => KvGetManyResponse : values -> Vec<Option<Vec<u8>>>;
      set_many(store: impl AsRef<str>, entries: &[KvSetEntry]) => "set_many", &(store.as_ref(), entries) => ();
      delete_many(store: impl AsRef<str>, keys: &[impl AsRef<str>]) => "delete_many", &(store.as_ref(), BorrowedStrSlice(keys)) => KvDeleteManyResponse : deleted -> u32;
    }

    macro_rules! kv_forward {
      ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        $(pub fn $name(&self, $($arg: $ty),*) -> Result<$ret, String> { $name(&self.store, $($arg),*) })*
      };
    }

    /// Scoped handle for an isolated Cordis key-value store.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct KvStore {
      store: String,
    }

    impl KvStore {
      pub fn open(store: impl Into<String>) -> Self {
        Self { store: store.into() }
      }
      pub fn name(&self) -> &str {
        &self.store
      }
      kv_forward! {
        get(key: impl AsRef<str>) -> Option<Vec<u8>>;
        set(key: impl AsRef<str>, value: impl AsRef<[u8]>) -> ();
        set_with_ttl(key: impl AsRef<str>, value: impl AsRef<[u8]>, ttl_ms: u64) -> ();
        delete(key: impl AsRef<str>) -> bool;
        exists(key: impl AsRef<str>) -> bool;
        list_keys() -> Vec<String>;
        list_keys_prefix(prefix: impl AsRef<str>) -> Vec<String>;
        list_keys_page(prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>) -> KvListKeysPageResponse;
        increment(key: impl AsRef<str>, delta: i64, ttl_ms: Option<u64>) -> i64;
        get_versioned(key: impl AsRef<str>) -> Option<KvVersionedValue>;
        compare_and_swap(key: impl AsRef<str>, expected_version: Option<u64>, value: impl AsRef<[u8]>, ttl_ms: Option<u64>) -> KvCasResult;
        get_many(keys: &[impl AsRef<str>]) -> Vec<Option<Vec<u8>>>;
        set_many(entries: &[KvSetEntry]) -> ();
        delete_many(keys: &[impl AsRef<str>]) -> u32;
      }
      pub fn get_postcard<T: DeserializeOwned>(&self, key: impl AsRef<str>) -> Result<Option<T>, String> {
        self.get(key)?.map(|b| decode_str(&b)).transpose()
      }
      pub fn get_versioned_postcard<T: DeserializeOwned>(&self, key: impl AsRef<str>) -> Result<Option<(T, u64)>, String> {
        self.get_versioned(key)?.map(|e| decode_str(&e.value).map(|v| (v, e.version))).transpose()
      }
      pub fn set_postcard<T: Serialize + ?Sized>(&self, key: impl AsRef<str>, value: &T) -> Result<(), String> {
        with_encoded(value, |bytes| self.set(key, bytes)).map_err(|e| e.to_string())?
      }
      pub fn set_postcard_with_ttl<T: Serialize + ?Sized>(&self, key: impl AsRef<str>, value: &T, ttl_ms: u64) -> Result<(), String> {
        with_encoded(value, |bytes| self.set_with_ttl(key, bytes, ttl_ms)).map_err(|e| e.to_string())?
      }
      pub fn compare_and_swap_postcard<T: Serialize + ?Sized>(&self, key: impl AsRef<str>, expected_version: Option<u64>, value: &T, ttl_ms: Option<u64>) -> Result<KvCasResult, String> {
        with_encoded(value, |bytes| self.compare_and_swap(key, expected_version, bytes, ttl_ms)).map_err(|e| e.to_string())?
      }
      pub fn get_str(&self, key: impl AsRef<str>) -> Result<Option<String>, String> {
        self.get(key)?.map(|b| String::from_utf8(b).map_err(|e| e.to_string())).transpose()
      }
      pub fn set_str(&self, key: impl AsRef<str>, value: impl AsRef<str>) -> Result<(), String> {
        self.set(key, value.as_ref().as_bytes())
      }
    }
  }

  /// HTTP server route registration RPC client (`service = "server"`).
  pub mod server {
    use super::*;
    use crate::services::SERVICE_SERVER;
    use crate::services::server::*;
    pub const METHOD_STREAM_CHUNK: &str = "stream_chunk";
    pub const METHOD_STREAM_CLOSE: &str = "stream_close";
    rpc_fns! { SERVICE_SERVER;
      register_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
      register_streaming_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_streaming_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
      unregister_route(route_id: u64) => "unregister_route", &UnregisterRouteRequest { route_id } => UnregisterRouteResponse : removed -> bool;
    }
    callback_wrappers! { SERVICE_SERVER;
      on on_route(HttpRequestEnvelope) -> HttpResponseEnvelope;
      on on_streaming_route(HttpRequestEnvelope) -> HttpStreamRouteResponse;
      off off_route;
      fixed on_stream_chunk / off_stream_chunk: METHOD_STREAM_CHUNK, (HttpStreamChunkRequest) -> HttpStreamChunkResponse;
      fixed on_stream_close / off_stream_close: METHOD_STREAM_CLOSE, (HttpStreamRouteCloseRequest) -> HttpStreamRouteCloseResponse;
      bind register_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>): (HttpRequestEnvelope) -> HttpResponseEnvelope => register_route(method, path, event_name), on_route;
      bind register_streaming_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>): (HttpRequestEnvelope) -> HttpStreamRouteResponse => register_streaming_route(method, path, event_name), on_streaming_route;
      unbind unregister_route_handler(route_id) => unregister_route;
    }
  }

  /// Server-side rendering RPC client (`service = "ssr"`).
  pub mod ssr {
    use super::*;
    use crate::services::SERVICE_SSR;
    use crate::services::ssr::*;
    rpc_fns! { SERVICE_SSR;
      register_head_hook(event_name: impl AsRef<str>, priority: i32) => "register_head_hook", &(event_name.as_ref(), priority) => RegisterHeadHookResponse : hook_id -> u64;
      unregister_head_hook(hook_id: u64) => "unregister_head_hook", &UnregisterHeadHookRequest { hook_id } => UnregisterHeadHookResponse : removed -> bool;
      register_slot_provider(slot_name: impl AsRef<str>, source: SlotProviderSource, priority: i32) => "register_slot_provider", &RegisterSlotProviderRequest { slot_name: slot_name.as_ref().to_string(), source, priority } => RegisterSlotProviderResponse : slot_id -> u64;
      unregister_slot_provider(slot_id: u64) => "unregister_slot_provider", &UnregisterSlotProviderRequest { slot_id } => UnregisterSlotProviderResponse : removed -> bool;
      render_fragment(req: &RenderFragmentRequest) => "render_fragment", req => RenderFragmentResponse;
      render_template(req: &RenderTemplateRequest) => "render_template", req => RenderTemplateResponse;
    }
    callback_wrappers! { SERVICE_SSR;
      on on_head_hook(String, String) -> Vec<HeadElement>;
      off off_head_hook;
      on on_slot_provider(String, Vec<u8>) -> String;
      off off_slot_provider;
      bind register_head_hook_handler(; event_name: impl AsRef<str>, priority: i32): (String, String) -> Vec<HeadElement> => register_head_hook(event_name, priority), on_head_hook;
      unbind unregister_head_hook_handler(hook_id) => unregister_head_hook;
      bind register_slot_provider_handler(slot_name: impl AsRef<str>; event_name: impl AsRef<str>, priority: i32): (String, Vec<u8>) -> String => register_slot_provider(slot_name, SlotProviderSource::Event(event_name.to_string()), priority), on_slot_provider;
      unbind unregister_slot_provider_handler(slot_id) => unregister_slot_provider;
    }
  }
}

/// Trait implemented by `cordis:plugin@1.0.0` guest plugins.
#[cfg(feature = "runtime")]
pub trait CordisPlugin {
  type Config: serde::de::DeserializeOwned;
  fn apply(config: Self::Config) -> Result<(), String>;
  fn on_event(topic: &str, payload: &[u8]) -> Result<(), String> {
    runtime::dispatch_event(topic, payload)
  }
  fn on_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    runtime::dispatch_call(service, method, payload)
  }
  fn dispose() {
    runtime::run_disposers();
  }
}

#[cfg(feature = "runtime")]
fn decode_plugin_config<T: serde::de::DeserializeOwned>(config_bytes: &[u8]) -> Result<T, GuestError> {
  if config_bytes.is_empty() {
    decode_config_entries(&[])
  } else if let Ok(entries) = decode::<Vec<WasmConfigEntry>>(config_bytes) {
    if entries.is_empty() { decode(config_bytes).or_else(|_| decode_config_entries(&[])) } else { decode_config_entries(&entries).or_else(|entry_err| decode(config_bytes).map_err(|_| entry_err)) }
  } else {
    decode(config_bytes)
  }
}

/// Decodes `apply` bytes into `P::Config` and calls `P::apply`.
#[cfg(feature = "runtime")]
#[doc(hidden)]
pub fn __apply_trait_plugin<P: CordisPlugin>(config_bytes: &[u8]) -> Result<(), String> {
  P::apply(decode_plugin_config(config_bytes).map_err(|e| format!("config decode failed: {e}"))?)
}

/// Native (non-`wasm32`) thread-local plugin test harness for fast `cargo test` suites.
///
/// [`TestHarness`](testing::TestHarness) intercepts all `cordis:plugin/host@1.0.0` capabilities
/// (`subscribe`, `emit`, `provide`, `call`, and `log`) on the current thread, isolates the guest
/// [`runtime`] state for the lifetime of the guard, and restores previous handlers and state on
/// drop (including during panics).
#[cfg(all(not(target_arch = "wasm32"), feature = "runtime"))]
pub mod testing {
  use std::cell::RefCell;
  use std::collections::HashMap;
  use std::rc::Rc;

  use serde::{Serialize, de::DeserializeOwned};

  use crate::codec::{GuestError, decode, encode};
  use crate::host::{CALL, CallHandler, EMIT, EmitHandler, LOG, LogHandler, PROVIDE, ProvideHandler, SUBSCRIBE, SlotGuard, SubscribeHandler, install_slot};
  use crate::runtime::{self, HttpRouteKind, RuntimeStateGuard};
  use crate::services::env::{EnvGetRequest, EnvGetResponse, EnvListResponse};
  use crate::services::kv::{
    KvCasResult, KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetManyRequest,
    KvGetManyResponse, KvGetRequest, KvGetResponse, KvGetVersionedRequest, KvGetVersionedResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPageRequest, KvListKeysPageResponse,
    KvListKeysPrefixRequest, KvListKeysRequest, KvListKeysResponse, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest, KvVersionedValue,
  };
  use crate::services::server::{
    HttpRequestEnvelope, HttpResponseEnvelope, HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse,
    RegisterRouteRequest, RegisterRouteResponse, UnregisterRouteRequest, UnregisterRouteResponse,
  };
  use crate::services::{SERVICE_ENV, SERVICE_KV, SERVICE_SERVER, SERVICE_VARIABLES};
  use crate::{BTreeMap, CordisPlugin, HostLogLevel, String, ToString, Vec, decode_str, encode_str, format};

  /// A host log entry captured by [`TestHarness`].
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct RecordedLog {
    pub level: HostLogLevel,
    pub message: String,
  }

  /// An event emitted via `host::emit` and captured by [`TestHarness`].
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct EmittedEvent {
    pub topic: String,
    pub payload: Vec<u8>,
  }

  impl EmittedEvent {
    /// Decodes the recorded `postcard` payload into `T`.
    pub fn decode<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
      decode(&self.payload)
    }
  }

  /// An HTTP route registered against the built-in `SERVICE_SERVER` mock in [`TestHarness`].
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct RegisteredRoute {
    pub id: u64,
    pub kind: HttpRouteKind,
    pub method: String,
    pub path: String,
    pub event_name: String,
  }

  /// Full response collected from a streaming HTTP route by [`TestHarness::dispatch_http_stream`].
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct StreamedHttpResponse {
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub stream_id: u64,
    pub initial_chunk: Vec<u8>,
    pub chunks: Vec<Vec<u8>>,
    pub body: Vec<u8>,
  }

  /// Constructs a minimal [`HttpRequestEnvelope`] for native HTTP route tests.
  pub fn http_request(method: impl Into<String>, path: impl Into<String>) -> HttpRequestEnvelope {
    let path = path.into();
    HttpRequestEnvelope { method: method.into(), url: path.clone(), path, query: Vec::new(), headers: Vec::new(), params: BTreeMap::new(), body: Vec::new() }
  }

  type MethodMock = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, String>>;
  type ServiceMock = Box<dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String>>;
  type FallbackMock = Box<dyn FnMut(&str, &str, &[u8]) -> Result<Vec<u8>, String>>;
  type SubscribeHook = Box<dyn FnMut(&str) -> Result<(), String>>;
  type EmitHook = Box<dyn FnMut(&str, &[u8]) -> Result<u32, String>>;
  type ProvideHook = Box<dyn FnMut(&str) -> Result<(), String>>;

  #[derive(Default)]
  struct HarnessKvBucket {
    entries: BTreeMap<String, (Vec<u8>, u64)>,
    next_version: u64,
  }

  impl HarnessKvBucket {
    fn put(&mut self, key: String, value: Vec<u8>) -> u64 {
      self.next_version = self.next_version.wrapping_add(1);
      let version = self.next_version;
      self.entries.insert(key, (value, version));
      version
    }
  }

  #[derive(Default)]
  struct HarnessState {
    logs: Vec<RecordedLog>,
    subscriptions: Vec<String>,
    emitted_events: Vec<EmittedEvent>,
    provided_services: Vec<String>,
    routes: Vec<RegisteredRoute>,
    next_route_id: u64,
    kv: HashMap<String, HarnessKvBucket>,
    env: HashMap<String, String>,
    variables: HashMap<String, String>,
    method_mocks: HashMap<(String, String), MethodMock>,
    service_mocks: HashMap<String, ServiceMock>,
    call_fallback: Option<FallbackMock>,
    subscribe_hook: Option<SubscribeHook>,
    emit_hook: Option<EmitHook>,
    provide_hook: Option<ProvideHook>,
  }

  struct RestoreMapEntry<K: Eq + std::hash::Hash, V> {
    state: Rc<RefCell<HarnessState>>,
    select: fn(&mut HarnessState) -> &mut HashMap<K, V>,
    key: Option<K>,
    val: Option<V>,
  }

  impl<K: Eq + std::hash::Hash, V> Drop for RestoreMapEntry<K, V> {
    fn drop(&mut self) {
      if let (Some(k), Some(v)) = (self.key.take(), self.val.take()) {
        (self.select)(&mut self.state.borrow_mut()).entry(k).or_insert(v);
      }
    }
  }

  struct RestoreOpt<V> {
    state: Rc<RefCell<HarnessState>>,
    select: fn(&mut HarnessState) -> &mut Option<V>,
    val: Option<V>,
  }

  impl<V> Drop for RestoreOpt<V> {
    fn drop(&mut self) {
      if let Some(v) = self.val.take() {
        (self.select)(&mut self.state.borrow_mut()).get_or_insert(v);
      }
    }
  }

  fn handle_builtin_server_call(state: &Rc<RefCell<HarnessState>>, method: &str, payload: &[u8]) -> Option<Result<Vec<u8>, String>> {
    match method {
      "register_route" | "register_streaming_route" => {
        let kind = if method == "register_streaming_route" { HttpRouteKind::Streaming } else { HttpRouteKind::Buffered };
        let req: RegisterRouteRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let route_id = {
          let mut st = state.borrow_mut();
          st.next_route_id = st.next_route_id.checked_add(1).unwrap_or(1);
          let id = st.next_route_id;
          st.routes.push(RegisteredRoute { id, kind, method: req.method, path: req.path, event_name: req.event_name });
          id
        };
        Some(encode_str(&RegisterRouteResponse { route_id }))
      }
      "unregister_route" => {
        let req: UnregisterRouteRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let removed = {
          let mut st = state.borrow_mut();
          let before = st.routes.len();
          st.routes.retain(|r| r.id != req.route_id);
          st.routes.len() != before
        };
        Some(encode_str(&UnregisterRouteResponse { removed }))
      }
      _ => None,
    }
  }

  fn handle_builtin_str_map_call(map: &HashMap<String, String>, method: &str, payload: &[u8]) -> Option<Result<Vec<u8>, String>> {
    match method {
      "get" => {
        let req: EnvGetRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        Some(encode_str(&EnvGetResponse { value: map.get(&req.key).cloned() }))
      }
      "list_keys" => {
        let mut keys: Vec<String> = map.keys().cloned().collect();
        keys.sort();
        Some(encode_str(&EnvListResponse { keys }))
      }
      _ => None,
    }
  }

  fn handle_builtin_kv_call(state: &Rc<RefCell<HarnessState>>, method: &str, payload: &[u8]) -> Option<Result<Vec<u8>, String>> {
    use core::ops::Bound;
    match method {
      "get" => {
        let req: KvGetRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let value = state.borrow().kv.get(&req.store).and_then(|bucket| bucket.entries.get(&req.key)).map(|(v, _)| v.clone());
        Some(encode_str(&KvGetResponse { value }))
      }
      "set" => {
        let req: KvSetRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        state.borrow_mut().kv.entry(req.store).or_default().put(req.key, req.value);
        Some(encode_str(&()))
      }
      "set_with_ttl" => {
        let req: KvSetWithTtlRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let mut st = state.borrow_mut();
        if req.ttl_ms == 0 {
          if let Some(bucket) = st.kv.get_mut(&req.store) {
            bucket.entries.remove(&req.key);
          }
        } else {
          st.kv.entry(req.store).or_default().put(req.key, req.value);
        }
        Some(encode_str(&()))
      }
      "delete" => {
        let req: KvDeleteRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let deleted = state.borrow_mut().kv.get_mut(&req.store).and_then(|bucket| bucket.entries.remove(&req.key)).is_some();
        Some(encode_str(&KvDeleteResponse { deleted }))
      }
      "exists" => {
        let req: KvExistsRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let exists = state.borrow().kv.get(&req.store).is_some_and(|bucket| bucket.entries.contains_key(&req.key));
        Some(encode_str(&KvExistsResponse { exists }))
      }
      "list_keys" => {
        let req: KvListKeysRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let keys: Vec<String> = state.borrow().kv.get(&req.store).map(|bucket| bucket.entries.keys().cloned().collect()).unwrap_or_default();
        Some(encode_str(&KvListKeysResponse { keys }))
      }
      "list_keys_prefix" => {
        let req: KvListKeysPrefixRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let keys: Vec<String> = state.borrow().kv.get(&req.store).map(|bucket| bucket.entries.keys().filter(|k| k.starts_with(req.prefix.as_str())).cloned().collect()).unwrap_or_default();
        Some(encode_str(&KvListKeysResponse { keys }))
      }
      "list_keys_page" => {
        let req: KvListKeysPageRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        if req.limit == Some(0) {
          return Some(encode_str(&KvListKeysPageResponse { keys: Vec::new(), next_cursor: None }));
        }
        let st = state.borrow();
        let Some(bucket) = st.kv.get(&req.store) else {
          return Some(encode_str(&KvListKeysPageResponse { keys: Vec::new(), next_cursor: None }));
        };
        let pfx = req.prefix.as_deref().filter(|p| !p.is_empty());
        let start = match (req.cursor.as_deref(), pfx) {
          (Some(c), Some(p)) if c >= p => Bound::Excluded(c),
          (Some(_), Some(p)) => Bound::Included(p),
          (Some(c), None) => Bound::Excluded(c),
          (None, Some(p)) => Bound::Included(p),
          (None, None) => Bound::Unbounded,
        };
        let mut keys = Vec::new();
        let mut has_more = false;
        let max_items = req.limit.map(|l| l as usize);
        for (k, _) in bucket.entries.range::<str, _>((start, Bound::Unbounded)) {
          if let Some(p) = pfx
            && !k.starts_with(p)
          {
            break;
          }
          if max_items.is_some_and(|lim| keys.len() >= lim) {
            has_more = true;
            break;
          }
          keys.push(k.clone());
        }
        let next_cursor = if has_more { keys.last().cloned() } else { None };
        Some(encode_str(&KvListKeysPageResponse { keys, next_cursor }))
      }
      "increment" => {
        let req: KvIncrementRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let mut st = state.borrow_mut();
        let current = match st.kv.get(&req.store).and_then(|bucket| bucket.entries.get(&req.key)) {
          Some((bytes, _)) => {
            let s = match core::str::from_utf8(bytes) {
              Ok(s) => s,
              Err(_) => return Some(Err(String::from("kv value is not a valid UTF-8 integer"))),
            };
            match s.trim().parse::<i64>() {
              Ok(val) => val,
              Err(_) => return Some(Err(String::from("kv value is not a valid i64 integer"))),
            }
          }
          None => 0,
        };
        let Some(next) = current.checked_add(req.delta) else {
          return Some(Err(String::from("kv increment overflow")));
        };
        if req.ttl_ms == Some(0) {
          if let Some(bucket) = st.kv.get_mut(&req.store) {
            bucket.entries.remove(&req.key);
          }
        } else {
          st.kv.entry(req.store).or_default().put(req.key, next.to_string().into_bytes());
        }
        Some(encode_str(&KvIncrementResponse { value: next }))
      }
      "get_versioned" => {
        let req: KvGetVersionedRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let entry = state.borrow().kv.get(&req.store).and_then(|bucket| bucket.entries.get(&req.key)).map(|(v, ver)| KvVersionedValue { value: v.clone(), version: *ver });
        Some(encode_str(&KvGetVersionedResponse { entry }))
      }
      "compare_and_swap" => {
        let req: KvCompareAndSwapRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let mut st = state.borrow_mut();
        let bucket = st.kv.entry(req.store).or_default();
        let current_version = bucket.entries.get(&req.key).map(|(_, ver)| *ver);
        let result = if current_version != req.expected_version {
          KvCasResult::Conflict { current_version }
        } else if req.ttl_ms == Some(0) {
          bucket.entries.remove(&req.key);
          bucket.next_version = bucket.next_version.wrapping_add(1);
          KvCasResult::Swapped { version: bucket.next_version }
        } else {
          let version = bucket.put(req.key, req.value);
          KvCasResult::Swapped { version }
        };
        Some(encode_str(&KvCompareAndSwapResponse { result }))
      }
      "get_many" => {
        let req: KvGetManyRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let st = state.borrow();
        let values = match st.kv.get(&req.store) {
          Some(bucket) => req.keys.iter().map(|k| bucket.entries.get(k).map(|(v, _)| v.clone())).collect(),
          None => vec![None; req.keys.len()],
        };
        Some(encode_str(&KvGetManyResponse { values }))
      }
      "set_many" => {
        let req: KvSetManyRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let mut st = state.borrow_mut();
        let bucket = st.kv.entry(req.store).or_default();
        for entry in req.entries {
          if entry.ttl_ms == Some(0) {
            bucket.entries.remove(&entry.key);
          } else {
            bucket.put(entry.key, entry.value);
          }
        }
        Some(encode_str(&()))
      }
      "delete_many" => {
        let req: KvDeleteManyRequest = match decode_str(payload) {
          Ok(r) => r,
          Err(e) => return Some(Err(e)),
        };
        let mut st = state.borrow_mut();
        let deleted = match st.kv.get_mut(&req.store) {
          Some(bucket) => req.keys.iter().filter(|k| bucket.entries.remove(k.as_str()).is_some()).count(),
          None => 0,
        };
        Some(encode_str(&KvDeleteManyResponse { deleted: u32::try_from(deleted).unwrap_or(u32::MAX) }))
      }
      _ => None,
    }
  }

  fn dispatch_mock_call(state: &Rc<RefCell<HarnessState>>, service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    let key = (service.to_string(), method.to_string());
    let method_entry = state.borrow_mut().method_mocks.remove_entry(&key);
    if let Some((k, handler)) = method_entry {
      let mut guard = RestoreMapEntry { state: Rc::clone(state), select: |s| &mut s.method_mocks, key: Some(k), val: Some(handler) };
      return (guard.val.as_mut().expect("present"))(payload);
    }
    let service_entry = state.borrow_mut().service_mocks.remove_entry(service);
    if let Some((k, handler)) = service_entry {
      let mut guard = RestoreMapEntry { state: Rc::clone(state), select: |s| &mut s.service_mocks, key: Some(k), val: Some(handler) };
      return (guard.val.as_mut().expect("present"))(method, payload);
    }
    if let Some(res) = match service {
      SERVICE_SERVER => handle_builtin_server_call(state, method, payload),
      SERVICE_KV => handle_builtin_kv_call(state, method, payload),
      SERVICE_ENV => handle_builtin_str_map_call(&state.borrow().env, method, payload),
      SERVICE_VARIABLES => handle_builtin_str_map_call(&state.borrow().variables, method, payload),
      _ => None,
    } {
      return res;
    }
    let fallback = state.borrow_mut().call_fallback.take();
    if let Some(handler) = fallback {
      let mut guard = RestoreOpt { state: Rc::clone(state), select: |s| &mut s.call_fallback, val: Some(handler) };
      return (guard.val.as_mut().expect("present"))(service, method, payload);
    }
    Err(format!("no mock handler registered for service \"{service}\" method \"{method}\""))
  }

  fn pattern_has_wildcard(pattern: &str) -> bool {
    pattern.split('/').any(|s| s.starts_with('*'))
  }

  fn match_path_pattern(pattern: &str, path: &str) -> Option<Vec<(String, String)>> {
    let mut pat_iter = pattern.split('/').filter(|s| !s.is_empty());
    let mut path_iter = path.split('/').filter(|s| !s.is_empty());
    let mut params = Vec::new();
    for pat in &mut pat_iter {
      if let Some(name) = pat.strip_prefix('*') {
        if !name.is_empty() {
          let tail = path_iter.collect::<Vec<_>>().join("/");
          params.push((name.to_string(), tail));
        }
        return Some(params);
      }
      let actual = path_iter.next()?;
      if let Some(name) = pat.strip_prefix(':') {
        if name.is_empty() {
          return None;
        }
        params.push((name.to_string(), actual.to_string()));
      } else if pat != actual {
        return None;
      }
    }
    path_iter.next().is_none().then_some(params)
  }

  /// Thread-local RAII test harness for running Cordis guest plugins natively under `cargo test`.
  ///
  /// While alive, `TestHarness` intercepts all `host::*` capabilities on the current thread and
  /// isolates the guest runtime state. Dropping the harness runs any remaining guest disposers
  /// while the mock host hooks are still active, then restores the previous runtime state and
  /// host handlers—even if a test panics.
  ///
  /// # Example
  ///
  /// ```
  /// use cordis_package_sdk::prelude::*;
  /// use cordis_package_sdk::testing::TestHarness;
  ///
  /// let harness = TestHarness::new();
  /// on::<String, _>("greet", |name| {
  ///   info(&format!("hello {name}"));
  ///   emit("greeted", &name).map_err(|e| e.to_string())?;
  ///   Ok(())
  /// })
  /// .unwrap();
  ///
  /// harness.dispatch_event("greet", &"world").unwrap();
  /// assert_eq!(harness.subscriptions(), vec!["greet"]);
  /// assert_eq!(harness.logs().len(), 1);
  /// assert_eq!(harness.emitted_events()[0].decode::<String>().unwrap(), "world");
  /// ```
  pub struct TestHarness {
    state: Rc<RefCell<HarnessState>>,
    // Drop order matters: `_runtime_guard` drops first so `run_disposers()` can still call
    // host hooks, followed by restoring the previous host slot handlers.
    _runtime_guard: RuntimeStateGuard,
    _call_guard: SlotGuard<CallHandler>,
    _log_guard: SlotGuard<LogHandler>,
    _subscribe_guard: SlotGuard<SubscribeHandler>,
    _emit_guard: SlotGuard<EmitHandler>,
    _provide_guard: SlotGuard<ProvideHandler>,
  }

  impl Default for TestHarness {
    fn default() -> Self {
      Self::new()
    }
  }

  impl TestHarness {
    /// Creates and activates a new thread-local test harness with fresh guest runtime state.
    pub fn new() -> Self {
      let state = Rc::new(RefCell::new(HarnessState::default()));
      let runtime_guard = RuntimeStateGuard::enter_fresh();

      let call_state = Rc::clone(&state);
      let call_guard = install_slot(&CALL, Rc::new(move |service, method, payload| dispatch_mock_call(&call_state, service, method, payload)));

      let log_state = Rc::clone(&state);
      let log_guard = install_slot(
        &LOG,
        Rc::new(move |level, message| {
          log_state.borrow_mut().logs.push(RecordedLog { level, message: message.to_string() });
        }),
      );

      let sub_state = Rc::clone(&state);
      let subscribe_guard = install_slot(
        &SUBSCRIBE,
        Rc::new(move |topic| {
          let hook = sub_state.borrow_mut().subscribe_hook.take();
          if let Some(hook) = hook {
            let mut guard = RestoreOpt { state: Rc::clone(&sub_state), select: |s| &mut s.subscribe_hook, val: Some(hook) };
            (guard.val.as_mut().expect("present"))(topic)?;
          }
          sub_state.borrow_mut().subscriptions.push(topic.to_string());
          Ok(())
        }),
      );

      let emit_state = Rc::clone(&state);
      let emit_guard = install_slot(
        &EMIT,
        Rc::new(move |topic, payload| {
          let hook = emit_state.borrow_mut().emit_hook.take();
          let res = if let Some(hook) = hook {
            let mut guard = RestoreOpt { state: Rc::clone(&emit_state), select: |s| &mut s.emit_hook, val: Some(hook) };
            (guard.val.as_mut().expect("present"))(topic, payload)?
          } else {
            let count = emit_state.borrow().subscriptions.iter().filter(|t| t.as_str() == topic).count();
            u32::try_from(count).unwrap_or(u32::MAX)
          };
          emit_state.borrow_mut().emitted_events.push(EmittedEvent { topic: topic.to_string(), payload: payload.to_vec() });
          Ok(res)
        }),
      );

      let provide_state = Rc::clone(&state);
      let provide_guard = install_slot(
        &PROVIDE,
        Rc::new(move |service| {
          let hook = provide_state.borrow_mut().provide_hook.take();
          if let Some(hook) = hook {
            let mut guard = RestoreOpt { state: Rc::clone(&provide_state), select: |s| &mut s.provide_hook, val: Some(hook) };
            (guard.val.as_mut().expect("present"))(service)?;
          }
          provide_state.borrow_mut().provided_services.push(service.to_string());
          Ok(())
        }),
      );

      Self { state, _runtime_guard: runtime_guard, _call_guard: call_guard, _log_guard: log_guard, _subscribe_guard: subscribe_guard, _emit_guard: emit_guard, _provide_guard: provide_guard }
    }

    /// Seeds an environment variable in the built-in `SERVICE_ENV` fake.
    pub fn set_env(&self, key: impl Into<String>, value: impl Into<String>) -> &Self {
      self.state.borrow_mut().env.insert(key.into(), value.into());
      self
    }

    /// Seeds a runtime variable in the built-in `SERVICE_VARIABLES` fake.
    pub fn set_variable(&self, key: impl Into<String>, value: impl Into<String>) -> &Self {
      self.state.borrow_mut().variables.insert(key.into(), value.into());
      self
    }

    /// Seeds a raw byte value in the built-in `SERVICE_KV` fake.
    pub fn kv_set(&self, store: impl Into<String>, key: impl Into<String>, value: impl Into<Vec<u8>>) -> &Self {
      self.state.borrow_mut().kv.entry(store.into()).or_default().put(key.into(), value.into());
      self
    }

    /// Reads a raw byte value from the built-in `SERVICE_KV` fake.
    pub fn kv_get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
      self.state.borrow().kv.get(store).and_then(|bucket| bucket.entries.get(key)).map(|(v, _)| v.clone())
    }

    /// Registers a typed `postcard` mock handler for a specific `(service, method)` host call.
    pub fn mock_method<Req, Res, F>(&self, service: impl Into<String>, method: impl Into<String>, mut handler: F) -> &Self
    where
      Req: DeserializeOwned + 'static,
      Res: Serialize + 'static,
      F: FnMut(Req) -> Result<Res, String> + 'static,
    {
      self.mock_method_raw(service, method, move |payload| encode_str(&handler(decode_str(payload)?)?))
    }

    /// Registers a raw-byte mock handler for a specific `(service, method)` host call.
    pub fn mock_method_raw<F>(&self, service: impl Into<String>, method: impl Into<String>, handler: F) -> &Self
    where
      F: FnMut(&[u8]) -> Result<Vec<u8>, String> + 'static,
    {
      self.state.borrow_mut().method_mocks.insert((service.into(), method.into()), Box::new(handler));
      self
    }

    /// Registers a raw-byte mock handler for all methods on `service`.
    ///
    /// Method-specific mocks registered via [`Self::mock_method`] or [`Self::mock_method_raw`]
    /// take precedence over service-wide mocks.
    pub fn mock_service_raw<F>(&self, service: impl Into<String>, handler: F) -> &Self
    where
      F: FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + 'static,
    {
      self.state.borrow_mut().service_mocks.insert(service.into(), Box::new(handler));
      self
    }

    /// Registers a catch-all fallback handler for any unmocked `host::call`.
    pub fn mock_call_fallback<F>(&self, handler: F) -> &Self
    where
      F: FnMut(&str, &str, &[u8]) -> Result<Vec<u8>, String> + 'static,
    {
      self.state.borrow_mut().call_fallback = Some(Box::new(handler));
      self
    }

    /// Installs a custom hook invoked on `host::subscribe` before recording the subscription.
    pub fn on_subscribe<F>(&self, handler: F) -> &Self
    where
      F: FnMut(&str) -> Result<(), String> + 'static,
    {
      self.state.borrow_mut().subscribe_hook = Some(Box::new(handler));
      self
    }

    /// Installs a custom hook invoked on `host::emit` to customize its return value or error.
    pub fn on_emit<F>(&self, handler: F) -> &Self
    where
      F: FnMut(&str, &[u8]) -> Result<u32, String> + 'static,
    {
      self.state.borrow_mut().emit_hook = Some(Box::new(handler));
      self
    }

    /// Installs a custom hook invoked on `host::provide` before recording the service.
    pub fn on_provide<F>(&self, handler: F) -> &Self
    where
      F: FnMut(&str) -> Result<(), String> + 'static,
    {
      self.state.borrow_mut().provide_hook = Some(Box::new(handler));
      self
    }

    /// Returns all host logs captured so far.
    pub fn logs(&self) -> Vec<RecordedLog> {
      self.state.borrow().logs.clone()
    }

    /// Clears all captured host logs.
    pub fn clear_logs(&self) {
      self.state.borrow_mut().logs.clear();
    }

    /// Returns all topics subscribed via `host::subscribe` in registration order.
    pub fn subscriptions(&self) -> Vec<String> {
      self.state.borrow().subscriptions.clone()
    }

    /// Returns all events emitted via `host::emit` in emission order.
    pub fn emitted_events(&self) -> Vec<EmittedEvent> {
      self.state.borrow().emitted_events.clone()
    }

    /// Returns all emitted events matching `topic` in emission order.
    pub fn emitted_events_for(&self, topic: &str) -> Vec<EmittedEvent> {
      self.state.borrow().emitted_events.iter().filter(|e| e.topic == topic).cloned().collect()
    }

    /// Clears all captured emitted events.
    pub fn clear_emitted_events(&self) {
      self.state.borrow_mut().emitted_events.clear();
    }

    /// Returns all services registered via `host::provide` in registration order.
    pub fn provided_services(&self) -> Vec<String> {
      self.state.borrow().provided_services.clone()
    }

    /// Returns all HTTP routes currently registered with the built-in `SERVICE_SERVER` mock.
    pub fn routes(&self) -> Vec<RegisteredRoute> {
      self.state.borrow().routes.clone()
    }

    /// Runs [`CordisPlugin::apply`] with a typed configuration value.
    pub fn apply_plugin<P: CordisPlugin>(&self, config: P::Config) -> Result<(), String> {
      P::apply(config)
    }

    /// Decodes raw `postcard` / config-entry bytes and runs [`CordisPlugin::apply`].
    pub fn apply_plugin_bytes<P: CordisPlugin>(&self, config_bytes: &[u8]) -> Result<(), String> {
      crate::__apply_trait_plugin::<P>(config_bytes)
    }

    /// Runs [`CordisPlugin::dispose`].
    pub fn dispose_plugin<P: CordisPlugin>(&self) {
      P::dispose();
    }

    /// Runs all registered runtime disposers and drops any active managed streams.
    pub fn dispose(&self) {
      runtime::run_disposers();
    }

    /// Dispatches a raw incoming event to registered guest event handlers.
    pub fn dispatch_event_raw(&self, topic: &str, payload: &[u8]) -> Result<(), String> {
      runtime::dispatch_event(topic, payload)
    }

    /// Encodes `value` with `postcard` and dispatches an incoming event to guest handlers.
    pub fn dispatch_event<T: Serialize + ?Sized>(&self, topic: &str, value: &T) -> Result<(), String> {
      let bytes = encode(value).map_err(|e| e.to_string())?;
      runtime::dispatch_event(topic, &bytes)
    }

    /// Encodes `value` with `postcard` and dispatches an incoming event via [`CordisPlugin::on_event`].
    pub fn dispatch_plugin_event<P: CordisPlugin, T: Serialize + ?Sized>(&self, topic: &str, value: &T) -> Result<(), String> {
      let bytes = encode(value).map_err(|e| e.to_string())?;
      P::on_event(topic, &bytes)
    }

    /// Dispatches a raw incoming service RPC call to guest callbacks or service handlers.
    pub fn dispatch_call_raw(&self, service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
      runtime::dispatch_call(service, method, payload)
    }

    /// Dispatches a typed `postcard` incoming service RPC call to guest handlers.
    pub fn dispatch_call<Req: Serialize + ?Sized, Res: DeserializeOwned>(&self, service: &str, method: &str, req: &Req) -> Result<Res, String> {
      let bytes = encode_str(req)?;
      let resp = runtime::dispatch_call(service, method, &bytes)?;
      decode_str(&resp)
    }

    /// Dispatches a typed `postcard` incoming service RPC call via [`CordisPlugin::on_call`].
    pub fn dispatch_plugin_call<P: CordisPlugin, Req: Serialize + ?Sized, Res: DeserializeOwned>(&self, service: &str, method: &str, req: &Req) -> Result<Res, String> {
      let bytes = encode_str(req)?;
      let resp = P::on_call(service, method, &bytes)?;
      decode_str(&resp)
    }

    fn resolve_route_for_method(
      routes: &[RegisteredRoute], kind: HttpRouteKind, target_path: &str, req: &HttpRequestEnvelope, match_method: impl Fn(&str) -> bool,
    ) -> Option<(String, HttpRequestEnvelope)> {
      if let Some(route) = routes.iter().find(|r| r.kind == kind && match_method(&r.method) && r.path == target_path) {
        return Some((route.event_name.clone(), req.clone()));
      }
      for want_wildcard in [false, true] {
        for route in routes.iter().filter(|r| r.kind == kind && match_method(&r.method) && pattern_has_wildcard(&r.path) == want_wildcard) {
          if let Some(matched_params) = match_path_pattern(&route.path, target_path) {
            let mut cloned = req.clone();
            for (k, v) in matched_params {
              cloned.params.entry(k).or_insert(v);
            }
            return Some((route.event_name.clone(), cloned));
          }
        }
      }
      None
    }

    fn resolve_route(&self, kind: HttpRouteKind, req: &HttpRequestEnvelope) -> Result<(String, HttpRequestEnvelope), String> {
      let target_path = if req.path.is_empty() { req.url.split('?').next().unwrap_or("") } else { req.path.as_str() };
      let routes = self.state.borrow();
      if let Some(matched) = Self::resolve_route_for_method(&routes.routes, kind, target_path, req, |m| m.eq_ignore_ascii_case(&req.method))
        .or_else(|| Self::resolve_route_for_method(&routes.routes, kind, target_path, req, |m| m.eq_ignore_ascii_case("ALL")))
      {
        return Ok(matched);
      }
      let kind_label = match kind {
        HttpRouteKind::Buffered => "buffered",
        HttpRouteKind::Streaming => "streaming",
      };
      Err(format!("no {kind_label} HTTP route registered for {} {target_path}", req.method))
    }

    /// Dispatches a simulated HTTP request to a registered buffered route.
    pub fn dispatch_http(&self, req: &HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> {
      let (event_name, matched_req) = self.resolve_route(HttpRouteKind::Buffered, req)?;
      self.dispatch_call(SERVICE_SERVER, &event_name, &matched_req)
    }

    /// Opens a simulated streaming HTTP request on a registered streaming route without pulling chunks.
    pub fn open_http_stream(&self, req: &HttpRequestEnvelope) -> Result<HttpStreamRouteResponse, String> {
      let (event_name, matched_req) = self.resolve_route(HttpRouteKind::Streaming, req)?;
      self.dispatch_call(SERVICE_SERVER, &event_name, &matched_req)
    }

    /// Pulls a single chunk from an active streaming HTTP response managed by the guest runtime.
    pub fn pull_http_stream_chunk(&self, stream_id: u64, max_bytes: Option<u32>) -> Result<HttpStreamChunkResponse, String> {
      self.dispatch_call(SERVICE_SERVER, crate::rpc::server::METHOD_STREAM_CHUNK, &HttpStreamChunkRequest { stream_id, max_bytes })
    }

    /// Closes an active streaming HTTP response managed by the guest runtime.
    pub fn close_http_stream(&self, stream_id: u64) -> Result<bool, String> {
      let resp: HttpStreamRouteCloseResponse = self.dispatch_call(SERVICE_SERVER, crate::rpc::server::METHOD_STREAM_CLOSE, &HttpStreamRouteCloseRequest { stream_id })?;
      Ok(resp.closed)
    }

    /// Dispatches a simulated HTTP request to a registered streaming route and pulls all chunks
    /// until `eof`, using `max_chunk_bytes` as the per-pull budget.
    pub fn dispatch_http_stream(&self, req: &HttpRequestEnvelope, max_chunk_bytes: Option<u32>) -> Result<StreamedHttpResponse, String> {
      const MAX_CONSECUTIVE_EMPTY_PULLS: usize = 64;

      let open = self.open_http_stream(req)?;
      let mut chunks = Vec::new();
      let mut body = open.initial_chunk.clone();
      let mut empty_pulls = 0usize;

      if !open.eof {
        loop {
          let resp = self.pull_http_stream_chunk(open.stream_id, max_chunk_bytes)?;
          if resp.chunk.is_empty() && !resp.eof {
            empty_pulls += 1;
            if empty_pulls > MAX_CONSECUTIVE_EMPTY_PULLS {
              let _ = self.close_http_stream(open.stream_id);
              return Err(String::from("streaming HTTP route exceeded maximum consecutive empty non-EOF pulls"));
            }
          } else {
            empty_pulls = 0;
          }
          if !resp.chunk.is_empty() {
            body.extend_from_slice(&resp.chunk);
            chunks.push(resp.chunk);
          }
          if resp.eof {
            break;
          }
        }
      }

      Ok(StreamedHttpResponse { status: open.status, status_text: open.status_text, headers: open.headers, stream_id: open.stream_id, initial_chunk: open.initial_chunk, chunks, body })
    }
  }
}

/// Convenient prelude re-exporting commonly used SDK items.
#[cfg(feature = "runtime")]
pub mod prelude {
  pub use crate::{
    ConfigFieldSchema, ConfigFieldType, ConfigSchema, CordisPlugin, DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, Deserialize, GuestError, HostLogLevel, HttpNext, HttpRequestEnvelope,
    HttpRequestStream, HttpResponseEnvelope, HttpResponseStream, HttpRouteKind, HttpRouter, HttpStreamBody, HttpStreamProducer, KvStore, Logger, MAX_CONFIG_DECODE_DEPTH, MAX_WIRE_PAYLOAD_BYTES,
    SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, Serialize, ServiceRouter, String, ToString, Vec, WasmConfigEntry,
    WasmConfigField, WasmConfigValue, WireConfigValue, call, call_raw, config_entry_str, debug, decode, decode_bounded, decode_bounded_with_depth, decode_config_entries, emit, emit_raw, encode,
    encode_bounded, env, error, export_plugin, format, fs, http, info, kv, log, logger, on, on_dispose, on_raw, plugin, provide, register_callback, register_callback_raw, rpc, server, ssr, timer,
    trace, unregister_callback, variables, vec, warn,
  };
}

/// Exports a [`CordisPlugin`] trait implementation for `cordis:plugin@1.0.0`.
#[cfg(feature = "runtime")]
#[macro_export]
macro_rules! export_plugin {
  ($plugin:ty) => {
    #[cfg(target_arch = "wasm32")]
    mod __cordis_plugin_export {
      use super::*;
      struct __CordisGuest;
      impl $crate::wit::exports::cordis::plugin::guest::Guest for __CordisGuest {
        fn apply(config: $crate::Vec<u8>) -> Result<(), $crate::String> { $crate::__apply_trait_plugin::<$plugin>(&config) }
        fn on_event(topic: $crate::String, payload: $crate::Vec<u8>) -> Result<(), $crate::String> { <$plugin as $crate::CordisPlugin>::on_event(&topic, &payload) }
        fn on_call(service: $crate::String, method: $crate::String, payload: $crate::Vec<u8>) -> Result<$crate::Vec<u8>, $crate::String> {
          <$plugin as $crate::CordisPlugin>::on_call(&service, &method, &payload)
        }
        fn dispose() { <$plugin as $crate::CordisPlugin>::dispose(); }
      }
      $crate::wit::export_wit_plugin!(__CordisGuest with_types_in $crate::wit);
    }
  };
}

/// Exports a function-based Cordis WASM plugin for `cordis:plugin@1.0.0`.
#[cfg(feature = "runtime")]
#[macro_export]
macro_rules! plugin {
  ($config:ty, $apply:expr) => {
    struct __CordisFnPlugin;
    impl $crate::CordisPlugin for __CordisFnPlugin {
      type Config = $config;
      fn apply(config: Self::Config) -> Result<(), $crate::String> {
        let f: fn($config) -> Result<(), $crate::String> = $apply;
        f(config)
      }
    }
    $crate::export_plugin!(__CordisFnPlugin);
  };
}
