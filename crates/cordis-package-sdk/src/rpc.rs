//! Typed binary `postcard` RPC client wrappers for built-in Cordis host services
//! over `cordis:plugin@1.0.0` `host.call`.

use crate::codec::{decode, encode};
use crate::runtime::call_raw;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Serialize, de::DeserializeOwned};

fn rpc<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, String> {
  let payload = encode(req).map_err(|e| e.to_string())?;
  let reply = call_raw(service, method, &payload)?;
  decode(&reply).map_err(|e| e.to_string())
}

fn rpc_void<Req: Serialize + ?Sized>(service: &str, method: &str, req: &Req) -> Result<(), String> {
  let payload = encode(req).map_err(|e| e.to_string())?;
  let _ = call_raw(service, method, &payload)?;
  Ok(())
}

macro_rules! rpc_fn {
  ($service:expr, $name:ident ($($arg:ident : $ty:ty),* $(,)?) => $method:literal, $req:expr => ()) => {
    pub fn $name($($arg: $ty),*) -> Result<(), String> {
      rpc_void($service, $method, $req)
    }
  };
  ($service:expr, $name:ident ($($arg:ident : $ty:ty),* $(,)?) => $method:literal, $req:expr => $res:ty : $field:ident -> $out:ty) => {
    pub fn $name($($arg: $ty),*) -> Result<$out, String> {
      let resp: $res = rpc($service, $method, $req)?;
      Ok(resp.$field)
    }
  };
  ($service:expr, $name:ident ($($arg:ident : $ty:ty),* $(,)?) => $method:literal, $req:expr => $res:ty) => {
    pub fn $name($($arg: $ty),*) -> Result<$res, String> {
      rpc($service, $method, $req)
    }
  };
}

/// Zero-copy borrowed request frames serialized identically to their owned `postcard` wire structs.
#[doc(hidden)]
pub mod __borrowed {
  use serde::Serialize;

  #[derive(Serialize)]
  pub struct PathReq<'a> {
    pub path: &'a str,
  }
  #[derive(Serialize)]
  pub struct WriteFileReq<'a> {
    pub path: &'a str,
    pub data: &'a [u8],
  }
  #[derive(Serialize)]
  pub struct MkdirReq<'a> {
    pub path: &'a str,
    pub recursive: bool,
  }
  #[derive(Serialize)]
  pub struct RemoveReq<'a> {
    pub path: &'a str,
    pub recursive: bool,
    pub force: bool,
  }
  #[derive(Serialize)]
  pub struct RenameReq<'a> {
    pub from: &'a str,
    pub to: &'a str,
  }
  #[derive(Serialize)]
  pub struct HttpRequestRef<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
    pub timeout_ms: Option<u64>,
  }
  #[derive(Serialize)]
  pub struct HttpStreamWriteReq<'a> {
    pub stream_id: u64,
    pub chunk: &'a [u8],
  }
  #[derive(Serialize)]
  pub struct NamedTimerReq<'a> {
    pub name: &'a str,
  }
  #[derive(Serialize)]
  pub struct EnvGetReq<'a> {
    pub key: &'a str,
  }
  #[derive(Serialize)]
  pub struct KvStoreReq<'a> {
    pub store: &'a str,
  }
  #[derive(Serialize)]
  pub struct KvStoreKeyReq<'a> {
    pub store: &'a str,
    pub key: &'a str,
  }
  #[derive(Serialize)]
  pub struct KvSetReq<'a> {
    pub store: &'a str,
    pub key: &'a str,
    pub value: &'a [u8],
  }
  #[derive(Serialize)]
  pub struct KvSetWithTtlReq<'a> {
    pub store: &'a str,
    pub key: &'a str,
    pub value: &'a [u8],
    pub ttl_ms: u64,
  }
  #[derive(Serialize)]
  pub struct KvIncrementReq<'a> {
    pub store: &'a str,
    pub key: &'a str,
    pub delta: i64,
    pub ttl_ms: Option<u64>,
  }
  #[derive(Serialize)]
  pub struct VariableGetReq<'a> {
    pub key: &'a str,
  }
  #[derive(Serialize)]
  pub struct RegisterRouteReq<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub event_name: &'a str,
  }
  #[derive(Serialize)]
  pub struct RegisterHeadHookReq<'a> {
    pub event_name: &'a str,
    pub priority: i32,
  }
  #[derive(Serialize)]
  pub enum BorrowedSlotProviderSource<'a> {
    Text(&'a str),
    Event(&'a str),
  }
  #[derive(Serialize)]
  pub struct RegisterSlotProviderReq<'a> {
    pub slot_name: &'a str,
    pub source: BorrowedSlotProviderSource<'a>,
    pub priority: i32,
  }
}

/// Sandboxed virtual filesystem RPC client (`service = "fs"`).
pub mod fs {
  use super::__borrowed::{MkdirReq, PathReq, RemoveReq, RenameReq, WriteFileReq};
  use super::*;
  use crate::fs::{DirEntry, ReadDirResponse, ReadFileResponse, Stats};
  use crate::services::SERVICE_FS;

  rpc_fn!(SERVICE_FS, read_file(path: impl AsRef<str>) => "read_file", &PathReq { path: path.as_ref() } => ReadFileResponse : data -> Vec<u8>);
  rpc_fn!(SERVICE_FS, write_file(path: impl AsRef<str>, data: impl AsRef<[u8]>) => "write_file", &WriteFileReq { path: path.as_ref(), data: data.as_ref() } => ());
  rpc_fn!(SERVICE_FS, stat(path: impl AsRef<str>) => "stat", &PathReq { path: path.as_ref() } => Stats);
  rpc_fn!(SERVICE_FS, read_dir(path: impl AsRef<str>) => "read_dir", &PathReq { path: path.as_ref() } => ReadDirResponse : entries -> Vec<DirEntry>);
  rpc_fn!(SERVICE_FS, mkdir(path: impl AsRef<str>, recursive: bool) => "mkdir", &MkdirReq { path: path.as_ref(), recursive } => ());
  rpc_fn!(SERVICE_FS, remove(path: impl AsRef<str>, recursive: bool, force: bool) => "remove", &RemoveReq { path: path.as_ref(), recursive, force } => ());
  rpc_fn!(SERVICE_FS, rename(from: impl AsRef<str>, to: impl AsRef<str>) => "rename", &RenameReq { from: from.as_ref(), to: to.as_ref() } => ());
}

/// Outbound HTTP RPC client (`service = "http"`).
pub mod http {
  use super::__borrowed::{HttpRequestRef, HttpStreamWriteReq};
  use super::*;
  use crate::services::SERVICE_HTTP;
  use crate::services::http::{
    HttpRequest, HttpResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadRequest, HttpStreamReadResponse,
    HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteResponse,
  };
  use crate::services::server::POSTCARD_CONTENT_TYPE;

  rpc_fn!(SERVICE_HTTP, request(req: &HttpRequest) => "request", req => HttpResponse);
  rpc_fn!(SERVICE_HTTP, stream_open(req: &HttpStreamOpenRequest) => "stream_open", req => HttpStreamOpenResponse);
  rpc_fn!(SERVICE_HTTP, stream_read(stream_id: u64, max_bytes: Option<usize>) => "stream_read", &HttpStreamReadRequest { stream_id, max_bytes } => HttpStreamReadResponse);
  rpc_fn!(SERVICE_HTTP, stream_close(stream_id: u64) => "stream_close", &HttpStreamCloseRequest { stream_id } => HttpStreamCloseResponse : closed -> bool);
  rpc_fn!(SERVICE_HTTP, stream_request_open(req: &HttpStreamRequestOpenRequest) => "stream_request_open", req => HttpStreamRequestOpenResponse : stream_id -> u64);
  rpc_fn!(SERVICE_HTTP, stream_write(stream_id: u64, chunk: impl AsRef<[u8]>) => "stream_write", &HttpStreamWriteReq { stream_id, chunk: chunk.as_ref() } => HttpStreamWriteResponse : written -> usize);
  rpc_fn!(SERVICE_HTTP, stream_finish(stream_id: u64) => "stream_finish", &HttpStreamFinishRequest { stream_id } => HttpStreamOpenResponse);

  /// Sends a `GET` request to `url`.
  pub fn get(url: impl AsRef<str>) -> Result<HttpResponse, String> {
    rpc(SERVICE_HTTP, "request", &HttpRequestRef { method: "GET", url: url.as_ref(), headers: &[], body: &[], timeout_ms: None })
  }

  /// Sends a `POST` request with raw `body` bytes to `url`.
  pub fn post_bytes(url: impl AsRef<str>, body: impl Into<Vec<u8>>) -> Result<HttpResponse, String> {
    let body = body.into();
    rpc(SERVICE_HTTP, "request", &HttpRequestRef { method: "POST", url: url.as_ref(), headers: &[], body: &body, timeout_ms: None })
  }

  /// Encodes `value` with `postcard` and sends a `POST` request to `url`.
  pub fn post_postcard<T: Serialize + ?Sized>(url: impl AsRef<str>, value: &T) -> Result<HttpResponse, String> {
    let body = encode(value).map_err(|e| e.to_string())?;
    rpc(SERVICE_HTTP, "request", &HttpRequestRef { method: "POST", url: url.as_ref(), headers: &[("content-type", POSTCARD_CONTENT_TYPE)], body: &body, timeout_ms: None })
  }

  /// RAII guard for an outbound HTTP response stream that closes the stream on drop.
  #[derive(Debug)]
  pub struct HttpResponseStream {
    stream_id: u64,
    status: u16,
    headers: Vec<(String, String)>,
    closed: bool,
  }

  impl HttpResponseStream {
    /// Opens an outbound HTTP response stream and wraps it in an RAII guard.
    pub fn open(req: &HttpStreamOpenRequest) -> Result<Self, String> {
      stream_open(req).map(Self::from_open_response)
    }

    /// Wraps an [`HttpStreamOpenResponse`] in an RAII guard.
    pub fn from_open_response(resp: HttpStreamOpenResponse) -> Self {
      Self { stream_id: resp.stream_id, status: resp.status, headers: resp.headers, closed: false }
    }

    /// Wraps a raw `stream_id` in an RAII guard.
    pub const fn from_stream_id(stream_id: u64) -> Self {
      Self { stream_id, status: 0, headers: Vec::new(), closed: false }
    }

    pub const fn stream_id(&self) -> u64 {
      self.stream_id
    }

    pub const fn status(&self) -> u16 {
      self.status
    }

    pub fn headers(&self) -> &[(String, String)] {
      &self.headers
    }

    pub const fn is_closed(&self) -> bool {
      self.closed
    }

    /// Reads the next chunk from the response stream.
    pub fn read(&mut self, max_bytes: Option<usize>) -> Result<HttpStreamReadResponse, String> {
      if self.closed {
        return Err(String::from("http response stream is already closed"));
      }
      stream_read(self.stream_id, max_bytes)
    }

    /// Explicitly closes the response stream. Subsequent calls and `Drop` are no-ops.
    pub fn close(&mut self) -> Result<bool, String> {
      if self.closed {
        return Ok(false);
      }
      self.closed = true;
      stream_close(self.stream_id)
    }
  }

  impl From<HttpStreamOpenResponse> for HttpResponseStream {
    fn from(resp: HttpStreamOpenResponse) -> Self {
      Self::from_open_response(resp)
    }
  }

  impl Drop for HttpResponseStream {
    fn drop(&mut self) {
      if !self.closed {
        self.closed = true;
        let _ = stream_close(self.stream_id);
      }
    }
  }

  /// RAII guard for a streaming outbound HTTP request that closes the stream on drop unless
  /// explicitly closed or finished.
  #[derive(Debug)]
  pub struct HttpRequestStream {
    stream_id: u64,
    closed: bool,
  }

  impl HttpRequestStream {
    /// Opens a streaming outbound HTTP request and wraps it in an RAII guard.
    pub fn open(req: &HttpStreamRequestOpenRequest) -> Result<Self, String> {
      stream_request_open(req).map(Self::from_stream_id)
    }

    /// Wraps a raw request `stream_id` in an RAII guard.
    pub const fn from_stream_id(stream_id: u64) -> Self {
      Self { stream_id, closed: false }
    }

    pub const fn stream_id(&self) -> u64 {
      self.stream_id
    }

    pub const fn is_closed(&self) -> bool {
      self.closed
    }

    /// Writes a body chunk to the request stream.
    pub fn write(&mut self, chunk: impl AsRef<[u8]>) -> Result<usize, String> {
      if self.closed {
        return Err(String::from("http request stream is already closed"));
      }
      stream_write(self.stream_id, chunk)
    }

    /// Finishes the request stream and returns an RAII-guarded [`HttpResponseStream`].
    pub fn finish(mut self) -> Result<HttpResponseStream, String> {
      if self.closed {
        return Err(String::from("http request stream is already closed"));
      }
      self.closed = true;
      stream_finish(self.stream_id).map(HttpResponseStream::from_open_response)
    }

    /// Explicitly closes the request stream. Subsequent calls and `Drop` are no-ops.
    pub fn close(&mut self) -> Result<bool, String> {
      if self.closed {
        return Ok(false);
      }
      self.closed = true;
      stream_close(self.stream_id)
    }
  }

  impl Drop for HttpRequestStream {
    fn drop(&mut self) {
      if !self.closed {
        self.closed = true;
        let _ = stream_close(self.stream_id);
      }
    }
  }
}

/// Scoped timer RPC client (`service = "timer"`).
pub mod timer {
  use super::__borrowed::NamedTimerReq;
  use super::*;
  use crate::services::SERVICE_TIMER;
  use crate::services::timer::*;

  rpc_fn!(SERVICE_TIMER, schedule(req: &ScheduleTimerRequest) => "schedule", req => ScheduleTimerResponse : timer_id -> u64);
  rpc_fn!(SERVICE_TIMER, cancel(timer_id: u64) => "cancel", &CancelTimerRequest { timer_id } => CancelTimerResponse : cancelled -> bool);
  rpc_fn!(SERVICE_TIMER, schedule_cron(req: &ScheduleCronRequest) => "schedule_cron", req => ScheduleTimerResponse : timer_id -> u64);
  rpc_fn!(SERVICE_TIMER, schedule_named(req: &ScheduleNamedTimerRequest) => "schedule_named", req => ScheduleTimerResponse : timer_id -> u64);
  rpc_fn!(SERVICE_TIMER, cancel_named(name: impl AsRef<str>) => "cancel_named", &NamedTimerReq { name: name.as_ref() } => CancelTimerResponse : cancelled -> bool);
  rpc_fn!(SERVICE_TIMER, pause_named(name: impl AsRef<str>) => "pause_named", &NamedTimerReq { name: name.as_ref() } => PauseNamedTimerResponse : paused -> bool);
  rpc_fn!(SERVICE_TIMER, resume_named(name: impl AsRef<str>) => "resume_named", &NamedTimerReq { name: name.as_ref() } => ResumeNamedTimerResponse : resumed -> bool);
  rpc_fn!(SERVICE_TIMER, get_named(name: impl AsRef<str>) => "get_named", &NamedTimerReq { name: name.as_ref() } => GetNamedTimerResponse : info -> Option<NamedTimerInfo>);
  rpc_fn!(SERVICE_TIMER, list_named() => "list_named", &() => ListNamedTimersResponse : timers -> Vec<NamedTimerInfo>);
}

/// Structured logger RPC client (`service = "logger"`).
pub mod logger {
  use super::*;
  use crate::services::SERVICE_LOGGER;
  use crate::services::logger::LogEntry;

  rpc_fn!(SERVICE_LOGGER, log(entry: &LogEntry) => "log", entry => ());
}

/// Allowlisted environment RPC client (`service = "env"`).
pub mod env {
  use super::__borrowed::EnvGetReq;
  use super::*;
  use crate::services::SERVICE_ENV;
  use crate::services::env::{EnvGetResponse, EnvListResponse};

  rpc_fn!(SERVICE_ENV, get(key: impl AsRef<str>) => "get", &EnvGetReq { key: key.as_ref() } => EnvGetResponse : value -> Option<String>);
  rpc_fn!(SERVICE_ENV, list() => "list_keys", &() => EnvListResponse : keys -> Vec<String>);
}

/// Isolated key-value storage RPC client (`service = "kv"`).
pub mod kv {
  use super::__borrowed::{KvIncrementReq, KvSetReq, KvSetWithTtlReq, KvStoreKeyReq, KvStoreReq};
  use super::*;
  use crate::services::SERVICE_KV;
  use crate::services::kv::{KvDeleteResponse, KvExistsResponse, KvGetResponse, KvIncrementResponse, KvListKeysResponse};

  rpc_fn!(SERVICE_KV, get(store: impl AsRef<str>, key: impl AsRef<str>) => "get", &KvStoreKeyReq { store: store.as_ref(), key: key.as_ref() } => KvGetResponse : value -> Option<Vec<u8>>);
  rpc_fn!(SERVICE_KV, set(store: impl AsRef<str>, key: impl AsRef<str>, value: impl AsRef<[u8]>) => "set", &KvSetReq { store: store.as_ref(), key: key.as_ref(), value: value.as_ref() } => ());
  rpc_fn!(SERVICE_KV, set_with_ttl(store: impl AsRef<str>, key: impl AsRef<str>, value: impl AsRef<[u8]>, ttl_ms: u64) => "set_with_ttl", &KvSetWithTtlReq { store: store.as_ref(), key: key.as_ref(), value: value.as_ref(), ttl_ms } => ());
  rpc_fn!(SERVICE_KV, delete(store: impl AsRef<str>, key: impl AsRef<str>) => "delete", &KvStoreKeyReq { store: store.as_ref(), key: key.as_ref() } => KvDeleteResponse : deleted -> bool);
  rpc_fn!(SERVICE_KV, exists(store: impl AsRef<str>, key: impl AsRef<str>) => "exists", &KvStoreKeyReq { store: store.as_ref(), key: key.as_ref() } => KvExistsResponse : exists -> bool);
  rpc_fn!(SERVICE_KV, list_keys(store: impl AsRef<str>) => "list_keys", &KvStoreReq { store: store.as_ref() } => KvListKeysResponse : keys -> Vec<String>);
  rpc_fn!(SERVICE_KV, list_keys_prefix(store: impl AsRef<str>, prefix: impl AsRef<str>) => "list_keys_prefix", &KvStoreKeyReq { store: store.as_ref(), key: prefix.as_ref() } => KvListKeysResponse : keys -> Vec<String>);
  rpc_fn!(SERVICE_KV, increment(store: impl AsRef<str>, key: impl AsRef<str>, delta: i64, ttl_ms: Option<u64>) => "increment", &KvIncrementReq { store: store.as_ref(), key: key.as_ref(), delta, ttl_ms } => KvIncrementResponse : value -> i64);

  /// Scoped handle for an isolated Cordis key-value store.
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct KvStore {
    store: String,
  }

  impl KvStore {
    /// Opens a scoped handle targeting `store`.
    pub fn open(store: impl Into<String>) -> Self {
      Self { store: store.into() }
    }

    /// Returns the underlying store name.
    pub fn name(&self) -> &str {
      &self.store
    }

    pub fn get(&self, key: impl AsRef<str>) -> Result<Option<Vec<u8>>, String> {
      get(&self.store, key)
    }

    pub fn set(&self, key: impl AsRef<str>, value: impl AsRef<[u8]>) -> Result<(), String> {
      set(&self.store, key, value)
    }

    pub fn set_with_ttl(&self, key: impl AsRef<str>, value: impl AsRef<[u8]>, ttl_ms: u64) -> Result<(), String> {
      set_with_ttl(&self.store, key, value, ttl_ms)
    }

    pub fn delete(&self, key: impl AsRef<str>) -> Result<bool, String> {
      delete(&self.store, key)
    }

    pub fn exists(&self, key: impl AsRef<str>) -> Result<bool, String> {
      exists(&self.store, key)
    }

    pub fn list_keys(&self) -> Result<Vec<String>, String> {
      list_keys(&self.store)
    }

    pub fn list_keys_prefix(&self, prefix: impl AsRef<str>) -> Result<Vec<String>, String> {
      list_keys_prefix(&self.store, prefix)
    }

    pub fn increment(&self, key: impl AsRef<str>, delta: i64, ttl_ms: Option<u64>) -> Result<i64, String> {
      increment(&self.store, key, delta, ttl_ms)
    }

    /// Gets and decodes a bounded `postcard` value. Returns `Ok(None)` when missing and `Err` on decode failure.
    pub fn get_postcard<T: DeserializeOwned>(&self, key: impl AsRef<str>) -> Result<Option<T>, String> {
      match self.get(key)? {
        Some(bytes) => decode(&bytes).map(Some).map_err(|e| e.to_string()),
        None => Ok(None),
      }
    }

    /// Encodes `value` with bounded `postcard` and stores it under `key`.
    pub fn set_postcard<T: Serialize + ?Sized>(&self, key: impl AsRef<str>, value: &T) -> Result<(), String> {
      let bytes = encode(value).map_err(|e| e.to_string())?;
      self.set(key, &bytes)
    }

    /// Encodes `value` with bounded `postcard` and stores it under `key` with a TTL in milliseconds.
    pub fn set_postcard_with_ttl<T: Serialize + ?Sized>(&self, key: impl AsRef<str>, value: &T, ttl_ms: u64) -> Result<(), String> {
      let bytes = encode(value).map_err(|e| e.to_string())?;
      self.set_with_ttl(key, &bytes, ttl_ms)
    }

    /// Gets a UTF-8 string value. Returns `Ok(None)` when missing and `Err` on invalid UTF-8.
    pub fn get_str(&self, key: impl AsRef<str>) -> Result<Option<String>, String> {
      match self.get(key)? {
        Some(bytes) => String::from_utf8(bytes).map(Some).map_err(|e| e.to_string()),
        None => Ok(None),
      }
    }

    /// Stores a UTF-8 string value under `key`.
    pub fn set_str(&self, key: impl AsRef<str>, value: impl AsRef<str>) -> Result<(), String> {
      self.set(key, value.as_ref().as_bytes())
    }
  }
}

/// Per-plugin runtime variables RPC client (`service = "variables"`).
pub mod variables {
  use super::__borrowed::VariableGetReq;
  use super::*;
  use crate::services::SERVICE_VARIABLES;
  use crate::services::variables::{VariableGetResponse, VariableListKeysResponse};

  rpc_fn!(SERVICE_VARIABLES, get(key: impl AsRef<str>) => "get", &VariableGetReq { key: key.as_ref() } => VariableGetResponse : value -> Option<String>);
  rpc_fn!(SERVICE_VARIABLES, list() => "list_keys", &() => VariableListKeysResponse : keys -> Vec<String>);
}

/// HTTP server route registration RPC client (`service = "server"`).
pub mod server {
  use super::__borrowed::RegisterRouteReq;
  use super::*;
  use crate::runtime::{register_callback, unregister_callback};
  use crate::services::SERVICE_SERVER;
  use crate::services::server::*;

  /// Host-to-guest callback method name for streaming response chunk pulls.
  pub const METHOD_STREAM_CHUNK: &str = "stream_chunk";
  /// Host-to-guest callback method name for streaming client disconnect notices.
  pub const METHOD_STREAM_CLOSE: &str = "stream_close";

  rpc_fn!(SERVICE_SERVER, register_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_route", &RegisterRouteReq { method: method.as_ref(), path: path.as_ref(), event_name: event_name.as_ref() } => RegisterRouteResponse : route_id -> u64);
  rpc_fn!(SERVICE_SERVER, register_streaming_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_streaming_route", &RegisterRouteReq { method: method.as_ref(), path: path.as_ref(), event_name: event_name.as_ref() } => RegisterRouteResponse : route_id -> u64);
  rpc_fn!(SERVICE_SERVER, unregister_route(route_id: u64) => "unregister_route", &UnregisterRouteRequest { route_id } => UnregisterRouteResponse : removed -> bool);

  /// Registers a local typed callback for a buffered HTTP route (`guest.on-call("server", event_name, payload)`).
  pub fn on_route<F>(event_name: &str, handler: F)
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
  {
    register_callback(SERVICE_SERVER, event_name, handler);
  }

  /// Registers a local typed callback for a streaming HTTP route (`guest.on-call("server", event_name, payload)`).
  pub fn on_streaming_route<F>(event_name: &str, handler: F)
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamRouteResponse, String> + Send + 'static,
  {
    register_callback(SERVICE_SERVER, event_name, handler);
  }

  /// Removes a local route callback for `event_name`. Returns `true` if one was registered.
  pub fn off_route(event_name: &str) -> bool {
    unregister_callback(SERVICE_SERVER, event_name)
  }

  /// Registers the local typed `stream_chunk` pull callback (`guest.on-call("server", "stream_chunk", payload)`).
  pub fn on_stream_chunk<F>(handler: F)
  where
    F: FnMut(HttpStreamChunkRequest) -> Result<HttpStreamChunkResponse, String> + Send + 'static,
  {
    register_callback(SERVICE_SERVER, METHOD_STREAM_CHUNK, handler);
  }

  /// Removes the local `stream_chunk` callback. Returns `true` if one was registered.
  pub fn off_stream_chunk() -> bool {
    unregister_callback(SERVICE_SERVER, METHOD_STREAM_CHUNK)
  }

  /// Registers the local typed `stream_close` disconnect callback (`guest.on-call("server", "stream_close", payload)`).
  pub fn on_stream_close<F>(handler: F)
  where
    F: FnMut(HttpStreamRouteCloseRequest) -> Result<HttpStreamRouteCloseResponse, String> + Send + 'static,
  {
    register_callback(SERVICE_SERVER, METHOD_STREAM_CLOSE, handler);
  }

  /// Removes the local `stream_close` callback. Returns `true` if one was registered.
  pub fn off_stream_close() -> bool {
    unregister_callback(SERVICE_SERVER, METHOD_STREAM_CLOSE)
  }

  /// Registers a buffered HTTP route with the host and binds its local typed callback.
  pub fn register_route_handler<F>(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>, handler: F) -> Result<u64, String>
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
  {
    let event_name = event_name.as_ref();
    let route_id = register_route(method, path, event_name)?;
    on_route(event_name, handler);
    Ok(route_id)
  }

  /// Registers a streaming HTTP route with the host and binds its local typed callback.
  pub fn register_streaming_route_handler<F>(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>, handler: F) -> Result<u64, String>
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamRouteResponse, String> + Send + 'static,
  {
    let event_name = event_name.as_ref();
    let route_id = register_streaming_route(method, path, event_name)?;
    on_streaming_route(event_name, handler);
    Ok(route_id)
  }

  /// Unregisters a route on the host and removes its local callback when removed.
  pub fn unregister_route_handler(route_id: u64, event_name: &str) -> Result<bool, String> {
    let removed = unregister_route(route_id)?;
    if removed {
      off_route(event_name);
    }
    Ok(removed)
  }
}

/// Server-side rendering RPC client (`service = "ssr"`).
pub mod ssr {
  use super::__borrowed::{BorrowedSlotProviderSource, RegisterHeadHookReq, RegisterSlotProviderReq};
  use super::*;
  use crate::runtime::{register_callback, unregister_callback};
  use crate::services::SERVICE_SSR;
  use crate::services::ssr::*;

  rpc_fn!(SERVICE_SSR, register_head_hook(event_name: impl AsRef<str>, priority: i32) => "register_head_hook", &RegisterHeadHookReq { event_name: event_name.as_ref(), priority } => RegisterHeadHookResponse : hook_id -> u64);
  rpc_fn!(SERVICE_SSR, unregister_head_hook(hook_id: u64) => "unregister_head_hook", &UnregisterHeadHookRequest { hook_id } => UnregisterHeadHookResponse : removed -> bool);
  rpc_fn!(SERVICE_SSR, unregister_slot_provider(slot_id: u64) => "unregister_slot_provider", &UnregisterSlotProviderRequest { slot_id } => UnregisterSlotProviderResponse : removed -> bool);
  rpc_fn!(SERVICE_SSR, render_fragment(req: &RenderFragmentRequest) => "render_fragment", req => RenderFragmentResponse);
  rpc_fn!(SERVICE_SSR, render_template(req: &RenderTemplateRequest) => "render_template", req => RenderTemplateResponse);

  pub fn register_slot_provider(slot_name: impl AsRef<str>, source: SlotProviderSource, priority: i32) -> Result<u64, String> {
    let source = match &source {
      SlotProviderSource::Text(text) => BorrowedSlotProviderSource::Text(text),
      SlotProviderSource::Event(event) => BorrowedSlotProviderSource::Event(event),
    };
    let resp: RegisterSlotProviderResponse = rpc(SERVICE_SSR, "register_slot_provider", &RegisterSlotProviderReq { slot_name: slot_name.as_ref(), source, priority })?;
    Ok(resp.slot_id)
  }

  /// Registers a local typed callback for an SSR head hook (`guest.on-call("ssr", event_name, payload)`).
  pub fn on_head_hook<F>(event_name: &str, mut handler: F)
  where
    F: FnMut(String, String) -> Result<Vec<HeadElement>, String> + Send + 'static,
  {
    register_callback(SERVICE_SSR, event_name, move |(path, title): (String, String)| handler(path, title));
  }

  /// Removes a local SSR head hook callback for `event_name`. Returns `true` if one was registered.
  pub fn off_head_hook(event_name: &str) -> bool {
    unregister_callback(SERVICE_SSR, event_name)
  }

  /// Registers a local typed callback for a dynamic SSR slot provider (`guest.on-call("ssr", event_name, payload)`).
  pub fn on_slot_provider<F>(event_name: &str, mut handler: F)
  where
    F: FnMut(String, Vec<u8>) -> Result<String, String> + Send + 'static,
  {
    register_callback(SERVICE_SSR, event_name, move |(slot_name, props): (String, Vec<u8>)| handler(slot_name, props));
  }

  /// Removes a local SSR slot provider callback for `event_name`. Returns `true` if one was registered.
  pub fn off_slot_provider(event_name: &str) -> bool {
    unregister_callback(SERVICE_SSR, event_name)
  }

  /// Registers an SSR head hook with the host and binds its local typed callback.
  pub fn register_head_hook_handler<F>(event_name: impl AsRef<str>, priority: i32, handler: F) -> Result<u64, String>
  where
    F: FnMut(String, String) -> Result<Vec<HeadElement>, String> + Send + 'static,
  {
    let event_name = event_name.as_ref();
    let hook_id = register_head_hook(event_name, priority)?;
    on_head_hook(event_name, handler);
    Ok(hook_id)
  }

  /// Unregisters an SSR head hook on the host and removes its local callback when removed.
  pub fn unregister_head_hook_handler(hook_id: u64, event_name: &str) -> Result<bool, String> {
    let removed = unregister_head_hook(hook_id)?;
    if removed {
      off_head_hook(event_name);
    }
    Ok(removed)
  }

  /// Registers a dynamic SSR slot provider with the host and binds its local typed callback.
  pub fn register_slot_provider_handler<F>(slot_name: impl AsRef<str>, event_name: impl AsRef<str>, priority: i32, handler: F) -> Result<u64, String>
  where
    F: FnMut(String, Vec<u8>) -> Result<String, String> + Send + 'static,
  {
    let event_name = event_name.as_ref();
    let resp: RegisterSlotProviderResponse =
      rpc(SERVICE_SSR, "register_slot_provider", &RegisterSlotProviderReq { slot_name: slot_name.as_ref(), source: BorrowedSlotProviderSource::Event(event_name), priority })?;
    on_slot_provider(event_name, handler);
    Ok(resp.slot_id)
  }

  /// Unregisters a dynamic SSR slot provider on the host and removes its local callback when removed.
  pub fn unregister_slot_provider_handler(slot_id: u64, event_name: &str) -> Result<bool, String> {
    let removed = unregister_slot_provider(slot_id)?;
    if removed {
      off_slot_provider(event_name);
    }
    Ok(removed)
  }
}
