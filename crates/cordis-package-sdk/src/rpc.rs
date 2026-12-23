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

/// Sandboxed virtual filesystem RPC client (`service = "fs"`).
pub mod fs {
  use super::*;
  use crate::fs::{DirEntry, ReadDirResponse, ReadFileResponse, Stats};
  use crate::services::SERVICE_FS;

  #[derive(Serialize)]
  struct PathReq<'a> {
    path: &'a str,
  }
  #[derive(Serialize)]
  struct WriteFileReq<'a> {
    path: &'a str,
    data: &'a [u8],
  }
  #[derive(Serialize)]
  struct MkdirReq<'a> {
    path: &'a str,
    recursive: bool,
  }
  #[derive(Serialize)]
  struct RemoveReq<'a> {
    path: &'a str,
    recursive: bool,
    force: bool,
  }
  #[derive(Serialize)]
  struct RenameReq<'a> {
    from: &'a str,
    to: &'a str,
  }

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
  use super::*;
  use crate::services::SERVICE_HTTP;
  use crate::services::http::{
    HttpRequest, HttpResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadRequest, HttpStreamReadResponse,
    HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteResponse,
  };

  #[derive(Serialize)]
  struct HttpStreamWriteReq<'a> {
    stream_id: u64,
    chunk: &'a [u8],
  }

  rpc_fn!(SERVICE_HTTP, request(req: &HttpRequest) => "request", req => HttpResponse);
  rpc_fn!(SERVICE_HTTP, stream_open(req: &HttpStreamOpenRequest) => "stream_open", req => HttpStreamOpenResponse);
  rpc_fn!(SERVICE_HTTP, stream_read(stream_id: u64, max_bytes: Option<usize>) => "stream_read", &HttpStreamReadRequest { stream_id, max_bytes } => HttpStreamReadResponse);
  rpc_fn!(SERVICE_HTTP, stream_close(stream_id: u64) => "stream_close", &HttpStreamCloseRequest { stream_id } => HttpStreamCloseResponse : closed -> bool);
  rpc_fn!(SERVICE_HTTP, stream_request_open(req: &HttpStreamRequestOpenRequest) => "stream_request_open", req => HttpStreamRequestOpenResponse : stream_id -> u64);
  rpc_fn!(SERVICE_HTTP, stream_write(stream_id: u64, chunk: impl AsRef<[u8]>) => "stream_write", &HttpStreamWriteReq { stream_id, chunk: chunk.as_ref() } => HttpStreamWriteResponse : written -> usize);
  rpc_fn!(SERVICE_HTTP, stream_finish(stream_id: u64) => "stream_finish", &HttpStreamFinishRequest { stream_id } => HttpStreamOpenResponse);
}

/// Scoped timer RPC client (`service = "timer"`).
pub mod timer {
  use super::*;
  use crate::services::SERVICE_TIMER;
  use crate::services::timer::*;

  #[derive(Serialize)]
  struct NamedTimerReq<'a> {
    name: &'a str,
  }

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
  use super::*;
  use crate::services::SERVICE_ENV;
  use crate::services::env::{EnvGetResponse, EnvListResponse};

  #[derive(Serialize)]
  struct EnvGetReq<'a> {
    key: &'a str,
  }

  rpc_fn!(SERVICE_ENV, get(key: impl AsRef<str>) => "get", &EnvGetReq { key: key.as_ref() } => EnvGetResponse : value -> Option<String>);
  rpc_fn!(SERVICE_ENV, list() => "list_keys", &() => EnvListResponse : keys -> Vec<String>);
}

/// Isolated key-value storage RPC client (`service = "kv"`).
pub mod kv {
  use super::*;
  use crate::services::SERVICE_KV;
  use crate::services::kv::{KvDeleteResponse, KvExistsResponse, KvGetResponse, KvIncrementResponse, KvListKeysResponse};

  #[derive(Serialize)]
  struct KvStoreReq<'a> {
    store: &'a str,
  }
  #[derive(Serialize)]
  struct KvStoreKeyReq<'a> {
    store: &'a str,
    key: &'a str,
  }
  #[derive(Serialize)]
  struct KvSetReq<'a> {
    store: &'a str,
    key: &'a str,
    value: &'a [u8],
  }
  #[derive(Serialize)]
  struct KvSetWithTtlReq<'a> {
    store: &'a str,
    key: &'a str,
    value: &'a [u8],
    ttl_ms: u64,
  }
  #[derive(Serialize)]
  struct KvIncrementReq<'a> {
    store: &'a str,
    key: &'a str,
    delta: i64,
    ttl_ms: Option<u64>,
  }

  rpc_fn!(SERVICE_KV, get(store: impl AsRef<str>, key: impl AsRef<str>) => "get", &KvStoreKeyReq { store: store.as_ref(), key: key.as_ref() } => KvGetResponse : value -> Option<Vec<u8>>);
  rpc_fn!(SERVICE_KV, set(store: impl AsRef<str>, key: impl AsRef<str>, value: impl AsRef<[u8]>) => "set", &KvSetReq { store: store.as_ref(), key: key.as_ref(), value: value.as_ref() } => ());
  rpc_fn!(SERVICE_KV, set_with_ttl(store: impl AsRef<str>, key: impl AsRef<str>, value: impl AsRef<[u8]>, ttl_ms: u64) => "set_with_ttl", &KvSetWithTtlReq { store: store.as_ref(), key: key.as_ref(), value: value.as_ref(), ttl_ms } => ());
  rpc_fn!(SERVICE_KV, delete(store: impl AsRef<str>, key: impl AsRef<str>) => "delete", &KvStoreKeyReq { store: store.as_ref(), key: key.as_ref() } => KvDeleteResponse : deleted -> bool);
  rpc_fn!(SERVICE_KV, exists(store: impl AsRef<str>, key: impl AsRef<str>) => "exists", &KvStoreKeyReq { store: store.as_ref(), key: key.as_ref() } => KvExistsResponse : exists -> bool);
  rpc_fn!(SERVICE_KV, list_keys(store: impl AsRef<str>) => "list_keys", &KvStoreReq { store: store.as_ref() } => KvListKeysResponse : keys -> Vec<String>);
  rpc_fn!(SERVICE_KV, list_keys_prefix(store: impl AsRef<str>, prefix: impl AsRef<str>) => "list_keys_prefix", &KvStoreKeyReq { store: store.as_ref(), key: prefix.as_ref() } => KvListKeysResponse : keys -> Vec<String>);
  rpc_fn!(SERVICE_KV, increment(store: impl AsRef<str>, key: impl AsRef<str>, delta: i64, ttl_ms: Option<u64>) => "increment", &KvIncrementReq { store: store.as_ref(), key: key.as_ref(), delta, ttl_ms } => KvIncrementResponse : value -> i64);
}

/// Per-plugin runtime variables RPC client (`service = "variables"`).
pub mod variables {
  use super::*;
  use crate::services::SERVICE_VARIABLES;
  use crate::services::variables::{VariableGetResponse, VariableListKeysResponse};

  #[derive(Serialize)]
  struct VariableGetReq<'a> {
    key: &'a str,
  }

  rpc_fn!(SERVICE_VARIABLES, get(key: impl AsRef<str>) => "get", &VariableGetReq { key: key.as_ref() } => VariableGetResponse : value -> Option<String>);
  rpc_fn!(SERVICE_VARIABLES, list() => "list_keys", &() => VariableListKeysResponse : keys -> Vec<String>);
}

/// HTTP server route registration RPC client (`service = "server"`).
pub mod server {
  use super::*;
  use crate::runtime::{register_callback, unregister_callback};
  use crate::services::SERVICE_SERVER;
  use crate::services::server::*;

  /// Host-to-guest callback method name for streaming response chunk pulls.
  pub const METHOD_STREAM_CHUNK: &str = "stream_chunk";
  /// Host-to-guest callback method name for streaming client disconnect notices.
  pub const METHOD_STREAM_CLOSE: &str = "stream_close";

  #[derive(Serialize)]
  struct RegisterRouteReq<'a> {
    method: &'a str,
    path: &'a str,
    event_name: &'a str,
  }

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
  use super::*;
  use crate::runtime::{register_callback, unregister_callback};
  use crate::services::SERVICE_SSR;
  use crate::services::ssr::*;

  #[derive(Serialize)]
  struct RegisterHeadHookReq<'a> {
    event_name: &'a str,
    priority: i32,
  }
  #[derive(Serialize)]
  enum BorrowedSlotProviderSource<'a> {
    Text(&'a str),
    Event(&'a str),
  }
  #[derive(Serialize)]
  struct RegisterSlotProviderReq<'a> {
    slot_name: &'a str,
    source: BorrowedSlotProviderSource<'a>,
    priority: i32,
  }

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
