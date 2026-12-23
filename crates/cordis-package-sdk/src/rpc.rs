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
  use crate::fs::*;
  use crate::services::SERVICE_FS;

  rpc_fn!(SERVICE_FS, read_file(path: impl Into<String>) => "read_file", &ReadFileRequest { path: path.into() } => ReadFileResponse : data -> Vec<u8>);
  rpc_fn!(SERVICE_FS, write_file(path: impl Into<String>, data: impl Into<Vec<u8>>) => "write_file", &WriteFileRequest { path: path.into(), data: data.into() } => ());
  rpc_fn!(SERVICE_FS, stat(path: impl Into<String>) => "stat", &StatRequest { path: path.into() } => Stats);
  rpc_fn!(SERVICE_FS, read_dir(path: impl Into<String>) => "read_dir", &ReadDirRequest { path: path.into() } => ReadDirResponse : entries -> Vec<DirEntry>);
  rpc_fn!(SERVICE_FS, mkdir(path: impl Into<String>, recursive: bool) => "mkdir", &MkdirRequest { path: path.into(), recursive } => ());
  rpc_fn!(SERVICE_FS, remove(path: impl Into<String>, recursive: bool, force: bool) => "remove", &RemoveRequest { path: path.into(), recursive, force } => ());
  rpc_fn!(SERVICE_FS, rename(from: impl Into<String>, to: impl Into<String>) => "rename", &RenameRequest { from: from.into(), to: to.into() } => ());
}

/// Outbound HTTP RPC client (`service = "http"`).
pub mod http {
  use super::*;
  use crate::services::SERVICE_HTTP;
  use crate::services::http::{
    HttpRequest, HttpResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadRequest, HttpStreamReadResponse,
    HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest, HttpStreamWriteResponse,
  };

  rpc_fn!(SERVICE_HTTP, request(req: &HttpRequest) => "request", req => HttpResponse);
  rpc_fn!(SERVICE_HTTP, stream_open(req: &HttpStreamOpenRequest) => "stream_open", req => HttpStreamOpenResponse);
  rpc_fn!(SERVICE_HTTP, stream_read(stream_id: u64, max_bytes: Option<usize>) => "stream_read", &HttpStreamReadRequest { stream_id, max_bytes } => HttpStreamReadResponse);
  rpc_fn!(SERVICE_HTTP, stream_close(stream_id: u64) => "stream_close", &HttpStreamCloseRequest { stream_id } => HttpStreamCloseResponse : closed -> bool);
  rpc_fn!(SERVICE_HTTP, stream_request_open(req: &HttpStreamRequestOpenRequest) => "stream_request_open", req => HttpStreamRequestOpenResponse : stream_id -> u64);
  rpc_fn!(SERVICE_HTTP, stream_write(stream_id: u64, chunk: impl Into<Vec<u8>>) => "stream_write", &HttpStreamWriteRequest { stream_id, chunk: chunk.into() } => HttpStreamWriteResponse : written -> usize);
  rpc_fn!(SERVICE_HTTP, stream_finish(stream_id: u64) => "stream_finish", &HttpStreamFinishRequest { stream_id } => HttpStreamOpenResponse);
}

/// Scoped timer RPC client (`service = "timer"`).
pub mod timer {
  use super::*;
  use crate::services::SERVICE_TIMER;
  use crate::services::timer::*;

  rpc_fn!(SERVICE_TIMER, schedule(req: &ScheduleTimerRequest) => "schedule", req => ScheduleTimerResponse : timer_id -> u64);
  rpc_fn!(SERVICE_TIMER, cancel(timer_id: u64) => "cancel", &CancelTimerRequest { timer_id } => CancelTimerResponse : cancelled -> bool);
  rpc_fn!(SERVICE_TIMER, schedule_cron(req: &ScheduleCronRequest) => "schedule_cron", req => ScheduleTimerResponse : timer_id -> u64);
  rpc_fn!(SERVICE_TIMER, schedule_named(req: &ScheduleNamedTimerRequest) => "schedule_named", req => ScheduleTimerResponse : timer_id -> u64);
  rpc_fn!(SERVICE_TIMER, cancel_named(name: impl Into<String>) => "cancel_named", &NamedTimerRequest { name: name.into() } => CancelTimerResponse : cancelled -> bool);
  rpc_fn!(SERVICE_TIMER, pause_named(name: impl Into<String>) => "pause_named", &NamedTimerRequest { name: name.into() } => PauseNamedTimerResponse : paused -> bool);
  rpc_fn!(SERVICE_TIMER, resume_named(name: impl Into<String>) => "resume_named", &NamedTimerRequest { name: name.into() } => ResumeNamedTimerResponse : resumed -> bool);
  rpc_fn!(SERVICE_TIMER, get_named(name: impl Into<String>) => "get_named", &NamedTimerRequest { name: name.into() } => GetNamedTimerResponse : info -> Option<NamedTimerInfo>);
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
  use crate::services::env::*;

  rpc_fn!(SERVICE_ENV, get(key: impl Into<String>) => "get", &EnvGetRequest { key: key.into() } => EnvGetResponse : value -> Option<String>);
  rpc_fn!(SERVICE_ENV, list() => "list_keys", &() => EnvListResponse : keys -> Vec<String>);
}

/// Isolated key-value storage RPC client (`service = "kv"`).
pub mod kv {
  use super::*;
  use crate::services::SERVICE_KV;
  use crate::services::kv::*;

  rpc_fn!(SERVICE_KV, get(store: impl Into<String>, key: impl Into<String>) => "get", &KvGetRequest { store: store.into(), key: key.into() } => KvGetResponse : value -> Option<Vec<u8>>);
  rpc_fn!(SERVICE_KV, set(store: impl Into<String>, key: impl Into<String>, value: impl Into<Vec<u8>>) => "set", &KvSetRequest { store: store.into(), key: key.into(), value: value.into() } => ());
  rpc_fn!(SERVICE_KV, set_with_ttl(store: impl Into<String>, key: impl Into<String>, value: impl Into<Vec<u8>>, ttl_ms: u64) => "set_with_ttl", &KvSetWithTtlRequest { store: store.into(), key: key.into(), value: value.into(), ttl_ms } => ());
  rpc_fn!(SERVICE_KV, delete(store: impl Into<String>, key: impl Into<String>) => "delete", &KvDeleteRequest { store: store.into(), key: key.into() } => KvDeleteResponse : deleted -> bool);
  rpc_fn!(SERVICE_KV, exists(store: impl Into<String>, key: impl Into<String>) => "exists", &KvExistsRequest { store: store.into(), key: key.into() } => KvExistsResponse : exists -> bool);
  rpc_fn!(SERVICE_KV, list_keys(store: impl Into<String>) => "list_keys", &KvListKeysRequest { store: store.into() } => KvListKeysResponse : keys -> Vec<String>);
  rpc_fn!(SERVICE_KV, list_keys_prefix(store: impl Into<String>, prefix: impl Into<String>) => "list_keys_prefix", &KvListKeysPrefixRequest { store: store.into(), prefix: prefix.into() } => KvListKeysResponse : keys -> Vec<String>);
  rpc_fn!(SERVICE_KV, increment(store: impl Into<String>, key: impl Into<String>, delta: i64, ttl_ms: Option<u64>) => "increment", &KvIncrementRequest { store: store.into(), key: key.into(), delta, ttl_ms } => KvIncrementResponse : value -> i64);
}

/// Per-plugin runtime variables RPC client (`service = "variables"`).
pub mod variables {
  use super::*;
  use crate::services::SERVICE_VARIABLES;
  use crate::services::variables::*;

  rpc_fn!(SERVICE_VARIABLES, get(key: impl Into<String>) => "get", &VariableGetRequest { key: key.into() } => VariableGetResponse : value -> Option<String>);
  rpc_fn!(SERVICE_VARIABLES, list() => "list_keys", &() => VariableListKeysResponse : keys -> Vec<String>);
}

/// HTTP server route registration RPC client (`service = "server"`).
pub mod server {
  use super::*;
  use crate::runtime::{register_typed_callback, unregister_callback};
  use crate::services::SERVICE_SERVER;
  use crate::services::server::*;

  /// Host-to-guest callback method name for streaming response chunk pulls.
  pub const METHOD_STREAM_CHUNK: &str = "stream_chunk";
  /// Host-to-guest callback method name for streaming client disconnect notices.
  pub const METHOD_STREAM_CLOSE: &str = "stream_close";

  rpc_fn!(SERVICE_SERVER, register_route(method: impl Into<String>, path: impl Into<String>, event_name: impl Into<String>) => "register_route", &RegisterRouteRequest { method: method.into(), path: path.into(), event_name: event_name.into() } => RegisterRouteResponse : route_id -> u64);
  rpc_fn!(SERVICE_SERVER, register_streaming_route(method: impl Into<String>, path: impl Into<String>, event_name: impl Into<String>) => "register_streaming_route", &RegisterRouteRequest { method: method.into(), path: path.into(), event_name: event_name.into() } => RegisterRouteResponse : route_id -> u64);
  rpc_fn!(SERVICE_SERVER, unregister_route(route_id: u64) => "unregister_route", &UnregisterRouteRequest { route_id } => UnregisterRouteResponse : removed -> bool);

  /// Handle returned by [`register_route_handler`] and [`register_streaming_route_handler`]
  /// that unregisters both the host route and the local callback.
  #[derive(Debug, PartialEq, Eq)]
  pub struct RouteRegistration {
    pub route_id: u64,
    event_name: String,
  }

  impl RouteRegistration {
    pub fn route_id(&self) -> u64 {
      self.route_id
    }

    pub fn event_name(&self) -> &str {
      &self.event_name
    }

    /// Unregisters the route on the host and removes its local callback.
    pub fn unregister(self) -> Result<bool, String> {
      let res = unregister_route(self.route_id);
      off_route(&self.event_name);
      res
    }
  }

  /// Binds a typed local callback for a buffered HTTP route (`guest.on-call("server", event_name, payload)`).
  pub fn on_route<F>(event_name: &str, handler: F)
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
  {
    register_typed_callback::<HttpRequestEnvelope, HttpResponseEnvelope, _>(SERVICE_SERVER, event_name, handler);
  }

  /// Binds a typed local callback for a streaming HTTP route (`guest.on-call("server", event_name, payload)`).
  pub fn on_streaming_route<F>(event_name: &str, handler: F)
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamRouteResponse, String> + Send + 'static,
  {
    register_typed_callback::<HttpRequestEnvelope, HttpStreamRouteResponse, _>(SERVICE_SERVER, event_name, handler);
  }

  /// Binds the typed local callback for streaming chunk pulls (`guest.on-call("server", "stream_chunk", payload)`).
  pub fn on_stream_chunk<F>(handler: F)
  where
    F: FnMut(HttpStreamChunkRequest) -> Result<HttpStreamChunkResponse, String> + Send + 'static,
  {
    register_typed_callback::<HttpStreamChunkRequest, HttpStreamChunkResponse, _>(SERVICE_SERVER, METHOD_STREAM_CHUNK, handler);
  }

  /// Binds the typed local callback for streaming disconnect notices (`guest.on-call("server", "stream_close", payload)`).
  pub fn on_stream_close<F>(handler: F)
  where
    F: FnMut(HttpStreamRouteCloseRequest) -> Result<HttpStreamRouteCloseResponse, String> + Send + 'static,
  {
    register_typed_callback::<HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, _>(SERVICE_SERVER, METHOD_STREAM_CLOSE, handler);
  }

  /// Removes a locally bound route callback registered under `SERVICE_SERVER`.
  pub fn off_route(event_name: &str) -> bool {
    unregister_callback(SERVICE_SERVER, event_name)
  }

  /// Removes the locally bound `stream_chunk` callback under `SERVICE_SERVER`.
  pub fn off_stream_chunk() -> bool {
    unregister_callback(SERVICE_SERVER, METHOD_STREAM_CHUNK)
  }

  /// Removes the locally bound `stream_close` callback under `SERVICE_SERVER`.
  pub fn off_stream_close() -> bool {
    unregister_callback(SERVICE_SERVER, METHOD_STREAM_CLOSE)
  }

  /// Registers a buffered HTTP route with the host and binds its typed local callback.
  pub fn register_route_handler<F>(method: impl Into<String>, path: impl Into<String>, event_name: impl Into<String>, handler: F) -> Result<RouteRegistration, String>
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
  {
    let event_name = event_name.into();
    let route_id = register_route(method, path, event_name.clone())?;
    on_route(&event_name, handler);
    Ok(RouteRegistration { route_id, event_name })
  }

  /// Registers a streaming HTTP route with the host and binds its typed local callback.
  pub fn register_streaming_route_handler<F>(method: impl Into<String>, path: impl Into<String>, event_name: impl Into<String>, handler: F) -> Result<RouteRegistration, String>
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamRouteResponse, String> + Send + 'static,
  {
    let event_name = event_name.into();
    let route_id = register_streaming_route(method, path, event_name.clone())?;
    on_streaming_route(&event_name, handler);
    Ok(RouteRegistration { route_id, event_name })
  }
}

/// Server-side rendering RPC client (`service = "ssr"`).
pub mod ssr {
  use super::*;
  use crate::runtime::{register_typed_callback, unregister_callback};
  use crate::services::SERVICE_SSR;
  use crate::services::ssr::*;

  rpc_fn!(SERVICE_SSR, register_head_hook(event_name: impl Into<String>, priority: i32) => "register_head_hook", &RegisterHeadHookRequest { event_name: event_name.into(), priority } => RegisterHeadHookResponse : hook_id -> u64);
  rpc_fn!(SERVICE_SSR, unregister_head_hook(hook_id: u64) => "unregister_head_hook", &UnregisterHeadHookRequest { hook_id } => UnregisterHeadHookResponse : removed -> bool);
  rpc_fn!(SERVICE_SSR, register_slot_provider(slot_name: impl Into<String>, source: SlotProviderSource, priority: i32) => "register_slot_provider", &RegisterSlotProviderRequest { slot_name: slot_name.into(), source, priority } => RegisterSlotProviderResponse : slot_id -> u64);
  rpc_fn!(SERVICE_SSR, unregister_slot_provider(slot_id: u64) => "unregister_slot_provider", &UnregisterSlotProviderRequest { slot_id } => UnregisterSlotProviderResponse : removed -> bool);
  rpc_fn!(SERVICE_SSR, render_fragment(req: &RenderFragmentRequest) => "render_fragment", req => RenderFragmentResponse);
  rpc_fn!(SERVICE_SSR, render_template(req: &RenderTemplateRequest) => "render_template", req => RenderTemplateResponse);

  /// Handle returned by [`register_head_hook_handler`] that unregisters both the host hook
  /// and its local callback.
  #[derive(Debug, PartialEq, Eq)]
  pub struct HeadHookRegistration {
    pub hook_id: u64,
    event_name: String,
  }

  impl HeadHookRegistration {
    pub fn hook_id(&self) -> u64 {
      self.hook_id
    }

    pub fn event_name(&self) -> &str {
      &self.event_name
    }

    /// Unregisters the head hook on the host and removes its local callback.
    pub fn unregister(self) -> Result<bool, String> {
      let res = unregister_head_hook(self.hook_id);
      off_head_hook(&self.event_name);
      res
    }
  }

  /// Handle returned by [`register_slot_provider_handler`] that unregisters both the host slot
  /// provider and its local callback.
  #[derive(Debug, PartialEq, Eq)]
  pub struct SlotProviderRegistration {
    pub slot_id: u64,
    event_name: String,
  }

  impl SlotProviderRegistration {
    pub fn slot_id(&self) -> u64 {
      self.slot_id
    }

    pub fn event_name(&self) -> &str {
      &self.event_name
    }

    /// Unregisters the slot provider on the host and removes its local callback.
    pub fn unregister(self) -> Result<bool, String> {
      let res = unregister_slot_provider(self.slot_id);
      off_slot_provider(&self.event_name);
      res
    }
  }

  /// Binds a typed local callback for an SSR head hook (`guest.on-call("ssr", event_name, payload)`).
  pub fn on_head_hook<F>(event_name: &str, mut handler: F)
  where
    F: FnMut(String, String) -> Result<Vec<HeadElement>, String> + Send + 'static,
  {
    register_typed_callback::<(String, String), Vec<HeadElement>, _>(SERVICE_SSR, event_name, move |(path, title)| handler(path, title));
  }

  /// Binds a typed local callback for a dynamic SSR slot provider (`guest.on-call("ssr", event_name, payload)`).
  pub fn on_slot_provider<F>(event_name: &str, mut handler: F)
  where
    F: FnMut(String, Vec<u8>) -> Result<String, String> + Send + 'static,
  {
    register_typed_callback::<(String, Vec<u8>), String, _>(SERVICE_SSR, event_name, move |(slot_name, props)| handler(slot_name, props));
  }

  /// Removes a locally bound SSR head hook callback under `SERVICE_SSR`.
  pub fn off_head_hook(event_name: &str) -> bool {
    unregister_callback(SERVICE_SSR, event_name)
  }

  /// Removes a locally bound SSR dynamic slot provider callback under `SERVICE_SSR`.
  pub fn off_slot_provider(event_name: &str) -> bool {
    unregister_callback(SERVICE_SSR, event_name)
  }

  /// Registers an SSR head hook with the host and binds its typed local callback.
  pub fn register_head_hook_handler<F>(event_name: impl Into<String>, priority: i32, handler: F) -> Result<HeadHookRegistration, String>
  where
    F: FnMut(String, String) -> Result<Vec<HeadElement>, String> + Send + 'static,
  {
    let event_name = event_name.into();
    let hook_id = register_head_hook(event_name.clone(), priority)?;
    on_head_hook(&event_name, handler);
    Ok(HeadHookRegistration { hook_id, event_name })
  }

  /// Registers a dynamic SSR slot provider (`SlotProviderSource::Event`) with the host and binds
  /// its typed local callback.
  pub fn register_slot_provider_handler<F>(slot_name: impl Into<String>, event_name: impl Into<String>, priority: i32, handler: F) -> Result<SlotProviderRegistration, String>
  where
    F: FnMut(String, Vec<u8>) -> Result<String, String> + Send + 'static,
  {
    let event_name = event_name.into();
    let slot_id = register_slot_provider(slot_name, SlotProviderSource::Event(event_name.clone()), priority)?;
    on_slot_provider(&event_name, handler);
    Ok(SlotProviderRegistration { slot_id, event_name })
  }
}
