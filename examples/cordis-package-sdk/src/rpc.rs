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

/// Sandboxed virtual filesystem RPC client (`service = "fs"`).
pub mod fs {
  use super::*;
  use crate::fs::*;
  use crate::services::SERVICE_FS;

  pub fn read_file(path: impl Into<String>) -> Result<Vec<u8>, String> {
    let resp: ReadFileResponse = rpc(SERVICE_FS, "read_file", &ReadFileRequest { path: path.into() })?;
    Ok(resp.data)
  }

  pub fn write_file(path: impl Into<String>, data: impl Into<Vec<u8>>) -> Result<(), String> {
    rpc_void(SERVICE_FS, "write_file", &WriteFileRequest { path: path.into(), data: data.into() })
  }

  pub fn stat(path: impl Into<String>) -> Result<Stats, String> {
    rpc(SERVICE_FS, "stat", &StatRequest { path: path.into() })
  }

  pub fn read_dir(path: impl Into<String>) -> Result<Vec<DirEntry>, String> {
    let resp: ReadDirResponse = rpc(SERVICE_FS, "read_dir", &ReadDirRequest { path: path.into() })?;
    Ok(resp.entries)
  }

  pub fn mkdir(path: impl Into<String>, recursive: bool) -> Result<(), String> {
    rpc_void(SERVICE_FS, "mkdir", &MkdirRequest { path: path.into(), recursive })
  }

  pub fn remove(path: impl Into<String>, recursive: bool, force: bool) -> Result<(), String> {
    rpc_void(SERVICE_FS, "remove", &RemoveRequest { path: path.into(), recursive, force })
  }

  pub fn rename(from: impl Into<String>, to: impl Into<String>) -> Result<(), String> {
    rpc_void(SERVICE_FS, "rename", &RenameRequest { from: from.into(), to: to.into() })
  }
}

/// Outbound HTTP RPC client (`service = "http"`).
pub mod http {
  use super::*;
  use crate::services::SERVICE_HTTP;
  use crate::services::http::{
    HttpRequest, HttpResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadRequest, HttpStreamReadResponse,
    HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest, HttpStreamWriteResponse,
  };

  pub fn request(req: &HttpRequest) -> Result<HttpResponse, String> {
    rpc(SERVICE_HTTP, "request", req)
  }

  pub fn stream_open(req: &HttpStreamOpenRequest) -> Result<HttpStreamOpenResponse, String> {
    rpc(SERVICE_HTTP, "stream_open", req)
  }

  pub fn stream_read(stream_id: u64, max_bytes: Option<usize>) -> Result<HttpStreamReadResponse, String> {
    rpc(SERVICE_HTTP, "stream_read", &HttpStreamReadRequest { stream_id, max_bytes })
  }

  pub fn stream_close(stream_id: u64) -> Result<bool, String> {
    let resp: HttpStreamCloseResponse = rpc(SERVICE_HTTP, "stream_close", &HttpStreamCloseRequest { stream_id })?;
    Ok(resp.closed)
  }

  pub fn stream_request_open(req: &HttpStreamRequestOpenRequest) -> Result<u64, String> {
    let resp: HttpStreamRequestOpenResponse = rpc(SERVICE_HTTP, "stream_request_open", req)?;
    Ok(resp.stream_id)
  }

  pub fn stream_write(stream_id: u64, chunk: impl Into<Vec<u8>>) -> Result<usize, String> {
    let resp: HttpStreamWriteResponse = rpc(SERVICE_HTTP, "stream_write", &HttpStreamWriteRequest { stream_id, chunk: chunk.into() })?;
    Ok(resp.written)
  }

  pub fn stream_finish(stream_id: u64) -> Result<HttpStreamOpenResponse, String> {
    rpc(SERVICE_HTTP, "stream_finish", &HttpStreamFinishRequest { stream_id })
  }
}

/// Scoped timer RPC client (`service = "timer"`).
pub mod timer {
  use super::*;
  use crate::services::SERVICE_TIMER;
  use crate::services::timer::*;

  pub fn schedule(req: &ScheduleTimerRequest) -> Result<u64, String> {
    let resp: ScheduleTimerResponse = rpc(SERVICE_TIMER, "schedule", req)?;
    Ok(resp.timer_id)
  }

  pub fn cancel(timer_id: u64) -> Result<bool, String> {
    let resp: CancelTimerResponse = rpc(SERVICE_TIMER, "cancel", &CancelTimerRequest { timer_id })?;
    Ok(resp.cancelled)
  }

  pub fn schedule_cron(req: &ScheduleCronRequest) -> Result<u64, String> {
    let resp: ScheduleTimerResponse = rpc(SERVICE_TIMER, "schedule_cron", req)?;
    Ok(resp.timer_id)
  }

  pub fn schedule_named(req: &ScheduleNamedTimerRequest) -> Result<u64, String> {
    let resp: ScheduleTimerResponse = rpc(SERVICE_TIMER, "schedule_named", req)?;
    Ok(resp.timer_id)
  }

  pub fn cancel_named(name: impl Into<String>) -> Result<bool, String> {
    let resp: CancelTimerResponse = rpc(SERVICE_TIMER, "cancel_named", &NamedTimerRequest { name: name.into() })?;
    Ok(resp.cancelled)
  }

  pub fn pause_named(name: impl Into<String>) -> Result<bool, String> {
    let resp: PauseNamedTimerResponse = rpc(SERVICE_TIMER, "pause_named", &NamedTimerRequest { name: name.into() })?;
    Ok(resp.paused)
  }

  pub fn resume_named(name: impl Into<String>) -> Result<bool, String> {
    let resp: ResumeNamedTimerResponse = rpc(SERVICE_TIMER, "resume_named", &NamedTimerRequest { name: name.into() })?;
    Ok(resp.resumed)
  }

  pub fn get_named(name: impl Into<String>) -> Result<Option<NamedTimerInfo>, String> {
    let resp: GetNamedTimerResponse = rpc(SERVICE_TIMER, "get_named", &NamedTimerRequest { name: name.into() })?;
    Ok(resp.info)
  }

  pub fn list_named() -> Result<Vec<NamedTimerInfo>, String> {
    let resp: ListNamedTimersResponse = rpc(SERVICE_TIMER, "list_named", &())?;
    Ok(resp.timers)
  }
}

/// Structured logger RPC client (`service = "logger"`).
pub mod logger {
  use super::*;
  use crate::services::SERVICE_LOGGER;
  use crate::services::logger::LogEntry;

  pub fn log(entry: &LogEntry) -> Result<(), String> {
    rpc_void(SERVICE_LOGGER, "log", entry)
  }
}

/// Allowlisted environment RPC client (`service = "env"`).
pub mod env {
  use super::*;
  use crate::services::SERVICE_ENV;
  use crate::services::env::*;

  pub fn get(key: impl Into<String>) -> Result<Option<String>, String> {
    let resp: EnvGetResponse = rpc(SERVICE_ENV, "get", &EnvGetRequest { key: key.into() })?;
    Ok(resp.value)
  }

  pub fn list() -> Result<Vec<String>, String> {
    let resp: EnvListResponse = rpc(SERVICE_ENV, "list_keys", &())?;
    Ok(resp.keys)
  }
}

/// Isolated key-value storage RPC client (`service = "kv"`).
pub mod kv {
  use super::*;
  use crate::services::SERVICE_KV;
  use crate::services::kv::*;

  pub fn get(store: impl Into<String>, key: impl Into<String>) -> Result<Option<Vec<u8>>, String> {
    let resp: KvGetResponse = rpc(SERVICE_KV, "get", &KvGetRequest { store: store.into(), key: key.into() })?;
    Ok(resp.value)
  }

  pub fn set(store: impl Into<String>, key: impl Into<String>, value: impl Into<Vec<u8>>) -> Result<(), String> {
    rpc_void(SERVICE_KV, "set", &KvSetRequest { store: store.into(), key: key.into(), value: value.into() })
  }

  pub fn set_with_ttl(store: impl Into<String>, key: impl Into<String>, value: impl Into<Vec<u8>>, ttl_ms: u64) -> Result<(), String> {
    rpc_void(SERVICE_KV, "set_with_ttl", &KvSetWithTtlRequest { store: store.into(), key: key.into(), value: value.into(), ttl_ms })
  }

  pub fn delete(store: impl Into<String>, key: impl Into<String>) -> Result<bool, String> {
    let resp: KvDeleteResponse = rpc(SERVICE_KV, "delete", &KvDeleteRequest { store: store.into(), key: key.into() })?;
    Ok(resp.deleted)
  }

  pub fn exists(store: impl Into<String>, key: impl Into<String>) -> Result<bool, String> {
    let resp: KvExistsResponse = rpc(SERVICE_KV, "exists", &KvExistsRequest { store: store.into(), key: key.into() })?;
    Ok(resp.exists)
  }

  pub fn list_keys(store: impl Into<String>) -> Result<Vec<String>, String> {
    let resp: KvListKeysResponse = rpc(SERVICE_KV, "list_keys", &KvListKeysRequest { store: store.into() })?;
    Ok(resp.keys)
  }

  pub fn list_keys_prefix(store: impl Into<String>, prefix: impl Into<String>) -> Result<Vec<String>, String> {
    let resp: KvListKeysResponse = rpc(SERVICE_KV, "list_keys_prefix", &KvListKeysPrefixRequest { store: store.into(), prefix: prefix.into() })?;
    Ok(resp.keys)
  }

  pub fn increment(store: impl Into<String>, key: impl Into<String>, delta: i64, ttl_ms: Option<u64>) -> Result<i64, String> {
    let resp: KvIncrementResponse = rpc(SERVICE_KV, "increment", &KvIncrementRequest { store: store.into(), key: key.into(), delta, ttl_ms })?;
    Ok(resp.value)
  }
}

/// Per-plugin runtime variables RPC client (`service = "variables"`).
pub mod variables {
  use super::*;
  use crate::services::SERVICE_VARIABLES;
  use crate::services::variables::*;

  pub fn get(key: impl Into<String>) -> Result<Option<String>, String> {
    let resp: VariableGetResponse = rpc(SERVICE_VARIABLES, "get", &VariableGetRequest { key: key.into() })?;
    Ok(resp.value)
  }

  pub fn list() -> Result<Vec<String>, String> {
    let resp: VariableListKeysResponse = rpc(SERVICE_VARIABLES, "list_keys", &())?;
    Ok(resp.keys)
  }
}

/// HTTP server route registration RPC client (`service = "server"`).
pub mod server {
  use super::*;
  use crate::services::SERVICE_SERVER;
  use crate::services::server::*;

  pub fn register_route(method: impl Into<String>, path: impl Into<String>, event_name: impl Into<String>) -> Result<u64, String> {
    let resp: RegisterRouteResponse = rpc(SERVICE_SERVER, "register_route", &RegisterRouteRequest { method: method.into(), path: path.into(), event_name: event_name.into() })?;
    Ok(resp.route_id)
  }

  pub fn register_streaming_route(method: impl Into<String>, path: impl Into<String>, event_name: impl Into<String>) -> Result<u64, String> {
    let resp: RegisterRouteResponse = rpc(SERVICE_SERVER, "register_streaming_route", &RegisterRouteRequest { method: method.into(), path: path.into(), event_name: event_name.into() })?;
    Ok(resp.route_id)
  }

  pub fn unregister_route(route_id: u64) -> Result<bool, String> {
    let resp: UnregisterRouteResponse = rpc(SERVICE_SERVER, "unregister_route", &UnregisterRouteRequest { route_id })?;
    Ok(resp.removed)
  }
}

/// Server-side rendering RPC client (`service = "ssr"`).
pub mod ssr {
  use super::*;
  use crate::services::SERVICE_SSR;
  use crate::services::ssr::*;

  pub fn register_head_hook(event_name: impl Into<String>, priority: i32) -> Result<u64, String> {
    let resp: RegisterHeadHookResponse = rpc(SERVICE_SSR, "register_head_hook", &RegisterHeadHookRequest { event_name: event_name.into(), priority })?;
    Ok(resp.hook_id)
  }

  pub fn unregister_head_hook(hook_id: u64) -> Result<bool, String> {
    let resp: UnregisterHeadHookResponse = rpc(SERVICE_SSR, "unregister_head_hook", &UnregisterHeadHookRequest { hook_id })?;
    Ok(resp.removed)
  }

  pub fn register_slot_provider(slot_name: impl Into<String>, source: SlotProviderSource, priority: i32) -> Result<u64, String> {
    let resp: RegisterSlotProviderResponse = rpc(SERVICE_SSR, "register_slot_provider", &RegisterSlotProviderRequest { slot_name: slot_name.into(), source, priority })?;
    Ok(resp.slot_id)
  }

  pub fn unregister_slot_provider(slot_id: u64) -> Result<bool, String> {
    let resp: UnregisterSlotProviderResponse = rpc(SERVICE_SSR, "unregister_slot_provider", &UnregisterSlotProviderRequest { slot_id })?;
    Ok(resp.removed)
  }

  pub fn render_fragment(req: &RenderFragmentRequest) -> Result<RenderFragmentResponse, String> {
    rpc(SERVICE_SSR, "render_fragment", req)
  }

  pub fn render_template(req: &RenderTemplateRequest) -> Result<RenderTemplateResponse, String> {
    rpc(SERVICE_SSR, "render_template", req)
  }
}
