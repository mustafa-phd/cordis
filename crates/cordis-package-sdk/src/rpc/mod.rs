//! Typed binary `postcard` RPC client wrappers for built-in Cordis host services.
use crate::codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError};
use crate::decode_str;
use crate::runtime::{call_raw, register_callback, unregister_callback, with_encoded};
use alloc::{
  string::{String, ToString},
  vec::Vec,
};
use cordis_integrity::varint_u64_len;
use serde::{Serialize, de::DeserializeOwned};

struct BorrowedBytes<'a>(&'a [u8]);
impl Serialize for BorrowedBytes<'_> {
  #[inline]
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(self.0)
  }
}

#[inline]
pub(super) const fn lp_len(n: usize) -> usize {
  varint_u64_len(n as u64) + n
}

#[cold]
pub(super) fn payload_too_large(size: usize) -> String {
  GuestError::PayloadTooLarge { size, limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES }.to_string()
}

#[inline]
pub(super) fn write_varint_slice(dst: &mut [u8], pos: &mut usize, mut v: u64) {
  while v >= 0x80 {
    dst[*pos] = (v as u8) | 0x80;
    *pos += 1;
    v >>= 7;
  }
  dst[*pos] = v as u8;
  *pos += 1;
}

#[inline]
pub(super) fn write_lp_slice(dst: &mut [u8], pos: &mut usize, bytes: &[u8]) {
  write_varint_slice(dst, pos, bytes.len() as u64);
  let end = *pos + bytes.len();
  dst[*pos..end].copy_from_slice(bytes);
  *pos = end;
}

#[inline]
fn with_encoded_str<T: Serialize + ?Sized, R>(value: &T, f: impl FnOnce(&[u8]) -> Result<R, String>) -> Result<R, String> {
  with_encoded(value, f).map_err(|e| e.to_string())?
}

#[inline]
fn rpc_raw<Req: Serialize + ?Sized>(service: &str, method: &str, req: &Req) -> Result<Vec<u8>, String> {
  with_encoded_str(req, |payload| call_raw(service, method, payload))
}

#[inline]
fn rpc<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, String> {
  decode_str(&rpc_raw(service, method, req)?)
}

fn register_and_bind(reg: Result<u64, String>, bind: impl FnOnce()) -> Result<u64, String> {
  let id = reg?;
  bind();
  Ok(id)
}

fn unregister_and_unbind(unreg: Result<bool, String>, service: &str, event_name: &str) -> Result<bool, String> {
  let r = unreg?;
  if r {
    unregister_callback(service, event_name);
  }
  Ok(r)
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

pub mod http;
pub mod kv;
pub mod logger;

pub mod fs {
  use super::*;
  use crate::fs::{
    DirEntry, ReadDirResponse, ReadFileRangeResponse, ReadFileResponse, Stats, WriteStreamAbortRequest, WriteStreamAbortResponse, WriteStreamChunkResponse, WriteStreamFinishRequest,
    WriteStreamOpenResponse,
  };
  use crate::services::SERVICE_FS;
  rpc_fns! { SERVICE_FS;
    read_file(path: impl AsRef<str>) => "read_file", &(path.as_ref(),) => ReadFileResponse : data -> Vec<u8>;
    read_file_range(path: impl AsRef<str>, offset: u64, length: u32) => "read_file_range", &(path.as_ref(), offset, length) => ReadFileRangeResponse;
    write_file(path: impl AsRef<str>, data: impl AsRef<[u8]>) => "write_file", &(path.as_ref(), BorrowedBytes(data.as_ref())) => ();
    write_stream_open(path: impl AsRef<str>) => "write_stream_open", &(path.as_ref(),) => WriteStreamOpenResponse : stream_id -> u64;
    write_stream_chunk(stream_id: u64, chunk: impl AsRef<[u8]>) => "write_stream_chunk", &(stream_id, BorrowedBytes(chunk.as_ref())) => WriteStreamChunkResponse : written -> u32;
    write_stream_finish(stream_id: u64) => "write_stream_finish", &WriteStreamFinishRequest { stream_id } => ();
    write_stream_abort(stream_id: u64) => "write_stream_abort", &WriteStreamAbortRequest { stream_id } => WriteStreamAbortResponse : aborted -> bool;
    stat(path: impl AsRef<str>) => "stat", &(path.as_ref(),) => Stats;
    read_dir(path: impl AsRef<str>) => "read_dir", &(path.as_ref(),) => ReadDirResponse : entries -> Vec<DirEntry>;
    mkdir(path: impl AsRef<str>, recursive: bool) => "mkdir", &(path.as_ref(), recursive) => ();
    remove(path: impl AsRef<str>, recursive: bool, force: bool) => "remove", &(path.as_ref(), recursive, force) => ();
    rename(from: impl AsRef<str>, to: impl AsRef<str>) => "rename", &(from.as_ref(), to.as_ref()) => ();
  }
}

pub mod timer {
  use super::*;
  use crate::services::SERVICE_TIMER;
  use crate::services::timer::*;
  rpc_fns! { SERVICE_TIMER;
    schedule(req: &ScheduleTimerRequest) => "schedule", req => ScheduleTimerResponse : timer_id -> u64;
    cancel(timer_id: u64) => "cancel", &CancelTimerRequest { timer_id } => CancelTimerResponse : cancelled -> bool;
    pause(timer_id: u64) => "pause", &TimerIdRequest { timer_id } => PauseTimerResponse : paused -> bool;
    resume(timer_id: u64) => "resume", &TimerIdRequest { timer_id } => ResumeTimerResponse : resumed -> bool;
    trigger(timer_id: u64) => "trigger", &TimerIdRequest { timer_id } => TriggerTimerResponse : triggered -> bool;
    get(timer_id: u64) => "get", &TimerIdRequest { timer_id } => GetTimerResponse : info -> Option<TimerInfo>;
    list() => "list", &() => ListTimersResponse : timers -> Vec<TimerInfo>;
    active_count() => "active_count", &() => ActiveTimerCountResponse : count -> u64;
    next_runs(timer_id: u64, count: u32) => "next_runs", &NextRunsRequest { timer_id, count } => NextRunsResponse : timestamps_utc_ms -> Vec<i64>;
    schedule_cron(req: &ScheduleCronRequest) => "schedule_cron", req => ScheduleTimerResponse : timer_id -> u64;
    schedule_named(req: &ScheduleNamedTimerRequest) => "schedule_named", req => ScheduleTimerResponse : timer_id -> u64;
    cancel_named(name: impl AsRef<str>) => "cancel_named", &(name.as_ref(),) => CancelTimerResponse : cancelled -> bool;
    pause_named(name: impl AsRef<str>) => "pause_named", &(name.as_ref(),) => PauseNamedTimerResponse : paused -> bool;
    resume_named(name: impl AsRef<str>) => "resume_named", &(name.as_ref(),) => ResumeNamedTimerResponse : resumed -> bool;
    trigger_named(name: impl AsRef<str>) => "trigger_named", &(name.as_ref(),) => TriggerTimerResponse : triggered -> bool;
    get_named(name: impl AsRef<str>) => "get_named", &(name.as_ref(),) => GetNamedTimerResponse : info -> Option<NamedTimerInfo>;
    list_named() => "list_named", &() => ListNamedTimersResponse : timers -> Vec<NamedTimerInfo>;
  }
  fn schedule_borrowed(delay_ms: u64, event_name: &str, payload: &[u8], repeat: bool) -> Result<u64, String> {
    rpc::<_, ScheduleTimerResponse>(SERVICE_TIMER, "schedule", &(delay_ms, event_name, BorrowedBytes(payload), repeat)).map(|r| r.timer_id)
  }

  pub fn after(delay_ms: u64, event_name: impl AsRef<str>, payload: impl AsRef<[u8]>) -> Result<u64, String> {
    schedule_borrowed(delay_ms, event_name.as_ref(), payload.as_ref(), false)
  }

  pub fn every(delay_ms: u64, event_name: impl AsRef<str>, payload: impl AsRef<[u8]>) -> Result<u64, String> {
    schedule_borrowed(delay_ms, event_name.as_ref(), payload.as_ref(), true)
  }

  pub fn after_typed<T: Serialize + ?Sized>(delay_ms: u64, event_name: impl AsRef<str>, payload: &T) -> Result<u64, String> {
    with_encoded_str(payload, |bytes| schedule_borrowed(delay_ms, event_name.as_ref(), bytes, false))
  }

  pub fn every_typed<T: Serialize + ?Sized>(delay_ms: u64, event_name: impl AsRef<str>, payload: &T) -> Result<u64, String> {
    with_encoded_str(payload, |bytes| schedule_borrowed(delay_ms, event_name.as_ref(), bytes, true))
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

pub mod server {
  use super::*;
  use crate::BTreeMap;
  use crate::runtime::register_callback_raw;
  use crate::services::SERVICE_SERVER;
  use crate::services::server::*;
  use cordis_integrity::{WireCursor, WireCursorError, write_len_prefixed_bytes, write_varint_u64};
  pub const METHOD_STREAM_CHUNK: &str = "stream_chunk";
  pub const METHOD_STREAM_CLOSE: &str = "stream_close";
  #[cold]
  fn wire_err(err: WireCursorError) -> String {
    String::from(match err {
      WireCursorError::UnexpectedEnd => "postcard deserialize unexpected end",
      WireCursorError::BadVarint(_) | WireCursorError::LimitExceeded { .. } => "postcard deserialize invalid varint",
      WireCursorError::BadUtf8 => "postcard deserialize invalid UTF-8",
    })
  }
  #[inline]
  fn read_pairs(cursor: &mut WireCursor<'_>) -> Result<Vec<(String, String)>, String> {
    let len = cursor.read_varint_usize().map_err(wire_err)?;
    if len == 0 {
      return Ok(Vec::new());
    }
    if len > cursor.remaining_len() / 2 {
      return Err(wire_err(WireCursorError::UnexpectedEnd));
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
      out.push((String::from(cursor.read_str().map_err(wire_err)?), String::from(cursor.read_str().map_err(wire_err)?)));
    }
    Ok(out)
  }
  fn decode_http_request(bytes: &[u8]) -> Result<HttpRequestEnvelope, String> {
    if bytes.len() > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(payload_too_large(bytes.len()));
    }
    let mut cursor = WireCursor::new(bytes);
    let method = String::from(cursor.read_str().map_err(wire_err)?);
    let url = String::from(cursor.read_str().map_err(wire_err)?);
    let path = String::from(cursor.read_str().map_err(wire_err)?);
    let query = read_pairs(&mut cursor)?;
    let headers = read_pairs(&mut cursor)?;
    let params_len = cursor.read_varint_usize().map_err(wire_err)?;
    if params_len > cursor.remaining_len() / 2 {
      return Err(wire_err(WireCursorError::UnexpectedEnd));
    }
    let mut params = BTreeMap::new();
    for _ in 0..params_len {
      params.insert(String::from(cursor.read_str().map_err(wire_err)?), String::from(cursor.read_str().map_err(wire_err)?));
    }
    let body = cursor.read_len_bytes().map_err(wire_err)?.to_vec();
    if !cursor.is_empty() {
      return Err(GuestError::TrailingBytes { remaining: cursor.remaining_len() }.to_string());
    }
    Ok(HttpRequestEnvelope { method, url, path, query, headers, params, body })
  }
  fn encode_http_response(resp: &HttpResponseEnvelope) -> Result<Vec<u8>, String> {
    let exact = varint_u64_len(u64::from(resp.status))
      .saturating_add(lp_len(resp.status_text.len()))
      .saturating_add(varint_u64_len(resp.headers.len() as u64))
      .saturating_add(resp.headers.iter().fold(0usize, |a, (k, v)| a.saturating_add(lp_len(k.len())).saturating_add(lp_len(v.len()))))
      .saturating_add(lp_len(resp.body.len()));
    if exact > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(payload_too_large(exact));
    }
    if exact <= 256 {
      let mut buf = [0u8; 256];
      let mut pos = 0;
      write_varint_slice(&mut buf, &mut pos, u64::from(resp.status));
      write_lp_slice(&mut buf, &mut pos, resp.status_text.as_bytes());
      write_varint_slice(&mut buf, &mut pos, resp.headers.len() as u64);
      for (k, v) in &resp.headers {
        write_lp_slice(&mut buf, &mut pos, k.as_bytes());
        write_lp_slice(&mut buf, &mut pos, v.as_bytes());
      }
      write_lp_slice(&mut buf, &mut pos, &resp.body);
      return Ok(buf[..pos].to_vec());
    }
    let mut out = Vec::with_capacity(exact);
    write_varint_u64(&mut out, u64::from(resp.status));
    write_len_prefixed_bytes(&mut out, resp.status_text.as_bytes());
    write_varint_u64(&mut out, resp.headers.len() as u64);
    for (k, v) in &resp.headers {
      write_len_prefixed_bytes(&mut out, k.as_bytes());
      write_len_prefixed_bytes(&mut out, v.as_bytes());
    }
    write_len_prefixed_bytes(&mut out, &resp.body);
    Ok(out)
  }
  pub fn on_route<F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static>(event_name: &str, mut handler: F) {
    register_callback_raw(SERVICE_SERVER, event_name, move |payload| encode_http_response(&handler(decode_http_request(payload)?)?));
  }
  rpc_fns! { SERVICE_SERVER;
    register_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
    register_streaming_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_streaming_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
    register_inbound_streaming_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_inbound_streaming_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
    register_duplex_streaming_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_duplex_streaming_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
    request_body_read(stream_id: u64, max_bytes: Option<u32>) => "request_body_read", &HttpRequestBodyReadRequest { stream_id, max_bytes } => HttpRequestBodyReadResponse;
    request_body_close(stream_id: u64) => "request_body_close", &HttpRequestBodyCloseRequest { stream_id } => HttpRequestBodyCloseResponse : closed -> bool;
    unregister_route(route_id: u64) => "unregister_route", &UnregisterRouteRequest { route_id } => UnregisterRouteResponse : removed -> bool;
  }
  callback_wrappers! { SERVICE_SERVER;
    on on_streaming_route(HttpRequestEnvelope) -> HttpStreamRouteResponse;
    on on_inbound_streaming_route(HttpStreamingRequestEnvelope) -> HttpResponseEnvelope;
    on on_duplex_streaming_route(HttpStreamingRequestEnvelope) -> HttpStreamRouteResponse;
    off off_route;
    fixed on_stream_chunk / off_stream_chunk: METHOD_STREAM_CHUNK, (HttpStreamChunkRequest) -> HttpStreamChunkResponse;
    fixed on_stream_close / off_stream_close: METHOD_STREAM_CLOSE, (HttpStreamRouteCloseRequest) -> HttpStreamRouteCloseResponse;
    bind register_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>): (HttpRequestEnvelope) -> HttpResponseEnvelope => register_route(method, path, event_name), on_route;
    bind register_streaming_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>): (HttpRequestEnvelope) -> HttpStreamRouteResponse => register_streaming_route(method, path, event_name), on_streaming_route;
    bind register_inbound_streaming_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>): (HttpStreamingRequestEnvelope) -> HttpResponseEnvelope => register_inbound_streaming_route(method, path, event_name), on_inbound_streaming_route;
    bind register_duplex_streaming_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>): (HttpStreamingRequestEnvelope) -> HttpStreamRouteResponse => register_duplex_streaming_route(method, path, event_name), on_duplex_streaming_route;
    unbind unregister_route_handler(route_id) => unregister_route;
  }
}

#[cfg(feature = "ssr")]
pub mod ssr {
  use super::*;
  use crate::services::SERVICE_SSR;
  use crate::services::ssr::*;
  rpc_fns! { SERVICE_SSR;
    register_head_hook(event_name: impl AsRef<str>, priority: i32) => "register_head_hook", &(event_name.as_ref(), priority) => RegisterHeadHookResponse : hook_id -> u64;
    unregister_head_hook(hook_id: u64) => "unregister_head_hook", &UnregisterHeadHookRequest { hook_id } => UnregisterHeadHookResponse : removed -> bool;
    register_slot_provider(slot_name: impl AsRef<str>, source: SlotProviderSource, priority: i32) => "register_slot_provider", &(slot_name.as_ref(), &source, priority) => RegisterSlotProviderResponse : slot_id -> u64;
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
