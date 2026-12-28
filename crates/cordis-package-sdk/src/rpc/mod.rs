//! Typed binary `postcard` RPC client wrappers for built-in Cordis host services.
use crate::codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError};
use crate::runtime::{call_raw, decode_str, register_callback, unregister_callback, with_encoded};
use alloc::{string::String, string::ToString, vec::Vec};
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
pub(super) trait WireOut {
  fn push_byte(&mut self, b: u8);
  fn write_slice(&mut self, bytes: &[u8]);
  #[inline(always)]
  fn write_varint(&mut self, mut v: u64) {
    while v >= 0x80 {
      self.push_byte((v as u8) | 0x80);
      v >>= 7;
    }
    self.push_byte(v as u8);
  }
  #[inline(always)]
  fn write_lp(&mut self, bytes: &[u8]) {
    self.write_varint(bytes.len() as u64);
    self.write_slice(bytes);
  }
}
pub(super) struct SliceOut<'a>(pub(super) &'a mut [u8], pub(super) usize);
impl WireOut for SliceOut<'_> {
  #[inline(always)]
  fn push_byte(&mut self, b: u8) {
    self.0[self.1] = b;
    self.1 += 1;
  }
  #[inline(always)]
  fn write_slice(&mut self, bytes: &[u8]) {
    let end = self.1 + bytes.len();
    self.0[self.1..end].copy_from_slice(bytes);
    self.1 = end;
  }
}
impl WireOut for Vec<u8> {
  #[inline(always)]
  fn push_byte(&mut self, b: u8) {
    self.push(b);
  }
  #[inline(always)]
  fn write_slice(&mut self, bytes: &[u8]) {
    self.extend_from_slice(bytes);
  }
}
macro_rules! with_slice_frame {
  ($total:expr, |$out:ident| $write:expr, |$bytes:ident| $finish:expr) => {{
    let total = $total;
    if total > DEFAULT_MAX_WIRE_PAYLOAD_BYTES { return Err(payload_too_large(total)); }
    if total <= 128 {
      let mut buf = [0u8; 128];
      let mut $out = SliceOut(&mut buf, 0);
      $write;
      let $bytes: &[u8] = &$out.0[..$out.1];
      $finish
    } else {
      let mut buf = alloc::vec![0u8; total];
      let mut $out = SliceOut(&mut buf, 0);
      $write;
      let $bytes: &[u8] = &buf;
      $finish
    }
  }};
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
macro_rules! rpc_fns {
  ($service:expr; $($name:ident ($($arg:ident : $ty:ty),* $(,)?) => $method:literal, $req:expr => $res:tt $(: $field:ident -> $out:ty)?;)*) => {
    $(rpc_fns!(@one $service; $name ($($arg: $ty),*) => $method, $req => $res $(: $field -> $out)?);)*
  };
  (@one $service:expr; $name:ident ($($arg:ident : $ty:ty),*) => $method:literal, $req:expr => ()) => {
    pub fn $name($($arg: $ty),*) -> Result<(), String> { rpc_raw($service, $method, $req).map(|_| ()) }
  };
  (@one $service:expr; $name:ident ($($arg:ident : $ty:ty),*) => $method:literal, $req:expr => $res:ty : $field:ident -> $out:ty) => {
    pub fn $name($($arg: $ty),*) -> Result<$out, String> { rpc::<_, $res>($service, $method, $req).map(|r| r.$field) }
  };
  (@one $service:expr; $name:ident ($($arg:ident : $ty:ty),*) => $method:literal, $req:expr => $res:ty) => { pub fn $name($($arg: $ty),*) -> Result<$res, String> { rpc($service, $method, $req) } };
}
macro_rules! callback_wrappers {
  (
    $svc:expr;
    $(on $on:ident ($($req:ty),+) -> $res:ty;)*
    $(off $off:ident;)*
    $(fixed $fon:ident / $foff:ident : $meth:expr, ($freq:ty) -> $fres:ty;)*
    $(bind $bn:ident ($($ba:ident : $bt:ty),* ; $ev:ident : impl AsRef<str> $(, $ta:ident : $tt:ty)*) : ($($breq:ty),+) -> $bres:ty => $reg:expr, $bon:ident;)*
    $(unbind $un:ident ($id:ident) => $unreg:ident;)*
  ) => {
    $(callback_wrappers!(@on $svc; $on ($($req),+) -> $res);)*
    $(pub fn $off(event_name: &str) -> bool { unregister_callback($svc, event_name) })*
    $(
      pub fn $fon<F: FnMut($freq) -> Result<$fres, String> + Send + 'static>(handler: F) { register_callback($svc, $meth, handler); }
      pub fn $foff() -> bool { unregister_callback($svc, $meth) }
    )*
    $(pub fn $bn<F: FnMut($($breq),+) -> Result<$bres, String> + Send + 'static>($($ba: $bt,)* $ev: impl AsRef<str>, $($ta: $tt,)* handler: F) -> Result<u64, String> {
      let $ev = $ev.as_ref();
      $reg.inspect(|_| $bon($ev, handler))
    })*
    $(pub fn $un($id: u64, event_name: &str) -> Result<bool, String> { $unreg($id).inspect(|&r| if r { unregister_callback($svc, event_name); }) })*
  };
  (@on $svc:expr; $on:ident ($req:ty) -> $res:ty) => {
    pub fn $on<F: FnMut($req) -> Result<$res, String> + Send + 'static>(event_name: &str, handler: F) { register_callback($svc, event_name, handler); }
  };
  (@on $svc:expr; $on:ident ($a:ty, $b:ty) -> $res:ty) => {
    pub fn $on<F: FnMut($a, $b) -> Result<$res, String> + Send + 'static>(event_name: &str, mut handler: F) {
      register_callback($svc, event_name, move |(a, b): ($a, $b)| handler(a, b));
    }
  };
}
pub mod http;
pub mod kv;
pub mod logger;
pub mod fs {
  use super::*;
  use crate::fs::*;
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
  use crate::services::{SERVICE_TIMER, timer::*};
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
  macro_rules! timer_sched {
    ($($raw:ident / $typed:ident => $repeat:expr;)*) => { $(
      pub fn $raw(delay_ms: u64, event_name: impl AsRef<str>, payload: impl AsRef<[u8]>) -> Result<u64, String> { schedule_borrowed(delay_ms, event_name.as_ref(), payload.as_ref(), $repeat) }
      pub fn $typed<T: Serialize + ?Sized>(delay_ms: u64, event_name: impl AsRef<str>, payload: &T) -> Result<u64, String> {
        with_encoded_str(payload, |b| schedule_borrowed(delay_ms, event_name.as_ref(), b, $repeat))
      }
    )* };
  }
  timer_sched! { after / after_typed => false; every / every_typed => true; }
}
macro_rules! kv_str_rpc_mod {
  ($mod_name:ident, $svc:ident, $get_res:ty, $list_res:ty) => {
    pub mod $mod_name {
      use super::*;
      use crate::services::$svc;
      rpc_fns! { $svc; get(key: impl AsRef<str>) => "get", &(key.as_ref(),) => $get_res : value -> Option<String>; list() => "list_keys", &() => $list_res : keys -> Vec<String>; }
    }
  };
}
kv_str_rpc_mod!(env, SERVICE_ENV, crate::services::env::EnvGetResponse, crate::services::env::EnvListResponse);
kv_str_rpc_mod!(variables, SERVICE_VARIABLES, crate::services::variables::VariableGetResponse, crate::services::variables::VariableListKeysResponse);
pub mod server {
  use super::*;
  use crate::{BTreeMap, runtime::register_callback_raw, services::SERVICE_SERVER, services::server::*};
  use cordis_integrity::{WireCursor, WireCursorError};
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
  #[inline(always)]
  fn read_string(c: &mut WireCursor<'_>) -> Result<String, String> {
    c.read_str().map(String::from).map_err(wire_err)
  }
  #[inline(always)]
  fn read_pair_len(c: &mut WireCursor<'_>) -> Result<usize, String> {
    let len = c.read_varint_usize().map_err(wire_err)?;
    if len > c.remaining_len() / 2 { Err(wire_err(WireCursorError::UnexpectedEnd)) } else { Ok(len) }
  }
  #[inline]
  fn read_pairs(c: &mut WireCursor<'_>) -> Result<Vec<(String, String)>, String> {
    let len = read_pair_len(c)?;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
      out.push((read_string(c)?, read_string(c)?));
    }
    Ok(out)
  }
  fn decode_http_request(bytes: &[u8]) -> Result<HttpRequestEnvelope, String> {
    if bytes.len() > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(payload_too_large(bytes.len()));
    }
    let mut c = WireCursor::new(bytes);
    let (method, url, path, query, headers) = (read_string(&mut c)?, read_string(&mut c)?, read_string(&mut c)?, read_pairs(&mut c)?, read_pairs(&mut c)?);
    let mut params = BTreeMap::new();
    for _ in 0..read_pair_len(&mut c)? {
      params.insert(read_string(&mut c)?, read_string(&mut c)?);
    }
    let body = c.read_len_bytes().map_err(wire_err)?.to_vec();
    if !c.is_empty() { Err(GuestError::TrailingBytes { remaining: c.remaining_len() }.to_string()) } else { Ok(HttpRequestEnvelope { method, url, path, query, headers, params, body }) }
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
    let mut out = Vec::with_capacity(exact);
    out.write_varint(u64::from(resp.status));
    out.write_lp(resp.status_text.as_bytes());
    out.write_varint(resp.headers.len() as u64);
    for (k, v) in &resp.headers {
      out.write_lp(k.as_bytes());
      out.write_lp(v.as_bytes());
    }
    out.write_lp(&resp.body);
    Ok(out)
  }
  pub fn on_route<F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static>(event_name: &str, mut handler: F) {
    register_callback_raw(SERVICE_SERVER, event_name, move |payload| encode_http_response(&handler(decode_http_request(payload)?)?));
  }
  rpc_fns! { SERVICE_SERVER;
    register_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>)
      => "register_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
    register_streaming_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>)
      => "register_streaming_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
    register_inbound_streaming_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>)
      => "register_inbound_streaming_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
    register_duplex_streaming_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>)
      => "register_duplex_streaming_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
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
    bind register_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>):
      (HttpRequestEnvelope) -> HttpResponseEnvelope => register_route(method, path, event_name), on_route;
    bind register_streaming_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>):
      (HttpRequestEnvelope) -> HttpStreamRouteResponse => register_streaming_route(method, path, event_name), on_streaming_route;
    bind register_inbound_streaming_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>):
      (HttpStreamingRequestEnvelope) -> HttpResponseEnvelope => register_inbound_streaming_route(method, path, event_name), on_inbound_streaming_route;
    bind register_duplex_streaming_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>):
      (HttpStreamingRequestEnvelope) -> HttpStreamRouteResponse => register_duplex_streaming_route(method, path, event_name), on_duplex_streaming_route;
    unbind unregister_route_handler(route_id) => unregister_route;
  }
}
#[cfg(feature = "ssr")]
pub mod ssr {
  use super::*;
  use crate::services::{SERVICE_SSR, ssr::*};
  rpc_fns! { SERVICE_SSR;
    register_head_hook(event_name: impl AsRef<str>, priority: i32) => "register_head_hook", &(event_name.as_ref(), priority) => RegisterHeadHookResponse : hook_id -> u64;
    unregister_head_hook(hook_id: u64) => "unregister_head_hook", &UnregisterHeadHookRequest { hook_id } => UnregisterHeadHookResponse : removed -> bool;
    register_slot_provider(slot_name: impl AsRef<str>, source: SlotProviderSource, priority: i32)
      => "register_slot_provider", &(slot_name.as_ref(), &source, priority) => RegisterSlotProviderResponse : slot_id -> u64;
    unregister_slot_provider(slot_id: u64) => "unregister_slot_provider", &UnregisterSlotProviderRequest { slot_id } => UnregisterSlotProviderResponse : removed -> bool;
    register_template_helper(helper_name: impl AsRef<str>, event_name: impl AsRef<str>)
      => "register_template_helper", &(helper_name.as_ref(), event_name.as_ref()) => RegisterTemplateHelperResponse : helper_id -> u64;
    unregister_template_helper(helper_id: u64) => "unregister_template_helper", &UnregisterTemplateHelperRequest { helper_id } => UnregisterTemplateHelperResponse : removed -> bool;
    render_fragment(req: &RenderFragmentRequest) => "render_fragment", req => RenderFragmentResponse;
    render_template(req: &RenderTemplateRequest) => "render_template", req => RenderTemplateResponse;
  }
  callback_wrappers! { SERVICE_SSR;
    on on_head_hook(String, String) -> Vec<HeadElement>;
    on on_slot_provider(String, Vec<u8>) -> String;
    on on_slot_provider_fragment(String, Vec<u8>) -> FragmentBody;
    on on_template_helper(Vec<TemplateValue>) -> TemplateValue;
    off off_head_hook;
    off off_slot_provider;
    off off_template_helper;
    bind register_head_hook_handler(; event_name: impl AsRef<str>, priority: i32): (String, String) -> Vec<HeadElement> => register_head_hook(event_name, priority), on_head_hook;
    bind register_slot_provider_handler(slot_name: impl AsRef<str>; event_name: impl AsRef<str>, priority: i32):
      (String, Vec<u8>) -> String => register_slot_provider(slot_name, SlotProviderSource::Event(event_name.to_string()), priority), on_slot_provider;
    bind register_slot_provider_fragment_handler(slot_name: impl AsRef<str>; event_name: impl AsRef<str>, priority: i32):
      (String, Vec<u8>) -> FragmentBody => register_slot_provider(slot_name, SlotProviderSource::Event(event_name.to_string()), priority), on_slot_provider_fragment;
    bind register_template_helper_handler(helper_name: impl AsRef<str>; event_name: impl AsRef<str>):
      (Vec<TemplateValue>) -> TemplateValue => register_template_helper(helper_name, event_name), on_template_helper;
    unbind unregister_head_hook_handler(hook_id) => unregister_head_hook;
    unbind unregister_slot_provider_handler(slot_id) => unregister_slot_provider;
    unbind unregister_template_helper_handler(helper_id) => unregister_template_helper;
  }
}
