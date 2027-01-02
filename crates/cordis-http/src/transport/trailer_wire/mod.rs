mod framing;
mod h2_info;

use super::h1_wire::{
  CursorBuf, DeferredEnd, H1FramingError, H1FramingHooks, H1Phase, HeadStep, ReadBufs, WriteBufs, drain_read_passthrough, drain_write_passthrough, drive_h1_framing, is_valid_http_field_value_bytes,
  move_read_bytes, parse_h1_request_head, parse_h1_response_head, trim_ows,
};
use framing::{
  H2_PREFACE, MAX_HEAD_BYTES, MAX_TRAILER_HEADERS, MAX_TRAILER_SECTION_BYTES, encode_h2_trailers_block, parse_h2_frame_header, write_h1_trailers, write_h2_trailer_frames, write_head_with_internal_ids,
};
pub(super) use framing::{INTERNAL_CONNECT_ID_HEADER, INTERNAL_TRAILER_ID_HEADER, parse_trailer_id};
use h2_info::H2InfoReader;

use crate::{
  body::HttpVersion,
  error::HttpError,
  headers::{HttpHeaders, is_valid_http_token},
  settings::{InformationalHook, InformationalResponse},
};
use ntex::{
  Error as NtexError, SharedCfg,
  connect::{Connect, ConnectError},
  io::{Filter, FilterBuf, FilterLayer, Io, Sealed, types::HttpProtocol},
  service::{Ctx, Service},
  util::{BytePages, BytesMut as NtexBytesMut},
};
use ntex_httparse::Status;
use std::{
  borrow::Cow,
  cell::{Cell, RefCell},
  collections::VecDeque,
  convert::Infallible,
  io,
  rc::Rc,
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  task::{Context, Poll, Waker},
  time::Duration,
};
use tokio::sync::oneshot;

#[derive(Debug, Clone, Copy)]
pub(in crate::transport) struct ConnectTiming {
  pub(in crate::transport) tcp: Duration,
  pub(in crate::transport) tls: Option<Duration>,
}

pub(in crate::transport) type H2ConnectRecorder = Rc<dyn Fn(&str, u16, Option<std::net::SocketAddr>, ConnectTiming, std::sync::Weak<AtomicBool>)>;

#[derive(Clone, Default)]
pub(in crate::transport) struct InfoHookDispatch {
  active: Rc<RefCell<Option<(InformationalHook, usize)>>>,
}
pub(in crate::transport) struct InfoHookGuard {
  dispatch: InfoHookDispatch,
}
impl Drop for InfoHookGuard {
  fn drop(&mut self) {
    let mut active = self.dispatch.active.borrow_mut();
    if let Some((_, count)) = active.as_mut() {
      *count = count.saturating_sub(1);
      if *count == 0 {
        *active = None;
      }
    }
  }
}
impl InfoHookDispatch {
  pub(in crate::transport) fn try_acquire(&self, hook: &InformationalHook) -> Option<InfoHookGuard> {
    let mut active = self.active.borrow_mut();
    match active.as_mut() {
      None => {
        *active = Some((Arc::clone(hook), 1));
        Some(InfoHookGuard { dispatch: self.clone() })
      }
      Some((existing, count)) if Arc::ptr_eq(existing, hook) => {
        *count = count.saturating_add(1);
        Some(InfoHookGuard { dispatch: self.clone() })
      }
      Some(_) => None,
    }
  }
  #[inline]
  pub(super) fn has_hook(&self) -> bool {
    self.active.borrow().is_some()
  }
  pub(super) fn invoke(&self, resp: &InformationalResponse) {
    let hook = self.active.borrow().as_ref().map(|(h, _)| Arc::clone(h));
    if let Some(h) = hook {
      h(resp);
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::transport) enum ExpectGateOutcome {
  Continue,
  EarlyResponse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectGateState {
  Waiting,
  Continue,
  EarlyResponse,
}

struct ExpectGateInner {
  state: Cell<ExpectGateState>,
  waker: RefCell<Option<Waker>>,
}

#[derive(Clone)]
pub(in crate::transport) struct ExpectContinueGate(Rc<ExpectGateInner>);

impl ExpectContinueGate {
  pub(in crate::transport) fn new() -> Self {
    Self(Rc::new(ExpectGateInner { state: Cell::new(ExpectGateState::Waiting), waker: RefCell::new(None) }))
  }
  fn transition(&self, next: ExpectGateState) {
    if self.0.state.get() == ExpectGateState::Waiting {
      self.0.state.set(next);
      if let Some(w) = self.0.waker.borrow_mut().take() {
        w.wake();
      }
    }
  }
  #[inline]
  pub(super) fn allow_continue(&self) {
    self.transition(ExpectGateState::Continue);
  }
  #[inline]
  pub(super) fn early_response(&self) {
    self.transition(ExpectGateState::EarlyResponse);
  }
  pub(in crate::transport) fn poll_outcome(&self, cx: &mut Context<'_>) -> Poll<ExpectGateOutcome> {
    match self.0.state.get() {
      ExpectGateState::Waiting => {
        *self.0.waker.borrow_mut() = Some(cx.waker().clone());
        Poll::Pending
      }
      ExpectGateState::Continue => Poll::Ready(ExpectGateOutcome::Continue),
      ExpectGateState::EarlyResponse => Poll::Ready(ExpectGateOutcome::EarlyResponse),
    }
  }
}

pub(super) type TrailersRx = oneshot::Receiver<Result<Option<HttpHeaders>, HttpError>>;
pub(super) type TrailersTx = oneshot::Sender<Result<Option<HttpHeaders>, HttpError>>;
pub(super) type PendingReqTrailers = Rc<RefCell<Option<HttpHeaders>>>;
pub(super) type UpgradeIoSlot = Rc<RefCell<Option<ntex::io::IoRef>>>;
const MAX_HEADER_SLOTS: usize = 1024;

pub(super) enum SlotState {
  Ready(Option<HttpHeaders>),
  Pending(TrailersRx),
  Upgrade(ntex::io::IoRef),
  ConnectTiming(ConnectTiming),
}

enum SlabSlot {
  Vacant { generation: u32, next_free: Option<u32> },
  Occupied { generation: u32, state: SlotState },
}

#[inline]
fn mac_meta(key: &[u8; 32], meta: u64) -> u64 {
  let mut h = cordis_integrity::Blake3Hasher::new_keyed(key);
  h.update(&meta.to_le_bytes());
  let out = h.finalize();
  u64::from_le_bytes(out.as_bytes()[..8].try_into().expect("32 >= 8"))
}

#[inline]
fn next_generation(generation: u32) -> u32 {
  let g = generation.wrapping_add(1);
  if g == 0 { 1 } else { g }
}

struct TrailerRegistryInner {
  slots: Vec<SlabSlot>,
  free_head: Option<u32>,
  occupied: usize,
  counter: Option<Arc<AtomicUsize>>,
  seed: Option<[u8; 32]>,
}
impl Drop for TrailerRegistryInner {
  fn drop(&mut self) {
    if let Some(c) = &self.counter
      && self.occupied > 0
    {
      c.fetch_sub(self.occupied, Ordering::Relaxed);
    }
  }
}

#[derive(Clone)]
pub(super) struct TrailerRegistry(Rc<RefCell<TrailerRegistryInner>>);
impl TrailerRegistry {
  pub(super) fn with_counter(counter: Arc<AtomicUsize>) -> Self {
    let mut seed = [0u8; 32];
    let seed = getrandom::fill(&mut seed).ok().map(|()| seed);
    Self(Rc::new(RefCell::new(TrailerRegistryInner { slots: Vec::new(), free_head: None, occupied: 0, counter: Some(counter), seed })))
  }
  fn insert_slot(&self, state: SlotState) -> Option<u128> {
    let mut inner = self.0.borrow_mut();
    let key = inner.seed?;
    let (idx, generation) = if let Some(free_idx) = inner.free_head {
      let i = free_idx as usize;
      let (generation, next_free) = match inner.slots[i] {
        SlabSlot::Vacant { generation, next_free } => (generation, next_free),
        SlabSlot::Occupied { .. } => return None,
      };
      inner.free_head = next_free;
      inner.slots[i] = SlabSlot::Occupied { generation, state };
      (free_idx, generation)
    } else {
      let idx = u32::try_from(inner.slots.len()).ok()?;
      let generation = 1u32;
      inner.slots.push(SlabSlot::Occupied { generation, state });
      (idx, generation)
    };
    inner.occupied += 1;
    inner.counter.as_ref().inspect(|c| _ = c.fetch_add(1, Ordering::Relaxed));
    let meta = (u64::from(generation) << 32) | u64::from(idx);
    let tag = mac_meta(&key, meta);
    Some((u128::from(tag) << 64) | u128::from(meta))
  }
  fn register(&self) -> Option<(u128, TrailersTx)> {
    let (tx, rx) = oneshot::channel();
    let id = self.insert_slot(SlotState::Pending(rx))?;
    Some((id, tx))
  }
  fn register_ready(&self, trailers: Option<HttpHeaders>) -> Option<u128> {
    self.insert_slot(SlotState::Ready(trailers))
  }
  fn register_upgrade(&self, io: ntex::io::IoRef) -> Option<u128> {
    self.insert_slot(SlotState::Upgrade(io))
  }
  fn register_connect_timing(&self, timing: ConnectTiming) -> Option<u128> {
    self.insert_slot(SlotState::ConnectTiming(timing))
  }
  pub(super) fn take(&self, id: u128) -> Option<SlotState> {
    let mut inner = self.0.borrow_mut();
    let key = inner.seed?;
    let meta = id as u64;
    if (id >> 64) as u64 != mac_meta(&key, meta) {
      return None;
    }
    let idx = (meta as u32) as usize;
    let generation = (meta >> 32) as u32;
    let next_free = inner.free_head;
    let slot = inner.slots.get_mut(idx)?;
    if !matches!(slot, SlabSlot::Occupied { generation: sg, .. } if *sg == generation) {
      return None;
    }
    let old = std::mem::replace(slot, SlabSlot::Vacant { generation: next_generation(generation), next_free });
    inner.free_head = Some(idx as u32);
    inner.occupied -= 1;
    inner.counter.as_ref().inspect(|c| _ = c.fetch_sub(1, Ordering::Relaxed));
    match old {
      SlabSlot::Occupied { state, .. } => Some(state),
      SlabSlot::Vacant { .. } => None,
    }
  }
  fn remove(&self, id: u128) {
    let _ = self.take(id);
  }
}

#[inline]
fn is_non_head_request_line_prefix(buf: &[u8]) -> bool {
  for (idx, &b) in buf.iter().enumerate() {
    if b == b' ' {
      return idx > 0 && !buf[..idx].eq_ignore_ascii_case(b"HEAD");
    }
    if b == b'\r' || b == b'\n' {
      return false;
    }
  }
  false
}

#[derive(Debug)]
enum WriteState {
  Detect(Vec<u8>),
  H1 { phase: H1Phase, buf: CursorBuf, current_req_is_head: Option<bool> },
  H2Frames { hdr: [u8; 9], hdr_len: usize, payload_rem: usize, end_stream_trailers: Option<(u32, Vec<u8>)> },
  Passthrough(CursorBuf),
}

#[inline]
fn append_trailer_line(content: &[u8], headers: &mut HttpHeaders, count: &mut usize) {
  if *count < MAX_TRAILER_HEADERS
    && let Some(colon) = memchr::memchr(b':', content)
    && let Ok(name) = std::str::from_utf8(&content[..colon])
  {
    let val = trim_ows(&content[colon + 1..]);
    if is_valid_http_token(name) && is_valid_http_field_value_bytes(val) {
      headers.append_bytes(name, val);
      *count += 1;
    }
  }
}

struct ChunkedReadTrailers {
  tx: Option<TrailersTx>,
  headers: HttpHeaders,
  count: usize,
  bytes: usize,
  has_detected_header: bool,
}
enum ReadMode {
  Framing(H1Phase<ChunkedReadTrailers>),
  H2Info(H2InfoReader),
  Passthrough,
}
#[inline]
fn decrement_drain_counter(slot: &mut Option<usize>) -> bool {
  let Some(rem) = slot.as_mut() else {
    return false;
  };
  *rem = rem.saturating_sub(1);
  if *rem == 0 {
    *slot = None;
    return true;
  }
  false
}

struct ReadState {
  mode: ReadMode,
  buf: CursorBuf,
  pending_trailer_id: Option<u128>,
  passthrough_after_responses: Option<usize>,
}
impl ReadState {
  fn clear_pending_trailer(&mut self, registry: &TrailerRegistry) {
    if let Some(id) = self.pending_trailer_id.take() {
      registry.remove(id);
    }
  }
}

struct FilterInner {
  write: WriteState,
  read: ReadState,
  pending_req_is_head: VecDeque<bool>,
  pending_connect_timing: Option<ConnectTiming>,
}
impl FilterInner {
  fn fallback_write_to_passthrough(&mut self) {
    let leftover = match std::mem::replace(&mut self.write, WriteState::Passthrough(CursorBuf::new())) {
      WriteState::H1 { buf, .. } | WriteState::Passthrough(buf) => buf,
      WriteState::Detect(det) => CursorBuf::from_vec(det),
      WriteState::H2Frames { .. } => CursorBuf::new(),
    };
    self.write = WriteState::Passthrough(leftover);
    if matches!(self.read.mode, ReadMode::Framing(_)) {
      let remaining = self.pending_req_is_head.len() + usize::from(!matches!(self.read.mode, ReadMode::Framing(H1Phase::Head)));
      if remaining == 0 {
        self.read.passthrough_after_responses = None;
        self.read.mode = ReadMode::Passthrough;
      } else {
        self.read.passthrough_after_responses = Some(remaining);
      }
    }
  }
  fn fail_in_flight_trailer(&mut self, registry: &TrailerRegistry) {
    if let ReadMode::Framing(phase) = &mut self.read.mode
      && let Some(mut tr) = phase.take_chunked()
      && let Some(tx) = tr.tx.take()
    {
      let _ = tx.send(Err(HttpError::network("", "", "transport closed", None)));
    }
    self.read.clear_pending_trailer(registry);
  }
  fn fallback_to_passthrough(&mut self, registry: &TrailerRegistry, keep_write_for_req_trailers: bool) {
    self.pending_req_is_head.clear();
    self.fail_in_flight_trailer(registry);
    self.read.passthrough_after_responses = None;
    self.read.mode = ReadMode::Passthrough;
    if !keep_write_for_req_trailers {
      self.fallback_write_to_passthrough();
    }
  }
}
struct TrailerWireFilter {
  registry: TrailerRegistry,
  req_trailers: Option<PendingReqTrailers>,
  info_dispatch: Option<InfoHookDispatch>,
  expect_gate: Option<ExpectContinueGate>,
  upgrade_io: Option<UpgradeIoSlot>,
  capture_trailers: bool,
  _h2_alive: Option<Arc<AtomicBool>>,
  state: RefCell<FilterInner>,
}
impl std::fmt::Debug for TrailerWireFilter {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("TrailerWireFilter")
      .field("has_req_trailers", &self.req_trailers.is_some())
      .field("has_info_dispatch", &self.info_dispatch.is_some())
      .field("has_expect_gate", &self.expect_gate.is_some())
      .field("has_upgrade_io", &self.upgrade_io.is_some())
      .finish()
  }
}
impl Drop for TrailerWireFilter {
  fn drop(&mut self) {
    if let Some(alive) = &self._h2_alive {
      alive.store(false, Ordering::Release);
    }
    self.state.get_mut().fail_in_flight_trailer(&self.registry);
  }
}
impl TrailerWireFilter {
  #[allow(clippy::too_many_arguments)]
  fn new(
    registry: TrailerRegistry, req_trailers: Option<PendingReqTrailers>, info_dispatch: Option<InfoHookDispatch>, expect_gate: Option<ExpectContinueGate>, upgrade_io: Option<UpgradeIoSlot>,
    is_h2: bool, capture_trailers: bool, pending_connect_timing: Option<ConnectTiming>, h2_alive: Option<Arc<AtomicBool>>,
  ) -> Self {
    let h1_read_framing = !is_h2;
    let needs_h2_read = info_dispatch.is_some() || expect_gate.is_some();
    let write = if req_trailers.is_some() || (!is_h2 && needs_h2_read) {
      WriteState::Detect(Vec::new())
    } else if h1_read_framing {
      WriteState::H1 { phase: H1Phase::Head, buf: CursorBuf::new(), current_req_is_head: None }
    } else {
      WriteState::Passthrough(CursorBuf::new())
    };
    let mode = if is_h2 && needs_h2_read {
      ReadMode::H2Info(H2InfoReader::new())
    } else if h1_read_framing {
      ReadMode::Framing(H1Phase::Head)
    } else {
      ReadMode::Passthrough
    };
    Self {
      registry,
      req_trailers,
      info_dispatch,
      expect_gate,
      upgrade_io,
      capture_trailers,
      _h2_alive: h2_alive,
      state: RefCell::new(FilterInner {
        write,
        read: ReadState { mode, buf: CursorBuf::new(), pending_trailer_id: None, passthrough_after_responses: None },
        pending_req_is_head: VecDeque::new(),
        pending_connect_timing: if is_h2 { None } else { pending_connect_timing },
      }),
    }
  }
}

struct H1WriteHooks<'a> {
  pending_req_is_head: &'a mut VecDeque<bool>,
  req_trailers: Option<&'a PendingReqTrailers>,
  track_head: bool,
  current_req_is_head: &'a mut Option<bool>,
  keep_read_framing: bool,
}
impl H1FramingHooks<(), WriteBufs<'_>, Infallible> for H1WriteHooks<'_> {
  const MAX_HEAD_BYTES: usize = 1024 * 1024;
  const MAX_TRAILER_BYTES: usize = MAX_TRAILER_SECTION_BYTES;
  const REQUIRE_TRAILER_CRLF: bool = false;
  fn on_head(&mut self, buf: &[u8], _dst: &mut BytePages, _can_defer: bool) -> Result<HeadStep<()>, Infallible> {
    Ok(match parse_h1_request_head(buf, usize::MAX) {
      Ok(Status::Complete(p)) if p.head_len <= Self::MAX_HEAD_BYTES => {
        if self.track_head {
          self.pending_req_is_head.push_back(p.is_head);
        }
        let next = match (p.framing.chunked, p.framing.content_length.filter(|&c| c > 0)) {
          (true, _) => {
            *self.current_req_is_head = Some(p.is_head);
            H1Phase::ChunkSize(())
          }
          (false, Some(rem)) => {
            *self.current_req_is_head = Some(p.is_head);
            H1Phase::Body { rem, chunked: None }
          }
          (false, None) => {
            *self.current_req_is_head = None;
            H1Phase::Head
          }
        };
        HeadStep::Forward { consumed: p.head_len, next }
      }
      Ok(Status::Partial) if buf.len() <= Self::MAX_HEAD_BYTES => HeadStep::NeedMore,
      _ => {
        if is_non_head_request_line_prefix(buf) {
          if self.track_head {
            self.pending_req_is_head.push_back(false);
          }
          self.keep_read_framing = true;
        }
        *self.current_req_is_head = None;
        HeadStep::Passthrough
      }
    })
  }
  fn on_trailers_end(&mut self, _tr: (), dst: &mut BytePages) -> bool {
    *self.current_req_is_head = None;
    if let Some(trailers) = self.req_trailers.and_then(|t| t.borrow_mut().take()).filter(|t| !t.is_empty()) {
      write_h1_trailers(dst, &trailers);
    }
    dst.extend_from_slice(b"\r\n");
    false
  }
  fn on_framing_error(&mut self, _err: H1FramingError, _tr: Option<()>, _dst: &mut BytePages) -> Result<bool, Infallible> {
    if self.current_req_is_head.take() == Some(false) {
      self.keep_read_framing = true;
    }
    Ok(true)
  }
}

#[inline]
fn status_text_for_1xx(code: u16, reason: &[u8]) -> Cow<'static, str> {
  let canonical = match code {
    100 => Some("Continue"),
    102 => Some("Processing"),
    103 => Some("Early Hints"),
    _ => ntex::http::StatusCode::from_u16(code).ok().and_then(|s| s.canonical_reason()),
  };
  if let Ok(r) = std::str::from_utf8(trim_ows(reason))
    && !r.is_empty()
  {
    return if canonical == Some(r) { Cow::Borrowed(canonical.unwrap_or("")) } else { Cow::Owned(r.to_owned()) };
  }
  Cow::Borrowed(canonical.unwrap_or(""))
}

enum ClassifiedRespHead {
  NeedMore,
  Passthrough,
  Upgrade101 { head_len: usize, has_detected_header: bool },
  Info1xx { head_len: usize, code: u16, info: Option<InformationalResponse> },
  Chunked { head_len: usize, has_detected_header: bool },
  NoBody { head_len: usize },
  FixedBody { head_len: usize, content_length: u64 },
  EofDelimited { head_len: usize },
}

fn classify_h1_response_head(buf: &[u8], pending_req_is_head: &mut VecDeque<bool>, collect_1xx: bool) -> ClassifiedRespHead {
  let scan = &buf[..buf.len().min(MAX_HEAD_BYTES)];
  match parse_h1_response_head(scan, MAX_HEADER_SLOTS, false, true, Some(INTERNAL_TRAILER_ID_HEADER.as_bytes()), collect_1xx) {
    Ok(Status::Complete(p)) if p.head_len <= MAX_HEAD_BYTES => {
      let n = p.head_len;
      if (100..=199).contains(&p.code) {
        if p.code == 101 {
          return ClassifiedRespHead::Upgrade101 { head_len: n, has_detected_header: p.has_detected_header };
        }
        let info = p.headers.map(|headers| InformationalResponse {
          status: p.code,
          status_text: status_text_for_1xx(p.code, p.reason),
          version: if p.is_http11 { HttpVersion::Http11 } else { HttpVersion::Http10 },
          headers,
        });
        return ClassifiedRespHead::Info1xx { head_len: n, code: p.code, info };
      }
      let no_body = pending_req_is_head.pop_front().unwrap_or(false) || p.code == 204 || p.code == 304;
      if p.is_http11 && p.framing.chunked && !no_body {
        ClassifiedRespHead::Chunked { head_len: n, has_detected_header: p.has_detected_header }
      } else if no_body || p.framing.content_length == Some(0) {
        ClassifiedRespHead::NoBody { head_len: n }
      } else if let Some(content_length) = p.framing.content_length {
        ClassifiedRespHead::FixedBody { head_len: n, content_length }
      } else {
        ClassifiedRespHead::EofDelimited { head_len: n }
      }
    }
    Ok(Status::Partial) if buf.len() <= MAX_HEAD_BYTES => ClassifiedRespHead::NeedMore,
    _ => ClassifiedRespHead::Passthrough,
  }
}

#[inline]
fn replace_pending_trailer(registry: &TrailerRegistry, slot: &mut Option<u128>, id: u128) {
  if let Some(prev) = slot.replace(id) {
    registry.remove(prev);
  }
}

struct H1ReadHooks<'a> {
  io_ref: &'a ntex::io::IoRef,
  registry: &'a TrailerRegistry,
  info_dispatch: Option<&'a InfoHookDispatch>,
  upgrade_io: Option<&'a UpgradeIoSlot>,
  capture_trailers: bool,
  pending_req_is_head: &'a mut VecDeque<bool>,
  pending_trailer_id: &'a mut Option<u128>,
  pending_connect_timing: &'a mut Option<ConnectTiming>,
  passthrough_after_responses: &'a mut Option<usize>,
  drained: bool,
  upgraded: bool,
  expect_event: Option<ExpectGateOutcome>,
}
impl H1ReadHooks<'_> {
  fn clear_pending(&mut self) {
    if let Some(id) = self.pending_trailer_id.take() {
      self.registry.remove(id);
    }
  }
  fn take_connect_id(&mut self) -> Option<u128> {
    self.pending_connect_timing.take().and_then(|ct| self.registry.register_connect_timing(ct))
  }
  fn finish_response(&mut self) -> bool {
    if decrement_drain_counter(self.passthrough_after_responses) {
      self.drained = true;
      return true;
    }
    false
  }
}
impl H1FramingHooks<ChunkedReadTrailers, ReadBufs<'_>, Infallible> for H1ReadHooks<'_> {
  const MAX_HEAD_BYTES: usize = MAX_HEAD_BYTES;
  const MAX_TRAILER_BYTES: usize = MAX_TRAILER_SECTION_BYTES;
  const REQUIRE_TRAILER_CRLF: bool = true;
  fn on_head(&mut self, buf: &[u8], dst: &mut NtexBytesMut, can_defer: bool) -> Result<HeadStep<ChunkedReadTrailers>, Infallible> {
    let collect_1xx = self.info_dispatch.is_some_and(InfoHookDispatch::has_hook);
    Ok(match classify_h1_response_head(buf, self.pending_req_is_head, collect_1xx) {
      ClassifiedRespHead::NeedMore => HeadStep::NeedMore,
      ClassifiedRespHead::Upgrade101 { head_len, has_detected_header } => {
        self.upgraded = true;
        self.drained = true;
        self.expect_event.get_or_insert(ExpectGateOutcome::EarlyResponse);
        let connect_id = self.take_connect_id();
        if let Some(slot) = self.upgrade_io {
          *slot.borrow_mut() = Some(self.io_ref.clone());
          self.clear_pending();
          if let Some(cid) = connect_id {
            write_head_with_internal_ids(dst, &buf[..head_len], None, Some(cid), true);
            HeadStep::AdvancePassthrough { consumed: head_len }
          } else {
            HeadStep::Passthrough
          }
        } else if let Some(id) = self.registry.register_upgrade(self.io_ref.clone()) {
          replace_pending_trailer(self.registry, self.pending_trailer_id, id);
          write_head_with_internal_ids(dst, &buf[..head_len], Some(id), connect_id, has_detected_header || connect_id.is_some());
          HeadStep::AdvancePassthrough { consumed: head_len }
        } else if let Some(cid) = connect_id {
          self.clear_pending();
          write_head_with_internal_ids(dst, &buf[..head_len], None, Some(cid), true);
          HeadStep::AdvancePassthrough { consumed: head_len }
        } else {
          (self.clear_pending(), HeadStep::Passthrough).1
        }
      }
      ClassifiedRespHead::EofDelimited { head_len, .. } => {
        self.expect_event.get_or_insert(ExpectGateOutcome::EarlyResponse);
        self.clear_pending();
        if let Some(cid) = self.take_connect_id() {
          write_head_with_internal_ids(dst, &buf[..head_len], None, Some(cid), true);
          HeadStep::AdvancePassthrough { consumed: head_len }
        } else {
          HeadStep::Passthrough
        }
      }
      ClassifiedRespHead::Passthrough => (self.clear_pending(), HeadStep::Passthrough).1,
      ClassifiedRespHead::Info1xx { head_len: n, code, info } => {
        if code == 100 {
          self.expect_event.get_or_insert(ExpectGateOutcome::Continue);
        }
        if let (Some(dispatch), Some(resp)) = (self.info_dispatch, info.as_ref()) {
          dispatch.invoke(resp);
        }
        HeadStep::Forward { consumed: n, next: H1Phase::Head }
      }
      ClassifiedRespHead::Chunked { head_len: n, has_detected_header } => {
        self.expect_event.get_or_insert(ExpectGateOutcome::EarlyResponse);
        let connect_id = self.take_connect_id();
        if !self.capture_trailers {
          self.clear_pending();
          return Ok(if let Some(cid) = connect_id {
            write_head_with_internal_ids(dst, &buf[..n], None, Some(cid), true);
            HeadStep::AdvancePassthrough { consumed: n }
          } else {
            HeadStep::Passthrough
          });
        }
        if can_defer && connect_id.is_none() {
          HeadStep::Defer { consumed: n, next: H1Phase::ChunkSize(ChunkedReadTrailers { tx: None, headers: HttpHeaders::new(), count: 0, bytes: 0, has_detected_header }) }
        } else if let Some((id, tx)) = self.registry.register() {
          replace_pending_trailer(self.registry, self.pending_trailer_id, id);
          write_head_with_internal_ids(dst, &buf[..n], Some(id), connect_id, has_detected_header || connect_id.is_some());
          HeadStep::Advance { consumed: n, next: H1Phase::ChunkSize(ChunkedReadTrailers { tx: Some(tx), headers: HttpHeaders::new(), count: 0, bytes: 0, has_detected_header }) }
        } else if let Some(cid) = connect_id {
          self.clear_pending();
          write_head_with_internal_ids(dst, &buf[..n], None, Some(cid), true);
          HeadStep::AdvancePassthrough { consumed: n }
        } else {
          (self.clear_pending(), HeadStep::Passthrough).1
        }
      }
      ClassifiedRespHead::NoBody { head_len: n, .. } => {
        self.expect_event.get_or_insert(ExpectGateOutcome::EarlyResponse);
        self.clear_pending();
        let connect_id = self.take_connect_id();
        let done = self.finish_response();
        if let Some(cid) = connect_id {
          write_head_with_internal_ids(dst, &buf[..n], None, Some(cid), true);
          if done { HeadStep::AdvancePassthrough { consumed: n } } else { HeadStep::Advance { consumed: n, next: H1Phase::Head } }
        } else if done {
          HeadStep::Passthrough
        } else {
          HeadStep::Forward { consumed: n, next: H1Phase::Head }
        }
      }
      ClassifiedRespHead::FixedBody { head_len: n, content_length, .. } => {
        self.expect_event.get_or_insert(ExpectGateOutcome::EarlyResponse);
        self.clear_pending();
        if let Some(cid) = self.take_connect_id() {
          write_head_with_internal_ids(dst, &buf[..n], None, Some(cid), true);
          HeadStep::Advance { consumed: n, next: H1Phase::Body { rem: content_length, chunked: None } }
        } else {
          HeadStep::Forward { consumed: n, next: H1Phase::Body { rem: content_length, chunked: None } }
        }
      }
    })
  }
  fn on_fixed_body_end(&mut self, _dst: &mut NtexBytesMut) -> bool {
    self.finish_response()
  }
  fn on_trailer_line(&mut self, line: &[u8], tr: &mut ChunkedReadTrailers) {
    tr.bytes = tr.bytes.saturating_add(line.len());
    if tr.bytes <= MAX_TRAILER_SECTION_BYTES {
      append_trailer_line(&line[..line.len() - 2], &mut tr.headers, &mut tr.count);
    }
  }
  fn on_trailers_end(&mut self, mut tr: ChunkedReadTrailers, dst: &mut NtexBytesMut) -> bool {
    dst.extend_from_slice(b"\r\n");
    if let Some(tx) = tr.tx.take()
      && tx.send(Ok((!tr.headers.is_empty()).then_some(tr.headers))).is_err()
    {
      self.clear_pending();
    }
    self.finish_response()
  }
  fn on_deferred_head_stream(&mut self, head: &[u8], tr: Option<&mut ChunkedReadTrailers>, dst: &mut NtexBytesMut) -> bool {
    if let Some(tr) = tr
      && let Some((id, tx)) = self.registry.register()
    {
      replace_pending_trailer(self.registry, self.pending_trailer_id, id);
      write_head_with_internal_ids(dst, head, Some(id), None, tr.has_detected_header);
      tr.tx = Some(tx);
      return false;
    }
    self.clear_pending();
    true
  }
  fn on_deferred_trailers_end(&mut self, head: &[u8], body_and_trailers: &[u8], tr: ChunkedReadTrailers, dst: &mut NtexBytesMut) -> DeferredEnd {
    if tr.headers.is_empty() && !tr.has_detected_header {
      self.clear_pending();
      return DeferredEnd::ForwardUnchanged { passthrough: self.finish_response() };
    }
    let headers = (!tr.headers.is_empty()).then_some(tr.headers);
    if let Some(id) = self.registry.register_ready(headers) {
      replace_pending_trailer(self.registry, self.pending_trailer_id, id);
      write_head_with_internal_ids(dst, head, Some(id), None, tr.has_detected_header);
      dst.extend_from_slice(body_and_trailers);
      DeferredEnd::Emitted { passthrough: self.finish_response() }
    } else {
      self.clear_pending();
      DeferredEnd::ForwardUnchanged { passthrough: true }
    }
  }
  fn on_framing_error(&mut self, _err: H1FramingError, tr: Option<ChunkedReadTrailers>, _dst: &mut NtexBytesMut) -> Result<bool, Infallible> {
    (drop(tr), self.clear_pending(), Ok(true)).2
  }
}

impl FilterLayer for TrailerWireFilter {
  fn process_write_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    buf.with_write_buffers(|src, dst| {
      let inner = &mut *self.state.borrow_mut();
      loop {
        match &mut inner.write {
          WriteState::Passthrough(buf) => {
            drain_write_passthrough(buf, src, dst);
            break;
          }
          WriteState::Detect(det) => {
            if src.is_empty() {
              break;
            }
            if det.is_empty() && src.iter().next().is_some_and(|f| !f.is_empty() && !H2_PREFACE.starts_with(&f[..f.len().min(H2_PREFACE.len())])) {
              inner.write = WriteState::H1 { phase: H1Phase::Head, buf: CursorBuf::new(), current_req_is_head: None };
              continue;
            }
            let take = src.len().min(H2_PREFACE.len().saturating_sub(det.len()));
            if take > 0 {
              src.split_to(take).iter().for_each(|s| det.extend_from_slice(s));
            }
            if !H2_PREFACE.starts_with(det) {
              inner.write = WriteState::H1 { phase: H1Phase::Head, buf: CursorBuf::from_vec(std::mem::take(det)), current_req_is_head: None };
              continue;
            }
            if det.len() == H2_PREFACE.len() {
              dst.extend_from_slice(det);
              inner.read.clear_pending_trailer(&self.registry);
              inner.read.passthrough_after_responses = None;
              inner.read.mode = if self.info_dispatch.is_some() || self.expect_gate.is_some() { ReadMode::H2Info(H2InfoReader::new()) } else { ReadMode::Passthrough };
              inner.write =
                if self.req_trailers.is_some() { WriteState::H2Frames { hdr: [0; 9], hdr_len: 0, payload_rem: 0, end_stream_trailers: None } } else { WriteState::Passthrough(CursorBuf::new()) };
              continue;
            }
            break;
          }
          WriteState::H2Frames { hdr, hdr_len, payload_rem, end_stream_trailers } => {
            if src.is_empty() {
              break;
            }
            if *payload_rem > 0 {
              let take = src.len().min(*payload_rem);
              if take == src.len() {
                src.move_to(dst)
              } else {
                src.split_into(take, dst)
              }
              *payload_rem -= take;
              if *payload_rem == 0
                && let Some((sid, block)) = end_stream_trailers.take()
              {
                write_h2_trailer_frames(dst, sid, &block);
              }
              continue;
            }
            let take = src.len().min(9 - *hdr_len);
            for slice in src.split_to(take).iter() {
              hdr[*hdr_len..*hdr_len + slice.len()].copy_from_slice(slice);
              *hdr_len += slice.len();
            }
            if *hdr_len < 9 {
              break;
            }
            let framing::H2FrameHeader { len, ftype, flags, stream_id } = parse_h2_frame_header(hdr);
            *hdr_len = 0;
            if ftype == 0x00
              && (flags & 0x01) != 0
              && stream_id != 0
              && let Some(trailers) = self.req_trailers.as_ref().and_then(|t| t.borrow_mut().take()).filter(|t| !t.is_empty())
            {
              let block = encode_h2_trailers_block(&trailers);
              if !block.is_empty() {
                if len == 0 {
                  write_h2_trailer_frames(dst, stream_id, &block);
                  continue;
                }
                hdr[4] &= !0x01;
                dst.extend_from_slice(hdr);
                *payload_rem = len;
                *end_stream_trailers = Some((stream_id, block));
                continue;
              }
            }
            dst.extend_from_slice(hdr);
            *payload_rem = len;
          }
          WriteState::H1 { phase, buf: wbuf, current_req_is_head } => {
            let track_head = !matches!(inner.read.mode, ReadMode::Passthrough);
            if !track_head && self.req_trailers.is_none() {
              inner.fallback_write_to_passthrough();
              continue;
            }
            let mut hooks = H1WriteHooks { pending_req_is_head: &mut inner.pending_req_is_head, req_trailers: self.req_trailers.as_ref(), track_head, current_req_is_head, keep_read_framing: false };
            let Ok(switched) = drive_h1_framing(phase, wbuf, &mut WriteBufs(src, dst), &mut hooks);
            if switched {
              if hooks.keep_read_framing {
                inner.fallback_write_to_passthrough();
              } else {
                inner.fallback_to_passthrough(&self.registry, false);
              }
            }
            break;
          }
        }
      }
    });
    Ok(())
  }

  fn process_read_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    let mut expect_event = None;
    buf.with_read_buffers(|src_opt, dst| {
      let inner = &mut *self.state.borrow_mut();
      if let ReadMode::H2Info(h2) = &mut inner.read.mode {
        if !inner.read.buf.is_empty() {
          let pending = inner.read.buf.as_slice();
          h2.observe(pending, self.info_dispatch.as_ref(), self.expect_gate.as_ref());
          dst.extend_from_slice(pending);
          inner.read.buf.clear();
        }
        if let Some(src) = src_opt.take().filter(|b| !b.is_empty()) {
          h2.observe(&src, self.info_dispatch.as_ref(), self.expect_gate.as_ref());
          move_read_bytes(src, dst);
        }
        return;
      }
      if matches!(inner.read.mode, ReadMode::Passthrough) {
        return drain_read_passthrough(&mut inner.read.buf, src_opt, dst);
      }
      let Some(mut src) = src_opt.take().filter(|b| !b.is_empty()) else { return };
      if let ReadMode::Framing(phase) = &mut inner.read.mode {
        let mut hooks = H1ReadHooks {
          io_ref: buf.io(),
          registry: &self.registry,
          info_dispatch: self.info_dispatch.as_ref(),
          upgrade_io: self.upgrade_io.as_ref(),
          capture_trailers: self.capture_trailers,
          pending_req_is_head: &mut inner.pending_req_is_head,
          pending_trailer_id: &mut inner.read.pending_trailer_id,
          pending_connect_timing: &mut inner.pending_connect_timing,
          passthrough_after_responses: &mut inner.read.passthrough_after_responses,
          drained: false,
          upgraded: false,
          expect_event: None,
        };
        let Ok(switched) = drive_h1_framing(phase, &mut inner.read.buf, &mut ReadBufs(&mut src, dst), &mut hooks);
        expect_event = hooks.expect_event;
        let (upgraded, drained) = (hooks.upgraded, hooks.drained);
        if switched {
          if upgraded {
            inner.read.mode = ReadMode::Passthrough;
            inner.pending_req_is_head.clear();
            inner.fallback_write_to_passthrough();
          } else if drained {
            inner.read.mode = ReadMode::Passthrough;
          } else {
            inner.fallback_to_passthrough(&self.registry, self.req_trailers.is_some());
          }
        }
      }
    });
    if let (Some(gate), Some(ev)) = (&self.expect_gate, expect_event) {
      match ev {
        ExpectGateOutcome::Continue => gate.allow_continue(),
        ExpectGateOutcome::EarlyResponse => gate.early_response(),
      }
    }
    Ok(())
  }
}

#[derive(Clone)]
pub(super) struct TrailerWireConnector<S> {
  pub(super) inner: S,
  pub(super) registry: TrailerRegistry,
  pub(super) req_trailers: Option<PendingReqTrailers>,
  pub(super) info_dispatch: Option<InfoHookDispatch>,
  pub(super) expect_gate: Option<ExpectContinueGate>,
  pub(super) upgrade_io: Option<UpgradeIoSlot>,
  pub(super) capture_trailers: bool,
  pub(super) h2_connect_recorder: Option<H2ConnectRecorder>,
}
impl<F: Filter, S: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>>> Service<SharedCfg, Connect<ntex::url::Url>> for TrailerWireConnector<S> {
  type Res = Io<Sealed>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let h2_target = self.h2_connect_recorder.as_ref().map(|_| (req.host().to_owned(), req.port(), req.addrs().next()));
    let io = ctx.call(&self.inner, req).await?;
    let connect_timing = io.query::<ConnectTiming>().get();
    let is_h2 = io.query::<HttpProtocol>().get() == Some(HttpProtocol::Http2);
    let h2_alive = if is_h2 && let (Some(recorder), Some(ct), Some((host, port, addr))) = (&self.h2_connect_recorder, connect_timing, h2_target) {
      let alive = Arc::new(AtomicBool::new(true));
      recorder(&host, port, addr, ct, Arc::downgrade(&alive));
      Some(alive)
    } else {
      None
    };
    if is_h2 && self.info_dispatch.is_none() && self.expect_gate.is_none() && self.req_trailers.is_none() && h2_alive.is_none() {
      return Ok(io.seal());
    }
    Ok(
      io.add_filter(TrailerWireFilter::new(
        self.registry.clone(),
        self.req_trailers.clone(),
        self.info_dispatch.clone(),
        self.expect_gate.clone(),
        self.upgrade_io.clone(),
        is_h2,
        self.capture_trailers,
        connect_timing,
        h2_alive,
      ))
      .seal(),
    )
  }
}
