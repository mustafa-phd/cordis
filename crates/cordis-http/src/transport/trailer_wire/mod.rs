mod framing;
mod h2_info;

use super::h1_wire::{
  CursorBuf, DeferredEnd, H1FramingError, H1FramingHooks, H1Phase, HeadStep, ReadBufs, WriteBufs, drive_h1_framing, move_read_bytes, parse_h1_request_head, parse_h1_response_head, trim_ows,
};
use framing::{
  H2_PREFACE, MAX_HEAD_BYTES, MAX_TRAILER_HEADERS, MAX_TRAILER_SECTION_BYTES, encode_h2_trailers_block, parse_h2_frame_header, write_h1_trailers, write_h2_trailer_frames, write_head_with_trailer_id,
};
pub(super) use framing::{INTERNAL_TRAILER_ID_HEADER, parse_trailer_id};
use h2_info::H2InfoReader;

use crate::{
  body::HttpVersion,
  error::HttpError,
  headers::{HttpHeaders, is_valid_http_field_value, is_valid_http_token},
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
  cell::RefCell,
  collections::VecDeque,
  convert::Infallible,
  io,
  rc::Rc,
  sync::{Arc, atomic::AtomicUsize, atomic::Ordering},
};
use tokio::sync::oneshot;

pub(super) type TrailersRx = oneshot::Receiver<Result<Option<HttpHeaders>, HttpError>>;
pub(super) type TrailersTx = oneshot::Sender<Result<Option<HttpHeaders>, HttpError>>;
pub(super) type PendingReqTrailers = Rc<RefCell<Option<HttpHeaders>>>;
pub(super) type UpgradeIoSlot = Rc<RefCell<Option<ntex::io::IoRef>>>;
const MAX_HEADER_SLOTS: usize = 1024;

pub(super) enum SlotState {
  Ready(Option<HttpHeaders>),
  Pending(TrailersRx),
  Upgrade(ntex::io::IoRef),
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
    && let (Ok(name), Ok(val)) = (std::str::from_utf8(&content[..colon]), std::str::from_utf8(&content[colon + 1..]))
  {
    let val = val.trim_matches([' ', '\t']);
    if is_valid_http_token(name) && is_valid_http_field_value(val) {
      headers.append_str(name, val);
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
  on_informational: Option<InformationalHook>,
  upgrade_io: Option<UpgradeIoSlot>,
  capture_trailers: bool,
  state: RefCell<FilterInner>,
}
impl std::fmt::Debug for TrailerWireFilter {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("TrailerWireFilter")
      .field("has_req_trailers", &self.req_trailers.is_some())
      .field("has_on_informational", &self.on_informational.is_some())
      .field("has_upgrade_io", &self.upgrade_io.is_some())
      .finish()
  }
}
impl Drop for TrailerWireFilter {
  fn drop(&mut self) {
    self.state.get_mut().fail_in_flight_trailer(&self.registry);
  }
}
impl TrailerWireFilter {
  fn new(
    registry: TrailerRegistry, req_trailers: Option<PendingReqTrailers>, on_informational: Option<InformationalHook>, upgrade_io: Option<UpgradeIoSlot>, is_h2: bool, capture_trailers: bool,
  ) -> Self {
    let h1_read_framing = !is_h2 && (capture_trailers || on_informational.is_some() || upgrade_io.is_some());
    let write = if req_trailers.is_some() || (!is_h2 && on_informational.is_some()) {
      WriteState::Detect(Vec::new())
    } else if h1_read_framing {
      WriteState::H1 { phase: H1Phase::Head, buf: CursorBuf::new(), current_req_is_head: None }
    } else {
      WriteState::Passthrough(CursorBuf::new())
    };
    let mode = if is_h2 && on_informational.is_some() {
      ReadMode::H2Info(H2InfoReader::new())
    } else if h1_read_framing {
      ReadMode::Framing(H1Phase::Head)
    } else {
      ReadMode::Passthrough
    };
    Self {
      registry,
      req_trailers,
      on_informational,
      upgrade_io,
      capture_trailers,
      state: RefCell::new(FilterInner { write, read: ReadState { mode, buf: CursorBuf::new(), pending_trailer_id: None, passthrough_after_responses: None }, pending_req_is_head: VecDeque::new() }),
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
  Info1xx(usize, Option<InformationalResponse>),
  Chunked { head_len: usize, has_detected_header: bool },
  NoBody(usize),
  FixedBody { head_len: usize, content_length: u64 },
  EofDelimited,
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
        return ClassifiedRespHead::Info1xx(n, info);
      }
      let no_body = pending_req_is_head.pop_front().unwrap_or(false) || p.code == 204 || p.code == 304;
      if p.is_http11 && p.framing.chunked && !no_body {
        ClassifiedRespHead::Chunked { head_len: n, has_detected_header: p.has_detected_header }
      } else if no_body || p.framing.content_length == Some(0) {
        ClassifiedRespHead::NoBody(n)
      } else if let Some(content_length) = p.framing.content_length {
        ClassifiedRespHead::FixedBody { head_len: n, content_length }
      } else {
        ClassifiedRespHead::EofDelimited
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
  on_informational: Option<&'a InformationalHook>,
  upgrade_io: Option<&'a UpgradeIoSlot>,
  capture_trailers: bool,
  pending_req_is_head: &'a mut VecDeque<bool>,
  pending_trailer_id: &'a mut Option<u128>,
  passthrough_after_responses: &'a mut Option<usize>,
  drained: bool,
}
impl H1ReadHooks<'_> {
  fn clear_pending(&mut self) {
    if let Some(id) = self.pending_trailer_id.take() {
      self.registry.remove(id);
    }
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
    Ok(match classify_h1_response_head(buf, self.pending_req_is_head, self.on_informational.is_some()) {
      ClassifiedRespHead::NeedMore => HeadStep::NeedMore,
      ClassifiedRespHead::Upgrade101 { head_len, has_detected_header } => {
        self.drained = true;
        if let Some(slot) = self.upgrade_io {
          *slot.borrow_mut() = Some(self.io_ref.clone());
          self.clear_pending();
          HeadStep::Passthrough
        } else if let Some(id) = self.registry.register_upgrade(self.io_ref.clone()) {
          replace_pending_trailer(self.registry, self.pending_trailer_id, id);
          write_head_with_trailer_id(dst, &buf[..head_len], id, has_detected_header);
          HeadStep::AdvancePassthrough { consumed: head_len }
        } else {
          (self.clear_pending(), HeadStep::Passthrough).1
        }
      }
      ClassifiedRespHead::EofDelimited | ClassifiedRespHead::Passthrough => (self.clear_pending(), HeadStep::Passthrough).1,
      ClassifiedRespHead::Info1xx(n, info) => {
        if let (Some(hook), Some(resp)) = (self.on_informational, info.as_ref()) {
          hook(resp);
        }
        HeadStep::Forward { consumed: n, next: H1Phase::Head }
      }
      ClassifiedRespHead::Chunked { head_len: n, has_detected_header } => {
        if !self.capture_trailers {
          return Ok((self.clear_pending(), HeadStep::Passthrough).1);
        }
        if can_defer {
          HeadStep::Defer { consumed: n, next: H1Phase::ChunkSize(ChunkedReadTrailers { tx: None, headers: HttpHeaders::new(), count: 0, bytes: 0, has_detected_header }) }
        } else if let Some((id, tx)) = self.registry.register() {
          replace_pending_trailer(self.registry, self.pending_trailer_id, id);
          write_head_with_trailer_id(dst, &buf[..n], id, has_detected_header);
          HeadStep::Advance { consumed: n, next: H1Phase::ChunkSize(ChunkedReadTrailers { tx: Some(tx), headers: HttpHeaders::new(), count: 0, bytes: 0, has_detected_header }) }
        } else {
          (self.clear_pending(), HeadStep::Passthrough).1
        }
      }
      ClassifiedRespHead::NoBody(n) => {
        self.clear_pending();
        if self.finish_response() { HeadStep::Passthrough } else { HeadStep::Forward { consumed: n, next: H1Phase::Head } }
      }
      ClassifiedRespHead::FixedBody { head_len: n, content_length } => (self.clear_pending(), HeadStep::Forward { consumed: n, next: H1Phase::Body { rem: content_length, chunked: None } }).1,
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
      write_head_with_trailer_id(dst, head, id, tr.has_detected_header);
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
      write_head_with_trailer_id(dst, head, id, tr.has_detected_header);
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
            if !buf.is_empty() {
              dst.extend_from_slice(buf.as_slice());
              buf.clear();
            }
            break if !src.is_empty() {
              src.move_to(dst)
            };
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
              inner.read.mode = if self.on_informational.is_some() { ReadMode::H2Info(H2InfoReader::new()) } else { ReadMode::Passthrough };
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
            let (len, ftype, flags, stream_id) = parse_h2_frame_header(hdr);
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
    buf.with_read_buffers(|src_opt, dst| {
      let inner = &mut *self.state.borrow_mut();
      if let ReadMode::H2Info(h2) = &mut inner.read.mode {
        if !inner.read.buf.is_empty() {
          let pending = inner.read.buf.as_slice();
          if let Some(hook) = self.on_informational.as_ref() {
            h2.observe(pending, hook);
          }
          dst.extend_from_slice(pending);
          inner.read.buf.clear();
        }
        if let Some(src) = src_opt.take().filter(|b| !b.is_empty()) {
          if let Some(hook) = self.on_informational.as_ref() {
            h2.observe(&src, hook);
          }
          move_read_bytes(src, dst);
        }
        return;
      }
      if matches!(inner.read.mode, ReadMode::Passthrough) {
        if !inner.read.buf.is_empty() {
          dst.extend_from_slice(inner.read.buf.as_slice());
          inner.read.buf.clear();
        }
        return src_opt.take().into_iter().for_each(|s| move_read_bytes(s, dst));
      }
      let Some(mut src) = src_opt.take().filter(|b| !b.is_empty()) else { return };
      if let ReadMode::Framing(phase) = &mut inner.read.mode {
        let mut hooks = H1ReadHooks {
          io_ref: buf.io(),
          registry: &self.registry,
          on_informational: self.on_informational.as_ref(),
          upgrade_io: self.upgrade_io.as_ref(),
          capture_trailers: self.capture_trailers,
          pending_req_is_head: &mut inner.pending_req_is_head,
          pending_trailer_id: &mut inner.read.pending_trailer_id,
          passthrough_after_responses: &mut inner.read.passthrough_after_responses,
          drained: false,
        };
        let Ok(switched) = drive_h1_framing(phase, &mut inner.read.buf, &mut ReadBufs(&mut src, dst), &mut hooks);
        if switched {
          if hooks.drained {
            inner.read.mode = ReadMode::Passthrough;
          } else {
            inner.fallback_to_passthrough(&self.registry, self.req_trailers.is_some());
          }
        }
      }
    });
    Ok(())
  }
}

#[derive(Clone)]
pub(super) struct TrailerWireConnector<S> {
  pub(super) inner: S,
  pub(super) registry: TrailerRegistry,
  pub(super) req_trailers: Option<PendingReqTrailers>,
  pub(super) on_informational: Option<InformationalHook>,
  pub(super) upgrade_io: Option<UpgradeIoSlot>,
  pub(super) capture_trailers: bool,
}
impl<F: Filter, S: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>>> Service<SharedCfg, Connect<ntex::url::Url>> for TrailerWireConnector<S> {
  type Res = Io<Sealed>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let io = ctx.call(&self.inner, req).await?;
    let is_h2 = io.query::<HttpProtocol>().get() == Some(HttpProtocol::Http2);
    let need_read_framing = (!is_h2 && (self.capture_trailers || self.upgrade_io.is_some())) || self.on_informational.is_some();
    if !need_read_framing && self.req_trailers.is_none() {
      return Ok(io.seal());
    }
    Ok(io.add_filter(TrailerWireFilter::new(self.registry.clone(), self.req_trailers.clone(), self.on_informational.clone(), self.upgrade_io.clone(), is_h2, self.capture_trailers)).seal())
  }
}
