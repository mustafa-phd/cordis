mod framing;

use super::h1_wire::{CursorBuf, H1FramingError, H1FramingHooks, H1Phase, HeadStep, ReadBufs, WireBufs, WriteBufs, drive_h1_framing, move_read_bytes, parse_content_length, trim_ows};
use framing::{H2_PREFACE, MAX_HEAD_BYTES, MAX_TRAILER_HEADERS, MAX_TRAILER_SECTION_BYTES, encode_h2_trailers_block, write_h1_trailers, write_h2_trailer_frames, write_head_with_trailer_id};
pub(super) use framing::{INTERNAL_TRAILER_ID_HEADER, parse_trailer_id};

use crate::{
  error::HttpError,
  headers::{HttpHeaders, is_valid_http_field_value, is_valid_http_token},
};
use ntex::{
  Error as NtexError, SharedCfg,
  connect::{Connect, ConnectError},
  io::{Filter, FilterBuf, FilterLayer, Io, Layer, types::HttpProtocol},
  service::{Ctx, Service},
};
use std::{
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
const MAX_HEADER_SLOTS: usize = 1024;

pub(super) enum SlotState {
  Ready(Option<HttpHeaders>),
  Pending(TrailersRx),
}

enum SlabSlot {
  Vacant { generation: u32, next_free: Option<u32> },
  Occupied { generation: u32, state: SlotState },
}

#[inline]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
  *v0 = v0.wrapping_add(*v1);
  *v1 = v1.rotate_left(13) ^ *v0;
  *v0 = v0.rotate_left(32);
  *v2 = v2.wrapping_add(*v3);
  *v3 = v3.rotate_left(16) ^ *v2;
  *v0 = v0.wrapping_add(*v3);
  *v3 = v3.rotate_left(21) ^ *v0;
  *v2 = v2.wrapping_add(*v1);
  *v1 = v1.rotate_left(17) ^ *v2;
  *v2 = v2.rotate_left(32);
}

#[inline]
fn siphash24_u64(k0: u64, k1: u64, msg: u64) -> u64 {
  let (mut v0, mut v1, mut v2, mut v3) = (k0 ^ 0x736f_6d65_7073_6575, k1 ^ 0x646f_7261_6e64_6f6d, k0 ^ 0x6c79_6765_6e65_7261, k1 ^ 0x7465_6462_7974_6573);
  v3 ^= msg;
  sipround(&mut v0, &mut v1, &mut v2, &mut v3);
  sipround(&mut v0, &mut v1, &mut v2, &mut v3);
  v0 ^= msg;
  let b: u64 = 8u64 << 56;
  v3 ^= b;
  sipround(&mut v0, &mut v1, &mut v2, &mut v3);
  sipround(&mut v0, &mut v1, &mut v2, &mut v3);
  v0 ^= b;
  v2 ^= 0xff;
  for _ in 0..4 {
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
  }
  v0 ^ v1 ^ v2 ^ v3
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
  seed: Option<(u64, u64)>,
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
    let mut seed = [0u8; 16];
    let seed = getrandom::fill(&mut seed).ok().map(|()| {
      (u64::from_le_bytes([seed[0], seed[1], seed[2], seed[3], seed[4], seed[5], seed[6], seed[7]]), u64::from_le_bytes([seed[8], seed[9], seed[10], seed[11], seed[12], seed[13], seed[14], seed[15]]))
    });
    Self(Rc::new(RefCell::new(TrailerRegistryInner { slots: Vec::new(), free_head: None, occupied: 0, counter: Some(counter), seed })))
  }
  fn insert_slot(&self, state: SlotState) -> Option<u128> {
    let mut inner = self.0.borrow_mut();
    let (k0, k1) = inner.seed?;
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
    let tag = siphash24_u64(k0, k1, meta);
    Some((u128::from(tag) << 64) | u128::from(meta))
  }
  pub(super) fn register(&self) -> Option<(u128, TrailersTx)> {
    let (tx, rx) = oneshot::channel();
    let id = self.insert_slot(SlotState::Pending(rx))?;
    Some((id, tx))
  }
  pub(super) fn register_ready(&self, trailers: Option<HttpHeaders>) -> Option<u128> {
    self.insert_slot(SlotState::Ready(trailers))
  }
  pub(super) fn take(&self, id: u128) -> Option<SlotState> {
    let mut inner = self.0.borrow_mut();
    let (k0, k1) = inner.seed?;
    let meta = id as u64;
    if (id >> 64) as u64 != siphash24_u64(k0, k1, meta) {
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
  pub(super) fn remove(&self, id: u128) {
    let _ = self.take(id);
  }
}

#[derive(Debug)]
enum WriteState {
  Detect(Vec<u8>),
  H1 { phase: H1Phase, buf: CursorBuf },
  H2Frames { hdr: [u8; 9], hdr_len: usize, payload_rem: usize, end_stream_trailers: Option<(u32, Vec<u8>)> },
  Passthrough(CursorBuf),
}

enum LightHead<T> {
  NeedMore,
  Complete(T),
  Invalid,
}
struct LightReqHead {
  head_len: usize,
  is_head: bool,
  content_length: Option<u64>,
  chunked: bool,
}
struct LightRespHead {
  head_len: usize,
  is_http11: bool,
  status: u16,
  content_length: Option<u64>,
  chunked: bool,
  has_spoof_header: bool,
}
fn find_head_end(buf: &[u8]) -> Result<Option<(usize, usize)>, ()> {
  let scan = &buf[..buf.len().min(MAX_HEAD_BYTES + 1)];
  let mut first_crlf = None;
  for i in memchr::memchr_iter(b'\n', scan) {
    if i == 0 || scan[i - 1] != b'\r' {
      return Err(());
    }
    if first_crlf.is_none() {
      first_crlf = Some(i - 1);
    }
    if i >= 3 && &scan[i - 3..=i] == b"\r\n\r\n" {
      if i + 1 > MAX_HEAD_BYTES {
        return Err(());
      }
      return Ok(Some((first_crlf.unwrap_or(i - 3), i - 3)));
    }
  }
  if buf.len() > MAX_HEAD_BYTES { Err(()) } else { Ok(None) }
}
fn scan_framing_lines(lines: &[u8], check_spoof: bool) -> Result<(Option<u64>, bool, bool), ()> {
  let (mut content_length, mut chunked, mut has_spoof) = (None::<u64>, false, false);
  let (mut pos, mut count) = (0usize, 0usize);
  let spoof_needle = INTERNAL_TRAILER_ID_HEADER.as_bytes();
  while pos < lines.len() {
    let line_end = memchr::memchr(b'\n', &lines[pos..]).map_or(lines.len(), |i| pos + i);
    let line = &lines[pos..line_end.saturating_sub(usize::from(line_end > pos && lines[line_end - 1] == b'\r'))];
    pos = (line_end + 1).min(lines.len());
    if line.is_empty() {
      continue;
    }
    count += 1;
    if count > MAX_HEADER_SLOTS || matches!(line[0], b' ' | b'\t') {
      return Err(());
    }
    match line[0] {
      b'c' | b'C' if line.len() >= 15 && line[..15].eq_ignore_ascii_case(b"content-length:") => {
        let n = parse_content_length(&line[15..]).ok_or(())?;
        if content_length.replace(n).is_some() || chunked {
          return Err(());
        }
      }
      b't' | b'T' if line.len() >= 18 && line[..18].eq_ignore_ascii_case(b"transfer-encoding:") => {
        let val = &line[18..];
        if !val.is_ascii() || chunked || !trim_ows(val).eq_ignore_ascii_case(b"chunked") || content_length.is_some() {
          return Err(());
        }
        chunked = true;
      }
      b'x' | b'X' if check_spoof && !has_spoof && line.len() > spoof_needle.len() && line[spoof_needle.len()] == b':' && line[..spoof_needle.len()].eq_ignore_ascii_case(spoof_needle) => {
        has_spoof = true;
      }
      _ => {}
    }
  }
  Ok((content_length, chunked, has_spoof))
}
fn scan_h1_request_head_light(buf: &[u8]) -> LightHead<LightReqHead> {
  let (first_crlf, head_end) = match find_head_end(buf) {
    Ok(Some(v)) => v,
    Ok(None) => return LightHead::NeedMore,
    Err(()) => return LightHead::Invalid,
  };
  let req_line = &buf[..first_crlf];
  if !req_line.ends_with(b" HTTP/1.1") && !req_line.ends_with(b" HTTP/1.0") {
    return LightHead::Invalid;
  }
  let is_head = req_line.len() >= 5 && req_line[..5].eq_ignore_ascii_case(b"HEAD ");
  let lines = if head_end > first_crlf + 2 { &buf[first_crlf + 2..head_end] } else { &[] };
  let Ok((content_length, chunked, _)) = scan_framing_lines(lines, false) else { return LightHead::Invalid };
  LightHead::Complete(LightReqHead { head_len: head_end + 4, is_head, content_length, chunked })
}
fn scan_h1_response_head_light(buf: &[u8]) -> LightHead<LightRespHead> {
  let (first_crlf, head_end) = match find_head_end(buf) {
    Ok(Some(v)) => v,
    Ok(None) => return LightHead::NeedMore,
    Err(()) => return LightHead::Invalid,
  };
  let sl = &buf[..first_crlf];
  if sl.len() < 12 || &sl[..7] != b"HTTP/1." || !matches!(sl[7], b'0' | b'1') || sl[8] != b' ' || !sl[9..12].iter().all(u8::is_ascii_digit) || (sl.len() > 12 && sl[12] != b' ') {
    return LightHead::Invalid;
  }
  let is_http11 = sl[7] == b'1';
  let status = u16::from(sl[9] - b'0') * 100 + u16::from(sl[10] - b'0') * 10 + u16::from(sl[11] - b'0');
  let lines = if head_end > first_crlf + 2 { &buf[first_crlf + 2..head_end] } else { &[] };
  let Ok((content_length, chunked, has_spoof_header)) = scan_framing_lines(lines, true) else { return LightHead::Invalid };
  LightHead::Complete(LightRespHead { head_len: head_end + 4, is_http11, status, content_length, chunked, has_spoof_header })
}

enum SingleReadChunked {
  IncompleteOrInvalid,
  CompleteNoTrailers(usize),
  CompleteWithTrailers { consumed: usize, headers: HttpHeaders },
}

fn scan_single_read_chunked(data: &[u8]) -> SingleReadChunked {
  let mut pos = 0usize;
  loop {
    match ntex_httparse::parse_chunk_size(&data[pos..]) {
      Ok(ntex_httparse::Status::Complete((n, sz))) => {
        pos += n;
        if sz == 0 {
          break;
        }
        let Ok(sz_usize) = usize::try_from(sz) else {
          return SingleReadChunked::IncompleteOrInvalid;
        };
        let Some(end) = pos.checked_add(sz_usize).and_then(|e| e.checked_add(2)) else {
          return SingleReadChunked::IncompleteOrInvalid;
        };
        if end > data.len() || &data[end - 2..end] != b"\r\n" {
          return SingleReadChunked::IncompleteOrInvalid;
        }
        pos = end;
      }
      _ => return SingleReadChunked::IncompleteOrInvalid,
    }
  }
  if data.len().saturating_sub(pos) >= 2 && &data[pos..pos + 2] == b"\r\n" {
    return SingleReadChunked::CompleteNoTrailers(pos + 2);
  }
  let mut headers = HttpHeaders::new();
  let (mut count, mut bytes) = (0usize, 0usize);
  loop {
    let slice = &data[pos..];
    let Some(lf) = memchr::memchr(b'\n', slice) else {
      return SingleReadChunked::IncompleteOrInvalid;
    };
    if lf == 0 || slice[lf - 1] != b'\r' {
      return SingleReadChunked::IncompleteOrInvalid;
    }
    if lf == 1 {
      pos += 2;
      return if headers.is_empty() { SingleReadChunked::CompleteNoTrailers(pos) } else { SingleReadChunked::CompleteWithTrailers { consumed: pos, headers } };
    }
    let line_len = lf + 1;
    bytes = bytes.saturating_add(line_len);
    if bytes > MAX_TRAILER_SECTION_BYTES {
      return SingleReadChunked::IncompleteOrInvalid;
    }
    let content = &slice[..lf - 1];
    if count < MAX_TRAILER_HEADERS
      && let Some(colon) = memchr::memchr(b':', content)
      && let (Ok(name), Ok(val)) = (std::str::from_utf8(&content[..colon]), std::str::from_utf8(&content[colon + 1..]))
    {
      let val = val.trim_matches([' ', '\t']);
      if is_valid_http_token(name) && is_valid_http_field_value(val) {
        headers.append_str(name, val);
        count += 1;
      }
    }
    pos += line_len;
  }
}

struct ChunkedReadTrailers {
  tx: Option<TrailersTx>,
  headers: HttpHeaders,
  count: usize,
  bytes: usize,
}
enum ReadMode {
  Framing(H1Phase<ChunkedReadTrailers>),
  Passthrough,
}
struct ReadState {
  mode: ReadMode,
  buf: CursorBuf,
  pending_trailer_id: Option<u128>,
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
  head_queue: VecDeque<bool>,
}
impl FilterInner {
  fn fallback_to_passthrough(&mut self, registry: &TrailerRegistry, keep_write_for_req_trailers: bool) {
    self.head_queue.clear();
    if let ReadMode::Framing(phase) = &mut self.read.mode
      && let Some(mut tr) = phase.take_chunked()
      && let Some(tx) = tr.tx.take()
    {
      let _ = tx.send(Err(HttpError::network("", "", "transport closed", None)));
    }
    self.read.clear_pending_trailer(registry);
    self.read.mode = ReadMode::Passthrough;
    if !keep_write_for_req_trailers {
      let leftover = match std::mem::replace(&mut self.write, WriteState::Passthrough(CursorBuf::new())) {
        WriteState::H1 { buf, .. } | WriteState::Passthrough(buf) => buf,
        WriteState::Detect(det) => CursorBuf::from_vec(det),
        WriteState::H2Frames { .. } => CursorBuf::new(),
      };
      self.write = WriteState::Passthrough(leftover);
    }
  }
}
pub(super) struct TrailerWireFilter {
  registry: TrailerRegistry,
  req_trailers: Option<PendingReqTrailers>,
  state: RefCell<FilterInner>,
}
impl std::fmt::Debug for TrailerWireFilter {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("TrailerWireFilter").field("has_req_trailers", &self.req_trailers.is_some()).finish()
  }
}
impl Drop for TrailerWireFilter {
  fn drop(&mut self) {
    let inner = self.state.get_mut();
    if let ReadMode::Framing(phase) = &mut inner.read.mode
      && let Some(mut tr) = phase.take_chunked()
      && let Some(tx) = tr.tx.take()
    {
      let _ = tx.send(Err(HttpError::network("", "", "transport closed", None)));
    }
    inner.read.clear_pending_trailer(&self.registry);
  }
}
impl TrailerWireFilter {
  fn new(registry: TrailerRegistry, req_trailers: Option<PendingReqTrailers>, is_h2: bool) -> Self {
    let (write, mode) =
      if is_h2 && req_trailers.is_none() { (WriteState::Passthrough(CursorBuf::new()), ReadMode::Passthrough) } else { (WriteState::Detect(Vec::new()), ReadMode::Framing(H1Phase::Head)) };
    Self { registry, req_trailers, state: RefCell::new(FilterInner { write, read: ReadState { mode, buf: CursorBuf::new(), pending_trailer_id: None }, head_queue: VecDeque::new() }) }
  }
}

struct H1WriteHooks<'a>(&'a mut VecDeque<bool>, Option<&'a PendingReqTrailers>, bool);
impl H1FramingHooks<(), WriteBufs<'_>, Infallible> for H1WriteHooks<'_> {
  const MAX_HEAD_BYTES: usize = MAX_HEAD_BYTES;
  const MAX_TRAILER_BYTES: usize = MAX_TRAILER_SECTION_BYTES;
  const REQUIRE_TRAILER_CRLF: bool = false;
  fn on_head(&mut self, buf: &[u8], io: &mut WriteBufs<'_>) -> Result<HeadStep<()>, Infallible> {
    Ok(match scan_h1_request_head_light(buf) {
      LightHead::Complete(p) => {
        if self.2 {
          self.0.push_back(p.is_head);
        }
        io.emit_slice(&buf[..p.head_len]);
        let next = match (p.chunked, p.content_length.filter(|&c| c > 0)) {
          (true, _) => H1Phase::ChunkSize(()),
          (false, Some(rem)) => H1Phase::Body { rem, chunked: None },
          (false, None) => H1Phase::Head,
        };
        HeadStep::Advance { consumed: p.head_len, next }
      }
      LightHead::NeedMore => HeadStep::NeedMore,
      LightHead::Invalid => HeadStep::Passthrough,
    })
  }
  fn on_trailers_end(&mut self, _tr: (), io: &mut WriteBufs<'_>) {
    if let Some(trailers) = self.1.and_then(|t| t.borrow_mut().take()).filter(|t| !t.is_empty()) {
      write_h1_trailers(io.1, &trailers);
    }
    io.1.extend_from_slice(b"\r\n");
  }
  fn on_framing_error(&mut self, _err: H1FramingError, _tr: Option<()>, _io: &mut WriteBufs<'_>) -> Result<bool, Infallible> {
    Ok(true)
  }
}

struct H1ReadHooks<'a>(&'a TrailerRegistry, &'a mut VecDeque<bool>, &'a mut Option<u128>);
impl H1ReadHooks<'_> {
  fn clear_pending(&mut self) {
    if let Some(id) = self.2.take() {
      self.0.remove(id);
    }
  }
}
impl H1FramingHooks<ChunkedReadTrailers, ReadBufs<'_>, Infallible> for H1ReadHooks<'_> {
  const MAX_HEAD_BYTES: usize = MAX_HEAD_BYTES;
  const MAX_TRAILER_BYTES: usize = MAX_TRAILER_SECTION_BYTES;
  const REQUIRE_TRAILER_CRLF: bool = true;
  fn on_head(&mut self, buf: &[u8], io: &mut ReadBufs<'_>) -> Result<HeadStep<ChunkedReadTrailers>, Infallible> {
    Ok(match scan_h1_response_head_light(buf) {
      LightHead::Complete(p) => {
        let n = p.head_len;
        if (100..=199).contains(&p.status) {
          io.emit_slice(&buf[..n]);
          return Ok(if p.status == 101 { (self.clear_pending(), HeadStep::Passthrough).1 } else { HeadStep::Advance { consumed: n, next: H1Phase::Head } });
        }
        let no_body = self.1.pop_front().unwrap_or(false) || p.status == 204 || p.status == 304;
        if p.is_http11 && p.chunked && !no_body {
          if let Some((id, tx)) = self.0.register() {
            if let Some(prev) = self.2.replace(id) {
              self.0.remove(prev);
            }
            write_head_with_trailer_id(io.1, &buf[..n], id, p.has_spoof_header);
            HeadStep::Advance { consumed: n, next: H1Phase::ChunkSize(ChunkedReadTrailers { tx: Some(tx), headers: HttpHeaders::new(), count: 0, bytes: 0 }) }
          } else {
            (self.clear_pending(), io.emit_slice(&buf[..n]), HeadStep::Passthrough).2
          }
        } else {
          self.clear_pending();
          io.emit_slice(&buf[..n]);
          if no_body || p.content_length == Some(0) {
            HeadStep::Advance { consumed: n, next: H1Phase::Head }
          } else if let Some(rem) = p.content_length {
            HeadStep::Advance { consumed: n, next: H1Phase::Body { rem, chunked: None } }
          } else {
            HeadStep::Passthrough
          }
        }
      }
      LightHead::NeedMore => HeadStep::NeedMore,
      LightHead::Invalid => (self.clear_pending(), HeadStep::Passthrough).1,
    })
  }
  fn on_trailer_line(&mut self, line: &[u8], tr: &mut ChunkedReadTrailers, io: &mut ReadBufs<'_>) {
    io.emit_slice(line);
    let content = &line[..line.len() - 2];
    tr.bytes = tr.bytes.saturating_add(line.len());
    if tr.bytes <= MAX_TRAILER_SECTION_BYTES
      && tr.count < MAX_TRAILER_HEADERS
      && let Some(colon) = memchr::memchr(b':', content)
      && let (Ok(name), Ok(val)) = (std::str::from_utf8(&content[..colon]), std::str::from_utf8(&content[colon + 1..]))
    {
      let val = val.trim_matches([' ', '\t']);
      if is_valid_http_token(name) && is_valid_http_field_value(val) {
        tr.headers.append_str(name, val);
        tr.count += 1;
      }
    }
  }
  fn on_trailers_end(&mut self, mut tr: ChunkedReadTrailers, io: &mut ReadBufs<'_>) {
    io.emit_slice(b"\r\n");
    if let Some(tx) = tr.tx.take()
      && tx.send(Ok((!tr.headers.is_empty()).then_some(tr.headers))).is_err()
    {
      self.clear_pending();
    }
  }
  fn on_framing_error(&mut self, _err: H1FramingError, tr: Option<ChunkedReadTrailers>, _io: &mut ReadBufs<'_>) -> Result<bool, Infallible> {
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
              inner.write = WriteState::H1 { phase: H1Phase::Head, buf: CursorBuf::new() };
              continue;
            }
            let take = src.len().min(H2_PREFACE.len().saturating_sub(det.len()));
            if take > 0 {
              src.split_to(take).iter().for_each(|s| det.extend_from_slice(s));
            }
            if !H2_PREFACE.starts_with(det) {
              inner.write = WriteState::H1 { phase: H1Phase::Head, buf: CursorBuf::from_vec(std::mem::take(det)) };
              continue;
            }
            if det.len() == H2_PREFACE.len() {
              dst.extend_from_slice(det);
              inner.read.clear_pending_trailer(&self.registry);
              inner.read.mode = ReadMode::Passthrough;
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
            let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
            let (ftype, flags, stream_id) = (hdr[3], hdr[4], u32::from_be_bytes([hdr[5] & 0x7F, hdr[6], hdr[7], hdr[8]]));
            *hdr_len = 0;
            if ftype == 0x00 && (flags & 0x01) != 0 && stream_id != 0 {
              if let Some(trailers) = self.req_trailers.as_ref().and_then(|t| t.borrow_mut().take()).filter(|t| !t.is_empty()) {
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
              continue;
            }
            dst.extend_from_slice(hdr);
            *payload_rem = len;
          }
          WriteState::H1 { phase, buf: wbuf } => {
            let track_head = !matches!(inner.read.mode, ReadMode::Passthrough);
            if matches!(phase, H1Phase::Head) && wbuf.is_empty() {
              let fast = src.iter().next().filter(|f| f.len() == src.len()).map(scan_h1_request_head_light);
              if let Some(fast) = fast {
                match fast {
                  LightHead::Complete(p) => {
                    if track_head {
                      inner.head_queue.push_back(p.is_head);
                    }
                    if !p.chunked {
                      let body_len = p.content_length.unwrap_or(0);
                      let total = p.head_len.saturating_add(usize::try_from(body_len).unwrap_or(usize::MAX));
                      if src.len() <= total {
                        let rem = body_len.saturating_sub((src.len() - p.head_len) as u64);
                        src.move_to(dst);
                        if rem > 0 {
                          *phase = H1Phase::Body { rem, chunked: None };
                        }
                        break;
                      }
                      src.split_into(total, dst);
                      continue;
                    }
                    src.split_into(p.head_len, dst);
                    *phase = H1Phase::ChunkSize(());
                    if src.is_empty() {
                      break;
                    }
                  }
                  LightHead::NeedMore => {
                    WriteBufs(src, dst).refill_cursor(wbuf, MAX_HEAD_BYTES + 1);
                    break;
                  }
                  LightHead::Invalid => {
                    src.move_to(dst);
                    inner.fallback_to_passthrough(&self.registry, false);
                    break;
                  }
                }
              }
            }
            let Ok(switched) = drive_h1_framing(phase, wbuf, &mut WriteBufs(src, dst), &mut H1WriteHooks(&mut inner.head_queue, self.req_trailers.as_ref(), track_head));
            if switched {
              inner.fallback_to_passthrough(&self.registry, false);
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
      if matches!(inner.read.mode, ReadMode::Passthrough) {
        if !inner.read.buf.is_empty() {
          dst.extend_from_slice(inner.read.buf.as_slice());
          inner.read.buf.clear();
        }
        return src_opt.take().into_iter().for_each(|s| move_read_bytes(s, dst));
      }
      let Some(mut src) = src_opt.take().filter(|b| !b.is_empty()) else { return };
      while matches!(inner.read.mode, ReadMode::Framing(H1Phase::Head)) && inner.read.buf.is_empty() && !src.is_empty() {
        match scan_h1_response_head_light(&src) {
          LightHead::NeedMore => {
            ReadBufs(&mut src, dst).refill_cursor(&mut inner.read.buf, MAX_HEAD_BYTES + 1);
            return;
          }
          LightHead::Invalid => {
            move_read_bytes(src, dst);
            inner.fallback_to_passthrough(&self.registry, self.req_trailers.is_some());
            return;
          }
          LightHead::Complete(p) => {
            let n = p.head_len;
            if (100..=199).contains(&p.status) {
              if p.status == 101 {
                move_read_bytes(src, dst);
                inner.fallback_to_passthrough(&self.registry, self.req_trailers.is_some());
                return;
              }
              if src.len() == n {
                return move_read_bytes(src, dst);
              }
              dst.extend_from_slice(&src.split_to(n));
              continue;
            }
            let no_body = inner.head_queue.pop_front().unwrap_or(false) || p.status == 204 || p.status == 304;
            if p.is_http11 && p.chunked && !no_body {
              match scan_single_read_chunked(&src[n..]) {
                SingleReadChunked::CompleteNoTrailers(body_len) if !p.has_spoof_header => {
                  inner.read.clear_pending_trailer(&self.registry);
                  let total = n + body_len;
                  if src.len() == total {
                    return move_read_bytes(src, dst);
                  }
                  dst.extend_from_slice(&src.split_to(total));
                  continue;
                }
                SingleReadChunked::CompleteNoTrailers(body_len) => {
                  if let Some(id) = self.registry.register_ready(None) {
                    if let Some(prev) = inner.read.pending_trailer_id.replace(id) {
                      self.registry.remove(prev);
                    }
                    write_head_with_trailer_id(dst, &src[..n], id, true);
                    let _ = src.split_to(n);
                    if src.len() == body_len {
                      dst.extend_from_slice(&src);
                      return;
                    }
                    dst.extend_from_slice(&src.split_to(body_len));
                    continue;
                  }
                  move_read_bytes(src, dst);
                  inner.fallback_to_passthrough(&self.registry, self.req_trailers.is_some());
                  return;
                }
                SingleReadChunked::CompleteWithTrailers { consumed: body_len, headers } => {
                  if let Some(id) = self.registry.register_ready(Some(headers)) {
                    if let Some(prev) = inner.read.pending_trailer_id.replace(id) {
                      self.registry.remove(prev);
                    }
                    write_head_with_trailer_id(dst, &src[..n], id, p.has_spoof_header);
                    let _ = src.split_to(n);
                    if src.len() == body_len {
                      dst.extend_from_slice(&src);
                      return;
                    }
                    dst.extend_from_slice(&src.split_to(body_len));
                    continue;
                  }
                  move_read_bytes(src, dst);
                  inner.fallback_to_passthrough(&self.registry, self.req_trailers.is_some());
                  return;
                }
                SingleReadChunked::IncompleteOrInvalid => {}
              }
              if let Some((id, tx)) = self.registry.register() {
                if let Some(prev) = inner.read.pending_trailer_id.replace(id) {
                  self.registry.remove(prev);
                }
                write_head_with_trailer_id(dst, &src[..n], id, p.has_spoof_header);
                let _ = src.split_to(n);
                inner.read.mode = ReadMode::Framing(H1Phase::ChunkSize(ChunkedReadTrailers { tx: Some(tx), headers: HttpHeaders::new(), count: 0, bytes: 0 }));
                if src.is_empty() {
                  return;
                }
                break;
              }
              move_read_bytes(src, dst);
              inner.fallback_to_passthrough(&self.registry, self.req_trailers.is_some());
              return;
            }
            inner.read.clear_pending_trailer(&self.registry);
            if no_body || p.content_length == Some(0) {
              if src.len() == n {
                return move_read_bytes(src, dst);
              }
              dst.extend_from_slice(&src.split_to(n));
            } else if let Some(body_len) = p.content_length {
              let total = n.saturating_add(usize::try_from(body_len).unwrap_or(usize::MAX));
              if src.len() <= total {
                let rem = body_len - (src.len() - n) as u64;
                move_read_bytes(src, dst);
                if rem > 0 {
                  inner.read.mode = ReadMode::Framing(H1Phase::Body { rem, chunked: None });
                }
                return;
              }
              dst.extend_from_slice(&src.split_to(total));
            } else {
              move_read_bytes(src, dst);
              inner.fallback_to_passthrough(&self.registry, self.req_trailers.is_some());
              return;
            }
          }
        }
      }
      if let ReadMode::Framing(phase) = &mut inner.read.mode {
        let Ok(switched) = drive_h1_framing(phase, &mut inner.read.buf, &mut ReadBufs(&mut src, dst), &mut H1ReadHooks(&self.registry, &mut inner.head_queue, &mut inner.read.pending_trailer_id));
        if switched {
          inner.fallback_to_passthrough(&self.registry, self.req_trailers.is_some());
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
}
impl<F: Filter, S: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>>> Service<SharedCfg, Connect<ntex::url::Url>> for TrailerWireConnector<S> {
  type Res = Io<Layer<TrailerWireFilter, F>>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let io = ctx.call(&self.inner, req).await?;
    let is_h2 = io.query::<HttpProtocol>().get() == Some(HttpProtocol::Http2);
    Ok(io.add_filter(TrailerWireFilter::new(self.registry.clone(), self.req_trailers.clone(), is_h2)))
  }
}
