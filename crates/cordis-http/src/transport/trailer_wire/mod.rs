mod framing;

use super::h1_wire::{
  CursorBuf, H1FramingError, H1FramingHooks, H1Phase, HeadStep, ReadBufs, WireBufs, WriteBufs, drive_h1_framing, move_read_bytes, parse_content_length, parse_h1_request_head, parse_h1_response_head,
  scan_chunked_run,
};
use framing::{H2_PREFACE, MAX_HEAD_BYTES, MAX_TRAILER_HEADERS, MAX_TRAILER_SECTION_BYTES, encode_h2_trailers_block, write_h1_trailers, write_h2_trailer_frames, write_head_with_trailer_id};
pub(super) use framing::{INTERNAL_TRAILER_ID_HEADER, parse_trailer_id};

use crate::{
  error::HttpError,
  headers::{HttpHeaders, is_valid_http_field_value, is_valid_http_token},
};
use ntex::{
  Error as NtexError, SharedCfg,
  connect::{Connect, ConnectError},
  io::{Filter, FilterBuf, FilterLayer, Io, Sealed, types::HttpProtocol},
  service::{Ctx, Service},
};
use ntex_httparse::Status;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanHeaderKind {
  ContentLength,
  TransferEncoding,
}

#[derive(Debug)]
enum HeadScanPhase {
  RequestLineMethod { pos: u8, matches_head: bool },
  RequestLineRest { prev_cr: bool },
  HeaderName { name_buf: [u8; 18], name_len: u8, prev_cr: bool },
  HeaderValue { kind: ScanHeaderKind, val_buf: [u8; 24], val_len: u8, trailing_ows: bool, prev_cr: bool },
  HeaderSkipValue { prev_cr: bool },
  BodyFixed { rem: u64 },
  ChunkSize { size: u64, has_digit: bool, in_ext: bool, saw_bws: bool, prev_cr: bool },
  ChunkData { rem: u64 },
  ChunkDataCrLf { seen_cr: bool },
  ChunkTrailers { at_line_start: bool, prev_cr: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadScanOutcome {
  Continue,
  FallbackWriteOnly,
  FallbackAll,
}

#[derive(Debug)]
struct H1HeadScanState {
  phase: HeadScanPhase,
  method_is_head: Option<bool>,
  head_pushed: bool,
  content_length: Option<u64>,
  chunked: bool,
}

impl H1HeadScanState {
  fn new() -> Self {
    Self { phase: HeadScanPhase::RequestLineMethod { pos: 0, matches_head: true }, method_is_head: None, head_pushed: false, content_length: None, chunked: false }
  }

  fn reset_for_next_request(&mut self) {
    self.phase = HeadScanPhase::RequestLineMethod { pos: 0, matches_head: true };
    self.method_is_head = None;
    self.head_pushed = false;
    self.content_length = None;
    self.chunked = false;
  }

  fn finish_header_value(&mut self, kind: ScanHeaderKind, val: &[u8]) -> Result<(), ()> {
    match kind {
      ScanHeaderKind::ContentLength => {
        let n = parse_content_length(val).ok_or(())?;
        if self.content_length.replace(n).is_some() || self.chunked {
          return Err(());
        }
      }
      ScanHeaderKind::TransferEncoding => {
        if !val.is_ascii() || self.chunked || !val.eq_ignore_ascii_case(b"chunked") || self.content_length.is_some() {
          return Err(());
        }
        self.chunked = true;
      }
    }
    Ok(())
  }

  fn feed_slice(&mut self, slice: &[u8], pending_req_is_head: &mut VecDeque<bool>) -> Result<(), ()> {
    let mut pos = 0usize;
    while pos < slice.len() {
      match &mut self.phase {
        HeadScanPhase::RequestLineMethod { pos: mpos, matches_head } => {
          let b = slice[pos];
          pos += 1;
          if b == b' ' {
            if *mpos == 0 {
              return Err(());
            }
            self.method_is_head = Some(*matches_head && *mpos == 4);
            self.phase = HeadScanPhase::RequestLineRest { prev_cr: false };
          } else if b == b'\r' || b == b'\n' {
            return Err(());
          } else if *mpos < 4 {
            if !b.eq_ignore_ascii_case(&b"HEAD"[*mpos as usize]) {
              *matches_head = false;
            }
            *mpos += 1;
          } else {
            *matches_head = false;
            *mpos = 5;
          }
        }
        HeadScanPhase::RequestLineRest { prev_cr } => {
          let rem = &slice[pos..];
          if let Some(lf) = memchr::memchr(b'\n', rem) {
            let valid_cr = if lf == 0 { *prev_cr } else { rem[lf - 1] == b'\r' };
            if !valid_cr {
              return Err(());
            }
            pos += lf + 1;
            self.phase = HeadScanPhase::HeaderName { name_buf: [0; 18], name_len: 0, prev_cr: false };
          } else {
            *prev_cr = rem.last() == Some(&b'\r');
            pos = slice.len();
          }
        }
        HeadScanPhase::HeaderName { name_buf, name_len, prev_cr } => {
          if *name_len == 18 {
            let rem = &slice[pos..];
            if let Some(found) = memchr::memchr2(b':', b'\n', rem) {
              if rem[found] == b'\n' {
                return Err(());
              }
              pos += found + 1;
              self.phase = HeadScanPhase::HeaderSkipValue { prev_cr: false };
            } else {
              pos = slice.len();
            }
            continue;
          }
          let b = slice[pos];
          pos += 1;
          if *name_len == 0 {
            if *prev_cr {
              if b != b'\n' {
                return Err(());
              }
              pending_req_is_head.push_back(self.method_is_head.unwrap_or(false));
              self.head_pushed = true;
              if self.chunked {
                self.phase = HeadScanPhase::ChunkSize { size: 0, has_digit: false, in_ext: false, saw_bws: false, prev_cr: false };
              } else if let Some(rem) = self.content_length.filter(|&c| c > 0) {
                self.phase = HeadScanPhase::BodyFixed { rem };
              } else {
                self.reset_for_next_request();
              }
              continue;
            }
            if b == b'\r' {
              *prev_cr = true;
              continue;
            }
            if b == b'\n' {
              return Err(());
            }
          }
          if b == b':' {
            let name = &name_buf[..*name_len as usize];
            if name.eq_ignore_ascii_case(b"content-length") {
              self.phase = HeadScanPhase::HeaderValue { kind: ScanHeaderKind::ContentLength, val_buf: [0; 24], val_len: 0, trailing_ows: false, prev_cr: false };
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
              self.phase = HeadScanPhase::HeaderValue { kind: ScanHeaderKind::TransferEncoding, val_buf: [0; 24], val_len: 0, trailing_ows: false, prev_cr: false };
            } else {
              self.phase = HeadScanPhase::HeaderSkipValue { prev_cr: false };
            }
          } else if b == b'\r' || b == b'\n' {
            return Err(());
          } else {
            name_buf[*name_len as usize] = b;
            *name_len += 1;
          }
        }
        HeadScanPhase::HeaderValue { kind, val_buf, val_len, trailing_ows, prev_cr } => {
          let b = slice[pos];
          pos += 1;
          if *prev_cr {
            if b != b'\n' {
              return Err(());
            }
            let k = *kind;
            let len = *val_len as usize;
            let val_copy = *val_buf;
            self.finish_header_value(k, &val_copy[..len])?;
            self.phase = HeadScanPhase::HeaderName { name_buf: [0; 18], name_len: 0, prev_cr: false };
          } else if b == b'\r' {
            *prev_cr = true;
          } else if b == b'\n' {
            return Err(());
          } else if matches!(b, b' ' | b'\t') {
            if *val_len > 0 {
              *trailing_ows = true;
            }
          } else if *trailing_ows || (*val_len as usize) >= val_buf.len() {
            return Err(());
          } else {
            val_buf[*val_len as usize] = b;
            *val_len += 1;
          }
        }
        HeadScanPhase::HeaderSkipValue { prev_cr } => {
          let rem = &slice[pos..];
          if let Some(lf) = memchr::memchr(b'\n', rem) {
            let valid_cr = if lf == 0 { *prev_cr } else { rem[lf - 1] == b'\r' };
            if !valid_cr {
              return Err(());
            }
            pos += lf + 1;
            self.phase = HeadScanPhase::HeaderName { name_buf: [0; 18], name_len: 0, prev_cr: false };
          } else {
            *prev_cr = rem.last() == Some(&b'\r');
            pos = slice.len();
          }
        }
        HeadScanPhase::BodyFixed { rem } => {
          let take = usize::try_from(*rem).unwrap_or(usize::MAX).min(slice.len() - pos);
          pos += take;
          *rem -= take as u64;
          if *rem == 0 {
            self.reset_for_next_request();
          }
        }
        HeadScanPhase::ChunkSize { size, has_digit, in_ext, saw_bws, prev_cr } => {
          if *in_ext {
            let rem = &slice[pos..];
            if let Some(lf) = memchr::memchr(b'\n', rem) {
              let valid_cr = if lf == 0 { *prev_cr } else { rem[lf - 1] == b'\r' };
              if !valid_cr || !*has_digit {
                return Err(());
              }
              pos += lf + 1;
              let sz = *size;
              self.phase = if sz == 0 { HeadScanPhase::ChunkTrailers { at_line_start: true, prev_cr: false } } else { HeadScanPhase::ChunkData { rem: sz } };
            } else {
              *prev_cr = rem.last() == Some(&b'\r');
              pos = slice.len();
            }
            continue;
          }
          let b = slice[pos];
          pos += 1;
          if *prev_cr {
            if b != b'\n' || !*has_digit {
              return Err(());
            }
            let sz = *size;
            self.phase = if sz == 0 { HeadScanPhase::ChunkTrailers { at_line_start: true, prev_cr: false } } else { HeadScanPhase::ChunkData { rem: sz } };
          } else if b == b'\r' {
            *prev_cr = true;
          } else if b == b'\n' {
            return Err(());
          } else if b == b';' {
            if !*has_digit {
              return Err(());
            }
            *in_ext = true;
          } else if matches!(b, b' ' | b'\t') {
            if !*has_digit {
              return Err(());
            }
            *saw_bws = true;
          } else if *saw_bws {
            return Err(());
          } else {
            let digit = match b {
              b'0'..=b'9' => u64::from(b - b'0'),
              b'a'..=b'f' => u64::from(b - b'a' + 10),
              b'A'..=b'F' => u64::from(b - b'A' + 10),
              _ => return Err(()),
            };
            *size = size.checked_mul(16).and_then(|v| v.checked_add(digit)).ok_or(())?;
            *has_digit = true;
          }
        }
        HeadScanPhase::ChunkData { rem } => {
          let take = usize::try_from(*rem).unwrap_or(usize::MAX).min(slice.len() - pos);
          pos += take;
          *rem -= take as u64;
          if *rem == 0 {
            self.phase = HeadScanPhase::ChunkDataCrLf { seen_cr: false };
          }
        }
        HeadScanPhase::ChunkDataCrLf { seen_cr } => {
          let b = slice[pos];
          pos += 1;
          if !*seen_cr {
            if b != b'\r' {
              return Err(());
            }
            *seen_cr = true;
          } else if b != b'\n' {
            return Err(());
          } else {
            self.phase = HeadScanPhase::ChunkSize { size: 0, has_digit: false, in_ext: false, saw_bws: false, prev_cr: false };
          }
        }
        HeadScanPhase::ChunkTrailers { at_line_start, prev_cr } => {
          if *at_line_start {
            let b = slice[pos];
            pos += 1;
            if *prev_cr {
              if b != b'\n' {
                return Err(());
              }
              self.reset_for_next_request();
            } else if b == b'\r' {
              *prev_cr = true;
            } else if b == b'\n' {
              return Err(());
            } else {
              *at_line_start = false;
            }
          } else {
            let rem = &slice[pos..];
            if let Some(lf) = memchr::memchr(b'\n', rem) {
              let valid_cr = if lf == 0 { *prev_cr } else { rem[lf - 1] == b'\r' };
              if !valid_cr {
                return Err(());
              }
              pos += lf + 1;
              *at_line_start = true;
              *prev_cr = false;
            } else {
              *prev_cr = rem.last() == Some(&b'\r');
              pos = slice.len();
            }
          }
        }
      }
    }
    Ok(())
  }

  fn feed_pages(&mut self, pages: &ntex::util::BytePages, pending_req_is_head: &mut VecDeque<bool>) -> HeadScanOutcome {
    for slice in pages.iter() {
      if self.feed_slice(slice, pending_req_is_head).is_err() {
        return if self.method_is_head == Some(false) {
          if !self.head_pushed {
            pending_req_is_head.push_back(false);
            self.head_pushed = true;
          }
          HeadScanOutcome::FallbackWriteOnly
        } else {
          HeadScanOutcome::FallbackAll
        };
      }
    }
    HeadScanOutcome::Continue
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
  H1HeadScan(H1HeadScanState),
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

enum SingleReadChunked {
  IncompleteOrInvalid,
  Complete { consumed: usize, headers: Option<HttpHeaders> },
}

fn scan_single_read_chunked(data: &[u8]) -> SingleReadChunked {
  let mut phase = H1Phase::ChunkSize(());
  let (mut pos, err) = scan_chunked_run(&mut phase, data, MAX_HEAD_BYTES);
  if err.is_some() || !matches!(phase, H1Phase::ChunkTrailers(())) {
    return SingleReadChunked::IncompleteOrInvalid;
  }
  if data.len().saturating_sub(pos) >= 2 && &data[pos..pos + 2] == b"\r\n" {
    return SingleReadChunked::Complete { consumed: pos + 2, headers: None };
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
      return SingleReadChunked::Complete { consumed: pos, headers: (!headers.is_empty()).then_some(headers) };
    }
    let line_len = lf + 1;
    bytes = bytes.saturating_add(line_len);
    if bytes > MAX_TRAILER_SECTION_BYTES {
      return SingleReadChunked::IncompleteOrInvalid;
    }
    append_trailer_line(&slice[..lf - 1], &mut headers, &mut count);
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
  fn finish_response(&mut self) -> bool {
    if decrement_drain_counter(&mut self.passthrough_after_responses) {
      self.mode = ReadMode::Passthrough;
      return true;
    }
    false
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
      WriteState::H1HeadScan(_) | WriteState::H2Frames { .. } => CursorBuf::new(),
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
  fn fallback_to_passthrough(&mut self, registry: &TrailerRegistry, keep_write_for_req_trailers: bool) {
    self.pending_req_is_head.clear();
    if let ReadMode::Framing(phase) = &mut self.read.mode
      && let Some(mut tr) = phase.take_chunked()
      && let Some(tx) = tr.tx.take()
    {
      let _ = tx.send(Err(HttpError::network("", "", "transport closed", None)));
    }
    self.read.clear_pending_trailer(registry);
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
  fn new(registry: TrailerRegistry, req_trailers: Option<PendingReqTrailers>, is_h2: bool, capture_trailers: bool) -> Self {
    let write = if req_trailers.is_some() {
      WriteState::Detect(Vec::new())
    } else if capture_trailers && !is_h2 {
      WriteState::H1HeadScan(H1HeadScanState::new())
    } else {
      WriteState::Passthrough(CursorBuf::new())
    };
    let mode = if capture_trailers && !is_h2 { ReadMode::Framing(H1Phase::Head) } else { ReadMode::Passthrough };
    Self {
      registry,
      req_trailers,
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
  const MAX_HEAD_BYTES: usize = MAX_HEAD_BYTES;
  const MAX_TRAILER_BYTES: usize = MAX_TRAILER_SECTION_BYTES;
  const REQUIRE_TRAILER_CRLF: bool = false;
  fn on_head(&mut self, buf: &[u8], io: &mut WriteBufs<'_>) -> Result<HeadStep<()>, Infallible> {
    Ok(match parse_h1_request_head(buf, MAX_HEADER_SLOTS) {
      Ok(Status::Complete(p)) if p.head_len <= MAX_HEAD_BYTES => {
        if self.track_head {
          self.pending_req_is_head.push_back(p.is_head);
        }
        io.emit_slice(&buf[..p.head_len]);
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
        HeadStep::Advance { consumed: p.head_len, next }
      }
      Ok(Status::Partial) if buf.len() <= MAX_HEAD_BYTES => HeadStep::NeedMore,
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
  fn on_trailers_end(&mut self, _tr: (), io: &mut WriteBufs<'_>) -> bool {
    *self.current_req_is_head = None;
    if let Some(trailers) = self.req_trailers.and_then(|t| t.borrow_mut().take()).filter(|t| !t.is_empty()) {
      write_h1_trailers(io.1, &trailers);
    }
    io.1.extend_from_slice(b"\r\n");
    false
  }
  fn on_framing_error(&mut self, _err: H1FramingError, _tr: Option<()>, _io: &mut WriteBufs<'_>) -> Result<bool, Infallible> {
    if self.current_req_is_head.take() == Some(false) {
      self.keep_read_framing = true;
    }
    Ok(true)
  }
}

enum ClassifiedRespHead {
  NeedMore,
  Passthrough,
  Upgrade101(usize),
  Info1xx(usize),
  Chunked { head_len: usize, has_detected_header: bool },
  NoBody(usize),
  FixedBody { head_len: usize, content_length: u64 },
  EofDelimited(usize),
}

fn classify_h1_response_head(buf: &[u8], pending_req_is_head: &mut VecDeque<bool>) -> ClassifiedRespHead {
  match parse_h1_response_head(buf, MAX_HEADER_SLOTS, false, true, Some(INTERNAL_TRAILER_ID_HEADER.as_bytes())) {
    Ok(Status::Complete(p)) if p.head_len <= MAX_HEAD_BYTES => {
      let n = p.head_len;
      if (100..=199).contains(&p.code) {
        return if p.code == 101 { ClassifiedRespHead::Upgrade101(n) } else { ClassifiedRespHead::Info1xx(n) };
      }
      let no_body = pending_req_is_head.pop_front().unwrap_or(false) || p.code == 204 || p.code == 304;
      if p.is_http11 && p.framing.chunked && !no_body {
        ClassifiedRespHead::Chunked { head_len: n, has_detected_header: p.has_detected_header }
      } else if no_body || p.framing.content_length == Some(0) {
        ClassifiedRespHead::NoBody(n)
      } else if let Some(content_length) = p.framing.content_length {
        ClassifiedRespHead::FixedBody { head_len: n, content_length }
      } else {
        ClassifiedRespHead::EofDelimited(n)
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
  registry: &'a TrailerRegistry,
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
  fn on_head(&mut self, buf: &[u8], io: &mut ReadBufs<'_>) -> Result<HeadStep<ChunkedReadTrailers>, Infallible> {
    Ok(match classify_h1_response_head(buf, self.pending_req_is_head) {
      ClassifiedRespHead::NeedMore => HeadStep::NeedMore,
      ClassifiedRespHead::Passthrough => (self.clear_pending(), HeadStep::Passthrough).1,
      ClassifiedRespHead::Upgrade101(n) => (io.emit_slice(&buf[..n]), self.clear_pending(), HeadStep::Passthrough).2,
      ClassifiedRespHead::Info1xx(n) => (io.emit_slice(&buf[..n]), HeadStep::Advance { consumed: n, next: H1Phase::Head }).1,
      ClassifiedRespHead::Chunked { head_len: n, has_detected_header } => {
        if let Some((id, tx)) = self.registry.register() {
          replace_pending_trailer(self.registry, self.pending_trailer_id, id);
          write_head_with_trailer_id(io.1, &buf[..n], id, has_detected_header);
          HeadStep::Advance { consumed: n, next: H1Phase::ChunkSize(ChunkedReadTrailers { tx: Some(tx), headers: HttpHeaders::new(), count: 0, bytes: 0 }) }
        } else {
          (self.clear_pending(), io.emit_slice(&buf[..n]), HeadStep::Passthrough).2
        }
      }
      ClassifiedRespHead::NoBody(n) => {
        self.clear_pending();
        if self.finish_response() {
          HeadStep::Passthrough
        } else {
          io.emit_slice(&buf[..n]);
          HeadStep::Advance { consumed: n, next: H1Phase::Head }
        }
      }
      ClassifiedRespHead::FixedBody { head_len: n, content_length } => {
        (self.clear_pending(), io.emit_slice(&buf[..n]), HeadStep::Advance { consumed: n, next: H1Phase::Body { rem: content_length, chunked: None } }).2
      }
      ClassifiedRespHead::EofDelimited(n) => (self.clear_pending(), io.emit_slice(&buf[..n]), HeadStep::Passthrough).2,
    })
  }
  fn on_fixed_body_end(&mut self, _io: &mut ReadBufs<'_>) -> bool {
    self.finish_response()
  }
  fn on_trailer_line(&mut self, line: &[u8], tr: &mut ChunkedReadTrailers, io: &mut ReadBufs<'_>) {
    io.emit_slice(line);
    tr.bytes = tr.bytes.saturating_add(line.len());
    if tr.bytes <= MAX_TRAILER_SECTION_BYTES {
      append_trailer_line(&line[..line.len() - 2], &mut tr.headers, &mut tr.count);
    }
  }
  fn on_trailers_end(&mut self, mut tr: ChunkedReadTrailers, io: &mut ReadBufs<'_>) -> bool {
    io.emit_slice(b"\r\n");
    if let Some(tx) = tr.tx.take()
      && tx.send(Ok((!tr.headers.is_empty()).then_some(tr.headers))).is_err()
    {
      self.clear_pending();
    }
    self.finish_response()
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
          WriteState::H1HeadScan(scan) => {
            if matches!(inner.read.mode, ReadMode::Passthrough) {
              if !src.is_empty() {
                src.move_to(dst);
              }
              inner.write = WriteState::Passthrough(CursorBuf::new());
              break;
            }
            if !src.is_empty() {
              let outcome = scan.feed_pages(src, &mut inner.pending_req_is_head);
              src.move_to(dst);
              match outcome {
                HeadScanOutcome::Continue => {}
                HeadScanOutcome::FallbackWriteOnly => inner.fallback_write_to_passthrough(),
                HeadScanOutcome::FallbackAll => inner.fallback_to_passthrough(&self.registry, false),
              }
            }
            break;
          }
          WriteState::H1 { phase, buf: wbuf, current_req_is_head } => {
            let track_head = !matches!(inner.read.mode, ReadMode::Passthrough);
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
      if matches!(inner.read.mode, ReadMode::Passthrough) {
        if !inner.read.buf.is_empty() {
          dst.extend_from_slice(inner.read.buf.as_slice());
          inner.read.buf.clear();
        }
        return src_opt.take().into_iter().for_each(|s| move_read_bytes(s, dst));
      }
      let Some(mut src) = src_opt.take().filter(|b| !b.is_empty()) else { return };
      while matches!(inner.read.mode, ReadMode::Framing(H1Phase::Head)) && inner.read.buf.is_empty() && !src.is_empty() {
        match classify_h1_response_head(&src, &mut inner.pending_req_is_head) {
          ClassifiedRespHead::NeedMore => {
            ReadBufs(&mut src, dst).refill_cursor(&mut inner.read.buf, MAX_HEAD_BYTES + 1);
            return;
          }
          ClassifiedRespHead::Info1xx(n) => {
            if src.len() == n {
              return move_read_bytes(src, dst);
            }
            dst.extend_from_slice(&src.split_to(n));
          }
          ClassifiedRespHead::Chunked { head_len: n, has_detected_header } => {
            match scan_single_read_chunked(&src[n..]) {
              SingleReadChunked::Complete { consumed: body_len, headers: None } if !has_detected_header => {
                inner.read.clear_pending_trailer(&self.registry);
                let total = n + body_len;
                if inner.read.finish_response() || src.len() == total {
                  return move_read_bytes(src, dst);
                }
                dst.extend_from_slice(&src.split_to(total));
                continue;
              }
              SingleReadChunked::Complete { consumed: body_len, headers } => {
                if let Some(id) = self.registry.register_ready(headers) {
                  replace_pending_trailer(&self.registry, &mut inner.read.pending_trailer_id, id);
                  write_head_with_trailer_id(dst, &src[..n], id, has_detected_header);
                  let _ = src.split_to(n);
                  if inner.read.finish_response() || src.len() == body_len {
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
              replace_pending_trailer(&self.registry, &mut inner.read.pending_trailer_id, id);
              write_head_with_trailer_id(dst, &src[..n], id, has_detected_header);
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
          ClassifiedRespHead::NoBody(n) => {
            inner.read.clear_pending_trailer(&self.registry);
            if inner.read.finish_response() || src.len() == n {
              return move_read_bytes(src, dst);
            }
            dst.extend_from_slice(&src.split_to(n));
          }
          ClassifiedRespHead::FixedBody { head_len: n, content_length: body_len } => {
            inner.read.clear_pending_trailer(&self.registry);
            let total = n.saturating_add(usize::try_from(body_len).unwrap_or(usize::MAX));
            if src.len() <= total {
              let rem = body_len - (src.len() - n) as u64;
              move_read_bytes(src, dst);
              if rem > 0 {
                inner.read.mode = ReadMode::Framing(H1Phase::Body { rem, chunked: None });
              } else {
                let _ = inner.read.finish_response();
              }
              return;
            }
            if inner.read.finish_response() {
              return move_read_bytes(src, dst);
            }
            dst.extend_from_slice(&src.split_to(total));
          }
          ClassifiedRespHead::Upgrade101(_) | ClassifiedRespHead::EofDelimited(_) | ClassifiedRespHead::Passthrough => {
            move_read_bytes(src, dst);
            inner.fallback_to_passthrough(&self.registry, self.req_trailers.is_some());
            return;
          }
        }
      }
      if let ReadMode::Framing(phase) = &mut inner.read.mode {
        let mut hooks = H1ReadHooks {
          registry: &self.registry,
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
  pub(super) capture_trailers: bool,
}
impl<F: Filter, S: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>>> Service<SharedCfg, Connect<ntex::url::Url>> for TrailerWireConnector<S> {
  type Res = Io<Sealed>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let io = ctx.call(&self.inner, req).await?;
    let is_h2 = io.query::<HttpProtocol>().get() == Some(HttpProtocol::Http2);
    if (is_h2 || !self.capture_trailers) && self.req_trailers.is_none() {
      return Ok(io.seal());
    }
    Ok(io.add_filter(TrailerWireFilter::new(self.registry.clone(), self.req_trailers.clone(), is_h2, self.capture_trailers)).seal())
  }
}
