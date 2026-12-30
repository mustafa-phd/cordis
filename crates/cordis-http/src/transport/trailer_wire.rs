use crate::{
  error::HttpError,
  headers::{HttpHeaders, is_valid_http_field_value, is_valid_http_token},
};
use ntex::{
  Error as NtexError, SharedCfg,
  connect::{Connect, ConnectError},
  io::{Filter, FilterBuf, FilterLayer, Io, Layer},
  service::{Ctx, Service},
  util::BytesMut as NtexBytesMut,
};
use std::{
  cell::RefCell,
  collections::{HashMap, VecDeque},
  io,
  rc::Rc,
};
use tokio::sync::oneshot;

pub(super) const INTERNAL_TRAILER_ID_HEADER: &str = "x-cordis-internal-trailer-id";
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_TRAILER_HEADERS: usize = 256;
const MAX_TRAILER_SECTION_BYTES: usize = 64 * 1024;
const H2_MAX_FRAME_SIZE: usize = 16_384;

pub(super) type TrailersRx = oneshot::Receiver<Result<Option<HttpHeaders>, HttpError>>;
pub(super) type TrailersTx = oneshot::Sender<Result<Option<HttpHeaders>, HttpError>>;
pub(super) type PendingReqTrailers = Rc<RefCell<Option<HttpHeaders>>>;

#[derive(Default)]
struct TrailerRegistryInner {
  pending: HashMap<u128, TrailersRx>,
}

#[derive(Clone, Default)]
pub(super) struct TrailerRegistry(Rc<RefCell<TrailerRegistryInner>>);

impl TrailerRegistry {
  pub(super) fn register(&self) -> Option<(u128, TrailersTx)> {
    let mut inner = self.0.borrow_mut();
    let mut bytes = [0u8; 16];
    let id = loop {
      getrandom::fill(&mut bytes).ok()?;
      let candidate = u128::from_ne_bytes(bytes);
      if candidate != 0 && !inner.pending.contains_key(&candidate) {
        break candidate;
      }
    };
    let (tx, rx) = oneshot::channel();
    inner.pending.insert(id, rx);
    Some((id, tx))
  }
  pub(super) fn take(&self, id: u128) -> Option<TrailersRx> {
    self.0.borrow_mut().pending.remove(&id)
  }
  pub(super) fn remove(&self, id: u128) {
    self.0.borrow_mut().pending.remove(&id);
  }
}

pub(super) fn parse_trailer_id(raw: &str) -> Option<u128> {
  let s = raw.trim();
  if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
    return None;
  }
  u128::from_str_radix(s, 16).ok().filter(|&id| id != 0)
}

fn parse_content_length(value: &[u8]) -> Option<u64> {
  cordis_integrity::parse_ascii_u64(std::str::from_utf8(value).ok()?.trim().as_bytes())
}

fn parse_headers_grow<'a, T>(mut run: impl for<'b> FnMut(&'b mut [httparse::Header<'a>]) -> Result<httparse::Status<T>, httparse::Error>) -> Result<httparse::Status<T>, httparse::Error> {
  let mut stack = [httparse::EMPTY_HEADER; 64];
  let res = run(&mut stack);
  bail_if!(!matches!(res, Err(httparse::Error::TooManyHeaders)), res);
  let mut cap = 128usize;
  loop {
    let mut heap = vec![httparse::EMPTY_HEADER; cap];
    match run(&mut heap) {
      Err(httparse::Error::TooManyHeaders) if cap < 1024 => cap = (cap * 2).min(1024),
      res => return res,
    }
  }
}

fn scan_h1_framing(headers: &[httparse::Header<'_>]) -> Result<(Option<u64>, bool), ()> {
  let (mut cl, mut chunked) = (None::<u64>, false);
  for h in headers {
    if h.name.eq_ignore_ascii_case("content-length") {
      let n = parse_content_length(h.value).ok_or(())?;
      if cl.replace(n).is_some() || chunked {
        return Err(());
      }
    } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
      let v = std::str::from_utf8(h.value).map_err(|_| ())?.trim();
      if chunked || !v.eq_ignore_ascii_case("chunked") || cl.is_some() {
        return Err(());
      }
      chunked = true;
    }
  }
  Ok((cl, chunked))
}

fn encode_hpack_len(out: &mut Vec<u8>, len: usize) {
  if len < 127 {
    out.push(len as u8);
  } else {
    out.push(127);
    let mut rem = len - 127;
    while rem >= 128 {
      out.push(((rem & 0x7F) as u8) | 0x80);
      rem >>= 7;
    }
    out.push(rem as u8);
  }
}

fn encode_h2_trailers_block(trailers: &HttpHeaders) -> Vec<u8> {
  let mut block = Vec::with_capacity(trailers.len().saturating_mul(32));
  for (name, value) in trailers.iter() {
    if !is_valid_http_token(name) || !is_valid_http_field_value(value) {
      continue;
    }
    // RFC 7541 §6.2.2: Literal Header Field without Indexing — New Name (does not mutate dynamic table).
    block.push(0x00);
    encode_hpack_len(&mut block, name.len());
    block.extend(name.bytes().map(|b| b.to_ascii_lowercase()));
    encode_hpack_len(&mut block, value.len());
    block.extend_from_slice(value.as_bytes());
  }
  block
}

fn write_h2_trailer_frames(dst: &mut ntex::util::BytePages, stream_id: u32, block: &[u8]) {
  let sid = stream_id & 0x7FFF_FFFF;
  let total_chunks = block.len().div_ceil(H2_MAX_FRAME_SIZE).max(1);
  for (idx, chunk) in block.chunks(H2_MAX_FRAME_SIZE).enumerate() {
    let is_first = idx == 0;
    let is_last = idx + 1 == total_chunks;
    let ftype: u8 = if is_first { 0x01 } else { 0x09 }; // HEADERS or CONTINUATION
    let mut flags: u8 = 0;
    if is_first {
      flags |= 0x01; // END_STREAM
    }
    if is_last {
      flags |= 0x04; // END_HEADERS
    }
    let len = chunk.len();
    let hdr =
      [((len >> 16) & 0xFF) as u8, ((len >> 8) & 0xFF) as u8, (len & 0xFF) as u8, ftype, flags, ((sid >> 24) & 0x7F) as u8, ((sid >> 16) & 0xFF) as u8, ((sid >> 8) & 0xFF) as u8, (sid & 0xFF) as u8];
    dst.put_slices(&[&hdr, chunk]);
  }
}

fn write_h1_trailers(dst: &mut ntex::util::BytePages, trailers: &HttpHeaders) {
  for (name, value) in trailers.iter() {
    if !is_valid_http_token(name) || !is_valid_http_field_value(value) {
      continue;
    }
    dst.put_slices(&[name.as_bytes(), b": ", value.as_bytes(), b"\r\n"]);
  }
}

fn write_head_with_trailer_id(dst: &mut NtexBytesMut, head: &[u8], id: u128) {
  let Some(end) = head.len().checked_sub(2) else {
    dst.extend_from_slice(head);
    return;
  };
  let id_line = format!("{INTERNAL_TRAILER_ID_HEADER}: {id:032x}\r\n");
  let needle = INTERNAL_TRAILER_ID_HEADER.as_bytes();
  let has_spoof = head[..end].windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle));
  if !has_spoof {
    dst.extend_from_slice(&head[..end]);
    dst.extend_from_slice(id_line.as_bytes());
    dst.extend_from_slice(b"\r\n");
    return;
  }
  let mut pos = 0usize;
  if let Some(first_lf) = memchr::memchr(b'\n', &head[..end]) {
    dst.extend_from_slice(&head[..=first_lf]);
    pos = first_lf + 1;
  }
  while pos < end {
    let line_end = memchr::memchr(b'\n', &head[pos..end]).map_or(end, |i| pos + i + 1);
    let line = &head[pos..line_end];
    let is_spoof = line.len() > needle.len() && line[..needle.len()].eq_ignore_ascii_case(needle) && line[needle.len()] == b':';
    if !is_spoof {
      dst.extend_from_slice(line);
    }
    pos = line_end;
  }
  dst.extend_from_slice(id_line.as_bytes());
  dst.extend_from_slice(b"\r\n");
}

#[derive(Debug)]
enum H1WritePhase {
  Head,
  Body { rem: u64, chunked: bool },
  ChunkSize,
  ChunkCrLf,
  ChunkTrailers,
}

#[derive(Debug)]
enum WriteState {
  Detect(Vec<u8>),
  H1 { phase: H1WritePhase, buf: Vec<u8> },
  H2Frames { hdr: [u8; 9], hdr_len: usize, payload_rem: usize },
  Passthrough,
}

struct ChunkedReadTrailers {
  id: u128,
  tx: Option<TrailersTx>,
  headers: HttpHeaders,
  count: usize,
  bytes: usize,
}

enum ReadPhase {
  Head,
  Body { rem: u64, chunked: Option<ChunkedReadTrailers> },
  ChunkSize(ChunkedReadTrailers),
  ChunkCrLf(ChunkedReadTrailers),
  ChunkTrailers(ChunkedReadTrailers),
  Passthrough,
}

struct ReadState {
  phase: ReadPhase,
  buf: Vec<u8>,
}

struct FilterInner {
  write: WriteState,
  read: ReadState,
  head_queue: VecDeque<bool>,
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
    let id = match &inner.read.phase {
      ReadPhase::Body { chunked: Some(tr), .. } | ReadPhase::ChunkSize(tr) | ReadPhase::ChunkCrLf(tr) | ReadPhase::ChunkTrailers(tr) => Some(tr.id),
      _ => None,
    };
    if let Some(id) = id {
      self.registry.remove(id);
    }
  }
}

impl TrailerWireFilter {
  fn new(registry: TrailerRegistry, req_trailers: Option<PendingReqTrailers>) -> Self {
    Self {
      registry,
      req_trailers,
      state: RefCell::new(FilterInner { write: WriteState::Detect(Vec::new()), read: ReadState { phase: ReadPhase::Head, buf: Vec::new() }, head_queue: VecDeque::new() }),
    }
  }
}

fn append_read_slice(dst: &mut NtexBytesMut, data: &[u8]) {
  if !data.is_empty() {
    dst.extend_from_slice(data);
  }
}

fn move_read_bytes(src: NtexBytesMut, dst: &mut NtexBytesMut) {
  if src.is_empty() {
    return;
  }
  if dst.is_empty() {
    *dst = src;
  } else {
    dst.extend_from_slice(&src);
  }
}

impl FilterLayer for TrailerWireFilter {
  fn process_write_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    buf.with_write_buffers(|src, dst| {
      let mut inner = self.state.borrow_mut();
      let inner = &mut *inner;
      loop {
        match &mut inner.write {
          WriteState::Passthrough => {
            if !src.is_empty() {
              src.move_to(dst);
            }
            break;
          }
          WriteState::Detect(det) => {
            if src.is_empty() {
              break;
            }
            let need = H2_PREFACE.len().saturating_sub(det.len());
            let take = src.len().min(need);
            if take > 0 {
              src.split_to(take).iter().for_each(|s| det.extend_from_slice(s));
            }
            let prefix_matches = H2_PREFACE.starts_with(det);
            if !prefix_matches {
              let carried = std::mem::take(det);
              inner.write = WriteState::H1 { phase: H1WritePhase::Head, buf: carried };
              continue;
            }
            if det.len() == H2_PREFACE.len() {
              dst.extend_from_slice(det);
              inner.read.phase = ReadPhase::Passthrough;
              inner.write = if self.req_trailers.is_some() { WriteState::H2Frames { hdr: [0; 9], hdr_len: 0, payload_rem: 0 } } else { WriteState::Passthrough };
              continue;
            }
            break;
          }
          WriteState::H2Frames { hdr, hdr_len, payload_rem } => {
            if src.is_empty() {
              break;
            }
            if *payload_rem > 0 {
              let take = src.len().min(*payload_rem);
              if take == src.len() {
                src.move_to(dst);
              } else {
                src.split_into(take, dst);
              }
              *payload_rem -= take;
              continue;
            }
            let need = 9 - *hdr_len;
            let take = src.len().min(need);
            let mut copied = 0usize;
            let taken = src.split_to(take);
            for slice in taken.iter() {
              let n = slice.len();
              hdr[*hdr_len + copied..*hdr_len + copied + n].copy_from_slice(slice);
              copied += n;
            }
            *hdr_len += copied;
            if *hdr_len < 9 {
              break;
            }
            let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
            let ftype = hdr[3];
            let flags = hdr[4];
            let stream_id = u32::from_be_bytes([hdr[5] & 0x7F, hdr[6], hdr[7], hdr[8]]);
            *hdr_len = 0;
            if ftype == 0x00 && len == 0 && (flags & 0x01) != 0 && stream_id != 0 {
              if let Some(trailers) = self.req_trailers.as_ref().and_then(|t| t.borrow_mut().take()).filter(|t| !t.is_empty()) {
                let block = encode_h2_trailers_block(&trailers);
                if !block.is_empty() {
                  write_h2_trailer_frames(dst, stream_id, &block);
                  continue;
                }
              }
              dst.extend_from_slice(hdr);
              continue;
            }
            dst.extend_from_slice(hdr);
            *payload_rem = len;
          }
          WriteState::H1 { phase, buf: wbuf } => {
            if src.is_empty() && wbuf.is_empty() {
              break;
            }
            if let H1WritePhase::Body { rem, chunked } = phase {
              let cap = usize::try_from(*rem).unwrap_or(usize::MAX);
              let take = if !wbuf.is_empty() {
                let t = cap.min(wbuf.len());
                dst.extend_from_slice(&wbuf[..t]);
                wbuf.drain(..t);
                t
              } else {
                let t = cap.min(src.len());
                if t == src.len() {
                  src.move_to(dst);
                } else {
                  src.split_into(t, dst);
                }
                t
              };
              *rem -= take as u64;
              if *rem == 0 {
                let ch = *chunked;
                *phase = if ch { H1WritePhase::ChunkCrLf } else { H1WritePhase::Head };
              }
              continue;
            }
            if !src.is_empty() {
              let allow = MAX_HEAD_BYTES.saturating_sub(wbuf.len()) + 1;
              let take = src.len().min(allow);
              src.split_to(take).iter().for_each(|s| wbuf.extend_from_slice(s));
            }
            match phase {
              H1WritePhase::Head => {
                let parsed = parse_headers_grow(|hdrs| {
                  let mut req = httparse::Request::new(hdrs);
                  Ok(match req.parse(wbuf)? {
                    httparse::Status::Partial => httparse::Status::Partial,
                    httparse::Status::Complete(n) => {
                      let is_head = req.method.is_some_and(|m| m.eq_ignore_ascii_case("HEAD"));
                      httparse::Status::Complete((n, is_head, scan_h1_framing(req.headers)))
                    }
                  })
                });
                match parsed {
                  Ok(httparse::Status::Complete((n, is_head, Ok((cl, chunked))))) if n <= MAX_HEAD_BYTES => {
                    inner.head_queue.push_back(is_head);
                    dst.extend_from_slice(&wbuf[..n]);
                    wbuf.drain(..n);
                    *phase = match (chunked, cl.filter(|&c| c > 0)) {
                      (true, _) => H1WritePhase::ChunkSize,
                      (false, Some(rem)) => H1WritePhase::Body { rem, chunked: false },
                      (false, None) => H1WritePhase::Head,
                    };
                  }
                  Ok(httparse::Status::Partial) if wbuf.len() <= MAX_HEAD_BYTES => break,
                  _ => {
                    dst.extend_from_slice(wbuf);
                    wbuf.clear();
                    if !src.is_empty() {
                      src.move_to(dst);
                    }
                    inner.write = WriteState::Passthrough;
                    break;
                  }
                }
              }
              H1WritePhase::ChunkSize => match httparse::parse_chunk_size(wbuf) {
                Ok(httparse::Status::Complete((n, sz))) => {
                  dst.extend_from_slice(&wbuf[..n]);
                  wbuf.drain(..n);
                  *phase = if sz == 0 { H1WritePhase::ChunkTrailers } else { H1WritePhase::Body { rem: sz, chunked: true } };
                }
                Ok(httparse::Status::Partial) if wbuf.len() <= MAX_HEAD_BYTES => break,
                _ => {
                  dst.extend_from_slice(wbuf);
                  wbuf.clear();
                  if !src.is_empty() {
                    src.move_to(dst);
                  }
                  inner.write = WriteState::Passthrough;
                  break;
                }
              },
              H1WritePhase::ChunkCrLf => {
                if wbuf.len() < 2 {
                  break;
                }
                if &wbuf[..2] != b"\r\n" {
                  dst.extend_from_slice(wbuf);
                  wbuf.clear();
                  if !src.is_empty() {
                    src.move_to(dst);
                  }
                  inner.write = WriteState::Passthrough;
                  break;
                }
                dst.extend_from_slice(b"\r\n");
                wbuf.drain(..2);
                *phase = H1WritePhase::ChunkSize;
              }
              H1WritePhase::ChunkTrailers => {
                let Some(lf) = memchr::memchr(b'\n', wbuf) else {
                  if wbuf.len() > MAX_TRAILER_SECTION_BYTES {
                    dst.extend_from_slice(wbuf);
                    wbuf.clear();
                    if !src.is_empty() {
                      src.move_to(dst);
                    }
                    inner.write = WriteState::Passthrough;
                  }
                  break;
                };
                if lf == 1 && wbuf[0] == b'\r' {
                  if let Some(trailers) = self.req_trailers.as_ref().and_then(|t| t.borrow_mut().take()).filter(|t| !t.is_empty()) {
                    write_h1_trailers(dst, &trailers);
                  }
                  dst.extend_from_slice(b"\r\n");
                  wbuf.drain(..2);
                  *phase = H1WritePhase::Head;
                } else {
                  dst.extend_from_slice(&wbuf[..=lf]);
                  wbuf.drain(..=lf);
                }
              }
              H1WritePhase::Body { .. } => {}
            }
          }
        }
      }
    });
    Ok(())
  }

  fn process_read_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    buf.with_read_buffers(|src_opt, dst| {
      let mut inner = self.state.borrow_mut();
      let inner = &mut *inner;
      if matches!(inner.read.phase, ReadPhase::Passthrough) {
        if let Some(src) = src_opt.take() {
          move_read_bytes(src, dst);
        }
        return;
      }
      let mut src = match src_opt.take() {
        Some(b) if !b.is_empty() => b,
        _ => return,
      };
      // Zero-copy fast path for complete non-chunked HTTP/1.1 responses when buffer is empty.
      if matches!(inner.read.phase, ReadPhase::Head)
        && inner.read.buf.is_empty()
        && let Ok(httparse::Status::Complete((n, status, Ok((cl, false))))) = parse_headers_grow(|hdrs| {
          let mut resp = httparse::Response::new(hdrs);
          Ok(match resp.parse(&src)? {
            httparse::Status::Partial => httparse::Status::Partial,
            httparse::Status::Complete(n) => httparse::Status::Complete((n, resp.code.unwrap_or(0), scan_h1_framing(resp.headers))),
          })
        })
        && status >= 200
        && status != 101
      {
        let is_head = inner.head_queue.pop_front().unwrap_or(false);
        let no_body = is_head || status == 204 || status == 304;
        if no_body || cl == Some(0) {
          if src.len() == n {
            move_read_bytes(src, dst);
            return;
          }
          dst.extend_from_slice(&src.split_to(n));
        } else if let Some(body_len) = cl {
          let total = n.saturating_add(usize::try_from(body_len).unwrap_or(usize::MAX));
          if src.len() == total {
            move_read_bytes(src, dst);
            return;
          }
          if src.len() < total {
            let rem = body_len - (src.len() - n) as u64;
            move_read_bytes(src, dst);
            inner.read.phase = ReadPhase::Body { rem, chunked: None };
            return;
          }
          dst.extend_from_slice(&src.split_to(total));
        } else {
          move_read_bytes(src, dst);
          inner.read.phase = ReadPhase::Passthrough;
          return;
        }
      }
      loop {
        if matches!(inner.read.phase, ReadPhase::Passthrough) {
          append_read_slice(dst, &inner.read.buf);
          inner.read.buf.clear();
          move_read_bytes(src, dst);
          break;
        }
        if src.is_empty() && inner.read.buf.is_empty() {
          break;
        }
        if let ReadPhase::Body { rem, .. } = &mut inner.read.phase {
          let cap = usize::try_from(*rem).unwrap_or(usize::MAX);
          let take = if !inner.read.buf.is_empty() {
            let t = cap.min(inner.read.buf.len());
            dst.extend_from_slice(&inner.read.buf[..t]);
            inner.read.buf.drain(..t);
            t
          } else {
            let t = cap.min(src.len());
            if t == src.len() {
              move_read_bytes(std::mem::take(&mut src), dst);
            } else {
              let part = src.split_to(t);
              dst.extend_from_slice(&part);
            }
            t
          };
          *rem -= take as u64;
          if *rem == 0 {
            let old = std::mem::replace(&mut inner.read.phase, ReadPhase::Head);
            if let ReadPhase::Body { chunked: Some(tr), .. } = old {
              inner.read.phase = ReadPhase::ChunkCrLf(tr);
            }
          }
          continue;
        }
        if !src.is_empty() {
          let allow = MAX_HEAD_BYTES.saturating_sub(inner.read.buf.len()) + 1;
          let take = src.len().min(allow);
          let part = src.split_to(take);
          inner.read.buf.extend_from_slice(&part);
        }
        match &mut inner.read.phase {
          ReadPhase::Head => {
            let parsed = parse_headers_grow(|hdrs| {
              let mut resp = httparse::Response::new(hdrs);
              Ok(match resp.parse(&inner.read.buf)? {
                httparse::Status::Partial => httparse::Status::Partial,
                httparse::Status::Complete(n) => httparse::Status::Complete((n, resp.code.unwrap_or(0), scan_h1_framing(resp.headers))),
              })
            });
            match parsed {
              Ok(httparse::Status::Complete((n, status, Ok((cl, chunked))))) if n <= MAX_HEAD_BYTES => {
                if (100..=199).contains(&status) {
                  dst.extend_from_slice(&inner.read.buf[..n]);
                  inner.read.buf.drain(..n);
                  if status == 101 {
                    inner.read.phase = ReadPhase::Passthrough;
                  }
                  continue;
                }
                let is_head = inner.head_queue.pop_front().unwrap_or(false);
                let no_body = is_head || status == 204 || status == 304;
                if chunked && !no_body {
                  if let Some((id, tx)) = self.registry.register() {
                    write_head_with_trailer_id(dst, &inner.read.buf[..n], id);
                    inner.read.buf.drain(..n);
                    inner.read.phase = ReadPhase::ChunkSize(ChunkedReadTrailers { id, tx: Some(tx), headers: HttpHeaders::new(), count: 0, bytes: 0 });
                  } else {
                    dst.extend_from_slice(&inner.read.buf[..n]);
                    inner.read.buf.drain(..n);
                    inner.read.phase = ReadPhase::Passthrough;
                  }
                } else {
                  dst.extend_from_slice(&inner.read.buf[..n]);
                  inner.read.buf.drain(..n);
                  inner.read.phase = if no_body || cl == Some(0) {
                    ReadPhase::Head
                  } else if let Some(rem) = cl {
                    ReadPhase::Body { rem, chunked: None }
                  } else {
                    ReadPhase::Passthrough
                  };
                }
              }
              Ok(httparse::Status::Partial) if inner.read.buf.len() <= MAX_HEAD_BYTES => break,
              _ => {
                inner.read.phase = ReadPhase::Passthrough;
              }
            }
          }
          ReadPhase::ChunkSize(_) => match httparse::parse_chunk_size(&inner.read.buf) {
            Ok(httparse::Status::Complete((n, sz))) => {
              dst.extend_from_slice(&inner.read.buf[..n]);
              inner.read.buf.drain(..n);
              let ReadPhase::ChunkSize(tr) = std::mem::replace(&mut inner.read.phase, ReadPhase::Head) else { unreachable!() };
              inner.read.phase = if sz == 0 { ReadPhase::ChunkTrailers(tr) } else { ReadPhase::Body { rem: sz, chunked: Some(tr) } };
            }
            Ok(httparse::Status::Partial) if inner.read.buf.len() <= MAX_HEAD_BYTES => break,
            _ => {
              inner.read.phase = ReadPhase::Passthrough;
            }
          },
          ReadPhase::ChunkCrLf(_) => {
            if inner.read.buf.len() < 2 {
              break;
            }
            if &inner.read.buf[..2] != b"\r\n" {
              inner.read.phase = ReadPhase::Passthrough;
              continue;
            }
            dst.extend_from_slice(b"\r\n");
            inner.read.buf.drain(..2);
            let ReadPhase::ChunkCrLf(tr) = std::mem::replace(&mut inner.read.phase, ReadPhase::Head) else { unreachable!() };
            inner.read.phase = ReadPhase::ChunkSize(tr);
          }
          ReadPhase::ChunkTrailers(tr) => {
            let Some(lf) = memchr::memchr(b'\n', &inner.read.buf) else {
              if inner.read.buf.len() > MAX_TRAILER_SECTION_BYTES {
                inner.read.phase = ReadPhase::Passthrough;
                continue;
              }
              break;
            };
            if lf == 0 || inner.read.buf[lf - 1] != b'\r' {
              inner.read.phase = ReadPhase::Passthrough;
              continue;
            }
            dst.extend_from_slice(&inner.read.buf[..=lf]);
            if lf == 1 {
              inner.read.buf.drain(..2);
              let ReadPhase::ChunkTrailers(mut tr) = std::mem::replace(&mut inner.read.phase, ReadPhase::Head) else { unreachable!() };
              if let Some(tx) = tr.tx.take() {
                let out = if tr.headers.is_empty() { None } else { Some(tr.headers) };
                let _ = tx.send(Ok(out));
              }
              continue;
            }
            let line = &inner.read.buf[..lf - 1];
            tr.bytes = tr.bytes.saturating_add(lf + 1);
            if tr.bytes <= MAX_TRAILER_SECTION_BYTES
              && tr.count < MAX_TRAILER_HEADERS
              && let Some(colon) = memchr::memchr(b':', line)
              && let (Ok(name), Ok(val)) = (std::str::from_utf8(&line[..colon]), std::str::from_utf8(&line[colon + 1..]))
            {
              let val = val.trim_matches([' ', '\t']);
              if is_valid_http_token(name) && is_valid_http_field_value(val) {
                tr.headers.append_str(name, val);
                tr.count += 1;
              }
            }
            inner.read.buf.drain(..=lf);
          }
          ReadPhase::Body { .. } | ReadPhase::Passthrough => {}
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
    Ok(ctx.call(&self.inner, req).await?.add_filter(TrailerWireFilter::new(self.registry.clone(), self.req_trailers.clone())))
  }
}
