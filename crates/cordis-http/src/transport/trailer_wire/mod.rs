mod framing;

use framing::{
  H2_PREFACE, MAX_HEAD_BYTES, MAX_TRAILER_HEADERS, MAX_TRAILER_SECTION_BYTES, append_read_slice, encode_h2_trailers_block, move_read_bytes, parse_headers_grow, scan_h1_framing, write_h1_trailers,
  write_h2_trailer_frames, write_head_with_trailer_id,
};
pub(super) use framing::{INTERNAL_TRAILER_ID_HEADER, parse_trailer_id};

use crate::{
  error::HttpError,
  headers::{HttpHeaders, is_valid_http_field_value, is_valid_http_token},
};
use ntex::{
  Error as NtexError, SharedCfg,
  connect::{Connect, ConnectError},
  io::{Filter, FilterBuf, FilterLayer, Io, Layer},
  service::{Ctx, Service},
};
use std::{
  cell::RefCell,
  collections::{HashMap, VecDeque},
  io,
  rc::Rc,
};
use tokio::sync::oneshot;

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

fn flush_write_passthrough(wbuf: &mut Vec<u8>, src: &mut ntex::util::BytePages, dst: &mut ntex::util::BytePages) {
  dst.extend_from_slice(wbuf);
  wbuf.clear();
  if !src.is_empty() {
    src.move_to(dst);
  }
}

impl FilterLayer for TrailerWireFilter {
  fn process_write_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    buf.with_write_buffers(|src, dst| {
      let mut inner = self.state.borrow_mut();
      let inner = &mut *inner;
      let mut switch_passthrough = false;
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
            if !H2_PREFACE.starts_with(det) {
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
            let take = src.len().min(9 - *hdr_len);
            let mut copied = 0usize;
            for slice in src.split_to(take).iter() {
              let n = slice.len();
              hdr[*hdr_len + copied..*hdr_len + copied + n].copy_from_slice(slice);
              copied += n;
            }
            *hdr_len += copied;
            if *hdr_len < 9 {
              break;
            }
            let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
            let (ftype, flags) = (hdr[3], hdr[4]);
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
            let fallback_passthrough = match phase {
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
                    false
                  }
                  Ok(httparse::Status::Partial) if wbuf.len() <= MAX_HEAD_BYTES => break,
                  _ => true,
                }
              }
              H1WritePhase::ChunkSize => match httparse::parse_chunk_size(wbuf) {
                Ok(httparse::Status::Complete((n, sz))) => {
                  dst.extend_from_slice(&wbuf[..n]);
                  wbuf.drain(..n);
                  *phase = if sz == 0 { H1WritePhase::ChunkTrailers } else { H1WritePhase::Body { rem: sz, chunked: true } };
                  false
                }
                Ok(httparse::Status::Partial) if wbuf.len() <= MAX_HEAD_BYTES => break,
                _ => true,
              },
              H1WritePhase::ChunkCrLf => {
                if wbuf.len() < 2 {
                  break;
                }
                if &wbuf[..2] != b"\r\n" {
                  true
                } else {
                  dst.extend_from_slice(b"\r\n");
                  wbuf.drain(..2);
                  *phase = H1WritePhase::ChunkSize;
                  false
                }
              }
              H1WritePhase::ChunkTrailers => {
                let Some(lf) = memchr::memchr(b'\n', wbuf) else {
                  if wbuf.len() > MAX_TRAILER_SECTION_BYTES {
                    flush_write_passthrough(wbuf, src, dst);
                    switch_passthrough = true;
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
                false
              }
              H1WritePhase::Body { .. } => false,
            };
            if fallback_passthrough {
              flush_write_passthrough(wbuf, src, dst);
              switch_passthrough = true;
              break;
            }
          }
        }
      }
      if switch_passthrough {
        inner.write = WriteState::Passthrough;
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
              _ => inner.read.phase = ReadPhase::Passthrough,
            }
          }
          ReadPhase::ChunkSize(_) => match httparse::parse_chunk_size(&inner.read.buf) {
            Ok(httparse::Status::Complete((n, sz))) => {
              dst.extend_from_slice(&inner.read.buf[..n]);
              inner.read.buf.drain(..n);
              if let ReadPhase::ChunkSize(tr) = std::mem::replace(&mut inner.read.phase, ReadPhase::Head) {
                inner.read.phase = if sz == 0 { ReadPhase::ChunkTrailers(tr) } else { ReadPhase::Body { rem: sz, chunked: Some(tr) } };
              }
            }
            Ok(httparse::Status::Partial) if inner.read.buf.len() <= MAX_HEAD_BYTES => break,
            _ => inner.read.phase = ReadPhase::Passthrough,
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
            if let ReadPhase::ChunkCrLf(tr) = std::mem::replace(&mut inner.read.phase, ReadPhase::Head) {
              inner.read.phase = ReadPhase::ChunkSize(tr);
            }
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
              if let ReadPhase::ChunkTrailers(mut tr) = std::mem::replace(&mut inner.read.phase, ReadPhase::Head)
                && let Some(tx) = tr.tx.take()
              {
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
