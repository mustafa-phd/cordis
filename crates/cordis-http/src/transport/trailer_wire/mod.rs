mod framing;

use super::h1_wire::{CursorBuf, H1FramingError, H1FramingHooks, H1Phase, HeadStep, ReadBufs, WireBufs, WriteBufs, drive_h1_framing, move_read_bytes, parse_headers_grow, scan_h1_framing};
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
  collections::{HashMap, VecDeque},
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

struct TrailerRegistryInner {
  pending: HashMap<u128, TrailersRx>,
  counter: Option<Arc<AtomicUsize>>,
  seed: Option<[u8; 32]>,
  seq: u64,
}
impl Drop for TrailerRegistryInner {
  fn drop(&mut self) {
    if let Some(c) = &self.counter
      && !self.pending.is_empty()
    {
      c.fetch_sub(self.pending.len(), Ordering::Relaxed);
    }
  }
}

#[derive(Clone)]
pub(super) struct TrailerRegistry(Rc<RefCell<TrailerRegistryInner>>);
impl TrailerRegistry {
  pub(super) fn with_counter(counter: Arc<AtomicUsize>) -> Self {
    let mut seed = [0u8; 32];
    let seed = getrandom::fill(&mut seed).ok().map(|()| seed);
    Self(Rc::new(RefCell::new(TrailerRegistryInner { pending: HashMap::new(), counter: Some(counter), seed, seq: 0 })))
  }
  pub(super) fn register(&self) -> Option<(u128, TrailersTx)> {
    let mut inner = self.0.borrow_mut();
    let seed = inner.seed?;
    let mut input = [0u8; 40];
    input[..32].copy_from_slice(&seed);
    let id = loop {
      inner.seq = inner.seq.wrapping_add(1);
      input[32..].copy_from_slice(&inner.seq.to_le_bytes());
      let hash = cordis_integrity::blake3_hash(&input);
      let b = hash.as_bytes();
      let c = u128::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
      if c != 0 && !inner.pending.contains_key(&c) {
        break c;
      }
    };
    let (tx, rx) = oneshot::channel();
    inner.pending.insert(id, rx);
    inner.counter.as_ref().inspect(|c| _ = c.fetch_add(1, Ordering::Relaxed));
    Some((id, tx))
  }
  pub(super) fn take(&self, id: u128) -> Option<TrailersRx> {
    let mut inner = self.0.borrow_mut();
    let rx = inner.pending.remove(&id);
    if rx.is_some() {
      inner.counter.as_ref().inspect(|c| _ = c.fetch_sub(1, Ordering::Relaxed));
    }
    rx
  }
  pub(super) fn remove(&self, id: u128) {
    let _ = self.take(id);
  }
}

#[derive(Debug)]
enum WriteState {
  Detect(Vec<u8>),
  H1 { phase: H1Phase, buf: CursorBuf },
  H2Frames { hdr: [u8; 9], hdr_len: usize, payload_rem: usize },
  Passthrough,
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
    let (write, mode) = if is_h2 && req_trailers.is_none() { (WriteState::Passthrough, ReadMode::Passthrough) } else { (WriteState::Detect(Vec::new()), ReadMode::Framing(H1Phase::Head)) };
    Self { registry, req_trailers, state: RefCell::new(FilterInner { write, read: ReadState { mode, buf: CursorBuf::new(), pending_trailer_id: None }, head_queue: VecDeque::new() }) }
  }
}

struct H1WriteHooks<'a>(&'a mut VecDeque<bool>, Option<&'a PendingReqTrailers>);
impl H1FramingHooks<(), WriteBufs<'_>, Infallible> for H1WriteHooks<'_> {
  const MAX_HEAD_BYTES: usize = MAX_HEAD_BYTES;
  const MAX_TRAILER_BYTES: usize = MAX_TRAILER_SECTION_BYTES;
  const REQUIRE_TRAILER_CRLF: bool = false;
  fn on_head(&mut self, buf: &[u8], io: &mut WriteBufs<'_>) -> Result<HeadStep<()>, Infallible> {
    let parsed = parse_headers_grow(MAX_HEADER_SLOTS, |hdrs| {
      let mut req = httparse::Request::new(hdrs);
      Ok(match req.parse(buf)? {
        httparse::Status::Partial => httparse::Status::Partial,
        httparse::Status::Complete(n) => httparse::Status::Complete((n, req.method.is_some_and(|m| m.eq_ignore_ascii_case("HEAD")), scan_h1_framing(req.headers, false, true, None))),
      })
    });
    Ok(match parsed {
      Ok(httparse::Status::Complete((n, is_head, Ok(f)))) if n <= MAX_HEAD_BYTES => {
        self.0.push_back(is_head);
        io.emit_slice(&buf[..n]);
        let next = match (f.chunked, f.content_length.filter(|&c| c > 0)) {
          (true, _) => H1Phase::ChunkSize(()),
          (false, Some(rem)) => H1Phase::Body { rem, chunked: None },
          (false, None) => H1Phase::Head,
        };
        HeadStep::Advance { consumed: n, next }
      }
      Ok(httparse::Status::Partial) if buf.len() <= MAX_HEAD_BYTES => HeadStep::NeedMore,
      _ => HeadStep::Passthrough,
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
    let parsed = parse_headers_grow(MAX_HEADER_SLOTS, |hdrs| {
      let mut resp = httparse::Response::new(hdrs);
      Ok(match resp.parse(buf)? {
        httparse::Status::Partial => httparse::Status::Partial,
        httparse::Status::Complete(n) => httparse::Status::Complete((n, resp.version, resp.code.unwrap_or(0), scan_h1_framing(resp.headers, false, true, Some(INTERNAL_TRAILER_ID_HEADER)))),
      })
    });
    Ok(match parsed {
      Ok(httparse::Status::Complete((n, version, status, Ok(f)))) if n <= MAX_HEAD_BYTES => {
        if (100..=199).contains(&status) {
          io.emit_slice(&buf[..n]);
          return Ok(if status == 101 { (self.clear_pending(), HeadStep::Passthrough).1 } else { HeadStep::Advance { consumed: n, next: H1Phase::Head } });
        }
        let no_body = self.1.pop_front().unwrap_or(false) || status == 204 || status == 304;
        if version == Some(1) && f.chunked && !no_body {
          if let Some((id, tx)) = self.0.register() {
            if let Some(prev) = self.2.replace(id) {
              self.0.remove(prev);
            }
            write_head_with_trailer_id(io.1, &buf[..n], id, f.has_spoof_header);
            HeadStep::Advance { consumed: n, next: H1Phase::ChunkSize(ChunkedReadTrailers { tx: Some(tx), headers: HttpHeaders::new(), count: 0, bytes: 0 }) }
          } else {
            (self.clear_pending(), io.emit_slice(&buf[..n]), HeadStep::Passthrough).2
          }
        } else {
          self.clear_pending();
          io.emit_slice(&buf[..n]);
          if no_body || f.content_length == Some(0) {
            HeadStep::Advance { consumed: n, next: H1Phase::Head }
          } else if let Some(rem) = f.content_length {
            HeadStep::Advance { consumed: n, next: H1Phase::Body { rem, chunked: None } }
          } else {
            HeadStep::Passthrough
          }
        }
      }
      Ok(httparse::Status::Partial) if buf.len() <= MAX_HEAD_BYTES => HeadStep::NeedMore,
      _ => (self.clear_pending(), HeadStep::Passthrough).1,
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
          WriteState::Passthrough => {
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
                src.move_to(dst)
              } else {
                src.split_into(take, dst)
              }
              *payload_rem -= take;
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
            if self.req_trailers.is_none() && matches!(phase, H1Phase::Head) && wbuf.is_empty() {
              let fast = src.iter().next().filter(|f| f.len() == src.len()).and_then(|first| {
                match parse_headers_grow(MAX_HEADER_SLOTS, |hdrs| {
                  let mut req = httparse::Request::new(hdrs);
                  Ok(match req.parse(first)? {
                    httparse::Status::Partial => httparse::Status::Partial,
                    httparse::Status::Complete(n) => httparse::Status::Complete((n, req.method.is_some_and(|m| m.eq_ignore_ascii_case("HEAD")), scan_h1_framing(req.headers, false, true, None))),
                  })
                }) {
                  Ok(httparse::Status::Complete((n, is_head, Ok(f)))) if n <= MAX_HEAD_BYTES && !f.chunked => Some((n, is_head, f.content_length.unwrap_or(0))),
                  _ => None,
                }
              });
              if let Some((n, is_head, body_len)) = fast {
                let total = n.saturating_add(usize::try_from(body_len).unwrap_or(usize::MAX));
                if src.len() <= total {
                  inner.head_queue.push_back(is_head);
                  let rem = body_len.saturating_sub((src.len() - n) as u64);
                  src.move_to(dst);
                  if rem > 0 {
                    *phase = H1Phase::Body { rem, chunked: None };
                  }
                  break;
                }
              }
            }
            let Ok(switched) = drive_h1_framing(phase, wbuf, &mut WriteBufs(src, dst), &mut H1WriteHooks(&mut inner.head_queue, self.req_trailers.as_ref()));
            if switched {
              inner.write = WriteState::Passthrough;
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
        return src_opt.take().into_iter().for_each(|s| move_read_bytes(s, dst));
      }
      let Some(mut src) = src_opt.take().filter(|b| !b.is_empty()) else { return };
      if matches!(inner.read.mode, ReadMode::Framing(H1Phase::Head))
        && inner.read.buf.is_empty()
        && let Ok(httparse::Status::Complete((n, version, status, Ok(f)))) = parse_headers_grow(MAX_HEADER_SLOTS, |hdrs| {
          let mut resp = httparse::Response::new(hdrs);
          Ok(match resp.parse(&src)? {
            httparse::Status::Partial => httparse::Status::Partial,
            httparse::Status::Complete(n) => httparse::Status::Complete((n, resp.version, resp.code.unwrap_or(0), scan_h1_framing(resp.headers, false, true, Some(INTERNAL_TRAILER_ID_HEADER)))),
          })
        })
        && n <= MAX_HEAD_BYTES
        && status >= 200
      {
        let no_body = inner.head_queue.pop_front().unwrap_or(false) || status == 204 || status == 304;
        if version == Some(1) && f.chunked && !no_body {
          if let Some((id, tx)) = self.registry.register() {
            if let Some(prev) = inner.read.pending_trailer_id.replace(id) {
              self.registry.remove(prev);
            }
            write_head_with_trailer_id(dst, &src[..n], id, f.has_spoof_header);
            let _ = src.split_to(n);
            inner.read.mode = ReadMode::Framing(H1Phase::ChunkSize(ChunkedReadTrailers { tx: Some(tx), headers: HttpHeaders::new(), count: 0, bytes: 0 }));
            if src.is_empty() {
              return;
            }
          } else {
            inner.read.clear_pending_trailer(&self.registry);
            move_read_bytes(src, dst);
            inner.read.mode = ReadMode::Passthrough;
            return;
          }
        } else {
          inner.read.clear_pending_trailer(&self.registry);
          if no_body || f.content_length == Some(0) {
            if src.len() == n {
              return move_read_bytes(src, dst);
            }
            dst.extend_from_slice(&src.split_to(n));
          } else if let Some(body_len) = f.content_length {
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
            inner.read.mode = ReadMode::Passthrough;
            return;
          }
        }
      }
      if let ReadMode::Framing(phase) = &mut inner.read.mode {
        let Ok(switched) = drive_h1_framing(phase, &mut inner.read.buf, &mut ReadBufs(&mut src, dst), &mut H1ReadHooks(&self.registry, &mut inner.head_queue, &mut inner.read.pending_trailer_id));
        if switched {
          inner.read.mode = ReadMode::Passthrough;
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
