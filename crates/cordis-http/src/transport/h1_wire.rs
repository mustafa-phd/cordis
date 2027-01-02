use crate::headers::{HttpHeaders, is_valid_http_token};
use ntex::util::{BytePages, BytesMut as NtexBytesMut};
use ntex_httparse::{self as httparse, HeadersStatus, Status};
use std::mem::MaybeUninit;

#[derive(Debug, Default)]
pub(super) struct CursorBuf {
  buf: Vec<u8>,
  head: usize,
}
impl CursorBuf {
  pub(super) fn new() -> Self {
    Self::default()
  }
  pub(super) fn from_vec(buf: Vec<u8>) -> Self {
    Self { buf, head: 0 }
  }
  pub(super) fn as_slice(&self) -> &[u8] {
    &self.buf[self.head..]
  }
  pub(super) fn len(&self) -> usize {
    self.buf.len() - self.head
  }
  pub(super) fn is_empty(&self) -> bool {
    self.head >= self.buf.len()
  }
  pub(super) fn clear(&mut self) {
    (self.buf.clear(), self.head = 0).0
  }
  pub(super) fn consume(&mut self, n: usize) {
    self.head = (self.head + n).min(self.buf.len());
    if self.head == self.buf.len() {
      self.clear();
    }
  }
  fn compact_before_refill(&mut self) {
    if self.head >= self.buf.len() {
      self.clear();
    } else if self.head > 0 && self.head >= self.buf.len() / 2 {
      let rem = self.buf.len() - self.head;
      self.buf.copy_within(self.head.., 0);
      self.buf.truncate(rem);
      self.head = 0;
    }
  }
}

#[inline]
pub(in crate::transport) fn trim_ows(mut b: &[u8]) -> &[u8] {
  while let [b' ' | b'\t', rest @ ..] = b {
    b = rest;
  }
  while let [rest @ .., b' ' | b'\t'] = b {
    b = rest;
  }
  b
}

#[inline]
pub(in crate::transport) fn parse_content_length(value: &[u8]) -> Option<u64> {
  cordis_integrity::parse_ascii_u64(trim_ows(value))
}

const HEADER_BATCH_SIZE: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct H1Framing {
  pub(super) content_length: Option<u64>,
  pub(super) chunked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FramingError {
  ForbiddenContentLength,
  InvalidContentLength,
  ConflictingContentLength,
  ForbiddenTransferEncoding,
  InvalidTransferEncoding,
  UnsupportedTransferEncoding,
  ConflictingTransferEncoding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HeadParseError {
  Syntax,
  Framing(FramingError),
}

#[inline]
pub(super) fn has_bare_lf(bytes: &[u8]) -> bool {
  memchr::memchr_iter(b'\n', bytes).any(|i| i == 0 || bytes[i - 1] != b'\r')
}

pub(super) struct ParsedRequestHead {
  pub(super) head_len: usize,
  pub(super) is_head: bool,
  pub(super) framing: H1Framing,
}

pub(super) struct ParsedResponseHead<'a> {
  pub(super) head_len: usize,
  pub(super) is_http11: bool,
  pub(super) code: u16,
  pub(super) reason: &'a [u8],
  pub(super) framing: H1Framing,
  pub(super) has_detected_header: bool,
  pub(super) headers: Option<HttpHeaders>,
}

#[inline]
pub(super) fn is_valid_http_field_value_bytes(bytes: &[u8]) -> bool {
  bytes.iter().all(|&b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
}

fn scan_headers_framing(
  buf: &[u8], start: usize, max_headers: usize, forbid_body: bool, check_te: bool, detect_header: Option<&[u8]>, mut collect_headers: Option<&mut HttpHeaders>,
) -> Result<Status<(usize, H1Framing, bool)>, HeadParseError> {
  let mut batch = [MaybeUninit::<httparse::Header>::uninit(); HEADER_BATCH_SIZE];
  let (mut pos, mut count) = (start, 0usize);
  let (mut content_length, mut chunked, mut has_detected) = (None::<u64>, false, false);
  loop {
    let slice = &buf[pos..];
    let parsed = httparse::parse_headers(slice, &mut batch).map_err(|_| HeadParseError::Syntax)?;
    count += parsed.headers.len();
    ensure!(count <= max_headers, HeadParseError::Syntax);
    for h in parsed.headers {
      let name = &slice[h.name.start..h.name.end];
      let value = &slice[h.value.start..h.value.end];
      if let Some(out) = collect_headers.as_deref_mut()
        && let Ok(k) = std::str::from_utf8(name)
        && is_valid_http_token(k)
      {
        let trimmed = trim_ows(value);
        if is_valid_http_field_value_bytes(trimmed) {
          out.append_bytes(k, trimmed);
        }
      }
      if name.eq_ignore_ascii_case(b"content-length") {
        ensure!(!forbid_body, HeadParseError::Framing(FramingError::ForbiddenContentLength));
        let n = parse_content_length(value).ok_or(HeadParseError::Framing(FramingError::InvalidContentLength))?;
        ensure!(content_length.replace(n).is_none() && !chunked, HeadParseError::Framing(FramingError::ConflictingContentLength));
      } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
        ensure!(!forbid_body, HeadParseError::Framing(FramingError::ForbiddenTransferEncoding));
        if check_te {
          ensure!(value.is_ascii(), HeadParseError::Framing(FramingError::InvalidTransferEncoding));
          ensure!(!chunked && trim_ows(value).eq_ignore_ascii_case(b"chunked"), HeadParseError::Framing(FramingError::UnsupportedTransferEncoding));
          ensure!(content_length.is_none(), HeadParseError::Framing(FramingError::ConflictingTransferEncoding));
          chunked = true;
        }
      } else if let Some(needle) = detect_header
        && !has_detected
        && name.eq_ignore_ascii_case(needle)
      {
        has_detected = true;
      }
    }
    pos += parsed.consumed;
    match parsed.status {
      HeadersStatus::Complete => return Ok(Status::Complete((pos, H1Framing { content_length, chunked }, has_detected))),
      HeadersStatus::Partial => return Ok(Status::Partial),
      HeadersStatus::Full => {}
    }
  }
}

#[inline]
pub(super) fn parse_h1_request_head(buf: &[u8], max_headers: usize) -> Result<Status<ParsedRequestHead>, HeadParseError> {
  let mut req = httparse::Request::default();
  let Status::Complete(start) = req.parse(buf).map_err(|_| HeadParseError::Syntax)? else {
    return Ok(Status::Partial);
  };
  let is_head = buf[req.method.start..req.method.end].eq_ignore_ascii_case(b"HEAD");
  match scan_headers_framing(buf, start, max_headers, false, true, None, None)? {
    Status::Complete((head_len, framing, _)) => {
      ensure!(head_len >= 4 && &buf[head_len - 4..head_len] == b"\r\n\r\n" && !has_bare_lf(&buf[..head_len - 4]), HeadParseError::Syntax);
      Ok(Status::Complete(ParsedRequestHead { head_len, is_head, framing }))
    }
    Status::Partial => Ok(Status::Partial),
  }
}

#[inline]
pub(super) fn parse_h1_response_head<'a>(
  buf: &'a [u8], max_headers: usize, forbid_body_on_2xx: bool, check_te: bool, detect_header: Option<&[u8]>, collect_1xx_headers: bool,
) -> Result<Status<ParsedResponseHead<'a>>, HeadParseError> {
  let mut resp = httparse::Response::default();
  let Status::Complete(start) = resp.parse(buf).map_err(|_| HeadParseError::Syntax)? else {
    return Ok(Status::Partial);
  };
  let forbid_body = forbid_body_on_2xx && (200..=299).contains(&resp.code);
  let mut headers = (collect_1xx_headers && (100..=199).contains(&resp.code) && resp.code != 101).then(HttpHeaders::new);
  match scan_headers_framing(buf, start, max_headers, forbid_body, check_te, detect_header, headers.as_mut())? {
    Status::Complete((head_len, framing, has_detected_header)) => {
      ensure!(head_len >= 4 && &buf[head_len - 4..head_len] == b"\r\n\r\n" && !has_bare_lf(&buf[..head_len - 4]), HeadParseError::Syntax);
      Ok(Status::Complete(ParsedResponseHead { head_len, is_http11: resp.version == 1, code: resp.code, reason: &buf[resp.reason.start..resp.reason.end], framing, has_detected_header, headers }))
    }
    Status::Partial => Ok(Status::Partial),
  }
}

pub(super) fn move_read_bytes(src: NtexBytesMut, dst: &mut NtexBytesMut) {
  bail_if!(src.is_empty());
  if dst.is_empty() { *dst = src } else { dst.extend_from_slice(&src) }
}

#[inline]
pub(super) fn drain_read_passthrough(cursor: &mut CursorBuf, src_opt: &mut Option<NtexBytesMut>, dst: &mut NtexBytesMut) {
  if !cursor.is_empty() {
    dst.extend_from_slice(cursor.as_slice());
    cursor.clear();
  }
  if let Some(src) = src_opt.take().filter(|b| !b.is_empty()) {
    move_read_bytes(src, dst);
  }
}

#[inline]
pub(super) fn drain_write_passthrough(cursor: &mut CursorBuf, src: &mut BytePages, dst: &mut BytePages) {
  if !cursor.is_empty() {
    dst.extend_from_slice(cursor.as_slice());
    cursor.clear();
  }
  if !src.is_empty() {
    src.move_to(dst);
  }
}

pub(super) trait WireDst {
  fn emit_slice(&mut self, s: &[u8]);
}
macro_rules! impl_wire_dst {
  ($($ty:ty),*) => {
    $(impl WireDst for $ty {
      fn emit_slice(&mut self, s: &[u8]) {
        (!s.is_empty()).then(|| self.extend_from_slice(s));
      }
    })*
  };
}
impl_wire_dst!(BytePages, NtexBytesMut);

pub(super) trait WireBufs {
  type Dst: WireDst;
  fn src_is_empty(&self) -> bool;
  fn split_front(&mut self) -> (Option<&[u8]>, &mut Self::Dst);
  fn dst_mut(&mut self) -> &mut Self::Dst;
  fn refill_cursor(&mut self, cursor: &mut CursorBuf, max_len: usize) -> bool;
  fn discard_src(&mut self, n: usize);
  fn forward_src(&mut self, max_bytes: usize) -> usize;
  fn flush_all(&mut self, cursor: &mut CursorBuf);
}

macro_rules! impl_wire_bufs {
  ($name:ident, $buf:ty,
    front: |$fs:ident| $front:expr,
    refill: |$rs:ident, $rc:ident, $rt:ident| $refill:expr,
    discard: |$ds:ident, $dn:ident| $discard:expr,
    move_all: |$ms:ident| $move_all:expr,
    move_part: |$ps:ident, $pt:ident| $move_part:expr $(,)?
  ) => {
    pub(super) struct $name<'a>(pub(super) &'a mut $buf, pub(super) &'a mut $buf);
    impl WireBufs for $name<'_> {
      type Dst = $buf;
      fn src_is_empty(&self) -> bool {
        self.0.is_empty()
      }
      fn split_front(&mut self) -> (Option<&[u8]>, &mut Self::Dst) {
        let $fs = &*self.0;
        ($front, self.1)
      }
      fn dst_mut(&mut self) -> &mut Self::Dst {
        self.1
      }
      fn refill_cursor(&mut self, $rc: &mut CursorBuf, max_len: usize) -> bool {
        let $rt = self.0.len().min(max_len.saturating_sub($rc.len()));
        bail_if!($rt == 0, false);
        $rc.compact_before_refill();
        let $rs = &mut *self.0;
        $refill;
        true
      }
      fn discard_src(&mut self, $dn: usize) {
        let $ds = &mut *self.0;
        $discard
      }
      fn forward_src(&mut self, max_bytes: usize) -> usize {
        let $pt = max_bytes.min(self.0.len());
        if $pt == self.0.len() {
          let $ms = self;
          $move_all
        } else if $pt > 0 {
          let $ps = self;
          $move_part
        }
        $pt
      }
      fn flush_all(&mut self, cursor: &mut CursorBuf) {
        self.1.emit_slice(cursor.as_slice());
        cursor.clear();
        let $ms = self;
        $move_all;
      }
    }
  };
}

impl_wire_bufs!(WriteBufs, BytePages,
  front: |s| s.iter().next().filter(|b| !b.is_empty()),
  refill: |s, c, t| s.split_to(t).iter().for_each(|b| c.buf.extend_from_slice(b)),
  discard: |s, n| if n > 0 { let _ = s.split_to(n); },
  move_all: |b| { (!b.0.is_empty()).then(|| b.0.move_to(b.1)); },
  move_part: |b, t| b.0.split_into(t, b.1),
);

impl_wire_bufs!(ReadBufs, NtexBytesMut,
  front: |s| (!s.is_empty()).then_some(&s[..]),
  refill: |s, c, t| c.buf.extend_from_slice(&s.split_to(t)),
  discard: |s, n| if n >= s.len() { s.clear(); } else if n > 0 { let _ = s.split_to(n); },
  move_all: |b| move_read_bytes(std::mem::take(b.0), b.1),
  move_part: |b, t| b.1.extend_from_slice(&b.0.split_to(t)),
);

#[derive(Debug)]
pub(super) enum H1Phase<T = ()> {
  Head,
  Body { rem: u64, chunked: Option<T> },
  ChunkSize(T),
  ChunkCrLf(T),
  ChunkTrailers(T),
}
impl<T> H1Phase<T> {
  fn chunked_mut(&mut self) -> Option<&mut T> {
    match self {
      H1Phase::Body { chunked, .. } => chunked.as_mut(),
      H1Phase::ChunkSize(tr) | H1Phase::ChunkCrLf(tr) | H1Phase::ChunkTrailers(tr) => Some(tr),
      H1Phase::Head => None,
    }
  }
  pub(super) fn take_chunked(&mut self) -> Option<T> {
    match std::mem::replace(self, H1Phase::Head) {
      H1Phase::Body { chunked, .. } => chunked,
      H1Phase::ChunkSize(tr) | H1Phase::ChunkCrLf(tr) | H1Phase::ChunkTrailers(tr) => Some(tr),
      H1Phase::Head => None,
    }
  }
}

pub(super) enum HeadStep<T> {
  NeedMore,
  Advance { consumed: usize, next: H1Phase<T> },
  AdvancePassthrough { consumed: usize },
  Forward { consumed: usize, next: H1Phase<T> },
  Defer { consumed: usize, next: H1Phase<T> },
  Passthrough,
}

pub(super) enum DeferredEnd {
  ForwardUnchanged { passthrough: bool },
  Emitted { passthrough: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum H1FramingError {
  InvalidChunkSize,
  InvalidChunkCrLf,
  TrailerSectionTooLarge,
  InvalidTrailerLine,
}

pub(super) trait H1FramingHooks<T, B: WireBufs, E> {
  const MAX_HEAD_BYTES: usize;
  const MAX_TRAILER_BYTES: usize;
  const REQUIRE_TRAILER_CRLF: bool;
  fn on_head(&mut self, buf: &[u8], dst: &mut B::Dst, can_defer: bool) -> Result<HeadStep<T>, E>;
  fn on_fixed_body_end(&mut self, _dst: &mut B::Dst) -> bool {
    false
  }
  fn on_trailer_line(&mut self, _line: &[u8], _tr: &mut T) {}
  fn on_trailers_end(&mut self, _tr: T, dst: &mut B::Dst) -> bool {
    dst.emit_slice(b"\r\n");
    false
  }
  fn on_deferred_head_stream(&mut self, _head: &[u8], _tr: Option<&mut T>, _dst: &mut B::Dst) -> bool {
    true
  }
  fn on_deferred_trailers_end(&mut self, _head: &[u8], _body_and_trailers: &[u8], _tr: T, _dst: &mut B::Dst) -> DeferredEnd {
    DeferredEnd::ForwardUnchanged { passthrough: false }
  }
  fn on_framing_error(&mut self, err: H1FramingError, tr: Option<T>, dst: &mut B::Dst) -> Result<bool, E>;
}

enum SliceExit<T> {
  Flush(usize),
  Discard { pos: usize, passthrough: bool },
  Refill { forward_pos: usize, discard_pos: usize, prev_rem: usize },
  TrailersEnd { forward_pos: usize, tr: T },
  Passthrough,
}

fn scan_slice<T, B: WireBufs, E, H: H1FramingHooks<T, B, E>>(phase: &mut H1Phase<T>, data: &[u8], dst: &mut B::Dst, hooks: &mut H, can_defer: bool) -> Result<SliceExit<T>, E> {
  let mut pos = 0usize;
  let mut deferred_head: Option<usize> = None;
  let materialize_refill = |deferred_head: &mut Option<usize>, phase: &mut H1Phase<T>, pos: usize, dst: &mut B::Dst, hooks: &mut H| -> SliceExit<T> {
    if let Some(head_len) = deferred_head.take() {
      if hooks.on_deferred_head_stream(&data[..head_len], phase.chunked_mut(), dst) {
        return SliceExit::Passthrough;
      }
      dst.emit_slice(&data[head_len..pos]);
      SliceExit::Refill { forward_pos: 0, discard_pos: pos, prev_rem: data.len() - pos }
    } else {
      SliceExit::Refill { forward_pos: pos, discard_pos: 0, prev_rem: data.len() - pos }
    }
  };
  while pos < data.len() {
    let err_kind = match phase {
      H1Phase::Head => {
        if pos > 0 {
          return Ok(SliceExit::Flush(pos));
        }
        match hooks.on_head(data, dst, can_defer)? {
          HeadStep::NeedMore => return Ok(SliceExit::Refill { forward_pos: 0, discard_pos: 0, prev_rem: data.len() }),
          HeadStep::Advance { consumed, next } => return (*phase = next, Ok(SliceExit::Discard { pos: consumed, passthrough: false })).1,
          HeadStep::AdvancePassthrough { consumed } => return Ok(SliceExit::Discard { pos: consumed, passthrough: true }),
          HeadStep::Forward { consumed, next } => (pos = consumed, *phase = next, None).2,
          HeadStep::Defer { consumed, next } => (can_defer.then(|| deferred_head = Some(consumed)), pos = consumed, *phase = next, None).3,
          HeadStep::Passthrough => return Ok(SliceExit::Passthrough),
        }
      }
      H1Phase::ChunkSize(_) => match httparse::parse_chunk_size(&data[pos..]) {
        Ok(Status::Complete((n, sz))) => {
          pos += n;
          if let Some(tr) = phase.take_chunked() {
            *phase = if sz == 0 { H1Phase::ChunkTrailers(tr) } else { H1Phase::Body { rem: sz, chunked: Some(tr) } };
          }
          None
        }
        Ok(Status::Partial) if data.len() - pos <= H::MAX_HEAD_BYTES => return Ok(materialize_refill(&mut deferred_head, phase, pos, dst, hooks)),
        _ => Some(H1FramingError::InvalidChunkSize),
      },
      H1Phase::Body { rem, .. } => {
        let take = usize::try_from(*rem).unwrap_or(usize::MAX).min(data.len() - pos);
        pos += take;
        *rem -= take as u64;
        if *rem == 0 {
          if let Some(tr) = phase.take_chunked() {
            *phase = H1Phase::ChunkCrLf(tr);
          } else if hooks.on_fixed_body_end(dst) {
            return Ok(SliceExit::Passthrough);
          }
        }
        None
      }
      H1Phase::ChunkCrLf(_) => {
        if data.len() - pos < 2 {
          return Ok(materialize_refill(&mut deferred_head, phase, pos, dst, hooks));
        }
        if &data[pos..pos + 2] != b"\r\n" {
          Some(H1FramingError::InvalidChunkCrLf)
        } else {
          pos += 2;
          if let Some(tr) = phase.take_chunked() {
            *phase = H1Phase::ChunkSize(tr);
          }
          None
        }
      }
      H1Phase::ChunkTrailers(tr) => {
        let slice = &data[pos..];
        let limit = slice.len().min(H::MAX_TRAILER_BYTES);
        if let Some(lf) = memchr::memchr(b'\n', &slice[..limit]) {
          if H::REQUIRE_TRAILER_CRLF && (lf == 0 || slice[lf - 1] != b'\r') {
            Some(H1FramingError::InvalidTrailerLine)
          } else if lf == 1 && slice[0] == b'\r' {
            pos += 2;
            if let Some(tr) = phase.take_chunked() {
              if let Some(head_len) = deferred_head.take() {
                match hooks.on_deferred_trailers_end(&data[..head_len], &data[head_len..pos], tr, dst) {
                  DeferredEnd::ForwardUnchanged { passthrough: false } => {}
                  DeferredEnd::ForwardUnchanged { passthrough: true } => return Ok(SliceExit::Passthrough),
                  DeferredEnd::Emitted { passthrough } => return Ok(SliceExit::Discard { pos, passthrough }),
                }
              } else {
                return Ok(SliceExit::TrailersEnd { forward_pos: pos - 2, tr });
              }
            }
            None
          } else {
            hooks.on_trailer_line(&slice[..=lf], tr);
            pos += lf + 1;
            None
          }
        } else if slice.len() > H::MAX_TRAILER_BYTES {
          Some(H1FramingError::TrailerSectionTooLarge)
        } else {
          return Ok(materialize_refill(&mut deferred_head, phase, pos, dst, hooks));
        }
      }
    };
    if let Some(err) = err_kind {
      deferred_head = None;
      if hooks.on_framing_error(err, phase.take_chunked(), dst)? {
        return Ok(SliceExit::Passthrough);
      }
    }
  }
  if let Some(head_len) = deferred_head.take() {
    if hooks.on_deferred_head_stream(&data[..head_len], phase.chunked_mut(), dst) {
      return Ok(SliceExit::Passthrough);
    }
    dst.emit_slice(&data[head_len..pos]);
    return Ok(SliceExit::Discard { pos, passthrough: false });
  }
  Ok(SliceExit::Flush(pos))
}

pub(super) fn drive_h1_framing<T, B: WireBufs, E, H: H1FramingHooks<T, B, E>>(phase: &mut H1Phase<T>, cursor: &mut CursorBuf, io: &mut B, hooks: &mut H) -> Result<bool, E> {
  let refill_cap = H::MAX_HEAD_BYTES.max(H::MAX_TRAILER_BYTES) + 1;
  loop {
    bail_if!(io.src_is_empty() && cursor.is_empty(), Ok(false));
    let from_front = cursor.is_empty();
    let exit = if from_front {
      let (Some(front), dst) = io.split_front() else {
        return Ok(false);
      };
      scan_slice(phase, front, dst, hooks, true)?
    } else {
      scan_slice(phase, cursor.as_slice(), io.dst_mut(), hooks, false)?
    };
    let forward = |n: usize, cursor: &mut CursorBuf, io: &mut B| {
      if n > 0 {
        if from_front {
          let _ = io.forward_src(n);
        } else {
          io.dst_mut().emit_slice(&cursor.as_slice()[..n]);
          cursor.consume(n);
        }
      }
    };
    let discard = |n: usize, cursor: &mut CursorBuf, io: &mut B| {
      if n > 0 {
        if from_front { io.discard_src(n) } else { cursor.consume(n) }
      }
    };
    match exit {
      SliceExit::Flush(pos) => forward(pos, cursor, io),
      SliceExit::Discard { pos, passthrough } => {
        discard(pos, cursor, io);
        if passthrough {
          return (io.flush_all(cursor), Ok(true)).1;
        }
      }
      SliceExit::Refill { forward_pos, discard_pos, prev_rem } => {
        forward(forward_pos, cursor, io);
        discard(discard_pos, cursor, io);
        if !io.refill_cursor(cursor, refill_cap) || (from_front && cursor.len() <= prev_rem) {
          return Ok(false);
        }
      }
      SliceExit::TrailersEnd { forward_pos, tr } => {
        forward(forward_pos, cursor, io);
        let passthrough = hooks.on_trailers_end(tr, io.dst_mut());
        discard(2, cursor, io);
        if passthrough {
          return (io.flush_all(cursor), Ok(true)).1;
        }
      }
      SliceExit::Passthrough => return (io.flush_all(cursor), Ok(true)).1,
    }
  }
}
