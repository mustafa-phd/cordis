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
}

fn scan_headers_framing(buf: &[u8], start: usize, max_headers: usize, forbid_body: bool, check_te: bool, detect_header: Option<&[u8]>) -> Result<Status<(usize, H1Framing, bool)>, HeadParseError> {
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
  match scan_headers_framing(buf, start, max_headers, false, true, None)? {
    Status::Complete((head_len, framing, _)) => {
      ensure!(head_len >= 4 && &buf[head_len - 4..head_len] == b"\r\n\r\n" && !has_bare_lf(&buf[..head_len - 4]), HeadParseError::Syntax);
      Ok(Status::Complete(ParsedRequestHead { head_len, is_head, framing }))
    }
    Status::Partial => Ok(Status::Partial),
  }
}

#[inline]
pub(super) fn parse_h1_response_head<'a>(
  buf: &'a [u8], max_headers: usize, forbid_body_on_2xx: bool, check_te: bool, detect_header: Option<&[u8]>,
) -> Result<Status<ParsedResponseHead<'a>>, HeadParseError> {
  let mut resp = httparse::Response::default();
  let Status::Complete(start) = resp.parse(buf).map_err(|_| HeadParseError::Syntax)? else {
    return Ok(Status::Partial);
  };
  let forbid_body = forbid_body_on_2xx && (200..=299).contains(&resp.code);
  match scan_headers_framing(buf, start, max_headers, forbid_body, check_te, detect_header)? {
    Status::Complete((head_len, framing, has_detected_header)) => {
      ensure!(head_len >= 4 && &buf[head_len - 4..head_len] == b"\r\n\r\n" && !has_bare_lf(&buf[..head_len - 4]), HeadParseError::Syntax);
      Ok(Status::Complete(ParsedResponseHead { head_len, is_http11: resp.version == 1, code: resp.code, reason: &buf[resp.reason.start..resp.reason.end], framing, has_detected_header }))
    }
    Status::Partial => Ok(Status::Partial),
  }
}

pub(super) fn move_read_bytes(src: NtexBytesMut, dst: &mut NtexBytesMut) {
  bail_if!(src.is_empty());
  if dst.is_empty() { *dst = src } else { dst.extend_from_slice(&src) }
}

pub(super) trait WireBufs {
  fn src_is_empty(&self) -> bool;
  fn src_front_slice(&self) -> Option<&[u8]>;
  fn refill_cursor(&mut self, cursor: &mut CursorBuf, max_len: usize) -> bool;
  fn emit_slice(&mut self, s: &[u8]);
  fn forward_src(&mut self, max_bytes: usize) -> usize;
  fn flush_all(&mut self, cursor: &mut CursorBuf);
}

pub(super) struct WriteBufs<'a>(pub(super) &'a mut BytePages, pub(super) &'a mut BytePages);
impl WireBufs for WriteBufs<'_> {
  fn src_is_empty(&self) -> bool {
    self.0.is_empty()
  }
  fn src_front_slice(&self) -> Option<&[u8]> {
    self.0.iter().next().filter(|s| !s.is_empty())
  }
  fn refill_cursor(&mut self, cursor: &mut CursorBuf, max_len: usize) -> bool {
    let take = self.0.len().min(max_len.saturating_sub(cursor.len()));
    bail_if!(take == 0, false);
    cursor.compact_before_refill();
    self.0.split_to(take).iter().for_each(|s| cursor.buf.extend_from_slice(s));
    true
  }
  fn emit_slice(&mut self, s: &[u8]) {
    (!s.is_empty()).then(|| self.1.extend_from_slice(s));
  }
  fn forward_src(&mut self, max_bytes: usize) -> usize {
    let t = max_bytes.min(self.0.len());
    if t == self.0.len() {
      self.0.move_to(self.1)
    } else if t > 0 {
      self.0.split_into(t, self.1)
    }
    t
  }
  fn flush_all(&mut self, cursor: &mut CursorBuf) {
    self.emit_slice(cursor.as_slice());
    cursor.clear();
    (!self.0.is_empty()).then(|| self.0.move_to(self.1));
  }
}

pub(super) struct ReadBufs<'a>(pub(super) &'a mut NtexBytesMut, pub(super) &'a mut NtexBytesMut);
impl WireBufs for ReadBufs<'_> {
  fn src_is_empty(&self) -> bool {
    self.0.is_empty()
  }
  fn src_front_slice(&self) -> Option<&[u8]> {
    (!self.0.is_empty()).then_some(&self.0[..])
  }
  fn refill_cursor(&mut self, cursor: &mut CursorBuf, max_len: usize) -> bool {
    let take = self.0.len().min(max_len.saturating_sub(cursor.len()));
    bail_if!(take == 0, false);
    cursor.compact_before_refill();
    cursor.buf.extend_from_slice(&self.0.split_to(take));
    true
  }
  fn emit_slice(&mut self, s: &[u8]) {
    (!s.is_empty()).then(|| self.1.extend_from_slice(s));
  }
  fn forward_src(&mut self, max_bytes: usize) -> usize {
    let t = max_bytes.min(self.0.len());
    if t == self.0.len() {
      move_read_bytes(std::mem::take(self.0), self.1)
    } else if t > 0 {
      self.1.extend_from_slice(&self.0.split_to(t))
    }
    t
  }
  fn flush_all(&mut self, cursor: &mut CursorBuf) {
    self.emit_slice(cursor.as_slice());
    cursor.clear();
    move_read_bytes(std::mem::take(self.0), self.1);
  }
}

#[derive(Debug)]
pub(super) enum H1Phase<T = ()> {
  Head,
  Body { rem: u64, chunked: Option<T> },
  ChunkSize(T),
  ChunkCrLf(T),
  ChunkTrailers(T),
}
impl<T> H1Phase<T> {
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
  Passthrough,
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
  fn on_head(&mut self, buf: &[u8], io: &mut B) -> Result<HeadStep<T>, E>;
  fn on_trailer_line(&mut self, line: &[u8], _tr: &mut T, io: &mut B) {
    io.emit_slice(line);
  }
  fn on_trailers_end(&mut self, _tr: T, io: &mut B) {
    io.emit_slice(b"\r\n");
  }
  fn on_framing_error(&mut self, err: H1FramingError, tr: Option<T>, io: &mut B) -> Result<bool, E>;
}

fn scan_chunked_run<T>(phase: &mut H1Phase<T>, data: &[u8], max_head: usize) -> (usize, Option<H1FramingError>) {
  let mut pos = 0usize;
  while pos < data.len() {
    match phase {
      H1Phase::ChunkSize(_) => match httparse::parse_chunk_size(&data[pos..]) {
        Ok(Status::Complete((n, sz))) => {
          pos += n;
          if let Some(tr) = phase.take_chunked() {
            *phase = if sz == 0 { H1Phase::ChunkTrailers(tr) } else { H1Phase::Body { rem: sz, chunked: Some(tr) } };
          }
          if sz == 0 {
            break;
          }
        }
        Ok(Status::Partial) if data.len() - pos <= max_head => break,
        _ => return (pos, Some(H1FramingError::InvalidChunkSize)),
      },
      H1Phase::Body { rem, chunked: Some(_) } => {
        let take = usize::try_from(*rem).unwrap_or(usize::MAX).min(data.len() - pos);
        pos += take;
        *rem -= take as u64;
        if *rem == 0
          && let Some(tr) = phase.take_chunked()
        {
          *phase = H1Phase::ChunkCrLf(tr);
        }
      }
      H1Phase::ChunkCrLf(_) => {
        if data.len() - pos < 2 {
          break;
        }
        if &data[pos..pos + 2] != b"\r\n" {
          return (pos, Some(H1FramingError::InvalidChunkCrLf));
        }
        pos += 2;
        if let Some(tr) = phase.take_chunked() {
          *phase = H1Phase::ChunkSize(tr);
        }
      }
      _ => break,
    }
  }
  (pos, None)
}

pub(super) fn drive_h1_framing<T, B: WireBufs, E, H: H1FramingHooks<T, B, E>>(phase: &mut H1Phase<T>, cursor: &mut CursorBuf, io: &mut B, hooks: &mut H) -> Result<bool, E> {
  let refill_cap = H::MAX_HEAD_BYTES.max(H::MAX_TRAILER_BYTES) + 1;
  loop {
    bail_if!(io.src_is_empty() && cursor.is_empty(), Ok(false));
    if matches!(phase, H1Phase::ChunkSize(_) | H1Phase::ChunkCrLf(_) | H1Phase::Body { chunked: Some(_), .. }) {
      let (consumed, err_kind) = if cursor.is_empty() {
        if let Some(front) = io.src_front_slice() {
          let (c, e) = scan_chunked_run(phase, front, H::MAX_HEAD_BYTES);
          if c > 0 {
            let _ = io.forward_src(c);
          }
          (c, e)
        } else {
          (0, None)
        }
      } else {
        let (c, e) = scan_chunked_run(phase, cursor.as_slice(), H::MAX_HEAD_BYTES);
        if c > 0 {
          io.emit_slice(&cursor.as_slice()[..c]);
          cursor.consume(c);
        }
        (c, e)
      };
      if let Some(err) = err_kind {
        let tr = phase.take_chunked();
        if hooks.on_framing_error(err, tr, io)? {
          return (io.flush_all(cursor), Ok(true)).1;
        }
        continue;
      }
      if consumed > 0 {
        continue;
      }
    }
    if let H1Phase::Body { rem, .. } = phase {
      let cap = usize::try_from(*rem).unwrap_or(usize::MAX);
      let take = if !cursor.is_empty() {
        let t = cap.min(cursor.len());
        (io.emit_slice(&cursor.as_slice()[..t]), cursor.consume(t), t).2
      } else {
        io.forward_src(cap)
      };
      *rem -= take as u64;
      if *rem == 0
        && let Some(tr) = phase.take_chunked()
      {
        *phase = H1Phase::ChunkCrLf(tr);
      }
      continue;
    }
    if cursor.is_empty() {
      io.refill_cursor(cursor, refill_cap);
    }
    let mut err_kind = None;
    let need_more = match phase {
      H1Phase::Head => match hooks.on_head(cursor.as_slice(), io)? {
        HeadStep::Advance { consumed, next } => (cursor.consume(consumed), *phase = next, false).2,
        HeadStep::NeedMore => true,
        HeadStep::Passthrough => return (io.flush_all(cursor), Ok(true)).1,
      },
      H1Phase::ChunkSize(_) => match httparse::parse_chunk_size(cursor.as_slice()) {
        Ok(Status::Complete((n, sz))) => {
          io.emit_slice(&cursor.as_slice()[..n]);
          cursor.consume(n);
          if let Some(tr) = phase.take_chunked() {
            *phase = if sz == 0 { H1Phase::ChunkTrailers(tr) } else { H1Phase::Body { rem: sz, chunked: Some(tr) } };
          }
          false
        }
        Ok(Status::Partial) if cursor.len() <= H::MAX_HEAD_BYTES => true,
        _ => (err_kind = Some(H1FramingError::InvalidChunkSize), false).1,
      },
      H1Phase::ChunkCrLf(_) => {
        if cursor.len() < 2 {
          true
        } else if &cursor.as_slice()[..2] != b"\r\n" {
          (err_kind = Some(H1FramingError::InvalidChunkCrLf), false).1
        } else {
          io.emit_slice(b"\r\n");
          cursor.consume(2);
          if let Some(tr) = phase.take_chunked() {
            *phase = H1Phase::ChunkSize(tr);
          }
          false
        }
      }
      H1Phase::ChunkTrailers(tr) => {
        let slice = cursor.as_slice();
        if let Some(lf) = memchr::memchr(b'\n', slice) {
          if H::REQUIRE_TRAILER_CRLF && (lf == 0 || slice[lf - 1] != b'\r') {
            (err_kind = Some(H1FramingError::InvalidTrailerLine), false).1
          } else if lf == 1 && slice[0] == b'\r' {
            cursor.consume(2);
            if let Some(tr) = phase.take_chunked() {
              hooks.on_trailers_end(tr, io);
            }
            false
          } else {
            (hooks.on_trailer_line(&slice[..=lf], tr, io), cursor.consume(lf + 1), false).2
          }
        } else if cursor.len() > H::MAX_TRAILER_BYTES {
          (err_kind = Some(H1FramingError::TrailerSectionTooLarge), false).1
        } else {
          true
        }
      }
      H1Phase::Body { .. } => false,
    };
    if let Some(err) = err_kind {
      let tr = phase.take_chunked();
      if hooks.on_framing_error(err, tr, io)? {
        return (io.flush_all(cursor), Ok(true)).1;
      }
    } else if need_more && !io.refill_cursor(cursor, refill_cap) {
      return Ok(false);
    }
  }
}
