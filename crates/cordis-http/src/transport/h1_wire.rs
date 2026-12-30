use ntex::util::{BytePages, BytesMut as NtexBytesMut};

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
fn trim_ows(mut b: &[u8]) -> &[u8] {
  while let [b' ' | b'\t', rest @ ..] = b {
    b = rest;
  }
  while let [rest @ .., b' ' | b'\t'] = b {
    b = rest;
  }
  b
}

fn parse_content_length(value: &[u8]) -> Option<u64> {
  cordis_integrity::parse_ascii_u64(trim_ows(value))
}

pub(super) fn parse_headers_grow<'a, T>(
  max_cap: usize, mut run: impl for<'b> FnMut(&'b mut [httparse::Header<'a>]) -> Result<httparse::Status<T>, httparse::Error>,
) -> Result<httparse::Status<T>, httparse::Error> {
  let mut stack = [httparse::EMPTY_HEADER; 64];
  let res = run(&mut stack);
  bail_if!(!matches!(res, Err(httparse::Error::TooManyHeaders)), res);
  let mut cap = 128usize;
  loop {
    let mut heap = vec![httparse::EMPTY_HEADER; cap];
    match run(&mut heap) {
      Err(httparse::Error::TooManyHeaders) if cap < max_cap => cap = (cap * 2).min(max_cap),
      res => return res,
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct H1Framing {
  pub(super) content_length: Option<u64>,
  pub(super) chunked: bool,
  pub(super) has_spoof_header: bool,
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

pub(super) fn scan_h1_framing(headers: &[httparse::Header<'_>], forbid_body: bool, check_te: bool, check_spoof: Option<&str>) -> Result<H1Framing, FramingError> {
  let (mut content_length, mut chunked, mut has_spoof_header) = (None::<u64>, false, false);
  for h in headers {
    if h.name.eq_ignore_ascii_case("content-length") {
      ensure!(!forbid_body, FramingError::ForbiddenContentLength);
      let n = parse_content_length(h.value).ok_or(FramingError::InvalidContentLength)?;
      ensure!(content_length.replace(n).is_none() && !chunked, FramingError::ConflictingContentLength);
    } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
      ensure!(!forbid_body, FramingError::ForbiddenTransferEncoding);
      if check_te {
        ensure!(h.value.is_ascii(), FramingError::InvalidTransferEncoding);
        ensure!(!chunked && trim_ows(h.value).eq_ignore_ascii_case(b"chunked"), FramingError::UnsupportedTransferEncoding);
        ensure!(content_length.is_none(), FramingError::ConflictingTransferEncoding);
        chunked = true;
      }
    } else if let Some(spoof) = check_spoof
      && !has_spoof_header
      && h.name.eq_ignore_ascii_case(spoof)
    {
      has_spoof_header = true;
    }
  }
  Ok(H1Framing { content_length, chunked, has_spoof_header })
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
        Ok(httparse::Status::Complete((n, sz))) => {
          pos += n;
          if let Some(tr) = phase.take_chunked() {
            *phase = if sz == 0 { H1Phase::ChunkTrailers(tr) } else { H1Phase::Body { rem: sz, chunked: Some(tr) } };
          }
          if sz == 0 {
            break;
          }
        }
        Ok(httparse::Status::Partial) if data.len() - pos <= max_head => break,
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
        Ok(httparse::Status::Complete((n, sz))) => {
          io.emit_slice(&cursor.as_slice()[..n]);
          cursor.consume(n);
          if let Some(tr) = phase.take_chunked() {
            *phase = if sz == 0 { H1Phase::ChunkTrailers(tr) } else { H1Phase::Body { rem: sz, chunked: Some(tr) } };
          }
          false
        }
        Ok(httparse::Status::Partial) if cursor.len() <= H::MAX_HEAD_BYTES => true,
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
