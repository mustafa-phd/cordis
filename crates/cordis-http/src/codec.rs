use std::io::{self, Write};
use std::pin::Pin;

use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};

use crate::body::{CompressionEncoding, HttpResponse, NativeBytesWriter, ResponseBody, native_to_bytes};
use crate::error::HttpError;

const DECOMPRESS_OFFLOAD_THRESHOLD: usize = 8 * 1024;
const INLINE_DECOMPRESS_BUDGET_LIMIT: usize = 64 * 1024;
const INLINE_OFFLOAD_SENTINEL: &str = "__cordis_inline_offload__";
const MAX_DECOMPRESS_PREALLOC: usize = 256 * 1024;
const ZSTD_WINDOW_LOG_MAX: u32 = 23;
const MAX_DECOMPRESS_FRAMES: usize = 64;
const MAX_EMPTY_DECOMPRESS_FRAMES: usize = 8;

struct SyncPool<T>(std::sync::Mutex<Vec<T>>);
impl<T> SyncPool<T> {
  const fn new() -> Self {
    Self(std::sync::Mutex::new(Vec::new()))
  }
  fn take(&self) -> Option<T> {
    self.0.lock().ok().and_then(|mut p| p.pop())
  }
  fn put(&self, item: T) {
    if let Ok(mut pool) = self.0.lock()
      && pool.len() < STREAM_DEC_POOL_CAP
    {
      pool.push(item);
    }
  }
}

fn new_raw_zstd_decoder() -> Result<zstd::stream::raw::Decoder<'static>, HttpError> {
  let mut dec = zstd::stream::raw::Decoder::new().map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
  dec.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(ZSTD_WINDOW_LOG_MAX)).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
  Ok(dec)
}

fn record_frame(frames: &mut usize, empty_frames: &mut usize, frame_out: usize) -> Result<(), HttpError> {
  *frames += 1;
  if *frames > MAX_DECOMPRESS_FRAMES {
    return Err(HttpError::decode_error("decompress: exceeded maximum frame count"));
  }
  if frame_out == 0 {
    *empty_frames += 1;
    if *empty_frames > MAX_EMPTY_DECOMPRESS_FRAMES {
      return Err(HttpError::decode_error("decompress: exceeded maximum empty frame count"));
    }
  }
  Ok(())
}

#[derive(Clone, Copy)]
struct Budget {
  max_body: Option<usize>,
  max_ratio: Option<usize>,
  comp_in: usize,
  dec_out: usize,
  rem: Option<usize>,
  reason: &'static str,
}
impl Budget {
  fn compute(max_body: Option<usize>, max_ratio: Option<usize>, comp_in: usize, dec_out: usize) -> Result<Self, HttpError> {
    let mut b = Self { max_body, max_ratio, comp_in, dec_out, rem: None, reason: "" };
    b.recompute()?;
    Ok(b)
  }
  fn recompute(&mut self) -> Result<(), HttpError> {
    let rc = self.max_ratio.map(|r| self.comp_in.max(1).saturating_mul(r).max(64 * 1024));
    let (cap, reason) = match (self.max_body, rc) {
      (Some(m), Some(r)) if m <= r => (Some(m), "decompressed body exceeded max_body_bytes"),
      (Some(_), Some(r)) | (None, Some(r)) => (Some(r), "decompressed body exceeded safety ratio"),
      (Some(m), None) => (Some(m), "decompressed body exceeded max_body_bytes"),
      (None, None) => (None, ""),
    };
    self.reason = reason;
    match cap {
      Some(c) if self.dec_out > c => Err(HttpError::decode_error(reason)),
      Some(c) => {
        self.rem = Some(c - self.dec_out);
        Ok(())
      }
      None => {
        self.rem = None;
        Ok(())
      }
    }
  }
  fn add_input(&mut self, n: usize) -> Result<(), HttpError> {
    self.comp_in = self.comp_in.saturating_add(n);
    if self.max_body.is_some_and(|m| self.comp_in > m) {
      return Err(HttpError::decode_error("compressed body exceeded max_body_bytes"));
    }
    self.recompute()
  }
  fn consume(&mut self, n: usize) -> Result<(), HttpError> {
    if let Some(rem) = self.rem {
      if n > rem {
        return Err(HttpError::decode_error(self.reason));
      }
      self.rem = Some(rem - n);
    }
    self.dec_out = self.dec_out.saturating_add(n);
    Ok(())
  }
}

#[derive(Default)]
struct LimWriter {
  buf: Vec<u8>,
  rem: Option<usize>,
  reason: &'static str,
  exceeded: Option<&'static str>,
}
impl LimWriter {
  fn with_capacity(cap: usize) -> Self {
    Self { buf: Vec::with_capacity(cap), rem: None, reason: "", exceeded: None }
  }
  crate::fwd_methods! {
    fn set(&mut self, b: Budget) { (self.rem, self.reason, self.exceeded) = (b.rem, b.reason, None); }
    fn map_err(&self, e: io::Error) -> HttpError { self.exceeded.map_or_else(|| HttpError::decode_error(format!("decompress: {e}")), HttpError::decode_error) }
  }
}
impl Write for LimWriter {
  fn write(&mut self, data: &[u8]) -> io::Result<usize> {
    if let Some(rem) = self.rem {
      if data.len() > rem {
        self.exceeded = Some(self.reason);
        return Err(io::Error::other(self.reason));
      }
      let needed = self.buf.len().saturating_add(data.len());
      if needed > self.buf.capacity() {
        let max_total = self.buf.len().saturating_add(rem);
        let next_cap = self.buf.capacity().max(256).saturating_mul(2).max(needed).min(max_total);
        self.buf.reserve_exact(next_cap - self.buf.len());
      }
      self.rem = Some(rem - data.len());
    }
    self.buf.extend_from_slice(data);
    Ok(data.len())
  }
  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

enum GzState {
  HeaderFixed { buf: [u8; 10], len: usize },
  ExtraLen { buf: [u8; 2], len: usize, flg: u8 },
  Skip { rem: usize, flg: u8, stage: u8 },
  SkipNul { flg: u8, stage: u8 },
  Body,
  Trailer { buf: [u8; 8], len: usize },
}
impl GzState {
  fn after_header(flg: u8, stage: u8) -> Self {
    if stage == 0 && (flg & 0x04) != 0 {
      Self::ExtraLen { buf: [0; 2], len: 0, flg }
    } else if stage <= 1 && (flg & 0x08) != 0 {
      Self::SkipNul { flg, stage: 2 }
    } else if stage <= 2 && (flg & 0x10) != 0 {
      Self::SkipNul { flg, stage: 3 }
    } else if stage <= 3 && (flg & 0x02) != 0 {
      Self::Skip { rem: 2, flg: 0, stage: 4 }
    } else {
      Self::Body
    }
  }
}

static GZ_STREAM_POOL: SyncPool<flate2::Decompress> = SyncPool::new();
static ZSTD_STREAM_POOL: SyncPool<zstd::stream::raw::Decoder<'static>> = SyncPool::new();
const STREAM_DEC_POOL_CAP: usize = 8;

/// Inflates `input` into `out` while strictly capping heap allocation to `b.rem` via `reserve_exact`.
/// Returns `(bytes_consumed, stream_ended, hit_inline_cap)`.
fn inflate_into(dec: &mut flate2::Decompress, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, finish_on_eof: bool, inline_cap: Option<usize>) -> Result<(usize, bool, bool), HttpError> {
  let cap_limit = b.rem.map(|rem| out.len().saturating_add(rem));
  let mut in_pos = 0usize;
  loop {
    if let Some(ic) = inline_cap
      && out.len() >= ic
    {
      return Ok((in_pos, false, true));
    }
    let at_budget_limit = cap_limit.is_some_and(|limit| out.len() >= limit);
    if at_budget_limit {
      // Probe with 1 stack sentinel byte to distinguish a bomb from trailing empty blocks / stream end.
      let mut probe = [0u8; 1];
      let flush = if finish_on_eof { flate2::FlushDecompress::Finish } else { flate2::FlushDecompress::None };
      loop {
        let (before_in, before_out) = (dec.total_in(), dec.total_out());
        let st = dec.decompress(&input[in_pos..], &mut probe, flush).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
        let consumed = (dec.total_in() - before_in) as usize;
        in_pos += consumed;
        if dec.total_out() > before_out {
          return Err(HttpError::decode_error(b.reason));
        }
        if st == flate2::Status::StreamEnd {
          return Ok((in_pos, true, false));
        }
        if !finish_on_eof && in_pos >= input.len() {
          return Ok((in_pos, false, false));
        }
        if consumed == 0 {
          return Err(if finish_on_eof { HttpError::decode_error("decompress: truncated stream") } else { HttpError::decode_error(b.reason) });
        }
      }
    }
    let step_limit = match (cap_limit, inline_cap) {
      (Some(l), Some(ic)) => Some(l.min(ic)),
      (Some(l), None) => Some(l),
      (None, Some(ic)) => Some(ic),
      (None, None) => None,
    };
    if out.len() == out.capacity() {
      let doubled = out.capacity().max(256).saturating_mul(2);
      if let Some(limit) = step_limit {
        let next_cap = doubled.min(limit).max(out.len() + 1).min(cap_limit.unwrap_or(usize::MAX));
        out.reserve_exact(next_cap - out.len());
      } else {
        out.reserve(doubled - out.len());
      }
    }
    let (before_in, before_out) = (dec.total_in(), dec.total_out());
    let use_bounded_tmp = step_limit.is_some_and(|limit| out.capacity() > limit);
    let status = if use_bounded_tmp {
      let mut tmp = [0u8; 16 * 1024];
      let allow = step_limit.map_or(tmp.len(), |limit| limit.saturating_sub(out.len()).min(tmp.len()));
      let st = dec.decompress(&input[in_pos..], &mut tmp[..allow], flate2::FlushDecompress::None).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
      let written = (dec.total_out() - before_out) as usize;
      if written > 0 {
        out.extend_from_slice(&tmp[..written]);
      }
      st
    } else {
      dec.decompress_vec(&input[in_pos..], out, flate2::FlushDecompress::None).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?
    };
    let consumed = (dec.total_in() - before_in) as usize;
    let written = (dec.total_out() - before_out) as usize;
    in_pos += consumed;
    if written > 0 {
      b.consume(written)?;
    }
    match status {
      flate2::Status::StreamEnd => return Ok((in_pos, true, false)),
      flate2::Status::Ok | flate2::Status::BufError => {
        if let Some(ic) = inline_cap
          && out.len() >= ic
        {
          return Ok((in_pos, false, true));
        }
        if !finish_on_eof {
          if consumed == 0 && written == 0 && out.len() < out.capacity() {
            return Ok((in_pos, false, false));
          }
          if in_pos >= input.len() && consumed == 0 && written == 0 {
            return Ok((in_pos, false, false));
          }
        } else if in_pos >= input.len() && out.len() < out.capacity() && cap_limit.is_none_or(|limit| out.len() < limit) {
          let (before_in2, before_out2) = (dec.total_in(), dec.total_out());
          let st2 = if step_limit.is_some_and(|limit| out.capacity() > limit) {
            let mut tmp = [0u8; 16 * 1024];
            let allow = step_limit.map_or(tmp.len(), |limit| limit.saturating_sub(out.len()).min(tmp.len()));
            let st = dec.decompress(&[], &mut tmp[..allow], flate2::FlushDecompress::Finish).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
            let w2 = (dec.total_out() - before_out2) as usize;
            if w2 > 0 {
              out.extend_from_slice(&tmp[..w2]);
            }
            st
          } else {
            dec.decompress_vec(&[], out, flate2::FlushDecompress::Finish).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?
          };
          in_pos += (dec.total_in() - before_in2) as usize;
          let w2 = (dec.total_out() - before_out2) as usize;
          if w2 > 0 {
            b.consume(w2)?;
          }
          if st2 == flate2::Status::StreamEnd {
            return Ok((in_pos, true, false));
          }
          if out.len() < out.capacity() && cap_limit.is_none_or(|limit| out.len() < limit) {
            return Err(HttpError::decode_error("decompress: truncated stream"));
          }
        }
      }
    }
  }
}

/// Shared RFC 1952 gzip state machine used by both streaming and buffered gzip decompression.
struct GzParser {
  crc: flate2::Crc,
  state: GzState,
  frame_out: usize,
  frames: usize,
  empty_frames: usize,
}
impl GzParser {
  fn new() -> Self {
    Self { crc: flate2::Crc::new(), state: GzState::HeaderFixed { buf: [0; 10], len: 0 }, frame_out: 0, frames: 0, empty_frames: 0 }
  }
  fn push_into(&mut self, dec: &mut flate2::Decompress, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, inline_cap: Option<usize>) -> Result<(usize, bool), HttpError> {
    let mut pos = 0usize;
    while pos < input.len() {
      match &mut self.state {
        GzState::HeaderFixed { buf, len } => {
          let take = (10 - *len).min(input.len() - pos);
          buf[*len..*len + take].copy_from_slice(&input[pos..pos + take]);
          *len += take;
          pos += take;
          if *len == 10 {
            if buf[0] != 0x1f || buf[1] != 0x8b || buf[2] != 8 {
              return Err(HttpError::decode_error("decompress: invalid gzip header"));
            }
            let flg = buf[3];
            if (flg & 0xe0) != 0 {
              return Err(HttpError::decode_error("decompress: invalid gzip flags"));
            }
            self.state = GzState::after_header(flg, 0);
          }
        }
        GzState::ExtraLen { buf, len, flg } => {
          let flg = *flg;
          let take = (2 - *len).min(input.len() - pos);
          buf[*len..*len + take].copy_from_slice(&input[pos..pos + take]);
          *len += take;
          pos += take;
          if *len == 2 {
            let xlen = u16::from_le_bytes(*buf) as usize;
            self.state = if xlen > 0 { GzState::Skip { rem: xlen, flg, stage: 1 } } else { GzState::after_header(flg, 1) };
          }
        }
        GzState::Skip { rem, flg, stage } => {
          let (flg, stage) = (*flg, *stage);
          let take = (*rem).min(input.len() - pos);
          *rem -= take;
          pos += take;
          if *rem == 0 {
            self.state = GzState::after_header(flg, stage);
          }
        }
        GzState::SkipNul { flg, stage } => {
          let (flg, stage) = (*flg, *stage);
          match memchr::memchr(0, &input[pos..]) {
            Some(nul) => {
              pos += nul + 1;
              self.state = GzState::after_header(flg, stage);
            }
            None => pos = input.len(),
          }
        }
        GzState::Body => {
          let start_out = out.len();
          let (consumed, ended, hit_cap) = inflate_into(dec, &input[pos..], b, out, false, inline_cap)?;
          pos += consumed;
          let written = out.len() - start_out;
          if written > 0 {
            self.crc.update(&out[start_out..]);
            self.frame_out += written;
          }
          if ended {
            self.state = GzState::Trailer { buf: [0; 8], len: 0 };
          } else if hit_cap {
            return Ok((pos, true));
          } else if consumed == 0 && written == 0 {
            break;
          }
        }
        GzState::Trailer { buf, len } => {
          let take = (8 - *len).min(input.len() - pos);
          buf[*len..*len + take].copy_from_slice(&input[pos..pos + take]);
          *len += take;
          pos += take;
          if *len == 8 {
            let expected_crc = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let expected_isize = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            if self.crc.sum() != expected_crc || self.crc.amount() != expected_isize {
              return Err(HttpError::decode_error("decompress: corrupt gzip stream does not have a matching check value"));
            }
            record_frame(&mut self.frames, &mut self.empty_frames, self.frame_out)?;
            dec.reset(false);
            self.crc = flate2::Crc::new();
            self.frame_out = 0;
            self.state = GzState::HeaderFixed { buf: [0; 10], len: 0 };
          }
        }
      }
    }
    Ok((pos, false))
  }
  fn finish(&self) -> Result<(), HttpError> {
    if matches!(self.state, GzState::HeaderFixed { len: 0, .. }) { Ok(()) } else { Err(HttpError::decode_error("decompress: truncated gzip stream")) }
  }
}

struct GzStreamDec {
  dec: Option<flate2::Decompress>,
  parser: GzParser,
}
impl Drop for GzStreamDec {
  fn drop(&mut self) {
    if let Some(d) = self.dec.take() {
      GZ_STREAM_POOL.put(d);
    }
  }
}
impl GzStreamDec {
  fn new() -> Self {
    let mut dec = GZ_STREAM_POOL.take().unwrap_or_else(|| flate2::Decompress::new(false));
    dec.reset(false);
    Self { dec: Some(dec), parser: GzParser::new() }
  }
  fn push_bounded(&mut self, input: &[u8], b: &mut Budget, inline_cap: Option<usize>) -> Result<(Vec<u8>, usize, bool), HttpError> {
    let dec = self.dec.get_or_insert_with(|| flate2::Decompress::new(false));
    let mut out = Vec::new();
    let (consumed, hit_cap) = self.parser.push_into(dec, input, b, &mut out, inline_cap)?;
    Ok((out, consumed, hit_cap))
  }
  fn finish(self) -> Result<Vec<u8>, HttpError> {
    self.parser.finish().map(|()| Vec::new())
  }
}

#[derive(Default)]
struct ZstdFrameState {
  in_frame: bool,
  frame_out: usize,
  frames: usize,
  empty_frames: usize,
}

#[inline]
fn zstd_finish_frame(dec: &mut zstd::stream::raw::Decoder<'static>, st: &mut ZstdFrameState) -> Result<(), HttpError> {
  use zstd::stream::raw::Operation;
  record_frame(&mut st.frames, &mut st.empty_frames, st.frame_out)?;
  st.frame_out = 0;
  st.in_frame = false;
  dec.reinit().map_err(|e| HttpError::decode_error(format!("decompress: {e}")))
}

fn zstd_run_chunk(
  dec: &mut zstd::stream::raw::Decoder<'static>, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, st: &mut ZstdFrameState, inline_cap: Option<usize>,
) -> Result<(usize, bool), HttpError> {
  use zstd::stream::raw::{InBuffer, Operation, OutBuffer};
  let mut tmp = [0u8; 16 * 1024];
  let mut in_pos = 0usize;
  while in_pos < input.len() || st.in_frame {
    if let Some(ic) = inline_cap
      && out.len() >= ic
    {
      return Ok((in_pos, true));
    }
    let draining = in_pos >= input.len();
    let mut allow = b.rem.map_or(tmp.len(), |r| r.min(tmp.len()));
    if let Some(ic) = inline_cap {
      allow = allow.min(ic.saturating_sub(out.len()));
    }
    let mut ib = InBuffer::around(if draining { &[] } else { &input[in_pos..] });
    let mut probe = [0u8; 1];
    let mut ob = OutBuffer::around(if allow == 0 { &mut probe[..] } else { &mut tmp[..allow] });
    let hint = dec.run(&mut ib, &mut ob).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
    let (consumed, written) = (ib.pos(), ob.pos());
    if allow == 0 && written > 0 {
      return Err(HttpError::decode_error(b.reason));
    }
    if written > 0 {
      b.consume(written)?;
      out.extend_from_slice(&tmp[..written]);
      st.frame_out += written;
    }
    in_pos += consumed;
    if hint == 0 {
      zstd_finish_frame(dec, st)?;
      if draining {
        break;
      }
    } else if draining {
      if allow == 0 || written == 0 {
        break;
      }
    } else {
      st.in_frame = true;
      if allow == 0 && consumed == 0 {
        return Err(HttpError::decode_error(b.reason));
      }
      if consumed == 0 && written == 0 {
        return Err(HttpError::decode_error("decompress: stalled zstd stream"));
      }
    }
  }
  Ok((in_pos, false))
}

struct ZstdStreamDec {
  dec: Option<zstd::stream::raw::Decoder<'static>>,
  state: ZstdFrameState,
}
impl Drop for ZstdStreamDec {
  fn drop(&mut self) {
    use zstd::stream::raw::Operation;
    if let Some(mut d) = self.dec.take()
      && d.reinit().is_ok()
    {
      ZSTD_STREAM_POOL.put(d);
    }
  }
}
impl ZstdStreamDec {
  fn new() -> Result<Self, HttpError> {
    use zstd::stream::raw::Operation;
    let dec = match ZSTD_STREAM_POOL.take() {
      Some(mut d) => match d.reinit() {
        Ok(()) => d,
        Err(_) => new_raw_zstd_decoder()?,
      },
      None => new_raw_zstd_decoder()?,
    };
    Ok(Self { dec: Some(dec), state: ZstdFrameState::default() })
  }
  fn push_bounded(&mut self, input: &[u8], b: &mut Budget, inline_cap: Option<usize>) -> Result<(Vec<u8>, usize, bool), HttpError> {
    let dec = match self.dec.as_mut() {
      Some(d) => d,
      None => self.dec.insert(new_raw_zstd_decoder()?),
    };
    let mut out = Vec::new();
    let (consumed, hit_cap) = zstd_run_chunk(dec, input, b, &mut out, &mut self.state, inline_cap)?;
    Ok((out, consumed, hit_cap))
  }
  fn finish(self) -> Result<Vec<u8>, HttpError> {
    if self.state.in_frame { Err(HttpError::decode_error("decompress: incomplete zstd frame")) } else { Ok(Vec::new()) }
  }
}

enum StreamDecoder {
  Gz(Box<GzStreamDec>),
  DeflateInit(Option<u8>),
  Zlib(flate2::write::ZlibDecoder<LimWriter>),
  Raw(flate2::write::DeflateDecoder<LimWriter>),
  Br(Box<brotli::DecompressorWriter<LimWriter>>),
  Zstd(ZstdStreamDec),
}
impl StreamDecoder {
  crate::fwd_methods! {
    fn new(enc: CompressionEncoding) -> Result<Self, HttpError> {
      Ok(match enc {
        CompressionEncoding::Gzip => Self::Gz(Box::new(GzStreamDec::new())),
        CompressionEncoding::Deflate => Self::DeflateInit(None),
        CompressionEncoding::Br => Self::Br(Box::new(brotli::DecompressorWriter::new(LimWriter::default(), 4096))),
        CompressionEncoding::Zstd => Self::Zstd(ZstdStreamDec::new()?),
      })
    }
    fn is_multi_frame(&self, has_more_input: bool) -> bool {
      let frames = match self {
        Self::Gz(d) => d.parser.frames,
        Self::Zstd(d) => d.state.frames,
        _ => 0,
      };
      frames > 1 || (frames >= 1 && has_more_input)
    }
    fn map_fin(e: io::Error, b: Budget) -> HttpError { if e.kind() == io::ErrorKind::Other && !b.reason.is_empty() && e.to_string() == b.reason { HttpError::decode_error(b.reason) } else { HttpError::decode_error(format!("decompress: {e}")) } }
    fn write_flush<W: Write>(w: &mut W, first: Option<u8>, input: &[u8], b: &mut Budget, inner: fn(&mut W) -> &mut LimWriter, flush: bool) -> Result<Vec<u8>, HttpError> {
      inner(w).set(*b);
      first.map_or(Ok(()), |byte| w.write_all(&[byte])).and_then(|()| w.write_all(input)).and_then(|()| if flush { w.flush() } else { Ok(()) }).map_err(|e| inner(w).map_err(e))?;
      let out = std::mem::take(&mut inner(w).buf);
      b.consume(out.len())?;
      Ok(out)
    }
  }
  fn push(&mut self, input: &[u8], b: &mut Budget, flush: bool) -> Result<Vec<u8>, HttpError> {
    if input.is_empty() {
      return Ok(Vec::new());
    }
    match self {
      Self::Gz(d) => d.push_bounded(input, b, None).map(|(out, _, _)| out),
      Self::DeflateInit(first) => {
        if first.is_none() && input.len() == 1 {
          *first = Some(input[0]);
          return Ok(Vec::new());
        }
        let prev = *first;
        let mut z = flate2::write::ZlibDecoder::new(LimWriter::default());
        let mut zb = *b;
        if let Ok(out) = Self::write_flush(&mut z, prev, input, &mut zb, flate2::write::ZlibDecoder::get_mut, flush) {
          *b = zb;
          *self = Self::Zlib(z);
          return Ok(out);
        }
        if let Some(reason) = z.get_ref().exceeded {
          return Err(HttpError::decode_error(reason));
        }
        let mut r = flate2::write::DeflateDecoder::new(LimWriter::default());
        let out = Self::write_flush(&mut r, prev, input, b, flate2::write::DeflateDecoder::get_mut, flush)?;
        *self = Self::Raw(r);
        Ok(out)
      }
      Self::Zlib(d) => Self::write_flush(d, None, input, b, flate2::write::ZlibDecoder::get_mut, flush),
      Self::Raw(d) => Self::write_flush(d, None, input, b, flate2::write::DeflateDecoder::get_mut, flush),
      Self::Br(d) => Self::write_flush(d.as_mut(), None, input, b, brotli::DecompressorWriter::get_mut, flush),
      Self::Zstd(d) => d.push_bounded(input, b, None).map(|(out, _, _)| out),
    }
  }
  fn push_inline_bounded(&mut self, input: &[u8], b: &mut Budget, inline_cap: usize) -> Result<(Vec<u8>, usize, bool), HttpError> {
    if input.is_empty() {
      return Ok((Vec::new(), 0, false));
    }
    match self {
      Self::Gz(d) => d.push_bounded(input, b, Some(inline_cap)),
      Self::Zstd(d) => d.push_bounded(input, b, Some(inline_cap)),
      _ => {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < input.len() {
          let end = (pos + 256).min(input.len());
          let part = self.push(&input[pos..end], b, true)?;
          pos = end;
          out.extend_from_slice(&part);
          if out.len() >= inline_cap && pos < input.len() {
            return Ok((out, pos, true));
          }
        }
        Ok((out, pos, false))
      }
    }
  }
  fn finish(self, b: &mut Budget) -> Result<Vec<u8>, HttpError> {
    macro_rules! fin {
      ($d:ident) => {{
        $d.get_mut().set(*b);
        let out = $d.finish().map(|w| w.buf).map_err(|e| Self::map_fin(e, *b))?;
        b.consume(out.len())?;
        Ok(out)
      }};
    }
    match self {
      Self::DeflateInit(None) => Ok(Vec::new()),
      Self::DeflateInit(Some(byte)) => {
        let mut z = flate2::write::ZlibDecoder::new(LimWriter::default());
        let mut zb = *b;
        if Self::write_flush(&mut z, Some(byte), &[], &mut zb, flate2::write::ZlibDecoder::get_mut, false).is_ok()
          && let Ok(w) = z.finish()
          && zb.consume(w.buf.len()).is_ok()
        {
          *b = zb;
          return Ok(w.buf);
        }
        let mut r = flate2::write::DeflateDecoder::new(LimWriter::default());
        Self::write_flush(&mut r, Some(byte), &[], b, flate2::write::DeflateDecoder::get_mut, false)?;
        fin!(r)
      }
      Self::Gz(d) => d.finish(),
      Self::Zlib(mut d) => fin!(d),
      Self::Raw(mut d) => fin!(d),
      Self::Br(mut d) => {
        d.get_mut().set(*b);
        let out = d.into_inner().map(|w| w.buf).map_err(|w| HttpError::decode_error(w.exceeded.unwrap_or("decompress: brotli truncated")))?;
        b.consume(out.len())?;
        Ok(out)
      }
      Self::Zstd(d) => d.finish(),
    }
  }
  fn push_and_finish(mut self, inp: &[u8], b: &mut Budget) -> Result<Vec<u8>, HttpError> {
    let mut out = if inp.is_empty() { Vec::new() } else { self.push(inp, b, false)? };
    let fin = self.finish(b)?;
    if out.is_empty() {
      return Ok(fin);
    }
    out.extend_from_slice(&fin);
    Ok(out)
  }
}

#[inline]
fn looks_like_zlib(data: &[u8]) -> bool {
  data.len() >= 2 && (data[0] & 0x0F) == 8 && (data[0] >> 4) <= 7 && u16::from_be_bytes([data[0], data[1]]).is_multiple_of(31)
}

fn decompress_hint(enc: CompressionEncoding, data: &[u8], b: Budget) -> usize {
  let raw_hint = if enc == CompressionEncoding::Gzip && data.len() >= 18 {
    let isize_hint = u32::from_le_bytes([data[data.len() - 4], data[data.len() - 3], data[data.len() - 2], data[data.len() - 1]]) as usize;
    if isize_hint > 0 { isize_hint } else { data.len().saturating_mul(4) }
  } else {
    data.len().saturating_mul(4)
  };
  raw_hint.min(b.rem.unwrap_or(usize::MAX)).min(MAX_DECOMPRESS_PREALLOC)
}

fn with_tls_decompress<R>(zlib_header: bool, f: impl FnOnce(&mut flate2::Decompress) -> R) -> R {
  thread_local! {
    static TLS_DECOMPRESS: std::cell::RefCell<Option<flate2::Decompress>> = const { std::cell::RefCell::new(None) };
  }
  TLS_DECOMPRESS.with(|cell| {
    let mut slot = cell.borrow_mut();
    let dec = match slot.as_mut() {
      Some(d) => {
        d.reset(zlib_header);
        d
      }
      None => slot.insert(flate2::Decompress::new(zlib_header)),
    };
    f(dec)
  })
}

fn inflate_with_tls(input: &[u8], zlib_header: bool, mut b: Budget, out: &mut Vec<u8>) -> Result<usize, HttpError> {
  with_tls_decompress(zlib_header, |dec| inflate_into(dec, input, &mut b, out, true, None).map(|(consumed, _, _)| consumed))
}

fn decompress_gzip_tls(data: &[u8], mut b: Budget, cap: usize) -> Result<Vec<u8>, HttpError> {
  with_tls_decompress(false, |dec| {
    let mut out = Vec::with_capacity(cap);
    let mut parser = GzParser::new();
    parser.push_into(dec, data, &mut b, &mut out, None)?;
    parser.finish()?;
    Ok(out)
  })
}

fn decompress_zstd_tls_single(data: &[u8], b: Budget) -> Option<Result<Vec<u8>, HttpError>> {
  let frame_comp_len = zstd::zstd_safe::find_frame_compressed_size(data).ok()?;
  if frame_comp_len != data.len() {
    return None;
  }
  let content_size = match zstd::zstd_safe::get_frame_content_size(data) {
    Ok(Some(sz)) => sz,
    _ => return None,
  };
  if let Some(rem) = b.rem
    && content_size > rem as u64
  {
    return Some(Err(HttpError::decode_error(b.reason)));
  }
  let target_len = usize::try_from(content_size).ok()?;
  if target_len > MAX_DECOMPRESS_PREALLOC {
    return None;
  }
  thread_local! {
    static TLS_ZSTD_DEC: std::cell::RefCell<Option<zstd::bulk::Decompressor<'static>>> = const { std::cell::RefCell::new(None) };
  }
  Some(TLS_ZSTD_DEC.with(|cell| {
    let mut slot = cell.borrow_mut();
    let dec = match slot.as_mut() {
      Some(d) => d,
      None => {
        let mut d = zstd::bulk::Decompressor::new().map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
        d.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(ZSTD_WINDOW_LOG_MAX)).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
        slot.insert(d)
      }
    };
    let mut out = Vec::new();
    out.try_reserve_exact(target_len).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
    dec.decompress_to_buffer(data, &mut out).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
    Ok(out)
  }))
}

fn decompress_zstd_tls_stream(data: &[u8], mut b: Budget, cap: usize) -> Result<Vec<u8>, HttpError> {
  use zstd::stream::raw::Operation;
  thread_local! {
    static TLS_ZSTD_STREAM: std::cell::RefCell<Option<zstd::stream::raw::Decoder<'static>>> = const { std::cell::RefCell::new(None) };
  }
  TLS_ZSTD_STREAM.with(|cell| {
    let mut slot = cell.borrow_mut();
    let dec = match slot.as_mut() {
      Some(d) => {
        if d.reinit().is_err() {
          *d = new_raw_zstd_decoder()?;
        }
        d
      }
      None => slot.insert(new_raw_zstd_decoder()?),
    };
    let mut out = Vec::with_capacity(cap);
    let mut st = ZstdFrameState::default();
    let res = zstd_run_chunk(dec, data, &mut b, &mut out, &mut st, None).and_then(|_| if st.in_frame { Err(HttpError::decode_error("decompress: incomplete zstd frame")) } else { Ok(()) });
    if res.is_err() && dec.reinit().is_err() {
      *slot = None;
    }
    res.map(|()| out)
  })
}

fn decompress_bytes_with_budget(enc: CompressionEncoding, data: &[u8], b: Budget) -> Result<Vec<u8>, HttpError> {
  let cap = decompress_hint(enc, data, b);
  match enc {
    CompressionEncoding::Gzip => decompress_gzip_tls(data, b, cap),
    CompressionEncoding::Deflate => {
      let mut out = Vec::with_capacity(cap);
      if looks_like_zlib(data) {
        match inflate_with_tls(data, true, b, &mut out) {
          Ok(_) => Ok(out),
          Err(e) if !b.reason.is_empty() && e.message() == b.reason => Err(e),
          Err(zlib_err) => {
            out.clear();
            match inflate_with_tls(data, false, b, &mut out) {
              Ok(_) => Ok(out),
              Err(_) => Err(zlib_err),
            }
          }
        }
      } else {
        inflate_with_tls(data, false, b, &mut out)?;
        Ok(out)
      }
    }
    CompressionEncoding::Br => {
      let mut w = LimWriter::with_capacity(cap);
      w.set(b);
      let mut d = brotli::DecompressorWriter::new(w, 4096);
      d.write_all(data).map_err(|e| d.get_ref().map_err(e))?;
      d.into_inner().map(|w| w.buf).map_err(|w| HttpError::decode_error(w.exceeded.unwrap_or("decompress: brotli truncated")))
    }
    CompressionEncoding::Zstd => match decompress_zstd_tls_single(data, b) {
      Some(res) => res,
      None => decompress_zstd_tls_stream(data, b, cap),
    },
  }
}

fn exceeds_inline_expansion_hint(enc: CompressionEncoding, data: &[u8]) -> bool {
  match enc {
    CompressionEncoding::Zstd => matches!(zstd::zstd_safe::get_frame_content_size(data), Ok(Some(sz)) if sz > INLINE_DECOMPRESS_BUDGET_LIMIT as u64),
    CompressionEncoding::Gzip if data.len() >= 18 => {
      let isize_hint = u32::from_le_bytes([data[data.len() - 4], data[data.len() - 3], data[data.len() - 2], data[data.len() - 1]]) as usize;
      isize_hint > INLINE_DECOMPRESS_BUDGET_LIMIT
    }
    _ => false,
  }
}

pub fn decompress_bytes(enc: CompressionEncoding, data: &[u8], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Vec<u8>, HttpError> {
  if data.is_empty() {
    return Ok(Vec::new());
  }
  if max_body.is_some_and(|m| data.len() > m) {
    return Err(HttpError::decode_error("compressed body exceeded max_body_bytes"));
  }
  let b = Budget::compute(max_body, max_ratio, data.len(), 0)?;
  let out = decompress_bytes_with_budget(enc, data, b)?;
  Budget::compute(max_body, max_ratio, data.len(), out.len())?;
  Ok(out)
}

pub(crate) fn wrap_response(mut resp: HttpResponse, encs: &[CompressionEncoding], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<HttpResponse, HttpError> {
  if encs.len() > 4 {
    return Err(HttpError::decode_error("too many stacked content-encoding layers"));
  }
  resp.headers.remove_ntex(&ntex::http::header::CONTENT_ENCODING);
  resp.headers.remove_ntex(&ntex::http::header::CONTENT_LENGTH);
  if encs.len() == 1
    && let Some(buf) = resp.body.take_buffered()
  {
    let enc = encs[0];
    if buf.is_empty() {
      resp.body = ResponseBody::empty().with_max_body_bytes(max_body);
      return Ok(resp);
    }
    let mut needs_offload = buf.len() >= DECOMPRESS_OFFLOAD_THRESHOLD || exceeds_inline_expansion_hint(enc, &buf);
    if !needs_offload {
      let inline_res = if max_body.is_some_and(|m| buf.len() > m) {
        Err(HttpError::decode_error("compressed body exceeded max_body_bytes"))
      } else {
        match Budget::compute(max_body, max_ratio, buf.len(), 0) {
          Ok(real_b) if real_b.rem.is_some_and(|r| r <= INLINE_DECOMPRESS_BUDGET_LIMIT) => {
            decompress_bytes_with_budget(enc, &buf, real_b).and_then(|out| Budget::compute(max_body, max_ratio, buf.len(), out.len()).map(|_| out))
          }
          Ok(_) => {
            let probe_b =
              Budget { max_body: Some(INLINE_DECOMPRESS_BUDGET_LIMIT), max_ratio: None, comp_in: buf.len(), dec_out: 0, rem: Some(INLINE_DECOMPRESS_BUDGET_LIMIT), reason: INLINE_OFFLOAD_SENTINEL };
            match decompress_bytes_with_budget(enc, &buf, probe_b) {
              Ok(out) => Budget::compute(max_body, max_ratio, buf.len(), out.len()).map(|_| out),
              Err(e) if e.message() == INLINE_OFFLOAD_SENTINEL => {
                needs_offload = true;
                Ok(Vec::new())
              }
              Err(e) => Err(e),
            }
          }
          Err(e) => Err(e),
        }
      };
      if !needs_offload {
        resp.body = match inline_res {
          Ok(out) => {
            let mut b = ResponseBody::from_bytes(out).with_max_body_bytes(max_body);
            b.set_declared_content_length(None);
            b
          }
          Err(err) => ResponseBody::from_stream(stream::once(async move { Err(err) })).with_max_body_bytes(max_body),
        };
        return Ok(resp);
      }
    }
    let decoded = stream::once(async move {
      maybe_offload(true, move || decompress_bytes(enc, &buf, max_body, max_ratio)).await.map_err(|e| HttpError::decode_error(format!("decompress task failed: {e}"))).and_then(|r| r.map(Bytes::from))
    });
    resp.body = ResponseBody::from_stream(decoded).with_max_body_bytes(max_body);
    return Ok(resp);
  }
  let raw = resp.body.into_stream();
  let layers: Vec<(StreamDecoder, Budget)> = encs.iter().rev().copied().map(|enc| Ok((StreamDecoder::new(enc)?, Budget::compute(max_body, max_ratio, 0, 0)?))).collect::<Result<_, HttpError>>()?;
  let decoded = stream::unfold(Some((raw, layers, 0usize, Bytes::new())), move |state| async move {
    let (mut raw, mut layers, mut comp_in, mut pending) = state?;
    loop {
      let (chunk, eof) = if !pending.is_empty() {
        (std::mem::take(&mut pending), false)
      } else {
        match raw.next().await {
          Some(Ok(c)) if c.is_empty() => continue,
          Some(Ok(c)) => {
            comp_in = comp_in.saturating_add(c.len());
            for (_, b) in &mut layers {
              if let Err(e) = b.add_input(c.len()) {
                return Some((Err(e), None));
              }
            }
            (c, false)
          }
          Some(Err(e)) => return Some((Err(e), None)),
          None => (Bytes::new(), true),
        }
      };
      if eof && comp_in == 0 {
        return None;
      }
      let has_more_input = !chunk.is_empty();
      let multi_frame = layers.iter().any(|(d, _)| d.is_multi_frame(has_more_input));
      let offload = layers.len() > 1
        || chunk.len() >= DECOMPRESS_OFFLOAD_THRESHOLD
        || layers.iter().any(|(_, b)| b.dec_out >= INLINE_DECOMPRESS_BUDGET_LIMIT)
        || (eof && comp_in >= DECOMPRESS_OFFLOAD_THRESHOLD)
        || multi_frame;
      if !offload && !eof && layers.len() == 1 {
        let (dec, b) = &mut layers[0];
        let inline_rem = INLINE_DECOMPRESS_BUDGET_LIMIT.saturating_sub(b.dec_out).max(1);
        match dec.push_inline_bounded(chunk.as_ref(), b, inline_rem) {
          Ok((cur, consumed, hit_cap)) => {
            if hit_cap && consumed < chunk.len() {
              pending = chunk.slice(consumed..);
            }
            if cur.is_empty() {
              continue;
            }
            return Some((Ok(Bytes::from(cur)), Some((raw, layers, comp_in, pending))));
          }
          Err(e) => return Some((Err(e), None)),
        }
      }
      let step = maybe_offload(offload, move || {
        if eof {
          let r = layers.into_iter().enumerate().try_fold(Vec::new(), |acc, (i, (dec, mut b))| dec.push_and_finish(if i == 0 { chunk.as_ref() } else { acc.as_slice() }, &mut b));
          (Vec::new(), r)
        } else {
          let r = layers.iter_mut().enumerate().try_fold(Vec::new(), |acc, (i, (dec, b))| dec.push(if i == 0 { chunk.as_ref() } else { acc.as_slice() }, b, true));
          (layers, r)
        }
      })
      .await
      .map_err(|e| HttpError::decode_error(format!("decompress task failed: {e}")))
      .and_then(|(ls, r)| r.map(|out| (ls, out)));
      let (next_ls, cur) = match step {
        Ok(v) => v,
        Err(e) => return Some((Err(e), None)),
      };
      layers = next_ls;
      if cur.is_empty() {
        if eof {
          return None;
        }
        continue;
      }
      return Some((Ok(Bytes::from(cur)), (!eof).then_some((raw, layers, comp_in, pending))));
    }
  });
  resp.body = ResponseBody::from_stream(decoded).with_max_body_bytes(max_body);
  Ok(resp)
}

enum StreamEncoder {
  Gzip(flate2::write::GzEncoder<NativeBytesWriter>),
  Deflate(flate2::write::ZlibEncoder<NativeBytesWriter>),
  Br(Box<brotli::CompressorWriter<NativeBytesWriter>>),
  Zstd(Box<zstd::stream::write::Encoder<'static, NativeBytesWriter>>),
}
impl StreamEncoder {
  fn new(enc: CompressionEncoding) -> io::Result<Self> {
    Ok(match enc {
      CompressionEncoding::Gzip => Self::Gzip(flate2::write::GzEncoder::new(NativeBytesWriter::default(), Default::default())),
      CompressionEncoding::Deflate => Self::Deflate(flate2::write::ZlibEncoder::new(NativeBytesWriter::default(), Default::default())),
      CompressionEncoding::Br => Self::Br(Box::new(brotli::CompressorWriter::new(NativeBytesWriter::default(), 4096, 4, 18))),
      CompressionEncoding::Zstd => Self::Zstd(Box::new(zstd::stream::write::Encoder::new(NativeBytesWriter::default(), zstd::DEFAULT_COMPRESSION_LEVEL)?)),
    })
  }
  fn push_native(&mut self, d: &[u8]) -> io::Result<ntex::util::Bytes> {
    macro_rules! step {
      ($x:expr) => {{
        $x.write_all(d)?;
        Ok($x.get_mut().0.take())
      }};
    }
    match self {
      Self::Gzip(x) => step!(x),
      Self::Deflate(x) => step!(x),
      Self::Br(x) => step!(x),
      Self::Zstd(x) => step!(x),
    }
  }
  fn finish_native(self, tail: &[u8]) -> io::Result<ntex::util::Bytes> {
    macro_rules! fin {
      ($x:ident, $end:expr) => {{
        if !tail.is_empty() {
          $x.write_all(tail)?;
        }
        $end.map(|w| w.0.freeze())
      }};
    }
    match self {
      Self::Gzip(mut x) => fin!(x, x.finish()),
      Self::Deflate(mut x) => fin!(x, x.finish()),
      Self::Br(mut x) => fin!(x, Ok(x.into_inner())),
      Self::Zstd(mut x) => fin!(x, x.finish()),
    }
  }
}

fn deflate_compress_tls(input: &[u8], zlib_header: bool, out: &mut Vec<u8>) -> io::Result<()> {
  thread_local! {
    static TLS_COMP_RAW: std::cell::RefCell<Option<flate2::Compress>> = const { std::cell::RefCell::new(None) };
    static TLS_COMP_ZLIB: std::cell::RefCell<Option<flate2::Compress>> = const { std::cell::RefCell::new(None) };
  }
  let tls = if zlib_header { &TLS_COMP_ZLIB } else { &TLS_COMP_RAW };
  tls.with(|cell| {
    let mut slot = cell.borrow_mut();
    let comp = match slot.as_mut() {
      Some(c) => {
        c.reset();
        c
      }
      None => slot.insert(flate2::Compress::new(flate2::Compression::default(), zlib_header)),
    };
    let mut in_pos = 0usize;
    loop {
      if out.len() == out.capacity() {
        out.reserve(out.capacity().max(256));
      }
      let before_in = comp.total_in();
      let flush = if in_pos >= input.len() { flate2::FlushCompress::Finish } else { flate2::FlushCompress::None };
      let status = comp.compress_vec(&input[in_pos..], out, flush).map_err(io::Error::other)?;
      in_pos += (comp.total_in() - before_in) as usize;
      if status == flate2::Status::StreamEnd {
        return Ok(());
      }
    }
  })
}

fn compress_zstd_tls(input: &[u8]) -> io::Result<ntex::util::Bytes> {
  thread_local! {
    static TLS_ZSTD_COMP: std::cell::RefCell<Option<zstd::bulk::Compressor<'static>>> = const { std::cell::RefCell::new(None) };
  }
  TLS_ZSTD_COMP.with(|cell| {
    let mut slot = cell.borrow_mut();
    let comp = match slot.as_mut() {
      Some(c) => c,
      None => slot.insert(zstd::bulk::Compressor::new(zstd::DEFAULT_COMPRESSION_LEVEL)?),
    };
    let mut out = Vec::with_capacity(zstd::zstd_safe::compress_bound(input.len()));
    comp.compress_to_buffer(input, &mut out)?;
    Ok(ntex::util::Bytes::from(out))
  })
}

pub fn compress_bytes_native(enc: CompressionEncoding, input: &[u8]) -> io::Result<ntex::util::Bytes> {
  match enc {
    CompressionEncoding::Gzip => {
      let mut out = Vec::with_capacity((input.len() / 2).max(64) + 18);
      out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]);
      deflate_compress_tls(input, false, &mut out)?;
      let mut crc = flate2::Crc::new();
      crc.update(input);
      out.extend_from_slice(&crc.sum().to_le_bytes());
      out.extend_from_slice(&crc.amount().to_le_bytes());
      Ok(ntex::util::Bytes::from(out))
    }
    CompressionEncoding::Deflate => {
      let mut out = Vec::with_capacity((input.len() / 2).max(64));
      deflate_compress_tls(input, true, &mut out)?;
      Ok(ntex::util::Bytes::from(out))
    }
    CompressionEncoding::Zstd => compress_zstd_tls(input),
    CompressionEncoding::Br => StreamEncoder::new(enc)?.finish_native(input),
  }
}

crate::fwd_methods! {
  async fn maybe_offload<T: Send + 'static>(offload: bool, f: impl FnOnce() -> T + Send + 'static) -> io::Result<T> { if offload && let Ok(h) = tokio::runtime::Handle::try_current() { return h.spawn_blocking(f).await.map_err(io::Error::other); } Ok(f()) }
  pub fn compress_bytes(enc: CompressionEncoding, input: &[u8]) -> io::Result<Vec<u8>> { compress_bytes_native(enc, input).map(|b| b.to_vec()) }
  pub async fn compress_bytes_offload_native<B: AsRef<[u8]> + Send + 'static>(enc: CompressionEncoding, input: B, offload_threshold: usize) -> io::Result<ntex::util::Bytes> { maybe_offload(input.as_ref().len() >= offload_threshold, move || compress_bytes_native(enc, input.as_ref())).await? }
  pub async fn compress_bytes_offload(enc: CompressionEncoding, input: Bytes, offload_threshold: usize) -> io::Result<Bytes> { compress_bytes_offload_native(enc, input, offload_threshold).await.map(native_to_bytes) }
}

enum ChunkBatch<B> {
  Empty,
  Single(B),
  Multi(Vec<u8>),
}
impl<B: AsRef<[u8]>> ChunkBatch<B> {
  fn len(&self) -> usize {
    match self {
      Self::Empty => 0,
      Self::Single(b) => b.as_ref().len(),
      Self::Multi(v) => v.len(),
    }
  }
  fn as_slice(&self) -> &[u8] {
    match self {
      Self::Empty => &[],
      Self::Single(b) => b.as_ref(),
      Self::Multi(v) => v.as_slice(),
    }
  }
  fn push(&mut self, chunk: B) {
    if chunk.as_ref().is_empty() {
      return;
    }
    match self {
      Self::Empty => *self = Self::Single(chunk),
      Self::Single(first) => {
        let (f, c) = (first.as_ref(), chunk.as_ref());
        let mut v = Vec::with_capacity(f.len().saturating_add(c.len()));
        v.extend_from_slice(f);
        v.extend_from_slice(c);
        *self = Self::Multi(v);
      }
      Self::Multi(v) => v.extend_from_slice(chunk.as_ref()),
    }
  }
}

pub fn compress_stream_native<B, E, S>(enc: CompressionEncoding, inp: S, offload_threshold: usize, map_err: fn(io::Error) -> E) -> Pin<Box<dyn Stream<Item = Result<ntex::util::Bytes, E>> + Send>>
where
  B: AsRef<[u8]> + Send + 'static,
  E: Send + 'static,
  S: Stream<Item = Result<B, E>> + Send + Unpin + 'static,
{
  Box::pin(stream::unfold(Some((inp, None::<StreamEncoder>, 0usize)), move |st| async move {
    let (mut inp, mut enc_state, mut total_in) = st?;
    loop {
      let (mut batch, mut eof) = (ChunkBatch::Empty, false);
      match inp.next().await {
        Some(Ok(c)) if c.as_ref().is_empty() => continue,
        Some(Ok(c)) => {
          batch.push(c);
          while batch.len() < offload_threshold {
            match futures_util::FutureExt::now_or_never(inp.next()) {
              Some(Some(Ok(m))) => batch.push(m),
              Some(Some(Err(e))) => return Some((Err(e), None)),
              Some(None) => {
                eof = true;
                break;
              }
              None => break,
            }
          }
          total_in = total_in.saturating_add(batch.len());
        }
        Some(Err(e)) => return Some((Err(e), None)),
        None => eof = true,
      }
      let offload = batch.len() >= offload_threshold || (eof && total_in >= offload_threshold);
      let step = maybe_offload(offload, move || {
        let data = batch.as_slice();
        let mut e = match enc_state {
          Some(e) => e,
          None => match StreamEncoder::new(enc) {
            Ok(e) => e,
            Err(err) => return (None, Err(err)),
          },
        };
        if eof {
          (None, e.finish_native(data))
        } else if data.is_empty() {
          (Some(e), Ok(ntex::util::Bytes::new()))
        } else {
          match e.push_native(data) {
            Ok(v) => (Some(e), Ok(v)),
            Err(err) => (None, Err(err)),
          }
        }
      })
      .await;
      let (next_state, res) = match step {
        Ok(v) => v,
        Err(e) => return Some((Err(map_err(e)), None)),
      };
      enc_state = next_state;
      match res {
        Ok(v) if eof => return (!v.is_empty()).then(|| (Ok(v), None)),
        Ok(v) if !v.is_empty() => return Some((Ok(v), Some((inp, enc_state, total_in)))),
        Ok(_) => {}
        Err(err) => return Some((Err(map_err(err)), None)),
      }
    }
  }))
}

pub fn compress_stream<E, S>(enc: CompressionEncoding, inp: S, offload_threshold: usize, map_err: fn(io::Error) -> E) -> Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>
where
  E: Send + 'static,
  S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
{
  Box::pin(compress_stream_native(enc, inp, offload_threshold, map_err).map(|r| r.map(native_to_bytes)))
}
