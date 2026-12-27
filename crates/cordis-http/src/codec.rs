use std::cell::RefCell;
use std::io::{self, Write};
use std::pin::Pin;

use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};

use crate::body::{ChunkBatch, CompressionEncoding, HttpResponse, NativeBytesWriter, ResponseBody, native_to_bytes};
use crate::error::HttpError;

const DECOMPRESS_OFFLOAD_THRESHOLD: usize = 8 * 1024;
const INLINE_DECOMPRESS_BUDGET_LIMIT: usize = 64 * 1024;
const INLINE_OFFLOAD_SENTINEL: &str = "__cordis_inline_offload__";
const MAX_DECOMPRESS_PREALLOC: usize = 256 * 1024;
const ZSTD_WINDOW_LOG_MAX: u32 = 23;
const MAX_DECOMPRESS_FRAMES: usize = 64;
const MAX_EMPTY_DECOMPRESS_FRAMES: usize = 8;
const STREAM_DEC_POOL_CAP: usize = 8;
fn dec_err(e: impl std::fmt::Display) -> HttpError {
  HttpError::decode_error(format!("decompress: {e}"))
}

fn new_raw_zstd_decoder() -> Result<zstd::stream::raw::Decoder<'static>, HttpError> {
  let mut dec = zstd::stream::raw::Decoder::new().map_err(dec_err)?;
  dec.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(ZSTD_WINDOW_LOG_MAX)).map_err(dec_err)?;
  Ok(dec)
}

fn record_frame(frames: &mut usize, empty_frames: &mut usize, frame_out: usize) -> Result<(), HttpError> {
  *frames += 1;
  ensure!(*frames <= MAX_DECOMPRESS_FRAMES, HttpError::decode_error("decompress: exceeded maximum frame count"));
  if frame_out == 0 {
    *empty_frames += 1;
    ensure!(*empty_frames <= MAX_EMPTY_DECOMPRESS_FRAMES, HttpError::decode_error("decompress: exceeded maximum empty frame count"));
  }
  Ok(())
}

macro_rules! with_tls_slot {
  ($name:ident: $ty:ty, init: $init:expr, reset: |$d:ident| $reset:expr, |$v:ident, $slot:ident| $body:expr) => {{
    thread_local! { static $name: RefCell<Option<$ty>> = const { RefCell::new(None) }; }
    $name.with(|cell| {
      let mut $slot = cell.borrow_mut();
      let $v = match $slot.as_mut() {
        Some($d) => {
          $reset;
          $d
        }
        None => $slot.insert($init),
      };
      $body
    })
  }};
}

struct SyncPool<T>(std::sync::Mutex<Vec<T>>);
impl<T> SyncPool<T> {
  const fn new() -> Self {
    Self(std::sync::Mutex::new(Vec::new()))
  }

  fn take(&self) -> Option<T> {
    self.0.lock().ok().and_then(|mut p| p.pop())
  }

  fn put(&self, item: T) {
    if let Ok(mut p) = self.0.lock()
      && p.len() < STREAM_DEC_POOL_CAP
    {
      p.push(item);
    }
  }
}

static GZ_STREAM_POOL: SyncPool<flate2::Decompress> = SyncPool::new();
static ZSTD_STREAM_POOL: SyncPool<zstd::stream::raw::Decoder<'static>> = SyncPool::new();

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

  fn add_input(&mut self, n: usize) -> Result<(), HttpError> {
    self.comp_in = self.comp_in.saturating_add(n);
    ensure!(!self.max_body.is_some_and(|m| self.comp_in > m), HttpError::decode_error("compressed body exceeded max_body_bytes"));
    self.recompute()
  }

  fn consume(&mut self, n: usize) -> Result<(), HttpError> {
    if let Some(rem) = self.rem {
      ensure!(n <= rem, HttpError::decode_error(self.reason));
      self.rem = Some(rem - n);
    }
    self.dec_out = self.dec_out.saturating_add(n);
    Ok(())
  }

  fn recompute(&mut self) -> Result<(), HttpError> {
    let rc = self.max_ratio.map(|r| self.comp_in.max(1).saturating_mul(r).max(64 * 1024));
    let (cap, reason) = match (self.max_body, rc) {
      (Some(m), Some(r)) if m <= r => (Some(m), "decompressed body exceeded max_body_bytes"),
      (_, Some(r)) => (Some(r), "decompressed body exceeded safety ratio"),
      (Some(m), None) => (Some(m), "decompressed body exceeded max_body_bytes"),
      (None, None) => (None, ""),
    };
    self.reason = reason;
    self.rem = match cap {
      Some(c) if self.dec_out > c => return Err(HttpError::decode_error(reason)),
      Some(c) => Some(c - self.dec_out),
      None => None,
    };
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

  fn set(&mut self, b: Budget) {
    (self.rem, self.reason, self.exceeded) = (b.rem, b.reason, None)
  }

  fn map_err(&self, e: io::Error) -> HttpError {
    self.exceeded.map_or_else(|| dec_err(e), HttpError::decode_error)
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
        self.buf.reserve_exact(self.buf.capacity().max(256).saturating_mul(2).max(needed).min(self.buf.len().saturating_add(rem)) - self.buf.len());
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
#[inline(always)]
fn inflate_step(dec: &mut flate2::Decompress, inp: &[u8], out: &mut Vec<u8>, step_limit: Option<usize>, flush: flate2::FlushDecompress) -> Result<(flate2::Status, usize, usize), HttpError> {
  let (before_in, before_out) = (dec.total_in(), dec.total_out());
  let status = if let Some(limit) = step_limit.filter(|&l| out.capacity() > l) {
    let mut tmp = [0u8; 16 * 1024];
    let cap = limit.saturating_sub(out.len()).min(tmp.len());
    let st = dec.decompress(inp, &mut tmp[..cap], flush).map_err(dec_err)?;
    let w = (dec.total_out() - before_out) as usize;
    if w > 0 {
      out.extend_from_slice(&tmp[..w]);
    }
    st
  } else {
    dec.decompress_vec(inp, out, flush).map_err(dec_err)?
  };
  Ok((status, (dec.total_in() - before_in) as usize, (dec.total_out() - before_out) as usize))
}

#[inline(always)]
fn fill_fixed<const N: usize>(buf: &mut [u8; N], len: &mut usize, input: &[u8], pos: &mut usize) -> bool {
  let take = (N - *len).min(input.len() - *pos);
  buf[*len..*len + take].copy_from_slice(&input[*pos..*pos + take]);
  (*len, *pos) = (*len + take, *pos + take);
  *len == N
}

fn with_scratch_16k<R>(f: impl FnOnce(&mut [u8]) -> R) -> R {
  thread_local! { static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) }; }
  SCRATCH.with(|cell| {
    if let Ok(mut buf) = cell.try_borrow_mut() {
      if buf.len() < 16 * 1024 {
        buf.resize(16 * 1024, 0);
      }
      f(&mut buf[..16 * 1024])
    } else {
      let mut tmp = [0u8; 16 * 1024];
      f(&mut tmp)
    }
  })
}

fn zstd_run_chunk(
  dec: &mut zstd::stream::raw::Decoder<'static>, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, st: &mut ZstdFrameState, inline_cap: Option<usize>,
) -> Result<(usize, bool), HttpError> {
  use zstd::stream::raw::{InBuffer, Operation, OutBuffer};
  with_scratch_16k(|tmp| {
    let mut in_pos = 0usize;
    while in_pos < input.len() || st.in_frame {
      bail_if!(inline_cap.is_some_and(|ic| out.len() >= ic), Ok((in_pos, true)));
      let draining = in_pos >= input.len();
      let allow = b.rem.map_or(tmp.len(), |r| r.min(tmp.len())).min(inline_cap.map_or(tmp.len(), |ic| ic.saturating_sub(out.len())));
      let (mut ib, mut probe) = (InBuffer::around(if draining { &[] } else { &input[in_pos..] }), [0u8; 1]);
      let mut ob = OutBuffer::around(if allow == 0 { &mut probe[..] } else { &mut tmp[..allow] });
      let hint = dec.run(&mut ib, &mut ob).map_err(dec_err)?;
      let (consumed, written) = (ib.pos(), ob.pos());
      ensure!(!(allow == 0 && written > 0), HttpError::decode_error(b.reason));
      if written > 0 {
        b.consume(written)?;
        out.extend_from_slice(&tmp[..written]);
        st.frame_out += written;
      }
      in_pos += consumed;
      if hint == 0 {
        record_frame(&mut st.frames, &mut st.empty_frames, st.frame_out)?;
        (st.frame_out, st.in_frame) = (0, false);
        dec.reinit().map_err(dec_err)?;
        if draining {
          break;
        }
      } else if draining {
        if allow == 0 || written == 0 {
          break;
        }
      } else {
        st.in_frame = true;
        ensure!(!(allow == 0 && consumed == 0), HttpError::decode_error(b.reason));
        ensure!(!(consumed == 0 && written == 0), HttpError::decode_error("decompress: stalled zstd stream"));
      }
    }
    Ok((in_pos, false))
  })
}

fn inflate_into(dec: &mut flate2::Decompress, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, finish_on_eof: bool, inline_cap: Option<usize>) -> Result<(usize, bool, bool), HttpError> {
  let cap_limit = b.rem.map(|rem| out.len().saturating_add(rem));
  let step_limit = cap_limit.map_or(inline_cap, |l| Some(inline_cap.map_or(l, |ic| l.min(ic))));
  let mut in_pos = 0usize;
  loop {
    bail_if!(inline_cap.is_some_and(|ic| out.len() >= ic), Ok((in_pos, false, true)));
    if cap_limit.is_some_and(|limit| out.len() >= limit) {
      let (mut probe, flush) = ([0u8; 1], if finish_on_eof { flate2::FlushDecompress::Finish } else { flate2::FlushDecompress::None });
      loop {
        let (before_in, before_out) = (dec.total_in(), dec.total_out());
        let st = dec.decompress(&input[in_pos..], &mut probe, flush).map_err(dec_err)?;
        let consumed = (dec.total_in() - before_in) as usize;
        in_pos += consumed;
        ensure!(dec.total_out() == before_out, HttpError::decode_error(b.reason));
        bail_if!(st == flate2::Status::StreamEnd, Ok((in_pos, true, false)));
        bail_if!(!finish_on_eof && in_pos >= input.len(), Ok((in_pos, false, false)));
        ensure!(consumed > 0, HttpError::decode_error(if finish_on_eof { "decompress: truncated stream" } else { b.reason }));
      }
    }
    if out.len() == out.capacity() {
      let doubled = out.capacity().max(256).saturating_mul(2);
      match step_limit {
        Some(limit) => out.reserve_exact(doubled.min(limit).max(out.len() + 1).min(cap_limit.unwrap_or(usize::MAX)) - out.len()),
        None => out.reserve(doubled - out.len()),
      }
    }
    let (status, consumed, written) = inflate_step(dec, &input[in_pos..], out, step_limit, flate2::FlushDecompress::None)?;
    in_pos += consumed;
    if written > 0 {
      b.consume(written)?;
    }
    bail_if!(status == flate2::Status::StreamEnd, Ok((in_pos, true, false)));
    bail_if!(inline_cap.is_some_and(|ic| out.len() >= ic), Ok((in_pos, false, true)));
    if !finish_on_eof {
      bail_if!(consumed == 0 && written == 0 && (out.len() < out.capacity() || in_pos >= input.len()), Ok((in_pos, false, false)));
    } else if in_pos >= input.len() && out.len() < out.capacity() && cap_limit.is_none_or(|limit| out.len() < limit) {
      let (st2, c2, w2) = inflate_step(dec, &[], out, step_limit, flate2::FlushDecompress::Finish)?;
      in_pos += c2;
      if w2 > 0 {
        b.consume(w2)?;
      }
      bail_if!(st2 == flate2::Status::StreamEnd, Ok((in_pos, true, false)));
      ensure!(!(out.len() < out.capacity() && cap_limit.is_none_or(|limit| out.len() < limit)), HttpError::decode_error("decompress: truncated stream"));
    }
  }
}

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

  fn finish(&self) -> Result<(), HttpError> {
    if matches!(self.state, GzState::HeaderFixed { len: 0, .. }) { Ok(()) } else { Err(HttpError::decode_error("decompress: truncated gzip stream")) }
  }
  fn push_into(&mut self, dec: &mut flate2::Decompress, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, inline_cap: Option<usize>) -> Result<(usize, bool), HttpError> {
    let mut pos = 0usize;
    while pos < input.len() {
      match &mut self.state {
        GzState::HeaderFixed { buf, len } => {
          if fill_fixed(buf, len, input, &mut pos) {
            ensure!(buf[0] == 0x1f && buf[1] == 0x8b && buf[2] == 8, HttpError::decode_error("decompress: invalid gzip header"));
            ensure!((buf[3] & 0xe0) == 0, HttpError::decode_error("decompress: invalid gzip flags"));
            self.state = GzState::after_header(buf[3], 0);
          }
        }
        GzState::ExtraLen { buf, len, flg } => {
          let flg = *flg;
          if fill_fixed(buf, len, input, &mut pos) {
            let xlen = u16::from_le_bytes(*buf) as usize;
            self.state = if xlen > 0 { GzState::Skip { rem: xlen, flg, stage: 1 } } else { GzState::after_header(flg, 1) };
          }
        }
        GzState::Skip { rem, flg, stage } => {
          let (flg, stage, take) = (*flg, *stage, (*rem).min(input.len() - pos));
          (*rem, pos) = (*rem - take, pos + take);
          if *rem == 0 {
            self.state = GzState::after_header(flg, stage);
          }
        }
        GzState::SkipNul { flg, stage } => {
          let (flg, stage) = (*flg, *stage);
          match memchr::memchr(0, &input[pos..]) {
            Some(nul) => (pos, self.state) = (pos + nul + 1, GzState::after_header(flg, stage)),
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
          if fill_fixed(buf, len, input, &mut pos) {
            let (crc, isize) = (u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]), u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]));
            ensure!(self.crc.sum() == crc && self.crc.amount() == isize, HttpError::decode_error("decompress: corrupt gzip stream does not have a matching check value"));
            record_frame(&mut self.frames, &mut self.empty_frames, self.frame_out)?;
            dec.reset(false);
            (self.crc, self.frame_out, self.state) = (flate2::Crc::new(), 0, GzState::HeaderFixed { buf: [0; 10], len: 0 });
          }
        }
      }
    }
    Ok((pos, false))
  }
}

#[derive(Default)]
struct ZstdFrameState {
  in_frame: bool,
  frame_out: usize,
  frames: usize,
  empty_frames: usize,
}

struct PooledDec<T: 'static> {
  dec: Option<T>,
  pool: &'static SyncPool<T>,
  reset: fn(&mut T) -> bool,
}
impl<T: 'static> Drop for PooledDec<T> {
  fn drop(&mut self) {
    if let Some(mut d) = self.dec.take()
      && (self.reset)(&mut d)
    {
      self.pool.put(d);
    }
  }
}
impl<T: 'static> PooledDec<T> {
  fn acquire(pool: &'static SyncPool<T>, reset: fn(&mut T) -> bool, make: impl FnOnce() -> Result<T, HttpError>) -> Result<Self, HttpError> {
    Ok(Self {
      dec: Some(match pool.take().and_then(|mut d| reset(&mut d).then_some(d)) {
        Some(d) => d,
        None => make()?,
      }),
      pool,
      reset,
    })
  }

  fn get_mut(&mut self, make: impl FnOnce() -> Result<T, HttpError>) -> Result<&mut T, HttpError> {
    if self.dec.is_none() {
      self.dec = Some(make()?);
    }
    self.dec.as_mut().ok_or_else(|| HttpError::decode_error("decoder missing"))
  }
}

enum StreamDecoder {
  Gz(Box<(PooledDec<flate2::Decompress>, GzParser)>),
  DeflateInit(Option<u8>),
  Zlib(flate2::write::ZlibDecoder<LimWriter>),
  Raw(flate2::write::DeflateDecoder<LimWriter>),
  Br(Box<brotli::DecompressorWriter<LimWriter>>),
  Zstd(PooledDec<zstd::stream::raw::Decoder<'static>>, ZstdFrameState),
}
impl StreamDecoder {
  fn new(enc: CompressionEncoding) -> Result<Self, HttpError> {
    Ok(match enc {
      CompressionEncoding::Gzip => Self::Gz(Box::new((
        PooledDec::acquire(
          &GZ_STREAM_POOL,
          |d| {
            d.reset(false);
            true
          },
          || Ok(flate2::Decompress::new(false)),
        )?,
        GzParser::new(),
      ))),
      CompressionEncoding::Deflate => Self::DeflateInit(None),
      CompressionEncoding::Br => Self::Br(Box::new(brotli::DecompressorWriter::new(LimWriter::default(), 4096))),
      CompressionEncoding::Zstd => Self::Zstd(PooledDec::acquire(&ZSTD_STREAM_POOL, |d| zstd::stream::raw::Operation::reinit(d).is_ok(), new_raw_zstd_decoder)?, ZstdFrameState::default()),
    })
  }

  fn is_multi_frame(&self, has_more_input: bool) -> bool {
    let frames = match self {
      Self::Gz(g) => g.1.frames,
      Self::Zstd(_, st) => st.frames,
      _ => 0,
    };
    frames > 1 || (frames >= 1 && has_more_input)
  }

  fn map_fin(e: io::Error, b: Budget) -> HttpError {
    if e.kind() == io::ErrorKind::Other && !b.reason.is_empty() && e.to_string() == b.reason { HttpError::decode_error(b.reason) } else { dec_err(e) }
  }

  fn push_and_finish(mut self, inp: &[u8], b: &mut Budget) -> Result<Vec<u8>, HttpError> {
    let mut out = if inp.is_empty() { Vec::new() } else { self.push(inp, b, false)? };
    let fin = self.finish(b)?;
    bail_if!(out.is_empty(), Ok(fin));
    out.extend_from_slice(&fin);
    Ok(out)
  }

  fn write_flush<W: Write>(w: &mut W, first: Option<u8>, input: &[u8], b: &mut Budget, inner: fn(&mut W) -> &mut LimWriter, flush: bool) -> Result<Vec<u8>, HttpError> {
    inner(w).set(*b);
    first.map_or(Ok(()), |byte| w.write_all(&[byte])).and_then(|()| w.write_all(input)).and_then(|()| if flush { w.flush() } else { Ok(()) }).map_err(|e| inner(w).map_err(e))?;
    let out = std::mem::take(&mut inner(w).buf);
    b.consume(out.len())?;
    Ok(out)
  }

  fn push_framed(&mut self, input: &[u8], b: &mut Budget, inline_cap: Option<usize>) -> Result<(Vec<u8>, usize, bool), HttpError> {
    let cap = input.len().saturating_mul(4).min(b.rem.unwrap_or(usize::MAX)).min(inline_cap.unwrap_or(MAX_DECOMPRESS_PREALLOC)).min(MAX_DECOMPRESS_PREALLOC);
    let mut out = Vec::with_capacity(cap);
    let (consumed, hit_cap) = match self {
      Self::Gz(g) => g.1.push_into(g.0.get_mut(|| Ok(flate2::Decompress::new(false)))?, input, b, &mut out, inline_cap)?,
      Self::Zstd(p, st) => zstd_run_chunk(p.get_mut(new_raw_zstd_decoder)?, input, b, &mut out, st, inline_cap)?,
      _ => unreachable!(),
    };
    Ok((out, consumed, hit_cap))
  }

  fn push_inline_bounded(&mut self, input: &[u8], b: &mut Budget, inline_cap: usize) -> Result<(Vec<u8>, usize, bool), HttpError> {
    bail_if!(input.is_empty(), Ok((Vec::new(), 0, false)));
    bail_if!(matches!(self, Self::Gz(_) | Self::Zstd(..)), self.push_framed(input, b, Some(inline_cap)));
    let (mut out, mut pos) = (Vec::new(), 0usize);
    while pos < input.len() {
      let end = (pos + 256).min(input.len());
      out.extend_from_slice(&self.push(&input[pos..end], b, true)?);
      pos = end;
      bail_if!(out.len() >= inline_cap && pos < input.len(), Ok((out, pos, true)));
    }
    Ok((out, pos, false))
  }

  fn init_deflate(first: Option<u8>, input: &[u8], b: &mut Budget, flush: bool, finish: bool) -> Result<(Self, Vec<u8>), HttpError> {
    let (mut z, mut zb) = (flate2::write::ZlibDecoder::new(LimWriter::default()), *b);
    if let Ok(out) = Self::write_flush(&mut z, first, input, &mut zb, flate2::write::ZlibDecoder::get_mut, flush) {
      if !finish {
        *b = zb;
        return Ok((Self::Zlib(z), out));
      }
      if let Ok(w) = z.finish()
        && zb.consume(w.buf.len()).is_ok()
      {
        *b = zb;
        return Ok((Self::DeflateInit(None), w.buf));
      }
    } else if let Some(reason) = z.get_ref().exceeded {
      return Err(HttpError::decode_error(reason));
    }
    let mut r = flate2::write::DeflateDecoder::new(LimWriter::default());
    let out = Self::write_flush(&mut r, first, input, b, flate2::write::DeflateDecoder::get_mut, flush)?;
    if finish {
      r.get_mut().set(*b);
      let fin = r.finish().map(|w| w.buf).map_err(|e| Self::map_fin(e, *b))?;
      b.consume(fin.len())?;
      return Ok((Self::DeflateInit(None), fin));
    }
    Ok((Self::Raw(r), out))
  }
  fn push(&mut self, input: &[u8], b: &mut Budget, flush: bool) -> Result<Vec<u8>, HttpError> {
    bail_if!(input.is_empty(), Ok(Vec::new()));
    match self {
      Self::Gz(_) | Self::Zstd(..) => self.push_framed(input, b, None).map(|(out, _, _)| out),
      Self::DeflateInit(first) => {
        if first.is_none() && input.len() == 1 {
          *first = Some(input[0]);
          return Ok(Vec::new());
        }
        let (next, out) = Self::init_deflate(*first, input, b, flush, false)?;
        *self = next;
        Ok(out)
      }
      Self::Zlib(d) => Self::write_flush(d, None, input, b, flate2::write::ZlibDecoder::get_mut, flush),
      Self::Raw(d) => Self::write_flush(d, None, input, b, flate2::write::DeflateDecoder::get_mut, flush),
      Self::Br(d) => Self::write_flush(d.as_mut(), None, input, b, brotli::DecompressorWriter::get_mut, flush),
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
      Self::DeflateInit(Some(byte)) => Self::init_deflate(Some(byte), &[], b, false, true).map(|(_, out)| out),
      Self::Gz(g) => g.1.finish().map(|()| Vec::new()),
      Self::Zlib(mut d) => fin!(d),
      Self::Raw(mut d) => fin!(d),
      Self::Br(mut d) => {
        d.get_mut().set(*b);
        let out = d.into_inner().map(|w| w.buf).map_err(|w| HttpError::decode_error(w.exceeded.unwrap_or("decompress: brotli truncated")))?;
        b.consume(out.len())?;
        Ok(out)
      }
      Self::Zstd(mut p, mut st) => {
        let mut out = Vec::new();
        if st.in_frame {
          zstd_run_chunk(p.get_mut(new_raw_zstd_decoder)?, &[], b, &mut out, &mut st, None)?;
        }
        ensure!(!st.in_frame, HttpError::decode_error("decompress: incomplete zstd frame"));
        Ok(out)
      }
    }
  }
}
#[inline]
fn looks_like_zlib(d: &[u8]) -> bool {
  d.len() >= 2 && (d[0] & 0x0F) == 8 && (d[0] >> 4) <= 7 && u16::from_be_bytes([d[0], d[1]]).is_multiple_of(31)
}

#[inline]
fn gzip_isize_hint(data: &[u8]) -> usize {
  u32::from_le_bytes([data[data.len() - 4], data[data.len() - 3], data[data.len() - 2], data[data.len() - 1]]) as usize
}

fn decompress_hint(enc: CompressionEncoding, data: &[u8], b: Budget) -> usize {
  let raw = if enc == CompressionEncoding::Gzip && data.len() >= 18 {
    let h = gzip_isize_hint(data);
    if h > 0 { h } else { data.len().saturating_mul(4) }
  } else {
    data.len().saturating_mul(4)
  };
  raw.min(b.rem.unwrap_or(usize::MAX)).min(MAX_DECOMPRESS_PREALLOC)
}

fn with_tls_decompress<R>(zlib_header: bool, f: impl FnOnce(&mut flate2::Decompress) -> R) -> R {
  with_tls_slot!(TLS_DEC: flate2::Decompress, init: flate2::Decompress::new(zlib_header), reset: |d| d.reset(zlib_header), |dec, _s| f(dec))
}

fn inflate_with_tls(input: &[u8], zlib_header: bool, mut b: Budget, out: &mut Vec<u8>) -> Result<usize, HttpError> {
  with_tls_decompress(zlib_header, |dec| inflate_into(dec, input, &mut b, out, true, None).map(|(c, _, _)| c))
}

fn exceeds_inline_expansion_hint(enc: CompressionEncoding, data: &[u8]) -> bool {
  match enc {
    CompressionEncoding::Zstd => matches!(zstd::zstd_safe::get_frame_content_size(data), Ok(Some(sz)) if sz > INLINE_DECOMPRESS_BUDGET_LIMIT as u64),
    CompressionEncoding::Gzip if data.len() >= 18 => gzip_isize_hint(data) > INLINE_DECOMPRESS_BUDGET_LIMIT,
    _ => false,
  }
}

fn decompress_zstd_tls_single(data: &[u8], b: Budget) -> Option<Result<Vec<u8>, HttpError>> {
  bail_if!(zstd::zstd_safe::find_frame_compressed_size(data).ok()? != data.len(), None);
  let content_size = zstd::zstd_safe::get_frame_content_size(data).ok()??;
  bail_if!(b.rem.is_some_and(|rem| content_size > rem as u64), Some(Err(HttpError::decode_error(b.reason))));
  let target_len = usize::try_from(content_size).ok().filter(|&n| n <= MAX_DECOMPRESS_PREALLOC)?;
  Some(with_tls_slot!(
    TLS_ZSTD_DEC: zstd::bulk::Decompressor<'static>,
    init: {
      let mut d = zstd::bulk::Decompressor::new().map_err(dec_err)?;
      d.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(ZSTD_WINDOW_LOG_MAX)).map_err(dec_err)?;
      d
    },
    reset: |_d| {},
    |dec, _s| {
      let mut out = Vec::new();
      out.try_reserve_exact(target_len).map_err(dec_err)?;
      dec.decompress_to_buffer(data, &mut out).map_err(dec_err)?;
      Ok(out)
    }
  ))
}

fn decompress_zstd_tls_stream(data: &[u8], mut b: Budget, cap: usize) -> Result<Vec<u8>, HttpError> {
  use zstd::stream::raw::Operation;
  with_tls_slot!(
    TLS_ZSTD_STREAM: zstd::stream::raw::Decoder<'static>,
    init: new_raw_zstd_decoder()?,
    reset: |d| if d.reinit().is_err() {
      *d = new_raw_zstd_decoder()?;
    },
    |dec, slot| {
      let (mut out, mut st) = (Vec::with_capacity(cap), ZstdFrameState::default());
      let res = zstd_run_chunk(dec, data, &mut b, &mut out, &mut st, None).and_then(|_| {
        if st.in_frame {
          Err(HttpError::decode_error("decompress: incomplete zstd frame"))
        } else {
          Ok(())
        }
      });
      if res.is_err() && dec.reinit().is_err() {
        *slot = None;
      }
      res.map(|()| out)
    }
  )
}

fn decompress_bytes_with_budget(enc: CompressionEncoding, data: &[u8], mut b: Budget) -> Result<Vec<u8>, HttpError> {
  let cap = decompress_hint(enc, data, b);
  match enc {
    CompressionEncoding::Gzip => with_tls_decompress(false, |dec| {
      let (mut out, mut parser) = (Vec::with_capacity(cap), GzParser::new());
      parser.push_into(dec, data, &mut b, &mut out, None)?;
      parser.finish()?;
      Ok(out)
    }),
    CompressionEncoding::Deflate => {
      let mut out = Vec::with_capacity(cap);
      if looks_like_zlib(data) {
        match inflate_with_tls(data, true, b, &mut out) {
          Ok(_) => Ok(out),
          Err(e) if !b.reason.is_empty() && e.message() == b.reason => Err(e),
          Err(zlib_err) => {
            out.clear();
            inflate_with_tls(data, false, b, &mut out).map(|_| out).map_err(|_| zlib_err)
          }
        }
      } else {
        inflate_with_tls(data, false, b, &mut out).map(|_| out)
      }
    }
    CompressionEncoding::Br => {
      let mut w = LimWriter::with_capacity(cap);
      w.set(b);
      let mut d = brotli::DecompressorWriter::new(w, 4096);
      d.write_all(data).map_err(|e| d.get_ref().map_err(e))?;
      d.into_inner().map(|w| w.buf).map_err(|w| HttpError::decode_error(w.exceeded.unwrap_or("decompress: brotli truncated")))
    }
    CompressionEncoding::Zstd => decompress_zstd_tls_single(data, b).unwrap_or_else(|| decompress_zstd_tls_stream(data, b, cap)),
  }
}

pub fn decompress_bytes(enc: CompressionEncoding, data: &[u8], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Vec<u8>, HttpError> {
  bail_if!(data.is_empty(), Ok(Vec::new()));
  ensure!(!max_body.is_some_and(|m| data.len() > m), HttpError::decode_error("compressed body exceeded max_body_bytes"));
  decompress_bytes_with_budget(enc, data, Budget::compute(max_body, max_ratio, data.len(), 0)?)
}

pub async fn decompress_bytes_layers(raw: Bytes, layers: Vec<CompressionEncoding>, max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Bytes, HttpError> {
  bail_if!(raw.is_empty() || layers.is_empty(), Ok(raw));
  ensure!(!max_body.is_some_and(|m| raw.len() > m), HttpError::decode_error("compressed body exceeded max_body_bytes"));
  let budget = Budget::compute(max_body, max_ratio, raw.len(), 0)?;
  let mut offload = layers.len() > 1 || raw.len() >= DECOMPRESS_OFFLOAD_THRESHOLD || exceeds_inline_expansion_hint(layers[0], raw.as_ref());
  if !offload {
    let use_probe = !budget.rem.is_some_and(|r| r <= INLINE_DECOMPRESS_BUDGET_LIMIT);
    let inline_budget = if use_probe {
      Budget { max_body: Some(INLINE_DECOMPRESS_BUDGET_LIMIT), max_ratio: None, comp_in: raw.len(), dec_out: 0, rem: Some(INLINE_DECOMPRESS_BUDGET_LIMIT), reason: INLINE_OFFLOAD_SENTINEL }
    } else {
      budget
    };
    match decompress_bytes_with_budget(layers[0], raw.as_ref(), inline_budget) {
      Ok(buf) => return Ok(Bytes::from(buf)),
      Err(e) if use_probe && e.message() == INLINE_OFFLOAD_SENTINEL => offload = true,
      Err(e) => return Err(e),
    }
  }
  maybe_offload(offload, move || {
    let (mut buf, mut first) = (Vec::new(), true);
    for &enc in layers.iter().rev() {
      let input = if first { raw.as_ref() } else { buf.as_slice() };
      first = false;
      if input.is_empty() {
        buf.clear();
        break;
      }
      buf = decompress_bytes_with_budget(enc, input, budget)?;
    }
    Ok(Bytes::from(buf))
  })
  .await
  .map_err(|e| HttpError::decode_error(format!("decompress task failed: {e}")))?
}

pub type BoxCodecStream<E> = Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>;

pub fn decompress_stream<E, S>(inp: S, encs: &[CompressionEncoding], max_body: Option<usize>, max_ratio: Option<usize>, map_err: fn(HttpError) -> E) -> Result<BoxCodecStream<E>, E>
where
  E: Send + 'static,
  S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
{
  if encs.is_empty() {
    return Ok(Box::pin(inp));
  }
  let layers: Vec<(StreamDecoder, Budget)> =
    encs.iter().rev().copied().map(|enc| Ok((StreamDecoder::new(enc)?, Budget::compute(max_body, max_ratio, 0, 0)?))).collect::<Result<_, HttpError>>().map_err(map_err)?;
  Ok(Box::pin(stream::unfold(Some((inp, layers, 0usize, Bytes::new())), move |state| async move {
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
                return Some((Err(map_err(e)), None));
              }
            }
            (c, false)
          }
          Some(Err(e)) => return Some((Err(e), None)),
          None => (Bytes::new(), true),
        }
      };
      bail_if!(eof && comp_in == 0, None);
      let offload = layers.len() > 1
        || chunk.len() >= DECOMPRESS_OFFLOAD_THRESHOLD
        || layers.iter().any(|(_, b)| b.dec_out >= INLINE_DECOMPRESS_BUDGET_LIMIT)
        || (eof && comp_in >= DECOMPRESS_OFFLOAD_THRESHOLD)
        || layers.iter().any(|(d, _)| d.is_multi_frame(!chunk.is_empty()));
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
          Err(e) => return Some((Err(map_err(e)), None)),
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
        Err(e) => return Some((Err(map_err(e)), None)),
      };
      layers = next_ls;
      if cur.is_empty() {
        bail_if!(eof, None);
        continue;
      }
      return Some((Ok(Bytes::from(cur)), (!eof).then_some((raw, layers, comp_in, pending))));
    }
  })))
}
pub(crate) fn wrap_response(mut resp: HttpResponse, encs: &[CompressionEncoding], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<HttpResponse, HttpError> {
  ensure!(encs.len() <= 4, HttpError::decode_error("too many stacked content-encoding layers"));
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
        Budget::compute(max_body, max_ratio, buf.len(), 0).and_then(|real_b| {
          let use_probe = !real_b.rem.is_some_and(|r| r <= INLINE_DECOMPRESS_BUDGET_LIMIT);
          let b = if use_probe {
            Budget { max_body: Some(INLINE_DECOMPRESS_BUDGET_LIMIT), max_ratio: None, comp_in: buf.len(), dec_out: 0, rem: Some(INLINE_DECOMPRESS_BUDGET_LIMIT), reason: INLINE_OFFLOAD_SENTINEL }
          } else {
            real_b
          };
          match decompress_bytes_with_budget(enc, &buf, b) {
            Ok(out) => Budget::compute(max_body, max_ratio, buf.len(), out.len()).map(|_| out),
            Err(e) if use_probe && e.message() == INLINE_OFFLOAD_SENTINEL => {
              needs_offload = true;
              Ok(Vec::new())
            }
            Err(e) => Err(e),
          }
        })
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
  resp.body = ResponseBody::from_stream(decompress_stream(resp.body.into_stream(), encs, max_body, max_ratio, std::convert::identity)?).with_max_body_bytes(max_body);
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
  let mut run = |comp: &mut flate2::Compress| {
    let mut in_pos = 0usize;
    loop {
      if out.len() == out.capacity() {
        out.reserve(out.capacity().max(256));
      }
      let before_in = comp.total_in();
      let flush = if in_pos >= input.len() { flate2::FlushCompress::Finish } else { flate2::FlushCompress::None };
      let status = comp.compress_vec(&input[in_pos..], out, flush).map_err(io::Error::other)?;
      in_pos += (comp.total_in() - before_in) as usize;
      bail_if!(status == flate2::Status::StreamEnd, Ok(()));
    }
  };
  if zlib_header {
    with_tls_slot!(TLS_COMP_ZLIB: flate2::Compress, init: flate2::Compress::new(flate2::Compression::default(), true), reset: |c| c.reset(), |c, _s| run(c))
  } else {
    with_tls_slot!(TLS_COMP_RAW: flate2::Compress, init: flate2::Compress::new(flate2::Compression::default(), false), reset: |c| c.reset(), |c, _s| run(c))
  }
}

fn compress_zstd_tls(input: &[u8]) -> io::Result<ntex::util::Bytes> {
  with_tls_slot!(
    TLS_ZSTD_COMP: zstd::bulk::Compressor<'static>,
    init: zstd::bulk::Compressor::new(zstd::DEFAULT_COMPRESSION_LEVEL)?,
    reset: |_c| {},
    |comp, _s| {
      let mut out = Vec::with_capacity(zstd::zstd_safe::compress_bound(input.len()));
      comp.compress_to_buffer(input, &mut out)?;
      Ok(ntex::util::Bytes::from(out))
    }
  )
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

async fn maybe_offload<T: Send + 'static>(offload: bool, f: impl FnOnce() -> T + Send + 'static) -> io::Result<T> {
  if offload && let Ok(h) = tokio::runtime::Handle::try_current() { h.spawn_blocking(f).await.map_err(io::Error::other) } else { Ok(f()) }
}

pub fn compress_bytes(enc: CompressionEncoding, input: &[u8]) -> io::Result<Vec<u8>> {
  compress_bytes_native(enc, input).map(|b| b.to_vec())
}

pub async fn compress_bytes_offload_native<B: AsRef<[u8]> + Send + 'static>(enc: CompressionEncoding, input: B, offload_threshold: usize) -> io::Result<ntex::util::Bytes> {
  maybe_offload(input.as_ref().len() >= offload_threshold, move || compress_bytes_native(enc, input.as_ref())).await?
}

pub async fn compress_bytes_offload(enc: CompressionEncoding, input: Bytes, offload_threshold: usize) -> io::Result<Bytes> {
  compress_bytes_offload_native(enc, input, offload_threshold).await.map(native_to_bytes)
}

pub fn compress_stream<E: Send + 'static, S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static>(
  enc: CompressionEncoding, inp: S, offload_threshold: usize, map_err: fn(io::Error) -> E,
) -> Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>> {
  Box::pin(compress_stream_native(enc, inp, offload_threshold, map_err).map(|r| r.map(native_to_bytes)))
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
