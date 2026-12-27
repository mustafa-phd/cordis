use crate::body::{ChunkBatch, CompressionEncoding, HttpResponse, NativeBytesWriter, ResponseBody, native_to_bytes};
use crate::error::HttpError;
use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};
use std::{
  cell::RefCell,
  io::{self, Write},
  pin::Pin,
  sync::Mutex,
};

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
fn task_err(e: impl std::fmt::Display) -> HttpError {
  HttpError::decode_error(format!("decompress task failed: {e}"))
}
fn new_raw_zstd_decoder() -> Result<zstd::stream::raw::Decoder<'static>, HttpError> {
  let mut dec = zstd::stream::raw::Decoder::new().map_err(dec_err)?;
  dec.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(ZSTD_WINDOW_LOG_MAX)).map_err(dec_err)?;
  Ok(dec)
}
fn record_frame(frames: &mut usize, empty_frames: &mut usize, frame_out: usize) -> Result<(), HttpError> {
  (*frames, *empty_frames) = (*frames + 1, *empty_frames + usize::from(frame_out == 0));
  ensure!(*frames <= MAX_DECOMPRESS_FRAMES, HttpError::decode_error("decompress: exceeded maximum frame count"));
  ensure!(*empty_frames <= MAX_EMPTY_DECOMPRESS_FRAMES, HttpError::decode_error("decompress: exceeded maximum empty frame count"));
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
static GZ_STREAM_POOL: Mutex<Vec<flate2::Decompress>> = Mutex::new(Vec::new());
static ZSTD_STREAM_POOL: Mutex<Vec<zstd::stream::raw::Decoder<'static>>> = Mutex::new(Vec::new());
struct PooledDec<T: 'static>(Option<T>, &'static Mutex<Vec<T>>, fn(&mut T) -> bool);
impl<T: 'static> Drop for PooledDec<T> {
  fn drop(&mut self) {
    if let Some(mut d) = self.0.take()
      && (self.2)(&mut d)
      && let Ok(mut p) = self.1.lock()
      && p.len() < STREAM_DEC_POOL_CAP
    {
      p.push(d);
    }
  }
}
impl<T: 'static> PooledDec<T> {
  fn acquire(pool: &'static Mutex<Vec<T>>, reset: fn(&mut T) -> bool, make: impl FnOnce() -> Result<T, HttpError>) -> Result<Self, HttpError> {
    let reused = pool.lock().ok().and_then(|mut p| p.pop()).and_then(|mut d| reset(&mut d).then_some(d));
    Ok(Self(Some(reused.map_or_else(make, Ok)?), pool, reset))
  }
  fn get_mut(&mut self) -> Result<&mut T, HttpError> {
    self.0.as_mut().ok_or_else(|| HttpError::decode_error("decoder missing"))
  }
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
    b.recompute().map(|()| b)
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
    let (cap, reason) = match (self.max_body, self.max_ratio.map(|r| self.comp_in.max(1).saturating_mul(r).max(64 * 1024))) {
      (Some(m), Some(r)) if m <= r => (Some(m), "decompressed body exceeded max_body_bytes"),
      (_, Some(r)) => (Some(r), "decompressed body exceeded safety ratio"),
      (Some(m), None) => (Some(m), "decompressed body exceeded max_body_bytes"),
      (None, None) => (None, ""),
    };
    (self.reason, self.rem) = (reason, cap.map(|c| c.checked_sub(self.dec_out).ok_or_else(|| HttpError::decode_error(reason))).transpose()?);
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
      bail_if!(data.len() > rem, (self.exceeded = Some(self.reason), Err(io::Error::other(self.reason))).1);
      let needed = self.buf.len().saturating_add(data.len());
      if needed > self.buf.capacity() {
        self.buf.reserve_exact(self.buf.capacity().max(256).saturating_mul(2).max(needed).min(self.buf.len().saturating_add(rem)) - self.buf.len());
      }
      self.rem = Some(rem - data.len());
    }
    (self.buf.extend_from_slice(data), Ok(data.len())).1
  }
  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

#[derive(Clone, Copy)]
enum GzState {
  Header,
  ExtraLen(u8),
  Skip(usize, u8, u8),
  SkipNul(u8, u8),
  Body,
  Trailer,
}
impl GzState {
  fn after_header(flg: u8, stage: u8) -> Self {
    match (stage, flg) {
      (0, f) if (f & 0x04) != 0 => Self::ExtraLen(f),
      (0..=1, f) if (f & 0x08) != 0 => Self::SkipNul(f, 2),
      (0..=2, f) if (f & 0x10) != 0 => Self::SkipNul(f, 3),
      (0..=3, f) if (f & 0x02) != 0 => Self::Skip(2, 0, 4),
      _ => Self::Body,
    }
  }
}

#[inline(always)]
fn inflate_step(dec: &mut flate2::Decompress, inp: &[u8], out: &mut Vec<u8>, step_limit: Option<usize>, flush: flate2::FlushDecompress) -> Result<(flate2::Status, usize, usize), HttpError> {
  let (bi, bo) = (dec.total_in(), dec.total_out());
  let st = if let Some(limit) = step_limit.filter(|&l| out.capacity() > l) {
    let mut tmp = [0u8; 16 * 1024];
    let st = dec.decompress(inp, &mut tmp[..limit.saturating_sub(out.len()).min(16 * 1024)], flush).map_err(dec_err)?;
    let w = (dec.total_out() - bo) as usize;
    if w > 0 {
      out.extend_from_slice(&tmp[..w]);
    }
    st
  } else {
    dec.decompress_vec(inp, out, flush).map_err(dec_err)?
  };
  Ok((st, (dec.total_in() - bi) as usize, (dec.total_out() - bo) as usize))
}

fn zstd_run_chunk(
  dec: &mut zstd::stream::raw::Decoder<'static>, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, st: &mut ZstdFrameState, inline_cap: Option<usize>,
) -> Result<(usize, bool), HttpError> {
  use zstd::stream::raw::{InBuffer, Operation, OutBuffer};
  let (mut tmp, mut in_pos) = ([0u8; 16 * 1024], 0usize);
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
      ensure!(allow > 0 || consumed > 0, HttpError::decode_error(b.reason));
      ensure!(consumed > 0 || written > 0, HttpError::decode_error("decompress: stalled zstd stream"));
    }
  }
  Ok((in_pos, false))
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
        let (bi, bo) = (dec.total_in(), dec.total_out());
        let st = dec.decompress(&input[in_pos..], &mut probe, flush).map_err(dec_err)?;
        let consumed = (dec.total_in() - bi) as usize;
        in_pos += consumed;
        ensure!(dec.total_out() == bo, HttpError::decode_error(b.reason));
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
    b.consume(written)?;
    bail_if!(status == flate2::Status::StreamEnd, Ok((in_pos, true, false)));
    bail_if!(inline_cap.is_some_and(|ic| out.len() >= ic), Ok((in_pos, false, true)));
    if !finish_on_eof {
      bail_if!(consumed == 0 && written == 0 && (out.len() < out.capacity() || in_pos >= input.len()), Ok((in_pos, false, false)));
    } else if in_pos >= input.len() && out.len() < out.capacity() && cap_limit.is_none_or(|limit| out.len() < limit) {
      let (st2, c2, w2) = inflate_step(dec, &[], out, step_limit, flate2::FlushDecompress::Finish)?;
      in_pos += c2;
      b.consume(w2)?;
      bail_if!(st2 == flate2::Status::StreamEnd, Ok((in_pos, true, false)));
      ensure!(!(out.len() < out.capacity() && cap_limit.is_none_or(|limit| out.len() < limit)), HttpError::decode_error("decompress: truncated stream"));
    }
  }
}

struct GzParser {
  crc: flate2::Crc,
  state: GzState,
  buf: [u8; 10],
  len: u8,
  frame_out: usize,
  frames: usize,
  empty_frames: usize,
}
impl GzParser {
  fn new() -> Self {
    Self { crc: flate2::Crc::new(), state: GzState::Header, buf: [0; 10], len: 0, frame_out: 0, frames: 0, empty_frames: 0 }
  }
  fn finish(&self) -> Result<(), HttpError> {
    ensure!(matches!(self.state, GzState::Header) && self.len == 0, HttpError::decode_error("decompress: truncated gzip stream"));
    Ok(())
  }
  #[inline(always)]
  fn take<const N: usize>(&mut self, input: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    if self.len == 0 && input.len() - *pos >= N {
      out.copy_from_slice(&input[*pos..*pos + N]);
      *pos += N;
      return Some(out);
    }
    let (l, take) = (self.len as usize, (N - self.len as usize).min(input.len() - *pos));
    self.buf[l..l + take].copy_from_slice(&input[*pos..*pos + take]);
    (self.len, *pos) = ((l + take) as u8, *pos + take);
    (self.len as usize == N).then(|| {
      out.copy_from_slice(&self.buf[..N]);
      self.len = 0;
      out
    })
  }
  fn push_into(&mut self, dec: &mut flate2::Decompress, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, inline_cap: Option<usize>) -> Result<(usize, bool), HttpError> {
    let mut pos = 0usize;
    while pos < input.len() {
      match self.state {
        GzState::Header => {
          let Some(h) = self.take::<10>(input, &mut pos) else { break };
          ensure!(h[0] == 0x1f && h[1] == 0x8b && h[2] == 8, HttpError::decode_error("decompress: invalid gzip header"));
          ensure!((h[3] & 0xe0) == 0, HttpError::decode_error("decompress: invalid gzip flags"));
          self.state = GzState::after_header(h[3], 0);
        }
        GzState::ExtraLen(flg) => {
          let Some(x) = self.take::<2>(input, &mut pos) else { break };
          let xlen = u16::from_le_bytes(x) as usize;
          self.state = if xlen > 0 { GzState::Skip(xlen, flg, 1) } else { GzState::after_header(flg, 1) };
        }
        GzState::Skip(rem, flg, stage) => {
          let take = rem.min(input.len() - pos);
          (pos, self.state) = (pos + take, if rem == take { GzState::after_header(flg, stage) } else { GzState::Skip(rem - take, flg, stage) });
        }
        GzState::SkipNul(flg, stage) => match memchr::memchr(0, &input[pos..]) {
          Some(nul) => (pos, self.state) = (pos + nul + 1, GzState::after_header(flg, stage)),
          None => pos = input.len(),
        },
        GzState::Body => {
          let (start_out, (consumed, ended, hit_cap)) = (out.len(), inflate_into(dec, &input[pos..], b, out, false, inline_cap)?);
          pos += consumed;
          let written = out.len() - start_out;
          if written > 0 {
            self.crc.update(&out[start_out..]);
            self.frame_out += written;
          }
          match (ended, hit_cap) {
            (true, _) => self.state = GzState::Trailer,
            (false, true) => return Ok((pos, true)),
            (false, false) if consumed == 0 && written == 0 => break,
            _ => {}
          }
        }
        GzState::Trailer => {
          let Some(t) = self.take::<8>(input, &mut pos) else { break };
          let (crc, isize) = (u32::from_le_bytes([t[0], t[1], t[2], t[3]]), u32::from_le_bytes([t[4], t[5], t[6], t[7]]));
          ensure!(self.crc.sum() == crc && self.crc.amount() == isize, HttpError::decode_error("decompress: corrupt gzip stream does not have a matching check value"));
          record_frame(&mut self.frames, &mut self.empty_frames, self.frame_out)?;
          dec.reset(false);
          (self.crc, self.frame_out, self.state) = (flate2::Crc::new(), 0, GzState::Header);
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

enum StreamDecoder {
  Gz(Box<(PooledDec<flate2::Decompress>, GzParser)>),
  DeflateInit(Option<u8>),
  Inflate { dec: flate2::Decompress, ended: bool },
  Br(Box<brotli::DecompressorWriter<LimWriter>>),
  Zstd(PooledDec<zstd::stream::raw::Decoder<'static>>, ZstdFrameState),
}
impl StreamDecoder {
  fn new(enc: CompressionEncoding) -> Result<Self, HttpError> {
    Ok(match enc {
      CompressionEncoding::Gzip => Self::Gz(Box::new((PooledDec::acquire(&GZ_STREAM_POOL, |d| (d.reset(false), true).1, || Ok(flate2::Decompress::new(false)))?, GzParser::new()))),
      CompressionEncoding::Deflate => Self::DeflateInit(None),
      CompressionEncoding::Br => Self::Br(Box::new(brotli::DecompressorWriter::new(LimWriter::default(), 4096))),
      CompressionEncoding::Zstd => Self::Zstd(PooledDec::acquire(&ZSTD_STREAM_POOL, |d| zstd::stream::raw::Operation::reinit(d).is_ok(), new_raw_zstd_decoder)?, ZstdFrameState::default()),
    })
  }
  fn init_deflate(first: Option<u8>, input: &[u8], b: &mut Budget, finish: bool) -> Result<(Self, Vec<u8>), HttpError> {
    let owned = first.map(|byte| [&[byte][..], input].concat());
    let data = owned.as_deref().unwrap_or(input);
    let (dec, ended, out) = try_zlib_or_raw(data, b, false, |zlib, bud| {
      let (mut dec, mut out) = (flate2::Decompress::new(zlib), Vec::with_capacity(data.len().saturating_mul(4).min(MAX_DECOMPRESS_PREALLOC)));
      let (_, ended, _) = inflate_into(&mut dec, data, bud, &mut out, finish, None)?;
      Ok((dec, ended, out))
    })?;
    Ok((Self::Inflate { dec, ended }, out))
  }
  fn push(&mut self, input: &[u8], b: &mut Budget, flush: bool, inline_cap: Option<usize>) -> Result<(Vec<u8>, usize, bool), HttpError> {
    bail_if!(input.is_empty(), Ok((Vec::new(), 0, false)));
    let cap = input.len().saturating_mul(4).min(b.rem.unwrap_or(usize::MAX)).min(inline_cap.unwrap_or(MAX_DECOMPRESS_PREALLOC)).min(MAX_DECOMPRESS_PREALLOC);
    match self {
      Self::Gz(g) => {
        let mut out = Vec::with_capacity(cap);
        g.1.push_into(g.0.get_mut()?, input, b, &mut out, inline_cap).map(|(c, hit)| (out, c, hit))
      }
      Self::Zstd(p, st) => {
        let mut out = Vec::with_capacity(cap);
        zstd_run_chunk(p.get_mut()?, input, b, &mut out, st, inline_cap).map(|(c, hit)| (out, c, hit))
      }
      Self::Inflate { dec, ended } => {
        bail_if!(*ended, Ok((Vec::new(), input.len(), false)));
        let mut out = Vec::with_capacity(cap);
        let (c, done, hit) = inflate_into(dec, input, b, &mut out, false, inline_cap)?;
        *ended = done;
        Ok((out, c, hit))
      }
      Self::DeflateInit(first) => {
        bail_if!(first.is_none() && input.len() == 1, (*first = Some(input[0]), Ok((Vec::new(), 1, false))).1);
        let (next, out) = Self::init_deflate(*first, input, b, false)?;
        *self = next;
        Ok((out, input.len(), false))
      }
      Self::Br(d) => {
        let (mut out, mut pos, step) = (Vec::new(), 0usize, inline_cap.map_or(input.len(), |_| 256));
        while pos < input.len() {
          let end = (pos + step).min(input.len());
          d.get_mut().set(*b);
          d.write_all(&input[pos..end]).and_then(|()| if flush { d.flush() } else { Ok(()) }).map_err(|e| d.get_ref().map_err(e))?;
          let chunk = std::mem::take(&mut d.get_mut().buf);
          b.consume(chunk.len())?;
          out.extend_from_slice(&chunk);
          pos = end;
          bail_if!(inline_cap.is_some_and(|ic| out.len() >= ic) && pos < input.len(), Ok((out, pos, true)));
        }
        Ok((out, pos, false))
      }
    }
  }
  fn finish(self, b: &mut Budget) -> Result<Vec<u8>, HttpError> {
    match self {
      Self::DeflateInit(None) => Ok(Vec::new()),
      Self::DeflateInit(Some(byte)) => Self::init_deflate(Some(byte), &[], b, true).map(|(_, out)| out),
      Self::Inflate { mut dec, ended } => {
        bail_if!(ended, Ok(Vec::new()));
        let mut out = Vec::new();
        inflate_into(&mut dec, &[], b, &mut out, true, None)?;
        Ok(out)
      }
      Self::Gz(g) => g.1.finish().map(|()| Vec::new()),
      Self::Br(mut d) => {
        d.get_mut().set(*b);
        let out = d.into_inner().map(|w| w.buf).map_err(|w| HttpError::decode_error(w.exceeded.unwrap_or("decompress: brotli truncated")))?;
        b.consume(out.len())?;
        Ok(out)
      }
      Self::Zstd(mut p, mut st) => {
        let mut out = Vec::new();
        if st.in_frame {
          zstd_run_chunk(p.get_mut()?, &[], b, &mut out, &mut st, None)?;
        }
        ensure!(!st.in_frame, HttpError::decode_error("decompress: incomplete zstd frame"));
        Ok(out)
      }
    }
  }
}

#[inline]
fn try_zlib_or_raw<T>(data: &[u8], b: &mut Budget, keep_zlib_err: bool, mut run: impl FnMut(bool, &mut Budget) -> Result<T, HttpError>) -> Result<T, HttpError> {
  if data.len() >= 2 && (data[0] & 0x0F) == 8 && (data[0] >> 4) <= 7 && u16::from_be_bytes([data[0], data[1]]).is_multiple_of(31) {
    let mut zb = *b;
    return match run(true, &mut zb) {
      Ok(v) => (*b = zb, Ok(v)).1,
      Err(e) if !b.reason.is_empty() && e.message() == b.reason => Err(e),
      Err(zlib_err) => {
        if keep_zlib_err {
          run(false, b).map_err(|_| zlib_err)
        } else {
          run(false, b)
        }
      }
    };
  }
  run(false, b)
}
fn gzip_isize_hint(data: &[u8]) -> usize {
  u32::from_le_bytes([data[data.len() - 4], data[data.len() - 3], data[data.len() - 2], data[data.len() - 1]]) as usize
}
fn with_tls_decompress<R>(zlib_header: bool, f: impl FnOnce(&mut flate2::Decompress) -> R) -> R {
  with_tls_slot!(TLS_DEC: flate2::Decompress, init: flate2::Decompress::new(zlib_header), reset: |d| d.reset(zlib_header), |dec, _s| f(dec))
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
    reset: |d| if d.reinit().is_err() { *d = new_raw_zstd_decoder()?; },
    |dec, slot| {
      let (mut out, mut st) = (Vec::with_capacity(cap), ZstdFrameState::default());
      let res = zstd_run_chunk(dec, data, &mut b, &mut out, &mut st, None).and_then(|_| if st.in_frame { Err(HttpError::decode_error("decompress: incomplete zstd frame")) } else { Ok(()) });
      if res.is_err() && dec.reinit().is_err() { *slot = None; }
      res.map(|()| out)
    }
  )
}
fn decompress_bytes_with_budget(enc: CompressionEncoding, data: &[u8], mut b: Budget) -> Result<Vec<u8>, HttpError> {
  let h = if enc == CompressionEncoding::Gzip && data.len() >= 18 { gzip_isize_hint(data) } else { 0 };
  let cap = (if h > 0 { h } else { data.len().saturating_mul(4) }).min(b.rem.unwrap_or(usize::MAX)).min(MAX_DECOMPRESS_PREALLOC);
  match enc {
    CompressionEncoding::Gzip => with_tls_decompress(false, |dec| {
      let (mut out, mut parser) = (Vec::with_capacity(cap), GzParser::new());
      parser.push_into(dec, data, &mut b, &mut out, None)?;
      parser.finish().map(|()| out)
    }),
    CompressionEncoding::Deflate => {
      let mut out = Vec::with_capacity(cap);
      try_zlib_or_raw(data, &mut b, true, |zlib, bud| {
        if !zlib {
          out.clear();
        }
        with_tls_decompress(zlib, |dec| inflate_into(dec, data, bud, &mut out, true, None).map(|(c, _, _)| c))
      })
      .map(|_| out)
    }
    CompressionEncoding::Br => {
      let mut w = LimWriter { buf: Vec::with_capacity(cap), ..LimWriter::default() };
      w.set(b);
      let mut d = brotli::DecompressorWriter::new(w, 4096);
      d.write_all(data).map_err(|e| d.get_ref().map_err(e))?;
      d.into_inner().map(|w| w.buf).map_err(|w| HttpError::decode_error(w.exceeded.unwrap_or("decompress: brotli truncated")))
    }
    CompressionEncoding::Zstd => decompress_zstd_tls_single(data, b).unwrap_or_else(|| decompress_zstd_tls_stream(data, b, cap)),
  }
}

fn try_decompress_inline(enc: CompressionEncoding, data: &[u8], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Option<Vec<u8>>, HttpError> {
  let big_hint = match enc {
    CompressionEncoding::Zstd => matches!(zstd::zstd_safe::get_frame_content_size(data), Ok(Some(sz)) if sz > INLINE_DECOMPRESS_BUDGET_LIMIT as u64),
    CompressionEncoding::Gzip if data.len() >= 18 => gzip_isize_hint(data) > INLINE_DECOMPRESS_BUDGET_LIMIT,
    _ => false,
  };
  bail_if!(data.len() >= DECOMPRESS_OFFLOAD_THRESHOLD || big_hint, Ok(None));
  ensure!(!max_body.is_some_and(|m| data.len() > m), HttpError::decode_error("compressed body exceeded max_body_bytes"));
  let budget = Budget::compute(max_body, max_ratio, data.len(), 0)?;
  let probe = !budget.rem.is_some_and(|r| r <= INLINE_DECOMPRESS_BUDGET_LIMIT);
  let ib = if probe {
    Budget { max_body: Some(INLINE_DECOMPRESS_BUDGET_LIMIT), max_ratio: None, comp_in: data.len(), dec_out: 0, rem: Some(INLINE_DECOMPRESS_BUDGET_LIMIT), reason: INLINE_OFFLOAD_SENTINEL }
  } else {
    budget
  };
  match decompress_bytes_with_budget(enc, data, ib) {
    Ok(out) => Ok(Some(out)),
    Err(e) if probe && e.message() == INLINE_OFFLOAD_SENTINEL => Ok(None),
    Err(e) => Err(e),
  }
}
pub fn decompress_bytes(enc: CompressionEncoding, data: &[u8], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Vec<u8>, HttpError> {
  bail_if!(data.is_empty(), Ok(Vec::new()));
  ensure!(!max_body.is_some_and(|m| data.len() > m), HttpError::decode_error("compressed body exceeded max_body_bytes"));
  decompress_bytes_with_budget(enc, data, Budget::compute(max_body, max_ratio, data.len(), 0)?)
}
pub async fn decompress_bytes_layers(raw: Bytes, layers: Vec<CompressionEncoding>, max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Bytes, HttpError> {
  bail_if!(raw.is_empty() || layers.is_empty(), Ok(raw));
  if layers.len() == 1
    && let Some(buf) = try_decompress_inline(layers[0], raw.as_ref(), max_body, max_ratio)?
  {
    return Ok(Bytes::from(buf));
  }
  ensure!(!max_body.is_some_and(|m| raw.len() > m), HttpError::decode_error("compressed body exceeded max_body_bytes"));
  let budget = Budget::compute(max_body, max_ratio, raw.len(), 0)?;
  maybe_offload(true, move || {
    layers
      .iter()
      .rev()
      .enumerate()
      .try_fold(Vec::new(), |buf, (i, &enc)| {
        let inp = if i == 0 { raw.as_ref() } else { buf.as_slice() };
        if inp.is_empty() { Ok(Vec::new()) } else { decompress_bytes_with_budget(enc, inp, budget) }
      })
      .map(Bytes::from)
  })
  .await
  .map_err(task_err)?
}

pub type BoxCodecStream<E> = Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>;

pub fn decompress_stream<E, S>(inp: S, encs: &[CompressionEncoding], max_body: Option<usize>, max_ratio: Option<usize>, map_err: fn(HttpError) -> E) -> Result<BoxCodecStream<E>, E>
where
  E: Send + 'static,
  S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
{
  bail_if!(encs.is_empty(), Ok(Box::pin(inp)));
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
            if let Err(e) = layers.iter_mut().try_for_each(|(_, b)| b.add_input(c.len())) {
              return Some((Err(map_err(e)), None));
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
        || (eof && comp_in >= DECOMPRESS_OFFLOAD_THRESHOLD)
        || layers.iter().any(|(d, b)| {
          let frames = match d {
            StreamDecoder::Gz(g) => g.1.frames,
            StreamDecoder::Zstd(_, st) => st.frames,
            _ => 0,
          };
          b.dec_out >= INLINE_DECOMPRESS_BUDGET_LIMIT || frames > 1 || (frames >= 1 && !chunk.is_empty())
        });
      if !offload && !eof && layers.len() == 1 {
        let (dec, b) = &mut layers[0];
        let (cur, consumed, hit_cap) = match dec.push(chunk.as_ref(), b, true, Some(INLINE_DECOMPRESS_BUDGET_LIMIT.saturating_sub(b.dec_out).max(1))) {
          Ok(v) => v,
          Err(e) => return Some((Err(map_err(e)), None)),
        };
        if hit_cap && consumed < chunk.len() {
          pending = chunk.slice(consumed..);
        }
        bail_if!(!cur.is_empty(), Some((Ok(Bytes::from(cur)), Some((raw, layers, comp_in, pending)))));
        continue;
      }
      let step = maybe_offload(offload, move || {
        if eof {
          let r = layers.into_iter().enumerate().try_fold(Vec::new(), |acc, (i, (mut dec, mut b))| {
            let inp = if i == 0 { chunk.as_ref() } else { acc.as_slice() };
            let mut out = if inp.is_empty() { Vec::new() } else { dec.push(inp, &mut b, false, None)?.0 };
            let fin = dec.finish(&mut b)?;
            if out.is_empty() {
              out = fin;
            } else {
              out.extend_from_slice(&fin);
            }
            Ok(out)
          });
          (Vec::new(), r)
        } else {
          let r = layers.iter_mut().enumerate().try_fold(Vec::new(), |acc, (i, (dec, b))| dec.push(if i == 0 { chunk.as_ref() } else { acc.as_slice() }, b, true, None).map(|(o, _, _)| o));
          (layers, r)
        }
      })
      .await
      .map_err(task_err)
      .and_then(|(ls, r)| r.map(|out| (ls, out)));
      match step {
        Ok((next_ls, cur)) if !cur.is_empty() => return Some((Ok(Bytes::from(cur)), (!eof).then_some((raw, next_ls, comp_in, pending)))),
        Ok((next_ls, _)) if !eof => layers = next_ls,
        Ok(_) => return None,
        Err(e) => return Some((Err(map_err(e)), None)),
      }
    }
  })))
}

pub(crate) fn wrap_response(mut resp: HttpResponse, encs: &[CompressionEncoding], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<HttpResponse, HttpError> {
  ensure!(encs.len() <= 4, HttpError::decode_error("too many stacked content-encoding layers"));
  resp.headers.remove_ntex(&ntex::http::header::CONTENT_ENCODING);
  resp.headers.remove_ntex(&ntex::http::header::CONTENT_LENGTH);
  resp.body = if encs.len() == 1
    && let Some(buf) = resp.body.take_buffered()
  {
    let enc = encs[0];
    if buf.is_empty() {
      ResponseBody::empty()
    } else {
      match try_decompress_inline(enc, &buf, max_body, max_ratio) {
        Ok(Some(out)) => {
          let mut b = ResponseBody::from_bytes(out);
          (b.set_declared_content_length(None), b).1
        }
        Err(err) => ResponseBody::from_stream(stream::once(async move { Err(err) })),
        Ok(None) => {
          ResponseBody::from_stream(stream::once(async move { maybe_offload(true, move || decompress_bytes(enc, &buf, max_body, max_ratio)).await.map_err(task_err).and_then(|r| r.map(Bytes::from)) }))
        }
      }
    }
  } else {
    ResponseBody::from_stream(decompress_stream(resp.body.into_stream(), encs, max_body, max_ratio, std::convert::identity)?)
  }
  .with_max_body_bytes(max_body);
  Ok(resp)
}
fn push_w<W: Write>(w: &mut W, d: &[u8], get: fn(&mut W) -> &mut NativeBytesWriter) -> io::Result<ntex::util::Bytes> {
  w.write_all(d)?;
  Ok(get(w).0.take())
}
fn fin_w<W: Write>(mut w: W, tail: &[u8], end: impl FnOnce(W) -> io::Result<NativeBytesWriter>) -> io::Result<ntex::util::Bytes> {
  if !tail.is_empty() {
    w.write_all(tail)?;
  }
  end(w).map(|b| b.0.freeze())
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
    match self {
      Self::Gzip(x) => push_w(x, d, flate2::write::GzEncoder::get_mut),
      Self::Deflate(x) => push_w(x, d, flate2::write::ZlibEncoder::get_mut),
      Self::Br(x) => push_w(&mut **x, d, brotli::CompressorWriter::get_mut),
      Self::Zstd(x) => push_w(&mut **x, d, zstd::stream::write::Encoder::get_mut),
    }
  }
  fn finish_native(self, tail: &[u8]) -> io::Result<ntex::util::Bytes> {
    match self {
      Self::Gzip(x) => fin_w(x, tail, flate2::write::GzEncoder::finish),
      Self::Deflate(x) => fin_w(x, tail, flate2::write::ZlibEncoder::finish),
      Self::Br(x) => fin_w(*x, tail, |w| Ok(w.into_inner())),
      Self::Zstd(x) => fin_w(*x, tail, zstd::stream::write::Encoder::finish),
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
    CompressionEncoding::Zstd => with_tls_slot!(
      TLS_ZSTD_COMP: zstd::bulk::Compressor<'static>,
      init: zstd::bulk::Compressor::new(zstd::DEFAULT_COMPRESSION_LEVEL)?,
      reset: |_c| {},
      |comp, _s| {
        let mut out = Vec::with_capacity(zstd::zstd_safe::compress_bound(input.len()));
        comp.compress_to_buffer(input, &mut out)?;
        Ok(ntex::util::Bytes::from(out))
      }
    ),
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
        let mut e = match enc_state.take().map(Ok).unwrap_or_else(|| StreamEncoder::new(enc)) {
          Ok(e) => e,
          Err(err) => return (None, Err(err)),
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
      match step {
        Ok((_, Ok(v))) if eof => return (!v.is_empty()).then(|| (Ok(v), None)),
        Ok((next_state, Ok(v))) if !v.is_empty() => return Some((Ok(v), Some((inp, next_state, total_in)))),
        Ok((next_state, Ok(_))) => enc_state = next_state,
        Ok((_, Err(err))) | Err(err) => return Some((Err(map_err(err)), None)),
      }
    }
  }))
}
