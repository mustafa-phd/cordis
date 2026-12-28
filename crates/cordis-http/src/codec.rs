use crate::body::{ChunkBatch, CompressionEncoding, HttpResponse, NativeBytesWriter, ResponseBody, native_to_bytes};
use crate::error::{HttpError, HttpErrorCode};
use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};
use std::io::{self, Write};
use std::{cell::RefCell, pin::Pin, thread::LocalKey};
const DECOMPRESS_OFFLOAD_THRESHOLD: usize = 8 * 1024;
const INLINE_DECOMPRESS_BUDGET_LIMIT: usize = 64 * 1024;
const INLINE_OFFLOAD_SENTINEL: &str = "__cordis_inline_offload__";
const MAX_DECOMPRESS_PREALLOC: usize = 256 * 1024;
const ZSTD_WINDOW_LOG_MAX: u32 = 23;
const MAX_DECOMPRESS_FRAMES: usize = 64;
const MAX_EMPTY_DECOMPRESS_FRAMES: usize = 8;
const STREAM_POOL_CAP: usize = 8;
type StdBrState = brotli::BrotliState<brotli::enc::StandardAlloc, brotli::enc::StandardAlloc, brotli::enc::StandardAlloc>;
type StdBrEnc = brotli::CompressorWriter<NativeBytesWriter>;
fn new_brotli_state() -> StdBrState {
  brotli::BrotliState::new(brotli::enc::StandardAlloc::default(), brotli::enc::StandardAlloc::default(), brotli::enc::StandardAlloc::default())
}
fn new_brotli_enc(lgwin: u32) -> StdBrEnc {
  brotli::CompressorWriter::new(NativeBytesWriter::default(), 4096, 4, lgwin)
}
fn dec_msg(m: &str) -> HttpError {
  HttpError::decode_error(m)
}
fn dec_err(e: impl std::fmt::Display) -> HttpError {
  HttpError::decode_error(format!("decompress: {e}"))
}
fn task_err(e: impl std::fmt::Display) -> HttpError {
  HttpError::decode_error(format!("decompress task failed: {e}"))
}
fn brotli_run_chunk<A8: brotli::Allocator<u8>, A32: brotli::Allocator<u32>, AHC: brotli::Allocator<brotli::HuffmanCode>>(
  state: &mut brotli::BrotliState<A8, A32, AHC>, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, finish: bool, inline_cap: Option<usize>,
) -> Result<(usize, bool, bool), HttpError> {
  let (mut tmp, mut in_pos, mut probe) = ([0u8; 8 * 1024], 0usize, [0u8; 1]);
  loop {
    bail_if!(inline_cap.is_some_and(|ic| out.len() >= ic), Ok((in_pos, false, true)));
    let allow = b.step_allow(tmp.len(), out.len(), inline_cap);
    let dst = if allow == 0 { &mut probe[..] } else { &mut tmp[..allow] };
    let (mut avail_in, mut avail_out, mut out_off, mut total_out) = (input.len() - in_pos, dst.len(), 0usize, 0usize);
    let res = brotli::BrotliDecompressStream(&mut avail_in, &mut in_pos, input, &mut avail_out, &mut out_off, dst, &mut total_out, state);
    ensure!(!(allow == 0 && out_off > 0), b.err());
    if out_off > 0 {
      b.consume(out_off)?;
      b.rem.filter(|_| out.capacity() < out.len() + out_off).into_iter().for_each(|rem| out.reserve_exact(out.capacity().max(256).min(out_off.saturating_add(rem)).max(out_off)));
      out.extend_from_slice(&dst[..out_off]);
    }
    match res {
      brotli::BrotliResult::ResultSuccess => return Ok((in_pos, true, false)),
      brotli::BrotliResult::NeedsMoreOutput => ensure!(allow > 0, b.err()),
      brotli::BrotliResult::NeedsMoreInput => return if finish { Err(dec_msg("decompress: brotli truncated")) } else { Ok((in_pos, false, false)) },
      brotli::BrotliResult::ResultFailure => return Err(dec_msg("decompress: invalid brotli stream")),
    }
  }
}
fn new_raw_zstd_decoder() -> Result<zstd::stream::raw::Decoder<'static>, HttpError> {
  let mut dec = zstd::stream::raw::Decoder::new().map_err(dec_err)?;
  dec.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(ZSTD_WINDOW_LOG_MAX)).map_err(dec_err)?;
  Ok(dec)
}
#[derive(Default)]
struct FrameStats {
  frame_out: usize,
  frames: usize,
  empty_frames: usize,
}
impl FrameStats {
  fn record(&mut self) -> Result<(), HttpError> {
    (self.frames, self.empty_frames, self.frame_out) = (self.frames + 1, self.empty_frames + usize::from(self.frame_out == 0), 0);
    ensure!(self.frames <= MAX_DECOMPRESS_FRAMES, dec_msg("decompress: exceeded maximum frame count"));
    ensure!(self.empty_frames <= MAX_EMPTY_DECOMPRESS_FRAMES, dec_msg("decompress: exceeded maximum empty frame count"));
    Ok(())
  }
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
thread_local! {
  static INFLATE_STREAM_POOL: RefCell<Vec<flate2::Decompress>> = const { RefCell::new(Vec::new()) };
  static ZSTD_STREAM_POOL: RefCell<Vec<zstd::stream::raw::Decoder<'static>>> = const { RefCell::new(Vec::new()) };
  static GZIP_ENC_STREAM_POOL: RefCell<Vec<flate2::Compress>> = const { RefCell::new(Vec::new()) };
  static DEFLATE_ENC_STREAM_POOL: RefCell<Vec<flate2::Compress>> = const { RefCell::new(Vec::new()) };
  static ZSTD_ENC_STREAM_POOL: RefCell<Vec<zstd::stream::raw::Encoder<'static>>> = const { RefCell::new(Vec::new()) };
}
struct PooledCodec<T: 'static>(Option<T>, &'static LocalKey<RefCell<Vec<T>>>, fn(&mut T) -> bool);
impl<T: 'static> Drop for PooledCodec<T> {
  fn drop(&mut self) {
    if let Some(mut v) = self.0.take()
      && (self.2)(&mut v)
    {
      let _ = self.1.try_with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut()
          && pool.len() < STREAM_POOL_CAP
        {
          pool.push(v);
        }
      });
    }
  }
}
impl<T: 'static> PooledCodec<T> {
  fn acquire<E>(pool: &'static LocalKey<RefCell<Vec<T>>>, reset: fn(&mut T) -> bool, make: impl FnOnce() -> Result<T, E>) -> Result<Self, E> {
    let reused = pool.try_with(|cell| cell.try_borrow_mut().ok().and_then(|mut p| p.pop())).ok().flatten();
    Ok(Self(Some(reused.map_or_else(make, Ok)?), pool, reset))
  }
  fn get_mut(&mut self) -> Option<&mut T> {
    self.0.as_mut()
  }
  fn dec_mut(&mut self) -> Result<&mut T, HttpError> {
    self.0.as_mut().ok_or_else(|| dec_msg("decoder missing"))
  }
  fn discard(&mut self) {
    self.0 = None;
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
  code: HttpErrorCode,
}
impl Budget {
  fn new(max_body: Option<usize>, max_ratio: Option<usize>, comp_in: usize) -> Result<Self, HttpError> {
    let mut b = Self { max_body, max_ratio, comp_in: 0, dec_out: 0, rem: None, reason: "", code: HttpErrorCode::DecodeError };
    b.add_input(comp_in).map(|()| b)
  }
  #[inline]
  fn err(&self) -> HttpError {
    HttpError::new(self.reason, Some(self.code), None, None, None, None, None)
  }
  fn add_input(&mut self, n: usize) -> Result<(), HttpError> {
    self.comp_in = self.comp_in.saturating_add(n);
    ensure!(!self.max_body.is_some_and(|m| self.comp_in > m), HttpError::response_body_too_large("compressed body exceeded max_body_bytes"));
    let (cap, reason, code) = match (self.max_body, self.max_ratio.map(|r| self.comp_in.max(1).saturating_mul(r).max(64 * 1024))) {
      (Some(m), r) if r.is_none_or(|r| m <= r) => (Some(m), "decompressed body exceeded max_body_bytes", HttpErrorCode::ResponseBodyTooLarge),
      (_, Some(r)) => (Some(r), "decompressed body exceeded safety ratio", HttpErrorCode::DecodeError),
      _ => (None, "", HttpErrorCode::DecodeError),
    };
    (self.reason, self.code) = (reason, code);
    self.rem = cap.map(|c| c.checked_sub(self.dec_out).ok_or_else(|| self.err())).transpose()?;
    Ok(())
  }
  #[inline(always)]
  fn consume(&mut self, n: usize) -> Result<(), HttpError> {
    if let Some(rem) = self.rem {
      ensure!(n <= rem, self.err());
      self.rem = Some(rem - n);
    }
    (self.dec_out = self.dec_out.saturating_add(n), Ok(())).1
  }
  #[inline(always)]
  fn step_allow(&self, buf_len: usize, out_len: usize, inline_cap: Option<usize>) -> usize {
    self.rem.map_or(buf_len, |r| r.min(buf_len)).min(inline_cap.map_or(buf_len, |ic| ic.saturating_sub(out_len)))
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
fn zstd_run_chunk(
  dec: &mut zstd::stream::raw::Decoder<'static>, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, in_frame: &mut bool, st: &mut FrameStats, inline_cap: Option<usize>,
) -> Result<(usize, bool), HttpError> {
  use zstd::stream::raw::{InBuffer, Operation, OutBuffer};
  let (mut tmp, mut in_pos, mut probe) = ([0u8; 16 * 1024], 0usize, [0u8; 1]);
  while in_pos < input.len() || *in_frame {
    bail_if!(inline_cap.is_some_and(|ic| out.len() >= ic), Ok((in_pos, true)));
    let (draining, allow) = (in_pos >= input.len(), b.step_allow(tmp.len(), out.len(), inline_cap));
    let (mut ib, mut ob) = (InBuffer::around(if draining { &[] } else { &input[in_pos..] }), OutBuffer::around(if allow == 0 { &mut probe[..] } else { &mut tmp[..allow] }));
    let hint = dec.run(&mut ib, &mut ob).map_err(dec_err)?;
    let (consumed, written) = (ib.pos(), ob.pos());
    ensure!(!(allow == 0 && written > 0), b.err());
    if written > 0 {
      b.consume(written)?;
      out.extend_from_slice(&tmp[..written]);
      st.frame_out += written;
    }
    in_pos += consumed;
    if hint == 0 {
      st.record()?;
      *in_frame = false;
      dec.reinit().map_err(dec_err)?;
      bail_if!(draining, Ok((in_pos, false)));
    } else if draining && (allow == 0 || written == 0) {
      break;
    } else if !draining {
      *in_frame = true;
      ensure!(allow > 0 || consumed > 0, b.err());
      ensure!(consumed > 0 || written > 0, dec_msg("decompress: stalled zstd stream"));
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
    let at_cap = cap_limit.is_some_and(|limit| out.len() >= limit);
    if !at_cap && out.len() == out.capacity() {
      let doubled = out.capacity().max(256).saturating_mul(2);
      if let Some(limit) = step_limit { out.reserve_exact(doubled.min(limit).max(out.len() + 1).min(cap_limit.unwrap_or(usize::MAX)) - out.len()) } else { out.reserve(doubled - out.len()) }
    }
    let at_eof = finish_on_eof && in_pos >= input.len();
    let flush = if at_eof || (at_cap && finish_on_eof) { flate2::FlushDecompress::Finish } else { flate2::FlushDecompress::None };
    let (bi, bo) = (dec.total_in(), dec.total_out());
    let status = if at_cap {
      dec.decompress(&input[in_pos..], &mut [0u8; 1], flush).map_err(dec_err)?
    } else if let Some(limit) = step_limit.filter(|&l| out.capacity() > l) {
      let mut tmp = [0u8; 16 * 1024];
      let st = dec.decompress(&input[in_pos..], &mut tmp[..limit.saturating_sub(out.len()).min(16 * 1024)], flush).map_err(dec_err)?;
      (out.extend_from_slice(&tmp[..(dec.total_out() - bo) as usize]), st).1
    } else {
      dec.decompress_vec(&input[in_pos..], out, flush).map_err(dec_err)?
    };
    let (consumed, written) = ((dec.total_in() - bi) as usize, (dec.total_out() - bo) as usize);
    in_pos += consumed;
    if at_cap {
      ensure!(written == 0, b.err());
    } else {
      b.consume(written)?;
    }
    bail_if!(status == flate2::Status::StreamEnd, Ok((in_pos, true, false)));
    bail_if!(at_cap && !finish_on_eof && in_pos >= input.len(), Ok((in_pos, false, false)));
    if at_cap {
      ensure!(consumed > 0, if finish_on_eof { dec_msg("decompress: truncated stream") } else { b.err() });
      continue;
    }
    bail_if!(inline_cap.is_some_and(|ic| out.len() >= ic), Ok((in_pos, false, true)));
    bail_if!(!finish_on_eof && consumed == 0 && written == 0 && (out.len() < out.capacity() || in_pos >= input.len()), Ok((in_pos, false, false)));
    ensure!(!(finish_on_eof && at_eof && out.len() < out.capacity() && cap_limit.is_none_or(|limit| out.len() < limit)), dec_msg("decompress: truncated stream"));
  }
}
struct GzParser {
  crc: flate2::Crc,
  state: GzState,
  buf: [u8; 10],
  len: u8,
  st: FrameStats,
}
impl GzParser {
  fn new() -> Self {
    Self { crc: flate2::Crc::new(), state: GzState::Header, buf: [0; 10], len: 0, st: FrameStats::default() }
  }
  #[inline(always)]
  fn take<const N: usize>(&mut self, input: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    if self.len == 0 && input.len() - *pos >= N {
      return (out.copy_from_slice(&input[*pos..*pos + N]), *pos += N, Some(out)).2;
    }
    let (l, take) = (self.len as usize, (N - self.len as usize).min(input.len() - *pos));
    self.buf[l..l + take].copy_from_slice(&input[*pos..*pos + take]);
    (self.len, *pos) = ((l + take) as u8, *pos + take);
    (self.len as usize == N).then(|| (out.copy_from_slice(&self.buf[..N]), self.len = 0, out).2)
  }
  fn push_into(&mut self, dec: &mut flate2::Decompress, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, inline_cap: Option<usize>) -> Result<(usize, bool), HttpError> {
    let mut pos = 0usize;
    while pos < input.len() {
      match self.state {
        GzState::Header => {
          let Some(h) = self.take::<10>(input, &mut pos) else { break };
          ensure!(h[0] == 0x1f && h[1] == 0x8b && h[2] == 8, dec_msg("decompress: invalid gzip header"));
          (ensure!((h[3] & 0xe0) == 0, dec_msg("decompress: invalid gzip flags")), self.state = GzState::after_header(h[3], 0));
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
        GzState::SkipNul(flg, stage) => (pos, self.state) = memchr::memchr(0, &input[pos..]).map_or((input.len(), self.state), |n| (pos + n + 1, GzState::after_header(flg, stage))),
        GzState::Body => {
          let (start_out, (consumed, ended, hit_cap)) = (out.len(), inflate_into(dec, &input[pos..], b, out, false, inline_cap)?);
          let written = out.len() - start_out;
          (pos, self.st.frame_out) = (pos + consumed, self.st.frame_out + written);
          (written > 0).then(|| self.crc.update(&out[start_out..]));
          if ended {
            self.state = GzState::Trailer
          } else if hit_cap {
            return Ok((pos, true));
          } else if consumed == 0 && written == 0 {
            break;
          }
        }
        GzState::Trailer => {
          let Some(t) = self.take::<8>(input, &mut pos) else { break };
          ensure!(
            self.crc.sum() == u32::from_le_bytes([t[0], t[1], t[2], t[3]]) && self.crc.amount() == u32::from_le_bytes([t[4], t[5], t[6], t[7]]),
            dec_msg("decompress: corrupt gzip stream does not have a matching check value")
          );
          self.st.record()?;
          dec.reset(false);
          (self.crc, self.state) = (flate2::Crc::new(), GzState::Header);
        }
      }
    }
    Ok((pos, false))
  }
  fn finish(&self) -> Result<(), HttpError> {
    ensure!(matches!(self.state, GzState::Header) && self.len == 0, dec_msg("decompress: truncated gzip stream"));
    Ok(())
  }
}
enum StreamDecoder {
  Gz(Box<(PooledCodec<flate2::Decompress>, GzParser)>),
  DeflateInit(Option<u8>),
  Inflate { dec: PooledCodec<flate2::Decompress>, ended: bool },
  Br { state: Box<StdBrState>, ended: bool },
  Zstd(PooledCodec<zstd::stream::raw::Decoder<'static>>, bool, FrameStats),
}
impl StreamDecoder {
  fn new(enc: CompressionEncoding) -> Result<Self, HttpError> {
    Ok(match enc {
      CompressionEncoding::Gzip => Self::Gz(Box::new((PooledCodec::acquire(&INFLATE_STREAM_POOL, |d| (d.reset(false), true).1, || Ok(flate2::Decompress::new(false)))?, GzParser::new()))),
      CompressionEncoding::Deflate => Self::DeflateInit(None),
      CompressionEncoding::Br => Self::Br { state: Box::new(new_brotli_state()), ended: false },
      CompressionEncoding::Zstd => Self::Zstd(PooledCodec::acquire(&ZSTD_STREAM_POOL, |d| zstd::stream::raw::Operation::reinit(d).is_ok(), new_raw_zstd_decoder)?, false, FrameStats::default()),
    })
  }
  #[inline(never)]
  fn finish(self, b: &mut Budget) -> Result<Vec<u8>, HttpError> {
    let mut fin = Vec::new();
    match self {
      Self::DeflateInit(None) | Self::Inflate { ended: true, .. } | Self::Br { ended: true, .. } => {}
      Self::DeflateInit(Some(byte)) => return Ok(Self::init_deflate(Some(byte), &[], b, true, None)?.1),
      Self::Inflate { mut dec, .. } => drop(inflate_into(dec.dec_mut()?, &[], b, &mut fin, true, None)?),
      Self::Gz(g) => g.1.finish()?,
      Self::Br { mut state, .. } => drop(brotli_run_chunk(&mut state, &[], b, &mut fin, true, None)?),
      Self::Zstd(mut p, mut inf, mut st) => {
        inf.then(|| zstd_run_chunk(p.dec_mut()?, &[], b, &mut fin, &mut inf, &mut st, None)).transpose()?;
        ensure!(!inf, dec_msg("decompress: incomplete zstd frame"));
      }
    }
    Ok(fin)
  }
  fn init_deflate(first: Option<u8>, input: &[u8], b: &mut Budget, finish: bool, inline_cap: Option<usize>) -> Result<(Self, Vec<u8>, usize, bool), HttpError> {
    let owned = first.map(|byte| [&[byte][..], input].concat());
    let data = owned.as_deref().unwrap_or(input);
    let cap = data.len().saturating_mul(4).min(b.rem.unwrap_or(usize::MAX)).min(inline_cap.unwrap_or(MAX_DECOMPRESS_PREALLOC)).min(MAX_DECOMPRESS_PREALLOC);
    let mut dec = PooledCodec::acquire(&INFLATE_STREAM_POOL, |d| (d.reset(false), true).1, || Ok(flate2::Decompress::new(false)))?;
    let (out, consumed, ended, hit_cap) = try_zlib_or_raw(data, b, false, |zlib, bud| {
      let d = dec.dec_mut()?;
      d.reset(zlib);
      let mut out = Vec::with_capacity(cap);
      let (consumed, ended, hit_cap) = inflate_into(d, data, bud, &mut out, finish, inline_cap)?;
      Ok((out, consumed, ended, hit_cap))
    })?;
    Ok((Self::Inflate { dec, ended }, out, consumed, hit_cap))
  }
  fn push(&mut self, input: &[u8], b: &mut Budget, inline_cap: Option<usize>) -> Result<(Vec<u8>, usize, bool), HttpError> {
    bail_if!(input.is_empty(), Ok((Vec::new(), 0, false)));
    bail_if!(inline_cap == Some(0), Ok((Vec::new(), 0, true)));
    match self {
      Self::DeflateInit(first) => {
        bail_if!(first.is_none() && input.len() == 1, (*first = Some(input[0]), Ok((Vec::new(), 1, false))).1);
        let had_first = first.is_some();
        let (next, out, consumed, hit_cap) = Self::init_deflate(*first, input, b, false, inline_cap)?;
        if !had_first || consumed > 0 {
          *self = next;
        }
        Ok((out, consumed.saturating_sub(usize::from(had_first)), hit_cap))
      }
      Self::Inflate { ended: true, .. } | Self::Br { ended: true, .. } => Ok((Vec::new(), input.len(), false)),
      _ => {
        let cap = input.len().saturating_mul(4).min(b.rem.unwrap_or(usize::MAX)).min(inline_cap.unwrap_or(MAX_DECOMPRESS_PREALLOC)).min(MAX_DECOMPRESS_PREALLOC);
        let mut out = Vec::with_capacity(cap);
        let (c, hit) = match self {
          Self::Br { state, ended } => brotli_run_chunk(state, input, b, &mut out, false, inline_cap).map(|(c, done, hit)| (*ended = done, (c, hit)).1)?,
          Self::Gz(g) => g.1.push_into(g.0.dec_mut()?, input, b, &mut out, inline_cap)?,
          Self::Zstd(p, inf, st) => zstd_run_chunk(p.dec_mut()?, input, b, &mut out, inf, st, inline_cap)?,
          Self::Inflate { dec, ended } => inflate_into(dec.dec_mut()?, input, b, &mut out, false, inline_cap).map(|(c, done, hit)| (*ended = done, (c, hit)).1)?,
          Self::DeflateInit(_) => (0, false),
        };
        Ok((out, c, hit))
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
      Err(zlib_err) => run(false, b).map_err(|e| if keep_zlib_err { zlib_err } else { e }),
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
        (!zlib).then(|| out.clear());
        with_tls_decompress(zlib, |dec| inflate_into(dec, data, bud, &mut out, true, None).map(|(c, _, _)| c))
      })
      .map(|_| out)
    }
    CompressionEncoding::Br => {
      let (mut out, mut state) = (Vec::with_capacity(cap), new_brotli_state());
      brotli_run_chunk(&mut state, data, &mut b, &mut out, true, None).map(|_| out)
    }
    CompressionEncoding::Zstd => decompress_zstd_tls_single(data, b).unwrap_or_else(|| decompress_zstd_tls_stream(data, b, cap)),
  }
}
fn decompress_zstd_tls_single(data: &[u8], b: Budget) -> Option<Result<Vec<u8>, HttpError>> {
  bail_if!(zstd::zstd_safe::find_frame_compressed_size(data).ok()? != data.len(), None);
  let csz = zstd::zstd_safe::get_frame_content_size(data).ok()??;
  bail_if!(b.rem.is_some_and(|rem| csz > rem as u64), Some(Err(b.err())));
  let target_len = usize::try_from(csz).ok().filter(|&n| n <= MAX_DECOMPRESS_PREALLOC)?;
  Some(with_tls_slot!(
    TLS_ZSTD_DEC: zstd::bulk::Decompressor<'static>,
    init: { let mut d = zstd::bulk::Decompressor::new().map_err(dec_err)?; d.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(ZSTD_WINDOW_LOG_MAX)).map_err(dec_err)?; d },
    reset: |_d| {},
    |dec, _s| { let mut out = Vec::new(); out.try_reserve_exact(target_len).map_err(dec_err)?; dec.decompress_to_buffer(data, &mut out).map_err(dec_err)?; Ok(out) }
  ))
}
#[inline(never)]
fn decompress_zstd_tls_stream(data: &[u8], mut b: Budget, cap: usize) -> Result<Vec<u8>, HttpError> {
  use zstd::stream::raw::Operation;
  with_tls_slot!(
    TLS_ZSTD_STREAM: zstd::stream::raw::Decoder<'static>,
    init: new_raw_zstd_decoder()?,
    reset: |d| if d.reinit().is_err() { *d = new_raw_zstd_decoder()?; },
    |dec, slot| {
      let (mut out, mut inf, mut st) = (Vec::with_capacity(cap), false, FrameStats::default());
      let res = zstd_run_chunk(dec, data, &mut b, &mut out, &mut inf, &mut st, None).and_then(|_| if inf { Err(dec_msg("decompress: incomplete zstd frame")) } else { Ok(()) });
      if res.is_err() && dec.reinit().is_err() { *slot = None; }
      res.map(|()| out)
    }
  )
}
fn try_decompress_inline(enc: CompressionEncoding, data: &[u8], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Option<Vec<u8>>, HttpError> {
  let big_hint = (enc == CompressionEncoding::Zstd && matches!(zstd::zstd_safe::get_frame_content_size(data), Ok(Some(sz)) if sz > INLINE_DECOMPRESS_BUDGET_LIMIT as u64))
    || (enc == CompressionEncoding::Gzip && data.len() >= 18 && gzip_isize_hint(data) > INLINE_DECOMPRESS_BUDGET_LIMIT);
  bail_if!(data.len() >= DECOMPRESS_OFFLOAD_THRESHOLD || big_hint, Ok(None));
  let budget = Budget::new(max_body, max_ratio, data.len())?;
  let probe = !budget.rem.is_some_and(|r| r <= INLINE_DECOMPRESS_BUDGET_LIMIT);
  let ib = if probe {
    Budget {
      max_body: Some(INLINE_DECOMPRESS_BUDGET_LIMIT),
      max_ratio: None,
      comp_in: data.len(),
      dec_out: 0,
      rem: Some(INLINE_DECOMPRESS_BUDGET_LIMIT),
      reason: INLINE_OFFLOAD_SENTINEL,
      code: HttpErrorCode::DecodeError,
    }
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
  decompress_bytes_with_budget(enc, data, Budget::new(max_body, max_ratio, data.len())?)
}
pub async fn decompress_bytes_layers(raw: Bytes, layers: Vec<CompressionEncoding>, max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Bytes, HttpError> {
  bail_if!(raw.is_empty() || layers.is_empty(), Ok(raw));
  if layers.len() == 1
    && let Some(buf) = try_decompress_inline(layers[0], raw.as_ref(), max_body, max_ratio)?
  {
    return Ok(Bytes::from(buf));
  }
  let budget = Budget::new(max_body, max_ratio, raw.len())?;
  offload_dec(true, move || {
    let f = |buf: Vec<u8>, (i, &enc)| {
      let inp = if i == 0 { raw.as_ref() } else { buf.as_slice() };
      if inp.is_empty() { Ok(Vec::new()) } else { decompress_bytes_with_budget(enc, inp, budget) }
    };
    layers.iter().rev().enumerate().try_fold(Vec::new(), f).map(Bytes::from)
  })
  .await?
}
pub type BoxCodecStream<E> = Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>;
pub fn decompress_stream<E: Send + 'static, S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static>(
  inp: S, encs: &[CompressionEncoding], max_body: Option<usize>, max_ratio: Option<usize>, map_err: fn(HttpError) -> E,
) -> Result<BoxCodecStream<E>, E> {
  bail_if!(encs.is_empty(), Ok(Box::pin(inp)));
  let layers: Vec<(StreamDecoder, Budget)> =
    encs.iter().rev().copied().map(|enc| Ok((StreamDecoder::new(enc)?, Budget::new(max_body, max_ratio, 0)?))).collect::<Result<_, HttpError>>().map_err(map_err)?;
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
          let f = match d {
            StreamDecoder::Gz(g) => g.1.st.frames,
            StreamDecoder::Zstd(_, _, st) => st.frames,
            _ => 0,
          };
          b.dec_out >= INLINE_DECOMPRESS_BUDGET_LIMIT || f > 1 || (f >= 1 && !chunk.is_empty())
        });
      if !offload && !eof && layers.len() == 1 {
        let (dec, b) = &mut layers[0];
        let (cur, consumed, hit_cap) = match dec.push(chunk.as_ref(), b, Some(INLINE_DECOMPRESS_BUDGET_LIMIT.saturating_sub(b.dec_out).max(1))) {
          Ok(v) => v,
          Err(e) => return Some((Err(map_err(e)), None)),
        };
        (hit_cap && consumed < chunk.len()).then(|| pending = chunk.slice(consumed..));
        bail_if!(!cur.is_empty(), Some((Ok(Bytes::from(cur)), Some((raw, layers, comp_in, pending)))));
        continue;
      }
      let step = offload_dec(offload, move || {
        let r = if !eof {
          layers.iter_mut().enumerate().try_fold(Vec::new(), |acc, (i, (dec, b))| dec.push(if i == 0 { chunk.as_ref() } else { acc.as_slice() }, b, None).map(|(o, _, _)| o))
        } else {
          std::mem::take(&mut layers).into_iter().enumerate().try_fold(Vec::new(), |acc, (i, (mut dec, mut b))| {
            let inp = if i == 0 { chunk.as_ref() } else { acc.as_slice() };
            let mut out = if inp.is_empty() { Vec::new() } else { dec.push(inp, &mut b, None)?.0 };
            let fin = dec.finish(&mut b)?;
            if out.is_empty() { Ok(fin) } else { (out.extend_from_slice(&fin), Ok(out)).1 }
          })
        };
        (layers, r)
      })
      .await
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
  ensure!(encs.len() <= 4, dec_msg("too many stacked content-encoding layers"));
  resp.headers.remove_ntex(&ntex::http::header::CONTENT_ENCODING);
  resp.headers.remove_ntex(&ntex::http::header::CONTENT_LENGTH);
  resp.body = match (encs, (encs.len() == 1).then(|| resp.body.take_buffered()).flatten()) {
    ([_], Some(buf)) if buf.is_empty() => ResponseBody::empty(),
    (&[enc], Some(buf)) => match try_decompress_inline(enc, &buf, max_body, max_ratio) {
      Ok(Some(out)) => {
        let mut b = ResponseBody::from_bytes(out);
        (b.set_declared_content_length(None), b).1
      }
      Err(err) => ResponseBody::from_stream(stream::once(async move { Err(err) })),
      Ok(None) => ResponseBody::from_stream(stream::once(async move { offload_dec(true, move || decompress_bytes(enc, &buf, max_body, max_ratio)).await.and_then(|r| r.map(Bytes::from)) })),
    },
    _ => ResponseBody::from_stream(decompress_stream(resp.body.into_stream(), encs, max_body, max_ratio, std::convert::identity)?),
  }
  .with_max_body_bytes(max_body);
  Ok(resp)
}
struct FlateStreamEnc {
  comp: PooledCodec<flate2::Compress>,
  crc: Option<flate2::Crc>,
  header_sent: bool,
}
impl FlateStreamEnc {
  fn new(gzip: bool) -> io::Result<Self> {
    let pool = if gzip { &GZIP_ENC_STREAM_POOL } else { &DEFLATE_ENC_STREAM_POOL };
    let comp = PooledCodec::acquire(pool, |c| (c.reset(), true).1, || Ok::<_, io::Error>(flate2::Compress::new(flate2::Compression::default(), !gzip)))?;
    Ok(Self { comp, crc: gzip.then(flate2::Crc::new), header_sent: !gzip })
  }
  fn step(mut self, input: &[u8], eof: bool) -> io::Result<(Option<StreamEncoder>, ntex::util::Bytes)> {
    let comp = self.comp.get_mut().ok_or_else(|| io::Error::other("encoder missing"))?;
    let est = if eof { (comp.total_in() as usize / 2).max(input.len() / 2).clamp(256, 64 * 1024) } else { (input.len() / 2).max(64) };
    let mut out = Vec::with_capacity(est + usize::from(!self.header_sent) * 10 + usize::from(eof && self.crc.is_some()) * 8);
    if !self.header_sent {
      out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]);
      self.header_sent = true;
    }
    if !input.is_empty()
      && let Some(crc) = &mut self.crc
    {
      crc.update(input);
    }
    let mut in_pos = 0usize;
    loop {
      (out.len() == out.capacity()).then(|| out.reserve(out.capacity().max(256)));
      let (bi, bo) = (comp.total_in(), comp.total_out());
      let flush = if eof && in_pos >= input.len() { flate2::FlushCompress::Finish } else { flate2::FlushCompress::None };
      let status = match comp.compress_vec(&input[in_pos..], &mut out, flush) {
        Ok(s) => s,
        Err(e) => {
          self.comp.discard();
          return Err(io::Error::other(e));
        }
      };
      in_pos += (comp.total_in() - bi) as usize;
      if status == flate2::Status::StreamEnd || (!eof && in_pos >= input.len() && comp.total_out() == bo) {
        break;
      }
    }
    if eof {
      if let Some(crc) = &self.crc {
        out.extend_from_slice(&crc.sum().to_le_bytes());
        out.extend_from_slice(&crc.amount().to_le_bytes());
      }
      Ok((None, ntex::util::Bytes::from(out)))
    } else {
      Ok((Some(StreamEncoder::Flate(self)), ntex::util::Bytes::from(out)))
    }
  }
}
fn step_zstd(mut enc: PooledCodec<zstd::stream::raw::Encoder<'static>>, input: &[u8], eof: bool) -> io::Result<(Option<StreamEncoder>, ntex::util::Bytes)> {
  use zstd::stream::raw::{InBuffer, Operation, OutBuffer};
  let mut out = Vec::with_capacity(if eof { zstd::zstd_safe::compress_bound(input.len()) } else { (input.len() / 2).max(64) });
  let mut tmp = [0u8; 16 * 1024];
  let raw = enc.get_mut().ok_or_else(|| io::Error::other("encoder missing"))?;
  let mut in_pos = 0usize;
  while in_pos < input.len() {
    let (mut ib, mut ob) = (InBuffer::around(&input[in_pos..]), OutBuffer::around(&mut tmp[..]));
    if let Err(e) = raw.run(&mut ib, &mut ob) {
      enc.discard();
      return Err(e);
    }
    in_pos += ib.pos();
    let written = ob.pos();
    if written > 0 {
      out.extend_from_slice(&tmp[..written]);
    }
  }
  if eof {
    loop {
      let mut ob = OutBuffer::around(&mut tmp[..]);
      let rem = match raw.finish(&mut ob, true) {
        Ok(r) => r,
        Err(e) => {
          enc.discard();
          return Err(e);
        }
      };
      let written = ob.pos();
      if written > 0 {
        out.extend_from_slice(&tmp[..written]);
      }
      if rem == 0 {
        break;
      }
    }
    Ok((None, ntex::util::Bytes::from(out)))
  } else {
    Ok((Some(StreamEncoder::Zstd(enc)), ntex::util::Bytes::from(out)))
  }
}
enum StreamEncoder {
  Flate(FlateStreamEnc),
  Br(Box<StdBrEnc>),
  Zstd(PooledCodec<zstd::stream::raw::Encoder<'static>>),
}
pub fn compress_bytes_native(enc: CompressionEncoding, input: &[u8]) -> io::Result<ntex::util::Bytes> {
  match enc {
    CompressionEncoding::Gzip | CompressionEncoding::Deflate => {
      let is_gz = enc == CompressionEncoding::Gzip;
      let mut out = Vec::with_capacity((input.len() / 2).max(64) + if is_gz { 18 } else { 0 });
      is_gz.then(|| out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]));
      thread_local! { static TLS_COMP: RefCell<[Option<flate2::Compress>; 2]> = const { RefCell::new([None, None]) }; }
      TLS_COMP.with(|cell| -> io::Result<()> {
        let mut slots = cell.borrow_mut();
        let comp = slots[usize::from(!is_gz)].get_or_insert_with(|| flate2::Compress::new(flate2::Compression::default(), !is_gz));
        comp.reset();
        let mut in_pos = 0usize;
        loop {
          (out.len() == out.capacity()).then(|| out.reserve(out.capacity().max(256)));
          let before_in = comp.total_in();
          let status = comp.compress_vec(&input[in_pos..], &mut out, if in_pos >= input.len() { flate2::FlushCompress::Finish } else { flate2::FlushCompress::None }).map_err(io::Error::other)?;
          in_pos += (comp.total_in() - before_in) as usize;
          bail_if!(status == flate2::Status::StreamEnd, Ok(()));
        }
      })?;
      if is_gz {
        let mut crc = flate2::Crc::new();
        crc.update(input);
        out.extend_from_slice(&crc.sum().to_le_bytes());
        out.extend_from_slice(&crc.amount().to_le_bytes());
      }
      Ok(ntex::util::Bytes::from(out))
    }
    CompressionEncoding::Zstd => with_tls_slot!(
      TLS_ZSTD_COMP: zstd::bulk::Compressor<'static>,
      init: zstd::bulk::Compressor::new(zstd::DEFAULT_COMPRESSION_LEVEL)?,
      reset: |_c| {},
      |comp, _s| { let mut out = Vec::with_capacity(zstd::zstd_safe::compress_bound(input.len())); comp.compress_to_buffer(input, &mut out)?; Ok(ntex::util::Bytes::from(out)) }
    ),
    CompressionEncoding::Br => {
      let mut w = new_brotli_enc(input.len().saturating_add(16).next_power_of_two().trailing_zeros().clamp(10, 18));
      (w.write_all(input)?, Ok(w.into_inner().0.freeze())).1
    }
  }
}
async fn maybe_offload<T: Send + 'static>(offload: bool, f: impl FnOnce() -> T + Send + 'static) -> io::Result<T> {
  if offload && let Ok(h) = tokio::runtime::Handle::try_current() { h.spawn_blocking(f).await.map_err(io::Error::other) } else { Ok(f()) }
}
async fn offload_dec<T: Send + 'static>(offload: bool, f: impl FnOnce() -> T + Send + 'static) -> Result<T, HttpError> {
  maybe_offload(offload, f).await.map_err(task_err)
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
pub fn compress_stream_native<B: AsRef<[u8]> + Send + 'static, E: Send + 'static, S: Stream<Item = Result<B, E>> + Send + Unpin + 'static>(
  enc: CompressionEncoding, inp: S, offload_threshold: usize, map_err: fn(io::Error) -> E,
) -> Pin<Box<dyn Stream<Item = Result<ntex::util::Bytes, E>> + Send>> {
  Box::pin(stream::unfold(Some((inp, None::<StreamEncoder>, 0usize)), move |st| async move {
    let (mut inp, mut enc_state, mut total_in) = st?;
    loop {
      let (mut batch, mut eof) = (ChunkBatch::Empty, false);
      match inp.next().await {
        Some(Ok(c)) if c.as_ref().is_empty() => continue,
        Some(Ok(c)) => {
          batch.push(c);
          while batch.len() < offload_threshold && !eof {
            match futures_util::FutureExt::now_or_never(inp.next()) {
              Some(Some(Ok(m))) => batch.push(m),
              Some(Some(Err(e))) => return Some((Err(e), None)),
              Some(None) => eof = true,
              None => break,
            }
          }
          total_in = total_in.saturating_add(batch.len());
        }
        Some(Err(e)) => return Some((Err(e), None)),
        None => eof = true,
      }
      if enc_state.is_none() && eof {
        let step = maybe_offload(batch.len() >= offload_threshold, move || compress_bytes_native(enc, batch.as_slice())).await.and_then(|r| r);
        return match step {
          Ok(v) => (!v.is_empty()).then(|| (Ok(v), None)),
          Err(err) => Some((Err(map_err(err)), None)),
        };
      }
      let step = maybe_offload(batch.len() >= offload_threshold || (eof && total_in >= offload_threshold), move || {
        let state = match enc_state.take() {
          Some(s) => s,
          None => match enc {
            CompressionEncoding::Gzip => StreamEncoder::Flate(FlateStreamEnc::new(true)?),
            CompressionEncoding::Deflate => StreamEncoder::Flate(FlateStreamEnc::new(false)?),
            CompressionEncoding::Br => StreamEncoder::Br(Box::new(new_brotli_enc(18))),
            CompressionEncoding::Zstd => StreamEncoder::Zstd(PooledCodec::acquire(
              &ZSTD_ENC_STREAM_POOL,
              |e| zstd::stream::raw::Operation::reinit(e).is_ok(),
              || zstd::stream::raw::Encoder::new(zstd::DEFAULT_COMPRESSION_LEVEL),
            )?),
          },
        };
        let d = batch.as_slice();
        match state {
          StreamEncoder::Flate(x) => x.step(d, eof),
          StreamEncoder::Br(mut x) => {
            (!d.is_empty()).then(|| x.write_all(d)).transpose()?;
            if eof {
              Ok((None, x.into_inner().0.freeze()))
            } else {
              let out = x.get_mut().0.take();
              Ok((Some(StreamEncoder::Br(x)), out))
            }
          }
          StreamEncoder::Zstd(x) => step_zstd(x, d, eof),
        }
      })
      .await
      .and_then(|r: io::Result<_>| r);
      match step {
        Ok((_, v)) if eof => return (!v.is_empty()).then(|| (Ok(v), None)),
        Ok((next_state, v)) if !v.is_empty() => return Some((Ok(v), Some((inp, next_state, total_in)))),
        Ok((next_state, _)) => enc_state = next_state,
        Err(err) => return Some((Err(map_err(err)), None)),
      }
    }
  }))
}
