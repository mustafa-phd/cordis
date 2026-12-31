use crate::body::CompressionEncoding;
use crate::error::{HttpError, HttpErrorCode};
use std::{cell::RefCell, thread::LocalKey};

pub(super) const DECOMPRESS_OFFLOAD_THRESHOLD: usize = 8 * 1024;
pub(super) const INLINE_DECOMPRESS_BUDGET_LIMIT: usize = 64 * 1024;
const INLINE_OFFLOAD_SENTINEL: &str = "__cordis_inline_offload__";
const MAX_DECOMPRESS_PREALLOC: usize = 256 * 1024;
const ZSTD_WINDOW_LOG_MAX: u32 = 23;
const MAX_DECOMPRESS_FRAMES: usize = 64;
const MAX_EMPTY_DECOMPRESS_FRAMES: usize = 8;
const STREAM_POOL_CAP: usize = 8;

type StdBrState = brotli::BrotliState<brotli::enc::StandardAlloc, brotli::enc::StandardAlloc, brotli::enc::StandardAlloc>;

fn new_brotli_state() -> StdBrState {
  brotli::BrotliState::new(brotli::enc::StandardAlloc::default(), brotli::enc::StandardAlloc::default(), brotli::enc::StandardAlloc::default())
}

pub(super) fn dec_msg(m: &str) -> HttpError {
  HttpError::decode_error(m)
}

fn dec_err(e: impl std::fmt::Display) -> HttpError {
  HttpError::decode_error(format!("decompress: {e}"))
}

pub(super) fn task_err(e: impl std::fmt::Display) -> HttpError {
  HttpError::decode_error(format!("decompress task failed: {e}"))
}

fn brotli_run_chunk<A8: brotli::Allocator<u8>, A32: brotli::Allocator<u32>, AHC: brotli::Allocator<brotli::HuffmanCode>>(
  state: &mut brotli::BrotliState<A8, A32, AHC>, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, scratch: &mut Vec<u8>, finish: bool, inline_cap: Option<usize>,
) -> Result<(usize, bool, bool), HttpError> {
  if scratch.len() < 8 * 1024 {
    scratch.resize(8 * 1024, 0);
  }
  let (mut in_pos, mut probe) = (0usize, [0u8; 1]);
  loop {
    bail_if!(inline_cap.is_some_and(|ic| out.len() >= ic), Ok((in_pos, false, true)));
    let allow = b.step_allow(scratch.len(), out.len(), inline_cap);
    let dst = if allow == 0 { &mut probe[..] } else { &mut scratch[..allow] };
    let (mut avail_in, mut avail_out, mut out_off, mut total_out) = (input.len() - in_pos, dst.len(), 0usize, 0usize);
    let res = brotli::BrotliDecompressStream(&mut avail_in, &mut in_pos, input, &mut avail_out, &mut out_off, dst, &mut total_out, state);
    ensure!(!(allow == 0 && out_off > 0), b.err());
    if out_off > 0 {
      b.consume(out_off)?;
      if let Some(rem) = b.rem.filter(|_| out.capacity() < out.len() + out_off) {
        out.reserve_exact(out.capacity().max(256).min(out_off.saturating_add(rem)).max(out_off));
      }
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
pub(super) struct FrameStats {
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
pub(super) use with_tls_slot;

thread_local! {
  static INFLATE_STREAM_POOL: RefCell<Vec<flate2::Decompress>> = const { RefCell::new(Vec::new()) };
  static ZSTD_STREAM_POOL: RefCell<Vec<zstd::stream::raw::Decoder<'static>>> = const { RefCell::new(Vec::new()) };
}

pub(super) struct PooledCodec<T: 'static>(Option<T>, &'static LocalKey<RefCell<Vec<T>>>, fn(&mut T) -> bool);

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
  pub(super) fn acquire<E>(pool: &'static LocalKey<RefCell<Vec<T>>>, reset: fn(&mut T) -> bool, make: impl FnOnce() -> Result<T, E>) -> Result<Self, E> {
    let reused = pool.try_with(|cell| cell.try_borrow_mut().ok().and_then(|mut p| p.pop())).ok().flatten();
    Ok(Self(Some(reused.map_or_else(make, Ok)?), pool, reset))
  }

  pub(super) fn get_mut(&mut self) -> Option<&mut T> {
    self.0.as_mut()
  }

  fn dec_mut(&mut self) -> Result<&mut T, HttpError> {
    self.0.as_mut().ok_or_else(|| dec_msg("decoder missing"))
  }

  pub(super) fn discard(&mut self) {
    self.0 = None;
  }
}

#[derive(Clone, Copy)]
pub(super) struct Budget {
  max_body: Option<usize>,
  max_ratio: Option<usize>,
  comp_in: usize,
  pub(super) dec_out: usize,
  rem: Option<usize>,
  reason: &'static str,
  code: HttpErrorCode,
}

impl Budget {
  pub(super) fn new(max_body: Option<usize>, max_ratio: Option<usize>, comp_in: usize) -> Result<Self, HttpError> {
    let mut b = Self { max_body, max_ratio, comp_in: 0, dec_out: 0, rem: None, reason: "", code: HttpErrorCode::DecodeError };
    b.add_input(comp_in).map(|()| b)
  }

  #[inline]
  fn err(&self) -> HttpError {
    HttpError::new(self.reason, Some(self.code), None, None, None, None, None)
  }

  pub(super) fn add_input(&mut self, n: usize) -> Result<(), HttpError> {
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
    self.dec_out = self.dec_out.saturating_add(n);
    Ok(())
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
  dec: &mut zstd::stream::raw::Decoder<'static>, input: &[u8], b: &mut Budget, (out, scratch): (&mut Vec<u8>, &mut Vec<u8>), in_frame: &mut bool, st: &mut FrameStats, inline_cap: Option<usize>,
) -> Result<(usize, bool), HttpError> {
  use zstd::stream::raw::{InBuffer, Operation, OutBuffer};
  let (mut in_pos, mut probe) = (0usize, [0u8; 1]);
  while in_pos < input.len() || *in_frame {
    bail_if!(inline_cap.is_some_and(|ic| out.len() >= ic), Ok((in_pos, true)));
    let draining = in_pos >= input.len();
    let limit = b.rem.unwrap_or(usize::MAX).min(inline_cap.map_or(usize::MAX, |ic| ic.saturating_sub(out.len())));
    let (hint, consumed, written) = if limit == 0 {
      let (mut ib, mut ob) = (InBuffer::around(if draining { &[] } else { &input[in_pos..] }), OutBuffer::around(&mut probe[..]));
      let hint = dec.run(&mut ib, &mut ob).map_err(dec_err)?;
      let (consumed, written) = (ib.pos(), ob.pos());
      ensure!(written == 0, b.err());
      (hint, consumed, 0)
    } else {
      if out.len() == out.capacity() {
        let grow = out.capacity().clamp(4096, 64 * 1024).min(limit);
        if limit < usize::MAX {
          out.reserve_exact(grow);
        } else {
          out.reserve(grow);
        }
      }
      let spare = out.capacity() - out.len();
      if spare > 0 && spare <= limit {
        let pos = out.len();
        let (mut ib, mut ob) = (InBuffer::around(if draining { &[] } else { &input[in_pos..] }), OutBuffer::around_pos(out, pos));
        let res = dec.run(&mut ib, &mut ob);
        let (consumed, written) = (ib.pos(), ob.pos() - pos);
        let hint = res.map_err(dec_err)?;
        if written > 0 {
          b.consume(written)?;
          st.frame_out += written;
        }
        (hint, consumed, written)
      } else {
        if scratch.len() < 16 * 1024 {
          scratch.resize(16 * 1024, 0);
        }
        let allow = limit.min(scratch.len());
        let (mut ib, mut ob) = (InBuffer::around(if draining { &[] } else { &input[in_pos..] }), OutBuffer::around(&mut scratch[..allow]));
        let hint = dec.run(&mut ib, &mut ob).map_err(dec_err)?;
        let (consumed, written) = (ib.pos(), ob.pos());
        if written > 0 {
          b.consume(written)?;
          out.extend_from_slice(&scratch[..written]);
          st.frame_out += written;
        }
        (hint, consumed, written)
      }
    };
    in_pos += consumed;
    if hint == 0 {
      st.record()?;
      *in_frame = false;
      dec.reinit().map_err(dec_err)?;
      bail_if!(draining, Ok((in_pos, false)));
    } else if draining && (limit == 0 || written == 0) {
      break;
    } else if !draining {
      *in_frame = true;
      ensure!(limit > 0 || consumed > 0, b.err());
      ensure!(consumed > 0 || written > 0, dec_msg("decompress: stalled zstd stream"));
    }
  }
  Ok((in_pos, false))
}

fn inflate_into(
  dec: &mut flate2::Decompress, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, scratch: &mut Vec<u8>, finish_on_eof: bool, inline_cap: Option<usize>,
) -> Result<(usize, bool, bool), HttpError> {
  let cap_limit = b.rem.map(|rem| out.len().saturating_add(rem));
  let step_limit = cap_limit.map_or(inline_cap, |l| Some(inline_cap.map_or(l, |ic| l.min(ic))));
  let mut in_pos = 0usize;
  loop {
    bail_if!(inline_cap.is_some_and(|ic| out.len() >= ic), Ok((in_pos, false, true)));
    let at_cap = cap_limit.is_some_and(|limit| out.len() >= limit);
    if !at_cap && out.len() == out.capacity() {
      let doubled = out.capacity().max(256).saturating_mul(2);
      if let Some(limit) = step_limit {
        out.reserve_exact(doubled.min(limit).max(out.len() + 1).min(cap_limit.unwrap_or(usize::MAX)) - out.len());
      } else {
        out.reserve(doubled - out.len());
      }
    }
    let at_eof = finish_on_eof && in_pos >= input.len();
    let flush = if at_eof || (at_cap && finish_on_eof) { flate2::FlushDecompress::Finish } else { flate2::FlushDecompress::None };
    let (bi, bo) = (dec.total_in(), dec.total_out());
    let status = if at_cap {
      dec.decompress(&input[in_pos..], &mut [0u8; 1], flush).map_err(dec_err)?
    } else if let Some(limit) = step_limit.filter(|&l| out.capacity() > l) {
      if scratch.len() < 16 * 1024 {
        scratch.resize(16 * 1024, 0);
      }
      let allow = limit.saturating_sub(out.len()).min(scratch.len());
      let st = dec.decompress(&input[in_pos..], &mut scratch[..allow], flush).map_err(dec_err)?;
      out.extend_from_slice(&scratch[..(dec.total_out() - bo) as usize]);
      st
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

pub(super) struct GzParser {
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

  fn push_into(&mut self, dec: &mut flate2::Decompress, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, scratch: &mut Vec<u8>, inline_cap: Option<usize>) -> Result<(usize, bool), HttpError> {
    let mut pos = 0usize;
    while pos < input.len() {
      match self.state {
        GzState::Header => {
          let Some(h) = self.take::<10>(input, &mut pos) else { break };
          ensure!(h[0] == 0x1f && h[1] == 0x8b && h[2] == 8, dec_msg("decompress: invalid gzip header"));
          ensure!((h[3] & 0xe0) == 0, dec_msg("decompress: invalid gzip flags"));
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
        GzState::SkipNul(flg, stage) => {
          (pos, self.state) = memchr::memchr(0, &input[pos..]).map_or((input.len(), self.state), |n| (pos + n + 1, GzState::after_header(flg, stage)));
        }
        GzState::Body => {
          let (start_out, (consumed, ended, hit_cap)) = (out.len(), inflate_into(dec, &input[pos..], b, out, scratch, false, inline_cap)?);
          let written = out.len() - start_out;
          (pos, self.st.frame_out) = (pos + consumed, self.st.frame_out + written);
          if written > 0 {
            self.crc.update(&out[start_out..]);
          }
          if ended {
            self.state = GzState::Trailer;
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

pub(super) enum StreamDecoder {
  Gz(Box<(PooledCodec<flate2::Decompress>, GzParser)>),
  DeflateInit(Option<u8>),
  Inflate { dec: PooledCodec<flate2::Decompress>, ended: bool },
  Br { state: Box<StdBrState>, ended: bool },
  Zstd(PooledCodec<zstd::stream::raw::Decoder<'static>>, bool, FrameStats),
}

impl StreamDecoder {
  pub(super) fn new(enc: CompressionEncoding) -> Result<Self, HttpError> {
    Ok(match enc {
      CompressionEncoding::Gzip => Self::Gz(Box::new((PooledCodec::acquire(&INFLATE_STREAM_POOL, |d| (d.reset(false), true).1, || Ok(flate2::Decompress::new(false)))?, GzParser::new()))),
      CompressionEncoding::Deflate => Self::DeflateInit(None),
      CompressionEncoding::Br => Self::Br { state: Box::new(new_brotli_state()), ended: false },
      CompressionEncoding::Zstd => Self::Zstd(PooledCodec::acquire(&ZSTD_STREAM_POOL, |d| zstd::stream::raw::Operation::reinit(d).is_ok(), new_raw_zstd_decoder)?, false, FrameStats::default()),
    })
  }

  pub(super) fn completed_frames(&self) -> usize {
    match self {
      Self::Gz(g) => g.1.st.frames,
      Self::Zstd(_, _, st) => st.frames,
      _ => 0,
    }
  }

  #[inline(never)]
  pub(super) fn finish_into(self, b: &mut Budget, out: &mut Vec<u8>, scratch: &mut Vec<u8>) -> Result<(), HttpError> {
    match self {
      Self::DeflateInit(None) | Self::Inflate { ended: true, .. } | Self::Br { ended: true, .. } => {}
      Self::DeflateInit(Some(byte)) => {
        Self::init_deflate(Some(byte), &[], b, out, scratch, true, None)?;
      }
      Self::Inflate { mut dec, .. } => drop(inflate_into(dec.dec_mut()?, &[], b, out, scratch, true, None)?),
      Self::Gz(g) => g.1.finish()?,
      Self::Br { mut state, .. } => drop(brotli_run_chunk(&mut state, &[], b, out, scratch, true, None)?),
      Self::Zstd(mut p, mut inf, mut st) => {
        if inf {
          zstd_run_chunk(p.dec_mut()?, &[], b, (out, scratch), &mut inf, &mut st, None)?;
        }
        ensure!(!inf, dec_msg("decompress: incomplete zstd frame"));
      }
    }
    Ok(())
  }

  fn init_deflate(first: Option<u8>, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, scratch: &mut Vec<u8>, finish: bool, inline_cap: Option<usize>) -> Result<(Self, usize, bool), HttpError> {
    let owned = first.map(|byte| [&[byte][..], input].concat());
    let data = owned.as_deref().unwrap_or(input);
    let cap = data.len().saturating_mul(4).min(b.rem.unwrap_or(usize::MAX)).min(inline_cap.unwrap_or(MAX_DECOMPRESS_PREALLOC)).min(MAX_DECOMPRESS_PREALLOC);
    if out.capacity() - out.len() < cap {
      out.reserve(cap - (out.capacity() - out.len()));
    }
    let start_len = out.len();
    let mut dec = PooledCodec::acquire(&INFLATE_STREAM_POOL, |d| (d.reset(false), true).1, || Ok(flate2::Decompress::new(false)))?;
    let (consumed, ended, hit_cap) = try_zlib_or_raw(data, b, false, |zlib, bud| {
      if !zlib {
        out.truncate(start_len);
      }
      let d = dec.dec_mut()?;
      d.reset(zlib);
      inflate_into(d, data, bud, out, scratch, finish, inline_cap)
    })?;
    Ok((Self::Inflate { dec, ended }, consumed, hit_cap))
  }

  pub(super) fn push_into(&mut self, input: &[u8], b: &mut Budget, out: &mut Vec<u8>, scratch: &mut Vec<u8>, inline_cap: Option<usize>) -> Result<(usize, bool), HttpError> {
    bail_if!(input.is_empty(), Ok((0, false)));
    bail_if!(inline_cap == Some(0), Ok((0, true)));
    let reserve_out = |out: &mut Vec<u8>| {
      let cap = input.len().saturating_mul(4).min(b.rem.unwrap_or(usize::MAX)).min(inline_cap.unwrap_or(MAX_DECOMPRESS_PREALLOC)).min(MAX_DECOMPRESS_PREALLOC);
      if out.capacity() - out.len() < cap {
        out.reserve(cap - (out.capacity() - out.len()));
      }
    };
    match self {
      Self::DeflateInit(first) => {
        if first.is_none() && input.len() == 1 {
          *first = Some(input[0]);
          return Ok((1, false));
        }
        let had_first = first.is_some();
        let (next, consumed, hit_cap) = Self::init_deflate(*first, input, b, out, scratch, false, inline_cap)?;
        if !had_first || consumed > 0 {
          *self = next;
        }
        Ok((consumed.saturating_sub(usize::from(had_first)), hit_cap))
      }
      Self::Inflate { ended: true, .. } | Self::Br { ended: true, .. } => Ok((input.len(), false)),
      Self::Br { state, ended } => {
        reserve_out(out);
        brotli_run_chunk(state, input, b, out, scratch, false, inline_cap).map(|(c, done, hit)| {
          *ended = done;
          (c, hit)
        })
      }
      Self::Gz(g) => {
        reserve_out(out);
        g.1.push_into(g.0.dec_mut()?, input, b, out, scratch, inline_cap)
      }
      Self::Zstd(p, inf, st) => {
        reserve_out(out);
        zstd_run_chunk(p.dec_mut()?, input, b, (out, scratch), inf, st, inline_cap)
      }
      Self::Inflate { dec, ended } => {
        reserve_out(out);
        inflate_into(dec.dec_mut()?, input, b, out, scratch, false, inline_cap).map(|(c, done, hit)| {
          *ended = done;
          (c, hit)
        })
      }
    }
  }
}

#[inline]
fn try_zlib_or_raw<T>(data: &[u8], b: &mut Budget, keep_zlib_err: bool, mut run: impl FnMut(bool, &mut Budget) -> Result<T, HttpError>) -> Result<T, HttpError> {
  if data.len() >= 2 && (data[0] & 0x0F) == 8 && (data[0] >> 4) <= 7 && u16::from_be_bytes([data[0], data[1]]).is_multiple_of(31) {
    let mut zb = *b;
    return match run(true, &mut zb) {
      Ok(v) => {
        *b = zb;
        Ok(v)
      }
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

fn with_tls_scratch<R>(f: impl FnOnce(&mut Vec<u8>) -> R) -> R {
  thread_local! { static TLS_DEC_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) }; }
  TLS_DEC_SCRATCH.with(|cell| f(&mut cell.borrow_mut()))
}

pub(super) fn decompress_bytes_with_budget(enc: CompressionEncoding, data: &[u8], mut b: Budget) -> Result<Vec<u8>, HttpError> {
  let h = if enc == CompressionEncoding::Gzip && data.len() >= 18 { gzip_isize_hint(data) } else { 0 };
  let cap = (if h > 0 { h } else { data.len().saturating_mul(4) }).min(b.rem.unwrap_or(usize::MAX)).min(MAX_DECOMPRESS_PREALLOC);
  match enc {
    CompressionEncoding::Gzip => with_tls_scratch(|scratch| {
      with_tls_decompress(false, |dec| {
        let (mut out, mut parser) = (Vec::with_capacity(cap), GzParser::new());
        parser.push_into(dec, data, &mut b, &mut out, scratch, None)?;
        parser.finish().map(|()| out)
      })
    }),
    CompressionEncoding::Deflate => with_tls_scratch(|scratch| {
      let mut out = Vec::with_capacity(cap);
      try_zlib_or_raw(data, &mut b, true, |zlib, bud| {
        if !zlib {
          out.clear();
        }
        with_tls_decompress(zlib, |dec| inflate_into(dec, data, bud, &mut out, scratch, true, None).map(|(c, _, _)| c))
      })
      .map(|_| out)
    }),
    CompressionEncoding::Br => with_tls_scratch(|scratch| {
      let (mut out, mut state) = (Vec::with_capacity(cap), new_brotli_state());
      brotli_run_chunk(&mut state, data, &mut b, &mut out, scratch, true, None).map(|_| out)
    }),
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

#[inline(never)]
fn decompress_zstd_tls_stream(data: &[u8], mut b: Budget, cap: usize) -> Result<Vec<u8>, HttpError> {
  use zstd::stream::raw::Operation;
  with_tls_scratch(|scratch| {
    with_tls_slot!(
      TLS_ZSTD_STREAM: zstd::stream::raw::Decoder<'static>,
      init: new_raw_zstd_decoder()?,
      reset: |d| if d.reinit().is_err() { *d = new_raw_zstd_decoder()?; },
      |dec, slot| {
        let (mut out, mut inf, mut st) = (Vec::with_capacity(cap), false, FrameStats::default());
        let res = zstd_run_chunk(dec, data, &mut b, (&mut out, scratch), &mut inf, &mut st, None)
          .and_then(|_| if inf { Err(dec_msg("decompress: incomplete zstd frame")) } else { Ok(()) });
        if res.is_err() && dec.reinit().is_err() {
          *slot = None;
        }
        res.map(|()| out)
      }
    )
  })
}

pub(super) fn decompress_bytes_layers_sync(encs: &[CompressionEncoding], data: &[u8], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Vec<u8>, HttpError> {
  bail_if!(data.is_empty() || encs.is_empty(), Ok(data.to_vec()));
  let budget = Budget::new(max_body, max_ratio, data.len())?;
  let mut cur: Option<Vec<u8>> = None;
  for &enc in encs.iter().rev() {
    let inp = cur.as_deref().unwrap_or(data);
    cur = Some(if inp.is_empty() { Vec::new() } else { decompress_bytes_with_budget(enc, inp, budget)? });
  }
  Ok(cur.unwrap_or_default())
}

pub(super) fn try_decompress_layers_inline(encs: &[CompressionEncoding], data: &[u8], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Option<Vec<u8>>, HttpError> {
  bail_if!(data.is_empty() || encs.is_empty(), Ok(Some(data.to_vec())));
  bail_if!(data.len() >= DECOMPRESS_OFFLOAD_THRESHOLD, Ok(None));
  let base_budget = Budget::new(max_body, max_ratio, data.len())?;
  let mut inline_rem = INLINE_DECOMPRESS_BUDGET_LIMIT;
  let mut cur: Option<Vec<u8>> = None;
  for &enc in encs.iter().rev() {
    let inp = cur.as_deref().unwrap_or(data);
    if inp.is_empty() {
      cur = Some(Vec::new());
      continue;
    }
    let big_hint = (enc == CompressionEncoding::Zstd && matches!(zstd::zstd_safe::get_frame_content_size(inp), Ok(Some(sz)) if sz > inline_rem as u64))
      || (enc == CompressionEncoding::Gzip && inp.len() >= 18 && gzip_isize_hint(inp) > inline_rem);
    bail_if!(big_hint, Ok(None));
    let probe = !base_budget.rem.is_some_and(|r| r <= inline_rem);
    let ib = if probe {
      Budget { max_body: Some(inline_rem), max_ratio: None, comp_in: data.len(), dec_out: 0, rem: Some(inline_rem), reason: INLINE_OFFLOAD_SENTINEL, code: HttpErrorCode::DecodeError }
    } else {
      base_budget
    };
    match decompress_bytes_with_budget(enc, inp, ib) {
      Ok(out) => {
        inline_rem = inline_rem.saturating_sub(out.len());
        cur = Some(out);
      }
      Err(e) if probe && e.message() == INLINE_OFFLOAD_SENTINEL => return Ok(None),
      Err(e) => return Err(e),
    }
  }
  Ok(Some(cur.unwrap_or_default()))
}
