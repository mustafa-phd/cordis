use std::io::{self, Write};
use std::pin::Pin;

use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};

use crate::body::{CompressionEncoding, HttpResponse, NativeBytesWriter, ResponseBody, native_to_bytes};
use crate::error::HttpError;

const DECOMPRESS_OFFLOAD_THRESHOLD: usize = 8 * 1024;
const INLINE_DECOMPRESS_BUDGET_LIMIT: usize = 64 * 1024;
const ZSTD_WINDOW_LOG_MAX: u32 = 23;

fn new_zstd_decoder(w: LimWriter) -> Result<zstd::stream::write::Decoder<'static, LimWriter>, HttpError> {
  let mut dec = zstd::stream::write::Decoder::new(w).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
  dec.window_log_max(ZSTD_WINDOW_LOG_MAX).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
  Ok(dec)
}

#[derive(Clone, Copy)]
struct Budget(Option<usize>, &'static str);
impl Budget {
  fn compute(max_body: Option<usize>, max_ratio: Option<usize>, comp_in: usize, dec_out: usize) -> Result<Self, HttpError> {
    let rc = max_ratio.map(|r| comp_in.max(1).saturating_mul(r).max(64 * 1024));
    let (cap, reason) = match (max_body, rc) {
      (Some(m), Some(r)) if m <= r => (Some(m), "decompressed body exceeded max_body_bytes"),
      (Some(_), Some(r)) | (None, Some(r)) => (Some(r), "decompressed body exceeded safety ratio"),
      (Some(m), None) => (Some(m), "decompressed body exceeded max_body_bytes"),
      (None, None) => (None, ""),
    };
    match cap {
      Some(c) if dec_out > c => Err(HttpError::decode_error(reason)),
      Some(c) => Ok(Self(Some(c - dec_out), reason)),
      None => Ok(Self(None, reason)),
    }
  }
  fn consume(self, n: usize) -> Result<Self, HttpError> {
    match self.0 {
      Some(rem) if n > rem => Err(HttpError::decode_error(self.1)),
      Some(rem) => Ok(Self(Some(rem - n), self.1)),
      None => Ok(self),
    }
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
    fn set(&mut self, b: Budget) { (self.rem, self.reason, self.exceeded) = (b.0, b.1, None); }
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
      self.rem = Some(rem - data.len());
    }
    self.buf.extend_from_slice(data);
    Ok(data.len())
  }
  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

trait MultiFrameDecoder: Write + Sized {
  const STALLED_MSG: &'static str;
  fn lim_ref(&self) -> &LimWriter;
  fn lim_mut(&mut self) -> &mut LimWriter;
  fn finish_frame(&mut self) -> io::Result<()>;
  fn rebuild(w: LimWriter) -> Result<Self, HttpError>;
}
impl MultiFrameDecoder for flate2::write::GzDecoder<LimWriter> {
  const STALLED_MSG: &'static str = "decompress: stalled gzip stream";
  fn lim_ref(&self) -> &LimWriter {
    self.get_ref()
  }
  fn lim_mut(&mut self) -> &mut LimWriter {
    self.get_mut()
  }
  fn finish_frame(&mut self) -> io::Result<()> {
    self.try_finish()
  }
  fn rebuild(w: LimWriter) -> Result<Self, HttpError> {
    Ok(Self::new(w))
  }
}
impl MultiFrameDecoder for zstd::stream::write::Decoder<'static, LimWriter> {
  const STALLED_MSG: &'static str = "decompress: stalled zstd stream";
  fn lim_ref(&self) -> &LimWriter {
    self.get_ref()
  }
  fn lim_mut(&mut self) -> &mut LimWriter {
    self.get_mut()
  }
  fn finish_frame(&mut self) -> io::Result<()> {
    self.do_finish()
  }
  fn rebuild(w: LimWriter) -> Result<Self, HttpError> {
    new_zstd_decoder(w)
  }
}

enum StreamDecoder {
  Gz(flate2::write::GzDecoder<LimWriter>),
  DeflateInit(Option<u8>),
  Zlib(flate2::write::ZlibDecoder<LimWriter>),
  Raw(flate2::write::DeflateDecoder<LimWriter>),
  Br(Box<brotli::DecompressorWriter<LimWriter>>),
  Zstd(Box<zstd::stream::write::Decoder<'static, LimWriter>>),
}
impl StreamDecoder {
  crate::fwd_methods! {
    fn new(enc: CompressionEncoding) -> Result<Self, HttpError> {
      Ok(match enc {
        CompressionEncoding::Gzip => Self::Gz(flate2::write::GzDecoder::new(LimWriter::default())),
        CompressionEncoding::Deflate => Self::DeflateInit(None),
        CompressionEncoding::Br => Self::Br(Box::new(brotli::DecompressorWriter::new(LimWriter::default(), 4096))),
        CompressionEncoding::Zstd => Self::Zstd(Box::new(new_zstd_decoder(LimWriter::default())?)),
      })
    }
    fn map_fin(e: io::Error, b: Budget) -> HttpError { if e.kind() == io::ErrorKind::Other && !b.1.is_empty() && e.to_string() == b.1 { HttpError::decode_error(b.1) } else { HttpError::decode_error(format!("decompress: {e}")) } }
    fn write_flush<W: Write>(w: &mut W, first: Option<u8>, input: &[u8], b: Budget, inner: fn(&mut W) -> &mut LimWriter, flush: bool) -> Result<Vec<u8>, HttpError> { inner(w).set(b); first.map_or(Ok(()), |byte| w.write_all(&[byte])).and_then(|()| w.write_all(input)).and_then(|()| if flush { w.flush() } else { Ok(()) }).map_err(|e| inner(w).map_err(e))?; Ok(std::mem::take(&mut inner(w).buf)) }
  }
  fn push_multi_frame<W: MultiFrameDecoder>(dec: &mut W, mut input: &[u8], b: Budget, flush: bool) -> Result<Vec<u8>, HttpError> {
    dec.lim_mut().set(b);
    while !input.is_empty() {
      let mut n = dec.write(input).map_err(|e| dec.lim_ref().map_err(e))?;
      if n == 0 {
        dec.finish_frame().map_err(|e| dec.lim_ref().map_err(e))?;
        let w = std::mem::take(dec.lim_mut());
        *dec = W::rebuild(w)?;
        n = dec.write(input).map_err(|e| dec.lim_ref().map_err(e))?;
        if n == 0 {
          return Err(HttpError::decode_error(W::STALLED_MSG));
        }
      }
      input = &input[n..];
    }
    if flush {
      dec.flush().map_err(|e| dec.lim_ref().map_err(e))?;
    }
    Ok(std::mem::take(&mut dec.lim_mut().buf))
  }
  fn push(&mut self, input: &[u8], b: Budget, flush: bool) -> Result<Vec<u8>, HttpError> {
    if input.is_empty() {
      return Ok(Vec::new());
    }
    match self {
      Self::Gz(d) => Self::push_multi_frame(d, input, b, flush),
      Self::DeflateInit(first) => {
        if first.is_none() && input.len() == 1 {
          *first = Some(input[0]);
          return Ok(Vec::new());
        }
        let prev = *first;
        let mut z = flate2::write::ZlibDecoder::new(LimWriter::default());
        if let Ok(out) = Self::write_flush(&mut z, prev, input, b, flate2::write::ZlibDecoder::get_mut, flush) {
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
      Self::Zstd(dec) => Self::push_multi_frame(dec.as_mut(), input, b, flush),
    }
  }
  fn finish(self, b: Budget) -> Result<Vec<u8>, HttpError> {
    macro_rules! fin {
      ($d:ident) => {{
        $d.get_mut().set(b);
        $d.finish().map(|w| w.buf).map_err(|e| Self::map_fin(e, b))
      }};
    }
    match self {
      Self::DeflateInit(None) => Ok(Vec::new()),
      Self::DeflateInit(Some(byte)) => {
        let mut z = flate2::write::ZlibDecoder::new(LimWriter::default());
        if Self::write_flush(&mut z, Some(byte), &[], b, flate2::write::ZlibDecoder::get_mut, false).is_ok()
          && let Ok(w) = z.finish()
        {
          return Ok(w.buf);
        }
        let mut r = flate2::write::DeflateDecoder::new(LimWriter::default());
        Self::write_flush(&mut r, Some(byte), &[], b, flate2::write::DeflateDecoder::get_mut, false)?;
        fin!(r)
      }
      Self::Gz(mut d) => fin!(d),
      Self::Zlib(mut d) => fin!(d),
      Self::Raw(mut d) => fin!(d),
      Self::Br(mut d) => {
        d.get_mut().set(b);
        d.into_inner().map(|w| w.buf).map_err(|w| HttpError::decode_error(w.exceeded.unwrap_or("decompress: brotli truncated")))
      }
      Self::Zstd(mut d) => fin!(d),
    }
  }
  fn push_and_finish(mut self, inp: &[u8], b: Budget) -> Result<Vec<u8>, HttpError> {
    let mut out = if inp.is_empty() { Vec::new() } else { self.push(inp, b, false)? };
    let fin = self.finish(b.consume(out.len())?)?;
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
  raw_hint.min(b.0.unwrap_or(usize::MAX)).min(256 * 1024)
}

fn inflate_with_tls(input: &[u8], zlib_header: bool, b: Budget, out: &mut Vec<u8>) -> Result<usize, HttpError> {
  thread_local! {
    static TLS_DECOMPRESS: std::cell::RefCell<Option<flate2::Decompress>> = const { std::cell::RefCell::new(None) };
  }
  let cap_limit = b.0.map(|rem| out.len().saturating_add(rem));
  TLS_DECOMPRESS.with(|cell| {
    let mut slot = cell.borrow_mut();
    let dec = match slot.as_mut() {
      Some(d) => {
        d.reset(zlib_header);
        d
      }
      None => slot.insert(flate2::Decompress::new(zlib_header)),
    };
    let mut in_pos = 0usize;
    loop {
      if out.len() == out.capacity() {
        let next_cap = if let Some(limit) = cap_limit {
          if out.len() >= limit {
            // Probe with 1 extra byte to detect whether the stream still has output bytes (bomb) or is at stream end.
            let mut probe = [0u8; 1];
            let before_in = dec.total_in();
            let before_out = dec.total_out();
            let status = dec.decompress(&input[in_pos..], &mut probe, flate2::FlushDecompress::Finish).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
            in_pos += (dec.total_in() - before_in) as usize;
            if dec.total_out() > before_out {
              return Err(HttpError::decode_error(b.1));
            }
            if status == flate2::Status::StreamEnd {
              return Ok(in_pos);
            }
            return Err(HttpError::decode_error("decompress: truncated stream"));
          }
          (out.capacity().max(256).saturating_mul(2)).min(limit)
        } else {
          out.capacity().max(256).saturating_mul(2)
        };
        out.reserve(next_cap - out.len());
      }
      let before_in = dec.total_in();
      let status = dec.decompress_vec(&input[in_pos..], out, flate2::FlushDecompress::None).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
      let consumed = (dec.total_in() - before_in) as usize;
      in_pos += consumed;
      if let Some(limit) = cap_limit
        && out.len() > limit
      {
        return Err(HttpError::decode_error(b.1));
      }
      match status {
        flate2::Status::StreamEnd => return Ok(in_pos),
        flate2::Status::Ok | flate2::Status::BufError => {
          if in_pos >= input.len() && out.len() < out.capacity() {
            let before_in2 = dec.total_in();
            let st2 = dec.decompress_vec(&[], out, flate2::FlushDecompress::Finish).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
            in_pos += (dec.total_in() - before_in2) as usize;
            if let Some(limit) = cap_limit
              && out.len() > limit
            {
              return Err(HttpError::decode_error(b.1));
            }
            if st2 == flate2::Status::StreamEnd {
              return Ok(in_pos);
            }
            if out.len() < out.capacity() {
              return Err(HttpError::decode_error("decompress: truncated stream"));
            }
          }
        }
      }
    }
  })
}

fn decompress_gzip_tls(data: &[u8], mut b: Budget, cap: usize) -> Result<Vec<u8>, HttpError> {
  let mut out = Vec::with_capacity(cap);
  let mut pos = 0usize;
  while pos < data.len() {
    if data.len() - pos < 18 || data[pos] != 0x1f || data[pos + 1] != 0x8b || data[pos + 2] != 8 {
      return Err(HttpError::decode_error("decompress: invalid gzip header"));
    }
    let flg = data[pos + 3];
    if (flg & 0xe0) != 0 {
      return Err(HttpError::decode_error("decompress: invalid gzip flags"));
    }
    pos += 10;
    if (flg & 0x04) != 0 {
      if data.len() - pos < 2 {
        return Err(HttpError::decode_error("decompress: truncated gzip extra"));
      }
      let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
      pos += 2;
      if data.len() - pos < xlen {
        return Err(HttpError::decode_error("decompress: truncated gzip extra"));
      }
      pos += xlen;
    }
    if (flg & 0x08) != 0 {
      let nul = memchr::memchr(0, &data[pos..]).ok_or_else(|| HttpError::decode_error("decompress: truncated gzip fname"))?;
      pos += nul + 1;
    }
    if (flg & 0x10) != 0 {
      let nul = memchr::memchr(0, &data[pos..]).ok_or_else(|| HttpError::decode_error("decompress: truncated gzip fcomment"))?;
      pos += nul + 1;
    }
    if (flg & 0x02) != 0 {
      if data.len() - pos < 2 {
        return Err(HttpError::decode_error("decompress: truncated gzip fhcrc"));
      }
      pos += 2;
    }
    let start_out = out.len();
    let consumed = inflate_with_tls(&data[pos..], false, b, &mut out)?;
    pos += consumed;
    if data.len() - pos < 8 {
      return Err(HttpError::decode_error("decompress: truncated gzip trailer"));
    }
    let expected_crc = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
    let expected_isize = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
    pos += 8;
    let member_out = &out[start_out..];
    let mut crc = flate2::Crc::new();
    crc.update(member_out);
    if crc.sum() != expected_crc || crc.amount() != expected_isize {
      return Err(HttpError::decode_error("decompress: corrupt gzip stream does not have a matching check value"));
    }
    b = b.consume(member_out.len())?;
  }
  Ok(out)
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
  if let Some(rem) = b.0
    && content_size > rem as u64
  {
    return Some(Err(HttpError::decode_error(b.1)));
  }
  let target_len = usize::try_from(content_size).ok()?;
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
    let mut out = Vec::with_capacity(target_len);
    dec.decompress_to_buffer(data, &mut out).map_err(|e| HttpError::decode_error(format!("decompress: {e}")))?;
    Ok(out)
  }))
}

pub fn decompress_bytes(enc: CompressionEncoding, data: &[u8], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Vec<u8>, HttpError> {
  if data.is_empty() {
    return Ok(Vec::new());
  }
  if max_body.is_some_and(|m| data.len() > m) {
    return Err(HttpError::decode_error("compressed body exceeded max_body_bytes"));
  }
  let b = Budget::compute(max_body, max_ratio, data.len(), 0)?;
  let cap = decompress_hint(enc, data, b);
  let out = match enc {
    CompressionEncoding::Gzip => decompress_gzip_tls(data, b, cap)?,
    CompressionEncoding::Deflate => {
      let mut out = Vec::with_capacity(cap);
      if looks_like_zlib(data) {
        match inflate_with_tls(data, true, b, &mut out) {
          Ok(_) => {
            Budget::compute(max_body, max_ratio, data.len(), out.len())?;
            return Ok(out);
          }
          Err(e) if !b.1.is_empty() && e.message() == b.1 => return Err(e),
          Err(zlib_err) => {
            out.clear();
            match inflate_with_tls(data, false, b, &mut out) {
              Ok(_) => out,
              Err(_) => return Err(zlib_err),
            }
          }
        }
      } else {
        inflate_with_tls(data, false, b, &mut out)?;
        out
      }
    }
    CompressionEncoding::Br => {
      let mut w = LimWriter::with_capacity(cap);
      w.set(b);
      let mut d = brotli::DecompressorWriter::new(w, 4096);
      d.write_all(data).map_err(|e| d.get_ref().map_err(e))?;
      d.into_inner().map(|w| w.buf).map_err(|w| HttpError::decode_error(w.exceeded.unwrap_or("decompress: brotli truncated")))?
    }
    CompressionEncoding::Zstd => match decompress_zstd_tls_single(data, b) {
      Some(res) => res?,
      None => StreamDecoder::Zstd(Box::new(new_zstd_decoder(LimWriter::with_capacity(cap))?)).push_and_finish(data, b)?,
    },
  };
  Budget::compute(max_body, max_ratio, data.len(), out.len())?;
  Ok(out)
}

pub(crate) fn wrap_response(mut resp: HttpResponse, encs: &[CompressionEncoding], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<HttpResponse, HttpError> {
  if encs.len() > 4 {
    return Err(HttpError::decode_error("too many stacked content-encoding layers"));
  }
  let raw = resp.body.into_stream();
  let layers: Vec<StreamDecoder> = encs.iter().rev().copied().map(StreamDecoder::new).collect::<Result<_, _>>()?;
  let decoded = stream::unfold(Some((raw, layers, 0usize, 0usize)), move |state| async move {
    let (mut raw, mut layers, mut comp_in, mut dec_out) = state?;
    loop {
      let (chunk, eof) = match raw.next().await {
        Some(Ok(c)) if c.is_empty() => continue,
        Some(Ok(c)) => {
          comp_in = comp_in.saturating_add(c.len());
          if max_body.is_some_and(|m| comp_in > m) {
            return Some((Err(HttpError::decode_error("compressed body exceeded max_body_bytes")), None));
          }
          (c, false)
        }
        Some(Err(e)) => return Some((Err(e), None)),
        None => (Bytes::new(), true),
      };
      if eof && comp_in == 0 {
        return None;
      }
      let b = match Budget::compute(max_body, max_ratio, comp_in, dec_out) {
        Ok(b) => b,
        Err(e) => return Some((Err(e), None)),
      };
      let offload = layers.len() > 1
        || chunk.len() >= DECOMPRESS_OFFLOAD_THRESHOLD
        || dec_out >= INLINE_DECOMPRESS_BUDGET_LIMIT
        || b.0.is_none_or(|rem| rem > INLINE_DECOMPRESS_BUDGET_LIMIT)
        || (eof && comp_in >= DECOMPRESS_OFFLOAD_THRESHOLD);
      let step = maybe_offload(offload, move || {
        if eof {
          let r = layers.into_iter().enumerate().try_fold(Vec::new(), |acc, (i, dec)| dec.push_and_finish(if i == 0 { chunk.as_ref() } else { acc.as_slice() }, b));
          (Vec::new(), r)
        } else {
          let r = layers.iter_mut().enumerate().try_fold(Vec::new(), |acc, (i, dec)| dec.push(if i == 0 { chunk.as_ref() } else { acc.as_slice() }, b, true));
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
      dec_out = dec_out.saturating_add(cur.len());
      if let Err(e) = Budget::compute(max_body, max_ratio, comp_in, dec_out) {
        return Some((Err(e), None));
      }
      return Some((Ok(Bytes::from(cur)), (!eof).then_some((raw, layers, comp_in, dec_out))));
    }
  });
  resp.headers.remove_ntex(&ntex::http::header::CONTENT_ENCODING);
  resp.headers.remove_ntex(&ntex::http::header::CONTENT_LENGTH);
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
