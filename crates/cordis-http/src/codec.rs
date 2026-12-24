use std::io::{self, Write};
use std::pin::Pin;

use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};

use crate::body::{CompressionEncoding, HttpResponse, NativeBytesWriter, ResponseBody, native_to_bytes};
use crate::error::HttpError;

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
  fn set(&mut self, b: Budget) {
    (self.rem, self.reason, self.exceeded) = (b.0, b.1, None);
  }
  fn map_err(&self, e: io::Error) -> HttpError {
    self.exceeded.map_or_else(|| HttpError::decode_error(format!("decompress: {e}")), HttpError::decode_error)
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

enum StreamDecoder {
  Gz(flate2::write::GzDecoder<LimWriter>),
  DeflateInit(Option<u8>),
  Zlib(flate2::write::ZlibDecoder<LimWriter>),
  Raw(flate2::write::DeflateDecoder<LimWriter>),
  Br(Box<brotli::DecompressorWriter<LimWriter>>),
}
impl StreamDecoder {
  fn new(enc: CompressionEncoding) -> Self {
    match enc {
      CompressionEncoding::Gzip => Self::Gz(flate2::write::GzDecoder::new(LimWriter::default())),
      CompressionEncoding::Deflate => Self::DeflateInit(None),
      CompressionEncoding::Br => Self::Br(Box::new(brotli::DecompressorWriter::new(LimWriter::default(), 4096))),
    }
  }
  fn map_fin(e: io::Error, b: Budget) -> HttpError {
    if e.kind() == io::ErrorKind::Other && !b.1.is_empty() && e.to_string() == b.1 { HttpError::decode_error(b.1) } else { HttpError::decode_error(format!("decompress: {e}")) }
  }
  fn wf_pair<W: Write>(w: &mut W, first: Option<u8>, input: &[u8], b: Budget, inner: fn(&mut W) -> &mut LimWriter, flush: bool) -> Result<Vec<u8>, HttpError> {
    inner(w).set(b);
    let mut res = first.map_or(Ok(()), |byte| w.write_all(&[byte]));
    if res.is_ok() {
      res = if flush { w.write_all(input).and_then(|()| w.flush()) } else { w.write_all(input) };
    }
    if let Err(e) = res {
      return Err(inner(w).map_err(e));
    }
    Ok(std::mem::take(&mut inner(w).buf))
  }
  fn push(&mut self, mut input: &[u8], b: Budget, flush: bool) -> Result<Vec<u8>, HttpError> {
    if input.is_empty() {
      return Ok(Vec::new());
    }
    match self {
      Self::Gz(d) => {
        d.get_mut().set(b);
        while !input.is_empty() {
          let n = d.write(input).map_err(|e| d.get_ref().map_err(e))?;
          if n == 0 {
            let w = std::mem::replace(d, flate2::write::GzDecoder::new(LimWriter::default())).finish().map_err(|e| Self::map_fin(e, b))?;
            *d = flate2::write::GzDecoder::new(w);
            let n2 = d.write(input).map_err(|e| d.get_ref().map_err(e))?;
            if n2 == 0 {
              return Err(HttpError::decode_error("decompress: stalled gzip stream"));
            }
            input = &input[n2..];
          } else {
            input = &input[n..];
          }
        }
        if flush {
          d.flush().map_err(|e| d.get_ref().map_err(e))?;
        }
        Ok(std::mem::take(&mut d.get_mut().buf))
      }
      Self::DeflateInit(first) => {
        if first.is_none() && input.len() == 1 {
          *first = Some(input[0]);
          return Ok(Vec::new());
        }
        let prev = *first;
        let mut z = flate2::write::ZlibDecoder::new(LimWriter::default());
        if let Ok(out) = Self::wf_pair(&mut z, prev, input, b, flate2::write::ZlibDecoder::get_mut, flush) {
          *self = Self::Zlib(z);
          return Ok(out);
        }
        if let Some(reason) = z.get_ref().exceeded {
          return Err(HttpError::decode_error(reason));
        }
        let mut r = flate2::write::DeflateDecoder::new(LimWriter::default());
        let out = Self::wf_pair(&mut r, prev, input, b, flate2::write::DeflateDecoder::get_mut, flush)?;
        *self = Self::Raw(r);
        Ok(out)
      }
      Self::Zlib(d) => Self::wf_pair(d, None, input, b, flate2::write::ZlibDecoder::get_mut, flush),
      Self::Raw(d) => Self::wf_pair(d, None, input, b, flate2::write::DeflateDecoder::get_mut, flush),
      Self::Br(d) => Self::wf_pair(d.as_mut(), None, input, b, brotli::DecompressorWriter::get_mut, flush),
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
        if Self::wf_pair(&mut z, Some(byte), &[], b, flate2::write::ZlibDecoder::get_mut, false).is_ok()
          && let Ok(w) = z.finish()
        {
          return Ok(w.buf);
        }
        let mut r = flate2::write::DeflateDecoder::new(LimWriter::default());
        Self::wf_pair(&mut r, Some(byte), &[], b, flate2::write::DeflateDecoder::get_mut, false)?;
        fin!(r)
      }
      Self::Gz(mut d) => fin!(d),
      Self::Zlib(mut d) => fin!(d),
      Self::Raw(mut d) => fin!(d),
      Self::Br(mut d) => {
        d.get_mut().set(b);
        d.into_inner().map(|w| w.buf).map_err(|w| HttpError::decode_error(w.exceeded.unwrap_or("decompress: brotli truncated")))
      }
    }
  }
}

fn append_fin(mut out: Vec<u8>, fin: Vec<u8>) -> Vec<u8> {
  if out.is_empty() {
    return fin;
  }
  out.extend_from_slice(&fin);
  out
}

fn push_and_finish(mut dec: StreamDecoder, inp: &[u8], b: Budget) -> Result<Vec<u8>, HttpError> {
  let out = if inp.is_empty() { Vec::new() } else { dec.push(inp, b, false)? };
  let fin = dec.finish(b.consume(out.len())?)?;
  Ok(append_fin(out, fin))
}

pub fn decompress_bytes(enc: CompressionEncoding, data: &[u8], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Vec<u8>, HttpError> {
  if data.is_empty() {
    return Ok(Vec::new());
  }
  if max_body.is_some_and(|m| data.len() > m) {
    return Err(HttpError::decode_error("compressed body exceeded max_body_bytes"));
  }
  let b = Budget::compute(max_body, max_ratio, data.len(), 0)?;
  let mut dec = StreamDecoder::new(enc);
  if let StreamDecoder::Gz(ref mut d) = dec {
    d.get_mut().buf.reserve(data.len().min(max_body.unwrap_or(usize::MAX)));
  }
  let out = push_and_finish(dec, data, b)?;
  Budget::compute(max_body, max_ratio, data.len(), out.len())?;
  Ok(out)
}

const DECOMPRESS_OFFLOAD_THRESHOLD: usize = 8 * 1024;

async fn run_layers(layers: Vec<StreamDecoder>, chunk: Bytes, b: Budget, eof: bool, offload: bool) -> Result<(Vec<StreamDecoder>, Vec<u8>), HttpError> {
  maybe_offload(offload, move || {
    if eof {
      let r = layers.into_iter().enumerate().try_fold(Vec::new(), |acc, (i, dec)| push_and_finish(dec, if i == 0 { chunk.as_ref() } else { acc.as_slice() }, b));
      (Vec::new(), r)
    } else {
      let mut ls = layers;
      let r = ls.iter_mut().enumerate().try_fold(Vec::new(), |acc, (i, dec)| dec.push(if i == 0 { chunk.as_ref() } else { acc.as_slice() }, b, true));
      (ls, r)
    }
  })
  .await
  .map_err(|e| HttpError::decode_error(format!("decompress task failed: {e}")))
  .and_then(|(ls, r)| r.map(|out| (ls, out)))
}

macro_rules! try_unfold {
  ($expr:expr) => {
    match $expr {
      Ok(v) => v,
      Err(e) => return Some((Err(e), None)),
    }
  };
}

pub(crate) fn wrap_response(mut resp: HttpResponse, encs: &[CompressionEncoding], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<HttpResponse, HttpError> {
  if encs.len() > 4 {
    return Err(HttpError::decode_error("too many stacked content-encoding layers"));
  }
  let raw = resp.body.into_stream();
  let layers: Vec<StreamDecoder> = encs.iter().rev().copied().map(StreamDecoder::new).collect();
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
      let b = try_unfold!(Budget::compute(max_body, max_ratio, comp_in, dec_out));
      let offload = chunk.len() >= DECOMPRESS_OFFLOAD_THRESHOLD || (eof && comp_in >= DECOMPRESS_OFFLOAD_THRESHOLD);
      let (next_ls, cur) = try_unfold!(run_layers(layers, chunk, b, eof, offload).await);
      layers = next_ls;
      if cur.is_empty() {
        if eof {
          return None;
        }
        continue;
      }
      dec_out = dec_out.saturating_add(cur.len());
      try_unfold!(Budget::compute(max_body, max_ratio, comp_in, dec_out));
      return Some((Ok(Bytes::from(cur)), (!eof).then_some((raw, layers, comp_in, dec_out))));
    }
  });
  resp.headers.remove_discard("content-encoding");
  resp.headers.remove_discard("content-length");
  resp.body = ResponseBody::from_stream(decoded).with_max_body_bytes(max_body);
  Ok(resp)
}

enum StreamEncoder {
  Gzip(flate2::write::GzEncoder<NativeBytesWriter>),
  Deflate(flate2::write::ZlibEncoder<NativeBytesWriter>),
  Br(Box<brotli::CompressorWriter<NativeBytesWriter>>),
}
macro_rules! enc_map {
  ($self:expr, $x:ident => $body:expr) => {
    match $self {
      Self::Gzip($x) => $body,
      Self::Deflate($x) => $body,
      Self::Br($x) => $body,
    }
  };
}
impl StreamEncoder {
  fn new(enc: CompressionEncoding) -> Self {
    match enc {
      CompressionEncoding::Gzip => Self::Gzip(flate2::write::GzEncoder::new(NativeBytesWriter::default(), Default::default())),
      CompressionEncoding::Deflate => Self::Deflate(flate2::write::ZlibEncoder::new(NativeBytesWriter::default(), Default::default())),
      CompressionEncoding::Br => Self::Br(Box::new(brotli::CompressorWriter::new(NativeBytesWriter::default(), 4096, 4, 18))),
    }
  }
  fn write_all(&mut self, d: &[u8]) -> io::Result<()> {
    enc_map!(self, x => x.write_all(d))
  }
  fn push(&mut self, d: &[u8]) -> io::Result<ntex::util::Bytes> {
    self.write_all(d)?;
    Ok(enc_map!(self, x => x.get_mut().0.take()))
  }
  fn finish(self) -> io::Result<ntex::util::Bytes> {
    match self {
      Self::Gzip(x) => x.finish().map(|w| w.0.freeze()),
      Self::Deflate(x) => x.finish().map(|w| w.0.freeze()),
      Self::Br(x) => Ok(x.into_inner().0.freeze()),
    }
  }
}

async fn maybe_offload<T: Send + 'static>(offload: bool, f: impl FnOnce() -> T + Send + 'static) -> io::Result<T> {
  if offload && let Ok(handle) = tokio::runtime::Handle::try_current() {
    return handle.spawn_blocking(f).await.map_err(io::Error::other);
  }
  Ok(f())
}

pub fn compress_bytes_native(enc: CompressionEncoding, input: &[u8]) -> io::Result<ntex::util::Bytes> {
  let mut e = StreamEncoder::new(enc);
  if !input.is_empty() {
    e.write_all(input)?;
  }
  e.finish()
}

pub fn compress_bytes(enc: CompressionEncoding, input: &[u8]) -> io::Result<Vec<u8>> {
  compress_bytes_native(enc, input).map(|b| b.to_vec())
}

pub async fn compress_bytes_native_async<B: AsRef<[u8]> + Send + 'static>(enc: CompressionEncoding, input: B, offload_threshold: usize) -> io::Result<ntex::util::Bytes> {
  maybe_offload(input.as_ref().len() >= offload_threshold, move || compress_bytes_native(enc, input.as_ref())).await?
}

pub async fn compress_bytes_async(enc: CompressionEncoding, input: Bytes, offload_threshold: usize) -> io::Result<Bytes> {
  compress_bytes_native_async(enc, input, offload_threshold).await.map(native_to_bytes)
}

fn compress_batch(enc: CompressionEncoding, state: Option<StreamEncoder>, buf: &[u8], finish: bool) -> (Option<StreamEncoder>, io::Result<ntex::util::Bytes>) {
  let mut e = state.unwrap_or_else(|| StreamEncoder::new(enc));
  if finish {
    let res = if !buf.is_empty() { e.write_all(buf).and_then(|()| e.finish()) } else { e.finish() };
    return (None, res);
  }
  if buf.is_empty() {
    return (Some(e), Ok(ntex::util::Bytes::new()));
  }
  match e.push(buf) {
    Ok(v) => (Some(e), Ok(v)),
    Err(err) => (None, Err(err)),
  }
}

pub fn compress_stream_native<B, E, S>(enc: CompressionEncoding, inp: S, offload_threshold: usize, map_err: fn(io::Error) -> E) -> Pin<Box<dyn Stream<Item = Result<ntex::util::Bytes, E>> + Send>>
where
  B: AsRef<[u8]> + Default + Send + 'static,
  E: Send + 'static,
  S: Stream<Item = Result<B, E>> + Send + Unpin + 'static,
{
  Box::pin(stream::unfold(Some((inp, None::<StreamEncoder>, 0usize)), move |st| async move {
    let (mut inp, mut enc_state, mut total_in) = st?;
    loop {
      let mut buf = Vec::new();
      let mut eof = false;
      match inp.next().await {
        Some(Ok(c)) if c.as_ref().is_empty() => continue,
        Some(Ok(c)) => {
          buf.extend_from_slice(c.as_ref());
          while buf.len() < offload_threshold {
            match futures_util::FutureExt::now_or_never(inp.next()) {
              Some(Some(Ok(m))) => buf.extend_from_slice(m.as_ref()),
              Some(Some(Err(e))) => return Some((Err(e), None)),
              Some(None) => {
                eof = true;
                break;
              }
              None => break,
            }
          }
          total_in = total_in.saturating_add(buf.len());
        }
        Some(Err(e)) => return Some((Err(e), None)),
        None => eof = true,
      }
      let offload = buf.len() >= offload_threshold || (eof && total_in >= offload_threshold);
      let (next_state, res) = try_unfold!(maybe_offload(offload, move || compress_batch(enc, enc_state, &buf, eof)).await.map_err(map_err));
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
