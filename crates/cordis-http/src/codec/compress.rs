use super::{PooledCodec, maybe_offload};
use crate::body::{ChunkBatch, CompressionEncoding, NativeBytesWriter, native_to_bytes};
use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};
use std::io::{self, Write};
use std::{cell::RefCell, pin::Pin};

const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
type StdBrEnc = brotli::CompressorWriter<NativeBytesWriter>;

thread_local! {
  static GZIP_ENC_STREAM_POOL: RefCell<Vec<flate2::Compress>> = const { RefCell::new(Vec::new()) };
  static DEFLATE_ENC_STREAM_POOL: RefCell<Vec<flate2::Compress>> = const { RefCell::new(Vec::new()) };
  static ZSTD_ENC_STREAM_POOL: RefCell<Vec<zstd::stream::raw::Encoder<'static>>> = const { RefCell::new(Vec::new()) };
}

fn new_brotli_enc(lgwin: u32) -> StdBrEnc {
  brotli::CompressorWriter::new(NativeBytesWriter::default(), 4096, 4, lgwin)
}
fn write_gzip_trailer(out: &mut Vec<u8>, crc: &flate2::Crc) {
  out.extend_from_slice(&crc.sum().to_le_bytes());
  out.extend_from_slice(&crc.amount().to_le_bytes());
}
fn compress_flate_into(comp: &mut flate2::Compress, input: &[u8], out: &mut Vec<u8>, eof: bool) -> Result<(), flate2::CompressError> {
  let mut in_pos = 0usize;
  loop {
    (out.len() == out.capacity()).then(|| out.reserve(out.capacity().max(256)));
    let (bi, bo) = (comp.total_in(), comp.total_out());
    let flush = if eof && in_pos >= input.len() { flate2::FlushCompress::Finish } else { flate2::FlushCompress::None };
    let status = comp.compress_vec(&input[in_pos..], out, flush)?;
    in_pos += (comp.total_in() - bi) as usize;
    if status == flate2::Status::StreamEnd || (!eof && in_pos >= input.len() && comp.total_out() == bo) {
      return Ok(());
    }
  }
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
      out.extend_from_slice(&GZIP_HEADER);
      self.header_sent = true;
    }
    if !input.is_empty()
      && let Some(crc) = &mut self.crc
    {
      crc.update(input);
    }
    if let Err(e) = compress_flate_into(comp, input, &mut out, eof) {
      self.comp.discard();
      return Err(io::Error::other(e));
    }
    if eof {
      if let Some(crc) = &self.crc {
        write_gzip_trailer(&mut out, crc);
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
  let raw = enc.get_mut().ok_or_else(|| io::Error::other("encoder missing"))?;
  let mut in_pos = 0usize;
  while in_pos < input.len() {
    if out.len() == out.capacity() {
      out.reserve((input.len() - in_pos).clamp(4096, 64 * 1024));
    }
    let pos = out.len();
    let (mut ib, mut ob) = (InBuffer::around(&input[in_pos..]), OutBuffer::around_pos(&mut out, pos));
    let res = raw.run(&mut ib, &mut ob);
    let consumed = ib.pos();
    if let Err(e) = res {
      enc.discard();
      return Err(e);
    }
    in_pos += consumed;
  }
  if eof {
    loop {
      if out.len() == out.capacity() {
        out.reserve(4096);
      }
      let pos = out.len();
      let mut ob = OutBuffer::around_pos(&mut out, pos);
      let res = raw.finish(&mut ob, true);
      match res {
        Ok(0) => break,
        Ok(_) => {}
        Err(e) => {
          enc.discard();
          return Err(e);
        }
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
pub fn compress_bytes(enc: CompressionEncoding, input: &[u8]) -> io::Result<Vec<u8>> {
  match enc {
    CompressionEncoding::Gzip | CompressionEncoding::Deflate => {
      let is_gz = enc == CompressionEncoding::Gzip;
      let mut out = Vec::with_capacity((input.len() / 2).max(64) + if is_gz { 18 } else { 0 });
      is_gz.then(|| out.extend_from_slice(&GZIP_HEADER));
      thread_local! { static TLS_COMP: RefCell<[Option<flate2::Compress>; 2]> = const { RefCell::new([None, None]) }; }
      TLS_COMP.with(|cell| -> io::Result<()> {
        let mut slots = cell.borrow_mut();
        let comp = slots[usize::from(!is_gz)].get_or_insert_with(|| flate2::Compress::new(flate2::Compression::default(), !is_gz));
        comp.reset();
        compress_flate_into(comp, input, &mut out, true).map_err(io::Error::other)
      })?;
      if is_gz {
        let mut crc = flate2::Crc::new();
        crc.update(input);
        write_gzip_trailer(&mut out, &crc);
      }
      Ok(out)
    }
    CompressionEncoding::Zstd => super::with_tls_slot!(
      TLS_ZSTD_COMP: zstd::bulk::Compressor<'static>,
      init: zstd::bulk::Compressor::new(zstd::DEFAULT_COMPRESSION_LEVEL)?,
      reset: |_c| {},
      |comp, _s| { let mut out = Vec::with_capacity(zstd::zstd_safe::compress_bound(input.len())); comp.compress_to_buffer(input, &mut out)?; Ok(out) }
    ),
    CompressionEncoding::Br => {
      let mut w = brotli::CompressorWriter::new(Vec::new(), 4096, 4, input.len().saturating_add(16).next_power_of_two().trailing_zeros().clamp(10, 18));
      (w.write_all(input)?, Ok(w.into_inner())).1
    }
  }
}
pub fn compress_bytes_native(enc: CompressionEncoding, input: &[u8]) -> io::Result<ntex::util::Bytes> {
  compress_bytes(enc, input).map(ntex::util::Bytes::from)
}
pub async fn compress_bytes_offload_native<B: AsRef<[u8]> + Send + 'static>(enc: CompressionEncoding, input: B, offload_threshold: usize) -> io::Result<ntex::util::Bytes> {
  maybe_offload(input.as_ref().len() >= offload_threshold, move || compress_bytes_native(enc, input.as_ref())).await?
}
pub async fn compress_bytes_offload(enc: CompressionEncoding, input: Bytes, offload_threshold: usize) -> io::Result<Bytes> {
  maybe_offload(input.len() >= offload_threshold, move || compress_bytes(enc, &input).map(Bytes::from)).await?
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
