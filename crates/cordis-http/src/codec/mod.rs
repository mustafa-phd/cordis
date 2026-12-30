mod compress;
mod decoders;

pub use compress::{compress_bytes, compress_bytes_native, compress_bytes_offload, compress_bytes_offload_native, compress_stream, compress_stream_native};

use self::decoders::{
  Budget, DECOMPRESS_OFFLOAD_THRESHOLD, INLINE_DECOMPRESS_BUDGET_LIMIT, PooledCodec, StreamDecoder, dec_msg, decompress_bytes_layers_sync, decompress_bytes_with_budget, task_err,
  try_decompress_layers_inline, with_tls_slot,
};
use crate::body::{ChunkBatch, CompressionEncoding, HttpResponse, ResponseBody};
use crate::error::HttpError;
use bytes::{Bytes, BytesMut};
use futures_util::stream::{self, Stream, StreamExt};
use std::{io, pin::Pin};

const DECOMPRESS_BATCH_CAP: usize = 64 * 1024;
const DECOMPRESS_SLAB_MIN: usize = 64 * 1024;

pub fn decompress_bytes(enc: CompressionEncoding, data: &[u8], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Vec<u8>, HttpError> {
  bail_if!(data.is_empty(), Ok(Vec::new()));
  decompress_bytes_with_budget(enc, data, Budget::new(max_body, max_ratio, data.len())?)
}

pub async fn decompress_bytes_layers(raw: Bytes, layers: Vec<CompressionEncoding>, max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Bytes, HttpError> {
  bail_if!(raw.is_empty() || layers.is_empty(), Ok(raw));
  if let Some(buf) = try_decompress_layers_inline(&layers, raw.as_ref(), max_body, max_ratio)? {
    return Ok(Bytes::from(buf));
  }
  offload_dec(true, move || decompress_bytes_layers_sync(&layers, raw.as_ref(), max_body, max_ratio).map(Bytes::from)).await?
}

pub type BoxCodecStream<E> = Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>;

struct DecompressWork {
  layers: Vec<(StreamDecoder, Budget)>,
  work_a: Vec<u8>,
  work_b: Vec<u8>,
  scratch: Vec<u8>,
  slab: BytesMut,
}

impl DecompressWork {
  fn new(encs: &[CompressionEncoding], max_body: Option<usize>, max_ratio: Option<usize>, comp_in: usize) -> Result<Self, HttpError> {
    let layers = encs.iter().rev().copied().map(|enc| Ok((StreamDecoder::new(enc)?, Budget::new(max_body, max_ratio, comp_in)?))).collect::<Result<Vec<_>, HttpError>>()?;
    Ok(Self { layers, work_a: Vec::new(), work_b: Vec::new(), scratch: Vec::new(), slab: BytesMut::new() })
  }

  fn finish_slab(&mut self) -> Bytes {
    if self.work_a.is_empty() {
      return Bytes::new();
    }
    if self.slab.capacity() < self.work_a.len() {
      self.slab.reserve(self.work_a.len().max(DECOMPRESS_SLAB_MIN));
    }
    self.slab.extend_from_slice(&self.work_a);
    self.slab.split().freeze()
  }

  fn run_batch(&mut self, input: &[u8], eof: bool) -> Result<Bytes, HttpError> {
    if !eof {
      for (i, (dec, b)) in self.layers.iter_mut().enumerate() {
        let inp = if i == 0 {
          self.work_a.clear();
          input
        } else {
          std::mem::swap(&mut self.work_a, &mut self.work_b);
          self.work_a.clear();
          self.work_b.as_slice()
        };
        if !inp.is_empty() {
          dec.push_into(inp, b, &mut self.work_a, &mut self.scratch, None)?;
        }
      }
    } else {
      for (i, (mut dec, mut b)) in std::mem::take(&mut self.layers).into_iter().enumerate() {
        let inp = if i == 0 {
          self.work_a.clear();
          input
        } else {
          std::mem::swap(&mut self.work_a, &mut self.work_b);
          self.work_a.clear();
          self.work_b.as_slice()
        };
        if !inp.is_empty() {
          dec.push_into(inp, &mut b, &mut self.work_a, &mut self.scratch, None)?;
        }
        dec.finish_into(&mut b, &mut self.work_a, &mut self.scratch)?;
      }
    }
    Ok(self.finish_slab())
  }
}

pub fn decompress_stream<E: Send + 'static, S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static>(
  inp: S, encs: &[CompressionEncoding], max_body: Option<usize>, max_ratio: Option<usize>, map_err: fn(HttpError) -> E,
) -> Result<BoxCodecStream<E>, E> {
  bail_if!(encs.is_empty(), Ok(Box::pin(inp)));
  let in_budget = Budget::new(max_body, max_ratio, 0).map_err(map_err)?;
  let encs = encs.to_vec();
  Ok(Box::pin(stream::unfold(Some((inp, encs, None::<DecompressWork>, in_budget, 0usize, Bytes::new(), false)), move |state| async move {
    let (mut raw, encs, mut work, mut in_budget, mut comp_in, mut pending, mut eof_seen) = state?;
    loop {
      let (mut batch, mut eof) = (ChunkBatch::<Bytes>::Empty, eof_seen);
      if !pending.is_empty() {
        batch.push(std::mem::take(&mut pending));
      } else if !eof_seen {
        match raw.next().await {
          Some(Ok(c)) if c.is_empty() => continue,
          Some(Ok(c)) => {
            comp_in = comp_in.saturating_add(c.len());
            let add_res = match &mut work {
              Some(w) => w.layers.iter_mut().try_for_each(|(_, b)| b.add_input(c.len())),
              None => in_budget.add_input(c.len()),
            };
            if let Err(e) = add_res {
              return Some((Err(map_err(e)), None));
            }
            batch.push(c);
          }
          Some(Err(e)) => return Some((Err(e), None)),
          None => {
            eof = true;
            eof_seen = true;
          }
        }
      }
      while !eof && batch.len() < DECOMPRESS_BATCH_CAP {
        match futures_util::FutureExt::now_or_never(raw.next()) {
          Some(Some(Ok(c))) if c.is_empty() => continue,
          Some(Some(Ok(c))) => {
            comp_in = comp_in.saturating_add(c.len());
            let add_res = match &mut work {
              Some(w) => w.layers.iter_mut().try_for_each(|(_, b)| b.add_input(c.len())),
              None => in_budget.add_input(c.len()),
            };
            if let Err(e) = add_res {
              return Some((Err(map_err(e)), None));
            }
            batch.push(c);
          }
          Some(Some(Err(e))) => return Some((Err(e), None)),
          Some(None) => {
            eof = true;
            eof_seen = true;
          }
          None => break,
        }
      }
      bail_if!(eof && comp_in == 0, None);
      if work.is_none() && eof {
        if batch.len() < DECOMPRESS_OFFLOAD_THRESHOLD {
          match try_decompress_layers_inline(&encs, batch.as_slice(), max_body, max_ratio) {
            Ok(Some(out)) => return (!out.is_empty()).then(|| (Ok(Bytes::from(out)), None)),
            Err(e) => return Some((Err(map_err(e)), None)),
            Ok(None) => {
              // Exceeded INLINE_DECOMPRESS_BUDGET_LIMIT: fall through to streaming inline-cap chunking.
              eof = false;
            }
          }
        } else {
          let res = offload_dec(true, move || decompress_bytes_layers_sync(&encs, batch.as_slice(), max_body, max_ratio).map(Bytes::from)).await.and_then(|r| r);
          return match res {
            Ok(out) => (!out.is_empty()).then(|| (Ok(out), None)),
            Err(e) => Some((Err(map_err(e)), None)),
          };
        }
      }
      let mut w = match work.take() {
        Some(w) => w,
        None => match DecompressWork::new(&encs, max_body, max_ratio, comp_in) {
          Ok(w) => w,
          Err(e) => return Some((Err(map_err(e)), None)),
        },
      };
      let offload = w.layers.len() > 1
        || batch.len() >= DECOMPRESS_OFFLOAD_THRESHOLD
        || (eof && comp_in >= DECOMPRESS_OFFLOAD_THRESHOLD)
        || w.layers.iter().any(|(d, b)| {
          let f = d.completed_frames();
          b.dec_out >= INLINE_DECOMPRESS_BUDGET_LIMIT || f > 1 || (f >= 1 && !batch.is_empty())
        });
      if !offload && !eof && w.layers.len() == 1 {
        w.work_a.clear();
        let (dec, b) = &mut w.layers[0];
        let cap = Some(INLINE_DECOMPRESS_BUDGET_LIMIT.saturating_sub(b.dec_out).max(1));
        let (consumed, hit_cap) = match dec.push_into(batch.as_slice(), b, &mut w.work_a, &mut w.scratch, cap) {
          Ok(v) => v,
          Err(e) => return Some((Err(map_err(e)), None)),
        };
        if hit_cap && consumed < batch.len() {
          pending = match batch {
            ChunkBatch::Single(b) => b.slice(consumed..),
            ChunkBatch::Multi(v) => Bytes::from(v).slice(consumed..),
            ChunkBatch::Empty => Bytes::new(),
          };
        }
        let out = w.finish_slab();
        if !out.is_empty() {
          return Some((Ok(out), Some((raw, encs, Some(w), in_budget, comp_in, pending, eof_seen))));
        }
        work = Some(w);
        continue;
      }
      let step = offload_dec(offload, move || {
        let r = w.run_batch(batch.as_slice(), eof);
        (w, r)
      })
      .await
      .and_then(|(w, r)| r.map(|out| (w, out)));
      match step {
        Ok((next_w, cur)) if !cur.is_empty() => return Some((Ok(cur), (!eof).then_some((raw, encs, Some(next_w), in_budget, comp_in, pending, eof_seen)))),
        Ok((next_w, _)) if !eof => work = Some(next_w),
        Ok(_) => return None,
        Err(e) => return Some((Err(map_err(e)), None)),
      }
    }
  })))
}

pub(crate) fn wrap_response(mut resp: HttpResponse, encs: &[CompressionEncoding], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<HttpResponse, HttpError> {
  ensure!(encs.len() <= 4, dec_msg("too many stacked content-encoding layers"));
  let trailers = resp.body.take_trailers_receiver();
  resp.headers.remove_ntex(&ntex::http::header::CONTENT_ENCODING);
  resp.headers.remove_ntex(&ntex::http::header::CONTENT_LENGTH);
  resp.body = match (!encs.is_empty()).then(|| resp.body.take_buffered()).flatten() {
    Some(buf) if buf.is_empty() => ResponseBody::empty(),
    Some(buf) => match try_decompress_layers_inline(encs, &buf, max_body, max_ratio) {
      Ok(Some(out)) => {
        let mut b = ResponseBody::from_bytes(out);
        b.set_declared_content_length(None);
        b
      }
      Err(err) => ResponseBody::from_stream(stream::once(async move { Err(err) })),
      Ok(None) => {
        let encs_owned = encs.to_vec();
        ResponseBody::from_stream(stream::once(async move { offload_dec(true, move || decompress_bytes_layers_sync(&encs_owned, &buf, max_body, max_ratio).map(Bytes::from)).await.and_then(|r| r) }))
      }
    },
    None => ResponseBody::from_stream(decompress_stream(resp.body.into_stream(), encs, max_body, max_ratio, std::convert::identity)?),
  }
  .with_max_body_bytes(max_body);
  if let Some(tr) = trailers {
    resp.body.set_trailers(tr);
  }
  Ok(resp)
}

async fn maybe_offload<T: Send + 'static>(offload: bool, f: impl FnOnce() -> T + Send + 'static) -> io::Result<T> {
  if offload && let Ok(h) = tokio::runtime::Handle::try_current() { h.spawn_blocking(f).await.map_err(io::Error::other) } else { Ok(f()) }
}

async fn offload_dec<T: Send + 'static>(offload: bool, f: impl FnOnce() -> T + Send + 'static) -> Result<T, HttpError> {
  maybe_offload(offload, f).await.map_err(task_err)
}
