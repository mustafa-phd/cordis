mod compress;
mod decoders;

pub use compress::{compress_bytes, compress_bytes_native, compress_bytes_offload, compress_bytes_offload_native, compress_stream, compress_stream_native};

use self::decoders::{
  Budget, DECOMPRESS_OFFLOAD_THRESHOLD, INLINE_DECOMPRESS_BUDGET_LIMIT, PooledCodec, StreamDecoder, dec_msg, decompress_bytes_with_budget, task_err, try_decompress_inline, with_tls_slot,
};
use crate::body::{CompressionEncoding, HttpResponse, ResponseBody};
use crate::error::HttpError;
use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};
use std::{io, pin::Pin};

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
          let f = d.completed_frames();
          b.dec_out >= INLINE_DECOMPRESS_BUDGET_LIMIT || f > 1 || (f >= 1 && !chunk.is_empty())
        });
      if !offload && !eof && layers.len() == 1 {
        let (dec, b) = &mut layers[0];
        let (cur, consumed, hit_cap) = match dec.push(chunk.as_ref(), b, Some(INLINE_DECOMPRESS_BUDGET_LIMIT.saturating_sub(b.dec_out).max(1))) {
          Ok(v) => v,
          Err(e) => return Some((Err(map_err(e)), None)),
        };
        if hit_cap && consumed < chunk.len() {
          pending = chunk.slice(consumed..);
        }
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
            if out.is_empty() {
              Ok(fin)
            } else {
              out.extend_from_slice(&fin);
              Ok(out)
            }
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
  let trailers = resp.body.take_trailers_receiver();
  resp.headers.remove_ntex(&ntex::http::header::CONTENT_ENCODING);
  resp.headers.remove_ntex(&ntex::http::header::CONTENT_LENGTH);
  resp.body = match (encs, (encs.len() == 1).then(|| resp.body.take_buffered()).flatten()) {
    ([_], Some(buf)) if buf.is_empty() => ResponseBody::empty(),
    (&[enc], Some(buf)) => match try_decompress_inline(enc, &buf, max_body, max_ratio) {
      Ok(Some(out)) => {
        let mut b = ResponseBody::from_bytes(out);
        b.set_declared_content_length(None);
        b
      }
      Err(err) => ResponseBody::from_stream(stream::once(async move { Err(err) })),
      Ok(None) => ResponseBody::from_stream(stream::once(async move { offload_dec(true, move || decompress_bytes(enc, &buf, max_body, max_ratio)).await.and_then(|r| r.map(Bytes::from)) })),
    },
    _ => ResponseBody::from_stream(decompress_stream(resp.body.into_stream(), encs, max_body, max_ratio, std::convert::identity)?),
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
