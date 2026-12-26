//! Network WASM RPC adapters: HTTP server route registration (`cordis-server`)
//! and outbound HTTP client / streaming (`cordis-http`).

const STREAM_CHUNK_ENVELOPE_OVERHEAD: usize = 16;

fn compute_stream_chunk_limit(max_bytes: usize, requested: Option<u32>) -> usize {
  let max_chunk = max_bytes.saturating_sub(STREAM_CHUNK_ENVELOPE_OVERHEAD).max(1);
  requested.map(|b| usize::try_from(b).unwrap_or(usize::MAX)).unwrap_or(max_chunk).clamp(1, max_chunk)
}

#[derive(serde::Serialize)]
struct BorrowedHttpStreamReadResponse<'a> {
  chunk: &'a [u8],
  eof: bool,
}

enum StreamReadOutcome<E> {
  Chunk(Vec<u8>),
  Eof,
  Timeout,
  Overflow(String),
  StreamErr(E),
  EncodeErr(String),
}

struct StreamReadBuffer<'a> {
  pending: &'a mut Vec<u8>,
  offset: &'a mut usize,
  bytes_read: &'a mut usize,
}

struct StreamReadLimits {
  max_total_bytes: usize,
  chunk_limit: usize,
  max_rpc_bytes: usize,
  deadline: tokio::time::Instant,
}

async fn read_bounded_stream_chunk<S, B, E>(stream: &mut S, buf: StreamReadBuffer<'_>, limits: StreamReadLimits, overflow_msg: impl FnOnce(usize) -> String) -> StreamReadOutcome<E>
where
  S: futures_util::Stream<Item = Result<B, E>> + Unpin,
  B: AsRef<[u8]>,
{
  let StreamReadBuffer { pending, offset: pending_offset, bytes_read } = buf;
  let StreamReadLimits { max_total_bytes, chunk_limit: limit, max_rpc_bytes: max_bytes, deadline } = limits;
  let take_pending = |pending: &mut Vec<u8>, offset: &mut usize, bytes_read: &mut usize| -> StreamReadOutcome<E> {
    let avail = pending.len().saturating_sub(*offset);
    let take = avail.min(limit);
    let Some(next_total) = bytes_read.checked_add(take).filter(|&t| t <= max_total_bytes) else {
      return StreamReadOutcome::Overflow(overflow_msg(max_total_bytes));
    };
    *bytes_read = next_total;
    let start = *offset;
    let end = start + take;
    let encoded = crate::bridges::encode_rpc_bounded(&BorrowedHttpStreamReadResponse { chunk: &pending[start..end], eof: false }, max_bytes);
    *offset = end;
    if *offset >= pending.len() {
      pending.clear();
      *offset = 0;
    }
    match encoded {
      Ok(out) => StreamReadOutcome::Chunk(out),
      Err(err) => StreamReadOutcome::EncodeErr(err),
    }
  };
  if *pending_offset < pending.len() {
    return take_pending(pending, pending_offset, bytes_read);
  }
  loop {
    match tokio::time::timeout_at(deadline, futures_util::StreamExt::next(stream)).await {
      Err(_) => return StreamReadOutcome::Timeout,
      Ok(None) => return StreamReadOutcome::Eof,
      Ok(Some(Err(err))) => return StreamReadOutcome::StreamErr(err),
      Ok(Some(Ok(bytes))) if !bytes.as_ref().is_empty() => {
        pending.clear();
        pending.extend_from_slice(bytes.as_ref());
        *pending_offset = 0;
        return take_pending(pending, pending_offset, bytes_read);
      }
      Ok(Some(Ok(_))) => {}
    }
  }
}

#[cfg(feature = "bridge-http")]
pub mod http;
#[cfg(feature = "bridge-server")]
pub mod server;
