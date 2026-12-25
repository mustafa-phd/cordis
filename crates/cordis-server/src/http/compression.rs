use crate::protocol::{CompressionConfig, CompressionEncoding};
use crate::{BoxByteStream, Headers, ServerError};
use bytes::Bytes;

pub const BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD: usize = 16 * 1024;

pub fn select_compression(cfg: &CompressionConfig, status: u16, ae: Option<&str>, h: &Headers, len: Option<u64>) -> Option<CompressionEncoding> {
  if !cfg.enabled || cfg.encodings.is_empty() || status < 200 || matches!(status, 204 | 206 | 304) || len.is_some_and(|l| l < cfg.threshold as u64) {
    return None;
  }
  if h.contains_ntex(&ntex::http::header::CONTENT_ENCODING) && h.get_all_iter("content-encoding").any(|s| !super::trim_http_ows(s).is_empty()) {
    return None;
  }
  if h.contains_ntex(&ntex::http::header::CACHE_CONTROL) && h.get_all_iter("cache-control").any(|c| c.as_bytes().windows(12).any(|w| w.eq_ignore_ascii_case(b"no-transform"))) {
    return None;
  }
  let m = super::trim_http_ows(h.get_ntex_first(&ntex::http::header::CONTENT_TYPE)?.split(';').next()?);
  if m.is_empty() || m.eq_ignore_ascii_case("text/event-stream") {
    return None;
  }
  let b = m.as_bytes();
  let ok = match cfg.mime_types.as_ref() {
    Some(r) => r.iter().any(|x| x == "*" || x == "*/*" || m.eq_ignore_ascii_case(x)),
    None => {
      b.get(..5).is_some_and(|p| p.eq_ignore_ascii_case(b"text/"))
        || b.len().checked_sub(5).is_some_and(|i| b[i..].eq_ignore_ascii_case(b"+json"))
        || b.len().checked_sub(4).is_some_and(|i| b[i..].eq_ignore_ascii_case(b"+xml"))
        || ["application/json", "application/javascript", "application/xml", "application/wasm"].iter().any(|&t| m.eq_ignore_ascii_case(t))
    }
  };
  if !ok {
    return None;
  }
  let mut names = [""; 3];
  let n = cfg.encodings.len().min(3);
  for (dst, enc) in names.iter_mut().zip(cfg.encodings.iter()) {
    *dst = enc.as_str();
  }
  super::accept::negotiate_encodings(ae, &names[..n]).and_then(CompressionEncoding::parse)
}
pub fn apply_compression_headers(h: &mut Headers, enc: CompressionEncoding) {
  h.delete("content-length");
  h.set_str("content-encoding", enc.as_str());
  if let Some(weak) = h.get_first("etag").and_then(|e| {
    let e = super::trim_http_ows(e);
    e.starts_with('"').then(|| format!("W/{e}"))
  }) {
    h.set_str("etag", &weak);
  }
  super::append_vary_accept_encoding(h);
}

pub(crate) async fn compress_bytes_inner(enc: CompressionEncoding, input: Bytes) -> std::io::Result<Bytes> {
  cordis_http::codec::compress_bytes_offload(enc, input, BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD).await
}
#[cfg(feature = "compression")]
pub(crate) fn compress_stream_inner<S>(enc: CompressionEncoding, inp: S) -> BoxByteStream
where
  S: futures_util::Stream<Item = Result<Bytes, ServerError>> + Send + Unpin + 'static,
{
  cordis_http::codec::compress_stream(enc, inp, BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, |e| ServerError::internal(e.to_string()))
}
