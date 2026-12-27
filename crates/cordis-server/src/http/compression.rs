use crate::protocol::{CompressionConfig, CompressionEncoding};
use crate::{BoxNativeByteStream, Headers, NativeBytes, ServerError};

pub const BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD: usize = 16 * 1024;
pub fn select_compression(cfg: &CompressionConfig, status: u16, ae: Option<&str>, h: &Headers, len: Option<u64>) -> Option<CompressionEncoding> {
  let ae = ae?;
  if !cfg.enabled || cfg.encodings.is_empty() || status < 200 || matches!(status, 204 | 206 | 304) || len.is_some_and(|l| l < cfg.threshold as u64) {
    return None;
  }
  let ct = h.get_ntex_first(&ntex::http::header::CONTENT_TYPE)?;
  let m = super::trim_http_ows(ct.split_once(';').map_or(ct, |(head, _)| head));
  let b = m.as_bytes();
  if b.is_empty() || (b.len() == 17 && b.eq_ignore_ascii_case(b"text/event-stream")) {
    return None;
  }
  let ok = match cfg.mime_types.as_ref() {
    Some(r) => r.iter().any(|x| x == "*" || x == "*/*" || m.eq_ignore_ascii_case(x)),
    None => match b[0] | 0x20 {
      b't' => b.len() >= 5 && b[..5].eq_ignore_ascii_case(b"text/"),
      b'a' => {
        (b.len() == 16 && (b.eq_ignore_ascii_case(b"application/json") || b.eq_ignore_ascii_case(b"application/wasm")))
          || (b.len() == 15 && b.eq_ignore_ascii_case(b"application/xml"))
          || (b.len() == 22 && b.eq_ignore_ascii_case(b"application/javascript"))
          || (b.len() >= 5 && b[b.len() - 5..].eq_ignore_ascii_case(b"+json"))
          || (b.len() >= 4 && b[b.len() - 4..].eq_ignore_ascii_case(b"+xml"))
      }
      _ => (b.len() >= 5 && b[b.len() - 5..].eq_ignore_ascii_case(b"+json")) || (b.len() >= 4 && b[b.len() - 4..].eq_ignore_ascii_case(b"+xml")),
    },
  };
  if !ok
    || (h.contains_ntex(&ntex::http::header::CONTENT_ENCODING) && h.get_all_iter("content-encoding").any(|s| !super::trim_http_ows(s).is_empty()))
    || (h.contains_ntex(&ntex::http::header::CACHE_CONTROL) && h.get_all_iter("cache-control").any(|c| c.as_bytes().windows(12).any(|w| w.eq_ignore_ascii_case(b"no-transform"))))
  {
    return None;
  }
  super::accept::negotiate_compression_encoding(Some(ae), &cfg.encodings)
}
pub fn apply_compression_headers(h: &mut Headers, enc: CompressionEncoding) {
  use ntex::http::header::{self, HeaderValue};
  h.remove_ntex(&header::CONTENT_LENGTH);
  h.set_ntex_header(header::CONTENT_ENCODING, HeaderValue::from_static(enc.as_str()));
  if let Some(weak) = h.get_ntex_first(&header::ETAG).and_then(|e| {
    let e = super::trim_http_ows(e);
    e.starts_with('"').then(|| format!("W/{e}"))
  }) {
    h.set_str("etag", &weak);
  }
  super::append_vary_accept_encoding(h);
}
pub(crate) async fn compress_bytes_inner_native<B: AsRef<[u8]> + Send + 'static>(enc: CompressionEncoding, input: B) -> std::io::Result<NativeBytes> {
  cordis_http::codec::compress_bytes_offload_native(enc, input, BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD).await
}
pub(crate) fn compress_stream_inner_native<B: AsRef<[u8]> + Send + 'static, S: futures_util::Stream<Item = Result<B, ServerError>> + Send + Unpin + 'static>(
  enc: CompressionEncoding, inp: S,
) -> BoxNativeByteStream {
  cordis_http::codec::compress_stream_native(enc, inp, BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, |e| ServerError::internal(e.to_string()))
}
