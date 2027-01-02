mod charset;
mod request;
mod response;
#[cfg(not(target_arch = "wasm32"))]
mod upgrade;

pub use self::request::RequestBody;
pub(crate) use self::response::CacheCaptureResult;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use self::response::StreamingTimingState;
pub use self::response::{HttpResponse, ResponseBody};
#[cfg(not(target_arch = "wasm32"))]
pub use self::upgrade::Upgraded;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use self::upgrade::{UpgradeWriteCmd, UpgradeWriteErr};

use crate::{error::HttpError, headers::HttpHeaders};
use bytes::Bytes;
use futures_util::stream::Stream;
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, future::Future, pin::Pin, time::Duration};

#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub fn bytes_to_native(data: Bytes) -> ntex::util::Bytes {
  if data.is_empty() {
    return ntex::util::Bytes::new();
  }
  match data.try_into_mut() {
    Ok(bm) => ntex::util::Bytes::from(Vec::from(bm)),
    Err(shared) => ntex::util::Bytes::copy_from_slice(&shared),
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub fn native_to_bytes(b: ntex::util::Bytes) -> Bytes {
  if b.is_empty() { Bytes::new() } else { Bytes::from_owner(b) }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub struct NativeBytesWriter(pub ntex::util::BytesMut);

#[cfg(not(target_arch = "wasm32"))]
impl std::io::Write for NativeBytesWriter {
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    self.0.extend_from_slice(buf);
    Ok(buf.len())
  }

  fn flush(&mut self) -> std::io::Result<()> {
    Ok(())
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpVersion {
  Http09,
  Http10,
  Http11,
  Http2,
  Http3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompressionEncoding {
  Zstd,
  Br,
  Gzip,
  Deflate,
}

impl CompressionEncoding {
  pub const fn as_str(self) -> &'static str {
    ["zstd", "br", "gzip", "deflate"][self as usize]
  }

  pub fn parse(t: &str) -> Option<Self> {
    match t.as_bytes() {
      b if b.eq_ignore_ascii_case(b"zstd") => Some(Self::Zstd),
      b if b.eq_ignore_ascii_case(b"br") => Some(Self::Br),
      b if b.eq_ignore_ascii_case(b"gzip") || b.eq_ignore_ascii_case(b"x-gzip") => Some(Self::Gzip),
      b if b.eq_ignore_ascii_case(b"deflate") => Some(Self::Deflate),
      _ => None,
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub type WireBytes = ntex::util::Bytes;
#[cfg(target_arch = "wasm32")]
pub type WireBytes = Bytes;

#[inline]
fn bytes_to_wire(data: Bytes) -> WireBytes {
  #[cfg(not(target_arch = "wasm32"))]
  {
    bytes_to_native(data)
  }
  #[cfg(target_arch = "wasm32")]
  {
    data
  }
}

#[inline]
fn wire_to_bytes(b: WireBytes) -> Bytes {
  #[cfg(not(target_arch = "wasm32"))]
  {
    native_to_bytes(b)
  }
  #[cfg(target_arch = "wasm32")]
  {
    b
  }
}

pub type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, HttpError>> + Send>>;
#[cfg(not(target_arch = "wasm32"))]
pub type BoxNativeByteStream = Pin<Box<dyn Stream<Item = Result<ntex::util::Bytes, HttpError>> + Send>>;
type BoxWireByteStream = Pin<Box<dyn Stream<Item = Result<WireBytes, HttpError>> + Send>>;
pub type TrailersFuture = Pin<Box<dyn Future<Output = Result<Option<HttpHeaders>, HttpError>> + Send>>;

pub fn ready_trailers(trailers: Option<HttpHeaders>) -> TrailersFuture {
  Box::pin(std::future::ready(Ok(trailers)))
}

#[derive(Debug, Clone, Default)]
pub struct HttpRequestMeta {
  pub method: Cow<'static, str>,
  pub url: String,
}

/// Monotonic phase timing breakdown for an HTTP request/response exchange.
///
/// Populated only when `capture_timing(true)` is enabled on [`crate::HttpConfig`]
/// or [`crate::RequestConfig`]; zero overhead when disabled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HttpTiming {
  /// Time spent resolving DNS for the target (or proxy) host, if DNS lookup occurred.
  pub dns_lookup: Option<Duration>,
  /// Time spent establishing the TCP (or Unix socket / tunnel) connection, if a new connection was dialed.
  pub tcp_connect: Option<Duration>,
  /// Time spent completing the TLS handshake, if TLS was negotiated on a new connection.
  pub tls_handshake: Option<Duration>,
  /// Time from request start until response headers (first byte) were received.
  pub ttfb: Duration,
  /// Total elapsed duration for the request up to response handoff.
  pub total: Duration,
}

impl HttpTiming {
  /// Elapsed time spent waiting for the upstream server response after DNS, TCP, and TLS setup.
  pub fn upstream_wait(&self) -> Duration {
    let setup = self.dns_lookup.unwrap_or_default().saturating_add(self.tcp_connect.unwrap_or_default()).saturating_add(self.tls_handshake.unwrap_or_default());
    self.ttfb.saturating_sub(setup)
  }

  /// Returns `true` when neither a new TCP connection nor a new TLS handshake was performed.
  pub fn is_reused_connection(&self) -> bool {
    self.tcp_connect.is_none() && self.tls_handshake.is_none()
  }
}

#[derive(Default)]
pub enum ChunkBatch<B> {
  #[default]
  Empty,
  Single(B),
  Multi(Vec<u8>),
}

impl<B: AsRef<[u8]>> ChunkBatch<B> {
  pub fn len(&self) -> usize {
    self.as_slice().len()
  }

  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  pub fn as_slice(&self) -> &[u8] {
    match self {
      Self::Empty => &[],
      Self::Single(b) => b.as_ref(),
      Self::Multi(v) => v.as_slice(),
    }
  }

  #[inline]
  pub fn push(&mut self, chunk: B) {
    bail_if!(chunk.as_ref().is_empty());
    match self {
      Self::Empty => *self = Self::Single(chunk),
      Self::Single(first) => *self = Self::Multi([first.as_ref(), chunk.as_ref()].concat()),
      Self::Multi(v) => v.extend_from_slice(chunk.as_ref()),
    }
  }

  #[inline]
  pub fn into_option(self) -> Option<B>
  where
    B: From<Vec<u8>>,
  {
    match self {
      Self::Empty => None,
      Self::Single(b) => Some(b),
      Self::Multi(v) => Some(B::from(v)),
    }
  }
}

#[inline]
pub fn iter_content_encoding_tokens<'a>(values: impl Iterator<Item = &'a str>) -> impl Iterator<Item = &'a str> {
  values.flat_map(|v| v.split(',')).map(|s| s.trim_matches([' ', '\t'])).filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("identity"))
}

pub(crate) fn maybe_decompress_response(resp: HttpResponse, max_body: Option<usize>, max_ratio: Option<usize>) -> Result<HttpResponse, HttpError> {
  #[cfg(target_arch = "wasm32")]
  {
    let _ = (max_body, max_ratio);
    Ok(resp)
  }
  #[cfg(not(target_arch = "wasm32"))]
  {
    bail_if!(resp.headers.is_empty() || matches!(resp.status, 100..=199 | 204 | 304) || resp.meta_is_head(), Ok(resp));
    let (mut encs, mut enc_len, mut ok) = ([CompressionEncoding::Gzip; 4], 0usize, true);
    if let Some(ce) = resp.headers.get_ntex_joined(&ntex::http::header::CONTENT_ENCODING) {
      bail_if!(resp.headers.get_ntex_first(&ntex::http::header::CONTENT_LENGTH).is_some_and(|v| v.trim() == "0") && !resp.headers.contains_ntex(&ntex::http::header::TRANSFER_ENCODING), Ok(resp));
      ok = iter_content_encoding_tokens(std::iter::once(ce.as_ref()))
        .try_for_each(|tok| {
          CompressionEncoding::parse(tok).ok_or(()).map(|e| {
            if enc_len < encs.len() {
              encs[enc_len] = e;
            }
            enc_len += 1;
          })
        })
        .is_ok();
    }
    bail_if!(!ok || enc_len == 0, Ok(resp));
    if enc_len > encs.len() {
      resp.cancel();
      return Err(HttpError::decode_error("too many stacked content-encoding layers"));
    }
    #[cfg(not(feature = "compression"))]
    {
      let _ = (max_body, max_ratio);
      let ce_owned = resp.headers.get_ntex_joined(&ntex::http::header::CONTENT_ENCODING).map_or_else(String::new, Cow::into_owned);
      resp.cancel();
      Err(HttpError::decode_error(format!("compressed response ('{ce_owned}') requires the `compression` feature")))
    }
    #[cfg(feature = "compression")]
    crate::codec::wrap_response(resp, &encs[..enc_len], max_body, max_ratio)
  }
}
