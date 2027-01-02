use super::{InnerBytes, Request, into_bytes, payload_too_large};
#[cfg(not(target_arch = "wasm32"))]
use crate::server::NtexPayloadHandle;
use crate::{BoxByteStream, Res, ServerError, http};
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
use crate::{CompressionEncoding, RequestDecompressionConfig};
use bytes::Bytes;
use cordis_core::lock::lock;
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard_with_limits};
use futures_util::stream;
use serde::de::DeserializeOwned;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, Mutex};
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
use std::sync::{LazyLock, atomic::Ordering};

#[derive(Default)]
pub(in crate::runtime) enum IncomingBody {
  #[default]
  Empty,
  Buffered(InnerBytes),
  #[cfg(not(target_arch = "wasm32"))]
  NtexSlabUnique(NtexPayloadHandle),
  #[cfg(not(target_arch = "wasm32"))]
  NtexSlabShared(Arc<Mutex<Option<NtexPayloadHandle>>>),
  #[cfg(not(target_arch = "wasm32"))]
  PayloadError(Box<(Option<InnerBytes>, ServerError)>),
  Consumed,
}

impl Request {
  fn check_form_content_type(&self) -> Res<()> {
    let bad = self
      .inner
      .headers
      .get("content-type")
      .and_then(|ct| ct.split(';').next())
      .map(http::trim_http_ows)
      .is_some_and(|m| !m.is_empty() && !m.eq_ignore_ascii_case("application/x-www-form-urlencoded"));
    ensure!(!bad, ServerError::unsupported_media_type("Unsupported Media Type"));
    Ok(())
  }

  fn take_checked_body(&self) -> Res<(Option<usize>, IncomingBody)> {
    let lim = self.effective_body_limit();
    match std::mem::replace(&mut *lock(&self.inner.body), IncomingBody::Consumed) {
      IncomingBody::Consumed => Err(ServerError::internal("request body already consumed")),
      IncomingBody::Buffered(b) if lim.is_some_and(|m| b.len() > m) => Err(payload_too_large()),
      other => Ok((lim, other)),
    }
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  fn resolve_content_encodings(&self) -> Res<Option<(Vec<CompressionEncoding>, usize)>> {
    let ovr = self.inner.decompression_override.load(Ordering::Acquire);
    bail_if!(ovr == 1 || !self.inner.headers.contains_ntex(&ntex::http::header::CONTENT_ENCODING), Ok(None));
    static DEFAULT_DECOMP: LazyLock<RequestDecompressionConfig> = LazyLock::new(RequestDecompressionConfig::default);
    let cfg = self.inner.decompression.get().map_or(&*DEFAULT_DECOMP, Arc::as_ref);
    bail_if!(ovr == 0 && !cfg.enabled, Ok(None));
    let mut encs = Vec::new();
    for tok in cordis_http::iter_content_encoding_tokens(self.inner.headers.get_all_iter("content-encoding")) {
      ensure!(encs.len() < cfg.max_layers, ServerError::bad_request("too many Content-Encoding layers").with_code("INVALID_CONTENT_ENCODING"));
      let Some(enc) = CompressionEncoding::parse(tok).filter(|e| cfg.encodings.contains(e)) else {
        let accept = if cfg.encodings.is_empty() { "identity".to_owned() } else { cfg.encodings.iter().map(|e| e.as_str()).collect::<Vec<_>>().join(", ") };
        return Err(ServerError::unsupported_media_type(format!("unsupported Content-Encoding: {tok}")).with_code("UNSUPPORTED_CONTENT_ENCODING").with_header("accept-encoding", accept));
      };
      encs.push(enc);
    }
    Ok((!encs.is_empty()).then_some((encs, cfg.max_decompression_ratio)))
  }

  #[cfg(not(target_arch = "wasm32"))]
  fn take_shared_slab(s: &Mutex<Option<NtexPayloadHandle>>) -> Res<NtexPayloadHandle> {
    lock(s).take().ok_or_else(|| ServerError::internal("request body already consumed"))
  }

  pub async fn raw_stream(&self) -> Res<BoxByteStream> {
    #[cfg_attr(target_arch = "wasm32", allow(unused_variables))]
    let (lim, body) = self.take_checked_body()?;
    match body {
      IncomingBody::Empty | IncomingBody::Consumed => Ok(Box::pin(stream::empty())),
      IncomingBody::Buffered(b) => Ok(Box::pin(stream::once(std::future::ready(Ok(into_bytes(b)))))),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NtexSlabUnique(h) => Ok(Box::pin(h.into_stream(lim))),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NtexSlabShared(s) => Ok(Box::pin(Self::take_shared_slab(&s)?.into_stream(lim))),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::PayloadError(e) => {
        let (pre, err) = *e;
        Ok(match pre {
          Some(c) if lim.is_some_and(|m| c.len() > m) => Box::pin(stream::once(std::future::ready(Err(payload_too_large())))),
          Some(c) => Box::pin(stream::iter([Ok(Bytes::from_owner(c)), Err(err)])),
          None => Box::pin(stream::once(std::future::ready(Err(err)))),
        })
      }
    }
  }

  pub async fn raw_body_bytes(&self) -> Res<Bytes> {
    #[cfg_attr(target_arch = "wasm32", allow(unused_variables))]
    let (lim, body) = self.take_checked_body()?;
    match body {
      IncomingBody::Empty | IncomingBody::Consumed => Ok(Bytes::new()),
      IncomingBody::Buffered(b) => Ok(into_bytes(b)),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NtexSlabUnique(h) => h.read_all(lim).await,
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NtexSlabShared(s) => Self::take_shared_slab(&s)?.read_all(lim).await,
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::PayloadError(e) => {
        let (pre, err) = *e;
        ensure!(!pre.is_some_and(|c| lim.is_some_and(|m| c.len() > m)), payload_too_large());
        Err(err)
      }
    }
  }

  pub async fn stream(&self) -> Res<BoxByteStream> {
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    if let Some((layers, max_ratio)) = self.resolve_content_encodings()? {
      return cordis_http::codec::decompress_stream(self.raw_stream().await?, &layers, self.effective_body_limit(), (max_ratio > 0).then_some(max_ratio), |e| map_decompress_err(&e));
    }
    self.raw_stream().await
  }

  pub async fn body_bytes(&self) -> Res<Bytes> {
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    if let Some((layers, max_ratio)) = self.resolve_content_encodings()? {
      let raw = self.raw_body_bytes().await?;
      bail_if!(raw.is_empty(), Ok(raw));
      return cordis_http::codec::decompress_bytes_layers(raw, layers, self.effective_body_limit(), (max_ratio > 0).then_some(max_ratio)).await.map_err(|e| map_decompress_err(&e));
    }
    self.raw_body_bytes().await
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) async fn peek_body_bytes(&self) -> Res<Bytes> {
    let bytes = self.body_bytes().await?;
    #[cfg(feature = "compression")]
    self.inner.decompression_override.store(1, Ordering::Release);
    *lock(&self.inner.body) = IncomingBody::Buffered(crate::NativeBytes::copy_from_slice(&bytes));
    Ok(bytes)
  }

  pub async fn bytes(&self) -> Res<Vec<u8>> {
    Ok(Vec::from(self.body_bytes().await?))
  }

  pub async fn text(&self) -> Res<String> {
    std::str::from_utf8(&self.body_bytes().await?).map(str::to_owned).map_err(|e| ServerError::bad_request(format!("invalid UTF-8: {e}")))
  }

  #[cfg(feature = "json")]
  pub async fn json<T: DeserializeOwned>(&self) -> Res<T> {
    serde_json::from_slice(&self.body_bytes().await?).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_JSON"))
  }

  pub async fn form(&self) -> Res<Vec<(String, String)>> {
    self.check_form_content_type()?;
    Ok(url::form_urlencoded::parse(&self.body_bytes().await?).into_owned().collect())
  }

  pub async fn form_as<T: DeserializeOwned>(&self) -> Res<T> {
    self.check_form_content_type()?;
    serde_urlencoded::from_bytes(&self.body_bytes().await?).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_FORM"))
  }

  pub async fn postcard<T: DeserializeOwned>(&self) -> Res<T> {
    decode_postcard_with_limits(&self.body_bytes().await?, self.effective_body_limit().unwrap_or(usize::MAX), DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| match e {
      PostcardDecodeError::PayloadTooLarge { .. } => payload_too_large(),
      other => ServerError::bad_request(other.to_string()).with_code("INVALID_POSTCARD"),
    })
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
fn map_decompress_err(e: &cordis_http::HttpError) -> ServerError {
  if e.message().contains("exceeded max_body_bytes") || e.message().contains("exceeded safety ratio") {
    payload_too_large()
  } else {
    ServerError::bad_request(e.to_string()).with_code("INVALID_CONTENT_ENCODING")
  }
}
