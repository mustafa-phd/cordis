use crate::http::{PreconditionOutcome, append_vary_accept_encoding, evaluate_preconditions, format_http_date_hv, if_range_matches, sanitized_header_value};
use crate::middleware::static_files::{mime_type_for_path, parse_single_byte_range};
use crate::runtime::response::{FinalizedBody, Response};
use crate::{Headers, NativeBytes, Request, Res, ServerError};
use cordis_fs::{Fs, FsError, FsErrorCode, OpenedBody, Stats};
use futures_util::{Stream, StreamExt};
use ntex::http::header::{self, HeaderName, HeaderValue};
use std::borrow::Cow;
use std::pin::Pin;
use std::task::{Context, Poll};
use url::Url;

pub(super) const INLINE_STATIC_LIMIT: u64 = 64 * 1024;

pub(super) enum OpenedStatic {
  Empty,
  Inline(NativeBytes),
  Stream(NativeBytes, cordis_fs::ByteStream),
}

struct StaticNativeStream {
  first: Option<NativeBytes>,
  rest: Option<cordis_fs::ByteStream>,
}

impl Stream for StaticNativeStream {
  type Item = Res<NativeBytes>;

  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    if let Some(chunk) = this.first.take() {
      return Poll::Ready(Some(Ok(chunk)));
    }
    let Some(strm) = this.rest.as_mut() else { return Poll::Ready(None) };
    match Pin::new(strm).poll_next(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(NativeBytes::from(chunk)))),
      Poll::Ready(Some(Err(e))) => {
        this.rest = None;
        Poll::Ready(Some(Err(ServerError::internal(e.to_string()))))
      }
      Poll::Ready(None) => {
        this.rest = None;
        Poll::Ready(None)
      }
    }
  }
}

fn negotiate_precompressed(header: &str) -> ([(&'static str, &'static str); 3], usize) {
  let (zstd, br, gz) = crate::http::accept::encoding_q_triple(header);
  let mut items = [(zstd, 0u8, ("zstd", ".zst")), (br, 1u8, ("br", ".br")), (gz, 2u8, ("gzip", ".gz"))];
  items.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
  let (mut out, mut len) = ([("", ""); 3], 0usize);
  items.into_iter().filter(|(q, _, _)| *q > 0).for_each(|(_, _, p)| (out[len], len) = (p, len + 1));
  (out, len)
}

fn format_etag<'a>(size: u64, mtime_ms: i64, pre: Option<&'static str>, buf: &'a mut [u8; 64]) -> &'a [u8] {
  let m = mtime_ms.max(0) as u64;
  crate::runtime::fmt_stack(format_args!("W/\"{:x}-{m:x}{}{}\"", size, if pre.is_some() { "-" } else { "" }, pre.unwrap_or("")), buf)
}

async fn drain_empty(strm: &mut cordis_fs::ByteStream) -> Result<(), FsError> {
  while let Some(c) = strm.next().await.transpose()? {
    ensure!(c.is_empty(), FsError::new(FsErrorCode::VersionMismatch, None, "static file grew during read"));
  }
  Ok(())
}

async fn consume_or_stream_body(mut strm: cordis_fs::ByteStream, expected_len: u64) -> Result<OpenedStatic, FsError> {
  let ver_err = |msg| FsError::new(FsErrorCode::VersionMismatch, None, msg);
  if expected_len == 0 {
    drain_empty(&mut strm).await?;
    return Ok(OpenedStatic::Empty);
  }
  let first = strm.next().await.ok_or_else(|| ver_err("static file truncated during read"))??;
  let mut rem = expected_len.checked_sub(first.len() as u64).ok_or_else(|| ver_err("static file grew during read"))?;
  if rem == 0 {
    drain_empty(&mut strm).await?;
    return Ok(OpenedStatic::Inline(NativeBytes::from(first)));
  }
  bail_if!(expected_len > INLINE_STATIC_LIMIT, Ok(OpenedStatic::Stream(NativeBytes::from(first), strm)));
  let mut buf = Vec::with_capacity(expected_len as usize);
  buf.extend_from_slice(&first);
  while let Some(chunk) = strm.next().await.transpose()? {
    rem = rem.checked_sub(chunk.len() as u64).ok_or_else(|| ver_err("static file grew during read"))?;
    buf.extend_from_slice(&chunk);
  }
  (rem == 0).then(|| OpenedStatic::Inline(NativeBytes::from(buf))).ok_or_else(|| ver_err("static file shrank during read"))
}

pub(super) async fn finalize_opened_body(fs: &Fs, url: Url, body: OpenedBody, s: &mut Stats, range: Option<(u64, u64)>, is_head: bool) -> Result<OpenedStatic, FsError> {
  let expected_len = if is_head { return Ok(OpenedStatic::Empty) } else { range.map_or(s.size, |(a, b)| b - a + 1) };
  match body {
    OpenedBody::Inline(buf) => {
      ensure!(buf.len() as u64 == s.size, FsError::new(FsErrorCode::VersionMismatch, None, if buf.len() as u64 > s.size { "static file grew during read" } else { "static file shrank during read" }));
      bail_if!(expected_len == 0, Ok(OpenedStatic::Empty));
      let nb = NativeBytes::from(buf);
      match range {
        None => Ok(OpenedStatic::Inline(nb)),
        Some((a, b)) => {
          let (start, end) = (a as usize, (b as usize).saturating_add(1));
          (start <= end && end <= nb.len()).then(|| OpenedStatic::Inline(nb.slice(start..end))).ok_or_else(|| FsError::new(FsErrorCode::VersionMismatch, None, "static file shrank during read"))
        }
      }
    }
    OpenedBody::Stream(strm) if range.is_none() => consume_or_stream_body(strm, expected_len).await,
    OpenedBody::Stream(_) | OpenedBody::None if expected_len == 0 => Ok(OpenedStatic::Empty),
    OpenedBody::Stream(_) | OpenedBody::None => {
      let strm = fs.file(url).and_then(|f| (if let Some((a, b)) = range { f.slice(Some(a as i64), Some((b + 1) as i64)) } else { f }).stream_with(s.version.take()))?;
      consume_or_stream_body(strm, expected_len).await
    }
  }
}

pub(super) fn opened_to_body(opened: OpenedStatic, expected_len: u64) -> FinalizedBody {
  match opened {
    OpenedStatic::Empty => FinalizedBody::Empty,
    OpenedStatic::Inline(b) => FinalizedBody::from_native_bytes(b),
    OpenedStatic::Stream(first, rest) => FinalizedBody::NativeStream { stream: Box::pin(StaticNativeStream { first: Some(first), rest: Some(rest) }), content_length: Some(expected_len) },
  }
}

fn apply_file_common_headers(
  h: &mut Headers, etag: Option<HeaderValue>, last_mod: Option<HeaderValue>, cache_control: Option<&HeaderValue>, pre: Option<&'static str>, precompressed_enabled: bool,
  custom_headers: &[(HeaderName, HeaderValue)],
) {
  if let Some(hv) = etag {
    h.set_ntex_header(header::ETAG, hv);
  }
  if let Some(hv) = last_mod {
    h.set_ntex_header(header::LAST_MODIFIED, hv);
  }
  if let Some(hv) = cache_control {
    h.set_ntex_header(header::CACHE_CONTROL, hv.clone());
  }
  if let Some(enc) = pre {
    h.set_ntex_header(header::CONTENT_ENCODING, HeaderValue::from_static(enc));
  }
  custom_headers.iter().for_each(|(k, v)| h.set_ntex_header(k.clone(), v.clone()));
  precompressed_enabled.then(|| append_vary_accept_encoding(h));
}

/// Request-scoped negotiation parameters and serving policy for file responses.
pub(in super::super) struct FileRequest<'a> {
  req_hdrs: Option<&'a Headers>,
  is_head: bool,
  is_get_or_head: bool,
  pre_buf: [(&'static str, &'static str); 3],
  pre_len: usize,
  inline_limit: usize,
  etag: bool,
  last_modified: bool,
  accept_ranges: bool,
  content_type: Option<&'a str>,
}

impl<'a> FileRequest<'a> {
  pub(in super::super) fn new(req: Option<&'a Request>, precompressed: bool, etag: bool, last_modified: bool, accept_ranges: bool, content_type: Option<&'a str>) -> Self {
    let (req_hdrs, is_head, is_get_or_head) = req.map_or((None, false, true), |r| ((!r.headers().is_empty()).then_some(r.headers()), r.method() == "HEAD", matches!(r.method(), "GET" | "HEAD")));
    let (pre_buf, pre_len) = precompressed.then(|| req_hdrs.and_then(|h| h.get_ntex_joined(&header::ACCEPT_ENCODING)).map(|ae| negotiate_precompressed(&ae))).flatten().unwrap_or(([("", ""); 3], 0));
    let inline_limit = if is_head
      || req_hdrs
        .is_some_and(|h| h.contains_ntex(&header::IF_NONE_MATCH) || h.contains_ntex(&header::IF_MODIFIED_SINCE) || h.contains_ntex(&header::IF_MATCH) || h.contains_ntex(&header::IF_UNMODIFIED_SINCE))
    {
      0
    } else {
      INLINE_STATIC_LIMIT as usize
    };
    Self { req_hdrs, is_head, is_get_or_head, pre_buf, pre_len, inline_limit, etag, last_modified, accept_ranges, content_type }
  }

  #[inline]
  pub(in super::super) fn pre_encs(&self) -> &[(&'static str, &'static str)] {
    &self.pre_buf[..self.pre_len]
  }

  #[inline]
  pub(in super::super) fn inline_limit(&self) -> usize {
    self.inline_limit
  }

  pub(in super::super) async fn prepare(&self, fs: &Fs, logical: Url, canonical: Url, mut s: Stats, body: OpenedBody, pre: Option<&'static str>) -> Result<FileResponseOutcome, FsError> {
    let mut etag_buf = [0u8; 64];
    let etag_bytes = self.etag.then(|| format_etag(s.size, s.mtime_ms, pre, &mut etag_buf));
    let etag_str = etag_bytes.and_then(|b| std::str::from_utf8(b).ok());
    let etag_hv = etag_bytes.and_then(|b| HeaderValue::from_bytes(b).ok());
    let last_mod = (self.last_modified && s.mtime_ms >= 0).then(|| format_http_date_hv((s.mtime_ms / 1000) as u64)).flatten();
    if let Some(h) = self.req_hdrs {
      match evaluate_preconditions(h, etag_str, self.last_modified.then_some(s.mtime_ms), self.is_get_or_head) {
        PreconditionOutcome::PreconditionFailed => return Ok(FileResponseOutcome(FileResponseOutcomeInner::PreconditionFailed)),
        PreconditionOutcome::NotModified => return Ok(FileResponseOutcome(FileResponseOutcomeInner::NotModified { etag: etag_hv, last_mod, pre })),
        PreconditionOutcome::Proceed => {}
      }
    }
    let range = match (self.accept_ranges && self.is_get_or_head && !self.is_head).then(|| self.req_hdrs.and_then(|h| h.get_ntex_joined(&header::RANGE))).flatten() {
      Some(rh) if self.req_hdrs.is_some_and(|h| if_range_matches(h, etag_str, last_mod.is_some().then_some(s.mtime_ms))) => match parse_single_byte_range(&rh, s.size) {
        Ok(r) => r,
        Err(_) => return Ok(FileResponseOutcome(FileResponseOutcomeInner::RangeNotSatisfiable { total: s.size })),
      },
      _ => None,
    };
    let opened = finalize_opened_body(fs, canonical, body, &mut s, range, self.is_head).await?;
    let expected_len = range.map_or(s.size, |(a, b)| b - a + 1);
    let (ct_str, ct_hv) = match self.content_type {
      Some(custom) => (Cow::Owned(custom.to_owned()), sanitized_header_value(custom).unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"))),
      None => {
        let m = mime_type_for_path(logical.path());
        (Cow::Borrowed(m), HeaderValue::from_static(m))
      }
    };
    Ok(FileResponseOutcome(FileResponseOutcomeInner::Body(Box::new(PreparedFileBody {
      content_type: ct_hv,
      content_type_str: ct_str,
      content_length: expected_len,
      total_size: s.size,
      range,
      etag: etag_hv,
      last_mod,
      pre,
      opened,
    }))))
  }
}

struct PreparedFileBody {
  content_type: HeaderValue,
  content_type_str: Cow<'static, str>,
  content_length: u64,
  total_size: u64,
  range: Option<(u64, u64)>,
  etag: Option<HeaderValue>,
  last_mod: Option<HeaderValue>,
  pre: Option<&'static str>,
  opened: OpenedStatic,
}

enum FileResponseOutcomeInner {
  NotModified { etag: Option<HeaderValue>, last_mod: Option<HeaderValue>, pre: Option<&'static str> },
  PreconditionFailed,
  RangeNotSatisfiable { total: u64 },
  Body(Box<PreparedFileBody>),
}

/// Prepared outcome of opening and negotiating a static or single file response.
pub(in super::super) struct FileResponseOutcome(FileResponseOutcomeInner);

impl FileResponseOutcome {
  pub(in super::super) fn apply(
    self, res: &Response, accept_ranges: bool, precompressed: bool, cache_control: Option<&HeaderValue>, disposition: Option<HeaderValue>, custom_headers: &[(HeaderName, HeaderValue)],
  ) {
    match self.0 {
      FileResponseOutcomeInner::NotModified { etag, last_mod, pre } => {
        res.finish_with(
          |d| {
            d.set_status(304);
            apply_file_common_headers(&mut d.headers, etag, last_mod, cache_control, pre, precompressed, custom_headers);
          },
          FinalizedBody::Empty,
        );
      }
      FileResponseOutcomeInner::PreconditionFailed => {
        res.finish_with(|d| d.set_status(412), FinalizedBody::Empty);
      }
      FileResponseOutcomeInner::RangeNotSatisfiable { total } => {
        res.finish_with(
          |d| {
            d.set_status(416);
            d.headers.set_str("content-range", std::str::from_utf8(crate::runtime::fmt_stack(format_args!("bytes */{total}"), &mut [0u8; 32])).unwrap_or("bytes */0"));
          },
          FinalizedBody::Empty,
        );
      }
      FileResponseOutcomeInner::Body(b) => {
        let PreparedFileBody { content_type, content_length, total_size, range, etag, last_mod, pre, opened, .. } = *b;
        let cl_hv = crate::http::u64_header_value(content_length);
        let mut cr_buf = [0u8; 72];
        let body = opened_to_body(opened, content_length);
        res.finish_with(
          |d| {
            apply_file_common_headers(&mut d.headers, etag, last_mod, cache_control, pre, precompressed, custom_headers);
            d.headers.set_ntex_header(header::CONTENT_TYPE, content_type);
            if let Some(hv) = disposition {
              d.headers.set_ntex_header(header::CONTENT_DISPOSITION, hv);
            }
            if accept_ranges {
              d.headers.set_ntex_header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            }
            if let Some((a, end)) = range {
              d.set_status(206);
              if let Ok(hv) = HeaderValue::from_bytes(crate::runtime::fmt_stack(format_args!("bytes {a}-{end}/{total_size}"), &mut cr_buf)) {
                d.headers.set_ntex_header(header::CONTENT_RANGE, hv);
              }
            }
            d.headers.set_ntex_header(header::CONTENT_LENGTH, cl_hv);
          },
          body,
        );
      }
    }
  }

  pub(in super::super) fn set_content_type(&mut self, ct: String) {
    if let FileResponseOutcomeInner::Body(ref mut b) = self.0 {
      b.content_type = sanitized_header_value(&ct).unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"));
      b.content_type_str = Cow::Owned(ct);
    }
  }

  pub(in super::super) fn content_type(&self) -> Option<&str> {
    match &self.0 {
      FileResponseOutcomeInner::Body(b) => Some(&b.content_type_str),
      _ => None,
    }
  }

  pub(in super::super) fn content_length(&self) -> Option<u64> {
    match &self.0 {
      FileResponseOutcomeInner::Body(b) => Some(b.content_length),
      _ => None,
    }
  }
}
