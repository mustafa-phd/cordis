use crate::{Res, ServerError};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispositionType {
  Inline,
  Attachment,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentDisposition {
  kind: DispositionType,
  filename: Option<String>,
}

fn validate_disposition_filename(name: &str) -> Res<()> {
  ensure!(!name.is_empty() && !name.bytes().any(|b| b < 0x20 || b == 0x7f), ServerError::bad_request("invalid Content-Disposition filename"));
  Ok(())
}

#[inline]
fn is_rfc5987_attr_char(b: u8) -> bool {
  b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}

impl ContentDisposition {
  pub fn inline() -> Self {
    Self { kind: DispositionType::Inline, filename: None }
  }

  pub fn attachment() -> Self {
    Self { kind: DispositionType::Attachment, filename: None }
  }

  pub fn inline_filename(name: impl Into<String>) -> Res<Self> {
    Self::inline().with_filename(name)
  }

  pub fn attachment_filename(name: impl Into<String>) -> Res<Self> {
    Self::attachment().with_filename(name)
  }

  pub fn with_filename(mut self, name: impl Into<String>) -> Res<Self> {
    let name = name.into();
    validate_disposition_filename(&name)?;
    self.filename = Some(name);
    Ok(self)
  }

  pub fn kind(&self) -> DispositionType {
    self.kind
  }

  pub fn filename(&self) -> Option<&str> {
    self.filename.as_deref()
  }

  pub fn to_header_value(&self) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let kind = match self.kind {
      DispositionType::Inline => "inline",
      DispositionType::Attachment => "attachment",
    };
    let Some(ref name) = self.filename else { return kind.to_owned() };
    let is_ascii = name.is_ascii();
    let mut out = String::with_capacity(kind.len() + 16 + name.len() * if is_ascii { 1 } else { 4 });
    out.push_str(kind);
    out.push_str("; filename=\"");
    let mut wrote_ascii = false;
    for ch in name.chars() {
      match ch {
        '"' => {
          out.push_str("\\\"");
          wrote_ascii = true;
        }
        '\\' | '/' => {
          out.push('_');
          wrote_ascii = true;
        }
        c if c.is_ascii() => {
          out.push(c);
          wrote_ascii = true;
        }
        _ => out.push('_'),
      }
    }
    if !wrote_ascii {
      out.truncate(kind.len() + 12);
      out.push_str("download");
    }
    out.push('"');
    if !is_ascii {
      out.push_str("; filename*=UTF-8''");
      for &b in name.as_bytes() {
        if is_rfc5987_attr_char(b) {
          out.push(b as char);
        } else {
          out.push('%');
          out.push(HEX[(b >> 4) as usize] as char);
          out.push(HEX[(b & 0xf) as usize] as char);
        }
      }
    }
    out
  }
}

impl fmt::Display for ContentDisposition {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.to_header_value())
  }
}

#[cfg(feature = "static-files")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendFileOptions {
  pub etag: bool,
  pub last_modified: bool,
  pub accept_ranges: bool,
  pub precompressed: bool,
  pub cache_control: Option<String>,
  pub dotfiles: crate::middleware::static_files::DotfilesPolicy,
  pub root: Option<String>,
  pub disposition: Option<ContentDisposition>,
  pub content_type: Option<String>,
}

#[cfg(feature = "static-files")]
impl Default for SendFileOptions {
  fn default() -> Self {
    Self {
      etag: true,
      last_modified: true,
      accept_ranges: true,
      precompressed: false,
      cache_control: None,
      dotfiles: crate::middleware::static_files::DotfilesPolicy::Ignore,
      root: None,
      disposition: None,
      content_type: None,
    }
  }
}

#[cfg(feature = "static-files")]
impl SendFileOptions {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn with_root(mut self, root: impl Into<String>) -> Self {
    self.root = Some(root.into());
    self
  }

  pub fn with_etag(mut self, etag: bool) -> Self {
    self.etag = etag;
    self
  }

  pub fn with_last_modified(mut self, last_modified: bool) -> Self {
    self.last_modified = last_modified;
    self
  }

  pub fn with_accept_ranges(mut self, accept_ranges: bool) -> Self {
    self.accept_ranges = accept_ranges;
    self
  }

  pub fn with_precompressed(mut self, precompressed: bool) -> Self {
    self.precompressed = precompressed;
    self
  }

  pub fn with_cache_control(mut self, cache_control: impl Into<String>) -> Self {
    self.cache_control = Some(cache_control.into());
    self
  }

  pub fn with_dotfiles(mut self, dotfiles: crate::middleware::static_files::DotfilesPolicy) -> Self {
    self.dotfiles = dotfiles;
    self
  }

  pub fn with_disposition(mut self, disposition: ContentDisposition) -> Self {
    self.disposition = Some(disposition);
    self
  }

  pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
    self.content_type = Some(content_type.into());
    self
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
pub(crate) mod native {
  use super::{ContentDisposition, SendFileOptions};
  use crate::http::{append_vary_accept_encoding, format_http_date_buf, if_range_matches, is_fresh, sanitized_header_value};
  use crate::middleware::static_files::{DotfilesPolicy, mime_type_for_path, parse_single_byte_range};
  use crate::response::{FinalizedBody, HttpResponseData, IntoResponse, Response};
  use crate::{BoxNativeByteStream, Headers, HttpError, NativeBytes, Request, Res, ServerError};
  use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, OpenedBody, StatOptions, Stats};
  use futures_util::{Stream, StreamExt};
  use ntex::http::header::{self, HeaderName, HeaderValue};
  use std::borrow::Cow;
  use std::pin::Pin;
  use std::task::{Context, Poll};
  use url::Url;

  pub(crate) const INLINE_STATIC_LIMIT: u64 = 64 * 1024;
  pub(crate) type FileCandidate = (Url, Url, Option<&'static str>);

  pub(crate) enum OpenedStatic {
    Empty,
    Inline(NativeBytes),
    Stream(NativeBytes, cordis_fs::ByteStream),
  }

  struct StaticNativeStream {
    first: Option<NativeBytes>,
    rest: Option<cordis_fs::ByteStream>,
    rem: u64,
  }

  impl Stream for StaticNativeStream {
    type Item = Res<NativeBytes>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
      let this = self.get_mut();
      if let Some(chunk) = this.first.take() {
        return Poll::Ready(Some(Ok(chunk)));
      }
      let Some(strm) = this.rest.as_mut() else { return Poll::Ready(None) };
      loop {
        match Pin::new(&mut *strm).poll_next(cx) {
          Poll::Pending => return Poll::Pending,
          Poll::Ready(Some(Ok(chunk))) if chunk.is_empty() => continue,
          Poll::Ready(Some(Ok(chunk))) => {
            return match this.rem.checked_sub(chunk.len() as u64) {
              Some(next_rem) => {
                this.rem = next_rem;
                if next_rem == 0 {
                  this.rest = None;
                }
                Poll::Ready(Some(Ok(NativeBytes::from(chunk))))
              }
              None => {
                (this.rest, this.rem) = (None, 0);
                Poll::Ready(Some(Err(ServerError::internal("static file grew during read"))))
              }
            };
          }
          Poll::Ready(Some(Err(e))) => {
            (this.rest, this.rem) = (None, 0);
            return Poll::Ready(Some(Err(ServerError::internal(e.to_string()))));
          }
          Poll::Ready(None) => {
            this.rest = None;
            let rem = std::mem::take(&mut this.rem);
            return Poll::Ready((rem > 0).then(|| Err(ServerError::internal("static file truncated during transfer"))));
          }
        }
      }
    }
  }

  pub(crate) fn exact_length_stream(first: NativeBytes, rest: cordis_fs::ByteStream, expected_len: u64) -> BoxNativeByteStream {
    let rem = expected_len.saturating_sub(first.len() as u64);
    Box::pin(StaticNativeStream { first: Some(first), rest: (rem > 0).then_some(rest), rem })
  }

  pub(crate) fn decode_rel<'a>(s: &'a str) -> Option<Cow<'a, str>> {
    if s.contains('%') { cordis_fs::decode_percent_strict(s).map(Cow::Owned) } else { Some(Cow::Borrowed(s)) }
  }

  pub(crate) fn dotfile_err(dotfiles: DotfilesPolicy) -> FsError {
    FsError::new(if dotfiles == DotfilesPolicy::Deny { FsErrorCode::PermissionDenied } else { FsErrorCode::NotFound }, None, "dotfile")
  }

  pub(crate) fn resolve_root_url(root: &str) -> Res<Url> {
    let raw = if root.contains("://") {
      Url::parse(root).map_err(|e| ServerError::internal(e.to_string()))?
    } else {
      let p = std::path::PathBuf::from(root);
      Url::from_directory_path(if p.is_absolute() { p } else { std::env::current_dir().unwrap_or_default().join(p) }).map_err(|_| ServerError::internal(format!("invalid root: {root}")))?
    };
    Url::parse(&format!("{}/", raw.as_str().trim_end_matches('/'))).map_err(|e| ServerError::internal(e.to_string()))
  }

  pub(crate) fn push_segments(base: &Url, segs: &[&str]) -> Result<Url, FsError> {
    let mut u = base.clone();
    if !segs.is_empty() {
      let mut ps = u.path_segments_mut().map_err(|()| FsError::new(FsErrorCode::InvalidPath, None, "cannot modify URL path"))?;
      ps.pop_if_empty();
      segs.iter().filter(|s| !s.is_empty()).for_each(|s| {
        ps.push(s);
      });
    }
    Ok(u)
  }

  pub(crate) fn push_file_variants(out: &mut Vec<FileCandidate>, logical: Url, pre_encs: &[(&'static str, &'static str)]) {
    out.extend(pre_encs.iter().filter_map(|&(enc, ext)| {
      let mut u = logical.clone();
      let dec = cordis_fs::decode_percent_strict(u.path_segments()?.next_back().filter(|s| !s.is_empty())?)?;
      u.path_segments_mut().ok()?.pop().push(&format!("{dec}{ext}"));
      Some((u, logical.clone(), Some(enc)))
    }));
    out.push((logical.clone(), logical, None));
  }

  pub(crate) fn negotiate_precompressed(header: &str) -> ([(&'static str, &'static str); 3], usize) {
    let (zstd, br, gz) = crate::http::accept::encoding_q_triple(header);
    let mut items = [(zstd, 0u8, ("zstd", ".zst")), (br, 1u8, ("br", ".br")), (gz, 2u8, ("gzip", ".gz"))];
    items.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let (mut out, mut len) = ([("", ""); 3], 0usize);
    items.into_iter().filter(|(q, _, _)| *q > 0).for_each(|(_, _, p)| (out[len], len) = (p, len + 1));
    (out, len)
  }

  pub(crate) fn format_etag<'a>(size: u64, mtime_ms: i64, pre: Option<&'static str>, buf: &'a mut [u8; 64]) -> &'a [u8] {
    let m = mtime_ms.max(0) as u64;
    crate::fmt_stack(format_args!("W/\"{:x}-{m:x}{}{}\"", size, if pre.is_some() { "-" } else { "" }, pre.unwrap_or("")), buf)
  }

  async fn drain_empty(strm: &mut cordis_fs::ByteStream) -> Result<(), FsError> {
    while let Some(c) = strm.next().await.transpose()? {
      ensure!(c.is_empty(), FsError::new(FsErrorCode::VersionMismatch, None, "static file grew during read"));
    }
    Ok(())
  }

  pub(crate) async fn consume_or_stream_body(mut strm: cordis_fs::ByteStream, expected_len: u64) -> Result<OpenedStatic, FsError> {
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

  pub(crate) async fn finalize_opened_body(fs: &Fs, url: Url, body: OpenedBody, s: &mut Stats, range: Option<(u64, u64)>, is_head: bool) -> Result<OpenedStatic, FsError> {
    let expected_len = if is_head { return Ok(OpenedStatic::Empty) } else { range.map_or(s.size, |(a, b)| b - a + 1) };
    match body {
      OpenedBody::Inline(buf) => {
        ensure!(
          buf.len() as u64 == s.size,
          FsError::new(FsErrorCode::VersionMismatch, None, if buf.len() as u64 > s.size { "static file grew during read" } else { "static file shrank during read" })
        );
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

  pub(crate) fn opened_to_body(opened: OpenedStatic, expected_len: u64) -> FinalizedBody {
    match opened {
      OpenedStatic::Empty => FinalizedBody::Empty,
      OpenedStatic::Inline(b) => FinalizedBody::from_native_bytes(b),
      OpenedStatic::Stream(first, rest) => FinalizedBody::NativeStream { stream: exact_length_stream(first, rest, expected_len), content_length: Some(expected_len) },
    }
  }

  pub(crate) fn apply_file_common_headers(
    h: &mut Headers, etag: Option<&[u8]>, last_mod: Option<&[u8; 29]>, cache_control: Option<&HeaderValue>, pre: Option<&'static str>, precompressed_enabled: bool,
    custom_headers: &[(HeaderName, HeaderValue)],
  ) {
    [
      (header::ETAG, etag.and_then(|v| HeaderValue::from_bytes(v).ok())),
      (header::LAST_MODIFIED, last_mod.and_then(|v| HeaderValue::from_bytes(v).ok())),
      (header::CACHE_CONTROL, cache_control.cloned()),
      (header::CONTENT_ENCODING, pre.map(HeaderValue::from_static)),
    ]
    .into_iter()
    .filter_map(|(n, v)| v.map(|hv| (n, hv)))
    .for_each(|(n, hv)| h.set_ntex_header(n, hv));
    custom_headers.iter().for_each(|(k, v)| h.set_ntex_header(k.clone(), v.clone()));
    precompressed_enabled.then(|| append_vary_accept_encoding(h));
  }

  pub(crate) fn fs_err_to_server_error(e: FsError) -> ServerError {
    let status = match e.code {
      FsErrorCode::NotFound => 404,
      FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported | FsErrorCode::CrossesDevices => 403,
      FsErrorCode::InvalidPath => 400,
      _ => 500,
    };
    HttpError::new(status, Some(e.message)).into()
  }

  fn check_single_path_dotfiles(path: &str, dotfiles: DotfilesPolicy) -> Result<(), FsError> {
    ensure!(dotfiles == DotfilesPolicy::Allow || !path.split('/').any(|s| s.len() > 1 && s.starts_with('.')), dotfile_err(dotfiles));
    Ok(())
  }

  async fn resolve_target_fs_and_url(fs: &Fs, path: &str, opts: &SendFileOptions) -> Result<(Fs, Url, Option<String>), FsError> {
    if let Some(ref root_str) = opts.root {
      let dec = decode_rel(path).ok_or_else(|| FsError::new(FsErrorCode::InvalidPath, None, "invalid percent-encoding"))?;
      let rel = dec.trim_start_matches('/');
      ensure!(!rel.split('/').any(|s| s == ".." || s.contains(['\\', '\0'])), FsError::new(FsErrorCode::InvalidPath, None, "invalid path traversal"));
      let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
      ensure!(!segs.is_empty(), FsError::new(FsErrorCode::NotFound, None, "empty file path"));
      ensure!(opts.dotfiles == DotfilesPolicy::Allow || !segs.iter().any(|s| s.starts_with('.')), dotfile_err(opts.dotfiles));
      let raw_root = resolve_root_url(root_str).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?;
      let pfx = format!("{}/", fs.realpath(raw_root).await?.as_str().trim_end_matches('/'));
      let root_url = Url::parse(&pfx).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?;
      let confined = fs.with_intercept(FsIntercept::allow(pfx.as_str(), FsPermissionSet::READ))?;
      let target = push_segments(&root_url, &segs)?;
      Ok((confined, target, Some(pfx)))
    } else {
      ensure!(!path.contains('\0'), FsError::new(FsErrorCode::InvalidPath, None, "invalid NUL byte in path"));
      let url = if path.contains("://") {
        Url::parse(path).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?
      } else {
        let p = std::path::PathBuf::from(path);
        ensure!(!p.components().any(|c| matches!(c, std::path::Component::ParentDir)), FsError::new(FsErrorCode::InvalidPath, None, "invalid path traversal"));
        Url::from_file_path(if p.is_absolute() { p } else { std::env::current_dir().unwrap_or_default().join(p) })
          .map_err(|()| FsError::new(FsErrorCode::InvalidPath, None, format!("invalid file path: {path}")))?
      };
      let dec_path = decode_rel(url.path()).ok_or_else(|| FsError::new(FsErrorCode::InvalidPath, None, "invalid percent-encoding"))?;
      check_single_path_dotfiles(&dec_path, opts.dotfiles)?;
      Ok((fs.clone(), url, None))
    }
  }

  fn check_confined_canonical(canonical: &Url, root_pfx: Option<&str>, dotfiles: DotfilesPolicy) -> Result<(), FsError> {
    if let Some(pfx) = root_pfx {
      let enc = canonical.as_str().strip_prefix(pfx).ok_or_else(|| FsError::new(FsErrorCode::InterceptDenied, None, "path escapes root"))?;
      let dec = decode_rel(enc).ok_or_else(|| FsError::new(FsErrorCode::InvalidPath, None, "invalid percent-encoding"))?;
      check_single_path_dotfiles(&dec, dotfiles)?;
    } else if dotfiles != DotfilesPolicy::Allow {
      let dec = decode_rel(canonical.path()).ok_or_else(|| FsError::new(FsErrorCode::InvalidPath, None, "invalid percent-encoding"))?;
      check_single_path_dotfiles(&dec, dotfiles)?;
    }
    Ok(())
  }

  enum FileResponseOutcome {
    NotModified { etag: Option<HeaderValue>, last_mod: Option<[u8; 29]>, pre: Option<&'static str> },
    RangeNotSatisfiable { total: u64 },
    Body(Box<PreparedFileBody>),
  }

  struct PreparedFileBody {
    status: u16,
    content_type: HeaderValue,
    content_type_str: String,
    content_length: u64,
    total_size: u64,
    range: Option<(u64, u64)>,
    etag: Option<HeaderValue>,
    last_mod: Option<[u8; 29]>,
    pre: Option<&'static str>,
    opened: OpenedStatic,
  }

  async fn prepare_single_file(req: Option<&Request>, fs: &Fs, path: &str, opts: &SendFileOptions) -> Res<FileResponseOutcome> {
    let (confined, target, root_pfx) = resolve_target_fs_and_url(fs, path, opts).await.map_err(fs_err_to_server_error)?;
    let (req_hdrs, is_head) = req.map_or((None, false), |r| ((!r.headers().is_empty()).then_some(r.headers()), r.method() == "HEAD"));
    let (pre_buf, pre_len) =
      (opts.precompressed).then(|| req_hdrs.and_then(|h| h.get_ntex_joined(&header::ACCEPT_ENCODING)).map(|ae| negotiate_precompressed(&ae))).flatten().unwrap_or(([("", ""); 3], 0));
    let pre_encs = &pre_buf[..pre_len];
    let inline_limit = if is_head || req_hdrs.is_some_and(|h| h.contains_ntex(&header::IF_NONE_MATCH) || h.contains_ntex(&header::IF_MODIFIED_SINCE)) { 0 } else { INLINE_STATIC_LIMIT as usize };

    let mut attempt = 0u8;
    loop {
      let step: Result<FileResponseOutcome, FsError> = async {
        let mut cands = Vec::with_capacity(pre_encs.len() + 1);
        push_file_variants(&mut cands, target.clone(), pre_encs);
        let batch: Vec<Url> = cands.iter().map(|c| c.0.clone()).collect();
        let results = confined.resolve_and_open_batch(&batch, StatOptions::default(), inline_limit).await?;
        let mut chosen = None;
        let mut primary_err = None;
        for ((_, logical, pre), res) in cands.into_iter().zip(results) {
          match res {
            Ok(r) if r.stats.entry_type == EntryType::File => {
              check_confined_canonical(&r.url, root_pfx.as_deref(), opts.dotfiles)?;
              chosen = Some((logical, r.url, r.stats, r.body, pre));
              break;
            }
            Ok(_) if pre.is_none() => primary_err = Some(FsError::new(FsErrorCode::NotFound, None, "not a file")),
            Err(e) if matches!(e.code, FsErrorCode::VersionMismatch | FsErrorCode::Busy) => return Err(e),
            Err(e) if pre.is_none() => primary_err = Some(e),
            _ => {}
          }
        }
        let Some((logical, canonical, mut s, body, pre)) = chosen else {
          return Err(primary_err.unwrap_or_else(|| FsError::new(FsErrorCode::NotFound, None, "not found")));
        };
        let mut etag_buf = [0u8; 64];
        let etag_bytes = opts.etag.then(|| format_etag(s.size, s.mtime_ms, pre, &mut etag_buf));
        let etag_str = etag_bytes.and_then(|b| std::str::from_utf8(b).ok());
        let etag_hv = etag_bytes.and_then(|b| HeaderValue::from_bytes(b).ok());
        let last_mod = (opts.last_modified && s.mtime_ms >= 0).then(|| format_http_date_buf((s.mtime_ms / 1000) as u64)).flatten();
        if let Some(h) = req_hdrs
          && is_fresh(h, etag_str, opts.last_modified.then_some(s.mtime_ms))
        {
          return Ok(FileResponseOutcome::NotModified { etag: etag_hv, last_mod, pre });
        }
        let range = match (opts.accept_ranges).then(|| req_hdrs.and_then(|h| h.get_ntex_joined(&header::RANGE))).flatten() {
          Some(rh) if req_hdrs.is_some_and(|h| if_range_matches(h, etag_str, last_mod.is_some().then_some(s.mtime_ms))) => match parse_single_byte_range(&rh, s.size) {
            Ok(r) => r,
            Err(_) => return Ok(FileResponseOutcome::RangeNotSatisfiable { total: s.size }),
          },
          _ => None,
        };
        let opened = finalize_opened_body(&confined, canonical, body, &mut s, range, is_head).await?;
        let expected_len = range.map_or(s.size, |(a, b)| b - a + 1);
        let (ct_str, ct_hv) = match opts.content_type.as_deref() {
          Some(custom) => (custom.to_owned(), sanitized_header_value(custom).unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"))),
          None => {
            let m = mime_type_for_path(logical.path());
            (m.to_owned(), HeaderValue::from_static(m))
          }
        };
        Ok(FileResponseOutcome::Body(Box::new(PreparedFileBody {
          status: if range.is_some() { 206 } else { 200 },
          content_type: ct_hv,
          content_type_str: ct_str,
          content_length: expected_len,
          total_size: s.size,
          range,
          etag: etag_hv,
          last_mod,
          pre,
          opened,
        })))
      }
      .await;
      match step {
        Ok(out) => return Ok(out),
        Err(e) if matches!(e.code, FsErrorCode::Unknown | FsErrorCode::Busy | FsErrorCode::VersionMismatch) && attempt < 4 => attempt += 1,
        Err(e) => return Err(fs_err_to_server_error(e)),
      }
    }
  }

  fn apply_outcome(outcome: FileResponseOutcome, opts: &SendFileOptions, res: &Response) {
    let cc_hv = opts.cache_control.as_deref().and_then(sanitized_header_value);
    let disp_hv = opts.disposition.as_ref().and_then(|d| HeaderValue::from_str(&d.to_header_value()).ok());
    let apply_meta = |d: &mut HttpResponseData, etag: Option<HeaderValue>, last_mod: Option<[u8; 29]>, pre: Option<&'static str>| {
      if let Some(hv) = etag {
        d.headers.set_ntex_header(header::ETAG, hv);
      }
      if let Some(lm) = last_mod
        && let Ok(hv) = HeaderValue::from_bytes(&lm)
      {
        d.headers.set_ntex_header(header::LAST_MODIFIED, hv);
      }
      if let Some(hv) = cc_hv.as_ref() {
        d.headers.set_ntex_header(header::CACHE_CONTROL, hv.clone());
      }
      if let Some(p) = pre {
        d.headers.set_ntex_header(header::CONTENT_ENCODING, HeaderValue::from_static(p));
      }
      if opts.precompressed {
        append_vary_accept_encoding(&mut d.headers);
      }
    };
    match outcome {
      FileResponseOutcome::NotModified { etag, last_mod, pre } => {
        res.finish_with(
          |d| {
            d.set_status(304);
            apply_meta(d, etag, last_mod, pre);
          },
          FinalizedBody::Empty,
        );
      }
      FileResponseOutcome::RangeNotSatisfiable { total } => {
        res.finish_with(
          |d| {
            d.set_status(416);
            d.headers.set_str("content-range", std::str::from_utf8(crate::fmt_stack(format_args!("bytes */{total}"), &mut [0u8; 32])).unwrap_or("bytes */0"));
          },
          FinalizedBody::Empty,
        );
      }
      FileResponseOutcome::Body(b) => {
        let PreparedFileBody { status, content_type, content_length, total_size, range, etag, last_mod, pre, opened, .. } = *b;
        let mut cl_buf = [0u8; 20];
        let cl_hv = HeaderValue::from_bytes(cordis_integrity::ascii::fmt_u64(content_length, &mut cl_buf)).unwrap_or_else(|_| HeaderValue::from_static("0"));
        let mut cr_buf = [0u8; 72];
        let body = opened_to_body(opened, content_length);
        res.finish_with(
          |d| {
            apply_meta(d, etag, last_mod, pre);
            d.headers.set_ntex_header(header::CONTENT_TYPE, content_type);
            if let Some(hv) = disp_hv {
              d.headers.set_ntex_header(header::CONTENT_DISPOSITION, hv);
            }
            if opts.accept_ranges {
              d.headers.set_ntex_header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            }
            if let Some((a, end)) = range {
              d.set_status(206);
              if let Ok(hv) = HeaderValue::from_bytes(crate::fmt_stack(format_args!("bytes {a}-{end}/{total_size}"), &mut cr_buf)) {
                d.headers.set_ntex_header(header::CONTENT_RANGE, hv);
              }
            } else if status != 200 {
              d.set_status(status);
            }
            d.headers.set_ntex_header(header::CONTENT_LENGTH, cl_hv);
          },
          body,
        );
      }
    }
  }

  pub(crate) async fn serve_single_file(req: &Request, res: &Response, fs: &Fs, path: &str, opts: &SendFileOptions) -> Res<()> {
    let outcome = prepare_single_file(Some(req), fs, path, opts).await?;
    apply_outcome(outcome, opts, res);
    Ok(())
  }

  pub struct NamedFile {
    outcome: FileResponseOutcome,
    options: SendFileOptions,
  }

  impl NamedFile {
    pub async fn open(fs: &Fs, path: impl AsRef<str>) -> Res<Self> {
      Self::open_with_options(fs, path, SendFileOptions::default()).await
    }

    pub async fn open_with_options(fs: &Fs, path: impl AsRef<str>, options: SendFileOptions) -> Res<Self> {
      let outcome = prepare_single_file(None, fs, path.as_ref(), &options).await?;
      Ok(Self { outcome, options })
    }

    pub async fn open_for_request(req: &Request, fs: &Fs, path: impl AsRef<str>, options: SendFileOptions) -> Res<Self> {
      let outcome = prepare_single_file(Some(req), fs, path.as_ref(), &options).await?;
      Ok(Self { outcome, options })
    }

    pub fn with_disposition(mut self, disposition: ContentDisposition) -> Self {
      self.options.disposition = Some(disposition);
      self
    }

    pub fn into_attachment(self, filename: impl Into<String>) -> Res<Self> {
      Ok(self.with_disposition(ContentDisposition::attachment_filename(filename)?))
    }

    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
      let ct = content_type.into();
      if let FileResponseOutcome::Body(ref mut b) = self.outcome {
        b.content_type = sanitized_header_value(&ct).unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"));
        b.content_type_str = ct.clone();
      }
      self.options.content_type = Some(ct);
      self
    }

    pub fn with_cache_control(mut self, cache_control: impl Into<String>) -> Self {
      self.options.cache_control = Some(cache_control.into());
      self
    }

    pub fn content_type(&self) -> Option<&str> {
      match &self.outcome {
        FileResponseOutcome::Body(b) => Some(&b.content_type_str),
        _ => None,
      }
    }

    pub fn content_length(&self) -> Option<u64> {
      match &self.outcome {
        FileResponseOutcome::Body(b) => Some(b.content_length),
        _ => None,
      }
    }
  }

  impl IntoResponse for NamedFile {
    fn into_response(self, res: &Response) -> Res<()> {
      apply_outcome(self.outcome, &self.options, res);
      Ok(())
    }
  }
}
