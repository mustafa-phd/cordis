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
        if matches!(b, b'/' | b'\\') {
          out.push('_');
        } else if is_rfc5987_attr_char(b) {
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
macro_rules! send_file_opt_builders {
  (val $($m:ident : $f:ident : $t:ty),* $(,)?) => {
    $(pub fn $m(mut self, v: $t) -> Self { self.$f = v; self })*
  };
  (some $($m:ident : $f:ident : $t:ty),* $(,)?) => {
    $(pub fn $m(mut self, v: $t) -> Self { self.$f = Some(v.into()); self })*
  };
}

#[cfg(feature = "static-files")]
impl SendFileOptions {
  pub fn new() -> Self {
    Self::default()
  }

  send_file_opt_builders!(val
    with_etag: etag: bool,
    with_last_modified: last_modified: bool,
    with_accept_ranges: accept_ranges: bool,
    with_precompressed: precompressed: bool,
    with_dotfiles: dotfiles: crate::middleware::static_files::DotfilesPolicy,
  );
  send_file_opt_builders!(some
    with_root: root: impl Into<String>,
    with_cache_control: cache_control: impl Into<String>,
    with_disposition: disposition: ContentDisposition,
    with_content_type: content_type: impl Into<String>,
  );
}

#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
pub(crate) mod native {
  use super::{ContentDisposition, SendFileOptions};
  use crate::http::{append_vary_accept_encoding, format_http_date_hv, if_range_matches, is_fresh, sanitized_header_value};
  use crate::middleware::static_files::{DotfilesPolicy, mime_type_for_path, parse_single_byte_range};
  use crate::response::{FinalizedBody, IntoResponse, Response};
  use crate::{Headers, HttpError, NativeBytes, Request, Res, ServerError};
  use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, OpenedBody, StatOptions, Stats};
  use futures_util::{Stream, StreamExt};
  use ntex::http::header::{self, HeaderName, HeaderValue};
  use std::borrow::Cow;
  use std::pin::Pin;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::task::{Context, Poll};
  use url::Url;

  const INLINE_STATIC_LIMIT: u64 = 64 * 1024;
  pub(crate) struct FileProbeBatch {
    pub(crate) probe_urls: Vec<Url>,
    pub(crate) logical_urls: Vec<Url>,
    pub(crate) meta: Vec<(usize, Option<&'static str>)>,
  }
  impl FileProbeBatch {
    pub(crate) fn new() -> Self {
      Self { probe_urls: Vec::new(), logical_urls: Vec::new(), meta: Vec::new() }
    }
    pub(crate) fn single(logical: Url, pre_encs: &[(&'static str, &'static str)]) -> Self {
      let mut batch = Self { probe_urls: Vec::with_capacity(pre_encs.len() + 1), logical_urls: Vec::with_capacity(1), meta: Vec::with_capacity(pre_encs.len() + 1) };
      batch.push_variants(logical, pre_encs);
      batch
    }
    pub(crate) fn push_variants(&mut self, logical: Url, pre_encs: &[(&'static str, &'static str)]) {
      let logical_idx = self.logical_urls.len();
      for &(enc, ext) in pre_encs {
        if let Some(u) = build_precompressed_url(&logical, ext) {
          self.probe_urls.push(u);
          self.meta.push((logical_idx, Some(enc)));
        }
      }
      self.probe_urls.push(logical.clone());
      self.logical_urls.push(logical);
      self.meta.push((logical_idx, None));
    }
  }

  pub(crate) struct SegBuf<'a>(crate::InlineBuf<&'a str, 16>);

  impl<'a> SegBuf<'a> {
    pub(crate) fn from_rel_path(dec: &'a str) -> Self {
      let mut out = crate::InlineBuf::new("");
      for seg in dec.trim_start_matches('/').split('/').filter(|s| !s.is_empty() && *s != ".") {
        out.push(seg);
      }
      Self(out)
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[&'a str] {
      self.0.as_slice()
    }
  }

  enum OpenedStatic {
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

  pub(crate) fn push_segments<S: AsRef<str>>(base: &Url, segs: &[S]) -> Result<Url, FsError> {
    let mut u = base.clone();
    if !segs.is_empty() {
      let mut ps = u.path_segments_mut().map_err(|()| FsError::new(FsErrorCode::InvalidPath, None, "cannot modify URL path"))?;
      ps.pop_if_empty();
      for s in segs {
        let s = s.as_ref();
        if !s.is_empty() {
          ps.push(s);
        }
      }
    }
    Ok(u)
  }

  pub(crate) fn build_precompressed_url(logical: &Url, ext: &str) -> Option<Url> {
    let mut u = logical.clone();
    let dec = cordis_fs::decode_percent_strict(u.path_segments()?.next_back().filter(|s| !s.is_empty())?)?;
    u.path_segments_mut().ok()?.pop().push(&format!("{dec}{ext}"));
    Some(u)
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
    crate::fmt_stack(format_args!("W/\"{:x}-{m:x}{}{}\"", size, if pre.is_some() { "-" } else { "" }, pre.unwrap_or("")), buf)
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

  async fn finalize_opened_body(fs: &Fs, url: Url, body: OpenedBody, s: &mut Stats, range: Option<(u64, u64)>, is_head: bool) -> Result<OpenedStatic, FsError> {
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

  fn opened_to_body(opened: OpenedStatic, expected_len: u64) -> FinalizedBody {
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

  pub(crate) fn fs_error_status(code: FsErrorCode) -> u16 {
    match code {
      FsErrorCode::NotFound => 404,
      FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported | FsErrorCode::CrossesDevices => 403,
      FsErrorCode::InvalidPath => 400,
      _ => 500,
    }
  }

  fn fs_err_to_server_error(e: FsError) -> ServerError {
    HttpError::new(fs_error_status(e.code), Some(e.message)).into()
  }

  pub(crate) fn validate_rel_path(path: &str) -> Result<Cow<'_, str>, FsError> {
    let dec = decode_rel(path).ok_or_else(|| FsError::new(FsErrorCode::InvalidPath, None, "invalid percent-encoding"))?;
    ensure!(!dec.trim_start_matches('/').split('/').any(|s| s == ".." || s.contains(['\\', '\0'])), FsError::new(FsErrorCode::InvalidPath, None, "invalid path traversal"));
    Ok(dec)
  }

  const SINGLE_FILE_ROOT_CACHE_MAX: usize = 64;
  const ROOT_VALIDATION_TTL_MS: u64 = 500;

  fn monotonic_ms() -> u64 {
    static EPOCH: std::sync::LazyLock<std::time::Instant> = std::sync::LazyLock::new(std::time::Instant::now);
    const BIAS: u64 = 1 << 62;
    let epoch = *EPOCH;
    let now = tokio::time::Instant::now().into_std();
    if now >= epoch { BIAS.saturating_add(now.duration_since(epoch).as_millis() as u64) } else { BIAS.saturating_sub(epoch.duration_since(now).as_millis() as u64).max(1) }
  }

  struct PathEntryCheck {
    entry_type: EntryType,
    dev: u64,
    ino: u64,
    symlink_mtime: Option<i64>,
  }

  struct RootValidation {
    urls: Box<[Url]>,
    checks: Box<[PathEntryCheck]>,
    target_id: Option<(u64, u64)>,
    validated_at: AtomicU64,
  }

  impl RootValidation {
    #[inline]
    fn is_fresh(&self, now_ms: u64) -> bool {
      let ts = self.validated_at.load(Ordering::Acquire);
      ts != 0 && now_ms.saturating_sub(ts) < ROOT_VALIDATION_TTL_MS
    }

    #[inline]
    fn touch(&self, now_ms: u64) {
      self.validated_at.store(now_ms, Ordering::Release);
    }

    #[inline]
    fn invalidate(&self) {
      self.validated_at.store(0, Ordering::Release);
    }
  }

  #[derive(Clone)]
  pub(crate) struct ConfinedRoot {
    pub(crate) root: Url,
    pub(crate) fs: Fs,
    validation: Option<Arc<RootValidation>>,
    skipped_validation: bool,
  }

  impl ConfinedRoot {
    pub(crate) fn invalidate_if_skipped(&self) -> bool {
      if self.skipped_validation
        && let Some(ref v) = self.validation
      {
        v.invalidate();
        return true;
      }
      false
    }
  }

  #[derive(Clone)]
  pub(crate) struct CachedConfinedRoot {
    cache_identity: (u64, u64),
    raw_root: Url,
    confined: ConfinedRoot,
    validation: Option<Arc<RootValidation>>,
  }

  pub(crate) type RootCache = std::sync::RwLock<Option<CachedConfinedRoot>>;

  struct SharedRootEntry {
    root: Url,
    intercept: FsIntercept,
    validation: Arc<RootValidation>,
  }

  type SharedRootKey = (u64, u64, Url);

  struct SharedRootCache {
    entries: cordis_core::FastMap<SharedRootKey, SharedRootEntry>,
    order: std::collections::VecDeque<SharedRootKey>,
  }

  impl SharedRootCache {
    fn insert(&mut self, key: SharedRootKey, entry: SharedRootEntry) {
      if !self.entries.contains_key(&key) {
        if self.entries.len() >= SINGLE_FILE_ROOT_CACHE_MAX
          && let Some(evicted) = self.order.pop_front()
        {
          self.entries.remove(&evicted);
        }
        self.order.push_back(key.clone());
      }
      self.entries.insert(key, entry);
    }

    fn remove(&mut self, key: &SharedRootKey) {
      if self.entries.remove(key).is_some() {
        self.order.retain(|u| u != key);
      }
    }
  }

  static SINGLE_FILE_ROOT_CACHE: std::sync::LazyLock<std::sync::RwLock<SharedRootCache>> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new(SharedRootCache { entries: cordis_core::FastMap::default(), order: std::collections::VecDeque::new() }));

  fn is_windows_drive_root(path: &str) -> bool {
    let b = path.as_bytes();
    (b.len() == 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':') || (b.len() == 5 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2..].eq_ignore_ascii_case(b"%3a"))
  }

  fn push_prefix_urls(url: &Url, out: &mut Vec<Url>) {
    let path = url.path().trim_end_matches('/');
    if path.is_empty() {
      return;
    }
    let bytes = path.as_bytes();
    let mut i = usize::from(bytes[0] == b'/');
    while i < bytes.len() {
      let seg_end = bytes[i..].iter().position(|&b| b == b'/').map_or(bytes.len(), |off| i + off);
      if seg_end > i {
        let prefix = &path[..seg_end];
        if !is_windows_drive_root(prefix) {
          let mut u = url.clone();
          u.set_path(prefix);
          if !out.contains(&u) {
            out.push(u);
          }
        }
      }
      i = seg_end.saturating_add(1);
    }
  }

  async fn capture_root_validation(fs: &Fs, raw_root: &Url, canonical_root: &Url) -> Option<RootValidation> {
    let mut urls = Vec::new();
    push_prefix_urls(raw_root, &mut urls);
    let differs = raw_root.as_str().trim_end_matches('/') != canonical_root.as_str().trim_end_matches('/');
    if differs {
      push_prefix_urls(canonical_root, &mut urls);
    }
    if urls.is_empty() {
      return None;
    }
    let batch = fs.resolve_and_stat_batch(&urls, StatOptions { follow: false }).await.ok()?;
    if batch.len() != urls.len() {
      return None;
    }
    let mut checks = Vec::with_capacity(urls.len());
    let mut has_symlink = false;
    for res in batch {
      let ls = res.ok()?.stats;
      let (dev, ino) = (ls.dev?, ls.ino?);
      let is_symlink = ls.entry_type == EntryType::Symlink;
      has_symlink |= is_symlink;
      checks.push(PathEntryCheck { entry_type: ls.entry_type, dev, ino, symlink_mtime: is_symlink.then_some(ls.mtime_ms) });
    }
    let target_id = if has_symlink || differs {
      let st = fs.stat(raw_root).await.ok()?;
      if st.entry_type != EntryType::Directory {
        return None;
      }
      Some((st.dev?, st.ino?))
    } else {
      None
    };
    Some(RootValidation { urls: urls.into_boxed_slice(), checks: checks.into_boxed_slice(), target_id, validated_at: AtomicU64::new(monotonic_ms()) })
  }

  #[inline]
  fn validation_permitted(fs: &Fs, v: &RootValidation) -> bool {
    fs.policy().is_none_or(|p| v.urls.iter().all(|u| p.permits(u, FsPermissionSet::READ)))
  }

  async fn validate_cached_root(fs: &Fs, raw_root: &Url, v: &RootValidation) -> bool {
    let Ok(batch) = fs.resolve_and_stat_batch(&v.urls, StatOptions { follow: false }).await else { return false };
    if batch.len() != v.checks.len() {
      return false;
    }
    for (check, res) in v.checks.iter().zip(batch) {
      let Ok(r) = res else { return false };
      let ls = r.stats;
      if ls.entry_type != check.entry_type || ls.dev != Some(check.dev) || ls.ino != Some(check.ino) || check.symlink_mtime.is_some_and(|m| ls.mtime_ms != m) {
        return false;
      }
    }
    if let Some((tdev, tino)) = v.target_id {
      let Ok(st) = fs.stat(raw_root).await else { return false };
      if st.entry_type != EntryType::Directory || st.dev != Some(tdev) || st.ino != Some(tino) {
        return false;
      }
    }
    true
  }

  fn confine_root_dir(fs: &Fs, trimmed: &str) -> Result<(ConfinedRoot, FsIntercept), FsError> {
    let pfx = format!("{trimmed}/");
    let root = Url::parse(&pfx).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?;
    let intercept = FsIntercept::allow(pfx, FsPermissionSet::READ);
    Ok((ConfinedRoot { fs: fs.with_intercept(intercept.clone())?, root, validation: None, skipped_validation: false }, intercept))
  }

  async fn try_reuse_validated_root(
    fs: &Fs, raw_root: &Url, v: Arc<RootValidation>, build: impl FnOnce(Option<Arc<RootValidation>>, bool) -> Result<ConfinedRoot, FsError>,
  ) -> Result<Option<ConfinedRoot>, FsError> {
    if !validation_permitted(fs, &v) {
      return Ok(None);
    }
    if v.is_fresh(monotonic_ms()) {
      return build(Some(v), true).map(Some);
    }
    if validate_cached_root(fs, raw_root, &v).await {
      v.touch(monotonic_ms());
      return build(None, false).map(Some);
    }
    Ok(None)
  }

  pub(crate) async fn resolve_confined_root(fs: &Fs, raw_root: &Url, cache: Option<&RootCache>) -> Result<ConfinedRoot, FsError> {
    let identity = fs.cache_identity();
    let candidate = cache.and_then(|c| {
      cordis_core::lock::read(c).as_ref().filter(|e| e.cache_identity == identity && e.raw_root == *raw_root).and_then(|e| e.validation.as_ref().map(|v| (e.confined.clone(), Arc::clone(v))))
    });
    if let Some((mut confined, v)) = candidate
      && let Some(reused) = try_reuse_validated_root(fs, raw_root, v, |validation, skipped_validation| {
        confined.validation = validation;
        confined.skipped_validation = skipped_validation;
        Ok(confined)
      })
      .await?
    {
      return Ok(reused);
    }
    let real = fs.realpath(raw_root.clone()).await?;
    let trimmed = real.as_str().trim_end_matches('/');
    let confined =
      match cache.and_then(|c| cordis_core::lock::read(c).as_ref().filter(|e| e.cache_identity == identity && e.confined.root.as_str().trim_end_matches('/') == trimmed).map(|e| e.confined.clone())) {
        Some(reused) => reused,
        None => confine_root_dir(fs, trimmed)?.0,
      };
    if let Some(c) = cache {
      let validation = capture_root_validation(fs, raw_root, &confined.root).await.map(Arc::new);
      if fs.cache_identity() == identity {
        *cordis_core::lock::write(c) = Some(CachedConfinedRoot { cache_identity: identity, raw_root: raw_root.clone(), confined: confined.clone(), validation });
      }
    }
    Ok(confined)
  }

  async fn resolve_shared_confined_root(fs: &Fs, raw_root: &Url) -> Result<ConfinedRoot, FsError> {
    let (fs_id, mount_gen) = fs.cache_identity();
    let key = (fs_id, mount_gen, raw_root.clone());
    let cached = cordis_core::lock::read(&SINGLE_FILE_ROOT_CACHE).entries.get(&key).map(|e| (e.root.clone(), e.intercept.clone(), Arc::clone(&e.validation)));
    if let Some((root, intercept, v)) = cached
      && let Some(reused) =
        try_reuse_validated_root(fs, raw_root, v, |validation, skipped_validation| Ok(ConfinedRoot { fs: fs.with_intercept(intercept)?, root, validation, skipped_validation })).await?
    {
      return Ok(reused);
    }
    let real = fs.realpath(raw_root.clone()).await?;
    let (confined, intercept) = confine_root_dir(fs, real.as_str().trim_end_matches('/'))?;
    let validation = capture_root_validation(fs, raw_root, &confined.root).await.map(Arc::new);
    let mut cache = cordis_core::lock::write(&SINGLE_FILE_ROOT_CACHE);
    if fs.cache_identity() == (fs_id, mount_gen) {
      if let Some(validation) = validation {
        cache.insert(key, SharedRootEntry { root: confined.root.clone(), intercept, validation });
      } else {
        cache.remove(&key);
      }
    }
    Ok(confined)
  }

  pub(crate) struct RequestFileParams<'a> {
    pub(crate) req_hdrs: Option<&'a Headers>,
    pub(crate) is_head: bool,
    pub(crate) pre_buf: [(&'static str, &'static str); 3],
    pub(crate) pre_len: usize,
    pub(crate) inline_limit: usize,
  }

  pub(crate) fn request_file_params(req: Option<&Request>, precompressed: bool) -> RequestFileParams<'_> {
    let (req_hdrs, is_head) = req.map_or((None, false), |r| ((!r.headers().is_empty()).then_some(r.headers()), r.method() == "HEAD"));
    let (pre_buf, pre_len) = precompressed.then(|| req_hdrs.and_then(|h| h.get_ntex_joined(&header::ACCEPT_ENCODING)).map(|ae| negotiate_precompressed(&ae))).flatten().unwrap_or(([("", ""); 3], 0));
    let inline_limit = if is_head || req_hdrs.is_some_and(|h| h.contains_ntex(&header::IF_NONE_MATCH) || h.contains_ntex(&header::IF_MODIFIED_SINCE)) { 0 } else { INLINE_STATIC_LIMIT as usize };
    RequestFileParams { req_hdrs, is_head, pre_buf, pre_len, inline_limit }
  }

  pub(crate) async fn retry_fs_transient<T, Fut: Future<Output = Result<T, FsError>>>(mut f: impl FnMut() -> Fut) -> Result<T, FsError> {
    let mut attempt = 0u8;
    loop {
      match f().await {
        Err(e) if matches!(e.code, FsErrorCode::Unknown | FsErrorCode::Busy | FsErrorCode::VersionMismatch) && attempt < 4 => attempt += 1,
        other => return other,
      }
    }
  }

  pub(crate) fn check_single_path_dotfiles(path: &str, dotfiles: DotfilesPolicy) -> Result<(), FsError> {
    ensure!(dotfiles == DotfilesPolicy::Allow || !path.split('/').any(|s| s.len() > 1 && s.starts_with('.')), dotfile_err(dotfiles));
    Ok(())
  }

  async fn resolve_target_fs_and_url(fs: &Fs, path: &str, opts: &SendFileOptions) -> Result<(Fs, Url, Option<String>, Option<ConfinedRoot>), FsError> {
    if let Some(ref root_str) = opts.root {
      let dec = validate_rel_path(path)?;
      let seg_buf = SegBuf::from_rel_path(&dec);
      let segs = seg_buf.as_slice();
      ensure!(!segs.is_empty(), FsError::new(FsErrorCode::NotFound, None, "empty file path"));
      ensure!(opts.dotfiles == DotfilesPolicy::Allow || !segs.iter().any(|s| s.starts_with('.')), dotfile_err(opts.dotfiles));
      let raw_root = resolve_root_url(root_str).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?;
      let confined = resolve_shared_confined_root(fs, &raw_root).await?;
      let target = push_segments(&confined.root, segs)?;
      let pfx = confined.root.as_str().to_owned();
      Ok((confined.fs.clone(), target, Some(pfx), Some(confined)))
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
      Ok((fs.clone(), url, None, None))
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

  pub(crate) struct FileServePolicy<'a> {
    pub(crate) etag: bool,
    pub(crate) last_modified: bool,
    pub(crate) accept_ranges: bool,
    pub(crate) content_type: Option<&'a str>,
  }

  pub(crate) enum FileResponseOutcome {
    NotModified { etag: Option<HeaderValue>, last_mod: Option<HeaderValue>, pre: Option<&'static str> },
    RangeNotSatisfiable { total: u64 },
    Body(Box<PreparedFileBody>),
  }

  pub(crate) struct PreparedFileBody {
    status: u16,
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

  #[allow(clippy::too_many_arguments)]
  pub(crate) async fn prepare_file_outcome(
    fs: &Fs, req_hdrs: Option<&Headers>, is_head: bool, policy: &FileServePolicy<'_>, logical: Url, canonical: Url, mut s: Stats, body: OpenedBody, pre: Option<&'static str>,
  ) -> Result<FileResponseOutcome, FsError> {
    let mut etag_buf = [0u8; 64];
    let etag_bytes = policy.etag.then(|| format_etag(s.size, s.mtime_ms, pre, &mut etag_buf));
    let etag_str = etag_bytes.and_then(|b| std::str::from_utf8(b).ok());
    let etag_hv = etag_bytes.and_then(|b| HeaderValue::from_bytes(b).ok());
    let last_mod = (policy.last_modified && s.mtime_ms >= 0).then(|| format_http_date_hv((s.mtime_ms / 1000) as u64)).flatten();
    if let Some(h) = req_hdrs
      && is_fresh(h, etag_str, policy.last_modified.then_some(s.mtime_ms))
    {
      return Ok(FileResponseOutcome::NotModified { etag: etag_hv, last_mod, pre });
    }
    let range = match policy.accept_ranges.then(|| req_hdrs.and_then(|h| h.get_ntex_joined(&header::RANGE))).flatten() {
      Some(rh) if req_hdrs.is_some_and(|h| if_range_matches(h, etag_str, last_mod.is_some().then_some(s.mtime_ms))) => match parse_single_byte_range(&rh, s.size) {
        Ok(r) => r,
        Err(_) => return Ok(FileResponseOutcome::RangeNotSatisfiable { total: s.size }),
      },
      _ => None,
    };
    let opened = finalize_opened_body(fs, canonical, body, &mut s, range, is_head).await?;
    let expected_len = range.map_or(s.size, |(a, b)| b - a + 1);
    let (ct_str, ct_hv) = match policy.content_type {
      Some(custom) => (Cow::Owned(custom.to_owned()), sanitized_header_value(custom).unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"))),
      None => {
        let m = mime_type_for_path(logical.path());
        (Cow::Borrowed(m), HeaderValue::from_static(m))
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

  async fn prepare_single_file(req: Option<&Request>, fs: &Fs, path: &str, opts: &SendFileOptions) -> Res<FileResponseOutcome> {
    let (mut confined, mut target, mut root_pfx, mut confined_root) = resolve_target_fs_and_url(fs, path, opts).await.map_err(fs_err_to_server_error)?;
    let RequestFileParams { req_hdrs, is_head, pre_buf, pre_len, inline_limit } = request_file_params(req, opts.precompressed);
    let pre_encs = &pre_buf[..pre_len];
    let policy = FileServePolicy { etag: opts.etag, last_modified: opts.last_modified, accept_ranges: opts.accept_ranges, content_type: opts.content_type.as_deref() };

    loop {
      let res = retry_fs_transient(|| async {
        let mut chosen = None;
        let mut primary_err = None;
        if pre_encs.is_empty() {
          let mut results = confined.resolve_and_open_batch(std::slice::from_ref(&target), StatOptions::default(), inline_limit).await?;
          match results.pop().unwrap_or_else(|| Err(FsError::new(FsErrorCode::NotFound, None, "not found"))) {
            Ok(r) if r.stats.entry_type == EntryType::File => {
              check_confined_canonical(&r.url, root_pfx.as_deref(), opts.dotfiles)?;
              chosen = Some((r.url, r.stats, r.body, None));
            }
            Ok(_) => primary_err = Some(FsError::new(FsErrorCode::NotFound, None, "not a file")),
            Err(e) => return Err(e),
          }
        } else {
          let batch = FileProbeBatch::single(target.clone(), pre_encs);
          let results = confined.resolve_and_open_batch(&batch.probe_urls, StatOptions::default(), inline_limit).await?;
          for ((_, pre), res) in batch.meta.into_iter().zip(results) {
            match res {
              Ok(r) if r.stats.entry_type == EntryType::File => match check_confined_canonical(&r.url, root_pfx.as_deref(), opts.dotfiles) {
                Ok(()) => {
                  chosen = Some((r.url, r.stats, r.body, pre));
                  break;
                }
                Err(e) if pre.is_none() => return Err(e),
                Err(_) => {}
              },
              Ok(_) if pre.is_none() => primary_err = Some(FsError::new(FsErrorCode::NotFound, None, "not a file")),
              Err(e) if matches!(e.code, FsErrorCode::VersionMismatch | FsErrorCode::Busy) => return Err(e),
              Err(e) if pre.is_none() => primary_err = Some(e),
              _ => {}
            }
          }
        }
        let Some((canonical, s, body, pre)) = chosen else {
          return Err(primary_err.unwrap_or_else(|| FsError::new(FsErrorCode::NotFound, None, "not found")));
        };
        prepare_file_outcome(&confined, req_hdrs, is_head, &policy, target.clone(), canonical, s, body, pre).await
      })
      .await;
      match res {
        Ok(outcome) => return Ok(outcome),
        Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::InterceptDenied | FsErrorCode::VersionMismatch) && confined_root.as_ref().is_some_and(ConfinedRoot::invalidate_if_skipped) => {
          let (next_fs, next_target, next_pfx, next_root) = resolve_target_fs_and_url(fs, path, opts).await.map_err(fs_err_to_server_error)?;
          if next_pfx != root_pfx {
            confined = next_fs;
            target = next_target;
            root_pfx = next_pfx;
            confined_root = next_root;
            continue;
          }
          return Err(fs_err_to_server_error(e));
        }
        Err(e) => return Err(fs_err_to_server_error(e)),
      }
    }
  }

  pub(crate) fn apply_file_outcome(
    outcome: FileResponseOutcome, res: &Response, accept_ranges: bool, precompressed: bool, cache_control: Option<&HeaderValue>, disposition: Option<HeaderValue>,
    custom_headers: &[(HeaderName, HeaderValue)],
  ) {
    match outcome {
      FileResponseOutcome::NotModified { etag, last_mod, pre } => {
        res.finish_with(
          |d| {
            d.set_status(304);
            apply_file_common_headers(&mut d.headers, etag, last_mod, cache_control, pre, precompressed, custom_headers);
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

  fn apply_outcome(outcome: FileResponseOutcome, opts: &SendFileOptions, res: &Response) {
    let cc_hv = opts.cache_control.as_deref().and_then(sanitized_header_value);
    let disp_hv = opts.disposition.as_ref().and_then(|d| HeaderValue::from_str(&d.to_header_value()).ok());
    apply_file_outcome(outcome, res, opts.accept_ranges, opts.precompressed, cc_hv.as_ref(), disp_hv, &[]);
  }

  pub(in crate::response) async fn serve_single_file(req: &Request, res: &Response, fs: &Fs, path: &str, opts: &SendFileOptions) -> Res<()> {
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
        b.content_type_str = Cow::Owned(ct.clone());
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
