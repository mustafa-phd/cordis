pub use cordis_http::mime_type_for_path;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DotfilesPolicy {
  #[default]
  Ignore,
  Deny,
  Allow,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StaticConfig {
  pub root: String,
  pub index: Vec<String>,
  pub extensions: Vec<String>,
  pub dotfiles: DotfilesPolicy,
  pub etag: bool,
  pub last_modified: bool,
  pub max_age: u64,
  pub immutable: bool,
  pub cache_control: bool,
  pub redirect: bool,
  pub precompressed: bool,
  pub fallthrough: bool,
  pub accept_ranges: bool,
  pub spa_fallback: Option<String>,
  pub exclude: Vec<String>,
  pub headers: BTreeMap<String, String>,
}
impl Default for StaticConfig {
  fn default() -> Self {
    Self {
      root: String::new(),
      index: vec!["index.html".into()],
      extensions: vec![],
      dotfiles: DotfilesPolicy::Ignore,
      etag: true,
      last_modified: true,
      max_age: 0,
      immutable: false,
      cache_control: true,
      redirect: true,
      precompressed: false,
      fallthrough: true,
      accept_ranges: true,
      spa_fallback: None,
      exclude: vec![],
      headers: BTreeMap::new(),
    }
  }
}
impl StaticConfig {
  pub fn new(root: impl Into<String>) -> Self {
    Self { root: root.into(), ..Self::default() }
  }
}
fn parse_ascii_u64(s: &str) -> Option<u64> {
  (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten()
}
pub fn parse_single_byte_range(hdr: &str, total: u64) -> Result<Option<(u64, u64)>, &'static str> {
  let trimmed = crate::http::trim_http_ows(hdr);
  if !trimmed.as_bytes().get(..6).is_some_and(|p| p.eq_ignore_ascii_case(b"bytes=")) || trimmed.as_bytes()[6..].contains(&b',') {
    return Ok(None);
  }
  let (s, e) = trimmed[6..].split_once('-').filter(|_| total > 0).ok_or("range")?;
  let (s, e) = (crate::http::trim_http_ows(s), crate::http::trim_http_ows(e));
  let (a, b) = if s.is_empty() {
    (total.saturating_sub(parse_ascii_u64(e).filter(|&n| n > 0).ok_or("range")?), total - 1)
  } else {
    (parse_ascii_u64(s).ok_or("range")?, if e.is_empty() { total - 1 } else { parse_ascii_u64(e).ok_or("range")?.min(total - 1) })
  };
  (a < total && b >= a).then_some(Some((a, b))).ok_or("range")
}
#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::{DotfilesPolicy, StaticConfig, mime_type_for_path, parse_single_byte_range};
  use crate::http::{format_http_date_buf, if_range_matches, is_fresh, sanitized_header_value};
  use crate::response::NativeBody;
  use crate::router::prefix_from_path;
  use crate::{BoxNativeByteStream, HttpResponseData, HttpRoute, NativeBytes, Request, Response, RouteNext, RouteOptions, Server, ServerError};
  use bytes::Bytes;
  use cordis_core::Context;
  use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, OpenedBody, ResolveAndOpenResult, StatOptions, Stats, glob::GlobMatcher};
  use futures_util::StreamExt;
  use ntex::http::header::{self, HeaderName, HeaderValue};
  use std::{borrow::Cow, sync::Arc};
  use tokio::sync::OnceCell;
  use url::Url;

  const INLINE_STATIC_LIMIT: u64 = 64 * 1024;
  type FileCandidate = (Url, Url, Option<&'static str>);
  fn fs_err(code: FsErrorCode, msg: impl Into<String>) -> FsError {
    FsError::new(code, None, msg)
  }
  fn is_retryable(code: FsErrorCode) -> bool {
    matches!(code, FsErrorCode::Unknown | FsErrorCode::Busy | FsErrorCode::VersionMismatch)
  }
  fn is_denied(code: FsErrorCode) -> bool {
    matches!(code, FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported)
  }
  fn decode_rel<'a>(s: &'a str) -> Option<Cow<'a, str>> {
    if s.contains('%') { cordis_fs::decode_percent_strict(s).map(Cow::Owned) } else { Some(Cow::Borrowed(s)) }
  }
  fn format_weak_etag(size: u64, mtime_ms: i64, pre: Option<&'static str>, buf: &mut [u8; 64]) -> usize {
    let m = mtime_ms.max(0) as u64;
    if let Some(enc) = pre { crate::fmt_stack(format_args!("W/\"{size:x}-{m:x}-{enc}\""), buf).len() } else { crate::fmt_stack(format_args!("W/\"{size:x}-{m:x}\""), buf).len() }
  }
  fn negotiate_precompressed(header: &str) -> ([(&'static str, &'static str); 3], usize) {
    let (zstd, br, gz) = crate::http::accept::encoding_q_triple(header, "zstd", "br", "gzip");
    let mut items = [(zstd, 0u8, ("zstd", ".zst")), (br, 1u8, ("br", ".br")), (gz, 2u8, ("gzip", ".gz"))];
    items.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let (mut out, mut len) = ([("", ""); 3], 0usize);
    for (_, _, pair) in items.into_iter().filter(|(q, _, _)| *q > 0) {
      out[len] = pair;
      len += 1;
    }
    (out, len)
  }
  fn push_segments(base: &Url, segs: &[&str]) -> Result<Url, FsError> {
    let mut u = base.clone();
    if !segs.is_empty() {
      let mut ps = u.path_segments_mut().map_err(|()| fs_err(FsErrorCode::InvalidPath, "cannot modify URL path"))?;
      ps.pop_if_empty();
      for &seg in segs.iter().filter(|s| !s.is_empty()) {
        ps.push(seg);
      }
    }
    Ok(u)
  }
  fn append_ext(url: &Url, ext: &str) -> Option<Url> {
    let mut u = url.clone();
    let last = u.path_segments()?.next_back().filter(|s| !s.is_empty())?.to_owned();
    let dec = cordis_fs::decode_percent_strict(&last)?;
    let mut ps = u.path_segments_mut().ok()?;
    ps.pop().push(&format!("{dec}{ext}"));
    drop(ps);
    Some(u)
  }
  fn apply_common_headers(h: &mut crate::Headers, st: &State, etag: Option<&[u8]>, last_mod: Option<&[u8; 29]>, pre: Option<&'static str>) {
    for (name, val) in [
      (header::ETAG, etag.and_then(|v| HeaderValue::from_bytes(v).ok())),
      (header::LAST_MODIFIED, last_mod.and_then(|v| HeaderValue::from_bytes(v).ok())),
      (header::CACHE_CONTROL, st.cache_control_hv.clone()),
      (header::CONTENT_ENCODING, pre.map(HeaderValue::from_static)),
    ] {
      if let Some(hv) = val {
        h.set_ntex_header(name, hv);
      }
    }
    st.custom_headers.iter().for_each(|(k, v)| h.set_ntex_header(k.clone(), v.clone()));
    if st.cfg.precompressed {
      crate::http::append_vary_accept_encoding(h);
    }
  }
  fn push_file_variants(out: &mut Vec<FileCandidate>, logical: Url, pre_encs: &[(&'static str, &'static str)]) {
    out.extend(pre_encs.iter().filter_map(|&(enc, ext)| append_ext(&logical, ext).map(|url| (url, logical.clone(), Some(enc)))));
    out.push((logical.clone(), logical, None));
  }
  struct CachedRoot {
    root: Url,
    confined_fs: Fs,
  }
  struct State {
    fs: Fs,
    root: Url,
    cached_root: OnceCell<CachedRoot>,
    prefix: String,
    cfg: StaticConfig,
    cache_control_hv: Option<HeaderValue>,
    custom_headers: Vec<(HeaderName, HeaderValue)>,
    excludes: GlobMatcher,
    has_excludes: bool,
  }
  struct ResolvedFile {
    logical: Url,
    canonical: Url,
    stats: Stats,
    body: OpenedBody,
    precompressed: Option<&'static str>,
  }
  enum ResolveOutcome {
    File(Box<ResolvedFile>),
    RedirectDir,
  }
  enum OpenedStatic {
    Empty,
    Inline(NativeBytes),
    Stream(NativeBytes, cordis_fs::ByteStream),
  }
  pub fn register(ctx: &Context, cfg: StaticConfig) -> Result<Arc<HttpRoute>, ServerError> {
    let srv = ctx.get_named::<Server>("std:server").ok_or_else(|| ServerError::internal("std:server not registered"))?;
    let fs = ctx.get_named::<Fs>("std:fs").ok_or_else(|| ServerError::internal("std:fs not registered"))?;
    let fs = fs.with_intercept(fs.resolve_intercept()).map_err(|e| ServerError::internal(e.to_string()))?;
    let raw = if cfg.root.contains("://") {
      Url::parse(&cfg.root).map_err(|e| ServerError::internal(e.to_string()))?
    } else {
      let p = std::path::PathBuf::from(&cfg.root);
      Url::from_directory_path(if p.is_absolute() { p } else { std::env::current_dir().unwrap_or_default().join(p) }).map_err(|_| ServerError::internal(format!("invalid root: {}", cfg.root)))?
    };
    let root = Url::parse(&format!("{}/", raw.as_str().trim_end_matches('/'))).map_err(|e| ServerError::internal(e.to_string()))?;
    let prefix = srv.resolve_intercept().path.map(prefix_from_path).unwrap_or_default();
    let has_excludes = !cfg.exclude.is_empty();
    let cache_control_hv = cfg.cache_control.then(|| HeaderValue::from_str(&format!("public, max-age={}{}", cfg.max_age, if cfg.immutable { ", immutable" } else { "" })).ok()).flatten();
    let custom_headers =
      cfg.headers.iter().filter_map(|(k, v)| cordis_http::is_valid_http_token(k).then(|| HeaderName::from_bytes(k.as_bytes()).ok().zip(sanitized_header_value(v))).flatten()).collect();
    let st = Arc::new(State { fs, root, cached_root: OnceCell::new(), prefix, excludes: GlobMatcher::new(&cfg.exclude), has_excludes, cache_control_hv, custom_headers, cfg });
    srv.all(
      ctx,
      "/*path",
      Arc::new(move |req, res, next| {
        let st = Arc::clone(&st);
        Box::pin(async move { serve(&st, req, res, next).await })
      }),
      RouteOptions::new(),
    )
  }
  async fn cached_root(st: &State) -> Result<&CachedRoot, FsError> {
    st.cached_root
      .get_or_try_init(|| async {
        let pfx = format!("{}/", st.fs.realpath(st.root.clone()).await?.as_str().trim_end_matches('/'));
        let root = Url::parse(&pfx).map_err(|e| fs_err(FsErrorCode::InvalidPath, e.to_string()))?;
        Ok(CachedRoot { root, confined_fs: st.fs.with_intercept(FsIntercept::allow(pfx.as_str(), FsPermissionSet::READ))? })
      })
      .await
  }
  async fn map_fs_error(code: FsErrorCode, fallthrough: bool, next: RouteNext) -> Result<Option<HttpResponseData>, ServerError> {
    let status = match code {
      FsErrorCode::NotFound if fallthrough => return next().await,
      FsErrorCode::NotFound => 404,
      FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported | FsErrorCode::CrossesDevices => 403,
      FsErrorCode::InvalidPath => 400,
      _ => 500,
    };
    Ok(Some(HttpResponseData::new(status, Bytes::new())))
  }
  async fn ensure_stream_empty(strm: &mut cordis_fs::ByteStream) -> Result<(), FsError> {
    while let Some(c) = strm.next().await.transpose()? {
      if !c.is_empty() {
        return Err(fs_err(FsErrorCode::VersionMismatch, "static file grew during read"));
      }
    }
    Ok(())
  }
  async fn consume_or_stream_body(mut strm: cordis_fs::ByteStream, expected_len: u64) -> Result<OpenedStatic, FsError> {
    if expected_len == 0 {
      ensure_stream_empty(&mut strm).await?;
      return Ok(OpenedStatic::Empty);
    }
    let first = strm.next().await.ok_or_else(|| fs_err(FsErrorCode::VersionMismatch, "static file truncated during read"))??;
    let mut rem = expected_len.checked_sub(first.len() as u64).ok_or_else(|| fs_err(FsErrorCode::VersionMismatch, "static file grew during read"))?;
    if rem == 0 {
      ensure_stream_empty(&mut strm).await?;
      return Ok(OpenedStatic::Inline(NativeBytes::from(first)));
    }
    if expected_len > INLINE_STATIC_LIMIT {
      return Ok(OpenedStatic::Stream(NativeBytes::from(first), strm));
    }
    let mut buf = ntex::util::BytesMut::with_capacity(expected_len as usize);
    buf.extend_from_slice(&first);
    while let Some(chunk) = strm.next().await.transpose()? {
      rem = rem.checked_sub(chunk.len() as u64).ok_or_else(|| fs_err(FsErrorCode::VersionMismatch, "static file grew during read"))?;
      buf.extend_from_slice(&chunk);
    }
    (rem == 0).then(|| OpenedStatic::Inline(buf.freeze())).ok_or_else(|| fs_err(FsErrorCode::VersionMismatch, "static file shrank during read"))
  }
  async fn finalize_opened_body(fs: &Fs, url: Url, body: OpenedBody, s: &mut Stats, range: Option<(u64, u64)>, is_head: bool) -> Result<OpenedStatic, FsError> {
    if is_head {
      return Ok(OpenedStatic::Empty);
    }
    let expected_len = range.map_or(s.size, |(a, b)| b - a + 1);
    match body {
      OpenedBody::Inline(buf) => {
        if buf.len() as u64 != s.size {
          return Err(fs_err(FsErrorCode::VersionMismatch, if buf.len() as u64 > s.size { "static file grew during read" } else { "static file shrank during read" }));
        }
        if expected_len == 0 {
          return Ok(OpenedStatic::Empty);
        }
        let nb = NativeBytes::from(buf);
        match range {
          Some((a, b)) => {
            let (start, end) = (a as usize, (b as usize).saturating_add(1));
            (start <= end && end <= nb.len()).then(|| OpenedStatic::Inline(nb.slice(start..end))).ok_or_else(|| fs_err(FsErrorCode::VersionMismatch, "static file shrank during read"))
          }
          None => Ok(OpenedStatic::Inline(nb)),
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
  fn exact_length_stream(first: NativeBytes, rest: cordis_fs::ByteStream, expected_len: u64) -> BoxNativeByteStream {
    let rem = expected_len.saturating_sub(first.len() as u64);
    Box::pin(futures_util::stream::unfold((Some(first), Some(rest), rem), |(first, rest, rem)| async move {
      if let Some(chunk) = first {
        return Some((Ok(chunk), (None, rest, rem)));
      }
      let mut strm = rest?;
      loop {
        match strm.next().await {
          Some(Ok(chunk)) if chunk.is_empty() => continue,
          Some(Ok(chunk)) => match rem.checked_sub(chunk.len() as u64) {
            Some(next_rem) => return Some((Ok(NativeBytes::from(chunk)), (None, (next_rem > 0).then_some(strm), next_rem))),
            None => return Some((Err(ServerError::internal("static file grew during read")), (None, None, 0))),
          },
          Some(Err(e)) => return Some((Err(ServerError::internal(e.to_string())), (None, None, 0))),
          None if rem > 0 => return Some((Err(ServerError::internal("static file truncated during transfer")), (None, None, 0))),
          None => return None,
        }
      }
    }))
  }
  async fn serve(st: &State, req: Request, res: Response, next: RouteNext) -> Result<Option<HttpResponseData>, ServerError> {
    if !matches!(req.method(), "GET" | "HEAD") {
      return next().await;
    }
    let empty = |s| Ok(Some(HttpResponseData::new(s, Bytes::new())));
    let reject = |s, next: RouteNext| async move { if st.cfg.fallthrough { next().await } else { empty(s) } };
    let (raw_path, req_hdrs) = (req.path(), req.headers());
    let sub_path = if st.prefix.is_empty() {
      raw_path
    } else if raw_path == st.prefix {
      ""
    } else if let Some(rest) = raw_path.strip_prefix(&st.prefix).filter(|r| r.starts_with('/')) {
      rest
    } else {
      return next().await;
    };
    let Some(dec) = decode_rel(sub_path) else { return reject(400, next).await };
    let rel = dec.trim_start_matches('/');
    if rel.split('/').any(|s| s == ".." || s.contains(['\\', '\0'])) {
      return reject(400, next).await;
    }
    let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if let Err(e) = check_segments_access(&segs, &st.excludes, st.has_excludes, st.cfg.dotfiles) {
      return if e.code == FsErrorCode::PermissionDenied { empty(403) } else { reject(404, next).await };
    }
    let Ok(cached) = cached_root(st).await else { return empty(500) };
    let (has_hdrs, is_head) = (!req_hdrs.is_empty(), req.method() == "HEAD");
    let (pre_buf, pre_len) =
      (st.cfg.precompressed && has_hdrs).then(|| req_hdrs.get_ntex_joined(&header::ACCEPT_ENCODING).map(|ae| negotiate_precompressed(&ae))).flatten().unwrap_or(([("", ""); 3], 0));
    let inline_limit = if is_head || (has_hdrs && (req_hdrs.contains_ntex(&header::IF_NONE_MATCH) || req_hdrs.contains_ntex(&header::IF_MODIFIED_SINCE))) { 0 } else { INLINE_STATIC_LIMIT as usize };
    let rctx = ResolveCtx { st, cached, pre_encs: &pre_buf[..pre_len], inline_limit };
    let (mut attempt, mut etag_buf) = (0u8, [0u8; 64]);
    let (logical, s, pre, etag_len, last_mod, range, opened) = loop {
      let (logical, url, mut s, body, pre) = match rctx.resolve(&segs, raw_path.ends_with('/'), st.cfg.redirect && !raw_path.ends_with('/')).await {
        Ok(ResolveOutcome::RedirectDir) => {
          let base = raw_path.trim_start_matches('/');
          let loc = req.url().split_once('?').map_or_else(|| format!("/{base}/"), |(_, q)| format!("/{base}/?{q}"));
          res.finish_empty(301, |h| h.set_sanitized("location", &loc));
          return Ok(None);
        }
        Ok(ResolveOutcome::File(f)) => (f.logical, f.canonical, f.stats, f.body, f.precompressed),
        Err(e) if is_retryable(e.code) && attempt < 4 => {
          attempt += 1;
          continue;
        }
        Err(e) => return map_fs_error(e.code, st.cfg.fallthrough, next).await,
      };
      let etag_len = st.cfg.etag.then(|| format_weak_etag(s.size, s.mtime_ms, pre, &mut etag_buf));
      let etag_bytes = etag_len.map(|n| &etag_buf[..n]);
      let etag_str = etag_bytes.and_then(|b| std::str::from_utf8(b).ok());
      let last_mod = (st.cfg.last_modified && s.mtime_ms >= 0).then(|| format_http_date_buf((s.mtime_ms / 1000) as u64)).flatten();
      if has_hdrs && is_fresh(req_hdrs, etag_str, st.cfg.last_modified.then_some(s.mtime_ms)) {
        res.finish_empty(304, |h| apply_common_headers(h, st, etag_bytes, last_mod.as_ref(), pre));
        return Ok(None);
      }
      let range = match (st.cfg.accept_ranges && has_hdrs).then(|| req_hdrs.get_ntex_joined(&header::RANGE)).flatten() {
        Some(rh) if if_range_matches(req_hdrs, etag_str, last_mod.is_some().then_some(s.mtime_ms)) => match parse_single_byte_range(&rh, s.size) {
          Ok(r) => r,
          Err(_) => {
            let mut cr_buf = [0u8; 32];
            res.finish_empty(416, |h| h.set_str("content-range", std::str::from_utf8(crate::fmt_stack(format_args!("bytes */{}", s.size), &mut cr_buf)).unwrap_or("bytes */0")));
            return Ok(None);
          }
        },
        _ => None,
      };
      match finalize_opened_body(&cached.confined_fs, url, body, &mut s, range, is_head).await {
        Ok(opened) => break (logical, s, pre, etag_len, last_mod, range, opened),
        Err(e) if is_retryable(e.code) && attempt < 4 => {
          attempt += 1;
          continue;
        }
        Err(e) => return map_fs_error(e.code, st.cfg.fallthrough, next).await,
      }
    };
    let (etag_bytes, expected_len, mut cl_buf, mut cr_buf) = (etag_len.map(|n| &etag_buf[..n]), range.map_or(s.size, |(a, b)| b - a + 1), [0u8; 20], [0u8; 72]);
    let cl_hv = HeaderValue::from_bytes(crate::fmt_u64(expected_len, &mut cl_buf)).unwrap_or_else(|_| HeaderValue::from_static("0"));
    let body = match opened {
      OpenedStatic::Empty => None,
      OpenedStatic::Inline(b) => (!b.is_empty()).then_some(NativeBody::Bytes(b)),
      OpenedStatic::Stream(first, rest) => Some(NativeBody::Stream(exact_length_stream(first, rest, expected_len))),
    };
    res.finish_native_with(
      |d| {
        apply_common_headers(&mut d.headers, st, etag_bytes, last_mod.as_ref(), pre);
        d.headers.set_ntex_header(header::CONTENT_TYPE, HeaderValue::from_static(mime_type_for_path(logical.path())));
        if st.cfg.accept_ranges {
          d.headers.set_ntex_header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        }
        if let Some((a, b)) = range {
          d.set_status(206);
          if let Ok(hv) = HeaderValue::from_bytes(crate::fmt_stack(format_args!("bytes {a}-{b}/{}", s.size), &mut cr_buf)) {
            d.headers.set_ntex_header(header::CONTENT_RANGE, hv);
          }
        }
        d.headers.set_ntex_header(header::CONTENT_LENGTH, cl_hv);
      },
      body,
    );
    Ok(None)
  }
  fn check_segments_access(segs: &[&str], excludes: &GlobMatcher, has_excludes: bool, dotfiles: DotfilesPolicy) -> Result<(), FsError> {
    if dotfiles != DotfilesPolicy::Allow && segs.iter().any(|s| s.starts_with('.')) {
      return Err(fs_err(if dotfiles == DotfilesPolicy::Deny { FsErrorCode::PermissionDenied } else { FsErrorCode::NotFound }, "dotfile"));
    }
    if has_excludes
      && match segs {
        [] => excludes.is_match(""),
        [only] => excludes.is_match(only),
        _ => excludes.is_match(&segs.join("/")),
      }
    {
      return Err(fs_err(FsErrorCode::NotFound, "excluded"));
    }
    Ok(())
  }
  struct ResolveCtx<'a> {
    st: &'a State,
    cached: &'a CachedRoot,
    pre_encs: &'a [(&'static str, &'static str)],
    inline_limit: usize,
  }
  impl ResolveCtx<'_> {
    fn check_url_access(&self, logical: &Url, canonical: &Url) -> Result<(), FsError> {
      let (root_str, root_trimmed) = (self.cached.root.as_str(), self.cached.root.as_str().trim_end_matches('/'));
      for url in std::iter::once(logical).chain((canonical.as_str() != logical.as_str()).then_some(canonical)) {
        let s = url.as_str();
        if let Some(enc) = s.strip_prefix(root_str) {
          let dec = decode_rel(enc).ok_or_else(|| fs_err(FsErrorCode::NotFound, "excluded"))?;
          if self.st.has_excludes {
            let segs: Vec<&str> = dec.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
            check_segments_access(&segs, &self.st.excludes, true, self.st.cfg.dotfiles)?;
          } else if self.st.cfg.dotfiles != DotfilesPolicy::Allow && dec.split('/').any(|seg| seg.len() > 1 && seg.starts_with('.')) {
            return Err(fs_err(if self.st.cfg.dotfiles == DotfilesPolicy::Deny { FsErrorCode::PermissionDenied } else { FsErrorCode::NotFound }, "dotfile"));
          }
        } else if s == root_trimmed {
          check_segments_access(&[], &self.st.excludes, self.st.has_excludes, self.st.cfg.dotfiles)?;
        } else {
          return Err(fs_err(FsErrorCode::NotFound, "excluded"));
        }
      }
      Ok(())
    }
    fn eval_candidates(&self, list: Vec<FileCandidate>, results: Vec<Result<ResolveAndOpenResult, FsError>>) -> Result<Option<ResolveOutcome>, FsError> {
      for ((_, logical, precompressed), res) in list.into_iter().zip(results) {
        match res {
          Ok(r) if r.stats.entry_type == EntryType::File => match self.check_url_access(&logical, &r.url) {
            Ok(()) => return Ok(Some(ResolveOutcome::File(Box::new(ResolvedFile { logical, canonical: r.url, stats: r.stats, body: r.body, precompressed })))),
            Err(e) if e.code == FsErrorCode::PermissionDenied => return Err(e),
            Err(_) => {}
          },
          Err(e) if matches!(e.code, FsErrorCode::VersionMismatch | FsErrorCode::Busy) || (precompressed.is_none() && is_denied(e.code)) => return Err(e),
          _ => {}
        }
      }
      Ok(None)
    }
    async fn probe_urls(&self, urls: impl IntoIterator<Item = Url>) -> Result<Option<ResolveOutcome>, FsError> {
      let mut list = Vec::new();
      urls.into_iter().for_each(|u| push_file_variants(&mut list, u, self.pre_encs));
      if list.is_empty() {
        return Ok(None);
      }
      let batch: Vec<Url> = list.iter().map(|c| c.0.clone()).collect();
      self.eval_candidates(list, self.cached.confined_fs.resolve_and_open_batch(&batch, StatOptions::default(), self.inline_limit).await?)
    }
    async fn resolve(&self, segs: &[&str], ends_with_slash: bool, allow_redirect: bool) -> Result<ResolveOutcome, FsError> {
      match self.resolve_phase(segs, ends_with_slash, allow_redirect, !allow_redirect, true).await {
        Err(e)
          if e.code == FsErrorCode::NotFound
            && let Some(ref fb) = self.st.cfg.spa_fallback =>
        {
          let spa_segs: Vec<&str> = fb.trim_start_matches('/').split('/').filter(|s| !s.is_empty() && *s != ".").collect();
          self.resolve_phase(&spa_segs, fb.ends_with('/'), false, true, false).await
        }
        other => other,
      }
    }
    async fn resolve_phase(&self, segs: &[&str], ends_with_slash: bool, allow_redirect: bool, probe_index: bool, probe_extensions: bool) -> Result<ResolveOutcome, FsError> {
      let (fs, root, cfg, not_found) = (&self.cached.confined_fs, &self.cached.root, &self.st.cfg, || fs_err(FsErrorCode::NotFound, "not found"));
      let t = push_segments(root, segs)?;
      let (cands, results, direct_res) = if !self.pre_encs.is_empty() && !segs.is_empty() && !ends_with_slash {
        let mut cands = Vec::with_capacity(self.pre_encs.len() + 1);
        push_file_variants(&mut cands, t.clone(), self.pre_encs);
        let batch: Vec<Url> = cands.iter().map(|c| c.0.clone()).collect();
        let mut results = fs.resolve_and_open_batch(&batch, StatOptions::default(), self.inline_limit).await?;
        let direct_res = if results.len() >= cands.len() { results.swap_remove(cands.len() - 1) } else { Err(not_found()) };
        cands.pop();
        (cands, results, direct_res)
      } else {
        let mut results = fs.resolve_and_open_batch(std::slice::from_ref(&t), StatOptions::default(), self.inline_limit).await?;
        let direct_res = results.pop().unwrap_or_else(|| Err(not_found()));
        (Vec::new(), results, direct_res)
      };
      match direct_res {
        Ok(r) if r.stats.entry_type == EntryType::File => {
          self.check_url_access(&t, &r.url)?;
          Ok(self.eval_candidates(cands, results)?.unwrap_or_else(|| ResolveOutcome::File(Box::new(ResolvedFile { logical: t, canonical: r.url, stats: r.stats, body: r.body, precompressed: None }))))
        }
        Ok(r) if r.stats.entry_type == EntryType::Directory => {
          self.check_url_access(&t, &r.url)?;
          if allow_redirect {
            return Ok(ResolveOutcome::RedirectDir);
          }
          if probe_index && let Some(found) = self.probe_urls(cfg.index.iter().filter_map(|i| push_segments(&t, &i.split('/').filter(|s| !s.is_empty()).collect::<Vec<_>>()).ok())).await? {
            return Ok(found);
          }
          Err(not_found())
        }
        Err(e) if is_denied(e.code) => Err(e),
        Err(e) if e.code == FsErrorCode::NotFound => {
          if let Some(found) = self.eval_candidates(cands, results)? {
            return Ok(found);
          }
          if probe_extensions && let Some((last, init)) = segs.split_last() {
            let ext_urls = cfg.extensions.iter().filter_map(|x| {
              let w = format!("{last}.{}", x.trim_start_matches('.'));
              push_segments(root, &[init, &[w.as_str()]].concat()).ok()
            });
            if let Some(found) = self.probe_urls(ext_urls).await? {
              return Ok(found);
            }
          }
          Err(e)
        }
        Err(e) => Err(e),
        Ok(_) => Err(not_found()),
      }
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::register;
