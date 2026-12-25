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
#[inline]
fn parse_ascii_u64(s: &str) -> Option<u64> {
  let bytes = s.as_bytes();
  let len = bytes.len();
  if len == 0 || len > 20 {
    return None;
  }
  let mut acc = 0u64;
  if len <= 19 {
    for &b in bytes {
      let d = b.wrapping_sub(b'0');
      if d > 9 {
        return None;
      }
      acc = acc * 10 + d as u64;
    }
    return Some(acc);
  }
  for &b in bytes {
    let d = b.wrapping_sub(b'0');
    if d > 9 {
      return None;
    }
    acc = acc.checked_mul(10)?.checked_add(d as u64)?;
  }
  Some(acc)
}

pub fn parse_single_byte_range(hdr: &str, total: u64) -> Result<Option<(u64, u64)>, &'static str> {
  let trimmed = crate::http::trim_http_ows(hdr);
  if !trimmed.as_bytes().get(..6).is_some_and(|p| p.eq_ignore_ascii_case(b"bytes=")) {
    return Ok(None);
  }
  let spec = &trimmed[6..];
  if spec.as_bytes().contains(&b',') {
    return Ok(None);
  }
  let (s, e) = spec.split_once('-').filter(|_| total > 0).ok_or("range")?;
  let (s, e) = (crate::http::trim_http_ows(s), crate::http::trim_http_ows(e));
  let (a, b) = if s.is_empty() {
    (total.saturating_sub(parse_ascii_u64(e).filter(|&n| n > 0).ok_or("range")?), total - 1)
  } else {
    let a = parse_ascii_u64(s).ok_or("range")?;
    let b = if e.is_empty() { total - 1 } else { parse_ascii_u64(e).ok_or("range")?.min(total - 1) };
    (a, b)
  };
  (a < total && b >= a).then_some(Some((a, b))).ok_or("range")
}
#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::{DotfilesPolicy, StaticConfig, mime_type_for_path, parse_single_byte_range};
  use crate::http::{format_http_date, if_range_matches, is_fresh};
  use crate::response::NativeBody;
  use crate::router::prefix_from_path;
  use crate::{BoxNativeByteStream, HttpResponseData, HttpRoute, NativeBytes, Request, Response, RouteNext, RouteOptions, Server, ServerError};
  use bytes::Bytes;
  use cordis_core::Context;
  use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, OpenedBody, ResolveAndOpenResult, StatOptions, Stats, glob::GlobMatcher};
  use futures_util::StreamExt;
  use std::{borrow::Cow, sync::Arc};
  use tokio::sync::OnceCell;
  use url::Url;

  const INLINE_STATIC_LIMIT: u64 = 64 * 1024;

  impl_delegators! {
    fn negotiate_precompressed(header: &str) -> ([(&'static str, &'static str); 3], usize) => {
      let (zstd, br, gz) = crate::http::accept::encoding_q_triple(header, "zstd", "br", "gzip");
      let mut items = [(zstd, 0u8, ("zstd", ".zst")), (br, 1u8, ("br", ".br")), (gz, 2u8, ("gzip", ".gz"))];
      items.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
      let mut out = [("", ""); 3];
      let mut len = 0usize;
      for (q, _, pair) in items {
        if q > 0 {
          out[len] = pair;
          len += 1;
        }
      }
      (out, len)
    };
    fn push_segments(base: &Url, segs: &[&str]) -> Result<Url, FsError> => { let mut u = base.clone(); if !segs.is_empty() { let mut ps = u.path_segments_mut().map_err(|()| FsError::new(FsErrorCode::InvalidPath, None, "cannot modify URL path"))?; ps.pop_if_empty(); for &seg in segs { if !seg.is_empty() { ps.push(seg); } } } Ok(u) };
    fn append_ext(url: &Url, ext: &str) -> Option<Url> => { let mut u = url.clone(); let last = u.path_segments()?.next_back()?.to_owned(); if last.is_empty() { return None; } let dec = cordis_fs::decode_percent_strict(&last)?; { let mut ps = u.path_segments_mut().ok()?; ps.pop(); ps.push(&format!("{dec}{ext}")); } Some(u) };
    fn apply_common_headers(h: &mut crate::Headers, st: &State, etag: Option<&str>, last_mod: Option<&str>, pre: Option<&'static str>) => { for (k, v) in [("etag", etag), ("last-modified", last_mod), ("cache-control", st.cache_control_val.as_deref()), ("content-encoding", pre)] { if let Some(val) = v { h.set_str(k, val); } } for (k, v) in &st.cfg.headers { h.set_sanitized(k, v); } if st.cfg.precompressed { crate::http::append_vary_accept_encoding(h); } };
    fn check_exact_step(rem: &mut u64, chunk_len: u64) -> Result<(), &'static str> => if chunk_len > *rem { Err("static file grew during read") } else { *rem -= chunk_len; Ok(()) };
    fn decode_rel['a](s: &'a str) -> Option<Cow<'a, str>> => if s.contains('%') { cordis_fs::decode_percent_strict(s).map(Cow::Owned) } else { Some(Cow::Borrowed(s)) };
    fn push_file_variants(out: &mut Vec<FileCandidate>, logical: Url, pre_encs: &[(&'static str, &'static str)]) => { for &(enc, ext) in pre_encs { if let Some(url) = append_ext(&logical, ext) { out.push((url, logical.clone(), Some(enc))); } } out.push((logical.clone(), logical, None)); };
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
    cache_control_val: Option<String>,
    excludes: GlobMatcher,
    has_excludes: bool,
  }
  pub fn register(ctx: &Context, cfg: StaticConfig) -> Result<Arc<HttpRoute>, ServerError> {
    let srv = ctx.get_named::<Server>("std:server").ok_or_else(|| ServerError::internal("std:server not registered"))?;
    let fs = ctx.get_named::<Fs>("std:fs").ok_or_else(|| ServerError::internal("std:fs not registered"))?;
    let fs = fs.with_intercept(fs.resolve_intercept()).map_err(|e| ServerError::internal(e.to_string()))?;
    let raw = if cfg.root.contains("://") {
      Url::parse(&cfg.root).map_err(|e| ServerError::internal(e.to_string()))?
    } else {
      let p = std::path::PathBuf::from(&cfg.root);
      let abs = if p.is_absolute() { p } else { std::env::current_dir().unwrap_or_default().join(p) };
      Url::from_directory_path(&abs).map_err(|_| ServerError::internal(format!("invalid root: {}", cfg.root)))?
    };
    let root = Url::parse(&format!("{}/", raw.as_str().trim_end_matches('/'))).map_err(|e| ServerError::internal(e.to_string()))?;
    let prefix = srv.resolve_intercept().path.map(prefix_from_path).unwrap_or_default();
    let has_excludes = !cfg.exclude.is_empty();
    let cache_control_val = cfg.cache_control.then(|| {
      let imm = if cfg.immutable { ", immutable" } else { "" };
      format!("public, max-age={}{imm}", cfg.max_age)
    });
    let st = Arc::new(State { fs, root, cached_root: OnceCell::new(), prefix, excludes: GlobMatcher::new(&cfg.exclude), has_excludes, cache_control_val, cfg });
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
        let croot = st.fs.realpath(st.root.clone()).await?;
        let pfx = format!("{}/", croot.as_str().trim_end_matches('/'));
        let root = Url::parse(&pfx).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?;
        let confined_fs = st.fs.with_intercept(FsIntercept::allow(pfx.as_str(), FsPermissionSet::READ))?;
        Ok(CachedRoot { root, confined_fs })
      })
      .await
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
  async fn consume_or_stream_body(mut strm: cordis_fs::ByteStream, expected_len: u64) -> Result<OpenedStatic, FsError> {
    let ver_err = |msg| FsError::new(FsErrorCode::VersionMismatch, None, msg);
    if expected_len == 0 {
      while let Some(chunk) = strm.next().await.transpose()? {
        if !chunk.is_empty() {
          return Err(ver_err("static file grew during read"));
        }
      }
      return Ok(OpenedStatic::Empty);
    }
    let mut rem = expected_len;
    let first = strm.next().await.ok_or_else(|| ver_err("static file truncated during read"))??;
    check_exact_step(&mut rem, first.len() as u64).map_err(ver_err)?;
    if rem == 0 {
      while let Some(chunk) = strm.next().await.transpose()? {
        if !chunk.is_empty() {
          return Err(ver_err("static file grew during read"));
        }
      }
      return Ok(OpenedStatic::Inline(NativeBytes::from(first)));
    }
    if expected_len > INLINE_STATIC_LIMIT {
      return Ok(OpenedStatic::Stream(NativeBytes::from(first), strm));
    }
    let mut buf = ntex::util::BytesMut::with_capacity(expected_len as usize);
    buf.extend_from_slice(&first);
    while let Some(chunk) = strm.next().await.transpose()? {
      check_exact_step(&mut rem, chunk.len() as u64).map_err(ver_err)?;
      buf.extend_from_slice(&chunk);
    }
    if rem != 0 {
      return Err(ver_err("static file shrank during read"));
    }
    Ok(OpenedStatic::Inline(buf.freeze()))
  }
  async fn open_static_body(fs: &Fs, url: Url, range: Option<(u64, u64)>, expected_len: u64, version: Option<String>) -> Result<OpenedStatic, FsError> {
    if expected_len == 0 {
      return Ok(OpenedStatic::Empty);
    }
    let strm = fs.file(url).and_then(|mut f| {
      if let Some((a, b)) = range {
        f = f.slice(Some(a as i64), Some((b + 1) as i64));
      }
      f.stream_with(version)
    })?;
    consume_or_stream_body(strm, expected_len).await
  }
  async fn finalize_opened_body(fs: &Fs, url: Url, body: OpenedBody, s: &mut Stats, range: Option<(u64, u64)>, is_head: bool) -> Result<OpenedStatic, FsError> {
    if is_head {
      return Ok(OpenedStatic::Empty);
    }
    let expected_len = range.map_or(s.size, |(a, b)| b - a + 1);
    match body {
      OpenedBody::Inline(buf) => {
        let actual = buf.len() as u64;
        if actual != s.size {
          let msg = if actual > s.size { "static file grew during read" } else { "static file shrank during read" };
          return Err(FsError::new(FsErrorCode::VersionMismatch, None, msg));
        }
        if expected_len == 0 {
          return Ok(OpenedStatic::Empty);
        }
        if let Some((a, b)) = range {
          let (start, end) = (a as usize, (b as usize).saturating_add(1));
          if start <= end && end <= buf.len() {
            return Ok(OpenedStatic::Inline(NativeBytes::from(buf).slice(start..end)));
          }
          return Err(FsError::new(FsErrorCode::VersionMismatch, None, "static file shrank during read"));
        }
        Ok(OpenedStatic::Inline(NativeBytes::from(buf)))
      }
      OpenedBody::Stream(strm) if range.is_none() => consume_or_stream_body(strm, expected_len).await,
      OpenedBody::Stream(_) | OpenedBody::None => open_static_body(fs, url, range, expected_len, s.version.take()).await,
    }
  }
  fn exact_length_stream(first: NativeBytes, rest: cordis_fs::ByteStream, expected_len: u64) -> BoxNativeByteStream {
    let remaining = expected_len.saturating_sub(first.len() as u64);
    Box::pin(futures_util::stream::unfold((Some(first), Some(rest), remaining), |(first, rest, mut rem)| async move {
      if let Some(chunk) = first {
        return Some((Ok(chunk), (None, rest, rem)));
      }
      let mut strm = rest?;
      loop {
        match strm.next().await {
          Some(Ok(chunk)) if chunk.is_empty() => continue,
          Some(Ok(chunk)) => match check_exact_step(&mut rem, chunk.len() as u64) {
            Ok(()) => return Some((Ok(NativeBytes::from(chunk)), (None, (rem > 0).then_some(strm), rem))),
            Err(msg) => return Some((Err(ServerError::internal(msg)), (None, None, 0))),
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
    let raw_path = req.path();
    let sub_path = if st.prefix.is_empty() {
      raw_path
    } else if raw_path == st.prefix {
      ""
    } else if let Some(rest) = raw_path.strip_prefix(&st.prefix)
      && rest.starts_with('/')
    {
      rest
    } else {
      return next().await;
    };
    let Some(dec) = decode_rel(sub_path) else {
      return reject(400, next).await;
    };
    let rel = dec.trim_start_matches('/');
    if rel.split('/').any(|s| s == ".." || s.contains('\\') || s.contains('\0')) {
      return reject(400, next).await;
    }
    let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if let Err(e) = check_segments_access(&segs, &st.excludes, st.has_excludes, st.cfg.dotfiles) {
      return if e.code == FsErrorCode::PermissionDenied { empty(403) } else { reject(404, next).await };
    }
    let Ok(cached) = cached_root(st).await else { return empty(500) };
    let (pre_buf, pre_len) = if st.cfg.precompressed
      && let Some(ae) = req.headers().get_joined("accept-encoding")
    {
      negotiate_precompressed(&ae)
    } else {
      ([("", ""); 3], 0)
    };
    let pre_encs = &pre_buf[..pre_len];
    let is_head = req.method() == "HEAD";
    let has_cond = req.headers().get("if-none-match").is_some() || req.headers().get("if-modified-since").is_some();
    let inline_limit = if is_head || has_cond { 0 } else { INLINE_STATIC_LIMIT as usize };
    let rctx = ResolveCtx { st, cached, pre_encs, inline_limit };
    let mut attempt = 0u8;
    let mut etag_buf = [0u8; 64];
    let (logical, s, pre, etag_len, last_mod, range, opened) = loop {
      let target = rctx.resolve(&segs, raw_path.ends_with('/'), st.cfg.redirect && !raw_path.ends_with('/')).await;
      let (logical, url, mut s, body, pre) = match target {
        Ok(ResolveOutcome::RedirectDir) => {
          let mut loc = format!("/{}/", raw_path.trim_start_matches('/'));
          if let Some((_, q)) = req.url().split_once('?') {
            loc.push('?');
            loc.push_str(q);
          }
          res.finish_empty(301, |h| h.set_sanitized("location", &loc));
          return Ok(None);
        }
        Ok(ResolveOutcome::File(f)) => (f.logical, f.canonical, f.stats, f.body, f.precompressed),
        Err(e) if matches!(e.code, FsErrorCode::Unknown | FsErrorCode::Busy | FsErrorCode::VersionMismatch) && attempt < 4 => {
          attempt += 1;
          continue;
        }
        Err(e) => return map_fs_error(e.code, st.cfg.fallthrough, next).await,
      };
      let etag_len = st.cfg.etag.then(|| {
        let mtime = s.mtime_ms.max(0) as u64;
        match pre {
          Some(enc) => crate::fmt_stack(format_args!("W/\"{:x}-{mtime:x}-{enc}\"", s.size), &mut etag_buf).len(),
          None => crate::fmt_stack(format_args!("W/\"{:x}-{mtime:x}\"", s.size), &mut etag_buf).len(),
        }
      });
      let etag = etag_len.and_then(|n| std::str::from_utf8(&etag_buf[..n]).ok());
      let last_mod = (st.cfg.last_modified && s.mtime_ms >= 0).then(|| format_http_date((s.mtime_ms / 1000) as u64)).flatten();
      if is_fresh(req.headers(), etag, if st.cfg.last_modified { Some(s.mtime_ms) } else { None }) {
        res.finish_empty(304, |h| apply_common_headers(h, st, etag, last_mod.as_deref(), pre));
        return Ok(None);
      }
      let range = match (st.cfg.accept_ranges, req.headers().get_joined("range")) {
        (true, Some(rh)) if if_range_matches(req.headers(), etag, last_mod.is_some().then_some(s.mtime_ms)) => match parse_single_byte_range(&rh, s.size) {
          Ok(r) => r,
          Err(_) => {
            let mut cr_buf = [0u8; 32];
            let cr = std::str::from_utf8(crate::fmt_stack(format_args!("bytes */{}", s.size), &mut cr_buf)).unwrap_or("bytes */0");
            res.finish_empty(416, |h| h.set_str("content-range", cr));
            return Ok(None);
          }
        },
        _ => None,
      };
      match finalize_opened_body(&cached.confined_fs, url, body, &mut s, range, is_head).await {
        Ok(opened) => break (logical, s, pre, etag_len, last_mod, range, opened),
        Err(e) if matches!(e.code, FsErrorCode::Unknown | FsErrorCode::Busy | FsErrorCode::VersionMismatch) && attempt < 4 => {
          attempt += 1;
          continue;
        }
        Err(e) => return map_fs_error(e.code, st.cfg.fallthrough, next).await,
      }
    };
    let etag = etag_len.and_then(|n| std::str::from_utf8(&etag_buf[..n]).ok());
    let expected_len = range.map_or(s.size, |(a, b)| b - a + 1);
    let (mut cl_buf, mut cr_buf) = ([0u8; 20], [0u8; 72]);
    let cl_str = std::str::from_utf8(crate::fmt_u64(expected_len, &mut cl_buf)).unwrap_or("0");
    let body = match opened {
      OpenedStatic::Empty => None,
      OpenedStatic::Inline(b) if b.is_empty() => None,
      OpenedStatic::Inline(b) => Some(NativeBody::Bytes(b)),
      OpenedStatic::Stream(first, rest) => Some(NativeBody::Stream(exact_length_stream(first, rest, expected_len))),
    };
    res.finish_native_with(
      |d| {
        apply_common_headers(&mut d.headers, st, etag, last_mod.as_deref(), pre);
        d.headers.set_str("content-type", mime_type_for_path(logical.path()));
        if st.cfg.accept_ranges {
          d.headers.set_str("accept-ranges", "bytes");
        }
        if let Some((a, b)) = range {
          d.set_status(206);
          if let Ok(cr) = std::str::from_utf8(crate::fmt_stack(format_args!("bytes {a}-{b}/{}", s.size), &mut cr_buf)) {
            d.headers.set_str("content-range", cr);
          }
        }
        d.headers.set_str("content-length", cl_str);
      },
      body,
    );
    Ok(None)
  }
  type FileCandidate = (Url, Url, Option<&'static str>);
  fn check_segments_access(segs: &[&str], excludes: &GlobMatcher, has_excludes: bool, dotfiles: DotfilesPolicy) -> Result<(), FsError> {
    if dotfiles != DotfilesPolicy::Allow && segs.iter().any(|s| s.starts_with('.')) {
      return Err(FsError::new(if dotfiles == DotfilesPolicy::Deny { FsErrorCode::PermissionDenied } else { FsErrorCode::NotFound }, None, "dotfile"));
    }
    if has_excludes
      && match segs {
        [] => excludes.is_match(""),
        [only] => excludes.is_match(only),
        _ => excludes.is_match(&segs.join("/")),
      }
    {
      return Err(FsError::new(FsErrorCode::NotFound, None, "excluded"));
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
      let check_one = |url: &Url| {
        let s = url.as_str();
        let enc = if let Some(rel) = s.strip_prefix(root_str) {
          rel
        } else if s == root_trimmed {
          return check_segments_access(&[], &self.st.excludes, self.st.has_excludes, self.st.cfg.dotfiles);
        } else {
          return Err(FsError::new(FsErrorCode::NotFound, None, "excluded"));
        };
        let dec = decode_rel(enc).ok_or_else(|| FsError::new(FsErrorCode::NotFound, None, "excluded"))?;
        let segs: Vec<&str> = dec.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
        check_segments_access(&segs, &self.st.excludes, self.st.has_excludes, self.st.cfg.dotfiles)
      };
      check_one(logical)?;
      if canonical.as_str() != logical.as_str() {
        check_one(canonical)?;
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
          Err(e) if matches!(e.code, FsErrorCode::VersionMismatch | FsErrorCode::Busy) => return Err(e),
          Err(e) if precompressed.is_none() && matches!(e.code, FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported) => return Err(e),
          _ => {}
        }
      }
      Ok(None)
    }
    async fn probe_urls(&self, urls: impl IntoIterator<Item = Url>) -> Result<Option<ResolveOutcome>, FsError> {
      let mut list = Vec::new();
      for u in urls {
        push_file_variants(&mut list, u, self.pre_encs);
      }
      if list.is_empty() {
        return Ok(None);
      }
      let batch: Vec<Url> = list.iter().map(|c| c.0.clone()).collect();
      let results = self.cached.confined_fs.resolve_and_open_batch(&batch, StatOptions::default(), self.inline_limit).await?;
      self.eval_candidates(list, results)
    }
    async fn resolve_phase(&self, segs: &[&str], ends_with_slash: bool, allow_redirect: bool, probe_index: bool, probe_extensions: bool) -> Result<ResolveOutcome, FsError> {
      let (fs, root, cfg) = (&self.cached.confined_fs, &self.cached.root, &self.st.cfg);
      let t = push_segments(root, segs)?;
      let mut cands = Vec::new();
      if !self.pre_encs.is_empty() && !segs.is_empty() && !ends_with_slash {
        push_file_variants(&mut cands, t.clone(), self.pre_encs);
      } else {
        cands.push((t.clone(), t.clone(), None));
      }
      let batch: Vec<Url> = cands.iter().map(|c| c.0.clone()).collect();
      let mut results = fs.resolve_and_open_batch(&batch, StatOptions::default(), self.inline_limit).await?;
      let direct_res = if results.len() >= cands.len() { results.swap_remove(cands.len() - 1) } else { Err(FsError::new(FsErrorCode::NotFound, None, "not found")) };
      cands.pop();
      match direct_res {
        Ok(r) if r.stats.entry_type == EntryType::File => {
          self.check_url_access(&t, &r.url)?;
          if let Some(found) = self.eval_candidates(cands, results)? {
            return Ok(found);
          }
          Ok(ResolveOutcome::File(Box::new(ResolvedFile { logical: t, canonical: r.url, stats: r.stats, body: r.body, precompressed: None })))
        }
        Ok(r) if r.stats.entry_type == EntryType::Directory => {
          self.check_url_access(&t, &r.url)?;
          if allow_redirect {
            return Ok(ResolveOutcome::RedirectDir);
          }
          if probe_index && let Some(found) = self.probe_urls(cfg.index.iter().filter_map(|i| push_segments(&t, &i.split('/').filter(|s| !s.is_empty()).collect::<Vec<_>>()).ok())).await? {
            return Ok(found);
          }
          Err(FsError::new(FsErrorCode::NotFound, None, "index not found"))
        }
        Err(e) if matches!(e.code, FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported) => Err(e),
        Err(e) if e.code == FsErrorCode::NotFound => {
          if let Some(found) = self.eval_candidates(cands, results)? {
            return Ok(found);
          }
          if probe_extensions
            && let Some((last, init)) = segs.split_last()
            && let Some(found) = self
              .probe_urls(cfg.extensions.iter().filter_map(|x| {
                let with_ext = format!("{last}.{}", x.trim_start_matches('.'));
                let mut ext_segs = init.to_vec();
                ext_segs.push(&with_ext);
                push_segments(root, &ext_segs).ok()
              }))
              .await?
          {
            return Ok(found);
          }
          Err(e)
        }
        Err(e) => Err(e),
        Ok(_) => Err(FsError::new(FsErrorCode::NotFound, None, "not a file")),
      }
    }
    async fn resolve(&self, segs: &[&str], ends_with_slash: bool, allow_redirect: bool) -> Result<ResolveOutcome, FsError> {
      match self.resolve_phase(segs, ends_with_slash, allow_redirect, !allow_redirect, true).await {
        Err(e)
          if e.code == FsErrorCode::NotFound
            && let Some(ref fallback) = self.st.cfg.spa_fallback =>
        {
          let spa_segs: Vec<&str> = fallback.trim_start_matches('/').split('/').filter(|s| !s.is_empty() && *s != ".").collect();
          self.resolve_phase(&spa_segs, fallback.ends_with('/'), false, true, false).await
        }
        other => other,
      }
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::register;
