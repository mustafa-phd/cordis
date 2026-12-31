pub use cordis_http::mime_type_for_path;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DotfilesPolicy {
  #[default]
  #[serde(alias = "Ignore")]
  Ignore,
  #[serde(alias = "Deny")]
  Deny,
  #[serde(alias = "Allow")]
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
pub(crate) fn config_schema() -> cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  let s = SchemaType::string;
  let b = SchemaType::boolean;
  let u0 = || SchemaType::integer_range(Some(0), None);
  let sa = || SchemaType::array(s()).build();
  let item = SchemaType::object()
    .required_field("root", s().non_empty())
    .field("index", sa(), false)
    .field("extensions", sa(), false)
    .field("dotfiles", SchemaType::one_of(["ignore", "Ignore", "deny", "Deny", "allow", "Allow"]), false)
    .field("etag", b(), false)
    .field("last_modified", b(), false)
    .field("max_age", u0(), false)
    .field("immutable", b(), false)
    .field("cache_control", b(), false)
    .field("redirect", b(), false)
    .field("precompressed", b(), false)
    .field("fallthrough", b(), false)
    .field("accept_ranges", b(), false)
    .field("spa_fallback", s().optional(), false)
    .field("exclude", sa(), false)
    .field("headers", SchemaType::map(s()), false)
    .build();
  SchemaType::union([item.clone(), SchemaType::array(item).build()])
}
pub fn parse_single_byte_range(hdr: &str, total: u64) -> Result<Option<(u64, u64)>, &'static str> {
  let trimmed = crate::http::trim_http_ows(hdr);
  bail_if!(!trimmed.as_bytes().get(..6).is_some_and(|p| p.eq_ignore_ascii_case(b"bytes=")) || trimmed.as_bytes()[6..].contains(&b','), Ok(None));
  let (s, e) = trimmed[6..].split_once('-').filter(|_| total > 0).ok_or("range")?;
  let (s, e) = (crate::http::trim_http_ows(s), crate::http::trim_http_ows(e));
  let (a, b) = if s.is_empty() {
    (total.saturating_sub(cordis_integrity::parse_ascii_u64(e.as_bytes()).filter(|&n| n > 0).ok_or("range")?), total - 1)
  } else {
    (cordis_integrity::parse_ascii_u64(s.as_bytes()).ok_or("range")?, if e.is_empty() { total - 1 } else { cordis_integrity::parse_ascii_u64(e.as_bytes()).ok_or("range")?.min(total - 1) })
  };
  (a < total && b >= a).then_some(Some((a, b))).ok_or("range")
}
#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::{DotfilesPolicy, StaticConfig};
  use crate::http::sanitized_header_value;
  use crate::response::FinalizedBody;
  use crate::response::file::native::{
    ConfinedRoot, FileProbeBatch, FileServePolicy, RequestFileParams, RootCache, SegBuf, apply_file_outcome, build_precompressed_url, check_single_path_dotfiles, decode_rel, dotfile_err,
    fs_error_status, prepare_file_outcome, push_segments, request_file_params, resolve_confined_root, resolve_root_url, retry_fs_transient, validate_rel_path,
  };
  use crate::server::router::prefix_from_path;
  use crate::{HttpResponseData, HttpRoute, Request, Response, RouteNext, RouteOptions, Server, ServerError};
  use bytes::Bytes;
  use cordis_core::Context;
  use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, OpenedBody, ResolveAndOpenResult, StatOptions, Stats, glob::GlobMatcher};
  use ntex::http::header::{HeaderName, HeaderValue};
  use std::{borrow::Cow, sync::Arc};
  use url::Url;

  struct State {
    fs: Fs,
    root: Url,
    root_cache: RootCache,
    prefix: String,
    cfg: StaticConfig,
    index_segs: Vec<Box<[Box<str>]>>,
    extensions: Vec<Box<str>>,
    spa_fallback: Option<(Box<[Box<str>]>, bool)>,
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
  pub fn register(ctx: &Context, cfg: StaticConfig) -> Result<Arc<HttpRoute>, ServerError> {
    let srv = ctx.get_named::<Server>("std:server").ok_or_else(|| ServerError::internal("std:server not registered"))?;
    let fs = ctx.get_named::<Fs>("std:fs").ok_or_else(|| ServerError::internal("std:fs not registered"))?;
    let fs = fs.with_intercept(fs.resolve_intercept()).map_err(|e| ServerError::internal(e.to_string()))?;
    let root = resolve_root_url(&cfg.root)?;
    let prefix = srv.resolve_intercept().path.map_or_default(prefix_from_path);
    let has_excludes = !cfg.exclude.is_empty();
    let cache_control_hv = cfg.cache_control.then(|| HeaderValue::from_str(&format!("public, max-age={}{}", cfg.max_age, if cfg.immutable { ", immutable" } else { "" })).ok()).flatten();
    let custom_headers =
      cfg.headers.iter().filter_map(|(k, v)| cordis_http::is_valid_http_token(k).then(|| HeaderName::from_bytes(k.as_bytes()).ok().zip(sanitized_header_value(v))).flatten()).collect();
    let index_segs = cfg.index.iter().map(|i| i.split('/').filter(|s| !s.is_empty()).map(Box::from).collect()).collect();
    let extensions = cfg.extensions.iter().map(|x| Box::from(x.trim_start_matches('.'))).collect();
    let spa_fallback = cfg.spa_fallback.as_deref().map(|fb| (fb.trim_start_matches('/').split('/').filter(|s| !s.is_empty() && *s != ".").map(Box::from).collect(), fb.ends_with('/')));
    let st = Arc::new(State {
      fs,
      root,
      root_cache: RootCache::new(None),
      prefix,
      excludes: GlobMatcher::new(&cfg.exclude),
      has_excludes,
      index_segs,
      extensions,
      spa_fallback,
      cache_control_hv,
      custom_headers,
      cfg,
    });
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
  async fn map_fs_error(code: FsErrorCode, fallthrough: bool, next: RouteNext) -> Result<Option<HttpResponseData>, ServerError> {
    bail_if!(code == FsErrorCode::NotFound && fallthrough, next.run().await);
    Ok(Some(HttpResponseData::new(fs_error_status(code), Bytes::new())))
  }
  async fn serve(st: &State, req: Request, res: Response, next: RouteNext) -> Result<Option<HttpResponseData>, ServerError> {
    bail_if!(!matches!(req.method(), "GET" | "HEAD"), next.run().await);
    let empty = |s| Ok(Some(HttpResponseData::new(s, Bytes::new())));
    let reject = |s, next: RouteNext| async move { if st.cfg.fallthrough { next.run().await } else { empty(s) } };
    let raw_path = req.path();
    let sub_path = if st.prefix.is_empty() {
      raw_path
    } else if raw_path == st.prefix {
      ""
    } else {
      let Some(rest) = raw_path.strip_prefix(&st.prefix).filter(|r| r.starts_with('/')) else { return next.run().await };
      rest
    };
    let Ok(dec) = validate_rel_path(sub_path) else { return reject(400, next).await };
    let seg_buf = SegBuf::from_rel_path(&dec);
    let segs = seg_buf.as_slice();
    if let Err(e) = check_segments_access(segs, &st.excludes, st.has_excludes, st.cfg.dotfiles) {
      return if e.code == FsErrorCode::PermissionDenied { empty(403) } else { reject(404, next).await };
    }
    let Ok(mut confined) = resolve_confined_root(&st.fs, &st.root, Some(&st.root_cache)).await else { return empty(500) };
    let RequestFileParams { req_hdrs, is_head, pre_buf, pre_len, inline_limit } = request_file_params(Some(&req), st.cfg.precompressed);
    let policy = FileServePolicy { etag: st.cfg.etag, last_modified: st.cfg.last_modified, accept_ranges: st.cfg.accept_ranges, content_type: None };
    let outcome = loop {
      let rctx = ResolveCtx { st, confined: &confined, pre_encs: &pre_buf[..pre_len], inline_limit };
      match retry_fs_transient(|| async {
        match rctx.resolve(segs, raw_path.ends_with('/'), st.cfg.redirect && !raw_path.ends_with('/')).await? {
          ResolveOutcome::RedirectDir => Ok(None),
          ResolveOutcome::File(f) => prepare_file_outcome(&confined.fs, req_hdrs, is_head, &policy, f.logical, f.canonical, f.stats, f.body, f.precompressed).await.map(Some),
        }
      })
      .await
      {
        Ok(Some(outcome)) => break outcome,
        Ok(None) => {
          let base = raw_path.trim_start_matches('/');
          let loc = req.url().split_once('?').filter(|(_, q)| !q.is_empty()).map_or_else(|| format!("/{base}/"), |(_, q)| format!("/{base}/?{q}"));
          res.finish_with(
            |d| {
              d.set_status(301);
              d.headers.set_sanitized("location", &loc);
            },
            FinalizedBody::Empty,
          );
          return Ok(None);
        }
        Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::InterceptDenied | FsErrorCode::VersionMismatch) && confined.invalidate_if_skipped() => {
          let Ok(revalidated) = resolve_confined_root(&st.fs, &st.root, Some(&st.root_cache)).await else { return empty(500) };
          if revalidated.root != confined.root {
            confined = revalidated;
            continue;
          }
          return map_fs_error(e.code, st.cfg.fallthrough, next).await;
        }
        Err(e) => return map_fs_error(e.code, st.cfg.fallthrough, next).await,
      }
    };
    apply_file_outcome(outcome, &res, st.cfg.accept_ranges, st.cfg.precompressed, st.cache_control_hv.as_ref(), None, &st.custom_headers);
    Ok(None)
  }
  fn check_segments_access(segs: &[&str], excludes: &GlobMatcher, has_excludes: bool, dotfiles: DotfilesPolicy) -> Result<(), FsError> {
    ensure!(dotfiles == DotfilesPolicy::Allow || !segs.iter().any(|s| s.starts_with('.')), dotfile_err(dotfiles));
    let excluded = has_excludes
      && excludes.is_match(
        match segs {
          [] => Cow::Borrowed(""),
          [only] => Cow::Borrowed(*only),
          _ => Cow::Owned(segs.join("/")),
        }
        .as_ref(),
      );
    ensure!(!excluded, FsError::new(FsErrorCode::NotFound, None, "excluded"));
    Ok(())
  }
  struct ResolveCtx<'a> {
    st: &'a State,
    confined: &'a ConfinedRoot,
    pre_encs: &'a [(&'static str, &'static str)],
    inline_limit: usize,
  }
  impl ResolveCtx<'_> {
    fn check_url_access(&self, logical: &Url, canonical: &Url) -> Result<(), FsError> {
      let (root_str, root_trimmed, err_excl) = (self.confined.root.as_str(), self.confined.root.as_str().trim_end_matches('/'), || FsError::new(FsErrorCode::NotFound, None, "excluded"));
      for url in std::iter::once(logical).chain((canonical.as_str() != logical.as_str()).then_some(canonical)) {
        let s = url.as_str();
        if let Some(enc) = s.strip_prefix(root_str) {
          let dec = decode_rel(enc).ok_or_else(err_excl)?;
          if self.st.has_excludes {
            let segs = SegBuf::from_rel_path(&dec);
            check_segments_access(segs.as_slice(), &self.st.excludes, true, self.st.cfg.dotfiles)?;
          } else {
            check_single_path_dotfiles(&dec, self.st.cfg.dotfiles)?;
          }
        } else {
          ensure!(s == root_trimmed, err_excl());
          check_segments_access(&[], &self.st.excludes, self.st.has_excludes, self.st.cfg.dotfiles)?;
        }
      }
      Ok(())
    }
    fn eval_probe_batch(&self, mut batch: FileProbeBatch, results: Vec<Result<ResolveAndOpenResult, FsError>>) -> Result<Option<ResolveOutcome>, FsError> {
      for ((logical_idx, precompressed), res) in batch.meta.into_iter().zip(results) {
        match res {
          Ok(r) if r.stats.entry_type == EntryType::File => match self.check_url_access(&batch.logical_urls[logical_idx], &r.url) {
            Ok(()) => {
              let logical = batch.logical_urls.swap_remove(logical_idx);
              return Ok(Some(ResolveOutcome::File(Box::new(ResolvedFile { logical, canonical: r.url, stats: r.stats, body: r.body, precompressed }))));
            }
            Err(e) if e.code == FsErrorCode::PermissionDenied => return Err(e),
            Err(_) => {}
          },
          Err(e)
            if matches!(e.code, FsErrorCode::VersionMismatch | FsErrorCode::Busy)
              || (precompressed.is_none() && matches!(e.code, FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported)) =>
          {
            return Err(e);
          }
          _ => {}
        }
      }
      Ok(None)
    }
    async fn probe_urls(&self, urls: impl IntoIterator<Item = Url>) -> Result<Option<ResolveOutcome>, FsError> {
      let mut batch = FileProbeBatch::new();
      urls.into_iter().for_each(|u| batch.push_variants(u, self.pre_encs));
      bail_if!(batch.probe_urls.is_empty(), Ok(None));
      let results = self.confined.fs.resolve_and_open_batch(&batch.probe_urls, StatOptions::default(), self.inline_limit).await?;
      self.eval_probe_batch(batch, results)
    }
    async fn resolve(&self, segs: &[&str], ends_with_slash: bool, allow_redirect: bool) -> Result<ResolveOutcome, FsError> {
      match self.resolve_phase(segs, ends_with_slash, allow_redirect, !allow_redirect, true).await {
        Err(e)
          if e.code == FsErrorCode::NotFound
            && let Some((ref spa_segs, ends_slash)) = self.st.spa_fallback =>
        {
          self.resolve_phase(spa_segs, ends_slash, false, true, false).await
        }
        other => other,
      }
    }
    fn eval_precompressed(&self, logical: &Url, pre_cands: Vec<&'static str>, results: Vec<Result<ResolveAndOpenResult, FsError>>) -> Result<Option<ResolveOutcome>, FsError> {
      for (enc, res) in pre_cands.into_iter().zip(results) {
        match res {
          Ok(pr) if pr.stats.entry_type == EntryType::File => match self.check_url_access(logical, &pr.url) {
            Ok(()) => return Ok(Some(ResolveOutcome::File(Box::new(ResolvedFile { logical: logical.clone(), canonical: pr.url, stats: pr.stats, body: pr.body, precompressed: Some(enc) })))),
            Err(e) if e.code == FsErrorCode::PermissionDenied => return Err(e),
            Err(_) => {}
          },
          Err(e) if matches!(e.code, FsErrorCode::VersionMismatch | FsErrorCode::Busy) => return Err(e),
          _ => {}
        }
      }
      Ok(None)
    }
    async fn resolve_phase<S: AsRef<str>>(&self, segs: &[S], ends_with_slash: bool, allow_redirect: bool, probe_index: bool, probe_extensions: bool) -> Result<ResolveOutcome, FsError> {
      let (fs, root, not_found) = (&self.confined.fs, &self.confined.root, || FsError::new(FsErrorCode::NotFound, None, "not found"));
      let t = push_segments(root, segs)?;
      let (pre_cands, results, direct_res) = if !self.pre_encs.is_empty() && !segs.is_empty() && !ends_with_slash {
        let mut batch = Vec::with_capacity(self.pre_encs.len() + 1);
        let mut pre_cands = Vec::with_capacity(self.pre_encs.len());
        for &(enc, ext) in self.pre_encs {
          if let Some(u) = build_precompressed_url(&t, ext) {
            batch.push(u);
            pre_cands.push(enc);
          }
        }
        batch.push(t.clone());
        let mut results = fs.resolve_and_open_batch(&batch, StatOptions::default(), self.inline_limit).await?;
        let direct_res = if results.len() >= batch.len() { results.swap_remove(batch.len() - 1) } else { Err(not_found()) };
        (pre_cands, results, direct_res)
      } else {
        let mut results = fs.resolve_and_open_batch(std::slice::from_ref(&t), StatOptions::default(), self.inline_limit).await?;
        let direct_res = results.pop().unwrap_or_else(|| Err(not_found()));
        (Vec::new(), results, direct_res)
      };
      match direct_res {
        Ok(r) if r.stats.entry_type == EntryType::File => {
          self.check_url_access(&t, &r.url)?;
          Ok(
            self
              .eval_precompressed(&t, pre_cands, results)?
              .unwrap_or_else(|| ResolveOutcome::File(Box::new(ResolvedFile { logical: t, canonical: r.url, stats: r.stats, body: r.body, precompressed: None }))),
          )
        }
        Ok(r) if r.stats.entry_type == EntryType::Directory => {
          self.check_url_access(&t, &r.url)?;
          bail_if!(allow_redirect, Ok(ResolveOutcome::RedirectDir));
          if probe_index && let Some(found) = self.probe_urls(self.st.index_segs.iter().filter_map(|i| push_segments(&t, i).ok())).await? {
            return Ok(found);
          }
          Err(not_found())
        }
        Err(e) if matches!(e.code, FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported) => Err(e),
        Err(e) if e.code == FsErrorCode::NotFound => {
          if let Some(found) = self.eval_precompressed(&t, pre_cands, results)? {
            return Ok(found);
          }
          if probe_extensions && let Some((last, init)) = segs.split_last() {
            let last = last.as_ref();
            let base = if init.is_empty() { root.clone() } else { push_segments(root, init)? };
            if let Some(found) = self.probe_urls(self.st.extensions.iter().filter_map(|x| push_segments(&base, &[format!("{last}.{x}")]).ok())).await? {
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
