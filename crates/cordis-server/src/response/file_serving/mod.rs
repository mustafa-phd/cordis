//! Internal facade for confined root caching and shared file-serving helpers.
//!
//! Shared by `response::file` (single-file responses / `NamedFile`) and
//! `middleware::static_files` so both paths enforce identical per-request root
//! confinement, range/freshness negotiation, and streaming semantics behind a
//! narrow crate-internal API.

mod confined_cache;
mod path;
mod stream;

pub(super) use confined_cache::{ConfinedRoot, resolve_shared_confined_root};
pub(super) use path::{FileProbeBatch, SegBuf, check_single_path_dotfiles, decode_rel, dotfile_err, fs_error_status, push_segments, retry_fs_transient, validate_rel_path};
pub(super) use stream::{FileRequest, FileResponseOutcome};

use super::{FinalizedBody, Response};
use crate::http::sanitized_header_value;
use crate::middleware::static_files::{DotfilesPolicy, StaticConfig, mime_type_for_path};
use crate::{HttpResponseData, Request, Res, RouteNext, ServerError};
use bytes::Bytes;
use confined_cache::ConfinedRootCache;
use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, OpenedBody, ResolveAndOpenResult, StatOptions, Stats, glob::GlobMatcher};
use ntex::http::header::{self, HeaderName, HeaderValue};
use std::borrow::Cow;
use stream::{INLINE_STATIC_LIMIT, finalize_opened_body, opened_to_body};
use url::Url;

struct ResolvedStaticFile {
  logical: Url,
  canonical: Url,
  stats: Stats,
  body: OpenedBody,
  precompressed: Option<&'static str>,
}

enum StaticResolveOutcome {
  File(Box<ResolvedStaticFile>),
  RedirectDir,
}

/// Thin crate-internal facade used by `middleware::static_files`.
pub(crate) struct StaticFileService {
  root_cache: ConfinedRootCache,
  prefix: String,
  cfg: StaticConfig,
  index_segs: Vec<Box<[Box<str>]>>,
  extensions: Vec<Box<str>>,
  spa_fallback: Option<(Box<[Box<str>]>, bool)>,
  error_pages: cordis_core::FastMap<u16, Box<[Box<str>]>>,
  cache_control_hv: Option<HeaderValue>,
  custom_headers: Vec<(HeaderName, HeaderValue)>,
  excludes: GlobMatcher,
  has_excludes: bool,
}

impl StaticFileService {
  pub(crate) fn new(fs: Fs, cfg: StaticConfig, prefix: String) -> Res<Self> {
    let root_cache = ConfinedRootCache::new(fs, &cfg.root)?;
    let has_excludes = !cfg.exclude.is_empty();
    let cache_control_hv = cfg.cache_control.then(|| HeaderValue::from_str(&format!("public, max-age={}{}", cfg.max_age, if cfg.immutable { ", immutable" } else { "" })).ok()).flatten();
    let custom_headers =
      cfg.headers.iter().filter_map(|(k, v)| cordis_http::is_valid_http_token(k).then(|| HeaderName::from_bytes(k.as_bytes()).ok().zip(sanitized_header_value(v))).flatten()).collect();
    let index_segs = cfg.index.iter().map(|i| i.split('/').filter(|s| !s.is_empty()).map(Box::from).collect()).collect();
    let extensions = cfg.extensions.iter().map(|x| Box::from(x.trim_start_matches('.'))).collect();
    let spa_fallback = cfg.spa_fallback.as_deref().map(|fb| (fb.trim_start_matches('/').split('/').filter(|s| !s.is_empty() && *s != ".").map(Box::from).collect(), fb.ends_with('/')));
    let mut error_pages = cordis_core::FastMap::default();
    for (&status, path) in &cfg.error_pages {
      let dec = validate_rel_path(path).map_err(|_| ServerError::internal(format!("invalid static error_pages path for status {status}: {path:?}")))?;
      let seg_buf = SegBuf::from_rel_path(&dec);
      ensure!(!seg_buf.as_slice().is_empty(), ServerError::internal(format!("empty static error_pages path for status {status}: {path:?}")));
      error_pages.insert(status, seg_buf.as_slice().iter().map(|&s| Box::from(s)).collect());
    }
    Ok(Self { root_cache, prefix, excludes: GlobMatcher::new(&cfg.exclude), has_excludes, index_segs, extensions, spa_fallback, error_pages, cache_control_hv, custom_headers, cfg })
  }

  fn disposition_header(&self, logical: &Url) -> Option<HeaderValue> {
    match self.cfg.disposition? {
      crate::DispositionType::Inline => Some(HeaderValue::from_static("inline")),
      crate::DispositionType::Attachment => {
        let name = logical.path_segments().and_then(|mut s| s.rfind(|seg| !seg.is_empty())).and_then(decode_rel);
        let disp = name.and_then(|n| crate::ContentDisposition::attachment_filename(n).ok()).unwrap_or_else(crate::ContentDisposition::attachment);
        HeaderValue::from_str(&disp.to_header_value()).ok()
      }
    }
  }

  async fn serve_error_page(&self, status: u16, req: &Request, res: &Response, confined: Option<&ConfinedRoot>) -> Result<Option<HttpResponseData>, ServerError> {
    let Some(segs) = self.error_pages.get(&status) else {
      return Ok(Some(HttpResponseData::new(status, Bytes::new())));
    };
    let owned;
    let confined = match confined {
      Some(c) => c,
      None => match self.root_cache.resolve().await {
        Ok(c) => {
          owned = c;
          &owned
        }
        Err(_) => return Ok(Some(HttpResponseData::new(status, Bytes::new()))),
      },
    };
    let Ok(target) = push_segments(confined.root(), segs) else {
      return Ok(Some(HttpResponseData::new(status, Bytes::new())));
    };
    let is_head = req.method() == "HEAD";
    let inline_limit = if is_head { 0 } else { INLINE_STATIC_LIMIT as usize };
    let root_str = confined.root().as_str();
    let opened = retry_fs_transient(|| async {
      let mut results = confined.fs().resolve_and_open_batch(std::slice::from_ref(&target), StatOptions::default(), inline_limit).await?;
      let mut r = results.pop().unwrap_or_else(|| Err(FsError::new(FsErrorCode::NotFound, None, "error page not found")))?;
      ensure!(r.stats.entry_type == EntryType::File && r.url.as_str().starts_with(root_str), FsError::new(FsErrorCode::NotFound, None, "invalid error page"));
      let body = finalize_opened_body(confined.fs(), r.url, r.body, &mut r.stats, None, is_head).await?;
      Ok((body, r.stats.size))
    })
    .await;
    let Ok((opened, size)) = opened else {
      return Ok(Some(HttpResponseData::new(status, Bytes::new())));
    };
    let cl_hv = crate::http::u64_header_value(size);
    let ct_hv = HeaderValue::from_static(mime_type_for_path(target.path()));
    res.finish_with(
      |d| {
        d.set_status(status);
        self.custom_headers.iter().for_each(|(k, v)| d.headers.set_ntex_header(k.clone(), v.clone()));
        d.headers.set_ntex_header(header::CONTENT_TYPE, ct_hv);
        d.headers.set_ntex_header(header::CONTENT_LENGTH, cl_hv);
      },
      opened_to_body(opened, size),
    );
    Ok(None)
  }

  pub(crate) async fn serve(&self, req: Request, res: Response, next: RouteNext) -> Result<Option<HttpResponseData>, ServerError> {
    bail_if!(!matches!(req.method(), "GET" | "HEAD"), next.run().await);
    let empty = |s| Ok(Some(HttpResponseData::new(s, Bytes::new())));
    let raw_path = req.path();
    let sub_path = if self.prefix.is_empty() {
      raw_path
    } else if raw_path == self.prefix {
      ""
    } else {
      let Some(rest) = raw_path.strip_prefix(&self.prefix).filter(|r| r.starts_with('/')) else { return next.run().await };
      rest
    };
    let Ok(dec) = validate_rel_path(sub_path) else {
      return if self.cfg.fallthrough { next.run().await } else { self.serve_error_page(400, &req, &res, None).await };
    };
    let seg_buf = SegBuf::from_rel_path(&dec);
    let segs = seg_buf.as_slice();
    if let Err(e) = check_segments_access(segs, &self.excludes, self.has_excludes, self.cfg.dotfiles) {
      return if e.code == FsErrorCode::PermissionDenied {
        self.serve_error_page(403, &req, &res, None).await
      } else if self.cfg.fallthrough {
        next.run().await
      } else {
        self.serve_error_page(404, &req, &res, None).await
      };
    }
    let Ok(confined) = self.root_cache.resolve().await else { return empty(500) };
    let file_req = FileRequest::new(Some(&req), self.cfg.precompressed, self.cfg.etag, self.cfg.last_modified, self.cfg.accept_ranges, None);
    let rctx = StaticResolveCtx { st: self, confined: &confined, pre_encs: file_req.pre_encs(), inline_limit: file_req.inline_limit() };
    let (outcome, disposition) = match retry_fs_transient(|| async {
      match rctx.resolve(segs, raw_path.ends_with('/'), self.cfg.redirect && !raw_path.ends_with('/')).await? {
        StaticResolveOutcome::RedirectDir => Ok(None),
        StaticResolveOutcome::File(f) => {
          let disp_hv = self.disposition_header(&f.logical);
          file_req.prepare(confined.fs(), f.logical, f.canonical, f.stats, f.body, f.precompressed).await.map(|o| Some((o, disp_hv)))
        }
      }
    })
    .await
    {
      Ok(Some(pair)) => pair,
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
      Err(e) => {
        bail_if!(e.code == FsErrorCode::NotFound && self.cfg.fallthrough, next.run().await);
        return self.serve_error_page(fs_error_status(e.code), &req, &res, Some(&confined)).await;
      }
    };
    outcome.apply(&res, self.cfg.accept_ranges, self.cfg.precompressed, self.cache_control_hv.as_ref(), disposition, &self.custom_headers);
    Ok(None)
  }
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

struct StaticResolveCtx<'a> {
  st: &'a StaticFileService,
  confined: &'a ConfinedRoot,
  pre_encs: &'a [(&'static str, &'static str)],
  inline_limit: usize,
}

impl StaticResolveCtx<'_> {
  fn check_url_access(&self, logical: &Url, canonical: &Url) -> Result<(), FsError> {
    let (root_str, root_trimmed, err_excl) = (self.confined.root().as_str(), self.confined.root().as_str().trim_end_matches('/'), || FsError::new(FsErrorCode::NotFound, None, "excluded"));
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

  fn eval_probe_batch(&self, batch: FileProbeBatch, results: Vec<Result<ResolveAndOpenResult, FsError>>) -> Result<Option<StaticResolveOutcome>, FsError> {
    let matched = batch.select_match(results, |logical, precompressed, res| match res {
      Ok(r) if r.stats.entry_type == EntryType::File => match self.check_url_access(logical, &r.url) {
        Ok(()) => Ok(Some(r)),
        Err(e) if e.code == FsErrorCode::PermissionDenied => Err(e),
        Err(_) => Ok(None),
      },
      Err(e)
        if matches!(e.code, FsErrorCode::VersionMismatch | FsErrorCode::Busy)
          || (precompressed.is_none() && matches!(e.code, FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported)) =>
      {
        Err(e)
      }
      _ => Ok(None),
    })?;
    Ok(matched.map(|(logical, r, precompressed)| StaticResolveOutcome::File(Box::new(ResolvedStaticFile { logical, canonical: r.url, stats: r.stats, body: r.body, precompressed }))))
  }

  async fn probe_urls(&self, urls: impl IntoIterator<Item = Url>) -> Result<Option<StaticResolveOutcome>, FsError> {
    let mut batch = FileProbeBatch::new();
    urls.into_iter().for_each(|u| batch.push_variants(u, self.pre_encs));
    bail_if!(batch.is_empty(), Ok(None));
    let results = self.confined.fs().resolve_and_open_batch(batch.probe_urls(), StatOptions::default(), self.inline_limit).await?;
    self.eval_probe_batch(batch, results)
  }

  async fn resolve(&self, segs: &[&str], ends_with_slash: bool, allow_redirect: bool) -> Result<StaticResolveOutcome, FsError> {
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

  async fn resolve_phase<S: AsRef<str>>(&self, segs: &[S], ends_with_slash: bool, allow_redirect: bool, probe_index: bool, probe_extensions: bool) -> Result<StaticResolveOutcome, FsError> {
    let (fs, root, not_found) = (self.confined.fs(), self.confined.root(), || FsError::new(FsErrorCode::NotFound, None, "not found"));
    let t = push_segments(root, segs)?;
    let (pre_batch, results, direct_res) = if !self.pre_encs.is_empty() && !segs.is_empty() && !ends_with_slash {
      let mut batch = FileProbeBatch::single(t.clone(), self.pre_encs);
      let mut results = fs.resolve_and_open_batch(batch.probe_urls(), StatOptions::default(), self.inline_limit).await?;
      let direct_res = batch.take_last_result(&mut results).unwrap_or_else(|| Err(not_found()));
      (batch, results, direct_res)
    } else {
      let mut results = fs.resolve_and_open_batch(std::slice::from_ref(&t), StatOptions::default(), self.inline_limit).await?;
      let direct_res = results.pop().unwrap_or_else(|| Err(not_found()));
      (FileProbeBatch::new(), results, direct_res)
    };
    match direct_res {
      Ok(r) if r.stats.entry_type == EntryType::File => {
        self.check_url_access(&t, &r.url)?;
        Ok(
          self
            .eval_probe_batch(pre_batch, results)?
            .unwrap_or_else(|| StaticResolveOutcome::File(Box::new(ResolvedStaticFile { logical: t, canonical: r.url, stats: r.stats, body: r.body, precompressed: None }))),
        )
      }
      Ok(r) if r.stats.entry_type == EntryType::Directory => {
        self.check_url_access(&t, &r.url)?;
        bail_if!(allow_redirect, Ok(StaticResolveOutcome::RedirectDir));
        if probe_index && let Some(found) = self.probe_urls(self.st.index_segs.iter().filter_map(|i| push_segments(&t, i).ok())).await? {
          return Ok(found);
        }
        Err(not_found())
      }
      Err(e) if matches!(e.code, FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported) => Err(e),
      Err(e) if e.code == FsErrorCode::NotFound => {
        if let Some(found) = self.eval_probe_batch(pre_batch, results)? {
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
