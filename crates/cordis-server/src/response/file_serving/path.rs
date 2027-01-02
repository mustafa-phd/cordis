use crate::middleware::static_files::DotfilesPolicy;
use crate::{Res, ServerError};
use cordis_fs::{Fs, FsError, FsErrorCode, ResolveAndOpenResult};
use std::borrow::Cow;
use url::Url;

pub(in super::super) struct SegBuf<'a>(crate::InlineBuf<&'a str, 16>);

impl<'a> SegBuf<'a> {
  pub(in super::super) fn from_rel_path(dec: &'a str) -> Self {
    let mut out = crate::InlineBuf::new("");
    for seg in dec.trim_start_matches('/').split('/').filter(|s| !s.is_empty() && *s != ".") {
      out.push(seg);
    }
    Self(out)
  }

  #[inline]
  pub(in super::super) fn as_slice(&self) -> &[&'a str] {
    self.0.as_slice()
  }
}

pub(in super::super) fn decode_rel<'a>(s: &'a str) -> Option<Cow<'a, str>> {
  if s.contains('%') { cordis_fs::decode_percent_strict(s).map(Cow::Owned) } else { Some(Cow::Borrowed(s)) }
}

pub(in super::super) fn validate_rel_path(path: &str) -> Result<Cow<'_, str>, FsError> {
  let dec = decode_rel(path).ok_or_else(|| FsError::new(FsErrorCode::InvalidPath, None, "invalid percent-encoding"))?;
  ensure!(!dec.trim_start_matches('/').split('/').any(|s| s == ".." || s.contains(['\\', '\0'])), FsError::new(FsErrorCode::InvalidPath, None, "invalid path traversal"));
  Ok(dec)
}

pub(in super::super) fn dotfile_err(dotfiles: DotfilesPolicy) -> FsError {
  FsError::new(if dotfiles == DotfilesPolicy::Deny { FsErrorCode::PermissionDenied } else { FsErrorCode::NotFound }, None, "dotfile")
}

pub(in super::super) fn check_single_path_dotfiles(path: &str, dotfiles: DotfilesPolicy) -> Result<(), FsError> {
  ensure!(dotfiles == DotfilesPolicy::Allow || !path.split('/').any(|s| s.len() > 1 && s.starts_with('.')), dotfile_err(dotfiles));
  Ok(())
}

fn ensure_trailing_slash(mut raw: Url) -> Url {
  let path = raw.path();
  let trimmed = path.trim_end_matches('/');
  if path.len() != trimmed.len() + 1 || !path.ends_with('/') {
    let mut normalized = String::with_capacity(trimmed.len() + 1);
    normalized.push_str(trimmed);
    normalized.push('/');
    raw.set_path(&normalized);
  }
  raw
}

pub(super) fn resolve_root_url(fs: &Fs, root: &str) -> Res<Url> {
  if root.contains("://") {
    let raw = Url::parse(root).map_err(|e| ServerError::internal(e.to_string()))?;
    Ok(ensure_trailing_slash(raw))
  } else {
    let p = std::path::PathBuf::from(root);
    if !p.is_absolute()
      && let Some(base) = fs.base_url()
    {
      let base_dir = ensure_trailing_slash(base.clone());
      let joined = if root.is_empty() || root == "." { base_dir } else { base_dir.join(root).map_err(|e| ServerError::internal(e.to_string()))? };
      return Ok(ensure_trailing_slash(joined));
    }
    Url::from_directory_path(if p.is_absolute() { p } else { std::env::current_dir().unwrap_or_default().join(p) }).map_err(|_| ServerError::internal(format!("invalid root: {root}")))
  }
}

pub(in super::super) fn push_segments<S: AsRef<str>>(base: &Url, segs: &[S]) -> Result<Url, FsError> {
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

pub(in super::super) fn fs_error_status(code: FsErrorCode) -> u16 {
  match code {
    FsErrorCode::NotFound => 404,
    FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported | FsErrorCode::CrossesDevices => 403,
    FsErrorCode::InvalidPath => 400,
    _ => 500,
  }
}

pub(in super::super) async fn retry_fs_transient<T, Fut: Future<Output = Result<T, FsError>>>(mut f: impl FnMut() -> Fut) -> Result<T, FsError> {
  let mut attempt = 0u8;
  loop {
    match f().await {
      Err(e) if matches!(e.code, FsErrorCode::Unknown | FsErrorCode::Busy | FsErrorCode::VersionMismatch) && attempt < 4 => attempt += 1,
      other => return other,
    }
  }
}

fn build_precompressed_url(logical: &Url, ext: &str) -> Option<Url> {
  let mut u = logical.clone();
  let dec = cordis_fs::decode_percent_strict(u.path_segments()?.next_back().filter(|s| !s.is_empty())?)?;
  u.path_segments_mut().ok()?.pop().push(&format!("{dec}{ext}"));
  Some(u)
}

type ProbeMatch = (Url, ResolveAndOpenResult, Option<&'static str>);

pub(in super::super) struct FileProbeBatch {
  probe_urls: Vec<Url>,
  logical_urls: Vec<Url>,
  meta: Vec<(usize, Option<&'static str>)>,
}

impl FileProbeBatch {
  pub(in super::super) fn new() -> Self {
    Self { probe_urls: Vec::new(), logical_urls: Vec::new(), meta: Vec::new() }
  }

  pub(in super::super) fn single(logical: Url, pre_encs: &[(&'static str, &'static str)]) -> Self {
    let mut batch = Self { probe_urls: Vec::with_capacity(pre_encs.len() + 1), logical_urls: Vec::with_capacity(1), meta: Vec::with_capacity(pre_encs.len() + 1) };
    batch.push_variants(logical, pre_encs);
    batch
  }

  pub(super) fn push_variants(&mut self, logical: Url, pre_encs: &[(&'static str, &'static str)]) {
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

  #[inline]
  pub(super) fn is_empty(&self) -> bool {
    self.probe_urls.is_empty()
  }

  #[inline]
  pub(in super::super) fn probe_urls(&self) -> &[Url] {
    &self.probe_urls
  }

  pub(super) fn take_last_result(&mut self, results: &mut Vec<Result<ResolveAndOpenResult, FsError>>) -> Option<Result<ResolveAndOpenResult, FsError>> {
    let total = self.probe_urls.len();
    self.meta.pop();
    (results.len() >= total && total > 0).then(|| results.swap_remove(total - 1))
  }

  pub(in super::super) fn select_match<E>(
    mut self, results: Vec<Result<ResolveAndOpenResult, FsError>>, mut eval: impl FnMut(&Url, Option<&'static str>, Result<ResolveAndOpenResult, FsError>) -> Result<Option<ResolveAndOpenResult>, E>,
  ) -> Result<Option<ProbeMatch>, E> {
    for ((logical_idx, pre), res) in self.meta.into_iter().zip(results) {
      if let Some(matched) = eval(&self.logical_urls[logical_idx], pre, res)? {
        let logical = self.logical_urls.swap_remove(logical_idx);
        return Ok(Some((logical, matched, pre)));
      }
    }
    Ok(None)
  }
}
