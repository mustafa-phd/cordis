use crate::{Res, ServerError};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DispositionType {
  #[serde(alias = "Inline")]
  Inline,
  #[serde(alias = "Attachment")]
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
pub(super) mod native {
  use super::{ContentDisposition, SendFileOptions};
  use crate::http::sanitized_header_value;
  use crate::middleware::static_files::DotfilesPolicy;
  use crate::runtime::response::file_serving::{
    ConfinedRoot, FileProbeBatch, FileRequest, FileResponseOutcome, SegBuf, check_single_path_dotfiles, decode_rel, dotfile_err, fs_error_status, push_segments, resolve_shared_confined_root,
    retry_fs_transient, validate_rel_path,
  };
  use crate::runtime::response::{IntoResponse, Response};
  use crate::{HttpError, Request, Res, ServerError};
  use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, StatOptions};
  use ntex::http::header::HeaderValue;
  use url::Url;

  enum TargetFs<'a> {
    Confined(ConfinedRoot),
    Unconfined(&'a Fs),
  }

  impl TargetFs<'_> {
    #[inline]
    fn fs(&self) -> &Fs {
      match self {
        Self::Confined(c) => c.fs(),
        Self::Unconfined(fs) => fs,
      }
    }

    #[inline]
    fn root_pfx(&self) -> Option<&str> {
      match self {
        Self::Confined(c) => Some(c.root().as_str()),
        Self::Unconfined(_) => None,
      }
    }
  }

  fn fs_err_to_server_error(e: FsError) -> ServerError {
    HttpError::new(fs_error_status(e.code), Some(e.message)).into()
  }

  async fn resolve_target_fs_and_url<'a>(fs: &'a Fs, path: &str, opts: &SendFileOptions) -> Result<(TargetFs<'a>, Url), FsError> {
    if let Some(ref root_str) = opts.root {
      let dec = validate_rel_path(path)?;
      let seg_buf = SegBuf::from_rel_path(&dec);
      let segs = seg_buf.as_slice();
      ensure!(!segs.is_empty(), FsError::new(FsErrorCode::NotFound, None, "empty file path"));
      ensure!(opts.dotfiles == DotfilesPolicy::Allow || !segs.iter().any(|s| s.starts_with('.')), dotfile_err(opts.dotfiles));
      let confined = resolve_shared_confined_root(fs, root_str).await?;
      let target = push_segments(confined.root(), segs)?;
      Ok((TargetFs::Confined(confined), target))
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
      Ok((TargetFs::Unconfined(fs), url))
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

  async fn prepare_single_file(req: Option<&Request>, fs: &Fs, path: &str, opts: &SendFileOptions) -> Res<FileResponseOutcome> {
    let (target_fs, target) = resolve_target_fs_and_url(fs, path, opts).await.map_err(fs_err_to_server_error)?;
    let confined = target_fs.fs();
    let root_pfx = target_fs.root_pfx();
    let file_req = FileRequest::new(req, opts.precompressed, opts.etag, opts.last_modified, opts.accept_ranges, opts.content_type.as_deref());
    let pre_encs = file_req.pre_encs();
    let inline_limit = file_req.inline_limit();

    retry_fs_transient(|| async {
      let mut chosen = None;
      let mut primary_err = None;
      if pre_encs.is_empty() {
        let mut results = confined.resolve_and_open_batch(std::slice::from_ref(&target), StatOptions::default(), inline_limit).await?;
        match results.pop().unwrap_or_else(|| Err(FsError::new(FsErrorCode::NotFound, None, "not found"))) {
          Ok(r) if r.stats.entry_type == EntryType::File => {
            check_confined_canonical(&r.url, root_pfx, opts.dotfiles)?;
            chosen = Some((r.url, r.stats, r.body, None));
          }
          Ok(_) => primary_err = Some(FsError::new(FsErrorCode::NotFound, None, "not a file")),
          Err(e) => return Err(e),
        }
      } else {
        let batch = FileProbeBatch::single(target.clone(), pre_encs);
        let results = confined.resolve_and_open_batch(batch.probe_urls(), StatOptions::default(), inline_limit).await?;
        if let Some((_, r, pre)) = batch.select_match(results, |_, pre, res| match res {
          Ok(r) if r.stats.entry_type == EntryType::File => match check_confined_canonical(&r.url, root_pfx, opts.dotfiles) {
            Ok(()) => Ok(Some(r)),
            Err(e) if pre.is_none() => Err(e),
            Err(_) => Ok(None),
          },
          Ok(_) if pre.is_none() => {
            primary_err = Some(FsError::new(FsErrorCode::NotFound, None, "not a file"));
            Ok(None)
          }
          Err(e) if matches!(e.code, FsErrorCode::VersionMismatch | FsErrorCode::Busy) => Err(e),
          Err(e) if pre.is_none() => {
            primary_err = Some(e);
            Ok(None)
          }
          _ => Ok(None),
        })? {
          chosen = Some((r.url, r.stats, r.body, pre));
        }
      }
      let Some((canonical, s, body, pre)) = chosen else {
        return Err(primary_err.unwrap_or_else(|| FsError::new(FsErrorCode::NotFound, None, "not found")));
      };
      file_req.prepare(confined, target.clone(), canonical, s, body, pre).await
    })
    .await
    .map_err(fs_err_to_server_error)
  }

  fn apply_outcome(outcome: FileResponseOutcome, opts: &SendFileOptions, res: &Response) {
    let cc_hv = opts.cache_control.as_deref().and_then(sanitized_header_value);
    let disp_hv = opts.disposition.as_ref().and_then(|d| HeaderValue::from_str(&d.to_header_value()).ok());
    outcome.apply(res, opts.accept_ranges, opts.precompressed, cc_hv.as_ref(), disp_hv, &[]);
  }

  pub(in crate::runtime::response) async fn serve_single_file(req: &Request, res: &Response, fs: &Fs, path: &str, opts: &SendFileOptions) -> Res<()> {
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
      self.outcome.set_content_type(ct.clone());
      self.options.content_type = Some(ct);
      self
    }

    pub fn with_cache_control(mut self, cache_control: impl Into<String>) -> Self {
      self.options.cache_control = Some(cache_control.into());
      self
    }

    pub fn content_type(&self) -> Option<&str> {
      self.outcome.content_type()
    }

    pub fn content_length(&self) -> Option<u64> {
      self.outcome.content_length()
    }
  }

  impl IntoResponse for NamedFile {
    fn into_response(self, res: &Response) -> Res<()> {
      apply_outcome(self.outcome, &self.options, res);
      Ok(())
    }
  }
}
