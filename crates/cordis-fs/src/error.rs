use serde::{Deserialize, Serialize};
use std::{fmt, sync::Arc};
use url::Url;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FsErrorCode {
  NoProvider,
  NotSupported,
  NotFound,
  AlreadyExists,
  NotADirectory,
  IsADirectory,
  DirectoryNotEmpty,
  PermissionDenied,
  InterceptDenied,
  Busy,
  CrossesDevices,
  VersionMismatch,
  InvalidPath,
  Unknown,
}
impl fmt::Display for FsErrorCode {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{self:?}")
  }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsError {
  pub code: FsErrorCode,
  pub url: Option<Box<Url>>,
  pub message: String,
  #[serde(skip)]
  cause: Option<Arc<dyn std::error::Error + Send + Sync>>,
}
impl FsError {
  pub fn new(code: FsErrorCode, url: Option<Url>, message: impl Into<String>) -> Self {
    Self { code, url: url.map(Box::new), message: message.into(), cause: None }
  }
  pub fn url(&self) -> Option<&Url> {
    self.url.as_deref()
  }
  pub fn with_cause(mut self, c: impl std::error::Error + Send + Sync + 'static) -> Self {
    self.cause = Some(Arc::new(c));
    self
  }
  pub fn cause(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
    self.cause.as_deref()
  }
  pub fn not_supported(u: Option<Url>, m: impl Into<String>) -> Self {
    Self::new(FsErrorCode::NotSupported, u, m)
  }
  pub fn invalid_path(u: Option<Url>, m: impl Into<String>) -> Self {
    Self::new(FsErrorCode::InvalidPath, u, m)
  }
  pub fn intercept_denied(u: Option<Url>, m: impl Into<String>) -> Self {
    Self::new(FsErrorCode::InterceptDenied, u, m)
  }
}
impl PartialEq for FsError {
  fn eq(&self, o: &Self) -> bool {
    self.code == o.code && self.url == o.url && self.message == o.message
  }
}
impl Eq for FsError {}
impl fmt::Display for FsError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.url {
      Some(u) => write!(f, "FsError({}, {}): {}", self.code, u, self.message),
      None => write!(f, "FsError({}): {}", self.code, self.message),
    }
  }
}
impl std::error::Error for FsError {
  fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
    self.cause.as_deref().map(|e| e as &(dyn std::error::Error + 'static))
  }
}
pub type FsResult<T> = Result<T, FsError>;

pub(crate) fn fserr(code: FsErrorCode, url: &Url, msg: impl Into<String>) -> FsError {
  FsError::new(code, Some(url.clone()), msg)
}
pub(crate) fn inv_path(url: &Url, msg: impl Into<String>) -> FsError {
  FsError::invalid_path(Some(url.clone()), msg)
}
pub(crate) fn denied(url: &Url, msg: impl Into<String>) -> FsError {
  FsError::intercept_denied(Some(url.clone()), msg)
}
pub(crate) fn not_sup(url: &Url, msg: impl Into<String>) -> FsError {
  FsError::not_supported(Some(url.clone()), msg)
}
pub(crate) fn ensure(ok: bool, err: impl FnOnce() -> FsError) -> FsResult<()> {
  if ok { Ok(()) } else { Err(err()) }
}
