use std::{error::Error, fmt, ops::Deref, prelude::v1::*, sync::Arc};
#[derive(Clone)]
pub struct DeferredError {
  message: String,
  source: Option<Arc<dyn Error + Send + Sync + 'static>>,
}
impl DeferredError {
  pub fn new(message: impl Into<String>) -> Self {
    Self { message: message.into(), source: None }
  }
  pub fn from_source<E: Error + Send + Sync + 'static>(err: E) -> Self {
    Self { message: err.to_string(), source: Some(Arc::new(err)) }
  }
  #[inline]
  pub fn as_str(&self) -> &str {
    &self.message
  }
  #[inline]
  pub fn into_message(self) -> String {
    self.message
  }
  #[inline]
  pub fn source_err(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
    self.source.as_deref()
  }
  #[inline]
  pub fn downcast_ref<T: Error + Send + Sync + 'static>(&self) -> Option<&T> {
    self.source.as_deref()?.downcast_ref::<T>()
  }
}
impl Deref for DeferredError {
  type Target = str;
  #[inline]
  fn deref(&self) -> &str {
    &self.message
  }
}
impl AsRef<str> for DeferredError {
  #[inline]
  fn as_ref(&self) -> &str {
    &self.message
  }
}
impl fmt::Debug for DeferredError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(&self.message, f)
  }
}
impl fmt::Display for DeferredError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.message)
  }
}
impl PartialEq for DeferredError {
  fn eq(&self, other: &Self) -> bool {
    self.message == other.message
  }
}
impl Eq for DeferredError {}
impl From<String> for DeferredError {
  fn from(message: String) -> Self {
    Self { message, source: None }
  }
}
impl From<&str> for DeferredError {
  fn from(message: &str) -> Self {
    Self { message: message.to_owned(), source: None }
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrError {
  Deferred(DeferredError),
  Timeout(String),
  Codec(String),
  Limit(String),
  Aborted,
}
impl SsrError {
  pub fn deferred_source<E: Error + Send + Sync + 'static>(err: E) -> Self {
    Self::Deferred(DeferredError::from_source(err))
  }
  #[inline]
  pub fn downcast_source<T: Error + Send + Sync + 'static>(&self) -> Option<&T> {
    match self {
      Self::Deferred(d) => d.downcast_ref::<T>(),
      _ => None,
    }
  }
}
impl fmt::Display for SsrError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Deferred(m) => write!(f, "deferred: {m}"),
      Self::Timeout(m) => write!(f, "timeout: {m}"),
      Self::Codec(m) => write!(f, "codec: {m}"),
      Self::Limit(m) => write!(f, "limit: {m}"),
      Self::Aborted => f.write_str("aborted"),
    }
  }
}
impl Error for SsrError {
  fn source(&self) -> Option<&(dyn Error + 'static)> {
    match self {
      Self::Deferred(d) => d.source_err().map(|e| e as &(dyn Error + 'static)),
      _ => None,
    }
  }
}
impl From<String> for SsrError {
  fn from(m: String) -> Self {
    Self::Deferred(DeferredError::from(m))
  }
}
impl From<&str> for SsrError {
  fn from(m: &str) -> Self {
    Self::Deferred(DeferredError::from(m))
  }
}
