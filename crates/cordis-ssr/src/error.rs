use std::{fmt, prelude::v1::*};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrError {
  Deferred(String),
  Timeout(String),
  Codec(String),
  Limit(String),
  Aborted,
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

impl std::error::Error for SsrError {}

impl From<String> for SsrError {
  fn from(m: String) -> Self {
    Self::Deferred(m)
  }
}

impl From<&str> for SsrError {
  fn from(m: &str) -> Self {
    Self::Deferred(m.to_owned())
  }
}
