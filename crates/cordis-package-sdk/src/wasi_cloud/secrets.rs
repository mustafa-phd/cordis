//! WASI Cloud Secrets (`wasmcloud:secrets/{store,reveal}@0.1.0-draft`) guest wrapper.
#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
use super::wit::wasmcloud::secrets::{reveal as wit_reveal, store as wit_store};
use alloc::{string::String, vec::Vec};
use core::{fmt, hint::black_box, mem};

/// Errors returned when retrieving or revealing a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretsError {
  Upstream(String),
  Io(String),
  NotFound,
  Other(String),
}

impl_err!(SecretsError, |s, f| match s {
  Self::Upstream(msg) => write!(f, "secrets upstream error: {msg}"),
  Self::Io(msg) => write!(f, "secrets I/O error: {msg}"),
  Self::NotFound => f.write_str("secret not found"),
  Self::Other(msg) => f.write_str(msg),
});

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
fn map_err(err: wit_store::SecretsError) -> SecretsError {
  match err {
    wit_store::SecretsError::Upstream(m) => SecretsError::Upstream(m),
    wit_store::SecretsError::Io(m) => SecretsError::Io(m),
    wit_store::SecretsError::NotFound => SecretsError::NotFound,
  }
}

impl_unsup!(SecretsError, SecretsError::Other, "wasmcloud:secrets");

#[inline]
fn zeroize_bytes(bytes: &mut [u8]) {
  bytes.fill(0);
  black_box(bytes);
}

/// Revealed secret value whose backing bytes are zeroized on drop and redacted in [`fmt::Debug`].
#[derive(PartialEq, Eq)]
pub enum SecretValue {
  String(String),
  Binary(Vec<u8>),
}

impl fmt::Debug for SecretValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::String(_) => f.write_str("SecretValue::String([REDACTED])"),
      Self::Binary(b) => write!(f, "SecretValue::Binary([REDACTED; {} bytes])", b.len()),
    }
  }
}

impl Drop for SecretValue {
  fn drop(&mut self) {
    match self {
      Self::String(s) => {
        let mut bytes = mem::take(s).into_bytes();
        zeroize_bytes(&mut bytes);
      }
      Self::Binary(b) => zeroize_bytes(b),
    }
  }
}

impl SecretValue {
  /// Returns the string slice if this secret is a [`SecretValue::String`].
  #[inline]
  pub fn as_str(&self) -> Option<&str> {
    match self {
      Self::String(s) => Some(s.as_str()),
      Self::Binary(_) => None,
    }
  }

  /// Returns the underlying bytes of this secret.
  #[inline]
  pub fn as_bytes(&self) -> &[u8] {
    match self {
      Self::String(s) => s.as_bytes(),
      Self::Binary(b) => b.as_slice(),
    }
  }

  /// Returns the byte length of this secret.
  #[inline]
  pub fn len(&self) -> usize {
    self.as_bytes().len()
  }

  /// Returns `true` if this secret is empty.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.as_bytes().is_empty()
  }

  /// Consumes the secret and returns its inner [`String`] if it is a string secret.
  pub fn into_string(mut self) -> Option<String> {
    match &mut self {
      Self::String(s) => Some(mem::take(s)),
      Self::Binary(_) => None,
    }
  }

  fn into_utf8_string_with_label(mut self, key: Option<&str>) -> Result<String, SecretsError> {
    match &mut self {
      Self::String(s) => Ok(mem::take(s)),
      Self::Binary(b) => match String::from_utf8(mem::take(b)) {
        Ok(s) => Ok(s),
        Err(e) => {
          let utf8_err = e.utf8_error();
          *b = e.into_bytes();
          Err(SecretsError::Other(match key {
            Some(k) => alloc::format!("secret `{k}` is not valid UTF-8: {utf8_err}"),
            None => alloc::format!("secret is not valid UTF-8: {utf8_err}"),
          }))
        }
      },
    }
  }

  /// Consumes the secret and decodes it as a UTF-8 [`String`].
  ///
  /// Restores invalid UTF-8 binary bytes into `self` before returning an error
  /// so they are still zeroized on drop.
  pub fn into_utf8_string(self) -> Result<String, SecretsError> {
    self.into_utf8_string_with_label(None)
  }

  /// Consumes the secret and returns its inner byte buffer.
  pub fn into_bytes(mut self) -> Vec<u8> {
    match &mut self {
      Self::String(s) => mem::take(s).into_bytes(),
      Self::Binary(b) => mem::take(b),
    }
  }
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
fn map_val(val: wit_store::SecretValue) -> SecretValue {
  match val {
    wit_store::SecretValue::String(s) => SecretValue::String(s),
    wit_store::SecretValue::Binary(b) => SecretValue::Binary(b),
  }
}

/// An opaque handle to a host-managed secret.
pub struct Secret {
  key: String,
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  handle: wit_store::Secret,
}

impl_named_debug! { Secret => "Secret", key; }

impl Secret {
  /// Returns the key used to look up this secret handle.
  #[inline]
  pub fn key(&self) -> &str {
    &self.key
  }
}

impl_wasi_methods! { Secret;
  reveal(&self) -> Result<SecretValue, SecretsError> { Ok(map_val(wit_reveal::reveal(&self.handle))) }
}

impl_wasi_fns! {
  get(key: &str) -> Result<Secret, SecretsError> { wit_store::get(key).map(|handle| Secret { key: String::from(key), handle }).map_err(map_err) }
  get_opaque(key: &str, field: Option<&str>) -> Result<Secret, SecretsError> { wit_store::get_opaque(key, field).map(|handle| Secret { key: String::from(key), handle }).map_err(map_err) }
}

/// Reveals the underlying value of an opaque [`Secret`] handle.
#[inline]
pub fn reveal(secret: &Secret) -> Result<SecretValue, SecretsError> {
  secret.reveal()
}

/// Fetches a secret handle by `key` and immediately reveals its value.
pub fn get_and_reveal(key: &str) -> Result<SecretValue, SecretsError> {
  get(key)?.reveal()
}

/// Fetches and reveals a secret as a UTF-8 [`String`].
pub fn get_string(key: &str) -> Result<String, SecretsError> {
  get_and_reveal(key)?.into_utf8_string_with_label(Some(key))
}

/// Fetches and reveals a secret as raw bytes.
pub fn get_bytes(key: &str) -> Result<Vec<u8>, SecretsError> {
  Ok(get_and_reveal(key)?.into_bytes())
}
