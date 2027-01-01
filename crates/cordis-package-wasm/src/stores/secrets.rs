use crate::WasmRpcCallerContext;
use cordis_core::lock::{read, write};
use cordis_integrity::{fxhash::FxHashMap, pqc::Zeroizing};
use std::{
  fmt,
  future::Future,
  pin::Pin,
  sync::{Arc, RwLock},
};

/// A secret value held by [`SecretsStore`], supporting UTF-8 strings and arbitrary binary buffers.
///
/// Secret bytes are volatile-zeroized on [`Drop`] and never printed by [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub enum SecretValue {
  String(String),
  Binary(Vec<u8>),
}

impl SecretValue {
  pub fn string(value: impl Into<String>) -> Self {
    Self::String(value.into())
  }

  pub fn binary(value: impl Into<Vec<u8>>) -> Self {
    Self::Binary(value.into())
  }

  #[inline]
  pub fn byte_len(&self) -> usize {
    match self {
      Self::String(s) => s.len(),
      Self::Binary(b) => b.len(),
    }
  }

  #[inline]
  pub fn as_str(&self) -> Option<&str> {
    match self {
      Self::String(s) => Some(s.as_str()),
      Self::Binary(_) => None,
    }
  }

  #[inline]
  pub fn as_bytes(&self) -> &[u8] {
    match self {
      Self::String(s) => s.as_bytes(),
      Self::Binary(b) => b.as_slice(),
    }
  }

  pub(crate) fn zeroize(&mut self) {
    match self {
      Self::String(s) => drop(Zeroizing::new(std::mem::take(s))),
      Self::Binary(b) => drop(Zeroizing::new(std::mem::take(b))),
    }
  }
}

impl fmt::Debug for SecretValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::String(_) => f.write_str("SecretValue::String([REDACTED])"),
      Self::Binary(_) => f.write_str("SecretValue::Binary([REDACTED])"),
    }
  }
}

impl Drop for SecretValue {
  fn drop(&mut self) {
    self.zeroize();
  }
}

/// Errors returned by [`SecretsStore`] and [`SecretsBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretsError {
  Upstream(String),
  Io(String),
  NotFound,
}

impl fmt::Display for SecretsError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Upstream(msg) => f.write_str(msg),
      Self::Io(msg) => f.write_str(msg),
      Self::NotFound => f.write_str("secret not found"),
    }
  }
}

impl std::error::Error for SecretsError {}

pub type SecretsFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, SecretsError>> + Send + 'a>>;

/// Pluggable async backend trait for external secret providers (e.g., Vault, cloud KMS).
pub trait SecretsBackend: Send + Sync + 'static {
  fn get<'a>(&'a self, caller: &'a WasmRpcCallerContext, key: &'a str, field: Option<&'a str>) -> SecretsFuture<'a, SecretValue>;
}

#[derive(Default)]
struct SecretsInner {
  entries: FxHashMap<String, SecretValue>,
  opaque_entries: FxHashMap<String, FxHashMap<String, SecretValue>>,
}

impl Drop for SecretsInner {
  fn drop(&mut self) {
    for (_, mut val) in self.entries.drain() {
      val.zeroize();
    }
    for (_, mut fields) in self.opaque_entries.drain() {
      for (_, mut val) in fields.drain() {
        val.zeroize();
      }
    }
  }
}

/// Host secrets store backing `wasmcloud:secrets/store` and `wasmcloud:secrets/reveal`.
///
/// Provides O(1) in-memory lookups via `FxHashMap`, optional async [`SecretsBackend`] delegation,
/// and zeroization on drop. Intentionally exposes no key-enumeration or `get-all` API.
#[derive(Clone, Default)]
pub struct SecretsStore {
  inner: Arc<RwLock<SecretsInner>>,
  backend: Option<Arc<dyn SecretsBackend>>,
}

impl SecretsStore {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn from_backend(backend: Arc<dyn SecretsBackend>) -> Self {
    Self { inner: Arc::default(), backend: Some(backend) }
  }

  pub fn with_backend(mut self, backend: Arc<dyn SecretsBackend>) -> Self {
    self.backend = Some(backend);
    self
  }

  pub fn set(&self, key: impl Into<String>, value: SecretValue) {
    write(&self.inner).entries.insert(key.into(), value);
  }

  pub fn set_string(&self, key: impl Into<String>, value: impl Into<String>) {
    self.set(key, SecretValue::string(value));
  }

  pub fn set_binary(&self, key: impl Into<String>, value: impl Into<Vec<u8>>) {
    self.set(key, SecretValue::binary(value));
  }

  pub fn set_opaque_field(&self, key: impl Into<String>, field: impl Into<String>, value: SecretValue) {
    write(&self.inner).opaque_entries.entry(key.into()).or_default().insert(field.into(), value);
  }

  pub fn remove(&self, key: &str) -> bool {
    let mut g = write(&self.inner);
    let a = g.entries.remove(key).is_some();
    let b = g.opaque_entries.remove(key).is_some();
    a || b
  }

  pub async fn get(&self, caller: &WasmRpcCallerContext, key: &str) -> Result<SecretValue, SecretsError> {
    self.get_opaque(caller, key, None).await
  }

  pub async fn get_opaque(&self, caller: &WasmRpcCallerContext, key: &str, field: Option<&str>) -> Result<SecretValue, SecretsError> {
    caller.check_secret(key).map_err(SecretsError::Upstream)?;
    {
      let g = read(&self.inner);
      let found = match field {
        None => g.entries.get(key),
        Some(f) => g.opaque_entries.get(key).and_then(|fields| fields.get(f)),
      };
      if let Some(val) = found {
        return Ok(val.clone());
      }
    }
    if let Some(ref backend) = self.backend { backend.get(caller, key, field).await } else { Err(SecretsError::NotFound) }
  }
}
