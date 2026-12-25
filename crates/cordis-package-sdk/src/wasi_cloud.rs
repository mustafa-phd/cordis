//! Ergonomic WASI Cloud (`wasi:keyvalue`, `wasi:config`, `wasi:logging`) guest wrappers.
//!
//! Matches `crates/cordis-package-wasm/wit/wasi-cloud/world.wit`. Core types work in
//! `#![no_std]` + `alloc` environments and on native hosts. Enable the `wasi-cloud`
//! feature on `wasm32` targets to bind the WASI Cloud imports via `wit-bindgen`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use cordis_package_wasm::wire::codec::{GuestError, decode, encode};
use serde::{Serialize, de::DeserializeOwned};

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  wit_bindgen::generate!({
    path: "../cordis-package-wasm/wit/wasi-cloud",
    world: "wasi-cloud-sdk",
    generate_all,
  });
}

/// WASI key-value (`wasi:keyvalue/{store,atomics,batch}@0.2.0-draft2`) wrapper.
pub mod kv {
  use super::*;

  /// Errors returned by WASI key-value operations.
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum KvError {
    NoSuchStore,
    AccessDenied,
    Codec(GuestError),
    Utf8(String),
    Other(String),
  }

  impl fmt::Display for KvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::NoSuchStore => f.write_str("no such key-value store"),
        Self::AccessDenied => f.write_str("key-value store access denied"),
        Self::Codec(err) => write!(f, "key-value codec error: {err}"),
        Self::Utf8(msg) => write!(f, "key-value UTF-8 error: {msg}"),
        Self::Other(msg) => f.write_str(msg),
      }
    }
  }

  impl core::error::Error for KvError {}

  impl From<GuestError> for KvError {
    fn from(err: GuestError) -> Self {
      Self::Codec(err)
    }
  }

  /// Single `(key, optional value)` pair returned by [`Store::get_many`].
  pub type KeyValueEntry = (String, Option<Vec<u8>>);

  /// Paginated key listing response matching `wasi:keyvalue/store.key-response`.
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct KeyResponse {
    pub keys: Vec<String>,
    pub cursor: Option<String>,
  }

  /// Scoped handle for a WASI key-value store (`wasi:keyvalue/store.bucket`).
  pub struct Store {
    name: String,
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    bucket: super::wit::wasi::keyvalue0_2_0_draft2::store::Bucket,
  }

  impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("Store").field("name", &self.name).finish()
    }
  }

  impl Store {
    /// Opens the default WASI key-value store (`""`).
    pub fn open_default() -> Result<Self, KvError> {
      Self::open("")
    }

    /// Opens a named WASI key-value store.
    pub fn open(identifier: impl Into<String>) -> Result<Self, KvError> {
      let name = identifier.into();
      super::imp::kv_open(name)
    }

    /// Returns the store identifier passed to [`Store::open`].
    pub fn name(&self) -> &str {
      &self.name
    }

    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>, KvError> {
      super::imp::kv_get(self, key)
    }

    pub fn set(&self, key: &str, value: &[u8]) -> Result<(), KvError> {
      super::imp::kv_set(self, key, value)
    }

    pub fn delete(&self, key: &str) -> Result<(), KvError> {
      super::imp::kv_delete(self, key)
    }

    pub fn exists(&self, key: &str) -> Result<bool, KvError> {
      super::imp::kv_exists(self, key)
    }

    pub fn list_keys(&self, cursor: Option<&str>) -> Result<KeyResponse, KvError> {
      super::imp::kv_list_keys(self, cursor)
    }

    pub fn get_str(&self, key: &str) -> Result<Option<String>, KvError> {
      self.get(key)?.map(|bytes| String::from_utf8(bytes).map_err(|e| KvError::Utf8(e.to_string()))).transpose()
    }

    pub fn set_str(&self, key: &str, value: &str) -> Result<(), KvError> {
      self.set(key, value.as_bytes())
    }

    pub fn get_postcard<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, KvError> {
      self.get(key)?.map(|bytes| decode(&bytes).map_err(KvError::Codec)).transpose()
    }

    pub fn set_postcard<T: Serialize + ?Sized>(&self, key: &str, value: &T) -> Result<(), KvError> {
      let bytes = encode(value)?;
      self.set(key, &bytes)
    }

    /// Atomically increments a numeric key by `delta` (`wasi:keyvalue/atomics.increment`).
    pub fn increment(&self, key: &str, delta: i64) -> Result<i64, KvError> {
      super::imp::kv_increment(self, key, delta)
    }

    /// Starts a compare-and-swap operation on `key` (`wasi:keyvalue/atomics.cas.new`).
    pub fn cas(&self, key: impl Into<String>) -> Result<Cas, KvError> {
      Cas::new(self, key)
    }

    /// Fetches multiple keys in a single batch (`wasi:keyvalue/batch.get-many`).
    pub fn get_many(&self, keys: &[impl AsRef<str>]) -> Result<Vec<KeyValueEntry>, KvError> {
      super::imp::kv_get_many(self, keys)
    }

    /// Writes multiple key-value pairs in a single batch (`wasi:keyvalue/batch.set-many`).
    pub fn set_many(&self, entries: &[(impl AsRef<str>, impl AsRef<[u8]>)]) -> Result<(), KvError> {
      super::imp::kv_set_many(self, entries)
    }

    /// Deletes multiple keys in a single batch (`wasi:keyvalue/batch.delete-many`).
    pub fn delete_many(&self, keys: &[impl AsRef<str>]) -> Result<(), KvError> {
      super::imp::kv_delete_many(self, keys)
    }
  }

  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  impl Store {
    pub(super) fn from_wit(name: String, bucket: super::wit::wasi::keyvalue0_2_0_draft2::store::Bucket) -> Self {
      Self { name, bucket }
    }

    pub(super) fn bucket(&self) -> &super::wit::wasi::keyvalue0_2_0_draft2::store::Bucket {
      &self.bucket
    }
  }

  /// Errors returned by WASI key-value compare-and-swap (`wasi:keyvalue/atomics.swap`).
  #[derive(Debug)]
  pub enum CasError {
    StoreError(KvError),
    CasFailed(Cas),
  }

  impl fmt::Display for CasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::StoreError(err) => fmt::Display::fmt(err, f),
        Self::CasFailed(cas) => write!(f, "key-value compare-and-swap conflict for key \"{}\"", cas.key()),
      }
    }
  }

  impl core::error::Error for CasError {}

  impl From<KvError> for CasError {
    fn from(err: KvError) -> Self {
      Self::StoreError(err)
    }
  }

  /// Compare-and-swap handle for a key in a WASI key-value store (`wasi:keyvalue/atomics.cas`).
  pub struct Cas {
    key: String,
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    handle: super::wit::wasi::keyvalue0_2_0_draft2::atomics::Cas,
  }

  impl fmt::Debug for Cas {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("Cas").field("key", &self.key).finish()
    }
  }

  impl Cas {
    /// Creates a new compare-and-swap handle for `key` in `store` (`wasi:keyvalue/atomics.cas.new`).
    pub fn new(store: &Store, key: impl Into<String>) -> Result<Self, KvError> {
      super::imp::kv_cas_new(store, key.into())
    }

    /// Returns the key associated with this compare-and-swap handle.
    pub fn key(&self) -> &str {
      &self.key
    }

    /// Reads the value captured when this CAS handle was created (`wasi:keyvalue/atomics.cas.current`).
    pub fn current(&self) -> Result<Option<Vec<u8>>, KvError> {
      super::imp::kv_cas_current(self)
    }

    /// Reads the captured value as UTF-8 text.
    pub fn current_str(&self) -> Result<Option<String>, KvError> {
      self.current()?.map(|bytes| String::from_utf8(bytes).map_err(|e| KvError::Utf8(e.to_string()))).transpose()
    }

    /// Reads the captured value as a `postcard`-encoded type.
    pub fn current_postcard<T: DeserializeOwned>(&self) -> Result<Option<T>, KvError> {
      self.current()?.map(|bytes| decode(&bytes).map_err(KvError::Codec)).transpose()
    }

    /// Atomically swaps the key to `value` if unchanged since this handle was created (`wasi:keyvalue/atomics.swap`).
    pub fn swap(self, value: &[u8]) -> Result<(), CasError> {
      super::imp::kv_cas_swap(self, value)
    }

    /// Atomically swaps the key to a UTF-8 string value.
    pub fn swap_str(self, value: &str) -> Result<(), CasError> {
      self.swap(value.as_bytes())
    }

    /// Atomically swaps the key to a `postcard`-encoded value.
    pub fn swap_postcard<T: Serialize + ?Sized>(self, value: &T) -> Result<(), CasError> {
      let bytes = encode(value).map_err(KvError::Codec)?;
      self.swap(&bytes)
    }
  }

  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  impl Cas {
    pub(super) fn from_wit(key: String, handle: super::wit::wasi::keyvalue0_2_0_draft2::atomics::Cas) -> Self {
      Self { key, handle }
    }

    pub(super) fn handle(&self) -> &super::wit::wasi::keyvalue0_2_0_draft2::atomics::Cas {
      &self.handle
    }

    pub(super) fn into_parts(self) -> (String, super::wit::wasi::keyvalue0_2_0_draft2::atomics::Cas) {
      (self.key, self.handle)
    }
  }
}

/// WASI runtime configuration (`wasi:config/store@0.2.0-rc.1`) wrapper.
pub mod config {
  use super::*;
  use alloc::format;

  /// Errors returned by WASI runtime configuration lookups.
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum ConfigError {
    Upstream(String),
    Io(String),
    Other(String),
  }

  impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::Upstream(msg) => write!(f, "config upstream error: {msg}"),
        Self::Io(msg) => write!(f, "config I/O error: {msg}"),
        Self::Other(msg) => f.write_str(msg),
      }
    }
  }

  impl core::error::Error for ConfigError {}

  /// Reads a runtime configuration variable by `key`.
  pub fn get(key: &str) -> Result<Option<String>, ConfigError> {
    super::imp::config_get(key)
  }

  /// Reads all runtime configuration variables.
  pub fn get_all() -> Result<Vec<(String, String)>, ConfigError> {
    super::imp::config_get_all()
  }

  /// Reads a runtime configuration variable, returning `default` if absent.
  pub fn get_or(key: &str, default: &str) -> Result<String, ConfigError> {
    Ok(get(key)?.unwrap_or_else(|| String::from(default)))
  }

  /// Reads a required runtime configuration variable, returning an error if absent.
  pub fn get_required(key: &str) -> Result<String, ConfigError> {
    get(key)?.ok_or_else(|| ConfigError::Other(format!("missing required config key \"{key}\"")))
  }
}

/// WASI structured logging (`wasi:logging/logging@0.1.0-draft`) wrapper.
pub mod logging {
  use super::*;

  /// Log severity matching `wasi:logging/logging@0.1.0-draft`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
  pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Critical,
  }

  impl Level {
    pub const fn as_str(self) -> &'static str {
      match self {
        Self::Trace => "trace",
        Self::Debug => "debug",
        Self::Info => "info",
        Self::Warn => "warn",
        Self::Error => "error",
        Self::Critical => "critical",
      }
    }
  }

  impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(self.as_str())
    }
  }

  /// Captured structured log entry (used by native test mocks).
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct LogRecord {
    pub level: Level,
    pub context: String,
    pub message: String,
  }

  /// Emits a structured WASI log record.
  pub fn log(level: Level, context: &str, message: &str) {
    super::imp::logging_log(level, context, message);
  }

  macro_rules! wasi_log_fns {
    ($($name:ident => $level:ident;)*) => {
      $(pub fn $name(context: &str, message: &str) { log(Level::$level, context, message); })*
    };
  }

  wasi_log_fns! {
    trace => Trace;
    debug => Debug;
    info => Info;
    warn => Warn;
    error => Error;
    critical => Critical;
  }
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
mod imp {
  use super::config::ConfigError;
  use super::kv::{Cas, CasError, KeyResponse, KeyValueEntry, KvError, Store};
  use super::logging::Level;
  use super::wit::wasi::config0_2_0_rc_1::store as wit_cfg;
  use super::wit::wasi::keyvalue0_2_0_draft2::{atomics as wit_atomics, batch as wit_batch, store as wit_kv};
  use super::wit::wasi::logging::logging as wit_log;
  use alloc::string::String;
  use alloc::vec::Vec;

  fn map_kv_err(err: wit_kv::Error) -> KvError {
    match err {
      wit_kv::Error::NoSuchStore => KvError::NoSuchStore,
      wit_kv::Error::AccessDenied => KvError::AccessDenied,
      wit_kv::Error::Other(msg) => KvError::Other(msg),
    }
  }

  fn map_cfg_err(err: wit_cfg::Error) -> ConfigError {
    match err {
      wit_cfg::Error::Upstream(msg) => ConfigError::Upstream(msg),
      wit_cfg::Error::Io(msg) => ConfigError::Io(msg),
    }
  }

  pub(super) fn kv_open(name: String) -> Result<Store, KvError> {
    let bucket = wit_kv::open(&name).map_err(map_kv_err)?;
    Ok(Store::from_wit(name, bucket))
  }

  pub(super) fn kv_get(store: &Store, key: &str) -> Result<Option<Vec<u8>>, KvError> {
    store.bucket().get(key).map_err(map_kv_err)
  }

  pub(super) fn kv_set(store: &Store, key: &str, value: &[u8]) -> Result<(), KvError> {
    store.bucket().set(key, value).map_err(map_kv_err)
  }

  pub(super) fn kv_delete(store: &Store, key: &str) -> Result<(), KvError> {
    store.bucket().delete(key).map_err(map_kv_err)
  }

  pub(super) fn kv_exists(store: &Store, key: &str) -> Result<bool, KvError> {
    store.bucket().exists(key).map_err(map_kv_err)
  }

  pub(super) fn kv_list_keys(store: &Store, cursor: Option<&str>) -> Result<KeyResponse, KvError> {
    let resp = store.bucket().list_keys(cursor).map_err(map_kv_err)?;
    Ok(KeyResponse { keys: resp.keys, cursor: resp.cursor })
  }

  pub(super) fn kv_increment(store: &Store, key: &str, delta: i64) -> Result<i64, KvError> {
    wit_atomics::increment(store.bucket(), key, delta).map_err(map_kv_err)
  }

  pub(super) fn kv_cas_new(store: &Store, key: String) -> Result<Cas, KvError> {
    let handle = wit_atomics::Cas::new(store.bucket(), &key).map_err(map_kv_err)?;
    Ok(Cas::from_wit(key, handle))
  }

  pub(super) fn kv_cas_current(cas: &Cas) -> Result<Option<Vec<u8>>, KvError> {
    cas.handle().current().map_err(map_kv_err)
  }

  pub(super) fn kv_cas_swap(cas: Cas, value: &[u8]) -> Result<(), CasError> {
    let (key, handle) = cas.into_parts();
    wit_atomics::swap(handle, value).map_err(|err| match err {
      wit_atomics::CasError::StoreError(e) => CasError::StoreError(map_kv_err(e)),
      wit_atomics::CasError::CasFailed(next) => CasError::CasFailed(Cas::from_wit(key, next)),
    })
  }

  pub(super) fn kv_get_many(store: &Store, keys: &[impl AsRef<str>]) -> Result<Vec<KeyValueEntry>, KvError> {
    let owned: Vec<String> = keys.iter().map(|k| String::from(k.as_ref())).collect();
    wit_batch::get_many(store.bucket(), &owned).map_err(map_kv_err)
  }

  pub(super) fn kv_set_many(store: &Store, entries: &[(impl AsRef<str>, impl AsRef<[u8]>)]) -> Result<(), KvError> {
    let owned: Vec<(String, Vec<u8>)> = entries.iter().map(|(k, v)| (String::from(k.as_ref()), v.as_ref().to_vec())).collect();
    wit_batch::set_many(store.bucket(), &owned).map_err(map_kv_err)
  }

  pub(super) fn kv_delete_many(store: &Store, keys: &[impl AsRef<str>]) -> Result<(), KvError> {
    let owned: Vec<String> = keys.iter().map(|k| String::from(k.as_ref())).collect();
    wit_batch::delete_many(store.bucket(), &owned).map_err(map_kv_err)
  }

  pub(super) fn config_get(key: &str) -> Result<Option<String>, ConfigError> {
    wit_cfg::get(key).map_err(map_cfg_err)
  }

  pub(super) fn config_get_all() -> Result<Vec<(String, String)>, ConfigError> {
    wit_cfg::get_all().map_err(map_cfg_err)
  }

  pub(super) fn logging_log(level: Level, context: &str, message: &str) {
    let wit_level = match level {
      Level::Trace => wit_log::Level::Trace,
      Level::Debug => wit_log::Level::Debug,
      Level::Info => wit_log::Level::Info,
      Level::Warn => wit_log::Level::Warn,
      Level::Error => wit_log::Level::Error,
      Level::Critical => wit_log::Level::Critical,
    };
    wit_log::log(wit_level, context, message);
  }
}

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
mod imp {
  use super::config::ConfigError;
  use super::kv::{Cas, CasError, KeyResponse, KeyValueEntry, KvError, Store};
  use super::logging::Level;
  use alloc::string::String;
  use alloc::vec::Vec;

  const UNSUPPORTED_KV: &str = "wasi:keyvalue requires wasm32 with the `wasi-cloud` feature";
  const UNSUPPORTED_CFG: &str = "wasi:config requires wasm32 with the `wasi-cloud` feature";

  macro_rules! unsupported_kv_stubs {
    ($($fn:ident($($arg:ident: $ty:ty),* $(,)?) -> $ret:ty;)+) => {
      $(pub(super) fn $fn($($arg: $ty),*) -> Result<$ret, KvError> { Err(KvError::Other(String::from(UNSUPPORTED_KV))) })+
    };
  }

  unsupported_kv_stubs! {
    kv_open(_name: String) -> Store;
    kv_get(_store: &Store, _key: &str) -> Option<Vec<u8>>;
    kv_set(_store: &Store, _key: &str, _value: &[u8]) -> ();
    kv_delete(_store: &Store, _key: &str) -> ();
    kv_exists(_store: &Store, _key: &str) -> bool;
    kv_list_keys(_store: &Store, _cursor: Option<&str>) -> KeyResponse;
    kv_increment(_store: &Store, _key: &str, _delta: i64) -> i64;
    kv_cas_new(_store: &Store, _key: String) -> Cas;
    kv_cas_current(_cas: &Cas) -> Option<Vec<u8>>;
    kv_get_many(_store: &Store, _keys: &[impl AsRef<str>]) -> Vec<KeyValueEntry>;
    kv_set_many(_store: &Store, _entries: &[(impl AsRef<str>, impl AsRef<[u8]>)]) -> ();
    kv_delete_many(_store: &Store, _keys: &[impl AsRef<str>]) -> ();
  }

  pub(super) fn kv_cas_swap(_cas: Cas, _value: &[u8]) -> Result<(), CasError> {
    Err(CasError::StoreError(KvError::Other(String::from(UNSUPPORTED_KV))))
  }

  pub(super) fn config_get(_key: &str) -> Result<Option<String>, ConfigError> {
    Err(ConfigError::Other(String::from(UNSUPPORTED_CFG)))
  }
  pub(super) fn config_get_all() -> Result<Vec<(String, String)>, ConfigError> {
    Err(ConfigError::Other(String::from(UNSUPPORTED_CFG)))
  }
  pub(super) fn logging_log(_level: Level, _context: &str, _message: &str) {}
}
