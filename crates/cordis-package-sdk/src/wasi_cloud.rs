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
    world: "wasi-cloud",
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

  #[cfg(all(not(target_arch = "wasm32"), feature = "std"))]
  impl Store {
    pub(super) fn from_name(name: String) -> Self {
      Self { name }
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
  use super::kv::{KeyResponse, KeyValueEntry, KvError, Store};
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

#[cfg(all(not(target_arch = "wasm32"), feature = "std"))]
mod imp {
  use super::config::ConfigError;
  use super::kv::{KeyResponse, KeyValueEntry, KvError, Store};
  use super::logging::{Level, LogRecord};
  use alloc::collections::{BTreeMap, BTreeSet};
  use alloc::format;
  use alloc::string::{String, ToString};
  use alloc::vec::Vec;
  use core::cell::RefCell;

  /// In-memory WASI Cloud environment for native host unit testing.
  #[derive(Debug, Clone)]
  pub struct CloudMock {
    stores: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    denied_stores: BTreeSet<String>,
    auto_create_stores: bool,
    kv_page_size: Option<usize>,
    config: BTreeMap<String, String>,
    config_error: Option<ConfigError>,
    logs: Vec<LogRecord>,
  }

  impl Default for CloudMock {
    fn default() -> Self {
      Self { stores: BTreeMap::new(), denied_stores: BTreeSet::new(), auto_create_stores: true, kv_page_size: None, config: BTreeMap::new(), config_error: None, logs: Vec::new() }
    }
  }

  impl CloudMock {
    pub fn new() -> Self {
      Self::default()
    }

    /// Pre-creates a named KV store (use `""` for the default store).
    pub fn with_store(mut self, name: impl Into<String>) -> Self {
      self.stores.entry(name.into()).or_default();
      self
    }

    /// Disables automatic store creation so unknown store names return [`KvError::NoSuchStore`].
    pub fn strict_stores(mut self) -> Self {
      self.auto_create_stores = false;
      self
    }

    /// Marks `name` as returning [`KvError::AccessDenied`] on open.
    pub fn deny_store(mut self, name: impl Into<String>) -> Self {
      self.denied_stores.insert(name.into());
      self
    }

    /// Sets the page size used by `Store::list_keys` cursor pagination.
    pub fn with_kv_page_size(mut self, page_size: usize) -> Self {
      self.kv_page_size = Some(page_size.max(1));
      self
    }

    /// Inserts a pre-populated KV entry.
    pub fn with_kv(mut self, store: impl Into<String>, key: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
      self.stores.entry(store.into()).or_default().insert(key.into(), value.into());
      self
    }

    /// Inserts a runtime configuration variable.
    pub fn with_config(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
      self.config.insert(key.into(), value.into());
      self
    }

    /// Forces all `config::get` / `config::get_all` calls to return `err`.
    pub fn with_config_error(mut self, err: ConfigError) -> Self {
      self.config_error = Some(err);
      self
    }

    /// Inspects a stored KV value after running a test closure.
    pub fn kv_entry(&self, store: &str, key: &str) -> Option<&[u8]> {
      self.stores.get(store)?.get(key).map(Vec::as_slice)
    }

    /// Returns all captured log records in emission order.
    pub fn logs(&self) -> &[LogRecord] {
      &self.logs
    }
  }

  std::thread_local! {
    static CLOUD_MOCK: RefCell<Option<CloudMock>> = const { RefCell::new(None) };
  }

  struct RestoreCloudMock(Option<CloudMock>);
  impl Drop for RestoreCloudMock {
    fn drop(&mut self) {
      CLOUD_MOCK.with(|cell| {
        *cell.borrow_mut() = self.0.take();
      });
    }
  }

  /// Runs `f` with `mock` installed as the thread-local WASI Cloud backend, returning `(result, updated_mock)`.
  pub fn with_cloud_mock<R>(mock: CloudMock, f: impl FnOnce() -> R) -> (R, CloudMock) {
    let prev = CLOUD_MOCK.with(|cell| cell.borrow_mut().replace(mock));
    let mut guard = RestoreCloudMock(prev);
    let out = f();
    let final_mock = CLOUD_MOCK.with(|cell| cell.borrow_mut().take()).unwrap_or_default();
    CLOUD_MOCK.with(|cell| {
      *cell.borrow_mut() = guard.0.take();
    });
    (out, final_mock)
  }

  fn with_mock_mut<R>(f: impl FnOnce(&mut CloudMock) -> Result<R, KvError>) -> Result<R, KvError> {
    CLOUD_MOCK.with(|cell| {
      let mut borrow = cell.borrow_mut();
      let Some(mock) = borrow.as_mut() else {
        return Err(KvError::Other(String::from("wasi:keyvalue is only available on wasm32 with `wasi-cloud` or inside `with_cloud_mock`")));
      };
      f(mock)
    })
  }

  pub(super) fn kv_open(name: String) -> Result<Store, KvError> {
    with_mock_mut(|mock| {
      if mock.denied_stores.contains(&name) {
        return Err(KvError::AccessDenied);
      }
      if !mock.stores.contains_key(&name) {
        if mock.auto_create_stores {
          mock.stores.insert(name.clone(), BTreeMap::new());
        } else {
          return Err(KvError::NoSuchStore);
        }
      }
      Ok(Store::from_name(name))
    })
  }

  pub(super) fn kv_get(store: &Store, key: &str) -> Result<Option<Vec<u8>>, KvError> {
    with_mock_mut(|mock| {
      let bucket = mock.stores.get(store.name()).ok_or(KvError::NoSuchStore)?;
      Ok(bucket.get(key).cloned())
    })
  }

  pub(super) fn kv_set(store: &Store, key: &str, value: &[u8]) -> Result<(), KvError> {
    with_mock_mut(|mock| {
      let bucket = mock.stores.get_mut(store.name()).ok_or(KvError::NoSuchStore)?;
      bucket.insert(String::from(key), value.to_vec());
      Ok(())
    })
  }

  pub(super) fn kv_delete(store: &Store, key: &str) -> Result<(), KvError> {
    with_mock_mut(|mock| {
      let bucket = mock.stores.get_mut(store.name()).ok_or(KvError::NoSuchStore)?;
      bucket.remove(key);
      Ok(())
    })
  }

  pub(super) fn kv_exists(store: &Store, key: &str) -> Result<bool, KvError> {
    with_mock_mut(|mock| {
      let bucket = mock.stores.get(store.name()).ok_or(KvError::NoSuchStore)?;
      Ok(bucket.contains_key(key))
    })
  }

  pub(super) fn kv_list_keys(store: &Store, cursor: Option<&str>) -> Result<KeyResponse, KvError> {
    with_mock_mut(|mock| {
      let bucket = mock.stores.get(store.name()).ok_or(KvError::NoSuchStore)?;
      let start: usize = match cursor {
        None => 0,
        Some(raw) => raw.parse::<usize>().map_err(|_| KvError::Other(format!("invalid cursor \"{raw}\"")))?,
      };
      let all_keys: Vec<String> = bucket.keys().cloned().collect();
      if start >= all_keys.len() {
        return Ok(KeyResponse { keys: Vec::new(), cursor: None });
      }
      let end = match mock.kv_page_size {
        Some(limit) => start.saturating_add(limit).min(all_keys.len()),
        None => all_keys.len(),
      };
      let next_cursor = (end < all_keys.len()).then(|| end.to_string());
      Ok(KeyResponse { keys: all_keys[start..end].to_vec(), cursor: next_cursor })
    })
  }

  pub(super) fn kv_increment(store: &Store, key: &str, delta: i64) -> Result<i64, KvError> {
    with_mock_mut(|mock| {
      let bucket = mock.stores.get_mut(store.name()).ok_or(KvError::NoSuchStore)?;
      let current = match bucket.get(key) {
        None => 0i64,
        Some(bytes) => {
          let s = core::str::from_utf8(bytes).map_err(|e| KvError::Other(format!("non-utf8 counter value: {e}")))?;
          s.parse::<i64>().map_err(|e| KvError::Other(format!("non-integer counter value: {e}")))?
        }
      };
      let next = current.checked_add(delta).ok_or_else(|| KvError::Other(String::from("counter integer overflow")))?;
      bucket.insert(String::from(key), next.to_string().into_bytes());
      Ok(next)
    })
  }

  pub(super) fn kv_get_many(store: &Store, keys: &[impl AsRef<str>]) -> Result<Vec<KeyValueEntry>, KvError> {
    with_mock_mut(|mock| {
      let bucket = mock.stores.get(store.name()).ok_or(KvError::NoSuchStore)?;
      Ok(keys.iter().map(|k| (String::from(k.as_ref()), bucket.get(k.as_ref()).cloned())).collect())
    })
  }

  pub(super) fn kv_set_many(store: &Store, entries: &[(impl AsRef<str>, impl AsRef<[u8]>)]) -> Result<(), KvError> {
    with_mock_mut(|mock| {
      let bucket = mock.stores.get_mut(store.name()).ok_or(KvError::NoSuchStore)?;
      for (k, v) in entries {
        bucket.insert(String::from(k.as_ref()), v.as_ref().to_vec());
      }
      Ok(())
    })
  }

  pub(super) fn kv_delete_many(store: &Store, keys: &[impl AsRef<str>]) -> Result<(), KvError> {
    with_mock_mut(|mock| {
      let bucket = mock.stores.get_mut(store.name()).ok_or(KvError::NoSuchStore)?;
      for k in keys {
        bucket.remove(k.as_ref());
      }
      Ok(())
    })
  }

  pub(super) fn config_get(key: &str) -> Result<Option<String>, ConfigError> {
    CLOUD_MOCK.with(|cell| {
      let borrow = cell.borrow();
      let Some(mock) = borrow.as_ref() else {
        return Err(ConfigError::Other(String::from("wasi:config is only available on wasm32 with `wasi-cloud` or inside `with_cloud_mock`")));
      };
      if let Some(err) = &mock.config_error {
        return Err(err.clone());
      }
      Ok(mock.config.get(key).cloned())
    })
  }

  pub(super) fn config_get_all() -> Result<Vec<(String, String)>, ConfigError> {
    CLOUD_MOCK.with(|cell| {
      let borrow = cell.borrow();
      let Some(mock) = borrow.as_ref() else {
        return Err(ConfigError::Other(String::from("wasi:config is only available on wasm32 with `wasi-cloud` or inside `with_cloud_mock`")));
      };
      if let Some(err) = &mock.config_error {
        return Err(err.clone());
      }
      Ok(mock.config.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
    })
  }

  pub(super) fn logging_log(level: Level, context: &str, message: &str) {
    CLOUD_MOCK.with(|cell| {
      if let Some(mock) = cell.borrow_mut().as_mut() {
        mock.logs.push(LogRecord { level, context: String::from(context), message: String::from(message) });
      }
    });
  }
}

#[cfg(not(any(all(target_arch = "wasm32", feature = "wasi-cloud"), all(not(target_arch = "wasm32"), feature = "std"))))]
mod imp {
  use super::config::ConfigError;
  use super::kv::{KeyResponse, KeyValueEntry, KvError, Store};
  use super::logging::Level;
  use alloc::string::String;
  use alloc::vec::Vec;

  const UNSUPPORTED_KV: &str = "wasi:keyvalue requires wasm32 with the `wasi-cloud` feature";
  const UNSUPPORTED_CFG: &str = "wasi:config requires wasm32 with the `wasi-cloud` feature";

  pub(super) fn kv_open(_name: String) -> Result<Store, KvError> {
    Err(KvError::Other(String::from(UNSUPPORTED_KV)))
  }
  pub(super) fn kv_get(_store: &Store, _key: &str) -> Result<Option<Vec<u8>>, KvError> {
    Err(KvError::Other(String::from(UNSUPPORTED_KV)))
  }
  pub(super) fn kv_set(_store: &Store, _key: &str, _value: &[u8]) -> Result<(), KvError> {
    Err(KvError::Other(String::from(UNSUPPORTED_KV)))
  }
  pub(super) fn kv_delete(_store: &Store, _key: &str) -> Result<(), KvError> {
    Err(KvError::Other(String::from(UNSUPPORTED_KV)))
  }
  pub(super) fn kv_exists(_store: &Store, _key: &str) -> Result<bool, KvError> {
    Err(KvError::Other(String::from(UNSUPPORTED_KV)))
  }
  pub(super) fn kv_list_keys(_store: &Store, _cursor: Option<&str>) -> Result<KeyResponse, KvError> {
    Err(KvError::Other(String::from(UNSUPPORTED_KV)))
  }
  pub(super) fn kv_increment(_store: &Store, _key: &str, _delta: i64) -> Result<i64, KvError> {
    Err(KvError::Other(String::from(UNSUPPORTED_KV)))
  }
  pub(super) fn kv_get_many(_store: &Store, _keys: &[impl AsRef<str>]) -> Result<Vec<KeyValueEntry>, KvError> {
    Err(KvError::Other(String::from(UNSUPPORTED_KV)))
  }
  pub(super) fn kv_set_many(_store: &Store, _entries: &[(impl AsRef<str>, impl AsRef<[u8]>)]) -> Result<(), KvError> {
    Err(KvError::Other(String::from(UNSUPPORTED_KV)))
  }
  pub(super) fn kv_delete_many(_store: &Store, _keys: &[impl AsRef<str>]) -> Result<(), KvError> {
    Err(KvError::Other(String::from(UNSUPPORTED_KV)))
  }
  pub(super) fn config_get(_key: &str) -> Result<Option<String>, ConfigError> {
    Err(ConfigError::Other(String::from(UNSUPPORTED_CFG)))
  }
  pub(super) fn config_get_all() -> Result<Vec<(String, String)>, ConfigError> {
    Err(ConfigError::Other(String::from(UNSUPPORTED_CFG)))
  }
  pub(super) fn logging_log(_level: Level, _context: &str, _message: &str) {}
}

#[cfg(all(not(target_arch = "wasm32"), feature = "std"))]
pub use imp::{CloudMock, with_cloud_mock};
