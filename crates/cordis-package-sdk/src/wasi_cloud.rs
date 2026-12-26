//! Ergonomic WASI Cloud (`wasi:keyvalue`, `wasi:config`, `wasi:logging`) guest wrappers.
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use cordis_package_wasm::wire::codec::{GuestError, decode, encode};
use core::fmt;
use serde::{Serialize, de::DeserializeOwned};

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  wit_bindgen::generate!({ path: "../cordis-package-wasm/wit/wasi-cloud", world: "wasi-cloud-sdk", generate_all });
}

macro_rules! impl_display_err {
  ($ty:ty, |$s:ident, $f:ident| $body:expr) => {
    impl fmt::Display for $ty {
      fn fmt(&self, $f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let $s = self;
        $body
      }
    }
    impl core::error::Error for $ty {}
  };
}

/// WASI key-value (`wasi:keyvalue/{store,atomics,batch}@0.2.0-draft2`) wrapper.
pub mod kv {
  use super::*;
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum KvError {
    NoSuchStore,
    AccessDenied,
    Codec(GuestError),
    Utf8(String),
    Other(String),
  }
  impl_display_err!(KvError, |s, f| match s {
    Self::NoSuchStore => f.write_str("no such key-value store"),
    Self::AccessDenied => f.write_str("key-value store access denied"),
    Self::Codec(err) => write!(f, "key-value codec error: {err}"),
    Self::Utf8(msg) => write!(f, "key-value UTF-8 error: {msg}"),
    Self::Other(msg) => f.write_str(msg),
  });
  impl From<GuestError> for KvError {
    fn from(err: GuestError) -> Self {
      Self::Codec(err)
    }
  }
  pub type KeyValueEntry = (String, Option<Vec<u8>>);
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct KeyResponse {
    pub keys: Vec<String>,
    pub cursor: Option<String>,
  }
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
  macro_rules! store_delegate {
    ($($fn:ident($($arg:ident: $ty:ty),*) -> $ret:ty => $imp:ident;)*) => {
      $(pub fn $fn(&self, $($arg: $ty),*) -> Result<$ret, KvError> { super::imp::$imp(self, $($arg),*) })*
    };
  }
  fn decode_opt_str(val: Option<Vec<u8>>) -> Result<Option<String>, KvError> {
    val.map(|b| String::from_utf8(b).map_err(|e| KvError::Utf8(e.to_string()))).transpose()
  }
  fn decode_opt_postcard<T: DeserializeOwned>(val: Option<Vec<u8>>) -> Result<Option<T>, KvError> {
    val.map(|b| decode(&b).map_err(KvError::Codec)).transpose()
  }
  impl Store {
    store_delegate! {
      get(key: &str) -> Option<Vec<u8>> => kv_get;
      set(key: &str, value: &[u8]) -> () => kv_set;
      delete(key: &str) -> () => kv_delete;
      exists(key: &str) -> bool => kv_exists;
      list_keys(cursor: Option<&str>) -> KeyResponse => kv_list_keys;
      increment(key: &str, delta: i64) -> i64 => kv_increment;
      get_many(keys: &[impl AsRef<str>]) -> Vec<KeyValueEntry> => kv_get_many;
      set_many(entries: &[(impl AsRef<str>, impl AsRef<[u8]>)]) -> () => kv_set_many;
      delete_many(keys: &[impl AsRef<str>]) -> () => kv_delete_many;
    }
    pub fn open_default() -> Result<Self, KvError> {
      Self::open("")
    }

    pub fn open(identifier: impl Into<String>) -> Result<Self, KvError> {
      super::imp::kv_open(identifier.into())
    }

    pub fn name(&self) -> &str {
      &self.name
    }

    pub fn get_str(&self, key: &str) -> Result<Option<String>, KvError> {
      decode_opt_str(self.get(key)?)
    }

    pub fn set_str(&self, key: &str, value: &str) -> Result<(), KvError> {
      self.set(key, value.as_bytes())
    }

    pub fn get_postcard<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, KvError> {
      decode_opt_postcard(self.get(key)?)
    }

    pub fn set_postcard<T: Serialize + ?Sized>(&self, key: &str, value: &T) -> Result<(), KvError> {
      self.set(key, &encode(value)?)
    }

    pub fn cas(&self, key: impl Into<String>) -> Result<Cas, KvError> {
      Cas::new(self, key)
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
  #[derive(Debug)]
  pub enum CasError {
    StoreError(KvError),
    CasFailed(Cas),
  }
  impl_display_err!(CasError, |s, f| match s {
    Self::StoreError(err) => fmt::Display::fmt(err, f),
    Self::CasFailed(cas) => write!(f, "key-value compare-and-swap conflict for key \"{}\"", cas.key()),
  });
  impl From<KvError> for CasError {
    fn from(err: KvError) -> Self {
      Self::StoreError(err)
    }
  }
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
    pub fn new(store: &Store, key: impl Into<String>) -> Result<Self, KvError> {
      super::imp::kv_cas_new(store, key.into())
    }

    pub fn key(&self) -> &str {
      &self.key
    }

    pub fn current(&self) -> Result<Option<Vec<u8>>, KvError> {
      super::imp::kv_cas_current(self)
    }

    pub fn current_str(&self) -> Result<Option<String>, KvError> {
      decode_opt_str(self.current()?)
    }

    pub fn current_postcard<T: DeserializeOwned>(&self) -> Result<Option<T>, KvError> {
      decode_opt_postcard(self.current()?)
    }

    pub fn swap(self, value: &[u8]) -> Result<(), CasError> {
      super::imp::kv_cas_swap(self, value)
    }

    pub fn swap_str(self, value: &str) -> Result<(), CasError> {
      self.swap(value.as_bytes())
    }

    pub fn swap_postcard<T: Serialize + ?Sized>(self, value: &T) -> Result<(), CasError> {
      self.swap(&encode(value).map_err(KvError::Codec)?)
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
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum ConfigError {
    Upstream(String),
    Io(String),
    Other(String),
  }
  impl_display_err!(ConfigError, |s, f| match s {
    Self::Upstream(msg) => write!(f, "config upstream error: {msg}"),
    Self::Io(msg) => write!(f, "config I/O error: {msg}"),
    Self::Other(msg) => f.write_str(msg),
  });
  pub fn get(key: &str) -> Result<Option<String>, ConfigError> {
    super::imp::config_get(key)
  }

  pub fn get_all() -> Result<Vec<(String, String)>, ConfigError> {
    super::imp::config_get_all()
  }

  pub fn get_or(key: &str, default: &str) -> Result<String, ConfigError> {
    Ok(get(key)?.unwrap_or_else(|| String::from(default)))
  }

  pub fn get_required(key: &str) -> Result<String, ConfigError> {
    get(key)?.ok_or_else(|| ConfigError::Other(format!("missing required config key \"{key}\"")))
  }
}

/// WASI structured logging (`wasi:logging/logging@0.1.0-draft`) wrapper.
pub mod logging {
  use super::*;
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
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct LogRecord {
    pub level: Level,
    pub context: String,
    pub message: String,
  }
  pub fn log(level: Level, context: &str, message: &str) {
    super::imp::logging_log(level, context, message);
  }
  macro_rules! wasi_log_fns {
    ($($name:ident => $level:ident;)*) => {
      $(
        pub fn $name(context: &str, message: &str) {
          log(Level::$level, context, message);
        }
      )*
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
  use alloc::{string::String, vec::Vec};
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
    wit_kv::open(&name).map(|b| Store::from_wit(name, b)).map_err(map_kv_err)
  }

  pub(super) fn kv_list_keys(store: &Store, cursor: Option<&str>) -> Result<KeyResponse, KvError> {
    let r = store.bucket().list_keys(cursor).map_err(map_kv_err)?;
    Ok(KeyResponse { keys: r.keys, cursor: r.cursor })
  }

  pub(super) fn kv_increment(store: &Store, key: &str, delta: i64) -> Result<i64, KvError> {
    wit_atomics::increment(store.bucket(), key, delta).map_err(map_kv_err)
  }

  pub(super) fn kv_cas_new(store: &Store, key: String) -> Result<Cas, KvError> {
    wit_atomics::Cas::new(store.bucket(), &key).map(|h| Cas::from_wit(key, h)).map_err(map_kv_err)
  }

  pub(super) fn kv_cas_current(cas: &Cas) -> Result<Option<Vec<u8>>, KvError> {
    cas.handle().current().map_err(map_kv_err)
  }

  fn collect_keys(keys: &[impl AsRef<str>]) -> Vec<String> {
    keys.iter().map(|k| String::from(k.as_ref())).collect()
  }

  pub(super) fn kv_get_many(store: &Store, keys: &[impl AsRef<str>]) -> Result<Vec<KeyValueEntry>, KvError> {
    wit_batch::get_many(store.bucket(), &collect_keys(keys)).map_err(map_kv_err)
  }

  pub(super) fn kv_set_many(store: &Store, entries: &[(impl AsRef<str>, impl AsRef<[u8]>)]) -> Result<(), KvError> {
    let owned: Vec<(String, Vec<u8>)> = entries.iter().map(|(k, v)| (String::from(k.as_ref()), v.as_ref().to_vec())).collect();
    wit_batch::set_many(store.bucket(), &owned).map_err(map_kv_err)
  }

  pub(super) fn kv_delete_many(store: &Store, keys: &[impl AsRef<str>]) -> Result<(), KvError> {
    wit_batch::delete_many(store.bucket(), &collect_keys(keys)).map_err(map_kv_err)
  }

  pub(super) fn config_get(key: &str) -> Result<Option<String>, ConfigError> {
    wit_cfg::get(key).map_err(map_cfg_err)
  }

  pub(super) fn config_get_all() -> Result<Vec<(String, String)>, ConfigError> {
    wit_cfg::get_all().map_err(map_cfg_err)
  }
  macro_rules! bucket_calls {
    ($($fn:ident($($arg:ident: $ty:ty),*) -> $ret:ty => $method:ident;)*) => {
      $(
        pub(super) fn $fn(store: &Store, $($arg: $ty),*) -> Result<$ret, KvError> {
          store.bucket().$method($($arg),*).map_err(map_kv_err)
        }
      )*
    };
  }
  bucket_calls! {
    kv_get(key: &str) -> Option<Vec<u8>> => get;
    kv_set(key: &str, value: &[u8]) -> () => set;
    kv_delete(key: &str) -> () => delete;
    kv_exists(key: &str) -> bool => exists;
  }
  pub(super) fn kv_cas_swap(cas: Cas, value: &[u8]) -> Result<(), CasError> {
    let (key, handle) = cas.into_parts();
    wit_atomics::swap(handle, value).map_err(|err| match err {
      wit_atomics::CasError::StoreError(e) => CasError::StoreError(map_kv_err(e)),
      wit_atomics::CasError::CasFailed(next) => CasError::CasFailed(Cas::from_wit(key, next)),
    })
  }
  pub(super) fn logging_log(level: Level, context: &str, message: &str) {
    let l = match level {
      Level::Trace => wit_log::Level::Trace,
      Level::Debug => wit_log::Level::Debug,
      Level::Info => wit_log::Level::Info,
      Level::Warn => wit_log::Level::Warn,
      Level::Error => wit_log::Level::Error,
      Level::Critical => wit_log::Level::Critical,
    };
    wit_log::log(l, context, message);
  }
}

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
mod imp {
  use super::config::ConfigError;
  use super::kv::{Cas, CasError, KeyResponse, KeyValueEntry, KvError, Store};
  use super::logging::Level;
  use alloc::{string::String, vec::Vec};
  fn unsup_kv() -> KvError {
    KvError::Other(String::from("wasi:keyvalue requires wasm32 with the `wasi-cloud` feature"))
  }

  fn unsup_cfg() -> ConfigError {
    ConfigError::Other(String::from("wasi:config requires wasm32 with the `wasi-cloud` feature"))
  }

  pub(super) fn logging_log(_level: Level, _context: &str, _message: &str) {}
  macro_rules! stubs {
    ($($fn:ident($($arg:ident: $ty:ty),*) -> Result<$ret:ty, $err_ty:ty> => $err:expr;)+) => {
      $(pub(super) fn $fn($($arg: $ty),*) -> Result<$ret, $err_ty> { Err($err) })+
    };
  }
  stubs! {
    kv_open(_n: String) -> Result<Store, KvError> => unsup_kv();
    kv_get(_s: &Store, _k: &str) -> Result<Option<Vec<u8>>, KvError> => unsup_kv();
    kv_set(_s: &Store, _k: &str, _v: &[u8]) -> Result<(), KvError> => unsup_kv();
    kv_delete(_s: &Store, _k: &str) -> Result<(), KvError> => unsup_kv();
    kv_exists(_s: &Store, _k: &str) -> Result<bool, KvError> => unsup_kv();
    kv_list_keys(_s: &Store, _c: Option<&str>) -> Result<KeyResponse, KvError> => unsup_kv();
    kv_increment(_s: &Store, _k: &str, _d: i64) -> Result<i64, KvError> => unsup_kv();
    kv_cas_new(_s: &Store, _k: String) -> Result<Cas, KvError> => unsup_kv();
    kv_cas_current(_c: &Cas) -> Result<Option<Vec<u8>>, KvError> => unsup_kv();
    kv_get_many(_s: &Store, _k: &[impl AsRef<str>]) -> Result<Vec<KeyValueEntry>, KvError> => unsup_kv();
    kv_set_many(_s: &Store, _e: &[(impl AsRef<str>, impl AsRef<[u8]>)]) -> Result<(), KvError> => unsup_kv();
    kv_delete_many(_s: &Store, _k: &[impl AsRef<str>]) -> Result<(), KvError> => unsup_kv();
    kv_cas_swap(_c: Cas, _v: &[u8]) -> Result<(), CasError> => CasError::StoreError(unsup_kv());
    config_get(_k: &str) -> Result<Option<String>, ConfigError> => unsup_cfg();
    config_get_all() -> Result<Vec<(String, String)>, ConfigError> => unsup_cfg();
  }
}
