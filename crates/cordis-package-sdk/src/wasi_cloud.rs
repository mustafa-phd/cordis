//! Ergonomic WASI Cloud (`wasi:keyvalue`, `wasi:config`, `wasi:logging`) guest wrappers.
use alloc::{string::String, string::ToString, vec::Vec};
use cordis_package_wasm::wire::codec::{GuestError, decode, encode};
use core::fmt;
use serde::{Serialize, de::DeserializeOwned};
#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  wit_bindgen::generate!({ path: "../cordis-package-wasm/wit/wasi-cloud", world: "wasi-cloud-sdk", generate_all });
}
macro_rules! impl_err {
  ($ty:ty, |$s:ident, $f:ident| $body:expr $(; from $src:ty => $map:expr)?) => {
    impl fmt::Display for $ty { fn fmt(&self, $f: &mut fmt::Formatter<'_>) -> fmt::Result { let $s = self; $body } }
    impl core::error::Error for $ty {}
    $(impl From<$src> for $ty { fn from(err: $src) -> Self { $map(err) } })?
  };
}
macro_rules! impl_wasi_methods {
  ($ty:ty; $($fn:ident($($sig:tt)*) -> $ret:ty { $wasm:expr $(; native: $native:expr)? })*) => {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    impl $ty { $(pub fn $fn($($sig)*) -> $ret { $wasm })* }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    impl $ty { $(#[allow(unused_variables)] pub fn $fn($($sig)*) -> $ret { impl_wasi_methods!(@nat $($native)?) })* }
  };
  (@nat) => { Err(unsup()) };
  (@nat $native:expr) => { $native };
}
macro_rules! impl_named_debug {
  ($($ty:ty => $name:literal, $field:ident;)*) => {
    $(impl fmt::Debug for $ty {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct($name).field(stringify!($field), &self.$field).finish() }
    })*
  };
}
/// WASI key-value (`wasi:keyvalue/{store,atomics,batch}@0.2.0-draft2`) wrapper.
pub mod kv {
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  use super::wit::wasi::keyvalue0_2_0_draft2::{atomics as wit_atomics, batch as wit_batch, store as wit_kv};
  use super::*;
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum KvError {
    NoSuchStore,
    AccessDenied,
    Codec(GuestError),
    #[cfg(feature = "json")]
    Json(String),
    Utf8(String),
    Other(String),
  }
  impl_err!(KvError, |s, f| match s {
    Self::NoSuchStore => f.write_str("no such key-value store"),
    Self::AccessDenied => f.write_str("key-value store access denied"),
    Self::Codec(err) => write!(f, "key-value codec error: {err}"),
    #[cfg(feature = "json")]
    Self::Json(msg) => write!(f, "key-value JSON error: {msg}"),
    Self::Utf8(msg) => write!(f, "key-value UTF-8 error: {msg}"),
    Self::Other(msg) => f.write_str(msg),
  }; from GuestError => Self::Codec);
  #[cfg(feature = "json")]
  impl From<serde_json::Error> for KvError {
    fn from(err: serde_json::Error) -> Self {
      Self::Json(err.to_string())
    }
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn map_err(err: wit_kv::Error) -> KvError {
    match err {
      wit_kv::Error::NoSuchStore => KvError::NoSuchStore,
      wit_kv::Error::AccessDenied => KvError::AccessDenied,
      wit_kv::Error::Other(m) => KvError::Other(m),
    }
  }
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  fn unsup() -> KvError {
    KvError::Other(String::from("wasi:keyvalue requires wasm32 with the `wasi-cloud` feature"))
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
    bucket: wit_kv::Bucket,
  }
  impl_named_debug! { Store => "Store", name; Cas => "Cas", key; }
  impl_wasi_methods! { Store;
    open(identifier: impl Into<String>) -> Result<Self, KvError> { { let name = identifier.into(); wit_kv::open(&name).map(|bucket| Self { name, bucket }).map_err(map_err) } }
    get(&self, key: &str) -> Result<Option<Vec<u8>>, KvError> { self.bucket.get(key).map_err(map_err) }
    set(&self, key: &str, value: &[u8]) -> Result<(), KvError> { self.bucket.set(key, value).map_err(map_err) }
    delete(&self, key: &str) -> Result<(), KvError> { self.bucket.delete(key).map_err(map_err) }
    exists(&self, key: &str) -> Result<bool, KvError> { self.bucket.exists(key).map_err(map_err) }
    list_keys(&self, cursor: Option<&str>) -> Result<KeyResponse, KvError> { self.bucket.list_keys(cursor).map(|r| KeyResponse { keys: r.keys, cursor: r.cursor }).map_err(map_err) }
    increment(&self, key: &str, delta: i64) -> Result<i64, KvError> { wit_atomics::increment(&self.bucket, key, delta).map_err(map_err) }
    get_many(&self, keys: &[impl AsRef<str>]) -> Result<Vec<KeyValueEntry>, KvError> {
      wit_batch::get_many(&self.bucket, &keys.iter().map(|k| String::from(k.as_ref())).collect::<Vec<_>>()).map_err(map_err)
    }
    set_many(&self, entries: &[(impl AsRef<str>, impl AsRef<[u8]>)]) -> Result<(), KvError> {
      wit_batch::set_many(&self.bucket, &entries.iter().map(|(k, v)| (String::from(k.as_ref()), v.as_ref().to_vec())).collect::<Vec<_>>()).map_err(map_err)
    }
    delete_many(&self, keys: &[impl AsRef<str>]) -> Result<(), KvError> { wit_batch::delete_many(&self.bucket, &keys.iter().map(|k| String::from(k.as_ref())).collect::<Vec<_>>()).map_err(map_err) }
  }
  macro_rules! kv_typed_ops {
    (
      $get_str:ident, $get_pc:ident, $get_json:ident, $get_raw:ident;
      $set_str:ident, $set_pc:ident, $set_json:ident, $set_raw:ident,
      [$($amp:tt)?] $me:ident, $set_err:ty; ($($karg:ident : $kty:ty),*)
    ) => {
      pub fn $get_str(&self $(, $karg: $kty)*) -> Result<Option<String>, KvError> {
        self.$get_raw($($karg),*)?.map(|b| String::from_utf8(b).map_err(|e| KvError::Utf8(e.to_string()))).transpose()
      }
      pub fn $get_pc<T: DeserializeOwned>(&self $(, $karg: $kty)*) -> Result<Option<T>, KvError> {
        self.$get_raw($($karg),*)?.map(|b| decode(&b).map_err(KvError::Codec)).transpose()
      }
      #[cfg(feature = "json")]
      pub fn $get_json<T: DeserializeOwned>(&self $(, $karg: $kty)*) -> Result<Option<T>, KvError> {
        self.$get_raw($($karg),*)?.map(|b| serde_json::from_slice(&b).map_err(KvError::from)).transpose()
      }
      pub fn $set_str($($amp)? $me $(, $karg: $kty)*, value: &str) -> Result<(), $set_err> {
        $me.$set_raw($($karg,)* value.as_bytes())
      }
      pub fn $set_pc<T: Serialize + ?Sized>($($amp)? $me $(, $karg: $kty)*, value: &T) -> Result<(), $set_err> {
        $me.$set_raw($($karg,)* &encode(value).map_err(KvError::Codec)?)
      }
      #[cfg(feature = "json")]
      pub fn $set_json<T: Serialize + ?Sized>($($amp)? $me $(, $karg: $kty)*, value: &T) -> Result<(), $set_err> {
        $me.$set_raw($($karg,)* &serde_json::to_vec(value).map_err(KvError::from)?)
      }
    };
  }
  impl Store {
    pub fn open_default() -> Result<Self, KvError> {
      Self::open("")
    }
    pub fn name(&self) -> &str {
      &self.name
    }
    pub fn cas(&self, key: impl Into<String>) -> Result<Cas, KvError> {
      Cas::new(self, key)
    }
    kv_typed_ops!(get_str, get_postcard, get_json, get; set_str, set_postcard, set_json, set, [&] self, KvError; (key: &str));
  }
  #[derive(Debug)]
  pub enum CasError {
    StoreError(KvError),
    CasFailed(Cas),
  }
  impl_err!(CasError, |s, f| match s {
    Self::StoreError(err) => fmt::Display::fmt(err, f),
    Self::CasFailed(cas) => write!(f, "key-value compare-and-swap conflict for key \"{}\"", cas.key()),
  }; from KvError => Self::StoreError);
  pub struct Cas {
    key: String,
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    handle: wit_atomics::Cas,
  }
  impl_wasi_methods! { Cas;
    new(store: &Store, key: impl Into<String>) -> Result<Self, KvError> { { let key = key.into(); wit_atomics::Cas::new(&store.bucket, &key).map(|handle| Self { key, handle }).map_err(map_err) } }
    current(&self) -> Result<Option<Vec<u8>>, KvError> { self.handle.current().map_err(map_err) }
    swap(self, value: &[u8]) -> Result<(), CasError> {
      {
        let Self { key, handle } = self;
        wit_atomics::swap(handle, value).map_err(|err| match err {
          wit_atomics::CasError::StoreError(e) => CasError::StoreError(map_err(e)),
          wit_atomics::CasError::CasFailed(next) => CasError::CasFailed(Self { key, handle: next }),
        })
      }; native: Err(CasError::StoreError(unsup()))
    }
  }
  impl Cas {
    pub fn key(&self) -> &str {
      &self.key
    }
    kv_typed_ops!(current_str, current_postcard, current_json, current; swap_str, swap_postcard, swap_json, swap, [] self, CasError; ());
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
  impl_err!(ConfigError, |s, f| match s {
    Self::Upstream(msg) => write!(f, "config upstream error: {msg}"),
    Self::Io(msg) => write!(f, "config I/O error: {msg}"),
    Self::Other(msg) => f.write_str(msg),
  });
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  use super::wit::wasi::config0_2_0_rc_1::store as wit_cfg;
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn map_err(err: wit_cfg::Error) -> ConfigError {
    match err {
      wit_cfg::Error::Upstream(m) => ConfigError::Upstream(m),
      wit_cfg::Error::Io(m) => ConfigError::Io(m),
    }
  }
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  fn unsup() -> ConfigError {
    ConfigError::Other(String::from("wasi:config requires wasm32 with the `wasi-cloud` feature"))
  }
  macro_rules! cfg_fns {
    ($($fn:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => { $(
      #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
      pub fn $fn($($arg: $ty),*) -> Result<$ret, ConfigError> { wit_cfg::$fn($($arg),*).map_err(map_err) }
      #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
      pub fn $fn($(_: $ty),*) -> Result<$ret, ConfigError> { Err(unsup()) }
    )* };
  }
  cfg_fns! { get(key: &str) -> Option<String>; get_all() -> Vec<(String, String)>; }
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
  macro_rules! define_levels {
    ($($variant:ident => $fn_name:ident, $label:literal;)*) => {
      #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
      pub enum Level { $($variant),* }
      impl Level { pub const fn as_str(self) -> &'static str { match self { $(Self::$variant => $label,)* } } }
      impl fmt::Display for Level { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
      #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
      pub fn log(level: Level, context: &str, message: &str) {
        use super::wit::wasi::logging::logging as wit_log;
        wit_log::log(match level { $(Level::$variant => wit_log::Level::$variant,)* }, context, message);
      }
      #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
      pub fn log(_level: Level, _context: &str, _message: &str) {}
      $(pub fn $fn_name(context: &str, message: &str) { log(Level::$variant, context, message); })*
    };
  }
  define_levels! { Trace => trace, "trace"; Debug => debug, "debug"; Info => info, "info"; Warn => warn, "warn"; Error => error, "error"; Critical => critical, "critical"; }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct LogRecord {
    pub level: Level,
    pub context: String,
    pub message: String,
  }
}
