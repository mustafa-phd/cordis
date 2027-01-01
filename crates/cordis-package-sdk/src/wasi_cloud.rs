//! Ergonomic WASI Cloud (`wasi:keyvalue`, `wasi:config`, `wasi:logging`, `wasi:blobstore`, `wasi:messaging`, `cordis:sql`) guest wrappers.
use alloc::{string::String, string::ToString, vec::Vec};
use cordis_package_wasm::wire::codec::{GuestError, decode, encode};
use core::fmt;
use serde::{Serialize, de::DeserializeOwned};
#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  wit_bindgen::generate!({
    path: "../cordis-package-wasm/wit/wasi-cloud",
    world: "wasi-cloud-sdk",
    generate_all,
    ownership: Borrowing { duplicate_if_necessary: true },
  });
  #[doc(hidden)]
  pub mod messaging_handler {
    wit_bindgen::generate!({
      path: "../cordis-package-wasm/wit/wasi-cloud",
      world: "wasi-messaging-handler",
      ownership: Borrowing { duplicate_if_necessary: true },
      pub_export_macro: true,
      export_macro_name: "export_wasi_messaging_handler",
      with: {
        "wasi:messaging/types@0.2.0-draft": crate::wasi_cloud::wit::wasi::messaging::types,
        "wasi:messaging/producer@0.2.0-draft": crate::wasi_cloud::wit::wasi::messaging::producer,
        "wasi:messaging/request-reply@0.2.0-draft": crate::wasi_cloud::wit::wasi::messaging::request_reply,
      },
    });
  }
}
macro_rules! impl_err {
  ($ty:ty, |$s:ident, $f:ident| $body:expr $(; from $src:ty => $map:expr)?) => {
    impl fmt::Display for $ty { fn fmt(&self, $f: &mut fmt::Formatter<'_>) -> fmt::Result { let $s = self; $body } }
    impl core::error::Error for $ty {}
    $(impl From<$src> for $ty { fn from(err: $src) -> Self { $map(err) } })?
  };
}
macro_rules! impl_wasi_methods {
  ($ty:ty; $($fn:ident($($sig:tt)*) $(-> $ret:ty)? { $wasm:expr $(; native: $native:expr)? })*) => {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    impl $ty { $(pub fn $fn($($sig)*) $(-> $ret)? { $wasm })* }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    impl $ty { $(#[allow(unused_variables)] pub fn $fn($($sig)*) $(-> $ret)? { impl_wasi_methods!(@nat $($native)?) })* }
  };
  (@nat) => { Err(unsup()) };
  (@nat $native:expr) => { $native };
}
macro_rules! impl_wasi_fns {
  ($($fn:ident($($sig:tt)*) $(-> $ret:ty)? { $wasm:expr $(; native: $native:expr)? })*) => { $(
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    pub fn $fn($($sig)*) $(-> $ret)? { $wasm }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    #[allow(unused_variables)]
    pub fn $fn($($sig)*) $(-> $ret)? { impl_wasi_methods!(@nat $($native)?) }
  )* };
}
macro_rules! impl_named_debug {
  ($($ty:ty => $name:literal $(, $field:ident)?;)*) => {
    $(impl fmt::Debug for $ty {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct($name);
        $(s.field(stringify!($field), &self.$field);)?
        impl_named_debug!(@finish s $(, $field)?)
      }
    })*
  };
  (@finish $s:ident) => { $s.finish_non_exhaustive() };
  (@finish $s:ident, $field:ident) => { $s.finish() };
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
      {
        let refs: Vec<&str> = keys.iter().map(AsRef::as_ref).collect();
        wit_batch::get_many(&self.bucket, &refs).map_err(map_err)
      }
    }
    set_many(&self, entries: &[(impl AsRef<str>, impl AsRef<[u8]>)]) -> Result<(), KvError> {
      {
        let pairs: Vec<(&str, &[u8])> = entries.iter().map(|(k, v)| (k.as_ref(), v.as_ref())).collect();
        wit_batch::set_many(&self.bucket, &pairs).map_err(map_err)
      }
    }
    delete_many(&self, keys: &[impl AsRef<str>]) -> Result<(), KvError> {
      {
        let refs: Vec<&str> = keys.iter().map(AsRef::as_ref).collect();
        wit_batch::delete_many(&self.bucket, &refs).map_err(map_err)
      }
    }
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
  impl_wasi_fns! {
    get(key: &str) -> Result<Option<String>, ConfigError> { wit_cfg::get(key).map_err(map_err) }
    get_all() -> Result<Vec<(String, String)>, ConfigError> { wit_cfg::get_all().map_err(map_err) }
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
  pub fn log_fmt(level: Level, context: &str, args: fmt::Arguments<'_>) {
    match args.as_str() {
      Some(msg) => log(level, context, msg),
      None => log(level, context, &alloc::fmt::format(args)),
    }
  }
  #[macro_export]
  macro_rules! wasi_log {
    (@level trace) => { $crate::wasi_cloud::logging::Level::Trace };
    (@level debug) => { $crate::wasi_cloud::logging::Level::Debug };
    (@level info) => { $crate::wasi_cloud::logging::Level::Info };
    (@level warn) => { $crate::wasi_cloud::logging::Level::Warn };
    (@level error) => { $crate::wasi_cloud::logging::Level::Error };
    (@level critical) => { $crate::wasi_cloud::logging::Level::Critical };
    (@level $level:expr) => { $level };
    ($level:tt, $ctx:expr, $($arg:tt)+) => { $crate::wasi_cloud::logging::log_fmt($crate::wasi_log!(@level $level), $ctx, ::core::format_args!($($arg)+)) };
    ($level:expr, $ctx:expr, $($arg:tt)+) => { $crate::wasi_cloud::logging::log_fmt($level, $ctx, ::core::format_args!($($arg)+)) };
  }
}
/// WASI OpenTelemetry tracing (`wasi:otel/tracing@0.2.0-rc.2`) wrapper.
pub mod tracing {
  use super::*;
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
  pub struct Datetime {
    pub seconds: u64,
    pub nanoseconds: u32,
  }
  impl Datetime {
    pub const fn new(seconds: u64, nanoseconds: u32) -> Self {
      Self { seconds, nanoseconds }
    }
    pub const fn from_unix_nanos(nanos: u64) -> Self {
      Self { seconds: nanos / 1_000_000_000, nanoseconds: (nanos % 1_000_000_000) as u32 }
    }
    pub const fn to_unix_nanos(self) -> u64 {
      self.seconds.saturating_mul(1_000_000_000).saturating_add(self.nanoseconds as u64)
    }
    /// Reads the current wall-clock timestamp (`wasi:clocks/wall-clock@0.2.0::now` on `wasm32`).
    pub fn now() -> Self {
      wall_clock_now()
    }
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn wall_clock_now() -> Datetime {
    let dt = wit::wasi::clocks::wall_clock::now();
    Datetime { seconds: dt.seconds, nanoseconds: dt.nanoseconds }
  }
  #[cfg(all(not(all(target_arch = "wasm32", feature = "wasi-cloud")), feature = "std"))]
  fn wall_clock_now() -> Datetime {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or_else(|_| Datetime::default(), |d| Datetime::new(d.as_secs(), d.subsec_nanos()))
  }
  #[cfg(all(not(all(target_arch = "wasm32", feature = "wasi-cloud")), not(feature = "std")))]
  fn wall_clock_now() -> Datetime {
    Datetime::default()
  }
  fn encode_json_string(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for ch in s.chars() {
      match ch {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\x08' => out.push_str("\\b"),
        '\x0c' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        c if (c as u32) < 0x20 => {
          let b = c as u8;
          out.push_str("\\u00");
          out.push(HEX[(b >> 4) as usize] as char);
          out.push(HEX[(b & 0x0f) as usize] as char);
        }
        c => out.push(c),
      }
    }
    out.push('"');
    out
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct KeyValue {
    pub key: String,
    /// Value serialized as a JSON string per `wasi:otel/types@0.2.0-rc.2`.
    pub value: String,
  }
  impl KeyValue {
    /// Creates a string attribute with `value` JSON-encoded per `wasi:otel/types@0.2.0-rc.2`.
    pub fn new(key: impl Into<String>, value: impl AsRef<str>) -> Self {
      Self { key: key.into(), value: encode_json_string(value.as_ref()) }
    }
    /// Creates an attribute from a pre-encoded JSON value string.
    pub fn from_json(key: impl Into<String>, raw_json: impl Into<String>) -> Self {
      Self { key: key.into(), value: raw_json.into() }
    }
    /// Creates a JSON boolean attribute.
    pub fn bool(key: impl Into<String>, value: bool) -> Self {
      Self { key: key.into(), value: String::from(if value { "true" } else { "false" }) }
    }
    /// Creates a JSON integer attribute.
    pub fn i64(key: impl Into<String>, value: i64) -> Self {
      Self { key: key.into(), value: value.to_string() }
    }
    /// Creates a JSON number attribute (non-finite floats encode as `"null"`).
    pub fn f64(key: impl Into<String>, value: f64) -> Self {
      Self { key: key.into(), value: if value.is_finite() { value.to_string() } else { String::from("null") } }
    }
    /// Serializes any `Serialize` value as a JSON attribute string.
    #[cfg(feature = "json")]
    pub fn typed<T: Serialize + ?Sized>(key: impl Into<String>, value: &T) -> Result<Self, serde_json::Error> {
      Ok(Self { key: key.into(), value: serde_json::to_string(value)? })
    }
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct InstrumentationScope {
    pub name: String,
    pub version: Option<String>,
    pub schema_url: Option<String>,
    pub attributes: Vec<KeyValue>,
  }
  impl InstrumentationScope {
    pub fn new(name: impl Into<String>) -> Self {
      Self { name: name.into(), ..Self::default() }
    }
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct SpanContext {
    pub trace_id: String,
    pub span_id: String,
    pub sampled: bool,
    pub is_remote: bool,
    pub trace_state: Vec<(String, String)>,
  }
  fn is_valid_w3c_hex_id(raw: &str, expected_len: usize) -> bool {
    raw.len() == expected_len && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && raw.bytes().any(|b| b != b'0')
  }
  impl SpanContext {
    pub fn is_valid(&self) -> bool {
      is_valid_w3c_hex_id(&self.trace_id, 32) && is_valid_w3c_hex_id(&self.span_id, 16)
    }
  }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
  pub enum SpanKind {
    Client,
    Server,
    Producer,
    Consumer,
    #[default]
    Internal,
  }
  impl SpanKind {
    pub const fn as_str(self) -> &'static str {
      match self {
        Self::Client => "client",
        Self::Server => "server",
        Self::Producer => "producer",
        Self::Consumer => "consumer",
        Self::Internal => "internal",
      }
    }
  }
  impl fmt::Display for SpanKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(self.as_str())
    }
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub enum SpanStatus {
    #[default]
    Unset,
    Ok,
    Error(String),
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct SpanEvent {
    pub name: String,
    pub time: Datetime,
    pub attributes: Vec<KeyValue>,
  }
  impl SpanEvent {
    pub fn new(name: impl Into<String>, time: Datetime) -> Self {
      Self { name: name.into(), time, attributes: Vec::new() }
    }
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl AsRef<str>) -> Self {
      self.attributes.push(KeyValue::new(key, value));
      self
    }
    pub fn with_attribute_kv(mut self, kv: KeyValue) -> Self {
      self.attributes.push(kv);
      self
    }
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct SpanLink {
    pub span_context: SpanContext,
    pub attributes: Vec<KeyValue>,
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct SpanData {
    pub name: String,
    pub span_context: SpanContext,
    pub parent_span_id: String,
    pub span_kind: SpanKind,
    pub start_time: Datetime,
    pub end_time: Datetime,
    pub attributes: Vec<KeyValue>,
    pub events: Vec<SpanEvent>,
    pub links: Vec<SpanLink>,
    pub status: SpanStatus,
    pub instrumentation_scope: InstrumentationScope,
    pub dropped_attributes: u32,
    pub dropped_events: u32,
    pub dropped_links: u32,
  }
  macro_rules! span_setters {
    ($($fn:ident($arg:ident: $ty:ty) => $field:ident = $val:expr;)*) => {
      $(pub fn $fn(mut self, $arg: $ty) -> Self { self.$field = $val; self })*
    };
  }
  macro_rules! span_pushers {
    ($($fn:ident($($arg:ident: $ty:ty),+) => $field:ident.push($val:expr);)*) => {
      $(pub fn $fn(mut self, $($arg: $ty),+) -> Self { self.$field.push($val); self })*
    };
  }
  impl SpanData {
    pub fn new(name: impl Into<String>, span_context: SpanContext) -> Self {
      Self { name: name.into(), span_context, ..Self::default() }
    }
    span_setters! {
      with_parent_span_id(parent_span_id: impl Into<String>) => parent_span_id = parent_span_id.into();
      with_kind(kind: SpanKind) => span_kind = kind;
      with_start_time(start_time: Datetime) => start_time = start_time;
      with_end_time(end_time: Datetime) => end_time = end_time;
      with_status(status: SpanStatus) => status = status;
      with_scope(scope: InstrumentationScope) => instrumentation_scope = scope;
    }
    span_pushers! {
      with_attribute(key: impl Into<String>, value: impl AsRef<str>) => attributes.push(KeyValue::new(key, value));
      with_attribute_kv(kv: KeyValue) => attributes.push(kv);
      with_event(event: SpanEvent) => events.push(event);
    }
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  mod wit_conv {
    use super::{
      super::{otel_wit, wit::wasi::otel::tracing as wit_tr},
      *,
    };
    pub(super) fn to_trace_state(ctx: &SpanContext) -> Vec<(&str, &str)> {
      ctx.trace_state.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
    }
    pub(super) fn to_wit_ctx<'a>(ctx: &'a SpanContext, trace_state: &'a [(&'a str, &'a str)]) -> wit_tr::SpanContextParam<'a> {
      wit_tr::SpanContextParam {
        trace_id: &ctx.trace_id,
        span_id: &ctx.span_id,
        trace_flags: if ctx.sampled { wit_tr::TraceFlags::SAMPLED } else { wit_tr::TraceFlags::empty() },
        is_remote: ctx.is_remote,
        trace_state,
      }
    }
    pub(super) fn from_wit_ctx(ctx: wit_tr::SpanContextResult) -> SpanContext {
      SpanContext {
        trace_id: ctx.trace_id,
        span_id: ctx.span_id,
        sampled: (ctx.trace_flags & wit_tr::TraceFlags::SAMPLED) == wit_tr::TraceFlags::SAMPLED,
        is_remote: ctx.is_remote,
        trace_state: ctx.trace_state,
      }
    }
    pub(super) fn with_wit_span_data(d: &SpanData, f: impl FnOnce(wit_tr::SpanData<'_>)) {
      let ts = to_trace_state(&d.span_context);
      let attrs = otel_wit::to_kvs(&d.attributes);
      let scope_attrs = otel_wit::to_kvs(&d.instrumentation_scope.attributes);
      let event_attrs: Vec<_> = d.events.iter().map(|e| otel_wit::to_kvs(&e.attributes)).collect();
      let events: Vec<_> = d.events.iter().zip(&event_attrs).map(|(e, a)| wit_tr::Event { name: &e.name, time: otel_wit::to_dt(e.time), attributes: a }).collect();
      let link_ts: Vec<_> = d.links.iter().map(|l| to_trace_state(&l.span_context)).collect();
      let link_attrs: Vec<_> = d.links.iter().map(|l| otel_wit::to_kvs(&l.attributes)).collect();
      let links: Vec<_> = d.links.iter().zip(link_ts.iter().zip(&link_attrs)).map(|(l, (ts, a))| wit_tr::Link { span_context: to_wit_ctx(&l.span_context, ts), attributes: a }).collect();
      let span = wit_tr::SpanData {
        name: &d.name,
        span_context: to_wit_ctx(&d.span_context, &ts),
        parent_span_id: &d.parent_span_id,
        span_kind: match d.span_kind {
          SpanKind::Client => wit_tr::SpanKind::Client,
          SpanKind::Server => wit_tr::SpanKind::Server,
          SpanKind::Producer => wit_tr::SpanKind::Producer,
          SpanKind::Consumer => wit_tr::SpanKind::Consumer,
          SpanKind::Internal => wit_tr::SpanKind::Internal,
        },
        start_time: otel_wit::to_dt(d.start_time),
        end_time: otel_wit::to_dt(d.end_time),
        attributes: &attrs,
        events: &events,
        links: &links,
        status: match &d.status {
          SpanStatus::Unset => wit_tr::Status::Unset,
          SpanStatus::Ok => wit_tr::Status::Ok,
          SpanStatus::Error(msg) => wit_tr::Status::Error(msg.as_str()),
        },
        instrumentation_scope: otel_wit::to_scope(&d.instrumentation_scope, &scope_attrs),
        dropped_attributes: d.dropped_attributes,
        dropped_events: d.dropped_events,
        dropped_links: d.dropped_links,
      };
      f(span);
    }
  }
  impl_wasi_fns! {
    outer_span_context() -> SpanContext { wit_conv::from_wit_ctx(wit::wasi::otel::tracing::outer_span_context()); native: SpanContext::default() }
    on_start(context: &SpanContext) {
      {
        let ts = wit_conv::to_trace_state(context);
        wit::wasi::otel::tracing::on_start(wit_conv::to_wit_ctx(context, &ts));
      }; native: ()
    }
    on_end(span_data: &SpanData) { wit_conv::with_wit_span_data(span_data, wit::wasi::otel::tracing::on_end); native: () }
  }
  /// Creates a child [`SpanData`] correlated with the active host [`outer_span_context`].
  pub fn child_span(name: impl Into<String>, span_id: impl Into<String>) -> SpanData {
    let outer = outer_span_context();
    let ctx = SpanContext { trace_id: outer.trace_id, span_id: span_id.into(), sampled: outer.sampled, is_remote: false, trace_state: outer.trace_state };
    SpanData::new(name, ctx).with_parent_span_id(outer.span_id).with_start_time(wall_clock_now())
  }
  /// RAII guard that emits [`on_start`] on creation and [`on_end`] when dropped or ended.
  #[derive(Debug)]
  pub struct SpanGuard {
    data: SpanData,
    end_time_overridden: bool,
    ended: bool,
  }
  macro_rules! span_guard_mutators {
    ($($fn:ident($($arg:ident: $ty:ty),+) => $field:ident.$op:ident($val:expr);)*) => {
      $(pub fn $fn(&mut self, $($arg: $ty),+) -> &mut Self { self.data.$field.$op($val); self })*
    };
    (set $($fn:ident($arg:ident: $ty:ty) => $field:ident;)*) => {
      $(pub fn $fn(&mut self, $arg: $ty) -> &mut Self { self.data.$field = $arg; self })*
    };
  }
  impl SpanGuard {
    pub fn start(mut data: SpanData) -> Self {
      if data.start_time == Datetime::default() {
        data.start_time = wall_clock_now();
      }
      let end_time_overridden = data.end_time != Datetime::default();
      on_start(&data.span_context);
      Self { data, end_time_overridden, ended: false }
    }
    pub fn data(&self) -> &SpanData {
      &self.data
    }
    span_guard_mutators! {
      set_attribute(key: impl Into<String>, value: impl AsRef<str>) => attributes.push(KeyValue::new(key, value));
      set_attribute_kv(kv: KeyValue) => attributes.push(kv);
      add_event(event: SpanEvent) => events.push(event);
    }
    span_guard_mutators! {
      set
      set_status(status: SpanStatus) => status;
      set_kind(kind: SpanKind) => span_kind;
      set_start_time(start_time: Datetime) => start_time;
    }
    pub fn set_end_time(&mut self, end_time: Datetime) -> &mut Self {
      self.data.end_time = end_time;
      self.end_time_overridden = true;
      self
    }
    fn finish(&mut self) {
      if !self.ended {
        self.ended = true;
        if !self.end_time_overridden {
          let now = wall_clock_now();
          self.data.end_time = if now.to_unix_nanos() < self.data.start_time.to_unix_nanos() { self.data.start_time } else { now };
        }
        on_end(&self.data);
      }
    }
    pub fn end(mut self) {
      self.finish();
    }
  }
  impl Drop for SpanGuard {
    fn drop(&mut self) {
      self.finish();
    }
  }
  pub fn start_child_span(name: impl Into<String>, span_id: impl Into<String>) -> SpanGuard {
    SpanGuard::start(child_span(name, span_id))
  }
}

/// WASI OpenTelemetry Metrics (`wasi:otel/metrics@0.2.0-rc.2`).
pub mod metrics {
  use super::tracing::{Datetime, InstrumentationScope, KeyValue};
  use alloc::{string::String, vec::Vec};

  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct OtelResource {
    pub attributes: Vec<KeyValue>,
    pub schema_url: Option<String>,
  }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
  pub enum Temporality {
    #[default]
    Cumulative,
    Delta,
    LowMemory,
  }
  #[derive(Debug, Clone, Copy, PartialEq)]
  pub enum MetricValue {
    F64(f64),
    S64(i64),
    U64(u64),
  }
  #[derive(Debug, Clone, PartialEq)]
  pub struct MetricDataPoint {
    pub attributes: Vec<KeyValue>,
    pub value: MetricValue,
  }
  impl MetricDataPoint {
    pub fn new(value: MetricValue) -> Self {
      Self { attributes: Vec::new(), value }
    }
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl AsRef<str>) -> Self {
      self.attributes.push(KeyValue::new(key, value));
      self
    }
  }
  #[derive(Debug, Clone, PartialEq)]
  pub struct HistogramDataPoint {
    pub attributes: Vec<KeyValue>,
    pub count: u64,
    pub bounds: Vec<f64>,
    pub bucket_counts: Vec<u64>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub sum: f64,
  }
  #[derive(Debug, Clone, PartialEq)]
  pub enum MetricData {
    Gauge { data_points: Vec<MetricDataPoint>, start_time: Option<Datetime>, time: Datetime },
    Sum { data_points: Vec<MetricDataPoint>, start_time: Datetime, time: Datetime, temporality: Temporality, is_monotonic: bool },
    Histogram { data_points: Vec<HistogramDataPoint>, start_time: Datetime, time: Datetime, temporality: Temporality },
  }
  #[derive(Debug, Clone, PartialEq)]
  pub struct Metric {
    pub name: String,
    pub description: String,
    pub unit: String,
    pub data: MetricData,
  }
  #[derive(Debug, Clone, Default, PartialEq)]
  pub struct ScopeMetrics {
    pub scope: InstrumentationScope,
    pub metrics: Vec<Metric>,
  }
  #[derive(Debug, Clone, Default, PartialEq)]
  pub struct ResourceMetrics {
    pub resource: OtelResource,
    pub scope_metrics: Vec<ScopeMetrics>,
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  mod wit_conv {
    use super::{
      super::{
        otel_wit,
        wit::wasi::otel::{metrics as wit_m, types as wit_ty},
      },
      *,
    };
    fn to_temp(t: Temporality) -> wit_m::Temporality {
      match t {
        Temporality::Cumulative => wit_m::Temporality::Cumulative,
        Temporality::Delta => wit_m::Temporality::Delta,
        Temporality::LowMemory => wit_m::Temporality::LowMemory,
      }
    }
    fn to_dp<'a>(dp: &MetricDataPoint, attributes: &'a [wit_ty::KeyValue<'a>]) -> wit_m::DataPoint<'a> {
      wit_m::DataPoint {
        attributes,
        value: match dp.value {
          MetricValue::F64(v) => wit_m::DataValue::F64(v),
          MetricValue::S64(v) => wit_m::DataValue::S64(v),
          MetricValue::U64(v) => wit_m::DataValue::U64(v),
        },
      }
    }
    fn take<'a, T>(slice: &'a [T], cursor: &mut usize, len: usize) -> &'a [T] {
      let end = *cursor + len;
      let out = &slice[*cursor..end];
      *cursor = end;
      out
    }
    pub(super) fn with_wit_rm<R>(rm: &ResourceMetrics, f: impl FnOnce(wit_m::ResourceMetrics<'_>) -> R) -> R {
      let mut all_kvs = Vec::new();
      all_kvs.extend(rm.resource.attributes.iter().map(otel_wit::to_kv));
      for sm in &rm.scope_metrics {
        all_kvs.extend(sm.scope.attributes.iter().map(otel_wit::to_kv));
      }
      for sm in &rm.scope_metrics {
        for m in &sm.metrics {
          match &m.data {
            MetricData::Gauge { data_points, .. } | MetricData::Sum { data_points, .. } => {
              for dp in data_points {
                all_kvs.extend(dp.attributes.iter().map(otel_wit::to_kv));
              }
            }
            MetricData::Histogram { data_points, .. } => {
              for hp in data_points {
                all_kvs.extend(hp.attributes.iter().map(otel_wit::to_kv));
              }
            }
          }
        }
      }
      let mut kv_i = 0;
      let res_attrs = take(&all_kvs, &mut kv_i, rm.resource.attributes.len());
      let scope_attrs: Vec<_> = rm.scope_metrics.iter().map(|sm| take(&all_kvs, &mut kv_i, sm.scope.attributes.len())).collect();
      let (mut all_dps, mut all_hdps) = (Vec::new(), Vec::new());
      for sm in &rm.scope_metrics {
        for m in &sm.metrics {
          match &m.data {
            MetricData::Gauge { data_points, .. } | MetricData::Sum { data_points, .. } => {
              for dp in data_points {
                all_dps.push(to_dp(dp, take(&all_kvs, &mut kv_i, dp.attributes.len())));
              }
            }
            MetricData::Histogram { data_points, .. } => {
              for hp in data_points {
                all_hdps.push(wit_m::HistogramDataPoint {
                  attributes: take(&all_kvs, &mut kv_i, hp.attributes.len()),
                  count: hp.count,
                  bounds: &hp.bounds,
                  bucket_counts: &hp.bucket_counts,
                  min: hp.min,
                  max: hp.max,
                  sum: hp.sum,
                });
              }
            }
          }
        }
      }
      let (mut dp_i, mut hdp_i) = (0, 0);
      let mut all_metrics = Vec::new();
      for sm in &rm.scope_metrics {
        for m in &sm.metrics {
          let data = match &m.data {
            MetricData::Gauge { data_points, start_time, time } => {
              wit_m::MetricData::Gauge(wit_m::Gauge { data_points: take(&all_dps, &mut dp_i, data_points.len()), start_time: start_time.map(otel_wit::to_dt), time: otel_wit::to_dt(*time) })
            }
            MetricData::Sum { data_points, start_time, time, temporality, is_monotonic } => wit_m::MetricData::Sum(wit_m::Sum {
              data_points: take(&all_dps, &mut dp_i, data_points.len()),
              start_time: otel_wit::to_dt(*start_time),
              time: otel_wit::to_dt(*time),
              temporality: to_temp(*temporality),
              is_monotonic: *is_monotonic,
            }),
            MetricData::Histogram { data_points, start_time, time, temporality } => wit_m::MetricData::Histogram(wit_m::Histogram {
              data_points: take(&all_hdps, &mut hdp_i, data_points.len()),
              start_time: otel_wit::to_dt(*start_time),
              time: otel_wit::to_dt(*time),
              temporality: to_temp(*temporality),
            }),
          };
          all_metrics.push(wit_m::Metric { name: &m.name, description: &m.description, unit: &m.unit, data });
        }
      }
      let mut m_i = 0;
      let scope_metrics: Vec<_> = rm
        .scope_metrics
        .iter()
        .zip(scope_attrs)
        .map(|(sm, attrs)| wit_m::ScopeMetrics { scope: otel_wit::to_scope(&sm.scope, attrs), metrics: take(&all_metrics, &mut m_i, sm.metrics.len()) })
        .collect();
      let wit_rm = wit_m::ResourceMetrics { resource: otel_wit::to_resource(&rm.resource, res_attrs), scope_metrics: &scope_metrics };
      f(wit_rm)
    }
  }
  impl_wasi_fns! {
    export(rm: &ResourceMetrics) -> Result<(), String> { wit_conv::with_wit_rm(rm, super::wit::wasi::otel::metrics::export); native: Ok(()) }
  }
}

/// WASI OpenTelemetry Logs (`wasi:otel/logs@0.2.0-rc.2`).
pub mod logs {
  use super::{
    metrics::OtelResource,
    tracing::{Datetime, InstrumentationScope, KeyValue},
  };
  use alloc::{string::String, vec::Vec};

  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct OtelLogRecord {
    pub timestamp: Option<Datetime>,
    pub observed_timestamp: Option<Datetime>,
    pub severity_text: Option<String>,
    pub severity_number: Option<u8>,
    pub body: Option<String>,
    pub attributes: Option<Vec<KeyValue>>,
    pub event_name: Option<String>,
    pub resource: Option<OtelResource>,
    pub instrumentation_scope: Option<InstrumentationScope>,
  }
  impl OtelLogRecord {
    pub fn new(body: impl Into<String>) -> Self {
      Self { body: Some(body.into()), ..Self::default() }
    }
    pub fn with_severity(mut self, number: u8, text: impl Into<String>) -> Self {
      self.severity_number = Some(number);
      self.severity_text = Some(text.into());
      self
    }
    pub fn with_event_name(mut self, name: impl Into<String>) -> Self {
      self.event_name = Some(name.into());
      self
    }
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl AsRef<str>) -> Self {
      self.attributes.get_or_insert_with(Vec::new).push(KeyValue::new(key, value));
      self
    }
  }
  impl_wasi_fns! {
    on_emit(record: &OtelLogRecord) {
      {
        use super::{otel_wit, wit::wasi::otel::logs as wit_l};
        let attrs = record.attributes.as_deref().map(otel_wit::to_kvs);
        let res_attrs = record.resource.as_ref().map(|r| otel_wit::to_kvs(&r.attributes));
        let scope_attrs = record.instrumentation_scope.as_ref().map(|s| otel_wit::to_kvs(&s.attributes));
        let wit_rec = wit_l::LogRecord {
          timestamp: record.timestamp.map(otel_wit::to_dt),
          observed_timestamp: record.observed_timestamp.map(otel_wit::to_dt),
          severity_text: record.severity_text.as_deref(),
          severity_number: record.severity_number,
          body: record.body.as_deref(),
          attributes: attrs.as_deref(),
          event_name: record.event_name.as_deref(),
          resource: record.resource.as_ref().zip(res_attrs.as_deref()).map(|(r, a)| otel_wit::to_resource(r, a)),
          instrumentation_scope: record.instrumentation_scope.as_ref().zip(scope_attrs.as_deref()).map(|(s, a)| otel_wit::to_scope(s, a)),
        };
        wit_l::on_emit(wit_rec);
      }; native: ()
    }
  }
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
mod otel_wit {
  use super::{
    metrics::OtelResource,
    tracing::{Datetime, InstrumentationScope, KeyValue},
    wit::wasi::{clocks::wall_clock as wit_clock, otel::types as wit_ty},
  };
  use alloc::vec::Vec;
  pub(super) fn to_dt(dt: Datetime) -> wit_clock::Datetime {
    wit_clock::Datetime { seconds: dt.seconds, nanoseconds: dt.nanoseconds }
  }
  pub(super) fn to_kv(kv: &KeyValue) -> wit_ty::KeyValue<'_> {
    wit_ty::KeyValue { key: &kv.key, value: &kv.value }
  }
  pub(super) fn to_kvs(kvs: &[KeyValue]) -> Vec<wit_ty::KeyValue<'_>> {
    kvs.iter().map(to_kv).collect()
  }
  pub(super) fn to_resource<'a>(r: &'a OtelResource, attributes: &'a [wit_ty::KeyValue<'a>]) -> wit_ty::Resource<'a> {
    wit_ty::Resource { attributes, schema_url: r.schema_url.as_deref() }
  }
  pub(super) fn to_scope<'a>(s: &'a InstrumentationScope, attributes: &'a [wit_ty::KeyValue<'a>]) -> wit_ty::InstrumentationScope<'a> {
    wit_ty::InstrumentationScope { name: &s.name, version: s.version.as_deref(), schema_url: s.schema_url.as_deref(), attributes }
  }
}

/// WASI blobstore (`wasi:blobstore/{types,container,blobstore}@0.2.0-draft`) wrapper.
pub mod blobstore {
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  use super::wit::wasi::{
    blobstore::{blobstore as wit_bs, container as wit_cont, types as wit_ty},
    io::streams as wit_streams,
  };
  use super::*;

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum BlobError {
    Store(String),
    Stream(String),
    Utf8(String),
  }
  impl_err!(BlobError, |s, f| match s {
    Self::Store(msg) => f.write_str(msg),
    Self::Stream(msg) => write!(f, "blobstore stream error: {msg}"),
    Self::Utf8(msg) => write!(f, "blobstore UTF-8 error: {msg}"),
  });

  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  fn unsup() -> BlobError {
    BlobError::Store(String::from("wasi:blobstore requires wasm32 with the `wasi-cloud` feature"))
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct ContainerMetadata {
    pub name: String,
    pub created_at: u64,
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct ObjectMetadata {
    pub name: String,
    pub container: String,
    pub created_at: u64,
    pub size: u64,
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct ObjectId {
    pub container: String,
    pub object: String,
  }
  impl ObjectId {
    pub fn new(container: impl Into<String>, object: impl Into<String>) -> Self {
      Self { container: container.into(), object: object.into() }
    }
  }

  pub struct Container {
    name: String,
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    handle: wit_cont::Container,
  }

  pub struct ObjectNameStream {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    handle: wit_cont::StreamObjectNames,
  }

  pub struct IncomingValue {
    size: u64,
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    handle: wit_ty::IncomingValue,
  }

  pub struct IncomingValueStream {
    size: u64,
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    stream: Option<wit_streams::InputStream>,
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    data: Vec<u8>,
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    offset: usize,
  }

  pub struct OutgoingValue {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    handle: wit_ty::OutgoingValue,
  }

  pub struct OutgoingValueWriter {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    stream: Option<wit_streams::OutputStream>,
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    value: Option<wit_ty::OutgoingValue>,
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    sink: Option<alloc::rc::Rc<core::cell::RefCell<Vec<u8>>>>,
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    closed: bool,
  }

  impl_named_debug! {
    Container => "Container", name;
    IncomingValue => "IncomingValue", size;
    IncomingValueStream => "IncomingValueStream", size;
    ObjectNameStream => "ObjectNameStream";
    OutgoingValue => "OutgoingValue";
    OutgoingValueWriter => "OutgoingValueWriter";
  }

  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn map_stream_err(err: wit_streams::StreamError) -> BlobError {
    match err {
      wit_streams::StreamError::Closed => BlobError::Stream(String::from("stream closed")),
      wit_streams::StreamError::LastOperationFailed(e) => BlobError::Stream(e.to_debug_string()),
    }
  }

  impl_wasi_methods! { Container;
    create(name: impl Into<String>) -> Result<Self, BlobError> { { let name = name.into(); wit_bs::create_container(&name).map(|handle| Self { name, handle }).map_err(BlobError::Store) } }
    get(name: impl Into<String>) -> Result<Self, BlobError> { { let name = name.into(); wit_bs::get_container(&name).map(|handle| Self { name, handle }).map_err(BlobError::Store) } }
    name(&self) -> Result<String, BlobError> { self.handle.name().map_err(BlobError::Store) }
    info(&self) -> Result<ContainerMetadata, BlobError> { self.handle.info().map(|m| ContainerMetadata { name: m.name, created_at: m.created_at }).map_err(BlobError::Store) }
    get_data(&self, name: &str, start: u64, end: u64) -> Result<IncomingValue, BlobError> {
      self.handle.get_data(name, start, end).map(|handle| IncomingValue { size: handle.size(), handle }).map_err(BlobError::Store)
    }
    write_data(&self, name: &str, data: &OutgoingValue) -> Result<(), BlobError> { self.handle.write_data(name, &data.handle).map_err(BlobError::Store) }
    list_objects(&self) -> Result<ObjectNameStream, BlobError> { self.handle.list_objects().map(|handle| ObjectNameStream { handle }).map_err(BlobError::Store) }
    delete_object(&self, name: &str) -> Result<(), BlobError> { self.handle.delete_object(name).map_err(BlobError::Store) }
    delete_objects(&self, names: &[impl AsRef<str>]) -> Result<(), BlobError> {
      {
        let refs: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
        self.handle.delete_objects(&refs).map_err(BlobError::Store)
      }
    }
    has_object(&self, name: &str) -> Result<bool, BlobError> { self.handle.has_object(name).map_err(BlobError::Store) }
    object_info(&self, name: &str) -> Result<ObjectMetadata, BlobError> {
      self.handle.object_info(name).map(|m| ObjectMetadata { name: m.name, container: m.container, created_at: m.created_at, size: m.size }).map_err(BlobError::Store)
    }
    clear(&self) -> Result<(), BlobError> { self.handle.clear().map_err(BlobError::Store) }
  }

  impl Container {
    pub fn container_name(&self) -> &str {
      &self.name
    }
    pub fn get_bytes(&self, name: &str) -> Result<Vec<u8>, BlobError> {
      self.get_data(name, 0, u64::MAX)?.read_all()
    }
    pub fn get_string(&self, name: &str) -> Result<String, BlobError> {
      String::from_utf8(self.get_bytes(name)?).map_err(|e| BlobError::Utf8(e.to_string()))
    }
    pub fn put_bytes(&self, name: &str, data: &[u8]) -> Result<(), BlobError> {
      let out = OutgoingValue::new()?;
      self.write_data(name, &out)?;
      out.write_all_and_finish(data)
    }
    pub fn write_stream(&self, name: &str) -> Result<OutgoingValueWriter, BlobError> {
      let out = OutgoingValue::new()?;
      self.write_data(name, &out)?;
      out.into_writer()
    }
    pub fn list_all_objects(&self) -> Result<Vec<String>, BlobError> {
      let stream = self.list_objects()?;
      let mut all = Vec::new();
      loop {
        let (batch, end) = stream.read(1024)?;
        all.extend(batch);
        if end {
          return Ok(all);
        }
      }
    }
  }

  impl_wasi_methods! { ObjectNameStream;
    read(&self, len: u64) -> Result<(Vec<String>, bool), BlobError> { self.handle.read_stream_object_names(len).map_err(BlobError::Store) }
    skip(&self, num: u64) -> Result<(u64, bool), BlobError> { self.handle.skip_stream_object_names(num).map_err(BlobError::Store) }
  }

  impl_wasi_methods! { IncomingValue;
    consume_sync(self) -> Result<Vec<u8>, BlobError> { wit_ty::IncomingValue::incoming_value_consume_sync(self.handle).map_err(BlobError::Store) }
    into_stream(self) -> Result<IncomingValueStream, BlobError> {
      wit_ty::IncomingValue::incoming_value_consume_async(self.handle)
        .map(|stream| IncomingValueStream { size: self.size, stream: Some(stream) })
        .map_err(BlobError::Store)
    }
  }
  impl IncomingValue {
    pub fn size(&self) -> u64 {
      self.size
    }
    pub fn read_all(self) -> Result<Vec<u8>, BlobError> {
      let expected = self.size;
      let mut stream = self.into_stream()?;
      let mut out = Vec::new();
      if expected > 65_536
        && let Ok(cap) = usize::try_from(expected)
      {
        let _ = out.try_reserve_exact(cap);
      }
      while let Some(chunk) = stream.next_chunk(65_536)? {
        if out.is_empty() && out.capacity() == 0 {
          out = chunk;
        } else {
          out.extend_from_slice(&chunk);
        }
      }
      Ok(out)
    }
  }

  impl IncomingValueStream {
    pub fn size(&self) -> u64 {
      self.size
    }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    pub fn from_bytes(data: impl Into<Vec<u8>>) -> Self {
      let data = data.into();
      let size = data.len() as u64;
      Self { size, data, offset: 0 }
    }
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, BlobError> {
      let Some(stream) = self.stream.as_ref() else {
        return Ok(None);
      };
      let max = max_bytes.clamp(1, 65_536) as u64;
      loop {
        match stream.blocking_read(max) {
          Ok(chunk) if chunk.is_empty() => continue,
          Ok(chunk) => return Ok(Some(chunk)),
          Err(wit_streams::StreamError::Closed) => {
            self.stream = None;
            return Ok(None);
          }
          Err(err) => {
            self.stream = None;
            return Err(map_stream_err(err));
          }
        }
      }
    }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, BlobError> {
      if self.offset >= self.data.len() {
        return Ok(None);
      }
      let n = (self.data.len() - self.offset).min(max_bytes.clamp(1, 65_536));
      if self.offset == 0 && n == self.data.len() {
        return Ok(Some(core::mem::take(&mut self.data)));
      }
      let end = self.offset + n;
      let chunk = self.data[self.offset..end].to_vec();
      self.offset = end;
      Ok(Some(chunk))
    }
  }

  #[cfg(feature = "std")]
  impl std::io::Read for IncomingValueStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
      crate::read_chunked_into(buf, |n| self.next_chunk(n))
    }
  }

  impl_wasi_methods! { OutgoingValue;
    new() -> Result<Self, BlobError> { Ok(Self { handle: wit_ty::OutgoingValue::new_outgoing_value() }) }
    finish(self) -> Result<(), BlobError> { wit_ty::OutgoingValue::finish(self.handle).map_err(BlobError::Store) }
    into_writer(self) -> Result<OutgoingValueWriter, BlobError> {
      self
        .handle
        .outgoing_value_write_body()
        .map(|stream| OutgoingValueWriter { stream: Some(stream), value: Some(self.handle) })
        .map_err(|()| BlobError::Stream(String::from("failed to open outgoing-value body stream")))
    }
  }

  impl OutgoingValue {
    pub fn write_all_and_finish(self, data: &[u8]) -> Result<(), BlobError> {
      let mut writer = self.into_writer()?;
      writer.write_chunk(data)?;
      writer.finish()
    }
  }

  const OUTGOING_STREAM_CLOSED_ERR: &str = "outgoing blobstore stream already finished or closed";
  const WASI_BLOB_CHUNK_BYTES: usize = 65_536;

  impl OutgoingValueWriter {
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    pub fn in_memory() -> (Self, alloc::rc::Rc<core::cell::RefCell<Vec<u8>>>) {
      let sink = alloc::rc::Rc::new(core::cell::RefCell::new(Vec::new()));
      (Self { sink: Some(alloc::rc::Rc::clone(&sink)), closed: false }, sink)
    }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    pub fn closed() -> Self {
      Self { sink: None, closed: true }
    }
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    fn handle_stream_err(&mut self, err: wit_streams::StreamError) -> BlobError {
      if matches!(err, wit_streams::StreamError::Closed) {
        self.stream = None;
      }
      map_stream_err(err)
    }
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    fn write_single_chunk(&mut self, buf: &[u8]) -> Result<usize, BlobError> {
      if self.stream.is_none() {
        return Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR)));
      }
      if buf.is_empty() {
        return Ok(0);
      }
      loop {
        let Some(stream) = self.stream.as_ref() else {
          return Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR)));
        };
        let avail = match stream.check_write() {
          Ok(n) => usize::try_from(n).unwrap_or(usize::MAX),
          Err(err) => return Err(self.handle_stream_err(err)),
        };
        if avail == 0 {
          stream.subscribe().block();
          continue;
        }
        let n = avail.min(WASI_BLOB_CHUNK_BYTES).min(buf.len());
        if let Err(err) = stream.write(&buf[..n]) {
          return Err(self.handle_stream_err(err));
        }
        return Ok(n);
      }
    }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    fn write_single_chunk(&mut self, buf: &[u8]) -> Result<usize, BlobError> {
      let Some(sink) = self.sink.as_ref().filter(|_| !self.closed) else {
        return Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR)));
      };
      if buf.is_empty() {
        return Ok(0);
      }
      let n = buf.len().min(WASI_BLOB_CHUNK_BYTES);
      sink.borrow_mut().extend_from_slice(&buf[..n]);
      Ok(n)
    }
    pub fn write_chunk(&mut self, rem: &[u8]) -> Result<(), BlobError> {
      if rem.is_empty() {
        return self.write_single_chunk(rem).map(|_| ());
      }
      crate::write_chunked_and_flush(self, rem, Self::write_single_chunk, Self::flush)
    }
  }

  impl_wasi_methods! { OutgoingValueWriter;
    flush(&mut self) -> Result<(), BlobError> {
      {
        let Some(stream) = self.stream.as_ref() else {
          return Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR)));
        };
        if let Err(err) = stream.blocking_flush() {
          return Err(self.handle_stream_err(err));
        }
        Ok(())
      }; native: if self.closed || self.sink.is_none() { Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR))) } else { Ok(()) }
    }
    finish(mut self) -> Result<(), BlobError> {
      {
        drop(self.stream.take());
        match self.value.take() {
          Some(handle) => wit_ty::OutgoingValue::finish(handle).map_err(BlobError::Store),
          None => Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR))),
        }
      }; native: {
        if self.closed || self.sink.is_none() {
          return Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR)));
        }
        self.closed = true;
        self.sink = None;
        Ok(())
      }
    }
  }

  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  impl Drop for OutgoingValueWriter {
    fn drop(&mut self) {
      drop(self.stream.take());
      drop(self.value.take());
    }
  }

  impl fmt::Write for OutgoingValueWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
      self.write_chunk(s.as_bytes()).map_err(|_| fmt::Error)
    }
  }

  #[cfg(feature = "std")]
  impl std::io::Write for OutgoingValueWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      if buf.is_empty() {
        return Ok(0);
      }
      self.write_single_chunk(buf).map_err(|e| std::io::Error::other(e.to_string()))
    }
    fn flush(&mut self) -> std::io::Result<()> {
      OutgoingValueWriter::flush(self).map_err(|e| std::io::Error::other(e.to_string()))
    }
  }

  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn to_wit_id(id: &ObjectId) -> wit_ty::ObjectId<'_> {
    wit_ty::ObjectId { container: &id.container, object: &id.object }
  }

  impl_wasi_fns! {
    create_container(name: &str) -> Result<Container, BlobError> { Container::create(name) }
    get_container(name: &str) -> Result<Container, BlobError> { Container::get(name) }
    delete_container(name: &str) -> Result<(), BlobError> { wit_bs::delete_container(name).map_err(BlobError::Store) }
    container_exists(name: &str) -> Result<bool, BlobError> { wit_bs::container_exists(name).map_err(BlobError::Store) }
    copy_object(src: &ObjectId, dest: &ObjectId) -> Result<(), BlobError> { wit_bs::copy_object(to_wit_id(src), to_wit_id(dest)).map_err(BlobError::Store) }
    move_object(src: &ObjectId, dest: &ObjectId) -> Result<(), BlobError> { wit_bs::move_object(to_wit_id(src), to_wit_id(dest)).map_err(BlobError::Store) }
  }
}
/// WASI messaging (`wasi:messaging/{types,producer,request-reply,incoming-handler}@0.2.0-draft`) wrapper.
pub mod messaging {
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  use super::wit::wasi::messaging::{producer as wit_prod, request_reply as wit_rr, types as wit_ty};
  use super::*;
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  use alloc::rc::Rc;
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  use core::cell::RefCell;

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum MessagingError {
    Timeout,
    Connection(String),
    PermissionDenied(String),
    InvalidData(String),
    Codec(GuestError),
    #[cfg(feature = "json")]
    Json(String),
    Utf8(String),
    Other(String),
  }

  impl_err!(MessagingError, |s, f| match s {
    Self::Timeout => f.write_str("messaging operation timed out"),
    Self::Connection(msg) => write!(f, "messaging connection error: {msg}"),
    Self::PermissionDenied(msg) => write!(f, "messaging permission denied: {msg}"),
    Self::InvalidData(msg) => write!(f, "invalid messaging data: {msg}"),
    Self::Codec(err) => write!(f, "messaging codec error: {err}"),
    #[cfg(feature = "json")]
    Self::Json(msg) => write!(f, "messaging JSON error: {msg}"),
    Self::Utf8(msg) => write!(f, "messaging UTF-8 error: {msg}"),
    Self::Other(msg) => f.write_str(msg),
  }; from GuestError => Self::Codec);

  #[cfg(feature = "json")]
  impl From<serde_json::Error> for MessagingError {
    fn from(err: serde_json::Error) -> Self {
      Self::Json(err.to_string())
    }
  }

  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn map_err(err: wit_ty::Error) -> MessagingError {
    match err {
      wit_ty::Error::Timeout => MessagingError::Timeout,
      wit_ty::Error::Connection(m) => MessagingError::Connection(m),
      wit_ty::Error::PermissionDenied(m) => MessagingError::PermissionDenied(m),
      wit_ty::Error::InvalidData(m) => MessagingError::InvalidData(m),
      wit_ty::Error::Other(m) => MessagingError::Other(m),
    }
  }

  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn to_wit_err(err: MessagingError) -> wit_ty::Error {
    match err {
      MessagingError::Timeout => wit_ty::Error::Timeout,
      MessagingError::Connection(m) => wit_ty::Error::Connection(m),
      MessagingError::PermissionDenied(m) => wit_ty::Error::PermissionDenied(m),
      MessagingError::InvalidData(m) => wit_ty::Error::InvalidData(m),
      MessagingError::Codec(e) => wit_ty::Error::InvalidData(e.to_string()),
      #[cfg(feature = "json")]
      MessagingError::Json(m) => wit_ty::Error::InvalidData(m),
      MessagingError::Utf8(m) => wit_ty::Error::InvalidData(m),
      MessagingError::Other(m) => wit_ty::Error::Other(m),
    }
  }

  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  fn unsup() -> MessagingError {
    MessagingError::Other(String::from("wasi:messaging requires wasm32 with the `wasi-cloud` feature"))
  }

  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
  pub struct RequestOptions {
    pub expected_replies: Option<u32>,
    pub timeout_ms: Option<u32>,
  }

  impl RequestOptions {
    pub const fn new() -> Self {
      Self { expected_replies: None, timeout_ms: None }
    }
    pub const fn with_expected_replies(mut self, expected_replies: u32) -> Self {
      self.expected_replies = Some(expected_replies);
      self
    }
    pub const fn with_timeout_ms(mut self, timeout_ms: u32) -> Self {
      self.timeout_ms = Some(timeout_ms);
      self
    }
  }

  pub struct Message {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    handle: wit_ty::Message,
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    topic: Option<String>,
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    content_type: Option<String>,
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    metadata: Vec<(String, String)>,
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    data: Vec<u8>,
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    replies: Option<Rc<RefCell<Vec<Message>>>>,
  }

  impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("Message").field("topic", &self.topic()).field("content_type", &self.content_type()).finish()
    }
  }

  impl_wasi_methods! { Message;
    new(data: &[u8]) -> Self { Self { handle: wit_ty::Message::new(data) }; native: Self { topic: None, content_type: None, metadata: Vec::new(), data: data.to_vec(), replies: None } }
    topic(&self) -> Option<String> { self.handle.topic(); native: self.topic.clone() }
    content_type(&self) -> Option<String> { self.handle.content_type(); native: self.content_type.clone() }
    set_content_type(&mut self, content_type: &str) { self.handle.set_content_type(content_type); native: self.content_type = Some(String::from(content_type)) }
    metadata(&self) -> Option<Vec<(String, String)>> { self.handle.metadata(); native: (!self.metadata.is_empty()).then(|| self.metadata.clone()) }
    set_metadata(&mut self, meta: &[(String, String)]) {
      {
        let pairs: Vec<(&str, &str)> = meta.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        self.handle.set_metadata(&pairs)
      }; native: self.metadata = meta.to_vec()
    }
    add_metadata(&mut self, key: &str, value: &str) { self.handle.add_metadata(key, value); native: self.metadata.push((String::from(key), String::from(value))) }
    remove_metadata(&mut self, key: &str) { self.handle.remove_metadata(key); native: self.metadata.retain(|(k, _)| k != key) }
    data(&self) -> Vec<u8> { self.handle.data(); native: self.data.clone() }
    set_data(&mut self, data: &[u8]) { self.handle.set_data(data); native: self.data = data.to_vec() }
    reply(self, message: Message) -> Result<(), MessagingError> {
      wit_rr::reply(self.handle, message.handle).map_err(map_err);
      native: match self.replies {
        Some(replies) => {
          replies.borrow_mut().push(message);
          Ok(())
        }
        None => Err(unsup()),
      }
    }
  }

  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  impl Message {
    pub fn with_topic(mut self, topic: impl Into<String>) -> Self {
      self.topic = Some(topic.into());
      self
    }
  }

  impl Message {
    pub fn with_content_type(mut self, content_type: &str) -> Self {
      self.set_content_type(content_type);
      self
    }
    pub fn from_text(text: &str) -> Self {
      let mut msg = Self::new(text.as_bytes());
      msg.set_content_type("text/plain; charset=utf-8");
      msg
    }
    pub fn from_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, MessagingError> {
      let mut msg = Self::new(&encode(value).map_err(MessagingError::Codec)?);
      msg.set_content_type("application/x-postcard");
      Ok(msg)
    }
    #[cfg(feature = "json")]
    pub fn from_json<T: Serialize + ?Sized>(value: &T) -> Result<Self, MessagingError> {
      let mut msg = Self::new(&serde_json::to_vec(value).map_err(MessagingError::from)?);
      msg.set_content_type("application/json");
      Ok(msg)
    }
    pub fn text(&self) -> Result<String, MessagingError> {
      String::from_utf8(self.data()).map_err(|e| MessagingError::Utf8(e.to_string()))
    }
    pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, MessagingError> {
      decode(&self.data()).map_err(MessagingError::Codec)
    }
    #[cfg(feature = "json")]
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, MessagingError> {
      serde_json::from_slice(&self.data()).map_err(MessagingError::from)
    }
    pub fn reply_bytes(self, data: &[u8]) -> Result<(), MessagingError> {
      self.reply(Self::new(data))
    }
    pub fn reply_text(self, text: &str) -> Result<(), MessagingError> {
      self.reply(Self::from_text(text))
    }
    pub fn reply_postcard<T: Serialize + ?Sized>(self, value: &T) -> Result<(), MessagingError> {
      self.reply(Self::from_postcard(value)?)
    }
    #[cfg(feature = "json")]
    pub fn reply_json<T: Serialize + ?Sized>(self, value: &T) -> Result<(), MessagingError> {
      self.reply(Self::from_json(value)?)
    }
  }

  pub struct Client {
    name: String,
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    handle: wit_ty::Client,
  }

  impl_named_debug! { Client => "Client", name; }

  impl_wasi_methods! { Client;
    connect(name: impl Into<String>) -> Result<Self, MessagingError> { { let name = name.into(); wit_ty::Client::connect(&name).map(|handle| Self { name, handle }).map_err(map_err) } }
    disconnect(self) -> Result<(), MessagingError> { self.handle.disconnect().map_err(map_err) }
    send(&self, topic: &str, message: Message) -> Result<(), MessagingError> { wit_prod::send(&self.handle, topic, message.handle).map_err(map_err) }
    request(&self, topic: &str, message: Message, options: Option<RequestOptions>) -> Result<Vec<Message>, MessagingError> {
      wit_rr::request(&self.handle, topic, message.handle, options.map(|o| wit_rr::RequestOptions { expected_replies: o.expected_replies, timeout_ms: o.timeout_ms }))
        .map(|replies| replies.into_iter().map(|handle| Message { handle }).collect())
        .map_err(map_err)
    }
  }

  impl Client {
    pub fn connect_default() -> Result<Self, MessagingError> {
      Self::connect("default")
    }
    pub fn name(&self) -> &str {
      &self.name
    }
    pub fn send_bytes(&self, topic: &str, data: &[u8]) -> Result<(), MessagingError> {
      self.send(topic, Message::new(data))
    }
    pub fn send_str(&self, topic: &str, text: &str) -> Result<(), MessagingError> {
      self.send(topic, Message::from_text(text))
    }
    pub fn send_postcard<T: Serialize + ?Sized>(&self, topic: &str, value: &T) -> Result<(), MessagingError> {
      self.send(topic, Message::from_postcard(value)?)
    }
    #[cfg(feature = "json")]
    pub fn send_json<T: Serialize + ?Sized>(&self, topic: &str, value: &T) -> Result<(), MessagingError> {
      self.send(topic, Message::from_json(value)?)
    }
    pub fn request_bytes(&self, topic: &str, data: &[u8], options: Option<RequestOptions>) -> Result<Vec<Message>, MessagingError> {
      self.request(topic, Message::new(data), options)
    }
    pub fn request_postcard<Req: Serialize + ?Sized, Res: DeserializeOwned>(&self, topic: &str, req: &Req, options: Option<RequestOptions>) -> Result<Res, MessagingError> {
      let replies = self.request(topic, Message::from_postcard(req)?, options)?;
      let first = replies.into_iter().next().ok_or_else(|| MessagingError::Other(String::from("messaging request returned no reply")))?;
      first.postcard()
    }
    #[cfg(feature = "json")]
    pub fn request_json<Req: Serialize + ?Sized, Res: DeserializeOwned>(&self, topic: &str, req: &Req, options: Option<RequestOptions>) -> Result<Res, MessagingError> {
      let replies = self.request(topic, Message::from_json(req)?, options)?;
      let first = replies.into_iter().next().ok_or_else(|| MessagingError::Other(String::from("messaging request returned no reply")))?;
      first.json()
    }
  }

  /// Guest handler trait for `wasi:messaging/incoming-handler@0.2.0-draft`.
  pub trait MessagingHandler {
    fn handle(message: Message) -> Result<(), MessagingError>;
  }

  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  #[doc(hidden)]
  pub fn __handle_wasi_messaging_incoming<H: MessagingHandler>(message: wit_ty::Message) -> Result<(), wit_ty::Error> {
    H::handle(Message { handle: message }).map_err(to_wit_err)
  }

  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  pub fn dispatch_handler<H: MessagingHandler>(mut message: Message) -> (Result<(), MessagingError>, Vec<Message>) {
    let replies = Rc::new(RefCell::new(Vec::new()));
    message.replies = Some(Rc::clone(&replies));
    let result = H::handle(message);
    let captured = core::mem::take(&mut *replies.borrow_mut());
    (result, captured)
  }
}

#[cfg(feature = "wasi-cloud")]
#[doc(hidden)]
#[macro_export]
macro_rules! __export_wasi_messaging_guest {
  ($handler:ty, $_macro:literal) => {
    #[cfg(target_arch = "wasm32")]
    mod __cordis_wasi_messaging_export {
      use super::*;
      struct __CordisWasiMessagingGuest;
      impl $crate::wasi_cloud::wit::messaging_handler::exports::wasi::messaging::incoming_handler::Guest for __CordisWasiMessagingGuest {
        fn handle(message: $crate::wasi_cloud::wit::wasi::messaging::types::Message) -> ::core::result::Result<(), $crate::wasi_cloud::wit::wasi::messaging::types::Error> {
          $crate::wasi_cloud::messaging::__handle_wasi_messaging_incoming::<$handler>(message)
        }
      }
      $crate::wasi_cloud::wit::messaging_handler::export_wasi_messaging_handler!(__CordisWasiMessagingGuest with_types_in $crate::wasi_cloud::wit::messaging_handler);
    }
  };
}

#[cfg(not(feature = "wasi-cloud"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __export_wasi_messaging_guest {
  ($handler:ty, $macro:literal) => {
    #[cfg(target_arch = "wasm32")]
    compile_error!(concat!("`", $macro, "` requires enabling the `wasi-cloud` feature on `cordis-package-sdk`"));
  };
}

#[macro_export]
macro_rules! export_messaging_handler {
  ($h:ty) => {
    $crate::__export_wasi_messaging_guest!($h, "export_messaging_handler!");
  };
}

#[macro_export]
macro_rules! messaging_handler {
  ($handler:expr $(,)?) => {
    $crate::messaging_handler!(__CordisFnMessagingHandler, $handler);
  };
  ($name:ident, $handler:expr $(,)?) => {
    struct $name;
    impl $crate::wasi_cloud::messaging::MessagingHandler for $name {
      fn handle(message: $crate::wasi_cloud::messaging::Message) -> ::core::result::Result<(), $crate::wasi_cloud::messaging::MessagingError> {
        ($handler)(message)
      }
    }
    $crate::__export_wasi_messaging_guest!($name, "messaging_handler!");
  };
}

/// Portable relational SQL (`cordis:sql/{types,store}@0.1.0`) guest wrapper.
pub mod sql {
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  use super::wit::cordis::sql::{store as wit_store, store as wit_ty};
  use super::*;

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum SqlError {
    AccessDenied(String),
    InvalidQuery(String),
    Timeout,
    Connection(String),
    LimitExceeded(String),
    Other(String),
  }

  impl_err!(SqlError, |s, f| match s {
    Self::AccessDenied(m) => write!(f, "sql access denied: {m}"),
    Self::InvalidQuery(m) => write!(f, "invalid sql query: {m}"),
    Self::Timeout => f.write_str("sql query timed out"),
    Self::Connection(m) => write!(f, "sql connection error: {m}"),
    Self::LimitExceeded(m) => write!(f, "sql limit exceeded: {m}"),
    Self::Other(m) => f.write_str(m),
  });

  #[derive(Debug, Clone, PartialEq)]
  pub enum SqlValue {
    Null,
    Bool(bool),
    S64(i64),
    F64(f64),
    Text(String),
    Blob(Vec<u8>),
  }

  impl From<bool> for SqlValue {
    fn from(v: bool) -> Self {
      Self::Bool(v)
    }
  }
  impl From<i64> for SqlValue {
    fn from(v: i64) -> Self {
      Self::S64(v)
    }
  }
  impl From<f64> for SqlValue {
    fn from(v: f64) -> Self {
      Self::F64(v)
    }
  }
  impl From<String> for SqlValue {
    fn from(v: String) -> Self {
      Self::Text(v)
    }
  }
  impl From<&str> for SqlValue {
    fn from(v: &str) -> Self {
      Self::Text(String::from(v))
    }
  }
  impl From<Vec<u8>> for SqlValue {
    fn from(v: Vec<u8>) -> Self {
      Self::Blob(v)
    }
  }
  impl From<&[u8]> for SqlValue {
    fn from(v: &[u8]) -> Self {
      Self::Blob(v.to_vec())
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct SqlColumn {
    pub name: String,
    pub type_name: String,
  }

  #[derive(Debug, Clone, Default, PartialEq)]
  pub struct SqlRowSet {
    pub columns: Vec<SqlColumn>,
    pub rows: Vec<Vec<SqlValue>>,
  }

  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
  pub struct SqlExecuteResult {
    pub rows_affected: u64,
    pub last_insert_id: Option<i64>,
  }

  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  fn unsup() -> SqlError {
    SqlError::Other(String::from("cordis:sql requires wasm32 with the `wasi-cloud` feature"))
  }

  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn map_err(err: wit_ty::Error) -> SqlError {
    match err {
      wit_ty::Error::AccessDenied(m) => SqlError::AccessDenied(m),
      wit_ty::Error::InvalidQuery(m) => SqlError::InvalidQuery(m),
      wit_ty::Error::Timeout => SqlError::Timeout,
      wit_ty::Error::Connection(m) => SqlError::Connection(m),
      wit_ty::Error::LimitExceeded(m) => SqlError::LimitExceeded(m),
      wit_ty::Error::Other(m) => SqlError::Other(m),
    }
  }

  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn to_wit_params<'a>(params: &'a [SqlValue]) -> Vec<wit_ty::SqlValueParam<'a>> {
    params
      .iter()
      .map(|v| match v {
        SqlValue::Null => wit_ty::SqlValueParam::Null,
        SqlValue::Bool(b) => wit_ty::SqlValueParam::Bool(*b),
        SqlValue::S64(i) => wit_ty::SqlValueParam::S64(*i),
        SqlValue::F64(f) => wit_ty::SqlValueParam::F64(*f),
        SqlValue::Text(s) => wit_ty::SqlValueParam::Text(s.as_str()),
        SqlValue::Blob(b) => wit_ty::SqlValueParam::Blob(b.as_slice()),
      })
      .collect()
  }

  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn from_wit_row_set(rs: wit_ty::RowSet) -> SqlRowSet {
    SqlRowSet {
      columns: rs.columns.into_iter().map(|c| SqlColumn { name: c.name, type_name: c.type_name }).collect(),
      rows: rs
        .rows
        .into_iter()
        .map(|row| {
          row
            .into_iter()
            .map(|v| match v {
              wit_ty::SqlValueResult::Null => SqlValue::Null,
              wit_ty::SqlValueResult::Bool(b) => SqlValue::Bool(b),
              wit_ty::SqlValueResult::S64(i) => SqlValue::S64(i),
              wit_ty::SqlValueResult::F64(f) => SqlValue::F64(f),
              wit_ty::SqlValueResult::Text(s) => SqlValue::Text(s),
              wit_ty::SqlValueResult::Blob(b) => SqlValue::Blob(b),
            })
            .collect()
        })
        .collect(),
    }
  }

  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn from_wit_exec(res: wit_ty::ExecuteResult) -> SqlExecuteResult {
    SqlExecuteResult { rows_affected: res.rows_affected, last_insert_id: res.last_insert_id }
  }

  pub struct Connection {
    database: String,
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    handle: wit_store::Connection,
  }

  pub struct Transaction {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    handle: wit_store::Transaction,
  }

  impl_named_debug!(
    Connection => "Connection", database;
    Transaction => "Transaction";
  );

  impl Connection {
    pub fn database(&self) -> &str {
      &self.database
    }
  }

  impl_wasi_fns! {
    open(database: &str) -> Result<Connection, SqlError> {
      wit_store::open(database).map(|handle| Connection { database: String::from(database), handle }).map_err(map_err)
    }
  }

  impl_wasi_methods! {
    Connection;
    query(&self, sql: &str, params: &[SqlValue]) -> Result<SqlRowSet, SqlError> {
      self.handle.query(sql, &to_wit_params(params)).map(from_wit_row_set).map_err(map_err)
    }
    execute(&self, sql: &str, params: &[SqlValue]) -> Result<SqlExecuteResult, SqlError> {
      self.handle.execute(sql, &to_wit_params(params)).map(from_wit_exec).map_err(map_err)
    }
    begin(&self) -> Result<Transaction, SqlError> {
      self.handle.begin().map(|handle| Transaction { handle }).map_err(map_err)
    }
  }

  impl_wasi_methods! {
    Transaction;
    query(&self, sql: &str, params: &[SqlValue]) -> Result<SqlRowSet, SqlError> {
      self.handle.query(sql, &to_wit_params(params)).map(from_wit_row_set).map_err(map_err)
    }
    execute(&self, sql: &str, params: &[SqlValue]) -> Result<SqlExecuteResult, SqlError> {
      self.handle.execute(sql, &to_wit_params(params)).map(from_wit_exec).map_err(map_err)
    }
    commit(self) -> Result<(), SqlError> {
      self.handle.commit().map_err(map_err)
    }
    rollback(self) -> Result<(), SqlError> {
      self.handle.rollback().map_err(map_err)
    }
  }
}
