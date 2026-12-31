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
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct LogRecord {
    pub level: Level,
    pub context: String,
    pub message: String,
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
  impl SpanData {
    pub fn new(name: impl Into<String>, span_context: SpanContext) -> Self {
      Self { name: name.into(), span_context, ..Self::default() }
    }
    pub fn with_parent_span_id(mut self, parent_span_id: impl Into<String>) -> Self {
      self.parent_span_id = parent_span_id.into();
      self
    }
    pub fn with_kind(mut self, kind: SpanKind) -> Self {
      self.span_kind = kind;
      self
    }
    pub fn with_start_time(mut self, start_time: Datetime) -> Self {
      self.start_time = start_time;
      self
    }
    pub fn with_end_time(mut self, end_time: Datetime) -> Self {
      self.end_time = end_time;
      self
    }
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl AsRef<str>) -> Self {
      self.attributes.push(KeyValue::new(key, value));
      self
    }
    pub fn with_attribute_kv(mut self, kv: KeyValue) -> Self {
      self.attributes.push(kv);
      self
    }
    pub fn with_event(mut self, event: SpanEvent) -> Self {
      self.events.push(event);
      self
    }
    pub fn with_status(mut self, status: SpanStatus) -> Self {
      self.status = status;
      self
    }
    pub fn with_scope(mut self, scope: InstrumentationScope) -> Self {
      self.instrumentation_scope = scope;
      self
    }
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  mod wit_conv {
    use super::{
      super::{otel_wit, wit::wasi::otel::tracing as wit_tr},
      *,
    };
    pub(super) fn to_wit_ctx(ctx: &SpanContext) -> wit_tr::SpanContext {
      wit_tr::SpanContext {
        trace_id: ctx.trace_id.clone(),
        span_id: ctx.span_id.clone(),
        trace_flags: if ctx.sampled { wit_tr::TraceFlags::SAMPLED } else { wit_tr::TraceFlags::empty() },
        is_remote: ctx.is_remote,
        trace_state: ctx.trace_state.clone(),
      }
    }
    pub(super) fn from_wit_ctx(ctx: wit_tr::SpanContext) -> SpanContext {
      SpanContext {
        trace_id: ctx.trace_id,
        span_id: ctx.span_id,
        sampled: (ctx.trace_flags & wit_tr::TraceFlags::SAMPLED) == wit_tr::TraceFlags::SAMPLED,
        is_remote: ctx.is_remote,
        trace_state: ctx.trace_state,
      }
    }
    pub(super) fn to_wit_span_data(d: &SpanData) -> wit_tr::SpanData {
      wit_tr::SpanData {
        name: d.name.clone(),
        span_context: to_wit_ctx(&d.span_context),
        parent_span_id: d.parent_span_id.clone(),
        span_kind: match d.span_kind {
          SpanKind::Client => wit_tr::SpanKind::Client,
          SpanKind::Server => wit_tr::SpanKind::Server,
          SpanKind::Producer => wit_tr::SpanKind::Producer,
          SpanKind::Consumer => wit_tr::SpanKind::Consumer,
          SpanKind::Internal => wit_tr::SpanKind::Internal,
        },
        start_time: otel_wit::to_dt(d.start_time),
        end_time: otel_wit::to_dt(d.end_time),
        attributes: d.attributes.iter().map(otel_wit::to_kv).collect(),
        events: d.events.iter().map(|e| wit_tr::Event { name: e.name.clone(), time: otel_wit::to_dt(e.time), attributes: e.attributes.iter().map(otel_wit::to_kv).collect() }).collect(),
        links: d.links.iter().map(|l| wit_tr::Link { span_context: to_wit_ctx(&l.span_context), attributes: l.attributes.iter().map(otel_wit::to_kv).collect() }).collect(),
        status: match &d.status {
          SpanStatus::Unset => wit_tr::Status::Unset,
          SpanStatus::Ok => wit_tr::Status::Ok,
          SpanStatus::Error(msg) => wit_tr::Status::Error(msg.clone()),
        },
        instrumentation_scope: otel_wit::to_scope(&d.instrumentation_scope),
        dropped_attributes: d.dropped_attributes,
        dropped_events: d.dropped_events,
        dropped_links: d.dropped_links,
      }
    }
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  pub fn outer_span_context() -> SpanContext {
    wit_conv::from_wit_ctx(wit::wasi::otel::tracing::outer_span_context())
  }
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  pub fn outer_span_context() -> SpanContext {
    SpanContext::default()
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  pub fn on_start(context: &SpanContext) {
    wit::wasi::otel::tracing::on_start(&wit_conv::to_wit_ctx(context));
  }
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  pub fn on_start(_context: &SpanContext) {}
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  pub fn on_end(span_data: &SpanData) {
    wit::wasi::otel::tracing::on_end(&wit_conv::to_wit_span_data(span_data));
  }
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  pub fn on_end(_span_data: &SpanData) {}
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
    pub fn set_attribute(&mut self, key: impl Into<String>, value: impl AsRef<str>) -> &mut Self {
      self.data.attributes.push(KeyValue::new(key, value));
      self
    }
    pub fn set_attribute_kv(&mut self, kv: KeyValue) -> &mut Self {
      self.data.attributes.push(kv);
      self
    }
    pub fn add_event(&mut self, event: SpanEvent) -> &mut Self {
      self.data.events.push(event);
      self
    }
    pub fn set_status(&mut self, status: SpanStatus) -> &mut Self {
      self.data.status = status;
      self
    }
    pub fn set_kind(&mut self, kind: SpanKind) -> &mut Self {
      self.data.span_kind = kind;
      self
    }
    pub fn set_start_time(&mut self, start_time: Datetime) -> &mut Self {
      self.data.start_time = start_time;
      self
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
      super::{otel_wit, wit::wasi::otel::metrics as wit_m},
      *,
    };
    fn to_temp(t: Temporality) -> wit_m::Temporality {
      match t {
        Temporality::Cumulative => wit_m::Temporality::Cumulative,
        Temporality::Delta => wit_m::Temporality::Delta,
        Temporality::LowMemory => wit_m::Temporality::LowMemory,
      }
    }
    fn to_dp(dp: &MetricDataPoint) -> wit_m::DataPoint {
      wit_m::DataPoint {
        attributes: dp.attributes.iter().map(otel_wit::to_kv).collect(),
        value: match dp.value {
          MetricValue::F64(v) => wit_m::DataValue::F64(v),
          MetricValue::S64(v) => wit_m::DataValue::S64(v),
          MetricValue::U64(v) => wit_m::DataValue::U64(v),
        },
      }
    }
    pub(super) fn to_wit_rm(rm: &ResourceMetrics) -> wit_m::ResourceMetrics {
      wit_m::ResourceMetrics {
        resource: otel_wit::to_resource(&rm.resource),
        scope_metrics: rm
          .scope_metrics
          .iter()
          .map(|sm| wit_m::ScopeMetrics {
            scope: otel_wit::to_scope(&sm.scope),
            metrics: sm
              .metrics
              .iter()
              .map(|m| wit_m::Metric {
                name: m.name.clone(),
                description: m.description.clone(),
                unit: m.unit.clone(),
                data: match &m.data {
                  MetricData::Gauge { data_points, start_time, time } => {
                    wit_m::MetricData::Gauge(wit_m::Gauge { data_points: data_points.iter().map(to_dp).collect(), start_time: start_time.map(otel_wit::to_dt), time: otel_wit::to_dt(*time) })
                  }
                  MetricData::Sum { data_points, start_time, time, temporality, is_monotonic } => wit_m::MetricData::Sum(wit_m::Sum {
                    data_points: data_points.iter().map(to_dp).collect(),
                    start_time: otel_wit::to_dt(*start_time),
                    time: otel_wit::to_dt(*time),
                    temporality: to_temp(*temporality),
                    is_monotonic: *is_monotonic,
                  }),
                  MetricData::Histogram { data_points, start_time, time, temporality } => wit_m::MetricData::Histogram(wit_m::Histogram {
                    data_points: data_points
                      .iter()
                      .map(|hp| wit_m::HistogramDataPoint {
                        attributes: hp.attributes.iter().map(otel_wit::to_kv).collect(),
                        count: hp.count,
                        bounds: hp.bounds.clone(),
                        bucket_counts: hp.bucket_counts.clone(),
                        min: hp.min,
                        max: hp.max,
                        sum: hp.sum,
                      })
                      .collect(),
                    start_time: otel_wit::to_dt(*start_time),
                    time: otel_wit::to_dt(*time),
                    temporality: to_temp(*temporality),
                  }),
                },
              })
              .collect(),
          })
          .collect(),
      }
    }
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  pub fn export(rm: &ResourceMetrics) -> Result<(), String> {
    super::wit::wasi::otel::metrics::export(&wit_conv::to_wit_rm(rm))
  }
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  pub fn export(_rm: &ResourceMetrics) -> Result<(), String> {
    Ok(())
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
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  pub fn on_emit(record: &OtelLogRecord) {
    use super::{otel_wit, wit::wasi::otel::logs as wit_l};
    let wit_rec = wit_l::LogRecord {
      timestamp: record.timestamp.map(otel_wit::to_dt),
      observed_timestamp: record.observed_timestamp.map(otel_wit::to_dt),
      severity_text: record.severity_text.clone(),
      severity_number: record.severity_number,
      body: record.body.clone(),
      attributes: record.attributes.as_ref().map(|a| a.iter().map(otel_wit::to_kv).collect()),
      event_name: record.event_name.clone(),
      resource: record.resource.as_ref().map(otel_wit::to_resource),
      instrumentation_scope: record.instrumentation_scope.as_ref().map(otel_wit::to_scope),
    };
    wit_l::on_emit(&wit_rec);
  }
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  pub fn on_emit(_record: &OtelLogRecord) {}
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
mod otel_wit {
  use super::{
    metrics::OtelResource,
    tracing::{Datetime, InstrumentationScope, KeyValue},
    wit::wasi::{clocks::wall_clock as wit_clock, otel::types as wit_ty},
  };
  pub(super) fn to_dt(dt: Datetime) -> wit_clock::Datetime {
    wit_clock::Datetime { seconds: dt.seconds, nanoseconds: dt.nanoseconds }
  }
  pub(super) fn to_kv(kv: &KeyValue) -> wit_ty::KeyValue {
    wit_ty::KeyValue { key: kv.key.clone(), value: kv.value.clone() }
  }
  pub(super) fn to_resource(r: &OtelResource) -> wit_ty::Resource {
    wit_ty::Resource { attributes: r.attributes.iter().map(to_kv).collect(), schema_url: r.schema_url.clone() }
  }
  pub(super) fn to_scope(s: &InstrumentationScope) -> wit_ty::InstrumentationScope {
    wit_ty::InstrumentationScope { name: s.name.clone(), version: s.version.clone(), schema_url: s.schema_url.clone(), attributes: s.attributes.iter().map(to_kv).collect() }
  }
}
