//! `#![no_std]` + `alloc` binary `postcard` framing, depth-bounded codec helpers,
//! and core config value wire encoding shared by `cordis-package-wasm` and `cordis-package-sdk`.

use serde::{Deserialize, Serialize};

/// Structured log severity level for `cordis:plugin/host@1.0.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HostLogLevel {
  Trace,
  Debug,
  Info,
  Warn,
  Error,
}

pub mod codec {
  use alloc::format;
  use alloc::string::String;
  use alloc::vec::Vec;
  use cordis_integrity::codec::{PostcardDecodeError, decode_postcard_with_limits};
  use core::fmt;
  use postcard::ser_flavors::Flavor;
  use serde::Serialize;
  use serde::de::DeserializeOwned;

  pub const DEFAULT_MAX_WIRE_PAYLOAD_BYTES: usize = 1024 * 1024;
  pub const MAX_WIRE_PAYLOAD_BYTES: usize = DEFAULT_MAX_WIRE_PAYLOAD_BYTES;
  pub const DEFAULT_MAX_WIRE_DEPTH: usize = 128;

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum GuestError {
    Postcard(postcard::Error),
    TrailingBytes { remaining: usize },
    PayloadTooLarge { size: usize, limit: usize },
    DepthExceeded { max: usize },
    Host(String),
    HandlerNotFound(String),
    ConfigDecode(String),
  }

  impl fmt::Display for GuestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::Postcard(err) => write!(f, "postcard codec error: {err}"),
        Self::TrailingBytes { remaining } => write!(f, "postcard trailing bytes rejected ({remaining} unread)"),
        Self::PayloadTooLarge { size, limit } => write!(f, "wire payload size {size} bytes exceeds limit of {limit} bytes"),
        Self::DepthExceeded { max } => write!(f, "wire payload nesting depth exceeds limit of {max}"),
        Self::Host(msg) => f.write_str(msg),
        Self::HandlerNotFound(event) => write!(f, "no handler registered for event \"{event}\""),
        Self::ConfigDecode(msg) => write!(f, "config decode error: {msg}"),
      }
    }
  }

  impl core::error::Error for GuestError {}

  impl serde::de::Error for GuestError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
      Self::ConfigDecode(format!("{msg}"))
    }
  }

  impl From<postcard::Error> for GuestError {
    fn from(err: postcard::Error) -> Self {
      Self::Postcard(err)
    }
  }

  impl From<GuestError> for String {
    fn from(err: GuestError) -> Self {
      format!("{err}")
    }
  }

  #[doc(hidden)]
  pub const INITIAL_ENCODE_CAPACITY: usize = 256;

  struct BoundedMutVec<'a> {
    buf: &'a mut Vec<u8>,
    limit: usize,
    overflow_size: &'a mut Option<usize>,
  }

  impl Flavor for BoundedMutVec<'_> {
    type Output = ();

    fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
      let next_len = self.buf.len().saturating_add(1);
      if next_len > self.limit {
        *self.overflow_size = Some(next_len);
        return Err(postcard::Error::SerializeBufferFull);
      }
      self.buf.push(data);
      Ok(())
    }

    fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
      let next_len = self.buf.len().saturating_add(data.len());
      if next_len > self.limit {
        *self.overflow_size = Some(next_len);
        return Err(postcard::Error::SerializeBufferFull);
      }
      self.buf.extend_from_slice(data);
      Ok(())
    }

    fn finalize(self) -> Result<Self::Output, postcard::Error> {
      Ok(())
    }
  }

  #[doc(hidden)]
  pub fn encode_into_bounded<T: Serialize + ?Sized>(value: &T, buf: &mut Vec<u8>, max_bytes: usize) -> Result<(), GuestError> {
    buf.clear();
    let mut overflow_size = None;
    let flavor = BoundedMutVec { buf, limit: max_bytes, overflow_size: &mut overflow_size };
    match postcard::serialize_with_flavor(value, flavor) {
      Ok(()) => Ok(()),
      Err(postcard::Error::SerializeBufferFull) => {
        buf.clear();
        if let Some(size) = overflow_size { Err(GuestError::PayloadTooLarge { size, limit: max_bytes }) } else { Err(GuestError::Postcard(postcard::Error::SerializeBufferFull)) }
      }
      Err(err) => {
        buf.clear();
        Err(GuestError::Postcard(err))
      }
    }
  }

  /// Encodes `value` into a `postcard` binary frame bounded by `max_bytes`.
  ///
  /// ```
  /// use cordis_package_wasm::wire::codec::{GuestError, decode_bounded, encode_bounded};
  ///
  /// let bytes = encode_bounded(&42u32, 16).unwrap();
  /// assert_eq!(decode_bounded::<u32>(&bytes, 16).unwrap(), 42);
  /// assert!(matches!(
  ///     encode_bounded(&[0u8; 32][..], 8),
  ///     Err(GuestError::PayloadTooLarge { limit: 8, .. })
  /// ));
  /// ```
  pub fn encode_bounded<T: Serialize + ?Sized>(value: &T, max_bytes: usize) -> Result<Vec<u8>, GuestError> {
    let mut buf = Vec::with_capacity(INITIAL_ENCODE_CAPACITY.min(max_bytes));
    encode_into_bounded(value, &mut buf, max_bytes)?;
    Ok(buf)
  }

  pub fn decode_bounded_with_depth<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<T, GuestError> {
    decode_postcard_with_limits(bytes, max_bytes, max_depth).map_err(|err| match err {
      PostcardDecodeError::PayloadTooLarge { actual, max } => GuestError::PayloadTooLarge { size: actual, limit: max },
      PostcardDecodeError::DepthExceeded { max } => GuestError::DepthExceeded { max },
      PostcardDecodeError::TrailingBytes { count } => GuestError::TrailingBytes { remaining: count },
      PostcardDecodeError::Postcard(err) => GuestError::Postcard(err),
    })
  }

  pub fn decode_bounded<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T, GuestError> {
    decode_bounded_with_depth(bytes, max_bytes, DEFAULT_MAX_WIRE_DEPTH)
  }

  pub fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, GuestError> {
    encode_bounded(value, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
  }

  pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    decode_bounded(bytes, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
  }
}

pub mod config {
  use alloc::collections::BTreeMap;
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  /// Maximum nesting depth permitted when deserializing [`WasmConfigEntry`] trees.
  pub const MAX_CONFIG_DECODE_DEPTH: usize = 32;

  /// Named object field referencing an indexed node inside [`WasmConfigEntry::nodes`].
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WasmConfigField {
    pub key: String,
    pub node: u32,
  }

  /// Top-level configuration entry passed to `guest.apply` as `Vec<WasmConfigEntry>`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WasmConfigEntry {
    pub key: String,
    pub value: WasmConfigValue,
    pub nodes: Vec<WasmConfigValue>,
  }

  /// Indexed configuration value node used by [`WasmConfigEntry`].
  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub enum WasmConfigValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<u32>),
    Object(Vec<WasmConfigField>),
  }

  impl PartialEq for WasmConfigValue {
    fn eq(&self, other: &Self) -> bool {
      match (self, other) {
        (Self::Null, Self::Null) => true,
        (Self::Bool(a), Self::Bool(b)) => a == b,
        (Self::Int(a), Self::Int(b)) => a == b,
        (Self::Float(a), Self::Float(b)) => a.to_bits() == b.to_bits(),
        (Self::String(a), Self::String(b)) => a == b,
        (Self::Array(a), Self::Array(b)) => a == b,
        (Self::Object(a), Self::Object(b)) => a == b,
        _ => false,
      }
    }
  }

  impl Eq for WasmConfigValue {}

  /// Looks up the first string value with the given `key` in a [`WasmConfigEntry`] slice.
  pub fn config_entry_str<'a>(entries: &'a [WasmConfigEntry], key: &str) -> Option<&'a str> {
    entries.iter().find_map(|entry| {
      if entry.key == key
        && let WasmConfigValue::String(ref value) = entry.value
      {
        Some(value.as_str())
      } else {
        None
      }
    })
  }

  /// `#![no_std]` + `alloc` configuration value wire-compatible with `cordis_spec::ConfigValue`.
  #[derive(Debug, Clone, Default, Serialize, Deserialize)]
  pub enum WireConfigValue {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<WireConfigValue>),
    Object(Vec<(String, WireConfigValue)>),
  }

  impl PartialEq for WireConfigValue {
    fn eq(&self, other: &Self) -> bool {
      match (self, other) {
        (Self::Null, Self::Null) => true,
        (Self::Bool(a), Self::Bool(b)) => a == b,
        (Self::Int(a), Self::Int(b)) => a == b,
        (Self::Float(a), Self::Float(b)) => a.to_bits() == b.to_bits(),
        (Self::String(a), Self::String(b)) => a == b,
        (Self::Array(a), Self::Array(b)) => a == b,
        (Self::Object(a), Self::Object(b)) => a == b,
        _ => false,
      }
    }
  }

  impl Eq for WireConfigValue {}

  /// Supported scalar/structural field types in a plugin [`ConfigSchema`].
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum ConfigFieldType {
    #[serde(alias = "str")]
    String,
    #[serde(alias = "integer", alias = "i64")]
    Int,
    #[serde(alias = "f64")]
    Float,
    #[serde(alias = "num")]
    Number,
    #[serde(alias = "boolean")]
    Bool,
    #[serde(alias = "list")]
    Array,
    #[serde(alias = "map")]
    Object,
    Any,
  }

  impl ConfigFieldType {
    pub fn parse(raw: &str) -> Option<Self> {
      match raw.trim().to_ascii_lowercase().as_str() {
        "string" | "str" => Some(Self::String),
        "int" | "integer" | "i64" => Some(Self::Int),
        "float" | "f64" => Some(Self::Float),
        "number" | "num" => Some(Self::Number),
        "bool" | "boolean" => Some(Self::Bool),
        "array" | "list" => Some(Self::Array),
        "object" | "map" => Some(Self::Object),
        "any" => Some(Self::Any),
        _ => None,
      }
    }

    pub const fn as_str(self) -> &'static str {
      match self {
        Self::String => "string",
        Self::Int => "int",
        Self::Float => "float",
        Self::Number => "number",
        Self::Bool => "bool",
        Self::Array => "array",
        Self::Object => "object",
        Self::Any => "any",
      }
    }
  }

  /// Per-field type, requirement, secret, and default specification inside [`ConfigSchema`].
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  #[serde(bound(deserialize = "V: Deserialize<'de>"))]
  pub struct ConfigFieldSchema<V = WireConfigValue> {
    #[serde(rename = "type")]
    pub field_type: ConfigFieldType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub secret: bool,
    #[serde(default)]
    pub default: Option<V>,
  }

  impl<V: PartialEq> Eq for ConfigFieldSchema<V> {}

  impl<V> ConfigFieldSchema<V> {
    pub const fn optional(field_type: ConfigFieldType) -> Self {
      Self { field_type, required: false, secret: false, default: None }
    }

    pub const fn required(field_type: ConfigFieldType) -> Self {
      Self { field_type, required: true, secret: false, default: None }
    }

    pub const fn with_secret(mut self, secret: bool) -> Self {
      self.secret = secret;
      self
    }

    pub fn with_default(mut self, default: V) -> Self {
      self.default = Some(default);
      self
    }
  }

  /// Declarative typed configuration schema shared across host manifests and `#![no_std]` guest SDK.
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  #[serde(bound(deserialize = "V: Deserialize<'de>"))]
  pub struct ConfigSchema<V = WireConfigValue> {
    #[serde(default)]
    pub fields: BTreeMap<String, ConfigFieldSchema<V>>,
    #[serde(default)]
    pub strict: bool,
  }

  impl<V: PartialEq> Eq for ConfigSchema<V> {}

  impl<V> Default for ConfigSchema<V> {
    fn default() -> Self {
      Self { fields: BTreeMap::new(), strict: false }
    }
  }

  impl<V> ConfigSchema<V> {
    pub fn new() -> Self {
      Self::default()
    }

    pub fn with_field(mut self, name: impl Into<String>, field_type: ConfigFieldType, required: bool) -> Self {
      self.fields.insert(name.into(), ConfigFieldSchema { field_type, required, secret: false, default: None });
      self
    }

    pub fn with_strict(mut self, strict: bool) -> Self {
      self.strict = strict;
      self
    }
  }
}

macro_rules! wire_dto {
  ($(copy $name:ident { $field:ident: $ty:ty };)+) => {
    $(
      #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
      pub struct $name {
        pub $field: $ty,
      }
    )+
  };
  ($($name:ident { $field:ident: $ty:ty };)+) => {
    $(
      #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
      pub struct $name {
        pub $field: $ty,
      }
    )+
  };
}

fn map_encode_err(err: codec::GuestError) -> postcard::Error {
  match err {
    codec::GuestError::Postcard(e) => e,
    codec::GuestError::PayloadTooLarge { .. } => postcard::Error::SerializeBufferFull,
    _ => postcard::Error::SerdeSerCustom,
  }
}

fn map_decode_err(err: codec::GuestError) -> postcard::Error {
  match err {
    codec::GuestError::Postcard(e) => e,
    _ => postcard::Error::DeserializeBadEncoding,
  }
}

fn encode_validated<T: serde::Serialize + ?Sized>(value: &T, valid: Result<(), &'static str>) -> Result<alloc::vec::Vec<u8>, codec::GuestError> {
  valid.map_err(|_| codec::GuestError::Postcard(postcard::Error::SerdeSerCustom))?;
  codec::encode(value)
}

fn decode_validated<T: serde::de::DeserializeOwned>(bytes: &[u8], validate: impl FnOnce(&T) -> Result<(), &'static str>) -> Result<T, codec::GuestError> {
  let value: T = codec::decode(bytes)?;
  validate(&value).map_err(|_| codec::GuestError::Postcard(postcard::Error::DeserializeBadEncoding))?;
  Ok(value)
}

pub mod fs {
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum EntryType {
    File,
    Directory,
    Symlink,
    Other,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct Stats {
    pub entry_type: EntryType,
    pub size: u64,
    pub mtime_ms: i64,
    pub mode: Option<u32>,
    pub ino: Option<u64>,
    pub dev: Option<u64>,
    pub version: Option<String>,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct DirEntry {
    pub name: String,
    pub entry_type: EntryType,
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum WatchEventKind {
    Create,
    Modify,
    Remove,
    Any,
    CreateDir,
    RemoveDir,
  }

  impl WatchEventKind {
    pub const fn is_dir(self) -> bool {
      matches!(self, Self::CreateDir | Self::RemoveDir)
    }

    pub const fn is_file(self) -> bool {
      !self.is_dir()
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub struct WatchEvent {
    pub path: String,
    pub kind: WatchEventKind,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct MkdirRequest {
    pub path: String,
    pub recursive: bool,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RemoveRequest {
    pub path: String,
    pub recursive: bool,
    pub force: bool,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RenameRequest {
    pub from: String,
    pub to: String,
  }

  wire_dto! {
    ReadFileRequest { path: String };
    ReadFileResponse { data: Vec<u8> };
    ReadDirResponse { entries: Vec<DirEntry> };
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WriteFileRequest {
    pub path: String,
    pub data: Vec<u8>,
  }

  pub type StatRequest = ReadFileRequest;
  pub type ReadDirRequest = ReadFileRequest;
}

/// Shared `postcard` wire DTOs and `SERVICE_*` constants for built-in Cordis host services.
pub mod services {
  pub const SERVICE_FS: &str = "fs";
  pub const SERVICE_HTTP: &str = "http";
  pub const SERVICE_TIMER: &str = "timer";
  pub const SERVICE_LOGGER: &str = "logger";
  pub const SERVICE_ENV: &str = "env";
  pub const SERVICE_SERVER: &str = "server";
  pub const SERVICE_SSR: &str = "ssr";
  pub const SERVICE_KV: &str = "kv";
  pub const SERVICE_VARIABLES: &str = "variables";

  pub mod http {
    use super::server::POSTCARD_CONTENT_TYPE;
    use crate::wire::codec::GuestError;
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;
    use core::str::Utf8Error;
    use serde::{Deserialize, Serialize, de::DeserializeOwned};

    /// Returns `true` if `s` is a valid non-empty RFC 9110 HTTP token (`1*tchar`).
    #[inline]
    pub fn is_valid_http_token(s: &str) -> bool {
      !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'))
    }

    /// Returns `true` if `value` is a valid RFC 9110 HTTP field value.
    #[inline]
    pub fn is_valid_http_field_value(value: &str) -> bool {
      value.bytes().all(|b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
    }

    /// Returns `true` if `s` is a valid RFC 9110 HTTP header value.
    #[inline]
    pub fn is_valid_http_header_value(s: &str) -> bool {
      is_valid_http_field_value(s)
    }

    /// Validates all `(name, value)` HTTP headers in O(n) with zero heap allocations.
    #[inline]
    pub fn validate_http_headers(headers: &[(String, String)]) -> Result<(), &'static str> {
      for (name, value) in headers {
        if !is_valid_http_token(name) {
          return Err("invalid HTTP header name");
        }
        if !is_valid_http_header_value(value) {
          return Err("invalid HTTP header value");
        }
      }
      Ok(())
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpRequest {
      pub method: String,
      pub url: String,
      pub headers: Vec<(String, String)>,
      pub body: Vec<u8>,
      pub timeout_ms: Option<u64>,
    }

    macro_rules! http_request_builders {
      () => {
        pub fn get(url: impl Into<String>) -> Self {
          Self::new("GET", url)
        }
        pub fn post(url: impl Into<String>) -> Self {
          Self::new("POST", url)
        }
        pub fn put(url: impl Into<String>) -> Self {
          Self::new("PUT", url)
        }
        pub fn patch(url: impl Into<String>) -> Self {
          Self::new("PATCH", url)
        }
        pub fn delete(url: impl Into<String>) -> Self {
          Self::new("DELETE", url)
        }
        pub fn head(url: impl Into<String>) -> Self {
          Self::new("HEAD", url)
        }
        pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
          self.headers.push((name.into(), value.into()));
          self
        }
        pub fn headers<I, K, V>(mut self, headers: I) -> Self
        where
          I: IntoIterator<Item = (K, V)>,
          K: Into<String>,
          V: Into<String>,
        {
          self.headers.extend(headers.into_iter().map(|(k, v)| (k.into(), v.into())));
          self
        }
        pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
          self.timeout_ms = Some(timeout_ms);
          self
        }
        #[inline]
        pub fn validate_headers(&self) -> Result<(), &'static str> {
          validate_http_headers(&self.headers)
        }
      };
    }

    impl HttpRequest {
      pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self { method: method.into(), url: url.into(), headers: Vec::new(), body: Vec::new(), timeout_ms: None }
      }

      http_request_builders!();

      pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
      }

      pub fn body_text(mut self, body: impl Into<String>) -> Self {
        self.body = body.into().into_bytes();
        self
      }

      pub fn body_postcard<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, GuestError> {
        self.body = crate::wire::codec::encode(value)?;
        if !self.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-type")) {
          self.headers.push(("content-type".to_string(), POSTCARD_CONTENT_TYPE.to_string()));
        }
        Ok(self)
      }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpResponse {
      pub status: u16,
      pub headers: Vec<(String, String)>,
      pub body: Vec<u8>,
    }

    impl HttpResponse {
      pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
      }

      pub const fn is_client_error(&self) -> bool {
        self.status >= 400 && self.status < 500
      }

      pub const fn is_server_error(&self) -> bool {
        self.status >= 500 && self.status < 600
      }

      pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
      }

      pub fn text(&self) -> Result<&str, Utf8Error> {
        core::str::from_utf8(&self.body)
      }

      pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
        crate::wire::codec::decode(&self.body)
      }

      #[inline]
      pub fn validate_headers(&self) -> Result<(), &'static str> {
        validate_http_headers(&self.headers)
      }
    }

    pub type HttpStreamOpenRequest = HttpRequest;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamOpenResponse {
      pub stream_id: u64,
      pub status: u16,
      pub headers: Vec<(String, String)>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamReadRequest {
      pub stream_id: u64,
      pub max_bytes: Option<u32>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamReadResponse {
      pub chunk: Vec<u8>,
      pub eof: bool,
    }

    wire_dto! {
      copy HttpStreamCloseRequest { stream_id: u64 };
      copy HttpStreamCloseResponse { closed: bool };
      copy HttpStreamWriteResponse { written: u32 };
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamRequestOpenRequest {
      pub method: String,
      pub url: String,
      pub headers: Vec<(String, String)>,
      pub timeout_ms: Option<u64>,
    }

    impl HttpStreamRequestOpenRequest {
      pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self { method: method.into(), url: url.into(), headers: Vec::new(), timeout_ms: None }
      }

      http_request_builders!();
    }

    pub type HttpStreamRequestOpenResponse = HttpStreamCloseRequest;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamWriteRequest {
      pub stream_id: u64,
      pub chunk: Vec<u8>,
    }

    pub type HttpStreamFinishRequest = HttpStreamCloseRequest;
  }

  pub mod server {
    use super::super::{decode_validated, encode_validated, map_decode_err, map_encode_err};
    use crate::wire::codec::GuestError;
    use alloc::collections::BTreeMap;
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;
    use core::str::Utf8Error;
    use serde::{Deserialize, Serialize, de::DeserializeOwned};

    pub const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterRouteRequest {
      pub method: String,
      pub path: String,
      pub event_name: String,
    }

    wire_dto! {
      copy RegisterRouteResponse { route_id: u64 };
      copy UnregisterRouteResponse { removed: bool };
    }

    pub type UnregisterRouteRequest = RegisterRouteResponse;

    macro_rules! impl_validated_envelope_codec {
      ($($ty:ty),+ $(,)?) => {
        $(
          impl $ty {
            pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
              self.to_postcard_bounded().map_err(map_encode_err)
            }
            pub fn to_postcard_bounded(&self) -> Result<Vec<u8>, GuestError> {
              encode_validated(self, self.validate_headers())
            }
            pub fn from_postcard_bounded(bytes: &[u8]) -> Result<Self, GuestError> {
              decode_validated(bytes, Self::validate_headers)
            }
            pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
              Self::from_postcard_bounded(bytes).map_err(map_decode_err)
            }
          }
        )+
      };
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpRequestEnvelope {
      pub method: String,
      pub url: String,
      pub path: String,
      pub query: Vec<(String, String)>,
      pub headers: Vec<(String, String)>,
      pub params: BTreeMap<String, String>,
      pub body: Vec<u8>,
    }

    impl HttpRequestEnvelope {
      pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
      }

      pub fn query_param(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
      }

      pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name).map(String::as_str)
      }

      pub fn text(&self) -> Result<&str, Utf8Error> {
        core::str::from_utf8(&self.body)
      }

      pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
        crate::wire::codec::decode(&self.body)
      }

      #[inline]
      pub fn validate_headers(&self) -> Result<(), &'static str> {
        super::http::validate_http_headers(&self.headers)
      }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpResponseEnvelope {
      pub status: u16,
      pub status_text: String,
      pub headers: Vec<(String, String)>,
      pub body: Vec<u8>,
    }

    impl HttpResponseEnvelope {
      pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self { status, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), POSTCARD_CONTENT_TYPE.to_string())], body }
      }

      pub fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self::new(200, body.into())
      }

      pub fn created(body: impl Into<Vec<u8>>) -> Self {
        Self::new(201, body.into())
      }

      pub fn no_content() -> Self {
        Self { status: 204, status_text: String::new(), headers: Vec::new(), body: Vec::new() }
      }

      pub fn bad_request(message: impl Into<String>) -> Self {
        Self::text(message).status(400)
      }

      pub fn not_found(message: impl Into<String>) -> Self {
        Self::text(message).status(404)
      }

      pub fn internal_error(message: impl Into<String>) -> Self {
        Self::text(message).status(500)
      }

      pub fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
      }

      pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
      }

      pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, postcard::Error> {
        Ok(Self::new(200, crate::wire::codec::encode(value).map_err(map_encode_err)?))
      }

      pub fn text(body: impl Into<String>) -> Self {
        Self { status: 200, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), "text/plain;charset=UTF-8".to_string())], body: body.into().into_bytes() }
      }

      #[inline]
      pub fn validate_headers(&self) -> Result<(), &'static str> {
        if !super::http::is_valid_http_header_value(&self.status_text) {
          return Err("invalid HTTP status text");
        }
        super::http::validate_http_headers(&self.headers)
      }
    }

    impl_validated_envelope_codec!(HttpRequestEnvelope, HttpResponseEnvelope);

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamRouteResponse {
      pub status: u16,
      pub status_text: String,
      pub headers: Vec<(String, String)>,
      pub stream_id: u64,
      pub initial_chunk: Vec<u8>,
      pub eof: bool,
    }

    impl HttpStreamRouteResponse {
      pub fn new(status: u16, stream_id: u64) -> Self {
        Self { status, status_text: String::new(), headers: Vec::new(), stream_id, initial_chunk: Vec::new(), eof: false }
      }

      pub fn ok(stream_id: u64) -> Self {
        Self::new(200, stream_id)
      }

      pub fn sse(stream_id: u64) -> Self {
        Self::ok(stream_id).header("content-type", "text/event-stream; charset=utf-8").header("cache-control", "no-cache")
      }

      pub fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
      }

      pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
      }

      pub fn initial_chunk(mut self, chunk: impl Into<Vec<u8>>) -> Self {
        self.initial_chunk = chunk.into();
        self
      }

      pub fn eof(mut self, eof: bool) -> Self {
        self.eof = eof;
        self
      }

      #[inline]
      pub fn validate_headers(&self) -> Result<(), &'static str> {
        if !super::http::is_valid_http_header_value(&self.status_text) {
          return Err("invalid HTTP status text");
        }
        super::http::validate_http_headers(&self.headers)
      }
    }

    pub type HttpStreamChunkRequest = super::http::HttpStreamReadRequest;
    pub type HttpStreamChunkResponse = super::http::HttpStreamReadResponse;
    pub type HttpStreamRouteCloseRequest = super::http::HttpStreamCloseRequest;
    pub type HttpStreamRouteCloseResponse = super::http::HttpStreamCloseResponse;
  }

  pub mod ssr {
    use alloc::borrow::ToOwned;
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::fmt;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum HeadElement {
      Meta { name: String, content: String },
      Link { rel: String, href: String },
      Style(String),
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum HtmlNode {
      Text(String),
      Element { tag: String, attrs: Vec<(String, String)>, children: Vec<HtmlNode> },
    }

    impl HtmlNode {
      pub fn text(s: impl Into<String>) -> Self {
        Self::Text(s.into())
      }

      pub fn element(tag: impl Into<String>) -> Self {
        Self::Element { tag: tag.into(), attrs: Vec::new(), children: Vec::new() }
      }

      pub fn attr(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        if let Self::Element { ref mut attrs, .. } = self {
          attrs.push((name.into(), value.into()));
        }
        self
      }

      pub fn child(mut self, child: impl Into<Self>) -> Self {
        if let Self::Element { ref mut children, .. } = self {
          children.push(child.into());
        }
        self
      }

      pub fn children(mut self, items: impl IntoIterator<Item = impl Into<Self>>) -> Self {
        if let Self::Element { ref mut children, .. } = self {
          children.extend(items.into_iter().map(Into::into));
        }
        self
      }
    }

    impl From<String> for HtmlNode {
      fn from(s: String) -> Self {
        Self::Text(s)
      }
    }

    impl From<&str> for HtmlNode {
      fn from(s: &str) -> Self {
        Self::Text(s.to_owned())
      }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum FragmentBody {
      Text(String),
      Nodes(Vec<HtmlNode>),
      Error(String),
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FragmentRequest {
      pub slot_id: u64,
      pub plugin: String,
      pub fragment: String,
      pub path: String,
      pub props: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FragmentResponse {
      pub slot_id: u64,
      pub head: Vec<HeadElement>,
      pub body: FragmentBody,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RenderFragmentRequest {
      pub fragment: String,
      pub path: String,
      pub props: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RenderFragmentResponse {
      pub head: Vec<HeadElement>,
      pub body: FragmentBody,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterHeadHookRequest {
      pub event_name: String,
      pub priority: i32,
    }

    wire_dto! {
      copy RegisterHeadHookResponse { hook_id: u64 };
      copy RegisterSlotProviderResponse { slot_id: u64 };
    }
    wire_dto! {
      RenderTemplateResponse { html: String };
    }

    pub type UnregisterHeadHookRequest = RegisterHeadHookResponse;
    pub type UnregisterHeadHookResponse = super::server::UnregisterRouteResponse;

    pub const DEFAULT_MAX_JSON_DEPTH: usize = 128;

    /// Wire-compatible with `cordis_template::TemplateValue` (exact 7-variant order).
    #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
    pub enum TemplateValue {
      #[default]
      Null,
      Bool(bool),
      Int(i64),
      Float(f64),
      String(String),
      List(Vec<TemplateValue>),
      Map(BTreeMap<String, TemplateValue>),
    }

    impl TemplateValue {
      pub fn to_postcard(&self) -> Result<Vec<u8>, crate::wire::codec::GuestError> {
        crate::wire::codec::encode(self)
      }

      pub fn from_postcard(bytes: &[u8]) -> Result<Self, crate::wire::codec::GuestError> {
        crate::wire::codec::decode(bytes)
      }

      #[cfg(feature = "std")]
      pub fn from_postcard_map(bytes: &[u8]) -> Result<std::collections::HashMap<String, Self>, crate::wire::codec::GuestError> {
        let map: BTreeMap<String, Self> = crate::wire::codec::decode(bytes)?;
        Ok(map.into_iter().collect())
      }

      pub fn is_truthy(&self) -> bool {
        match self {
          Self::Null => false,
          Self::Bool(b) => *b,
          Self::Int(n) => *n != 0,
          Self::Float(f) => *f != 0.0 && !f.is_nan(),
          Self::String(s) => !s.is_empty(),
          Self::List(v) => !v.is_empty(),
          Self::Map(m) => !m.is_empty(),
        }
      }

      pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        write_template_json(self, 0, &mut out);
        out
      }

      pub fn alloc_weight_capped(&self, limit: usize) -> usize {
        let (mut total, mut st) = (0usize, vec![self]);
        while let Some(node) = st.pop() {
          match node {
            Self::String(s) => total = total.saturating_add(s.len().max(1)),
            Self::List(v) => {
              total = total.saturating_add(1);
              let lower = total.saturating_add(st.len()).saturating_add(v.len());
              if lower > limit {
                return lower;
              }
              st.extend(v);
            }
            Self::Map(m) => {
              total = total.saturating_add(1);
              let lower = total.saturating_add(st.len()).saturating_add(m.len().saturating_mul(2));
              if lower > limit {
                return lower;
              }
              for (k, v) in m {
                total = total.saturating_add(k.len().max(1));
                let bound = total.saturating_add(st.len()).saturating_add(1);
                if bound > limit {
                  return bound;
                }
                st.push(v);
              }
            }
            _ => total = total.saturating_add(1),
          }
          if total > limit {
            return total;
          }
        }
        total
      }

      pub const fn type_name(&self) -> &'static str {
        match self {
          Self::Null => "null",
          Self::Bool(_) => "bool",
          Self::Int(_) => "int",
          Self::Float(_) => "float",
          Self::String(_) => "string",
          Self::List(_) => "list",
          Self::Map(_) => "map",
        }
      }
    }

    impl fmt::Display for TemplateValue {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
          Self::Null => Ok(()),
          Self::Bool(b) => f.write_str(if *b { "true" } else { "false" }),
          Self::Int(n) => write!(f, "{n}"),
          Self::Float(fl) => write!(f, "{fl}"),
          Self::String(s) => f.write_str(s),
          _ => f.write_str(&self.to_json_string()),
        }
      }
    }

    macro_rules! impl_from_template_value {
      ($($src:ty => |$v:ident| $body:expr),* $(,)?) => {
        $(impl From<$src> for TemplateValue { fn from($v: $src) -> Self { $body } })*
      };
    }

    impl_from_template_value!(
      bool => |v| Self::Bool(v),
      i64 => |v| Self::Int(v),
      i32 => |v| Self::Int(i64::from(v)),
      f64 => |v| Self::Float(v),
      String => |v| Self::String(v),
      &str => |v| Self::String(v.to_owned()),
      Vec<TemplateValue> => |v| Self::List(v),
      BTreeMap<String, TemplateValue> => |v| Self::Map(v),
    );

    fn write_json_str(s: &str, out: &mut String) {
      use core::fmt::Write as _;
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
            let _ = write!(out, "\\u{:04x}", c as u32);
          }
          c => out.push(c),
        }
      }
      out.push('"');
    }

    fn write_template_json(val: &TemplateValue, depth: usize, out: &mut String) {
      use core::fmt::Write as _;
      match val {
        TemplateValue::Null => out.push_str("null"),
        TemplateValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        TemplateValue::Int(n) => {
          let _ = write!(out, "{n}");
        }
        TemplateValue::Float(f) if f.is_finite() => {
          let start = out.len();
          let _ = write!(out, "{f}");
          if !out[start..].contains(['.', 'e', 'E']) {
            out.push_str(".0");
          }
        }
        TemplateValue::Float(_) => out.push_str("null"),
        TemplateValue::String(s) => write_json_str(s, out),
        TemplateValue::List(_) | TemplateValue::Map(_) if depth >= DEFAULT_MAX_JSON_DEPTH => out.push_str("null"),
        TemplateValue::List(xs) => {
          out.push('[');
          for (i, x) in xs.iter().enumerate() {
            if i > 0 {
              out.push(',');
            }
            write_template_json(x, depth + 1, out);
          }
          out.push(']');
        }
        TemplateValue::Map(m) => {
          out.push('{');
          for (i, (k, v)) in m.iter().enumerate() {
            if i > 0 {
              out.push(',');
            }
            write_json_str(k, out);
            out.push(':');
            write_template_json(v, depth + 1, out);
          }
          out.push('}');
        }
      }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RenderTemplateRequest {
      pub template_id: String,
      pub props: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum SlotProviderSource {
      Text(String),
      Event(String),
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterSlotProviderRequest {
      pub slot_name: String,
      pub source: SlotProviderSource,
      pub priority: i32,
    }

    pub type UnregisterSlotProviderRequest = RegisterSlotProviderResponse;
    pub type UnregisterSlotProviderResponse = super::server::UnregisterRouteResponse;
  }

  pub mod timer {
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ScheduleTimerRequest {
      pub delay_ms: u64,
      pub event_name: String,
      pub payload: Vec<u8>,
      pub repeat: bool,
    }

    wire_dto! {
      copy ScheduleTimerResponse { timer_id: u64 };
      copy CancelTimerResponse { cancelled: bool };
      copy PauseNamedTimerResponse { paused: bool };
      copy ResumeNamedTimerResponse { resumed: bool };
    }
    wire_dto! {
      NamedTimerRequest { name: String };
      GetNamedTimerResponse { info: Option<NamedTimerInfo> };
      ListNamedTimersResponse { timers: Vec<NamedTimerInfo> };
    }

    pub type CancelTimerRequest = ScheduleTimerResponse;

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub enum ConflictPolicy {
      #[default]
      Reject,
      Replace,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum NamedTimerKind {
      Timeout { delay_ms: u64 },
      Interval { delay_ms: u64 },
      Cron { expression: String, utc_offset_secs: i32 },
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct NamedTimerInfo {
      pub name: String,
      pub timer_id: u64,
      pub kind: NamedTimerKind,
      pub next_run_utc_ms: Option<i64>,
      pub paused: bool,
      pub last_run_utc_ms: Option<i64>,
      pub run_count: u64,
      pub skipped_count: u64,
      pub running: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ScheduleCronRequest {
      pub expression: String,
      pub utc_offset_secs: i32,
      pub event_name: String,
      pub payload: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ScheduleNamedTimerRequest {
      pub name: String,
      pub kind: NamedTimerKind,
      pub policy: ConflictPolicy,
      pub event_name: String,
      pub payload: Vec<u8>,
    }
  }

  pub mod env {
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    wire_dto! {
      EnvGetRequest { key: String };
      EnvGetResponse { value: Option<String> };
      EnvListResponse { keys: Vec<String> };
    }
  }

  pub mod kv {
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvGetRequest {
      pub store: String,
      pub key: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvSetRequest {
      pub store: String,
      pub key: String,
      pub value: Vec<u8>,
    }

    wire_dto! {
      KvGetResponse { value: Option<Vec<u8>> };
      KvListKeysRequest { store: String };
    }
    wire_dto! {
      copy KvDeleteResponse { deleted: bool };
      copy KvExistsResponse { exists: bool };
      copy KvIncrementResponse { value: i64 };
    }

    pub type KvDeleteRequest = KvGetRequest;
    pub type KvExistsRequest = KvGetRequest;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvListKeysPrefixRequest {
      pub store: String,
      pub prefix: String,
    }

    pub type KvListKeysResponse = super::env::EnvListResponse;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvSetWithTtlRequest {
      pub store: String,
      pub key: String,
      pub value: Vec<u8>,
      pub ttl_ms: u64,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvIncrementRequest {
      pub store: String,
      pub key: String,
      pub delta: i64,
      pub ttl_ms: Option<u64>,
    }
  }

  pub mod logger {
    pub use crate::wire::HostLogLevel;

    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
    #[repr(u8)]
    pub enum LogLevel {
      Error = 0,
      Warn = 1,
      Info = 2,
      Debug = 3,
      Trace = 4,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct LogEntry {
      pub level: LogLevel,
      pub target: String,
      pub message: String,
      pub fields: Vec<(String, String)>,
    }

    impl LogEntry {
      pub fn new(level: LogLevel, target: impl Into<String>, message: impl Into<String>) -> Self {
        Self { level, target: target.into(), message: message.into(), fields: Vec::new() }
      }

      pub fn error(target: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(LogLevel::Error, target, message)
      }

      pub fn warn(target: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(LogLevel::Warn, target, message)
      }

      pub fn info(target: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(LogLevel::Info, target, message)
      }

      pub fn debug(target: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(LogLevel::Debug, target, message)
      }

      pub fn trace(target: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(LogLevel::Trace, target, message)
      }

      pub fn field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.push((key.into(), value.into()));
        self
      }

      pub fn fields<I, K, V>(mut self, fields: I) -> Self
      where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
      {
        self.fields.extend(fields.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
      }
    }
  }

  pub mod variables {
    pub type VariableGetRequest = super::env::EnvGetRequest;
    pub type VariableGetResponse = super::env::EnvGetResponse;
    pub type VariableListKeysResponse = super::env::EnvListResponse;
  }
}
