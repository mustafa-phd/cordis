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
  /// let bytes = encode_bounded(&42u32, 16)?;
  /// assert_eq!(decode_bounded::<u32>(&bytes, 16)?, 42);
  /// assert!(matches!(
  ///   encode_bounded(&[0u8; 32][..], 8),
  ///   Err(GuestError::PayloadTooLarge { limit: 8, .. })
  /// ));
  /// # Ok::<(), GuestError>(())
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

  macro_rules! impl_config_value_eq {
    ($($ty:ty),+ $(,)?) => {
      $(
        impl PartialEq for $ty {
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
        impl Eq for $ty {}
      )+
    };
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

  impl_config_value_eq!(WasmConfigValue, WireConfigValue);

  macro_rules! define_config_field_type {
    ($($variant:ident => $canon:literal $(, $alias:literal)*;)+) => {
      /// Supported scalar/structural field types in a plugin [`ConfigSchema`].
      #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
      #[serde(rename_all = "lowercase")]
      pub enum ConfigFieldType {
        $(
          $(#[serde(alias = $alias)])*
          $variant,
        )+
      }
      impl ConfigFieldType {
        pub fn parse(raw: &str) -> Option<Self> {
          let trimmed = raw.trim();
          $(
            if trimmed.eq_ignore_ascii_case($canon) $(|| trimmed.eq_ignore_ascii_case($alias))* {
              return Some(Self::$variant);
            }
          )+
          None
        }
        pub const fn as_str(self) -> &'static str {
          match self { $(Self::$variant => $canon,)+ }
        }
      }
    };
  }
  define_config_field_type! {
    String => "string", "str";
    Int => "int", "integer", "i64";
    Float => "float", "f64";
    Number => "number", "num";
    Bool => "bool", "boolean";
    Array => "array", "list";
    Object => "object", "map";
    Any => "any";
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
  ($(copy $name:ident { $($field:ident: $ty:ty),+ $(,)? };)+) => {
    $(#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] pub struct $name { $(pub $field: $ty,)+ })+
  };
  ($(hash $name:ident { $($field:ident: $ty:ty),+ $(,)? };)+) => {
    $(#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)] pub struct $name { $(pub $field: $ty,)+ })+
  };
  ($($name:ident { $($field:ident: $ty:ty),+ $(,)? };)+) => {
    $(#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct $name { $(pub $field: $ty,)+ })+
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

  wire_dto! {
    hash WatchEvent { path: String, kind: WatchEventKind };
  }
  wire_dto! {
    Stats { entry_type: EntryType, size: u64, mtime_ms: i64, mode: Option<u32>, ino: Option<u64>, dev: Option<u64>, version: Option<String> };
    DirEntry { name: String, entry_type: EntryType };
    MkdirRequest { path: String, recursive: bool };
    RemoveRequest { path: String, recursive: bool, force: bool };
    RenameRequest { from: String, to: String };
    ReadFileRequest { path: String };
    ReadFileResponse { data: Vec<u8> };
    ReadFileRangeRequest { path: String, offset: u64, length: u32 };
    ReadFileRangeResponse { data: Vec<u8>, eof: bool };
    ReadDirResponse { entries: Vec<DirEntry> };
    WriteFileRequest { path: String, data: Vec<u8> };
    WriteStreamOpenRequest { path: String };
    WriteStreamChunkRequest { stream_id: u64, chunk: Vec<u8> };
  }
  wire_dto! {
    copy WriteStreamOpenResponse { stream_id: u64 };
    copy WriteStreamChunkResponse { written: u32 };
    copy WriteStreamFinishRequest { stream_id: u64 };
    copy WriteStreamAbortRequest { stream_id: u64 };
    copy WriteStreamAbortResponse { aborted: bool };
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
    #[cfg(feature = "json")]
    pub use super::server::JSON_CONTENT_TYPE;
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

    /// Returns `true` if `value` is a valid RFC 9110 HTTP field value (`*( HTAB / SP / VCHAR / obs-text )`).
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

    pub fn push_http_header(headers: &mut Vec<(String, String)>, name: impl Into<String>, value: impl Into<String>) {
      headers.push((name.into(), value.into()));
    }

    pub fn set_http_header(headers: &mut Vec<(String, String)>, name: impl Into<String>, value: impl Into<String>) {
      let name = name.into();
      headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
      headers.push((name, value.into()));
    }

    pub fn remove_http_header(headers: &mut Vec<(String, String)>, name: &str) {
      headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }

    pub fn find_http_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
      headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn http_header_values<'a>(headers: &'a [(String, String)], name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
      headers.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    wire_dto! {
      HttpRequest { method: String, url: String, headers: Vec<(String, String)>, body: Vec<u8>, timeout_ms: Option<u64> };
      HttpResponse { status: u16, headers: Vec<(String, String)>, body: Vec<u8> };
      HttpStreamOpenResponse { stream_id: u64, status: u16, headers: Vec<(String, String)> };
      HttpStreamReadResponse { chunk: Vec<u8>, eof: bool };
      HttpStreamRequestOpenRequest { method: String, url: String, headers: Vec<(String, String)>, timeout_ms: Option<u64> };
      HttpStreamWriteRequest { stream_id: u64, chunk: Vec<u8> };
    }
    wire_dto! {
      copy HttpStreamReadRequest { stream_id: u64, max_bytes: Option<u32> };
      copy HttpStreamCloseRequest { stream_id: u64 };
      copy HttpStreamCloseResponse { closed: bool };
      copy HttpStreamWriteResponse { written: u32 };
    }

    pub type HttpStreamOpenRequest = HttpRequest;
    pub type HttpStreamRequestOpenResponse = HttpStreamCloseRequest;
    pub type HttpStreamFinishRequest = HttpStreamCloseRequest;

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
          push_http_header(&mut self.headers, name, value);
          self
        }
        pub fn set_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
          set_http_header(&mut self.headers, name, value);
          self
        }
        pub fn remove_header(mut self, name: &str) -> Self {
          remove_http_header(&mut self.headers, name);
          self
        }
        pub fn headers<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, headers: I) -> Self {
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
      #[cfg(feature = "json")]
      pub fn body_json<T: Serialize + ?Sized>(self, value: &T) -> Result<Self, serde_json::Error> {
        let body = serde_json::to_vec(value)?;
        Ok(self.body(body).set_header("content-type", JSON_CONTENT_TYPE))
      }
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
        find_http_header(&self.headers, name)
      }
      pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        http_header_values(&self.headers, name)
      }
      pub fn text(&self) -> Result<&str, Utf8Error> {
        core::str::from_utf8(&self.body)
      }
      pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
        crate::wire::codec::decode(&self.body)
      }
      #[cfg(feature = "json")]
      pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
      }
      #[inline]
      pub fn validate_headers(&self) -> Result<(), &'static str> {
        validate_http_headers(&self.headers)
      }
    }

    impl HttpStreamRequestOpenRequest {
      pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self { method: method.into(), url: url.into(), headers: Vec::new(), timeout_ms: None }
      }
      http_request_builders!();
    }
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
    #[cfg(feature = "json")]
    pub const JSON_CONTENT_TYPE: &str = "application/json";

    wire_dto! {
      RegisterRouteRequest { method: String, path: String, event_name: String };
      HttpRequestEnvelope { method: String, url: String, path: String, query: Vec<(String, String)>, headers: Vec<(String, String)>, params: BTreeMap<String, String>, body: Vec<u8> };
      HttpStreamingRequestEnvelope { method: String, url: String, path: String, query: Vec<(String, String)>, headers: Vec<(String, String)>, params: BTreeMap<String, String>, body_stream_id: u64 };
      HttpResponseEnvelope { status: u16, status_text: String, headers: Vec<(String, String)>, body: Vec<u8> };
      HttpStreamRouteResponse { status: u16, status_text: String, headers: Vec<(String, String)>, stream_id: u64, initial_chunk: Vec<u8>, eof: bool };
    }
    wire_dto! {
      copy RegisterRouteResponse { route_id: u64 };
      copy UnregisterRouteResponse { removed: bool };
    }

    pub type UnregisterRouteRequest = RegisterRouteResponse;

    macro_rules! impl_validated_envelope_codec {
      ($($ty:ty),+ $(,)?) => {
        $(impl $ty {
          pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> { self.to_postcard_bounded().map_err(map_encode_err) }
          pub fn to_postcard_bounded(&self) -> Result<Vec<u8>, GuestError> { encode_validated(self, self.validate_headers()) }
          pub fn from_postcard_bounded(bytes: &[u8]) -> Result<Self, GuestError> { decode_validated(bytes, Self::validate_headers) }
          pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> { Self::from_postcard_bounded(bytes).map_err(map_decode_err) }
        })+
      };
    }

    macro_rules! impl_http_response_common {
      ($($ty:ty),+ $(,)?) => {
        $(impl $ty {
          pub fn status(mut self, status: u16) -> Self { self.status = status; self }
          pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self { super::http::push_http_header(&mut self.headers, name, value); self }
          pub fn set_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self { super::http::set_http_header(&mut self.headers, name, value); self }
          pub fn remove_header(mut self, name: &str) -> Self { super::http::remove_http_header(&mut self.headers, name); self }
          #[inline]
          pub fn validate_headers(&self) -> Result<(), &'static str> {
            if !super::http::is_valid_http_header_value(&self.status_text) {
              return Err("invalid HTTP status text");
            }
            super::http::validate_http_headers(&self.headers)
          }
        })+
      };
    }

    macro_rules! impl_http_request_common {
      ($($ty:ty),+ $(,)?) => {
        $(impl $ty {
          pub fn header(&self, name: &str) -> Option<&str> {
            super::http::find_http_header(&self.headers, name)
          }
          pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
            super::http::http_header_values(&self.headers, name)
          }
          pub fn query_param(&self, name: &str) -> Option<&str> {
            self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
          }
          pub fn query_params<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
            self.query.iter().filter(move |(k, _)| k == name).map(|(_, v)| v.as_str())
          }
          pub fn param(&self, name: &str) -> Option<&str> {
            self.params.get(name).map(String::as_str)
          }
          #[inline]
          pub fn validate_headers(&self) -> Result<(), &'static str> {
            super::http::validate_http_headers(&self.headers)
          }
        })+
      };
    }

    impl_http_request_common!(HttpRequestEnvelope, HttpStreamingRequestEnvelope);

    impl HttpRequestEnvelope {
      pub fn text(&self) -> Result<&str, Utf8Error> {
        core::str::from_utf8(&self.body)
      }
      pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
        crate::wire::codec::decode(&self.body)
      }
      #[cfg(feature = "json")]
      pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
      }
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
      pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, postcard::Error> {
        Self::postcard(200, value)
      }
      pub fn postcard<T: Serialize + ?Sized>(status: u16, value: &T) -> Result<Self, postcard::Error> {
        Ok(Self::new(status, crate::wire::codec::encode(value).map_err(map_encode_err)?))
      }
      #[cfg(feature = "json")]
      pub fn ok_json<T: Serialize + ?Sized>(value: &T) -> Result<Self, serde_json::Error> {
        Self::json(200, value)
      }
      #[cfg(feature = "json")]
      pub fn json<T: Serialize + ?Sized>(status: u16, value: &T) -> Result<Self, serde_json::Error> {
        let body = serde_json::to_vec(value)?;
        Ok(Self { status, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), JSON_CONTENT_TYPE.to_string())], body })
      }
      pub fn text(body: impl Into<String>) -> Self {
        Self { status: 200, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), "text/plain;charset=UTF-8".to_string())], body: body.into().into_bytes() }
      }
      pub fn html(body: impl Into<String>) -> Self {
        Self { status: 200, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), "text/html;charset=UTF-8".to_string())], body: body.into().into_bytes() }
      }
      pub fn redirect(status: u16, location: impl Into<String>) -> Self {
        Self { status, status_text: String::new(), headers: alloc::vec![("location".to_string(), location.into())], body: Vec::new() }
      }
    }

    impl_validated_envelope_codec!(HttpRequestEnvelope, HttpStreamingRequestEnvelope, HttpResponseEnvelope);
    impl_http_response_common!(HttpResponseEnvelope, HttpStreamRouteResponse);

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
      pub fn initial_chunk(mut self, chunk: impl Into<Vec<u8>>) -> Self {
        self.initial_chunk = chunk.into();
        self
      }
      pub fn eof(mut self, eof: bool) -> Self {
        self.eof = eof;
        self
      }
    }

    pub type HttpStreamChunkRequest = super::http::HttpStreamReadRequest;
    pub type HttpStreamChunkResponse = super::http::HttpStreamReadResponse;
    pub type HttpStreamRouteCloseRequest = super::http::HttpStreamCloseRequest;
    pub type HttpStreamRouteCloseResponse = super::http::HttpStreamCloseResponse;
    pub type HttpRequestBodyReadRequest = super::http::HttpStreamReadRequest;
    pub type HttpRequestBodyReadResponse = super::http::HttpStreamReadResponse;
    pub type HttpRequestBodyCloseRequest = super::http::HttpStreamCloseRequest;
    pub type HttpRequestBodyCloseResponse = super::http::HttpStreamCloseResponse;
  }

  #[cfg(feature = "ssr")]
  pub mod ssr {
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    pub use cordis_ssr::{DEFAULT_MAX_JSON_DEPTH, FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode, TemplateValue};

    wire_dto! {
      RenderFragmentRequest { fragment: String, path: String, props: Vec<u8> };
      RenderFragmentResponse { head: Vec<HeadElement>, body: FragmentBody };
      RegisterHeadHookRequest { event_name: String, priority: i32 };
      RenderTemplateResponse { html: String };
    }
    wire_dto! {
      copy RegisterHeadHookResponse { hook_id: u64 };
      copy RegisterSlotProviderResponse { slot_id: u64 };
    }

    pub type UnregisterHeadHookRequest = RegisterHeadHookResponse;
    pub type UnregisterHeadHookResponse = super::server::UnregisterRouteResponse;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum SlotProviderSource {
      Text(String),
      Event(String),
    }

    wire_dto! {
      RenderTemplateRequest { template_id: String, props: Vec<u8> };
      RegisterSlotProviderRequest { slot_name: String, source: SlotProviderSource, priority: i32 };
    }

    pub type UnregisterSlotProviderRequest = RegisterSlotProviderResponse;
    pub type UnregisterSlotProviderResponse = super::server::UnregisterRouteResponse;
  }

  pub mod timer {
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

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

    wire_dto! {
      copy ScheduleTimerResponse { timer_id: u64 };
      copy CancelTimerResponse { cancelled: bool };
      copy PauseNamedTimerResponse { paused: bool };
      copy ResumeNamedTimerResponse { resumed: bool };
    }
    wire_dto! {
      ScheduleTimerRequest { delay_ms: u64, event_name: String, payload: Vec<u8>, repeat: bool };
      NamedTimerRequest { name: String };
      GetNamedTimerResponse { info: Option<NamedTimerInfo> };
      ListNamedTimersResponse { timers: Vec<NamedTimerInfo> };
      NamedTimerInfo { name: String, timer_id: u64, kind: NamedTimerKind, next_run_utc_ms: Option<i64>, paused: bool, last_run_utc_ms: Option<i64>, run_count: u64, skipped_count: u64, running: bool };
      ScheduleCronRequest { expression: String, utc_offset_secs: i32, event_name: String, payload: Vec<u8> };
      ScheduleNamedTimerRequest { name: String, kind: NamedTimerKind, policy: ConflictPolicy, event_name: String, payload: Vec<u8> };
    }

    pub type CancelTimerRequest = ScheduleTimerResponse;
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

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum KvCasResult {
      Swapped { version: u64 },
      Conflict { current_version: Option<u64> },
    }

    wire_dto! {
      KvGetRequest { store: String, key: String };
      KvSetRequest { store: String, key: String, value: Vec<u8> };
      KvGetResponse { value: Option<Vec<u8>> };
      KvListKeysRequest { store: String };
      KvListKeysPrefixRequest { store: String, prefix: String };
      KvListKeysPageRequest { store: String, prefix: Option<String>, cursor: Option<String>, limit: Option<u32> };
      KvListKeysPageResponse { keys: Vec<String>, next_cursor: Option<String> };
      KvSetWithTtlRequest { store: String, key: String, value: Vec<u8>, ttl_ms: u64 };
      KvIncrementRequest { store: String, key: String, delta: i64, ttl_ms: Option<u64> };
      KvVersionedValue { value: Vec<u8>, version: u64 };
      KvGetVersionedResponse { entry: Option<KvVersionedValue> };
      KvCompareAndSwapRequest { store: String, key: String, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64> };
      KvGetManyRequest { store: String, keys: Vec<String> };
      KvGetManyResponse { values: Vec<Option<Vec<u8>>> };
      KvSetEntry { key: String, value: Vec<u8>, ttl_ms: Option<u64> };
      KvSetManyRequest { store: String, entries: Vec<KvSetEntry> };
      KvDeleteManyRequest { store: String, keys: Vec<String> };
    }
    wire_dto! {
      copy KvDeleteResponse { deleted: bool };
      copy KvExistsResponse { exists: bool };
      copy KvIncrementResponse { value: i64 };
      copy KvCompareAndSwapResponse { result: KvCasResult };
      copy KvDeleteManyResponse { deleted: u32 };
    }

    pub type KvDeleteRequest = KvGetRequest;
    pub type KvExistsRequest = KvGetRequest;
    pub type KvGetVersionedRequest = KvGetRequest;
    pub type KvListKeysResponse = super::env::EnvListResponse;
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

    wire_dto! {
      LogEntry { level: LogLevel, target: String, message: String, fields: Vec<(String, String)> };
    }

    macro_rules! log_entry_levels {
      ($($fn_name:ident => $lvl:ident),+ $(,)?) => {
        $(pub fn $fn_name(target: impl Into<String>, message: impl Into<String>) -> Self { Self::new(LogLevel::$lvl, target, message) })+
      };
    }

    impl LogEntry {
      pub fn new(level: LogLevel, target: impl Into<String>, message: impl Into<String>) -> Self {
        Self { level, target: target.into(), message: message.into(), fields: Vec::new() }
      }
      log_entry_levels!(error => Error, warn => Warn, info => Info, debug => Debug, trace => Trace);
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
