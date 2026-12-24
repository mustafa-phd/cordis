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
