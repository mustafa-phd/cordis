//! Shared `#![no_std]` + `alloc` WASI Cloud DTOs (`cordis:sql`, `wasi:blobstore`, `wasi:messaging`)
//! used by both `cordis-package-wasm` (host) and `cordis-package-sdk` (guest).
use crate::wire::codec::GuestError;
use alloc::{format, string::String, vec::Vec};
use core::fmt;

pub const DEFAULT_MAX_SQL_DB_NAME_BYTES: usize = 128;

/// Validates a logical `cordis:sql` database name (rejecting empty names, whitespace, path separators,
/// leading `.`, `..` traversal segments, and connection-string URIs).
pub fn validate_sql_database_name(name: &str) -> Result<(), String> {
  if name.is_empty() {
    return Err(String::from("sql database name cannot be empty"));
  }
  if name.len() > DEFAULT_MAX_SQL_DB_NAME_BYTES {
    return Err(format!("sql database name ({} bytes) exceeds maximum allowed ({DEFAULT_MAX_SQL_DB_NAME_BYTES} bytes)", name.len()));
  }
  if name == "." || name == ".." || name.starts_with('.') || name.contains("..") {
    return Err(format!("invalid sql database name {name:?}: leading '.' and '..' path traversal segments are forbidden"));
  }
  if !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
    return Err(format!("invalid sql database name {name:?}: only ASCII alphanumeric, '-', '_', and '.' are allowed"));
  }
  Ok(())
}

/// Portable scalar value passed to or returned from a `cordis:sql` query.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), derive(wasmtime::component::ComponentType, wasmtime::component::Lift, wasmtime::component::Lower))]
#[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(variant))]
pub enum SqlValue {
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "null"))]
  Null,
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "bool"))]
  Bool(bool),
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "s64"))]
  S64(i64),
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "f64"))]
  F64(f64),
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "text"))]
  Text(String),
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "blob"))]
  Blob(Vec<u8>),
}

impl SqlValue {
  #[inline]
  pub fn encoded_byte_len(&self) -> usize {
    match self {
      Self::Null => 1,
      Self::Bool(_) => 2,
      Self::S64(_) | Self::F64(_) => 9,
      Self::Text(s) => 8usize.saturating_add(s.len()),
      Self::Blob(b) => 8usize.saturating_add(b.len()),
    }
  }
}

macro_rules! impl_sql_value_from {
  ($($ty:ty => |$v:ident| $body:expr);+ $(;)?) => {
    $(impl From<$ty> for SqlValue { fn from($v: $ty) -> Self { $body } })+
  };
}
impl_sql_value_from! {
  bool => |v| Self::Bool(v);
  i64 => |v| Self::S64(v);
  f64 => |v| Self::F64(v);
  String => |v| Self::Text(v);
  &str => |v| Self::Text(String::from(v));
  Vec<u8> => |v| Self::Blob(v);
  &[u8] => |v| Self::Blob(v.to_vec());
}

/// Column metadata returned as part of a [`SqlRowSet`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), derive(wasmtime::component::ComponentType, wasmtime::component::Lift, wasmtime::component::Lower))]
#[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(record))]
pub struct SqlColumn {
  pub name: String,
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "type-name"))]
  pub type_name: String,
}

impl SqlColumn {
  #[inline]
  pub fn encoded_byte_len(&self) -> usize {
    16usize.saturating_add(self.name.len()).saturating_add(self.type_name.len())
  }
}

/// Bounded tabular result returned by a parameterized SQL query.
#[derive(Debug, Clone, Default, PartialEq)]
#[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), derive(wasmtime::component::ComponentType, wasmtime::component::Lift, wasmtime::component::Lower))]
#[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(record))]
pub struct SqlRowSet {
  pub columns: Vec<SqlColumn>,
  pub rows: Vec<Vec<SqlValue>>,
}

impl SqlRowSet {
  pub fn encoded_byte_len(&self) -> usize {
    let cols = self.columns.iter().fold(0usize, |acc, c| acc.saturating_add(c.encoded_byte_len()));
    let rows = self.rows.iter().fold(0usize, |acc, row| row.iter().fold(acc.saturating_add(8), |racc, v| racc.saturating_add(v.encoded_byte_len())));
    cols.saturating_add(rows)
  }
}

/// Mutation result returned by a parameterized SQL execute statement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), derive(wasmtime::component::ComponentType, wasmtime::component::Lift, wasmtime::component::Lower))]
#[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(record))]
pub struct SqlExecuteResult {
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "rows-affected"))]
  pub rows_affected: u64,
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "last-insert-id"))]
  pub last_insert_id: Option<i64>,
}

/// Error returned by `cordis:sql` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), derive(wasmtime::component::ComponentType, wasmtime::component::Lift, wasmtime::component::Lower))]
#[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(variant))]
pub enum SqlError {
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "access-denied"))]
  AccessDenied(String),
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "invalid-query"))]
  InvalidQuery(String),
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "timeout"))]
  Timeout,
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "connection"))]
  Connection(String),
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "limit-exceeded"))]
  LimitExceeded(String),
  #[cfg_attr(all(feature = "wasi-cloud", not(target_arch = "wasm32")), component(name = "other"))]
  Other(String),
}

impl fmt::Display for SqlError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::AccessDenied(m) => write!(f, "sql access denied: {m}"),
      Self::InvalidQuery(m) => write!(f, "invalid sql query: {m}"),
      Self::Timeout => f.write_str("sql query timed out"),
      Self::Connection(m) => write!(f, "sql connection error: {m}"),
      Self::LimitExceeded(m) => write!(f, "sql limit exceeded: {m}"),
      Self::Other(m) => f.write_str(m),
    }
  }
}

impl core::error::Error for SqlError {}

/// Container metadata returned by `wasi:blobstore/container.info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobContainerMetadata {
  pub name: String,
  pub created_at: u64,
}

/// Object metadata returned by `wasi:blobstore/container.object-info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobObjectMetadata {
  pub name: String,
  pub container: String,
  pub created_at: u64,
  pub size: u64,
}

/// Fully qualified `(container, object)` identifier for copy/move operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobObjectId {
  pub container: String,
  pub object: String,
}

impl BlobObjectId {
  pub fn new(container: impl Into<String>, object: impl Into<String>) -> Self {
    Self { container: container.into(), object: object.into() }
  }
}

/// Errors returned by `wasi:messaging@0.2.0-draft` host and guest operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessagingError {
  Timeout,
  Connection(String),
  PermissionDenied(String),
  InvalidData(String),
  Codec(GuestError),
  Json(String),
  Utf8(String),
  Other(String),
}

impl fmt::Display for MessagingError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Timeout => f.write_str("messaging operation timed out"),
      Self::Connection(msg) => write!(f, "messaging connection error: {msg}"),
      Self::PermissionDenied(msg) => write!(f, "messaging permission denied: {msg}"),
      Self::InvalidData(msg) => write!(f, "invalid messaging data: {msg}"),
      Self::Codec(err) => write!(f, "messaging codec error: {err}"),
      Self::Json(msg) => write!(f, "messaging JSON error: {msg}"),
      Self::Utf8(msg) => write!(f, "messaging UTF-8 error: {msg}"),
      Self::Other(msg) => f.write_str(msg),
    }
  }
}

impl core::error::Error for MessagingError {}

impl From<GuestError> for MessagingError {
  fn from(err: GuestError) -> Self {
    Self::Codec(err)
  }
}

/// Request-reply options matching `wasi:messaging/request-reply@0.2.0-draft.request-options`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BrokerRequestOptions {
  pub expected_replies: Option<u32>,
  pub timeout_ms: Option<u32>,
}

impl BrokerRequestOptions {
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
