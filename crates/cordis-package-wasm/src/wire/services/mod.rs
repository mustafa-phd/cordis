//! Shared `postcard` wire DTO types and `SERVICE_*` constants for built-in Cordis host services.
//!
//! Every request and response type matches the binary `postcard` wire envelopes
//! used by Cordis host RPC services over `cordis:plugin@1.0.0`.

pub mod http;
pub mod server;
pub mod ssr;
pub mod timer;

/// Canonical host RPC service name for sandboxed virtual filesystem operations.
pub const SERVICE_FS: &str = "fs";
/// Canonical host RPC service name for outbound HTTP requests.
pub const SERVICE_HTTP: &str = "http";
/// Canonical host RPC service name for scoped timers.
pub const SERVICE_TIMER: &str = "timer";
/// Canonical host RPC service name for structured logging.
pub const SERVICE_LOGGER: &str = "logger";
/// Canonical host RPC service name for allowlisted environment reads.
pub const SERVICE_ENV: &str = "env";
/// Canonical host RPC service name for HTTP server route registration.
pub const SERVICE_SERVER: &str = "server";
/// Canonical host RPC service name for server-side rendering hooks and fragments.
pub const SERVICE_SSR: &str = "ssr";
/// Canonical host RPC service name for isolated key-value storage.
pub const SERVICE_KV: &str = "kv";
/// Canonical host RPC service name for per-plugin runtime variables.
pub const SERVICE_VARIABLES: &str = "variables";

/// Shared `postcard` wire DTO types for the allowlisted `env` host service.
pub mod env {
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  /// Request to read a single allowlisted environment variable.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct EnvGetRequest {
    /// Environment variable name.
    pub key: String,
  }

  /// Response containing the environment variable value if set.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct EnvGetResponse {
    /// Variable value if present in the host environment.
    pub value: Option<String>,
  }

  /// Response listing all allowlisted environment variable names.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct EnvListResponse {
    /// Sorted list of allowlisted environment variable keys.
    pub keys: Vec<String>,
  }
}

/// Shared `postcard` wire DTO types for the isolated `kv` host service.
pub mod kv {
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  /// Request to read a binary value from a named KV store (`kv::get`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvGetRequest {
    /// Logical store name (e.g. `"default"` or a manifest-declared store).
    pub store: String,
    /// Key to read.
    pub key: String,
  }

  /// Response returned by `kv::get`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvGetResponse {
    /// Raw value bytes if the key exists.
    pub value: Option<Vec<u8>>,
  }

  /// Request to write a binary value into a named KV store (`kv::set`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvSetRequest {
    /// Logical store name.
    pub store: String,
    /// Key to write.
    pub key: String,
    /// Raw value bytes to store.
    pub value: Vec<u8>,
  }

  /// Request to delete a key from a named KV store (`kv::delete`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvDeleteRequest {
    /// Logical store name.
    pub store: String,
    /// Key to delete.
    pub key: String,
  }

  /// Response returned by `kv::delete`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvDeleteResponse {
    /// `true` if the key existed and was removed.
    pub deleted: bool,
  }

  /// Request to check whether a key exists in a named KV store (`kv::exists`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvExistsRequest {
    /// Logical store name.
    pub store: String,
    /// Key to check.
    pub key: String,
  }

  /// Response returned by `kv::exists`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvExistsResponse {
    /// `true` if the key exists.
    pub exists: bool,
  }

  /// Request to list keys in a named KV store (`kv::list_keys`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvListKeysRequest {
    /// Logical store name.
    pub store: String,
  }

  /// Request to list keys matching a prefix in a named KV store (`kv::list_keys_prefix`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvListKeysPrefixRequest {
    /// Logical store name.
    pub store: String,
    /// Key prefix filter (empty string lists all keys in the store).
    pub prefix: String,
  }

  /// Response returned by `kv::list_keys` and `kv::list_keys_prefix`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvListKeysResponse {
    /// Sorted list of keys currently stored in the named KV store.
    pub keys: Vec<String>,
  }

  /// Request to write a binary value with a TTL in milliseconds (`kv::set_with_ttl`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvSetWithTtlRequest {
    /// Logical store name.
    pub store: String,
    /// Key to write.
    pub key: String,
    /// Raw value bytes to store.
    pub value: Vec<u8>,
    /// Time-to-live in milliseconds from the host UTC clock.
    pub ttl_ms: u64,
  }

  /// Request to atomically increment an integer key (`kv::increment`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvIncrementRequest {
    /// Logical store name.
    pub store: String,
    /// Counter key to increment.
    pub key: String,
    /// Signed delta to add atomically.
    pub delta: i64,
    /// Optional TTL in milliseconds applied to the counter key.
    pub ttl_ms: Option<u64>,
  }

  /// Response returned by `kv::increment`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvIncrementResponse {
    /// Updated counter value after applying `delta`.
    pub value: i64,
  }
}

/// Shared `postcard` wire DTO types for the `logger` host service.
pub mod logger {
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  /// Log severity level matching `cordis_logger::LoggerLevel`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
  #[repr(u8)]
  pub enum LogLevel {
    /// Error severity.
    Error = 0,
    /// Warning severity.
    Warn = 1,
    /// Informational severity.
    Info = 2,
    /// Debug severity.
    Debug = 3,
  }

  /// Structured log entry sent to the host `logger` RPC bridge.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct LogEntry {
    /// Severity level.
    pub level: LogLevel,
    /// Logger name / target.
    pub target: String,
    /// Log message text.
    pub message: String,
    /// Optional structured key/value fields.
    pub fields: Vec<(String, String)>,
  }
}

/// Shared `postcard` wire DTO types for the per-plugin `variables` host service.
pub mod variables {
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  /// Request to read a scoped runtime variable (`variables::get`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct VariableGetRequest {
    /// Variable name.
    pub key: String,
  }

  /// Response returned by `variables::get`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct VariableGetResponse {
    /// Variable value if present.
    pub value: Option<String>,
  }

  /// Response returned by `variables::list_keys`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct VariableListKeysResponse {
    /// Sorted list of variable keys permitted for the calling plugin.
    pub keys: Vec<String>,
  }
}
