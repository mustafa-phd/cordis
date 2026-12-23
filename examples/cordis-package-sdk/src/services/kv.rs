//! Shared `postcard` wire DTO types for the isolated `kv` host service.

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

/// Response returned by `kv::list_keys`.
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

/// Request to read a binary value along with its monotonic version (`kv::get_with_version`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvGetWithVersionRequest {
    /// Logical store name.
    pub store: String,
    /// Key to read.
    pub key: String,
}

/// Binary value paired with its monotonic version counter for optimistic concurrency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvVersionedValue {
    /// Raw value bytes.
    pub value: Vec<u8>,
    /// Monotonic version assigned by the host store.
    pub version: u64,
}

/// Response returned by `kv::get_with_version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvGetWithVersionResponse {
    /// Value and version if the key exists and has not expired.
    pub entry: Option<KvVersionedValue>,
}

/// Request to perform an atomic compare-and-swap write (`kv::compare_and_swap`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvCompareAndSwapRequest {
    /// Logical store name.
    pub store: String,
    /// Key to conditionally update.
    pub key: String,
    /// Expected current version (`None` requires the key to be absent or expired).
    pub expected_version: Option<u64>,
    /// New raw value bytes to write when the version matches.
    pub value: Vec<u8>,
    /// Optional TTL in milliseconds applied when the swap succeeds.
    pub ttl_ms: Option<u64>,
}

/// Response returned by `kv::compare_and_swap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvCompareAndSwapResponse {
    /// `true` if the stored version matched and the write succeeded.
    pub swapped: bool,
    /// New version on success, or the current stored version (`0` if absent) on conflict.
    pub version: u64,
}
