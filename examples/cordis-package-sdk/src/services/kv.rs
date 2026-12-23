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

/// Default maximum number of keys returned by `kv::list_keys_page`.
pub const DEFAULT_KV_LIST_PAGE_LIMIT: usize = 1_000;
/// Hard upper bound on keys returned by a single `kv::list_keys_page` call.
pub const MAX_KV_LIST_PAGE_LIMIT: usize = 1_000;
/// Maximum number of keys or entries allowed in a single `get_many`, `set_many`, or `delete_many` call.
pub const MAX_KV_BATCH_SIZE: usize = 100;

/// Request to list a bounded page of keys in a named KV store (`kv::list_keys_page`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvListKeysPageRequest {
    /// Logical store name.
    pub store: String,
    /// Optional key prefix filter.
    pub prefix: Option<String>,
    /// Exclusive keyset cursor returned by the previous page.
    pub cursor: Option<String>,
    /// Optional maximum number of keys to return (defaults to and capped at 1,000).
    pub limit: Option<u32>,
}

/// Response returned by `kv::list_keys_page`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvListKeysPageResponse {
    /// Sorted list of live keys in this page.
    pub keys: Vec<String>,
    /// `true` when no further live matching keys remain after this page.
    pub list_complete: bool,
    /// Exclusive cursor token to pass to the next `list_keys_page` call when `!list_complete`.
    pub cursor: Option<String>,
}

/// Request to read multiple keys in one call (`kv::get_many`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvGetManyRequest {
    /// Logical store name.
    pub store: String,
    /// Keys to read (up to `MAX_KV_BATCH_SIZE`).
    pub keys: Vec<String>,
}

/// Response returned by `kv::get_many`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvGetManyResponse {
    /// Raw values in exact input key order (`None` for missing or expired keys).
    pub values: Vec<Option<Vec<u8>>>,
}

/// Single key-value write entry for `kv::set_many`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvSetManyEntry {
    /// Key to write or delete (when `ttl_ms == Some(0)`).
    pub key: String,
    /// Raw value bytes to store.
    pub value: Vec<u8>,
    /// Optional TTL in milliseconds (`Some(0)` deletes the key).
    pub ttl_ms: Option<u64>,
}

/// Request to atomically write multiple entries in one call (`kv::set_many`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvSetManyRequest {
    /// Logical store name.
    pub store: String,
    /// Entries to write atomically (up to `MAX_KV_BATCH_SIZE`).
    pub entries: Vec<KvSetManyEntry>,
}

/// Request to delete multiple keys in one call (`kv::delete_many`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvDeleteManyRequest {
    /// Logical store name.
    pub store: String,
    /// Keys to delete (up to `MAX_KV_BATCH_SIZE`).
    pub keys: Vec<String>,
}

/// Response returned by `kv::delete_many`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvDeleteManyResponse {
    /// Per-key deletion flags in exact input key order (`true` if the key existed and was live).
    pub deleted: Vec<bool>,
}

/// Response returned by `kv::compare_and_swap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvCompareAndSwapResponse {
    /// `true` if the stored version matched and the write succeeded.
    pub swapped: bool,
    /// New version on success, or the current stored version (`0` if absent) on conflict.
    pub version: u64,
}
