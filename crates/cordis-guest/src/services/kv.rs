//! Typed `postcard` client for the isolated `kv` host service.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[cfg(feature = "runtime")]
use super::SERVICE_KV;
#[cfg(feature = "runtime")]
use crate::codec::GuestError;
#[cfg(feature = "runtime")]
use crate::runtime::call_service;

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

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct KvGetRequestRef<'a> {
    pub store: &'a str,
    pub key: &'a str,
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct KvSetRequestRef<'a> {
    pub store: &'a str,
    pub key: &'a str,
    pub value: &'a [u8],
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct KvDeleteRequestRef<'a> {
    pub store: &'a str,
    pub key: &'a str,
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct KvExistsRequestRef<'a> {
    pub store: &'a str,
    pub key: &'a str,
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct KvListKeysRequestRef<'a> {
    pub store: &'a str,
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct KvListKeysPrefixRequestRef<'a> {
    pub store: &'a str,
    pub prefix: &'a str,
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct KvSetWithTtlRequestRef<'a> {
    pub store: &'a str,
    pub key: &'a str,
    pub value: &'a [u8],
    pub ttl_ms: u64,
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct KvIncrementRequestRef<'a> {
    pub store: &'a str,
    pub key: &'a str,
    pub delta: i64,
    pub ttl_ms: Option<u64>,
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct KvGetWithVersionRequestRef<'a> {
    pub store: &'a str,
    pub key: &'a str,
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct KvCompareAndSwapRequestRef<'a> {
    pub store: &'a str,
    pub key: &'a str,
    pub expected_version: Option<u64>,
    pub value: &'a [u8],
    pub ttl_ms: Option<u64>,
}

/// Reads raw bytes for `key` from `store`.
#[cfg(feature = "runtime")]
pub fn get(store: &str, key: &str) -> Result<Option<Vec<u8>>, GuestError> {
    let resp: KvGetResponse = call_service(SERVICE_KV, "get", &KvGetRequestRef { store, key })?;
    Ok(resp.value)
}

/// Reads and `postcard`-decodes a typed value for `key` from `store`.
#[cfg(feature = "runtime")]
pub fn get_typed<T: serde::de::DeserializeOwned>(
    store: &str,
    key: &str,
) -> Result<Option<T>, GuestError> {
    match get(store, key)? {
        Some(bytes) => Ok(Some(crate::codec::decode(&bytes)?)),
        None => Ok(None),
    }
}

/// Writes raw `value` bytes for `key` into `store`.
#[cfg(feature = "runtime")]
pub fn set(store: &str, key: &str, value: Vec<u8>) -> Result<(), GuestError> {
    call_service(
        SERVICE_KV,
        "set",
        &KvSetRequestRef {
            store,
            key,
            value: &value,
        },
    )
}

/// `postcard`-encodes `value` and writes it for `key` into `store`.
#[cfg(feature = "runtime")]
pub fn set_typed<T: Serialize + ?Sized>(
    store: &str,
    key: &str,
    value: &T,
) -> Result<(), GuestError> {
    let bytes = crate::codec::encode(value)?;
    set(store, key, bytes)
}

/// Deletes `key` from `store`, returning `true` if it existed.
#[cfg(feature = "runtime")]
pub fn delete(store: &str, key: &str) -> Result<bool, GuestError> {
    let resp: KvDeleteResponse =
        call_service(SERVICE_KV, "delete", &KvDeleteRequestRef { store, key })?;
    Ok(resp.deleted)
}

/// Returns `true` if `key` exists in `store`.
#[cfg(feature = "runtime")]
pub fn exists(store: &str, key: &str) -> Result<bool, GuestError> {
    let resp: KvExistsResponse =
        call_service(SERVICE_KV, "exists", &KvExistsRequestRef { store, key })?;
    Ok(resp.exists)
}

/// Lists all keys currently stored in `store`.
#[cfg(feature = "runtime")]
pub fn list_keys(store: &str) -> Result<Vec<String>, GuestError> {
    let resp: KvListKeysResponse =
        call_service(SERVICE_KV, "list_keys", &KvListKeysRequestRef { store })?;
    Ok(resp.keys)
}

/// Lists keys in `store` whose name starts with `prefix` in deterministic sorted order.
#[cfg(feature = "runtime")]
pub fn list_keys_with_prefix(store: &str, prefix: &str) -> Result<Vec<String>, GuestError> {
    let resp: KvListKeysResponse = call_service(
        SERVICE_KV,
        "list_keys_prefix",
        &KvListKeysPrefixRequestRef { store, prefix },
    )?;
    Ok(resp.keys)
}

/// Writes raw `value` bytes for `key` into `store` with an expiration TTL in milliseconds.
#[cfg(feature = "runtime")]
pub fn set_with_ttl(store: &str, key: &str, value: Vec<u8>, ttl_ms: u64) -> Result<(), GuestError> {
    call_service(
        SERVICE_KV,
        "set_with_ttl",
        &KvSetWithTtlRequestRef {
            store,
            key,
            value: &value,
            ttl_ms,
        },
    )
}

/// Atomically adds `delta` to an integer key in `store` (initializing from `0` if absent or
/// expired), optionally setting `ttl_ms`, and returns the updated counter value.
#[cfg(feature = "runtime")]
pub fn increment(
    store: &str,
    key: &str,
    delta: i64,
    ttl_ms: Option<u64>,
) -> Result<i64, GuestError> {
    let resp: KvIncrementResponse = call_service(
        SERVICE_KV,
        "increment",
        &KvIncrementRequestRef {
            store,
            key,
            delta,
            ttl_ms,
        },
    )?;
    Ok(resp.value)
}

/// Reads raw bytes and the monotonic version for `key` from `store`.
#[cfg(feature = "runtime")]
pub fn get_with_version(store: &str, key: &str) -> Result<Option<KvVersionedValue>, GuestError> {
    let resp: KvGetWithVersionResponse = call_service(
        SERVICE_KV,
        "get_with_version",
        &KvGetWithVersionRequestRef { store, key },
    )?;
    Ok(resp.entry)
}

/// Atomically writes `value` to `(store, key)` only when the current version matches
/// `expected_version` (`None` requires the key to be absent or expired).
#[cfg(feature = "runtime")]
pub fn compare_and_swap(
    store: &str,
    key: &str,
    expected_version: Option<u64>,
    value: Vec<u8>,
    ttl_ms: Option<u64>,
) -> Result<KvCompareAndSwapResponse, GuestError> {
    call_service(
        SERVICE_KV,
        "compare_and_swap",
        &KvCompareAndSwapRequestRef {
            store,
            key,
            expected_version,
            value: &value,
            ttl_ms,
        },
    )
}
