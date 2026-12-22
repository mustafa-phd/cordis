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
