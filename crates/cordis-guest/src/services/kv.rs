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
#[derive(Serialize)]
struct KvGetRequestRef<'a> {
    store: &'a str,
    key: &'a str,
}

#[cfg(feature = "runtime")]
#[derive(Serialize)]
struct KvSetRequestRef<'a> {
    store: &'a str,
    key: &'a str,
    value: &'a [u8],
}

#[cfg(feature = "runtime")]
#[derive(Serialize)]
struct KvDeleteRequestRef<'a> {
    store: &'a str,
    key: &'a str,
}

#[cfg(feature = "runtime")]
#[derive(Serialize)]
struct KvExistsRequestRef<'a> {
    store: &'a str,
    key: &'a str,
}

#[cfg(feature = "runtime")]
#[derive(Serialize)]
struct KvListKeysRequestRef<'a> {
    store: &'a str,
}

#[cfg(feature = "runtime")]
#[derive(Serialize)]
struct KvListKeysPrefixRequestRef<'a> {
    store: &'a str,
    prefix: &'a str,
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

#[cfg(all(test, feature = "runtime"))]
mod tests {
    use super::*;
    use crate::codec::encode;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn borrowed_kv_requests_match_owned_postcard_bytes() {
        assert_eq!(
            encode(&KvGetRequest {
                store: "default".to_string(),
                key: "session:42".to_string(),
            })
            .unwrap(),
            encode(&KvGetRequestRef {
                store: "default",
                key: "session:42",
            })
            .unwrap(),
        );

        assert_eq!(
            encode(&KvSetRequest {
                store: "cache".to_string(),
                key: "item:1".to_string(),
                value: vec![1, 2, 3, 255],
            })
            .unwrap(),
            encode(&KvSetRequestRef {
                store: "cache",
                key: "item:1",
                value: &[1, 2, 3, 255],
            })
            .unwrap(),
        );

        assert_eq!(
            encode(&KvSetRequest {
                store: "cache".to_string(),
                key: "empty".to_string(),
                value: Vec::new(),
            })
            .unwrap(),
            encode(&KvSetRequestRef {
                store: "cache",
                key: "empty",
                value: &[],
            })
            .unwrap(),
        );

        assert_eq!(
            encode(&KvDeleteRequest {
                store: "default".to_string(),
                key: "stale".to_string(),
            })
            .unwrap(),
            encode(&KvDeleteRequestRef {
                store: "default",
                key: "stale",
            })
            .unwrap(),
        );

        assert_eq!(
            encode(&KvExistsRequest {
                store: "default".to_string(),
                key: "probe".to_string(),
            })
            .unwrap(),
            encode(&KvExistsRequestRef {
                store: "default",
                key: "probe",
            })
            .unwrap(),
        );

        assert_eq!(
            encode(&KvListKeysRequest {
                store: "sessions".to_string(),
            })
            .unwrap(),
            encode(&KvListKeysRequestRef { store: "sessions" }).unwrap(),
        );

        assert_eq!(
            encode(&KvListKeysPrefixRequest {
                store: "sessions".to_string(),
                prefix: "session:".to_string(),
            })
            .unwrap(),
            encode(&KvListKeysPrefixRequestRef {
                store: "sessions",
                prefix: "session:",
            })
            .unwrap(),
        );

        assert_eq!(
            encode(&KvListKeysPrefixRequest {
                store: "sessions".to_string(),
                prefix: String::new(),
            })
            .unwrap(),
            encode(&KvListKeysPrefixRequestRef {
                store: "sessions",
                prefix: "",
            })
            .unwrap(),
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn list_keys_with_prefix_calls_list_keys_prefix_rpc() {
        let harness = crate::testing::TestHarness::new();
        harness.mock_service_typed::<KvListKeysPrefixRequest, KvListKeysResponse, _>(
            SERVICE_KV,
            "list_keys_prefix",
            |req| {
                assert_eq!(req.store, "default");
                assert_eq!(req.prefix, "session:");
                Ok(KvListKeysResponse {
                    keys: vec!["session:1".to_string(), "session:2".to_string()],
                })
            },
        );

        let keys = list_keys_with_prefix("default", "session:").unwrap();
        assert_eq!(keys, vec!["session:1".to_string(), "session:2".to_string()]);
    }
}
