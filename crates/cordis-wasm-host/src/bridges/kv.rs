use super::routing::{ContextMethodFn, build_context_routed_service};
use crate::abi::{
    KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetRequest,
    KvGetResponse, KvListKeysRequest, KvListKeysResponse, KvSetRequest, SERVICE_KV,
    decode_postcard, encode_postcard,
};
use crate::host::WasmRpcService;
use futures_util::StreamExt;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use url::Url;

/// Resource quotas enforced per named KV store by [`KvStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvStoreLimits {
    /// Maximum number of keys allowed per named store (default: 10,000).
    pub max_entries_per_store: usize,
    /// Maximum UTF-8 byte length of a single key (default: 1 KiB).
    pub max_key_bytes: usize,
    /// Maximum byte length of a single value (default: 1 MiB).
    pub max_value_bytes: usize,
    /// Maximum aggregate key + value bytes per named store (default: 16 MiB).
    pub max_total_bytes_per_store: usize,
}

impl Default for KvStoreLimits {
    fn default() -> Self {
        Self {
            max_entries_per_store: 10_000,
            max_key_bytes: 1024,
            max_value_bytes: 1024 * 1024,
            max_total_bytes_per_store: 16 * 1024 * 1024,
        }
    }
}

#[derive(Default)]
struct KvBucket {
    entries: HashMap<String, Vec<u8>>,
    total_bytes: usize,
}

/// Thread-safe, O(1) bounded in-memory key-value store with named store isolation and
/// optional binary `postcard` snapshot persistence via `cordis-fs`.
#[derive(Clone)]
pub struct KvStore {
    limits: KvStoreLimits,
    buckets: Arc<RwLock<HashMap<String, KvBucket>>>,
}

impl Default for KvStore {
    fn default() -> Self {
        Self::new()
    }
}

impl KvStore {
    /// Creates an empty [`KvStore`] with [`KvStoreLimits::default()`].
    pub fn new() -> Self {
        Self::with_limits(KvStoreLimits::default())
    }

    /// Creates an empty [`KvStore`] with explicit [`KvStoreLimits`].
    pub fn with_limits(limits: KvStoreLimits) -> Self {
        Self {
            limits,
            buckets: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Returns the active [`KvStoreLimits`].
    pub fn limits(&self) -> &KvStoreLimits {
        &self.limits
    }

    /// Gets a value by `(store, key)` in O(1) time.
    pub fn get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
        self.buckets
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(store)
            .and_then(|bucket| bucket.entries.get(key))
            .cloned()
    }

    /// Inserts or updates `(store, key) -> value` in O(1) time while enforcing quotas.
    pub fn set(&self, store: &str, key: String, value: Vec<u8>) -> Result<(), String> {
        if store.trim().is_empty() {
            return Err("kv store name must be non-empty".to_owned());
        }
        if key.is_empty() {
            return Err("kv key must be non-empty".to_owned());
        }
        if key.len() > self.limits.max_key_bytes {
            return Err(format!(
                "kv key length ({} bytes) exceeds max_key_bytes ({})",
                key.len(),
                self.limits.max_key_bytes
            ));
        }
        if value.len() > self.limits.max_value_bytes {
            return Err(format!(
                "kv value length ({} bytes) exceeds max_value_bytes ({})",
                value.len(),
                self.limits.max_value_bytes
            ));
        }

        let mut guard = self.buckets.write().unwrap_or_else(|p| p.into_inner());
        let bucket = guard.entry(store.to_owned()).or_default();

        let new_entry_bytes = key.len().saturating_add(value.len());
        if let Some(existing) = bucket.entries.get(&key) {
            let old_entry_bytes = key.len().saturating_add(existing.len());
            let projected_bytes = bucket
                .total_bytes
                .saturating_sub(old_entry_bytes)
                .saturating_add(new_entry_bytes);
            if projected_bytes > self.limits.max_total_bytes_per_store {
                return Err(format!(
                    "kv store \"{store}\" byte quota exceeded: max {} bytes allowed",
                    self.limits.max_total_bytes_per_store
                ));
            }
            bucket.total_bytes = projected_bytes;
            bucket.entries.insert(key, value);
        } else {
            if bucket.entries.len() >= self.limits.max_entries_per_store {
                return Err(format!(
                    "kv store \"{store}\" entry quota exceeded: max {} entries allowed",
                    self.limits.max_entries_per_store
                ));
            }
            let projected_bytes = bucket.total_bytes.saturating_add(new_entry_bytes);
            if projected_bytes > self.limits.max_total_bytes_per_store {
                return Err(format!(
                    "kv store \"{store}\" byte quota exceeded: max {} bytes allowed",
                    self.limits.max_total_bytes_per_store
                ));
            }
            bucket.total_bytes = projected_bytes;
            bucket.entries.insert(key, value);
        }
        Ok(())
    }

    /// Deletes `(store, key)` in O(1) time and returns `true` if it existed.
    pub fn delete(&self, store: &str, key: &str) -> bool {
        let mut guard = self.buckets.write().unwrap_or_else(|p| p.into_inner());
        let (removed, empty) = if let Some(bucket) = guard.get_mut(store) {
            if let Some(old_val) = bucket.entries.remove(key) {
                let entry_bytes = key.len().saturating_add(old_val.len());
                bucket.total_bytes = bucket.total_bytes.saturating_sub(entry_bytes);
                (true, bucket.entries.is_empty())
            } else {
                (false, false)
            }
        } else {
            (false, false)
        };
        if empty {
            guard.remove(store);
        }
        removed
    }

    /// Returns `true` if `(store, key)` exists in O(1) time.
    pub fn exists(&self, store: &str, key: &str) -> bool {
        self.buckets
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(store)
            .is_some_and(|bucket| bucket.entries.contains_key(key))
    }

    /// Lists keys in `store` (optionally filtered by `prefix`) in deterministic sorted order.
    pub fn list_keys(&self, store: &str, prefix: Option<&str>) -> Vec<String> {
        let guard = self.buckets.read().unwrap_or_else(|p| p.into_inner());
        let Some(bucket) = guard.get(store) else {
            return Vec::new();
        };
        let mut keys: Vec<String> = match prefix {
            Some(pfx) if !pfx.is_empty() => bucket
                .entries
                .keys()
                .filter(|k| k.starts_with(pfx))
                .cloned()
                .collect(),
            _ => bucket.entries.keys().cloned().collect(),
        };
        keys.sort();
        keys
    }

    /// Persists all KV buckets as a binary `postcard` snapshot to `url` via `cordis-fs`.
    pub async fn save_snapshot(&self, fs: &cordis_fs::Fs, url: &Url) -> Result<(), String> {
        let snapshot: BTreeMap<String, BTreeMap<String, Vec<u8>>> = {
            let guard = self.buckets.read().unwrap_or_else(|p| p.into_inner());
            guard
                .iter()
                .map(|(store_name, bucket)| {
                    let entries = bucket
                        .entries
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    (store_name.clone(), entries)
                })
                .collect()
        };
        let bytes = encode_postcard(&snapshot).map_err(|err| err.to_string())?;
        let file = fs
            .file(url.clone())
            .map_err(|err| format!("failed to open kv snapshot at {url}: {err}"))?;
        file.write(
            cordis_fs::WriteSource::Bytes(bytes),
            cordis_fs::WriteOptions::default(),
        )
        .await
        .map(|_| ())
        .map_err(|err| format!("failed to persist kv snapshot to {url}: {err}"))
    }

    /// Loads KV buckets from a binary `postcard` snapshot at `url` via `cordis-fs`,
    /// validating every entry against this store's [`KvStoreLimits`].
    pub async fn load_snapshot(&self, fs: &cordis_fs::Fs, url: &Url) -> Result<(), String> {
        let file = fs
            .file(url.clone())
            .map_err(|err| format!("failed to open kv snapshot at {url}: {err}"))?;
        let mut stream = file
            .stream(None)
            .map_err(|err| format!("failed to stream kv snapshot from {url}: {err}"))?;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk =
                chunk.map_err(|err| format!("failed to read kv snapshot from {url}: {err}"))?;
            bytes.extend_from_slice(&chunk);
        }
        let snapshot: BTreeMap<String, BTreeMap<String, Vec<u8>>> =
            decode_postcard(&bytes).map_err(|err| err.to_string())?;

        let mut loaded: HashMap<String, KvBucket> = HashMap::with_capacity(snapshot.len());
        for (store_name, entries) in snapshot {
            if entries.len() > self.limits.max_entries_per_store {
                return Err(format!(
                    "kv snapshot store \"{store_name}\" exceeds max_entries_per_store ({})",
                    self.limits.max_entries_per_store
                ));
            }
            let mut bucket = KvBucket::default();
            for (k, v) in entries {
                if k.len() > self.limits.max_key_bytes || v.len() > self.limits.max_value_bytes {
                    return Err(format!(
                        "kv snapshot entry \"{k}\" in store \"{store_name}\" exceeds key/value limits"
                    ));
                }
                bucket.total_bytes = bucket
                    .total_bytes
                    .saturating_add(k.len())
                    .saturating_add(v.len());
                if bucket.total_bytes > self.limits.max_total_bytes_per_store {
                    return Err(format!(
                        "kv snapshot store \"{store_name}\" exceeds max_total_bytes_per_store ({})",
                        self.limits.max_total_bytes_per_store
                    ));
                }
                bucket.entries.insert(k, v);
            }
            if !bucket.entries.is_empty() {
                loaded.insert(store_name, bucket);
            }
        }

        *self.buckets.write().unwrap_or_else(|p| p.into_inner()) = loaded;
        Ok(())
    }
}

/// Creates a capability-scoped `kv` [`WasmRpcService`] bridge backed by [`KvStore`].
///
/// Enforces each calling plugin's manifest `allowed_kv_stores` grant (deny-by-default)
/// on every operation.
///
/// Supported methods:
/// - `"get"`: [`KvGetRequest`] -> [`KvGetResponse`]
/// - `"set"`: [`KvSetRequest`] -> `()`
/// - `"delete"`: [`KvDeleteRequest`] -> [`KvDeleteResponse`]
/// - `"exists"`: [`KvExistsRequest`] -> [`KvExistsResponse`]
/// - `"list_keys"`: [`KvListKeysRequest`] -> [`KvListKeysResponse`]
pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(5);

    {
        let store = store.clone();
        routes.insert(
            "get",
            Arc::new(move |caller, payload| {
                let store = store.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: KvGetRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    caller.check_kv_store(&req.store)?;
                    let value = store.get(&req.store, &req.key);
                    encode_postcard(&KvGetResponse { value }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let store = store.clone();
        routes.insert(
            "set",
            Arc::new(move |caller, payload| {
                let store = store.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: KvSetRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    caller.check_kv_store(&req.store)?;
                    store.set(&req.store, req.key, req.value)?;
                    encode_postcard(&()).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let store = store.clone();
        routes.insert(
            "delete",
            Arc::new(move |caller, payload| {
                let store = store.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: KvDeleteRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    caller.check_kv_store(&req.store)?;
                    let deleted = store.delete(&req.store, &req.key);
                    encode_postcard(&KvDeleteResponse { deleted }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let store = store.clone();
        routes.insert(
            "exists",
            Arc::new(move |caller, payload| {
                let store = store.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: KvExistsRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    caller.check_kv_store(&req.store)?;
                    let exists = store.exists(&req.store, &req.key);
                    encode_postcard(&KvExistsResponse { exists }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    routes.insert(
        "list_keys",
        Arc::new(move |caller, payload| {
            let store = store.clone();
            let caller = caller.clone();
            Box::pin(async move {
                let req: KvListKeysRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                caller.check_kv_store(&req.store)?;
                let keys = store.list_keys(&req.store, None);
                encode_postcard(&KvListKeysResponse { keys }).map_err(|err| err.to_string())
            })
        }),
    );

    build_context_routed_service(SERVICE_KV, routes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::WasmRpcCallerContext;
    use crate::limits::WasmResourceLimits;
    use std::collections::HashSet;

    #[tokio::test]
    async fn kv_rpc_service_enforces_allowlist_quotas_isolation_and_snapshot_persistence() {
        let kv = KvStore::with_limits(KvStoreLimits {
            max_entries_per_store: 2,
            max_key_bytes: 16,
            max_value_bytes: 32,
            max_total_bytes_per_store: 40,
        });
        let svc = kv_rpc_service(kv.clone());

        let mut stores = HashSet::new();
        stores.insert("default".to_owned());
        let caller = WasmRpcCallerContext::for_plugin(
            1,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_name("kv-plugin")
        .with_allowed_kv_stores(Arc::new(stores));

        // Denied store rejected with structured message
        let err = svc
            .call_with_context(
                &caller,
                "get",
                encode_postcard(&KvGetRequest {
                    store: "forbidden".to_owned(),
                    key: "k1".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(
            err.contains("kv-plugin") && err.contains("allowed_kv_stores"),
            "{err}"
        );

        // Set / Get / Exists / ListKeys / Delete on allowed store
        svc.call_with_context(
            &caller,
            "set",
            encode_postcard(&KvSetRequest {
                store: "default".to_owned(),
                key: "k1".to_owned(),
                value: b"hello".to_vec(),
            })
            .unwrap(),
        )
        .await
        .unwrap();

        let got = decode_postcard::<KvGetResponse>(
            &svc.call_with_context(
                &caller,
                "get",
                encode_postcard(&KvGetRequest {
                    store: "default".to_owned(),
                    key: "k1".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(got.value, Some(b"hello".to_vec()));

        let exists = decode_postcard::<KvExistsResponse>(
            &svc.call_with_context(
                &caller,
                "exists",
                encode_postcard(&KvExistsRequest {
                    store: "default".to_owned(),
                    key: "k1".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert!(exists.exists);

        // Second entry succeeds; third hits entry quota (max 2)
        kv.set("default", "k2".to_owned(), b"world".to_vec())
            .unwrap();
        let quota_err = kv
            .set("default", "k3".to_owned(), b"!".to_vec())
            .unwrap_err();
        assert!(quota_err.contains("entry quota exceeded"), "{quota_err}");

        // Snapshot round-trip via cordis-fs MemoryFs (binary postcard)
        let fs = cordis_fs::Fs::new();
        let _mount = fs
            .mount("memory:///", Arc::new(cordis_fs::MemoryFs::new()))
            .unwrap();
        let snap_url = Url::parse("memory:///kv-snapshot.bin").unwrap();
        kv.save_snapshot(&fs, &snap_url).await.unwrap();

        let restored = KvStore::with_limits(kv.limits().clone());
        restored.load_snapshot(&fs, &snap_url).await.unwrap();
        assert_eq!(restored.get("default", "k1"), Some(b"hello".to_vec()));
        assert_eq!(restored.get("default", "k2"), Some(b"world".to_vec()));

        let keys = decode_postcard::<KvListKeysResponse>(
            &svc.call_with_context(
                &caller,
                "list_keys",
                encode_postcard(&KvListKeysRequest {
                    store: "default".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(keys.keys, vec!["k1".to_owned(), "k2".to_owned()]);

        let del = decode_postcard::<KvDeleteResponse>(
            &svc.call_with_context(
                &caller,
                "delete",
                encode_postcard(&KvDeleteRequest {
                    store: "default".to_owned(),
                    key: "k1".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert!(del.deleted);
    }
}
