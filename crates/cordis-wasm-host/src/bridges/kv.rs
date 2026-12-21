use super::kv_snapshot::decode_bounded_snapshot;
use super::routing::{SyncContextMethodFn, build_sync_context_routed_service};
use crate::abi::{
    KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetRequest,
    KvGetResponse, KvListKeysPrefixRequest, KvListKeysRequest, KvListKeysResponse, KvSetRequest,
    SERVICE_KV, decode_postcard, encode_postcard,
};
use crate::host::WasmRpcService;
use futures_util::StreamExt;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Bound;
use std::sync::{Arc, RwLock};
use url::Url;

/// Default maximum number of distinct named KV stores allowed in a [`KvStore`].
pub const DEFAULT_MAX_KV_STORES: usize = 256;
/// Default maximum byte length accepted when streaming a `postcard` KV snapshot (64 MiB).
pub const DEFAULT_MAX_KV_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

/// Resource quotas enforced across and per named KV store by [`KvStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvStoreLimits {
    /// Maximum number of distinct named stores allowed concurrently (default: 256).
    pub max_stores: usize,
    /// Maximum number of keys allowed per named store (default: 10,000).
    pub max_entries_per_store: usize,
    /// Maximum UTF-8 byte length of a single key (default: 1 KiB).
    pub max_key_bytes: usize,
    /// Maximum byte length of a single value (default: 1 MiB).
    pub max_value_bytes: usize,
    /// Maximum aggregate key + value bytes per named store (default: 16 MiB).
    pub max_total_bytes_per_store: usize,
    /// Maximum raw byte length accepted when streaming a `postcard` snapshot (default: 64 MiB).
    pub max_snapshot_bytes: usize,
}

impl Default for KvStoreLimits {
    fn default() -> Self {
        Self {
            max_stores: DEFAULT_MAX_KV_STORES,
            max_entries_per_store: 10_000,
            max_key_bytes: 1024,
            max_value_bytes: 1024 * 1024,
            max_total_bytes_per_store: 16 * 1024 * 1024,
            max_snapshot_bytes: DEFAULT_MAX_KV_SNAPSHOT_BYTES,
        }
    }
}

#[derive(Default)]
pub(super) struct KvBucket {
    pub(super) entries: HashMap<String, Vec<u8>>,
    pub(super) sorted_keys: BTreeSet<String>,
    pub(super) total_bytes: usize,
    pub(super) removed: bool,
}

/// Thread-safe, O(1) bounded in-memory key-value store with named store isolation and
/// optional binary `postcard` snapshot persistence via `cordis-fs`.
#[derive(Clone)]
pub struct KvStore {
    limits: KvStoreLimits,
    buckets: Arc<RwLock<HashMap<String, Arc<RwLock<KvBucket>>>>>,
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

    fn get_bucket(&self, store: &str) -> Option<Arc<RwLock<KvBucket>>> {
        self.buckets
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(store)
            .cloned()
    }

    fn get_or_create_bucket(&self, store: &str) -> Result<Arc<RwLock<KvBucket>>, String> {
        if let Some(bucket) = self.get_bucket(store) {
            return Ok(bucket);
        }
        let mut outer = self.buckets.write().unwrap_or_else(|p| p.into_inner());
        if let Some(bucket) = outer.get(store) {
            return Ok(Arc::clone(bucket));
        }
        if outer.len() >= self.limits.max_stores {
            return Err(format!(
                "kv store quota exceeded: max {} stores allowed",
                self.limits.max_stores
            ));
        }
        let bucket = Arc::new(RwLock::new(KvBucket::default()));
        outer.insert(store.to_owned(), Arc::clone(&bucket));
        Ok(bucket)
    }

    /// Gets a value by `(store, key)` in O(1) time.
    pub fn get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
        let bucket = self.get_bucket(store)?;
        let guard = bucket.read().unwrap_or_else(|p| p.into_inner());
        guard.entries.get(key).cloned()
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

        let new_entry_bytes = key.len().saturating_add(value.len());
        loop {
            let bucket_arc = self.get_or_create_bucket(store)?;
            let mut bucket = bucket_arc.write().unwrap_or_else(|p| p.into_inner());
            if bucket.removed {
                drop(bucket);
                continue;
            }
            let bucket = &mut *bucket;
            let current_len = bucket.entries.len();
            match bucket.entries.entry(key) {
                Entry::Occupied(mut occupied) => {
                    let old_entry_bytes = occupied.key().len().saturating_add(occupied.get().len());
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
                    *occupied.get_mut() = value;
                }
                Entry::Vacant(vacant) => {
                    if current_len >= self.limits.max_entries_per_store {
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
                    bucket.sorted_keys.insert(vacant.key().clone());
                    vacant.insert(value);
                }
            }
            return Ok(());
        }
    }

    /// Deletes `(store, key)` in O(1) time and returns `true` if it existed.
    pub fn delete(&self, store: &str, key: &str) -> bool {
        let Some(bucket_arc) = self.get_bucket(store) else {
            return false;
        };
        let (removed, became_empty) = {
            let mut bucket = bucket_arc.write().unwrap_or_else(|p| p.into_inner());
            let bucket = &mut *bucket;
            if let Some(old_val) = bucket.entries.remove(key) {
                bucket.sorted_keys.remove(key);
                let entry_bytes = key.len().saturating_add(old_val.len());
                bucket.total_bytes = bucket.total_bytes.saturating_sub(entry_bytes);
                (true, bucket.entries.is_empty())
            } else {
                (false, false)
            }
        };
        if became_empty {
            // Strict outer-before-inner lock ordering: never hold an inner lock while acquiring outer.
            let mut outer = self.buckets.write().unwrap_or_else(|p| p.into_inner());
            let should_remove = if let Some(current) = outer.get(store)
                && Arc::ptr_eq(current, &bucket_arc)
            {
                let mut inner = bucket_arc.write().unwrap_or_else(|p| p.into_inner());
                if inner.entries.is_empty() {
                    inner.removed = true;
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if should_remove {
                outer.remove(store);
            }
        }
        removed
    }

    /// Returns `true` if `(store, key)` exists in O(1) time.
    pub fn exists(&self, store: &str, key: &str) -> bool {
        let Some(bucket) = self.get_bucket(store) else {
            return false;
        };
        bucket
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .contains_key(key)
    }

    /// Lists keys in `store` (optionally filtered by `prefix`) in deterministic sorted order.
    pub fn list_keys(&self, store: &str, prefix: Option<&str>) -> Vec<String> {
        let Some(bucket) = self.get_bucket(store) else {
            return Vec::new();
        };
        let guard = bucket.read().unwrap_or_else(|p| p.into_inner());
        match prefix {
            Some(pfx) if !pfx.is_empty() => guard
                .sorted_keys
                .range::<str, _>((Bound::Included(pfx), Bound::Unbounded))
                .take_while(|k| k.starts_with(pfx))
                .cloned()
                .collect(),
            _ => guard.sorted_keys.iter().cloned().collect(),
        }
    }

    /// Persists all KV buckets as a binary `postcard` snapshot to `url` via `cordis-fs`.
    pub async fn save_snapshot(&self, fs: &cordis_fs::Fs, url: &Url) -> Result<(), String> {
        let store_buckets: Vec<(String, Arc<RwLock<KvBucket>>)> = {
            let guard = self.buckets.read().unwrap_or_else(|p| p.into_inner());
            guard
                .iter()
                .map(|(name, bucket)| (name.clone(), Arc::clone(bucket)))
                .collect()
        };
        let mut raw_stores = Vec::with_capacity(store_buckets.len());
        for (store_name, bucket) in store_buckets {
            let entries: Vec<(String, Vec<u8>)> = {
                let guard = bucket.read().unwrap_or_else(|p| p.into_inner());
                guard
                    .entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            };
            if !entries.is_empty() {
                raw_stores.push((store_name, entries));
            }
        }
        let snapshot: BTreeMap<String, BTreeMap<String, Vec<u8>>> = raw_stores
            .into_iter()
            .map(|(store_name, entries)| (store_name, entries.into_iter().collect()))
            .collect();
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
            let next_len = bytes.len().checked_add(chunk.len()).ok_or_else(|| {
                format!(
                    "kv snapshot at {url} exceeds max_snapshot_bytes ({})",
                    self.limits.max_snapshot_bytes
                )
            })?;
            if next_len > self.limits.max_snapshot_bytes {
                return Err(format!(
                    "kv snapshot at {url} exceeds max_snapshot_bytes ({})",
                    self.limits.max_snapshot_bytes
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        let loaded = decode_bounded_snapshot(&bytes, &self.limits)?;

        let mut outer = self.buckets.write().unwrap_or_else(|p| p.into_inner());
        for old_bucket in outer.values() {
            old_bucket
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .removed = true;
        }
        *outer = loaded;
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
/// - `"list_keys_prefix"`: [`KvListKeysPrefixRequest`] -> [`KvListKeysResponse`]
pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
    let mut routes: HashMap<&'static str, SyncContextMethodFn> = HashMap::with_capacity(6);

    {
        let store = store.clone();
        routes.insert(
            "get",
            Arc::new(move |caller, payload| {
                let req: KvGetRequest = decode_postcard(&payload).map_err(|err| err.to_string())?;
                caller.check_kv_store(&req.store)?;
                let value = store.get(&req.store, &req.key);
                encode_postcard(&KvGetResponse { value }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let store = store.clone();
        routes.insert(
            "set",
            Arc::new(move |caller, payload| {
                let req: KvSetRequest = decode_postcard(&payload).map_err(|err| err.to_string())?;
                caller.check_kv_store(&req.store)?;
                store.set(&req.store, req.key, req.value)?;
                encode_postcard(&()).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let store = store.clone();
        routes.insert(
            "delete",
            Arc::new(move |caller, payload| {
                let req: KvDeleteRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                caller.check_kv_store(&req.store)?;
                let deleted = store.delete(&req.store, &req.key);
                encode_postcard(&KvDeleteResponse { deleted }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let store = store.clone();
        routes.insert(
            "exists",
            Arc::new(move |caller, payload| {
                let req: KvExistsRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                caller.check_kv_store(&req.store)?;
                let exists = store.exists(&req.store, &req.key);
                encode_postcard(&KvExistsResponse { exists }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let store = store.clone();
        routes.insert(
            "list_keys",
            Arc::new(move |caller, payload| {
                let req: KvListKeysRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                caller.check_kv_store(&req.store)?;
                let keys = store.list_keys(&req.store, None);
                encode_postcard(&KvListKeysResponse { keys }).map_err(|err| err.to_string())
            }),
        );
    }

    routes.insert(
        "list_keys_prefix",
        Arc::new(move |caller, payload| {
            let req: KvListKeysPrefixRequest =
                decode_postcard(&payload).map_err(|err| err.to_string())?;
            caller.check_kv_store(&req.store)?;
            let keys = store.list_keys(&req.store, Some(req.prefix.as_str()));
            encode_postcard(&KvListKeysResponse { keys }).map_err(|err| err.to_string())
        }),
    );

    build_sync_context_routed_service(SERVICE_KV, routes)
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
            ..KvStoreLimits::default()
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

    #[test]
    fn kv_store_supports_concurrent_multi_store_isolation() {
        let kv = KvStore::new();
        let mut handles = Vec::new();
        for store_idx in 0..4usize {
            let kv = kv.clone();
            handles.push(std::thread::spawn(move || {
                let store = format!("store-{store_idx}");
                for i in 0..200usize {
                    let key = format!("k-{i:04}");
                    let val = format!("v-{store_idx}-{i}").into_bytes();
                    kv.set(&store, key.clone(), val.clone()).unwrap();
                    assert_eq!(kv.get(&store, &key), Some(val));
                    assert!(kv.exists(&store, &key));
                }
                let keys = kv.list_keys(&store, Some("k-01"));
                assert_eq!(keys.len(), 100);
                assert!(keys.windows(2).all(|w| w[0] <= w[1]));
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        for store_idx in 0..4usize {
            let store = format!("store-{store_idx}");
            assert_eq!(kv.list_keys(&store, None).len(), 200);
        }
    }

    #[test]
    fn kv_store_empty_bucket_cleanup_under_contention_has_no_deadlock_or_orphans() {
        let kv = KvStore::new();
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for tid in 0..4usize {
            let kv = kv.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let key = format!("k-{tid}");
                for iter in 0..500usize {
                    let val = iter.to_le_bytes().to_vec();
                    kv.set("shared", key.clone(), val).unwrap();
                    let _ = kv.delete("shared", &key);
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        // After all threads have deleted their own keys, the bucket must be cleaned up cleanly.
        assert!(kv.list_keys("shared", None).is_empty());
        assert!(
            !kv.buckets
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .contains_key("shared"),
            "empty bucket must be removed from outer map"
        );

        // Subsequent writes to the cleaned-up store must succeed and be visible.
        kv.set("shared", "after".to_owned(), b"ok".to_vec())
            .unwrap();
        assert_eq!(kv.get("shared", "after"), Some(b"ok".to_vec()));
    }

    #[tokio::test]
    async fn kv_store_sorted_keys_index_handles_prefixes_overwrites_deletes_and_snapshots() {
        let kv = KvStore::new();
        for key in ["z:1", "app:2", "app:1", "app", "b:1", "app:10"] {
            kv.set("idx", key.to_owned(), key.as_bytes().to_vec())
                .unwrap();
        }

        let all = vec![
            "app".to_owned(),
            "app:1".to_owned(),
            "app:10".to_owned(),
            "app:2".to_owned(),
            "b:1".to_owned(),
            "z:1".to_owned(),
        ];
        assert_eq!(kv.list_keys("idx", None), all);
        assert_eq!(kv.list_keys("idx", Some("")), all);
        assert_eq!(
            kv.list_keys("idx", Some("app:")),
            vec!["app:1".to_owned(), "app:10".to_owned(), "app:2".to_owned()]
        );
        assert!(kv.list_keys("idx", Some("missing:")).is_empty());

        // Overwrite updates value in place without duplicating sorted_keys.
        kv.set("idx", "app:1".to_owned(), b"updated".to_vec())
            .unwrap();
        assert_eq!(kv.get("idx", "app:1"), Some(b"updated".to_vec()));
        assert_eq!(kv.list_keys("idx", None), all);

        // Delete removes key from both entries and sorted_keys.
        assert!(kv.delete("idx", "app:10"));
        assert!(!kv.delete("idx", "app:10"));
        assert_eq!(
            kv.list_keys("idx", Some("app:")),
            vec!["app:1".to_owned(), "app:2".to_owned()]
        );

        // Snapshot round-trip populates sorted_keys accurately.
        let fs = cordis_fs::Fs::new();
        let _mount = fs
            .mount("memory:///", Arc::new(cordis_fs::MemoryFs::new()))
            .unwrap();
        let snap_url = Url::parse("memory:///kv-sorted-index.bin").unwrap();
        kv.save_snapshot(&fs, &snap_url).await.unwrap();

        let restored = KvStore::new();
        restored.load_snapshot(&fs, &snap_url).await.unwrap();
        assert_eq!(
            restored.list_keys("idx", Some("app:")),
            vec!["app:1".to_owned(), "app:2".to_owned()]
        );
        assert_eq!(
            restored.list_keys("idx", None),
            vec![
                "app".to_owned(),
                "app:1".to_owned(),
                "app:2".to_owned(),
                "b:1".to_owned(),
                "z:1".to_owned(),
            ]
        );
    }

    #[test]
    fn kv_snapshot_decode_handles_duplicate_keys_without_double_counting_bytes() {
        // Encode a postcard map with 1 store containing 2 entries with the same key ("dup").
        let raw_entries: Vec<(&str, Vec<u8>)> =
            vec![("dup", b"123456".to_vec()), ("dup", b"ab".to_vec())];
        // Outer map len = 1, store name "s", inner map len = raw_entries.len()
        let mut bytes = vec![1, 1, b's', raw_entries.len() as u8];
        for (k, v) in raw_entries {
            bytes.push(k.len() as u8);
            bytes.extend_from_slice(k.as_bytes());
            bytes.push(v.len() as u8);
            bytes.extend_from_slice(&v);
        }

        let limits = KvStoreLimits {
            max_total_bytes_per_store: 10,
            ..KvStoreLimits::default()
        };
        let loaded = decode_bounded_snapshot(&bytes, &limits).expect("duplicate key decode");
        let bucket = loaded.get("s").expect("store s").read().unwrap();
        assert_eq!(bucket.entries.len(), 1);
        assert_eq!(bucket.sorted_keys.len(), 1);
        assert_eq!(bucket.entries.get("dup"), Some(&b"ab".to_vec()));
        // "dup" (3) + "ab" (2) = 5 bytes
        assert_eq!(bucket.total_bytes, 5);
    }

    #[tokio::test]
    async fn kv_rpc_service_list_keys_prefix_enforces_allowlist_and_filters_keys() {
        let kv = KvStore::new();
        for key in [
            "session:2",
            "session:1",
            "session:10",
            "user:1",
            "cache:item",
        ] {
            kv.set("default", key.to_owned(), b"v".to_vec()).unwrap();
        }
        kv.set("secret", "session:hidden".to_owned(), b"v".to_vec())
            .unwrap();

        let svc = kv_rpc_service(kv);

        let mut stores = HashSet::new();
        stores.insert("default".to_owned());
        let caller = WasmRpcCallerContext::for_plugin(
            2,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_name("prefix-plugin")
        .with_allowed_kv_stores(Arc::new(stores));

        // Unauthorized store is denied on list_keys_prefix.
        let denied = svc
            .call_with_context(
                &caller,
                "list_keys_prefix",
                encode_postcard(&KvListKeysPrefixRequest {
                    store: "secret".to_owned(),
                    prefix: "session:".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(
            denied.contains("prefix-plugin") && denied.contains("allowed_kv_stores"),
            "{denied}"
        );

        // Matching prefix returns only matching keys in deterministic sorted order.
        let filtered = decode_postcard::<KvListKeysResponse>(
            &svc.call_with_context(
                &caller,
                "list_keys_prefix",
                encode_postcard(&KvListKeysPrefixRequest {
                    store: "default".to_owned(),
                    prefix: "session:".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            filtered.keys,
            vec![
                "session:1".to_owned(),
                "session:10".to_owned(),
                "session:2".to_owned(),
            ]
        );

        // Non-matching prefix returns empty list.
        let empty = decode_postcard::<KvListKeysResponse>(
            &svc.call_with_context(
                &caller,
                "list_keys_prefix",
                encode_postcard(&KvListKeysPrefixRequest {
                    store: "default".to_owned(),
                    prefix: "missing:".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert!(empty.keys.is_empty());

        // Empty prefix returns all sorted keys in the store.
        let all_via_prefix = decode_postcard::<KvListKeysResponse>(
            &svc.call_with_context(
                &caller,
                "list_keys_prefix",
                encode_postcard(&KvListKeysPrefixRequest {
                    store: "default".to_owned(),
                    prefix: String::new(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let expected_all = vec![
            "cache:item".to_owned(),
            "session:1".to_owned(),
            "session:10".to_owned(),
            "session:2".to_owned(),
            "user:1".to_owned(),
        ];
        assert_eq!(all_via_prefix.keys, expected_all);

        // Existing list_keys route retains full-store compatibility.
        let all_legacy = decode_postcard::<KvListKeysResponse>(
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
        assert_eq!(all_legacy.keys, expected_all);
    }
}
