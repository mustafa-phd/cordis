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
#[doc(hidden)]
pub struct KvBucket {
    #[doc(hidden)]
    pub entries: HashMap<String, Vec<u8>>,
    #[doc(hidden)]
    pub sorted_keys: BTreeSet<String>,
    #[doc(hidden)]
    pub total_bytes: usize,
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

    #[doc(hidden)]
    pub fn contains_store_bucket(&self, store: &str) -> bool {
        self.buckets
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(store)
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
