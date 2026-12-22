use super::kv_snapshot::{
    KV_SNAPSHOT_V2_MAGIC, KvSnapshotEntry, KvSnapshotEnvelope, KvSnapshotPolicy,
    KvSnapshotVerifier, decode_bounded_snapshot,
};
use super::routing::{SyncContextMethodFn, build_sync_context_routed_service};
use crate::abi::{
    KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteRequest, KvDeleteResponse,
    KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse, KvGetWithVersionRequest,
    KvGetWithVersionResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest,
    KvListKeysRequest, KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest, KvVersionedValue,
    SERVICE_KV, decode_postcard, encode_postcard,
};
use crate::host::WasmRpcService;
use cordis_core::integrity::MlDsa65SecretKey;
use futures_util::StreamExt;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Bound;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

/// Default maximum number of distinct named KV stores allowed in a [`KvStore`].
pub const DEFAULT_MAX_KV_STORES: usize = 256;
/// Default maximum byte length accepted when streaming a `postcard` KV snapshot (64 MiB).
pub const DEFAULT_MAX_KV_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

#[inline]
pub(super) fn now_utc_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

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

/// Stored value bytes paired with optional UTC expiration timestamp and monotonic version.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct KvEntry {
    pub value: Vec<u8>,
    pub expires_at_ms: Option<u64>,
    pub version: u64,
}

impl KvEntry {
    #[inline]
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|exp| now_ms >= exp)
    }
}

#[derive(Default)]
#[doc(hidden)]
pub struct KvBucket {
    #[doc(hidden)]
    pub entries: HashMap<String, KvEntry>,
    #[doc(hidden)]
    pub sorted_keys: BTreeSet<String>,
    #[doc(hidden)]
    pub total_bytes: usize,
    pub(super) next_version: u64,
    pub(super) removed: bool,
}

impl KvBucket {
    #[inline]
    pub(super) fn alloc_version(&mut self) -> u64 {
        self.next_version = self.next_version.saturating_add(1).max(1);
        self.next_version
    }

    pub(super) fn evict_expired(&mut self, now_ms: u64) {
        let mut removed_bytes = 0usize;
        self.entries.retain(|k, entry| {
            if entry.is_expired(now_ms) {
                self.sorted_keys.remove(k);
                removed_bytes = removed_bytes
                    .saturating_add(k.len())
                    .saturating_add(entry.value.len());
                false
            } else {
                true
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
    }

    fn remove_key(&mut self, key: &str) -> Option<KvEntry> {
        let old_entry = self.entries.remove(key)?;
        self.sorted_keys.remove(key);
        let entry_bytes = key.len().saturating_add(old_entry.value.len());
        self.total_bytes = self.total_bytes.saturating_sub(entry_bytes);
        Some(old_entry)
    }

    fn upsert_with_quota(
        &mut self,
        store: &str,
        key: String,
        value: Vec<u8>,
        expires_at_ms: Option<u64>,
        now_ms: u64,
        limits: &KvStoreLimits,
    ) -> Result<u64, String> {
        let new_entry_bytes = key.len().saturating_add(value.len());
        let needs_eviction = match self.entries.get(&key) {
            Some(existing) => {
                let old_bytes = key.len().saturating_add(existing.value.len());
                self.total_bytes
                    .saturating_sub(old_bytes)
                    .saturating_add(new_entry_bytes)
                    > limits.max_total_bytes_per_store
            }
            None => {
                self.entries.len() >= limits.max_entries_per_store
                    || self.total_bytes.saturating_add(new_entry_bytes)
                        > limits.max_total_bytes_per_store
            }
        };
        if needs_eviction {
            self.evict_expired(now_ms);
        }

        let current_len = self.entries.len();
        let next_version = self.next_version.saturating_add(1).max(1);
        match self.entries.entry(key) {
            Entry::Occupied(mut occupied) => {
                let old_entry_bytes = occupied
                    .key()
                    .len()
                    .saturating_add(occupied.get().value.len());
                let projected_bytes = self
                    .total_bytes
                    .saturating_sub(old_entry_bytes)
                    .saturating_add(new_entry_bytes);
                if projected_bytes > limits.max_total_bytes_per_store {
                    return Err(format!(
                        "kv store \"{store}\" byte quota exceeded: max {} bytes allowed",
                        limits.max_total_bytes_per_store
                    ));
                }
                self.total_bytes = projected_bytes;
                self.next_version = next_version;
                *occupied.get_mut() = KvEntry {
                    value,
                    expires_at_ms,
                    version: next_version,
                };
            }
            Entry::Vacant(vacant) => {
                if current_len >= limits.max_entries_per_store {
                    return Err(format!(
                        "kv store \"{store}\" entry quota exceeded: max {} entries allowed",
                        limits.max_entries_per_store
                    ));
                }
                let projected_bytes = self.total_bytes.saturating_add(new_entry_bytes);
                if projected_bytes > limits.max_total_bytes_per_store {
                    return Err(format!(
                        "kv store \"{store}\" byte quota exceeded: max {} bytes allowed",
                        limits.max_total_bytes_per_store
                    ));
                }
                self.total_bytes = projected_bytes;
                self.next_version = next_version;
                self.sorted_keys.insert(vacant.key().clone());
                vacant.insert(KvEntry {
                    value,
                    expires_at_ms,
                    version: next_version,
                });
            }
        }
        Ok(next_version)
    }
}

/// Thread-safe, O(1) bounded in-memory key-value store with named store isolation,
/// lazy per-key TTL expiration, atomic increment / compare-and-swap, and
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

    fn validate_store_and_key(&self, store: &str, key: &str) -> Result<(), String> {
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
        Ok(())
    }

    fn validate_value(&self, value: &[u8]) -> Result<(), String> {
        if value.len() > self.limits.max_value_bytes {
            return Err(format!(
                "kv value length ({} bytes) exceeds max_value_bytes ({})",
                value.len(),
                self.limits.max_value_bytes
            ));
        }
        Ok(())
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

    /// Gets a value by `(store, key)` in O(1) time, treating expired keys as absent.
    pub fn get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
        let bucket = self.get_bucket(store)?;
        let now_ms = now_utc_ms();
        let guard = bucket.read().unwrap_or_else(|p| p.into_inner());
        guard
            .entries
            .get(key)
            .filter(|entry| !entry.is_expired(now_ms))
            .map(|entry| entry.value.clone())
    }

    /// Gets a value and its monotonic version by `(store, key)` in O(1) time,
    /// treating expired keys as absent.
    pub fn get_with_version(&self, store: &str, key: &str) -> Option<KvVersionedValue> {
        let bucket = self.get_bucket(store)?;
        let now_ms = now_utc_ms();
        let guard = bucket.read().unwrap_or_else(|p| p.into_inner());
        guard
            .entries
            .get(key)
            .filter(|entry| !entry.is_expired(now_ms))
            .map(|entry| KvVersionedValue {
                value: entry.value.clone(),
                version: entry.version,
            })
    }

    #[doc(hidden)]
    pub fn contains_store_bucket(&self, store: &str) -> bool {
        self.buckets
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(store)
    }

    fn prune_bucket_if_empty(&self, store: &str, bucket_arc: &Arc<RwLock<KvBucket>>) {
        // Strict outer-before-inner lock ordering: never hold an inner lock while acquiring outer.
        let mut outer = self.buckets.write().unwrap_or_else(|p| p.into_inner());
        let should_remove = if let Some(current) = outer.get(store)
            && Arc::ptr_eq(current, bucket_arc)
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

    fn drop_and_prune_if_empty(
        &self,
        store: &str,
        bucket_arc: &Arc<RwLock<KvBucket>>,
        bucket: std::sync::RwLockWriteGuard<'_, KvBucket>,
    ) {
        let is_empty = bucket.entries.is_empty();
        drop(bucket);
        if is_empty {
            self.prune_bucket_if_empty(store, bucket_arc);
        }
    }

    fn set_internal(
        &self,
        store: &str,
        key: String,
        value: Vec<u8>,
        expires_at_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<(), String> {
        self.validate_store_and_key(store, &key)?;
        self.validate_value(&value)?;

        loop {
            let bucket_arc = self.get_or_create_bucket(store)?;
            let mut bucket = bucket_arc.write().unwrap_or_else(|p| p.into_inner());
            if bucket.removed {
                drop(bucket);
                continue;
            }
            if let Err(err) =
                bucket.upsert_with_quota(store, key, value, expires_at_ms, now_ms, &self.limits)
            {
                self.drop_and_prune_if_empty(store, &bucket_arc, bucket);
                return Err(err);
            }
            return Ok(());
        }
    }

    /// Inserts or updates `(store, key) -> value` in O(1) time while enforcing quotas.
    pub fn set(&self, store: &str, key: String, value: Vec<u8>) -> Result<(), String> {
        self.set_internal(store, key, value, None, now_utc_ms())
    }

    /// Inserts or updates `(store, key) -> value` with a TTL in milliseconds from now,
    /// lazily evicting expired entries if needed to satisfy quotas.
    pub fn set_with_ttl(
        &self,
        store: &str,
        key: String,
        value: Vec<u8>,
        ttl_ms: u64,
    ) -> Result<(), String> {
        self.validate_store_and_key(store, &key)?;
        self.validate_value(&value)?;
        if ttl_ms == 0 {
            let _ = self.delete(store, &key);
            return Ok(());
        }
        let now_ms = now_utc_ms();
        let expires_at_ms = Some(now_ms.saturating_add(ttl_ms));
        self.set_internal(store, key, value, expires_at_ms, now_ms)
    }

    /// Atomically adds `delta` to an integer key in `store` (initializing from `0` if absent
    /// or expired), optionally setting/updating its TTL in milliseconds, and returns the new value.
    pub fn increment(
        &self,
        store: &str,
        key: String,
        delta: i64,
        ttl_ms: Option<u64>,
    ) -> Result<i64, String> {
        self.validate_store_and_key(store, &key)?;
        let now_ms = now_utc_ms();

        loop {
            let bucket_arc = if ttl_ms == Some(0) {
                let Some(bucket_arc) = self.get_bucket(store) else {
                    let encoded = delta.to_string().into_bytes();
                    self.validate_value(&encoded)?;
                    return Ok(delta);
                };
                bucket_arc
            } else {
                self.get_or_create_bucket(store)?
            };
            let mut bucket = bucket_arc.write().unwrap_or_else(|p| p.into_inner());
            if bucket.removed {
                drop(bucket);
                continue;
            }
            let result = (|| -> Result<i64, String> {
                let (current, existing_exp) = match bucket
                    .entries
                    .get(&key)
                    .filter(|entry| !entry.is_expired(now_ms))
                {
                    Some(entry) => {
                        let parsed = std::str::from_utf8(&entry.value)
                            .ok()
                            .and_then(|s| s.parse::<i64>().ok())
                            .ok_or_else(|| {
                                format!(
                                    "kv key \"{key}\" in store \"{store}\" is not a valid integer"
                                )
                            })?;
                        (parsed, entry.expires_at_ms)
                    }
                    None => (0i64, None),
                };
                let next_val = current.checked_add(delta).ok_or_else(|| {
                    format!("kv increment overflow for key \"{key}\" in store \"{store}\"")
                })?;
                let encoded = next_val.to_string().into_bytes();
                self.validate_value(&encoded)?;
                if ttl_ms == Some(0) {
                    let _ = bucket.remove_key(&key);
                    return Ok(next_val);
                }
                let expires_at_ms = match ttl_ms {
                    Some(t) => Some(now_ms.saturating_add(t)),
                    None => existing_exp,
                };
                bucket.upsert_with_quota(
                    store,
                    key,
                    encoded,
                    expires_at_ms,
                    now_ms,
                    &self.limits,
                )?;
                Ok(next_val)
            })();
            if result.is_err() || ttl_ms == Some(0) {
                self.drop_and_prune_if_empty(store, &bucket_arc, bucket);
            }
            return result;
        }
    }

    /// Atomically writes `value` to `(store, key)` only if the current unexpired version matches
    /// `expected_version` (`None` requires the key to be absent or expired).
    pub fn compare_and_swap(
        &self,
        store: &str,
        key: String,
        expected_version: Option<u64>,
        value: Vec<u8>,
        ttl_ms: Option<u64>,
    ) -> Result<KvCompareAndSwapResponse, String> {
        self.validate_store_and_key(store, &key)?;
        self.validate_value(&value)?;
        let now_ms = now_utc_ms();

        loop {
            let bucket_arc = if expected_version.is_some() || ttl_ms == Some(0) {
                let Some(bucket_arc) = self.get_bucket(store) else {
                    let swapped = expected_version.is_none();
                    return Ok(KvCompareAndSwapResponse {
                        swapped,
                        version: u64::from(swapped),
                    });
                };
                bucket_arc
            } else {
                self.get_or_create_bucket(store)?
            };
            let mut bucket = bucket_arc.write().unwrap_or_else(|p| p.into_inner());
            if bucket.removed {
                drop(bucket);
                continue;
            }
            let current_version = bucket
                .entries
                .get(&key)
                .filter(|entry| !entry.is_expired(now_ms))
                .map(|entry| entry.version);
            if current_version != expected_version {
                self.drop_and_prune_if_empty(store, &bucket_arc, bucket);
                return Ok(KvCompareAndSwapResponse {
                    swapped: false,
                    version: current_version.unwrap_or(0),
                });
            }
            if ttl_ms == Some(0) {
                let new_version = bucket.alloc_version();
                let _ = bucket.remove_key(&key);
                self.drop_and_prune_if_empty(store, &bucket_arc, bucket);
                return Ok(KvCompareAndSwapResponse {
                    swapped: true,
                    version: new_version,
                });
            }
            let expires_at_ms = ttl_ms.map(|t| now_ms.saturating_add(t));
            match bucket.upsert_with_quota(store, key, value, expires_at_ms, now_ms, &self.limits) {
                Ok(new_version) => {
                    return Ok(KvCompareAndSwapResponse {
                        swapped: true,
                        version: new_version,
                    });
                }
                Err(err) => {
                    self.drop_and_prune_if_empty(store, &bucket_arc, bucket);
                    return Err(err);
                }
            }
        }
    }

    /// Deletes `(store, key)` in O(1) time and returns `true` if it existed and was unexpired.
    pub fn delete(&self, store: &str, key: &str) -> bool {
        let Some(bucket_arc) = self.get_bucket(store) else {
            return false;
        };
        let now_ms = now_utc_ms();
        let (removed, became_empty) = {
            let mut bucket = bucket_arc.write().unwrap_or_else(|p| p.into_inner());
            if let Some(old_entry) = bucket.remove_key(key) {
                (!old_entry.is_expired(now_ms), bucket.entries.is_empty())
            } else {
                (false, false)
            }
        };
        if became_empty {
            self.prune_bucket_if_empty(store, &bucket_arc);
        }
        removed
    }

    /// Returns `true` if `(store, key)` exists and is unexpired in O(1) time.
    pub fn exists(&self, store: &str, key: &str) -> bool {
        let Some(bucket) = self.get_bucket(store) else {
            return false;
        };
        let now_ms = now_utc_ms();
        bucket
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .get(key)
            .is_some_and(|entry| !entry.is_expired(now_ms))
    }

    /// Lists unexpired keys in `store` (optionally filtered by `prefix`) in deterministic sorted order.
    pub fn list_keys(&self, store: &str, prefix: Option<&str>) -> Vec<String> {
        let Some(bucket) = self.get_bucket(store) else {
            return Vec::new();
        };
        let now_ms = now_utc_ms();
        let guard = bucket.read().unwrap_or_else(|p| p.into_inner());
        match prefix {
            Some(pfx) if !pfx.is_empty() => guard
                .sorted_keys
                .range::<str, _>((Bound::Included(pfx), Bound::Unbounded))
                .take_while(|k| k.starts_with(pfx))
                .filter(|k| {
                    guard
                        .entries
                        .get(k.as_str())
                        .is_some_and(|entry| !entry.is_expired(now_ms))
                })
                .cloned()
                .collect(),
            _ => guard
                .sorted_keys
                .iter()
                .filter(|k| {
                    guard
                        .entries
                        .get(k.as_str())
                        .is_some_and(|entry| !entry.is_expired(now_ms))
                })
                .cloned()
                .collect(),
        }
    }

    /// Persists all unexpired KV buckets as a signed, versioned binary `postcard`
    /// [`KvSnapshotEnvelope`] to `url` via `cordis-fs`, binding the envelope version,
    /// signer `key_id`, snapshot target `url` scope, and canonical v2 payload into a
    /// domain-separated BLAKE3 digest signed with FIPS 204 ML-DSA-65.
    pub async fn save_snapshot(
        &self,
        fs: &cordis_fs::Fs,
        url: &Url,
        signing_key: &MlDsa65SecretKey,
    ) -> Result<(), String> {
        let now_ms = now_utc_ms();
        let store_buckets: Vec<(String, Arc<RwLock<KvBucket>>)> = {
            let guard = self.buckets.read().unwrap_or_else(|p| p.into_inner());
            guard
                .iter()
                .map(|(name, bucket)| (name.clone(), Arc::clone(bucket)))
                .collect()
        };
        let mut raw_stores = Vec::with_capacity(store_buckets.len());
        for (store_name, bucket) in store_buckets {
            let entries: Vec<(String, KvSnapshotEntry)> = {
                let guard = bucket.read().unwrap_or_else(|p| p.into_inner());
                guard
                    .entries
                    .iter()
                    .filter(|(_, entry)| !entry.is_expired(now_ms))
                    .map(|(k, entry)| {
                        (
                            k.clone(),
                            KvSnapshotEntry {
                                value: entry.value.clone(),
                                expires_at_ms: entry.expires_at_ms,
                            },
                        )
                    })
                    .collect()
            };
            if !entries.is_empty() {
                raw_stores.push((store_name, entries));
            }
        }
        let snapshot: BTreeMap<String, BTreeMap<String, KvSnapshotEntry>> = raw_stores
            .into_iter()
            .map(|(store_name, entries)| (store_name, entries.into_iter().collect()))
            .collect();
        let encoded = encode_postcard(&snapshot).map_err(|err| err.to_string())?;
        let mut payload = Vec::with_capacity(KV_SNAPSHOT_V2_MAGIC.len() + encoded.len());
        payload.extend_from_slice(KV_SNAPSHOT_V2_MAGIC);
        payload.extend_from_slice(&encoded);
        let envelope = KvSnapshotEnvelope::sign(signing_key, url.as_str(), payload)?;
        let bytes = envelope.to_postcard()?;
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

    /// Loads KV buckets from a signed binary `postcard` [`KvSnapshotEnvelope`] at `url` via
    /// `cordis-fs` under [`KvSnapshotPolicy::Strict`], verifying the envelope version, absence
    /// of trailing bytes, target `url` scope, domain-separated BLAKE3 digest, and FIPS 204
    /// ML-DSA-65 signature against `verifier` (either a single [`cordis_core::integrity::MlDsa65PublicKey`]
    /// or an O(1) [`crate::WasmTrustStore`]) before decoding buckets or mutating in-memory state.
    pub async fn load_snapshot<'a>(
        &self,
        fs: &cordis_fs::Fs,
        url: &Url,
        verifier: impl Into<KvSnapshotVerifier<'a>>,
    ) -> Result<(), String> {
        self.load_snapshot_with_policy(fs, url, Some(verifier.into()), KvSnapshotPolicy::Strict)
            .await
    }

    /// Loads KV buckets from `url` via `cordis-fs` using an explicit [`KvSnapshotPolicy`].
    ///
    /// - Under [`KvSnapshotPolicy::Strict`], a `verifier` is required and the snapshot must be a
    ///   valid signed [`KvSnapshotEnvelope`].
    /// - Under [`KvSnapshotPolicy::AllowUnsignedLegacy`], signed envelopes are still verified when
    ///   a `verifier` is provided, while raw unsigned legacy (v1/v2) snapshots are permitted.
    pub async fn load_snapshot_with_policy<'a>(
        &self,
        fs: &cordis_fs::Fs,
        url: &Url,
        verifier: Option<KvSnapshotVerifier<'a>>,
        policy: KvSnapshotPolicy,
    ) -> Result<(), String> {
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

        let loaded = match policy {
            KvSnapshotPolicy::Strict => {
                let verifier = verifier.ok_or_else(|| {
                    "strict kv snapshot policy requires a trusted ML-DSA-65 verifier".to_owned()
                })?;
                let envelope = KvSnapshotEnvelope::from_postcard(&bytes)?;
                envelope.verify(verifier, url.as_str())?;
                decode_bounded_snapshot(&envelope.payload, &self.limits)?
            }
            KvSnapshotPolicy::AllowUnsignedLegacy => match verifier {
                Some(verifier) => match KvSnapshotEnvelope::from_postcard(&bytes) {
                    Ok(envelope) => {
                        envelope.verify(verifier, url.as_str())?;
                        decode_bounded_snapshot(&envelope.payload, &self.limits)?
                    }
                    Err(_) => decode_bounded_snapshot(&bytes, &self.limits)?,
                },
                None => decode_bounded_snapshot(&bytes, &self.limits)?,
            },
        };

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
/// - `"set_with_ttl"`: [`KvSetWithTtlRequest`] -> `()`
/// - `"delete"`: [`KvDeleteRequest`] -> [`KvDeleteResponse`]
/// - `"exists"`: [`KvExistsRequest`] -> [`KvExistsResponse`]
/// - `"list_keys"`: [`KvListKeysRequest`] -> [`KvListKeysResponse`]
/// - `"list_keys_prefix"`: [`KvListKeysPrefixRequest`] -> [`KvListKeysResponse`]
/// - `"increment"`: [`KvIncrementRequest`] -> [`KvIncrementResponse`]
/// - `"get_with_version"`: [`KvGetWithVersionRequest`] -> [`KvGetWithVersionResponse`]
/// - `"compare_and_swap"`: [`KvCompareAndSwapRequest`] -> [`KvCompareAndSwapResponse`]
pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
    let mut routes: HashMap<&'static str, SyncContextMethodFn> = HashMap::with_capacity(10);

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
            "set_with_ttl",
            Arc::new(move |caller, payload| {
                let req: KvSetWithTtlRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                caller.check_kv_store(&req.store)?;
                store.set_with_ttl(&req.store, req.key, req.value, req.ttl_ms)?;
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

    {
        let store = store.clone();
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
    }

    {
        let store = store.clone();
        routes.insert(
            "increment",
            Arc::new(move |caller, payload| {
                let req: KvIncrementRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                caller.check_kv_store(&req.store)?;
                let value = store.increment(&req.store, req.key, req.delta, req.ttl_ms)?;
                encode_postcard(&KvIncrementResponse { value }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let store = store.clone();
        routes.insert(
            "get_with_version",
            Arc::new(move |caller, payload| {
                let req: KvGetWithVersionRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                caller.check_kv_store(&req.store)?;
                let entry = store.get_with_version(&req.store, &req.key);
                encode_postcard(&KvGetWithVersionResponse { entry }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let store = store.clone();
        routes.insert(
            "compare_and_swap",
            Arc::new(move |caller, payload| {
                let req: KvCompareAndSwapRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                caller.check_kv_store(&req.store)?;
                let resp = store.compare_and_swap(
                    &req.store,
                    req.key,
                    req.expected_version,
                    req.value,
                    req.ttl_ms,
                )?;
                encode_postcard(&resp).map_err(|err| err.to_string())
            }),
        );
    }

    build_sync_context_routed_service(SERVICE_KV, routes).with_typed_kv(store)
}
