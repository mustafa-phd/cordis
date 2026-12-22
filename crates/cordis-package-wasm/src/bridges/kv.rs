use super::{build_sync_context_routed_service, sync_route};
use crate::abi::{
    KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteRequest, KvDeleteResponse,
    KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse, KvGetWithVersionRequest,
    KvGetWithVersionResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest,
    KvListKeysRequest, KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest, KvVersionedValue,
    SERVICE_KV, encode_postcard,
};
use crate::host::WasmRpcService;
use crate::signature::WasmTrustStore;
use cordis_core::integrity::{
    Blake3Hash, Blake3Hasher, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature,
};
use futures_util::StreamExt;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::ops::Bound;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

pub const DEFAULT_MAX_KV_STORES: usize = 256;
pub const DEFAULT_MAX_KV_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
pub const KV_SNAPSHOT_ENVELOPE_VERSION: u16 = 1;
pub const KV_SNAPSHOT_SIGNATURE_CONTEXT: &[u8] = b"cordis:wasm:kv-snapshot:v1";
const KV_SNAPSHOT_DIGEST_DOMAIN: &[u8] = b"cordis:wasm:kv-snapshot-envelope:v1\0";
const KV_SNAPSHOT_V2_MAGIC: &[u8] = &[0x00, b'C', b'K', b'V', 2];

#[inline]
fn now_utc_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Resource quotas enforced across and per named KV store by [`KvStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvStoreLimits {
    pub max_stores: usize,
    pub max_entries_per_store: usize,
    pub max_key_bytes: usize,
    pub max_value_bytes: usize,
    pub max_total_bytes_per_store: usize,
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
    next_version: u64,
    removed: bool,
}

impl KvBucket {
    #[inline]
    fn alloc_version(&mut self) -> u64 {
        self.next_version = self.next_version.saturating_add(1).max(1);
        self.next_version
    }

    fn evict_expired(&mut self, now_ms: u64) {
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
        let old = self.entries.remove(key)?;
        self.sorted_keys.remove(key);
        self.total_bytes = self
            .total_bytes
            .saturating_sub(key.len().saturating_add(old.value.len()));
        Some(old)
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
        let new_bytes = key.len().saturating_add(value.len());
        let needs_eviction = match self.entries.get(&key) {
            Some(ex) => {
                let old_bytes = key.len().saturating_add(ex.value.len());
                self.total_bytes
                    .saturating_sub(old_bytes)
                    .saturating_add(new_bytes)
                    > limits.max_total_bytes_per_store
            }
            None => {
                self.entries.len() >= limits.max_entries_per_store
                    || self.total_bytes.saturating_add(new_bytes) > limits.max_total_bytes_per_store
            }
        };
        if needs_eviction {
            self.evict_expired(now_ms);
        }

        let current_len = self.entries.len();
        let next_version = self.next_version.saturating_add(1).max(1);
        match self.entries.entry(key) {
            Entry::Occupied(mut o) => {
                let old_bytes = o.key().len().saturating_add(o.get().value.len());
                let projected = self
                    .total_bytes
                    .saturating_sub(old_bytes)
                    .saturating_add(new_bytes);
                if projected > limits.max_total_bytes_per_store {
                    return Err(format!(
                        "kv store \"{store}\" byte quota exceeded: max {} bytes allowed",
                        limits.max_total_bytes_per_store
                    ));
                }
                self.total_bytes = projected;
                self.next_version = next_version;
                *o.get_mut() = KvEntry {
                    value,
                    expires_at_ms,
                    version: next_version,
                };
            }
            Entry::Vacant(v) => {
                if current_len >= limits.max_entries_per_store {
                    return Err(format!(
                        "kv store \"{store}\" entry quota exceeded: max {} entries allowed",
                        limits.max_entries_per_store
                    ));
                }
                let projected = self.total_bytes.saturating_add(new_bytes);
                if projected > limits.max_total_bytes_per_store {
                    return Err(format!(
                        "kv store \"{store}\" byte quota exceeded: max {} bytes allowed",
                        limits.max_total_bytes_per_store
                    ));
                }
                self.total_bytes = projected;
                self.next_version = next_version;
                self.sorted_keys.insert(v.key().clone());
                v.insert(KvEntry {
                    value,
                    expires_at_ms,
                    version: next_version,
                });
            }
        }
        Ok(next_version)
    }
}

/// Thread-safe, O(1) bounded in-memory key-value store with named store isolation and TTLs.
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
    pub fn new() -> Self {
        Self::with_limits(KvStoreLimits::default())
    }

    pub fn with_limits(limits: KvStoreLimits) -> Self {
        Self {
            limits,
            buckets: Arc::new(RwLock::new(HashMap::new())),
        }
    }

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

    pub fn get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
        let bucket = self.get_bucket(store)?;
        let now = now_utc_ms();
        let guard = bucket.read().unwrap_or_else(|p| p.into_inner());
        guard
            .entries
            .get(key)
            .filter(|e| !e.is_expired(now))
            .map(|e| e.value.clone())
    }

    pub fn get_with_version(&self, store: &str, key: &str) -> Option<KvVersionedValue> {
        let bucket = self.get_bucket(store)?;
        let now = now_utc_ms();
        let guard = bucket.read().unwrap_or_else(|p| p.into_inner());
        guard
            .entries
            .get(key)
            .filter(|e| !e.is_expired(now))
            .map(|e| KvVersionedValue {
                value: e.value.clone(),
                version: e.version,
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
        let mut outer = self.buckets.write().unwrap_or_else(|p| p.into_inner());
        let should_remove = outer
            .get(store)
            .is_some_and(|cur| Arc::ptr_eq(cur, bucket_arc))
            && {
                let mut inner = bucket_arc.write().unwrap_or_else(|p| p.into_inner());
                if inner.entries.is_empty() {
                    inner.removed = true;
                    true
                } else {
                    false
                }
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

    pub fn set(&self, store: &str, key: String, value: Vec<u8>) -> Result<(), String> {
        self.set_internal(store, key, value, None, now_utc_ms())
    }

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
        let now = now_utc_ms();
        self.set_internal(store, key, value, Some(now.saturating_add(ttl_ms)), now)
    }

    pub fn increment(
        &self,
        store: &str,
        key: String,
        delta: i64,
        ttl_ms: Option<u64>,
    ) -> Result<i64, String> {
        self.validate_store_and_key(store, &key)?;
        let now = now_utc_ms();
        loop {
            let bucket_arc = if ttl_ms == Some(0) {
                let Some(b) = self.get_bucket(store) else {
                    self.validate_value(delta.to_string().as_bytes())?;
                    return Ok(delta);
                };
                b
            } else {
                self.get_or_create_bucket(store)?
            };
            let mut bucket = bucket_arc.write().unwrap_or_else(|p| p.into_inner());
            if bucket.removed {
                drop(bucket);
                continue;
            }
            let result = (|| -> Result<i64, String> {
                let (current, existing_exp) =
                    match bucket.entries.get(&key).filter(|e| !e.is_expired(now)) {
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
                let exp = ttl_ms.map(|t| now.saturating_add(t)).or(existing_exp);
                bucket.upsert_with_quota(store, key, encoded, exp, now, &self.limits)?;
                Ok(next_val)
            })();
            if result.is_err() || ttl_ms == Some(0) {
                self.drop_and_prune_if_empty(store, &bucket_arc, bucket);
            }
            return result;
        }
    }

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
        let now = now_utc_ms();
        loop {
            let bucket_arc = if expected_version.is_some() || ttl_ms == Some(0) {
                let Some(b) = self.get_bucket(store) else {
                    let swapped = expected_version.is_none();
                    return Ok(KvCompareAndSwapResponse {
                        swapped,
                        version: u64::from(swapped),
                    });
                };
                b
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
                .filter(|e| !e.is_expired(now))
                .map(|e| e.version);
            if current_version != expected_version {
                self.drop_and_prune_if_empty(store, &bucket_arc, bucket);
                return Ok(KvCompareAndSwapResponse {
                    swapped: false,
                    version: current_version.unwrap_or(0),
                });
            }
            if ttl_ms == Some(0) {
                let version = bucket.alloc_version();
                let _ = bucket.remove_key(&key);
                self.drop_and_prune_if_empty(store, &bucket_arc, bucket);
                return Ok(KvCompareAndSwapResponse {
                    swapped: true,
                    version,
                });
            }
            let exp = ttl_ms.map(|t| now.saturating_add(t));
            match bucket.upsert_with_quota(store, key, value, exp, now, &self.limits) {
                Ok(version) => {
                    return Ok(KvCompareAndSwapResponse {
                        swapped: true,
                        version,
                    });
                }
                Err(err) => {
                    self.drop_and_prune_if_empty(store, &bucket_arc, bucket);
                    return Err(err);
                }
            }
        }
    }

    pub fn delete(&self, store: &str, key: &str) -> bool {
        let Some(bucket_arc) = self.get_bucket(store) else {
            return false;
        };
        let now = now_utc_ms();
        let (removed, empty) = {
            let mut bucket = bucket_arc.write().unwrap_or_else(|p| p.into_inner());
            bucket.remove_key(key).map_or((false, false), |old| {
                (!old.is_expired(now), bucket.entries.is_empty())
            })
        };
        if empty {
            self.prune_bucket_if_empty(store, &bucket_arc);
        }
        removed
    }

    pub fn exists(&self, store: &str, key: &str) -> bool {
        let Some(bucket) = self.get_bucket(store) else {
            return false;
        };
        let now = now_utc_ms();
        bucket
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .get(key)
            .is_some_and(|e| !e.is_expired(now))
    }

    pub fn list_keys(&self, store: &str, prefix: Option<&str>) -> Vec<String> {
        let Some(bucket) = self.get_bucket(store) else {
            return Vec::new();
        };
        let now = now_utc_ms();
        let guard = bucket.read().unwrap_or_else(|p| p.into_inner());
        let is_live = |k: &&String| {
            guard
                .entries
                .get(k.as_str())
                .is_some_and(|e| !e.is_expired(now))
        };
        match prefix {
            Some(pfx) if !pfx.is_empty() => guard
                .sorted_keys
                .range::<str, _>((Bound::Included(pfx), Bound::Unbounded))
                .take_while(|k| k.starts_with(pfx))
                .filter(is_live)
                .cloned()
                .collect(),
            _ => guard.sorted_keys.iter().filter(is_live).cloned().collect(),
        }
    }

    pub async fn save_snapshot(
        &self,
        fs: &cordis_fs::Fs,
        url: &Url,
        signing_key: &MlDsa65SecretKey,
    ) -> Result<(), String> {
        let now = now_utc_ms();
        let store_buckets: Vec<_> = self
            .buckets
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(n, b)| (n.clone(), Arc::clone(b)))
            .collect();
        let mut snapshot: BTreeMap<String, BTreeMap<String, KvSnapshotEntry>> = BTreeMap::new();
        for (name, bucket) in store_buckets {
            let entries: BTreeMap<_, _> = bucket
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .entries
                .iter()
                .filter(|(_, e)| !e.is_expired(now))
                .map(|(k, e)| {
                    (
                        k.clone(),
                        KvSnapshotEntry {
                            value: e.value.clone(),
                            expires_at_ms: e.expires_at_ms,
                        },
                    )
                })
                .collect();
            if !entries.is_empty() {
                snapshot.insert(name, entries);
            }
        }
        let encoded = encode_postcard(&snapshot).map_err(|e| e.to_string())?;
        let mut payload = Vec::with_capacity(KV_SNAPSHOT_V2_MAGIC.len() + encoded.len());
        payload.extend_from_slice(KV_SNAPSHOT_V2_MAGIC);
        payload.extend_from_slice(&encoded);
        let bytes = KvSnapshotEnvelope::sign(signing_key, url.as_str(), payload)?.to_postcard()?;
        let file = fs
            .file(url.clone())
            .map_err(|e| format!("failed to open kv snapshot at {url}: {e}"))?;
        file.write(
            cordis_fs::WriteSource::Bytes(bytes),
            cordis_fs::WriteOptions::default(),
        )
        .await
        .map(|_| ())
        .map_err(|e| format!("failed to persist kv snapshot to {url}: {e}"))
    }

    pub async fn load_snapshot<'a>(
        &self,
        fs: &cordis_fs::Fs,
        url: &Url,
        verifier: impl Into<KvSnapshotVerifier<'a>>,
    ) -> Result<(), String> {
        self.load_snapshot_with_policy(fs, url, Some(verifier.into()), KvSnapshotPolicy::Strict)
            .await
    }

    pub async fn load_snapshot_with_policy<'a>(
        &self,
        fs: &cordis_fs::Fs,
        url: &Url,
        verifier: Option<KvSnapshotVerifier<'a>>,
        policy: KvSnapshotPolicy,
    ) -> Result<(), String> {
        let file = fs
            .file(url.clone())
            .map_err(|e| format!("failed to open kv snapshot at {url}: {e}"))?;
        let mut stream = file
            .stream(None)
            .map_err(|e| format!("failed to stream kv snapshot from {url}: {e}"))?;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| format!("failed to read kv snapshot from {url}: {e}"))?;
            if bytes
                .len()
                .checked_add(chunk.len())
                .is_none_or(|n| n > self.limits.max_snapshot_bytes)
            {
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
                Some(v) => match KvSnapshotEnvelope::from_postcard(&bytes) {
                    Ok(env) => {
                        env.verify(v, url.as_str())?;
                        decode_bounded_snapshot(&env.payload, &self.limits)?
                    }
                    Err(_) => decode_bounded_snapshot(&bytes, &self.limits)?,
                },
                None => decode_bounded_snapshot(&bytes, &self.limits)?,
            },
        };

        let mut outer = self.buckets.write().unwrap_or_else(|p| p.into_inner());
        for old in outer.values() {
            old.write().unwrap_or_else(|p| p.into_inner()).removed = true;
        }
        *outer = loaded;
        Ok(())
    }
}

/// Creates a capability-scoped `kv` [`WasmRpcService`] bridge backed by [`KvStore`].
pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
    let (s1, s2, s3, s4, s5, s6, s7, s8, s9, s10) = (
        store.clone(),
        store.clone(),
        store.clone(),
        store.clone(),
        store.clone(),
        store.clone(),
        store.clone(),
        store.clone(),
        store.clone(),
        store.clone(),
    );
    let routes = HashMap::from([
        (
            "get",
            sync_route(move |c, req: KvGetRequest| {
                c.check_kv_store(&req.store)?;
                Ok(KvGetResponse {
                    value: s1.get(&req.store, &req.key),
                })
            }),
        ),
        (
            "set",
            sync_route(move |c, req: KvSetRequest| {
                c.check_kv_store(&req.store)?;
                s2.set(&req.store, req.key, req.value)
            }),
        ),
        (
            "set_with_ttl",
            sync_route(move |c, req: KvSetWithTtlRequest| {
                c.check_kv_store(&req.store)?;
                s3.set_with_ttl(&req.store, req.key, req.value, req.ttl_ms)
            }),
        ),
        (
            "delete",
            sync_route(move |c, req: KvDeleteRequest| {
                c.check_kv_store(&req.store)?;
                Ok(KvDeleteResponse {
                    deleted: s4.delete(&req.store, &req.key),
                })
            }),
        ),
        (
            "exists",
            sync_route(move |c, req: KvExistsRequest| {
                c.check_kv_store(&req.store)?;
                Ok(KvExistsResponse {
                    exists: s5.exists(&req.store, &req.key),
                })
            }),
        ),
        (
            "list_keys",
            sync_route(move |c, req: KvListKeysRequest| {
                c.check_kv_store(&req.store)?;
                Ok(KvListKeysResponse {
                    keys: s6.list_keys(&req.store, None),
                })
            }),
        ),
        (
            "list_keys_prefix",
            sync_route(move |c, req: KvListKeysPrefixRequest| {
                c.check_kv_store(&req.store)?;
                Ok(KvListKeysResponse {
                    keys: s7.list_keys(&req.store, Some(req.prefix.as_str())),
                })
            }),
        ),
        (
            "increment",
            sync_route(move |c, req: KvIncrementRequest| {
                c.check_kv_store(&req.store)?;
                Ok(KvIncrementResponse {
                    value: s8.increment(&req.store, req.key, req.delta, req.ttl_ms)?,
                })
            }),
        ),
        (
            "get_with_version",
            sync_route(move |c, req: KvGetWithVersionRequest| {
                c.check_kv_store(&req.store)?;
                Ok(KvGetWithVersionResponse {
                    entry: s9.get_with_version(&req.store, &req.key),
                })
            }),
        ),
        (
            "compare_and_swap",
            sync_route(move |c, req: KvCompareAndSwapRequest| {
                c.check_kv_store(&req.store)?;
                s10.compare_and_swap(
                    &req.store,
                    req.key,
                    req.expected_version,
                    req.value,
                    req.ttl_ms,
                )
            }),
        ),
    ]);
    build_sync_context_routed_service(SERVICE_KV, routes).with_typed_kv(store)
}

// ---------------------------------------------------------------------------
// Signed KV Snapshot Envelope & Bounded Streaming Deserializer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KvSnapshotPolicy {
    #[default]
    Strict,
    AllowUnsignedLegacy,
}

#[derive(Debug, Clone, Copy)]
pub enum KvSnapshotVerifier<'a> {
    PublicKey(&'a MlDsa65PublicKey),
    TrustStore(&'a WasmTrustStore),
}

impl<'a> KvSnapshotVerifier<'a> {
    fn resolve_key(self, key_id: &Blake3Hash) -> Result<&'a MlDsa65PublicKey, String> {
        match self {
            Self::PublicKey(pk) if pk.key_id() == *key_id => Ok(pk),
            Self::TrustStore(store) => store
                .get(key_id)
                .ok_or_else(|| format!("untrusted kv snapshot signing key {key_id}")),
            Self::PublicKey(_) => Err(format!("untrusted kv snapshot signing key {key_id}")),
        }
    }
}

impl<'a> From<&'a MlDsa65PublicKey> for KvSnapshotVerifier<'a> {
    fn from(pk: &'a MlDsa65PublicKey) -> Self {
        Self::PublicKey(pk)
    }
}

impl<'a> From<&'a WasmTrustStore> for KvSnapshotVerifier<'a> {
    fn from(store: &'a WasmTrustStore) -> Self {
        Self::TrustStore(store)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvSnapshotEnvelope {
    pub version: u16,
    pub key_id: Blake3Hash,
    pub scope: String,
    pub digest: Blake3Hash,
    pub payload: Vec<u8>,
    pub signature: MlDsa65Signature,
}

impl KvSnapshotEnvelope {
    pub fn compute_digest(
        version: u16,
        key_id: &Blake3Hash,
        scope: &str,
        payload: &[u8],
    ) -> Blake3Hash {
        let mut hasher = Blake3Hasher::new();
        hasher
            .update(KV_SNAPSHOT_DIGEST_DOMAIN)
            .update(&version.to_le_bytes())
            .update(key_id.as_bytes())
            .update_len_prefixed(scope.as_bytes())
            .update_len_prefixed(payload);
        hasher.finalize()
    }

    fn sign_inner(
        secret_key: &MlDsa65SecretKey,
        scope: impl Into<String>,
        payload: Vec<u8>,
        deterministic: bool,
    ) -> Result<Self, String> {
        let scope = scope.into();
        let key_id = secret_key.public_key().key_id();
        let digest = Self::compute_digest(KV_SNAPSHOT_ENVELOPE_VERSION, &key_id, &scope, &payload);
        let signature = if deterministic {
            secret_key.sign_deterministic(digest.as_bytes(), KV_SNAPSHOT_SIGNATURE_CONTEXT)
        } else {
            secret_key.sign(digest.as_bytes(), KV_SNAPSHOT_SIGNATURE_CONTEXT)
        }
        .map_err(|e| format!("failed to sign kv snapshot envelope: {e}"))?;
        Ok(Self {
            version: KV_SNAPSHOT_ENVELOPE_VERSION,
            key_id,
            scope,
            digest,
            payload,
            signature,
        })
    }

    pub fn sign(
        secret_key: &MlDsa65SecretKey,
        scope: impl Into<String>,
        payload: Vec<u8>,
    ) -> Result<Self, String> {
        Self::sign_inner(secret_key, scope, payload, false)
    }

    pub fn sign_deterministic(
        secret_key: &MlDsa65SecretKey,
        scope: impl Into<String>,
        payload: Vec<u8>,
    ) -> Result<Self, String> {
        Self::sign_inner(secret_key, scope, payload, true)
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, String> {
        postcard::to_allocvec(self)
            .map_err(|e| format!("failed to encode kv snapshot envelope: {e}"))
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, String> {
        let (env, trailing): (Self, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|e| format!("failed to decode kv snapshot envelope: {e}"))?;
        if !trailing.is_empty() {
            return Err(format!(
                "kv snapshot envelope has {} unexpected trailing byte(s)",
                trailing.len()
            ));
        }
        if env.version != KV_SNAPSHOT_ENVELOPE_VERSION {
            return Err(format!(
                "unsupported kv snapshot envelope version {} (expected {})",
                env.version, KV_SNAPSHOT_ENVELOPE_VERSION
            ));
        }
        Ok(env)
    }

    pub fn verify<'a>(
        &self,
        verifier: impl Into<KvSnapshotVerifier<'a>>,
        expected_scope: &str,
    ) -> Result<Blake3Hash, String> {
        if self.version != KV_SNAPSHOT_ENVELOPE_VERSION {
            return Err(format!(
                "unsupported kv snapshot envelope version {} (expected {})",
                self.version, KV_SNAPSHOT_ENVELOPE_VERSION
            ));
        }
        if self.scope != expected_scope {
            return Err(format!(
                "kv snapshot scope mismatch: expected {:?}, got {:?}",
                expected_scope, self.scope
            ));
        }
        let actual =
            Self::compute_digest(self.version, &self.key_id, expected_scope, &self.payload);
        if actual != self.digest {
            return Err(format!(
                "kv snapshot BLAKE3 digest mismatch: expected {}, got {}",
                self.digest, actual
            ));
        }
        verifier
            .into()
            .resolve_key(&self.key_id)?
            .verify_strict(
                actual.as_bytes(),
                &self.signature,
                KV_SNAPSHOT_SIGNATURE_CONTEXT,
            )
            .map_err(|e| {
                format!(
                    "kv snapshot ML-DSA-65 signature verification failed for key {}: {e}",
                    self.key_id
                )
            })?;
        Ok(self.key_id)
    }
}

#[derive(Serialize)]
struct KvSnapshotEntry {
    value: Vec<u8>,
    expires_at_ms: Option<u64>,
}

#[doc(hidden)]
pub fn decode_bounded_snapshot(
    bytes: &[u8],
    limits: &KvStoreLimits,
) -> Result<HashMap<String, Arc<RwLock<KvBucket>>>, String> {
    let (version_v2, payload) = match bytes.strip_prefix(KV_SNAPSHOT_V2_MAGIC) {
        Some(rest) => (true, rest),
        None => (false, bytes),
    };
    let mut quota_error = None;
    let mut de = postcard::Deserializer::from_bytes(payload);
    let loaded = SnapshotMapDe {
        limits,
        version_v2,
        now_ms: now_utc_ms(),
        quota_error: &mut quota_error,
    }
    .deserialize(&mut de)
    .map_err(|e| quota_error.unwrap_or_else(|| e.to_string()))?;
    if !de.finalize().map_err(|e| e.to_string())?.is_empty() {
        return Err(postcard::Error::DeserializeBadEncoding.to_string());
    }
    Ok(loaded)
}

fn fail_quota<E: de::Error>(slot: &mut Option<String>, msg: String) -> E {
    *slot = Some(msg);
    E::custom("kv snapshot quota exceeded")
}

struct SnapshotMapDe<'a> {
    limits: &'a KvStoreLimits,
    version_v2: bool,
    now_ms: u64,
    quota_error: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for SnapshotMapDe<'_> {
    type Value = HashMap<String, Arc<RwLock<KvBucket>>>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for SnapshotMapDe<'_> {
    type Value = HashMap<String, Arc<RwLock<KvBucket>>>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a map of KV store names to entry maps")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        if let Some(hint) = map.size_hint()
            && hint > self.limits.max_stores
        {
            return Err(fail_quota(
                self.quota_error,
                format!(
                    "kv snapshot store count ({hint}) exceeds max_stores ({})",
                    self.limits.max_stores
                ),
            ));
        }
        let mut loaded =
            HashMap::with_capacity(map.size_hint().unwrap_or(0).min(self.limits.max_stores));
        let mut seen = 0usize;
        while let Some(store_name) = map.next_key::<String>()? {
            seen = seen.saturating_add(1);
            if seen > self.limits.max_stores
                || (!loaded.contains_key(&store_name) && loaded.len() >= self.limits.max_stores)
            {
                return Err(fail_quota(
                    self.quota_error,
                    format!(
                        "kv snapshot exceeds max_stores ({})",
                        self.limits.max_stores
                    ),
                ));
            }
            let bucket = map.next_value_seed(BucketDe {
                store_name: &store_name,
                limits: self.limits,
                version_v2: self.version_v2,
                now_ms: self.now_ms,
                quota_error: self.quota_error,
            })?;
            if !bucket.entries.is_empty() {
                loaded.insert(store_name, Arc::new(RwLock::new(bucket)));
            }
        }
        Ok(loaded)
    }
}

struct BucketDe<'a> {
    store_name: &'a str,
    limits: &'a KvStoreLimits,
    version_v2: bool,
    now_ms: u64,
    quota_error: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for BucketDe<'_> {
    type Value = KvBucket;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for BucketDe<'_> {
    type Value = KvBucket;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a map of KV keys to values")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        if let Some(hint) = map.size_hint()
            && hint > self.limits.max_entries_per_store
        {
            return Err(fail_quota(
                self.quota_error,
                format!(
                    "kv snapshot store \"{}\" exceeds max_entries_per_store ({})",
                    self.store_name, self.limits.max_entries_per_store
                ),
            ));
        }
        let mut bucket = KvBucket {
            entries: HashMap::with_capacity(
                map.size_hint()
                    .unwrap_or(0)
                    .min(self.limits.max_entries_per_store),
            ),
            sorted_keys: BTreeSet::new(),
            total_bytes: 0,
            next_version: 0,
            removed: false,
        };
        let mut seen = 0usize;
        while let Some(key) = map.next_key_seed(KeyDe {
            store_name: self.store_name,
            max_len: self.limits.max_key_bytes,
            quota_error: self.quota_error,
        })? {
            seen = seen.saturating_add(1);
            if seen > self.limits.max_entries_per_store
                || (!bucket.entries.contains_key(&key)
                    && bucket.entries.len() >= self.limits.max_entries_per_store)
            {
                return Err(fail_quota(
                    self.quota_error,
                    format!(
                        "kv snapshot store \"{}\" exceeds max_entries_per_store ({})",
                        self.store_name, self.limits.max_entries_per_store
                    ),
                ));
            }
            let (value, expires_at_ms) = if self.version_v2 {
                map.next_value_seed(V2EntryDe {
                    store_name: self.store_name,
                    key: &key,
                    max_len: self.limits.max_value_bytes,
                    quota_error: self.quota_error,
                })?
            } else {
                (
                    map.next_value_seed(ValueDe {
                        store_name: self.store_name,
                        key: &key,
                        max_len: self.limits.max_value_bytes,
                        quota_error: self.quota_error,
                    })?,
                    None,
                )
            };
            if expires_at_ms.is_some_and(|exp| self.now_ms >= exp) {
                let _ = bucket.remove_key(&key);
                continue;
            }
            let entry_bytes = key.len().saturating_add(value.len());
            let version = bucket.alloc_version();
            let entry = KvEntry {
                value,
                expires_at_ms,
                version,
            };
            match bucket.entries.entry(key) {
                Entry::Occupied(mut o) => {
                    let old_bytes = o.key().len().saturating_add(o.get().value.len());
                    let next = bucket
                        .total_bytes
                        .saturating_sub(old_bytes)
                        .saturating_add(entry_bytes);
                    if next > self.limits.max_total_bytes_per_store {
                        return Err(fail_quota(
                            self.quota_error,
                            format!(
                                "kv snapshot store \"{}\" exceeds max_total_bytes_per_store ({})",
                                self.store_name, self.limits.max_total_bytes_per_store
                            ),
                        ));
                    }
                    bucket.total_bytes = next;
                    *o.get_mut() = entry;
                }
                Entry::Vacant(v) => {
                    let next = bucket.total_bytes.saturating_add(entry_bytes);
                    if next > self.limits.max_total_bytes_per_store {
                        return Err(fail_quota(
                            self.quota_error,
                            format!(
                                "kv snapshot store \"{}\" exceeds max_total_bytes_per_store ({})",
                                self.store_name, self.limits.max_total_bytes_per_store
                            ),
                        ));
                    }
                    bucket.total_bytes = next;
                    bucket.sorted_keys.insert(v.key().clone());
                    v.insert(entry);
                }
            }
        }
        Ok(bucket)
    }
}

struct V2EntryDe<'a> {
    store_name: &'a str,
    key: &'a str,
    max_len: usize,
    quota_error: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for V2EntryDe<'_> {
    type Value = (Vec<u8>, Option<u64>);
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_struct("KvSnapshotEntry", &["value", "expires_at_ms"], self)
    }
}

impl<'de> Visitor<'de> for V2EntryDe<'_> {
    type Value = (Vec<u8>, Option<u64>);
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a v2 KV snapshot entry (value, expires_at_ms)")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let value = seq
            .next_element_seed(ValueDe {
                store_name: self.store_name,
                key: self.key,
                max_len: self.max_len,
                quota_error: self.quota_error,
            })?
            .ok_or_else(|| de::Error::invalid_length(0, &self))?;
        let exp = seq
            .next_element::<Option<u64>>()?
            .ok_or_else(|| de::Error::invalid_length(1, &self))?;
        Ok((value, exp))
    }
}

struct KeyDe<'a> {
    store_name: &'a str,
    max_len: usize,
    quota_error: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for KeyDe<'_> {
    type Value = String;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_str(self)
    }
}

impl Visitor<'_> for KeyDe<'_> {
    type Value = String;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a UTF-8 KV key string")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.visit_string(v.to_owned())
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        if v.len() > self.max_len {
            return Err(fail_quota(
                self.quota_error,
                format!(
                    "kv snapshot key in store \"{}\" ({} bytes) exceeds max_key_bytes ({})",
                    self.store_name,
                    v.len(),
                    self.max_len
                ),
            ));
        }
        Ok(v)
    }
}

struct ValueDe<'a> {
    store_name: &'a str,
    key: &'a str,
    max_len: usize,
    quota_error: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for ValueDe<'_> {
    type Value = Vec<u8>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for ValueDe<'_> {
    type Value = Vec<u8>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a byte sequence KV value")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        if let Some(hint) = seq.size_hint()
            && hint > self.max_len
        {
            return Err(fail_quota(
                self.quota_error,
                format!(
                    "kv snapshot entry \"{}\" in store \"{}\" ({hint} bytes) exceeds max_value_bytes ({})",
                    self.key, self.store_name, self.max_len
                ),
            ));
        }
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(self.max_len));
        while let Some(b) = seq.next_element::<u8>()? {
            if out.len() >= self.max_len {
                return Err(fail_quota(
                    self.quota_error,
                    format!(
                        "kv snapshot entry \"{}\" in store \"{}\" exceeds max_value_bytes ({})",
                        self.key, self.store_name, self.max_len
                    ),
                ));
            }
            out.push(b);
        }
        Ok(out)
    }
    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        self.visit_byte_buf(v.to_vec())
    }
    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        if v.len() > self.max_len {
            return Err(fail_quota(
                self.quota_error,
                format!(
                    "kv snapshot entry \"{}\" in store \"{}\" ({} bytes) exceeds max_value_bytes ({})",
                    self.key,
                    self.store_name,
                    v.len(),
                    self.max_len
                ),
            ));
        }
        Ok(v)
    }
}
