use crate::abi::{
    KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteRequest, KvDeleteResponse,
    KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse, KvGetWithVersionRequest,
    KvGetWithVersionResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest,
    KvListKeysRequest, KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest, KvVersionedValue,
    SERVICE_KV, encode_postcard,
};
use crate::bridges::{build_sync_context_routed_service, sync_route};
use crate::host::WasmRpcService;
use crate::signature::{WasmTrustStore, decode_versioned_postcard_envelope, sign_ml_dsa_65_digest};
use cordis_core::integrity::{
    Blake3Hash, Blake3Hasher, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature,
};
use cordis_core::lock::{read, write};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
                self.total_bytes
                    .saturating_sub(key.len().saturating_add(ex.value.len()))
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
        read(&self.buckets).get(store).cloned()
    }

    fn get_or_create_bucket(&self, store: &str) -> Result<Arc<RwLock<KvBucket>>, String> {
        if let Some(bucket) = self.get_bucket(store) {
            return Ok(bucket);
        }
        let mut outer = write(&self.buckets);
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
        read(&bucket)
            .entries
            .get(key)
            .filter(|e| !e.is_expired(now))
            .map(|e| e.value.clone())
    }

    pub fn get_with_version(&self, store: &str, key: &str) -> Option<KvVersionedValue> {
        let bucket = self.get_bucket(store)?;
        let now = now_utc_ms();
        read(&bucket)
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
        read(&self.buckets).contains_key(store)
    }

    fn prune_bucket_if_empty(&self, store: &str, bucket_arc: &Arc<RwLock<KvBucket>>) {
        let mut outer = write(&self.buckets);
        let should_remove = outer
            .get(store)
            .is_some_and(|cur| Arc::ptr_eq(cur, bucket_arc))
            && {
                let mut inner = write(bucket_arc);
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
            let mut bucket = write(&bucket_arc);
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
            let mut bucket = write(&bucket_arc);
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
            let mut bucket = write(&bucket_arc);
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
            let mut bucket = write(&bucket_arc);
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
        read(&bucket)
            .entries
            .get(key)
            .is_some_and(|e| !e.is_expired(now))
    }

    pub fn list_keys(&self, store: &str, prefix: Option<&str>) -> Vec<String> {
        let Some(bucket) = self.get_bucket(store) else {
            return Vec::new();
        };
        let now = now_utc_ms();
        let guard = read(&bucket);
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
        let store_buckets: Vec<_> = read(&self.buckets)
            .iter()
            .map(|(n, b)| (n.clone(), Arc::clone(b)))
            .collect();
        let mut snapshot: BTreeMap<String, BTreeMap<String, KvSnapshotEntry>> = BTreeMap::new();
        for (name, bucket) in store_buckets {
            let entries: BTreeMap<_, _> = read(&bucket)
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

        let mut outer = write(&self.buckets);
        for old in outer.values() {
            write(old).removed = true;
        }
        *outer = loaded;
        Ok(())
    }
}

pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
    macro_rules! kv_route {
        ($req_ty:ty, $s:ident, |$c:ident, $req:ident| $body:expr) => {{
            let $s = store.clone();
            sync_route(move |$c, $req: $req_ty| {
                $c.check_kv_store(&$req.store)?;
                $body
            })
        }};
    }
    let routes = HashMap::from([
        (
            "get",
            kv_route!(KvGetRequest, s, |c, req| Ok(KvGetResponse {
                value: s.get(&req.store, &req.key),
            })),
        ),
        (
            "set",
            kv_route!(KvSetRequest, s, |c, req| s
                .set(&req.store, req.key, req.value)),
        ),
        (
            "set_with_ttl",
            kv_route!(KvSetWithTtlRequest, s, |c, req| s
                .set_with_ttl(&req.store, req.key, req.value, req.ttl_ms)),
        ),
        (
            "delete",
            kv_route!(KvDeleteRequest, s, |c, req| Ok(KvDeleteResponse {
                deleted: s.delete(&req.store, &req.key),
            })),
        ),
        (
            "exists",
            kv_route!(KvExistsRequest, s, |c, req| Ok(KvExistsResponse {
                exists: s.exists(&req.store, &req.key),
            })),
        ),
        (
            "list_keys",
            kv_route!(KvListKeysRequest, s, |c, req| Ok(KvListKeysResponse {
                keys: s.list_keys(&req.store, None),
            })),
        ),
        (
            "list_keys_prefix",
            kv_route!(KvListKeysPrefixRequest, s, |c, req| Ok(
                KvListKeysResponse {
                    keys: s.list_keys(&req.store, Some(req.prefix.as_str())),
                }
            )),
        ),
        (
            "increment",
            kv_route!(KvIncrementRequest, s, |c, req| Ok(KvIncrementResponse {
                value: s.increment(&req.store, req.key, req.delta, req.ttl_ms)?,
            })),
        ),
        (
            "get_with_version",
            kv_route!(KvGetWithVersionRequest, s, |c, req| Ok(
                KvGetWithVersionResponse {
                    entry: s.get_with_version(&req.store, &req.key),
                }
            )),
        ),
        (
            "compare_and_swap",
            kv_route!(KvCompareAndSwapRequest, s, |c, req| s.compare_and_swap(
                &req.store,
                req.key,
                req.expected_version,
                req.value,
                req.ttl_ms
            )),
        ),
    ]);
    build_sync_context_routed_service(SERVICE_KV, routes).with_typed_kv(store)
}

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
        let signature = sign_ml_dsa_65_digest(
            secret_key,
            &digest,
            KV_SNAPSHOT_SIGNATURE_CONTEXT,
            deterministic,
        )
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
        decode_versioned_postcard_envelope(
            bytes,
            KV_SNAPSHOT_ENVELOPE_VERSION,
            |e: &Self| e.version,
            "kv snapshot envelope",
        )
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

#[derive(Serialize, Deserialize)]
struct KvSnapshotEntry {
    value: Vec<u8>,
    expires_at_ms: Option<u64>,
}

fn peek_varint_usize(bytes: &[u8]) -> Option<usize> {
    let (mut val, mut shift) = (0usize, 0u32);
    for &b in bytes.iter().take(10) {
        val |= ((b & 0x7f) as usize).checked_shl(shift)?;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

#[doc(hidden)]
pub fn decode_bounded_snapshot(
    bytes: &[u8],
    limits: &KvStoreLimits,
) -> Result<HashMap<String, Arc<RwLock<KvBucket>>>, String> {
    if bytes.len() > limits.max_snapshot_bytes {
        return Err(format!(
            "kv snapshot exceeds max_snapshot_bytes ({})",
            limits.max_snapshot_bytes
        ));
    }
    let now_ms = now_utc_ms();
    let (is_v2, payload) = match bytes.strip_prefix(KV_SNAPSHOT_V2_MAGIC) {
        Some(rest) => (true, rest),
        None => (false, bytes),
    };
    if peek_varint_usize(payload).is_some_and(|n| n > limits.max_stores) {
        return Err(format!(
            "kv snapshot exceeds max_stores ({})",
            limits.max_stores
        ));
    }
    let raw: BTreeMap<String, BTreeMap<String, KvSnapshotEntry>> = if is_v2 {
        let (map, trailing) = postcard::take_from_bytes(payload).map_err(|e| e.to_string())?;
        if !trailing.is_empty() {
            return Err(postcard::Error::DeserializeBadEncoding.to_string());
        }
        map
    } else {
        type LegacyKvSnapshot = BTreeMap<String, BTreeMap<String, Vec<u8>>>;
        let (v1, trailing): (LegacyKvSnapshot, &[u8]) =
            postcard::take_from_bytes(payload).map_err(|e| e.to_string())?;
        if !trailing.is_empty() {
            return Err(postcard::Error::DeserializeBadEncoding.to_string());
        }
        v1.into_iter()
            .map(|(s, entries)| {
                (
                    s,
                    entries
                        .into_iter()
                        .map(|(k, value)| {
                            (
                                k,
                                KvSnapshotEntry {
                                    value,
                                    expires_at_ms: None,
                                },
                            )
                        })
                        .collect(),
                )
            })
            .collect()
    };

    if raw.len() > limits.max_stores {
        return Err(format!(
            "kv snapshot exceeds max_stores ({})",
            limits.max_stores
        ));
    }
    let mut loaded = HashMap::with_capacity(raw.len());
    for (store, entries) in raw {
        if store.trim().is_empty() {
            return Err("kv snapshot store name must be non-empty".to_owned());
        }
        let mut bucket = KvBucket::default();
        for (key, entry) in entries {
            if key.is_empty() {
                return Err("kv snapshot key must be non-empty".to_owned());
            }
            if key.len() > limits.max_key_bytes {
                return Err(format!(
                    "kv snapshot key length ({} bytes) exceeds max_key_bytes ({})",
                    key.len(),
                    limits.max_key_bytes
                ));
            }
            if entry.value.len() > limits.max_value_bytes {
                return Err(format!(
                    "kv snapshot value length ({} bytes) exceeds max_value_bytes ({})",
                    entry.value.len(),
                    limits.max_value_bytes
                ));
            }
            if entry.expires_at_ms.is_some_and(|exp| now_ms >= exp) {
                continue;
            }
            if bucket.entries.len() >= limits.max_entries_per_store {
                return Err(format!(
                    "kv snapshot store \"{store}\" exceeds max_entries_per_store ({})",
                    limits.max_entries_per_store
                ));
            }
            let entry_bytes = key.len().saturating_add(entry.value.len());
            if bucket.total_bytes.saturating_add(entry_bytes) > limits.max_total_bytes_per_store {
                return Err(format!(
                    "kv snapshot store \"{store}\" exceeds max_total_bytes_per_store ({})",
                    limits.max_total_bytes_per_store
                ));
            }
            bucket.upsert_with_quota(
                &store,
                key,
                entry.value,
                entry.expires_at_ms,
                now_ms,
                limits,
            )?;
        }
        if !bucket.entries.is_empty() {
            loaded.insert(store, Arc::new(RwLock::new(bucket)));
        }
    }
    Ok(loaded)
}
