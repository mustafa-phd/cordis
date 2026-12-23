//! In-memory key-value `postcard` RPC adapter with O(log N) min-heap TTL expiry.

use crate::wasm_bridges::{decode_rpc, encode_rpc};
use cordis_core::lock::lock;
use cordis_package_wasm::{
  KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest, KvListKeysRequest,
  KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest, SERVICE_KV, WasmRpcService,
};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_TTL_MS: u64 = 100 * 365 * 24 * 60 * 60 * 1_000;
const EXPIRY_HEAP_COMPACT_MIN: usize = 64;

pub const DEFAULT_MAX_KEYS_PER_STORE: usize = 10_000;
pub const DEFAULT_MAX_TOTAL_KEYS: usize = 100_000;
pub const DEFAULT_MAX_BYTES_PER_STORE: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

struct KvEntry {
  value: Vec<u8>,
  expires_at: Option<Instant>,
  version: u64,
}

#[derive(Default)]
struct StoreBucket {
  entries: HashMap<String, KvEntry>,
  bytes: usize,
}

struct KvInner {
  stores: HashMap<String, StoreBucket>,
  total_keys: usize,
  total_bytes: usize,
  live_ttl_entries: usize,
  expiry_heap: BinaryHeap<Reverse<(Instant, u64, String, String)>>,
  next_version: u64,
  max_keys_per_store: usize,
  max_total_keys: usize,
  max_bytes_per_store: usize,
  max_total_bytes: usize,
}

impl Default for KvInner {
  fn default() -> Self {
    Self {
      stores: HashMap::new(),
      total_keys: 0,
      total_bytes: 0,
      live_ttl_entries: 0,
      expiry_heap: BinaryHeap::new(),
      next_version: 0,
      max_keys_per_store: DEFAULT_MAX_KEYS_PER_STORE,
      max_total_keys: DEFAULT_MAX_TOTAL_KEYS,
      max_bytes_per_store: DEFAULT_MAX_BYTES_PER_STORE,
      max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
    }
  }
}

impl KvInner {
  fn maybe_compact_expiry_heap(&mut self) {
    if self.expiry_heap.len() >= EXPIRY_HEAP_COMPACT_MIN && self.expiry_heap.len() > self.live_ttl_entries.saturating_mul(2) {
      let stores = &self.stores;
      self.expiry_heap.retain(|Reverse((_, ver, store, key))| stores.get(store).and_then(|b| b.entries.get(key)).is_some_and(|e| e.version == *ver));
    }
  }

  fn purge_expired(&mut self, now: Instant) {
    while let Some(Reverse((exp, ver, _, _))) = self.expiry_heap.peek() {
      if *exp > now {
        break;
      }
      let ver = *ver;
      let Reverse((_, _, store, key)) = self.expiry_heap.pop().expect("heap non-empty");
      if let Some(bucket) = self.stores.get_mut(&store) {
        if bucket.entries.get(&key).is_some_and(|e| e.version == ver)
          && let Some(removed) = bucket.entries.remove(&key)
        {
          let entry_bytes = key.len().saturating_add(removed.value.len());
          bucket.bytes = bucket.bytes.saturating_sub(entry_bytes);
          self.total_bytes = self.total_bytes.saturating_sub(entry_bytes);
          self.total_keys = self.total_keys.saturating_sub(1);
          if removed.expires_at.is_some() {
            self.live_ttl_entries = self.live_ttl_entries.saturating_sub(1);
          }
        }
        if bucket.entries.is_empty() {
          self.stores.remove(&store);
        }
      }
    }
  }

  fn put_entry(&mut self, store: String, key: String, value: Vec<u8>, expires_at: Option<Instant>) -> Result<(), String> {
    let new_bytes = key.len().checked_add(value.len()).ok_or_else(|| "kv entry byte size overflow".to_owned())?;
    let (bucket_keys, bucket_bytes, old_bytes, is_new_key, old_had_ttl) = match self.stores.get(&store) {
      Some(b) => match b.entries.get(&key) {
        Some(e) => (b.entries.len(), b.bytes, key.len().saturating_add(e.value.len()), false, e.expires_at.is_some()),
        None => (b.entries.len(), b.bytes, 0, true, false),
      },
      None => (0, 0, 0, true, false),
    };
    let next_store_keys = bucket_keys.checked_add(usize::from(is_new_key)).ok_or_else(|| "kv store key count overflow".to_owned())?;
    if next_store_keys > self.max_keys_per_store {
      return Err(format!("kv store {store:?} key limit exceeded (max {} keys per store)", self.max_keys_per_store));
    }
    let next_total_keys = self.total_keys.checked_add(usize::from(is_new_key)).ok_or_else(|| "kv total key count overflow".to_owned())?;
    if next_total_keys > self.max_total_keys {
      return Err(format!("kv global key limit exceeded (max {} total keys)", self.max_total_keys));
    }
    let next_store_bytes = bucket_bytes.saturating_sub(old_bytes).checked_add(new_bytes).ok_or_else(|| "kv store byte size overflow".to_owned())?;
    if next_store_bytes > self.max_bytes_per_store {
      return Err(format!("kv store {store:?} byte limit exceeded ({next_store_bytes} > {} bytes)", self.max_bytes_per_store));
    }
    let next_total_bytes = self.total_bytes.saturating_sub(old_bytes).checked_add(new_bytes).ok_or_else(|| "kv global byte size overflow".to_owned())?;
    if next_total_bytes > self.max_total_bytes {
      return Err(format!("kv global byte limit exceeded ({next_total_bytes} > {} bytes)", self.max_total_bytes));
    }

    self.next_version = self.next_version.wrapping_add(1);
    let version = self.next_version;
    if let Some(exp) = expires_at {
      self.expiry_heap.push(Reverse((exp, version, store.clone(), key.clone())));
    }
    let bucket = self.stores.entry(store).or_default();
    bucket.entries.insert(key, KvEntry { value, expires_at, version });
    bucket.bytes = next_store_bytes;
    self.total_keys = next_total_keys;
    self.total_bytes = next_total_bytes;
    if old_had_ttl {
      self.live_ttl_entries = self.live_ttl_entries.saturating_sub(1);
    }
    if expires_at.is_some() {
      self.live_ttl_entries = self.live_ttl_entries.saturating_add(1);
    }
    if old_had_ttl || expires_at.is_some() {
      self.maybe_compact_expiry_heap();
    }
    Ok(())
  }
}

#[derive(Clone, Default)]
pub struct KvStore {
  inner: Arc<Mutex<KvInner>>,
}

impl KvStore {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn with_max_keys_per_store(self, max: usize) -> Self {
    lock(&self.inner).max_keys_per_store = max;
    self
  }

  pub fn with_max_total_keys(self, max: usize) -> Self {
    lock(&self.inner).max_total_keys = max;
    self
  }

  pub fn with_max_bytes_per_store(self, max: usize) -> Self {
    lock(&self.inner).max_bytes_per_store = max;
    self
  }

  pub fn with_max_total_bytes(self, max: usize) -> Self {
    lock(&self.inner).max_total_bytes = max;
    self
  }

  pub fn total_keys(&self) -> usize {
    let mut g = lock(&self.inner);
    g.purge_expired(Instant::now());
    g.total_keys
  }

  pub fn total_bytes(&self) -> usize {
    let mut g = lock(&self.inner);
    g.purge_expired(Instant::now());
    g.total_bytes
  }

  pub fn store_keys(&self, store: &str) -> usize {
    let mut g = lock(&self.inner);
    g.purge_expired(Instant::now());
    g.stores.get(store).map_or(0, |b| b.entries.len())
  }

  pub fn store_bytes(&self, store: &str) -> usize {
    let mut g = lock(&self.inner);
    g.purge_expired(Instant::now());
    g.stores.get(store).map_or(0, |b| b.bytes)
  }

  pub fn expiry_heap_len(&self) -> usize {
    lock(&self.inner).expiry_heap.len()
  }

  pub fn get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
    let now = Instant::now();
    let mut g = lock(&self.inner);
    g.purge_expired(now);
    g.stores.get(store)?.entries.get(key).filter(|e| e.expires_at.is_none_or(|t| t > now)).map(|e| e.value.clone())
  }

  pub fn exists(&self, store: &str, key: &str) -> bool {
    let now = Instant::now();
    let mut g = lock(&self.inner);
    g.purge_expired(now);
    g.stores.get(store).and_then(|b| b.entries.get(key)).is_some_and(|e| e.expires_at.is_none_or(|t| t > now))
  }

  pub fn set(&self, store: String, key: String, value: Vec<u8>, ttl_ms: Option<u64>) -> Result<(), String> {
    let now = Instant::now();
    let mut g = lock(&self.inner);
    g.purge_expired(now);
    let expires_at = ttl_ms.and_then(|ms| now.checked_add(Duration::from_millis(ms)));
    g.put_entry(store, key, value, expires_at)
  }

  pub fn increment(&self, store: String, key: String, delta: i64, ttl_ms: Option<u64>) -> Result<i64, String> {
    let now = Instant::now();
    let mut g = lock(&self.inner);
    g.purge_expired(now);
    let existing = g.stores.get(&store).and_then(|b| b.entries.get(&key)).filter(|e| e.expires_at.is_none_or(|t| t > now));
    let (current, existing_exp) = match existing {
      Some(e) => {
        let s = std::str::from_utf8(&e.value).map_err(|_| "kv value is not a valid UTF-8 integer".to_owned())?;
        let val = s.trim().parse::<i64>().map_err(|_| "kv value is not a valid i64 integer".to_owned())?;
        (val, e.expires_at)
      }
      None => (0, None),
    };
    let next = current.checked_add(delta).ok_or_else(|| "kv increment overflow".to_owned())?;
    let expires_at = match ttl_ms {
      Some(ms) => now.checked_add(Duration::from_millis(ms)),
      None => existing_exp,
    };
    g.put_entry(store, key, next.to_string().into_bytes(), expires_at)?;
    Ok(next)
  }

  pub fn delete(&self, store: &str, key: &str) -> bool {
    let now = Instant::now();
    let mut g = lock(&self.inner);
    g.purge_expired(now);
    let removed = if let Some(bucket) = g.stores.get_mut(store) {
      let entry = bucket.entries.remove(key);
      if let Some(ref e) = entry {
        let entry_bytes = key.len().saturating_add(e.value.len());
        bucket.bytes = bucket.bytes.saturating_sub(entry_bytes);
      }
      let empty = bucket.entries.is_empty();
      if empty {
        g.stores.remove(store);
      }
      entry
    } else {
      None
    };
    if let Some(e) = removed {
      let entry_bytes = key.len().saturating_add(e.value.len());
      g.total_bytes = g.total_bytes.saturating_sub(entry_bytes);
      g.total_keys = g.total_keys.saturating_sub(1);
      if e.expires_at.is_some() {
        g.live_ttl_entries = g.live_ttl_entries.saturating_sub(1);
        g.maybe_compact_expiry_heap();
      }
      true
    } else {
      false
    }
  }

  pub fn list_keys(&self, store: &str, prefix: Option<&str>) -> Vec<String> {
    let now = Instant::now();
    let mut g = lock(&self.inner);
    g.purge_expired(now);
    let Some(bucket) = g.stores.get(store) else {
      return Vec::new();
    };
    let mut keys: Vec<String> = bucket.entries.keys().filter(|k| prefix.is_none_or(|p| k.starts_with(p))).cloned().collect();
    keys.sort();
    keys
  }

  pub fn list_keys_bounded(&self, store: &str, prefix: Option<&str>, max_bytes: usize) -> Result<Vec<String>, String> {
    let now = Instant::now();
    let mut g = lock(&self.inner);
    g.purge_expired(now);
    let Some(bucket) = g.stores.get(store) else {
      return Ok(Vec::new());
    };
    let mut used = 0usize;
    let mut keys = Vec::new();
    for k in bucket.entries.keys().filter(|k| prefix.is_none_or(|p| k.starts_with(p))) {
      used = used.checked_add(k.len()).ok_or_else(|| format!("kv list_keys payload exceeds maximum allowed ({max_bytes} bytes)"))?;
      if used > max_bytes {
        return Err(format!("kv list_keys payload ({used} bytes) exceeds maximum allowed ({max_bytes} bytes)"));
      }
      keys.push(k.clone());
    }
    keys.sort();
    Ok(keys)
  }
}

pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
  WasmRpcService::new_sync_with_context(SERVICE_KV, move |caller, method, payload| match method {
    "get" => {
      let req: KvGetRequest = decode_rpc(&payload)?;
      caller.check_kv_store(&req.store)?;
      encode_rpc(&KvGetResponse { value: store.get(&req.store, &req.key) })
    }
    "exists" => {
      let req: KvExistsRequest = decode_rpc(&payload)?;
      caller.check_kv_store(&req.store)?;
      encode_rpc(&KvExistsResponse { exists: store.exists(&req.store, &req.key) })
    }
    "set" => {
      let req: KvSetRequest = decode_rpc(&payload)?;
      caller.check_kv_store(&req.store)?;
      if req.value.len() > caller.max_payload_bytes() {
        return Err(format!("kv value ({} bytes) exceeds maximum allowed ({} bytes)", req.value.len(), caller.max_payload_bytes()));
      }
      store.set(req.store, req.key, req.value, None)?;
      encode_rpc(&())
    }
    "set_with_ttl" => {
      let req: KvSetWithTtlRequest = decode_rpc(&payload)?;
      caller.check_kv_store(&req.store)?;
      if req.value.len() > caller.max_payload_bytes() {
        return Err(format!("kv value ({} bytes) exceeds maximum allowed ({} bytes)", req.value.len(), caller.max_payload_bytes()));
      }
      if req.ttl_ms > MAX_TTL_MS || Instant::now().checked_add(Duration::from_millis(req.ttl_ms)).is_none() {
        return Err(format!("kv ttl_ms ({}) exceeds maximum allowed ({MAX_TTL_MS}ms)", req.ttl_ms));
      }
      store.set(req.store, req.key, req.value, Some(req.ttl_ms))?;
      encode_rpc(&())
    }
    "delete" => {
      let req: KvDeleteRequest = decode_rpc(&payload)?;
      caller.check_kv_store(&req.store)?;
      encode_rpc(&KvDeleteResponse { deleted: store.delete(&req.store, &req.key) })
    }
    "list_keys" => {
      let req: KvListKeysRequest = decode_rpc(&payload)?;
      caller.check_kv_store(&req.store)?;
      encode_rpc(&KvListKeysResponse { keys: store.list_keys_bounded(&req.store, None, caller.max_payload_bytes())? })
    }
    "list_keys_prefix" => {
      let req: KvListKeysPrefixRequest = decode_rpc(&payload)?;
      caller.check_kv_store(&req.store)?;
      encode_rpc(&KvListKeysResponse { keys: store.list_keys_bounded(&req.store, Some(req.prefix.as_str()), caller.max_payload_bytes())? })
    }
    "increment" => {
      let req: KvIncrementRequest = decode_rpc(&payload)?;
      caller.check_kv_store(&req.store)?;
      if let Some(ttl_ms) = req.ttl_ms
        && (ttl_ms > MAX_TTL_MS || Instant::now().checked_add(Duration::from_millis(ttl_ms)).is_none())
      {
        return Err(format!("kv ttl_ms ({ttl_ms}) exceeds maximum allowed ({MAX_TTL_MS}ms)"));
      }
      let value = store.increment(req.store, req.key, req.delta, req.ttl_ms)?;
      encode_rpc(&KvIncrementResponse { value })
    }
    other => Err(format!("unknown kv method \"{other}\"")),
  })
}
