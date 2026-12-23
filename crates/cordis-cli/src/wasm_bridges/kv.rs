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

struct KvEntry {
  value: Vec<u8>,
  expires_at: Option<Instant>,
  version: u64,
}

#[derive(Default)]
struct KvInner {
  stores: HashMap<String, HashMap<String, KvEntry>>,
  expiry_heap: BinaryHeap<Reverse<(Instant, u64, String, String)>>,
  next_version: u64,
}

impl KvInner {
  fn purge_expired(&mut self, now: Instant) {
    while let Some(Reverse((exp, ver, _, _))) = self.expiry_heap.peek() {
      if *exp > now {
        break;
      }
      let ver = *ver;
      let Reverse((_, _, store, key)) = self.expiry_heap.pop().expect("heap non-empty");
      if let Some(bucket) = self.stores.get_mut(&store) {
        if bucket.get(&key).is_some_and(|e| e.version == ver) {
          bucket.remove(&key);
        }
        if bucket.is_empty() {
          self.stores.remove(&store);
        }
      }
    }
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

  pub fn get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
    let now = Instant::now();
    let mut g = lock(&self.inner);
    g.purge_expired(now);
    g.stores.get(store)?.get(key).filter(|e| e.expires_at.is_none_or(|t| t > now)).map(|e| e.value.clone())
  }

  pub fn exists(&self, store: &str, key: &str) -> bool {
    let now = Instant::now();
    let mut g = lock(&self.inner);
    g.purge_expired(now);
    g.stores.get(store).and_then(|b| b.get(key)).is_some_and(|e| e.expires_at.is_none_or(|t| t > now))
  }

  pub fn set(&self, store: String, key: String, value: Vec<u8>, ttl_ms: Option<u64>) {
    let now = Instant::now();
    let mut g = lock(&self.inner);
    g.purge_expired(now);
    g.next_version = g.next_version.wrapping_add(1);
    let version = g.next_version;
    let expires_at = ttl_ms.and_then(|ms| now.checked_add(Duration::from_millis(ms)));
    if let Some(exp) = expires_at {
      g.expiry_heap.push(Reverse((exp, version, store.clone(), key.clone())));
    }
    g.stores.entry(store).or_default().insert(key, KvEntry { value, expires_at, version });
  }

  pub fn increment(&self, store: String, key: String, delta: i64, ttl_ms: Option<u64>) -> Result<i64, String> {
    let now = Instant::now();
    let mut g = lock(&self.inner);
    g.purge_expired(now);
    let existing = g.stores.get(&store).and_then(|b| b.get(&key)).filter(|e| e.expires_at.is_none_or(|t| t > now));
    let (current, existing_exp) = match existing {
      Some(e) => {
        let s = std::str::from_utf8(&e.value).map_err(|_| "kv value is not a valid UTF-8 integer".to_owned())?;
        let val = s.trim().parse::<i64>().map_err(|_| "kv value is not a valid i64 integer".to_owned())?;
        (val, e.expires_at)
      }
      None => (0, None),
    };
    let next = current.checked_add(delta).ok_or_else(|| "kv increment overflow".to_owned())?;
    g.next_version = g.next_version.wrapping_add(1);
    let version = g.next_version;
    let expires_at = match ttl_ms {
      Some(ms) => now.checked_add(Duration::from_millis(ms)),
      None => existing_exp,
    };
    if let Some(exp) = expires_at {
      g.expiry_heap.push(Reverse((exp, version, store.clone(), key.clone())));
    }
    g.stores.entry(store).or_default().insert(key, KvEntry { value: next.to_string().into_bytes(), expires_at, version });
    Ok(next)
  }

  pub fn delete(&self, store: &str, key: &str) -> bool {
    let now = Instant::now();
    let mut g = lock(&self.inner);
    g.purge_expired(now);
    let removed = g.stores.get_mut(store).and_then(|b| b.remove(key)).is_some();
    if g.stores.get(store).is_some_and(HashMap::is_empty) {
      g.stores.remove(store);
    }
    removed
  }

  pub fn list_keys(&self, store: &str, prefix: Option<&str>) -> Vec<String> {
    let now = Instant::now();
    let mut g = lock(&self.inner);
    g.purge_expired(now);
    let Some(bucket) = g.stores.get(store) else {
      return Vec::new();
    };
    let mut keys: Vec<String> = bucket.keys().filter(|k| prefix.is_none_or(|p| k.starts_with(p))).cloned().collect();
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
    for k in bucket.keys().filter(|k| prefix.is_none_or(|p| k.starts_with(p))) {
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
      store.set(req.store, req.key, req.value, None);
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
      store.set(req.store, req.key, req.value, Some(req.ttl_ms));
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
