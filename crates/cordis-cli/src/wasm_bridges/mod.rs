//! Built-in host service `postcard` RPC adapters for WASM plugins (`cordis:plugin@1.0.0`).

#[cfg(any(feature = "server", feature = "http"))]
mod net;

#[cfg(feature = "http")]
pub use net::http::{DEFAULT_MAX_UPLOAD_BYTES, WasmHttpPolicy, http_client_rpc_service_with_policy, http_client_rpc_service_with_upload_limit};
#[cfg(feature = "server")]
pub use net::server::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
#[cfg(not(feature = "server"))]
#[derive(Clone, Default)]
pub struct ServerRouteRegistry;
#[cfg(not(feature = "server"))]
impl ServerRouteRegistry {
  pub fn new() -> Self {
    Self
  }
}

pub use fs::{DEFAULT_MAX_READ_DIR_ENTRIES, WasmFsScope, fs_rpc_service, fs_rpc_service_with_max_dir_entries};
pub use kv::{KvStore, kv_rpc_service};
#[cfg(feature = "ssr")]
pub use ssr::{SsrBridge, ssr_rpc_service};
#[cfg(feature = "timer")]
pub use timer::timer_rpc_service;

use cordis_core::lock::{read, write};
use cordis_package_wasm::{
  EnvGetRequest, EnvGetResponse, EnvListResponse, LogRpcRequest, SERVICE_ENV, SERVICE_LOGGER, SERVICE_VARIABLES, VariableGetRequest, VariableGetResponse, VariableListKeysResponse,
  WasmRpcCallerContext, WasmRpcService, decode_postcard, encode_postcard,
};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

pub fn encode_rpc<T: serde::Serialize + ?Sized>(val: &T) -> Result<Vec<u8>, String> {
  encode_postcard(val).map_err(|e| e.to_string())
}

pub fn decode_rpc<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
  decode_postcard(bytes).map_err(|e| e.to_string())
}

#[cfg(any(feature = "server", feature = "http", feature = "timer", feature = "ssr"))]
#[derive(Default)]
struct OwnerCounts(HashMap<Option<u64>, usize>);

#[cfg(any(feature = "server", feature = "http", feature = "timer", feature = "ssr"))]
impl OwnerCounts {
  fn count(&self, owner: Option<u64>) -> usize {
    self.0.get(&owner).copied().unwrap_or(0)
  }

  fn inc(&mut self, owner: Option<u64>) {
    *self.0.entry(owner).or_insert(0) += 1;
  }

  fn dec(&mut self, owner: Option<u64>) {
    if let Some(c) = self.0.get_mut(&owner) {
      if *c <= 1 {
        self.0.remove(&owner);
      } else {
        *c -= 1;
      }
    }
  }
}

#[cfg(any(feature = "server", feature = "http", feature = "timer", feature = "ssr"))]
fn dispose_cleanup(slot: &mut Option<cordis_core::Disposable>) {
  if let Some(d) = slot.take() {
    let _ = d.dispose_sync();
  }
}

#[cfg(any(feature = "server", feature = "http", feature = "timer", feature = "ssr"))]
struct OwnedBridgeEntry<T> {
  owner: Option<u64>,
  value: T,
  disposer: Option<cordis_core::Disposable>,
}

#[cfg(any(feature = "server", feature = "http", feature = "timer", feature = "ssr"))]
impl<T> OwnedBridgeEntry<T> {
  fn into_value_and_detach(mut self) -> T {
    dispose_cleanup(&mut self.disposer);
    self.value
  }

  fn into_value_without_detach(mut self) -> T {
    let _ = self.disposer.take();
    self.value
  }
}

#[cfg(any(feature = "server", feature = "http", feature = "timer", feature = "ssr"))]
struct OwnedBridgeTable<T> {
  entries: HashMap<u64, OwnedBridgeEntry<T>>,
  counts: OwnerCounts,
}

#[cfg(any(feature = "server", feature = "http", feature = "timer", feature = "ssr"))]
impl<T> Default for OwnedBridgeTable<T> {
  fn default() -> Self {
    Self { entries: HashMap::new(), counts: OwnerCounts::default() }
  }
}

#[cfg(any(feature = "server", feature = "http", feature = "timer", feature = "ssr"))]
impl<T> OwnedBridgeTable<T> {
  fn len(&self) -> usize {
    self.entries.len()
  }

  fn count(&self, owner: Option<u64>) -> usize {
    self.counts.count(owner)
  }

  #[cfg(feature = "http")]
  fn reserve(&mut self, owner: Option<u64>) {
    self.counts.inc(owner);
  }

  #[cfg(feature = "http")]
  fn release_reservation(&mut self, owner: Option<u64>) {
    self.counts.dec(owner);
  }

  #[cfg(feature = "http")]
  fn insert_reserved(&mut self, id: u64, owner: Option<u64>, value: T) {
    self.entries.insert(id, OwnedBridgeEntry { owner, value, disposer: None });
  }

  fn insert(&mut self, id: u64, owner: Option<u64>, value: T) {
    self.entries.insert(id, OwnedBridgeEntry { owner, value, disposer: None });
    self.counts.inc(owner);
  }

  fn get(&self, id: u64) -> Option<&T> {
    self.entries.get(&id).map(|e| &e.value)
  }

  #[cfg(feature = "server")]
  fn get_mut(&mut self, id: u64) -> Option<&mut T> {
    self.entries.get_mut(&id).map(|e| &mut e.value)
  }

  fn is_accessible_by(&self, id: u64, is_host: bool, caller_owner: Option<u64>) -> bool {
    self.entries.get(&id).is_some_and(|e| is_host || e.owner == caller_owner)
  }

  #[cfg(feature = "http")]
  fn get_entry(&self, id: u64) -> Option<&OwnedBridgeEntry<T>> {
    self.entries.get(&id)
  }

  #[cfg(feature = "server")]
  fn iter_mut(&mut self) -> impl Iterator<Item = (u64, &mut T)> {
    self.entries.iter_mut().map(|(&id, e)| (id, &mut e.value))
  }

  #[cfg(feature = "server")]
  fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
    self.entries.values_mut().map(|e| &mut e.value)
  }

  fn remove(&mut self, id: u64) -> Option<OwnedBridgeEntry<T>> {
    let entry = self.entries.remove(&id)?;
    self.counts.dec(entry.owner);
    Some(entry)
  }

  fn attach_disposer(&mut self, id: u64, disposer: cordis_core::Disposable) -> Option<cordis_core::Disposable> {
    if let Some(entry) = self.entries.get_mut(&id) {
      entry.disposer = Some(disposer);
      None
    } else {
      Some(disposer)
    }
  }
}

#[cfg(any(feature = "server", feature = "http", feature = "timer", feature = "ssr"))]
#[allow(clippy::too_many_arguments)]
fn register_bridge_cleanup<S, T, A, R, D>(
  ctx: Option<&cordis_core::Context>, state: &Arc<std::sync::Mutex<S>>, id: u64, label: &'static str, kind: &'static str, mut access: A, remove_entry: R, on_remove: D,
) -> Result<(), String>
where
  S: Send + 'static,
  A: FnMut(&mut S) -> &mut OwnedBridgeTable<T>,
  R: Fn(&mut S, u64) -> Option<OwnedBridgeEntry<T>> + Send + Sync + Clone + 'static,
  D: Fn(T) + Send + Sync + Clone + 'static,
{
  let Some(ctx) = ctx else {
    return Ok(());
  };
  let st = Arc::clone(state);
  let rm = remove_entry.clone();
  let cleanup_fn = on_remove.clone();
  match ctx.effect(
    move || {
      let st = Arc::clone(&st);
      let rm = rm.clone();
      let cleanup_fn = cleanup_fn.clone();
      Ok(cordis_core::EffectOutput::sync(move || {
        let removed = rm(&mut cordis_core::lock::lock(&st), id);
        if let Some(entry) = removed {
          cleanup_fn(entry.into_value_without_detach());
        }
        Ok(())
      }))
    },
    Some(label),
  ) {
    Ok(disposable) => {
      let orphaned = access(&mut cordis_core::lock::lock(state)).attach_disposer(id, disposable);
      if let Some(d) = orphaned {
        let _ = d.dispose_sync();
      }
      Ok(())
    }
    Err(err) => {
      let removed = remove_entry(&mut cordis_core::lock::lock(state), id);
      if let Some(entry) = removed {
        on_remove(entry.into_value_without_detach());
      }
      Err(format!("failed to register {kind} cleanup on plugin fiber: {err}"))
    }
  }
}

pub fn logger_rpc_service_with_sink<F>(sink: F) -> WasmRpcService
where
  F: Fn(LogRpcRequest) + Send + Sync + 'static,
{
  let sink = Arc::new(sink);
  WasmRpcService::new_sync(SERVICE_LOGGER, move |method, payload| {
    if method != "log" {
      return Err(format!("unknown logger method \"{method}\""));
    }
    let entry: LogRpcRequest = decode_rpc(&payload)?;
    sink(entry);
    encode_rpc(&())
  })
}

pub fn env_rpc_service_with_keys<F>(allow: HashSet<String>, reader: F) -> WasmRpcService
where
  F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
  let allow = Arc::new(allow);
  let reader = Arc::new(reader);
  WasmRpcService::new_sync_with_context(SERVICE_ENV, move |caller, method, payload| match method {
    "get" => {
      let req: EnvGetRequest = decode_rpc(&payload)?;
      caller.check_env_key(&req.key)?;
      if !allow.contains(&req.key) {
        return Err(format!("env key {:?} is not in host allowlist", req.key));
      }
      encode_rpc(&EnvGetResponse { value: reader(&req.key) })
    }
    "list_keys" => {
      let mut keys: Vec<String> = allow.iter().filter(|k| caller.is_env_key_allowed(k)).cloned().collect();
      keys.sort();
      keys.dedup();
      encode_rpc(&EnvListResponse { keys })
    }
    other => Err(format!("unknown env method \"{other}\"")),
  })
}

type VarProvider = Arc<dyn Fn(&WasmRpcCallerContext, &str) -> Option<String> + Send + Sync + 'static>;

#[derive(Clone, Default)]
pub struct VariablesStore {
  values: Arc<RwLock<HashMap<String, String>>>,
  provider: Option<VarProvider>,
}

impl VariablesStore {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn with_provider<F>(mut self, provider: F) -> Self
  where
    F: Fn(&WasmRpcCallerContext, &str) -> Option<String> + Send + Sync + 'static,
  {
    self.provider = Some(Arc::new(provider));
    self
  }

  pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
    write(&self.values).insert(key.into(), value.into());
  }

  pub fn get(&self, caller: &WasmRpcCallerContext, key: &str) -> Option<String> {
    if let Some(v) = read(&self.values).get(key).cloned() {
      return Some(v);
    }
    self.provider.as_ref().and_then(|p| p(caller, key))
  }

  pub fn list_keys(&self, caller: &WasmRpcCallerContext) -> Vec<String> {
    let mut keys: Vec<String> = read(&self.values).keys().filter(|k| caller.is_variable_allowed(k)).cloned().collect();
    if let Some(allowed) = caller.allowed_variables() {
      for k in allowed {
        if !keys.contains(k) && self.provider.as_ref().is_some_and(|p| p(caller, k).is_some()) {
          keys.push(k.clone());
        }
      }
    }
    keys.sort();
    keys
  }
}

pub fn variables_rpc_service(store: VariablesStore) -> WasmRpcService {
  WasmRpcService::new_sync_with_context(SERVICE_VARIABLES, move |caller, method, payload| match method {
    "get" => {
      let req: VariableGetRequest = decode_rpc(&payload)?;
      caller.check_variable(&req.key)?;
      encode_rpc(&VariableGetResponse { value: store.get(caller, &req.key) })
    }
    "list_keys" => encode_rpc(&VariableListKeysResponse { keys: store.list_keys(caller) }),
    other => Err(format!("unknown variables method \"{other}\"")),
  })
}

pub mod kv {
  use crate::wasm_bridges::{decode_rpc, encode_rpc};
  use cordis_core::lock::{read, write};
  use cordis_package_wasm::{
    KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest, KvListKeysRequest,
    KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest, SERVICE_KV, WasmRpcService,
  };
  use std::cmp::Reverse;
  use std::collections::{BTreeSet, BinaryHeap, HashMap};
  use std::ops::Bound;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, RwLock};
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
    entries: HashMap<Arc<str>, KvEntry>,
    sorted_keys: BTreeSet<Arc<str>>,
    bytes: usize,
    live_ttl_entries: usize,
    expiry_heap: BinaryHeap<Reverse<(Instant, u64, Arc<str>)>>,
    next_version: u64,
  }

  impl StoreBucket {
    fn maybe_compact_expiry_heap(&mut self) {
      if self.expiry_heap.len() >= EXPIRY_HEAP_COMPACT_MIN && self.expiry_heap.len() > self.live_ttl_entries.saturating_mul(2) {
        let entries = &self.entries;
        self.expiry_heap.retain(|Reverse((_, ver, key))| entries.get(key).is_some_and(|e| e.version == *ver));
      }
    }

    fn purge_expired(&mut self, now: Instant) -> (usize, usize) {
      let mut removed_keys = 0usize;
      let mut removed_bytes = 0usize;
      while let Some(Reverse((exp, ver, _))) = self.expiry_heap.peek() {
        if *exp > now {
          break;
        }
        let ver = *ver;
        let Reverse((_, _, key)) = self.expiry_heap.pop().expect("heap non-empty");
        if self.entries.get(&key).is_some_and(|e| e.version == ver)
          && let Some(removed) = self.entries.remove(&key)
        {
          self.sorted_keys.remove(&key);
          let entry_bytes = key.len().saturating_add(removed.value.len());
          self.bytes = self.bytes.saturating_sub(entry_bytes);
          removed_keys = removed_keys.saturating_add(1);
          removed_bytes = removed_bytes.saturating_add(entry_bytes);
          if removed.expires_at.is_some() {
            self.live_ttl_entries = self.live_ttl_entries.saturating_sub(1);
          }
        }
      }
      (removed_keys, removed_bytes)
    }
  }

  struct KvInner {
    stores: RwLock<HashMap<String, Arc<RwLock<StoreBucket>>>>,
    total_keys: AtomicUsize,
    total_bytes: AtomicUsize,
    max_keys_per_store: AtomicUsize,
    max_total_keys: AtomicUsize,
    max_bytes_per_store: AtomicUsize,
    max_total_bytes: AtomicUsize,
  }

  impl Default for KvInner {
    fn default() -> Self {
      Self {
        stores: RwLock::new(HashMap::new()),
        total_keys: AtomicUsize::new(0),
        total_bytes: AtomicUsize::new(0),
        max_keys_per_store: AtomicUsize::new(DEFAULT_MAX_KEYS_PER_STORE),
        max_total_keys: AtomicUsize::new(DEFAULT_MAX_TOTAL_KEYS),
        max_bytes_per_store: AtomicUsize::new(DEFAULT_MAX_BYTES_PER_STORE),
        max_total_bytes: AtomicUsize::new(DEFAULT_MAX_TOTAL_BYTES),
      }
    }
  }

  enum GlobalReserveErr {
    KeysOverflow,
    KeysLimit(usize),
    BytesOverflow,
    BytesLimit { next_total: usize, max: usize },
  }

  impl KvInner {
    fn apply_purged(&self, removed_keys: usize, removed_bytes: usize) {
      if removed_keys > 0 {
        self.total_keys.fetch_sub(removed_keys, Ordering::AcqRel);
      }
      if removed_bytes > 0 {
        self.total_bytes.fetch_sub(removed_bytes, Ordering::AcqRel);
      }
    }

    fn get_bucket(&self, store: &str) -> Option<Arc<RwLock<StoreBucket>>> {
      read(&self.stores).get(store).cloned()
    }

    fn get_or_create_bucket(&self, store: &str) -> Arc<RwLock<StoreBucket>> {
      if let Some(b) = read(&self.stores).get(store).cloned() {
        return b;
      }
      let mut dir = write(&self.stores);
      Arc::clone(dir.entry(store.to_owned()).or_default())
    }

    fn snapshot_buckets(&self) -> Vec<Arc<RwLock<StoreBucket>>> {
      read(&self.stores).values().cloned().collect()
    }

    fn purge_all_expired(&self, now: Instant) {
      for bucket in self.snapshot_buckets() {
        let (rk, rb) = write(&bucket).purge_expired(now);
        self.apply_purged(rk, rb);
      }
    }

    fn try_reserve_global(&self, add_keys: usize, old_bytes: usize, new_bytes: usize) -> Result<(), GlobalReserveErr> {
      let max_total_keys = self.max_total_keys.load(Ordering::Acquire);
      let max_total_bytes = self.max_total_bytes.load(Ordering::Acquire);
      let mut reserved_keys = false;
      if add_keys > 0 {
        let mut cur = self.total_keys.load(Ordering::Acquire);
        loop {
          let next = cur.checked_add(add_keys).ok_or(GlobalReserveErr::KeysOverflow)?;
          if next > max_total_keys {
            return Err(GlobalReserveErr::KeysLimit(max_total_keys));
          }
          match self.total_keys.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
              reserved_keys = true;
              break;
            }
            Err(observed) => cur = observed,
          }
        }
      }
      if new_bytes > old_bytes {
        let delta = new_bytes - old_bytes;
        let mut cur = self.total_bytes.load(Ordering::Acquire);
        loop {
          let Some(next) = cur.checked_add(delta) else {
            if reserved_keys {
              self.total_keys.fetch_sub(add_keys, Ordering::AcqRel);
            }
            return Err(GlobalReserveErr::BytesOverflow);
          };
          if next > max_total_bytes {
            if reserved_keys {
              self.total_keys.fetch_sub(add_keys, Ordering::AcqRel);
            }
            return Err(GlobalReserveErr::BytesLimit { next_total: next, max: max_total_bytes });
          }
          match self.total_bytes.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(observed) => cur = observed,
          }
        }
      } else if old_bytes > new_bytes {
        self.total_bytes.fetch_sub(old_bytes - new_bytes, Ordering::AcqRel);
      }
      Ok(())
    }

    fn format_reserve_err(err: GlobalReserveErr) -> String {
      match err {
        GlobalReserveErr::KeysOverflow => "kv total key count overflow".to_owned(),
        GlobalReserveErr::KeysLimit(max) => format!("kv global key limit exceeded (max {max} total keys)"),
        GlobalReserveErr::BytesOverflow => "kv global byte size overflow".to_owned(),
        GlobalReserveErr::BytesLimit { next_total, max } => format!("kv global byte limit exceeded ({next_total} > {max} bytes)"),
      }
    }

    fn put_into_bucket(&self, store: &str, bucket: &mut StoreBucket, key: &str, value: Vec<u8>, expires_at: Option<Instant>) -> Result<(), Result<GlobalReserveErr, String>> {
      let new_bytes = key.len().checked_add(value.len()).ok_or_else(|| Err("kv entry byte size overflow".to_owned()))?;
      let (old_bytes, is_new_key, old_had_ttl) = match bucket.entries.get(key) {
        Some(e) => (key.len().saturating_add(e.value.len()), false, e.expires_at.is_some()),
        None => (0, true, false),
      };
      let max_keys_per_store = self.max_keys_per_store.load(Ordering::Acquire);
      let next_store_keys = bucket.entries.len().checked_add(usize::from(is_new_key)).ok_or_else(|| Err("kv store key count overflow".to_owned()))?;
      if next_store_keys > max_keys_per_store {
        return Err(Err(format!("kv store {store:?} key limit exceeded (max {max_keys_per_store} keys per store)")));
      }
      let max_bytes_per_store = self.max_bytes_per_store.load(Ordering::Acquire);
      let next_store_bytes = bucket.bytes.saturating_sub(old_bytes).checked_add(new_bytes).ok_or_else(|| Err("kv store byte size overflow".to_owned()))?;
      if next_store_bytes > max_bytes_per_store {
        return Err(Err(format!("kv store {store:?} byte limit exceeded ({next_store_bytes} > {max_bytes_per_store} bytes)")));
      }

      self.try_reserve_global(usize::from(is_new_key), old_bytes, new_bytes).map_err(Ok)?;

      bucket.next_version = bucket.next_version.wrapping_add(1);
      let version = bucket.next_version;
      let shared_key: Arc<str> = if let Some(existing_key) = bucket.sorted_keys.get(key) {
        Arc::clone(existing_key)
      } else {
        let k: Arc<str> = Arc::from(key);
        bucket.sorted_keys.insert(Arc::clone(&k));
        k
      };
      if let Some(exp) = expires_at {
        bucket.expiry_heap.push(Reverse((exp, version, Arc::clone(&shared_key))));
      }
      bucket.entries.insert(shared_key, KvEntry { value, expires_at, version });
      bucket.bytes = next_store_bytes;
      if old_had_ttl {
        bucket.live_ttl_entries = bucket.live_ttl_entries.saturating_sub(1);
      }
      if expires_at.is_some() {
        bucket.live_ttl_entries = bucket.live_ttl_entries.saturating_add(1);
      }
      if old_had_ttl || expires_at.is_some() {
        bucket.maybe_compact_expiry_heap();
      }
      Ok(())
    }
  }

  #[derive(Clone, Default)]
  pub struct KvStore {
    inner: Arc<KvInner>,
  }

  impl KvStore {
    pub fn new() -> Self {
      Self::default()
    }

    pub fn with_max_keys_per_store(self, max: usize) -> Self {
      self.inner.max_keys_per_store.store(max, Ordering::Release);
      self
    }

    pub fn with_max_total_keys(self, max: usize) -> Self {
      self.inner.max_total_keys.store(max, Ordering::Release);
      self
    }

    pub fn with_max_bytes_per_store(self, max: usize) -> Self {
      self.inner.max_bytes_per_store.store(max, Ordering::Release);
      self
    }

    pub fn with_max_total_bytes(self, max: usize) -> Self {
      self.inner.max_total_bytes.store(max, Ordering::Release);
      self
    }

    pub fn total_keys(&self) -> usize {
      self.inner.purge_all_expired(Instant::now());
      self.inner.total_keys.load(Ordering::Acquire)
    }

    pub fn total_bytes(&self) -> usize {
      self.inner.purge_all_expired(Instant::now());
      self.inner.total_bytes.load(Ordering::Acquire)
    }

    pub fn store_bytes(&self, store: &str) -> usize {
      let Some(bucket) = self.inner.get_bucket(store) else {
        return 0;
      };
      let mut g = write(&bucket);
      let (rk, rb) = g.purge_expired(Instant::now());
      let bytes = g.bytes;
      drop(g);
      self.inner.apply_purged(rk, rb);
      bytes
    }

    pub fn expiry_heap_len(&self) -> usize {
      self.inner.snapshot_buckets().iter().map(|b| read(b).expiry_heap.len()).sum()
    }

    pub fn get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
      let now = Instant::now();
      let bucket = self.inner.get_bucket(store)?;
      let g = read(&bucket);
      g.entries.get(key).filter(|e| e.expires_at.is_none_or(|t| t > now)).map(|e| e.value.clone())
    }

    pub fn exists(&self, store: &str, key: &str) -> bool {
      let now = Instant::now();
      let Some(bucket) = self.inner.get_bucket(store) else {
        return false;
      };
      let g = read(&bucket);
      g.entries.get(key).is_some_and(|e| e.expires_at.is_none_or(|t| t > now))
    }

    pub fn set(&self, store: String, key: String, value: Vec<u8>, ttl_ms: Option<u64>) -> Result<(), String> {
      let now = Instant::now();
      let expires_at = ttl_ms.and_then(|ms| now.checked_add(Duration::from_millis(ms)));
      let bucket = self.inner.get_or_create_bucket(&store);
      let mut retried = false;
      let mut value_opt = Some(value);
      loop {
        let val = value_opt.take().expect("value available");
        let res = {
          let mut g = write(&bucket);
          let (rk, rb) = g.purge_expired(now);
          self.inner.apply_purged(rk, rb);
          let val_clone = if !retried { Some(val.clone()) } else { None };
          match self.inner.put_into_bucket(&store, &mut g, &key, val, expires_at) {
            Ok(()) => return Ok(()),
            Err(Err(fatal)) => return Err(fatal),
            Err(Ok(global_err)) => {
              if retried {
                return Err(KvInner::format_reserve_err(global_err));
              }
              value_opt = val_clone;
              global_err
            }
          }
        };
        let _ = res;
        self.inner.purge_all_expired(now);
        retried = true;
      }
    }

    pub fn increment(&self, store: String, key: String, delta: i64, ttl_ms: Option<u64>) -> Result<i64, String> {
      let now = Instant::now();
      let bucket = self.inner.get_or_create_bucket(&store);
      let mut retried = false;
      loop {
        {
          let mut g = write(&bucket);
          let (rk, rb) = g.purge_expired(now);
          self.inner.apply_purged(rk, rb);
          let existing = g.entries.get(key.as_str()).filter(|e| e.expires_at.is_none_or(|t| t > now));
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
          match self.inner.put_into_bucket(&store, &mut g, &key, next.to_string().into_bytes(), expires_at) {
            Ok(()) => return Ok(next),
            Err(Err(fatal)) => return Err(fatal),
            Err(Ok(global_err)) => {
              if retried {
                return Err(KvInner::format_reserve_err(global_err));
              }
            }
          }
        }
        self.inner.purge_all_expired(now);
        retried = true;
      }
    }

    pub fn delete(&self, store: &str, key: &str) -> bool {
      let now = Instant::now();
      let Some(bucket) = self.inner.get_bucket(store) else {
        return false;
      };
      let mut g = write(&bucket);
      let (rk, rb) = g.purge_expired(now);
      let removed = g.entries.remove(key);
      if let Some(ref e) = removed {
        g.sorted_keys.remove(key);
        let entry_bytes = key.len().saturating_add(e.value.len());
        g.bytes = g.bytes.saturating_sub(entry_bytes);
        if e.expires_at.is_some() {
          g.live_ttl_entries = g.live_ttl_entries.saturating_sub(1);
          g.maybe_compact_expiry_heap();
        }
      }
      drop(g);
      self.inner.apply_purged(rk, rb);
      if let Some(e) = removed {
        let entry_bytes = key.len().saturating_add(e.value.len());
        self.inner.apply_purged(1, entry_bytes);
        true
      } else {
        false
      }
    }

    pub fn list_keys(&self, store: &str, prefix: Option<&str>) -> Vec<String> {
      let now = Instant::now();
      let Some(bucket) = self.inner.get_bucket(store) else {
        return Vec::new();
      };
      let g = read(&bucket);
      let mut keys = Vec::new();
      match prefix.filter(|p| !p.is_empty()) {
        Some(p) => {
          for k in g.sorted_keys.range::<str, _>((Bound::Included(p), Bound::Unbounded)) {
            if !k.starts_with(p) {
              break;
            }
            if g.entries.get(k).is_some_and(|e| e.expires_at.is_none_or(|t| t > now)) {
              keys.push(k.as_ref().to_owned());
            }
          }
        }
        None => {
          for k in &g.sorted_keys {
            if g.entries.get(k).is_some_and(|e| e.expires_at.is_none_or(|t| t > now)) {
              keys.push(k.as_ref().to_owned());
            }
          }
        }
      }
      keys
    }

    pub fn list_keys_bounded(&self, store: &str, prefix: Option<&str>, max_bytes: usize) -> Result<Vec<String>, String> {
      let now = Instant::now();
      let Some(bucket) = self.inner.get_bucket(store) else {
        return Ok(Vec::new());
      };
      let g = read(&bucket);
      let mut used = 0usize;
      let mut keys = Vec::new();
      let mut push_if_live = |k: &Arc<str>| -> Result<(), String> {
        if !g.entries.get(k).is_some_and(|e| e.expires_at.is_none_or(|t| t > now)) {
          return Ok(());
        }
        used = used.checked_add(k.len()).ok_or_else(|| format!("kv list_keys payload exceeds maximum allowed ({max_bytes} bytes)"))?;
        if used > max_bytes {
          return Err(format!("kv list_keys payload ({used} bytes) exceeds maximum allowed ({max_bytes} bytes)"));
        }
        keys.push(k.as_ref().to_owned());
        Ok(())
      };
      match prefix.filter(|p| !p.is_empty()) {
        Some(p) => {
          for k in g.sorted_keys.range::<str, _>((Bound::Included(p), Bound::Unbounded)) {
            if !k.starts_with(p) {
              break;
            }
            push_if_live(k)?;
          }
        }
        None => {
          for k in &g.sorted_keys {
            push_if_live(k)?;
          }
        }
      }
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
}

pub mod fs {
  use crate::env::{ConfineError, canonicalize_under_canon_root};
  use crate::wasm_bridges::{decode_rpc, encode_rpc};
  use cordis_core::lock::{read, write};
  use cordis_fs::{Fs, FsErrorCode, FsIntercept, FsPermissionSet, MkdirOptions, ReaddirEntry, RemoveOptions, StatOptions, WriteOptions, WriteSource, assert_location, resolve_path};
  use cordis_package_wasm::{
    FsDirEntry, FsMkdirRequest, FsReadDirRequest, FsReadDirResponse, FsReadFileRequest, FsReadFileResponse, FsRemoveRequest, FsRenameRequest, FsStatRequest, FsWriteFileRequest, SERVICE_FS,
    WasmHostError, WasmRpcService, format_capability_denial_with_source,
  };
  use futures_util::StreamExt;
  use std::collections::HashMap;
  use std::path::{Path, PathBuf};
  use std::sync::{Arc, RwLock};
  use tokio::sync::OnceCell;
  use url::Url;

  const MAX_CACHED_SUB_SCOPES: usize = 1_024;
  pub const DEFAULT_MAX_READ_DIR_ENTRIES: usize = 10_000;

  fn url_within(boundary: &Url, target: &Url) -> bool {
    let (r, t) = (boundary.as_str(), target.as_str());
    if r.ends_with('/') { t == r.trim_end_matches('/') || t.starts_with(r) } else { t == r || (t.starts_with(r) && t.as_bytes().get(r.len()) == Some(&b'/')) }
  }

  fn ensure_dir_url(url: Url) -> Result<Url, WasmHostError> {
    assert_location(&url).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
    if url.as_str().ends_with('/') {
      return Ok(url);
    }
    let mut norm = url.as_str().to_owned();
    norm.push('/');
    Url::parse(&norm).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))
  }

  fn canonicalize_file_root_sync(root_url: &Url) -> Result<(Url, Option<Url>), WasmHostError> {
    if root_url.scheme() != "file" {
      return Ok((root_url.clone(), None));
    }
    let Ok(path) = root_url.to_file_path() else {
      return Ok((root_url.clone(), None));
    };
    if let Ok(canon) = std::fs::canonicalize(&path)
      && let Ok(url) = Url::from_directory_path(&canon)
    {
      return Ok((url.clone(), Some(url)));
    }
    let mut cur = path.as_path();
    let mut missing = Vec::new();
    while let Some(name) = cur.file_name() {
      missing.push(name.to_os_string());
      let Some(par) = cur.parent() else {
        break;
      };
      cur = par;
      if let Ok(mut canon) = std::fs::canonicalize(cur) {
        for seg in missing.into_iter().rev() {
          canon.push(seg);
        }
        if let Ok(url) = Url::from_directory_path(&canon) {
          return Ok((url, None));
        }
        break;
      }
    }
    Ok((root_url.clone(), None))
  }

  fn verify_child_path_confined(canon_parent: &Path, child_path: &Path) -> Result<Option<PathBuf>, ConfineError> {
    if child_path.exists() {
      return canonicalize_under_canon_root(canon_parent, child_path, true).map(Some);
    }
    let mut cur = child_path.parent();
    while let Some(anc) = cur {
      if anc.exists() {
        canonicalize_under_canon_root(canon_parent, anc, true)?;
        return Ok(None);
      }
      if anc == canon_parent {
        return Ok(None);
      }
      cur = anc.parent();
    }
    Ok(None)
  }

  fn map_confine_err(sub_root: &str, err: ConfineError) -> WasmHostError {
    match err {
      ConfineError::Escapes => WasmHostError::CapabilityDenied(format!("access denied: fs_root {sub_root:?} symlink escapes workspace root")),
      other => WasmHostError::CapabilityDenied(format!("access denied: fs_root {sub_root:?}: {other:?}")),
    }
  }

  fn split_url_parent_leaf(url: &Url) -> Option<(Url, String)> {
    let trimmed = url.as_str().trim_end_matches('/');
    let slash = trimmed.rfind('/')?;
    if slash <= url.scheme().len() + 2 {
      return None;
    }
    let leaf = trimmed[slash + 1..].to_owned();
    let parent = Url::parse(&trimmed[..slash]).ok()?;
    Some((parent, leaf))
  }

  fn append_url_segments(base: &Url, segments: &[String], trailing_slash: bool) -> Result<Url, String> {
    let mut out = base.as_str().trim_end_matches('/').to_owned();
    for seg in segments {
      out.push('/');
      out.push_str(seg);
    }
    if trailing_slash && !out.ends_with('/') {
      out.push('/');
    }
    Url::parse(&out).map_err(|e| format!("failed to construct canonical target url: {e}"))
  }

  #[derive(Clone)]
  pub struct WasmFsScope {
    fs: Fs,
    root_url: Url,
    canonical_root: Arc<OnceCell<Url>>,
    parent_boundary: Option<Arc<Url>>,
  }

  impl WasmFsScope {
    pub fn new(fs: Fs, root_url: Url) -> Result<Self, WasmHostError> {
      Self::new_with_boundary(fs, root_url, None)
    }

    fn new_confined(fs: Fs, root_url: Url, pre_canon: Option<Url>, parent_boundary: Option<Arc<Url>>) -> Result<Self, WasmHostError> {
      let root_url = ensure_dir_url(root_url)?;
      let mut confined = fs;
      if let Some(ref boundary) = parent_boundary {
        confined = confined.with_intercept(FsIntercept::allow(boundary.as_str(), FsPermissionSet::ALL)).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
      }
      confined = confined.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
      let canonical_root = Arc::new(OnceCell::new_with(pre_canon));
      Ok(Self { fs: confined, root_url, canonical_root, parent_boundary })
    }

    fn new_with_boundary(fs: Fs, root_url: Url, parent_boundary: Option<Arc<Url>>) -> Result<Self, WasmHostError> {
      let root_url = ensure_dir_url(root_url)?;
      let (norm_root, pre_canon) = canonicalize_file_root_sync(&root_url)?;
      Self::new_confined(fs, norm_root, pre_canon, parent_boundary)
    }

    pub fn resolve_sandboxed(&self, vp: &str) -> Result<Url, String> {
      let resolved = resolve_path(vp.trim_start_matches('/'), Some(&self.root_url)).map_err(|e| format!("invalid virtual path {vp:?}: {e}"))?;
      assert_location(&resolved).map_err(|e| format!("invalid virtual location {vp:?}: {e}"))?;
      if !resolved.as_str().starts_with(self.root_url.as_str()) {
        return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
      }
      Ok(resolved)
    }

    pub async fn canonical_root_url(&self) -> Result<&Url, String> {
      self
        .canonical_root
        .get_or_try_init(|| async {
          let resolved = self.fs.realpath(self.root_url.clone()).await.map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?;
          if self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &resolved)) {
            return Err("access denied: sandbox root escapes parent workspace boundary".to_owned());
          }
          Ok(resolved)
        })
        .await
    }

    pub async fn resolve_canonical(&self, vp: &str) -> Result<Url, String> {
      let lexical = self.resolve_sandboxed(vp)?;
      let canon_root = self.canonical_root_url().await.map_err(|_| format!("access denied: virtual path {vp:?} escapes sandbox root"))?;
      let canon_target = self.fs.realpath(lexical).await.map_err(|e| format!("access denied: failed to resolve virtual path {vp:?}: {}", e.code))?;
      if !url_within(canon_root, &canon_target) || self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &canon_target)) {
        return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
      }
      Ok(canon_target)
    }

    async fn resolve_parent_canonical_checked(&self, vp: &str, action: &str) -> Result<Url, (Option<FsErrorCode>, String)> {
      let lexical = self.resolve_sandboxed(vp).map_err(|e| (None, e))?;
      let root_trimmed = self.root_url.as_str().trim_end_matches('/');
      if lexical.as_str().trim_end_matches('/') == root_trimmed {
        return Err((None, format!("access denied: cannot {action} sandbox root")));
      }
      let Some((parent, leaf)) = split_url_parent_leaf(&lexical) else {
        return Err((None, format!("access denied: virtual path {vp:?} escapes sandbox root")));
      };
      if leaf.is_empty() || !url_within(&self.root_url, &parent) {
        return Err((None, format!("access denied: virtual path {vp:?} escapes sandbox root")));
      }
      let canon_root = self.canonical_root_url().await.map_err(|_| (None, format!("access denied: virtual path {vp:?} escapes sandbox root")))?;
      let canon_parent = self.fs.realpath(parent).await.map_err(|e| (Some(e.code), format!("access denied: failed to resolve parent of virtual path {vp:?}: {}", e.code)))?;
      if !url_within(canon_root, &canon_parent) || self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &canon_parent)) {
        return Err((None, format!("access denied: virtual path {vp:?} escapes sandbox root")));
      }
      let target = append_url_segments(&canon_parent, &[leaf], false).map_err(|e| (None, e))?;
      if !url_within(canon_root, &target) || self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &target)) {
        return Err((None, format!("access denied: virtual path {vp:?} escapes sandbox root")));
      }
      if target.as_str().trim_end_matches('/') == canon_root.as_str().trim_end_matches('/') {
        return Err((None, format!("access denied: cannot {action} sandbox root")));
      }
      Ok(target)
    }

    pub async fn resolve_parent_canonical(&self, vp: &str) -> Result<Url, String> {
      self.resolve_parent_canonical_checked(vp, "operate on").await.map_err(|(_, e)| e)
    }

    pub async fn resolve_canonical_for_write(&self, vp: &str) -> Result<Url, String> {
      let lexical = self.resolve_sandboxed(vp)?;
      if self.root_url.scheme() != "file" {
        if self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &lexical)) {
          return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
        }
        return Ok(lexical);
      }
      let canon_root = match self.canonical_root_url().await {
        Ok(r) => r.clone(),
        Err(_) => match self.fs.realpath(self.root_url.clone()).await {
          Err(e) if e.code == FsErrorCode::NotFound => {
            if self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &lexical)) {
              return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
            }
            return Ok(lexical);
          }
          _ => return Err(format!("access denied: virtual path {vp:?} escapes sandbox root")),
        },
      };
      let trailing = lexical.as_str().ends_with('/');
      let root_trimmed = self.root_url.as_str().trim_end_matches('/');
      let mut cur = lexical;
      let mut suffix = Vec::new();
      loop {
        match self.fs.realpath(cur.clone()).await {
          Ok(resolved) => {
            if !url_within(&canon_root, &resolved) || self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &resolved)) {
              return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
            }
            suffix.reverse();
            let target = if suffix.is_empty() { resolved } else { append_url_segments(&resolved, &suffix, trailing)? };
            if !url_within(&canon_root, &target) || self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &target)) {
              return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
            }
            return Ok(target);
          }
          Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => {
            if cur.as_str().trim_end_matches('/') == root_trimmed {
              suffix.reverse();
              return if suffix.is_empty() { Ok(canon_root) } else { append_url_segments(&canon_root, &suffix, trailing) };
            }
            let Some((parent, leaf)) = split_url_parent_leaf(&cur) else {
              return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
            };
            if !url_within(&self.root_url, &parent) {
              return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
            }
            suffix.push(leaf);
            cur = parent;
          }
          Err(e) => return Err(format!("access denied: virtual path {vp:?} escapes sandbox root ({})", e.code)),
        }
      }
    }

    fn validate_sub_root(&self, sub_root: &str) -> Result<Option<(String, Url)>, WasmHostError> {
      let valid = cordis_package_wasm::loader::validate_fs_root(sub_root)?;
      if valid == "." || valid == "./" {
        return Ok(None);
      }
      let deny = WasmHostError::CapabilityDenied;
      let resolved = resolve_path(valid.as_str(), Some(&self.root_url)).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
      assert_location(&resolved).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
      if !resolved.as_str().starts_with(self.root_url.as_str()) {
        return Err(deny(format!("access denied: fs_root {sub_root:?} escapes workspace root")));
      }
      Ok(Some((valid, resolved)))
    }

    pub async fn sub_scope_async(&self, sub_root: &str) -> Result<Self, WasmHostError> {
      let Some((valid, resolved)) = self.validate_sub_root(sub_root)? else {
        return Ok(self.clone());
      };
      let deny = WasmHostError::CapabilityDenied;
      if self.root_url.scheme() != "file" {
        return Self::new_confined(self.fs.clone(), resolved, None, self.parent_boundary.clone());
      }
      let canon_parent_url = ensure_dir_url(self.canonical_root_url().await.map_err(deny)?.clone())?;
      let canon_parent = canon_parent_url.to_file_path().map_err(|()| deny(format!("invalid workspace file path for fs_root {sub_root:?}")))?;
      let resolved_under_canon = ensure_dir_url(resolve_path(valid.as_str(), Some(&canon_parent_url)).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?)?;
      let child_path = resolved_under_canon.to_file_path().map_err(|()| deny(format!("invalid target file path for fs_root {sub_root:?}")))?;
      let canon_child = tokio::task::spawn_blocking(move || verify_child_path_confined(&canon_parent, &child_path))
        .await
        .map_err(|e| deny(format!("failed to resolve fs_root {sub_root:?}: {e}")))?
        .map_err(|e| map_confine_err(sub_root, e))?;
      let parent_boundary = Some(self.parent_boundary.clone().unwrap_or_else(|| Arc::new(canon_parent_url)));
      if let Some(canon_child_path) = canon_child {
        let canon_child_url = Url::from_directory_path(&canon_child_path).map_err(|()| deny("failed to encode canonical fs_root".into()))?;
        Self::new_confined(self.fs.clone(), canon_child_url.clone(), Some(canon_child_url), parent_boundary)
      } else {
        Self::new_confined(self.fs.clone(), resolved_under_canon, None, parent_boundary)
      }
    }

    pub fn fs(&self) -> &Fs {
      &self.fs
    }
  }

  fn map_entry(e: ReaddirEntry) -> FsDirEntry {
    let entry_type = match e.entry_type() {
      cordis_fs::EntryType::File => cordis_package_wasm::FsEntryType::File,
      cordis_fs::EntryType::Directory => cordis_package_wasm::FsEntryType::Directory,
      cordis_fs::EntryType::Symlink => cordis_package_wasm::FsEntryType::Symlink,
      cordis_fs::EntryType::Other => cordis_package_wasm::FsEntryType::Other,
    };
    FsDirEntry { name: e.name(), entry_type }
  }

  pub fn fs_rpc_service(base_scope: WasmFsScope) -> WasmRpcService {
    fs_rpc_service_with_max_dir_entries(base_scope, DEFAULT_MAX_READ_DIR_ENTRIES)
  }

  pub fn fs_rpc_service_with_max_dir_entries(base_scope: WasmFsScope, max_dir_entries: usize) -> WasmRpcService {
    let base_scope = Arc::new(base_scope);
    let scope_cache: Arc<RwLock<HashMap<String, Arc<WasmFsScope>>>> = Arc::new(RwLock::new(HashMap::new()));
    WasmRpcService::new_with_context(SERVICE_FS, move |caller, method, payload| {
      let fs_root = caller.fs_root().map(str::to_owned);
      let is_host = caller.is_host();
      let denial = (fs_root.is_none() && !is_host).then(|| format_capability_denial_with_source(caller.plugin_name(), "filesystem", method, "fs_root", caller.capability_source()));
      let max_bytes = caller.max_payload_bytes();
      let method = method.to_owned();
      let base_scope = Arc::clone(&base_scope);
      let scope_cache = Arc::clone(&scope_cache);
      Box::pin(async move {
        let scope: Arc<WasmFsScope> = match fs_root {
          Some(sub) => {
            let valid = cordis_package_wasm::loader::validate_fs_root(&sub).map_err(|e| e.to_string())?;
            if valid == "." || valid == "./" {
              base_scope
            } else if let Some(cached) = read(&scope_cache).get(&valid).cloned() {
              cached
            } else {
              let resolved = Arc::new(base_scope.sub_scope_async(&sub).await.map_err(|e| e.to_string())?);
              let mut guard = write(&scope_cache);
              if guard.len() < MAX_CACHED_SUB_SCOPES { Arc::clone(guard.entry(valid).or_insert_with(|| Arc::clone(&resolved))) } else { resolved }
            }
          }
          None if is_host => base_scope,
          None => return Err(denial.unwrap_or_else(|| "access denied: missing fs_root capability".to_owned())),
        };
        match method.as_str() {
          "read_file" => {
            let req: FsReadFileRequest = decode_rpc(&payload)?;
            let url = scope.resolve_canonical(&req.path).await?;
            let mut stream = scope.fs().file(url).map_err(|e| e.to_string())?.stream(None).map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            while let Some(chunk) = stream.next().await {
              let chunk = chunk.map_err(|e| e.to_string())?;
              if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(format!("file exceeds maximum allowed payload size ({max_bytes} bytes)"));
              }
              buf.extend_from_slice(&chunk);
            }
            encode_rpc(&FsReadFileResponse { data: buf })
          }
          "write_file" => {
            let req: FsWriteFileRequest = decode_rpc(&payload)?;
            if req.data.len() > max_bytes {
              return Err(format!("write payload ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.data.len()));
            }
            let url = scope.resolve_canonical_for_write(&req.path).await?;
            scope.fs().write_file(url, WriteSource::Bytes(req.data), WriteOptions::default()).await.map_err(|e| e.to_string())?;
            encode_rpc(&())
          }
          "stat" => {
            let req: FsStatRequest = decode_rpc(&payload)?;
            let url = scope.resolve_canonical(&req.path).await?;
            let st = scope.fs().stat(url, StatOptions::default()).await.map_err(|e| e.to_string())?;
            encode_rpc(&st)
          }
          "read_dir" => {
            let req: FsReadDirRequest = decode_rpc(&payload)?;
            let url = scope.resolve_canonical(&req.path).await?;
            let raw_entries = scope.fs().readdir(url).await.map_err(|e| e.to_string())?;
            if raw_entries.len() > max_dir_entries {
              return Err(format!("directory listing ({} entries) exceeds maximum allowed ({max_dir_entries} entries)", raw_entries.len()));
            }
            let mut entries = Vec::with_capacity(raw_entries.len());
            let mut used_bytes = 0usize;
            for entry in raw_entries {
              let mapped = map_entry(entry);
              let entry_bytes = mapped.name.len().saturating_add(4);
              used_bytes = used_bytes.checked_add(entry_bytes).ok_or_else(|| format!("directory listing payload exceeds maximum allowed ({max_bytes} bytes)"))?;
              if used_bytes > max_bytes {
                return Err(format!("directory listing payload ({used_bytes} bytes) exceeds maximum allowed ({max_bytes} bytes)"));
              }
              entries.push(mapped);
            }
            let encoded = encode_rpc(&FsReadDirResponse { entries })?;
            if encoded.len() > max_bytes {
              return Err(format!("directory listing payload ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", encoded.len()));
            }
            Ok(encoded)
          }
          "mkdir" => {
            let req: FsMkdirRequest = decode_rpc(&payload)?;
            let url = scope.resolve_canonical_for_write(&req.path).await?;
            scope.fs().mkdir(url, MkdirOptions { recursive: req.recursive }).await.map_err(|e| e.to_string())?;
            encode_rpc(&())
          }
          "remove" => {
            let req: FsRemoveRequest = decode_rpc(&payload)?;
            let url = match scope.resolve_parent_canonical_checked(&req.path, "remove").await {
              Ok(u) => u,
              Err((Some(FsErrorCode::NotFound | FsErrorCode::NotADirectory), _)) if req.force => return encode_rpc(&()),
              Err((_, e)) => return Err(e),
            };
            match scope.fs().remove(url, RemoveOptions { recursive: req.recursive, force: req.force }).await {
              Ok(()) => {}
              Err(e) if req.force && matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => {}
              Err(e) => return Err(e.to_string()),
            }
            encode_rpc(&())
          }
          "rename" => {
            let req: FsRenameRequest = decode_rpc(&payload)?;
            let from = scope.resolve_parent_canonical_checked(&req.from, "rename").await.map_err(|(_, e)| e)?;
            let to = scope.resolve_parent_canonical_checked(&req.to, "rename").await.map_err(|(_, e)| e)?;
            scope.fs().rename(from, to).await.map_err(|e| e.to_string())?;
            encode_rpc(&())
          }
          other => Err(format!("unknown fs method \"{other}\"")),
        }
      })
    })
  }
}

#[cfg(feature = "timer")]
pub mod timer {
  use crate::wasm_bridges::{decode_rpc, encode_rpc};
  use cordis_core::Context;
  use cordis_core::lock::lock;
  use cordis_package_wasm::{
    CancelTimerRequest, CancelTimerResponse, ConflictPolicy, GetNamedTimerResponse, ListNamedTimersResponse, NamedTimerInfo, NamedTimerKind, NamedTimerRequest, PauseNamedTimerResponse,
    ResumeNamedTimerResponse, SERVICE_TIMER, ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse, WasmEvent, WasmEventEnvelope, WasmRpcService,
  };
  use cordis_timer::{CronSchedule, TimerHandle, TimerService};
  use std::collections::BTreeMap;
  use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

  const ANON_CRON_PREFIX: &str = "__anon_cron_";
  const MAX_TIMER_DELAY_MS: u64 = 100 * 365 * 24 * 60 * 60 * 1_000;

  fn now_utc_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
  }

  fn validate_delay_ms(delay_ms: u64, min_ms: u64) -> Result<Duration, String> {
    if delay_ms < min_ms {
      return Err(format!("timer delay {delay_ms}ms is below minimum allowed {min_ms}ms"));
    }
    let delay = Duration::from_millis(delay_ms);
    if delay_ms > MAX_TIMER_DELAY_MS || Instant::now().checked_add(delay).is_none() {
      return Err(format!("timer delay {delay_ms}ms exceeds maximum allowed {MAX_TIMER_DELAY_MS}ms"));
    }
    Ok(delay)
  }

  #[derive(Default)]
  struct NamedMetrics {
    next_run_utc_ms: Option<i64>,
    last_run_utc_ms: Option<i64>,
    run_count: u64,
    skipped_count: u64,
    running: bool,
  }

  struct NamedEntry {
    timer_id: u64,
    owner: Option<u64>,
    kind: NamedTimerKind,
    paused: Arc<AtomicBool>,
    metrics: Arc<Mutex<NamedMetrics>>,
  }

  impl NamedEntry {
    fn to_info(&self, name: &str) -> NamedTimerInfo {
      let m = lock(&self.metrics);
      NamedTimerInfo {
        name: name.to_owned(),
        timer_id: self.timer_id,
        kind: self.kind.clone(),
        next_run_utc_ms: m.next_run_utc_ms,
        paused: self.paused.load(Ordering::Acquire),
        last_run_utc_ms: m.last_run_utc_ms,
        run_count: m.run_count,
        skipped_count: m.skipped_count,
        running: m.running,
      }
    }
  }

  struct TimerEntry {
    name: Option<String>,
    handle: TimerHandle,
    timeout_phase: Option<Arc<AtomicU8>>,
  }

  #[derive(Default)]
  struct TimerBridgeState {
    handles: super::OwnedBridgeTable<TimerEntry>,
    named: BTreeMap<String, NamedEntry>,
  }

  impl TimerBridgeState {
    fn insert_handle(&mut self, id: u64, owner: Option<u64>, name: Option<String>, handle: TimerHandle, timeout_phase: Option<Arc<AtomicU8>>) {
      self.handles.insert(id, owner, TimerEntry { name, handle, timeout_phase });
    }

    fn remove_handle(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<TimerEntry>> {
      let entry = self.handles.remove(id)?;
      if let Some(ref name) = entry.value.name
        && self.named.get(name).is_some_and(|n| n.timer_id == id)
      {
        self.named.remove(name);
      }
      Some(entry)
    }
  }

  const PHASE_REGISTERING: u8 = 0;
  const PHASE_REGISTERED: u8 = 1;
  const PHASE_DROPPED_EARLY: u8 = 2;
  const PHASE_SUPPRESSED: u8 = 3;

  struct TimeoutCleanupGuard {
    state: Arc<Mutex<TimerBridgeState>>,
    id: u64,
    phase: Arc<AtomicU8>,
  }

  impl Drop for TimeoutCleanupGuard {
    fn drop(&mut self) {
      if self.phase.compare_exchange(PHASE_REGISTERING, PHASE_DROPPED_EARLY, Ordering::AcqRel, Ordering::Acquire).is_err() && self.phase.load(Ordering::Acquire) == PHASE_REGISTERED {
        let removed = lock(&self.state).remove_handle(self.id);
        if let Some(entry) = removed {
          let _ = entry.into_value_and_detach();
        }
      }
    }
  }

  fn register_timer_cleanup(ctx: Option<&Context>, state: &Arc<Mutex<TimerBridgeState>>, id: u64) -> Result<(), String> {
    super::register_bridge_cleanup(ctx, state, id, "timer:handle", "timer", |g| &mut g.handles, TimerBridgeState::remove_handle, |e| e.handle.dispose())
  }

  fn emit_wasm_event(root: &Context, ev: &str, data: &Arc<[u8]>) {
    let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.to_owned(), payload: Arc::clone(data), hops: 1 });
  }

  pub fn timer_rpc_service(root_ctx: Context) -> WasmRpcService {
    let svc = TimerService::for_context(&root_ctx);
    let state: Arc<Mutex<TimerBridgeState>> = Arc::new(Mutex::new(TimerBridgeState::default()));
    let next_id = Arc::new(AtomicU64::new(1));

    WasmRpcService::new_sync_with_context(SERVICE_TIMER, move |caller, method, payload| match method {
      "schedule" => {
        let req: ScheduleTimerRequest = decode_rpc(&payload)?;
        caller.check_event_capability(&req.event_name)?;
        let delay = validate_delay_ms(req.delay_ms, caller.min_timer_interval_ms())?;
        let mut g = lock(&state);
        if g.handles.count(caller.owner_id()) >= caller.max_active_timers() {
          return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
        }
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let root = root_ctx.root();
        let ev = req.event_name;
        let data: Arc<[u8]> = req.payload.into();
        let (h, timeout_phase) = if req.repeat {
          let h = svc.every(delay, move || {
            let (root, ev, data) = (root.clone(), ev.clone(), Arc::clone(&data));
            async move { emit_wasm_event(&root, &ev, &data) }
          });
          (h, None)
        } else {
          let phase = Arc::new(AtomicU8::new(PHASE_REGISTERING));
          let cleanup = TimeoutCleanupGuard { state: Arc::clone(&state), id, phase: Arc::clone(&phase) };
          let h = svc.after(delay, async move {
            drop(cleanup);
            emit_wasm_event(&root, &ev, &data);
          });
          (h, Some(phase))
        };
        let inserted = timeout_phase.as_ref().is_none_or(|p| p.compare_exchange(PHASE_REGISTERING, PHASE_REGISTERED, Ordering::AcqRel, Ordering::Acquire).is_ok());
        if inserted {
          g.insert_handle(id, caller.owner_id(), None, h, timeout_phase);
        }
        drop(g);
        if inserted {
          register_timer_cleanup(caller.ctx(), &state, id)?;
        }
        encode_rpc(&ScheduleTimerResponse { timer_id: id })
      }
      "cancel" => {
        let req: CancelTimerRequest = decode_rpc(&payload)?;
        let removed = {
          let mut g = lock(&state);
          if g.handles.is_accessible_by(req.timer_id, caller.is_host(), caller.owner_id()) { g.remove_handle(req.timer_id) } else { None }
        };
        let cancelled = if let Some(entry) = removed {
          let val = entry.into_value_and_detach();
          val.handle.dispose();
          true
        } else {
          false
        };
        encode_rpc(&CancelTimerResponse { cancelled })
      }
      "schedule_cron" => {
        let req: ScheduleCronRequest = decode_rpc(&payload)?;
        caller.check_event_capability(&req.event_name)?;
        let sched = CronSchedule::parse_with_offset(&req.expression, req.utc_offset_secs).map_err(|e| e.to_string())?;
        let mut g = lock(&state);
        if g.handles.count(caller.owner_id()) >= caller.max_active_timers() {
          return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
        }
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let root = root_ctx.root();
        let ev = req.event_name;
        let data: Arc<[u8]> = req.payload.into();
        let h = svc.cron(sched, move || {
          let (root, ev, data) = (root.clone(), ev.clone(), Arc::clone(&data));
          async move { emit_wasm_event(&root, &ev, &data) }
        });
        g.insert_handle(id, caller.owner_id(), None, h, None);
        drop(g);
        register_timer_cleanup(caller.ctx(), &state, id)?;
        encode_rpc(&ScheduleTimerResponse { timer_id: id })
      }
      "schedule_named" => {
        let req: ScheduleNamedTimerRequest = decode_rpc(&payload)?;
        caller.check_event_capability(&req.event_name)?;
        if req.name.is_empty() {
          return Err("timer name must not be empty".to_owned());
        }
        if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
          return Err(format!("access denied: timer name {:?} is reserved", req.name));
        }
        let policy = req.policy;
        let validated_kind = match &req.kind {
          NamedTimerKind::Timeout { delay_ms } => (Some(validate_delay_ms(*delay_ms, caller.min_timer_interval_ms())?), None, false),
          NamedTimerKind::Interval { delay_ms } => (Some(validate_delay_ms(*delay_ms, caller.min_timer_interval_ms())?), None, true),
          NamedTimerKind::Cron { expression, utc_offset_secs } => (None, Some(CronSchedule::parse_with_offset(expression, *utc_offset_secs).map_err(|e| e.to_string())?), false),
        };
        let mut g = lock(&state);
        let existing = g.named.get(&req.name).map(|e| (e.owner, e.timer_id));
        if let Some((existing_owner, _)) = existing {
          if !caller.is_host() && existing_owner != caller.owner_id() {
            return Err(format!("access denied: named timer {:?} is owned by another caller", req.name));
          }
          if matches!(policy, ConflictPolicy::Reject) {
            return Err(format!("named timer '{}' already exists", req.name));
          }
        }
        let replacing_own = existing.is_some_and(|(o, _)| o == caller.owner_id());
        if !replacing_own && g.handles.count(caller.owner_id()) >= caller.max_active_timers() {
          return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
        }
        if let Some((_, old_id)) = existing
          && let Some(p) = g.handles.get(old_id).and_then(|e| e.timeout_phase.clone())
        {
          p.store(PHASE_SUPPRESSED, Ordering::Release);
        }
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let root = root_ctx.root();
        let ev = req.event_name;
        let data: Arc<[u8]> = req.payload.into();
        let name = req.name;
        let paused = Arc::new(AtomicBool::new(false));
        let next_run = match &validated_kind {
          (Some(delay), None, _) => now_utc_ms().checked_add(delay.as_millis() as i64),
          (None, Some(sched), _) => sched.next_utc_millis_after(now_utc_ms()),
          _ => None,
        };
        let metrics = Arc::new(Mutex::new(NamedMetrics { next_run_utc_ms: next_run, ..NamedMetrics::default() }));
        let (handle, timeout_phase) = match validated_kind {
          (Some(delay), None, false) => {
            let phase = Arc::new(AtomicU8::new(PHASE_REGISTERING));
            let cleanup = TimeoutCleanupGuard { state: Arc::clone(&state), id, phase: Arc::clone(&phase) };
            let paused_c = Arc::clone(&paused);
            let h = svc.after(delay, async move {
              drop(cleanup);
              if !paused_c.load(Ordering::Acquire) {
                emit_wasm_event(&root, &ev, &data);
              }
            });
            (h, Some(phase))
          }
          (Some(delay), None, true) => {
            let paused_c = Arc::clone(&paused);
            let metrics_c = Arc::clone(&metrics);
            let delay_ms = delay.as_millis() as i64;
            let h = svc.every(delay, move || {
              let (root, ev, data, paused_c, metrics_c) = (root.clone(), ev.clone(), Arc::clone(&data), Arc::clone(&paused_c), Arc::clone(&metrics_c));
              async move {
                let now = now_utc_ms();
                if paused_c.load(Ordering::Acquire) {
                  let mut m = lock(&metrics_c);
                  m.skipped_count = m.skipped_count.saturating_add(1);
                  m.next_run_utc_ms = now.checked_add(delay_ms);
                  return;
                }
                lock(&metrics_c).running = true;
                emit_wasm_event(&root, &ev, &data);
                let mut m = lock(&metrics_c);
                m.running = false;
                m.run_count = m.run_count.saturating_add(1);
                m.last_run_utc_ms = Some(now);
                m.next_run_utc_ms = now_utc_ms().checked_add(delay_ms);
              }
            });
            (h, None)
          }
          (None, Some(sched), _) => {
            let paused_c = Arc::clone(&paused);
            let metrics_c = Arc::clone(&metrics);
            let sched_c = sched.clone();
            let h = svc.cron(sched, move || {
              let (root, ev, data, paused_c, metrics_c, sched_c) = (root.clone(), ev.clone(), Arc::clone(&data), Arc::clone(&paused_c), Arc::clone(&metrics_c), sched_c.clone());
              async move {
                let now = now_utc_ms();
                if paused_c.load(Ordering::Acquire) {
                  let mut m = lock(&metrics_c);
                  m.skipped_count = m.skipped_count.saturating_add(1);
                  m.next_run_utc_ms = sched_c.next_utc_millis_after(now);
                  return;
                }
                lock(&metrics_c).running = true;
                emit_wasm_event(&root, &ev, &data);
                let mut m = lock(&metrics_c);
                m.running = false;
                m.run_count = m.run_count.saturating_add(1);
                m.last_run_utc_ms = Some(now);
                m.next_run_utc_ms = sched_c.next_utc_millis_after(now_utc_ms());
              }
            });
            (h, None)
          }
          _ => unreachable!(),
        };
        let old_removed = existing.and_then(|(_, old_id)| g.remove_handle(old_id));
        let inserted = timeout_phase.as_ref().is_none_or(|p| p.compare_exchange(PHASE_REGISTERING, PHASE_REGISTERED, Ordering::AcqRel, Ordering::Acquire).is_ok());
        if inserted {
          g.insert_handle(id, caller.owner_id(), Some(name.clone()), handle, timeout_phase);
          g.named.insert(name, NamedEntry { timer_id: id, owner: caller.owner_id(), kind: req.kind, paused, metrics });
        }
        drop(g);
        if let Some(old) = old_removed {
          let val = old.into_value_and_detach();
          val.handle.dispose();
        }
        if inserted {
          register_timer_cleanup(caller.ctx(), &state, id)?;
        }
        encode_rpc(&ScheduleTimerResponse { timer_id: id })
      }
      "cancel_named" => {
        let req: NamedTimerRequest = decode_rpc(&payload)?;
        if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
          return encode_rpc(&CancelTimerResponse { cancelled: false });
        }
        let removed = {
          let mut g = lock(&state);
          match g.named.get(&req.name).map(|e| (e.owner, e.timer_id)) {
            Some((owner, id)) if caller.is_host() || owner == caller.owner_id() => g.remove_handle(id),
            _ => None,
          }
        };
        let cancelled = if let Some(old) = removed {
          let val = old.into_value_and_detach();
          val.handle.dispose();
          true
        } else {
          false
        };
        encode_rpc(&CancelTimerResponse { cancelled })
      }
      "pause_named" => {
        let req: NamedTimerRequest = decode_rpc(&payload)?;
        if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
          return encode_rpc(&PauseNamedTimerResponse { paused: false });
        }
        let g = lock(&state);
        let paused = g.named.get(&req.name).filter(|e| caller.is_host() || e.owner == caller.owner_id()).is_some_and(|e| !e.paused.swap(true, Ordering::AcqRel));
        encode_rpc(&PauseNamedTimerResponse { paused })
      }
      "resume_named" => {
        let req: NamedTimerRequest = decode_rpc(&payload)?;
        if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
          return encode_rpc(&ResumeNamedTimerResponse { resumed: false });
        }
        let g = lock(&state);
        let resumed = g.named.get(&req.name).filter(|e| caller.is_host() || e.owner == caller.owner_id()).is_some_and(|e| e.paused.swap(false, Ordering::AcqRel));
        encode_rpc(&ResumeNamedTimerResponse { resumed })
      }
      "get_named" => {
        let req: NamedTimerRequest = decode_rpc(&payload)?;
        if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
          return encode_rpc(&GetNamedTimerResponse { info: None });
        }
        let g = lock(&state);
        let info = g.named.get(&req.name).filter(|e| caller.is_host() || e.owner == caller.owner_id()).map(|e| e.to_info(&req.name));
        encode_rpc(&GetNamedTimerResponse { info })
      }
      "list_named" => {
        let g = lock(&state);
        let timers = g.named.iter().filter(|(_, e)| caller.is_host() || e.owner == caller.owner_id()).map(|(name, e)| e.to_info(name)).collect();
        encode_rpc(&ListNamedTimersResponse { timers })
      }
      other => Err(format!("unknown timer method \"{other}\"")),
    })
  }
}

#[cfg(feature = "ssr")]
pub mod ssr {
  use crate::wasm_bridges::{decode_rpc, encode_rpc};
  use cordis_core::lock::lock;
  #[cfg(feature = "template")]
  use cordis_package_wasm::RenderTemplateResponse;
  use cordis_package_wasm::{
    RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest, RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse, RenderTemplateRequest, SERVICE_SSR,
    SlotProviderSource, SsrFragmentBody, SsrHeadElement, SsrHtmlNode, UnregisterHeadHookRequest, UnregisterHeadHookResponse, UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
    WasmPluginHandleSlot, WasmRpcService,
  };
  use cordis_ssr::escape_text;
  use std::collections::{BTreeSet, HashMap};
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Arc, Mutex};

  pub const MAX_GLOBAL_HEAD_HOOKS: usize = 512;
  pub const MAX_GLOBAL_SLOT_PROVIDERS: usize = 512;
  pub const MAX_COLLECTED_HEAD_ELEMENTS: usize = 256;
  pub const MAX_COLLECTED_HEAD_BYTES: usize = 256 * 1024;

  fn head_element_bytes(el: &SsrHeadElement) -> usize {
    match el {
      SsrHeadElement::Meta { name, content } => name.len().saturating_add(content.len()),
      SsrHeadElement::Link { rel, href } => rel.len().saturating_add(href.len()),
      SsrHeadElement::Style(css) => css.len(),
    }
  }

  struct HeadHookEntry {
    priority: i32,
    event_name: String,
    handle_slot: Option<WasmPluginHandleSlot>,
  }

  struct SlotProviderEntry {
    priority: i32,
    slot_name: String,
    source: SlotProviderSource,
    handle_slot: Option<WasmPluginHandleSlot>,
  }

  #[derive(Default)]
  struct SsrInner {
    head_hooks: super::OwnedBridgeTable<HeadHookEntry>,
    head_order: BTreeSet<(i32, u64)>,
    slot_providers: super::OwnedBridgeTable<SlotProviderEntry>,
    slots_by_name: HashMap<String, BTreeSet<(i32, u64)>>,
  }

  impl SsrInner {
    fn insert_head_hook(&mut self, id: u64, owner: Option<u64>, entry: HeadHookEntry) {
      self.head_order.insert((entry.priority, id));
      self.head_hooks.insert(id, owner, entry);
    }

    fn remove_head_hook(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<HeadHookEntry>> {
      let entry = self.head_hooks.remove(id)?;
      self.head_order.remove(&(entry.value.priority, id));
      Some(entry)
    }

    fn insert_slot_provider(&mut self, id: u64, owner: Option<u64>, entry: SlotProviderEntry) {
      self.slots_by_name.entry(entry.slot_name.clone()).or_default().insert((entry.priority, id));
      self.slot_providers.insert(id, owner, entry);
    }

    fn remove_slot_provider(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<SlotProviderEntry>> {
      let entry = self.slot_providers.remove(id)?;
      if let Some(set) = self.slots_by_name.get_mut(&entry.value.slot_name) {
        set.remove(&(entry.value.priority, id));
        if set.is_empty() {
          self.slots_by_name.remove(&entry.value.slot_name);
        }
      }
      Some(entry)
    }
  }

  #[derive(Clone, Default)]
  pub struct SsrBridge {
    inner: Arc<Mutex<SsrInner>>,
    next_id: Arc<AtomicU64>,
  }

  impl SsrBridge {
    pub fn new() -> Self {
      Self { inner: Arc::default(), next_id: Arc::new(AtomicU64::new(1)) }
    }

    pub fn head_hook_count(&self) -> usize {
      lock(&self.inner).head_hooks.len()
    }

    pub fn slot_provider_count(&self) -> usize {
      lock(&self.inner).slot_providers.len()
    }

    pub fn render_head_elements(elements: &[SsrHeadElement]) -> String {
      cordis_ssr::render_head_elements(elements)
    }

    pub async fn collect_head_elements(&self, path: &str, title: &str) -> Vec<SsrHeadElement> {
      let hooks: Vec<(String, WasmPluginHandleSlot)> = {
        let g = lock(&self.inner);
        g.head_order
          .iter()
          .filter_map(|&(_, id)| {
            let h = g.head_hooks.get(id)?;
            h.handle_slot.clone().map(|s| (h.event_name.clone(), s))
          })
          .collect()
      };
      let mut out = Vec::new();
      let mut total_bytes = 0usize;
      'outer: for (ev, slot) in hooks {
        if out.len() >= MAX_COLLECTED_HEAD_ELEMENTS || total_bytes >= MAX_COLLECTED_HEAD_BYTES {
          break;
        }
        if let Some(handle) = slot.get()
          && let Ok(els) = handle.call_service_typed::<(&str, &str), Vec<SsrHeadElement>>(SERVICE_SSR, &ev, &(path, title)).await
        {
          for el in els {
            if out.len() >= MAX_COLLECTED_HEAD_ELEMENTS {
              break 'outer;
            }
            let next_bytes = total_bytes.saturating_add(head_element_bytes(&el));
            if next_bytes > MAX_COLLECTED_HEAD_BYTES {
              break 'outer;
            }
            total_bytes = next_bytes;
            out.push(el);
          }
        }
      }
      out
    }

    async fn render_slot_raw(&self, slot_name: &str, props: &[u8]) -> Option<String> {
      let providers: Vec<(SlotProviderSource, Option<WasmPluginHandleSlot>)> = {
        let g = lock(&self.inner);
        let order = g.slots_by_name.get(slot_name)?;
        order
          .iter()
          .filter_map(|&(_, id)| {
            let p = g.slot_providers.get(id)?;
            Some((p.source.clone(), p.handle_slot.clone()))
          })
          .collect()
      };
      for (source, slot) in providers {
        match source {
          SlotProviderSource::Text(text) => return Some(text),
          SlotProviderSource::Event(event_name) => {
            let Some(handle) = slot.and_then(|s| s.get()) else {
              continue;
            };
            if let Ok(text) = handle.call_service_typed::<(&str, &[u8]), String>(SERVICE_SSR, &event_name, &(slot_name, props)).await {
              return Some(text);
            }
          }
        }
      }
      None
    }

    pub async fn render_slot(&self, slot_name: &str, props: &[u8]) -> Option<String> {
      self.render_slot_raw(slot_name, props).await.map(|text| escape_text(&text).into_owned())
    }
  }

  pub fn ssr_rpc_service(bridge: SsrBridge) -> WasmRpcService {
    WasmRpcService::new_with_context(SERVICE_SSR, move |caller, method, payload| {
      let bridge = bridge.clone();
      let caller = caller.clone();
      let method = method.to_owned();
      Box::pin(async move {
        match method.as_str() {
          "register_head_hook" => {
            let req: RegisterHeadHookRequest = decode_rpc(&payload)?;
            let id = {
              let mut g = lock(&bridge.inner);
              if g.head_hooks.len() >= MAX_GLOBAL_HEAD_HOOKS {
                return Err(format!("global head hook limit exceeded (max {MAX_GLOBAL_HEAD_HOOKS})"));
              }
              if g.head_hooks.count(caller.owner_id()) >= caller.max_head_hooks_per_plugin() {
                return Err(format!("head hook limit exceeded (max {})", caller.max_head_hooks_per_plugin()));
              }
              let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
              g.insert_head_hook(id, caller.owner_id(), HeadHookEntry { priority: req.priority, event_name: req.event_name, handle_slot: caller.plugin_handle().cloned() });
              id
            };
            super::register_bridge_cleanup(caller.ctx(), &bridge.inner, id, "ssr:head-hook", "head hook", |g| &mut g.head_hooks, SsrInner::remove_head_hook, |_| {})?;
            encode_rpc(&RegisterHeadHookResponse { hook_id: id })
          }
          "unregister_head_hook" => {
            let req: UnregisterHeadHookRequest = decode_rpc(&payload)?;
            let removed = {
              let mut g = lock(&bridge.inner);
              if g.head_hooks.is_accessible_by(req.hook_id, caller.is_host(), caller.owner_id()) { g.remove_head_hook(req.hook_id) } else { None }
            };
            let was_removed = if let Some(entry) = removed {
              let _ = entry.into_value_and_detach();
              true
            } else {
              false
            };
            encode_rpc(&UnregisterHeadHookResponse { removed: was_removed })
          }
          "register_slot_provider" => {
            let req: RegisterSlotProviderRequest = decode_rpc(&payload)?;
            let id = {
              let mut g = lock(&bridge.inner);
              if g.slot_providers.len() >= MAX_GLOBAL_SLOT_PROVIDERS {
                return Err(format!("global slot provider limit exceeded (max {MAX_GLOBAL_SLOT_PROVIDERS})"));
              }
              if g.slot_providers.count(caller.owner_id()) >= caller.max_head_hooks_per_plugin() {
                return Err(format!("slot provider limit exceeded (max {})", caller.max_head_hooks_per_plugin()));
              }
              let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
              g.insert_slot_provider(id, caller.owner_id(), SlotProviderEntry { priority: req.priority, slot_name: req.slot_name, source: req.source, handle_slot: caller.plugin_handle().cloned() });
              id
            };
            super::register_bridge_cleanup(caller.ctx(), &bridge.inner, id, "ssr:slot-provider", "slot provider", |g| &mut g.slot_providers, SsrInner::remove_slot_provider, |_| {})?;
            encode_rpc(&RegisterSlotProviderResponse { slot_id: id })
          }
          "unregister_slot_provider" => {
            let req: UnregisterSlotProviderRequest = decode_rpc(&payload)?;
            let removed = {
              let mut g = lock(&bridge.inner);
              if g.slot_providers.is_accessible_by(req.slot_id, caller.is_host(), caller.owner_id()) { g.remove_slot_provider(req.slot_id) } else { None }
            };
            let was_removed = if let Some(entry) = removed {
              let _ = entry.into_value_and_detach();
              true
            } else {
              false
            };
            encode_rpc(&UnregisterSlotProviderResponse { removed: was_removed })
          }
          "render_fragment" => {
            let req: RenderFragmentRequest = decode_rpc(&payload)?;
            let body = match bridge.render_slot_raw(&req.fragment, &req.props).await {
              Some(text) => SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text(text)]),
              None => SsrFragmentBody::Text(req.path.clone()),
            };
            let head = bridge.collect_head_elements(&req.path, &req.fragment).await;
            encode_rpc(&RenderFragmentResponse { head, body })
          }
          "render_template" => {
            let req: RenderTemplateRequest = decode_rpc(&payload)?;
            #[cfg(feature = "template")]
            {
              let svc = caller.ctx().and_then(|c| c.get_service::<cordis_template::TemplateService>()).ok_or_else(|| "template service is not registered".to_owned())?;
              let props = if req.props.is_empty() { HashMap::new() } else { cordis_template::TemplateValue::from_postcard_map(&req.props).map_err(|e| e.to_string())? };
              let resp = svc.call(cordis_template::TemplateRequest { path: req.template_id, props }).map_err(|e| e.to_string())?;
              encode_rpc(&RenderTemplateResponse { html: resp.html })
            }
            #[cfg(not(feature = "template"))]
            {
              let _ = req;
              Err("template rendering is not enabled in this build".into())
            }
          }
          other => Err(format!("unknown ssr method \"{other}\"")),
        }
      })
    })
  }
}
