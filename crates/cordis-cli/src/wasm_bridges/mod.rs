//! Built-in host service `postcard` RPC adapters for WASM plugins (`cordis:plugin@1.0.0`).

#[cfg(any(feature = "server", feature = "http"))]
mod net;

#[cfg(feature = "http")]
pub use net::http::{WasmHttpPolicy, http_client_rpc_service_with_policy};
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

pub use fs::{WasmFsScope, fs_rpc_service};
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

#[cfg(any(feature = "server", feature = "http", feature = "timer"))]
#[derive(Default)]
struct OwnerCounts(HashMap<Option<u64>, usize>);

#[cfg(any(feature = "server", feature = "http", feature = "timer"))]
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
    FsDirEntry { name: e.name(), entry_type: e.entry_type() }
  }

  pub fn fs_rpc_service(base_scope: WasmFsScope) -> WasmRpcService {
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
            let entries: Vec<FsDirEntry> = scope.fs().readdir(url).await.map_err(|e| e.to_string())?.into_iter().map(map_entry).collect();
            encode_rpc(&FsReadDirResponse { entries })
          }
          "mkdir" => {
            let req: FsMkdirRequest = decode_rpc(&payload)?;
            let url = scope.resolve_canonical_for_write(&req.path).await?;
            scope.fs().mkdir(url, MkdirOptions { recursive: req.recursive }).await.map_err(|e| e.to_string())?;
            encode_rpc(&())
          }
          "remove" => {
            let req: FsRemoveRequest = decode_rpc(&payload)?;
            let url = scope.resolve_canonical(&req.path).await?;
            let canon_root = scope.canonical_root_url().await?;
            if url.as_str().trim_end_matches('/') == canon_root.as_str().trim_end_matches('/') {
              return Err("access denied: cannot remove sandbox root".into());
            }
            scope.fs().remove(url, RemoveOptions { recursive: req.recursive, force: req.force }).await.map_err(|e| e.to_string())?;
            encode_rpc(&())
          }
          "rename" => {
            let req: FsRenameRequest = decode_rpc(&payload)?;
            let from = scope.resolve_canonical(&req.from).await?;
            let canon_root = scope.canonical_root_url().await?;
            if from.as_str().trim_end_matches('/') == canon_root.as_str().trim_end_matches('/') {
              return Err("access denied: cannot rename sandbox root".into());
            }
            let to = scope.resolve_canonical_for_write(&req.to).await?;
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
  use cordis_core::lock::lock;
  use cordis_core::{Context, Disposable};
  use cordis_package_wasm::{
    CancelTimerRequest, CancelTimerResponse, ConflictPolicy as SdkConflictPolicy, GetNamedTimerResponse, ListNamedTimersResponse, NamedTimerInfo, NamedTimerKind, NamedTimerRequest,
    PauseNamedTimerResponse, ResumeNamedTimerResponse, SERVICE_TIMER, ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse, WasmEvent, WasmEventEnvelope,
    WasmRpcService,
  };
  use cordis_timer::{ConflictPolicy, CronSchedule, NamedTimerInfo as CoreNamedInfo, NamedTimerKind as CoreNamedKind, TimerHandle, TimerService};
  use std::collections::HashMap;
  use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::{Duration, Instant};

  const ANON_CRON_PREFIX: &str = "__anon_cron_";
  const MAX_TIMER_DELAY_MS: u64 = 100 * 365 * 24 * 60 * 60 * 1_000;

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

  struct TimerEntry {
    owner: Option<u64>,
    name: Option<String>,
    handle: TimerHandle,
    cleanup: Option<Disposable>,
    timeout_phase: Option<Arc<AtomicU8>>,
  }

  impl TimerEntry {
    fn detach_cleanup(&mut self) {
      super::dispose_cleanup(&mut self.cleanup);
    }
  }

  #[derive(Default)]
  struct TimerBridgeState {
    handles: HashMap<u64, TimerEntry>,
    named_ids: HashMap<String, (Option<u64>, u64)>,
    active_counts: super::OwnerCounts,
  }

  impl TimerBridgeState {
    fn insert_handle(&mut self, id: u64, owner: Option<u64>, name: Option<String>, handle: TimerHandle, timeout_phase: Option<Arc<AtomicU8>>) {
      self.handles.insert(id, TimerEntry { owner, name, handle, cleanup: None, timeout_phase });
      self.active_counts.inc(owner);
    }

    fn remove_handle(&mut self, id: u64) -> Option<TimerEntry> {
      let entry = self.handles.remove(&id)?;
      self.active_counts.dec(entry.owner);
      if let Some(ref name) = entry.name
        && self.named_ids.get(name).is_some_and(|(_, nid)| *nid == id)
      {
        self.named_ids.remove(name);
      }
      Some(entry)
    }
  }

  fn map_policy(p: SdkConflictPolicy) -> ConflictPolicy {
    match p {
      SdkConflictPolicy::Reject => ConflictPolicy::Reject,
      SdkConflictPolicy::Replace => ConflictPolicy::Replace,
    }
  }

  fn map_info(i: CoreNamedInfo, timer_id: u64) -> NamedTimerInfo {
    let kind = match i.kind {
      CoreNamedKind::Timeout { delay_ms } => NamedTimerKind::Timeout { delay_ms },
      CoreNamedKind::Interval { delay_ms } => NamedTimerKind::Interval { delay_ms },
      CoreNamedKind::Cron { expression, utc_offset_secs } => NamedTimerKind::Cron { expression, utc_offset_secs },
    };
    NamedTimerInfo {
      name: i.name,
      timer_id,
      kind,
      next_run_utc_ms: i.next_run_utc_ms,
      paused: i.paused,
      last_run_utc_ms: i.last_run_utc_ms,
      run_count: i.run_count,
      skipped_count: i.skipped_count,
      running: i.running,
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
        if let Some(mut entry) = removed {
          entry.detach_cleanup();
        }
      }
    }
  }

  fn register_timer_cleanup(ctx: Option<&Context>, state: &Arc<Mutex<TimerBridgeState>>, id: u64) -> Result<(), String> {
    if let Some(ctx) = ctx {
      let st = Arc::clone(state);
      match ctx.effect(
        move || {
          Ok(cordis_core::EffectOutput::sync(move || {
            let removed = lock(&st).remove_handle(id);
            if let Some(mut entry) = removed {
              let _ = entry.cleanup.take();
              entry.handle.dispose();
            }
            Ok(())
          }))
        },
        Some("timer:handle"),
      ) {
        Ok(disposable) => {
          let orphaned = {
            let mut g = lock(state);
            if let Some(entry) = g.handles.get_mut(&id) {
              entry.cleanup = Some(disposable);
              None
            } else {
              Some(disposable)
            }
          };
          if let Some(d) = orphaned {
            let _ = d.dispose_sync();
          }
        }
        Err(err) => {
          let removed = lock(state).remove_handle(id);
          if let Some(entry) = removed {
            entry.handle.dispose();
          }
          return Err(format!("failed to register timer cleanup on plugin fiber: {err}"));
        }
      }
    }
    Ok(())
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
        if g.active_counts.count(caller.owner_id()) >= caller.max_active_timers() {
          return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
        }
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let root = root_ctx.root();
        let ev = req.event_name;
        let data = req.payload;
        let (h, timeout_phase) = if req.repeat {
          let h = svc.interval_cb(delay, move || {
            let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.clone(), payload: data.clone(), hops: 1 });
          });
          (h, None)
        } else {
          let phase = Arc::new(AtomicU8::new(PHASE_REGISTERING));
          let cleanup = TimeoutCleanupGuard { state: Arc::clone(&state), id, phase: Arc::clone(&phase) };
          let h = svc.timeout_cb(delay, move || {
            drop(cleanup);
            let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev, payload: data, hops: 1 });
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
          if g.handles.get(&req.timer_id).is_some_and(|e| caller.is_host() || e.owner == caller.owner_id()) { g.remove_handle(req.timer_id) } else { None }
        };
        let cancelled = if let Some(mut entry) = removed {
          entry.handle.dispose();
          entry.detach_cleanup();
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
        if g.active_counts.count(caller.owner_id()) >= caller.max_active_timers() {
          return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
        }
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let root = root_ctx.root();
        let ev = req.event_name;
        let data = req.payload;
        let h = svc
          .named_cron_cb(format!("{ANON_CRON_PREFIX}{id}"), sched, ConflictPolicy::Replace, move || {
            let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.clone(), payload: data.clone(), hops: 1 });
          })
          .map_err(|e| e.to_string())?;
        g.insert_handle(id, caller.owner_id(), None, h, None);
        drop(g);
        register_timer_cleanup(caller.ctx(), &state, id)?;
        encode_rpc(&ScheduleTimerResponse { timer_id: id })
      }
      "schedule_named" => {
        let req: ScheduleNamedTimerRequest = decode_rpc(&payload)?;
        caller.check_event_capability(&req.event_name)?;
        if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
          return Err(format!("access denied: timer name {:?} is reserved", req.name));
        }
        let policy = map_policy(req.policy);
        let validated_kind = match req.kind {
          NamedTimerKind::Timeout { delay_ms } => (Some(validate_delay_ms(delay_ms, caller.min_timer_interval_ms())?), None, false),
          NamedTimerKind::Interval { delay_ms } => (Some(validate_delay_ms(delay_ms, caller.min_timer_interval_ms())?), None, true),
          NamedTimerKind::Cron { expression, utc_offset_secs } => (None, Some(CronSchedule::parse_with_offset(&expression, utc_offset_secs).map_err(|e| e.to_string())?), false),
        };
        let mut g = lock(&state);
        let existing = g.named_ids.get(&req.name).copied();
        if let Some((existing_owner, _)) = existing {
          if !caller.is_host() && existing_owner != caller.owner_id() {
            return Err(format!("access denied: named timer {:?} is owned by another caller", req.name));
          }
        } else if !caller.is_host() && svc.get_named_timer(&req.name).is_some() {
          return Err(format!("access denied: named timer {:?} is owned by another caller", req.name));
        }
        let replacing_own = existing.is_some_and(|(o, _)| o == caller.owner_id());
        if !replacing_own && g.active_counts.count(caller.owner_id()) >= caller.max_active_timers() {
          return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
        }
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let root = root_ctx.root();
        let ev = req.event_name;
        let data = req.payload;
        let name = req.name;
        let suppressed_phase = if matches!(policy, ConflictPolicy::Replace) { existing.and_then(|(_, old_id)| g.handles.get(&old_id).and_then(|e| e.timeout_phase.clone())) } else { None };
        if let Some(ref p) = suppressed_phase {
          p.store(PHASE_SUPPRESSED, Ordering::Release);
        }
        let (res, timeout_phase) = match validated_kind {
          (Some(delay), None, false) => {
            let phase = Arc::new(AtomicU8::new(PHASE_REGISTERING));
            let cleanup = TimeoutCleanupGuard { state: Arc::clone(&state), id, phase: Arc::clone(&phase) };
            let r = svc.named_timeout_cb(name.clone(), delay, policy, move || {
              drop(cleanup);
              let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev, payload: data, hops: 1 });
            });
            (r, Some(phase))
          }
          (Some(delay), None, true) => (
            svc.named_interval_cb(name.clone(), delay, policy, move || {
              let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.clone(), payload: data.clone(), hops: 1 });
            }),
            None,
          ),
          (None, Some(sched), _) => (
            svc.named_cron_cb(name.clone(), sched, policy, move || {
              let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.clone(), payload: data.clone(), hops: 1 });
            }),
            None,
          ),
          _ => unreachable!(),
        };
        let handle = match res {
          Ok(h) => h,
          Err(e) => {
            if let Some(ref p) = suppressed_phase {
              let _ = p.compare_exchange(PHASE_SUPPRESSED, PHASE_REGISTERED, Ordering::AcqRel, Ordering::Acquire);
            }
            return Err(e.to_string());
          }
        };
        let old_removed = existing.and_then(|(_, old_id)| g.remove_handle(old_id));
        let inserted = timeout_phase.as_ref().is_none_or(|p| p.compare_exchange(PHASE_REGISTERING, PHASE_REGISTERED, Ordering::AcqRel, Ordering::Acquire).is_ok());
        if inserted {
          g.insert_handle(id, caller.owner_id(), Some(name.clone()), handle, timeout_phase);
          g.named_ids.insert(name, (caller.owner_id(), id));
        }
        drop(g);
        if let Some(mut old) = old_removed {
          old.detach_cleanup();
          drop(old.handle);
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
        let (can_delete, removed) = {
          let mut g = lock(&state);
          match g.named_ids.get(&req.name).copied() {
            Some((owner, id)) if caller.is_host() || owner == caller.owner_id() => (true, g.remove_handle(id)),
            None if caller.is_host() => (true, None),
            _ => (false, None),
          }
        };
        if let Some(mut old) = removed {
          old.detach_cleanup();
          drop(old.handle);
        }
        let cancelled = can_delete && svc.delete_named_timer(&req.name);
        encode_rpc(&CancelTimerResponse { cancelled })
      }
      "pause_named" => {
        let req: NamedTimerRequest = decode_rpc(&payload)?;
        if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
          return encode_rpc(&PauseNamedTimerResponse { paused: false });
        }
        let allowed = {
          let g = lock(&state);
          caller.is_host() || g.named_ids.get(&req.name).is_some_and(|(o, _)| *o == caller.owner_id())
        };
        encode_rpc(&PauseNamedTimerResponse { paused: allowed && svc.pause_named_timer(&req.name) })
      }
      "resume_named" => {
        let req: NamedTimerRequest = decode_rpc(&payload)?;
        if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
          return encode_rpc(&ResumeNamedTimerResponse { resumed: false });
        }
        let allowed = {
          let g = lock(&state);
          caller.is_host() || g.named_ids.get(&req.name).is_some_and(|(o, _)| *o == caller.owner_id())
        };
        encode_rpc(&ResumeNamedTimerResponse { resumed: allowed && svc.resume_named_timer(&req.name) })
      }
      "get_named" => {
        let req: NamedTimerRequest = decode_rpc(&payload)?;
        if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
          return encode_rpc(&GetNamedTimerResponse { info: None });
        }
        let g = lock(&state);
        let entry = g.named_ids.get(&req.name).copied();
        let allowed = caller.is_host() || entry.is_some_and(|(o, _)| o == caller.owner_id());
        let info = if allowed {
          let id = entry.map_or(0, |(_, id)| id);
          svc.get_named_timer(&req.name).map(|i| map_info(i, id))
        } else {
          None
        };
        encode_rpc(&GetNamedTimerResponse { info })
      }
      "list_named" => {
        let g = lock(&state);
        let timers = svc
          .list_named_timers()
          .into_iter()
          .filter(|i| !i.name.starts_with(ANON_CRON_PREFIX))
          .filter_map(|i| {
            let entry = g.named_ids.get(&i.name).copied();
            if !caller.is_host() && !entry.is_some_and(|(o, _)| o == caller.owner_id()) {
              return None;
            }
            let id = entry.map_or(0, |(_, id)| id);
            Some(map_info(i, id))
          })
          .collect();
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
    SlotProviderSource, SsrFragmentBody, SsrHeadElement, UnregisterHeadHookRequest, UnregisterHeadHookResponse, UnregisterSlotProviderRequest, UnregisterSlotProviderResponse, WasmPluginHandleSlot,
    WasmRpcService,
  };
  use cordis_ssr::{escape_text, sanitize_url_attr, write_escaped_attr, write_escaped_style};
  use std::collections::HashMap;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Arc, Mutex};

  struct HeadHookEntry {
    owner_id: Option<u64>,
    priority: i32,
    event_name: String,
    handle_slot: Option<WasmPluginHandleSlot>,
    disposer: Option<cordis_core::Disposable>,
  }

  struct SlotProviderEntry {
    owner_id: Option<u64>,
    priority: i32,
    slot_name: String,
    source: SlotProviderSource,
    handle_slot: Option<WasmPluginHandleSlot>,
    disposer: Option<cordis_core::Disposable>,
  }

  #[derive(Default)]
  struct SsrInner {
    head_hooks: HashMap<u64, HeadHookEntry>,
    slot_providers: HashMap<u64, SlotProviderEntry>,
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
      let mut out = String::new();
      for el in elements {
        match el {
          SsrHeadElement::Meta { name, content } => {
            out.push_str("<meta name=\"");
            write_escaped_attr(name, &mut out);
            out.push_str("\" content=\"");
            write_escaped_attr(content, &mut out);
            out.push_str("\">");
          }
          SsrHeadElement::Link { rel, href } => {
            out.push_str("<link rel=\"");
            write_escaped_attr(rel, &mut out);
            out.push_str("\" href=\"");
            let safe_href = sanitize_url_attr(href);
            write_escaped_attr(&safe_href, &mut out);
            out.push_str("\">");
          }
          SsrHeadElement::Style(css) => {
            out.push_str("<style>");
            write_escaped_style(css, &mut out);
            out.push_str("</style>");
          }
        }
      }
      out
    }

    pub async fn collect_head_elements(&self, path: &str, title: &str) -> Vec<SsrHeadElement> {
      let mut hooks: Vec<(i32, u64, String, WasmPluginHandleSlot)> = {
        let g = lock(&self.inner);
        g.head_hooks.iter().filter_map(|(&id, h)| h.handle_slot.clone().map(|s| (h.priority, id, h.event_name.clone(), s))).collect()
      };
      hooks.sort_by_key(|&(priority, id, _, _)| (priority, id));
      let mut out = Vec::new();
      for (_, _, ev, slot) in hooks {
        if let Some(handle) = slot.get()
          && let Ok(els) = handle.call_service_typed::<(&str, &str), Vec<SsrHeadElement>>(SERVICE_SSR, &ev, &(path, title)).await
        {
          out.extend(els);
        }
      }
      out
    }

    pub async fn render_slot(&self, slot_name: &str, props: &[u8]) -> Option<String> {
      let mut providers: Vec<(i32, u64, SlotProviderSource, Option<WasmPluginHandleSlot>)> = {
        let g = lock(&self.inner);
        g.slot_providers.iter().filter(|(_, p)| p.slot_name == slot_name).map(|(&id, p)| (p.priority, id, p.source.clone(), p.handle_slot.clone())).collect()
      };
      providers.sort_by_key(|&(priority, id, _, _)| (priority, id));
      for (_, _, source, slot) in providers {
        match source {
          SlotProviderSource::Text(text) => return Some(escape_text(&text).into_owned()),
          SlotProviderSource::Event(event_name) => {
            let Some(handle) = slot.and_then(|s| s.get()) else {
              continue;
            };
            if let Ok(text) = handle.call_service_typed::<(&str, &[u8]), String>(SERVICE_SSR, &event_name, &(slot_name, props)).await {
              return Some(escape_text(&text).into_owned());
            }
          }
        }
      }
      None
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
              let owned = g.head_hooks.values().filter(|h| h.owner_id == caller.owner_id()).count();
              if owned >= caller.max_head_hooks_per_plugin() {
                return Err(format!("head hook limit exceeded (max {})", caller.max_head_hooks_per_plugin()));
              }
              let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
              g.head_hooks.insert(id, HeadHookEntry { owner_id: caller.owner_id(), priority: req.priority, event_name: req.event_name, handle_slot: caller.plugin_handle().cloned(), disposer: None });
              id
            };
            if let Some(ctx) = caller.ctx() {
              let inner = Arc::clone(&bridge.inner);
              match ctx.effect(
                move || {
                  Ok(cordis_core::EffectOutput::sync(move || {
                    let removed = lock(&inner).head_hooks.remove(&id);
                    if let Some(mut entry) = removed {
                      let _ = entry.disposer.take();
                    }
                    Ok(())
                  }))
                },
                Some("ssr:head-hook"),
              ) {
                Ok(disposable) => {
                  let orphaned = {
                    let mut g = lock(&bridge.inner);
                    if let Some(entry) = g.head_hooks.get_mut(&id) {
                      entry.disposer = Some(disposable);
                      None
                    } else {
                      Some(disposable)
                    }
                  };
                  if let Some(d) = orphaned {
                    let _ = d.dispose_sync();
                  }
                }
                Err(err) => {
                  lock(&bridge.inner).head_hooks.remove(&id);
                  return Err(format!("failed to register head hook cleanup on plugin fiber: {err}"));
                }
              }
            }
            encode_rpc(&RegisterHeadHookResponse { hook_id: id })
          }
          "unregister_head_hook" => {
            let req: UnregisterHeadHookRequest = decode_rpc(&payload)?;
            let removed = {
              let mut g = lock(&bridge.inner);
              if g.head_hooks.get(&req.hook_id).is_some_and(|h| caller.is_host() || h.owner_id == caller.owner_id()) { g.head_hooks.remove(&req.hook_id) } else { None }
            };
            let was_removed = if let Some(mut entry) = removed {
              super::dispose_cleanup(&mut entry.disposer);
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
              let owned = g.slot_providers.values().filter(|p| p.owner_id == caller.owner_id()).count();
              if owned >= caller.max_head_hooks_per_plugin() {
                return Err(format!("slot provider limit exceeded (max {})", caller.max_head_hooks_per_plugin()));
              }
              let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
              g.slot_providers.insert(
                id,
                SlotProviderEntry { owner_id: caller.owner_id(), priority: req.priority, slot_name: req.slot_name, source: req.source, handle_slot: caller.plugin_handle().cloned(), disposer: None },
              );
              id
            };
            if let Some(ctx) = caller.ctx() {
              let inner = Arc::clone(&bridge.inner);
              match ctx.effect(
                move || {
                  Ok(cordis_core::EffectOutput::sync(move || {
                    let removed = lock(&inner).slot_providers.remove(&id);
                    if let Some(mut entry) = removed {
                      let _ = entry.disposer.take();
                    }
                    Ok(())
                  }))
                },
                Some("ssr:slot-provider"),
              ) {
                Ok(disposable) => {
                  let orphaned = {
                    let mut g = lock(&bridge.inner);
                    if let Some(entry) = g.slot_providers.get_mut(&id) {
                      entry.disposer = Some(disposable);
                      None
                    } else {
                      Some(disposable)
                    }
                  };
                  if let Some(d) = orphaned {
                    let _ = d.dispose_sync();
                  }
                }
                Err(err) => {
                  lock(&bridge.inner).slot_providers.remove(&id);
                  return Err(format!("failed to register slot provider cleanup on plugin fiber: {err}"));
                }
              }
            }
            encode_rpc(&RegisterSlotProviderResponse { slot_id: id })
          }
          "unregister_slot_provider" => {
            let req: UnregisterSlotProviderRequest = decode_rpc(&payload)?;
            let removed = {
              let mut g = lock(&bridge.inner);
              if g.slot_providers.get(&req.slot_id).is_some_and(|p| caller.is_host() || p.owner_id == caller.owner_id()) { g.slot_providers.remove(&req.slot_id) } else { None }
            };
            let was_removed = if let Some(mut entry) = removed {
              super::dispose_cleanup(&mut entry.disposer);
              true
            } else {
              false
            };
            encode_rpc(&UnregisterSlotProviderResponse { removed: was_removed })
          }
          "render_fragment" => {
            let req: RenderFragmentRequest = decode_rpc(&payload)?;
            let body = match bridge.render_slot(&req.fragment, &req.props).await {
              Some(escaped) => SsrFragmentBody::Markup(escaped),
              None => SsrFragmentBody::Text(req.path.clone()),
            };
            let head = bridge.collect_head_elements(&req.path, &req.fragment).await;
            encode_rpc(&RenderFragmentResponse { head, body })
          }
          "render_template" => {
            let req: RenderTemplateRequest = decode_rpc(&payload)?;
            #[cfg(feature = "template")]
            {
              let svc = caller.ctx().and_then(|c| c.get_service::<cordis_template::TemplateService>()).map(|s| s.into_inner()).ok_or_else(|| "template service is not registered".to_owned())?;
              let props = if req.props.is_empty() { HashMap::new() } else { cordis_template::TemplateValue::from_postcard_map(&req.props).map_err(|e| e.to_string())? };
              let resp = svc.render(&req.template_id, &props).map_err(|e| e.to_string())?;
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
