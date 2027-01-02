mod engine;
mod ops;
use crate::{
  runtime::WasmRpcCallerContext,
  wire::services::kv::{KvCasResult, KvListKeysPageResponse, KvSetEntry, KvVersionedValue},
};
use cordis_core::lock::{lock, read, try_lock, try_write, write};
use cordis_integrity::{fxhash::FxHashMap, postcard_varint_len};
use std::{
  cmp::Reverse,
  collections::{BTreeSet, BinaryHeap},
  sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  sync::{Arc, Mutex, RwLock},
  time::{Duration, Instant},
};
const EXPIRY_HEAP_COMPACT_MIN: usize = 64;
const KV_SNAPSHOT_VERSION: u8 = 1;
pub(crate) const MAX_DURATION_MS: u64 = 100 * 365 * 24 * 60 * 60 * 1_000;
#[cfg_attr(not(feature = "bridges"), allow(unreachable_pub))]
pub const DEFAULT_MAX_KEYS_PER_STORE: usize = 10_000;
#[cfg_attr(not(feature = "bridges"), allow(unreachable_pub))]
pub const DEFAULT_MAX_TOTAL_KEYS: usize = 100_000;
#[cfg_attr(not(feature = "bridges"), allow(unreachable_pub))]
pub const DEFAULT_MAX_BYTES_PER_STORE: usize = 16 * 1024 * 1024;
#[cfg_attr(not(feature = "bridges"), allow(unreachable_pub))]
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
#[cfg_attr(not(feature = "bridges"), allow(unreachable_pub))]
pub const DEFAULT_MAX_BATCH_ITEMS: usize = 1_024;
const DEFAULT_MAX_CONCURRENT_BLOCKING_WRITES: usize = 32;
fn check_kv_val_len(len: usize, max: usize) -> Result<(), String> {
  if len > max { Err(format!("kv value ({len} bytes) exceeds maximum allowed ({max} bytes)")) } else { Ok(()) }
}
#[cfg(any(feature = "bridges", feature = "wasi-cloud"))]
pub(crate) enum KvOpError {
  AccessDenied(#[cfg(feature = "bridges")] String),
  Other(String),
}
#[cfg(any(feature = "bridges", feature = "wasi-cloud"))]
impl KvOpError {
  #[cfg(feature = "bridges")]
  pub(crate) fn into_message(self) -> String {
    match self {
      Self::AccessDenied(m) | Self::Other(m) => m,
    }
  }
}
struct KvEntry {
  value: Arc<[u8]>,
  expires_at: Option<Instant>,
  version: u64,
}
#[derive(Default)]
struct StoreBucket {
  entries: FxHashMap<Arc<str>, KvEntry>,
  sorted_keys: Option<Vec<Arc<str>>>,
  bytes: usize,
  live_ttl_entries: usize,
  expiry_heap: BinaryHeap<Reverse<(Instant, u64, Arc<str>)>>,
  next_version: u64,
}
#[derive(Default)]
struct BucketSlot {
  write_mu: Mutex<()>,
  data: RwLock<StoreBucket>,
}
#[derive(Default)]
struct StoreDir(FxHashMap<String, Arc<BucketSlot>>);
impl StoreDir {
  #[inline]
  fn get(&self, store: &str) -> Option<&Arc<BucketSlot>> {
    self.0.get(store)
  }
  fn snapshot(&self) -> Vec<Arc<BucketSlot>> {
    self.0.values().cloned().collect()
  }
  fn snapshot_named(&self) -> Vec<(String, Arc<BucketSlot>)> {
    self.0.iter().map(|(k, b)| (k.clone(), Arc::clone(b))).collect()
  }
  fn get_or_insert(&mut self, store: &str) -> Arc<BucketSlot> {
    if let Some(b) = self.0.get(store) {
      return Arc::clone(b);
    }
    let b = Arc::new(BucketSlot::default());
    self.0.insert(store.to_owned(), Arc::clone(&b));
    b
  }
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum KvBatchMutation {
  Put { key: String, value: Vec<u8>, expires_at_unix_ms: Option<u64>, version: u64 },
  Delete { key: String },
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum KvMutation {
  Put { store: String, key: String, value: Vec<u8>, expires_at_unix_ms: Option<u64>, version: u64 },
  Delete { store: String, key: String, next_version: Option<u64> },
  Batch { store: String, ops: Vec<KvBatchMutation> },
}
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub enum KvMutationRef<'a> {
  Put { store: &'a str, key: &'a str, value: &'a [u8], expires_at_unix_ms: Option<u64>, version: u64 },
  Delete { store: &'a str, key: &'a str, next_version: Option<u64> },
  Batch { store: &'a str, ops: &'a [KvBatchMutation] },
}
impl KvMutationRef<'_> {
  pub fn to_owned_mutation(&self) -> KvMutation {
    match *self {
      Self::Put { store, key, value, expires_at_unix_ms, version } => KvMutation::Put { store: store.to_owned(), key: key.to_owned(), value: value.to_vec(), expires_at_unix_ms, version },
      Self::Delete { store, key, next_version } => KvMutation::Delete { store: store.to_owned(), key: key.to_owned(), next_version },
      Self::Batch { store, ops } => KvMutation::Batch { store: store.to_owned(), ops: ops.to_vec() },
    }
  }
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KvLoadedEntry {
  pub store: String,
  pub key: String,
  pub value: Vec<u8>,
  pub expires_at_unix_ms: Option<u64>,
  pub version: u64,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KvLoadedState {
  pub entries: Vec<KvLoadedEntry>,
  pub store_versions: Vec<(String, u64)>,
}
pub trait KvBackend: Send + Sync + 'static {
  fn load(&self) -> Result<KvLoadedState, String> {
    Ok(KvLoadedState::default())
  }
  fn apply(&self, mutation: &KvMutation) -> Result<(), String>;
  fn apply_ref(&self, mutation: KvMutationRef<'_>) -> Result<(), String> {
    self.apply(&mutation.to_owned_mutation())
  }
  fn needs_compaction(&self) -> bool {
    false
  }
  fn try_begin_auto_compact(&self) -> bool {
    true
  }
  fn finish_auto_compact(&self) {}
  fn compact(&self, _state: &KvLoadedState) -> Result<(), String> {
    Ok(())
  }
  fn compact_live(&self, collect: &mut dyn FnMut() -> KvLoadedState) -> Result<(), String> {
    let state = collect();
    self.compact(&state)
  }
  fn compact_live_if_needed(&self, collect: &mut dyn FnMut() -> KvLoadedState) -> Result<(), String> {
    if !self.needs_compaction() {
      return Ok(());
    }
    self.compact_live(collect)
  }
}
#[derive(Default)]
struct KvBackends {
  default_backend: Option<Arc<dyn KvBackend>>,
  per_store: FxHashMap<String, Arc<dyn KvBackend>>,
}
#[repr(align(64))]
#[derive(Default)]
struct KvHotCounters {
  total_keys: AtomicUsize,
  total_bytes: AtomicUsize,
}
struct KvInner {
  hot: KvHotCounters,
  stores: RwLock<StoreDir>,
  backends: RwLock<KvBackends>,
  has_backends: AtomicBool,
  auto_compacting: AtomicBool,
  max_keys_per_store: AtomicUsize,
  max_total_keys: AtomicUsize,
  max_bytes_per_store: AtomicUsize,
  max_total_bytes: AtomicUsize,
  max_batch_items: AtomicUsize,
  clock_offset_ms: AtomicU64,
}
impl Default for KvInner {
  fn default() -> Self {
    Self {
      hot: KvHotCounters::default(),
      stores: RwLock::new(StoreDir::default()),
      backends: RwLock::new(KvBackends::default()),
      has_backends: AtomicBool::new(false),
      auto_compacting: AtomicBool::new(false),
      max_keys_per_store: AtomicUsize::new(DEFAULT_MAX_KEYS_PER_STORE),
      max_total_keys: AtomicUsize::new(DEFAULT_MAX_TOTAL_KEYS),
      max_bytes_per_store: AtomicUsize::new(DEFAULT_MAX_BYTES_PER_STORE),
      max_total_bytes: AtomicUsize::new(DEFAULT_MAX_TOTAL_BYTES),
      max_batch_items: AtomicUsize::new(DEFAULT_MAX_BATCH_ITEMS),
      clock_offset_ms: AtomicU64::new(0),
    }
  }
}
#[derive(Clone, Copy)]
enum GlobalReserveErr {
  KeysOverflow,
  KeysLimit(usize),
  BytesOverflow,
  BytesLimit { next_total: usize, max: usize },
}
type PutBucketResult = Result<Option<KvEntry>, Result<(GlobalReserveErr, Vec<u8>), String>>;
type WriteOutcome<T> = (T, Option<KvEntry>, Option<(usize, KvEntry)>);
type StagedSnapshotEntries<'a> = FxHashMap<&'a str, (&'a [u8], Option<Instant>)>;
struct PreparedPut {
  is_new_key: bool,
  old_bytes: usize,
  new_bytes: usize,
  version: u64,
  value: Vec<u8>,
  expires_at_unix_ms: Option<u64>,
}
struct BatchQuotaDelta {
  added_keys: usize,
  removed_keys: usize,
  net_add_keys: usize,
  old_bytes: usize,
  new_bytes: usize,
}
enum CasCheck {
  Conflict(Option<u64>),
  ZeroTtl { next_ver: u64, had_current: bool },
  Proceed,
}
#[derive(Clone)]
pub struct KvStore {
  inner: Arc<KvInner>,
  write_semaphore: Arc<tokio::sync::Semaphore>,
}
impl Default for KvStore {
  fn default() -> Self {
    Self { inner: Arc::new(KvInner::default()), write_semaphore: Arc::new(tokio::sync::Semaphore::new(DEFAULT_MAX_CONCURRENT_BLOCKING_WRITES)) }
  }
}
macro_rules! kv_limit_setters { ($($fn:ident => $field:ident),+ $(,)?) => { $(pub fn $fn(self, max: usize) -> Self { self.inner.$field.store(max, Ordering::Release); self })+ }; }
#[derive(Clone, Copy)]
struct KeyScanQuery<'a> {
  prefix: Option<&'a str>,
  cursor: Option<&'a str>,
  limit: Option<u32>,
  max_bytes: Option<usize>,
  paginated: bool,
}
#[derive(Clone, Copy)]
struct AtomicOpCtx<'a> {
  store: &'a str,
  key: &'a str,
  bucket: &'a Arc<BucketSlot>,
  backend: Option<&'a Arc<dyn KvBackend>>,
}
enum AtomicOpPlan<R, D> {
  Done(WriteOutcome<R>),
  BackendDelete { apply_delete: bool, next_version: Option<u64>, state: D },
  BackendPut { exp: Option<Instant>, prep: PreparedPut },
}
impl KvStore {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_backend(self, backend: Arc<dyn KvBackend>) -> Result<Self, String> {
    let loaded = backend.load()?;
    self.replay_loaded_state(loaded, None)?;
    write(&self.inner.backends).default_backend = Some(backend);
    self.inner.has_backends.store(true, Ordering::Release);
    Ok(self)
  }
  pub fn with_store_backend(self, store: impl Into<String>, backend: Arc<dyn KvBackend>) -> Result<Self, String> {
    let store = store.into();
    let loaded = backend.load()?;
    self.replay_loaded_state(loaded, Some(store.as_str()))?;
    write(&self.inner.backends).per_store.insert(store, backend);
    self.inner.has_backends.store(true, Ordering::Release);
    Ok(self)
  }
  pub fn compact(&self) -> Result<(), String> {
    if !self.inner.has_backends.load(Ordering::Acquire) {
      return Ok(());
    }
    let backends = {
      let g = read(&self.inner.backends);
      let mut unique: Vec<Arc<dyn KvBackend>> = Vec::new();
      if let Some(ref be) = g.default_backend {
        unique.push(Arc::clone(be));
      }
      for be in g.per_store.values() {
        if !unique.iter().any(|existing| Arc::ptr_eq(existing, be)) {
          unique.push(Arc::clone(be));
        }
      }
      unique
    };
    for be in backends {
      self.compact_backend(&be)?;
    }
    Ok(())
  }
  pub fn with_max_concurrent_writes(mut self, max: usize) -> Self {
    self.write_semaphore = Arc::new(tokio::sync::Semaphore::new(max.max(1)));
    self
  }
  #[cfg(any(feature = "bridges", feature = "wasi-cloud"))]
  pub(crate) fn has_backend_for(&self, store: &str) -> bool {
    self.inner.backend_for(store).is_some()
  }
  #[cfg(any(feature = "bridges", feature = "wasi-cloud"))]
  pub(crate) async fn run_blocking_write<T: Send + 'static>(&self, op: impl FnOnce(KvStore) -> Result<T, String> + Send + 'static) -> Result<T, String> {
    let permit = self.write_semaphore.clone().acquire_owned().await.map_err(|_| "kv write semaphore closed".to_owned())?;
    let store = self.clone();
    tokio::task::spawn_blocking(move || {
      let _permit = permit;
      op(store)
    })
    .await
    .map_err(|e| format!("kv blocking write task failed: {e}"))?
  }
  #[cfg(any(feature = "bridges", feature = "wasi-cloud"))]
  pub(crate) fn check_caller_store(caller: &WasmRpcCallerContext, store: &str) -> Result<(), KvOpError> {
    #[cfg(feature = "bridges")]
    {
      caller.check_kv_store(store).map_err(KvOpError::AccessDenied)
    }
    #[cfg(not(feature = "bridges"))]
    {
      caller.check_kv_store(store).map_err(|_| KvOpError::AccessDenied())
    }
  }
  #[cfg(any(feature = "bridges", feature = "wasi-cloud"))]
  pub(crate) fn check_caller_value_len(caller: &WasmRpcCallerContext, len: usize) -> Result<(), KvOpError> {
    check_kv_val_len(len, caller.max_payload_bytes()).map_err(KvOpError::Other)
  }
  #[cfg(any(feature = "bridges", feature = "wasi-cloud"))]
  pub(crate) fn validated_get_many(&self, caller: &WasmRpcCallerContext, store: &str, keys: &[String]) -> Result<Vec<Option<Arc<[u8]>>>, KvOpError> {
    Self::check_caller_store(caller, store)?;
    self.get_many_bounded(store, keys, caller.max_payload_bytes()).map_err(KvOpError::Other)
  }
  #[cfg(any(feature = "bridges", feature = "wasi-cloud"))]
  pub(crate) fn validated_list_keys_page(
    &self, caller: &WasmRpcCallerContext, store: &str, prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>,
  ) -> Result<KvListKeysPageResponse, KvOpError> {
    Self::check_caller_store(caller, store)?;
    self.list_keys_page(store, prefix, cursor, limit, caller.max_payload_bytes()).map_err(KvOpError::Other)
  }
  fn is_backend_registered(&self, backend: &Arc<dyn KvBackend>) -> bool {
    let g = read(&self.inner.backends);
    g.default_backend.as_ref().is_some_and(|d| Arc::ptr_eq(d, backend)) || g.per_store.values().any(|be| Arc::ptr_eq(be, backend))
  }
  fn maybe_auto_compact(&self, backend: Option<&Arc<dyn KvBackend>>) {
    struct AutoCompactGuard {
      inner: Arc<KvInner>,
      backend: Arc<dyn KvBackend>,
    }
    impl Drop for AutoCompactGuard {
      fn drop(&mut self) {
        self.inner.auto_compacting.store(false, Ordering::Release);
        self.backend.finish_auto_compact();
      }
    }
    let Some(be) = backend else {
      return;
    };
    if !be.needs_compaction() {
      return;
    }
    if !self.is_backend_registered(be) {
      return;
    }
    if !be.try_begin_auto_compact() {
      return;
    }
    if self.inner.auto_compacting.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
      be.finish_auto_compact();
      return;
    }
    let guard = AutoCompactGuard { inner: Arc::clone(&self.inner), backend: Arc::clone(be) };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
      let (kv, be) = (self.clone(), Arc::clone(be));
      handle.spawn_blocking(move || {
        let _guard = guard;
        let _ = kv.compact_backend_if_needed(&be);
      });
    } else {
      let _guard = guard;
      let _ = self.compact_backend_if_needed(be);
    }
  }
  fn compact_backend(&self, backend: &Arc<dyn KvBackend>) -> Result<(), String> {
    backend.compact_live(&mut || self.collect_loaded_state(backend))
  }
  fn compact_backend_if_needed(&self, backend: &Arc<dyn KvBackend>) -> Result<(), String> {
    if !self.is_backend_registered(backend) {
      return Ok(());
    }
    backend.compact_live_if_needed(&mut || self.collect_loaded_state(backend))
  }
  fn for_each_sorted_entry<'a>(g: &'a StoreBucket, mut f: impl FnMut(&'a str, &'a KvEntry)) {
    if let Some(ref sorted) = g.sorted_keys {
      for key in sorted {
        if let Some(entry) = g.entries.get(key) {
          f(key.as_ref(), entry);
        }
      }
    } else {
      let mut pairs: Vec<(&str, &KvEntry)> = g.entries.iter().map(|(k, v)| (k.as_ref(), v)).collect();
      pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));
      for (key, entry) in pairs {
        f(key, entry);
      }
    }
  }
  fn collect_loaded_state(&self, backend: &Arc<dyn KvBackend>) -> KvLoadedState {
    let mut now: Option<Instant> = None;
    let (is_default, included_per_store, excluded_per_store) = {
      let g = read(&self.inner.backends);
      let is_default = g.default_backend.as_ref().is_some_and(|d| Arc::ptr_eq(d, backend));
      let mut included = BTreeSet::new();
      let mut excluded = BTreeSet::new();
      for (store, be) in &g.per_store {
        if Arc::ptr_eq(be, backend) {
          included.insert(store.clone());
        } else {
          excluded.insert(store.clone());
        }
      }
      (is_default, included, excluded)
    };
    if !is_default && included_per_store.is_empty() {
      return KvLoadedState::default();
    }
    let mut named_buckets = read(&self.inner.stores).snapshot_named();
    named_buckets.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
    let sync_writers = self.inner.has_backends.load(Ordering::Acquire);
    let mut entries = Vec::new();
    let mut store_versions = Vec::new();
    for (name, bucket) in named_buckets {
      if !(included_per_store.contains(&name) || (is_default && !excluded_per_store.contains(&name))) {
        continue;
      }
      let _wguard = sync_writers.then(|| lock(&bucket.write_mu));
      let g = read(&bucket.data);
      if g.next_version > 0 || !g.entries.is_empty() {
        store_versions.push((name.clone(), g.next_version));
      }
      if g.entries.is_empty() {
        continue;
      }
      let cur = *now.get_or_insert_with(|| self.inner.now());
      Self::for_each_sorted_entry(&g, |key, entry| {
        if entry.expires_at.is_some_and(|exp| exp <= cur) {
          return;
        }
        entries.push(KvLoadedEntry {
          store: name.clone(),
          key: key.to_owned(),
          value: entry.value.to_vec(),
          expires_at_unix_ms: self.inner.expires_at_to_unix_ms(cur, entry.expires_at),
          version: entry.version,
        });
      });
    }
    KvLoadedState { entries, store_versions }
  }
  fn replay_loaded_state(&self, loaded: KvLoadedState, store_filter: Option<&str>) -> Result<(), String> {
    let (unix_now_ms, now) = (self.inner.unix_now_ms(), self.inner.now());
    for (store, ver) in loaded.store_versions {
      if store_filter.is_some_and(|target| target != store) {
        continue;
      }
      let bucket = self.inner.get_or_create_bucket(&store);
      let mut g = write(&bucket.data);
      g.next_version = g.next_version.max(ver);
    }
    for entry in loaded.entries {
      if store_filter.is_some_and(|target| target != entry.store) {
        continue;
      }
      let expires_at = match entry.expires_at_unix_ms {
        Some(exp_unix_ms) => {
          if exp_unix_ms <= unix_now_ms {
            continue;
          }
          let rem_ms = exp_unix_ms.saturating_sub(unix_now_ms).clamp(1, MAX_DURATION_MS);
          Some(now.checked_add(Duration::from_millis(rem_ms)).unwrap_or(now))
        }
        None => None,
      };
      let bucket = self.inner.get_or_create_bucket(&entry.store);
      let mut g = write(&bucket.data);
      let new_bytes = entry.key.len().saturating_add(entry.value.len());
      let (old_bytes, is_new_key) = g.entries.get(entry.key.as_str()).map_or((0, true), |e| (entry.key.len().saturating_add(e.value.len()), false));
      self.inner.check_store_quota(&entry.store, &g, 0, usize::from(is_new_key), old_bytes, new_bytes)?;
      self.inner.try_reserve_global(usize::from(is_new_key), old_bytes, new_bytes).map_err(KvInner::format_reserve_err)?;
      let explicit_version = (entry.version != 0).then_some(entry.version);
      g.insert_entry_with_version(&entry.key, Arc::from(entry.value), expires_at, explicit_version, false);
    }
    Ok(())
  }
  pub fn advance_clock(&self, delta: Duration) {
    let ms = u64::try_from(delta.as_millis()).unwrap_or(u64::MAX);
    let _ = self.inner.clock_offset_ms.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| Some(cur.saturating_add(ms)));
  }
  pub fn total_keys(&self) -> usize {
    self.inner.purge_all_expired(self.inner.now());
    self.inner.hot.total_keys.load(Ordering::Acquire)
  }
  pub fn is_empty(&self) -> bool {
    self.total_keys() == 0
  }
  pub fn total_bytes(&self) -> usize {
    self.inner.purge_all_expired(self.inner.now());
    self.inner.hot.total_bytes.load(Ordering::Acquire)
  }
  pub fn store_bytes(&self, store: &str) -> usize {
    let Some(bucket) = self.inner.get_bucket(store) else {
      return 0;
    };
    self.inner.try_purge_bucket(&bucket, self.inner.now()).unwrap_or_else(|| read(&bucket.data).bytes)
  }
  pub fn expiry_heap_len(&self) -> usize {
    self.inner.snapshot_buckets().iter().map(|b| read(&b.data).expiry_heap.len()).sum()
  }
  pub fn get_shared(&self, store: &str, key: &str) -> Option<Arc<[u8]>> {
    self.with_entry(store, key, |e| e.map(|e| Arc::clone(&e.value)))
  }
  pub fn get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
    self.with_value(store, key, |v| v.map(<[u8]>::to_vec))
  }
  pub fn exists(&self, store: &str, key: &str) -> bool {
    self.with_entry(store, key, |e| e.is_some())
  }
  #[inline]
  pub fn max_batch_items(&self) -> usize {
    self.inner.max_batch_items.load(Ordering::Acquire)
  }
  fn check_batch_len(&self, op: &str, len: usize) -> Result<(), String> {
    let max = self.max_batch_items();
    if len > max { Err(format!("kv {op} batch size ({len}) exceeds maximum allowed ({max} items)")) } else { Ok(()) }
  }
  pub fn get_many(&self, store: &str, keys: &[String]) -> Result<Vec<Option<Vec<u8>>>, String> {
    self.get_many_bounded(store, keys, usize::MAX).map(|vals| vals.into_iter().map(|v| v.map(|a| a.to_vec())).collect())
  }
  fn encoded_keys_size(count: usize, keys_bytes: usize, paginated: bool, cursor_frame: Option<usize>) -> Option<usize> {
    postcard_varint_len(count).checked_add(keys_bytes)?.checked_add(usize::from(paginated))?.checked_add(cursor_frame.unwrap_or(0))
  }
  fn parse_i64_entry(entry: Option<&KvEntry>) -> Result<(i64, Option<Instant>), String> {
    match entry {
      Some(e) => {
        let s = std::str::from_utf8(&e.value).map_err(|_| "kv value is not a valid UTF-8 integer".to_owned())?;
        Ok((s.trim().parse::<i64>().map_err(|_| "kv value is not a valid i64 integer".to_owned())?, e.expires_at))
      }
      None => Ok((0, None)),
    }
  }
  pub fn try_delete(&self, store: &str, key: &str) -> Result<bool, String> {
    let backend = self.inner.backend_for(store);
    let (rk, rb, removed) = if let Some(ref be) = backend {
      let Some(bucket) = self.inner.get_bucket(store) else {
        return Ok(false);
      };
      let _wguard = lock(&bucket.write_mu);
      let (rk, rb, exists) = {
        let mut g = write(&bucket.data);
        let (rk, rb) = if !g.expiry_heap.is_empty() { g.purge_expired(self.inner.now()) } else { (0, 0) };
        (rk, rb, g.entries.contains_key(key))
      };
      if rk > 0 || rb > 0 {
        self.inner.apply_purged(rk, rb);
      }
      if !exists {
        return Ok(false);
      }
      be.apply_ref(KvMutationRef::Delete { store, key, next_version: None })?;
      let removed = write(&bucket.data).remove_entry(key, true);
      (0, 0, removed)
    } else {
      let dir = read(&self.inner.stores);
      let Some(bucket) = dir.get(store) else {
        return Ok(false);
      };
      let mut g = write(&bucket.data);
      let (rk, rb) = if !g.expiry_heap.is_empty() { g.purge_expired(self.inner.now()) } else { (0, 0) };
      let removed = g.remove_entry(key, true);
      (rk, rb, removed)
    };
    let deleted = self.inner.finish_removed(rk, rb, removed);
    if deleted {
      self.maybe_auto_compact(backend.as_ref());
    }
    Ok(deleted)
  }
  pub fn delete(&self, store: &str, key: &str) -> bool {
    self.try_delete(store, key).unwrap_or(false)
  }
  kv_limit_setters!(
    with_max_keys_per_store => max_keys_per_store,
    with_max_total_keys => max_total_keys,
    with_max_bytes_per_store => max_bytes_per_store,
    with_max_total_bytes => max_total_bytes,
    with_max_batch_items => max_batch_items,
  );
  #[inline]
  fn with_entry<R>(&self, store: &str, key: &str, f: impl FnOnce(Option<&KvEntry>) -> R) -> R {
    let dir = read(&self.inner.stores);
    let Some(bucket) = dir.get(store) else { return f(None) };
    let g = read(&bucket.data);
    let mut now = None;
    f(g.get_live_lazy(key, &mut now, || self.inner.now()))
  }
  #[inline]
  pub(crate) fn with_value<R>(&self, store: &str, key: &str, f: impl FnOnce(Option<&[u8]>) -> R) -> R {
    self.with_entry(store, key, |e| f(e.map(|e| e.value.as_ref())))
  }
  #[allow(clippy::needless_pass_by_value)]
  pub fn set(&self, store: String, key: String, value: Vec<u8>, ttl_ms: Option<u64>) -> Result<(), String> {
    self.set_ref(&store, &key, value, ttl_ms)
  }
  pub(crate) fn set_ref(&self, store: &str, key: &str, value: Vec<u8>, ttl_ms: Option<u64>) -> Result<(), String> {
    if ttl_ms == Some(0) {
      self.try_delete(store, key)?;
      return Ok(());
    }
    let backend = self.inner.backend_for(store);
    let mut now = None;
    let expires_at = self.inner.resolve_expires_at_lazy(&mut now, ttl_ms)?;
    if let Some(ref be) = backend {
      let bucket = self.inner.get_or_create_bucket(store);
      let (old, _) = self.inner.put_with_backend((store, key), &bucket, value, expires_at, be.as_ref(), &mut now)?;
      drop(old);
      self.maybe_auto_compact(backend.as_ref());
      return Ok(());
    }
    let mut slot = Some(value);
    {
      let dir = read(&self.inner.stores);
      if let Some(bucket) = dir.get(store) {
        let mut g = write(&bucket.data);
        self.inner.purge_bucket_lazy(&mut g, &mut now);
        match self.inner.put_into_bucket_in_mem((store, key), &mut g, slot.take().unwrap_or_default(), expires_at) {
          Ok(old) => {
            drop(g);
            drop(dir);
            drop(old);
            return Ok(());
          }
          Err(Err(fatal)) => return Err(fatal),
          Err(Ok((_, returned))) => slot = Some(returned),
        }
      }
    }
    let bucket = self.inner.get_or_create_bucket(store);
    let old = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
      self.inner.put_into_bucket_in_mem((store, key), g, slot.take().unwrap_or_default(), expires_at).map_err(|e| {
        e.map(|(ge, r)| {
          slot = Some(r);
          ge
        })
      })
    })?;
    drop(old);
    Ok(())
  }
  fn finish_write<T>(&self, backend: Option<&Arc<dyn KvBackend>>, (val, old, removed): WriteOutcome<T>, compact: bool) -> T {
    drop(old);
    self.inner.finish_removed(0, 0, removed);
    if compact {
      self.maybe_auto_compact(backend);
    }
    val
  }
  fn execute_atomic_op<R, D>(
    &self, ctx: AtomicOpCtx<'_>, now: &mut Option<Instant>, plan_fn: impl FnMut(&mut StoreBucket) -> Result<AtomicOpPlan<R, D>, Result<GlobalReserveErr, String>>,
    commit_delete: impl FnOnce(&mut StoreBucket, D) -> WriteOutcome<R>, map_put_result: impl FnOnce(u64) -> R, should_compact: impl FnOnce(&R) -> bool,
  ) -> Result<R, String> {
    let AtomicOpCtx { store, key, bucket, backend } = ctx;
    let wguard = backend.map(|_| lock(&bucket.write_mu));
    let plan = self.inner.retry_in_bucket_lazy(bucket, now, plan_fn)?;
    let outcome = match (plan, backend.map(Arc::as_ref)) {
      (AtomicOpPlan::Done(o), _) => o,
      (AtomicOpPlan::BackendDelete { apply_delete, next_version, state }, Some(be)) => {
        if apply_delete {
          be.apply_ref(KvMutationRef::Delete { store, key, next_version })?;
        }
        commit_delete(&mut write(&bucket.data), state)
      }
      (AtomicOpPlan::BackendPut { exp, prep }, Some(be)) => {
        let (displaced, version) = self.inner.commit_put_with_backend(bucket, store, key, exp, be, prep)?;
        (map_put_result(version), displaced, None)
      }
      _ => return Err("kv backend plan requires backend".to_owned()),
    };
    drop(wguard);
    let compact = should_compact(&outcome.0);
    Ok(self.finish_write(backend, outcome, compact))
  }
  #[allow(clippy::needless_pass_by_value)]
  pub fn increment(&self, store: String, key: String, delta: i64, ttl_ms: Option<u64>) -> Result<i64, String> {
    self.increment_ref(&store, &key, delta, ttl_ms)
  }
  pub(crate) fn increment_ref(&self, store: &str, key: &str, delta: i64, ttl_ms: Option<u64>) -> Result<i64, String> {
    let backend = self.inner.backend_for(store);
    let (mut now, zero_ttl) = (None, ttl_ms == Some(0));
    let explicit_exp = if zero_ttl { None } else { self.inner.resolve_expires_at_lazy(&mut now, ttl_ms)? };
    let bucket = if zero_ttl {
      let Some(b) = self.inner.get_bucket(store) else {
        return 0i64.checked_add(delta).ok_or_else(|| "kv increment overflow".to_owned());
      };
      b
    } else {
      self.inner.get_or_create_bucket(store)
    };
    let next_val = std::cell::Cell::new(0i64);
    self.execute_atomic_op(
      AtomicOpCtx { store, key, bucket: &bucket, backend: backend.as_ref() },
      &mut now,
      |g| {
        let mut inner_now = None;
        let (next, existing_exp) = self.inner.compute_increment(g, key, delta, &mut inner_now).map_err(Err)?;
        next_val.set(next);
        if zero_ttl {
          return Ok(if backend.is_some() {
            AtomicOpPlan::BackendDelete { apply_delete: g.entries.contains_key(key), next_version: None, state: (next, g.entries.contains_key(key)) }
          } else {
            AtomicOpPlan::Done((next, None, g.remove_entry(key, true)))
          });
        }
        let (exp, bytes) = (explicit_exp.or(existing_exp), next.to_string().into_bytes());
        if backend.is_some() {
          let cur = *inner_now.get_or_insert_with(|| self.inner.now());
          self.inner.prepare_put_mutation(store, key, g, bytes, cur, exp).map(|prep| AtomicOpPlan::BackendPut { exp, prep })
        } else {
          self.inner.put_into_bucket_in_mem((store, key), g, bytes, exp).map(|old| AtomicOpPlan::Done((next, old, None)))
        }
        .map_err(|e| e.map(|(ge, _)| ge))
      },
      |g, (next, delete)| (next, None, delete.then(|| g.remove_entry(key, true)).flatten()),
      |_| next_val.get(),
      |_| true,
    )
  }
  pub fn get_versioned_shared(&self, store: &str, key: &str) -> Option<(Arc<[u8]>, u64)> {
    self.with_entry(store, key, |e| e.map(|e| (Arc::clone(&e.value), e.version)))
  }
  pub fn get_versioned(&self, store: &str, key: &str) -> Option<KvVersionedValue> {
    self.with_entry(store, key, |e| e.map(|e| KvVersionedValue { value: e.value.to_vec(), version: e.version }))
  }
  #[allow(clippy::needless_pass_by_value)]
  pub fn compare_and_swap(&self, store: String, key: String, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64>) -> Result<KvCasResult, String> {
    self.compare_and_swap_ref(&store, &key, expected_version, value, ttl_ms)
  }
  pub(crate) fn compare_and_swap_ref(&self, store: &str, key: &str, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64>) -> Result<KvCasResult, String> {
    let backend = self.inner.backend_for(store);
    let (mut now, zero_ttl) = (None, ttl_ms == Some(0));
    let expires_at = if zero_ttl { None } else { self.inner.resolve_expires_at_lazy(&mut now, ttl_ms)? };
    let bucket = if expected_version.is_some() {
      let Some(existing) = self.inner.get_bucket(store) else {
        return Ok(KvCasResult::Conflict { current_version: None });
      };
      existing
    } else {
      self.inner.get_or_create_bucket(store)
    };
    let mut slot = Some(value);
    self.execute_atomic_op(
      AtomicOpCtx { store, key, bucket: &bucket, backend: backend.as_ref() },
      &mut now,
      |g| {
        let mut inner_now = None;
        match self.inner.check_cas(g, key, expected_version, zero_ttl, &mut inner_now) {
          CasCheck::Conflict(current_version) => Ok(AtomicOpPlan::Done((KvCasResult::Conflict { current_version }, None, None))),
          CasCheck::ZeroTtl { next_ver, had_current } => Ok(if backend.is_some() {
            AtomicOpPlan::BackendDelete { apply_delete: true, next_version: Some(next_ver), state: (next_ver, had_current) }
          } else {
            let (res, removed) = g.apply_cas_zero_ttl(key, next_ver, had_current);
            AtomicOpPlan::Done((res, None, removed))
          }),
          CasCheck::Proceed => {
            let v = slot.take().unwrap_or_default();
            if backend.is_some() {
              let cur = *inner_now.get_or_insert_with(|| self.inner.now());
              self.inner.prepare_put_mutation(store, key, g, v, cur, expires_at).map(|prep| AtomicOpPlan::BackendPut { exp: expires_at, prep })
            } else {
              self.inner.put_into_bucket_in_mem((store, key), g, v, expires_at).map(|old| AtomicOpPlan::Done((KvCasResult::Swapped { version: g.next_version }, old, None)))
            }
            .map_err(|e| {
              e.map(|(ge, r)| {
                slot = Some(r);
                ge
              })
            })
          }
        }
      },
      |g, (next_ver, had_current)| {
        let (res, removed) = g.apply_cas_zero_ttl(key, next_ver, had_current);
        (res, None, removed)
      },
      |version| KvCasResult::Swapped { version },
      |res| matches!(res, KvCasResult::Swapped { .. }),
    )
  }
}
