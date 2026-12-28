use crate::{
  WasmRpcCallerContext,
  wire::services::kv::{KvCasResult, KvListKeysPageResponse, KvSetEntry, KvVersionedValue},
};
use cordis_core::lock::{lock, read, write};
use cordis_integrity::fxhash::FxHashMap;
use std::{
  cmp::Reverse,
  collections::{BTreeSet, BinaryHeap},
  ops::Bound,
  sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  sync::{Arc, Mutex, RwLock},
  time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const EXPIRY_HEAP_COMPACT_MIN: usize = 64;
pub(crate) const MAX_DURATION_MS: u64 = 100 * 365 * 24 * 60 * 60 * 1_000;
use cordis_integrity::postcard_varint_len;
pub const DEFAULT_MAX_KEYS_PER_STORE: usize = 10_000;
pub const DEFAULT_MAX_TOTAL_KEYS: usize = 100_000;
pub const DEFAULT_MAX_BYTES_PER_STORE: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_BATCH_ITEMS: usize = 1_024;
struct KvEntry {
  value: Arc<[u8]>,
  expires_at: Option<Instant>,
  version: u64,
}
#[derive(Default)]
struct StoreBucket {
  entries: FxHashMap<Arc<str>, KvEntry>,
  sorted_keys: BTreeSet<Arc<str>>,
  bytes: usize,
  live_ttl_entries: usize,
  expiry_heap: BinaryHeap<Reverse<(Instant, u64, Arc<str>)>>,
  next_version: u64,
}
impl StoreBucket {
  #[inline]
  fn get_live(&self, key: &str, now: Instant) -> Option<&KvEntry> {
    self.entries.get(key).filter(|e| e.expires_at.is_none_or(|t| t > now))
  }
  fn maybe_compact_expiry_heap(&mut self) {
    if self.expiry_heap.len() >= EXPIRY_HEAP_COMPACT_MIN && self.expiry_heap.len() > self.live_ttl_entries.saturating_mul(2) {
      let entries = &self.entries;
      self.expiry_heap.retain(|Reverse((_, ver, key))| entries.get(key).is_some_and(|e| e.version == *ver));
    }
  }
  fn remove_entry(&mut self, key: &str, compact_heap: bool) -> Option<(usize, KvEntry)> {
    let removed = self.entries.remove(key)?;
    self.sorted_keys.remove(key);
    let entry_bytes = key.len().saturating_add(removed.value.len());
    self.bytes = self.bytes.saturating_sub(entry_bytes);
    if removed.expires_at.is_some() {
      self.live_ttl_entries = self.live_ttl_entries.saturating_sub(1);
      if compact_heap {
        self.maybe_compact_expiry_heap();
      }
    }
    Some((entry_bytes, removed))
  }
  fn insert_entry(&mut self, key: &str, value: Arc<[u8]>, expires_at: Option<Instant>, compact_heap: bool) -> (u64, Option<KvEntry>, bool) {
    self.next_version = self.next_version.wrapping_add(1);
    let version = self.next_version;
    let new_bytes = key.len().saturating_add(value.len());
    if expires_at.is_none()
      && let Some(existing) = self.entries.get_mut(key)
    {
      let old_bytes = key.len().saturating_add(existing.value.len());
      let (old_had_ttl, displaced) = (existing.expires_at.is_some(), std::mem::replace(existing, KvEntry { value, expires_at: None, version }));
      self.bytes = self.bytes.saturating_sub(old_bytes).saturating_add(new_bytes);
      if old_had_ttl {
        self.live_ttl_entries = self.live_ttl_entries.saturating_sub(1);
        if compact_heap {
          self.maybe_compact_expiry_heap();
        }
      }
      return (version, Some(displaced), old_had_ttl);
    }
    let (shared_key, old_had_ttl) = match self.entries.get_key_value(key) {
      Some((k, e)) => (Arc::clone(k), e.expires_at.is_some()),
      None => {
        let shared_key: Arc<str> = Arc::from(key);
        self.sorted_keys.insert(Arc::clone(&shared_key));
        (shared_key, false)
      }
    };
    if let Some(exp) = expires_at {
      self.expiry_heap.push(Reverse((exp, version, Arc::clone(&shared_key))));
    }
    let displaced = self.entries.insert(shared_key, KvEntry { value, expires_at, version });
    let old_bytes = displaced.as_ref().map_or(0, |e| key.len().saturating_add(e.value.len()));
    self.bytes = self.bytes.saturating_sub(old_bytes).saturating_add(new_bytes);
    if old_had_ttl {
      self.live_ttl_entries = self.live_ttl_entries.saturating_sub(1);
    }
    if expires_at.is_some() {
      self.live_ttl_entries = self.live_ttl_entries.saturating_add(1);
    }
    let touched_ttl = old_had_ttl || expires_at.is_some();
    if compact_heap && touched_ttl {
      self.maybe_compact_expiry_heap();
    }
    (version, displaced, touched_ttl)
  }
  fn purge_expired(&mut self, now: Instant) -> (usize, usize) {
    let (mut rk, mut rb) = (0usize, 0usize);
    while let Some(Reverse((exp, ver, _))) = self.expiry_heap.peek() {
      if *exp > now {
        break;
      }
      let ver = *ver;
      let Some(Reverse((_, _, key))) = self.expiry_heap.pop() else {
        break;
      };
      if self.entries.get(&key).is_some_and(|e| e.version == ver)
        && let Some((eb, _)) = self.remove_entry(&key, false)
      {
        rk = rk.saturating_add(1);
        rb = rb.saturating_add(eb);
      }
    }
    (rk, rb)
  }
  #[inline]
  fn get_live_lazy(&self, key: &str, now: &mut Option<Instant>, get_now: impl FnOnce() -> Instant) -> Option<&KvEntry> {
    let entry = self.entries.get(key)?;
    if self.live_ttl_entries != 0
      && let Some(t) = entry.expires_at
      && t <= *now.get_or_insert_with(get_now)
    {
      return None;
    }
    Some(entry)
  }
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
  fn needs_compaction(&self) -> bool {
    false
  }
  fn compact(&self, _state: &KvLoadedState) -> Result<(), String> {
    Ok(())
  }
  fn compact_live(&self, collect: &mut dyn FnMut() -> KvLoadedState) -> Result<(), String> {
    let state = collect();
    self.compact(&state)
  }
}
#[derive(Default)]
struct KvBackends {
  default_backend: Option<Arc<dyn KvBackend>>,
  per_store: FxHashMap<String, Arc<dyn KvBackend>>,
}
struct KvInner {
  stores: RwLock<StoreDir>,
  backends: RwLock<KvBackends>,
  has_backends: AtomicBool,
  total_keys: AtomicUsize,
  total_bytes: AtomicUsize,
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
      stores: RwLock::new(StoreDir::default()),
      backends: RwLock::new(KvBackends::default()),
      has_backends: AtomicBool::new(false),
      total_keys: AtomicUsize::new(0),
      total_bytes: AtomicUsize::new(0),
      max_keys_per_store: AtomicUsize::new(DEFAULT_MAX_KEYS_PER_STORE),
      max_total_keys: AtomicUsize::new(DEFAULT_MAX_TOTAL_KEYS),
      max_bytes_per_store: AtomicUsize::new(DEFAULT_MAX_BYTES_PER_STORE),
      max_total_bytes: AtomicUsize::new(DEFAULT_MAX_TOTAL_BYTES),
      max_batch_items: AtomicUsize::new(DEFAULT_MAX_BATCH_ITEMS),
      clock_offset_ms: AtomicU64::new(0),
    }
  }
}
enum GlobalReserveErr {
  KeysOverflow,
  KeysLimit(usize),
  BytesOverflow,
  BytesLimit { next_total: usize, max: usize },
}
type PutBucketResult = Result<Option<KvEntry>, Result<(GlobalReserveErr, Vec<u8>), String>>;
impl KvInner {
  fn now(&self) -> Instant {
    let (offset_ms, now) = (self.clock_offset_ms.load(Ordering::Acquire), Instant::now());
    if offset_ms == 0 { now } else { now.checked_add(Duration::from_millis(offset_ms)).unwrap_or(now) }
  }
  fn unix_now_ms(&self) -> u64 {
    let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    u64::try_from(wall).unwrap_or(u64::MAX).saturating_add(self.clock_offset_ms.load(Ordering::Acquire))
  }
  fn expires_at_to_unix_ms(&self, now: Instant, expires_at: Option<Instant>) -> Option<u64> {
    let exp = expires_at?;
    let rem_ms = u64::try_from(exp.saturating_duration_since(now).as_millis()).unwrap_or(MAX_DURATION_MS).clamp(1, MAX_DURATION_MS);
    Some(self.unix_now_ms().saturating_add(rem_ms))
  }
  #[inline]
  fn backend_for(&self, store: &str) -> Option<Arc<dyn KvBackend>> {
    if !self.has_backends.load(Ordering::Acquire) {
      return None;
    }
    let g = read(&self.backends);
    g.per_store.get(store).cloned().or_else(|| g.default_backend.clone())
  }
  fn rollback_global(&self, add_keys: usize, old_bytes: usize, new_bytes: usize) {
    if add_keys > 0 {
      self.total_keys.fetch_sub(add_keys, Ordering::AcqRel);
    }
    if new_bytes > old_bytes {
      self.total_bytes.fetch_sub(new_bytes - old_bytes, Ordering::AcqRel);
    } else if old_bytes > new_bytes {
      self.total_bytes.fetch_add(old_bytes - new_bytes, Ordering::AcqRel);
    }
  }
  fn purge_bucket_lazy(&self, g: &mut StoreBucket, now: &mut Option<Instant>) {
    if !g.expiry_heap.is_empty() {
      let cur = *now.get_or_insert_with(|| self.now());
      let (rk, rb) = g.purge_expired(cur);
      self.apply_purged(rk, rb);
    }
  }
  fn apply_purged(&self, removed_keys: usize, removed_bytes: usize) {
    if removed_keys > 0 {
      self.total_keys.fetch_sub(removed_keys, Ordering::AcqRel);
    }
    if removed_bytes > 0 {
      self.total_bytes.fetch_sub(removed_bytes, Ordering::AcqRel);
    }
  }
  fn finish_removed(&self, rk: usize, rb: usize, removed: Option<(usize, KvEntry)>) -> bool {
    self.apply_purged(rk, rb);
    removed.is_some_and(|(entry_bytes, old)| {
      drop(old);
      self.apply_purged(1, entry_bytes);
      true
    })
  }
  fn get_bucket(&self, store: &str) -> Option<Arc<BucketSlot>> {
    read(&self.stores).get(store).cloned()
  }
  fn get_or_create_bucket(&self, store: &str) -> Arc<BucketSlot> {
    if let Some(b) = read(&self.stores).get(store).cloned() {
      return b;
    }
    write(&self.stores).get_or_insert(store)
  }
  fn snapshot_buckets(&self) -> Vec<Arc<BucketSlot>> {
    read(&self.stores).snapshot()
  }
  fn try_purge_bucket(&self, bucket: &BucketSlot, now: Instant) -> Option<usize> {
    let _wguard = if self.has_backends.load(Ordering::Acquire) {
      match bucket.write_mu.try_lock() {
        Ok(guard) => Some(guard),
        Err(std::sync::TryLockError::Poisoned(err)) => Some(err.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => return None,
      }
    } else {
      None
    };
    let (rk, rb, bytes) = {
      let mut g = write(&bucket.data);
      let (rk, rb) = if g.expiry_heap.is_empty() { (0, 0) } else { g.purge_expired(now) };
      (rk, rb, g.bytes)
    };
    self.apply_purged(rk, rb);
    Some(bytes)
  }
  fn purge_all_expired(&self, now: Instant) {
    for bucket in self.snapshot_buckets() {
      let _ = self.try_purge_bucket(&bucket, now);
    }
  }
  fn format_reserve_err(err: GlobalReserveErr) -> String {
    match err {
      GlobalReserveErr::KeysOverflow => "kv total key count overflow".to_owned(),
      GlobalReserveErr::KeysLimit(max) => format!("kv global key limit exceeded (max {max} total keys)"),
      GlobalReserveErr::BytesOverflow => "kv global byte size overflow".to_owned(),
      GlobalReserveErr::BytesLimit { next_total, max } => format!("kv global byte limit exceeded ({next_total} > {max} bytes)"),
    }
  }
  fn resolve_expires_at_lazy(&self, now: &mut Option<Instant>, ttl_ms: Option<u64>) -> Result<Option<Instant>, String> {
    let Some(ms) = ttl_ms else {
      return Ok(None);
    };
    if ms > MAX_DURATION_MS {
      return Err(format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_DURATION_MS}ms)"));
    }
    let overflow = || format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_DURATION_MS}ms): store clock overflow");
    let _ = self.clock_offset_ms.load(Ordering::Acquire).checked_add(ms).ok_or_else(overflow)?;
    now.get_or_insert_with(|| self.now()).checked_add(Duration::from_millis(ms)).map(Some).ok_or_else(overflow)
  }
  fn cas_add_bounded(atom: &AtomicUsize, delta: usize, max: usize) -> Result<(), Option<usize>> {
    let mut cur = atom.load(Ordering::Acquire);
    loop {
      let next = cur.checked_add(delta).ok_or(None)?;
      if next > max {
        return Err(Some(next));
      }
      match atom.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => return Ok(()),
        Err(obs) => cur = obs,
      }
    }
  }
  fn try_reserve_global(&self, add_keys: usize, old_bytes: usize, new_bytes: usize) -> Result<(), GlobalReserveErr> {
    if add_keys == 0 && new_bytes == old_bytes {
      return Ok(());
    }
    let (max_keys, max_bytes) = (self.max_total_keys.load(Ordering::Acquire), self.max_total_bytes.load(Ordering::Acquire));
    if add_keys > 0 {
      Self::cas_add_bounded(&self.total_keys, add_keys, max_keys).map_err(|e| if e.is_some() { GlobalReserveErr::KeysLimit(max_keys) } else { GlobalReserveErr::KeysOverflow })?;
    }
    if new_bytes > old_bytes {
      if let Err(e) = Self::cas_add_bounded(&self.total_bytes, new_bytes - old_bytes, max_bytes) {
        if add_keys > 0 {
          self.total_keys.fetch_sub(add_keys, Ordering::AcqRel);
        }
        return Err(e.map_or(GlobalReserveErr::BytesOverflow, |next_total| GlobalReserveErr::BytesLimit { next_total, max: max_bytes }));
      }
    } else if old_bytes > new_bytes {
      self.total_bytes.fetch_sub(old_bytes - new_bytes, Ordering::AcqRel);
    }
    Ok(())
  }
  fn check_store_quota(&self, store: &str, bucket: &StoreBucket, removed_keys: usize, added_keys: usize, old_bytes: usize, new_bytes: usize) -> Result<(), String> {
    let (mk, mb) = (self.max_keys_per_store.load(Ordering::Acquire), self.max_bytes_per_store.load(Ordering::Acquire));
    let nk = bucket.entries.len().saturating_sub(removed_keys).checked_add(added_keys).ok_or_else(|| "kv store key count overflow".to_owned())?;
    if nk > mk {
      return Err(format!("kv store {store:?} key limit exceeded (max {mk} keys per store)"));
    }
    let nb = bucket.bytes.saturating_sub(old_bytes).checked_add(new_bytes).ok_or_else(|| "kv store byte size overflow".to_owned())?;
    if nb > mb {
      return Err(format!("kv store {store:?} byte limit exceeded ({nb} > {mb} bytes)"));
    }
    Ok(())
  }
  fn put_into_bucket_in_mem(&self, (store, key): (&str, &str), bucket: &mut StoreBucket, value: Vec<u8>, expires_at: Option<Instant>) -> PutBucketResult {
    let new_bytes = key.len().checked_add(value.len()).ok_or_else(|| Err("kv entry byte size overflow".to_owned()))?;
    if expires_at.is_none()
      && let Some(existing) = bucket.entries.get_mut(key)
    {
      let old_bytes = key.len().saturating_add(existing.value.len());
      let next_store_bytes = if new_bytes == old_bytes {
        bucket.bytes
      } else {
        let max = self.max_bytes_per_store.load(Ordering::Acquire);
        let next = bucket.bytes.saturating_sub(old_bytes).checked_add(new_bytes).ok_or_else(|| Err("kv store byte size overflow".to_owned()))?;
        if next > max {
          return Err(Err(format!("kv store {store:?} byte limit exceeded ({next} > {max} bytes)")));
        }
        if let Err(err) = self.try_reserve_global(0, old_bytes, new_bytes) {
          return Err(Ok((err, value)));
        }
        next
      };
      bucket.next_version = bucket.next_version.wrapping_add(1);
      let (version, old_had_ttl) = (bucket.next_version, existing.expires_at.is_some());
      let displaced = std::mem::replace(existing, KvEntry { value: Arc::from(value), expires_at: None, version });
      bucket.bytes = next_store_bytes;
      if old_had_ttl {
        bucket.live_ttl_entries = bucket.live_ttl_entries.saturating_sub(1);
        bucket.maybe_compact_expiry_heap();
      }
      return Ok(Some(displaced));
    }
    let (old_bytes, is_new_key) = bucket.entries.get(key).map_or((0, true), |e| (key.len().saturating_add(e.value.len()), false));
    self.check_store_quota(store, bucket, 0, usize::from(is_new_key), old_bytes, new_bytes).map_err(Err)?;
    if let Err(err) = self.try_reserve_global(usize::from(is_new_key), old_bytes, new_bytes) {
      return Err(Ok((err, value)));
    }
    let (_, displaced, _) = bucket.insert_entry(key, Arc::from(value), expires_at, true);
    Ok(displaced)
  }
  fn put_with_backend(
    &self, (store, key): (&str, &str), slot: &BucketSlot, value: Vec<u8>, expires_at: Option<Instant>, backend: &dyn KvBackend, now: &mut Option<Instant>,
  ) -> Result<(Option<KvEntry>, u64), String> {
    let _wguard = lock(&slot.write_mu);
    let mut val_slot = Some(value);
    let (is_new_key, old_bytes, new_bytes, version, mutation) = self.retry_in_bucket_lazy(slot, now, |g| {
      let v_len = val_slot.as_ref().map_or(0, Vec::len);
      let new_bytes = key.len().checked_add(v_len).ok_or_else(|| Err("kv entry byte size overflow".to_owned()))?;
      let (old_bytes, is_new_key) = g.entries.get(key).map_or((0, true), |e| (key.len().saturating_add(e.value.len()), false));
      self.check_store_quota(store, g, 0, usize::from(is_new_key), old_bytes, new_bytes).map_err(Err)?;
      self.try_reserve_global(usize::from(is_new_key), old_bytes, new_bytes).map_err(Ok)?;
      let cur = self.now();
      let version = g.next_version.wrapping_add(1);
      let mutation =
        KvMutation::Put { store: store.to_owned(), key: key.to_owned(), value: val_slot.take().unwrap_or_default(), expires_at_unix_ms: self.expires_at_to_unix_ms(cur, expires_at), version };
      Ok((is_new_key, old_bytes, new_bytes, version, mutation))
    })?;
    if let Err(err) = backend.apply(&mutation) {
      self.rollback_global(usize::from(is_new_key), old_bytes, new_bytes);
      return Err(err);
    }
    let KvMutation::Put { value, .. } = mutation else {
      unreachable!("put_with_backend always constructs KvMutation::Put");
    };
    let mut g = write(&slot.data);
    let (_, displaced, _) = g.insert_entry(key, Arc::from(value), expires_at, true);
    Ok((displaced, version))
  }
  fn retry_in_bucket_lazy<T>(&self, bucket: &BucketSlot, now: &mut Option<Instant>, mut op: impl FnMut(&mut StoreBucket) -> Result<T, Result<GlobalReserveErr, String>>) -> Result<T, String> {
    for retried in [false, true] {
      let res = {
        let mut g = write(&bucket.data);
        self.purge_bucket_lazy(&mut g, now);
        op(&mut g)
      };
      match res {
        Ok(val) => return Ok(val),
        Err(Err(fatal)) => return Err(fatal),
        Err(Ok(global_err)) => {
          if retried {
            return Err(Self::format_reserve_err(global_err));
          }
          let cur = *now.get_or_insert_with(|| self.now());
          self.purge_all_expired(cur);
        }
      }
    }
    Err("kv global limit exceeded".to_owned())
  }
}
#[derive(Clone, Default)]
pub struct KvStore {
  inner: Arc<KvInner>,
}
macro_rules! kv_limit_setters { ($($fn:ident => $field:ident),+ $(,)?) => { $(pub fn $fn(self, max: usize) -> Self { self.inner.$field.store(max, Ordering::Release); self })+ }; }
struct KeyScanQuery<'a> {
  prefix: Option<&'a str>,
  cursor: Option<&'a str>,
  limit: Option<u32>,
  max_bytes: Option<usize>,
  paginated: bool,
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
    let (default_be, per_store) = {
      let g = read(&self.inner.backends);
      (g.default_backend.clone(), g.per_store.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect::<Vec<_>>())
    };
    if let Some(be) = default_be {
      self.compact_backend(&be, None)?;
    }
    for (store, be) in per_store {
      self.compact_backend(&be, Some(store.as_str()))?;
    }
    Ok(())
  }
  fn maybe_auto_compact(&self, backend: Option<&Arc<dyn KvBackend>>, store: &str) {
    let Some(be) = backend else {
      return;
    };
    if !be.needs_compaction() {
      return;
    }
    let is_per_store = read(&self.inner.backends).per_store.get(store).is_some_and(|registered| Arc::ptr_eq(registered, be));
    let _ = self.compact_backend(be, is_per_store.then_some(store));
  }
  fn compact_backend(&self, backend: &Arc<dyn KvBackend>, store_filter: Option<&str>) -> Result<(), String> {
    backend.compact_live(&mut || self.collect_loaded_state(store_filter))
  }
  fn collect_loaded_state(&self, store_filter: Option<&str>) -> KvLoadedState {
    let mut now: Option<Instant> = None;
    let dedicated_stores: BTreeSet<String> = if store_filter.is_none() { read(&self.inner.backends).per_store.keys().cloned().collect() } else { BTreeSet::new() };
    let mut named_buckets = read(&self.inner.stores).snapshot_named();
    named_buckets.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
    let sync_writers = self.inner.has_backends.load(Ordering::Acquire);
    let mut entries = Vec::new();
    let mut store_versions = Vec::new();
    for (name, bucket) in named_buckets {
      if let Some(target) = store_filter {
        if name != target {
          continue;
        }
      } else if dedicated_stores.contains(&name) {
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
      for key in &g.sorted_keys {
        let Some(entry) = g.entries.get(key) else {
          continue;
        };
        if entry.expires_at.is_some_and(|exp| exp <= cur) {
          continue;
        }
        entries.push(KvLoadedEntry {
          store: name.clone(),
          key: key.to_string(),
          value: entry.value.to_vec(),
          expires_at_unix_ms: self.inner.expires_at_to_unix_ms(cur, entry.expires_at),
          version: entry.version,
        });
      }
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
      let version = if entry.version == 0 {
        g.next_version = g.next_version.wrapping_add(1);
        g.next_version
      } else {
        g.next_version = g.next_version.max(entry.version);
        entry.version
      };
      let key_arc: Arc<str> = Arc::from(entry.key.as_str());
      if is_new_key {
        g.sorted_keys.insert(Arc::clone(&key_arc));
      }
      if let Some(exp) = expires_at {
        g.expiry_heap.push(Reverse((exp, version, Arc::clone(&key_arc))));
      }
      let old = g.entries.insert(key_arc, KvEntry { value: Arc::from(entry.value), expires_at, version });
      let (old_had_ttl, new_has_ttl) = (old.as_ref().is_some_and(|e| e.expires_at.is_some()), expires_at.is_some());
      if !old_had_ttl && new_has_ttl {
        g.live_ttl_entries = g.live_ttl_entries.saturating_add(1);
      } else if old_had_ttl && !new_has_ttl {
        g.live_ttl_entries = g.live_ttl_entries.saturating_sub(1);
      }
      g.bytes = g.bytes.saturating_sub(old_bytes).saturating_add(new_bytes);
    }
    Ok(())
  }
  pub fn advance_clock(&self, delta: Duration) {
    let ms = u64::try_from(delta.as_millis()).unwrap_or(u64::MAX);
    let _ = self.inner.clock_offset_ms.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| Some(cur.saturating_add(ms)));
  }
  pub fn total_keys(&self) -> usize {
    self.inner.purge_all_expired(self.inner.now());
    self.inner.total_keys.load(Ordering::Acquire)
  }
  pub fn is_empty(&self) -> bool {
    self.total_keys() == 0
  }
  pub fn total_bytes(&self) -> usize {
    self.inner.purge_all_expired(self.inner.now());
    self.inner.total_bytes.load(Ordering::Acquire)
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
  pub(crate) fn max_batch_items(&self) -> usize {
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
    let Some(bucket) = self.inner.get_bucket(store) else {
      return Ok(false);
    };
    let (rk, rb, removed) = if let Some(ref be) = backend {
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
      be.apply(&KvMutation::Delete { store: store.to_owned(), key: key.to_owned(), next_version: None })?;
      let removed = write(&bucket.data).remove_entry(key, true);
      (0, 0, removed)
    } else {
      let mut g = write(&bucket.data);
      let (rk, rb) = if !g.expiry_heap.is_empty() { g.purge_expired(self.inner.now()) } else { (0, 0) };
      let removed = g.remove_entry(key, true);
      (rk, rb, removed)
    };
    let deleted = self.inner.finish_removed(rk, rb, removed);
    if deleted {
      self.maybe_auto_compact(backend.as_ref(), store);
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
  pub fn set(&self, store: String, key: String, value: Vec<u8>, ttl_ms: Option<u64>) -> Result<(), String> {
    if ttl_ms == Some(0) {
      self.try_delete(&store, &key)?;
      return Ok(());
    }
    let backend = self.inner.backend_for(&store);
    let mut now = None;
    let expires_at = self.inner.resolve_expires_at_lazy(&mut now, ttl_ms)?;
    if let Some(ref be) = backend {
      let bucket = self.inner.get_or_create_bucket(&store);
      let (old, _) = self.inner.put_with_backend((&store, &key), &bucket, value, expires_at, be.as_ref(), &mut now)?;
      drop(old);
      self.maybe_auto_compact(backend.as_ref(), &store);
      return Ok(());
    }
    let mut slot = Some(value);
    {
      let dir = read(&self.inner.stores);
      if let Some(bucket) = dir.get(&store) {
        let mut g = write(&bucket.data);
        self.inner.purge_bucket_lazy(&mut g, &mut now);
        match self.inner.put_into_bucket_in_mem((&store, &key), &mut g, slot.take().unwrap_or_default(), expires_at) {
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
    let bucket = self.inner.get_or_create_bucket(&store);
    let old = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
      self.inner.put_into_bucket_in_mem((&store, &key), g, slot.take().unwrap_or_default(), expires_at).map_err(|e| {
        e.map(|(ge, r)| {
          slot = Some(r);
          ge
        })
      })
    })?;
    drop(old);
    Ok(())
  }
  pub fn increment(&self, store: String, key: String, delta: i64, ttl_ms: Option<u64>) -> Result<i64, String> {
    let backend = self.inner.backend_for(&store);
    let (mut now, zero_ttl) = (None, ttl_ms == Some(0));
    let explicit_exp = if zero_ttl { None } else { self.inner.resolve_expires_at_lazy(&mut now, ttl_ms)? };
    let bucket = if zero_ttl {
      let Some(b) = self.inner.get_bucket(&store) else {
        return 0i64.checked_add(delta).ok_or_else(|| "kv increment overflow".to_owned());
      };
      b
    } else {
      self.inner.get_or_create_bucket(&store)
    };
    if let Some(ref be) = backend {
      let _wguard = lock(&bucket.write_mu);
      enum IncPlan {
        ZeroTtl { next: i64, delete: bool },
        Put { next: i64, exp: Option<Instant>, is_new_key: bool, old_bytes: usize, new_bytes: usize, mutation: KvMutation },
      }
      let plan = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
        let mut inner_now = None;
        let (current, existing_exp) = Self::parse_i64_entry(g.get_live_lazy(&key, &mut inner_now, || self.inner.now())).map_err(Err)?;
        let next = current.checked_add(delta).ok_or_else(|| Err("kv increment overflow".to_owned()))?;
        if zero_ttl {
          return Ok(IncPlan::ZeroTtl { next, delete: g.entries.contains_key(key.as_str()) });
        }
        let value = next.to_string().into_bytes();
        let exp = explicit_exp.or(existing_exp);
        let new_bytes = key.len().checked_add(value.len()).ok_or_else(|| Err("kv entry byte size overflow".to_owned()))?;
        let (old_bytes, is_new_key) = g.entries.get(key.as_str()).map_or((0, true), |e| (key.len().saturating_add(e.value.len()), false));
        self.inner.check_store_quota(&store, g, 0, usize::from(is_new_key), old_bytes, new_bytes).map_err(Err)?;
        self.inner.try_reserve_global(usize::from(is_new_key), old_bytes, new_bytes).map_err(Ok)?;
        let cur = *inner_now.get_or_insert_with(|| self.inner.now());
        let version = g.next_version.wrapping_add(1);
        let mutation = KvMutation::Put { store: store.clone(), key: key.clone(), value, expires_at_unix_ms: self.inner.expires_at_to_unix_ms(cur, exp), version };
        Ok(IncPlan::Put { next, exp, is_new_key, old_bytes, new_bytes, mutation })
      })?;
      let (next, old, removed) = match plan {
        IncPlan::ZeroTtl { next, delete } => {
          if delete {
            be.apply(&KvMutation::Delete { store: store.clone(), key: key.clone(), next_version: None })?;
          }
          let removed = if delete { write(&bucket.data).remove_entry(&key, true) } else { None };
          (next, None, removed)
        }
        IncPlan::Put { next, exp, is_new_key, old_bytes, new_bytes, mutation } => {
          if let Err(err) = be.apply(&mutation) {
            self.inner.rollback_global(usize::from(is_new_key), old_bytes, new_bytes);
            return Err(err);
          }
          let KvMutation::Put { value, .. } = mutation else {
            unreachable!("increment always constructs KvMutation::Put");
          };
          let mut g = write(&bucket.data);
          let (_, displaced, _) = g.insert_entry(&key, Arc::from(value), exp, true);
          (next, displaced, None)
        }
      };
      drop(_wguard);
      drop(old);
      self.inner.finish_removed(0, 0, removed);
      self.maybe_auto_compact(backend.as_ref(), &store);
      return Ok(next);
    }
    let (next, old, removed) = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
      let mut inner_now = None;
      let (current, existing_exp) = Self::parse_i64_entry(g.get_live_lazy(&key, &mut inner_now, || self.inner.now())).map_err(Err)?;
      let next = current.checked_add(delta).ok_or_else(|| Err("kv increment overflow".to_owned()))?;
      if zero_ttl {
        return Ok((next, None, g.remove_entry(&key, true)));
      }
      self.inner.put_into_bucket_in_mem((&store, &key), g, next.to_string().into_bytes(), explicit_exp.or(existing_exp)).map(|old| (next, old, None)).map_err(|e| e.map(|(ge, _)| ge))
    })?;
    drop(old);
    self.inner.finish_removed(0, 0, removed);
    Ok(next)
  }
  fn scan_keys_inner(&self, store: &str, prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>, max_bytes: Option<usize>, paginated: bool) -> Result<KvListKeysPageResponse, String> {
    let op = if paginated { "list_keys_page" } else { "list_keys" };
    let empty_encoded = Self::encoded_keys_size(0, 0, paginated, None).unwrap_or(usize::MAX);
    if let Some(cap) = max_bytes
      && empty_encoded > cap
    {
      return Err(format!("kv {op} payload ({empty_encoded} bytes) exceeds maximum allowed ({cap} bytes)"));
    }
    if paginated && limit == Some(0) {
      return Ok(KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });
    }
    let mut now = None;
    let query = KeyScanQuery { prefix, cursor, limit, max_bytes, paginated };
    let bucket = {
      let dir = read(&self.inner.stores);
      let Some(bucket) = dir.get(store) else {
        return Ok(KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });
      };
      let g = read(&bucket.data);
      let needs_purge = !g.expiry_heap.is_empty() && {
        let cur = *now.get_or_insert_with(|| self.inner.now());
        g.expiry_heap.peek().is_some_and(|Reverse((exp, _, _))| *exp <= cur)
      };
      if !needs_purge {
        return self.scan_sorted_keys(&g, &mut now, query);
      }
      Arc::clone(bucket)
    };
    let cur = *now.get_or_insert_with(|| self.inner.now());
    let _ = self.inner.try_purge_bucket(&bucket, cur);
    let g = read(&bucket.data);
    self.scan_sorted_keys(&g, &mut now, query)
  }
  fn scan_sorted_keys(&self, g: &StoreBucket, now: &mut Option<Instant>, query: KeyScanQuery<'_>) -> Result<KvListKeysPageResponse, String> {
    let KeyScanQuery { prefix, cursor, limit, max_bytes, paginated } = query;
    let op = if paginated { "list_keys_page" } else { "list_keys" };
    let all_live = g.expiry_heap.is_empty() || {
      let cur = *now.get_or_insert_with(|| self.inner.now());
      g.expiry_heap.peek().is_none_or(|Reverse((exp, _, _))| *exp > cur)
    };
    let pfx = prefix.filter(|p| !p.is_empty());
    let start_bound = match (cursor, pfx) {
      (Some(c), Some(p)) if c >= p => Bound::Excluded(c),
      (_, Some(p)) => Bound::Included(p),
      (Some(c), None) => Bound::Excluded(c),
      (None, None) => Bound::Unbounded,
    };
    let max_items = limit.map(|l| l as usize);
    let initial_cap = max_items.map_or_else(|| if pfx.is_none() { g.sorted_keys.len().min(1024) } else { 0 }, |l| l.min(g.sorted_keys.len()).min(1024));
    let (mut keys, mut keys_encoded_bytes, mut last_key_frame, mut has_more) = (Vec::with_capacity(initial_cap), 0usize, 0usize, false);
    for k in g.sorted_keys.range::<str, _>((start_bound, Bound::Unbounded)) {
      if pfx.is_some_and(|p| !k.starts_with(p)) {
        break;
      }
      if !all_live && g.get_live(k, *now.get_or_insert_with(|| self.inner.now())).is_none() {
        continue;
      }
      if let Some(cap) = max_bytes {
        let over = || format!("kv {op} payload exceeds maximum allowed ({cap} bytes)");
        let key_frame = postcard_varint_len(k.len()).checked_add(k.len()).ok_or_else(over)?;
        let next_kb = keys_encoded_bytes.checked_add(key_frame);
        if !paginated {
          let total = next_kb.and_then(|kb| Self::encoded_keys_size(keys.len() + 1, kb, false, None)).ok_or_else(over)?;
          if total > cap {
            return Err(format!("kv {op} payload ({total} bytes) exceeds maximum allowed ({cap} bytes)"));
          }
          keys_encoded_bytes = next_kb.unwrap_or(usize::MAX);
        } else if keys.is_empty() {
          if Self::encoded_keys_size(1, key_frame, true, None).is_none_or(|t| t > cap) {
            return Err(format!("kv list_keys_page single key ({} bytes) exceeds maximum allowed ({cap} bytes)", k.len()));
          }
          (keys_encoded_bytes, last_key_frame) = (key_frame, key_frame);
        } else if max_items.is_none_or(|lim| keys.len() < lim)
          && let Some(kb) = next_kb
          && Self::encoded_keys_size(keys.len() + 1, kb, true, Some(key_frame)).is_some_and(|t| t <= cap)
        {
          (keys_encoded_bytes, last_key_frame) = (kb, key_frame);
        } else {
          if Self::encoded_keys_size(keys.len(), keys_encoded_bytes, true, Some(last_key_frame)).is_none_or(|t| t > cap) {
            return Err(format!("kv list_keys_page single key with cursor exceeds maximum allowed ({cap} bytes)"));
          }
          has_more = true;
          break;
        }
      }
      keys.push(k.as_ref().to_owned());
    }
    Ok(KvListKeysPageResponse { next_cursor: has_more.then(|| keys.last().cloned()).flatten(), keys })
  }
  pub fn list_keys(&self, store: &str, prefix: Option<&str>) -> Vec<String> {
    self.scan_keys_inner(store, prefix, None, None, None, false).map(|r| r.keys).unwrap_or_default()
  }
  pub fn list_keys_bounded(&self, store: &str, prefix: Option<&str>, max_bytes: usize) -> Result<Vec<String>, String> {
    self.scan_keys_inner(store, prefix, None, None, Some(max_bytes), false).map(|r| r.keys)
  }
  pub fn list_keys_page(&self, store: &str, prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>, max_bytes: usize) -> Result<KvListKeysPageResponse, String> {
    self.scan_keys_inner(store, prefix, cursor, limit, Some(max_bytes), true)
  }
  pub fn get_versioned_shared(&self, store: &str, key: &str) -> Option<(Arc<[u8]>, u64)> {
    self.with_entry(store, key, |e| e.map(|e| (Arc::clone(&e.value), e.version)))
  }
  pub fn get_versioned(&self, store: &str, key: &str) -> Option<KvVersionedValue> {
    self.with_entry(store, key, |e| e.map(|e| KvVersionedValue { value: e.value.to_vec(), version: e.version }))
  }
  pub fn compare_and_swap(&self, store: String, key: String, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64>) -> Result<KvCasResult, String> {
    let backend = self.inner.backend_for(&store);
    let (mut now, zero_ttl) = (None, ttl_ms == Some(0));
    let expires_at = if zero_ttl { None } else { self.inner.resolve_expires_at_lazy(&mut now, ttl_ms)? };
    let bucket = if expected_version.is_some() || zero_ttl {
      let Some(existing) = self.inner.get_bucket(&store) else {
        return Ok(if expected_version.is_none() { KvCasResult::Swapped { version: 1 } } else { KvCasResult::Conflict { current_version: None } });
      };
      existing
    } else {
      self.inner.get_or_create_bucket(&store)
    };
    if let Some(ref be) = backend {
      let _wguard = lock(&bucket.write_mu);
      enum CasPlan {
        Conflict(Option<u64>),
        ZeroTtl { next_ver: u64, had_current: bool },
        Put { is_new_key: bool, old_bytes: usize, new_bytes: usize, version: u64, mutation: KvMutation },
      }
      let mut val_slot = Some(value);
      let plan = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
        let mut inner_now = None;
        let current_version = g.get_live_lazy(&key, &mut inner_now, || self.inner.now()).map(|e| e.version);
        if current_version != expected_version {
          return Ok(CasPlan::Conflict(current_version));
        }
        if zero_ttl {
          return Ok(CasPlan::ZeroTtl { next_ver: g.next_version.wrapping_add(1), had_current: current_version.is_some() });
        }
        let v_len = val_slot.as_ref().map_or(0, Vec::len);
        let new_bytes = key.len().checked_add(v_len).ok_or_else(|| Err("kv entry byte size overflow".to_owned()))?;
        let (old_bytes, is_new_key) = g.entries.get(key.as_str()).map_or((0, true), |e| (key.len().saturating_add(e.value.len()), false));
        self.inner.check_store_quota(&store, g, 0, usize::from(is_new_key), old_bytes, new_bytes).map_err(Err)?;
        self.inner.try_reserve_global(usize::from(is_new_key), old_bytes, new_bytes).map_err(Ok)?;
        let cur = *inner_now.get_or_insert_with(|| self.inner.now());
        let version = g.next_version.wrapping_add(1);
        let mutation =
          KvMutation::Put { store: store.clone(), key: key.clone(), value: val_slot.take().unwrap_or_default(), expires_at_unix_ms: self.inner.expires_at_to_unix_ms(cur, expires_at), version };
        Ok(CasPlan::Put { is_new_key, old_bytes, new_bytes, version, mutation })
      })?;
      let (result, old, removed) = match plan {
        CasPlan::Conflict(current_version) => (KvCasResult::Conflict { current_version }, None, None),
        CasPlan::ZeroTtl { next_ver, had_current } => {
          be.apply(&KvMutation::Delete { store: store.clone(), key: key.clone(), next_version: Some(next_ver) })?;
          let mut g = write(&bucket.data);
          let removed = had_current.then(|| g.remove_entry(&key, true)).flatten();
          g.next_version = next_ver;
          (KvCasResult::Swapped { version: next_ver }, None, removed)
        }
        CasPlan::Put { is_new_key, old_bytes, new_bytes, version, mutation } => {
          if let Err(err) = be.apply(&mutation) {
            self.inner.rollback_global(usize::from(is_new_key), old_bytes, new_bytes);
            return Err(err);
          }
          let KvMutation::Put { value, .. } = mutation else {
            unreachable!("compare_and_swap always constructs KvMutation::Put");
          };
          let mut g = write(&bucket.data);
          let (_, displaced, _) = g.insert_entry(&key, Arc::from(value), expires_at, true);
          (KvCasResult::Swapped { version }, displaced, None)
        }
      };
      drop(_wguard);
      drop(old);
      self.inner.finish_removed(0, 0, removed);
      if matches!(result, KvCasResult::Swapped { .. }) {
        self.maybe_auto_compact(backend.as_ref(), &store);
      }
      return Ok(result);
    }
    let mut slot = Some(value);
    let (result, old, removed) = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
      let mut inner_now = None;
      let current_version = g.get_live_lazy(&key, &mut inner_now, || self.inner.now()).map(|e| e.version);
      if current_version != expected_version {
        return Ok((KvCasResult::Conflict { current_version }, None, None));
      }
      if zero_ttl {
        let next_ver = g.next_version.wrapping_add(1);
        let removed = current_version.and_then(|_| g.remove_entry(&key, true));
        g.next_version = next_ver;
        return Ok((KvCasResult::Swapped { version: next_ver }, None, removed));
      }
      let v = slot.take().unwrap_or_default();
      match self.inner.put_into_bucket_in_mem((&store, &key), g, v, expires_at) {
        Ok(old) => Ok((KvCasResult::Swapped { version: g.next_version }, old, None)),
        Err(Ok((ge, returned))) => {
          slot = Some(returned);
          Err(Ok(ge))
        }
        Err(Err(fatal)) => Err(Err(fatal)),
      }
    })?;
    drop(old);
    self.inner.finish_removed(0, 0, removed);
    Ok(result)
  }
  pub fn get_many_bounded(&self, store: &str, keys: &[String], max_bytes: usize) -> Result<Vec<Option<Arc<[u8]>>>, String> {
    self.check_batch_len("get_many", keys.len())?;
    let min_encoded = postcard_varint_len(keys.len()).checked_add(keys.len());
    if min_encoded.is_none_or(|n| n > max_bytes) {
      return Err(format!("kv get_many payload exceeds maximum allowed ({max_bytes} bytes)"));
    }
    if keys.is_empty() {
      return Ok(Vec::new());
    }
    let dir = read(&self.inner.stores);
    let Some(bucket) = dir.get(store) else {
      return Ok(vec![None; keys.len()]);
    };
    let g = read(&bucket.data);
    let now = (g.live_ttl_entries > 0).then(|| self.inner.now());
    let (mut total_encoded, mut values) = (postcard_varint_len(keys.len()), Vec::with_capacity(keys.len()));
    for key in keys {
      let entry = match now {
        Some(t) => g.get_live(key.as_str(), t),
        None => g.entries.get(key.as_str()),
      };
      let item_bytes = match entry {
        Some(e) => 1usize.checked_add(postcard_varint_len(e.value.len())).and_then(|n| n.checked_add(e.value.len())),
        None => Some(1),
      };
      let next_total = item_bytes.and_then(|b| total_encoded.checked_add(b));
      let Some(next_total) = next_total else {
        return Err(format!("kv get_many payload exceeds maximum allowed ({max_bytes} bytes)"));
      };
      if next_total > max_bytes {
        return Err(format!("kv get_many payload ({next_total} bytes) exceeds maximum allowed ({max_bytes} bytes)"));
      }
      total_encoded = next_total;
      values.push(entry.map(|e| Arc::clone(&e.value)));
    }
    Ok(values)
  }
  pub fn set_many(&self, store: String, entries: Vec<KvSetEntry>, max_value_bytes: Option<usize>) -> Result<(), String> {
    self.check_batch_len("set_many", entries.len())?;
    if entries.is_empty() {
      return Ok(());
    }
    let mut now = None;
    let mut resolved: Vec<(KvSetEntry, Option<Instant>)> = Vec::with_capacity(entries.len());
    let mut strictly_sorted = true;
    for entry in entries {
      if let Some(max) = max_value_bytes {
        check_kv_val_len(entry.value.len(), max)?;
      }
      let exp = if entry.ttl_ms == Some(0) { None } else { self.inner.resolve_expires_at_lazy(&mut now, entry.ttl_ms)? };
      entry.key.len().checked_add(entry.value.len()).ok_or_else(|| "kv entry byte size overflow".to_owned())?;
      if strictly_sorted && resolved.last().is_some_and(|(prev, _)| prev.key >= entry.key) {
        strictly_sorted = false;
      }
      resolved.push((entry, exp));
    }
    if resolved.len() > 1 && !strictly_sorted {
      let mut last_idx: FxHashMap<&str, usize> = FxHashMap::with_capacity_and_hasher(resolved.len(), Default::default());
      for (idx, (entry, _)) in resolved.iter().enumerate() {
        last_idx.insert(entry.key.as_str(), idx);
      }
      if last_idx.len() < resolved.len() {
        let mut keep = vec![false; resolved.len()];
        last_idx.into_values().for_each(|idx| keep[idx] = true);
        let mut i = 0;
        resolved.retain(|_| {
          i += 1;
          keep[i - 1]
        });
      }
    }
    let bucket = if resolved.iter().any(|(e, _)| e.ttl_ms != Some(0)) {
      self.inner.get_or_create_bucket(&store)
    } else {
      let Some(b) = self.inner.get_bucket(&store) else {
        return Ok(());
      };
      b
    };
    let backend = self.inner.backend_for(&store);
    let mut effective_slot = Some(resolved);
    let compute_batch_deltas = |g: &StoreBucket, effective: &[(KvSetEntry, Option<Instant>)]| -> Result<(usize, usize, usize, usize), String> {
      let (mut added_keys, mut removed_keys, mut old_bytes, mut new_bytes) = (0usize, 0usize, 0usize, 0usize);
      for (entry, _) in effective {
        let existing = g.entries.get(entry.key.as_str());
        if let Some(e) = existing {
          old_bytes = old_bytes.checked_add(entry.key.len().saturating_add(e.value.len())).ok_or_else(|| "kv store byte size overflow".to_owned())?;
        }
        if entry.ttl_ms == Some(0) {
          if existing.is_some() {
            removed_keys += 1;
          }
        } else {
          if existing.is_none() {
            added_keys += 1;
          }
          let entry_bytes = entry.key.len().checked_add(entry.value.len()).ok_or_else(|| "kv entry byte size overflow".to_owned())?;
          new_bytes = new_bytes.checked_add(entry_bytes).ok_or_else(|| "kv store byte size overflow".to_owned())?;
        }
      }
      Ok((added_keys, removed_keys, old_bytes, new_bytes))
    };
    let apply_batch = |g: &mut StoreBucket, batch: Vec<(KvSetEntry, Option<Instant>)>| -> Vec<KvEntry> {
      let (mut displaced, mut touched_ttl) = (Vec::new(), false);
      for (entry, expires_at) in batch {
        if entry.ttl_ms == Some(0) {
          if let Some((_, old)) = g.remove_entry(&entry.key, false) {
            touched_ttl |= old.expires_at.is_some();
            displaced.push(old);
          }
        } else {
          let (_, old, t) = g.insert_entry(&entry.key, Arc::from(entry.value), expires_at, false);
          touched_ttl |= t;
          if let Some(old) = old {
            displaced.push(old);
          }
        }
      }
      if touched_ttl {
        g.maybe_compact_expiry_heap();
      }
      displaced
    };
    if let Some(ref be) = backend {
      let _wguard = lock(&bucket.write_mu);
      let (added_keys, removed_keys, old_bytes, new_bytes, net_add_keys, batch_ops, put_expirations) = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
        let effective = effective_slot.as_deref().unwrap_or(&[]);
        let (added_keys, removed_keys, old_bytes, new_bytes) = compute_batch_deltas(g, effective).map_err(Err)?;
        let net_add_keys = added_keys.saturating_sub(removed_keys);
        self.inner.check_store_quota(&store, g, removed_keys, added_keys, old_bytes, new_bytes).map_err(Err)?;
        self.inner.try_reserve_global(net_add_keys, old_bytes, new_bytes).map_err(Ok)?;
        let cur = self.inner.now();
        let mut next_ver = g.next_version;
        let taken = effective_slot.take().unwrap_or_default();
        let mut ops = Vec::with_capacity(taken.len());
        let mut put_exps = Vec::with_capacity(taken.len());
        for (entry, expires_at) in taken {
          if entry.ttl_ms == Some(0) {
            if g.entries.contains_key(entry.key.as_str()) {
              ops.push(KvBatchMutation::Delete { key: entry.key });
            }
          } else {
            next_ver = next_ver.wrapping_add(1);
            ops.push(KvBatchMutation::Put { key: entry.key, value: entry.value, expires_at_unix_ms: self.inner.expires_at_to_unix_ms(cur, expires_at), version: next_ver });
            put_exps.push(expires_at);
          }
        }
        Ok((added_keys, removed_keys, old_bytes, new_bytes, net_add_keys, ops, put_exps))
      })?;
      let batch_ops = if batch_ops.is_empty() {
        batch_ops
      } else {
        let mutation = KvMutation::Batch { store: store.clone(), ops: batch_ops };
        if let Err(err) = be.apply(&mutation) {
          self.inner.rollback_global(net_add_keys, old_bytes, new_bytes);
          return Err(err);
        }
        let KvMutation::Batch { ops, .. } = mutation else {
          unreachable!("set_many always constructs KvMutation::Batch");
        };
        ops
      };
      if removed_keys > added_keys {
        self.inner.total_keys.fetch_sub(removed_keys - added_keys, Ordering::AcqRel);
      }
      let displaced = {
        let mut g = write(&bucket.data);
        let (mut displaced, mut touched_ttl, mut exps) = (Vec::new(), false, put_expirations.into_iter());
        for op in batch_ops {
          match op {
            KvBatchMutation::Delete { key } => {
              if let Some((_, old)) = g.remove_entry(&key, false) {
                touched_ttl |= old.expires_at.is_some();
                displaced.push(old);
              }
            }
            KvBatchMutation::Put { key, value, .. } => {
              let (_, old, t) = g.insert_entry(&key, Arc::from(value), exps.next().flatten(), false);
              touched_ttl |= t;
              if let Some(old) = old {
                displaced.push(old);
              }
            }
          }
        }
        if touched_ttl {
          g.maybe_compact_expiry_heap();
        }
        displaced
      };
      drop(_wguard);
      drop(displaced);
      self.maybe_auto_compact(backend.as_ref(), &store);
      return Ok(());
    }
    let displaced = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
      let effective = effective_slot.as_deref().unwrap_or(&[]);
      let (added_keys, removed_keys, old_bytes, new_bytes) = compute_batch_deltas(g, effective).map_err(Err)?;
      let net_add_keys = added_keys.saturating_sub(removed_keys);
      self.inner.check_store_quota(&store, g, removed_keys, added_keys, old_bytes, new_bytes).map_err(Err)?;
      self.inner.try_reserve_global(net_add_keys, old_bytes, new_bytes).map_err(Ok)?;
      if removed_keys > added_keys {
        self.inner.total_keys.fetch_sub(removed_keys - added_keys, Ordering::AcqRel);
      }
      Ok(apply_batch(g, effective_slot.take().unwrap_or_default()))
    })?;
    drop(displaced);
    Ok(())
  }
  pub fn delete_many(&self, store: &str, keys: &[String]) -> Result<u32, String> {
    self.check_batch_len("delete_many", keys.len())?;
    if keys.is_empty() {
      return Ok(0);
    }
    let backend = self.inner.backend_for(store);
    let Some(bucket) = self.inner.get_bucket(store) else {
      return Ok(0);
    };
    let _wguard = backend.as_ref().map(|_| lock(&bucket.write_mu));
    let (rk, rb, ops) = {
      let mut g = write(&bucket.data);
      let (rk, rb) = if !g.expiry_heap.is_empty() { g.purge_expired(self.inner.now()) } else { (0, 0) };
      let ops = if backend.is_some() {
        let mut seen = BTreeSet::new();
        keys.iter().filter(|k| g.entries.contains_key(k.as_str()) && seen.insert(k.as_str())).map(|k| KvBatchMutation::Delete { key: k.clone() }).collect()
      } else {
        Vec::new()
      };
      (rk, rb, ops)
    };
    if rk > 0 || rb > 0 {
      self.inner.apply_purged(rk, rb);
    }
    if let Some(ref be) = backend
      && !ops.is_empty()
    {
      be.apply(&KvMutation::Batch { store: store.to_owned(), ops })?;
    }
    let (deleted_count, deleted_bytes, displaced) = {
      let mut g = write(&bucket.data);
      let (mut deleted_count, mut deleted_bytes) = (0usize, 0usize);
      let (mut displaced, mut touched_ttl) = (Vec::new(), false);
      for key in keys {
        if let Some((entry_bytes, old)) = g.remove_entry(key.as_str(), false) {
          if old.expires_at.is_some() {
            touched_ttl = true;
          }
          deleted_count = deleted_count.saturating_add(1);
          deleted_bytes = deleted_bytes.saturating_add(entry_bytes);
          displaced.push(old);
        }
      }
      if touched_ttl {
        g.maybe_compact_expiry_heap();
      }
      (deleted_count, deleted_bytes, displaced)
    };
    drop(_wguard);
    drop(displaced);
    self.inner.apply_purged(deleted_count, deleted_bytes);
    if deleted_count > 0 {
      self.maybe_auto_compact(backend.as_ref(), store);
    }
    Ok(u32::try_from(deleted_count).unwrap_or(u32::MAX))
  }
  pub fn export_snapshot(&self) -> Result<Vec<u8>, String> {
    struct RawBytes<'a>(&'a [u8]);
    impl serde::Serialize for RawBytes<'_> {
      fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.0)
      }
    }
    fn push_entry<'a>(scratch: &mut Vec<(&'a str, RawBytes<'a>, Option<u64>)>, cur: Option<Instant>, key: &'a str, entry: &'a KvEntry) {
      let ttl = match (cur, entry.expires_at) {
        (Some(t), Some(exp)) => {
          if exp <= t {
            return;
          }
          Some(u64::try_from(exp.saturating_duration_since(t).as_millis()).unwrap_or(MAX_DURATION_MS).clamp(1, MAX_DURATION_MS))
        }
        _ => None,
      };
      scratch.push((key, RawBytes(entry.value.as_ref()), ttl));
    }
    let mut now: Option<Instant> = None;
    let mut named_buckets = read(&self.inner.stores).snapshot_named();
    named_buckets.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
    let mut out = Vec::with_capacity(self.inner.total_bytes.load(Ordering::Acquire).min(256 * 1024).saturating_add(64));
    out.extend_from_slice(&[KV_SNAPSHOT_VERSION, 0]);
    let mut non_empty_stores = 0usize;
    for (name, bucket) in named_buckets {
      let g = read(&bucket.data);
      if g.entries.is_empty() {
        continue;
      }
      let mut scratch = Vec::with_capacity(g.entries.len());
      let cur = (g.live_ttl_entries > 0).then(|| *now.get_or_insert_with(|| self.inner.now()));
      for key in &g.sorted_keys {
        if let Some(entry) = g.entries.get(key) {
          push_entry(&mut scratch, cur, key.as_ref(), entry);
        }
      }
      if scratch.is_empty() {
        continue;
      }
      out = postcard::to_extend(&(name.as_str(), &scratch), out).map_err(|e| format!("failed to encode kv snapshot: {e}"))?;
      non_empty_stores += 1;
    }
    if non_empty_stores < 128 {
      out[1] = non_empty_stores as u8;
    } else {
      let mut hdr = Vec::with_capacity(10);
      hdr = postcard::to_extend(&non_empty_stores, hdr).map_err(|e| format!("failed to encode kv snapshot: {e}"))?;
      out.splice(1..2, hdr);
    }
    Ok(out)
  }
  pub fn import_snapshot(&self, bytes: &[u8]) -> Result<usize, String> {
    const MAX_SNAPSHOT_STORE_NAME_BYTES: usize = 1024;
    let (max_keys_per_store, max_total_keys, max_total_bytes) =
      (self.inner.max_keys_per_store.load(Ordering::Acquire), self.inner.max_total_keys.load(Ordering::Acquire), self.inner.max_total_bytes.load(Ordering::Acquire));
    let max_stores = max_total_keys.saturating_add(64);
    let max_snapshot_bytes = max_total_bytes.saturating_add(max_total_keys.saturating_mul(64)).saturating_add(max_stores.saturating_mul(MAX_SNAPSHOT_STORE_NAME_BYTES + 16)).saturating_add(4096);
    if bytes.len() > max_snapshot_bytes {
      return Err(format!("kv snapshot size ({} bytes) exceeds maximum allowed ({max_snapshot_bytes} bytes)", bytes.len()));
    }
    let (&version, _) = bytes.split_first().ok_or_else(|| "failed to decode kv snapshot: unexpected end".to_owned())?;
    if version != KV_SNAPSHOT_VERSION {
      return Err(format!("unsupported kv snapshot version {version} (expected {KV_SNAPSHOT_VERSION})"));
    }
    type WireEntry<'a> = (&'a str, &'a [u8], Option<u64>);
    type StagedEntry<'a> = (&'a str, &'a [u8], Option<Instant>);
    #[derive(serde::Deserialize)]
    struct SnapshotWire<'a> {
      _version: u8,
      #[serde(borrow)]
      stores: Vec<(&'a str, Vec<WireEntry<'a>>)>,
    }
    let (wire, rest): (SnapshotWire<'_>, &[u8]) = postcard::take_from_bytes(bytes).map_err(|e| match e {
      postcard::Error::DeserializeUnexpectedEnd => "failed to decode kv snapshot: declared length exceeds allowed limit (unexpected end)".to_owned(),
      other => format!("failed to decode kv snapshot: {other}"),
    })?;
    if !rest.is_empty() {
      return Err(format!("kv snapshot contains {} trailing byte(s)", rest.len()));
    }
    if wire.stores.len() > max_stores {
      return Err(format!("kv snapshot store count ({}) exceeds allowed limit", wire.stores.len()));
    }
    let (mut now, mut all_canonical, mut prev_store) = (None, true, None::<&str>);
    for (name, entries) in &wire.stores {
      if name.len() > MAX_SNAPSHOT_STORE_NAME_BYTES {
        return Err(format!("kv snapshot store name length ({}) exceeds allowed limit", name.len()));
      }
      if entries.is_empty() {
        all_canonical = false;
        continue;
      }
      if prev_store.is_some_and(|p| p >= *name) {
        all_canonical = false;
      }
      prev_store = Some(name);
      let mut prev_key: Option<&str> = None;
      for &(key, _, ttl_ms) in entries {
        if let Some(ms) = ttl_ms
          && ms > MAX_DURATION_MS
        {
          return Err(format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_DURATION_MS}ms)"));
        }
        if ttl_ms == Some(0) || prev_key.is_some_and(|p| p >= key) {
          all_canonical = false;
        }
        prev_key = Some(key);
      }
    }
    let staged: Vec<(&str, Vec<StagedEntry<'_>>)> = if all_canonical {
      wire
        .stores
        .into_iter()
        .map(|(n, raw)| Ok((n, raw.into_iter().map(|(k, v, ttl)| Ok((k, v, self.inner.resolve_expires_at_lazy(&mut now, ttl)?))).collect::<Result<Vec<_>, String>>()?)))
        .collect::<Result<Vec<_>, String>>()?
    } else {
      let mut map = std::collections::BTreeMap::<_, FxHashMap<_, _>>::new();
      for (name, raw) in wire.stores {
        let bm = map.entry(name).or_insert_with(|| FxHashMap::with_capacity_and_hasher(raw.len().min(max_keys_per_store), Default::default()));
        for (k, v, ttl) in raw {
          if ttl == Some(0) {
            continue;
          }
          bm.insert(k, (v, self.inner.resolve_expires_at_lazy(&mut now, ttl)?));
        }
      }
      map.into_iter().filter(|(_, e)| !e.is_empty()).map(|(n, e)| (n, e.into_iter().map(|(k, (v, exp))| (k, v, exp)).collect())).collect()
    };
    if staged.is_empty() {
      return Ok(0);
    }
    let has_backends = self.inner.has_backends.load(Ordering::Acquire);
    let target_buckets: Vec<Arc<BucketSlot>> = staged.iter().map(|(name, _)| self.inner.get_or_create_bucket(name)).collect();
    let _write_guards: Vec<_> = if has_backends { target_buckets.iter().map(|b| lock(&b.write_mu)).collect() } else { Vec::new() };
    let mut locked_existing: Vec<Option<_>> = target_buckets
      .iter()
      .map(|b| {
        let mut g = write(&b.data);
        self.inner.purge_bucket_lazy(&mut g, &mut now);
        Some(g)
      })
      .collect();
    struct PendingStoreImport {
      backend: Option<Arc<dyn KvBackend>>,
      ops: Vec<KvBatchMutation>,
      added_keys: usize,
      old_bytes: usize,
      new_bytes: usize,
    }
    let (mut total_added_keys, mut total_old_bytes, mut total_new_bytes) = (0usize, 0usize, 0usize);
    let mut per_store_mutations: Vec<PendingStoreImport> = Vec::with_capacity(staged.len());
    for ((store_name, entries), g_opt) in staged.iter().zip(locked_existing.iter()) {
      let Some(g) = g_opt.as_ref() else {
        continue;
      };
      let (mut store_added_keys, mut store_old_bytes, mut store_new_bytes) = (0usize, 0usize, 0usize);
      for (key, val, _) in entries {
        let entry_bytes = key.len().checked_add(val.len()).ok_or_else(|| "kv entry byte size overflow".to_owned())?;
        store_new_bytes = store_new_bytes.checked_add(entry_bytes).ok_or_else(|| "kv store byte size overflow".to_owned())?;
        if let Some(existing) = g.entries.get(*key) {
          store_old_bytes = store_old_bytes.saturating_add(key.len().saturating_add(existing.value.len()));
        } else {
          store_added_keys = store_added_keys.saturating_add(1);
        }
      }
      self.inner.check_store_quota(store_name, g, 0, store_added_keys, store_old_bytes, store_new_bytes)?;
      let backend = if has_backends { self.inner.backend_for(store_name) } else { None };
      let ops = if backend.is_some() {
        let cur = *now.get_or_insert_with(|| self.inner.now());
        let mut next_ver = g.next_version;
        entries
          .iter()
          .map(|(k, v, exp)| {
            next_ver = next_ver.wrapping_add(1);
            KvBatchMutation::Put { key: (*k).to_owned(), value: v.to_vec(), expires_at_unix_ms: self.inner.expires_at_to_unix_ms(cur, *exp), version: next_ver }
          })
          .collect()
      } else {
        Vec::new()
      };
      per_store_mutations.push(PendingStoreImport { backend, ops, added_keys: store_added_keys, old_bytes: store_old_bytes, new_bytes: store_new_bytes });
      total_added_keys = total_added_keys.checked_add(store_added_keys).ok_or_else(|| "kv total key count overflow".to_owned())?;
      total_old_bytes = total_old_bytes.saturating_add(store_old_bytes);
      total_new_bytes = total_new_bytes.checked_add(store_new_bytes).ok_or_else(|| "kv global byte size overflow".to_owned())?;
    }
    if self.inner.try_reserve_global(total_added_keys, total_old_bytes, total_new_bytes).is_err() {
      let other_buckets: Vec<_> = read(&self.inner.stores).snapshot_named().into_iter().filter(|(name, _)| staged.binary_search_by_key(&name.as_str(), |(s, _)| *s).is_err()).collect();
      let cur = *now.get_or_insert_with(|| self.inner.now());
      for (_, bucket) in other_buckets {
        let _ = self.inner.try_purge_bucket(&bucket, cur);
      }
      self.inner.try_reserve_global(total_added_keys, total_old_bytes, total_new_bytes).map_err(KvInner::format_reserve_err)?;
    }
    for (guard, pending) in locked_existing.iter_mut().zip(&per_store_mutations) {
      if pending.backend.is_some() {
        *guard = None;
      }
    }
    let (mut imported, mut displaced) = (0usize, Vec::new());
    let mut compact_targets: Vec<(String, Arc<dyn KvBackend>)> = Vec::new();
    let mut remaining_stores = staged.into_iter().zip(target_buckets.iter()).zip(locked_existing).zip(per_store_mutations);
    while let Some(((((store_name, entries), bucket), existing_guard), pending)) = remaining_stores.next() {
      let PendingStoreImport { backend, ops, added_keys: s_add, old_bytes: s_old, new_bytes: s_new } = pending;
      let applied_ops = if let Some(ref be) = backend
        && !ops.is_empty()
      {
        let mutation = KvMutation::Batch { store: store_name.to_owned(), ops };
        if let Err(err) = be.apply(&mutation) {
          self.inner.rollback_global(s_add, s_old, s_new);
          for (_, rem) in remaining_stores {
            self.inner.rollback_global(rem.added_keys, rem.old_bytes, rem.new_bytes);
          }
          return Err(err);
        }
        let KvMutation::Batch { ops, .. } = mutation else {
          unreachable!("import_snapshot always constructs KvMutation::Batch");
        };
        ops
      } else {
        ops
      };
      {
        let mut g = existing_guard.unwrap_or_else(|| write(&bucket.data));
        if s_add > 0 {
          g.entries.reserve(s_add);
        }
        let mut touched_ttl = false;
        if !applied_ops.is_empty() {
          for (op, (_, _, expires_at)) in applied_ops.into_iter().zip(entries) {
            if let KvBatchMutation::Put { key, value, .. } = op {
              let (_, old, t) = g.insert_entry(&key, Arc::from(value), expires_at, false);
              touched_ttl |= t;
              if let Some(old) = old {
                displaced.push(old);
              }
              imported = imported.saturating_add(1);
            }
          }
        } else {
          for (key, val, expires_at) in entries {
            let (_, old, t) = g.insert_entry(key, Arc::from(val), expires_at, false);
            touched_ttl |= t;
            if let Some(old) = old {
              displaced.push(old);
            }
            imported = imported.saturating_add(1);
          }
        }
        if touched_ttl {
          g.maybe_compact_expiry_heap();
        }
      }
      if let Some(be) = backend {
        compact_targets.push((store_name.to_owned(), be));
      }
    }
    drop((_write_guards, displaced));
    for (store_name, be) in compact_targets {
      self.maybe_auto_compact(Some(&be), &store_name);
    }
    Ok(imported)
  }
}
const KV_SNAPSHOT_VERSION: u8 = 1;
#[cfg(not(target_arch = "wasm32"))]
const KV_WAL_MAGIC: &[u8; 8] = b"CKVWAL01";
#[cfg(not(target_arch = "wasm32"))]
const KV_WAL_FRAME_MUTATION: u8 = 1;
#[cfg(not(target_arch = "wasm32"))]
const KV_WAL_FRAME_SNAPSHOT: u8 = 2;
#[cfg(not(target_arch = "wasm32"))]
const KV_WAL_FRAME_SNAPSHOT_CHUNK: u8 = 3;
#[cfg(not(target_arch = "wasm32"))]
const KV_WAL_FRAME_HDR_LEN: usize = 1 + 4 + 32;
#[cfg(not(target_arch = "wasm32"))]
const DEFAULT_WAL_COMPACT_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
const DEFAULT_WAL_COMPACT_THRESHOLD_OPS: u64 = 4_096;
#[cfg(not(target_arch = "wasm32"))]
pub const MAX_WAL_FRAME_BYTES: usize = 64 * 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
const WAL_SNAPSHOT_CHUNK_TARGET_BYTES: usize = 4 * 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_WAL_BYTES: u64 = 128 * 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
struct WalFileState {
  file: std::fs::File,
  file_bytes: u64,
  ops_since_compact: u64,
  compact_seq: u64,
  compaction_deltas: Option<Vec<Vec<u8>>>,
}
#[cfg(not(target_arch = "wasm32"))]
pub struct PostcardWalBackend {
  path: std::path::PathBuf,
  inner: Mutex<WalFileState>,
  compact_mu: Mutex<()>,
  compact_threshold_bytes: AtomicU64,
  compact_threshold_ops: AtomicU64,
  max_wal_bytes: AtomicU64,
  sync_on_write: AtomicBool,
  needs_compact: AtomicBool,
  fault_partial_write_bytes: AtomicUsize,
}
#[cfg(not(target_arch = "wasm32"))]
impl PostcardWalBackend {
  pub fn open(path: impl Into<std::path::PathBuf>) -> Result<Self, String> {
    use std::io::Write;
    let path = path.into();
    if let Some(parent) = path.parent()
      && !parent.as_os_str().is_empty()
    {
      std::fs::create_dir_all(parent).map_err(|e| format!("failed to create WAL directory {}: {e}", parent.display()))?;
    }
    let mut file = std::fs::OpenOptions::new().create(true).read(true).append(true).open(&path).map_err(|e| format!("failed to open KV WAL {}: {e}", path.display()))?;
    let mut file_bytes = file.metadata().map_err(|e| format!("failed to stat KV WAL {}: {e}", path.display()))?.len();
    if file_bytes == 0 {
      file.write_all(KV_WAL_MAGIC).map_err(|e| format!("failed to write KV WAL header {}: {e}", path.display()))?;
      file.flush().map_err(|e| format!("failed to flush KV WAL header {}: {e}", path.display()))?;
      file_bytes = KV_WAL_MAGIC.len() as u64;
    }
    Ok(Self {
      path,
      inner: Mutex::new(WalFileState { file, file_bytes, ops_since_compact: 0, compact_seq: 0, compaction_deltas: None }),
      compact_mu: Mutex::new(()),
      compact_threshold_bytes: AtomicU64::new(DEFAULT_WAL_COMPACT_THRESHOLD_BYTES),
      compact_threshold_ops: AtomicU64::new(DEFAULT_WAL_COMPACT_THRESHOLD_OPS),
      max_wal_bytes: AtomicU64::new(DEFAULT_MAX_WAL_BYTES),
      sync_on_write: AtomicBool::new(false),
      needs_compact: AtomicBool::new(false),
      fault_partial_write_bytes: AtomicUsize::new(0),
    })
  }
  pub fn path(&self) -> &std::path::Path {
    &self.path
  }
  pub fn with_compact_threshold_bytes(self, bytes: u64) -> Self {
    self.compact_threshold_bytes.store(bytes.max(1), Ordering::Release);
    self
  }
  pub fn with_compact_threshold_ops(self, ops: u64) -> Self {
    self.compact_threshold_ops.store(ops.max(1), Ordering::Release);
    self
  }
  pub fn with_max_wal_bytes(self, max_bytes: u64) -> Self {
    self.max_wal_bytes.store(max_bytes.max(KV_WAL_MAGIC.len() as u64), Ordering::Release);
    self
  }
  pub fn with_sync_on_write(self, sync: bool) -> Self {
    self.sync_on_write.store(sync, Ordering::Release);
    self
  }
  #[doc(hidden)]
  pub fn inject_partial_write_failure(&self, partial_bytes: usize) {
    self.fault_partial_write_bytes.store(partial_bytes, Ordering::Release);
  }
  fn frame_checksum(frame_type: u8, len_le: [u8; 4], payload: &[u8]) -> [u8; 32] {
    let mut hasher = cordis_integrity::Blake3Hasher::new();
    hasher.update(&[frame_type]);
    hasher.update(&len_le);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
  }
  fn encode_frame(frame_type: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > MAX_WAL_FRAME_BYTES {
      return Err(format!("KV WAL frame payload ({} bytes) exceeds maximum allowed ({MAX_WAL_FRAME_BYTES} bytes)", payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| "KV WAL frame exceeds u32 maximum".to_owned())?;
    let len_le = len.to_le_bytes();
    let checksum = Self::frame_checksum(frame_type, len_le, payload);
    let mut out = Vec::with_capacity(KV_WAL_FRAME_HDR_LEN.saturating_add(payload.len()));
    out.push(frame_type);
    out.extend_from_slice(&len_le);
    out.extend_from_slice(&checksum);
    out.extend_from_slice(payload);
    Ok(out)
  }
  fn encode_snapshot_frames(loaded_state: &KvLoadedState) -> Result<Vec<Vec<u8>>, String> {
    #[derive(serde::Serialize)]
    struct KvLoadedStateRef<'a> {
      entries: &'a [KvLoadedEntry],
      store_versions: &'a [(String, u64)],
    }
    let mut frames = Vec::new();
    let mut first = true;
    let mut idx = 0usize;
    let total = loaded_state.entries.len();
    loop {
      let start = idx;
      let mut est_bytes = if first { loaded_state.store_versions.iter().map(|(s, _)| s.len().saturating_add(16)).sum::<usize>() } else { 0 };
      while idx < total {
        let entry = &loaded_state.entries[idx];
        let entry_est = entry.store.len().saturating_add(entry.key.len()).saturating_add(entry.value.len()).saturating_add(32);
        if idx > start && est_bytes.saturating_add(entry_est) > WAL_SNAPSHOT_CHUNK_TARGET_BYTES {
          break;
        }
        est_bytes = est_bytes.saturating_add(entry_est);
        idx += 1;
      }
      let chunk_state = KvLoadedStateRef { entries: &loaded_state.entries[start..idx], store_versions: if first { &loaded_state.store_versions } else { &[] } };
      let payload = crate::wire::codec::encode_bounded(&chunk_state, MAX_WAL_FRAME_BYTES).map_err(|e| format!("failed to encode KV WAL snapshot: {e}"))?;
      let frame_type = if first { KV_WAL_FRAME_SNAPSHOT } else { KV_WAL_FRAME_SNAPSHOT_CHUNK };
      frames.push(Self::encode_frame(frame_type, &payload)?);
      first = false;
      if idx >= total {
        break;
      }
    }
    Ok(frames)
  }
  fn decode_snapshot_payload(payload: &[u8]) -> Result<KvLoadedState, String> {
    if let Ok((state, rest)) = postcard::take_from_bytes::<KvLoadedState>(payload)
      && rest.is_empty()
    {
      return Ok(state);
    }
    if let Ok(((_legacy_snap, state), rest)) = postcard::take_from_bytes::<(Vec<u8>, KvLoadedState)>(payload)
      && rest.is_empty()
    {
      return Ok(state);
    }
    Err("invalid KV WAL snapshot payload".to_owned())
  }
  fn write_compacted_file(&self, loaded_state: &KvLoadedState) -> Result<(), String> {
    use std::io::Write;
    let frames = Self::encode_snapshot_frames(loaded_state)?;
    let tmp_path = {
      let mut state = lock(&self.inner);
      state.compact_seq = state.compact_seq.wrapping_add(1);
      let file_name = self.path.file_name().and_then(|n| n.to_str()).unwrap_or("kv.wal");
      self.path.with_file_name(format!(".{file_name}.tmp.{}.{}", std::process::id(), state.compact_seq))
    };
    let mut tmp = std::fs::OpenOptions::new().create_new(true).write(true).open(&tmp_path).map_err(|e| format!("failed to create KV WAL temp file {}: {e}", tmp_path.display()))?;
    let mut written_bytes = KV_WAL_MAGIC.len() as u64;
    let write_res: Result<(), String> = (|| {
      tmp.write_all(KV_WAL_MAGIC).map_err(|e| format!("failed to write KV WAL temp header: {e}"))?;
      for frame in &frames {
        tmp.write_all(frame).map_err(|e| format!("failed to write KV WAL temp snapshot: {e}"))?;
        written_bytes = written_bytes.saturating_add(frame.len() as u64);
      }
      Ok(())
    })();
    if let Err(err) = write_res {
      drop(tmp);
      let _ = std::fs::remove_file(&tmp_path);
      return Err(err);
    }
    let mut state = lock(&self.inner);
    let deltas = state.compaction_deltas.take().unwrap_or_default();
    let delta_ops = deltas.len() as u64;
    let finalize_res: Result<(), String> = (|| {
      for frame in &deltas {
        tmp.write_all(frame).map_err(|e| format!("failed to write KV WAL temp delta: {e}"))?;
        written_bytes = written_bytes.saturating_add(frame.len() as u64);
      }
      tmp.flush().map_err(|e| format!("failed to flush KV WAL temp file: {e}"))?;
      if self.sync_on_write.load(Ordering::Acquire) {
        tmp.sync_data().map_err(|e| format!("failed to sync KV WAL temp file: {e}"))?;
      }
      Ok(())
    })();
    drop(tmp);
    if let Err(err) = finalize_res {
      let _ = std::fs::remove_file(&tmp_path);
      return Err(err);
    }
    std::fs::rename(&tmp_path, &self.path).map_err(|e| {
      let _ = std::fs::remove_file(&tmp_path);
      format!("failed to commit compacted KV WAL {}: {e}", self.path.display())
    })?;
    state.file = std::fs::OpenOptions::new().create(true).read(true).append(true).open(&self.path).map_err(|e| format!("failed to reopen compacted KV WAL {}: {e}", self.path.display()))?;
    state.file_bytes = written_bytes;
    state.ops_since_compact = delta_ops;
    self.needs_compact.store(false, Ordering::Release);
    Ok(())
  }
  fn apply_mutation_to_replay(entries: &mut FxHashMap<(String, String), KvLoadedEntry>, store_versions: &mut FxHashMap<String, u64>, mutation: KvMutation) {
    match mutation {
      KvMutation::Put { store, key, value, expires_at_unix_ms, version } => {
        let ver_slot = store_versions.entry(store.clone()).or_insert(0);
        if version > *ver_slot {
          *ver_slot = version;
        }
        entries.insert((store.clone(), key.clone()), KvLoadedEntry { store, key, value, expires_at_unix_ms, version });
      }
      KvMutation::Delete { store, key, next_version } => {
        if let Some(v) = next_version {
          let ver_slot = store_versions.entry(store.clone()).or_insert(0);
          if v > *ver_slot {
            *ver_slot = v;
          }
        }
        entries.remove(&(store, key));
      }
      KvMutation::Batch { store, ops } => {
        let ver_slot = store_versions.entry(store.clone()).or_insert(0);
        for op in ops {
          match op {
            KvBatchMutation::Put { key, value, expires_at_unix_ms, version } => {
              if version > *ver_slot {
                *ver_slot = version;
              }
              entries.insert((store.clone(), key.clone()), KvLoadedEntry { store: store.clone(), key, value, expires_at_unix_ms, version });
            }
            KvBatchMutation::Delete { key } => {
              entries.remove(&(store.clone(), key));
            }
          }
        }
      }
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl KvBackend for PostcardWalBackend {
  fn load(&self) -> Result<KvLoadedState, String> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut state = lock(&self.inner);
    let max_wal_bytes = self.max_wal_bytes.load(Ordering::Acquire);
    let meta_len = state.file.metadata().map_err(|e| format!("failed to stat KV WAL {}: {e}", self.path.display()))?.len();
    if meta_len > max_wal_bytes {
      return Err(format!("KV WAL {} ({meta_len} bytes) exceeds maximum allowed ({max_wal_bytes} bytes)", self.path.display()));
    }
    let mut raw = Vec::new();
    state.file.seek(SeekFrom::Start(0)).map_err(|e| format!("failed to seek KV WAL {}: {e}", self.path.display()))?;
    (&state.file).take(max_wal_bytes.saturating_add(1)).read_to_end(&mut raw).map_err(|e| format!("failed to read KV WAL {}: {e}", self.path.display()))?;
    if raw.len() as u64 > max_wal_bytes {
      return Err(format!("KV WAL {} exceeds maximum allowed ({max_wal_bytes} bytes)", self.path.display()));
    }
    if raw.is_empty() {
      state.file.write_all(KV_WAL_MAGIC).map_err(|e| format!("failed to write KV WAL header {}: {e}", self.path.display()))?;
      state.file.flush().map_err(|e| format!("failed to flush KV WAL header {}: {e}", self.path.display()))?;
      if self.sync_on_write.load(Ordering::Acquire) {
        state.file.sync_data().map_err(|e| format!("failed to sync KV WAL header {}: {e}", self.path.display()))?;
      }
      state.file_bytes = KV_WAL_MAGIC.len() as u64;
      return Ok(KvLoadedState::default());
    }
    if raw.len() < KV_WAL_MAGIC.len() || &raw[..KV_WAL_MAGIC.len()] != KV_WAL_MAGIC {
      return Err(format!("corrupt KV WAL header in {}: invalid magic bytes", self.path.display()));
    }
    let mut offset = KV_WAL_MAGIC.len();
    let mut entries: FxHashMap<(String, String), KvLoadedEntry> = FxHashMap::default();
    let mut store_versions: FxHashMap<String, u64> = FxHashMap::default();
    let mut truncated = false;
    while offset < raw.len() {
      if raw.len().saturating_sub(offset) < KV_WAL_FRAME_HDR_LEN {
        truncated = true;
        break;
      }
      let frame_type = raw[offset];
      let len_le = [raw[offset + 1], raw[offset + 2], raw[offset + 3], raw[offset + 4]];
      let payload_len = u32::from_le_bytes(len_le) as usize;
      if payload_len > MAX_WAL_FRAME_BYTES || raw.len().saturating_sub(offset + KV_WAL_FRAME_HDR_LEN) < payload_len {
        truncated = true;
        break;
      }
      let expected_hash = &raw[offset + 5..offset + KV_WAL_FRAME_HDR_LEN];
      let payload = &raw[offset + KV_WAL_FRAME_HDR_LEN..offset + KV_WAL_FRAME_HDR_LEN + payload_len];
      let actual_hash = Self::frame_checksum(frame_type, len_le, payload);
      if !cordis_integrity::constant_time_eq_32(&actual_hash, expected_hash.try_into().unwrap_or(&[0u8; 32])) {
        truncated = true;
        break;
      }
      match frame_type {
        KV_WAL_FRAME_MUTATION => match postcard::from_bytes::<KvMutation>(payload) {
          Ok(mutation) => Self::apply_mutation_to_replay(&mut entries, &mut store_versions, mutation),
          Err(_) => {
            truncated = true;
            break;
          }
        },
        KV_WAL_FRAME_SNAPSHOT => match Self::decode_snapshot_payload(payload) {
          Ok(snap) => {
            entries.clear();
            store_versions.clear();
            for (s, v) in snap.store_versions {
              store_versions.insert(s, v);
            }
            for e in snap.entries {
              entries.insert((e.store.clone(), e.key.clone()), e);
            }
          }
          Err(_) => {
            truncated = true;
            break;
          }
        },
        KV_WAL_FRAME_SNAPSHOT_CHUNK => match Self::decode_snapshot_payload(payload) {
          Ok(chunk) => {
            for (s, v) in chunk.store_versions {
              let slot = store_versions.entry(s).or_insert(0);
              if v > *slot {
                *slot = v;
              }
            }
            for e in chunk.entries {
              entries.insert((e.store.clone(), e.key.clone()), e);
            }
          }
          Err(_) => {
            truncated = true;
            break;
          }
        },
        _ => {
          truncated = true;
          break;
        }
      }
      offset += KV_WAL_FRAME_HDR_LEN + payload_len;
    }
    if truncated {
      if let Ok(trunc_file) = std::fs::OpenOptions::new().write(true).open(&self.path) {
        let _ = trunc_file.set_len(offset as u64);
      }
      state.file = std::fs::OpenOptions::new().create(true).read(true).append(true).open(&self.path).map_err(|e| format!("failed to reopen KV WAL {}: {e}", self.path.display()))?;
    }
    state.file_bytes = offset as u64;
    Ok(KvLoadedState { entries: entries.into_values().collect(), store_versions: store_versions.into_iter().collect() })
  }
  fn apply(&self, mutation: &KvMutation) -> Result<(), String> {
    use std::io::{Seek, SeekFrom, Write};
    let payload = crate::wire::codec::encode_bounded(mutation, MAX_WAL_FRAME_BYTES).map_err(|e| format!("failed to encode KV WAL mutation: {e}"))?;
    let frame = Self::encode_frame(KV_WAL_FRAME_MUTATION, &payload)?;
    let mut state = lock(&self.inner);
    let prev_len = state.file_bytes;
    let partial_fault = self.fault_partial_write_bytes.swap(0, Ordering::AcqRel);
    let write_res: Result<(), String> = (|| {
      if partial_fault > 0 {
        let n = partial_fault.min(frame.len());
        let _ = state.file.write_all(&frame[..n]);
        let _ = state.file.flush();
        return Err(format!("injected partial write failure on KV WAL {}", self.path.display()));
      }
      state.file.write_all(&frame).map_err(|e| format!("failed to append KV WAL {}: {e}", self.path.display()))?;
      state.file.flush().map_err(|e| format!("failed to flush KV WAL {}: {e}", self.path.display()))?;
      if self.sync_on_write.load(Ordering::Acquire) {
        state.file.sync_data().map_err(|e| format!("failed to sync KV WAL {}: {e}", self.path.display()))?;
      }
      Ok(())
    })();
    if let Err(err) = write_res {
      let rollback_res = state.file.set_len(prev_len).and_then(|()| state.file.seek(SeekFrom::End(0)).map(|_| ()));
      state.file_bytes = prev_len;
      return match rollback_res {
        Ok(()) => Err(err),
        Err(rb_err) => Err(format!("{err}; WAL rollback to {prev_len} bytes also failed: {rb_err}")),
      };
    }
    state.file_bytes = state.file_bytes.saturating_add(frame.len() as u64);
    state.ops_since_compact = state.ops_since_compact.saturating_add(1);
    if let Some(deltas) = state.compaction_deltas.as_mut() {
      deltas.push(frame);
    }
    if state.ops_since_compact >= self.compact_threshold_ops.load(Ordering::Acquire) || state.file_bytes >= self.compact_threshold_bytes.load(Ordering::Acquire) {
      self.needs_compact.store(true, Ordering::Release);
    }
    Ok(())
  }
  fn needs_compaction(&self) -> bool {
    self.needs_compact.load(Ordering::Acquire)
  }
  fn compact(&self, loaded_state: &KvLoadedState) -> Result<(), String> {
    let _compact_guard = lock(&self.compact_mu);
    self.write_compacted_file(loaded_state)
  }
  fn compact_live(&self, collect: &mut dyn FnMut() -> KvLoadedState) -> Result<(), String> {
    struct DeltaResetGuard<'a>(&'a Mutex<WalFileState>);
    impl Drop for DeltaResetGuard<'_> {
      fn drop(&mut self) {
        lock(self.0).compaction_deltas = None;
      }
    }
    let _compact_guard = lock(&self.compact_mu);
    {
      lock(&self.inner).compaction_deltas = Some(Vec::new());
    }
    let _reset_guard = DeltaResetGuard(&self.inner);
    let loaded_state = collect();
    self.write_compacted_file(&loaded_state)
  }
}
pub(crate) fn check_kv_val_len(len: usize, max: usize) -> Result<(), String> {
  if len > max { Err(format!("kv value ({len} bytes) exceeds maximum allowed ({max} bytes)")) } else { Ok(()) }
}
type VarProvider = Arc<dyn Fn(&WasmRpcCallerContext, &str) -> Option<String> + Send + Sync + 'static>;
#[derive(Default)]
struct VariablesInner {
  values: FxHashMap<String, String>,
  sorted_keys: Vec<String>,
}
#[derive(Clone, Default)]
pub struct VariablesStore {
  inner: Arc<RwLock<VariablesInner>>,
  provider: Option<VarProvider>,
}
impl VariablesStore {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
    let (key, value) = (key.into(), value.into());
    let mut g = write(&self.inner);
    if g.values.insert(key.clone(), value).is_none()
      && let Err(pos) = g.sorted_keys.binary_search(&key)
    {
      g.sorted_keys.insert(pos, key);
    }
  }
  pub fn get(&self, caller: &WasmRpcCallerContext, key: &str) -> Option<String> {
    if let Some(v) = read(&self.inner).values.get(key).cloned() {
      return Some(v);
    }
    self.provider.as_ref().and_then(|p| p(caller, key))
  }
  pub fn with_provider<F: Fn(&WasmRpcCallerContext, &str) -> Option<String> + Send + Sync + 'static>(mut self, provider: F) -> Self {
    self.provider = Some(Arc::new(provider));
    self
  }
  pub fn list_keys(&self, caller: &WasmRpcCallerContext) -> Vec<String> {
    let g = read(&self.inner);
    let Some(allowed) = caller.allowed_variables() else { return g.sorted_keys.clone() };
    if self.provider.is_none() && g.sorted_keys.len() <= allowed.len().saturating_mul(2) {
      return g.sorted_keys.iter().filter(|k| allowed.contains(*k)).cloned().collect();
    }
    let mut keys: Vec<String> = if allowed.len() <= g.values.len() {
      allowed.iter().filter(|k| g.values.contains_key(*k) || self.provider.as_ref().is_some_and(|p| p(caller, k).is_some())).cloned().collect()
    } else {
      let mut out: Vec<String> = g.values.keys().filter(|k| allowed.contains(*k)).cloned().collect();
      if let Some(p) = &self.provider {
        out.extend(allowed.iter().filter(|k| !g.values.contains_key(*k) && p(caller, k).is_some()).cloned());
      }
      out
    };
    keys.sort_unstable();
    keys
  }
}
