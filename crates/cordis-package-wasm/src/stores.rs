use crate::WasmRpcCallerContext;
use crate::wire::services::kv::{KvCasResult, KvListKeysPageResponse, KvSetEntry, KvVersionedValue};
use cordis_core::lock::{read, write};
use std::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, BinaryHeap, HashMap};
use std::hash::{BuildHasher, Hasher};
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const EXPIRY_HEAP_COMPACT_MIN: usize = 64;

pub(crate) const MAX_DURATION_MS: u64 = 100 * 365 * 24 * 60 * 60 * 1_000;

#[inline]
pub(crate) fn postcard_varint_len(mut n: usize) -> usize {
  if n < 0x80 {
    return 1;
  }
  let mut len = 1;
  while n >= 0x80 {
    n >>= 7;
    len += 1;
  }
  len
}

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

#[derive(Clone, Copy)]
struct FastKeyedBuildHasher {
  k0: u64,
  k1: u64,
}

impl Default for FastKeyedBuildHasher {
  fn default() -> Self {
    let rs = RandomState::new();
    let k0 = rs.hash_one(0x9e37_79b9_7f4a_7c15u64) | 1;
    let k1 = rs.hash_one(0xbf58_476d_1ce4_e5b9u64) | 1;
    Self { k0, k1 }
  }
}

struct FastKeyedHasher {
  state: u64,
  k1: u64,
}

impl FastKeyedHasher {
  #[inline]
  fn mix(&mut self, v: u64) {
    let x = (self.state ^ v).wrapping_mul(self.k1);
    self.state = x ^ (x >> 32);
  }
}

impl Hasher for FastKeyedHasher {
  #[inline]
  fn finish(&self) -> u64 {
    let x = self.state.wrapping_mul(0x94d0_49bb_1331_11ebu64);
    x ^ (x >> 31)
  }

  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    self.mix(bytes.len() as u64);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
      self.mix(u64::from_le_bytes(*chunk));
    }
    if !rem.is_empty() {
      let mut tail = 0u64;
      for (i, &b) in rem.iter().enumerate() {
        tail |= u64::from(b) << (i * 8);
      }
      self.mix(tail);
    }
  }
}

impl BuildHasher for FastKeyedBuildHasher {
  type Hasher = FastKeyedHasher;

  #[inline]
  fn build_hasher(&self) -> Self::Hasher {
    FastKeyedHasher { state: self.k0, k1: self.k1 }
  }
}

#[derive(Default)]
struct StoreBucket {
  entries: HashMap<Arc<str>, KvEntry, FastKeyedBuildHasher>,
  sorted_keys: BTreeSet<Arc<str>>,
  sorted_keys_built: bool,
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

  #[inline]
  fn get_live_lazy(&self, key: &str, now: &mut Option<Instant>, get_now: impl FnOnce() -> Instant) -> Option<&KvEntry> {
    let entry = self.entries.get(key)?;
    if self.live_ttl_entries != 0
      && let Some(t) = entry.expires_at
    {
      let cur = *now.get_or_insert_with(get_now);
      if t <= cur {
        return None;
      }
    }
    Some(entry)
  }

  fn maybe_compact_expiry_heap(&mut self) {
    if self.expiry_heap.len() >= EXPIRY_HEAP_COMPACT_MIN && self.expiry_heap.len() > self.live_ttl_entries.saturating_mul(2) {
      let entries = &self.entries;
      self.expiry_heap.retain(|Reverse((_, ver, key))| entries.get(key).is_some_and(|e| e.version == *ver));
    }
  }

  fn ensure_sorted_keys(&mut self) {
    if !self.sorted_keys_built {
      self.sorted_keys.clear();
      self.sorted_keys.extend(self.entries.keys().cloned());
      self.sorted_keys_built = true;
    }
  }

  fn remove_entry(&mut self, key: &str, compact_heap: bool) -> Option<(usize, KvEntry)> {
    let removed = self.entries.remove(key)?;
    if self.sorted_keys_built {
      self.sorted_keys.remove(key);
    }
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

  fn insert_entry_with_version(&mut self, key: &str, value: Arc<[u8]>, expires_at: Option<Instant>, version: u64, compact_heap: bool) -> (Option<KvEntry>, bool) {
    if expires_at.is_none()
      && let Some(existing) = self.entries.get_mut(key)
    {
      let old_had_ttl = existing.expires_at.is_some();
      let displaced = std::mem::replace(existing, KvEntry { value, expires_at: None, version });
      if old_had_ttl {
        self.live_ttl_entries = self.live_ttl_entries.saturating_sub(1);
        if compact_heap {
          self.maybe_compact_expiry_heap();
        }
      }
      return (Some(displaced), old_had_ttl);
    }
    let existing_kv = self.entries.get_key_value(key).map(|(k, e)| (Arc::clone(k), e.expires_at.is_some()));
    let (shared_key, old_had_ttl) = match existing_kv {
      Some((k, had_ttl)) => (k, had_ttl),
      None => {
        let k: Arc<str> = Arc::from(key);
        if self.sorted_keys_built {
          self.sorted_keys.insert(Arc::clone(&k));
        }
        (k, false)
      }
    };
    if let Some(exp) = expires_at {
      self.expiry_heap.push(Reverse((exp, version, Arc::clone(&shared_key))));
    }
    let displaced = self.entries.insert(shared_key, KvEntry { value, expires_at, version });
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
    (displaced, touched_ttl)
  }

  fn insert_entry_shared(&mut self, key: &str, value: Arc<[u8]>, expires_at: Option<Instant>, compact_heap: bool) -> (u64, Option<KvEntry>, bool) {
    self.next_version = self.next_version.wrapping_add(1);
    let version = self.next_version;
    let (displaced, touched_ttl) = self.insert_entry_with_version(key, value, expires_at, version, compact_heap);
    (version, displaced, touched_ttl)
  }

  fn insert_entry(&mut self, key: &str, value: Vec<u8>, expires_at: Option<Instant>, compact_heap: bool) -> (u64, Option<KvEntry>, bool) {
    self.insert_entry_shared(key, Arc::from(value), expires_at, compact_heap)
  }

  fn purge_expired(&mut self, now: Instant) -> (usize, usize) {
    let (mut removed_keys, mut removed_bytes) = (0usize, 0usize);
    while let Some(Reverse((exp, ver, _))) = self.expiry_heap.peek() {
      if *exp > now {
        break;
      }
      let ver = *ver;
      let Some(Reverse((_, _, key))) = self.expiry_heap.pop() else { break };
      if self.entries.get(&key).is_some_and(|e| e.version == ver)
        && let Some((entry_bytes, _)) = self.remove_entry(&key, false)
      {
        removed_keys = removed_keys.saturating_add(1);
        removed_bytes = removed_bytes.saturating_add(entry_bytes);
      }
    }
    (removed_keys, removed_bytes)
  }
}

const SMALL_STORE_DIR_CAP: usize = 16;

enum StoreDir {
  Small(Vec<(String, Arc<RwLock<StoreBucket>>)>),
  Large(HashMap<String, Arc<RwLock<StoreBucket>>>),
}

impl Default for StoreDir {
  fn default() -> Self {
    Self::Small(Vec::new())
  }
}

impl StoreDir {
  #[inline]
  fn get(&self, store: &str) -> Option<&Arc<RwLock<StoreBucket>>> {
    match self {
      Self::Small(v) => v.iter().find(|(k, _)| k.len() == store.len() && k == store).map(|(_, b)| b),
      Self::Large(m) => m.get(store),
    }
  }

  fn get_or_insert(&mut self, store: &str) -> Arc<RwLock<StoreBucket>> {
    let should_spill = match self {
      Self::Small(v) => v.len() >= SMALL_STORE_DIR_CAP && !v.iter().any(|(k, _)| k.len() == store.len() && k == store),
      Self::Large(_) => false,
    };
    if should_spill {
      let entries = match self {
        Self::Small(v) => std::mem::take(v),
        Self::Large(_) => Vec::new(),
      };
      let mut map = HashMap::with_capacity(entries.len() + 1);
      for (k, b) in entries {
        map.insert(k, b);
      }
      *self = Self::Large(map);
    }
    match self {
      Self::Small(v) => {
        if let Some((_, b)) = v.iter().find(|(k, _)| k.len() == store.len() && k == store) {
          return Arc::clone(b);
        }
        let b = Arc::new(RwLock::new(StoreBucket::default()));
        v.push((store.to_owned(), Arc::clone(&b)));
        b
      }
      Self::Large(m) => Arc::clone(m.entry(store.to_owned()).or_default()),
    }
  }

  fn snapshot(&self) -> Vec<Arc<RwLock<StoreBucket>>> {
    match self {
      Self::Small(v) => v.iter().map(|(_, b)| Arc::clone(b)).collect(),
      Self::Large(m) => m.values().cloned().collect(),
    }
  }

  fn snapshot_named(&self) -> Vec<(String, Arc<RwLock<StoreBucket>>)> {
    match self {
      Self::Small(v) => v.iter().map(|(k, b)| (k.clone(), Arc::clone(b))).collect(),
      Self::Large(m) => m.iter().map(|(k, b)| (k.clone(), Arc::clone(b))).collect(),
    }
  }
}

struct KvInner {
  stores: RwLock<StoreDir>,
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
    let offset_ms = self.clock_offset_ms.load(Ordering::Acquire);
    let now = Instant::now();
    if offset_ms == 0 { now } else { now.checked_add(Duration::from_millis(offset_ms)).unwrap_or(now) }
  }

  fn resolve_expires_at(&self, now: Instant, ttl_ms: Option<u64>) -> Result<Option<Instant>, String> {
    let Some(ms) = ttl_ms else {
      return Ok(None);
    };
    if ms > MAX_DURATION_MS {
      return Err(format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_DURATION_MS}ms)"));
    }
    let offset_ms = self.clock_offset_ms.load(Ordering::Acquire);
    let _ = offset_ms.checked_add(ms).ok_or_else(|| format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_DURATION_MS}ms): store clock overflow"))?;
    now.checked_add(Duration::from_millis(ms)).map(Some).ok_or_else(|| format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_DURATION_MS}ms): store clock overflow"))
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
    if let Some((entry_bytes, old)) = removed {
      drop(old);
      self.apply_purged(1, entry_bytes);
      true
    } else {
      false
    }
  }

  fn get_bucket(&self, store: &str) -> Option<Arc<RwLock<StoreBucket>>> {
    read(&self.stores).get(store).cloned()
  }

  fn get_or_create_bucket(&self, store: &str) -> Arc<RwLock<StoreBucket>> {
    if let Some(b) = read(&self.stores).get(store).cloned() {
      return b;
    }
    write(&self.stores).get_or_insert(store)
  }

  fn snapshot_buckets(&self) -> Vec<Arc<RwLock<StoreBucket>>> {
    read(&self.stores).snapshot()
  }

  fn purge_all_expired(&self, now: Instant) {
    for bucket in self.snapshot_buckets() {
      let (rk, rb) = write(&bucket).purge_expired(now);
      self.apply_purged(rk, rb);
    }
  }

  fn try_reserve_global(&self, add_keys: usize, old_bytes: usize, new_bytes: usize) -> Result<(), GlobalReserveErr> {
    if add_keys == 0 && new_bytes == old_bytes {
      return Ok(());
    }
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

  fn read_bucket_purged_lazy<'a>(&self, bucket: &'a RwLock<StoreBucket>, now: &mut Option<Instant>) -> std::sync::RwLockReadGuard<'a, StoreBucket> {
    let g = read(bucket);
    if !g.expiry_heap.is_empty() {
      let cur = *now.get_or_insert_with(|| self.now());
      if g.expiry_heap.peek().is_some_and(|Reverse((exp, _, _))| *exp <= cur) {
        drop(g);
        let (rk, rb) = write(bucket).purge_expired(cur);
        self.apply_purged(rk, rb);
        return read(bucket);
      }
    }
    g
  }

  fn check_store_quota(&self, store: &str, bucket: &StoreBucket, removed_keys: usize, added_keys: usize, old_bytes: usize, new_bytes: usize) -> Result<usize, String> {
    let max_keys_per_store = self.max_keys_per_store.load(Ordering::Acquire);
    let next_store_keys = bucket.entries.len().saturating_sub(removed_keys).checked_add(added_keys).ok_or_else(|| "kv store key count overflow".to_owned())?;
    if next_store_keys > max_keys_per_store {
      return Err(format!("kv store {store:?} key limit exceeded (max {max_keys_per_store} keys per store)"));
    }
    let max_bytes_per_store = self.max_bytes_per_store.load(Ordering::Acquire);
    let next_store_bytes = bucket.bytes.saturating_sub(old_bytes).checked_add(new_bytes).ok_or_else(|| "kv store byte size overflow".to_owned())?;
    if next_store_bytes > max_bytes_per_store {
      return Err(format!("kv store {store:?} byte limit exceeded ({next_store_bytes} > {max_bytes_per_store} bytes)"));
    }
    Ok(next_store_bytes)
  }

  fn put_into_bucket(&self, store: &str, bucket: &mut StoreBucket, key: &str, value: Vec<u8>, expires_at: Option<Instant>) -> PutBucketResult {
    let new_bytes = key.len().checked_add(value.len()).ok_or_else(|| Err("kv entry byte size overflow".to_owned()))?;
    if expires_at.is_none()
      && let Some(existing) = bucket.entries.get_mut(key)
    {
      let old_bytes = key.len().saturating_add(existing.value.len());
      let next_store_bytes = if new_bytes == old_bytes {
        bucket.bytes
      } else {
        let max_bytes_per_store = self.max_bytes_per_store.load(Ordering::Acquire);
        let next = bucket.bytes.saturating_sub(old_bytes).checked_add(new_bytes).ok_or_else(|| Err("kv store byte size overflow".to_owned()))?;
        if next > max_bytes_per_store {
          return Err(Err(format!("kv store {store:?} byte limit exceeded ({next} > {max_bytes_per_store} bytes)")));
        }
        if let Err(err) = self.try_reserve_global(0, old_bytes, new_bytes) {
          return Err(Ok((err, value)));
        }
        next
      };
      bucket.next_version = bucket.next_version.wrapping_add(1);
      let version = bucket.next_version;
      let old_had_ttl = existing.expires_at.is_some();
      let displaced = std::mem::replace(existing, KvEntry { value: Arc::from(value), expires_at: None, version });
      bucket.bytes = next_store_bytes;
      if old_had_ttl {
        bucket.live_ttl_entries = bucket.live_ttl_entries.saturating_sub(1);
        bucket.maybe_compact_expiry_heap();
      }
      return Ok(Some(displaced));
    }
    let (old_bytes, is_new_key) = match bucket.entries.get(key) {
      Some(e) => (key.len().saturating_add(e.value.len()), false),
      None => (0, true),
    };
    let next_store_bytes = self.check_store_quota(store, bucket, 0, usize::from(is_new_key), old_bytes, new_bytes).map_err(Err)?;
    if let Err(err) = self.try_reserve_global(usize::from(is_new_key), old_bytes, new_bytes) {
      return Err(Ok((err, value)));
    }
    let (_, displaced, _) = bucket.insert_entry(key, value, expires_at, true);
    bucket.bytes = next_store_bytes;
    Ok(displaced)
  }

  fn retry_in_bucket_lazy<T>(&self, bucket: &RwLock<StoreBucket>, now: &mut Option<Instant>, mut op: impl FnMut(&mut StoreBucket) -> Result<T, Result<GlobalReserveErr, String>>) -> Result<T, String> {
    let mut retried = false;
    loop {
      let res = {
        let mut g = write(bucket);
        if !g.expiry_heap.is_empty() {
          let cur = *now.get_or_insert_with(|| self.now());
          let (rk, rb) = g.purge_expired(cur);
          self.apply_purged(rk, rb);
        }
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
          retried = true;
        }
      }
    }
  }
}

#[derive(Clone, Default)]
pub struct KvStore {
  inner: Arc<KvInner>,
}

macro_rules! kv_limit_setters {
  ($($fn:ident => $field:ident),+ $(,)?) => {
    $(
      pub fn $fn(self, max: usize) -> Self {
        self.inner.$field.store(max, Ordering::Release);
        self
      }
    )+
  };
}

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

  kv_limit_setters!(
    with_max_keys_per_store => max_keys_per_store,
    with_max_total_keys => max_total_keys,
    with_max_bytes_per_store => max_bytes_per_store,
    with_max_total_bytes => max_total_bytes,
    with_max_batch_items => max_batch_items,
  );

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
    let mut g = write(&bucket);
    let (rk, rb) = g.purge_expired(self.inner.now());
    let bytes = g.bytes;
    drop(g);
    self.inner.apply_purged(rk, rb);
    bytes
  }

  pub fn expiry_heap_len(&self) -> usize {
    self.inner.snapshot_buckets().iter().map(|b| read(b).expiry_heap.len()).sum()
  }

  #[inline]
  pub(crate) fn with_value<R>(&self, store: &str, key: &str, f: impl FnOnce(Option<&[u8]>) -> R) -> R {
    let dir = read(&self.inner.stores);
    let Some(bucket) = dir.get(store) else {
      return f(None);
    };
    let g = read(bucket);
    let mut now = None;
    let val = g.get_live_lazy(key, &mut now, || self.inner.now()).map(|e| e.value.as_ref());
    f(val)
  }

  pub fn get_shared(&self, store: &str, key: &str) -> Option<Arc<[u8]>> {
    let dir = read(&self.inner.stores);
    let bucket = dir.get(store)?;
    let mut now = None;
    read(bucket).get_live_lazy(key, &mut now, || self.inner.now()).map(|e| Arc::clone(&e.value))
  }

  pub fn get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
    self.with_value(store, key, |v| v.map(<[u8]>::to_vec))
  }

  pub fn exists(&self, store: &str, key: &str) -> bool {
    let dir = read(&self.inner.stores);
    let Some(bucket) = dir.get(store) else {
      return false;
    };
    let mut now = None;
    read(bucket).get_live_lazy(key, &mut now, || self.inner.now()).is_some()
  }

  fn parse_i64_entry(entry: Option<&KvEntry>) -> Result<(i64, Option<Instant>), String> {
    match entry {
      Some(e) => {
        let s = std::str::from_utf8(&e.value).map_err(|_| "kv value is not a valid UTF-8 integer".to_owned())?;
        let val = s.trim().parse::<i64>().map_err(|_| "kv value is not a valid i64 integer".to_owned())?;
        Ok((val, e.expires_at))
      }
      None => Ok((0, None)),
    }
  }

  pub fn set(&self, store: String, key: String, value: Vec<u8>, ttl_ms: Option<u64>) -> Result<(), String> {
    if ttl_ms == Some(0) {
      self.delete(&store, &key);
      return Ok(());
    }
    let mut now = None;
    let expires_at = if ttl_ms.is_some() {
      let cur = *now.get_or_insert_with(|| self.inner.now());
      self.inner.resolve_expires_at(cur, ttl_ms)?
    } else {
      None
    };
    let mut slot = Some(value);
    {
      let dir = read(&self.inner.stores);
      if let Some(bucket) = dir.get(&store) {
        let mut g = write(bucket);
        if !g.expiry_heap.is_empty() {
          let cur = *now.get_or_insert_with(|| self.inner.now());
          let (rk, rb) = g.purge_expired(cur);
          self.inner.apply_purged(rk, rb);
        }
        let v = slot.take().unwrap_or_default();
        match self.inner.put_into_bucket(&store, &mut g, &key, v, expires_at) {
          Ok(old) => {
            drop(g);
            drop(dir);
            drop(old);
            return Ok(());
          }
          Err(Err(fatal)) => return Err(fatal),
          Err(Ok((_ge, returned))) => {
            slot = Some(returned);
          }
        }
      }
    }
    let bucket = self.inner.get_or_create_bucket(&store);
    let old = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
      let v = slot.take().unwrap_or_default();
      self.inner.put_into_bucket(&store, g, &key, v, expires_at).map_err(|e| match e {
        Ok((ge, returned)) => {
          slot = Some(returned);
          Ok(ge)
        }
        Err(fatal) => Err(fatal),
      })
    })?;
    drop(old);
    Ok(())
  }

  pub fn increment(&self, store: String, key: String, delta: i64, ttl_ms: Option<u64>) -> Result<i64, String> {
    let mut now = None;
    if ttl_ms == Some(0) {
      let Some(bucket) = self.inner.get_bucket(&store) else {
        return 0i64.checked_add(delta).ok_or_else(|| "kv increment overflow".to_owned());
      };
      let mut g = write(&bucket);
      if !g.expiry_heap.is_empty() {
        let cur = *now.get_or_insert_with(|| self.inner.now());
        let (rk, rb) = g.purge_expired(cur);
        self.inner.apply_purged(rk, rb);
      }
      let (current, _) = Self::parse_i64_entry(g.get_live_lazy(key.as_str(), &mut now, || self.inner.now()))?;
      let next = current.checked_add(delta).ok_or_else(|| "kv increment overflow".to_owned())?;
      let removed = g.remove_entry(key.as_str(), true);
      drop(g);
      self.inner.finish_removed(0, 0, removed);
      return Ok(next);
    }
    let explicit_exp = if ttl_ms.is_some() {
      let cur = *now.get_or_insert_with(|| self.inner.now());
      self.inner.resolve_expires_at(cur, ttl_ms)?
    } else {
      None
    };
    let bucket = self.inner.get_or_create_bucket(&store);
    let (next, old) = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
      let mut inner_now = None;
      let (current, existing_exp) = Self::parse_i64_entry(g.get_live_lazy(key.as_str(), &mut inner_now, || self.inner.now())).map_err(Err)?;
      let next = current.checked_add(delta).ok_or_else(|| Err("kv increment overflow".to_owned()))?;
      let expires_at = explicit_exp.or(existing_exp);
      self.inner.put_into_bucket(&store, g, &key, next.to_string().into_bytes(), expires_at).map(|old| (next, old)).map_err(|e| e.map(|(ge, _)| ge))
    })?;
    drop(old);
    Ok(next)
  }

  pub fn delete(&self, store: &str, key: &str) -> bool {
    let (rk, rb, removed) = {
      let dir = read(&self.inner.stores);
      let Some(bucket) = dir.get(store) else {
        return false;
      };
      let mut g = write(bucket);
      let (rk, rb) = if !g.expiry_heap.is_empty() { g.purge_expired(self.inner.now()) } else { (0, 0) };
      let removed = g.remove_entry(key, true);
      (rk, rb, removed)
    };
    self.inner.finish_removed(rk, rb, removed)
  }

  fn scan_keys_inner(&self, store: &str, prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>, max_bytes: Option<usize>, paginated: bool) -> Result<KvListKeysPageResponse, String> {
    let op = if paginated { "list_keys_page" } else { "list_keys" };
    let encoded_size = |count: usize, keys_bytes: usize, cursor_frame: Option<usize>| -> Option<usize> {
      postcard_varint_len(count).checked_add(keys_bytes)?.checked_add(usize::from(paginated))?.checked_add(cursor_frame.unwrap_or(0))
    };
    let empty_encoded = encoded_size(0, 0, None).unwrap_or(usize::MAX);
    if let Some(cap) = max_bytes
      && empty_encoded > cap
    {
      return Err(format!("kv {op} payload ({empty_encoded} bytes) exceeds maximum allowed ({cap} bytes)"));
    }
    if paginated && limit == Some(0) {
      return Ok(KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });
    }
    let Some(bucket) = self.inner.get_bucket(store) else {
      return Ok(KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });
    };
    let mut now = None;
    let g = self.inner.read_bucket_purged_lazy(&bucket, &mut now);
    let query = KeyScanQuery { prefix, cursor, limit, max_bytes, paginated };
    if !g.sorted_keys_built {
      drop(g);
      let mut wg = write(&bucket);
      wg.ensure_sorted_keys();
      return self.scan_sorted_keys(&wg, &mut now, query);
    }
    self.scan_sorted_keys(&g, &mut now, query)
  }

  fn scan_sorted_keys(&self, g: &StoreBucket, now: &mut Option<Instant>, query: KeyScanQuery<'_>) -> Result<KvListKeysPageResponse, String> {
    let KeyScanQuery { prefix, cursor, limit, max_bytes, paginated } = query;
    let op = if paginated { "list_keys_page" } else { "list_keys" };
    let encoded_size = |count: usize, keys_bytes: usize, cursor_frame: Option<usize>| -> Option<usize> {
      postcard_varint_len(count).checked_add(keys_bytes)?.checked_add(usize::from(paginated))?.checked_add(cursor_frame.unwrap_or(0))
    };
    let all_live = if g.expiry_heap.is_empty() {
      true
    } else {
      let cur = *now.get_or_insert_with(|| self.inner.now());
      g.expiry_heap.peek().is_none_or(|Reverse((exp, _, _))| *exp > cur)
    };
    let pfx = prefix.filter(|p| !p.is_empty());
    let start_bound = match (cursor, pfx) {
      (Some(c), Some(p)) if c >= p => Bound::Excluded(c),
      (Some(_), Some(p)) => Bound::Included(p),
      (Some(c), None) => Bound::Excluded(c),
      (None, Some(p)) => Bound::Included(p),
      (None, None) => Bound::Unbounded,
    };
    let max_items = limit.map(|l| l as usize);
    let initial_cap = match max_items {
      Some(l) => l.min(g.sorted_keys.len()).min(1024),
      None if pfx.is_none() && cursor.is_none() => g.sorted_keys.len().min(1024),
      None => 0,
    };
    let mut keys: Vec<String> = Vec::with_capacity(initial_cap);
    let mut keys_encoded_bytes = 0usize;
    let mut last_key_frame = 0usize;
    let mut has_more = false;
    for k in g.sorted_keys.range::<str, _>((start_bound, Bound::Unbounded)) {
      if let Some(p) = pfx
        && !k.starts_with(p)
      {
        break;
      }
      if !all_live {
        let cur = *now.get_or_insert_with(|| self.inner.now());
        if g.get_live(k, cur).is_none() {
          continue;
        }
      }
      if let Some(cap) = max_bytes {
        let key_frame = postcard_varint_len(k.len()).checked_add(k.len()).ok_or_else(|| format!("kv {op} payload exceeds maximum allowed ({cap} bytes)"))?;
        let next_kb = keys_encoded_bytes.checked_add(key_frame);
        if !paginated {
          let total = next_kb.and_then(|kb| encoded_size(keys.len() + 1, kb, None)).ok_or_else(|| format!("kv {op} payload exceeds maximum allowed ({cap} bytes)"))?;
          if total > cap {
            return Err(format!("kv {op} payload ({total} bytes) exceeds maximum allowed ({cap} bytes)"));
          }
          keys_encoded_bytes = next_kb.unwrap_or(usize::MAX);
        } else if keys.is_empty() {
          if encoded_size(1, key_frame, None).is_none_or(|total| total > cap) {
            return Err(format!("kv list_keys_page single key ({} bytes) exceeds maximum allowed ({cap} bytes)", k.len()));
          }
          keys_encoded_bytes = key_frame;
          last_key_frame = key_frame;
        } else if max_items.is_none_or(|lim| keys.len() < lim)
          && let Some(kb) = next_kb
          && encoded_size(keys.len() + 1, kb, Some(key_frame)).is_some_and(|total| total <= cap)
        {
          keys_encoded_bytes = kb;
          last_key_frame = key_frame;
        } else {
          if encoded_size(keys.len(), keys_encoded_bytes, Some(last_key_frame)).is_none_or(|total| total > cap) {
            return Err(format!("kv list_keys_page single key with cursor exceeds maximum allowed ({cap} bytes)"));
          }
          has_more = true;
          break;
        }
      }
      keys.push(k.as_ref().to_owned());
    }
    let next_cursor = if has_more { keys.last().cloned() } else { None };
    Ok(KvListKeysPageResponse { keys, next_cursor })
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
    let dir = read(&self.inner.stores);
    let bucket = dir.get(store)?;
    let mut now = None;
    read(bucket).get_live_lazy(key, &mut now, || self.inner.now()).map(|e| (Arc::clone(&e.value), e.version))
  }

  pub fn get_versioned(&self, store: &str, key: &str) -> Option<KvVersionedValue> {
    self.get_versioned_shared(store, key).map(|(v, version)| KvVersionedValue { value: v.to_vec(), version })
  }

  pub fn compare_and_swap(&self, store: String, key: String, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64>) -> Result<KvCasResult, String> {
    let mut now = None;
    if ttl_ms == Some(0) {
      let Some(bucket) = self.inner.get_bucket(&store) else {
        return if expected_version.is_none() { Ok(KvCasResult::Swapped { version: 1 }) } else { Ok(KvCasResult::Conflict { current_version: None }) };
      };
      let mut g = write(&bucket);
      let (rk, rb) = if !g.expiry_heap.is_empty() {
        let cur = *now.get_or_insert_with(|| self.inner.now());
        g.purge_expired(cur)
      } else {
        (0, 0)
      };
      let current_version = g.get_live_lazy(key.as_str(), &mut now, || self.inner.now()).map(|e| e.version);
      if current_version != expected_version {
        drop(g);
        self.inner.apply_purged(rk, rb);
        return Ok(KvCasResult::Conflict { current_version });
      }
      let removed = if current_version.is_some() { g.remove_entry(key.as_str(), true) } else { None };
      g.next_version = g.next_version.wrapping_add(1);
      let version = g.next_version;
      drop(g);
      self.inner.finish_removed(rk, rb, removed);
      return Ok(KvCasResult::Swapped { version });
    }
    let expires_at = if ttl_ms.is_some() {
      let cur = *now.get_or_insert_with(|| self.inner.now());
      self.inner.resolve_expires_at(cur, ttl_ms)?
    } else {
      None
    };
    let bucket = if expected_version.is_some() {
      let Some(existing) = self.inner.get_bucket(&store) else {
        return Ok(KvCasResult::Conflict { current_version: None });
      };
      existing
    } else {
      self.inner.get_or_create_bucket(&store)
    };
    let mut slot = Some(value);
    let (result, old) = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
      let mut inner_now = None;
      let current_version = g.get_live_lazy(key.as_str(), &mut inner_now, || self.inner.now()).map(|e| e.version);
      if current_version != expected_version {
        return Ok((KvCasResult::Conflict { current_version }, None));
      }
      let v = slot.take().unwrap_or_default();
      match self.inner.put_into_bucket(&store, g, &key, v, expires_at) {
        Ok(old) => Ok((KvCasResult::Swapped { version: g.next_version }, old)),
        Err(Ok((ge, returned))) => {
          slot = Some(returned);
          Err(Ok(ge))
        }
        Err(Err(fatal)) => Err(Err(fatal)),
      }
    })?;
    drop(old);
    Ok(result)
  }

  fn check_batch_len(&self, op: &str, len: usize) -> Result<(), String> {
    let max = self.inner.max_batch_items.load(Ordering::Acquire);
    if len > max { Err(format!("kv {op} batch size ({len}) exceeds maximum allowed ({max} items)")) } else { Ok(()) }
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
    let g = read(bucket);
    let now = (g.live_ttl_entries > 0).then(|| self.inner.now());
    let mut total_encoded = postcard_varint_len(keys.len());
    let mut values = Vec::with_capacity(keys.len());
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

  pub fn get_many(&self, store: &str, keys: &[String]) -> Result<Vec<Option<Vec<u8>>>, String> {
    self.get_many_bounded(store, keys, usize::MAX).map(|vals| vals.into_iter().map(|v| v.map(|a| a.to_vec())).collect())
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
      let exp = if entry.ttl_ms.is_some() && entry.ttl_ms != Some(0) {
        let cur = *now.get_or_insert_with(|| self.inner.now());
        self.inner.resolve_expires_at(cur, entry.ttl_ms)?
      } else {
        None
      };
      entry.key.len().checked_add(entry.value.len()).ok_or_else(|| "kv entry byte size overflow".to_owned())?;
      if strictly_sorted
        && let Some((prev, _)) = resolved.last()
        && prev.key >= entry.key
      {
        strictly_sorted = false;
      }
      resolved.push((entry, exp));
    }
    let effective: Vec<(KvSetEntry, Option<Instant>)> = if resolved.len() <= 1 || strictly_sorted {
      resolved
    } else {
      let mut last_idx: HashMap<&str, usize> = HashMap::with_capacity(resolved.len());
      for (idx, (entry, _)) in resolved.iter().enumerate() {
        last_idx.insert(entry.key.as_str(), idx);
      }
      if last_idx.len() == resolved.len() {
        resolved
      } else {
        let mut effective_indices: Vec<usize> = last_idx.into_values().collect();
        effective_indices.sort_unstable();
        let mut out = Vec::with_capacity(effective_indices.len());
        let mut iter = resolved.into_iter().enumerate();
        for target in effective_indices {
          for (idx, item) in iter.by_ref() {
            if idx == target {
              out.push(item);
              break;
            }
          }
        }
        out
      }
    };
    let has_any_set = effective.iter().any(|(e, _)| e.ttl_ms != Some(0));
    let bucket = if has_any_set {
      self.inner.get_or_create_bucket(&store)
    } else {
      let Some(b) = self.inner.get_bucket(&store) else {
        return Ok(());
      };
      b
    };
    let mut effective_slot = Some(effective);
    let displaced = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
      let effective = effective_slot.as_deref().unwrap_or(&[]);
      let (mut added_keys, mut removed_keys, mut old_bytes, mut new_bytes) = (0usize, 0usize, 0usize, 0usize);
      for (entry, _) in effective {
        let existing = g.entries.get(entry.key.as_str());
        if let Some(e) = existing {
          old_bytes = old_bytes.checked_add(entry.key.len().saturating_add(e.value.len())).ok_or_else(|| Err("kv store byte size overflow".to_owned()))?;
        }
        if entry.ttl_ms == Some(0) {
          if existing.is_some() {
            removed_keys += 1;
          }
        } else {
          if existing.is_none() {
            added_keys += 1;
          }
          let entry_bytes = entry.key.len().checked_add(entry.value.len()).ok_or_else(|| Err("kv entry byte size overflow".to_owned()))?;
          new_bytes = new_bytes.checked_add(entry_bytes).ok_or_else(|| Err("kv store byte size overflow".to_owned()))?;
        }
      }
      let next_store_bytes = self.inner.check_store_quota(&store, g, removed_keys, added_keys, old_bytes, new_bytes).map_err(Err)?;
      let net_add_keys = added_keys.saturating_sub(removed_keys);
      self.inner.try_reserve_global(net_add_keys, old_bytes, new_bytes).map_err(Ok)?;
      if removed_keys > added_keys {
        self.inner.total_keys.fetch_sub(removed_keys - added_keys, Ordering::AcqRel);
      }
      let batch = effective_slot.take().unwrap_or_default();
      let mut displaced = Vec::new();
      let mut touched_ttl = false;
      for (entry, expires_at) in batch {
        if entry.ttl_ms == Some(0) {
          if let Some((_, old)) = g.remove_entry(&entry.key, false) {
            touched_ttl |= old.expires_at.is_some();
            displaced.push(old);
          }
        } else {
          let (_, old, t) = g.insert_entry(&entry.key, entry.value, expires_at, false);
          touched_ttl |= t;
          if let Some(old) = old {
            displaced.push(old);
          }
        }
      }
      g.bytes = next_store_bytes;
      if touched_ttl {
        g.maybe_compact_expiry_heap();
      }
      Ok(displaced)
    })?;
    drop(displaced);
    Ok(())
  }

  pub fn delete_many(&self, store: &str, keys: &[String]) -> Result<u32, String> {
    self.check_batch_len("delete_many", keys.len())?;
    if keys.is_empty() {
      return Ok(0);
    }
    let Some(bucket) = self.inner.get_bucket(store) else {
      return Ok(0);
    };
    let mut g = write(&bucket);
    let (rk, rb) = if !g.expiry_heap.is_empty() { g.purge_expired(self.inner.now()) } else { (0, 0) };
    let (mut deleted_count, mut deleted_bytes) = (0usize, 0usize);
    let mut displaced = Vec::new();
    let mut touched_ttl = false;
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
    drop(g);
    drop(displaced);
    self.inner.apply_purged(rk.saturating_add(deleted_count), rb.saturating_add(deleted_bytes));
    Ok(u32::try_from(deleted_count).unwrap_or(u32::MAX))
  }

  pub fn export_snapshot(&self) -> Result<Vec<u8>, String> {
    let now = self.inner.now();
    let mut named_buckets = read(&self.inner.stores).snapshot_named();
    named_buckets.sort_by(|(a, _), (b, _)| a.cmp(b));
    type CollectedStoreEntries = (String, Vec<(Arc<str>, Arc<[u8]>, Option<u64>)>);
    let mut collected: Vec<CollectedStoreEntries> = Vec::with_capacity(named_buckets.len());
    let mut est_bytes = 16usize;
    for (name, bucket) in named_buckets {
      let g = read(&bucket);
      let mut entries = Vec::with_capacity(g.entries.len());
      let mut store_est = name.len().saturating_add(16);
      for (key, entry) in &g.entries {
        let remaining_ttl_ms = match entry.expires_at {
          Some(exp) => {
            if exp <= now {
              continue;
            }
            let rem = u64::try_from(exp.saturating_duration_since(now).as_millis()).unwrap_or(MAX_DURATION_MS).clamp(1, MAX_DURATION_MS);
            Some(rem)
          }
          None => None,
        };
        store_est = store_est.saturating_add(key.len()).saturating_add(entry.value.len()).saturating_add(12);
        entries.push((Arc::clone(key), Arc::clone(&entry.value), remaining_ttl_ms));
      }
      drop(g);
      if !entries.is_empty() {
        entries.sort_by(|(a, _, _), (b, _, _)| a.cmp(b));
        est_bytes = est_bytes.saturating_add(store_est);
        collected.push((name, entries));
      }
    }
    let stores: Vec<KvSnapshotStoreRef<'_>> = collected
      .iter()
      .map(|(name, entries)| KvSnapshotStoreRef {
        name: name.as_str(),
        entries: entries.iter().map(|(k, v, ttl)| KvSnapshotEntryRef { key: k.as_ref(), value: v.as_ref(), remaining_ttl_ms: *ttl }).collect(),
      })
      .collect();
    let snapshot = KvSnapshotRef { version: KV_SNAPSHOT_VERSION, stores };
    let mut buf = Vec::with_capacity(est_bytes);
    crate::wire::codec::encode_into_bounded(&snapshot, &mut buf, usize::MAX).map_err(|e| format!("failed to encode kv snapshot: {e}"))?;
    Ok(buf)
  }

  pub fn import_snapshot(&self, bytes: &[u8]) -> Result<usize, String> {
    const MAX_SNAPSHOT_STORE_NAME_BYTES: usize = 1024;
    let max_keys_per_store = self.inner.max_keys_per_store.load(Ordering::Acquire);
    let max_total_keys = self.inner.max_total_keys.load(Ordering::Acquire);
    let max_bytes_per_store = self.inner.max_bytes_per_store.load(Ordering::Acquire);
    let max_total_bytes = self.inner.max_total_bytes.load(Ordering::Acquire);

    // Hard upper bound on serialized snapshot size before decoding to prevent OOM/CPU DoS,
    // accounting for store name lengths as well as keys, values, and framing overhead.
    let max_stores = max_total_keys.saturating_add(64);
    let max_snapshot_bytes = max_total_bytes.saturating_add(max_total_keys.saturating_mul(64)).saturating_add(max_stores.saturating_mul(MAX_SNAPSHOT_STORE_NAME_BYTES + 16)).saturating_add(4096);
    if bytes.len() > max_snapshot_bytes {
      return Err(format!("kv snapshot size ({} bytes) exceeds maximum allowed ({max_snapshot_bytes} bytes)", bytes.len()));
    }

    let now = self.inner.now();
    if let Some(&version) = bytes.first()
      && version != KV_SNAPSHOT_VERSION
    {
      return Err(format!("unsupported kv snapshot version {version} (expected {KV_SNAPSHOT_VERSION})"));
    }
    let (snapshot, trailing) = postcard::take_from_bytes::<KvSnapshotBorrowed<'_>>(bytes).map_err(|e| {
      if matches!(e, postcard::Error::DeserializeUnexpectedEnd) && bytes.len() > 1 {
        if let Ok((store_count, rest)) = postcard::take_from_bytes::<usize>(&bytes[1..])
          && (store_count > max_stores || store_count > rest.len())
        {
          return format!("kv snapshot store count ({store_count}) exceeds allowed limit");
        }
        return format!("failed to decode kv snapshot: declared length exceeds allowed limit ({e})");
      }
      format!("failed to decode kv snapshot: {e}")
    })?;
    if snapshot.version != KV_SNAPSHOT_VERSION {
      return Err(format!("unsupported kv snapshot version {} (expected {KV_SNAPSHOT_VERSION})", snapshot.version));
    }
    if !trailing.is_empty() {
      return Err(format!("kv snapshot contains {} trailing byte(s)", trailing.len()));
    }
    if snapshot.stores.len() > max_stores {
      return Err(format!("kv snapshot store count ({}) exceeds allowed limit", snapshot.stores.len()));
    }

    // Deduplicate across repeated store blocks and duplicate keys without copying keys or values.
    type StagedStoreMap<'a> = HashMap<&'a str, (&'a [u8], Option<Instant>)>;
    let mut staged: std::collections::BTreeMap<&str, StagedStoreMap<'_>> = std::collections::BTreeMap::new();
    for store in snapshot.stores {
      if store.name.len() > MAX_SNAPSHOT_STORE_NAME_BYTES {
        return Err(format!("kv snapshot store name length ({}) exceeds allowed limit", store.name.len()));
      }
      if store.entries.is_empty() {
        continue;
      }
      let bucket_map = staged.entry(store.name).or_insert_with(|| HashMap::with_capacity(store.entries.len().min(max_keys_per_store)));
      for entry in store.entries {
        if let Some(ms) = entry.remaining_ttl_ms
          && ms > MAX_DURATION_MS
        {
          return Err(format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_DURATION_MS}ms)"));
        }
        if entry.remaining_ttl_ms == Some(0) {
          continue;
        }
        let expires_at = self.inner.resolve_expires_at(now, entry.remaining_ttl_ms)?;
        bucket_map.insert(entry.key, (entry.value, expires_at));
      }
    }
    staged.retain(|_, entries| !entries.is_empty());
    if staged.is_empty() {
      return Ok(0);
    }

    // Validate deduplicated per-store and global quotas before acquiring write locks.
    let mut staged_total_keys = 0usize;
    let mut staged_total_bytes = 0usize;
    for (store_name, entries) in &staged {
      if entries.len() > max_keys_per_store {
        return Err(format!("kv store {store_name:?} key limit exceeded (max {max_keys_per_store} keys per store)"));
      }
      staged_total_keys = staged_total_keys.checked_add(entries.len()).ok_or_else(|| "kv total key count overflow".to_owned())?;
      if staged_total_keys > max_total_keys {
        return Err(format!("kv global key limit exceeded (max {max_total_keys} total keys)"));
      }
      let mut store_bytes = 0usize;
      for (key, (val, _)) in entries {
        let entry_bytes = key.len().checked_add(val.len()).ok_or_else(|| "kv entry byte size overflow".to_owned())?;
        store_bytes = store_bytes.checked_add(entry_bytes).ok_or_else(|| "kv store byte size overflow".to_owned())?;
        if store_bytes > max_bytes_per_store {
          return Err(format!("kv store {store_name:?} byte limit exceeded ({store_bytes} > {max_bytes_per_store} bytes)"));
        }
      }
      staged_total_bytes = staged_total_bytes.checked_add(store_bytes).ok_or_else(|| "kv global byte size overflow".to_owned())?;
      if staged_total_bytes > max_total_bytes {
        return Err(format!("kv global byte limit exceeded ({staged_total_bytes} > {max_total_bytes} bytes)"));
      }
    }

    self.inner.purge_all_expired(now);

    // Atomic validation & commit: lock directory + existing target buckets in deterministic sorted order.
    let mut dir = write(&self.inner.stores);
    let existing_buckets: Vec<Option<Arc<RwLock<StoreBucket>>>> = staged.keys().map(|name| dir.get(name).cloned()).collect();
    let mut locked_existing: Vec<Option<std::sync::RwLockWriteGuard<'_, StoreBucket>>> = Vec::with_capacity(existing_buckets.len());
    for maybe_bucket in &existing_buckets {
      if let Some(bucket) = maybe_bucket {
        let mut g = write(bucket);
        if !g.expiry_heap.is_empty() {
          let (rk, rb) = g.purge_expired(now);
          self.inner.apply_purged(rk, rb);
        }
        locked_existing.push(Some(g));
      } else {
        locked_existing.push(None);
      }
    }

    let mut total_added_keys = 0usize;
    let mut total_old_bytes = 0usize;
    let mut total_new_bytes = 0usize;
    let mut planned_store_bytes: Vec<usize> = Vec::with_capacity(staged.len());

    for ((store_name, entries), maybe_guard) in staged.iter().zip(locked_existing.iter()) {
      let mut store_added_keys = 0usize;
      let mut store_old_bytes = 0usize;
      let mut store_new_bytes = 0usize;
      for (key, (val, _)) in entries {
        let entry_bytes = key.len().checked_add(val.len()).ok_or_else(|| "kv entry byte size overflow".to_owned())?;
        store_new_bytes = store_new_bytes.checked_add(entry_bytes).ok_or_else(|| "kv store byte size overflow".to_owned())?;
        if let Some(g) = maybe_guard
          && let Some(existing) = g.entries.get(*key)
        {
          let old_entry_bytes = key.len().saturating_add(existing.value.len());
          store_old_bytes = store_old_bytes.saturating_add(old_entry_bytes);
        } else {
          store_added_keys = store_added_keys.saturating_add(1);
        }
      }
      let next_store_bytes = if let Some(g) = maybe_guard {
        self.inner.check_store_quota(store_name, g, 0, store_added_keys, store_old_bytes, store_new_bytes)?
      } else {
        if store_added_keys > max_keys_per_store {
          return Err(format!("kv store {store_name:?} key limit exceeded (max {max_keys_per_store} keys per store)"));
        }
        if store_new_bytes > max_bytes_per_store {
          return Err(format!("kv store {store_name:?} byte limit exceeded ({store_new_bytes} > {max_bytes_per_store} bytes)"));
        }
        store_new_bytes
      };
      planned_store_bytes.push(next_store_bytes);
      total_added_keys = total_added_keys.checked_add(store_added_keys).ok_or_else(|| "kv total key count overflow".to_owned())?;
      total_old_bytes = total_old_bytes.saturating_add(store_old_bytes);
      total_new_bytes = total_new_bytes.checked_add(store_new_bytes).ok_or_else(|| "kv global byte size overflow".to_owned())?;
    }

    self.inner.try_reserve_global(total_added_keys, total_old_bytes, total_new_bytes).map_err(KvInner::format_reserve_err)?;

    // Validation & global reservation succeeded; apply all staged entries atomically,
    // compacting the expiry heap once per bucket at the end.
    let mut imported = 0usize;
    let mut displaced = Vec::new();
    for (((store_name, entries), maybe_guard), next_bytes) in staged.into_iter().zip(locked_existing).zip(planned_store_bytes) {
      if let Some(mut g) = maybe_guard {
        let mut touched_ttl = false;
        for (key, (val, expires_at)) in entries {
          let (_, old, t) = g.insert_entry_shared(key, Arc::from(val), expires_at, false);
          touched_ttl |= t;
          if let Some(old) = old {
            displaced.push(old);
          }
          imported = imported.saturating_add(1);
        }
        g.bytes = next_bytes;
        if touched_ttl {
          g.maybe_compact_expiry_heap();
        }
      } else {
        let bucket = dir.get_or_insert(store_name);
        let mut g = write(&bucket);
        let mut touched_ttl = false;
        for (key, (val, expires_at)) in entries {
          let (_, _, t) = g.insert_entry_shared(key, Arc::from(val), expires_at, false);
          touched_ttl |= t;
          imported = imported.saturating_add(1);
        }
        g.bytes = next_bytes;
        if touched_ttl {
          g.maybe_compact_expiry_heap();
        }
      }
    }
    drop(dir);
    drop(displaced);
    Ok(imported)
  }
}

const KV_SNAPSHOT_VERSION: u8 = 1;

#[derive(serde::Serialize)]
struct KvSnapshotEntryRef<'a> {
  key: &'a str,
  value: &'a [u8],
  remaining_ttl_ms: Option<u64>,
}

#[derive(serde::Serialize)]
struct KvSnapshotStoreRef<'a> {
  name: &'a str,
  entries: Vec<KvSnapshotEntryRef<'a>>,
}

#[derive(serde::Serialize)]
struct KvSnapshotRef<'a> {
  version: u8,
  stores: Vec<KvSnapshotStoreRef<'a>>,
}

#[derive(serde::Deserialize)]
struct KvSnapshotEntryBorrowed<'a> {
  key: &'a str,
  value: &'a [u8],
  remaining_ttl_ms: Option<u64>,
}

#[derive(serde::Deserialize)]
struct KvSnapshotStoreBorrowed<'a> {
  name: &'a str,
  #[serde(borrow)]
  entries: Vec<KvSnapshotEntryBorrowed<'a>>,
}

#[derive(serde::Deserialize)]
struct KvSnapshotBorrowed<'a> {
  version: u8,
  #[serde(borrow)]
  stores: Vec<KvSnapshotStoreBorrowed<'a>>,
}

pub(crate) fn check_kv_val_len(len: usize, max: usize) -> Result<(), String> {
  if len > max { Err(format!("kv value ({len} bytes) exceeds maximum allowed ({max} bytes)")) } else { Ok(()) }
}

type VarProvider = Arc<dyn Fn(&WasmRpcCallerContext, &str) -> Option<String> + Send + Sync + 'static>;

#[derive(Default)]
struct VariablesInner {
  values: HashMap<String, String>,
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

  pub fn with_provider<F>(mut self, provider: F) -> Self
  where
    F: Fn(&WasmRpcCallerContext, &str) -> Option<String> + Send + Sync + 'static,
  {
    self.provider = Some(Arc::new(provider));
    self
  }

  pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
    let key = key.into();
    let value = value.into();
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

  pub fn list_keys(&self, caller: &WasmRpcCallerContext) -> Vec<String> {
    let g = read(&self.inner);
    match caller.allowed_variables() {
      None => g.sorted_keys.clone(),
      Some(allowed) => {
        if self.provider.is_none() && g.sorted_keys.len() <= allowed.len().saturating_mul(2) {
          return g.sorted_keys.iter().filter(|k| allowed.contains(*k)).cloned().collect();
        }
        let mut keys: Vec<String> = if allowed.len() <= g.values.len() {
          let mut out = Vec::with_capacity(allowed.len());
          for k in allowed {
            if g.values.contains_key(k) {
              out.push(k.clone());
            } else if let Some(provider) = &self.provider
              && provider(caller, k).is_some()
            {
              out.push(k.clone());
            }
          }
          out
        } else {
          let mut out: Vec<String> = g.values.keys().filter(|k| allowed.contains(*k)).cloned().collect();
          if let Some(provider) = &self.provider {
            for k in allowed {
              if !g.values.contains_key(k) && provider(caller, k).is_some() {
                out.push(k.clone());
              }
            }
          }
          out
        };
        keys.sort_unstable();
        keys
      }
    }
  }
}
