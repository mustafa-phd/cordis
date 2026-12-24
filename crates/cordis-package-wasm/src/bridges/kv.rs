use crate::WasmRpcService;
use crate::bridges::encode_rpc_bounded;
use crate::wire::services::SERVICE_KV;
use crate::wire::services::kv::{
  KvCasResult, KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetManyRequest,
  KvGetRequest, KvGetVersionedRequest, KvIncrementRequest, KvIncrementResponse, KvListKeysPageRequest, KvListKeysPageResponse, KvListKeysPrefixRequest, KvListKeysRequest, KvListKeysResponse,
  KvSetEntry, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest, KvVersionedValue,
};
use cordis_core::lock::{read, write};
use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap};
use std::ops::Bound;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const EXPIRY_HEAP_COMPACT_MIN: usize = 64;

pub const DEFAULT_MAX_KEYS_PER_STORE: usize = 10_000;
pub const DEFAULT_MAX_TOTAL_KEYS: usize = 100_000;
pub const DEFAULT_MAX_BYTES_PER_STORE: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_BATCH_ITEMS: usize = 1_024;

#[derive(serde::Serialize)]
struct BorrowedKvGetResponse<'a> {
  value: Option<&'a [u8]>,
}

#[derive(serde::Serialize)]
struct BorrowedKvVersionedValue<'a> {
  value: &'a [u8],
  version: u64,
}

#[derive(serde::Serialize)]
struct BorrowedKvGetVersionedResponse<'a> {
  entry: Option<BorrowedKvVersionedValue<'a>>,
}

#[derive(serde::Serialize)]
struct BorrowedKvGetManyResponse<'a> {
  values: Vec<Option<&'a [u8]>>,
}

struct KvEntry {
  value: Arc<[u8]>,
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

  fn insert_entry_with_version(&mut self, key: &str, value: Arc<[u8]>, expires_at: Option<Instant>, version: u64, compact_heap: bool) -> (Option<KvEntry>, bool) {
    let old_had_ttl = self.entries.get(key).is_some_and(|e| e.expires_at.is_some());
    let shared_key: Arc<str> = if let Some(existing_key) = self.sorted_keys.get(key) {
      Arc::clone(existing_key)
    } else {
      let k: Arc<str> = Arc::from(key);
      self.sorted_keys.insert(Arc::clone(&k));
      k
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

  fn insert_entry(&mut self, key: &str, value: Vec<u8>, expires_at: Option<Instant>, compact_heap: bool) -> (u64, Option<KvEntry>, bool) {
    self.next_version = self.next_version.wrapping_add(1);
    let version = self.next_version;
    let (displaced, touched_ttl) = self.insert_entry_with_version(key, Arc::from(value), expires_at, version, compact_heap);
    (version, displaced, touched_ttl)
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

struct KvInner {
  stores: RwLock<HashMap<String, Arc<RwLock<StoreBucket>>>>,
  total_keys: AtomicUsize,
  total_bytes: AtomicUsize,
  max_keys_per_store: AtomicUsize,
  max_total_keys: AtomicUsize,
  max_bytes_per_store: AtomicUsize,
  max_total_bytes: AtomicUsize,
  max_batch_items: AtomicUsize,
  clock_offset_ms: std::sync::atomic::AtomicU64,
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
      max_batch_items: AtomicUsize::new(DEFAULT_MAX_BATCH_ITEMS),
      clock_offset_ms: std::sync::atomic::AtomicU64::new(0),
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
    if ms > super::MAX_DURATION_MS {
      return Err(format!("kv ttl_ms ({ms}) exceeds maximum allowed ({}ms)", super::MAX_DURATION_MS));
    }
    let offset_ms = self.clock_offset_ms.load(Ordering::Acquire);
    let _ = offset_ms.checked_add(ms).ok_or_else(|| format!("kv ttl_ms ({ms}) exceeds maximum allowed ({}ms): store clock overflow", super::MAX_DURATION_MS))?;
    now.checked_add(Duration::from_millis(ms)).map(Some).ok_or_else(|| format!("kv ttl_ms ({ms}) exceeds maximum allowed ({}ms): store clock overflow", super::MAX_DURATION_MS))
  }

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

  fn read_bucket_purged<'a>(&self, bucket: &'a RwLock<StoreBucket>, now: Instant) -> std::sync::RwLockReadGuard<'a, StoreBucket> {
    let g = read(bucket);
    if g.expiry_heap.peek().is_some_and(|Reverse((exp, _, _))| *exp <= now) {
      drop(g);
      let (rk, rb) = write(bucket).purge_expired(now);
      self.apply_purged(rk, rb);
      read(bucket)
    } else {
      g
    }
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

  fn retry_in_bucket<T>(&self, bucket: &RwLock<StoreBucket>, now: Instant, mut op: impl FnMut(&mut StoreBucket) -> Result<T, Result<GlobalReserveErr, String>>) -> Result<T, String> {
    let mut retried = false;
    loop {
      let res = {
        let mut g = write(bucket);
        let (rk, rb) = g.purge_expired(now);
        self.apply_purged(rk, rb);
        op(&mut g)
      };
      match res {
        Ok(val) => return Ok(val),
        Err(Err(fatal)) => return Err(fatal),
        Err(Ok(global_err)) => {
          if retried {
            return Err(Self::format_reserve_err(global_err));
          }
          self.purge_all_expired(now);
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

  pub fn get_shared(&self, store: &str, key: &str) -> Option<Arc<[u8]>> {
    let now = self.inner.now();
    let bucket = self.inner.get_bucket(store)?;
    let g = read(&bucket);
    g.entries.get(key).filter(|e| e.expires_at.is_none_or(|t| t > now)).map(|e| Arc::clone(&e.value))
  }

  pub fn get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
    self.get_shared(store, key).map(|v| v.to_vec())
  }

  pub fn exists(&self, store: &str, key: &str) -> bool {
    let now = self.inner.now();
    let Some(bucket) = self.inner.get_bucket(store) else {
      return false;
    };
    let g = read(&bucket);
    g.entries.get(key).is_some_and(|e| e.expires_at.is_none_or(|t| t > now))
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
    let now = self.inner.now();
    let expires_at = self.inner.resolve_expires_at(now, ttl_ms)?;
    let bucket = self.inner.get_or_create_bucket(&store);
    let mut slot = Some(value);
    let old = self.inner.retry_in_bucket(&bucket, now, |g| {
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
    let now = self.inner.now();
    if ttl_ms == Some(0) {
      let Some(bucket) = self.inner.get_bucket(&store) else {
        return 0i64.checked_add(delta).ok_or_else(|| "kv increment overflow".to_owned());
      };
      let mut g = write(&bucket);
      let (rk, rb) = g.purge_expired(now);
      let (current, _) = Self::parse_i64_entry(g.entries.get(key.as_str()).filter(|e| e.expires_at.is_none_or(|t| t > now)))?;
      let next = current.checked_add(delta).ok_or_else(|| "kv increment overflow".to_owned())?;
      let removed = g.remove_entry(key.as_str(), true);
      drop(g);
      self.inner.apply_purged(rk, rb);
      if let Some((entry_bytes, old)) = removed {
        drop(old);
        self.inner.apply_purged(1, entry_bytes);
      }
      return Ok(next);
    }
    let explicit_exp = self.inner.resolve_expires_at(now, ttl_ms)?;
    let bucket = self.inner.get_or_create_bucket(&store);
    let (next, old) = self.inner.retry_in_bucket(&bucket, now, |g| {
      let (current, existing_exp) = Self::parse_i64_entry(g.entries.get(key.as_str()).filter(|e| e.expires_at.is_none_or(|t| t > now))).map_err(Err)?;
      let next = current.checked_add(delta).ok_or_else(|| Err("kv increment overflow".to_owned()))?;
      let expires_at = explicit_exp.or(existing_exp);
      self.inner.put_into_bucket(&store, g, &key, next.to_string().into_bytes(), expires_at).map(|old| (next, old)).map_err(|e| e.map(|(ge, _)| ge))
    })?;
    drop(old);
    Ok(next)
  }

  pub fn delete(&self, store: &str, key: &str) -> bool {
    let now = self.inner.now();
    let Some(bucket) = self.inner.get_bucket(store) else {
      return false;
    };
    let mut g = write(&bucket);
    let (rk, rb) = g.purge_expired(now);
    let removed = g.remove_entry(key, true);
    drop(g);
    self.inner.apply_purged(rk, rb);
    if let Some((entry_bytes, old)) = removed {
      drop(old);
      self.inner.apply_purged(1, entry_bytes);
      true
    } else {
      false
    }
  }

  fn scan_keys_inner(&self, store: &str, prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>, max_bytes: Option<usize>, paginated: bool) -> Result<KvListKeysPageResponse, String> {
    let op = if paginated { "list_keys_page" } else { "list_keys" };
    let encoded_size = |count: usize, keys_bytes: usize, cursor_frame: Option<usize>| -> Option<usize> {
      super::postcard_varint_len(count).checked_add(keys_bytes)?.checked_add(usize::from(paginated))?.checked_add(cursor_frame.unwrap_or(0))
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
    let now = self.inner.now();
    let Some(bucket) = self.inner.get_bucket(store) else {
      return Ok(KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });
    };
    let g = self.inner.read_bucket_purged(&bucket, now);
    let pfx = prefix.filter(|p| !p.is_empty());
    let start_bound = match (cursor, pfx) {
      (Some(c), Some(p)) if c >= p => Bound::Excluded(c),
      (Some(_), Some(p)) => Bound::Included(p),
      (Some(c), None) => Bound::Excluded(c),
      (None, Some(p)) => Bound::Included(p),
      (None, None) => Bound::Unbounded,
    };
    let max_items = limit.map(|l| l as usize);
    let mut keys: Vec<String> = Vec::new();
    let mut keys_encoded_bytes = 0usize;
    let mut last_key_frame = 0usize;
    let mut has_more = false;
    for k in g.sorted_keys.range::<str, _>((start_bound, Bound::Unbounded)) {
      if let Some(p) = pfx
        && !k.starts_with(p)
      {
        break;
      }
      if !g.entries.get(k).is_some_and(|e| e.expires_at.is_none_or(|t| t > now)) {
        continue;
      }
      if let Some(cap) = max_bytes {
        let key_frame = super::postcard_varint_len(k.len()).checked_add(k.len()).ok_or_else(|| format!("kv {op} payload exceeds maximum allowed ({cap} bytes)"))?;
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
    let now = self.inner.now();
    let bucket = self.inner.get_bucket(store)?;
    let g = read(&bucket);
    g.entries.get(key).filter(|e| e.expires_at.is_none_or(|t| t > now)).map(|e| (Arc::clone(&e.value), e.version))
  }

  pub fn get_versioned(&self, store: &str, key: &str) -> Option<KvVersionedValue> {
    self.get_versioned_shared(store, key).map(|(v, version)| KvVersionedValue { value: v.to_vec(), version })
  }

  pub fn compare_and_swap(&self, store: String, key: String, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64>) -> Result<KvCasResult, String> {
    let now = self.inner.now();
    if ttl_ms == Some(0) {
      let Some(bucket) = self.inner.get_bucket(&store) else {
        return Ok(KvCasResult::Conflict { current_version: None });
      };
      let mut g = write(&bucket);
      let (rk, rb) = g.purge_expired(now);
      let current_version = g.entries.get(key.as_str()).filter(|e| e.expires_at.is_none_or(|t| t > now)).map(|e| e.version);
      if current_version != expected_version || current_version.is_none() {
        drop(g);
        self.inner.apply_purged(rk, rb);
        return Ok(KvCasResult::Conflict { current_version });
      }
      let removed = g.remove_entry(key.as_str(), true);
      g.next_version = g.next_version.wrapping_add(1);
      let version = g.next_version;
      drop(g);
      self.inner.apply_purged(rk, rb);
      if let Some((entry_bytes, old)) = removed {
        drop(old);
        self.inner.apply_purged(1, entry_bytes);
      }
      return Ok(KvCasResult::Swapped { version });
    }
    let expires_at = self.inner.resolve_expires_at(now, ttl_ms)?;
    let bucket = if expected_version.is_some() {
      let Some(existing) = self.inner.get_bucket(&store) else {
        return Ok(KvCasResult::Conflict { current_version: None });
      };
      existing
    } else {
      self.inner.get_or_create_bucket(&store)
    };
    let mut slot = Some(value);
    let (result, old) = self.inner.retry_in_bucket(&bucket, now, |g| {
      let current_version = g.entries.get(key.as_str()).filter(|e| e.expires_at.is_none_or(|t| t > now)).map(|e| e.version);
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
    let min_encoded = super::postcard_varint_len(keys.len()).checked_add(keys.len());
    if min_encoded.is_none_or(|n| n > max_bytes) {
      return Err(format!("kv get_many payload exceeds maximum allowed ({max_bytes} bytes)"));
    }
    if keys.is_empty() {
      return Ok(Vec::new());
    }
    let now = self.inner.now();
    let Some(bucket) = self.inner.get_bucket(store) else {
      return Ok(vec![None; keys.len()]);
    };
    let g = read(&bucket);
    let mut total_encoded = super::postcard_varint_len(keys.len());
    let mut values = Vec::with_capacity(keys.len());
    for key in keys {
      let entry = g.entries.get(key.as_str()).filter(|e| e.expires_at.is_none_or(|t| t > now));
      let item_bytes = match entry {
        Some(e) => 1usize.checked_add(super::postcard_varint_len(e.value.len())).and_then(|n| n.checked_add(e.value.len())),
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
    let now = self.inner.now();
    if entries.is_empty() {
      return Ok(());
    }
    let mut resolved_expiries = Vec::with_capacity(entries.len());
    for entry in &entries {
      if let Some(max) = max_value_bytes {
        check_kv_val_len(entry.value.len(), max)?;
      }
      let exp = if entry.ttl_ms != Some(0) { self.inner.resolve_expires_at(now, entry.ttl_ms)? } else { None };
      entry.key.len().checked_add(entry.value.len()).ok_or_else(|| "kv entry byte size overflow".to_owned())?;
      resolved_expiries.push(exp);
    }
    // Deduplicate keys (last-write-wins) in O(k) before locking; skip map/sort for single-entry batches.
    let effective: Vec<(KvSetEntry, Option<Instant>)> = if entries.len() <= 1 {
      entries.into_iter().zip(resolved_expiries).collect()
    } else {
      let mut last_idx: HashMap<&str, usize> = HashMap::with_capacity(entries.len());
      for (idx, entry) in entries.iter().enumerate() {
        last_idx.insert(entry.key.as_str(), idx);
      }
      if last_idx.len() == entries.len() {
        entries.into_iter().zip(resolved_expiries).collect()
      } else {
        let mut effective_indices: Vec<usize> = last_idx.into_values().collect();
        effective_indices.sort_unstable();
        let mut out = Vec::with_capacity(effective_indices.len());
        let mut iter = entries.into_iter().zip(resolved_expiries).enumerate();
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
    let displaced = self.inner.retry_in_bucket(&bucket, now, |g| {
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
      let mut displaced = Vec::new();
      let mut touched_ttl = false;
      for (entry, expires_at) in effective_slot.take().unwrap_or_default() {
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
    let now = self.inner.now();
    let Some(bucket) = self.inner.get_bucket(store) else {
      return Ok(0);
    };
    let mut g = write(&bucket);
    let (rk, rb) = g.purge_expired(now);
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
}

fn check_kv_val_len(len: usize, max: usize) -> Result<(), String> {
  if len > max { Err(format!("kv value ({len} bytes) exceeds maximum allowed ({max} bytes)")) } else { Ok(()) }
}

macro_rules! kv_rpc_dispatch {
  ($caller:expr, $method:expr, $payload:expr, $max_bytes:expr; $( $name:literal ($req:ident : $req_ty:ty) $arrow:tt $body:expr ),+ $(,)?) => {
    rpc_dispatch! {
      "kv", $method, $payload, $max_bytes;
      $( $name ($req : $req_ty) $arrow { $caller.check_kv_store(&$req.store)?; $body } ),+
    }
  };
}

pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
  WasmRpcService::new_sync_borrowed_with_context(SERVICE_KV, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    kv_rpc_dispatch! {
      caller, method, payload, max_bytes;
      "get" (req: KvGetRequest) => encode_rpc_bounded(&BorrowedKvGetResponse { value: store.get_shared(&req.store, &req.key).as_deref() }, max_bytes),
      "exists" (req: KvExistsRequest) -> Ok::<_, String>(KvExistsResponse { exists: store.exists(&req.store, &req.key) }),
      "set" (req: KvSetRequest) -> {
        check_kv_val_len(req.value.len(), max_bytes)?;
        store.set(req.store, req.key, req.value, None)
      },
      "set_with_ttl" (req: KvSetWithTtlRequest) -> {
        check_kv_val_len(req.value.len(), max_bytes)?;
        store.set(req.store, req.key, req.value, Some(req.ttl_ms))
      },
      "delete" (req: KvDeleteRequest) -> Ok::<_, String>(KvDeleteResponse { deleted: store.delete(&req.store, &req.key) }),
      "list_keys" (req: KvListKeysRequest) -> Ok::<_, String>(KvListKeysResponse { keys: store.list_keys_bounded(&req.store, None, max_bytes)? }),
      "list_keys_prefix" (req: KvListKeysPrefixRequest) -> Ok::<_, String>(KvListKeysResponse { keys: store.list_keys_bounded(&req.store, Some(req.prefix.as_str()), max_bytes)? }),
      "list_keys_page" (req: KvListKeysPageRequest) -> store.list_keys_page(&req.store, req.prefix.as_deref(), req.cursor.as_deref(), req.limit, max_bytes),
      "increment" (req: KvIncrementRequest) -> Ok::<_, String>(KvIncrementResponse { value: store.increment(req.store, req.key, req.delta, req.ttl_ms)? }),
      "get_versioned" (req: KvGetVersionedRequest) => {
        let entry = store.get_versioned_shared(&req.store, &req.key);
        let borrowed = entry.as_ref().map(|(v, version)| BorrowedKvVersionedValue { value: v.as_ref(), version: *version });
        encode_rpc_bounded(&BorrowedKvGetVersionedResponse { entry: borrowed }, max_bytes)
      },
      "compare_and_swap" (req: KvCompareAndSwapRequest) -> {
        check_kv_val_len(req.value.len(), max_bytes)?;
        Ok::<_, String>(KvCompareAndSwapResponse { result: store.compare_and_swap(req.store, req.key, req.expected_version, req.value, req.ttl_ms)? })
      },
      "get_many" (req: KvGetManyRequest) => {
        let shared = store.get_many_bounded(&req.store, &req.keys, max_bytes)?;
        encode_rpc_bounded(&BorrowedKvGetManyResponse { values: shared.iter().map(|v| v.as_deref()).collect() }, max_bytes)
      },
      "set_many" (req: KvSetManyRequest) -> store.set_many(req.store, req.entries, Some(max_bytes)),
      "delete_many" (req: KvDeleteManyRequest) -> Ok::<_, String>(KvDeleteManyResponse { deleted: store.delete_many(&req.store, &req.keys)? }),
    }
  })
}
