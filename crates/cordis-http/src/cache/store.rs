use super::policy::{CacheControl, credential_fingerprint, credential_fingerprints_match, parse_cache_control, vary_matches};
use super::{CacheConfig, DEFAULT_CACHE_MAX_BYTES, DEFAULT_CACHE_MAX_ENTRIES, DEFAULT_CACHE_MAX_ENTRY_BYTES, DEFAULT_CACHE_MAX_VARIANTS};
use crate::headers::HttpHeaders;
use bytes::Bytes;
use cordis_core::FastMap;
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  fmt,
  future::Future,
  ops::Deref,
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
};

fn generate_credential_key() -> [u8; 32] {
  #[cfg(not(target_arch = "wasm32"))]
  {
    let mut key = [0u8; 32];
    if getrandom::fill(&mut key).is_ok() {
      return key;
    }
  }
  static COUNTER: AtomicU64 = AtomicU64::new(1);
  let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
  let mut h = cordis_integrity::Blake3Hasher::new();
  h.update(b"cordis-http-cache-cred-key-v1");
  h.update(&seq.to_le_bytes());
  h.update(&cordis_core::now_epoch_ms().to_le_bytes());
  h.update(&(std::ptr::from_ref(&seq) as usize as u64).to_le_bytes());
  *h.finalize().as_bytes()
}

pub type CacheFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

mod serde_bytes_body {
  use bytes::Bytes;
  use serde::{Deserializer, Serializer, de};
  use std::fmt;

  pub(super) fn serialize<S: Serializer>(bytes: &Bytes, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(bytes.as_ref())
  }

  pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Bytes, D::Error> {
    struct BytesVisitor;
    impl<'de> de::Visitor<'de> for BytesVisitor {
      type Value = Bytes;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a byte buffer")
      }
      fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        Ok(Bytes::copy_from_slice(v))
      }
      fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        Ok(Bytes::from(v))
      }
      fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut buf = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(b) = seq.next_element::<u8>()? {
          buf.push(b);
        }
        Ok(Bytes::from(buf))
      }
    }
    deserializer.deserialize_byte_buf(BytesVisitor)
  }
}

#[inline]
pub(super) fn normalize_cache_url(raw: &str) -> Cow<'_, str> {
  let base = memchr::memchr(b'#', raw.as_bytes()).map_or(raw, |h| &raw[..h]);
  if memchr::memchr(b'@', base.as_bytes()).is_none() {
    return Cow::Borrowed(base);
  }
  if let Some(scheme_end) = base.find("://") {
    let after_scheme = scheme_end + 3;
    let rest = &base[after_scheme..];
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    if let Some(at) = rest[..auth_end].rfind('@') {
      let mut out = String::with_capacity(base.len() - at - 1);
      out.push_str(&base[..after_scheme]);
      out.push_str(&rest[at + 1..]);
      return Cow::Owned(out);
    }
  }
  Cow::Borrowed(base)
}

fn normalize_cache_url_owned(mut raw: String) -> String {
  match normalize_cache_url(&raw) {
    Cow::Owned(s) => s,
    Cow::Borrowed(b) => {
      let len = b.len();
      raw.truncate(len);
      raw
    }
  }
}

#[inline]
fn normalize_method_borrowed(method: &str) -> Cow<'_, str> {
  if method.eq_ignore_ascii_case("GET") {
    Cow::Borrowed("GET")
  } else if method.eq_ignore_ascii_case("HEAD") {
    Cow::Borrowed("HEAD")
  } else if !method.bytes().any(|b| b.is_ascii_lowercase()) {
    Cow::Borrowed(method)
  } else {
    Cow::Owned(method.to_ascii_uppercase())
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CacheKey {
  pub method: String,
  pub url: String,
}

impl CacheKey {
  pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
    let mut method = method.into();
    if method.bytes().any(|b| b.is_ascii_lowercase()) {
      method.make_ascii_uppercase();
    }
    Self { method, url: normalize_cache_url_owned(url.into()) }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedResponse {
  pub status: u16,
  pub status_text: String,
  pub headers: HttpHeaders,
  #[serde(with = "serde_bytes_body")]
  pub body: Bytes,
  pub url: String,
  pub vary: Vec<(String, String)>,
  #[serde(default)]
  pub credential_fingerprint: Option<[u8; 32]>,
  pub request_time: u64,
  pub response_time: u64,
  pub initial_age: u64,
  pub freshness_lifetime: u64,
}

impl CachedResponse {
  pub fn estimated_bytes(&self) -> usize {
    let hdr_bytes: usize = self.headers.iter().map(|(k, v)| k.len() + v.len() + 16).sum();
    let vary_bytes: usize = self.vary.iter().map(|(k, v)| k.len() + v.len() + 16).sum();
    self.body.len().saturating_add(self.status_text.len()).saturating_add(self.url.len()).saturating_add(hdr_bytes).saturating_add(vary_bytes).saturating_add(64)
  }
}

pub trait HttpCacheStore: Send + Sync + 'static {
  fn get(&self, method: &str, url: &str, req_headers: &HttpHeaders) -> CacheFuture<Option<CachedResponse>>;
  fn put(&self, method: &str, url: &str, entry: CachedResponse) -> CacheFuture<()>;
  fn delete_url(&self, url: &str) -> CacheFuture<()>;
  fn clear(&self) -> CacheFuture<()>;

  #[doc(hidden)]
  fn as_memory_store(&self) -> Option<&MemoryCacheStore> {
    None
  }
}

pub(super) struct CacheLookupHit {
  pub(super) entry: Arc<CachedResponse>,
  pub(super) resp_cc: CacheControl,
}

#[derive(Clone)]
pub struct SharedCacheStore {
  store: Arc<dyn HttpCacheStore>,
  memory: Option<MemoryCacheStore>,
  credential_key: [u8; 32],
}

impl SharedCacheStore {
  pub fn new(store: Arc<dyn HttpCacheStore>) -> Self {
    let memory = store.as_memory_store().cloned();
    let credential_key = memory.as_ref().map_or_else(generate_credential_key, |m| m.inner.credential_key);
    Self { store, memory, credential_key }
  }
  pub(crate) fn from_memory(store: MemoryCacheStore) -> Self {
    let credential_key = store.inner.credential_key;
    let arc: Arc<dyn HttpCacheStore> = Arc::new(store.clone());
    Self { store: arc, memory: Some(store), credential_key }
  }
  pub fn as_arc(&self) -> &Arc<dyn HttpCacheStore> {
    &self.store
  }
  pub fn into_arc(self) -> Arc<dyn HttpCacheStore> {
    self.store
  }
  pub(super) fn credential_fingerprint(&self, req_headers: &HttpHeaders) -> Option<[u8; 32]> {
    credential_fingerprint(&self.credential_key, req_headers)
  }
  pub(super) async fn get_entry(&self, method: &str, url: &str, req_headers: &HttpHeaders) -> Option<CacheLookupHit> {
    if let Some(mem) = &self.memory {
      return mem.get_sync(method, url, req_headers);
    }
    let entry = self.store.get(method, url, req_headers).await?;
    let expected_fp = self.credential_fingerprint(req_headers);
    bail_if!(!credential_fingerprints_match(entry.credential_fingerprint, expected_fp), None);
    let resp_cc = parse_cache_control(&entry.headers);
    Some(CacheLookupHit { entry: Arc::new(entry), resp_cc })
  }
  pub(super) async fn put_entry(&self, method: &str, url: &str, entry: CachedResponse, resp_cc: CacheControl) {
    if let Some(mem) = &self.memory {
      mem.put_sync(method, url, entry, resp_cc);
      return;
    }
    self.store.put(method, url, entry).await;
  }
  pub(super) async fn delete_url_fast(&self, url: &str) {
    if let Some(mem) = &self.memory {
      mem.delete_url_sync(url);
      return;
    }
    self.store.delete_url(url).await;
  }
}

impl Deref for SharedCacheStore {
  type Target = dyn HttpCacheStore;
  fn deref(&self) -> &Self::Target {
    &*self.store
  }
}

impl From<Arc<dyn HttpCacheStore>> for SharedCacheStore {
  fn from(store: Arc<dyn HttpCacheStore>) -> Self {
    Self::new(store)
  }
}

impl PartialEq for SharedCacheStore {
  fn eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.store, &other.store)
  }
}

impl Eq for SharedCacheStore {}

impl fmt::Debug for SharedCacheStore {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("SharedCacheStore").field(&"..").finish()
  }
}

const NIL: u32 = u32::MAX;
const DEFAULT_SHARDS: usize = 16;

#[inline]
fn method_cow(method: &str) -> Cow<'static, str> {
  if method.eq_ignore_ascii_case("GET") {
    Cow::Borrowed("GET")
  } else if method.eq_ignore_ascii_case("HEAD") {
    Cow::Borrowed("HEAD")
  } else {
    Cow::Owned(method.to_ascii_uppercase())
  }
}

#[inline]
fn same_vary_header_names(a: &[(String, String)], b: &[(String, String)]) -> bool {
  if a.len() == b.len() && a.iter().zip(b.iter()).all(|((ka, _), (kb, _))| ka.eq_ignore_ascii_case(kb)) {
    return true;
  }
  a.iter().all(|(ka, _)| b.iter().any(|(kb, _)| ka.eq_ignore_ascii_case(kb))) && b.iter().all(|(kb, _)| a.iter().any(|(ka, _)| ka.eq_ignore_ascii_case(kb)))
}

struct SlabEntry {
  url: Arc<str>,
  method: Cow<'static, str>,
  entry: Arc<CachedResponse>,
  resp_cc: CacheControl,
  size_bytes: usize,
}

struct SlabNode {
  prev: u32,
  next: u32,
  slot: Option<SlabEntry>,
}

struct MemoryCacheShard {
  max_entries: usize,
  max_bytes: usize,
  max_entry_bytes: usize,
  max_variants_per_key: usize,
  total_bytes: usize,
  len: usize,
  nodes: Vec<SlabNode>,
  free_head: u32,
  lru_head: u32,
  lru_tail: u32,
  url_index: FastMap<Arc<str>, Vec<u32>>,
}

impl MemoryCacheShard {
  fn new(max_entries: usize, max_bytes: usize, max_entry_bytes: usize, max_variants_per_key: usize) -> Self {
    Self {
      max_entries: max_entries.min(NIL as usize),
      max_bytes,
      max_entry_bytes,
      max_variants_per_key: max_variants_per_key.max(1),
      total_bytes: 0,
      len: 0,
      nodes: Vec::new(),
      free_head: NIL,
      lru_head: NIL,
      lru_tail: NIL,
      url_index: FastMap::default(),
    }
  }

  fn unlink(&mut self, idx: u32) {
    let (p, n) = (self.nodes[idx as usize].prev, self.nodes[idx as usize].next);
    *(if p == NIL { &mut self.lru_head } else { &mut self.nodes[p as usize].next }) = n;
    *(if n == NIL { &mut self.lru_tail } else { &mut self.nodes[n as usize].prev }) = p;
  }

  fn link_back(&mut self, idx: u32) {
    let end = self.lru_tail;
    (self.nodes[idx as usize].prev, self.nodes[idx as usize].next) = (end, NIL);
    self.lru_tail = idx;
    if end == NIL {
      self.lru_head = idx;
    } else {
      self.nodes[end as usize].next = idx;
    }
  }

  fn move_to_back(&mut self, idx: u32) {
    if self.lru_tail != idx {
      self.unlink(idx);
      self.link_back(idx);
    }
  }

  fn remove_node(&mut self, idx: u32) -> Option<SlabEntry> {
    let removed = self.nodes[idx as usize].slot.take()?;
    self.unlink(idx);
    let node = &mut self.nodes[idx as usize];
    (node.prev, node.next, self.free_head) = (NIL, self.free_head, idx);
    self.len = self.len.saturating_sub(1);
    self.total_bytes = self.total_bytes.saturating_sub(removed.size_bytes);
    Some(removed)
  }

  fn detach_from_index(&mut self, url: &str, idx: u32) {
    let remove_url = if let Some(slots) = self.url_index.get_mut(url) {
      if let Some(pos) = slots.iter().position(|&s| s == idx) {
        slots.remove(pos);
      }
      slots.is_empty()
    } else {
      false
    };
    if remove_url {
      self.url_index.remove(url);
    }
  }

  fn evict_lru_one(&mut self) -> bool {
    let idx = self.lru_head;
    bail_if!(idx == NIL, false);
    if let Some(removed) = self.remove_node(idx) {
      self.detach_from_index(&removed.url, idx);
      true
    } else {
      false
    }
  }

  fn get(&mut self, method: &str, url: &str, req_headers: &HttpHeaders, cred_fp: Option<[u8; 32]>) -> Option<CacheLookupHit> {
    let slots = self.url_index.get(url)?;
    let mut matched = None;
    for &idx in slots.iter().rev() {
      if let Some(se) = &self.nodes[idx as usize].slot
        && se.method.as_ref() == method
        && credential_fingerprints_match(se.entry.credential_fingerprint, cred_fp)
        && vary_matches(req_headers, &se.entry.vary)
      {
        matched = Some(idx);
        break;
      }
    }
    let idx = matched?;
    self.move_to_back(idx);
    self.nodes[idx as usize].slot.as_ref().map(|se| CacheLookupHit { entry: Arc::clone(&se.entry), resp_cc: se.resp_cc.clone() })
  }

  fn put(&mut self, method: &str, url: &str, entry: CachedResponse, resp_cc: CacheControl) {
    let size_bytes = entry.estimated_bytes();
    bail_if!(self.max_entries == 0 || self.max_bytes == 0 || size_bytes > self.max_entry_bytes || size_bytes > self.max_bytes);
    // Evict any existing slots for the same (url, method) whose Vary header set is superseded (or all on Vary: *).
    let is_vary_star = entry.vary.iter().any(|(k, _)| k.trim_ascii() == "*");
    let mut incompatible = Vec::new();
    if let Some(slots) = self.url_index.get(url) {
      for &idx in slots {
        if let Some(se) = &self.nodes[idx as usize].slot
          && se.method.as_ref() == method
          && (is_vary_star || !same_vary_header_names(&se.entry.vary, &entry.vary))
        {
          incompatible.push(idx);
        }
      }
    }
    for idx in incompatible {
      if let Some(removed) = self.remove_node(idx) {
        self.detach_from_index(&removed.url, idx);
      }
    }
    bail_if!(is_vary_star);
    // Replace existing matching variant in-place if present
    let existing_idx = self.url_index.get(url).and_then(|slots| {
      slots.iter().copied().find(|&idx| {
        self.nodes[idx as usize]
          .slot
          .as_ref()
          .is_some_and(|se| se.method.as_ref() == method && se.entry.vary == entry.vary && credential_fingerprints_match(se.entry.credential_fingerprint, entry.credential_fingerprint))
      })
    });
    if let Some(idx) = existing_idx {
      let old_bytes = self.nodes[idx as usize].slot.as_ref().map_or(0, |se| se.size_bytes);
      self.total_bytes = self.total_bytes.saturating_sub(old_bytes);
      if let Some(se) = &mut self.nodes[idx as usize].slot {
        se.entry = Arc::new(entry);
        se.resp_cc = resp_cc;
        se.size_bytes = size_bytes;
      }
      self.total_bytes = self.total_bytes.saturating_add(size_bytes);
      self.move_to_back(idx);
      if let Some(slots) = self.url_index.get_mut(url)
        && let Some(pos) = slots.iter().position(|&s| s == idx)
        && pos + 1 < slots.len()
      {
        slots[pos..].rotate_left(1);
      }
      while self.total_bytes > self.max_bytes && self.len > 1 {
        if !self.evict_lru_one() {
          break;
        }
      }
      return;
    }
    // Enforce per-key variant cap by evicting the oldest variant slot for this (url, method)
    let evict_idx = self.url_index.get(url).and_then(|slots| {
      let mut first = None;
      let mut count = 0usize;
      for &idx in slots {
        if self.nodes[idx as usize].slot.as_ref().is_some_and(|se| se.method.as_ref() == method) {
          if first.is_none() {
            first = Some(idx);
          }
          count += 1;
        }
      }
      (count >= self.max_variants_per_key).then_some(first).flatten()
    });
    if let Some(evict_idx) = evict_idx
      && let Some(removed) = self.remove_node(evict_idx)
    {
      self.detach_from_index(&removed.url, evict_idx);
    }
    // Evict shard LRU entries until both entry count and byte limits have room
    while (self.len >= self.max_entries || self.total_bytes.saturating_add(size_bytes) > self.max_bytes) && self.lru_head != NIL {
      if !self.evict_lru_one() {
        break;
      }
    }
    let url_arc = self.url_index.get_key_value(url).map(|(k, _)| Arc::clone(k)).unwrap_or_else(|| Arc::<str>::from(url));
    let slab_entry = SlabEntry { url: Arc::clone(&url_arc), method: method_cow(method), entry: Arc::new(entry), resp_cc, size_bytes };
    let idx = if self.free_head != NIL {
      let i = self.free_head;
      self.free_head = self.nodes[i as usize].next;
      self.nodes[i as usize].slot = Some(slab_entry);
      i
    } else {
      let i = self.nodes.len() as u32;
      self.nodes.push(SlabNode { prev: NIL, next: NIL, slot: Some(slab_entry) });
      i
    };
    self.len += 1;
    self.total_bytes = self.total_bytes.saturating_add(size_bytes);
    self.link_back(idx);
    self.url_index.entry(url_arc).or_default().push(idx);
  }

  fn delete_url(&mut self, url: &str) {
    let Some(slots) = self.url_index.remove(url) else { return };
    for idx in slots {
      let _ = self.remove_node(idx);
    }
  }

  fn clear(&mut self) {
    self.url_index.clear();
    self.nodes.clear();
    (self.free_head, self.lru_head, self.lru_tail, self.len, self.total_bytes) = (NIL, NIL, NIL, 0, 0);
  }
}

struct MemoryCacheStoreInner {
  shards: Box<[Mutex<MemoryCacheShard>]>,
  shard_mask: usize,
  credential_key: [u8; 32],
  max_entries: usize,
  max_bytes: usize,
  max_entry_bytes: usize,
}

/// O(1) bounded, URL-sharded slab-indexed LRU in-memory HTTP cache store.
#[derive(Clone)]
pub struct MemoryCacheStore {
  inner: Arc<MemoryCacheStoreInner>,
}

impl Default for MemoryCacheStore {
  fn default() -> Self {
    Self::new()
  }
}

impl fmt::Debug for MemoryCacheStore {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("MemoryCacheStore")
      .field("shards", &self.inner.shards.len())
      .field("len", &self.len())
      .field("total_bytes", &self.total_bytes())
      .field("max_entries", &self.inner.max_entries)
      .field("max_bytes", &self.inner.max_bytes)
      .finish()
  }
}

macro_rules! sum_shard_metric {
  ($($fn:ident => $field:ident),* $(,)?) => {
    impl MemoryCacheStore {
      $(pub fn $fn(&self) -> usize { self.inner.shards.iter().map(|s| s.lock().map_or(0, |g| g.$field)).sum() })*
    }
  };
}
sum_shard_metric!(len => len, total_bytes => total_bytes);

impl MemoryCacheStore {
  pub fn new() -> Self {
    Self::with_limits(DEFAULT_CACHE_MAX_ENTRIES, DEFAULT_CACHE_MAX_BYTES, DEFAULT_CACHE_MAX_ENTRY_BYTES)
  }

  pub fn with_limits(max_entries: usize, max_bytes: usize, max_entry_bytes: usize) -> Self {
    Self::build(max_entries, max_bytes, max_entry_bytes, DEFAULT_CACHE_MAX_VARIANTS)
  }

  pub fn from_config(cfg: &CacheConfig) -> Self {
    Self::build(cfg.effective_max_entries(), cfg.effective_max_bytes(), cfg.effective_max_entry_bytes(), cfg.effective_max_variants_per_key())
  }

  fn build(max_entries: usize, max_bytes: usize, max_entry_bytes: usize, max_variants_per_key: usize) -> Self {
    let mut num_shards = DEFAULT_SHARDS;
    let min_entry = max_entry_bytes.min(max_bytes);
    while num_shards > 1 && (max_entries < num_shards || max_bytes / num_shards < min_entry) {
      num_shards /= 2;
    }
    let base_entries = max_entries / num_shards;
    let rem_entries = max_entries % num_shards;
    let base_bytes = max_bytes / num_shards;
    let rem_bytes = max_bytes % num_shards;
    let shards: Vec<Mutex<MemoryCacheShard>> = (0..num_shards)
      .map(|i| {
        let se = base_entries + usize::from(i < rem_entries);
        let sb = base_bytes + usize::from(i < rem_bytes);
        Mutex::new(MemoryCacheShard::new(se, sb, max_entry_bytes, max_variants_per_key))
      })
      .collect();
    Self {
      inner: Arc::new(MemoryCacheStoreInner { shards: shards.into_boxed_slice(), shard_mask: num_shards - 1, credential_key: generate_credential_key(), max_entries, max_bytes, max_entry_bytes }),
    }
  }

  #[inline]
  fn shard_for(&self, url: &str) -> &Mutex<MemoryCacheShard> {
    if self.inner.shard_mask == 0 {
      return &self.inner.shards[0];
    }
    let idx = (cordis_integrity::fx_hash_str(url) as usize) & self.inner.shard_mask;
    &self.inner.shards[idx]
  }

  pub fn with_max_variants_per_key(self, max_variants: usize) -> Self {
    let mv = max_variants.max(1);
    for shard in &self.inner.shards {
      if let Ok(mut g) = shard.lock() {
        g.max_variants_per_key = mv;
      }
    }
    self
  }

  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  pub fn max_entries(&self) -> usize {
    self.inner.max_entries
  }

  pub fn max_bytes(&self) -> usize {
    self.inner.max_bytes
  }

  pub fn max_entry_bytes(&self) -> usize {
    self.inner.max_entry_bytes
  }

  fn get_sync(&self, method: &str, url: &str, req_headers: &HttpHeaders) -> Option<CacheLookupHit> {
    let method = normalize_method_borrowed(method);
    let url = normalize_cache_url(url);
    let cred_fp = credential_fingerprint(&self.inner.credential_key, req_headers);
    self.shard_for(&url).lock().ok().and_then(|mut g| g.get(&method, &url, req_headers, cred_fp))
  }

  fn put_sync(&self, method: &str, url: &str, entry: CachedResponse, resp_cc: CacheControl) {
    let method = normalize_method_borrowed(method);
    let url = normalize_cache_url(url);
    if let Ok(mut g) = self.shard_for(&url).lock() {
      g.put(&method, &url, entry, resp_cc);
    }
  }

  fn delete_url_sync(&self, url: &str) {
    let url = normalize_cache_url(url);
    if let Ok(mut g) = self.shard_for(&url).lock() {
      g.delete_url(&url);
    }
  }

  fn clear_sync(&self) {
    for shard in &self.inner.shards {
      if let Ok(mut g) = shard.lock() {
        g.clear();
      }
    }
  }
}

impl HttpCacheStore for MemoryCacheStore {
  fn get(&self, method: &str, url: &str, req_headers: &HttpHeaders) -> CacheFuture<Option<CachedResponse>> {
    let res = self.get_sync(method, url, req_headers).map(|h| (*h.entry).clone());
    Box::pin(std::future::ready(res))
  }

  fn put(&self, method: &str, url: &str, entry: CachedResponse) -> CacheFuture<()> {
    let resp_cc = parse_cache_control(&entry.headers);
    self.put_sync(method, url, entry, resp_cc);
    Box::pin(std::future::ready(()))
  }

  fn delete_url(&self, url: &str) -> CacheFuture<()> {
    self.delete_url_sync(url);
    Box::pin(std::future::ready(()))
  }

  fn clear(&self) -> CacheFuture<()> {
    self.clear_sync();
    Box::pin(std::future::ready(()))
  }

  fn as_memory_store(&self) -> Option<&MemoryCacheStore> {
    Some(self)
  }
}
