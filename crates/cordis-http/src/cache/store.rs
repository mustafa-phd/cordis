use super::policy::vary_matches;
use super::{CacheConfig, DEFAULT_CACHE_MAX_BYTES, DEFAULT_CACHE_MAX_ENTRIES, DEFAULT_CACHE_MAX_ENTRY_BYTES, DEFAULT_CACHE_MAX_VARIANTS};
use crate::headers::HttpHeaders;
use bytes::Bytes;
use cordis_core::FastMap;
use serde::{Deserialize, Serialize};
use std::{fmt, future::Future, ops::Deref, pin::Pin, sync::Arc, sync::Mutex};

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

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CacheKey {
  pub method: String,
  pub url: String,
}

impl CacheKey {
  pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
    Self { method: method.into(), url: url.into() }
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
}

#[derive(Clone)]
pub struct SharedCacheStore(Arc<dyn HttpCacheStore>);

impl SharedCacheStore {
  pub fn new(store: Arc<dyn HttpCacheStore>) -> Self {
    Self(store)
  }
  pub fn as_arc(&self) -> &Arc<dyn HttpCacheStore> {
    &self.0
  }
  pub fn into_arc(self) -> Arc<dyn HttpCacheStore> {
    self.0
  }
}

impl Deref for SharedCacheStore {
  type Target = dyn HttpCacheStore;
  fn deref(&self) -> &Self::Target {
    &*self.0
  }
}

impl From<Arc<dyn HttpCacheStore>> for SharedCacheStore {
  fn from(store: Arc<dyn HttpCacheStore>) -> Self {
    Self(store)
  }
}

impl PartialEq for SharedCacheStore {
  fn eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.0, &other.0)
  }
}

impl Eq for SharedCacheStore {}

impl fmt::Debug for SharedCacheStore {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("SharedCacheStore").field(&"..").finish()
  }
}

const NIL: u32 = u32::MAX;

struct SlabEntry {
  key: CacheKey,
  entry: CachedResponse,
  size_bytes: usize,
}

struct SlabNode {
  prev: u32,
  next: u32,
  slot: Option<SlabEntry>,
}

struct MemoryCacheInner {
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
  key_index: FastMap<CacheKey, Vec<u32>>,
  url_index: FastMap<String, Vec<String>>,
}

impl MemoryCacheInner {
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
      key_index: FastMap::default(),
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

  fn detach_from_indices(&mut self, key: &CacheKey, idx: u32) {
    let remove_key = if let Some(slots) = self.key_index.get_mut(key) {
      if let Some(pos) = slots.iter().position(|&s| s == idx) {
        slots.swap_remove(pos);
      }
      slots.is_empty()
    } else {
      false
    };
    if remove_key {
      self.key_index.remove(key);
      if let Some(methods) = self.url_index.get_mut(&key.url) {
        if let Some(pos) = methods.iter().position(|m| m == &key.method) {
          methods.swap_remove(pos);
        }
        if methods.is_empty() {
          self.url_index.remove(&key.url);
        }
      }
    }
  }

  fn evict_lru_one(&mut self) -> bool {
    let idx = self.lru_head;
    bail_if!(idx == NIL, false);
    if let Some(removed) = self.remove_node(idx) {
      self.detach_from_indices(&removed.key, idx);
      true
    } else {
      false
    }
  }

  fn get(&mut self, method: &str, url: &str, req_headers: &HttpHeaders) -> Option<CachedResponse> {
    let key = CacheKey::new(method, url);
    let slots = self.key_index.get(&key)?;
    let mut matched = None;
    for &idx in slots {
      if let Some(se) = &self.nodes[idx as usize].slot
        && vary_matches(req_headers, &se.entry.vary)
      {
        matched = Some(idx);
        break;
      }
    }
    let idx = matched?;
    self.move_to_back(idx);
    self.nodes[idx as usize].slot.as_ref().map(|se| se.entry.clone())
  }

  fn put(&mut self, method: &str, url: &str, entry: CachedResponse) {
    let size_bytes = entry.estimated_bytes();
    bail_if!(self.max_entries == 0 || self.max_bytes == 0 || size_bytes > self.max_entry_bytes || size_bytes > self.max_bytes);
    let key = CacheKey::new(method, url);
    // Replace existing matching variant in-place if present
    let existing_idx = self.key_index.get(&key).and_then(|slots| slots.iter().copied().find(|&idx| self.nodes[idx as usize].slot.as_ref().is_some_and(|se| se.entry.vary == entry.vary)));
    if let Some(idx) = existing_idx {
      let old_bytes = self.nodes[idx as usize].slot.as_ref().map_or(0, |se| se.size_bytes);
      self.total_bytes = self.total_bytes.saturating_sub(old_bytes);
      if let Some(se) = &mut self.nodes[idx as usize].slot {
        se.entry = entry;
        se.size_bytes = size_bytes;
      }
      self.total_bytes = self.total_bytes.saturating_add(size_bytes);
      self.move_to_back(idx);
      while self.total_bytes > self.max_bytes && self.len > 1 {
        if !self.evict_lru_one() {
          break;
        }
      }
      return;
    }
    // Enforce per-key variant cap by evicting the oldest variant slot for this key
    let evict_idx = self.key_index.get(&key).filter(|slots| slots.len() >= self.max_variants_per_key).and_then(|slots| slots.first().copied());
    if let Some(evict_idx) = evict_idx
      && let Some(removed) = self.remove_node(evict_idx)
    {
      self.detach_from_indices(&removed.key, evict_idx);
    }
    // Evict global LRU entries until both entry count and byte limits have room
    while (self.len >= self.max_entries || self.total_bytes.saturating_add(size_bytes) > self.max_bytes) && self.lru_head != NIL {
      if !self.evict_lru_one() {
        break;
      }
    }
    let slab_entry = SlabEntry { key: key.clone(), entry, size_bytes };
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
    self.key_index.entry(key.clone()).or_default().push(idx);
    let methods = self.url_index.entry(key.url).or_default();
    if !methods.iter().any(|m| m == &key.method) {
      methods.push(key.method);
    }
  }

  fn delete_url(&mut self, url: &str) {
    let Some(methods) = self.url_index.remove(url) else { return };
    for method in methods {
      let key = CacheKey::new(method, url);
      if let Some(slots) = self.key_index.remove(&key) {
        for idx in slots {
          let _ = self.remove_node(idx);
        }
      }
    }
  }

  fn clear(&mut self) {
    self.key_index.clear();
    self.url_index.clear();
    self.nodes.clear();
    (self.free_head, self.lru_head, self.lru_tail, self.len, self.total_bytes) = (NIL, NIL, NIL, 0, 0);
  }
}

/// O(1) bounded slab-indexed LRU in-memory HTTP cache store.
#[derive(Clone)]
pub struct MemoryCacheStore {
  inner: Arc<Mutex<MemoryCacheInner>>,
}

impl Default for MemoryCacheStore {
  fn default() -> Self {
    Self::new()
  }
}

impl fmt::Debug for MemoryCacheStore {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (len, total_bytes, max_entries, max_bytes) = self.inner.lock().map_or((0, 0, 0, 0), |g| (g.len, g.total_bytes, g.max_entries, g.max_bytes));
    f.debug_struct("MemoryCacheStore").field("len", &len).field("total_bytes", &total_bytes).field("max_entries", &max_entries).field("max_bytes", &max_bytes).finish()
  }
}

impl MemoryCacheStore {
  pub fn new() -> Self {
    Self::with_limits(DEFAULT_CACHE_MAX_ENTRIES, DEFAULT_CACHE_MAX_BYTES, DEFAULT_CACHE_MAX_ENTRY_BYTES)
  }

  pub fn with_limits(max_entries: usize, max_bytes: usize, max_entry_bytes: usize) -> Self {
    Self { inner: Arc::new(Mutex::new(MemoryCacheInner::new(max_entries, max_bytes, max_entry_bytes, DEFAULT_CACHE_MAX_VARIANTS))) }
  }

  pub fn from_config(cfg: &CacheConfig) -> Self {
    Self { inner: Arc::new(Mutex::new(MemoryCacheInner::new(cfg.effective_max_entries(), cfg.effective_max_bytes(), cfg.effective_max_entry_bytes(), cfg.effective_max_variants_per_key()))) }
  }

  pub fn with_max_variants_per_key(self, max_variants: usize) -> Self {
    if let Ok(mut g) = self.inner.lock() {
      g.max_variants_per_key = max_variants.max(1);
    }
    self
  }

  pub fn len(&self) -> usize {
    self.inner.lock().map_or(0, |g| g.len)
  }

  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  pub fn total_bytes(&self) -> usize {
    self.inner.lock().map_or(0, |g| g.total_bytes)
  }

  pub fn max_entries(&self) -> usize {
    self.inner.lock().map_or(0, |g| g.max_entries)
  }

  pub fn max_bytes(&self) -> usize {
    self.inner.lock().map_or(0, |g| g.max_bytes)
  }

  pub fn max_entry_bytes(&self) -> usize {
    self.inner.lock().map_or(0, |g| g.max_entry_bytes)
  }
}

impl HttpCacheStore for MemoryCacheStore {
  fn get(&self, method: &str, url: &str, req_headers: &HttpHeaders) -> CacheFuture<Option<CachedResponse>> {
    let res = self.inner.lock().ok().and_then(|mut g| g.get(method, url, req_headers));
    Box::pin(std::future::ready(res))
  }

  fn put(&self, method: &str, url: &str, entry: CachedResponse) -> CacheFuture<()> {
    if let Ok(mut g) = self.inner.lock() {
      g.put(method, url, entry);
    }
    Box::pin(std::future::ready(()))
  }

  fn delete_url(&self, url: &str) -> CacheFuture<()> {
    if let Ok(mut g) = self.inner.lock() {
      g.delete_url(url);
    }
    Box::pin(std::future::ready(()))
  }

  fn clear(&self) -> CacheFuture<()> {
    if let Ok(mut g) = self.inner.lock() {
      g.clear();
    }
    Box::pin(std::future::ready(()))
  }
}
