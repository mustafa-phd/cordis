#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::hash::Hash;

pub mod body;
pub mod config;
pub mod cookie;
pub mod service;
pub mod sse;
pub mod ssrf;
pub mod transport;
pub mod types;

pub mod wire {
  pub use crate::config::{default_port, normalize_method, resolve_url, sanitize_parsed_url, sanitize_url};
  pub fn is_scheme_only(input: &str) -> bool {
    input.split_once(':').is_some_and(|(s, r)| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)) && (r.is_empty() || r == "//"))
  }
}

pub use body::*;
pub use bytes::Bytes;
pub use config::*;
pub use cookie::*;
pub use service::*;
pub use sse::*;
pub use ssrf::*;
pub use transport::*;
pub use types::*;

pub(crate) fn next_entropy_bytes() -> [u8; 16] {
  use std::sync::atomic::{AtomicU64, Ordering};
  static COUNTER: AtomicU64 = AtomicU64::new(1);
  let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
  const DOMAIN: &[u8; 22] = b"cordis-http:entropy:v1";
  let mut buf = [0u8; 22 + 8 + 16 + 4 + 8];
  buf[..22].copy_from_slice(DOMAIN);
  buf[22..30].copy_from_slice(&seq.to_le_bytes());
  #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
  if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
    buf[30..46].copy_from_slice(&d.as_nanos().to_le_bytes());
  }
  #[cfg(not(target_arch = "wasm32"))]
  buf[46..50].copy_from_slice(&std::process::id().to_le_bytes());
  buf[50..58].copy_from_slice(&(std::ptr::from_ref(&seq) as usize as u64).to_le_bytes());
  let hash = blake3::hash(&buf);
  let mut out = [0u8; 16];
  out.copy_from_slice(&hash.as_bytes()[..16]);
  out
}

#[cfg(not(target_arch = "wasm32"))]
struct LruEntry<K, V> {
  key: K,
  val: V,
  prev: Option<usize>,
  next: Option<usize>,
}

#[cfg(not(target_arch = "wasm32"))]
pub struct LruCache<K, V> {
  cap: usize,
  map: HashMap<K, usize>,
  entries: Vec<Option<LruEntry<K, V>>>,
  free: Vec<usize>,
  head: Option<usize>,
  tail: Option<usize>,
}

#[cfg(not(target_arch = "wasm32"))]
impl<K: Eq + Hash + Clone, V> LruCache<K, V> {
  pub fn with_capacity(cap: usize) -> Self {
    let c = cap.min(64);
    Self { cap, map: HashMap::with_capacity(c), entries: Vec::with_capacity(c), free: Vec::new(), head: None, tail: None }
  }
  pub fn len(&self) -> usize {
    self.map.len()
  }
  pub fn is_empty(&self) -> bool {
    self.map.is_empty()
  }
  #[doc(hidden)]
  pub fn slab_len(&self) -> usize {
    self.entries.len()
  }
  pub fn get(&mut self, k: &K) -> Option<&V> {
    let idx = *self.map.get(k)?;
    self.move_to_tail(idx);
    self.entries[idx].as_ref().map(|e| &e.val)
  }
  pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
    let idx = *self.map.get(k)?;
    self.move_to_tail(idx);
    self.entries[idx].as_mut().map(|e| &mut e.val)
  }
  pub fn drain_all(&mut self) -> Vec<V> {
    (self.head, self.tail) = (None, None);
    self.map.clear();
    self.free.clear();
    self.entries.drain(..).flatten().map(|e| e.val).collect()
  }
  pub fn clear(&mut self) {
    let _ = self.drain_all();
  }
  fn link_tail(&mut self, idx: usize) {
    let old = self.tail.replace(idx);
    match old {
      Some(t) => {
        if let Some(e) = self.entries[t].as_mut() {
          e.next = Some(idx);
        }
      }
      None => self.head = Some(idx),
    }
    if let Some(e) = self.entries[idx].as_mut() {
      (e.prev, e.next) = (old, None);
    }
  }
  pub fn remove(&mut self, k: &K) -> Option<V> {
    let idx = self.map.remove(k)?;
    self.unlink(idx);
    self.free.push(idx);
    self.entries[idx].take().map(|e| e.val)
  }
  fn unlink(&mut self, idx: usize) {
    let Some((prev, next)) = self.entries[idx].as_ref().map(|e| (e.prev, e.next)) else {
      return;
    };
    match prev {
      Some(p) => {
        if let Some(e) = self.entries[p].as_mut() {
          e.next = next;
        }
      }
      None => self.head = next,
    }
    match next {
      Some(n) => {
        if let Some(e) = self.entries[n].as_mut() {
          e.prev = prev;
        }
      }
      None => self.tail = prev,
    }
  }
  fn move_to_tail(&mut self, idx: usize) {
    if self.tail == Some(idx) {
      return;
    }
    self.unlink(idx);
    self.link_tail(idx);
  }
  pub fn insert(&mut self, k: K, v: V) -> Option<V> {
    if self.cap == 0 {
      return None;
    }
    if let Some(&idx) = self.map.get(&k) {
      self.move_to_tail(idx);
      return self.entries[idx].as_mut().map(|e| std::mem::replace(&mut e.val, v));
    }
    let mut evicted = None;
    while self.map.len() >= self.cap
      && let Some(idx) = self.head
      && let Some(entry) = self.entries[idx].take()
    {
      self.head = entry.next;
      match entry.next {
        Some(n) => {
          if let Some(e) = self.entries[n].as_mut() {
            e.prev = None;
          }
        }
        None => self.tail = None,
      }
      self.map.remove(&entry.key);
      self.free.push(idx);
      evicted = Some(entry.val);
    }
    let entry = LruEntry { key: k.clone(), val: v, prev: None, next: None };
    let idx = if let Some(slot) = self.free.pop() {
      self.entries[slot] = Some(entry);
      slot
    } else {
      self.entries.push(Some(entry));
      self.entries.len() - 1
    };
    self.link_tail(idx);
    self.map.insert(k, idx);
    evicted
  }
}
