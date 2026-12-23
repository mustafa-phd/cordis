#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::hash::Hash;

pub mod body;
pub mod config;
pub mod service;
pub mod ssrf;
pub mod transport;
pub mod types;

pub use config::cookie;
pub mod event_stream {
    pub use crate::body::{
        EventStream, ServerSentEvent, parse_event_stream, parse_event_stream_with_limit,
    };
}
pub mod wire {
    pub use crate::config::{
        default_port, normalize_method, resolve_url, sanitize_parsed_url, sanitize_url,
    };
    pub fn is_scheme_only(input: &str) -> bool {
        input.split_once(':').is_some_and(|(s, r)| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
                && (r.is_empty() || r == "//")
        })
    }
}

pub use body::*;
pub use bytes::Bytes;
pub use config::cookie::*;
pub use config::*;
pub use service::*;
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
    let hash = cordis_core::integrity::blake3_hash(&buf);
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
        Self {
            cap,
            map: HashMap::with_capacity(c),
            entries: Vec::with_capacity(c),
            free: Vec::new(),
            head: None,
            tail: None,
        }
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

    pub fn drain_all(&mut self) -> Vec<V> {
        self.map.clear();
        self.free.clear();
        self.head = None;
        self.tail = None;
        self.entries.drain(..).flatten().map(|e| e.val).collect()
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.entries.clear();
        self.free.clear();
        self.head = None;
        self.tail = None;
    }

    fn move_to_tail(&mut self, idx: usize) {
        if self.tail == Some(idx) {
            return;
        }
        let Some(entry) = self.entries[idx].as_ref() else {
            return;
        };
        let (prev, next) = (entry.prev, entry.next);
        if let Some(p) = prev {
            if let Some(pe) = self.entries[p].as_mut() {
                pe.next = next;
            }
        } else {
            self.head = next;
        }
        if let Some(n) = next
            && let Some(ne) = self.entries[n].as_mut()
        {
            ne.prev = prev;
        }
        let old_tail = self.tail;
        if let Some(t) = old_tail {
            if let Some(te) = self.entries[t].as_mut() {
                te.next = Some(idx);
            }
        } else {
            self.head = Some(idx);
        }
        if let Some(cur) = self.entries[idx].as_mut() {
            cur.prev = old_tail;
            cur.next = None;
        }
        self.tail = Some(idx);
    }

    fn pop_front(&mut self) -> Option<V> {
        let idx = self.head?;
        let entry = self.entries[idx].take()?;
        self.head = entry.next;
        if let Some(next) = entry.next {
            if let Some(ne) = self.entries[next].as_mut() {
                ne.prev = None;
            }
        } else {
            self.tail = None;
        }
        self.map.remove(&entry.key);
        self.free.push(idx);
        Some(entry.val)
    }

    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        if self.cap == 0 {
            return None;
        }
        if let Some(&idx) = self.map.get(&k) {
            self.move_to_tail(idx);
            return self.entries[idx]
                .as_mut()
                .map(|e| std::mem::replace(&mut e.val, v));
        }
        let mut evicted = None;
        while self.map.len() >= self.cap {
            evicted = self.pop_front();
        }
        let entry = LruEntry {
            key: k.clone(),
            val: v,
            prev: self.tail,
            next: None,
        };
        let idx = if let Some(slot) = self.free.pop() {
            self.entries[slot] = Some(entry);
            slot
        } else {
            let slot = self.entries.len();
            self.entries.push(Some(entry));
            slot
        };
        if let Some(old_tail) = self.tail {
            if let Some(te) = self.entries[old_tail].as_mut() {
                te.next = Some(idx);
            }
        } else {
            self.head = Some(idx);
        }
        self.tail = Some(idx);
        self.map.insert(k, idx);
        evicted
    }
}
