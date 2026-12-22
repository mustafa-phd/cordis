#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

pub mod body;
pub mod config;
pub mod cookie;
pub mod event_stream;
pub mod proxy;
pub mod service;
pub mod ssrf;
pub mod transport;
pub mod types;

pub mod wire {
    pub use crate::config::{
        bypass_proxy, default_port, normalize_method, resolve_url, sanitize_parsed_url,
        sanitize_url,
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
pub use config::*;
pub use cookie::*;
pub use event_stream::*;
pub use proxy::*;
pub use service::*;
pub use ssrf::*;
pub use transport::*;
pub use types::*;

pub(crate) fn next_entropy_bytes() -> [u8; 16] {
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cordis-http:entropy:v1");
    hasher.update(&seq.to_le_bytes());

    #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
    if let Ok(dur) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        hasher.update(&dur.as_nanos().to_le_bytes());
    }

    #[cfg(not(target_arch = "wasm32"))]
    hasher.update(&std::process::id().to_le_bytes());

    let stack_hint = std::ptr::from_ref(&seq) as usize;
    hasher.update(&stack_hint.to_le_bytes());

    let mut out = [0u8; 16];
    out.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    out
}

macro_rules! lru_fns { ($($it:item)*) => { $($it)* }; }

pub(crate) struct LruCache<K, V> {
    cap: usize,
    map: HashMap<K, V>,
    order: VecDeque<K>,
}
impl<K: Eq + Hash + Clone, V> LruCache<K, V> {
    lru_fns! {
        pub(crate) fn with_capacity(cap: usize) -> Self { let c = cap.min(64); Self { cap, map: HashMap::with_capacity(c), order: VecDeque::with_capacity(c) } }
        pub(crate) fn len(&self) -> usize { self.map.len() }
        pub(crate) fn is_empty(&self) -> bool { self.map.is_empty() }
        pub(crate) fn peek(&self, k: &K) -> Option<&V> { self.map.get(k) }
        pub(crate) fn get(&mut self, k: &K) -> Option<&V> { if self.map.contains_key(k) { self.touch(k); self.map.get(k) } else { None } }
        pub(crate) fn evict_where<F: FnMut(&K) -> bool>(&mut self, mut p: F) -> Vec<V> { let ks: Vec<K> = self.order.iter().filter(|k| p(k)).cloned().collect(); let out = ks.into_iter().filter_map(|k| self.map.remove(&k)).collect(); self.order.retain(|k| self.map.contains_key(k)); out }
        pub(crate) fn drain_all(&mut self) -> Vec<V> { self.order.clear(); self.map.drain().map(|(_, v)| v).collect() }
        pub(crate) fn clear(&mut self) { self.map.clear(); self.order.clear(); }
        fn touch(&mut self, key: &K) { if let Some(p) = self.order.iter().position(|k| k == key) && let Some(k) = self.order.remove(p) { self.order.push_back(k); } }
    }
    pub(crate) fn insert(&mut self, k: K, v: V) -> Option<V> {
        if self.cap == 0 {
            return None;
        }
        if let Some(prev) = self.map.insert(k.clone(), v) {
            self.touch(&k);
            return Some(prev);
        }
        self.order.push_back(k);
        let mut ev = None;
        while self.map.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                ev = self.map.remove(&old);
            }
        }
        ev
    }
}
