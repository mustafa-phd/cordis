#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
use std::collections::{HashMap, VecDeque};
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
pub(crate) struct LruCache<K, V> {
    cap: usize,
    map: HashMap<K, V>,
    order: VecDeque<K>,
}
#[cfg(not(target_arch = "wasm32"))]
impl<K: Eq + Hash + Clone, V> LruCache<K, V> {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        let c = cap.min(64);
        Self {
            cap,
            map: HashMap::with_capacity(c),
            order: VecDeque::with_capacity(c),
        }
    }
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
    pub(crate) fn get(&mut self, k: &K) -> Option<&V> {
        if self.map.contains_key(k) {
            self.touch(k);
            self.map.get(k)
        } else {
            None
        }
    }
    pub(crate) fn drain_all(&mut self) -> Vec<V> {
        self.order.clear();
        self.map.drain().map(|(_, v)| v).collect()
    }
    pub(crate) fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
    fn touch(&mut self, key: &K) {
        if let Some(p) = self.order.iter().position(|k| k == key)
            && let Some(k) = self.order.remove(p)
        {
            self.order.push_back(k);
        }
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
