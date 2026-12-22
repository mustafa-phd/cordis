use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, RwLock};

use cordis_core::lock::{read, write};
use url::Url;

use crate::config::{
    HttpConfig, HttpProxyScope, ProxyDescriptor, ProxyResolver, sanitize_parsed_url, sanitize_url,
};
use crate::error::HttpError;
use crate::transport::HttpTransport;

use super::client::DecoderFn;

#[doc(hidden)]
pub const PROXY_RESOLUTION_CACHE_LIMIT: usize = 128;
pub(super) const DEFAULT_MAX_REDIRECTS: usize = 20;

pub(super) static NEXT_PROXY_REGISTRATION_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub(super) struct ProxyRegistration {
    pub(super) id: u64,
    pub(super) resolver: ProxyResolver,
}

#[doc(hidden)]
#[derive(Clone)]
pub struct ResolvedProxyCacheEntry {
    pub registration_id: u64,
    pub scheme: String,
    pub proxy: ProxyDescriptor,
    pub scope: HttpProxyScope,
}

struct CacheNode {
    key: String,
    entry: ResolvedProxyCacheEntry,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Bounded O(1)-lookup proxy resolution cache enforcing `PROXY_RESOLUTION_CACHE_LIMIT`
/// with O(1) FIFO eviction and O(1)-per-entry scope eviction by `(registration_id, Option<scheme>)`.
#[doc(hidden)]
pub struct ProxyResolutionCache {
    max_entries: usize,
    nodes: Vec<Option<CacheNode>>,
    free_slots: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    by_key: HashMap<String, usize>,
    by_scope: HashMap<u64, HashMap<String, HashSet<usize>>>,
}

impl ProxyResolutionCache {
    #[doc(hidden)]
    pub fn new(max_entries: usize) -> Self {
        let cap = max_entries.min(PROXY_RESOLUTION_CACHE_LIMIT);
        Self {
            max_entries,
            nodes: Vec::with_capacity(cap),
            free_slots: Vec::new(),
            head: None,
            tail: None,
            by_key: HashMap::with_capacity(cap),
            by_scope: HashMap::new(),
        }
    }

    #[doc(hidden)]
    #[inline]
    pub fn get(&self, proxy_agent: &str) -> Option<&ResolvedProxyCacheEntry> {
        let &slot = self.by_key.get(proxy_agent)?;
        self.nodes[slot].as_ref().map(|node| &node.entry)
    }

    fn unlink_slot(&mut self, prev: Option<usize>, next: Option<usize>) {
        match prev {
            Some(p) => {
                if let Some(prev_node) = self.nodes[p].as_mut() {
                    prev_node.next = next;
                }
            }
            None => self.head = next,
        }
        match next {
            Some(n) => {
                if let Some(next_node) = self.nodes[n].as_mut() {
                    next_node.prev = prev;
                }
            }
            None => self.tail = prev,
        }
    }

    fn remove_from_scope(&mut self, registration_id: u64, scheme: &str, slot: usize) {
        let remove_reg = if let Some(schemes) = self.by_scope.get_mut(&registration_id) {
            let remove_scheme = if let Some(slots) = schemes.get_mut(scheme) {
                slots.remove(&slot);
                slots.is_empty()
            } else {
                false
            };
            if remove_scheme {
                schemes.remove(scheme);
            }
            schemes.is_empty()
        } else {
            false
        };
        if remove_reg {
            self.by_scope.remove(&registration_id);
        }
    }

    fn remove_slot(&mut self, slot: usize, remove_scope: bool) {
        let Some(node) = self.nodes[slot].take() else {
            return;
        };
        self.unlink_slot(node.prev, node.next);
        self.by_key.remove(&node.key);
        if remove_scope {
            self.remove_from_scope(node.entry.registration_id, &node.entry.scheme, slot);
        }
        self.free_slots.push(slot);
    }

    #[doc(hidden)]
    pub fn insert(&mut self, proxy_agent: String, entry: ResolvedProxyCacheEntry) {
        if self.max_entries == 0 {
            return;
        }
        if let Some(&slot) = self.by_key.get(&proxy_agent) {
            let scope_change = self.nodes[slot].as_ref().and_then(|existing| {
                if existing.entry.registration_id != entry.registration_id
                    || existing.entry.scheme != entry.scheme
                {
                    Some((
                        existing.entry.registration_id,
                        existing.entry.scheme.clone(),
                    ))
                } else {
                    None
                }
            });
            if let Some((old_reg_id, old_scheme)) = scope_change {
                self.remove_from_scope(old_reg_id, &old_scheme, slot);
                self.by_scope
                    .entry(entry.registration_id)
                    .or_default()
                    .entry(entry.scheme.clone())
                    .or_default()
                    .insert(slot);
            }
            if let Some(existing) = self.nodes[slot].as_mut() {
                existing.entry = entry;
            }
            return;
        }
        while self.by_key.len() >= self.max_entries {
            let Some(oldest_slot) = self.head else {
                break;
            };
            self.remove_slot(oldest_slot, true);
        }
        let reg_id = entry.registration_id;
        let scheme = entry.scheme.clone();
        let prev = self.tail;
        let node = CacheNode {
            key: proxy_agent.clone(),
            entry,
            prev,
            next: None,
        };
        let slot = if let Some(reused) = self.free_slots.pop() {
            self.nodes[reused] = Some(node);
            reused
        } else {
            let idx = self.nodes.len();
            self.nodes.push(Some(node));
            idx
        };
        match prev {
            Some(p) => {
                if let Some(prev_node) = self.nodes[p].as_mut() {
                    prev_node.next = Some(slot);
                }
            }
            None => self.head = Some(slot),
        }
        self.tail = Some(slot);
        self.by_key.insert(proxy_agent, slot);
        self.by_scope
            .entry(reg_id)
            .or_default()
            .entry(scheme)
            .or_default()
            .insert(slot);
    }

    #[doc(hidden)]
    pub fn evict(&mut self, registration_id: u64, scheme: Option<&str>) {
        if let Some(scheme_name) = scheme {
            let slots = if let Some(schemes) = self.by_scope.get_mut(&registration_id) {
                let removed = schemes.remove(scheme_name);
                if schemes.is_empty() {
                    self.by_scope.remove(&registration_id);
                }
                removed
            } else {
                None
            };
            if let Some(slots) = slots {
                for slot in slots {
                    self.remove_slot(slot, false);
                }
            }
        } else if let Some(schemes) = self.by_scope.remove(&registration_id) {
            for (_, slots) in schemes {
                for slot in slots {
                    self.remove_slot(slot, false);
                }
            }
        }
    }

    #[doc(hidden)]
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.free_slots.clear();
        self.head = None;
        self.tail = None;
        self.by_key.clear();
        self.by_scope.clear();
    }

    #[doc(hidden)]
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    #[doc(hidden)]
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
}

fn normalize_proxy_descriptor(proxy: ProxyDescriptor) -> ProxyDescriptor {
    match proxy {
        ProxyDescriptor::Http { url } => {
            let normalized = Url::parse(&url).map(|u| u.to_string()).unwrap_or(url);
            ProxyDescriptor::Http { url: normalized }
        }
        other => other,
    }
}

pub(super) struct SharedHttpState {
    pub(super) proxies: RwLock<HashMap<String, ProxyRegistration>>,
    pub(super) proxy_cache: RwLock<ProxyResolutionCache>,
    pub(super) decoders: RwLock<HashMap<String, DecoderFn>>,
    pub(super) transport: Arc<dyn HttpTransport>,
    pub(super) builtin_fetch_hook_active: AtomicBool,
}

impl SharedHttpState {
    pub(super) fn evict_proxy_cache(&self, registration_id: u64, scheme: Option<&str>) {
        write(&self.proxy_cache).evict(registration_id, scheme);
    }

    pub(super) fn resolve_proxy(
        &self,
        url: &Url,
        config: &HttpConfig,
    ) -> Result<Option<(ProxyDescriptor, HttpProxyScope)>, HttpError> {
        let Some(ref proxy_agent) = config.proxy_agent else {
            return Ok(None);
        };
        if config.bypass_proxy(url) {
            return Ok(None);
        }

        let cached = read(&self.proxy_cache).get(proxy_agent).cloned();
        if let Some(entry) = cached {
            let is_valid = read(&self.proxies)
                .get(&entry.scheme)
                .is_some_and(|reg| reg.id == entry.registration_id);
            if is_valid {
                return Ok(Some((entry.proxy, entry.scope)));
            }
        }

        let proxy_url = Url::parse(proxy_agent).map_err(|_| {
            HttpError::config_error(format!("Invalid proxy URL: {}", sanitize_url(proxy_agent)))
        })?;
        let scheme = proxy_url.scheme().to_owned();
        let registration = {
            let proxies = read(&self.proxies);
            proxies.get(&scheme).cloned()
        }
        .ok_or_else(|| {
            HttpError::config_error(format!(
                "Cannot resolve proxy agent {}",
                sanitize_parsed_url(&proxy_url)
            ))
        })?;

        let proxy = normalize_proxy_descriptor((registration.resolver)(&proxy_url));
        let scope = HttpProxyScope {
            registration_id: registration.id,
            scheme: scheme.clone(),
        };
        let entry = ResolvedProxyCacheEntry {
            registration_id: registration.id,
            scheme,
            proxy: proxy.clone(),
            scope: scope.clone(),
        };

        write(&self.proxy_cache).insert(proxy_agent.clone(), entry);

        Ok(Some((proxy, scope)))
    }
}
