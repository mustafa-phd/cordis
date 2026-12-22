use super::events::{HopsGuard, SharedWasmEvent, WasmEventRouter};
use super::fs_scope::WasmFsScope;
use crate::abi::{FsWatchEvent, FsWatchEventKind, encode_postcard};
use crate::loader::WasmPluginObserver;
use cordis_core::{Context, Disposable};
use cordis_fs::{WatchEventKind, WatchOptions, Watcher};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

struct FiberSubscriptionEntry {
    topic: String,
    router: Arc<WasmEventRouter>,
    seen_slots: HashSet<u64>,
}

struct FiberWatchEntry {
    key: (String, String),
    watcher: Arc<Watcher>,
    seen_slots: HashSet<u64>,
}

#[derive(Default)]
struct PluginResourceRegistryInner {
    subs_by_id: HashMap<u64, FiberSubscriptionEntry>,
    subs_by_topic: HashMap<String, u64>,
    watches_by_id: HashMap<u64, FiberWatchEntry>,
    watches_by_key: HashMap<(String, String), u64>,
    service_listener: Option<Disposable>,
}

pub(super) const UNCACHED_SERVICE_EPOCH: u64 = u64::MAX;

/// Fiber-scoped registry of event subscriptions and filesystem watches shared across
/// all pooled [`WasmStoreState`] slots of a plugin fiber.
///
/// Survives single-slot traps and recycles, deduplicates repeated `events.subscribe` and
/// `fs.watch` calls across pool slots in O(1) time, allows O(1) `unsubscribe` / `unwatch`
/// from any slot, and drains all resources deterministically on fiber disposal.
#[doc(hidden)]
pub struct PluginResourceRegistry {
    fiber_id: u64,
    max_subscriptions: usize,
    next_slot_id: AtomicU64,
    next_sub_id: AtomicU64,
    next_watch_id: AtomicU64,
    service_epoch: Arc<AtomicU64>,
    inner: Mutex<PluginResourceRegistryInner>,
}

impl PluginResourceRegistry {
    #[doc(hidden)]
    pub fn new(ctx: &Context, max_subscriptions: usize) -> Arc<Self> {
        let service_epoch = Arc::new(AtomicU64::new(0));
        let epoch_for_listener = Arc::clone(&service_epoch);
        let service_listener = ctx
            .services()
            .on_service(move |_change| {
                let _ =
                    epoch_for_listener.try_update(Ordering::Release, Ordering::Acquire, |cur| {
                        if cur == UNCACHED_SERVICE_EPOCH {
                            None
                        } else if cur >= UNCACHED_SERVICE_EPOCH - 1 {
                            Some(UNCACHED_SERVICE_EPOCH)
                        } else {
                            Some(cur + 1)
                        }
                    });
                Ok(())
            })
            .ok();
        if service_listener.is_none() {
            service_epoch.store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
        }
        Arc::new(Self {
            fiber_id: ctx.fiber().id(),
            max_subscriptions,
            next_slot_id: AtomicU64::new(1),
            next_sub_id: AtomicU64::new(1),
            next_watch_id: AtomicU64::new(1),
            service_epoch,
            inner: Mutex::new(PluginResourceRegistryInner {
                service_listener,
                ..PluginResourceRegistryInner::default()
            }),
        })
    }

    #[inline]
    #[doc(hidden)]
    pub fn service_epoch(&self) -> u64 {
        self.service_epoch.load(Ordering::Acquire)
    }

    #[doc(hidden)]
    pub fn alloc_slot_id(&self) -> u64 {
        self.next_slot_id.fetch_add(1, Ordering::Relaxed)
    }

    #[doc(hidden)]
    pub fn subscribe(
        &self,
        slot_id: u64,
        root: &Context,
        topic: String,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
    ) -> Result<u64, String> {
        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(&existing_id) = guard.subs_by_topic.get(&topic)
                && let Some(entry) = guard.subs_by_id.get_mut(&existing_id)
                && entry.seen_slots.insert(slot_id)
            {
                return Ok(existing_id);
            }
            if guard.subs_by_id.len() >= self.max_subscriptions {
                return Err(format!(
                    "subscription limit exceeded: max {} subscriptions allowed",
                    self.max_subscriptions
                ));
            }
        }

        let router = WasmEventRouter::for_context(root)?;
        router.subscribe(root, self.fiber_id, &topic, event_tx, observer)?;

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(&existing_id) = guard.subs_by_topic.get(&topic)
            && let Some(entry) = guard.subs_by_id.get_mut(&existing_id)
            && entry.seen_slots.insert(slot_id)
        {
            drop(guard);
            router.unsubscribe(self.fiber_id, &topic);
            return Ok(existing_id);
        }
        if guard.subs_by_id.len() >= self.max_subscriptions {
            drop(guard);
            router.unsubscribe(self.fiber_id, &topic);
            return Err(format!(
                "subscription limit exceeded: max {} subscriptions allowed",
                self.max_subscriptions
            ));
        }

        let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        guard.subs_by_topic.entry(topic.clone()).or_insert(id);
        let mut seen_slots = HashSet::with_capacity(1);
        seen_slots.insert(slot_id);
        guard.subs_by_id.insert(
            id,
            FiberSubscriptionEntry {
                topic,
                router,
                seen_slots,
            },
        );
        Ok(id)
    }

    #[doc(hidden)]
    pub fn unsubscribe(&self, subscription_id: u64) -> Result<(), String> {
        let entry = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(entry) = guard.subs_by_id.remove(&subscription_id) else {
                return Err(format!("unknown subscription id {subscription_id}"));
            };
            if guard.subs_by_topic.get(&entry.topic) == Some(&subscription_id) {
                guard.subs_by_topic.remove(&entry.topic);
            }
            entry
        };
        entry.router.unsubscribe(self.fiber_id, &entry.topic);
        Ok(())
    }

    #[doc(hidden)]
    pub async fn watch(
        &self,
        slot_id: u64,
        ctx: &Context,
        scope: &WasmFsScope,
        virtual_path: &str,
        event_name: String,
        max_payload_bytes: usize,
    ) -> Result<u64, String> {
        let url = scope.resolve_canonical(virtual_path).await?;
        let canonical_root = scope.canonical_root_url().await?.clone();
        let key = (url.as_str().to_owned(), event_name.clone());

        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(&existing_id) = guard.watches_by_key.get(&key)
                && let Some(entry) = guard.watches_by_id.get_mut(&existing_id)
                && entry.seen_slots.insert(slot_id)
            {
                return Ok(existing_id);
            }
            if guard.watches_by_id.len() >= self.max_subscriptions {
                return Err(format!(
                    "watch limit exceeded: max {} active watches allowed",
                    self.max_subscriptions
                ));
            }
        }

        let watcher = scope
            .fs()
            .watch(url, WatchOptions::default())
            .map_err(|err| err.to_string())?;

        let ctx_for_emit = ctx.clone();
        let event_name_for_emit = event_name;
        let _unsub = watcher.on_event(move |event| {
            if ctx_for_emit.events().listener_count(&event_name_for_emit) == 0 {
                return;
            }
            let rel_path = WasmFsScope::to_virtual_path(&canonical_root, &event.url);
            let kind = match event.kind {
                WatchEventKind::Create => FsWatchEventKind::Create,
                WatchEventKind::Modify => FsWatchEventKind::Modify,
                WatchEventKind::Remove => FsWatchEventKind::Remove,
                WatchEventKind::Any => FsWatchEventKind::Any,
                WatchEventKind::CreateDir => FsWatchEventKind::CreateDir,
                WatchEventKind::RemoveDir => FsWatchEventKind::RemoveDir,
            };
            let wire_event = FsWatchEvent {
                path: rel_path,
                kind,
            };
            if let Ok(payload) = encode_postcard(&wire_event)
                && payload.len() <= max_payload_bytes
            {
                let _hops_guard = HopsGuard::enter(1);
                let _ = ctx_for_emit
                    .events()
                    .emit_raw(&event_name_for_emit, Arc::from(payload));
            }
        });

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(&existing_id) = guard.watches_by_key.get(&key)
            && let Some(entry) = guard.watches_by_id.get_mut(&existing_id)
            && entry.seen_slots.insert(slot_id)
        {
            drop(guard);
            watcher.dispose();
            return Ok(existing_id);
        }
        if guard.watches_by_id.len() >= self.max_subscriptions {
            drop(guard);
            watcher.dispose();
            return Err(format!(
                "watch limit exceeded: max {} active watches allowed",
                self.max_subscriptions
            ));
        }

        let watch_id = self.next_watch_id.fetch_add(1, Ordering::Relaxed);
        guard.watches_by_key.entry(key.clone()).or_insert(watch_id);
        let mut seen_slots = HashSet::with_capacity(1);
        seen_slots.insert(slot_id);
        guard.watches_by_id.insert(
            watch_id,
            FiberWatchEntry {
                key,
                watcher,
                seen_slots,
            },
        );
        Ok(watch_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn watch_v2(
        &self,
        slot_id: u64,
        scope: &WasmFsScope,
        virtual_path: &str,
        event_name: String,
        max_payload_bytes: usize,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
    ) -> Result<u64, String> {
        let url = scope.resolve_canonical(virtual_path).await?;
        let canonical_root = scope.canonical_root_url().await?.clone();
        let key = (url.as_str().to_owned(), event_name.clone());

        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(&existing_id) = guard.watches_by_key.get(&key)
                && let Some(entry) = guard.watches_by_id.get_mut(&existing_id)
                && entry.seen_slots.insert(slot_id)
            {
                return Ok(existing_id);
            }
            if guard.watches_by_id.len() >= self.max_subscriptions {
                return Err(format!(
                    "watch limit exceeded: max {} active watches allowed",
                    self.max_subscriptions
                ));
            }
        }

        let watcher = scope
            .fs()
            .watch(url, WatchOptions::default())
            .map_err(|err| err.to_string())?;

        let event_name_arc: Arc<str> = Arc::from(event_name.as_str());
        let _unsub = watcher.on_event(move |event| {
            let rel_path = WasmFsScope::to_virtual_path(&canonical_root, &event.url);
            if rel_path.len() > max_payload_bytes {
                return;
            }
            let kind = match event.kind {
                WatchEventKind::Create => FsWatchEventKind::Create,
                WatchEventKind::Modify => FsWatchEventKind::Modify,
                WatchEventKind::Remove => FsWatchEventKind::Remove,
                WatchEventKind::Any => FsWatchEventKind::Any,
                WatchEventKind::CreateDir => FsWatchEventKind::CreateDir,
                WatchEventKind::RemoveDir => FsWatchEventKind::RemoveDir,
            };
            let wire_event = FsWatchEvent {
                path: rel_path,
                kind,
            };
            let shared = SharedWasmEvent::fs_watch(Arc::clone(&event_name_arc), wire_event);
            if event_tx.try_send(shared).is_err()
                && let Some(obs) = &observer
            {
                obs.record_dropped_event(&event_name_arc);
            }
        });

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(&existing_id) = guard.watches_by_key.get(&key)
            && let Some(entry) = guard.watches_by_id.get_mut(&existing_id)
            && entry.seen_slots.insert(slot_id)
        {
            drop(guard);
            watcher.dispose();
            return Ok(existing_id);
        }
        if guard.watches_by_id.len() >= self.max_subscriptions {
            drop(guard);
            watcher.dispose();
            return Err(format!(
                "watch limit exceeded: max {} active watches allowed",
                self.max_subscriptions
            ));
        }

        let watch_id = self.next_watch_id.fetch_add(1, Ordering::Relaxed);
        guard.watches_by_key.entry(key.clone()).or_insert(watch_id);
        let mut seen_slots = HashSet::with_capacity(1);
        seen_slots.insert(slot_id);
        guard.watches_by_id.insert(
            watch_id,
            FiberWatchEntry {
                key,
                watcher,
                seen_slots,
            },
        );
        Ok(watch_id)
    }

    #[doc(hidden)]
    pub fn unwatch(&self, watch_id: u64) -> Result<(), String> {
        let entry = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(entry) = guard.watches_by_id.remove(&watch_id) else {
                return Err(format!("unknown watch id {watch_id}"));
            };
            if guard.watches_by_key.get(&entry.key) == Some(&watch_id) {
                guard.watches_by_key.remove(&entry.key);
            }
            entry
        };
        entry.watcher.dispose();
        Ok(())
    }

    #[doc(hidden)]
    pub fn drain_all(&self) {
        // Invalidate and bypass per-store RPC service caches before disposing the
        // `on_service` listener so lookups during guest `lifecycle.dispose()` never
        // observe stale cached services.
        self.service_epoch
            .store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
        let (subs, watches, service_listener): (
            Vec<FiberSubscriptionEntry>,
            Vec<FiberWatchEntry>,
            Option<Disposable>,
        ) = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.subs_by_topic.clear();
            guard.watches_by_key.clear();
            let subs = guard.subs_by_id.drain().map(|(_, v)| v).collect();
            let watches = guard.watches_by_id.drain().map(|(_, v)| v).collect();
            let service_listener = guard.service_listener.take();
            (subs, watches, service_listener)
        };
        if let Some(listener) = service_listener {
            let _ = listener.dispose_sync();
        }
        for sub in subs {
            sub.router.unsubscribe(self.fiber_id, &sub.topic);
        }
        for watch in watches {
            watch.watcher.dispose();
        }
    }

    #[doc(hidden)]
    pub fn subscription_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .subs_by_id
            .len()
    }

    #[doc(hidden)]
    pub fn watch_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .watches_by_id
            .len()
    }
}

impl Drop for PluginResourceRegistry {
    fn drop(&mut self) {
        self.drain_all();
    }
}
