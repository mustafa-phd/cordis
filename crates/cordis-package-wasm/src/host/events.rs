use crate::abi::{FsWatchEvent, WasmEventEnvelope};
use crate::loader::WasmPluginObserver;
use cordis_core::{Context, CoreError, Disposable, EventKey, EventOptions, SyncMode};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

/// `cordis-core` event key used for binary `postcard`-framed events emitted by
/// or delivered to WASM plugins.
pub struct WasmEvent;

impl EventKey for WasmEvent {
    const NAME: &'static str = "wasm:event";
    type Mode = SyncMode;
    type Payload = WasmEventEnvelope;
    type Output = ();
}

/// Internal shared event delivery envelope avoiding per-subscriber payload deep-copies.
#[derive(Clone)]
#[doc(hidden)]
pub struct SharedWasmEvent {
    #[doc(hidden)]
    pub event_name: Arc<str>,
    #[doc(hidden)]
    pub payload: Arc<[u8]>,
    #[doc(hidden)]
    pub hops: u8,
    /// Present when this delivery originates from a `cordis:plugin@0.2.0` `fs.watch`
    /// subscription and should be dispatched to `lifecycle.on-fs-watch` without `postcard`.
    pub(crate) fs_watch_event: Option<FsWatchEvent>,
}

impl SharedWasmEvent {
    pub(crate) fn fs_watch(event_name: Arc<str>, event: FsWatchEvent) -> Self {
        Self {
            event_name,
            payload: Arc::from([]),
            hops: 1,
            fs_watch_event: Some(event),
        }
    }
}

static ROUTER_INIT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
const WASM_EVENT_ROUTER_SERVICE: &str = "__cordis_package_wasm::event_router";

thread_local! {
    static ACTIVE_WASM_EMIT_HOPS: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

pub(super) struct HopsGuard {
    prev: u8,
}

impl HopsGuard {
    pub(super) fn enter(hops: u8) -> Self {
        let prev = ACTIVE_WASM_EMIT_HOPS.with(|cell| cell.replace(hops));
        Self { prev }
    }
}

impl Drop for HopsGuard {
    fn drop(&mut self) {
        ACTIVE_WASM_EMIT_HOPS.with(|cell| cell.set(self.prev));
    }
}

pub(super) fn current_wasm_emit_hops() -> u8 {
    ACTIVE_WASM_EMIT_HOPS.with(std::cell::Cell::get)
}

fn router_init_lock() -> &'static Mutex<()> {
    ROUTER_INIT_LOCK.get_or_init(|| Mutex::new(()))
}

struct TopicSubscriber {
    ref_count: usize,
    event_tx: mpsc::Sender<SharedWasmEvent>,
    observer: Option<WasmPluginObserver>,
}

#[derive(Default)]
struct TopicBucket {
    subscribers: HashMap<u64, TopicSubscriber>,
    raw_listener: Option<Disposable>,
}

/// Per-root-context topic-indexed O(1) router for WASM and native `on_raw` event deliveries.
///
/// Attaches a per-topic `EventEmitter::on_raw` listener on the root context for every active
/// WASM topic (plus a single shared `"wasm:event"` listener for legacy [`WasmEvent`] emitters),
/// indexes subscribers by topic name in a `HashMap`, deduplicates duplicate topic subscriptions
/// per plugin store, shares one `Arc<str>` + `Arc<[u8]>` event envelope across all matching
/// subscribers, and prunes empty topic buckets and listeners on unsubscribe or fiber disposal.
#[doc(hidden)]
pub struct WasmEventRouter {
    topics: RwLock<HashMap<Arc<str>, TopicBucket>>,
    shared_listener: Mutex<Option<Disposable>>,
}

impl WasmEventRouter {
    #[doc(hidden)]
    pub fn for_context(ctx: &Context) -> Result<Arc<Self>, String> {
        let root = ctx.root();
        if let Some(existing) = root.get_named::<Self>(WASM_EVENT_ROUTER_SERVICE) {
            return Ok(existing.into_inner());
        }

        let _init_guard = router_init_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = root.get_named::<Self>(WASM_EVENT_ROUTER_SERVICE) {
            return Ok(existing.into_inner());
        }

        let router = Arc::new(Self {
            topics: RwLock::new(HashMap::new()),
            shared_listener: Mutex::new(None),
        });
        let _ = root
            .provide_named(WASM_EVENT_ROUTER_SERVICE, Arc::clone(&router))
            .map_err(|err| err.to_string())?;
        Ok(router)
    }

    fn ensure_listener(self: &Arc<Self>, root: &Context) -> Result<(), String> {
        let mut slot = self
            .shared_listener
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.is_some() {
            return Ok(());
        }
        let router_weak = Arc::downgrade(self);
        let disposable = root
            .events()
            .on::<WasmEvent, _>(
                move |env| {
                    if let Some(router) = router_weak.upgrade() {
                        router.dispatch(env);
                    }
                    Ok::<(), CoreError>(())
                },
                EventOptions::default(),
            )
            .map_err(|err| err.to_string())?;
        *slot = Some(disposable);
        Ok(())
    }

    fn dispatch(&self, env: &WasmEventEnvelope) {
        let mut dropped_observers: Vec<WasmPluginObserver> = Vec::new();
        let topic_for_observers: Arc<str>;
        {
            let topics = self
                .topics
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some((topic_key, bucket)) = topics.get_key_value(env.event_name.as_str()) else {
                return;
            };
            if bucket.subscribers.is_empty() {
                return;
            }
            let shared = SharedWasmEvent {
                event_name: Arc::clone(topic_key),
                payload: Arc::from(env.payload.as_slice()),
                hops: env.hops,
                fs_watch_event: None,
            };
            topic_for_observers = Arc::clone(topic_key);
            for sub in bucket.subscribers.values() {
                match sub.event_tx.try_send(shared.clone()) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                        if let Some(observer) = &sub.observer {
                            dropped_observers.push(observer.clone());
                        }
                    }
                }
            }
        }
        // Invoke observer drop callbacks outside the router lock to prevent deadlocks.
        for observer in dropped_observers {
            observer.record_dropped_event(&topic_for_observers);
        }
    }

    fn dispatch_raw(&self, topic: &Arc<str>, payload: Arc<[u8]>, hops: u8) {
        let mut dropped_observers: Vec<WasmPluginObserver> = Vec::new();
        {
            let topics = self
                .topics
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(bucket) = topics.get(topic.as_ref()) else {
                return;
            };
            if bucket.subscribers.is_empty() {
                return;
            }
            let shared = SharedWasmEvent {
                event_name: Arc::clone(topic),
                payload,
                hops,
                fs_watch_event: None,
            };
            for sub in bucket.subscribers.values() {
                match sub.event_tx.try_send(shared.clone()) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                        if let Some(observer) = &sub.observer {
                            dropped_observers.push(observer.clone());
                        }
                    }
                }
            }
        }
        // Invoke observer drop callbacks outside the router lock to prevent deadlocks.
        for observer in dropped_observers {
            observer.record_dropped_event(topic);
        }
    }

    #[doc(hidden)]
    pub fn subscribe(
        self: &Arc<Self>,
        root: &Context,
        fiber_id: u64,
        topic: &str,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
    ) -> Result<(), String> {
        self.ensure_listener(root)?;
        let (needs_raw_listener, topic_arc) = {
            let mut topics = self
                .topics
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let (topic_arc, bucket) = if let Some((key, bucket)) = topics.get_key_value(topic) {
                let key = Arc::clone(key);
                let _ = bucket;
                (key, topics.get_mut(topic).expect("topic just found"))
            } else {
                let key: Arc<str> = Arc::from(topic);
                topics.insert(Arc::clone(&key), TopicBucket::default());
                (key, topics.get_mut(topic).expect("topic just inserted"))
            };
            match bucket.subscribers.get_mut(&fiber_id) {
                Some(existing) => {
                    existing.ref_count += 1;
                }
                None => {
                    bucket.subscribers.insert(
                        fiber_id,
                        TopicSubscriber {
                            ref_count: 1,
                            event_tx,
                            observer,
                        },
                    );
                }
            }
            (bucket.raw_listener.is_none(), topic_arc)
        };

        if needs_raw_listener {
            let router_weak = Arc::downgrade(self);
            let disposable = root
                .events()
                .on_raw(
                    topic,
                    move |payload| {
                        if let Some(router) = router_weak.upgrade() {
                            router.dispatch_raw(&topic_arc, payload, current_wasm_emit_hops());
                        }
                        Ok(())
                    },
                    EventOptions::global(),
                )
                .map_err(|err| err.to_string())?;

            let redundant = {
                let mut topics = self
                    .topics
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(bucket) = topics.get_mut(topic) {
                    if bucket.raw_listener.is_none() {
                        bucket.raw_listener = Some(disposable);
                        None
                    } else {
                        Some(disposable)
                    }
                } else {
                    Some(disposable)
                }
            };
            if let Some(extra) = redundant {
                let _ = extra.dispose_sync();
            }
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn unsubscribe(&self, fiber_id: u64, topic: &str) {
        let (detach_raw, detach_shared) = {
            let mut topics = self
                .topics
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let remove_bucket = if let Some(bucket) = topics.get_mut(topic) {
                let remove_sub = if let Some(sub) = bucket.subscribers.get_mut(&fiber_id) {
                    sub.ref_count = sub.ref_count.saturating_sub(1);
                    sub.ref_count == 0
                } else {
                    false
                };
                if remove_sub {
                    bucket.subscribers.remove(&fiber_id);
                }
                bucket.subscribers.is_empty()
            } else {
                false
            };
            let detach_raw = if remove_bucket {
                topics.remove(topic).and_then(|mut b| b.raw_listener.take())
            } else {
                None
            };
            let detach_shared = if topics.is_empty() {
                self.shared_listener
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
            } else {
                None
            };
            (detach_raw, detach_shared)
        };
        if let Some(disposable) = detach_raw {
            let _ = disposable.dispose_sync();
        }
        if let Some(disposable) = detach_shared {
            let _ = disposable.dispose_sync();
        }
    }

    #[doc(hidden)]
    pub fn topic_count(&self) -> usize {
        self.topics
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

impl Drop for WasmEventRouter {
    fn drop(&mut self) {
        let raw_listeners: Vec<Disposable> = {
            let mut topics = self
                .topics
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            topics
                .drain()
                .filter_map(|(_, mut bucket)| bucket.raw_listener.take())
                .collect()
        };
        for disposable in raw_listeners {
            let _ = disposable.dispose_sync();
        }
        if let Some(disposable) = self
            .shared_listener
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            let _ = disposable.dispose_sync();
        }
    }
}
