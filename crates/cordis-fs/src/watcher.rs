use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use cordis_core::lock::{read, write};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::FsError;
use crate::filter::WatchFilter;
use crate::intercept::{FsPermissionSet, FsPolicy};
use crate::write::is_temporary_file;

/// Options controlling a watch on a file or directory.
#[derive(Debug, Clone, Default)]
pub struct WatchOptions {
    /// Decides which entries below a watched directory are kept.
    pub filter: Option<WatchFilter>,
    /// Optional per-path debounce window in milliseconds.
    ///
    /// When `None`, events are emitted immediately without coalescing.
    pub debounce_ms: Option<u64>,
}

/// Kind of filesystem change reported by a [`Watcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WatchEventKind {
    /// File entry was created.
    Create,
    /// File entry content or metadata was modified.
    Modify,
    /// File entry was removed.
    Remove,
    /// Generic or platform-unspecified file change.
    Any,
    /// Directory was created.
    CreateDir,
    /// Directory was removed.
    RemoveDir,
}

impl WatchEventKind {
    /// Returns `true` if this event represents a directory lifecycle event.
    pub const fn is_dir(self) -> bool {
        matches!(self, Self::CreateDir | Self::RemoveDir)
    }

    /// Returns `true` if this event represents a file event.
    pub const fn is_file(self) -> bool {
        !self.is_dir()
    }
}

/// Typed filesystem watch event carrying the affected [`Url`] and [`WatchEventKind`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WatchEvent {
    /// Affected entry URL.
    pub url: Url,
    /// Kind of filesystem change.
    pub kind: WatchEventKind,
}

impl WatchEvent {
    /// Returns `true` if this event represents a directory lifecycle event.
    pub const fn is_dir(&self) -> bool {
        self.kind.is_dir()
    }

    /// Returns `true` if this event represents a file event.
    pub const fn is_file(&self) -> bool {
        self.kind.is_file()
    }
}

/// Callback invoked when a watched file changes.
pub type ChangeListener = Arc<dyn Fn(Url) + Send + Sync>;
/// Callback invoked with a typed [`WatchEvent`] when a watched entry changes.
pub type EventListener = Arc<dyn Fn(WatchEvent) + Send + Sync>;
/// Callback invoked when the initial watch scan completes.
pub type ReadyListener = Arc<dyn Fn() + Send + Sync>;
/// Callback invoked when the watch encounters an error.
pub type ErrorListener = Arc<dyn Fn(FsError) + Send + Sync>;
/// Disposer function returned by a provider's `watch()` implementation.
pub type WatchDisposer = Box<dyn FnOnce() + Send + Sync>;

struct WatcherState {
    next_id: u64,
    change_hooks: HashMap<u64, ChangeListener>,
    event_hooks: HashMap<u64, EventListener>,
    ready_hooks: HashMap<u64, ReadyListener>,
    error_hooks: HashMap<u64, ErrorListener>,
    ready: bool,
    closed: bool,
    disposer: Option<WatchDisposer>,
    unregister: Option<WatchDisposer>,
}

/// A watch on a location.
///
/// The mounted provider reports events through [`Watcher::emit_event`],
/// [`Watcher::emit_change`], [`Watcher::emit_ready`], and [`Watcher::emit_error`].
/// Temporary files of atomic writes (`.cordis-<12 hex>.tmp`) below the watched
/// location are automatically filtered out.
pub struct Watcher {
    url: Url,
    options: WatchOptions,
    policy: Option<Arc<FsPolicy>>,
    state: RwLock<WatcherState>,
}

impl Watcher {
    /// Create a new [`Watcher`] for `url` with `options`.
    pub fn new(url: Url, options: WatchOptions) -> Self {
        Self {
            url,
            options,
            policy: None,
            state: RwLock::new(WatcherState {
                next_id: 1,
                change_hooks: HashMap::new(),
                event_hooks: HashMap::new(),
                ready_hooks: HashMap::new(),
                error_hooks: HashMap::new(),
                ready: false,
                closed: false,
                disposer: None,
                unregister: None,
            }),
        }
    }

    /// Attach an optional [`FsPolicy`] to enforce on watched targets and emitted events.
    pub fn with_policy(mut self, policy: Option<Arc<FsPolicy>>) -> Self {
        self.policy = policy;
        self
    }

    /// Resolved URL of the watched location.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Options controlling this watch.
    pub fn options(&self) -> &WatchOptions {
        &self.options
    }

    /// Optional [`FsPolicy`] confining this watch.
    pub fn policy(&self) -> Option<&Arc<FsPolicy>> {
        self.policy.as_ref()
    }

    /// Attach or replace the provider disposer. If the watcher is already closed, returns
    /// `disposer` immediately so the caller can clean up outside the lock.
    #[doc(hidden)]
    pub fn set_disposer(&self, disposer: Option<WatchDisposer>) -> Option<WatchDisposer> {
        let mut state = write(&self.state);
        if state.closed {
            return disposer;
        }
        std::mem::replace(&mut state.disposer, disposer)
    }

    /// Attach or replace the internal registry unregister hook, kept separate from the
    /// replaceable provider disposer. If the watcher is already closed, returns `unregister`
    /// immediately so the caller can clean up.
    pub(crate) fn set_unregister(
        &self,
        unregister: Option<WatchDisposer>,
    ) -> Option<WatchDisposer> {
        let mut state = write(&self.state);
        if state.closed {
            return unregister;
        }
        std::mem::replace(&mut state.unregister, unregister)
    }

    /// Whether the watch has received `ready`.
    pub fn is_ready(&self) -> bool {
        read(&self.state).ready
    }

    /// Whether the watch has been disposed.
    pub fn is_closed(&self) -> bool {
        read(&self.state).closed
    }

    /// Subscribe to `change` events. Returns an unsubscribe closure.
    pub fn on_change(
        self: &Arc<Self>,
        listener: impl Fn(Url) + Send + Sync + 'static,
    ) -> Box<dyn FnOnce() + Send> {
        let id = {
            let mut state = write(&self.state);
            if state.closed {
                None
            } else {
                let id = state.next_id;
                state.next_id += 1;
                state.change_hooks.insert(id, Arc::new(listener));
                Some(id)
            }
        };
        let Some(id) = id else {
            return Box::new(|| {});
        };
        let weak = Arc::downgrade(self);
        Box::new(move || {
            if let Some(watcher) = weak.upgrade() {
                let removed = write(&watcher.state).change_hooks.remove(&id);
                drop(removed);
            }
        })
    }

    /// Subscribe to typed [`WatchEvent`] notifications. Returns an unsubscribe closure.
    pub fn on_event(
        self: &Arc<Self>,
        listener: impl Fn(WatchEvent) + Send + Sync + 'static,
    ) -> Box<dyn FnOnce() + Send> {
        let id = {
            let mut state = write(&self.state);
            if state.closed {
                None
            } else {
                let id = state.next_id;
                state.next_id += 1;
                state.event_hooks.insert(id, Arc::new(listener));
                Some(id)
            }
        };
        let Some(id) = id else {
            return Box::new(|| {});
        };
        let weak = Arc::downgrade(self);
        Box::new(move || {
            if let Some(watcher) = weak.upgrade() {
                let removed = write(&watcher.state).event_hooks.remove(&id);
                drop(removed);
            }
        })
    }

    /// Subscribe to the `ready` event. If the watcher is already ready and not closed,
    /// invokes `listener` immediately.
    pub fn on_ready(
        self: &Arc<Self>,
        listener: impl Fn() + Send + Sync + 'static,
    ) -> Box<dyn FnOnce() + Send> {
        let registered: Option<(bool, u64, ReadyListener)> = {
            let mut state = write(&self.state);
            if state.closed {
                None
            } else {
                let cb: ReadyListener = Arc::new(listener);
                let id = state.next_id;
                state.next_id += 1;
                state.ready_hooks.insert(id, Arc::clone(&cb));
                Some((state.ready, id, cb))
            }
        };
        let Some((call_now, id, cb)) = registered else {
            return Box::new(|| {});
        };
        if call_now {
            cb();
        }
        let weak = Arc::downgrade(self);
        Box::new(move || {
            if let Some(watcher) = weak.upgrade() {
                let removed = write(&watcher.state).ready_hooks.remove(&id);
                drop(removed);
            }
        })
    }

    /// Subscribe to `error` events. Returns an unsubscribe closure.
    pub fn on_error(
        self: &Arc<Self>,
        listener: impl Fn(FsError) + Send + Sync + 'static,
    ) -> Box<dyn FnOnce() + Send> {
        let id = {
            let mut state = write(&self.state);
            if state.closed {
                None
            } else {
                let id = state.next_id;
                state.next_id += 1;
                state.error_hooks.insert(id, Arc::new(listener));
                Some(id)
            }
        };
        let Some(id) = id else {
            return Box::new(|| {});
        };
        let weak = Arc::downgrade(self);
        Box::new(move || {
            if let Some(watcher) = weak.upgrade() {
                let removed = write(&watcher.state).error_hooks.remove(&id);
                drop(removed);
            }
        })
    }

    /// Emit a typed [`WatchEvent`].
    ///
    /// All non-temporary events are delivered to `on_event` listeners, while legacy
    /// `on_change` listeners only receive file events (directory lifecycle events such as
    /// [`WatchEventKind::CreateDir`] and [`WatchEventKind::RemoveDir`] are excluded).
    pub fn emit_event(&self, event: WatchEvent) {
        if self.is_temporary(&event.url) {
            return;
        }
        if let Some(ref policy) = self.policy
            && !policy.permits(&event.url, FsPermissionSet::WATCH)
        {
            return;
        }
        let notify_change = event.is_file();
        let (event_listeners, change_listeners): (Vec<EventListener>, Vec<ChangeListener>) = {
            let state = read(&self.state);
            if state.closed {
                return;
            }
            (
                state.event_hooks.values().cloned().collect(),
                if notify_change {
                    state.change_hooks.values().cloned().collect()
                } else {
                    Vec::new()
                },
            )
        };
        for listener in event_listeners {
            listener(event.clone());
        }
        for listener in change_listeners {
            listener(event.url.clone());
        }
    }

    /// Emit a `change` event for `url`.
    pub fn emit_change(&self, url: Url) {
        self.emit_event(WatchEvent {
            url,
            kind: WatchEventKind::Any,
        });
    }

    /// Emit the `ready` event. Only the first `ready` is dispatched.
    pub fn emit_ready(&self) {
        let listeners: Vec<ReadyListener> = {
            let mut state = write(&self.state);
            if state.closed || state.ready {
                return;
            }
            state.ready = true;
            state.ready_hooks.values().cloned().collect()
        };
        for listener in listeners {
            listener();
        }
    }

    /// Emit an `error` event.
    pub fn emit_error(&self, error: FsError) {
        let listeners: Vec<ErrorListener> = {
            let state = read(&self.state);
            if state.closed {
                return;
            }
            state.error_hooks.values().cloned().collect()
        };
        for listener in listeners {
            listener(error.clone());
        }
    }

    /// Dispose the watch and disconnect the provider.
    pub fn dispose(&self) {
        let (disposer, unregister, change_hooks, event_hooks, ready_hooks, error_hooks) = {
            let mut state = write(&self.state);
            if state.closed {
                return;
            }
            state.closed = true;
            (
                state.disposer.take(),
                state.unregister.take(),
                std::mem::take(&mut state.change_hooks),
                std::mem::take(&mut state.event_hooks),
                std::mem::take(&mut state.ready_hooks),
                std::mem::take(&mut state.error_hooks),
            )
        };
        drop(change_hooks);
        drop(event_hooks);
        drop(ready_hooks);
        drop(error_hooks);
        if let Some(dispose) = disposer {
            dispose();
        }
        if let Some(unreg) = unregister {
            unreg();
        }
    }

    #[doc(hidden)]
    pub fn debug_hook_counts(&self) -> (usize, usize, usize, usize) {
        let state = read(&self.state);
        (
            state.change_hooks.len(),
            state.event_hooks.len(),
            state.ready_hooks.len(),
            state.error_hooks.len(),
        )
    }

    fn is_temporary(&self, url: &Url) -> bool {
        if url.as_str() == self.url.as_str() {
            return false;
        }
        let path = url.path();
        let leaf = match path.rfind('/') {
            Some(pos) => &path[pos + 1..],
            None => path,
        };
        is_temporary_file(leaf)
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.dispose();
    }
}
