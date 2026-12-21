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
    pub(crate) fn set_disposer(&self, disposer: Option<WatchDisposer>) -> Option<WatchDisposer> {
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
            let id = state.next_id;
            state.next_id += 1;
            state.change_hooks.insert(id, Arc::new(listener));
            id
        };
        let weak = Arc::downgrade(self);
        Box::new(move || {
            if let Some(watcher) = weak.upgrade() {
                write(&watcher.state).change_hooks.remove(&id);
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
            let id = state.next_id;
            state.next_id += 1;
            state.event_hooks.insert(id, Arc::new(listener));
            id
        };
        let weak = Arc::downgrade(self);
        Box::new(move || {
            if let Some(watcher) = weak.upgrade() {
                write(&watcher.state).event_hooks.remove(&id);
            }
        })
    }

    /// Subscribe to the `ready` event. If the watcher is already ready and not closed,
    /// invokes `listener` immediately.
    pub fn on_ready(
        self: &Arc<Self>,
        listener: impl Fn() + Send + Sync + 'static,
    ) -> Box<dyn FnOnce() + Send> {
        let cb: ReadyListener = Arc::new(listener);
        let (call_now, id) = {
            let mut state = write(&self.state);
            let id = state.next_id;
            state.next_id += 1;
            state.ready_hooks.insert(id, Arc::clone(&cb));
            (state.ready && !state.closed, id)
        };
        if call_now {
            cb();
        }
        let weak = Arc::downgrade(self);
        Box::new(move || {
            if let Some(watcher) = weak.upgrade() {
                write(&watcher.state).ready_hooks.remove(&id);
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
            let id = state.next_id;
            state.next_id += 1;
            state.error_hooks.insert(id, Arc::new(listener));
            id
        };
        let weak = Arc::downgrade(self);
        Box::new(move || {
            if let Some(watcher) = weak.upgrade() {
                write(&watcher.state).error_hooks.remove(&id);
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
        let (disposer, unregister) = {
            let mut state = write(&self.state);
            if state.closed {
                return;
            }
            state.closed = true;
            (state.disposer.take(), state.unregister.take())
        };
        if let Some(dispose) = disposer {
            dispose();
        }
        if let Some(unreg) = unregister {
            unreg();
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use cordis_core::lock::lock;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn watch_options_default_has_no_debounce_or_filter() {
        let opts = WatchOptions::default();
        assert!(opts.filter.is_none());
        assert!(opts.debounce_ms.is_none());
    }

    #[test]
    fn emit_event_notifies_both_event_and_change_listeners_and_filters_tmp() {
        let root = Url::parse("file:///workspace/").unwrap();
        let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));

        let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
        let changes = Arc::new(Mutex::new(Vec::<Url>::new()));

        let ev_cb = Arc::clone(&events);
        let unsub_ev = watcher.on_event(move |ev| lock(&ev_cb).push(ev));
        let ch_cb = Arc::clone(&changes);
        let _unsub_ch = watcher.on_change(move |url| lock(&ch_cb).push(url));

        let file_url = Url::parse("file:///workspace/a.txt").unwrap();
        watcher.emit_event(WatchEvent {
            url: file_url.clone(),
            kind: WatchEventKind::Remove,
        });

        // Temporary atomic write files are filtered out
        let tmp_url = Url::parse("file:///workspace/.cordis-0123456789ab.tmp").unwrap();
        watcher.emit_event(WatchEvent {
            url: tmp_url,
            kind: WatchEventKind::Create,
        });

        assert_eq!(
            lock(&events).as_slice(),
            &[WatchEvent {
                url: file_url.clone(),
                kind: WatchEventKind::Remove,
            }]
        );
        assert_eq!(lock(&changes).as_slice(), std::slice::from_ref(&file_url));

        // Unsubscribing on_event stops typed events while on_change stays active
        unsub_ev();
        let file2 = Url::parse("file:///workspace/b.txt").unwrap();
        watcher.emit_change(file2.clone());
        assert_eq!(lock(&events).len(), 1);
        assert_eq!(lock(&changes).as_slice(), &[file_url, file2]);

        // After dispose, no further events are delivered
        watcher.dispose();
        watcher.emit_event(WatchEvent {
            url: Url::parse("file:///workspace/c.txt").unwrap(),
            kind: WatchEventKind::Create,
        });
        assert_eq!(lock(&changes).len(), 2);
    }

    #[test]
    fn emit_event_excludes_directory_lifecycle_events_from_on_change() {
        let root = Url::parse("file:///workspace/").unwrap();
        let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));

        let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
        let changes = Arc::new(Mutex::new(Vec::<Url>::new()));

        let ev_cb = Arc::clone(&events);
        let _unsub_ev = watcher.on_event(move |ev| lock(&ev_cb).push(ev));
        let ch_cb = Arc::clone(&changes);
        let _unsub_ch = watcher.on_change(move |url| lock(&ch_cb).push(url));

        let dir_url = Url::parse("file:///workspace/subdir").unwrap();
        let file_url = Url::parse("file:///workspace/subdir/file.txt").unwrap();

        let create_dir = WatchEvent {
            url: dir_url.clone(),
            kind: WatchEventKind::CreateDir,
        };
        let create_file = WatchEvent {
            url: file_url.clone(),
            kind: WatchEventKind::Create,
        };
        let remove_dir = WatchEvent {
            url: dir_url,
            kind: WatchEventKind::RemoveDir,
        };

        assert!(create_dir.is_dir());
        assert!(!create_dir.is_file());
        assert!(create_file.is_file());
        assert!(!create_file.is_dir());
        assert!(remove_dir.is_dir());

        watcher.emit_event(create_dir.clone());
        watcher.emit_event(create_file.clone());
        watcher.emit_event(remove_dir.clone());

        assert_eq!(
            lock(&events).as_slice(),
            &[create_dir, create_file, remove_dir]
        );
        assert_eq!(lock(&changes).as_slice(), std::slice::from_ref(&file_url));
    }

    #[test]
    fn unsubscribe_removes_all_four_hook_types_in_o1() {
        let root = Url::parse("file:///workspace/").unwrap();
        let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));

        let change_hits = Arc::new(AtomicUsize::new(0));
        let event_hits = Arc::new(AtomicUsize::new(0));
        let ready_hits = Arc::new(AtomicUsize::new(0));
        let error_hits = Arc::new(AtomicUsize::new(0));

        let c = Arc::clone(&change_hits);
        let unsub_change = watcher.on_change(move |_| {
            c.fetch_add(1, Ordering::Relaxed);
        });
        let e = Arc::clone(&event_hits);
        let unsub_event = watcher.on_event(move |_| {
            e.fetch_add(1, Ordering::Relaxed);
        });
        let r = Arc::clone(&ready_hits);
        let unsub_ready = watcher.on_ready(move || {
            r.fetch_add(1, Ordering::Relaxed);
        });
        let err_c = Arc::clone(&error_hits);
        let unsub_error = watcher.on_error(move |_| {
            err_c.fetch_add(1, Ordering::Relaxed);
        });

        unsub_change();
        unsub_event();
        unsub_ready();
        unsub_error();

        watcher.emit_change(Url::parse("file:///workspace/x.txt").unwrap());
        watcher.emit_ready();
        watcher.emit_error(FsError::invalid_path(None, "missing"));

        assert_eq!(change_hits.load(Ordering::Relaxed), 0);
        assert_eq!(event_hits.load(Ordering::Relaxed), 0);
        assert_eq!(ready_hits.load(Ordering::Relaxed), 0);
        assert_eq!(error_hits.load(Ordering::Relaxed), 0);
        assert!(watcher.is_ready());

        // Late on_ready subscriber fires immediately once watcher is already ready.
        let late_hits = Arc::new(AtomicUsize::new(0));
        let l = Arc::clone(&late_hits);
        let unsub_late = watcher.on_ready(move || {
            l.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(late_hits.load(Ordering::Relaxed), 1);
        unsub_late();
    }

    #[test]
    fn set_disposer_on_closed_watcher_returns_disposer_immediately() {
        let root = Url::parse("file:///workspace/").unwrap();
        let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));

        let initial_called = Arc::new(AtomicUsize::new(0));
        let ic = Arc::clone(&initial_called);
        assert!(
            watcher
                .set_disposer(Some(Box::new(move || {
                    ic.fetch_add(1, Ordering::Relaxed);
                })))
                .is_none()
        );

        watcher.dispose();
        assert_eq!(initial_called.load(Ordering::Relaxed), 1);
        assert!(watcher.is_closed());

        let late_called = Arc::new(AtomicUsize::new(0));
        let lc = Arc::clone(&late_called);
        let returned = watcher.set_disposer(Some(Box::new(move || {
            lc.fetch_add(1, Ordering::Relaxed);
        })));
        let disposer = returned.expect("closed watcher must return newly passed disposer");
        assert_eq!(late_called.load(Ordering::Relaxed), 0);
        disposer();
        assert_eq!(late_called.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn emit_event_drops_urls_denied_by_watcher_policy() {
        use crate::intercept::FsIntercept;

        let root = Url::parse("file:///workspace/allowed/").unwrap();
        let policy = Arc::new(
            FsPolicy::compile(FsIntercept::allow(root.as_str(), FsPermissionSet::WATCH)).unwrap(),
        );
        let watcher = Arc::new(
            Watcher::new(root.clone(), WatchOptions::default())
                .with_policy(Some(Arc::clone(&policy))),
        );
        assert!(watcher.policy().is_some());

        let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
        let changes = Arc::new(Mutex::new(Vec::<Url>::new()));
        let ev_cb = Arc::clone(&events);
        let _unsub_ev = watcher.on_event(move |ev| lock(&ev_cb).push(ev));
        let ch_cb = Arc::clone(&changes);
        let _unsub_ch = watcher.on_change(move |url| lock(&ch_cb).push(url));

        let allowed_file = Url::parse("file:///workspace/allowed/ok.txt").unwrap();
        let denied_file = Url::parse("file:///workspace/secret/leak.txt").unwrap();

        watcher.emit_event(WatchEvent {
            url: denied_file.clone(),
            kind: WatchEventKind::Create,
        });
        watcher.emit_change(denied_file);
        watcher.emit_event(WatchEvent {
            url: allowed_file.clone(),
            kind: WatchEventKind::Create,
        });

        assert_eq!(
            lock(&events).as_slice(),
            &[WatchEvent {
                url: allowed_file.clone(),
                kind: WatchEventKind::Create,
            }]
        );
        assert_eq!(lock(&changes).as_slice(), &[allowed_file]);
    }
}
