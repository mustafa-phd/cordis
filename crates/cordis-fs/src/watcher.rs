use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::FsError;
use crate::filter::WatchFilter;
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
    /// Entry was created.
    Create,
    /// Entry content or metadata was modified.
    Modify,
    /// Entry was removed.
    Remove,
    /// Generic or platform-unspecified change.
    Any,
}

/// Typed filesystem watch event carrying the affected [`Url`] and [`WatchEventKind`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WatchEvent {
    /// Affected entry URL.
    pub url: Url,
    /// Kind of filesystem change.
    pub kind: WatchEventKind,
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
    change_hooks: Vec<(u64, ChangeListener)>,
    event_hooks: Vec<(u64, EventListener)>,
    ready_hooks: Vec<(u64, ReadyListener)>,
    error_hooks: Vec<(u64, ErrorListener)>,
    ready: bool,
    closed: bool,
    disposer: Option<WatchDisposer>,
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
    state: Mutex<WatcherState>,
}

impl Watcher {
    /// Create a new [`Watcher`] for `url` with `options`.
    pub fn new(url: Url, options: WatchOptions) -> Self {
        Self {
            url,
            options,
            state: Mutex::new(WatcherState {
                next_id: 1,
                change_hooks: Vec::new(),
                event_hooks: Vec::new(),
                ready_hooks: Vec::new(),
                error_hooks: Vec::new(),
                ready: false,
                closed: false,
                disposer: None,
            }),
        }
    }

    /// Resolved URL of the watched location.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Options controlling this watch.
    pub fn options(&self) -> &WatchOptions {
        &self.options
    }

    /// Attach or replace the provider disposer.
    pub(crate) fn set_disposer(&self, disposer: Option<WatchDisposer>) -> Option<WatchDisposer> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::replace(&mut state.disposer, disposer)
    }

    /// Whether the watch has received `ready`.
    pub fn is_ready(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).ready
    }

    /// Whether the watch has been disposed.
    pub fn is_closed(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).closed
    }

    /// Subscribe to `change` events. Returns an unsubscribe closure.
    pub fn on_change(
        self: &Arc<Self>,
        listener: impl Fn(Url) + Send + Sync + 'static,
    ) -> Box<dyn FnOnce() + Send> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let id = state.next_id;
        state.next_id += 1;
        state.change_hooks.push((id, Arc::new(listener)));
        drop(state);
        let weak = Arc::downgrade(self);
        Box::new(move || {
            if let Some(watcher) = weak.upgrade() {
                let mut state = watcher.state.lock().unwrap_or_else(|e| e.into_inner());
                state.change_hooks.retain(|(hook_id, _)| *hook_id != id);
            }
        })
    }

    /// Subscribe to typed [`WatchEvent`] notifications. Returns an unsubscribe closure.
    pub fn on_event(
        self: &Arc<Self>,
        listener: impl Fn(WatchEvent) + Send + Sync + 'static,
    ) -> Box<dyn FnOnce() + Send> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let id = state.next_id;
        state.next_id += 1;
        state.event_hooks.push((id, Arc::new(listener)));
        drop(state);
        let weak = Arc::downgrade(self);
        Box::new(move || {
            if let Some(watcher) = weak.upgrade() {
                let mut state = watcher.state.lock().unwrap_or_else(|e| e.into_inner());
                state.event_hooks.retain(|(hook_id, _)| *hook_id != id);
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
        let call_now = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let id = state.next_id;
            state.next_id += 1;
            state.ready_hooks.push((id, Arc::clone(&cb)));
            (state.ready && !state.closed, id)
        };
        if call_now.0 {
            cb();
        }
        let id = call_now.1;
        let weak = Arc::downgrade(self);
        Box::new(move || {
            if let Some(watcher) = weak.upgrade() {
                let mut state = watcher.state.lock().unwrap_or_else(|e| e.into_inner());
                state.ready_hooks.retain(|(hook_id, _)| *hook_id != id);
            }
        })
    }

    /// Subscribe to `error` events. Returns an unsubscribe closure.
    pub fn on_error(
        self: &Arc<Self>,
        listener: impl Fn(FsError) + Send + Sync + 'static,
    ) -> Box<dyn FnOnce() + Send> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let id = state.next_id;
        state.next_id += 1;
        state.error_hooks.push((id, Arc::new(listener)));
        drop(state);
        let weak = Arc::downgrade(self);
        Box::new(move || {
            if let Some(watcher) = weak.upgrade() {
                let mut state = watcher.state.lock().unwrap_or_else(|e| e.into_inner());
                state.error_hooks.retain(|(hook_id, _)| *hook_id != id);
            }
        })
    }

    /// Emit a typed [`WatchEvent`], notifying both `on_event` and legacy `on_change` listeners.
    pub fn emit_event(&self, event: WatchEvent) {
        if self.is_temporary(&event.url) {
            return;
        }
        let (event_listeners, change_listeners): (Vec<EventListener>, Vec<ChangeListener>) = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                return;
            }
            (
                state
                    .event_hooks
                    .iter()
                    .map(|(_, cb)| Arc::clone(cb))
                    .collect(),
                state
                    .change_hooks
                    .iter()
                    .map(|(_, cb)| Arc::clone(cb))
                    .collect(),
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
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed || state.ready {
                return;
            }
            state.ready = true;
            state
                .ready_hooks
                .iter()
                .map(|(_, cb)| Arc::clone(cb))
                .collect()
        };
        for listener in listeners {
            listener();
        }
    }

    /// Emit an `error` event.
    pub fn emit_error(&self, error: FsError) {
        let listeners: Vec<ErrorListener> = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                return;
            }
            state
                .error_hooks
                .iter()
                .map(|(_, cb)| Arc::clone(cb))
                .collect()
        };
        for listener in listeners {
            listener(error.clone());
        }
    }

    /// Dispose the watch and disconnect the provider.
    pub fn dispose(&self) {
        let disposer = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                return;
            }
            state.closed = true;
            state.disposer.take()
        };
        if let Some(dispose) = disposer {
            dispose();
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
        let unsub_ev = watcher.on_event(move |ev| ev_cb.lock().unwrap().push(ev));
        let ch_cb = Arc::clone(&changes);
        let _unsub_ch = watcher.on_change(move |url| ch_cb.lock().unwrap().push(url));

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
            events.lock().unwrap().as_slice(),
            &[WatchEvent {
                url: file_url.clone(),
                kind: WatchEventKind::Remove,
            }]
        );
        assert_eq!(
            changes.lock().unwrap().as_slice(),
            std::slice::from_ref(&file_url)
        );

        // Unsubscribing on_event stops typed events while on_change stays active
        unsub_ev();
        let file2 = Url::parse("file:///workspace/b.txt").unwrap();
        watcher.emit_change(file2.clone());
        assert_eq!(events.lock().unwrap().len(), 1);
        assert_eq!(changes.lock().unwrap().as_slice(), &[file_url, file2]);

        // After dispose, no further events are delivered
        watcher.dispose();
        watcher.emit_event(WatchEvent {
            url: Url::parse("file:///workspace/c.txt").unwrap(),
            kind: WatchEventKind::Create,
        });
        assert_eq!(changes.lock().unwrap().len(), 2);
    }
}
