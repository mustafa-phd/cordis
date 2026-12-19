use std::sync::{Arc, Mutex};

use url::Url;

use crate::error::FsError;
use crate::filter::WatchFilter;
use crate::write::is_temporary_file;

/// Options controlling a watch on a file or directory.
#[derive(Debug, Clone, Default)]
pub struct WatchOptions {
    /// Decides which entries below a watched directory are kept.
    pub filter: Option<WatchFilter>,
}

/// Callback invoked when a watched file changes.
pub type ChangeListener = Arc<dyn Fn(Url) + Send + Sync>;
/// Callback invoked when the initial watch scan completes.
pub type ReadyListener = Arc<dyn Fn() + Send + Sync>;
/// Callback invoked when the watch encounters an error.
pub type ErrorListener = Arc<dyn Fn(FsError) + Send + Sync>;
/// Disposer function returned by a provider's `watch()` implementation.
pub type WatchDisposer = Box<dyn FnOnce() + Send + Sync>;

struct WatcherState {
    next_id: u64,
    change_hooks: Vec<(u64, ChangeListener)>,
    ready_hooks: Vec<(u64, ReadyListener)>,
    error_hooks: Vec<(u64, ErrorListener)>,
    ready: bool,
    closed: bool,
    disposer: Option<WatchDisposer>,
}

/// A watch on a location.
///
/// The mounted provider reports events through [`Watcher::emit_change`],
/// [`Watcher::emit_ready`], and [`Watcher::emit_error`]. Temporary files of
/// atomic writes (`.cordis-<12 hex>.tmp`) below the watched location are
/// automatically filtered out.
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

    /// Emit a `change` event for `url`.
    pub fn emit_change(&self, url: Url) {
        if self.is_temporary(&url) {
            return;
        }
        let listeners: Vec<ChangeListener> = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                return;
            }
            state
                .change_hooks
                .iter()
                .map(|(_, cb)| Arc::clone(cb))
                .collect()
        };
        for listener in listeners {
            listener(url.clone());
        }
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
