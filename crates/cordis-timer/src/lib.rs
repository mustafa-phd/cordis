#![forbid(unsafe_code)]

//! Cancellation-scoped timer service for Cordis.
//!
//! Port of `@cordisjs/timer`:
//! - [`CancellationScope`] for automatic cleanup of all timers registered under a scope
//! - [`TimerService`] on native targets (`tokio::time`) providing:
//!   - `timeout` (future) and `timeout_cb` (callback + handle)
//!   - `interval` (concurrent async stream) and `interval_cb` (callback + handle)
//!   - `throttle` (monotonic clock, optional `no_trailing`, re-entrant safe)
//!   - `debounce` (re-entrant safe)
//! - Core configuration, error, and scope types compile cleanly on `wasm32-unknown-unknown`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// Error produced by scoped timers when cancelled or explicitly terminated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimerError {
    /// The owning [`CancellationScope`] was disposed before the timer completed.
    Disposed,
    /// An [`IntervalStream`] was terminated via `throw_stream`.
    Thrown(String),
}

impl fmt::Display for TimerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disposed => f.write_str("Context has been disposed"),
            Self::Thrown(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for TimerError {}

/// Serializable timer configuration metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimerConfig {
    pub delay_ms: u64,
    pub no_trailing: bool,
}

impl TimerConfig {
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

type DisposeCallback = Box<dyn FnOnce() + Send>;

struct ScopeInner {
    disposed: bool,
    callbacks: BTreeMap<u64, DisposeCallback>,
    next_id: u64,
}

/// Cancellation scope that tracks and disposes all timers registered within it.
#[derive(Clone)]
pub struct CancellationScope {
    inner: Arc<Mutex<ScopeInner>>,
    #[cfg(not(target_arch = "wasm32"))]
    notify: Arc<tokio::sync::Notify>,
}

impl Default for CancellationScope {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationScope {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(ScopeInner {
                disposed: false,
                callbacks: BTreeMap::new(),
                next_id: 0,
            })),
            #[cfg(not(target_arch = "wasm32"))]
            notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Creates a child scope that is automatically disposed when this parent scope is disposed.
    pub fn child(&self) -> Self {
        let child = Self::new();
        let child_clone = child.clone();
        self.on_dispose(move || child_clone.dispose());
        child
    }

    pub fn is_disposed(&self) -> bool {
        self.inner.lock().unwrap().disposed
    }

    /// Registers a cleanup callback executed when this scope is disposed.
    /// If already disposed, runs the callback immediately and returns `None`.
    pub fn on_dispose<F>(&self, callback: F) -> Option<u64>
    where
        F: FnOnce() + Send + 'static,
    {
        let mut guard = self.inner.lock().unwrap();
        if guard.disposed {
            drop(guard);
            callback();
            return None;
        }
        guard.next_id += 1;
        let id = guard.next_id;
        guard.callbacks.insert(id, Box::new(callback));
        Some(id)
    }

    /// Unregisters a previously registered disposal callback by ID.
    pub fn remove_disposer(&self, id: u64) {
        let mut guard = self.inner.lock().unwrap();
        guard.callbacks.remove(&id);
    }

    /// Disposes this scope and runs all registered cleanup callbacks in reverse order.
    pub fn dispose(&self) {
        let callbacks = {
            let mut guard = self.inner.lock().unwrap();
            if guard.disposed {
                return;
            }
            guard.disposed = true;
            std::mem::take(&mut guard.callbacks)
        };
        #[cfg(not(target_arch = "wasm32"))]
        self.notify.notify_waiters();
        for cb in callbacks.into_values().rev() {
            cb();
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::collections::VecDeque;
    use std::future::{poll_fn, Future};
    use std::pin::pin;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::task::Poll;
    use std::time::Duration;

    use tokio::sync::oneshot;
    use tokio::task::AbortHandle;
    use tokio::time::Instant;

    use crate::{CancellationScope, TimerError};

    fn normalize_interval_delay(delay: Duration) -> Duration {
        if delay.is_zero() {
            Duration::from_millis(1)
        } else {
            delay
        }
    }

    /// Disposer handle returned by callback-based timers (`timeout_cb`, `interval_cb`).
    #[derive(Clone)]
    pub struct TimerHandle {
        dispose_fn: Arc<Mutex<Option<crate::DisposeCallback>>>,
    }

    impl TimerHandle {
        fn new<F: FnOnce() + Send + 'static>(f: F) -> Self {
            Self {
                dispose_fn: Arc::new(Mutex::new(Some(Box::new(f)))),
            }
        }

        /// Cancels the timer immediately (idempotent).
        pub fn dispose(&self) {
            if let Some(f) = self.dispose_fn.lock().unwrap().take() {
                f();
            }
        }
    }

    /// Scoped timer service backed by `tokio::time`.
    #[derive(Clone)]
    pub struct TimerService {
        scope: CancellationScope,
    }

    impl TimerService {
        pub fn new(scope: CancellationScope) -> Self {
            Self { scope }
        }

        pub fn scope(&self) -> &CancellationScope {
            &self.scope
        }

        /// Invoke `callback` once after `delay`, returning a [`TimerHandle`] that cancels it.
        pub fn timeout_cb<F>(&self, delay: Duration, callback: F) -> TimerHandle
        where
            F: FnOnce() + Send + 'static,
        {
            if self.scope.is_disposed() {
                return TimerHandle::new(|| {});
            }

            let cb = Arc::new(Mutex::new(Some(callback)));
            let scope = self.scope.clone();
            let cb_task = Arc::clone(&cb);
            let disposer_id: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(None));
            let disposer_id_task = Arc::clone(&disposer_id);

            let deadline = Instant::now() + delay;
            let join = tokio::spawn(async move {
                tokio::time::sleep_until(deadline).await;
                if let Some(id) = disposer_id_task.lock().unwrap().take() {
                    scope.remove_disposer(id);
                }
                if scope.is_disposed() {
                    return;
                }
                if let Some(f) = cb_task.lock().unwrap().take() {
                    f();
                }
            });

            let abort = join.abort_handle();
            let abort_scope = abort.clone();
            let cb_scope = Arc::clone(&cb);
            let id = self.scope.on_dispose(move || {
                abort_scope.abort();
                cb_scope.lock().unwrap().take();
            });
            *disposer_id.lock().unwrap() = id;

            let scope_handle = self.scope.clone();
            let disposer_id_handle = Arc::clone(&disposer_id);
            TimerHandle::new(move || {
                abort.abort();
                cb.lock().unwrap().take();
                if let Some(id) = disposer_id_handle.lock().unwrap().take() {
                    scope_handle.remove_disposer(id);
                }
            })
        }

        /// Resolve after `delay`, returning `Err(TimerError::Disposed)` if the scope is disposed first.
        pub async fn timeout(&self, delay: Duration) -> Result<(), TimerError> {
            if self.scope.is_disposed() {
                return Err(TimerError::Disposed);
            }

            let deadline = Instant::now() + delay;
            let mut notified = pin!(self.scope.notify.notified());
            notified.as_mut().enable();

            if self.scope.is_disposed() {
                return Err(TimerError::Disposed);
            }

            let mut sleep = pin!(tokio::time::sleep_until(deadline));
            let result = poll_fn(|cx| {
                if notified.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(TimerError::Disposed));
                }
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending
            })
            .await;

            if result.is_err() || self.scope.is_disposed() {
                Err(TimerError::Disposed)
            } else {
                Ok(())
            }
        }

        /// Invoke `callback` repeatedly every `delay`, returning a [`TimerHandle`] that stops it.
        pub fn interval_cb<F>(&self, delay: Duration, callback: F) -> TimerHandle
        where
            F: Fn() + Send + Sync + 'static,
        {
            if self.scope.is_disposed() {
                return TimerHandle::new(|| {});
            }

            let cb = Arc::new(callback);
            let scope = self.scope.clone();
            let delay = normalize_interval_delay(delay);
            let start = Instant::now() + delay;
            let join = tokio::spawn(async move {
                let mut ticker = tokio::time::interval_at(start, delay);
                loop {
                    ticker.tick().await;
                    if scope.is_disposed() {
                        break;
                    }
                    cb();
                }
            });

            let abort = join.abort_handle();
            let abort_scope = abort.clone();
            let disposer_id = self.scope.on_dispose(move || {
                abort_scope.abort();
            });

            let scope_handle = self.scope.clone();
            TimerHandle::new(move || {
                abort.abort();
                if let Some(id) = disposer_id {
                    scope_handle.remove_disposer(id);
                }
            })
        }

        /// Yield every `delay` as an async [`IntervalStream`], supporting concurrent reads,
        /// `return_stream()`, `throw_stream()`, and scope disposal cancellation.
        pub fn interval(&self, delay: Duration) -> IntervalStream {
            IntervalStream::new(self.scope.clone(), delay)
        }

        /// Wrap `callback` so it executes at most once per `delay`, scheduling a trailing call
        /// unless `no_trailing` is `true`. Uses monotonic `tokio::time::Instant`.
        pub fn throttle<A, F>(
            &self,
            delay: Duration,
            no_trailing: bool,
            callback: F,
        ) -> Scheduled<A>
        where
            A: Send + 'static,
            F: Fn(A) + Send + Sync + 'static,
        {
            Scheduled::new_throttle(self.scope.clone(), delay, no_trailing, Arc::new(callback))
        }

        /// Wrap `callback` so it executes `delay` after the most recent invocation.
        pub fn debounce<A, F>(&self, delay: Duration, callback: F) -> Scheduled<A>
        where
            A: Send + 'static,
            F: Fn(A) + Send + Sync + 'static,
        {
            Scheduled::new_debounce(self.scope.clone(), delay, Arc::new(callback))
        }
    }

    #[derive(Clone)]
    enum StreamDone {
        Returned,
        Error(TimerError),
    }

    struct IntervalState {
        done: Option<StreamDone>,
        waiters: VecDeque<oneshot::Sender<Result<Option<()>, TimerError>>>,
        abort: Option<AbortHandle>,
        disposer_id: Option<u64>,
    }

    struct TickerDropGuard {
        state: Arc<Mutex<IntervalState>>,
    }

    impl Drop for TickerDropGuard {
        fn drop(&mut self) {
            let waiters = {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if guard.done.is_some() {
                    return;
                }
                guard.done = Some(StreamDone::Error(TimerError::Disposed));
                std::mem::take(&mut guard.waiters)
            };
            for tx in waiters {
                let _ = tx.send(Err(TimerError::Disposed));
            }
        }
    }

    /// Async interval stream mirroring `packages/timer/src/index.ts:L85-L125`.
    #[derive(Clone)]
    pub struct IntervalStream {
        scope: CancellationScope,
        state: Arc<Mutex<IntervalState>>,
    }

    impl IntervalStream {
        fn new(scope: CancellationScope, delay: Duration) -> Self {
            let state = Arc::new(Mutex::new(IntervalState {
                done: if scope.is_disposed() {
                    Some(StreamDone::Error(TimerError::Disposed))
                } else {
                    None
                },
                waiters: VecDeque::new(),
                abort: None,
                disposer_id: None,
            }));

            if !scope.is_disposed() {
                let state_task = Arc::clone(&state);
                let drop_guard = TickerDropGuard {
                    state: Arc::clone(&state_task),
                };
                let delay = normalize_interval_delay(delay);
                let start = Instant::now() + delay;
                let join = tokio::spawn(async move {
                    let _drop_guard = drop_guard;
                    let mut ticker = tokio::time::interval_at(start, delay);
                    loop {
                        ticker.tick().await;
                        let waiter = {
                            let mut guard = state_task.lock().unwrap();
                            if guard.done.is_some() {
                                break;
                            }
                            guard.waiters.pop_front()
                        };
                        if let Some(tx) = waiter {
                            let _ = tx.send(Ok(Some(())));
                        }
                    }
                });

                let abort = join.abort_handle();
                state.lock().unwrap().abort = Some(abort.clone());

                let state_dispose = Arc::clone(&state);
                let disposer_id = scope.on_dispose(move || {
                    abort.abort();
                    let waiters = {
                        let mut guard = state_dispose.lock().unwrap();
                        if guard.done.is_some() {
                            return;
                        }
                        guard.done = Some(StreamDone::Error(TimerError::Disposed));
                        std::mem::take(&mut guard.waiters)
                    };
                    for tx in waiters {
                        let _ = tx.send(Err(TimerError::Disposed));
                    }
                });
                state.lock().unwrap().disposer_id = disposer_id;
            }

            Self { scope, state }
        }

        /// Awaits the next tick (`Ok(Some(()))`), stream completion (`Ok(None)`), or error.
        pub async fn next(&self) -> Result<Option<()>, TimerError> {
            let rx = {
                let mut guard = self.state.lock().unwrap();
                match &guard.done {
                    None => {
                        let (tx, rx) = oneshot::channel();
                        guard.waiters.push_back(tx);
                        rx
                    }
                    Some(StreamDone::Returned) => return Ok(None),
                    Some(StreamDone::Error(err)) => return Err(err.clone()),
                }
            };
            rx.await.unwrap_or(Err(TimerError::Disposed))
        }

        /// Gracefully terminates the stream, resolving all pending and future reads with `Ok(None)`.
        pub fn return_stream(&self) {
            let (waiters, abort, disposer_id) = {
                let mut guard = self.state.lock().unwrap();
                if guard.done.is_none() {
                    guard.done = Some(StreamDone::Returned);
                }
                (
                    std::mem::take(&mut guard.waiters),
                    guard.abort.take(),
                    guard.disposer_id.take(),
                )
            };
            if let Some(a) = abort {
                a.abort();
            }
            if let Some(id) = disposer_id {
                self.scope.remove_disposer(id);
            }
            for tx in waiters {
                let _ = tx.send(Ok(None));
            }
        }

        /// Terminates the stream with an error, rejecting all pending and future reads.
        pub fn throw_stream(&self, reason: impl Into<String>) {
            let err = TimerError::Thrown(reason.into());
            let (waiters, abort, disposer_id) = {
                let mut guard = self.state.lock().unwrap();
                if guard.done.is_none() {
                    guard.done = Some(StreamDone::Error(err.clone()));
                }
                (
                    std::mem::take(&mut guard.waiters),
                    guard.abort.take(),
                    guard.disposer_id.take(),
                )
            };
            if let Some(a) = abort {
                a.abort();
            }
            if let Some(id) = disposer_id {
                self.scope.remove_disposer(id);
            }
            for tx in waiters {
                let _ = tx.send(Err(err.clone()));
            }
        }
    }

    enum ScheduleKind {
        Throttle { delay: Duration, no_trailing: bool },
        Debounce { delay: Duration },
    }

    struct ScheduledInner<A> {
        disposed: bool,
        pending: Option<AbortHandle>,
        last_call: Option<Instant>,
        generation: u64,
        disposer_id: Option<u64>,
        _marker: std::marker::PhantomData<fn(A)>,
    }

    /// Throttled or debounced callable handle with automatic scope cleanup and manual `dispose()`.
    pub struct Scheduled<A: Send + 'static> {
        scope: CancellationScope,
        kind: ScheduleKind,
        callback: Arc<dyn Fn(A) + Send + Sync>,
        inner: Arc<Mutex<ScheduledInner<A>>>,
    }

    impl<A: Send + 'static> Clone for Scheduled<A> {
        fn clone(&self) -> Self {
            Self {
                scope: self.scope.clone(),
                kind: match self.kind {
                    ScheduleKind::Throttle { delay, no_trailing } => {
                        ScheduleKind::Throttle { delay, no_trailing }
                    }
                    ScheduleKind::Debounce { delay } => ScheduleKind::Debounce { delay },
                },
                callback: Arc::clone(&self.callback),
                inner: Arc::clone(&self.inner),
            }
        }
    }

    impl<A: Send + 'static> Scheduled<A> {
        fn new_throttle(
            scope: CancellationScope,
            delay: Duration,
            no_trailing: bool,
            callback: Arc<dyn Fn(A) + Send + Sync>,
        ) -> Self {
            Self::create(
                scope,
                ScheduleKind::Throttle { delay, no_trailing },
                callback,
            )
        }

        fn new_debounce(
            scope: CancellationScope,
            delay: Duration,
            callback: Arc<dyn Fn(A) + Send + Sync>,
        ) -> Self {
            Self::create(scope, ScheduleKind::Debounce { delay }, callback)
        }

        fn create(
            scope: CancellationScope,
            kind: ScheduleKind,
            callback: Arc<dyn Fn(A) + Send + Sync>,
        ) -> Self {
            let inner = Arc::new(Mutex::new(ScheduledInner {
                disposed: scope.is_disposed(),
                pending: None,
                last_call: None,
                generation: 0,
                disposer_id: None,
                _marker: std::marker::PhantomData,
            }));

            let inner_dispose = Arc::clone(&inner);
            let disposer_id = scope.on_dispose(move || {
                let mut guard = inner_dispose.lock().unwrap();
                guard.disposed = true;
                guard.generation += 1;
                if let Some(abort) = guard.pending.take() {
                    abort.abort();
                }
            });
            inner.lock().unwrap().disposer_id = disposer_id;

            Self {
                scope,
                kind,
                callback,
                inner,
            }
        }

        /// Invokes the throttled or debounced wrapper with `args`.
        pub fn call(&self, args: A) {
            match self.kind {
                ScheduleKind::Throttle { delay, no_trailing } => {
                    let action: Option<Duration> = {
                        let mut guard = self.inner.lock().unwrap();
                        if guard.disposed || self.scope.is_disposed() {
                            return;
                        }
                        if let Some(abort) = guard.pending.take() {
                            abort.abort();
                        }
                        let now = Instant::now();
                        let should_run_now = match guard.last_call {
                            None => true,
                            Some(last) => now.saturating_duration_since(last) >= delay,
                        };
                        if should_run_now {
                            guard.last_call = Some(now);
                            None // run immediately after releasing lock
                        } else if !no_trailing {
                            let elapsed = now.saturating_duration_since(guard.last_call.unwrap());
                            let remaining = delay.saturating_sub(elapsed);
                            Some(remaining)
                        } else {
                            return;
                        }
                    };

                    match action {
                        None => {
                            // Lock is released before invoking callback so re-entrant `call()`
                            // can schedule a trailing timer without deadlock or losing its handle.
                            (self.callback)(args);
                        }
                        Some(remaining) => {
                            self.schedule_trailing(remaining, args, true);
                        }
                    }
                }
                ScheduleKind::Debounce { delay } => {
                    {
                        let mut guard = self.inner.lock().unwrap();
                        if guard.disposed || self.scope.is_disposed() {
                            return;
                        }
                        if let Some(abort) = guard.pending.take() {
                            abort.abort();
                        }
                    }
                    self.schedule_trailing(delay, args, false);
                }
            }
        }

        fn schedule_trailing(&self, delay: Duration, args: A, update_last_call: bool) {
            let mut guard = self.inner.lock().unwrap();
            if guard.disposed || self.scope.is_disposed() {
                return;
            }
            guard.generation += 1;
            let gen = guard.generation;
            let inner = Arc::clone(&self.inner);
            let scope = self.scope.clone();
            let cb = Arc::clone(&self.callback);

            let deadline = Instant::now() + delay;
            let join = tokio::spawn(async move {
                tokio::time::sleep_until(deadline).await;
                {
                    let mut g = inner.lock().unwrap();
                    if g.disposed || scope.is_disposed() || g.generation != gen {
                        return;
                    }
                    g.pending = None;
                    if update_last_call {
                        g.last_call = Some(Instant::now());
                    }
                }
                cb(args);
            });
            guard.pending = Some(join.abort_handle());
        }

        /// Cancels any pending invocation and prevents future invocations.
        pub fn dispose(&self) {
            let disposer_id = {
                let mut guard = self.inner.lock().unwrap();
                guard.disposed = true;
                guard.generation += 1;
                if let Some(abort) = guard.pending.take() {
                    abort.abort();
                }
                guard.disposer_id.take()
            };
            if let Some(id) = disposer_id {
                self.scope.remove_disposer(id);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn normalize_interval_delay_clamps_only_zero() {
            assert_eq!(
                normalize_interval_delay(Duration::ZERO),
                Duration::from_millis(1)
            );
            assert_eq!(
                normalize_interval_delay(Duration::from_nanos(1)),
                Duration::from_nanos(1)
            );
            assert_eq!(
                normalize_interval_delay(Duration::from_micros(500)),
                Duration::from_micros(500)
            );
            assert_eq!(
                normalize_interval_delay(Duration::from_millis(25)),
                Duration::from_millis(25)
            );
        }

        #[tokio::test]
        async fn ticker_drop_guard_marks_done_and_wakes_waiters() {
            let state = Arc::new(Mutex::new(IntervalState {
                done: None,
                waiters: VecDeque::new(),
                abort: None,
                disposer_id: None,
            }));
            let (tx, rx) = oneshot::channel();
            state.lock().unwrap().waiters.push_back(tx);

            drop(TickerDropGuard {
                state: Arc::clone(&state),
            });

            assert_eq!(rx.await.unwrap(), Err(TimerError::Disposed));
            assert!(matches!(
                state.lock().unwrap().done,
                Some(StreamDone::Error(TimerError::Disposed))
            ));
        }

        #[tokio::test]
        async fn ticker_drop_guard_recovers_from_poisoned_mutex() {
            let state = Arc::new(Mutex::new(IntervalState {
                done: None,
                waiters: VecDeque::new(),
                abort: None,
                disposer_id: None,
            }));
            let (tx, rx) = oneshot::channel();
            state.lock().unwrap().waiters.push_back(tx);

            let state_poison = Arc::clone(&state);
            let _ = std::panic::catch_unwind(move || {
                let _guard = state_poison.lock().unwrap();
                panic!("poison interval state mutex");
            });
            assert!(state.is_poisoned());

            drop(TickerDropGuard {
                state: Arc::clone(&state),
            });

            assert_eq!(rx.await.unwrap(), Err(TimerError::Disposed));
            let guard = state.lock().unwrap_or_else(PoisonError::into_inner);
            assert!(matches!(
                guard.done,
                Some(StreamDone::Error(TimerError::Disposed))
            ));
        }

        #[tokio::test]
        async fn ticker_drop_guard_preserves_existing_done_state() {
            let state = Arc::new(Mutex::new(IntervalState {
                done: Some(StreamDone::Returned),
                waiters: VecDeque::new(),
                abort: None,
                disposer_id: None,
            }));

            drop(TickerDropGuard {
                state: Arc::clone(&state),
            });

            assert!(matches!(
                state.lock().unwrap().done,
                Some(StreamDone::Returned)
            ));
        }

        #[test]
        fn cancellation_scope_disposes_remaining_callbacks_in_strict_lifo_after_removals() {
            let scope = CancellationScope::new();
            let order = Arc::new(Mutex::new(Vec::<usize>::new()));

            let mut ids = Vec::new();
            for i in 1..=6 {
                let ord = Arc::clone(&order);
                let id = scope
                    .on_dispose(move || {
                        ord.lock().unwrap().push(i);
                    })
                    .unwrap();
                ids.push(id);
            }

            // Remove callbacks out of order: #4, #1, #5.
            scope.remove_disposer(ids[3]);
            scope.remove_disposer(ids[0]);
            scope.remove_disposer(ids[4]);

            // Remaining callbacks (#2, #3, #6) must run in strict LIFO order: 6, 3, 2.
            scope.dispose();
            assert_eq!(*order.lock().unwrap(), vec![6, 3, 2]);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{IntervalStream, Scheduled, TimerHandle, TimerService};
