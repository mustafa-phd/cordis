#![forbid(unsafe_code)]

//! Cancellation-scoped timer service for Cordis.
//!
//! Port of `@cordisjs/timer`:
//! - [`CancellationScope`] for automatic cleanup of all timers registered under a scope
//! - [`CronSchedule`] zero-dependency bitmask cron parser and O(1) UTC next-run calculator
//! - [`TimerService`] on native targets (`tokio::time`) providing:
//!   - `timeout` (future) and `timeout_cb` (callback + handle)
//!   - `interval` (concurrent async stream) and `interval_cb` (callback + handle)
//!   - `cron_cb` (calendar UTC cron callback + handle)
//!   - O(1) named timer registry (`named_cron_cb`, `named_cron_expr_cb`, `named_interval_cb`,
//!     `named_timeout_cb`, `has_named_timer`, `get_named_timer`, `next_run_utc_ms`,
//!     `cancel_named_timer`, `list_named_timers`, `named_timer_count`)
//!   - `throttle` (monotonic clock, optional `no_trailing`, re-entrant safe)
//!   - `debounce` (re-entrant safe)
//! - Core configuration, cron, error, metadata, and scope types compile cleanly on `wasm32-unknown-unknown`.

pub mod cron;
pub use cron::{CronError, CronField, CronSchedule};

mod lock {
    use std::sync::PoisonError;
    use std::sync::{Mutex, MutexGuard};

    #[inline]
    pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
use lock::lock;

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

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

/// Policy controlling how [`TimerService`] handles registering a named timer when a timer
/// with the same name is already active.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictPolicy {
    /// Reject registration with [`NamedTimerError::AlreadyExists`].
    #[default]
    Reject,
    /// Cancel and replace the existing named timer in O(1) time.
    Replace,
}

/// Classification and configuration metadata for a registered named timer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NamedTimerKind {
    /// One-shot timeout firing after `delay_ms` milliseconds.
    Timeout { delay_ms: u64 },
    /// Recurring interval firing every `delay_ms` milliseconds.
    Interval { delay_ms: u64 },
    /// Recurring UTC calendar cron job defined by `expression`.
    Cron { expression: String },
}

/// Serializable metadata snapshot for an active named timer in [`TimerService`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedTimerInfo {
    pub name: String,
    pub kind: NamedTimerKind,
    /// Next scheduled UTC execution time as Unix epoch milliseconds, if upcoming.
    pub next_run_utc_ms: Option<i64>,
}

impl NamedTimerInfo {
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Structured, `serde`-serializable error returned by named timer registration APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NamedTimerError {
    /// The owning [`CancellationScope`] has already been disposed.
    Disposed,
    /// The supplied timer name was empty.
    EmptyName,
    /// A timer with this name is already active and [`ConflictPolicy::Reject`] was specified.
    AlreadyExists(String),
    /// The supplied cron expression could not be parsed.
    InvalidCron(CronError),
}

impl NamedTimerError {
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

impl From<CronError> for NamedTimerError {
    fn from(err: CronError) -> Self {
        Self::InvalidCron(err)
    }
}

impl fmt::Display for NamedTimerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disposed => f.write_str("Context has been disposed"),
            Self::EmptyName => f.write_str("timer name must not be empty"),
            Self::AlreadyExists(name) => write!(f, "named timer '{name}' already exists"),
            Self::InvalidCron(err) => write!(f, "invalid cron expression: {err}"),
        }
    }
}

impl std::error::Error for NamedTimerError {}

type DisposeCallback = Box<dyn FnOnce() + Send>;

fn invoke_disposer_isolated<F: FnOnce()>(callback: F) {
    let _ = catch_unwind(AssertUnwindSafe(callback));
}

enum SlotState {
    Occupied {
        callback: DisposeCallback,
        prev: Option<usize>,
        next: Option<usize>,
    },
    Vacant {
        next_free: Option<usize>,
    },
}

struct DisposerSlot {
    generation: u32,
    state: SlotState,
}

#[derive(Default)]
struct DisposerSlab {
    slots: Vec<DisposerSlot>,
    head: Option<usize>,
    tail: Option<usize>,
    free_head: Option<usize>,
}

impl DisposerSlab {
    fn encode_id(index: usize, generation: u32) -> u64 {
        let index = u32::try_from(index).expect("disposer slab capacity exceeded u32::MAX");
        (u64::from(generation) << 32) | u64::from(index)
    }

    fn decode_id(id: u64) -> (usize, u32) {
        ((id & 0xFFFF_FFFF) as usize, (id >> 32) as u32)
    }

    fn next_generation(generation: u32) -> u32 {
        match generation.wrapping_add(1) {
            0 => 1,
            next => next,
        }
    }

    fn insert(&mut self, callback: DisposeCallback) -> u64 {
        let prev = self.tail;
        let (index, generation) = if let Some(index) = self.free_head {
            let slot = &mut self.slots[index];
            let next_free = match slot.state {
                SlotState::Vacant { next_free } => next_free,
                SlotState::Occupied { .. } => unreachable!("free list pointed to occupied slot"),
            };
            self.free_head = next_free;
            slot.state = SlotState::Occupied {
                callback,
                prev,
                next: None,
            };
            (index, slot.generation)
        } else {
            let index = self.slots.len();
            let generation = 1;
            self.slots.push(DisposerSlot {
                generation,
                state: SlotState::Occupied {
                    callback,
                    prev,
                    next: None,
                },
            });
            (index, generation)
        };

        if let Some(old_tail) = prev {
            if let SlotState::Occupied { next, .. } = &mut self.slots[old_tail].state {
                *next = Some(index);
            }
        } else {
            self.head = Some(index);
        }
        self.tail = Some(index);

        Self::encode_id(index, generation)
    }

    fn remove(&mut self, id: u64) -> Option<DisposeCallback> {
        let (index, generation) = Self::decode_id(id);
        let slot = self.slots.get_mut(index)?;
        if slot.generation != generation || !matches!(slot.state, SlotState::Occupied { .. }) {
            return None;
        }

        slot.generation = Self::next_generation(slot.generation);
        let old_state = std::mem::replace(
            &mut slot.state,
            SlotState::Vacant {
                next_free: self.free_head,
            },
        );
        self.free_head = Some(index);

        let SlotState::Occupied {
            callback,
            prev,
            next,
        } = old_state
        else {
            unreachable!();
        };

        if let Some(prev_index) = prev {
            if let SlotState::Occupied {
                next: prev_next, ..
            } = &mut self.slots[prev_index].state
            {
                *prev_next = next;
            }
        } else {
            self.head = next;
        }

        if let Some(next_index) = next {
            if let SlotState::Occupied {
                prev: next_prev, ..
            } = &mut self.slots[next_index].state
            {
                *next_prev = prev;
            }
        } else {
            self.tail = prev;
        }

        Some(callback)
    }

    #[cfg(test)]
    fn occupied_len(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| matches!(slot.state, SlotState::Occupied { .. }))
            .count()
    }

    #[cfg(test)]
    fn slot_count(&self) -> usize {
        self.slots.len()
    }

    fn run_all_lifo(mut self) {
        let mut cursor = self.tail;
        while let Some(index) = cursor {
            let state = std::mem::replace(
                &mut self.slots[index].state,
                SlotState::Vacant { next_free: None },
            );
            match state {
                SlotState::Occupied { callback, prev, .. } => {
                    cursor = prev;
                    invoke_disposer_isolated(callback);
                }
                SlotState::Vacant { .. } => break,
            }
        }
    }
}

struct ScopeInner {
    disposed: bool,
    callbacks: DisposerSlab,
    parent: Option<(Weak<Mutex<ScopeInner>>, u64)>,
}

fn remove_disposer_from_inner(inner: &Mutex<ScopeInner>, id: u64) {
    let removed = {
        let mut guard = lock(inner);
        guard.callbacks.remove(id)
    };
    drop(removed);
}

/// Cancellation scope that tracks and disposes all timers registered within it.
#[derive(Clone)]
pub struct CancellationScope {
    disposed: Arc<AtomicBool>,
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
            disposed: Arc::new(AtomicBool::new(false)),
            inner: Arc::new(Mutex::new(ScopeInner {
                disposed: false,
                callbacks: DisposerSlab::default(),
                parent: None,
            })),
            #[cfg(not(target_arch = "wasm32"))]
            notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Creates a child scope that is automatically disposed when this parent scope is disposed.
    pub fn child(&self) -> Self {
        let child = Self::new();
        let child_clone = child.clone();
        if let Some(parent_id) = self.on_dispose(move || child_clone.dispose()) {
            let should_unregister = {
                let mut guard = lock(&child.inner);
                if guard.disposed {
                    true
                } else {
                    guard.parent = Some((Arc::downgrade(&self.inner), parent_id));
                    false
                }
            };
            if should_unregister {
                self.remove_disposer(parent_id);
            }
        }
        child
    }

    pub fn is_disposed(&self) -> bool {
        self.disposed.load(Ordering::Acquire)
    }

    /// Registers a cleanup callback executed when this scope is disposed.
    /// If already disposed, runs the callback immediately and returns `None`.
    pub fn on_dispose<F>(&self, callback: F) -> Option<u64>
    where
        F: FnOnce() + Send + 'static,
    {
        if self.is_disposed() {
            invoke_disposer_isolated(callback);
            return None;
        }
        let mut guard = lock(&self.inner);
        if guard.disposed {
            drop(guard);
            invoke_disposer_isolated(callback);
            return None;
        }
        let id = guard.callbacks.insert(Box::new(callback));
        Some(id)
    }

    /// Unregisters a previously registered disposal callback by ID.
    pub fn remove_disposer(&self, id: u64) {
        remove_disposer_from_inner(&self.inner, id);
    }

    /// Disposes this scope and runs all registered cleanup callbacks in reverse order.
    pub fn dispose(&self) {
        let (callbacks, parent) = {
            let mut guard = lock(&self.inner);
            if guard.disposed {
                return;
            }
            guard.disposed = true;
            self.disposed.store(true, Ordering::Release);
            (std::mem::take(&mut guard.callbacks), guard.parent.take())
        };
        #[cfg(not(target_arch = "wasm32"))]
        self.notify.notify_waiters();
        if let Some((parent_inner, parent_id)) = parent
            && let Some(parent_inner) = parent_inner.upgrade()
        {
            remove_disposer_from_inner(&parent_inner, parent_id);
        }
        callbacks.run_all_lifo();
    }

    #[cfg(test)]
    fn disposer_count(&self) -> usize {
        lock(&self.inner).callbacks.occupied_len()
    }

    #[cfg(test)]
    fn slab_slot_count(&self) -> usize {
        lock(&self.inner).callbacks.slot_count()
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::collections::{HashMap, VecDeque};
    use std::future::{Future, poll_fn};
    use std::pin::pin;
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::task::Poll;
    use std::time::{Duration, SystemTime};

    use tokio::sync::{Notify, oneshot};
    use tokio::task::AbortHandle;
    use tokio::time::Instant;

    use crate::cron::{CronSchedule, system_time_to_unix_millis};
    use crate::lock::lock;
    use crate::{
        CancellationScope, ConflictPolicy, NamedTimerError, NamedTimerInfo, NamedTimerKind,
        TimerError,
    };

    const NO_NEXT_RUN: i64 = i64::MIN;

    fn current_utc_ms() -> i64 {
        system_time_to_unix_millis(SystemTime::now()).unwrap_or(0)
    }

    fn read_next_run(atom: &AtomicI64) -> Option<i64> {
        match atom.load(Ordering::Acquire) {
            NO_NEXT_RUN => None,
            ms => Some(ms),
        }
    }

    fn duration_to_ms_u64(delay: Duration) -> u64 {
        u64::try_from(delay.as_millis()).unwrap_or(u64::MAX)
    }

    fn add_delay_utc_ms(base_utc_ms: i64, delay: Duration) -> Option<i64> {
        let delta = i64::try_from(delay.as_millis()).ok()?;
        base_utc_ms.checked_add(delta)
    }

    struct NamedTimerEntry {
        generation: u64,
        kind: NamedTimerKind,
        next_run_utc_ms: Arc<AtomicI64>,
        abort: Option<AbortHandle>,
        disposer_id: Option<u64>,
    }

    #[derive(Default)]
    struct NamedTimerRegistry {
        next_generation: u64,
        entries: HashMap<String, NamedTimerEntry>,
    }

    fn cleanup_named_entry(scope: &CancellationScope, entry: NamedTimerEntry) {
        if let Some(abort) = entry.abort {
            abort.abort();
        }
        if let Some(id) = entry.disposer_id {
            scope.remove_disposer(id);
        }
    }

    fn spawn_cron_task<F>(
        scope: CancellationScope,
        schedule: CronSchedule,
        start_utc_ms: i64,
        next_run_atom: Option<Arc<AtomicI64>>,
        callback: F,
    ) -> AbortHandle
    where
        F: Fn() + Send + Sync + 'static,
    {
        let cb = Arc::new(callback);
        let mut anchor_instant = Instant::now();
        let join = tokio::spawn(async move {
            let Some(mut next_run_ms) = schedule.next_utc_millis_after(start_utc_ms) else {
                if let Some(ref atom) = next_run_atom {
                    atom.store(NO_NEXT_RUN, Ordering::Release);
                }
                return;
            };
            let mut virtual_base_ms = start_utc_ms;

            loop {
                let wall_ms = current_utc_ms();
                let now_ms = if wall_ms > virtual_base_ms {
                    anchor_instant = Instant::now();
                    wall_ms
                } else {
                    virtual_base_ms
                };
                if now_ms < next_run_ms {
                    let wait_ms = (next_run_ms - now_ms) as u64;
                    let deadline = anchor_instant + Duration::from_millis(wait_ms);
                    tokio::time::sleep_until(deadline).await;
                    anchor_instant = deadline;
                }
                if scope.is_disposed() {
                    break;
                }
                let fired_at_ms = next_run_ms;
                let wall_after = current_utc_ms();
                let advance_base = if wall_after > fired_at_ms {
                    anchor_instant = Instant::now();
                    wall_after
                } else {
                    fired_at_ms
                };
                match schedule.next_utc_millis_after(advance_base) {
                    Some(upcoming) => {
                        next_run_ms = upcoming;
                        virtual_base_ms = advance_base;
                        if let Some(ref atom) = next_run_atom {
                            atom.store(upcoming, Ordering::Release);
                        }
                    }
                    None => {
                        if let Some(ref atom) = next_run_atom {
                            atom.store(NO_NEXT_RUN, Ordering::Release);
                        }
                        cb();
                        break;
                    }
                }
                cb();
            }
        });
        join.abort_handle()
    }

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
            if let Some(f) = lock(&self.dispose_fn).take() {
                f();
            }
        }
    }

    struct TimeoutDisposerState {
        completed: bool,
        disposer_id: Option<u64>,
    }

    /// Scoped timer service backed by `tokio::time` with an O(1) named timer registry.
    #[derive(Clone)]
    pub struct TimerService {
        scope: CancellationScope,
        registry: Arc<Mutex<NamedTimerRegistry>>,
    }

    impl TimerService {
        pub fn new(scope: CancellationScope) -> Self {
            Self {
                scope,
                registry: Arc::new(Mutex::new(NamedTimerRegistry::default())),
            }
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
            let disposer_state = Arc::new(Mutex::new(TimeoutDisposerState {
                completed: false,
                disposer_id: None,
            }));
            let disposer_state_task = Arc::clone(&disposer_state);

            let deadline = Instant::now() + delay;
            let join = tokio::spawn(async move {
                tokio::time::sleep_until(deadline).await;
                let id = {
                    let mut state = lock(&disposer_state_task);
                    state.completed = true;
                    state.disposer_id.take()
                };
                if let Some(id) = id {
                    scope.remove_disposer(id);
                }
                if scope.is_disposed() {
                    return;
                }
                if let Some(f) = lock(&cb_task).take() {
                    f();
                }
            });

            let abort = join.abort_handle();
            let abort_scope = abort.clone();
            let cb_scope = Arc::clone(&cb);
            let id = self.scope.on_dispose(move || {
                abort_scope.abort();
                lock(&cb_scope).take();
            });
            if let Some(id) = id {
                let already_completed = {
                    let mut state = lock(&disposer_state);
                    if state.completed {
                        true
                    } else {
                        state.disposer_id = Some(id);
                        false
                    }
                };
                if already_completed {
                    self.scope.remove_disposer(id);
                }
            }

            let scope_handle = self.scope.clone();
            let disposer_state_handle = Arc::clone(&disposer_state);
            TimerHandle::new(move || {
                abort.abort();
                lock(&cb).take();
                let id = {
                    let mut state = lock(&disposer_state_handle);
                    state.completed = true;
                    state.disposer_id.take()
                };
                if let Some(id) = id {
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

        /// Invoke `callback` repeatedly according to a UTC [`CronSchedule`], returning a
        /// [`TimerHandle`] that cancels it.
        pub fn cron_cb<F>(&self, schedule: &CronSchedule, callback: F) -> TimerHandle
        where
            F: Fn() + Send + Sync + 'static,
        {
            if self.scope.is_disposed() {
                return TimerHandle::new(|| {});
            }

            let start_utc_ms = current_utc_ms();
            let abort = spawn_cron_task(
                self.scope.clone(),
                schedule.clone(),
                start_utc_ms,
                None,
                callback,
            );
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

        /// Register a named recurring UTC cron job in the O(1) registry.
        pub fn named_cron_cb<F>(
            &self,
            name: impl Into<String>,
            schedule: CronSchedule,
            policy: ConflictPolicy,
            callback: F,
        ) -> Result<TimerHandle, NamedTimerError>
        where
            F: Fn() + Send + Sync + 'static,
        {
            let name = name.into();
            let start_utc_ms = current_utc_ms();
            let initial_next_run = schedule.next_utc_millis_after(start_utc_ms);
            let kind = NamedTimerKind::Cron {
                expression: schedule.expression().to_owned(),
            };
            let (generation, next_run_atom) =
                self.reserve_named_slot(name.clone(), kind, initial_next_run, policy)?;

            let abort = spawn_cron_task(
                self.scope.clone(),
                schedule,
                start_utc_ms,
                Some(next_run_atom),
                callback,
            );
            self.finalize_named_slot(name, generation, abort)
        }

        /// Parse `expr` as a [`CronSchedule`] and register a named recurring UTC cron job.
        pub fn named_cron_expr_cb<F>(
            &self,
            name: impl Into<String>,
            expr: &str,
            policy: ConflictPolicy,
            callback: F,
        ) -> Result<TimerHandle, NamedTimerError>
        where
            F: Fn() + Send + Sync + 'static,
        {
            let schedule = CronSchedule::parse(expr)?;
            self.named_cron_cb(name, schedule, policy, callback)
        }

        /// Register a named recurring interval timer in the O(1) registry.
        pub fn named_interval_cb<F>(
            &self,
            name: impl Into<String>,
            delay: Duration,
            policy: ConflictPolicy,
            callback: F,
        ) -> Result<TimerHandle, NamedTimerError>
        where
            F: Fn() + Send + Sync + 'static,
        {
            let name = name.into();
            let delay = normalize_interval_delay(delay);
            let delay_ms = duration_to_ms_u64(delay);
            let start_utc_ms = current_utc_ms();
            let initial_next_run = add_delay_utc_ms(start_utc_ms, delay);
            let kind = NamedTimerKind::Interval { delay_ms };
            let (generation, next_run_atom) =
                self.reserve_named_slot(name.clone(), kind, initial_next_run, policy)?;

            let cb = Arc::new(callback);
            let scope = self.scope.clone();
            let start = Instant::now() + delay;
            let join = tokio::spawn(async move {
                let mut ticker = tokio::time::interval_at(start, delay);
                let mut scheduled_ms = initial_next_run;
                loop {
                    ticker.tick().await;
                    if scope.is_disposed() {
                        break;
                    }
                    let base = scheduled_ms
                        .map(|ms| current_utc_ms().max(ms))
                        .unwrap_or_else(current_utc_ms);
                    scheduled_ms = add_delay_utc_ms(base, delay);
                    next_run_atom.store(scheduled_ms.unwrap_or(NO_NEXT_RUN), Ordering::Release);
                    cb();
                }
            });

            self.finalize_named_slot(name, generation, join.abort_handle())
        }

        /// Register a named one-shot timeout timer in the O(1) registry.
        ///
        /// Once the timeout fires, its registry entry and scope disposer are automatically removed.
        pub fn named_timeout_cb<F>(
            &self,
            name: impl Into<String>,
            delay: Duration,
            policy: ConflictPolicy,
            callback: F,
        ) -> Result<TimerHandle, NamedTimerError>
        where
            F: FnOnce() + Send + 'static,
        {
            let name = name.into();
            let delay_ms = duration_to_ms_u64(delay);
            let initial_next_run = add_delay_utc_ms(current_utc_ms(), delay);
            let kind = NamedTimerKind::Timeout { delay_ms };
            let (generation, _next_run_atom) =
                self.reserve_named_slot(name.clone(), kind, initial_next_run, policy)?;

            let cb = Arc::new(Mutex::new(Some(callback)));
            let scope = self.scope.clone();
            let reg_task = Arc::clone(&self.registry);
            let name_task = name.clone();
            let deadline = Instant::now() + delay;
            let join = tokio::spawn(async move {
                tokio::time::sleep_until(deadline).await;
                let disposer_id = {
                    let mut reg = lock(&reg_task);
                    if let Some(entry) = reg.entries.get(&name_task)
                        && entry.generation == generation
                    {
                        reg.entries.remove(&name_task).and_then(|e| e.disposer_id)
                    } else {
                        None
                    }
                };
                if let Some(id) = disposer_id {
                    scope.remove_disposer(id);
                }
                if scope.is_disposed() {
                    return;
                }
                if let Some(f) = lock(&cb).take() {
                    f();
                }
            });

            self.finalize_named_slot(name, generation, join.abort_handle())
        }

        /// Returns `true` if a named timer with `name` is currently active in O(1) time.
        pub fn has_named_timer(&self, name: &str) -> bool {
            lock(&self.registry).entries.contains_key(name)
        }

        /// Looks up metadata for an active named timer in O(1) time.
        pub fn get_named_timer(&self, name: &str) -> Option<NamedTimerInfo> {
            let reg = lock(&self.registry);
            let entry = reg.entries.get(name)?;
            Some(NamedTimerInfo {
                name: name.to_owned(),
                kind: entry.kind.clone(),
                next_run_utc_ms: read_next_run(&entry.next_run_utc_ms),
            })
        }

        /// Returns the next scheduled UTC execution time (in Unix epoch milliseconds)
        /// for `name` in O(1) time.
        pub fn next_run_utc_ms(&self, name: &str) -> Option<i64> {
            let reg = lock(&self.registry);
            let entry = reg.entries.get(name)?;
            read_next_run(&entry.next_run_utc_ms)
        }

        /// Cancels an active named timer in O(1) time, aborting its task and removing its
        /// scope disposer. Returns `true` if a timer with `name` existed.
        pub fn cancel_named_timer(&self, name: &str) -> bool {
            let removed = lock(&self.registry).entries.remove(name);
            if let Some(entry) = removed {
                cleanup_named_entry(&self.scope, entry);
                true
            } else {
                false
            }
        }

        /// Returns the number of currently active named timers in O(1) time.
        pub fn named_timer_count(&self) -> usize {
            lock(&self.registry).entries.len()
        }

        /// Returns metadata snapshots for all currently active named timers.
        pub fn list_named_timers(&self) -> Vec<NamedTimerInfo> {
            let reg = lock(&self.registry);
            reg.entries
                .iter()
                .map(|(name, entry)| NamedTimerInfo {
                    name: name.clone(),
                    kind: entry.kind.clone(),
                    next_run_utc_ms: read_next_run(&entry.next_run_utc_ms),
                })
                .collect()
        }

        fn reserve_named_slot(
            &self,
            name: String,
            kind: NamedTimerKind,
            initial_next_run_ms: Option<i64>,
            policy: ConflictPolicy,
        ) -> Result<(u64, Arc<AtomicI64>), NamedTimerError> {
            if name.is_empty() {
                return Err(NamedTimerError::EmptyName);
            }
            if self.scope.is_disposed() {
                return Err(NamedTimerError::Disposed);
            }

            let (generation, next_run_atom, old_entry) = {
                let mut reg = lock(&self.registry);
                if self.scope.is_disposed() {
                    return Err(NamedTimerError::Disposed);
                }
                if reg.entries.contains_key(&name) && policy == ConflictPolicy::Reject {
                    return Err(NamedTimerError::AlreadyExists(name));
                }
                reg.next_generation = match reg.next_generation.wrapping_add(1) {
                    0 => 1,
                    next => next,
                };
                let generation = reg.next_generation;
                let next_run_atom =
                    Arc::new(AtomicI64::new(initial_next_run_ms.unwrap_or(NO_NEXT_RUN)));
                let old_entry = reg.entries.insert(
                    name,
                    NamedTimerEntry {
                        generation,
                        kind,
                        next_run_utc_ms: Arc::clone(&next_run_atom),
                        abort: None,
                        disposer_id: None,
                    },
                );
                (generation, next_run_atom, old_entry)
            };

            if let Some(old) = old_entry {
                cleanup_named_entry(&self.scope, old);
            }

            Ok((generation, next_run_atom))
        }

        fn finalize_named_slot(
            &self,
            name: String,
            generation: u64,
            abort: AbortHandle,
        ) -> Result<TimerHandle, NamedTimerError> {
            let reg_dispose = Arc::clone(&self.registry);
            let name_dispose = name.clone();
            let abort_dispose = abort.clone();
            let disposer_id = self.scope.on_dispose(move || {
                abort_dispose.abort();
                let mut reg = lock(&reg_dispose);
                if let Some(entry) = reg.entries.get(&name_dispose)
                    && entry.generation == generation
                {
                    reg.entries.remove(&name_dispose);
                }
            });

            let Some(disposer_id) = disposer_id else {
                let mut reg = lock(&self.registry);
                if let Some(entry) = reg.entries.get(&name)
                    && entry.generation == generation
                {
                    reg.entries.remove(&name);
                }
                drop(reg);
                abort.abort();
                return Err(NamedTimerError::Disposed);
            };

            let still_active = {
                let mut reg = lock(&self.registry);
                if let Some(entry) = reg.entries.get_mut(&name)
                    && entry.generation == generation
                {
                    entry.abort = Some(abort.clone());
                    entry.disposer_id = Some(disposer_id);
                    true
                } else {
                    false
                }
            };

            if !still_active {
                abort.abort();
                self.scope.remove_disposer(disposer_id);
                return Ok(TimerHandle::new(|| {}));
            }

            let reg_handle = Arc::clone(&self.registry);
            let scope_handle = self.scope.clone();
            Ok(TimerHandle::new(move || {
                let removed = {
                    let mut reg = lock(&reg_handle);
                    if let Some(entry) = reg.entries.get(&name)
                        && entry.generation == generation
                    {
                        reg.entries.remove(&name)
                    } else {
                        None
                    }
                };
                if let Some(entry) = removed {
                    cleanup_named_entry(&scope_handle, entry);
                }
            }))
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
                        let mut guard = lock(&state_task);
                        if guard.done.is_some() {
                            break;
                        }
                        while let Some(tx) = guard.waiters.pop_front() {
                            if tx.send(Ok(Some(()))).is_ok() {
                                break;
                            }
                        }
                    }
                });

                let abort = join.abort_handle();
                lock(&state).abort = Some(abort.clone());

                let state_dispose = Arc::clone(&state);
                let disposer_id = scope.on_dispose(move || {
                    abort.abort();
                    let waiters = {
                        let mut guard = lock(&state_dispose);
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
                lock(&state).disposer_id = disposer_id;
            }

            Self { scope, state }
        }

        /// Awaits the next tick (`Ok(Some(()))`), stream completion (`Ok(None)`), or error.
        pub async fn next(&self) -> Result<Option<()>, TimerError> {
            let rx = {
                let mut guard = lock(&self.state);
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
                let mut guard = lock(&self.state);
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
                let mut guard = lock(&self.state);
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

    #[derive(Clone, Copy)]
    enum ScheduleKind {
        Throttle { delay: Duration, no_trailing: bool },
        Debounce { delay: Duration },
    }

    struct ScheduledInner<A> {
        disposed: bool,
        pending_args: Option<A>,
        pending_deadline: Option<Instant>,
        update_last_call: bool,
        worker_started: bool,
        last_call: Option<Instant>,
        generation: u64,
        disposer_id: Option<u64>,
    }

    struct WorkerExitGuard<A> {
        inner: Arc<Mutex<ScheduledInner<A>>>,
    }

    impl<A> Drop for WorkerExitGuard<A> {
        fn drop(&mut self) {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.worker_started = false;
        }
    }

    /// Throttled or debounced callable handle with automatic scope cleanup and manual `dispose()`.
    pub struct Scheduled<A: Send + 'static> {
        scope: CancellationScope,
        kind: ScheduleKind,
        callback: Arc<dyn Fn(A) + Send + Sync>,
        inner: Arc<Mutex<ScheduledInner<A>>>,
        disposed: Arc<AtomicBool>,
        notify: Arc<Notify>,
    }

    impl<A: Send + 'static> Clone for Scheduled<A> {
        fn clone(&self) -> Self {
            Self {
                scope: self.scope.clone(),
                kind: self.kind,
                callback: Arc::clone(&self.callback),
                inner: Arc::clone(&self.inner),
                disposed: Arc::clone(&self.disposed),
                notify: Arc::clone(&self.notify),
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
            let initially_disposed = scope.is_disposed();
            let disposed = Arc::new(AtomicBool::new(initially_disposed));
            let notify = Arc::new(Notify::new());
            let inner = Arc::new(Mutex::new(ScheduledInner {
                disposed: initially_disposed,
                pending_args: None,
                pending_deadline: None,
                update_last_call: false,
                worker_started: false,
                last_call: None,
                generation: 0,
                disposer_id: None,
            }));

            let inner_dispose = Arc::clone(&inner);
            let disposed_flag = Arc::clone(&disposed);
            let notify_dispose = Arc::clone(&notify);
            let disposer_id = scope.on_dispose(move || {
                let dropped_args = {
                    let mut guard = lock(&inner_dispose);
                    guard.disposed = true;
                    disposed_flag.store(true, Ordering::Release);
                    guard.generation = guard.generation.wrapping_add(1);
                    guard.pending_deadline = None;
                    guard.pending_args.take()
                };
                notify_dispose.notify_one();
                drop(dropped_args);
            });
            if let Some(id) = disposer_id {
                let mut guard = lock(&inner);
                if !guard.disposed {
                    guard.disposer_id = Some(id);
                }
            }

            Self {
                scope,
                kind,
                callback,
                inner,
                disposed,
                notify,
            }
        }

        /// Invokes the throttled or debounced wrapper with `args`.
        pub fn call(&self, args: A) {
            if self.disposed.load(Ordering::Acquire) || self.scope.is_disposed() {
                return;
            }

            let mut invoke_now: Option<A> = None;
            let mut replaced_args: Option<A> = None;
            let mut should_spawn = false;
            let mut should_notify = false;

            {
                let mut guard = lock(&self.inner);
                if guard.disposed || self.scope.is_disposed() {
                    replaced_args = Some(args);
                } else {
                    match self.kind {
                        ScheduleKind::Throttle { delay, no_trailing } => {
                            let now = Instant::now();
                            let should_run_now = match guard.last_call {
                                None => true,
                                Some(last) => now.saturating_duration_since(last) >= delay,
                            };
                            if should_run_now {
                                guard.last_call = Some(now);
                                if guard.pending_deadline.is_some() {
                                    guard.generation = guard.generation.wrapping_add(1);
                                    guard.pending_deadline = None;
                                    replaced_args = guard.pending_args.take();
                                    should_notify = guard.worker_started;
                                }
                                invoke_now = Some(args);
                            } else if !no_trailing {
                                let elapsed =
                                    now.saturating_duration_since(guard.last_call.unwrap());
                                let remaining = delay.saturating_sub(elapsed);
                                guard.generation = guard.generation.wrapping_add(1);
                                replaced_args = guard.pending_args.replace(args);
                                guard.pending_deadline = Some(now + remaining);
                                guard.update_last_call = true;
                                if !guard.worker_started {
                                    guard.worker_started = true;
                                    should_spawn = true;
                                } else {
                                    should_notify = true;
                                }
                            } else {
                                replaced_args = Some(args);
                            }
                        }
                        ScheduleKind::Debounce { delay } => {
                            let now = Instant::now();
                            guard.generation = guard.generation.wrapping_add(1);
                            replaced_args = guard.pending_args.replace(args);
                            guard.pending_deadline = Some(now + delay);
                            guard.update_last_call = false;
                            if !guard.worker_started {
                                guard.worker_started = true;
                                should_spawn = true;
                            } else {
                                should_notify = true;
                            }
                        }
                    }
                }
            }

            // Drop any replaced or discarded args outside the lock to prevent re-entrant Drop deadlocks.
            drop(replaced_args);

            if should_spawn {
                self.spawn_worker();
            } else if should_notify {
                self.notify.notify_one();
            }

            if let Some(args) = invoke_now {
                // Lock is released before invoking callback so re-entrant `call()`
                // can schedule a trailing timer without deadlock or losing its handle.
                (self.callback)(args);
            }
        }

        fn spawn_worker(&self) {
            let inner = Arc::clone(&self.inner);
            let scope = self.scope.clone();
            let disposed = Arc::clone(&self.disposed);
            let notify = Arc::clone(&self.notify);
            let callback = Arc::clone(&self.callback);

            tokio::spawn(async move {
                let _exit_guard = WorkerExitGuard {
                    inner: Arc::clone(&inner),
                };
                let mut sleep = pin!(tokio::time::sleep_until(Instant::now()));

                loop {
                    let mut notified = pin!(notify.notified());
                    notified.as_mut().enable();

                    if disposed.load(Ordering::Acquire) || scope.is_disposed() {
                        return;
                    }

                    let target = {
                        let guard = lock(&inner);
                        if guard.disposed || scope.is_disposed() {
                            return;
                        }
                        guard
                            .pending_deadline
                            .map(|deadline| (deadline, guard.generation))
                    };

                    let Some((deadline, expected_gen)) = target else {
                        notified.await;
                        continue;
                    };

                    sleep.as_mut().reset(deadline);

                    let fired = poll_fn(|cx| {
                        if notified.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(false);
                        }
                        if sleep.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(true);
                        }
                        Poll::Pending
                    })
                    .await;

                    if !fired {
                        continue;
                    }

                    let args_to_run = {
                        let mut guard = lock(&inner);
                        if guard.disposed || scope.is_disposed() {
                            return;
                        }
                        if guard.generation != expected_gen {
                            continue;
                        }
                        guard.pending_deadline = None;
                        if guard.update_last_call {
                            guard.last_call = Some(Instant::now());
                        }
                        guard.pending_args.take()
                    };

                    if let Some(args) = args_to_run {
                        callback(args);
                    }
                }
            });
        }

        /// Cancels any pending invocation and prevents future invocations.
        pub fn dispose(&self) {
            let (disposer_id, dropped_args) = {
                let mut guard = lock(&self.inner);
                guard.disposed = true;
                self.disposed.store(true, Ordering::Release);
                guard.generation = guard.generation.wrapping_add(1);
                guard.pending_deadline = None;
                (guard.disposer_id.take(), guard.pending_args.take())
            };
            self.notify.notify_one();
            if let Some(id) = disposer_id {
                self.scope.remove_disposer(id);
            }
            drop(dropped_args);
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
            lock(&state).waiters.push_back(tx);

            drop(TickerDropGuard {
                state: Arc::clone(&state),
            });

            assert_eq!(rx.await.unwrap(), Err(TimerError::Disposed));
            assert!(matches!(
                lock(&state).done,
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
            lock(&state).waiters.push_back(tx);

            let state_poison = Arc::clone(&state);
            let _ = std::panic::catch_unwind(move || {
                let _guard = lock(&state_poison);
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

            assert!(matches!(lock(&state).done, Some(StreamDone::Returned)));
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
                        lock(&ord).push(i);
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
            assert_eq!(*lock(&order), vec![6, 3, 2]);
        }

        #[test]
        fn disposer_slab_reuses_slots_with_generation_tags_and_preserves_lifo() {
            let scope = CancellationScope::new();
            let order = Arc::new(Mutex::new(Vec::<usize>::new()));

            let mut ids = Vec::new();
            for i in 1..=5 {
                let ord = Arc::clone(&order);
                ids.push(
                    scope
                        .on_dispose(move || {
                            lock(&ord).push(i);
                        })
                        .unwrap(),
                );
            }

            // Remove head (#1), middle (#3), and tail (#5).
            scope.remove_disposer(ids[0]);
            scope.remove_disposer(ids[2]);
            scope.remove_disposer(ids[4]);

            // Duplicate removals and invalid ID 0 are safe no-ops.
            scope.remove_disposer(ids[0]);
            scope.remove_disposer(0);

            // Register new callbacks that reuse the freed slab slots.
            let mut reused_ids = Vec::new();
            for i in 6..=8 {
                let ord = Arc::clone(&order);
                reused_ids.push(
                    scope
                        .on_dispose(move || {
                            lock(&ord).push(i);
                        })
                        .unwrap(),
                );
            }

            // Removing stale IDs from freed slots must NOT remove the newly registered callbacks.
            scope.remove_disposer(ids[0]);
            scope.remove_disposer(ids[2]);
            scope.remove_disposer(ids[4]);

            // Remove one of the reused callbacks (#7).
            scope.remove_disposer(reused_ids[1]);

            // Remaining callbacks (#2, #4, #6, #8) must run in strict LIFO order: 8, 6, 4, 2.
            scope.dispose();
            assert!(scope.is_disposed());
            assert_eq!(*lock(&order), vec![8, 6, 4, 2]);
        }

        #[tokio::test(start_paused = true)]
        async fn scheduled_worker_is_lazy_and_exits_promptly_on_dispose() {
            let scope = CancellationScope::new();
            let timer = TimerService::new(scope.clone());

            // Unused debounce and no_trailing throttle spawn zero workers.
            let unused_debounce = timer.debounce(Duration::from_millis(100), |_: usize| {});
            assert!(!lock(&unused_debounce.inner).worker_started);

            let no_trailing = timer.throttle(Duration::from_millis(100), true, |_: usize| {});
            no_trailing.call(1);
            no_trailing.call(2);
            assert!(!lock(&no_trailing.inner).worker_started);

            // First debounce call spawns the persistent worker.
            let fired = Arc::new(Mutex::new(Vec::<usize>::new()));
            let f = Arc::clone(&fired);
            let debounced = timer.debounce(Duration::from_millis(100), move |v| {
                lock(&f).push(v);
            });
            assert!(!lock(&debounced.inner).worker_started);
            debounced.call(1);
            assert!(lock(&debounced.inner).worker_started);
            tokio::task::yield_now().await;

            // Disposing wakes the worker so it exits promptly and clears worker_started via Drop guard.
            debounced.dispose();
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            assert!(!lock(&debounced.inner).worker_started);
            assert!(lock(&fired).is_empty());

            // Scope disposal also exits a running worker promptly.
            let child = scope.child();
            let child_timer = TimerService::new(child.clone());
            let debounced2 = child_timer.debounce(Duration::from_millis(100), |_: usize| {});
            debounced2.call(42);
            assert!(lock(&debounced2.inner).worker_started);
            tokio::task::yield_now().await;
            child.dispose();
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            assert!(!lock(&debounced2.inner).worker_started);
        }

        #[tokio::test]
        async fn zero_delay_timeout_cb_leaves_zero_stale_disposers() {
            use std::sync::atomic::AtomicUsize;

            const ITERATIONS: usize = 10_000;
            let scope = CancellationScope::new();
            let timer = TimerService::new(scope.clone());
            let fired = Arc::new(AtomicUsize::new(0));
            let all_done = Arc::new(Notify::new());

            for _ in 0..ITERATIONS {
                let f = Arc::clone(&fired);
                let done = Arc::clone(&all_done);
                timer.timeout_cb(Duration::ZERO, move || {
                    if f.fetch_add(1, Ordering::AcqRel) + 1 == ITERATIONS {
                        done.notify_one();
                    }
                });
            }

            while fired.load(Ordering::Acquire) < ITERATIONS {
                all_done.notified().await;
            }
            tokio::task::yield_now().await;

            assert_eq!(fired.load(Ordering::Acquire), ITERATIONS);
            assert_eq!(scope.disposer_count(), 0);
        }

        #[tokio::test]
        async fn concurrent_zero_delay_timeout_cb_completions_leave_zero_stale_disposers() {
            use std::sync::atomic::AtomicUsize;

            const ITERATIONS: usize = 2_000;
            let scope = CancellationScope::new();
            let timer = TimerService::new(scope.clone());
            let fired = Arc::new(AtomicUsize::new(0));
            let all_done = Arc::new(Notify::new());

            // Schedule zero-delay timeouts from a separate OS thread while this runtime
            // thread polls and completes spawned tasks concurrently, exercising the race
            // between task completion and `on_dispose` registration.
            let handle = tokio::runtime::Handle::current();
            let producer_timer = timer.clone();
            let producer_fired = Arc::clone(&fired);
            let producer_done = Arc::clone(&all_done);
            let producer = std::thread::spawn(move || {
                let _guard = handle.enter();
                for _ in 0..ITERATIONS {
                    let f = Arc::clone(&producer_fired);
                    let done = Arc::clone(&producer_done);
                    producer_timer.timeout_cb(Duration::ZERO, move || {
                        if f.fetch_add(1, Ordering::AcqRel) + 1 == ITERATIONS {
                            done.notify_one();
                        }
                    });
                }
            });

            tokio::time::timeout(Duration::from_secs(10), async {
                while fired.load(Ordering::Acquire) < ITERATIONS {
                    all_done.notified().await;
                }
            })
            .await
            .expect("all concurrent zero-delay timeouts should complete");

            producer.join().unwrap();
            tokio::task::yield_now().await;

            assert_eq!(fired.load(Ordering::Acquire), ITERATIONS);
            assert_eq!(scope.disposer_count(), 0);
        }

        #[tokio::test(start_paused = true)]
        async fn named_timer_replace_cancel_and_oneshot_leave_zero_leaked_disposers() {
            let scope = CancellationScope::new();
            let timer = TimerService::new(scope.clone());

            // Register and replace 200 times under the same name.
            for _ in 0..200 {
                timer
                    .named_interval_cb(
                        "hot-reload",
                        Duration::from_secs(60),
                        ConflictPolicy::Replace,
                        || {},
                    )
                    .unwrap();
                assert_eq!(scope.disposer_count(), 1);
                assert_eq!(timer.named_timer_count(), 1);
            }

            // Cancel by name removes disposer and entry in O(1).
            assert!(timer.cancel_named_timer("hot-reload"));
            assert_eq!(scope.disposer_count(), 0);
            assert_eq!(timer.named_timer_count(), 0);
            assert!(
                scope.slab_slot_count() <= 2,
                "disposer slab should reuse slots (got {})",
                scope.slab_slot_count()
            );

            // One-shot named timeout auto-cleans both registry entry and scope disposer.
            let done = Arc::new(Notify::new());
            let done_cb = Arc::clone(&done);
            timer
                .named_timeout_cb(
                    "oneshot",
                    Duration::from_millis(50),
                    ConflictPolicy::Reject,
                    move || {
                        done_cb.notify_one();
                    },
                )
                .unwrap();
            assert_eq!(scope.disposer_count(), 1);
            tokio::time::advance(Duration::from_millis(50)).await;
            done.notified().await;
            assert_eq!(scope.disposer_count(), 0);
            assert_eq!(timer.named_timer_count(), 0);

            // Scope disposal clears all active named timers and disposers.
            timer
                .named_cron_expr_cb("daily", "@daily", ConflictPolicy::Reject, || {})
                .unwrap();
            timer
                .named_interval_cb(
                    "poll",
                    Duration::from_secs(5),
                    ConflictPolicy::Reject,
                    || {},
                )
                .unwrap();
            assert_eq!(scope.disposer_count(), 2);
            assert_eq!(timer.named_timer_count(), 2);

            scope.dispose();
            assert_eq!(scope.disposer_count(), 0);
            assert_eq!(timer.named_timer_count(), 0);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{IntervalStream, Scheduled, TimerHandle, TimerService};

#[cfg(test)]
mod scope_tests {
    use super::*;

    #[test]
    fn disposing_short_lived_child_scopes_leaves_zero_leaked_parent_callbacks() {
        let parent = CancellationScope::new();

        for _ in 0..2_000 {
            let child = parent.child();
            assert_eq!(parent.disposer_count(), 1);
            child.dispose();
            assert!(child.is_disposed());
            assert_eq!(parent.disposer_count(), 0);
        }

        assert_eq!(parent.disposer_count(), 0);
        assert!(
            parent.slab_slot_count() <= 1,
            "parent DisposerSlab should reuse freed slot instead of growing unboundedly (got {})",
            parent.slab_slot_count()
        );
    }

    #[test]
    fn parent_disposal_cascades_to_live_children_in_lifo_and_child_after_parent_is_noop() {
        let parent = CancellationScope::new();
        let order = Arc::new(Mutex::new(Vec::<usize>::new()));

        let c1 = parent.child();
        let c2 = parent.child();
        let c3 = parent.child();
        let c4 = parent.child();

        for (idx, child) in [(1, &c1), (2, &c2), (3, &c3), (4, &c4)] {
            let ord = Arc::clone(&order);
            child.on_dispose(move || {
                lock(&ord).push(idx);
            });
        }
        assert_eq!(parent.disposer_count(), 4);

        // Dispose child #2 early; it unregisters from parent in O(1).
        c2.dispose();
        assert_eq!(parent.disposer_count(), 3);
        assert_eq!(*lock(&order), vec![2]);

        // Parent disposal cascades to live children (#4, #3, #1) in strict LIFO order.
        parent.dispose();
        assert!(parent.is_disposed());
        assert!(c1.is_disposed());
        assert!(c3.is_disposed());
        assert!(c4.is_disposed());
        assert_eq!(parent.disposer_count(), 0);
        assert_eq!(*lock(&order), vec![2, 4, 3, 1]);

        // Disposing children after their parent is a safe no-op.
        c1.dispose();
        c2.dispose();
        c3.dispose();
        c4.dispose();
        assert_eq!(*lock(&order), vec![2, 4, 3, 1]);
    }

    #[test]
    fn child_of_already_disposed_parent_is_disposed_without_leaking() {
        let parent = CancellationScope::new();
        parent.dispose();

        let child = parent.child();
        assert!(child.is_disposed());
        assert_eq!(parent.disposer_count(), 0);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn concurrent_parent_and_child_disposal_never_deadlocks() {
        for _ in 0..200 {
            let parent = CancellationScope::new();
            let child = parent.child();
            let barrier = Arc::new(std::sync::Barrier::new(2));

            let b = Arc::clone(&barrier);
            let p = parent.clone();
            let t1 = std::thread::spawn(move || {
                b.wait();
                p.dispose();
            });

            barrier.wait();
            child.dispose();
            t1.join().unwrap();

            assert!(parent.is_disposed());
            assert!(child.is_disposed());
            assert_eq!(parent.disposer_count(), 0);
        }
    }
}
