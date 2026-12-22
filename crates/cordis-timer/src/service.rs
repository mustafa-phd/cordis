use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, SystemTime};

use cordis_core::lock::lock;
use cordis_core::{Context, Scoped, Service};
use tokio::sync::{Notify, oneshot};
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::cron::{CronSchedule, system_time_to_unix_millis};
use crate::interval::IntervalStream;
use crate::registry::{NamedTimerMetrics, NamedTimerRegistry};
use crate::scheduled::Scheduled;
use crate::scope::{DisposeCallback, TimerScope, TimerSubscription};
use crate::{OverlapPolicy, TimerError};

pub(crate) const NO_NEXT_RUN: i64 = i64::MIN;
pub const WALL_CLOCK_RESYNC_THRESHOLD_MS: i64 = 1_000;

/// Computes the current cron virtual timestamp in O(1) from monotonic elapsed time,
/// re-anchoring to wall-clock `wall_ms` only when `wall_ms` jumps forward past
/// `virtual_now_ms + WALL_CLOCK_RESYNC_THRESHOLD_MS`.
#[inline]
pub fn resolve_cron_now_ms(
    anchor_instant: &mut Instant,
    virtual_base_ms: &mut i64,
    now_instant: Instant,
    wall_ms: i64,
) -> i64 {
    let elapsed_ms = i64::try_from(
        now_instant
            .saturating_duration_since(*anchor_instant)
            .as_millis(),
    )
    .unwrap_or(i64::MAX);
    let virtual_now_ms = virtual_base_ms.saturating_add(elapsed_ms);
    if wall_ms > virtual_now_ms.saturating_add(WALL_CLOCK_RESYNC_THRESHOLD_MS) {
        *anchor_instant = now_instant;
        *virtual_base_ms = wall_ms;
        wall_ms
    } else {
        virtual_now_ms
    }
}

pub(crate) fn current_utc_ms() -> i64 {
    system_time_to_unix_millis(SystemTime::now()).unwrap_or(0)
}

/// RAII guard that releases an `AtomicBool` in-flight flag on normal completion, panic, or abort.
pub struct InFlightGuard {
    in_flight: Arc<AtomicBool>,
}

impl InFlightGuard {
    #[inline]
    pub fn try_acquire(in_flight: &Arc<AtomicBool>) -> Option<Self> {
        in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self {
                in_flight: Arc::clone(in_flight),
            })
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.in_flight.store(false, Ordering::Release);
    }
}

/// Lock-free O(1) tracker for in-flight async timer executions with async drain notification.
#[derive(Default)]
pub(crate) struct InFlightTracker {
    active: AtomicUsize,
    closed: AtomicBool,
    drained: Notify,
}

/// RAII guard that decrements an [`InFlightTracker`] on normal completion, panic unwind, or task
/// abort, notifying all drain waiters when the active count transitions back to zero.
pub(crate) struct InFlightTrackerGuard {
    tracker: Arc<InFlightTracker>,
}

impl InFlightTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Acquires an in-flight guard in O(1) time before spawning a task.
    #[inline]
    pub(crate) fn acquire(self: &Arc<Self>) -> InFlightTrackerGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        InFlightTrackerGuard {
            tracker: Arc::clone(self),
        }
    }

    /// Acquires an in-flight guard if this tracker has not been closed by timer disposal.
    #[inline]
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<InFlightTrackerGuard> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        self.active.fetch_add(1, Ordering::SeqCst);
        let guard = InFlightTrackerGuard {
            tracker: Arc::clone(self),
        };
        if self.closed.load(Ordering::SeqCst) {
            drop(guard);
            return None;
        }
        Some(guard)
    }

    /// Marks this tracker closed so no new executions can be acquired after disposal.
    #[inline]
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    /// Waits until all in-flight executions tracked by this instance have completed.
    ///
    /// Returns immediately in O(1) time when zero executions are active. Registers and enables
    /// [`Notify::notified`] before checking `active == 0` so fast-completing jobs cannot cause
    /// lost wakeups.
    pub(crate) async fn wait(&self) {
        if self.active.load(Ordering::Acquire) == 0 {
            return;
        }
        loop {
            let mut notified = pin!(self.drained.notified());
            notified.as_mut().enable();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }

    /// Waits up to `timeout` for all in-flight executions to complete, returning
    /// `Err(TimerError::Timeout)` if the deadline elapses while jobs remain active.
    pub(crate) async fn wait_timeout(&self, timeout: Duration) -> Result<(), TimerError> {
        if self.active.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        tokio::time::timeout(timeout, self.wait())
            .await
            .map_err(|_| TimerError::Timeout)
    }
}

impl Drop for InFlightTrackerGuard {
    fn drop(&mut self) {
        if self.tracker.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.drained.notify_waiters();
        }
    }
}

/// Wraps an async callback into an O(1) synchronous dispatcher that spawns each execution on
/// `tokio`, enforcing [`OverlapPolicy::Skip`] with an atomic RAII drop guard, tracking in-flight
/// executions on both per-timer and service-wide [`InFlightTracker`]s, and optionally updating
/// lock-free [`NamedTimerMetrics`].
pub(crate) fn make_async_dispatcher<F, Fut>(
    callback: F,
    overlap: OverlapPolicy,
    metrics: Option<Arc<NamedTimerMetrics>>,
    timer_tracker: Arc<InFlightTracker>,
    service_tracker: Arc<InFlightTracker>,
) -> impl Fn() + Send + Sync + 'static
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let cb = Arc::new(callback);
    let in_flight = match overlap {
        OverlapPolicy::Allow => None,
        OverlapPolicy::Skip => Some(Arc::new(AtomicBool::new(false))),
    };
    move || {
        let overlap_guard = if let Some(ref flag) = in_flight {
            let Some(guard) = InFlightGuard::try_acquire(flag) else {
                if let Some(ref m) = metrics {
                    m.record_skip();
                }
                return;
            };
            Some(guard)
        } else {
            None
        };
        let Some(timer_guard) = timer_tracker.try_acquire() else {
            return;
        };
        let service_guard = service_tracker.acquire();
        let active_guard = metrics.as_ref().map(NamedTimerMetrics::start_run);
        let cb = Arc::clone(&cb);
        tokio::spawn(async move {
            let _service_guard = service_guard;
            let _timer_guard = timer_guard;
            let _overlap_guard = overlap_guard;
            let _active_guard = active_guard;
            cb().await;
        });
    }
}

pub(crate) fn spawn_cron_task<F>(
    scope: TimerScope,
    schedule: CronSchedule,
    start_utc_ms: i64,
    next_run_atom: Option<Arc<AtomicI64>>,
    paused: Arc<AtomicBool>,
    sub_state: Option<Arc<Mutex<TaskSubscriptionState>>>,
    callback: F,
) -> AbortHandle
where
    F: Fn() + Send + Sync + 'static,
{
    let sub_guard = sub_state.map(TaskSubscriptionGuard::new);
    let cb = Arc::new(callback);
    let mut anchor_instant = Instant::now();
    let join = tokio::spawn(async move {
        let _sub_guard = sub_guard;
        let Some(mut next_run_ms) = schedule.next_utc_millis_after(start_utc_ms) else {
            if let Some(ref atom) = next_run_atom {
                atom.store(NO_NEXT_RUN, Ordering::Release);
            }
            return;
        };
        let mut virtual_base_ms = start_utc_ms;

        loop {
            let now_ms = resolve_cron_now_ms(
                &mut anchor_instant,
                &mut virtual_base_ms,
                Instant::now(),
                current_utc_ms(),
            );
            if now_ms < next_run_ms {
                let offset_ms =
                    u64::try_from(next_run_ms.saturating_sub(virtual_base_ms)).unwrap_or(0);
                let deadline = anchor_instant + Duration::from_millis(offset_ms);
                tokio::time::sleep_until(deadline).await;
            }
            if scope.is_disposed() {
                break;
            }
            let fired_at_ms = next_run_ms;
            let after_ms = resolve_cron_now_ms(
                &mut anchor_instant,
                &mut virtual_base_ms,
                Instant::now(),
                current_utc_ms(),
            );
            let advance_base = fired_at_ms.max(after_ms);
            match schedule.next_utc_millis_after(advance_base) {
                Some(upcoming) => {
                    next_run_ms = upcoming;
                    if let Some(ref atom) = next_run_atom {
                        atom.store(upcoming, Ordering::Release);
                    }
                }
                None => {
                    if let Some(ref atom) = next_run_atom {
                        atom.store(NO_NEXT_RUN, Ordering::Release);
                    }
                    if !paused.load(Ordering::Acquire) {
                        cb();
                    }
                    break;
                }
            }
            if !paused.load(Ordering::Acquire) {
                cb();
            }
        }
    });
    join.abort_handle()
}

pub fn normalize_interval_delay(delay: Duration) -> Duration {
    if delay.is_zero() {
        Duration::from_millis(1)
    } else {
        delay
    }
}

/// Control and disposer handle returned by callback-based and async timers.
#[derive(Clone)]
pub struct TimerHandle {
    dispose_fn: Arc<Mutex<Option<DisposeCallback>>>,
    paused: Arc<AtomicBool>,
    in_flight: Arc<InFlightTracker>,
}

impl TimerHandle {
    pub(crate) fn new<F: FnOnce() + Send + 'static>(f: F) -> Self {
        Self::with_pause(Arc::new(AtomicBool::new(false)), f)
    }

    pub(crate) fn with_pause<F: FnOnce() + Send + 'static>(paused: Arc<AtomicBool>, f: F) -> Self {
        Self::with_pause_and_tracker(paused, Arc::new(InFlightTracker::new()), f)
    }

    pub(crate) fn with_pause_and_tracker<F: FnOnce() + Send + 'static>(
        paused: Arc<AtomicBool>,
        in_flight: Arc<InFlightTracker>,
        f: F,
    ) -> Self {
        Self {
            dispose_fn: Arc::new(Mutex::new(Some(Box::new(f)))),
            paused,
            in_flight,
        }
    }

    /// Cancels the timer immediately (idempotent).
    pub fn dispose(&self) {
        self.in_flight.close();
        if let Some(f) = lock(&self.dispose_fn).take() {
            f();
        }
    }

    /// Cancels the timer immediately (idempotent) and waits until all in-flight async executions
    /// spawned by this timer have completed.
    ///
    /// Returns immediately in O(1) time when zero executions are active.
    pub async fn dispose_and_wait(&self) {
        self.dispose();
        self.in_flight.wait().await;
    }

    /// Cancels the timer immediately (idempotent) and waits up to `timeout` for all in-flight
    /// async executions spawned by this timer to complete.
    ///
    /// Returns `Err(TimerError::Timeout)` if `timeout` elapses while executions remain active.
    pub async fn dispose_and_wait_timeout(&self, timeout: Duration) -> Result<(), TimerError> {
        self.dispose();
        self.in_flight.wait_timeout(timeout).await
    }

    /// Temporarily suppresses timer firing in O(1) time without disposing the timer.
    #[inline]
    pub fn pause(&self) {
        self.paused.store(true, Ordering::Release);
    }

    /// Resumes timer firing on subsequent ticks in O(1) time.
    #[inline]
    pub fn resume(&self) {
        self.paused.store(false, Ordering::Release);
    }

    /// Returns `true` if this timer is currently paused.
    #[inline]
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }
}

struct ActiveAnonymousTimer {
    abort: AbortHandle,
    in_flight: Arc<InFlightTracker>,
    sub_state: Arc<Mutex<TaskSubscriptionState>>,
}

#[derive(Default)]
struct ActiveAnonymousTimers {
    next_id: u64,
    entries: HashMap<u64, ActiveAnonymousTimer>,
}

impl ActiveAnonymousTimers {
    fn register(
        timers: &Arc<Mutex<Self>>,
        abort: AbortHandle,
        in_flight: Arc<InFlightTracker>,
        sub_state: &Arc<Mutex<TaskSubscriptionState>>,
    ) {
        let id = {
            let mut guard = lock(timers);
            guard.next_id = match guard.next_id.wrapping_add(1) {
                0 => 1,
                next => next,
            };
            let id = guard.next_id;
            guard.entries.insert(
                id,
                ActiveAnonymousTimer {
                    abort,
                    in_flight,
                    sub_state: Arc::clone(sub_state),
                },
            );
            id
        };
        let completed = {
            let mut state = lock(sub_state);
            if state.completed {
                true
            } else {
                state.active_registration = Some((Arc::clone(timers), id));
                false
            }
        };
        if completed {
            lock(timers).entries.remove(&id);
        }
    }
}

pub(crate) struct TaskSubscriptionState {
    completed: bool,
    subscription: Option<TimerSubscription>,
    active_registration: Option<(Arc<Mutex<ActiveAnonymousTimers>>, u64)>,
}

impl TaskSubscriptionState {
    fn new_shared() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            completed: false,
            subscription: None,
            active_registration: None,
        }))
    }

    fn attach(state: &Arc<Mutex<Self>>, sub: TimerSubscription) {
        let drop_sub = {
            let mut guard = lock(state);
            if guard.completed {
                Some(sub)
            } else {
                guard.subscription = Some(sub);
                None
            }
        };
        // Drop outside the mutex to avoid re-entrant deadlocks.
        drop(drop_sub);
    }

    fn clear(state: &Arc<Mutex<Self>>) {
        let (sub, active_reg) = {
            let mut guard = lock(state);
            guard.completed = true;
            (guard.subscription.take(), guard.active_registration.take())
        };
        if let Some((active_timers, id)) = active_reg {
            lock(&active_timers).entries.remove(&id);
        }
        // Drop outside the mutex to avoid re-entrant deadlocks.
        drop(sub);
    }
}

struct TaskSubscriptionGuard {
    state: Arc<Mutex<TaskSubscriptionState>>,
}

impl TaskSubscriptionGuard {
    fn new(state: Arc<Mutex<TaskSubscriptionState>>) -> Self {
        Self { state }
    }
}

impl Drop for TaskSubscriptionGuard {
    fn drop(&mut self) {
        TaskSubscriptionState::clear(&self.state);
    }
}

/// Fiber-scoped timer service backed by `tokio::time` with an O(1) named timer registry.
#[derive(Clone)]
pub struct TimerService {
    pub(crate) scope: TimerScope,
    pub(crate) registry: Arc<Mutex<NamedTimerRegistry>>,
    pub(crate) in_flight: Arc<InFlightTracker>,
    active_timers: Arc<Mutex<ActiveAnonymousTimers>>,
}

impl Service for TimerService {
    const NAME: &'static str = "std:timer";
    type Metadata = ();
}

impl TimerService {
    /// Creates a [`TimerService`] bound to `ctx`'s [`cordis_core::Fiber`] abort signal.
    pub fn for_context(ctx: &Context) -> Self {
        Self {
            scope: TimerScope::from_context(ctx),
            registry: Arc::new(Mutex::new(NamedTimerRegistry::default())),
            in_flight: Arc::new(InFlightTracker::new()),
            active_timers: Arc::new(Mutex::new(ActiveAnonymousTimers::default())),
        }
    }

    /// Derives a caller-scoped [`TimerService`] from a resolved [`Scoped<TimerService>`] handle.
    ///
    /// Every timer created through the returned handle automatically binds to both
    /// `scoped.use_site()` (caller fiber) and `scoped.def_site()` (provider fiber) while sharing
    /// the provider's O(1) named timer registry and in-flight execution tracker.
    pub fn from_scoped(scoped: &Scoped<TimerService>) -> Self {
        Self {
            scope: TimerScope::from_scoped(scoped),
            registry: Arc::clone(&scoped.inner().registry),
            in_flight: Arc::clone(&scoped.inner().in_flight),
            active_timers: Arc::clone(&scoped.inner().active_timers),
        }
    }

    /// Returns `true` if the owning fiber (or provider fiber for a scoped handle) has been disposed.
    #[inline]
    pub fn is_disposed(&self) -> bool {
        self.scope.is_disposed()
    }

    fn cancel_all_scheduled_timers(&self) {
        self.cancel_all_named_timers();
        let active_entries: Vec<ActiveAnonymousTimer> = {
            let mut guard = lock(&self.active_timers);
            if guard.entries.is_empty() {
                Vec::new()
            } else {
                guard.entries.drain().map(|(_, entry)| entry).collect()
            }
        };
        for entry in active_entries {
            entry.in_flight.close();
            entry.abort.abort();
            TaskSubscriptionState::clear(&entry.sub_state);
        }
    }

    /// Cancels all scheduled timers on this service so no new ticks are scheduled, and waits until
    /// all currently in-flight async timer executions have completed.
    ///
    /// Returns immediately in O(1) time when zero async executions are active.
    pub async fn drain(&self) {
        self.cancel_all_scheduled_timers();
        self.in_flight.wait().await;
    }

    /// Cancels all scheduled timers on this service so no new ticks are scheduled, and waits up to
    /// `timeout` for all currently in-flight async timer executions to complete.
    ///
    /// Returns `Err(TimerError::Timeout)` if `timeout` elapses while executions remain active.
    pub async fn drain_timeout(&self, timeout: Duration) -> Result<(), TimerError> {
        self.cancel_all_scheduled_timers();
        self.in_flight.wait_timeout(timeout).await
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
        let paused = Arc::new(AtomicBool::new(false));
        let paused_task = Arc::clone(&paused);
        let sub_state = TaskSubscriptionState::new_shared();
        let sub_guard = TaskSubscriptionGuard::new(Arc::clone(&sub_state));

        let deadline = Instant::now() + delay;
        let join = tokio::spawn(async move {
            let sub_guard = sub_guard;
            tokio::time::sleep_until(deadline).await;
            drop(sub_guard);
            if scope.is_disposed() || paused_task.load(Ordering::Acquire) {
                return;
            }
            if let Some(f) = lock(&cb_task).take() {
                f();
            }
        });

        let abort = join.abort_handle();
        let timer_tracker = Arc::new(InFlightTracker::new());
        ActiveAnonymousTimers::register(
            &self.active_timers,
            abort.clone(),
            Arc::clone(&timer_tracker),
            &sub_state,
        );
        let abort_scope = abort.clone();
        let cb_scope = Arc::clone(&cb);
        if let Some(sub) = self.scope.on_abort(move || {
            abort_scope.abort();
            lock(&cb_scope).take();
        }) {
            TaskSubscriptionState::attach(&sub_state, sub);
        }

        let sub_state_handle = Arc::clone(&sub_state);
        TimerHandle::with_pause_and_tracker(paused, timer_tracker, move || {
            abort.abort();
            lock(&cb).take();
            TaskSubscriptionState::clear(&sub_state_handle);
        })
    }

    /// Resolve after `delay`, returning `Err(TimerError::Disposed)` if the owning fiber is disposed first.
    pub async fn timeout(&self, delay: Duration) -> Result<(), TimerError> {
        if self.scope.is_disposed() {
            return Err(TimerError::Disposed);
        }

        let (tx, mut rx) = oneshot::channel::<()>();
        let Some(_sub) = self.scope.on_abort(move || {
            let _ = tx.send(());
        }) else {
            return Err(TimerError::Disposed);
        };

        let mut sleep = pin!(tokio::time::sleep_until(Instant::now() + delay));
        let result = poll_fn(|cx| {
            if Pin::new(&mut rx).poll(cx).is_ready() {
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
        self.interval_cb_with_tracker(delay, Arc::new(InFlightTracker::new()), callback)
    }

    fn interval_cb_with_tracker<F>(
        &self,
        delay: Duration,
        timer_tracker: Arc<InFlightTracker>,
        callback: F,
    ) -> TimerHandle
    where
        F: Fn() + Send + Sync + 'static,
    {
        if self.scope.is_disposed() {
            timer_tracker.close();
            return TimerHandle::new(|| {});
        }

        let cb = Arc::new(callback);
        let scope = self.scope.clone();
        let paused = Arc::new(AtomicBool::new(false));
        let paused_task = Arc::clone(&paused);
        let sub_state = TaskSubscriptionState::new_shared();
        let sub_guard = TaskSubscriptionGuard::new(Arc::clone(&sub_state));
        let delay = normalize_interval_delay(delay);
        let start = Instant::now() + delay;
        let join = tokio::spawn(async move {
            let _sub_guard = sub_guard;
            let mut ticker = tokio::time::interval_at(start, delay);
            loop {
                ticker.tick().await;
                if scope.is_disposed() {
                    break;
                }
                if !paused_task.load(Ordering::Acquire) {
                    cb();
                }
            }
        });

        let abort = join.abort_handle();
        ActiveAnonymousTimers::register(
            &self.active_timers,
            abort.clone(),
            Arc::clone(&timer_tracker),
            &sub_state,
        );
        let abort_scope = abort.clone();
        let tracker_scope = Arc::clone(&timer_tracker);
        if let Some(sub) = self.scope.on_abort(move || {
            tracker_scope.close();
            abort_scope.abort();
        }) {
            TaskSubscriptionState::attach(&sub_state, sub);
        }

        let sub_state_handle = Arc::clone(&sub_state);
        TimerHandle::with_pause_and_tracker(paused, timer_tracker, move || {
            abort.abort();
            TaskSubscriptionState::clear(&sub_state_handle);
        })
    }

    /// Spawn an async `callback` repeatedly every `delay` on `tokio` without stalling the
    /// scheduler loop, honoring `overlap` and returning a [`TimerHandle`] with pause/resume
    /// and disposal controls.
    pub fn interval_async<F, Fut>(
        &self,
        delay: Duration,
        overlap: OverlapPolicy,
        callback: F,
    ) -> TimerHandle
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let timer_tracker = Arc::new(InFlightTracker::new());
        let dispatcher = make_async_dispatcher(
            callback,
            overlap,
            None,
            Arc::clone(&timer_tracker),
            Arc::clone(&self.in_flight),
        );
        self.interval_cb_with_tracker(delay, timer_tracker, dispatcher)
    }

    /// Yield every `delay` as an async [`IntervalStream`], supporting concurrent reads,
    /// `return_stream()`, `throw_stream()`, and scope disposal cancellation.
    pub fn interval(&self, delay: Duration) -> IntervalStream {
        IntervalStream::new(self.scope.clone(), delay)
    }

    /// Wrap `callback` so it executes at most once per `delay`, scheduling a trailing call
    /// unless `no_trailing` is `true`. Uses monotonic `tokio::time::Instant`.
    pub fn throttle<A, F>(&self, delay: Duration, no_trailing: bool, callback: F) -> Scheduled<A>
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

    /// Invoke `callback` repeatedly according to a [`CronSchedule`] (honoring its configured
    /// UTC offset), returning a [`TimerHandle`] that cancels it.
    pub fn cron_cb<F>(&self, schedule: &CronSchedule, callback: F) -> TimerHandle
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.cron_cb_with_tracker(schedule, Arc::new(InFlightTracker::new()), callback)
    }

    fn cron_cb_with_tracker<F>(
        &self,
        schedule: &CronSchedule,
        timer_tracker: Arc<InFlightTracker>,
        callback: F,
    ) -> TimerHandle
    where
        F: Fn() + Send + Sync + 'static,
    {
        if self.scope.is_disposed() {
            timer_tracker.close();
            return TimerHandle::new(|| {});
        }

        let start_utc_ms = current_utc_ms();
        let paused = Arc::new(AtomicBool::new(false));
        let sub_state = TaskSubscriptionState::new_shared();
        let abort = spawn_cron_task(
            self.scope.clone(),
            schedule.clone(),
            start_utc_ms,
            None,
            Arc::clone(&paused),
            Some(Arc::clone(&sub_state)),
            callback,
        );
        ActiveAnonymousTimers::register(
            &self.active_timers,
            abort.clone(),
            Arc::clone(&timer_tracker),
            &sub_state,
        );
        let abort_scope = abort.clone();
        let tracker_scope = Arc::clone(&timer_tracker);
        if let Some(sub) = self.scope.on_abort(move || {
            tracker_scope.close();
            abort_scope.abort();
        }) {
            TaskSubscriptionState::attach(&sub_state, sub);
        }

        let sub_state_handle = Arc::clone(&sub_state);
        TimerHandle::with_pause_and_tracker(paused, timer_tracker, move || {
            abort.abort();
            TaskSubscriptionState::clear(&sub_state_handle);
        })
    }

    /// Spawn an async `callback` repeatedly according to a [`CronSchedule`] on `tokio` without
    /// stalling the scheduler loop, honoring `overlap` and returning a [`TimerHandle`].
    pub fn cron_async<F, Fut>(
        &self,
        schedule: &CronSchedule,
        overlap: OverlapPolicy,
        callback: F,
    ) -> TimerHandle
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let timer_tracker = Arc::new(InFlightTracker::new());
        let dispatcher = make_async_dispatcher(
            callback,
            overlap,
            None,
            Arc::clone(&timer_tracker),
            Arc::clone(&self.in_flight),
        );
        self.cron_cb_with_tracker(schedule, timer_tracker, dispatcher)
    }
}
