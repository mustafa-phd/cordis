use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, SystemTime};

use cordis_core::lock::lock;
use cordis_core::{Context, Scoped, Service};
use tokio::sync::oneshot;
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

/// Wraps an async callback into an O(1) synchronous dispatcher that spawns each execution on
/// `tokio`, enforcing [`OverlapPolicy::Skip`] with an atomic RAII drop guard and optionally
/// updating lock-free [`NamedTimerMetrics`].
pub(crate) fn make_async_dispatcher<F, Fut>(
    callback: F,
    overlap: OverlapPolicy,
    metrics: Option<Arc<NamedTimerMetrics>>,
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
        if let Some(ref flag) = in_flight {
            let Some(guard) = InFlightGuard::try_acquire(flag) else {
                if let Some(ref m) = metrics {
                    m.record_skip();
                }
                return;
            };
            let active_guard = metrics.as_ref().map(NamedTimerMetrics::start_run);
            let cb = Arc::clone(&cb);
            tokio::spawn(async move {
                let _guard = guard;
                let _active_guard = active_guard;
                cb().await;
            });
        } else {
            let active_guard = metrics.as_ref().map(NamedTimerMetrics::start_run);
            let cb = Arc::clone(&cb);
            tokio::spawn(async move {
                let _active_guard = active_guard;
                cb().await;
            });
        }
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
}

impl TimerHandle {
    pub(crate) fn new<F: FnOnce() + Send + 'static>(f: F) -> Self {
        Self::with_pause(Arc::new(AtomicBool::new(false)), f)
    }

    pub(crate) fn with_pause<F: FnOnce() + Send + 'static>(paused: Arc<AtomicBool>, f: F) -> Self {
        Self {
            dispose_fn: Arc::new(Mutex::new(Some(Box::new(f)))),
            paused,
        }
    }

    /// Cancels the timer immediately (idempotent).
    pub fn dispose(&self) {
        if let Some(f) = lock(&self.dispose_fn).take() {
            f();
        }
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

pub(crate) struct TaskSubscriptionState {
    completed: bool,
    subscription: Option<TimerSubscription>,
}

impl TaskSubscriptionState {
    fn new_shared() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            completed: false,
            subscription: None,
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
        let sub = {
            let mut guard = lock(state);
            guard.completed = true;
            guard.subscription.take()
        };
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
        }
    }

    /// Derives a caller-scoped [`TimerService`] from a resolved [`Scoped<TimerService>`] handle.
    ///
    /// Every timer created through the returned handle automatically binds to both
    /// `scoped.use_site()` (caller fiber) and `scoped.def_site()` (provider fiber) while sharing
    /// the provider's O(1) named timer registry.
    pub fn from_scoped(scoped: &Scoped<TimerService>) -> Self {
        Self {
            scope: TimerScope::from_scoped(scoped),
            registry: Arc::clone(&scoped.inner().registry),
        }
    }

    /// Returns `true` if the owning fiber (or provider fiber for a scoped handle) has been disposed.
    #[inline]
    pub fn is_disposed(&self) -> bool {
        self.scope.is_disposed()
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
        let abort_scope = abort.clone();
        let cb_scope = Arc::clone(&cb);
        if let Some(sub) = self.scope.on_abort(move || {
            abort_scope.abort();
            lock(&cb_scope).take();
        }) {
            TaskSubscriptionState::attach(&sub_state, sub);
        }

        let sub_state_handle = Arc::clone(&sub_state);
        TimerHandle::with_pause(paused, move || {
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
        if self.scope.is_disposed() {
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
        let abort_scope = abort.clone();
        if let Some(sub) = self.scope.on_abort(move || {
            abort_scope.abort();
        }) {
            TaskSubscriptionState::attach(&sub_state, sub);
        }

        let sub_state_handle = Arc::clone(&sub_state);
        TimerHandle::with_pause(paused, move || {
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
        self.interval_cb(delay, make_async_dispatcher(callback, overlap, None))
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
        if self.scope.is_disposed() {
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
        let abort_scope = abort.clone();
        if let Some(sub) = self.scope.on_abort(move || {
            abort_scope.abort();
        }) {
            TaskSubscriptionState::attach(&sub_state, sub);
        }

        let sub_state_handle = Arc::clone(&sub_state);
        TimerHandle::with_pause(paused, move || {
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
        self.cron_cb(schedule, make_async_dispatcher(callback, overlap, None))
    }
}
