use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cordis_core::lock::lock;
use cordis_core::{AbortSignal, AbortSubscription, Context, Scoped, Service};
use tokio::sync::{Notify, oneshot};
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::{
    ConflictPolicy, CronSchedule, NamedTimerError, NamedTimerInfo, NamedTimerKind, OverlapPolicy,
    TimerError,
};

const NO_NEXT_RUN: i64 = i64::MIN;
const WALL_CLOCK_RESYNC_MS: i64 = 1_000;

type DisposeCb = Box<dyn FnOnce() + Send>;
type TriggerCb = Arc<dyn Fn() + Send + Sync>;

fn current_utc_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(0),
        Err(e) => {
            let d = e.duration();
            let ms = i64::try_from(d.as_millis()).unwrap_or(0);
            if d.subsec_nanos().is_multiple_of(1_000_000) {
                -ms
            } else {
                -(ms.saturating_add(1))
            }
        }
    }
}

fn normalize_delay(delay: Duration) -> Duration {
    if delay.is_zero() {
        Duration::from_millis(1)
    } else {
        delay
    }
}

fn add_delay_ms(base: i64, delay: Duration) -> Option<i64> {
    base.checked_add(i64::try_from(delay.as_millis()).ok()?)
}

fn read_ts(atom: &AtomicI64) -> Option<i64> {
    match atom.load(Ordering::Acquire) {
        NO_NEXT_RUN => None,
        ms => Some(ms),
    }
}

fn resolve_cron_now_ms(anchor: &mut Instant, base_ms: &mut i64, now: Instant, wall_ms: i64) -> i64 {
    let elapsed =
        i64::try_from(now.saturating_duration_since(*anchor).as_millis()).unwrap_or(i64::MAX);
    let virt = base_ms.saturating_add(elapsed);
    if wall_ms > virt.saturating_add(WALL_CLOCK_RESYNC_MS) {
        *anchor = now;
        *base_ms = wall_ms;
        wall_ms
    } else {
        virt
    }
}

// ---------------------------------------------------------------------------
// Fiber-scoped abort subscriptions (single or deduplicated caller+provider pair)
// ---------------------------------------------------------------------------

struct PairSubs {
    aborted: bool,
    primary: Option<AbortSubscription>,
    secondary: Option<AbortSubscription>,
}

enum SubInner {
    Single(#[allow(dead_code)] AbortSubscription),
    Pair(Arc<Mutex<PairSubs>>),
}

struct TimerSub(SubInner);

impl Drop for TimerSub {
    fn drop(&mut self) {
        if let SubInner::Pair(subs) = &self.0 {
            let (p, s) = {
                let mut g = lock(subs);
                (g.primary.take(), g.secondary.take())
            };
            drop(p);
            drop(s);
        }
    }
}

#[derive(Clone)]
struct TimerScope {
    primary: AbortSignal,
    secondary: Option<AbortSignal>,
}

impl TimerScope {
    fn from_context(ctx: &Context) -> Self {
        Self {
            primary: ctx.fiber().signal(),
            secondary: None,
        }
    }

    fn from_scoped(scoped: &Scoped<TimerService>) -> Self {
        let primary = scoped.use_site().fiber().signal();
        let def = scoped.def_site().fiber().signal();
        let secondary = (!primary.ptr_eq(&def)).then_some(def);
        Self { primary, secondary }
    }

    #[inline]
    fn is_disposed(&self) -> bool {
        self.primary.is_aborted() || self.secondary.as_ref().is_some_and(AbortSignal::is_aborted)
    }

    fn on_abort<F: FnOnce() + Send + 'static>(&self, callback: F) -> Option<TimerSub> {
        if self.is_disposed() {
            callback();
            return None;
        }
        let Some(ref secondary) = self.secondary else {
            let sub = self.primary.on_abort_scoped(callback);
            return (!self.primary.is_aborted()).then_some(TimerSub(SubInner::Single(sub)));
        };

        let cb: Arc<Mutex<Option<DisposeCb>>> = Arc::new(Mutex::new(Some(Box::new(callback))));
        let subs = Arc::new(Mutex::new(PairSubs {
            aborted: false,
            primary: None,
            secondary: None,
        }));
        let fire = |cb: Arc<Mutex<Option<DisposeCb>>>, subs: Arc<Mutex<PairSubs>>| {
            move || {
                let (p, s) = {
                    let mut g = lock(&subs);
                    g.aborted = true;
                    (g.primary.take(), g.secondary.take())
                };
                drop(p);
                drop(s);
                if let Some(f) = lock(&cb).take() {
                    f();
                }
            }
        };

        let s1 = self
            .primary
            .on_abort_scoped(fire(Arc::clone(&cb), Arc::clone(&subs)));
        {
            let mut g = lock(&subs);
            if g.aborted {
                drop(g);
                drop(s1);
                return None;
            }
            g.primary = Some(s1);
        }
        let s2 = secondary.on_abort_scoped(fire(cb, Arc::clone(&subs)));
        let drop_s2 = {
            let mut g = lock(&subs);
            if g.aborted {
                Some(s2)
            } else {
                g.secondary = Some(s2);
                None
            }
        };
        if drop_s2.is_some() {
            drop(drop_s2);
            return None;
        }
        Some(TimerSub(SubInner::Pair(subs)))
    }
}

// ---------------------------------------------------------------------------
// Lock-free in-flight async execution tracker & metrics
// ---------------------------------------------------------------------------

#[derive(Default)]
struct InFlightTracker {
    active: AtomicUsize,
    closed: AtomicBool,
    drained: Notify,
}

struct InFlightGuard(Arc<InFlightTracker>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.drained.notify_waiters();
        }
    }
}

impl InFlightTracker {
    fn acquire(self: &Arc<Self>) -> InFlightGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        InFlightGuard(Arc::clone(self))
    }

    fn try_acquire(self: &Arc<Self>) -> Option<InFlightGuard> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        self.active.fetch_add(1, Ordering::SeqCst);
        let guard = InFlightGuard(Arc::clone(self));
        if self.closed.load(Ordering::SeqCst) {
            return None;
        }
        Some(guard)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    async fn wait(&self) {
        while self.active.load(Ordering::Acquire) != 0 {
            let mut n = pin!(self.drained.notified());
            n.as_mut().enable();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            n.await;
        }
    }

    async fn wait_timeout(&self, timeout: Duration) -> Result<(), TimerError> {
        if self.active.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        tokio::time::timeout(timeout, self.wait())
            .await
            .map_err(|_| TimerError::Timeout)
    }
}

struct OverlapGuard(Arc<AtomicBool>);
impl Drop for OverlapGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct NamedMetrics {
    last_run_utc_ms: AtomicI64,
    run_count: AtomicU64,
    skipped_count: AtomicU64,
    active_runs: AtomicUsize,
}

struct ActiveRunGuard(Arc<NamedMetrics>);
impl Drop for ActiveRunGuard {
    fn drop(&mut self) {
        self.0.active_runs.fetch_sub(1, Ordering::AcqRel);
    }
}

impl NamedMetrics {
    fn new() -> Self {
        Self {
            last_run_utc_ms: AtomicI64::new(NO_NEXT_RUN),
            run_count: AtomicU64::new(0),
            skipped_count: AtomicU64::new(0),
            active_runs: AtomicUsize::new(0),
        }
    }

    fn start_run(self: &Arc<Self>) -> ActiveRunGuard {
        self.last_run_utc_ms
            .store(current_utc_ms(), Ordering::Release);
        self.run_count.fetch_add(1, Ordering::AcqRel);
        self.active_runs.fetch_add(1, Ordering::AcqRel);
        ActiveRunGuard(Arc::clone(self))
    }
}

fn make_async_dispatcher<F, Fut>(
    callback: F,
    overlap: OverlapPolicy,
    metrics: Option<Arc<NamedMetrics>>,
    timer_tracker: Arc<InFlightTracker>,
    service_tracker: Arc<InFlightTracker>,
) -> TriggerCb
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let cb = Arc::new(callback);
    let busy = (overlap == OverlapPolicy::Skip).then(|| Arc::new(AtomicBool::new(false)));
    Arc::new(move || {
        let overlap_guard = if let Some(ref flag) = busy {
            if flag
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                if let Some(ref m) = metrics {
                    m.skipped_count.fetch_add(1, Ordering::AcqRel);
                }
                return;
            }
            Some(OverlapGuard(Arc::clone(flag)))
        } else {
            None
        };
        let Some(tg) = timer_tracker.try_acquire() else {
            return;
        };
        let sg = service_tracker.acquire();
        let ag = metrics.as_ref().map(NamedMetrics::start_run);
        let cb = Arc::clone(&cb);
        tokio::spawn(async move {
            let (_sg, _tg, _og, _ag) = (sg, tg, overlap_guard, ag);
            cb().await;
        });
    })
}

// ---------------------------------------------------------------------------
// TimerHandle & ActiveAnonymousTimers & NamedRegistry
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct TimerHandle {
    dispose_fn: Arc<Mutex<Option<DisposeCb>>>,
    paused: Arc<AtomicBool>,
    in_flight: Arc<InFlightTracker>,
}

impl TimerHandle {
    fn new<F: FnOnce() + Send + 'static>(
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

    fn noop() -> Self {
        Self::new(
            Arc::new(AtomicBool::new(false)),
            Arc::new(InFlightTracker::default()),
            || {},
        )
    }

    pub fn dispose(&self) {
        self.in_flight.close();
        if let Some(f) = lock(&self.dispose_fn).take() {
            f();
        }
    }

    pub async fn dispose_and_wait(&self) {
        self.dispose();
        self.in_flight.wait().await;
    }

    pub async fn dispose_and_wait_timeout(&self, timeout: Duration) -> Result<(), TimerError> {
        self.dispose();
        self.in_flight.wait_timeout(timeout).await
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::Release);
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::Release);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }
}

struct ActiveAnon {
    abort: AbortHandle,
    in_flight: Arc<InFlightTracker>,
    sub_state: Arc<Mutex<TaskSubState>>,
}

#[derive(Default)]
struct AnonTimers {
    next_id: u64,
    entries: HashMap<u64, ActiveAnon>,
}

struct TaskSubState {
    completed: bool,
    sub: Option<TimerSub>,
    reg: Option<(Arc<Mutex<AnonTimers>>, u64)>,
}

impl TaskSubState {
    fn new() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            completed: false,
            sub: None,
            reg: None,
        }))
    }

    fn clear(state: &Arc<Mutex<Self>>) {
        let (sub, reg) = {
            let mut g = lock(state);
            g.completed = true;
            (g.sub.take(), g.reg.take())
        };
        if let Some((anon, id)) = reg {
            lock(&anon).entries.remove(&id);
        }
        drop(sub);
    }
}

struct TaskSubGuard(Arc<Mutex<TaskSubState>>);
impl Drop for TaskSubGuard {
    fn drop(&mut self) {
        TaskSubState::clear(&self.0);
    }
}

struct NamedEntry {
    generation: u64,
    kind: NamedTimerKind,
    next_run_utc_ms: Arc<AtomicI64>,
    paused: Arc<AtomicBool>,
    metrics: Arc<NamedMetrics>,
    in_flight: Arc<InFlightTracker>,
    abort: Option<AbortHandle>,
    sub: Option<TimerSub>,
}

impl NamedEntry {
    fn cleanup(self) {
        self.in_flight.close();
        if let Some(a) = self.abort {
            a.abort();
        }
        drop(self.sub);
    }

    fn to_info(&self, name: String) -> NamedTimerInfo {
        NamedTimerInfo {
            name,
            kind: self.kind.clone(),
            next_run_utc_ms: read_ts(&self.next_run_utc_ms),
            paused: self.paused.load(Ordering::Acquire),
            last_run_utc_ms: read_ts(&self.metrics.last_run_utc_ms),
            run_count: self.metrics.run_count.load(Ordering::Acquire),
            skipped_count: self.metrics.skipped_count.load(Ordering::Acquire),
            running: self.metrics.active_runs.load(Ordering::Acquire) > 0,
        }
    }
}

#[derive(Default)]
struct NamedRegistry {
    next_gen: u64,
    entries: HashMap<String, NamedEntry>,
}

impl NamedRegistry {
    fn remove_if_gen(&mut self, name: &str, generation: u64) -> Option<NamedEntry> {
        if self
            .entries
            .get(name)
            .is_some_and(|e| e.generation == generation)
        {
            self.entries.remove(name)
        } else {
            None
        }
    }
}

fn spawn_cron_task(
    scope: TimerScope,
    schedule: CronSchedule,
    start_utc_ms: i64,
    next_run_atom: Option<Arc<AtomicI64>>,
    paused: Arc<AtomicBool>,
    sub_state: Option<Arc<Mutex<TaskSubState>>>,
    cb: TriggerCb,
) -> AbortHandle {
    let sub_guard = sub_state.map(TaskSubGuard);
    let mut anchor = Instant::now();
    tokio::spawn(async move {
        let _sub_guard = sub_guard;
        let Some(mut next_ms) = schedule.next_utc_millis_after(start_utc_ms) else {
            if let Some(ref a) = next_run_atom {
                a.store(NO_NEXT_RUN, Ordering::Release);
            }
            return;
        };
        let mut base_ms = start_utc_ms;
        loop {
            let now_ms =
                resolve_cron_now_ms(&mut anchor, &mut base_ms, Instant::now(), current_utc_ms());
            if now_ms < next_ms {
                let off = u64::try_from(next_ms.saturating_sub(base_ms)).unwrap_or(0);
                tokio::time::sleep_until(anchor + Duration::from_millis(off)).await;
            }
            if scope.is_disposed() {
                break;
            }
            let after_ms =
                resolve_cron_now_ms(&mut anchor, &mut base_ms, Instant::now(), current_utc_ms());
            match schedule.next_utc_millis_after(next_ms.max(after_ms)) {
                Some(upcoming) => {
                    next_ms = upcoming;
                    if let Some(ref a) = next_run_atom {
                        a.store(upcoming, Ordering::Release);
                    }
                    if !paused.load(Ordering::Acquire) {
                        cb();
                    }
                }
                None => {
                    if let Some(ref a) = next_run_atom {
                        a.store(NO_NEXT_RUN, Ordering::Release);
                    }
                    if !paused.load(Ordering::Acquire) {
                        cb();
                    }
                    break;
                }
            }
        }
    })
    .abort_handle()
}

/// Fiber-scoped timer service backed by `tokio::time` with an O(1) named timer registry.
#[derive(Clone)]
pub struct TimerService {
    scope: TimerScope,
    registry: Arc<Mutex<NamedRegistry>>,
    in_flight: Arc<InFlightTracker>,
    anon: Arc<Mutex<AnonTimers>>,
}

impl Service for TimerService {
    const NAME: &'static str = "std:timer";
    type Metadata = ();
}

impl TimerService {
    pub fn for_context(ctx: &Context) -> Self {
        Self {
            scope: TimerScope::from_context(ctx),
            registry: Arc::new(Mutex::new(NamedRegistry::default())),
            in_flight: Arc::new(InFlightTracker::default()),
            anon: Arc::new(Mutex::new(AnonTimers::default())),
        }
    }

    pub fn from_scoped(scoped: &Scoped<TimerService>) -> Self {
        Self {
            scope: TimerScope::from_scoped(scoped),
            registry: Arc::clone(&scoped.inner().registry),
            in_flight: Arc::clone(&scoped.inner().in_flight),
            anon: Arc::clone(&scoped.inner().anon),
        }
    }

    #[inline]
    pub fn is_disposed(&self) -> bool {
        self.scope.is_disposed()
    }

    fn cancel_all(&self) {
        let named: Vec<_> = lock(&self.registry)
            .entries
            .drain()
            .map(|(_, e)| e)
            .collect();
        for e in named {
            e.cleanup();
        }
        let anon: Vec<_> = lock(&self.anon).entries.drain().map(|(_, e)| e).collect();
        for e in anon {
            e.in_flight.close();
            e.abort.abort();
            TaskSubState::clear(&e.sub_state);
        }
    }

    pub async fn drain(&self) {
        self.cancel_all();
        self.in_flight.wait().await;
    }

    pub async fn drain_timeout(&self, timeout: Duration) -> Result<(), TimerError> {
        self.cancel_all();
        self.in_flight.wait_timeout(timeout).await
    }

    fn attach_anon(
        &self,
        abort: AbortHandle,
        paused: Arc<AtomicBool>,
        tracker: Arc<InFlightTracker>,
        sub_state: Arc<Mutex<TaskSubState>>,
        extra_cleanup: impl Fn() + Send + Sync + 'static,
    ) -> TimerHandle {
        let id = {
            let mut g = lock(&self.anon);
            g.next_id = g.next_id.wrapping_add(1).max(1);
            let id = g.next_id;
            g.entries.insert(
                id,
                ActiveAnon {
                    abort: abort.clone(),
                    in_flight: Arc::clone(&tracker),
                    sub_state: Arc::clone(&sub_state),
                },
            );
            id
        };
        let completed = {
            let mut st = lock(&sub_state);
            if st.completed {
                true
            } else {
                st.reg = Some((Arc::clone(&self.anon), id));
                false
            }
        };
        if completed {
            lock(&self.anon).entries.remove(&id);
        }

        let extra = Arc::new(extra_cleanup);
        let (a_s, t_s, e_s) = (abort.clone(), Arc::clone(&tracker), Arc::clone(&extra));
        if let Some(sub) = self.scope.on_abort(move || {
            t_s.close();
            a_s.abort();
            e_s();
        }) {
            let drop_sub = {
                let mut g = lock(&sub_state);
                if g.completed {
                    Some(sub)
                } else {
                    g.sub = Some(sub);
                    None
                }
            };
            drop(drop_sub);
        }

        TimerHandle::new(paused, tracker, move || {
            abort.abort();
            extra();
            TaskSubState::clear(&sub_state);
        })
    }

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
        let res = poll_fn(|cx| {
            if Pin::new(&mut rx).poll(cx).is_ready() {
                Poll::Ready(Err(TimerError::Disposed))
            } else if sleep.as_mut().poll(cx).is_ready() {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        })
        .await;
        if res.is_err() || self.scope.is_disposed() {
            Err(TimerError::Disposed)
        } else {
            Ok(())
        }
    }

    pub fn timeout_cb<F: FnOnce() + Send + 'static>(
        &self,
        delay: Duration,
        callback: F,
    ) -> TimerHandle {
        if self.scope.is_disposed() {
            return TimerHandle::noop();
        }
        let cb = Arc::new(Mutex::new(Some(callback)));
        let (scope, cb_t) = (self.scope.clone(), Arc::clone(&cb));
        let paused = Arc::new(AtomicBool::new(false));
        let paused_t = Arc::clone(&paused);
        let sub_state = TaskSubState::new();
        let sub_guard = TaskSubGuard(Arc::clone(&sub_state));
        let deadline = Instant::now() + delay;
        let abort = tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            drop(sub_guard);
            if !scope.is_disposed()
                && !paused_t.load(Ordering::Acquire)
                && let Some(f) = lock(&cb_t).take()
            {
                f();
            }
        })
        .abort_handle();
        self.attach_anon(
            abort,
            paused,
            Arc::new(InFlightTracker::default()),
            sub_state,
            move || {
                lock(&cb).take();
            },
        )
    }

    fn interval_with_tracker(
        &self,
        delay: Duration,
        tracker: Arc<InFlightTracker>,
        cb: TriggerCb,
    ) -> TimerHandle {
        if self.scope.is_disposed() {
            tracker.close();
            return TimerHandle::noop();
        }
        let scope = self.scope.clone();
        let paused = Arc::new(AtomicBool::new(false));
        let paused_t = Arc::clone(&paused);
        let sub_state = TaskSubState::new();
        let sub_guard = TaskSubGuard(Arc::clone(&sub_state));
        let delay = normalize_delay(delay);
        let start = Instant::now() + delay;
        let abort = tokio::spawn(async move {
            let _sub_guard = sub_guard;
            let mut ticker = tokio::time::interval_at(start, delay);
            loop {
                ticker.tick().await;
                if scope.is_disposed() {
                    break;
                }
                if !paused_t.load(Ordering::Acquire) {
                    cb();
                }
            }
        })
        .abort_handle();
        self.attach_anon(abort, paused, tracker, sub_state, || {})
    }

    pub fn interval_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        delay: Duration,
        cb: F,
    ) -> TimerHandle {
        self.interval_with_tracker(delay, Arc::new(InFlightTracker::default()), Arc::new(cb))
    }

    pub fn interval_async<F, Fut>(
        &self,
        delay: Duration,
        overlap: OverlapPolicy,
        cb: F,
    ) -> TimerHandle
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let tracker = Arc::new(InFlightTracker::default());
        let d = make_async_dispatcher(
            cb,
            overlap,
            None,
            Arc::clone(&tracker),
            Arc::clone(&self.in_flight),
        );
        self.interval_with_tracker(delay, tracker, d)
    }

    fn cron_with_tracker(
        &self,
        schedule: &CronSchedule,
        tracker: Arc<InFlightTracker>,
        cb: TriggerCb,
    ) -> TimerHandle {
        if self.scope.is_disposed() {
            tracker.close();
            return TimerHandle::noop();
        }
        let paused = Arc::new(AtomicBool::new(false));
        let sub_state = TaskSubState::new();
        let abort = spawn_cron_task(
            self.scope.clone(),
            schedule.clone(),
            current_utc_ms(),
            None,
            Arc::clone(&paused),
            Some(Arc::clone(&sub_state)),
            cb,
        );
        self.attach_anon(abort, paused, tracker, sub_state, || {})
    }

    pub fn cron_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        schedule: &CronSchedule,
        cb: F,
    ) -> TimerHandle {
        self.cron_with_tracker(schedule, Arc::new(InFlightTracker::default()), Arc::new(cb))
    }

    pub fn cron_async<F, Fut>(
        &self,
        schedule: &CronSchedule,
        overlap: OverlapPolicy,
        cb: F,
    ) -> TimerHandle
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let tracker = Arc::new(InFlightTracker::default());
        let d = make_async_dispatcher(
            cb,
            overlap,
            None,
            Arc::clone(&tracker),
            Arc::clone(&self.in_flight),
        );
        self.cron_with_tracker(schedule, tracker, d)
    }

    // -----------------------------------------------------------------------
    // O(1) Named Timer Registry
    // -----------------------------------------------------------------------

    fn reserve_named(
        &self,
        name: String,
        kind: NamedTimerKind,
        initial_next_ms: Option<i64>,
        policy: ConflictPolicy,
        metrics: Arc<NamedMetrics>,
        in_flight: Arc<InFlightTracker>,
    ) -> Result<(u64, Arc<AtomicI64>, Arc<AtomicBool>), NamedTimerError> {
        if name.is_empty() {
            return Err(NamedTimerError::EmptyName);
        }
        if self.scope.is_disposed() {
            return Err(NamedTimerError::Disposed);
        }
        let (generation, next_atom, paused, old) = {
            let mut reg = lock(&self.registry);
            if self.scope.is_disposed() {
                return Err(NamedTimerError::Disposed);
            }
            if reg.entries.contains_key(&name) && policy == ConflictPolicy::Reject {
                return Err(NamedTimerError::AlreadyExists(name));
            }
            reg.next_gen = reg.next_gen.wrapping_add(1).max(1);
            let generation = reg.next_gen;
            let next_atom = Arc::new(AtomicI64::new(initial_next_ms.unwrap_or(NO_NEXT_RUN)));
            let paused = Arc::new(AtomicBool::new(false));
            let old = reg.entries.insert(
                name,
                NamedEntry {
                    generation,
                    kind,
                    next_run_utc_ms: Arc::clone(&next_atom),
                    paused: Arc::clone(&paused),
                    metrics,
                    in_flight,
                    abort: None,
                    sub: None,
                },
            );
            (generation, next_atom, paused, old)
        };
        if let Some(old) = old {
            old.cleanup();
        }
        Ok((generation, next_atom, paused))
    }

    fn finalize_named(
        &self,
        name: String,
        generation: u64,
        paused: Arc<AtomicBool>,
        tracker: Arc<InFlightTracker>,
        abort: AbortHandle,
    ) -> Result<TimerHandle, NamedTimerError> {
        let (reg_d, name_d, abort_d, tr_d) = (
            Arc::clone(&self.registry),
            name.clone(),
            abort.clone(),
            Arc::clone(&tracker),
        );
        let Some(sub) = self.scope.on_abort(move || {
            tr_d.close();
            abort_d.abort();
            if let Some(e) = lock(&reg_d).remove_if_gen(&name_d, generation) {
                e.cleanup();
            }
        }) else {
            tracker.close();
            drop(lock(&self.registry).remove_if_gen(&name, generation));
            abort.abort();
            return Err(NamedTimerError::Disposed);
        };

        let drop_sub = {
            let mut reg = lock(&self.registry);
            if let Some(e) = reg.entries.get_mut(&name)
                && e.generation == generation
            {
                e.abort = Some(abort.clone());
                e.sub = Some(sub);
                None
            } else {
                Some(sub)
            }
        };
        if let Some(sub) = drop_sub {
            tracker.close();
            abort.abort();
            drop(sub);
            return Ok(TimerHandle::new(paused, tracker, || {}));
        }

        let reg_h = Arc::clone(&self.registry);
        Ok(TimerHandle::new(paused, tracker, move || {
            if let Some(e) = lock(&reg_h).remove_if_gen(&name, generation) {
                e.cleanup();
            }
        }))
    }

    fn register_named_cron(
        &self,
        name: String,
        schedule: CronSchedule,
        policy: ConflictPolicy,
        metrics: Arc<NamedMetrics>,
        tracker: Arc<InFlightTracker>,
        cb: TriggerCb,
    ) -> Result<TimerHandle, NamedTimerError> {
        let start = current_utc_ms();
        let kind = NamedTimerKind::Cron {
            expression: schedule.expression().to_owned(),
            utc_offset_secs: schedule.utc_offset_secs(),
        };
        let (generation, next_atom, paused) = self.reserve_named(
            name.clone(),
            kind,
            schedule.next_utc_millis_after(start),
            policy,
            metrics,
            Arc::clone(&tracker),
        )?;
        let abort = spawn_cron_task(
            self.scope.clone(),
            schedule,
            start,
            Some(next_atom),
            Arc::clone(&paused),
            None,
            cb,
        );
        self.finalize_named(name, generation, paused, tracker, abort)
    }

    pub fn named_cron_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        schedule: CronSchedule,
        policy: ConflictPolicy,
        cb: F,
    ) -> Result<TimerHandle, NamedTimerError> {
        let m = Arc::new(NamedMetrics::new());
        let mc = Arc::clone(&m);
        let d: TriggerCb = Arc::new(move || {
            let _g = mc.start_run();
            cb();
        });
        self.register_named_cron(
            name.into(),
            schedule,
            policy,
            m,
            Arc::new(InFlightTracker::default()),
            d,
        )
    }

    pub fn named_cron_async<F, Fut>(
        &self,
        name: impl Into<String>,
        schedule: CronSchedule,
        policy: ConflictPolicy,
        overlap: OverlapPolicy,
        cb: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let m = Arc::new(NamedMetrics::new());
        let tr = Arc::new(InFlightTracker::default());
        let d = make_async_dispatcher(
            cb,
            overlap,
            Some(Arc::clone(&m)),
            Arc::clone(&tr),
            Arc::clone(&self.in_flight),
        );
        self.register_named_cron(name.into(), schedule, policy, m, tr, d)
    }

    fn register_named_interval(
        &self,
        name: String,
        delay: Duration,
        policy: ConflictPolicy,
        metrics: Arc<NamedMetrics>,
        tracker: Arc<InFlightTracker>,
        cb: TriggerCb,
    ) -> Result<TimerHandle, NamedTimerError> {
        let delay = normalize_delay(delay);
        let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        let initial = add_delay_ms(current_utc_ms(), delay);
        let (generation, next_atom, paused) = self.reserve_named(
            name.clone(),
            NamedTimerKind::Interval { delay_ms },
            initial,
            policy,
            metrics,
            Arc::clone(&tracker),
        )?;
        let (scope, paused_t) = (self.scope.clone(), Arc::clone(&paused));
        let start = Instant::now() + delay;
        let abort = tokio::spawn(async move {
            let mut ticker = tokio::time::interval_at(start, delay);
            let mut sched = initial;
            loop {
                ticker.tick().await;
                if scope.is_disposed() {
                    break;
                }
                let base = sched.map_or_else(current_utc_ms, |ms| current_utc_ms().max(ms));
                sched = add_delay_ms(base, delay);
                next_atom.store(sched.unwrap_or(NO_NEXT_RUN), Ordering::Release);
                if !paused_t.load(Ordering::Acquire) {
                    cb();
                }
            }
        })
        .abort_handle();
        self.finalize_named(name, generation, paused, tracker, abort)
    }

    pub fn named_interval_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        cb: F,
    ) -> Result<TimerHandle, NamedTimerError> {
        let m = Arc::new(NamedMetrics::new());
        let mc = Arc::clone(&m);
        let d: TriggerCb = Arc::new(move || {
            let _g = mc.start_run();
            cb();
        });
        self.register_named_interval(
            name.into(),
            delay,
            policy,
            m,
            Arc::new(InFlightTracker::default()),
            d,
        )
    }

    pub fn named_interval_async<F, Fut>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        overlap: OverlapPolicy,
        cb: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let m = Arc::new(NamedMetrics::new());
        let tr = Arc::new(InFlightTracker::default());
        let d = make_async_dispatcher(
            cb,
            overlap,
            Some(Arc::clone(&m)),
            Arc::clone(&tr),
            Arc::clone(&self.in_flight),
        );
        self.register_named_interval(name.into(), delay, policy, m, tr, d)
    }

    pub fn named_timeout_cb<F: FnOnce() + Send + 'static>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        cb: F,
    ) -> Result<TimerHandle, NamedTimerError> {
        let name = name.into();
        let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        let m = Arc::new(NamedMetrics::new());
        let tr = Arc::new(InFlightTracker::default());
        let (generation, _, paused) = self.reserve_named(
            name.clone(),
            NamedTimerKind::Timeout { delay_ms },
            add_delay_ms(current_utc_ms(), delay),
            policy,
            Arc::clone(&m),
            Arc::clone(&tr),
        )?;
        let (scope, paused_t, reg_t, name_t) = (
            self.scope.clone(),
            Arc::clone(&paused),
            Arc::clone(&self.registry),
            name.clone(),
        );
        let cb = Mutex::new(Some(cb));
        let deadline = Instant::now() + delay;
        let abort = tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            drop(lock(&reg_t).remove_if_gen(&name_t, generation));
            if !scope.is_disposed()
                && !paused_t.load(Ordering::Acquire)
                && let Some(f) = lock(&cb).take()
            {
                let _g = m.start_run();
                f();
            }
        })
        .abort_handle();
        self.finalize_named(name, generation, paused, tr, abort)
    }

    pub fn has_named_timer(&self, name: &str) -> bool {
        lock(&self.registry).entries.contains_key(name)
    }

    pub fn get_named_timer(&self, name: &str) -> Option<NamedTimerInfo> {
        lock(&self.registry)
            .entries
            .get(name)
            .map(|e| e.to_info(name.to_owned()))
    }

    pub fn next_run_utc_ms(&self, name: &str) -> Option<i64> {
        read_ts(&lock(&self.registry).entries.get(name)?.next_run_utc_ms)
    }

    pub fn pause_named_timer(&self, name: &str) -> bool {
        let reg = lock(&self.registry);
        reg.entries.get(name).is_some_and(|e| {
            e.paused.store(true, Ordering::Release);
            true
        })
    }

    pub fn resume_named_timer(&self, name: &str) -> bool {
        let reg = lock(&self.registry);
        reg.entries.get(name).is_some_and(|e| {
            e.paused.store(false, Ordering::Release);
            true
        })
    }

    pub fn is_named_timer_paused(&self, name: &str) -> Option<bool> {
        lock(&self.registry)
            .entries
            .get(name)
            .map(|e| e.paused.load(Ordering::Acquire))
    }

    pub fn cancel_named_timer(&self, name: &str) -> bool {
        let removed = lock(&self.registry).entries.remove(name);
        if let Some(e) = removed {
            e.cleanup();
            true
        } else {
            false
        }
    }

    pub fn named_timer_count(&self) -> usize {
        lock(&self.registry).entries.len()
    }

    pub fn list_named_timers(&self) -> Vec<NamedTimerInfo> {
        lock(&self.registry)
            .entries
            .iter()
            .map(|(n, e)| e.to_info(n.clone()))
            .collect()
    }
}
