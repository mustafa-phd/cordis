use std::cmp::Ordering as CmpOrdering;
use std::collections::{BinaryHeap, HashMap};
use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cordis_core::{AbortSignal, Context, Scoped, Service, lock::lock};
use tokio::{sync::Notify, task::AbortHandle, time::Instant};

use crate::{
    ConflictPolicy, CronSchedule, NamedTimerError, NamedTimerInfo, NamedTimerKind, OverlapPolicy,
};

const NO_NEXT_RUN: i64 = i64::MIN;
const WALL_CLOCK_RESYNC_MS: i64 = 1_000;
const TIMEOUT_SHARDS: usize = 16;

static NEXT_THREAD_SHARD: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static THREAD_SHARD: usize =
        NEXT_THREAD_SHARD.fetch_add(1, Ordering::Relaxed) & (TIMEOUT_SHARDS - 1);
}

type RegistryMap = Arc<Mutex<(u64, HashMap<String, NamedEntry>)>>;
type NamedResult = Result<TimerHandle, NamedTimerError>;

fn current_utc_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0))
}

fn ms_u64(d: Duration) -> u64 {
    d.as_millis().min(u128::from(u64::MAX)) as u64
}

fn add_delay_ms(base: i64, delay: Duration) -> Option<i64> {
    base.checked_add(i64::try_from(delay.as_millis()).ok()?)
}

fn resolve_cron_now_ms(anchor: &mut Instant, base: &mut i64) -> i64 {
    let (now, wall) = (Instant::now(), current_utc_ms());
    let elapsed =
        i64::try_from(now.saturating_duration_since(*anchor).as_millis()).unwrap_or(i64::MAX);
    let virt = base.saturating_add(elapsed);
    if wall > virt.saturating_add(WALL_CLOCK_RESYNC_MS) {
        (*anchor, *base) = (now, wall);
        wall
    } else {
        virt
    }
}

fn remove_if_gen(m: &mut HashMap<String, NamedEntry>, k: &str, g: u64) -> Option<NamedEntry> {
    if m.get(k).is_some_and(|e| e.0 == g) {
        m.remove(k)
    } else {
        None
    }
}

#[derive(Clone)]
struct TimerScope(AbortSignal, Option<AbortSignal>);

impl TimerScope {
    #[inline]
    fn is_disposed(&self) -> bool {
        self.0.is_aborted() || self.1.as_ref().is_some_and(AbortSignal::is_aborted)
    }

    async fn race_abort<F: Future>(&self, fut: F) -> Option<F::Output> {
        if self.is_disposed() {
            return None;
        }
        let (mut fut, mut p) = (pin!(fut), self.0.aborted());
        let mut s = self.1.as_ref().map(AbortSignal::aborted);
        poll_fn(|cx| {
            if self.is_disposed()
                || Pin::new(&mut p).poll(cx).is_ready()
                || s.as_mut().is_some_and(|f| Pin::new(f).poll(cx).is_ready())
            {
                Poll::Ready(None)
            } else {
                fut.as_mut().poll(cx).map(Some)
            }
        })
        .await
    }

    async fn run_interval(
        self,
        start: Instant,
        d: Duration,
        mut sched: Option<i64>,
        track_sched: bool,
        mut on_tick: impl FnMut(Option<i64>),
    ) {
        let mut ticker = tokio::time::interval_at(start, d);
        while self.race_abort(ticker.tick()).await.is_some() {
            let next = if track_sched {
                let base = sched.map_or_else(current_utc_ms, |ms| current_utc_ms().max(ms));
                sched = add_delay_ms(base, d);
                sched
            } else {
                None
            };
            on_tick(next);
        }
    }

    async fn run_cron(
        self,
        mut anchor: Instant,
        sched: CronSchedule,
        mut base: i64,
        mut on_tick: impl FnMut(Option<i64>),
    ) {
        let mut next = sched.next_utc_millis_after(base);
        while let Some(due) = next {
            if resolve_cron_now_ms(&mut anchor, &mut base) < due {
                let off = u64::try_from(due.saturating_sub(base)).unwrap_or(0);
                let wake = tokio::time::sleep_until(anchor + Duration::from_millis(off));
                if self.race_abort(wake).await.is_none() {
                    break;
                }
            } else if self.is_disposed() {
                break;
            }
            let now = resolve_cron_now_ms(&mut anchor, &mut base);
            next = sched.next_utc_millis_after(due.max(now));
            on_tick(next);
        }
    }
}

struct ActiveGuard(Arc<AtomicUsize>);

impl ActiveGuard {
    fn acquire(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(counter))
    }

    fn try_acquire_exclusive(counter: &Arc<AtomicUsize>) -> Option<Self> {
        counter
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(Arc::clone(counter)))
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
struct InFlightState {
    closed: bool,
    handles: Vec<AbortHandle>,
}

#[derive(Default)]
struct InFlightTasks(Mutex<InFlightState>);

impl InFlightTasks {
    fn track(&self, handle: AbortHandle) {
        let mut state = lock(&self.0);
        if state.closed {
            drop(state);
            handle.abort();
            return;
        }
        state.handles.retain(|h| !h.is_finished());
        state.handles.push(handle);
    }

    fn abort_all(&self) {
        let handles = {
            let mut state = lock(&self.0);
            state.closed = true;
            std::mem::take(&mut state.handles)
        };
        for h in handles {
            h.abort();
        }
    }
}

struct AsyncRunner {
    scope: TimerScope,
    overlap: OverlapPolicy,
    state: Option<Arc<NamedState>>,
    active: Arc<AtomicUsize>,
    in_flight: Arc<InFlightTasks>,
}

impl AsyncRunner {
    fn new(
        scope: TimerScope,
        overlap: OverlapPolicy,
        state: Option<Arc<NamedState>>,
        in_flight: Arc<InFlightTasks>,
    ) -> Self {
        let active = state
            .as_ref()
            .map_or_else(Arc::default, |st| Arc::clone(&st.active));
        Self {
            scope,
            overlap,
            state,
            active,
            in_flight,
        }
    }

    fn on_tick<F, Fut>(&self, next: Option<i64>, cb: &F)
    where
        F: Fn() -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        if let Some(st) = &self.state {
            st.next_ms
                .store(next.unwrap_or(NO_NEXT_RUN), Ordering::Release);
            if st.paused.load(Ordering::Acquire) {
                st.skipped.fetch_add(1, Ordering::AcqRel);
                return;
            }
        }
        if self.scope.is_disposed() {
            return;
        }
        let guard = match self.overlap {
            OverlapPolicy::SkipIfRunning => {
                let Some(guard) = ActiveGuard::try_acquire_exclusive(&self.active) else {
                    if let Some(st) = &self.state {
                        st.skipped.fetch_add(1, Ordering::AcqRel);
                    }
                    return;
                };
                guard
            }
            OverlapPolicy::AllowConcurrent => ActiveGuard::acquire(&self.active),
        };
        if let Some(st) = &self.state {
            st.last_ms.store(current_utc_ms(), Ordering::Release);
            st.runs.fetch_add(1, Ordering::AcqRel);
        }
        let Ok(fut) = catch_unwind(AssertUnwindSafe(cb)) else {
            return;
        };
        let scope = self.scope.clone();
        let handle = tokio::spawn(async move {
            let _guard = guard;
            let _ = scope.race_abort(fut).await;
        })
        .abort_handle();
        self.in_flight.track(handle);
    }
}

impl Drop for AsyncRunner {
    fn drop(&mut self) {
        self.in_flight.abort_all();
    }
}

struct NamedState {
    next_ms: AtomicI64,
    paused: AtomicBool,
    last_ms: AtomicI64,
    runs: AtomicU64,
    skipped: AtomicU64,
    active: Arc<AtomicUsize>,
}

impl NamedState {
    fn new(next: Option<i64>) -> Arc<Self> {
        Arc::new(Self {
            next_ms: AtomicI64::new(next.unwrap_or(NO_NEXT_RUN)),
            paused: AtomicBool::new(false),
            last_ms: AtomicI64::new(NO_NEXT_RUN),
            runs: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
            active: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn run(&self, f: impl FnOnce()) {
        self.last_ms.store(current_utc_ms(), Ordering::Release);
        self.runs.fetch_add(1, Ordering::AcqRel);
        let _guard = ActiveGuard::acquire(&self.active);
        f();
    }

    fn fire(&self, next: Option<i64>, cb: &impl Fn()) {
        self.next_ms
            .store(next.unwrap_or(NO_NEXT_RUN), Ordering::Release);
        if self.paused.load(Ordering::Acquire) {
            self.skipped.fetch_add(1, Ordering::AcqRel);
        } else {
            self.run(cb);
        }
    }

    fn to_info(&self, name: String, kind: NamedTimerKind) -> NamedTimerInfo {
        let ts = |a: &AtomicI64| Some(a.load(Ordering::Acquire)).filter(|&v| v != NO_NEXT_RUN);
        NamedTimerInfo {
            name,
            kind,
            next_run_utc_ms: ts(&self.next_ms),
            paused: self.paused.load(Ordering::Acquire),
            last_run_utc_ms: ts(&self.last_ms),
            run_count: self.runs.load(Ordering::Acquire),
            skipped_count: self.skipped.load(Ordering::Acquire),
            running: self.active.load(Ordering::Acquire) > 0,
        }
    }
}

// Thread-sharded timeout_cb driver (single-allocation entries, zero per-call task)

trait TimeoutTask: Send + Sync {
    fn is_cancelled(&self) -> bool;
    fn is_disposed(&self) -> bool;
    fn finish(&self, fire: bool);
}

struct TimeoutEntry<F>(AtomicBool, TimerScope, Mutex<Option<F>>);

impl<F: FnOnce() + Send + 'static> TimeoutTask for TimeoutEntry<F> {
    fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
    fn is_disposed(&self) -> bool {
        self.1.is_disposed()
    }
    fn finish(&self, fire: bool) {
        if !self.0.swap(true, Ordering::AcqRel)
            && let Some(cb) = lock(&self.2).take()
            && fire
            && !self.1.is_disposed()
        {
            cb();
        }
    }
}

struct ScheduledTimeout(Instant, u64, Arc<dyn TimeoutTask>);
impl PartialEq for ScheduledTimeout {
    fn eq(&self, o: &Self) -> bool {
        (self.0, self.1) == (o.0, o.1)
    }
}
impl Eq for ScheduledTimeout {}
impl PartialOrd for ScheduledTimeout {
    fn partial_cmp(&self, o: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(o))
    }
}
impl Ord for ScheduledTimeout {
    fn cmp(&self, o: &Self) -> CmpOrdering {
        (o.0, o.1).cmp(&(self.0, self.1))
    }
}

#[derive(Default)]
struct ShardQueue {
    heap: BinaryHeap<ScheduledTimeout>,
    driver_spawned: bool,
    closed: bool,
    next_seq: u64,
    next_wake: Option<Instant>,
    compact_at: usize,
}

#[derive(Default)]
struct TimeoutShard(Mutex<ShardQueue>, Notify);

async fn run_timeout_shard(shard: Arc<TimeoutShard>, provider: AbortSignal) {
    let (mut abort_fut, mut ready) = (provider.aborted(), Vec::<Arc<dyn TimeoutTask>>::new());
    loop {
        let wake = {
            let mut q = lock(&shard.0);
            if provider.is_aborted() {
                let drained: Vec<_> = q.heap.drain().collect();
                (q.driver_spawned, q.next_wake) = (false, None);
                drop(q);
                for i in drained {
                    let _ = catch_unwind(AssertUnwindSafe(|| i.2.finish(false)));
                }
                return;
            }
            let now = Instant::now();
            while let Some(top) = q.heap.peek() {
                if top.2.is_cancelled() {
                    q.heap.pop();
                } else if top.0 <= now || top.2.is_disposed() {
                    ready.push(q.heap.pop().unwrap().2);
                } else {
                    break;
                }
            }
            q.next_wake = if ready.is_empty() {
                q.heap.peek().map(|t| t.0)
            } else {
                None
            };
            if ready.is_empty() && q.next_wake.is_none() && q.closed {
                q.driver_spawned = false;
                return;
            }
            q.next_wake
        };
        if !ready.is_empty() {
            for t in ready.drain(..) {
                let _ = catch_unwind(AssertUnwindSafe(|| t.finish(true)));
            }
            continue;
        }
        let (mut notified, has_wake) = (pin!(shard.1.notified()), wake.is_some());
        let mut sleep = pin!(tokio::time::sleep_until(wake.unwrap_or_else(Instant::now)));
        poll_fn(|cx| {
            let done = provider.is_aborted()
                || Pin::new(&mut abort_fut).poll(cx).is_ready()
                || notified.as_mut().poll(cx).is_ready()
                || (has_wake && sleep.as_mut().poll(cx).is_ready());
            if done { Poll::Ready(()) } else { Poll::Pending }
        })
        .await;
    }
}

struct TimeoutDriver([OnceLock<Arc<TimeoutShard>>; TIMEOUT_SHARDS], AbortSignal);

impl TimeoutDriver {
    fn schedule<F: FnOnce() + Send + 'static>(
        &self,
        scope: TimerScope,
        deadline: Instant,
        cb: F,
    ) -> TimerHandle {
        let entry = TimeoutEntry(AtomicBool::new(false), scope, Mutex::new(Some(cb)));
        let task: Arc<dyn TimeoutTask> = Arc::new(entry);
        let shard = self.0[THREAD_SHARD.with(|&i| i)].get_or_init(Arc::default);
        let (spawn, wake) = {
            let mut q = lock(&shard.0);
            if q.closed {
                return TimerHandle(HandleKind::Noop);
            }
            if q.heap.len() >= q.compact_at.max(256) {
                q.heap.retain(|i| !i.2.is_cancelled());
                q.compact_at = q.heap.len().saturating_mul(2).max(256);
            }
            let (seq, wake) = (q.next_seq, q.next_wake.is_none_or(|w| deadline < w));
            q.next_seq = seq.wrapping_add(1);
            q.heap
                .push(ScheduledTimeout(deadline, seq, Arc::clone(&task)));
            (!std::mem::replace(&mut q.driver_spawned, true), wake)
        };
        if spawn {
            tokio::spawn(run_timeout_shard(Arc::clone(shard), self.1.clone()));
        } else if wake {
            shard.1.notify_one();
        }
        TimerHandle(HandleKind::Timeout(task))
    }
}

impl Drop for TimeoutDriver {
    fn drop(&mut self) {
        for shard in self.0.iter().filter_map(OnceLock::get) {
            lock(&shard.0).closed = true;
            shard.1.notify_one();
        }
    }
}

#[derive(Clone)]
enum HandleKind {
    Noop,
    Timeout(Arc<dyn TimeoutTask>),
    Abort(AbortHandle, Option<Arc<InFlightTasks>>),
    Named(RegistryMap, String, u64),
}

#[derive(Clone)]
pub struct TimerHandle(HandleKind);

impl TimerHandle {
    pub fn dispose(&self) {
        match &self.0 {
            HandleKind::Noop => {}
            HandleKind::Timeout(t) => t.finish(false),
            HandleKind::Abort(ab, in_flight) => {
                ab.abort();
                if let Some(tasks) = in_flight {
                    tasks.abort_all();
                }
            }
            HandleKind::Named(reg, name, gen_id) => {
                if let Some(e) = remove_if_gen(&mut lock(reg).1, name, *gen_id) {
                    e.abort();
                }
            }
        }
    }
}

struct NamedEntry(
    u64,
    NamedTimerKind,
    TimerScope,
    Arc<NamedState>,
    AbortHandle,
    Option<Arc<InFlightTasks>>,
);

impl NamedEntry {
    fn abort(&self) {
        self.4.abort();
        if let Some(tasks) = &self.5 {
            tasks.abort_all();
        }
    }
}

struct NamedGuard {
    registry: RegistryMap,
    name: String,
    gen_id: u64,
    state: Arc<NamedState>,
}

impl Drop for NamedGuard {
    fn drop(&mut self) {
        self.state.next_ms.store(NO_NEXT_RUN, Ordering::Release);
        let _ = remove_if_gen(&mut lock(&self.registry).1, &self.name, self.gen_id);
    }
}

/// Fiber-scoped timer service backed by `tokio::time` with an O(1) named timer registry.
#[derive(Clone)]
pub struct TimerService {
    scope: TimerScope,
    registry: RegistryMap,
    timeouts: Arc<TimeoutDriver>,
}

impl Service for TimerService {
    const NAME: &'static str = "std:timer";
    type Metadata = ();
}

impl TimerService {
    pub fn for_context(ctx: &Context) -> Self {
        let p = ctx.fiber().signal();
        let shards = std::array::from_fn(|_| OnceLock::new());
        Self {
            scope: TimerScope(p.clone(), None),
            registry: Arc::default(),
            timeouts: Arc::new(TimeoutDriver(shards, p)),
        }
    }

    pub fn from_scoped(scoped: &Scoped<TimerService>) -> Self {
        let p = scoped.use_site().fiber().signal();
        let d = scoped.def_site().fiber().signal();
        Self {
            scope: TimerScope(p.clone(), (!p.ptr_eq(&d)).then_some(d)),
            registry: Arc::clone(&scoped.inner().registry),
            timeouts: Arc::clone(&scoped.inner().timeouts),
        }
    }

    #[inline]
    pub fn is_disposed(&self) -> bool {
        self.scope.is_disposed()
    }

    fn spawn_abort<F: Future<Output = ()> + Send + 'static>(
        &self,
        in_flight: Option<Arc<InFlightTasks>>,
        make: impl FnOnce(TimerScope) -> F,
    ) -> TimerHandle {
        if self.scope.is_disposed() {
            return TimerHandle(HandleKind::Noop);
        }
        let ab = tokio::spawn(make(self.scope.clone())).abort_handle();
        TimerHandle(HandleKind::Abort(ab, in_flight))
    }

    pub fn timeout_cb<F: FnOnce() + Send + 'static>(&self, delay: Duration, cb: F) -> TimerHandle {
        if self.scope.is_disposed() {
            return TimerHandle(HandleKind::Noop);
        }
        self.timeouts
            .schedule(self.scope.clone(), Instant::now() + delay, cb)
    }

    pub fn timeout_async<F, Fut>(&self, delay: Duration, cb: F) -> TimerHandle
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let dl = Instant::now() + delay;
        self.spawn_abort(None, move |s| async move {
            if s.race_abort(tokio::time::sleep_until(dl)).await.is_some() && !s.is_disposed() {
                let _ = s.race_abort(cb()).await;
            }
        })
    }

    pub fn interval_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        delay: Duration,
        cb: F,
    ) -> TimerHandle {
        let d = delay.max(Duration::from_millis(1));
        self.spawn_abort(None, move |s| {
            s.run_interval(Instant::now() + d, d, None, false, move |_| cb())
        })
    }

    pub fn interval_async<F, Fut>(
        &self,
        delay: Duration,
        overlap: OverlapPolicy,
        cb: F,
    ) -> TimerHandle
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let d = delay.max(Duration::from_millis(1));
        let in_flight = Arc::new(InFlightTasks::default());
        self.spawn_abort(Some(Arc::clone(&in_flight)), move |s| {
            let runner = AsyncRunner::new(s.clone(), overlap, None, in_flight);
            s.run_interval(Instant::now() + d, d, None, false, move |next| {
                runner.on_tick(next, &cb);
            })
        })
    }

    pub fn cron_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        sched: &CronSchedule,
        cb: F,
    ) -> TimerHandle {
        let sched = sched.clone();
        self.spawn_abort(None, move |s| {
            s.run_cron(Instant::now(), sched, current_utc_ms(), move |_| cb())
        })
    }

    pub fn cron_async<F, Fut>(
        &self,
        sched: &CronSchedule,
        overlap: OverlapPolicy,
        cb: F,
    ) -> TimerHandle
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let sched = sched.clone();
        let in_flight = Arc::new(InFlightTasks::default());
        self.spawn_abort(Some(Arc::clone(&in_flight)), move |s| {
            let runner = AsyncRunner::new(s.clone(), overlap, None, in_flight);
            s.run_cron(Instant::now(), sched, current_utc_ms(), move |next| {
                runner.on_tick(next, &cb);
            })
        })
    }

    fn register_named<Fut: Future<Output = ()> + Send + 'static>(
        &self,
        name: String,
        kind: NamedTimerKind,
        next: Option<i64>,
        policy: ConflictPolicy,
        in_flight: Option<Arc<InFlightTasks>>,
        make: impl FnOnce(Arc<NamedState>) -> Fut,
    ) -> NamedResult {
        if name.is_empty() {
            return Err(NamedTimerError::EmptyName);
        }
        let mut reg = lock(&self.registry);
        if self.scope.is_disposed() {
            return Err(NamedTimerError::Disposed);
        }
        if reg.1.get(&name).is_some_and(|e| !e.2.is_disposed()) && policy == ConflictPolicy::Reject
        {
            return Err(NamedTimerError::AlreadyExists(name));
        }
        reg.0 = reg.0.wrapping_add(1).max(1);
        let (gen_id, state) = (reg.0, NamedState::new(next));
        let (rc, nc, sc) = (Arc::clone(&self.registry), name.clone(), Arc::clone(&state));
        let fut = make(Arc::clone(&state));
        let abort = tokio::spawn(async move {
            let _guard = NamedGuard {
                registry: rc,
                name: nc,
                gen_id,
                state: sc,
            };
            fut.await;
        })
        .abort_handle();
        let entry = NamedEntry(gen_id, kind, self.scope.clone(), state, abort, in_flight);
        let old = reg.1.insert(name.clone(), entry);
        drop(reg);
        if let Some(old) = old {
            old.abort();
        }
        let h = HandleKind::Named(Arc::clone(&self.registry), name, gen_id);
        Ok(TimerHandle(h))
    }

    pub fn named_cron_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        sched: CronSchedule,
        policy: ConflictPolicy,
        cb: F,
    ) -> NamedResult {
        let (anchor, start, scope) = (Instant::now(), current_utc_ms(), self.scope.clone());
        let next = sched.next_utc_millis_after(start);
        let kind = NamedTimerKind::Cron {
            expression: sched.expression().to_owned(),
            utc_offset_secs: sched.utc_offset_secs(),
        };
        self.register_named(name.into(), kind, next, policy, None, move |st| {
            scope.run_cron(anchor, sched, start, move |next| st.fire(next, &cb))
        })
    }

    pub fn named_cron_async<F, Fut>(
        &self,
        name: impl Into<String>,
        sched: CronSchedule,
        policy: ConflictPolicy,
        overlap: OverlapPolicy,
        cb: F,
    ) -> NamedResult
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (anchor, start, scope) = (Instant::now(), current_utc_ms(), self.scope.clone());
        let next = sched.next_utc_millis_after(start);
        let kind = NamedTimerKind::Cron {
            expression: sched.expression().to_owned(),
            utc_offset_secs: sched.utc_offset_secs(),
        };
        let in_flight = Arc::new(InFlightTasks::default());
        self.register_named(
            name.into(),
            kind,
            next,
            policy,
            Some(Arc::clone(&in_flight)),
            move |st| {
                let runner = AsyncRunner::new(scope.clone(), overlap, Some(st), in_flight);
                scope.run_cron(anchor, sched, start, move |next| {
                    runner.on_tick(next, &cb);
                })
            },
        )
    }

    pub fn named_interval_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        cb: F,
    ) -> NamedResult {
        let d = delay.max(Duration::from_millis(1));
        let kind = NamedTimerKind::Interval {
            delay_ms: ms_u64(d),
        };
        let (start, init, scope) = (
            Instant::now() + d,
            add_delay_ms(current_utc_ms(), d),
            self.scope.clone(),
        );
        self.register_named(name.into(), kind, init, policy, None, move |st| {
            scope.run_interval(start, d, init, true, move |next| st.fire(next, &cb))
        })
    }

    pub fn named_interval_async<F, Fut>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        overlap: OverlapPolicy,
        cb: F,
    ) -> NamedResult
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let d = delay.max(Duration::from_millis(1));
        let kind = NamedTimerKind::Interval {
            delay_ms: ms_u64(d),
        };
        let (start, init, scope) = (
            Instant::now() + d,
            add_delay_ms(current_utc_ms(), d),
            self.scope.clone(),
        );
        let in_flight = Arc::new(InFlightTasks::default());
        self.register_named(
            name.into(),
            kind,
            init,
            policy,
            Some(Arc::clone(&in_flight)),
            move |st| {
                let runner = AsyncRunner::new(scope.clone(), overlap, Some(st), in_flight);
                scope.run_interval(start, d, init, true, move |next| {
                    runner.on_tick(next, &cb);
                })
            },
        )
    }

    pub fn named_timeout_cb<F: FnOnce() + Send + 'static>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        cb: F,
    ) -> NamedResult {
        let kind = NamedTimerKind::Timeout {
            delay_ms: ms_u64(delay),
        };
        let (scope, dl, init) = (
            self.scope.clone(),
            Instant::now() + delay,
            add_delay_ms(current_utc_ms(), delay),
        );
        self.register_named(
            name.into(),
            kind,
            init,
            policy,
            None,
            move |st| async move {
                let wake = tokio::time::sleep_until(dl);
                if scope.race_abort(wake).await.is_some() {
                    if st.paused.load(Ordering::Acquire) {
                        st.skipped.fetch_add(1, Ordering::AcqRel);
                    } else {
                        st.run(cb);
                    }
                }
            },
        )
    }

    pub fn named_timeout_async<F, Fut>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        cb: F,
    ) -> NamedResult
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let kind = NamedTimerKind::Timeout {
            delay_ms: ms_u64(delay),
        };
        let (scope, dl, init) = (
            self.scope.clone(),
            Instant::now() + delay,
            add_delay_ms(current_utc_ms(), delay),
        );
        self.register_named(
            name.into(),
            kind,
            init,
            policy,
            None,
            move |st| async move {
                let wake = tokio::time::sleep_until(dl);
                if scope.race_abort(wake).await.is_some() {
                    st.next_ms.store(NO_NEXT_RUN, Ordering::Release);
                    if st.paused.load(Ordering::Acquire) {
                        st.skipped.fetch_add(1, Ordering::AcqRel);
                    } else if !scope.is_disposed() {
                        st.last_ms.store(current_utc_ms(), Ordering::Release);
                        st.runs.fetch_add(1, Ordering::AcqRel);
                        let _guard = ActiveGuard::acquire(&st.active);
                        let _ = scope.race_abort(cb()).await;
                    }
                }
            },
        )
    }

    fn with_named<T>(&self, name: &str, f: impl FnOnce(&NamedEntry) -> T) -> Option<T> {
        lock(&self.registry)
            .1
            .get(name)
            .filter(|e| !e.2.is_disposed())
            .map(f)
    }

    pub fn get_named_timer(&self, name: &str) -> Option<NamedTimerInfo> {
        self.with_named(name, |e| e.3.to_info(name.to_owned(), e.1.clone()))
    }

    pub fn pause_named_timer(&self, name: &str) -> bool {
        self.with_named(name, |e| e.3.paused.store(true, Ordering::Release))
            .is_some()
    }

    pub fn resume_named_timer(&self, name: &str) -> bool {
        self.with_named(name, |e| e.3.paused.store(false, Ordering::Release))
            .is_some()
    }
}
