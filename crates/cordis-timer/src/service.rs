use std::cmp::Ordering as CmpOrdering;
use std::collections::{BinaryHeap, HashMap};
use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cordis_core::lock::lock;
use cordis_core::{AbortSignal, AbortSubscription, Context, Scoped, Service};
use tokio::sync::Notify;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::{
    ConflictPolicy, CronSchedule, NamedTimerError, NamedTimerInfo, NamedTimerKind, OverlapPolicy,
    TimerError,
};

const NO_NEXT_RUN: i64 = i64::MIN;
const WALL_CLOCK_RESYNC_MS: i64 = 1_000;
const TIMEOUT_SHARDS: usize = 16;
const FLAG_PAUSED: u8 = 1 << 0;
const FLAG_CANCELLED: u8 = 1 << 1;

static NEXT_THREAD_SHARD: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static THREAD_SHARD: usize =
        NEXT_THREAD_SHARD.fetch_add(1, Ordering::Relaxed) & (TIMEOUT_SHARDS - 1);
}

type DisposeCb = Box<dyn FnOnce() + Send>;
type TriggerCb = Arc<dyn Fn() + Send + Sync>;
type NamedDispatch = (Arc<NamedMetrics>, Arc<InFlightTracker>, TriggerCb);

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

fn resolve_cron_now_ms(anchor: &mut Instant, base_ms: &mut i64) -> i64 {
    let (now, wall_ms) = (Instant::now(), current_utc_ms());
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

struct TimerSub {
    _p: AbortSubscription,
    _s: Option<AbortSubscription>,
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
            return (!self.primary.is_aborted()).then_some(TimerSub { _p: sub, _s: None });
        };
        let cb: Arc<Mutex<Option<DisposeCb>>> = Arc::new(Mutex::new(Some(Box::new(callback))));
        let cb2 = Arc::clone(&cb);
        let s1 = self.primary.on_abort_scoped(move || {
            if let Some(f) = lock(&cb).take() {
                f();
            }
        });
        if self.primary.is_aborted() {
            return None;
        }
        let s2 = secondary.on_abort_scoped(move || {
            if let Some(f) = lock(&cb2).take() {
                f();
            }
        });
        (!secondary.is_aborted()).then_some(TimerSub {
            _p: s1,
            _s: Some(s2),
        })
    }

    fn spawn_interval(
        &self,
        delay: Duration,
        initial_utc: Option<(Option<i64>, Arc<AtomicI64>)>,
        paused: Arc<AtomicBool>,
        anon_guard: Option<AnonDropGuard>,
        cb: TriggerCb,
    ) -> AbortHandle {
        let (scope, start) = (self.clone(), Instant::now() + delay);
        tokio::spawn(async move {
            let _guard = anon_guard;
            let mut ticker = tokio::time::interval_at(start, delay);
            let (mut sched, next_atom) = initial_utc.map_or((None, None), |(s, a)| (s, Some(a)));
            loop {
                ticker.tick().await;
                if scope.is_disposed() {
                    break;
                }
                if let Some(ref a) = next_atom {
                    let base = sched.map_or_else(current_utc_ms, |ms| current_utc_ms().max(ms));
                    sched = add_delay_ms(base, delay);
                    a.store(sched.unwrap_or(NO_NEXT_RUN), Ordering::Release);
                }
                if !paused.load(Ordering::Acquire) {
                    cb();
                }
            }
        })
        .abort_handle()
    }

    fn spawn_cron(
        &self,
        schedule: CronSchedule,
        start_utc_ms: i64,
        next_run_atom: Option<Arc<AtomicI64>>,
        paused: Arc<AtomicBool>,
        anon_guard: Option<AnonDropGuard>,
        cb: TriggerCb,
    ) -> AbortHandle {
        let (scope, mut anchor) = (self.clone(), Instant::now());
        tokio::spawn(async move {
            let _guard = anon_guard;
            let Some(mut next_ms) = schedule.next_utc_millis_after(start_utc_ms) else {
                if let Some(ref a) = next_run_atom {
                    a.store(NO_NEXT_RUN, Ordering::Release);
                }
                return;
            };
            let mut base_ms = start_utc_ms;
            loop {
                if resolve_cron_now_ms(&mut anchor, &mut base_ms) < next_ms {
                    let off = u64::try_from(next_ms.saturating_sub(base_ms)).unwrap_or(0);
                    tokio::time::sleep_until(anchor + Duration::from_millis(off)).await;
                }
                if scope.is_disposed() {
                    break;
                }
                let after_ms = resolve_cron_now_ms(&mut anchor, &mut base_ms);
                let upcoming = schedule.next_utc_millis_after(next_ms.max(after_ms));
                if let Some(ref a) = next_run_atom {
                    a.store(upcoming.unwrap_or(NO_NEXT_RUN), Ordering::Release);
                }
                if !paused.load(Ordering::Acquire) {
                    cb();
                }
                let Some(u) = upcoming else { break };
                next_ms = u;
            }
        })
        .abort_handle()
    }
}

// Lock-free in-flight async execution tracker & metrics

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
        (!self.closed.load(Ordering::SeqCst)).then_some(guard)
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

// Thread-sharded timeout_cb driver (single-allocation entries, zero per-call task)

trait TimeoutTask: Send + Sync {
    fn state(&self) -> &AtomicU8;
    fn is_disposed(&self) -> bool;
    fn fire_if_active(&self);
    fn cancel(&self);
}

struct TimeoutEntry<F> {
    state: AtomicU8,
    scope: TimerScope,
    callback: Mutex<Option<F>>,
}

impl<F: FnOnce() + Send + 'static> TimeoutTask for TimeoutEntry<F> {
    fn state(&self) -> &AtomicU8 {
        &self.state
    }
    fn is_disposed(&self) -> bool {
        self.scope.is_disposed()
    }
    fn fire_if_active(&self) {
        let prev = self.state.fetch_or(FLAG_CANCELLED, Ordering::AcqRel);
        if (prev & (FLAG_CANCELLED | FLAG_PAUSED)) != 0 || self.scope.is_disposed() {
            let _ = lock(&self.callback).take();
        } else if let Some(cb) = lock(&self.callback).take() {
            cb();
        }
    }
    fn cancel(&self) {
        if (self.state.fetch_or(FLAG_CANCELLED, Ordering::AcqRel) & FLAG_CANCELLED) == 0 {
            let _ = lock(&self.callback).take();
        }
    }
}

struct ScheduledTimeout {
    deadline: Instant,
    seq: u64,
    task: Arc<dyn TimeoutTask>,
}
impl PartialEq for ScheduledTimeout {
    fn eq(&self, o: &Self) -> bool {
        (self.deadline, self.seq) == (o.deadline, o.seq)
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
        (o.deadline, o.seq).cmp(&(self.deadline, self.seq))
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
struct TimeoutShard {
    queue: Mutex<ShardQueue>,
    notify: Notify,
}

async fn run_timeout_shard(shard: Arc<TimeoutShard>, provider: AbortSignal) {
    let mut abort_fut = provider.aborted();
    let mut ready: Vec<Arc<dyn TimeoutTask>> = Vec::new();
    loop {
        let deadline_opt = {
            let mut q = lock(&shard.queue);
            if provider.is_aborted() {
                let drained: Vec<_> = q.heap.drain().collect();
                (q.driver_spawned, q.next_wake) = (false, None);
                drop(q);
                drained
                    .into_iter()
                    .for_each(|i| drop(catch_unwind(AssertUnwindSafe(|| i.task.cancel()))));
                return;
            }
            let now = Instant::now();
            while let Some(top) = q.heap.peek() {
                if (top.task.state().load(Ordering::Acquire) & FLAG_CANCELLED) != 0 {
                    q.heap.pop();
                } else if top.deadline <= now || top.task.is_disposed() {
                    ready.push(q.heap.pop().unwrap().task);
                } else {
                    break;
                }
            }
            if !ready.is_empty() {
                q.next_wake = None;
                None
            } else if let Some(deadline) = q.heap.peek().map(|t| t.deadline) {
                q.next_wake = Some(deadline);
                Some(deadline)
            } else if q.closed {
                (q.driver_spawned, q.next_wake) = (false, None);
                return;
            } else {
                q.next_wake = None;
                None
            }
        };
        if !ready.is_empty() {
            ready
                .drain(..)
                .for_each(|t| drop(catch_unwind(AssertUnwindSafe(|| t.fire_if_active()))));
            continue;
        }
        let (mut notified, has_deadline) = (pin!(shard.notify.notified()), deadline_opt.is_some());
        let mut sleep = pin!(tokio::time::sleep_until(
            deadline_opt.unwrap_or_else(Instant::now),
        ));
        poll_fn(|cx| {
            let done = provider.is_aborted()
                || Pin::new(&mut abort_fut).poll(cx).is_ready()
                || notified.as_mut().poll(cx).is_ready()
                || (has_deadline && sleep.as_mut().poll(cx).is_ready());
            if done { Poll::Ready(()) } else { Poll::Pending }
        })
        .await;
    }
}

struct TimeoutDriver {
    shards: [OnceLock<Arc<TimeoutShard>>; TIMEOUT_SHARDS],
    provider: AbortSignal,
}

impl TimeoutDriver {
    fn new(provider: AbortSignal) -> Arc<Self> {
        Arc::new(Self {
            shards: std::array::from_fn(|_| OnceLock::new()),
            provider,
        })
    }

    fn schedule<F: FnOnce() + Send + 'static>(
        &self,
        scope: TimerScope,
        deadline: Instant,
        callback: F,
    ) -> TimerHandle {
        let task: Arc<dyn TimeoutTask> = Arc::new(TimeoutEntry {
            state: AtomicU8::new(0),
            scope,
            callback: Mutex::new(Some(callback)),
        });
        let shard = self.shards[THREAD_SHARD.with(|&i| i)].get_or_init(Arc::default);
        let (spawn, need_wake) = {
            let mut q = lock(&shard.queue);
            if q.closed {
                return TimerHandle::noop();
            }
            if q.heap.len() >= q.compact_at.max(256) {
                q.heap
                    .retain(|i| (i.task.state().load(Ordering::Acquire) & FLAG_CANCELLED) == 0);
                q.compact_at = q.heap.len().saturating_mul(2).max(256);
            }
            let (seq, need_wake) = (q.next_seq, q.next_wake.is_none_or(|w| deadline < w));
            q.next_seq = seq.wrapping_add(1);
            q.heap.push(ScheduledTimeout {
                deadline,
                seq,
                task: Arc::clone(&task),
            });
            (!std::mem::replace(&mut q.driver_spawned, true), need_wake)
        };
        if spawn {
            tokio::spawn(run_timeout_shard(Arc::clone(shard), self.provider.clone()));
        } else if need_wake {
            shard.notify.notify_one();
        }
        TimerHandle(HandleKind::Timeout(task))
    }

    fn cancel_all(&self) {
        for shard in self.shards.iter().filter_map(OnceLock::get) {
            let drained: Vec<_> = lock(&shard.queue).heap.drain().collect();
            drained.into_iter().for_each(|i| i.task.cancel());
        }
    }
}

impl Drop for TimeoutDriver {
    fn drop(&mut self) {
        for shard in self.shards.iter().filter_map(OnceLock::get) {
            lock(&shard.queue).closed = true;
            shard.notify.notify_one();
        }
    }
}

// TimerHandle, ActiveAnon, and NamedRegistry

#[derive(Clone)]
enum HandleKind {
    Noop,
    Timeout(Arc<dyn TimeoutTask>),
    Managed(
        Arc<Mutex<Option<DisposeCb>>>,
        Arc<AtomicBool>,
        Arc<InFlightTracker>,
    ),
}

#[derive(Clone)]
pub struct TimerHandle(HandleKind);

impl TimerHandle {
    fn new<F: FnOnce() + Send + 'static>(
        paused: Arc<AtomicBool>,
        in_flight: Arc<InFlightTracker>,
        f: F,
    ) -> Self {
        Self(HandleKind::Managed(
            Arc::new(Mutex::new(Some(Box::new(f)))),
            paused,
            in_flight,
        ))
    }

    fn noop() -> Self {
        Self(HandleKind::Noop)
    }

    fn set_paused(&self, value: bool) {
        match &self.0 {
            HandleKind::Noop => {}
            HandleKind::Timeout(t) if value => {
                t.state().fetch_or(FLAG_PAUSED, Ordering::AcqRel);
            }
            HandleKind::Timeout(t) => {
                t.state().fetch_and(!FLAG_PAUSED, Ordering::AcqRel);
            }
            HandleKind::Managed(_, paused, _) => paused.store(value, Ordering::Release),
        }
    }

    pub fn dispose(&self) {
        match &self.0 {
            HandleKind::Noop => {}
            HandleKind::Timeout(t) => t.cancel(),
            HandleKind::Managed(dispose_fn, _, in_flight) => {
                in_flight.close();
                if let Some(f) = lock(dispose_fn).take() {
                    f();
                }
            }
        }
    }

    pub async fn dispose_and_wait(&self) {
        self.dispose();
        if let HandleKind::Managed(_, _, in_flight) = &self.0 {
            in_flight.wait().await;
        }
    }

    pub async fn dispose_and_wait_timeout(&self, timeout: Duration) -> Result<(), TimerError> {
        self.dispose();
        match &self.0 {
            HandleKind::Managed(_, _, in_flight) => in_flight.wait_timeout(timeout).await,
            _ => Ok(()),
        }
    }

    pub fn pause(&self) {
        self.set_paused(true);
    }

    pub fn resume(&self) {
        self.set_paused(false);
    }

    pub fn is_paused(&self) -> bool {
        match &self.0 {
            HandleKind::Noop => false,
            HandleKind::Timeout(t) => (t.state().load(Ordering::Acquire) & FLAG_PAUSED) != 0,
            HandleKind::Managed(_, paused, _) => paused.load(Ordering::Acquire),
        }
    }
}

struct ManagedSlot {
    abort: Option<AbortHandle>,
    in_flight: Arc<InFlightTracker>,
    sub: Option<TimerSub>,
}

impl ManagedSlot {
    fn cleanup(self) {
        self.in_flight.close();
        if let Some(a) = self.abort {
            a.abort();
        }
        drop(self.sub);
    }
}

#[derive(Default)]
struct AnonTimers {
    next_id: u64,
    entries: HashMap<u64, ManagedSlot>,
}

struct AnonDropGuard(Arc<Mutex<AnonTimers>>, u64);
impl Drop for AnonDropGuard {
    fn drop(&mut self) {
        drop(lock(&self.0).entries.remove(&self.1));
    }
}

struct NamedEntry {
    generation: u64,
    kind: NamedTimerKind,
    next_run_utc_ms: Arc<AtomicI64>,
    paused: Arc<AtomicBool>,
    metrics: Arc<NamedMetrics>,
    slot: ManagedSlot,
}

impl NamedEntry {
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
        self.entries
            .get(name)
            .is_some_and(|e| e.generation == generation)
            .then(|| self.entries.remove(name))
            .flatten()
    }
}

/// Fiber-scoped timer service backed by `tokio::time` with an O(1) named timer registry.
#[derive(Clone)]
pub struct TimerService {
    scope: TimerScope,
    registry: Arc<Mutex<NamedRegistry>>,
    in_flight: Arc<InFlightTracker>,
    anon: Arc<Mutex<AnonTimers>>,
    timeouts: Arc<TimeoutDriver>,
}

impl Service for TimerService {
    const NAME: &'static str = "std:timer";
    type Metadata = ();
}

impl TimerService {
    pub fn for_context(ctx: &Context) -> Self {
        let scope = TimerScope::from_context(ctx);
        let timeouts = TimeoutDriver::new(scope.primary.clone());
        Self {
            scope,
            registry: Arc::default(),
            in_flight: Arc::default(),
            anon: Arc::default(),
            timeouts,
        }
    }

    pub fn from_scoped(scoped: &Scoped<TimerService>) -> Self {
        Self {
            scope: TimerScope::from_scoped(scoped),
            registry: Arc::clone(&scoped.inner().registry),
            in_flight: Arc::clone(&scoped.inner().in_flight),
            anon: Arc::clone(&scoped.inner().anon),
            timeouts: Arc::clone(&scoped.inner().timeouts),
        }
    }

    #[inline]
    pub fn is_disposed(&self) -> bool {
        self.scope.is_disposed()
    }

    fn cancel_all(&self) {
        self.timeouts.cancel_all();
        let named: Vec<_> = lock(&self.registry).entries.drain().collect();
        named.into_iter().for_each(|(_, e)| e.slot.cleanup());
        let anon: Vec<_> = lock(&self.anon).entries.drain().collect();
        anon.into_iter().for_each(|(_, e)| e.cleanup());
    }

    pub async fn drain(&self) {
        self.cancel_all();
        self.in_flight.wait().await;
    }

    pub async fn drain_timeout(&self, timeout: Duration) -> Result<(), TimerError> {
        self.cancel_all();
        self.in_flight.wait_timeout(timeout).await
    }

    fn finish_managed(
        &self,
        paused: Arc<AtomicBool>,
        tracker: Arc<InFlightTracker>,
        abort: AbortHandle,
        rm: Arc<dyn Fn() + Send + Sync>,
        install: impl FnOnce(AbortHandle, TimerSub) -> Option<TimerSub>,
    ) -> Option<TimerHandle> {
        let (tr_d, ab_d, rm_d) = (Arc::clone(&tracker), abort.clone(), Arc::clone(&rm));
        let Some(sub) = self.scope.on_abort(move || {
            tr_d.close();
            ab_d.abort();
            rm_d();
        }) else {
            tracker.close();
            abort.abort();
            rm();
            return None;
        };
        if let Some(sub) = install(abort.clone(), sub) {
            tracker.close();
            abort.abort();
            drop(sub);
            return Some(TimerHandle::new(paused, tracker, || {}));
        }
        Some(TimerHandle::new(paused, tracker, move || rm()))
    }

    fn spawn_anon(
        &self,
        tracker: Arc<InFlightTracker>,
        spawn: impl FnOnce(Arc<AtomicBool>, AnonDropGuard) -> AbortHandle,
    ) -> TimerHandle {
        if self.scope.is_disposed() {
            tracker.close();
            return TimerHandle::noop();
        }
        let paused = Arc::new(AtomicBool::new(false));
        let id = {
            let mut g = lock(&self.anon);
            g.next_id = g.next_id.wrapping_add(1).max(1);
            let id = g.next_id;
            g.entries.insert(
                id,
                ManagedSlot {
                    abort: None,
                    in_flight: Arc::clone(&tracker),
                    sub: None,
                },
            );
            id
        };
        let abort = spawn(
            Arc::clone(&paused),
            AnonDropGuard(Arc::clone(&self.anon), id),
        );
        let anon_rm = Arc::clone(&self.anon);
        let rm = Arc::new(move || {
            if let Some(e) = lock(&anon_rm).entries.remove(&id) {
                e.cleanup();
            }
        });
        self.finish_managed(paused, tracker, abort, rm, |ab, sub| {
            let mut g = lock(&self.anon);
            if let Some(e) = g.entries.get_mut(&id) {
                (e.abort, e.sub) = (Some(ab), Some(sub));
                None
            } else {
                Some(sub)
            }
        })
        .unwrap_or_else(TimerHandle::noop)
    }

    pub async fn timeout(&self, delay: Duration) -> Result<(), TimerError> {
        if self.scope.is_disposed() {
            return Err(TimerError::Disposed);
        }
        let mut primary_abort = self.scope.primary.aborted();
        let mut secondary_abort = self.scope.secondary.as_ref().map(AbortSignal::aborted);
        let mut sleep = pin!(tokio::time::sleep_until(Instant::now() + delay));
        poll_fn(|cx| {
            if self.scope.is_disposed() {
                Poll::Ready(Err(TimerError::Disposed))
            } else if sleep.as_mut().poll(cx).is_ready() {
                Poll::Ready(if self.scope.is_disposed() {
                    Err(TimerError::Disposed)
                } else {
                    Ok(())
                })
            } else if Pin::new(&mut primary_abort).poll(cx).is_ready()
                || secondary_abort
                    .as_mut()
                    .is_some_and(|f| Pin::new(f).poll(cx).is_ready())
            {
                Poll::Ready(Err(TimerError::Disposed))
            } else {
                Poll::Pending
            }
        })
        .await
    }

    pub fn timeout_cb<F: FnOnce() + Send + 'static>(
        &self,
        delay: Duration,
        callback: F,
    ) -> TimerHandle {
        if self.scope.is_disposed() {
            return TimerHandle::noop();
        }
        self.timeouts
            .schedule(self.scope.clone(), Instant::now() + delay, callback)
    }

    fn wrap_async_cb<F, Fut>(
        &self,
        overlap: OverlapPolicy,
        metrics: Option<Arc<NamedMetrics>>,
        cb: F,
    ) -> (Arc<InFlightTracker>, TriggerCb)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let tracker = Arc::new(InFlightTracker::default());
        let (cb, timer_tr, svc_tr) = (
            Arc::new(cb),
            Arc::clone(&tracker),
            Arc::clone(&self.in_flight),
        );
        let busy = (overlap == OverlapPolicy::Skip).then(|| Arc::new(AtomicBool::new(false)));
        let d: TriggerCb = Arc::new(move || {
            let og = match busy {
                Some(ref flag)
                    if flag
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_err() =>
                {
                    if let Some(ref m) = metrics {
                        m.skipped_count.fetch_add(1, Ordering::AcqRel);
                    }
                    return;
                }
                Some(ref flag) => Some(OverlapGuard(Arc::clone(flag))),
                None => None,
            };
            let Some(tg) = timer_tr.try_acquire() else {
                return;
            };
            let (sg, ag, cb) = (
                svc_tr.acquire(),
                metrics.as_ref().map(NamedMetrics::start_run),
                Arc::clone(&cb),
            );
            tokio::spawn(async move {
                let (_sg, _tg, _og, _ag) = (sg, tg, og, ag);
                cb().await;
            });
        });
        (tracker, d)
    }

    fn wrap_named_cb<F: Fn() + Send + Sync + 'static>(cb: F) -> NamedDispatch {
        let m = Arc::new(NamedMetrics::new());
        let mc = Arc::clone(&m);
        let d: TriggerCb = Arc::new(move || {
            let _g = mc.start_run();
            cb();
        });
        (m, Arc::new(InFlightTracker::default()), d)
    }

    fn wrap_named_async<F, Fut>(&self, overlap: OverlapPolicy, cb: F) -> NamedDispatch
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let m = Arc::new(NamedMetrics::new());
        let (tr, d) = self.wrap_async_cb(overlap, Some(Arc::clone(&m)), cb);
        (m, tr, d)
    }

    pub fn interval_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        delay: Duration,
        cb: F,
    ) -> TimerHandle {
        self.spawn_anon(Arc::default(), |p, g| {
            self.scope
                .spawn_interval(normalize_delay(delay), None, p, Some(g), Arc::new(cb))
        })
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
        let (tr, d) = self.wrap_async_cb(overlap, None, cb);
        self.spawn_anon(tr, |p, g| {
            self.scope
                .spawn_interval(normalize_delay(delay), None, p, Some(g), d)
        })
    }

    pub fn cron_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        sched: &CronSchedule,
        cb: F,
    ) -> TimerHandle {
        self.spawn_anon(Arc::default(), |p, g| {
            let cb: TriggerCb = Arc::new(cb);
            self.scope
                .spawn_cron(sched.clone(), current_utc_ms(), None, p, Some(g), cb)
        })
    }

    pub fn cron_async<F, Fut>(
        &self,
        sched: &CronSchedule,
        overlap: OverlapPolicy,
        cb: F,
    ) -> TimerHandle
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (tr, d) = self.wrap_async_cb(overlap, None, cb);
        self.spawn_anon(tr, |p, g| {
            self.scope
                .spawn_cron(sched.clone(), current_utc_ms(), None, p, Some(g), d)
        })
    }

    // O(1) Named Timer Registry

    fn register_named(
        &self,
        name: String,
        kind: NamedTimerKind,
        initial_next_ms: Option<i64>,
        policy: ConflictPolicy,
        (metrics, tracker): (Arc<NamedMetrics>, Arc<InFlightTracker>),
        spawn: impl FnOnce(u64, Arc<AtomicI64>, Arc<AtomicBool>) -> AbortHandle,
    ) -> Result<TimerHandle, NamedTimerError> {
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
                name.clone(),
                NamedEntry {
                    generation,
                    kind,
                    next_run_utc_ms: Arc::clone(&next_atom),
                    paused: Arc::clone(&paused),
                    metrics,
                    slot: ManagedSlot {
                        abort: None,
                        in_flight: Arc::clone(&tracker),
                        sub: None,
                    },
                },
            );
            (generation, next_atom, paused, old)
        };
        if let Some(old) = old {
            old.slot.cleanup();
        }
        let abort = spawn(generation, next_atom, Arc::clone(&paused));
        let (reg_rm, name_rm) = (Arc::clone(&self.registry), name.clone());
        let rm = Arc::new(move || {
            if let Some(e) = lock(&reg_rm).remove_if_gen(&name_rm, generation) {
                e.slot.cleanup();
            }
        });
        self.finish_managed(paused, tracker, abort, rm, |ab, sub| {
            let mut reg = lock(&self.registry);
            if let Some(e) = reg.entries.get_mut(&name)
                && e.generation == generation
            {
                (e.slot.abort, e.slot.sub) = (Some(ab), Some(sub));
                None
            } else {
                Some(sub)
            }
        })
        .ok_or(NamedTimerError::Disposed)
    }

    fn register_named_cron(
        &self,
        name: String,
        sched: CronSchedule,
        pol: ConflictPolicy,
        (m, tr, cb): NamedDispatch,
    ) -> Result<TimerHandle, NamedTimerError> {
        let start = current_utc_ms();
        let kind = NamedTimerKind::Cron {
            expression: sched.expression().to_owned(),
            utc_offset_secs: sched.utc_offset_secs(),
        };
        let next = sched.next_utc_millis_after(start);
        self.register_named(name, kind, next, pol, (m, tr), |_, n, p| {
            self.scope.spawn_cron(sched, start, Some(n), p, None, cb)
        })
    }

    pub fn named_cron_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        schedule: CronSchedule,
        policy: ConflictPolicy,
        cb: F,
    ) -> Result<TimerHandle, NamedTimerError> {
        self.register_named_cron(name.into(), schedule, policy, Self::wrap_named_cb(cb))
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
        let d = self.wrap_named_async(overlap, cb);
        self.register_named_cron(name.into(), schedule, policy, d)
    }

    fn register_named_interval(
        &self,
        name: String,
        delay: Duration,
        pol: ConflictPolicy,
        (m, tr, cb): NamedDispatch,
    ) -> Result<TimerHandle, NamedTimerError> {
        let delay = normalize_delay(delay);
        let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        let init = add_delay_ms(current_utc_ms(), delay);
        let kind = NamedTimerKind::Interval { delay_ms };
        self.register_named(name, kind, init, pol, (m, tr), |_, n, p| {
            self.scope
                .spawn_interval(delay, Some((init, n)), p, None, cb)
        })
    }

    pub fn named_interval_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        cb: F,
    ) -> Result<TimerHandle, NamedTimerError> {
        self.register_named_interval(name.into(), delay, policy, Self::wrap_named_cb(cb))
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
        let d = self.wrap_named_async(overlap, cb);
        self.register_named_interval(name.into(), delay, policy, d)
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
        let (scope, reg_t, name_t, m_t) = (
            self.scope.clone(),
            Arc::clone(&self.registry),
            name.clone(),
            Arc::clone(&m),
        );
        let deadline = Instant::now() + delay;
        self.register_named(
            name,
            NamedTimerKind::Timeout { delay_ms },
            add_delay_ms(current_utc_ms(), delay),
            policy,
            (m, Arc::new(InFlightTracker::default())),
            move |generation, _, paused| {
                tokio::spawn(async move {
                    tokio::time::sleep_until(deadline).await;
                    drop(lock(&reg_t).remove_if_gen(&name_t, generation));
                    if !scope.is_disposed() && !paused.load(Ordering::Acquire) {
                        let _g = m_t.start_run();
                        cb();
                    }
                })
                .abort_handle()
            },
        )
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

    fn set_named_paused(&self, name: &str, paused: bool) -> bool {
        lock(&self.registry).entries.get(name).is_some_and(|e| {
            e.paused.store(paused, Ordering::Release);
            true
        })
    }

    pub fn pause_named_timer(&self, name: &str) -> bool {
        self.set_named_paused(name, true)
    }

    pub fn resume_named_timer(&self, name: &str) -> bool {
        self.set_named_paused(name, false)
    }

    pub fn is_named_timer_paused(&self, name: &str) -> Option<bool> {
        lock(&self.registry)
            .entries
            .get(name)
            .map(|e| e.paused.load(Ordering::Acquire))
    }

    pub fn cancel_named_timer(&self, name: &str) -> bool {
        lock(&self.registry)
            .entries
            .remove(name)
            .map(|e| e.slot.cleanup())
            .is_some()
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
