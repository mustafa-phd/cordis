use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cordis_core::{AbortSignal, Context, Scoped, Service, lock::lock};
use tokio::task::AbortHandle;
use tokio::time::{Instant, MissedTickBehavior};

use crate::{ConflictPolicy, CronSchedule, NamedTimerError, NamedTimerInfo, NamedTimerKind};

const NO_NEXT_RUN: i64 = i64::MIN;
const WALL_CLOCK_RESYNC_MS: i64 = 1_000;

type RegistryMap = Arc<Mutex<(u64, HashMap<String, NamedEntry>)>>;
type TimeoutSlot = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;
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
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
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
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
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

#[derive(Clone)]
enum HandleKind {
    Noop,
    Timeout(AbortHandle, TimeoutSlot),
    Abort(AbortHandle),
    Named(RegistryMap, String, u64),
}

#[derive(Clone)]
pub struct TimerHandle(HandleKind);

impl TimerHandle {
    pub fn dispose(&self) {
        match &self.0 {
            HandleKind::Noop => {}
            HandleKind::Timeout(ab, slot) => {
                ab.abort();
                drop(lock(slot).take());
            }
            HandleKind::Abort(ab) => ab.abort(),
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
);

impl NamedEntry {
    fn abort(&self) {
        self.4.abort();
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
}

impl Service for TimerService {
    const NAME: &'static str = "std:timer";
    type Metadata = ();
}

impl TimerService {
    pub fn for_context(ctx: &Context) -> Self {
        Self {
            scope: TimerScope(ctx.fiber().signal(), None),
            registry: Arc::default(),
        }
    }

    pub fn from_scoped(scoped: &Scoped<TimerService>) -> Self {
        let p = scoped.use_site().fiber().signal();
        let d = scoped.def_site().fiber().signal();
        Self {
            scope: TimerScope(p.clone(), (!p.ptr_eq(&d)).then_some(d)),
            registry: Arc::clone(&scoped.inner().registry),
        }
    }

    #[inline]
    pub fn is_disposed(&self) -> bool {
        self.scope.is_disposed()
    }

    fn spawn_abort<F: Future<Output = ()> + Send + 'static>(
        &self,
        make: impl FnOnce(TimerScope) -> F,
    ) -> TimerHandle {
        if self.scope.is_disposed() {
            return TimerHandle(HandleKind::Noop);
        }
        let ab = tokio::spawn(make(self.scope.clone())).abort_handle();
        TimerHandle(HandleKind::Abort(ab))
    }

    pub fn timeout_cb<F: FnOnce() + Send + 'static>(&self, delay: Duration, cb: F) -> TimerHandle {
        if self.scope.is_disposed() {
            return TimerHandle(HandleKind::Noop);
        }
        let dl = Instant::now() + delay;
        let slot: TimeoutSlot = Arc::new(Mutex::new(Some(Box::new(cb))));
        let task_slot = Arc::clone(&slot);
        let scope = self.scope.clone();
        let ab = tokio::spawn(async move {
            let fire = scope
                .race_abort(tokio::time::sleep_until(dl))
                .await
                .is_some()
                && !scope.is_disposed();
            let cb = lock(&task_slot).take();
            if fire && let Some(cb) = cb {
                cb();
            }
        })
        .abort_handle();
        TimerHandle(HandleKind::Timeout(ab, slot))
    }

    pub fn interval_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        delay: Duration,
        cb: F,
    ) -> TimerHandle {
        let d = delay.max(Duration::from_millis(1));
        self.spawn_abort(move |s| s.run_interval(Instant::now() + d, d, None, false, move |_| cb()))
    }

    pub fn cron_cb<F: Fn() + Send + Sync + 'static>(
        &self,
        sched: &CronSchedule,
        cb: F,
    ) -> TimerHandle {
        let sched = sched.clone();
        self.spawn_abort(move |s| {
            s.run_cron(Instant::now(), sched, current_utc_ms(), move |_| cb())
        })
    }

    fn register_named<Fut: Future<Output = ()> + Send + 'static>(
        &self,
        name: String,
        kind: NamedTimerKind,
        next: Option<i64>,
        policy: ConflictPolicy,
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
        let entry = NamedEntry(gen_id, kind, self.scope.clone(), state, abort);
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
        self.register_named(name.into(), kind, next, policy, move |st| {
            scope.run_cron(anchor, sched, start, move |next| st.fire(next, &cb))
        })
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
        self.register_named(name.into(), kind, init, policy, move |st| {
            scope.run_interval(start, d, init, true, move |next| st.fire(next, &cb))
        })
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
        self.register_named(name.into(), kind, init, policy, move |st| async move {
            let wake = tokio::time::sleep_until(dl);
            if scope.race_abort(wake).await.is_some() {
                if st.paused.load(Ordering::Acquire) {
                    st.skipped.fetch_add(1, Ordering::AcqRel);
                } else {
                    st.run(cb);
                }
            }
        })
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
