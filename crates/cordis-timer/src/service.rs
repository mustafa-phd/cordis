use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cordis_core::{AbortController, AbortSignal, Context, Disposable, EffectOutput, Fiber, Scoped, Service, lock::lock};
use tokio::task::AbortHandle;
use tokio::time::{Instant, MissedTickBehavior};

use crate::{ConflictPolicy, CronSchedule, NamedTimerError, NamedTimerInfo, NamedTimerKind};

const NO_NEXT_RUN: i64 = i64::MIN;
const WALL_CLOCK_RESYNC_MS: i64 = 1_000;

type RegistryMap = Arc<Mutex<(u64, HashMap<String, NamedEntry>)>>;
type TimeoutSlot = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;
type TaskMap = Mutex<(u64, HashMap<u64, (TimerHandle, AbortSignal)>)>;
type NamedResult = Result<TimerHandle, NamedTimerError>;
type TimerScope = Arc<ScopeInner>;

fn current_utc_ms() -> i64 {
  SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0))
}

fn add_delay_ms(base: i64, delay: Duration) -> Option<i64> {
  base.checked_add(i64::try_from(delay.as_millis()).ok()?)
}

fn resolve_cron_now_ms(anchor: &mut Instant, base: &mut i64) -> i64 {
  let (now, wall) = (Instant::now(), current_utc_ms());
  let virt = base.saturating_add(i64::try_from(now.saturating_duration_since(*anchor).as_millis()).unwrap_or(i64::MAX));
  if wall > virt.saturating_add(WALL_CLOCK_RESYNC_MS) {
    (*anchor, *base) = (now, wall);
    wall
  } else {
    virt
  }
}

fn remove_if_gen(m: &mut HashMap<String, NamedEntry>, k: &str, g: u64) -> Option<NamedEntry> {
  m.get(k).is_some_and(|e| e.0 == g).then(|| m.remove(k)).flatten()
}

struct ScopeInner {
  primary: AbortSignal,
  secondary: Option<AbortSignal>,
  tasks: TaskMap,
  peers: Mutex<Vec<(Fiber, Disposable)>>,
}

impl ScopeInner {
  fn new(primary: &Fiber, secondary: Option<&Fiber>) -> TimerScope {
    let p_sig = primary.signal();
    let sec = secondary.filter(|f| !p_sig.ptr_eq(&f.signal()));
    let inner = Arc::new(Self { primary: p_sig, secondary: sec.map(Fiber::signal), tasks: Mutex::default(), peers: Mutex::default() });
    if inner.is_disposed() {
      return inner;
    }
    let mut attached = Vec::with_capacity(1 + usize::from(sec.is_some()));
    for fiber in std::iter::once(primary).chain(sec) {
      let weak = Arc::downgrade(&inner);
      let ok = fiber.effect(
        move || {
          Ok(EffectOutput::async_disposer(move || {
            Box::pin(async move {
              if let Some(s) = weak.upgrade() {
                s.dispose_all().await;
              }
              Ok(())
            })
          }))
        },
        Some("timer:scope"),
      );
      if let Ok(d) = ok {
        attached.push((fiber.clone(), d));
      } else {
        Self::leak_peers(attached);
        let c = AbortController::new();
        c.abort();
        return Arc::new(Self { primary: c.signal(), secondary: None, tasks: Mutex::default(), peers: Mutex::default() });
      }
    }
    *lock(&inner.peers) = attached;
    inner
  }

  #[inline]
  fn is_disposed(&self) -> bool {
    self.primary.is_aborted() || self.secondary.as_ref().is_some_and(AbortSignal::is_aborted)
  }

  fn leak_peers(peers: Vec<(Fiber, Disposable)>) {
    for (fiber, disp) in peers {
      fiber.leak(&disp);
    }
  }

  async fn dispose_all(self: Arc<Self>) {
    Self::leak_peers(std::mem::take(&mut *lock(&self.peers)));
    let entries: Vec<_> = std::mem::take(&mut lock(&self.tasks).1).into_values().collect();
    entries.iter().for_each(|(h, _)| h.dispose());
    for (_, done) in entries {
      done.aborted().await;
    }
  }

  fn spawn_tracked<F: Future<Output = ()> + Send + 'static>(
    self: &Arc<Self>, mk_handle: impl FnOnce(AbortHandle) -> TimerHandle, make: impl FnOnce(TimerScope) -> F,
  ) -> Option<(AbortHandle, TimerHandle)> {
    let (done, fut) = (AbortController::new(), make(Arc::clone(self)));
    let done_sig = done.signal();
    let mut tasks = lock(&self.tasks);
    if self.is_disposed() {
      return None;
    }
    tasks.0 = tasks.0.wrapping_add(1).max(1);
    let id = tasks.0;
    let guard = TaskGuard(Arc::clone(self), id, done);
    let ab = tokio::spawn(async move {
      let _g = guard;
      fut.await;
    })
    .abort_handle();
    let handle = mk_handle(ab.clone());
    tasks.1.insert(id, (handle.clone(), done_sig));
    Some((ab, handle))
  }

  async fn run_interval(self: Arc<Self>, start: Instant, d: Duration, mut sched: Option<i64>, track: bool, mut on_tick: impl FnMut(Option<i64>)) {
    let mut ticker = tokio::time::interval_at(start, d);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
      ticker.tick().await;
      if self.is_disposed() {
        break;
      }
      if track {
        sched = add_delay_ms(sched.map_or_else(current_utc_ms, |ms| current_utc_ms().max(ms)), d);
      }
      on_tick(sched);
    }
  }

  async fn run_cron(self: Arc<Self>, mut anchor: Instant, sched: CronSchedule, mut base: i64, mut on_tick: impl FnMut(Option<i64>)) {
    let mut next = sched.next_utc_millis_after(base);
    while let Some(due) = next {
      if resolve_cron_now_ms(&mut anchor, &mut base) < due {
        let Some(dl) = anchor.checked_add(Duration::from_millis(u64::try_from(due.saturating_sub(base)).unwrap_or(0))) else {
          break;
        };
        tokio::time::sleep_until(dl).await;
      }
      if self.is_disposed() {
        break;
      }
      let now = resolve_cron_now_ms(&mut anchor, &mut base);
      next = sched.next_utc_millis_after(due.max(now));
      on_tick(next);
    }
  }
}

impl Drop for ScopeInner {
  fn drop(&mut self) {
    Self::leak_peers(std::mem::take(self.peers.get_mut().unwrap_or_else(|e| e.into_inner())));
  }
}

struct TaskGuard(TimerScope, u64, AbortController);
impl Drop for TaskGuard {
  fn drop(&mut self) {
    lock(&self.0.tasks).1.remove(&self.1);
    self.2.abort();
  }
}

#[derive(Default)]
struct NamedState {
  next_ms: AtomicI64,
  paused: AtomicBool,
  last_ms: AtomicI64,
  runs: AtomicU64,
  skipped: AtomicU64,
  active: AtomicUsize,
}

impl NamedState {
  fn new(next: Option<i64>) -> Arc<Self> {
    Arc::new(Self { next_ms: AtomicI64::new(next.unwrap_or(NO_NEXT_RUN)), last_ms: AtomicI64::new(NO_NEXT_RUN), ..Default::default() })
  }

  fn run(&self, f: impl FnOnce()) {
    struct Guard<'a>(&'a AtomicUsize);
    impl Drop for Guard<'_> {
      fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
      }
    }
    self.last_ms.store(current_utc_ms(), Ordering::Release);
    self.runs.fetch_add(1, Ordering::AcqRel);
    self.active.fetch_add(1, Ordering::AcqRel);
    let _g = Guard(&self.active);
    f();
  }

  fn fire(&self, next: Option<i64>, cb: &impl Fn()) {
    self.next_ms.store(next.unwrap_or(NO_NEXT_RUN), Ordering::Release);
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
  Task(AbortHandle, Option<TimeoutSlot>),
  Named(RegistryMap, String, u64),
}

#[derive(Clone)]
pub struct TimerHandle(HandleKind);

impl TimerHandle {
  pub fn dispose(&self) {
    match &self.0 {
      HandleKind::Noop => {}
      HandleKind::Task(ab, slot) => {
        ab.abort();
        if let Some(s) = slot {
          drop(lock(s).take());
        }
      }
      HandleKind::Named(reg, name, gen_id) => {
        if let Some(e) = remove_if_gen(&mut lock(reg).1, name, *gen_id) {
          e.4.abort();
        }
      }
    }
  }
}

struct NamedEntry(u64, NamedTimerKind, TimerScope, Arc<NamedState>, AbortHandle);
struct NamedGuard(RegistryMap, String, u64, Arc<NamedState>);

impl Drop for NamedGuard {
  fn drop(&mut self) {
    self.3.next_ms.store(NO_NEXT_RUN, Ordering::Release);
    let _ = remove_if_gen(&mut lock(&self.0).1, &self.1, self.2);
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
    Self { scope: ScopeInner::new(ctx.fiber(), None), registry: Arc::default() }
  }

  pub fn from_scoped(scoped: &Scoped<TimerService>) -> Self {
    Self { scope: ScopeInner::new(scoped.use_site().fiber(), Some(scoped.def_site().fiber())), registry: Arc::clone(&scoped.inner().registry) }
  }

  #[inline]
  pub fn is_disposed(&self) -> bool {
    self.scope.is_disposed()
  }

  fn spawn_handle<F: Future<Output = ()> + Send + 'static>(&self, make: impl FnOnce(TimerScope) -> F) -> TimerHandle {
    self.scope.spawn_tracked(|ab| TimerHandle(HandleKind::Task(ab, None)), make).map_or(TimerHandle(HandleKind::Noop), |(_, h)| h)
  }

  pub fn timeout_cb<F: FnOnce() + Send + 'static>(&self, delay: Duration, cb: F) -> TimerHandle {
    let Some(dl) = (!self.is_disposed()).then(|| Instant::now().checked_add(delay)).flatten() else {
      return TimerHandle(HandleKind::Noop);
    };
    let slot: TimeoutSlot = Arc::new(Mutex::new(Some(Box::new(cb))));
    let task_slot = Arc::clone(&slot);
    self
      .scope
      .spawn_tracked(
        move |ab| TimerHandle(HandleKind::Task(ab, Some(slot))),
        move |s| async move {
          tokio::time::sleep_until(dl).await;
          let cb = lock(&task_slot).take();
          if !s.is_disposed()
            && let Some(cb) = cb
          {
            cb();
          }
        },
      )
      .map_or(TimerHandle(HandleKind::Noop), |(_, h)| h)
  }

  pub fn interval_cb<F: Fn() + Send + Sync + 'static>(&self, delay: Duration, cb: F) -> TimerHandle {
    let d = delay.max(Duration::from_millis(1));
    let Some(start) = Instant::now().checked_add(d) else {
      return TimerHandle(HandleKind::Noop);
    };
    self.spawn_handle(move |s| s.run_interval(start, d, None, false, move |_| cb()))
  }

  pub fn cron_cb<F: Fn() + Send + Sync + 'static>(&self, sched: &CronSchedule, cb: F) -> TimerHandle {
    let sched = sched.clone();
    self.spawn_handle(move |s| s.run_cron(Instant::now(), sched, current_utc_ms(), move |_| cb()))
  }

  fn register_named<Fut: Future<Output = ()> + Send + 'static>(
    &self, name: String, kind: NamedTimerKind, next: Option<i64>, policy: ConflictPolicy, make: impl FnOnce(TimerScope, Arc<NamedState>) -> Fut,
  ) -> NamedResult {
    if name.is_empty() {
      return Err(NamedTimerError::EmptyName);
    }
    let mut reg = lock(&self.registry);
    if self.is_disposed() {
      return Err(NamedTimerError::Disposed);
    }
    if reg.1.get(&name).is_some_and(|e| !e.2.is_disposed()) && policy == ConflictPolicy::Reject {
      return Err(NamedTimerError::AlreadyExists(name));
    }
    reg.0 = reg.0.wrapping_add(1).max(1);
    let (gen_id, state) = (reg.0, NamedState::new(next));
    let guard = NamedGuard(Arc::clone(&self.registry), name.clone(), gen_id, Arc::clone(&state));
    let handle = TimerHandle(HandleKind::Named(Arc::clone(&self.registry), name.clone(), gen_id));
    let st = Arc::clone(&state);
    let Some((ab, h)) = self.scope.spawn_tracked(
      |_| handle,
      move |s| {
        let fut = make(s, st);
        async move {
          let _g = guard;
          fut.await;
        }
      },
    ) else {
      return Err(NamedTimerError::Disposed);
    };
    let old = reg.1.insert(name, NamedEntry(gen_id, kind, Arc::clone(&self.scope), state, ab));
    drop(reg);
    if let Some(old) = old {
      old.4.abort();
    }
    Ok(h)
  }

  pub fn named_cron_cb<F: Fn() + Send + Sync + 'static>(&self, name: impl Into<String>, sched: CronSchedule, policy: ConflictPolicy, cb: F) -> NamedResult {
    let (anchor, start) = (Instant::now(), current_utc_ms());
    let kind = NamedTimerKind::Cron { expression: sched.expression().to_owned(), utc_offset_secs: sched.utc_offset_secs() };
    self.register_named(name.into(), kind, sched.next_utc_millis_after(start), policy, move |s, st| s.run_cron(anchor, sched, start, move |next| st.fire(next, &cb)))
  }

  pub fn named_interval_cb<F: Fn() + Send + Sync + 'static>(&self, name: impl Into<String>, delay: Duration, policy: ConflictPolicy, cb: F) -> NamedResult {
    let d = delay.max(Duration::from_millis(1));
    let start = Instant::now().checked_add(d).ok_or(NamedTimerError::InvalidDelay)?;
    let init = add_delay_ms(current_utc_ms(), d);
    let kind = NamedTimerKind::Interval { delay_ms: d.as_millis().min(u128::from(u64::MAX)) as u64 };
    self.register_named(name.into(), kind, init, policy, move |s, st| s.run_interval(start, d, init, true, move |next| st.fire(next, &cb)))
  }

  pub fn named_timeout_cb<F: FnOnce() + Send + 'static>(&self, name: impl Into<String>, delay: Duration, policy: ConflictPolicy, cb: F) -> NamedResult {
    let dl = Instant::now().checked_add(delay).ok_or(NamedTimerError::InvalidDelay)?;
    let init = add_delay_ms(current_utc_ms(), delay);
    let kind = NamedTimerKind::Timeout { delay_ms: delay.as_millis().min(u128::from(u64::MAX)) as u64 };
    self.register_named(name.into(), kind, init, policy, move |s, st| async move {
      tokio::time::sleep_until(dl).await;
      if !s.is_disposed() {
        if st.paused.load(Ordering::Acquire) {
          drop(cb);
          st.skipped.fetch_add(1, Ordering::AcqRel);
        } else {
          st.run(cb);
        }
      }
    })
  }

  fn with_named<T>(&self, name: &str, f: impl FnOnce(&NamedEntry) -> T) -> Option<T> {
    lock(&self.registry).1.get(name).filter(|e| !e.2.is_disposed()).map(f)
  }

  pub fn get_named_timer(&self, name: &str) -> Option<NamedTimerInfo> {
    self.with_named(name, |e| e.3.to_info(name.to_owned(), e.1.clone()))
  }

  pub fn list_named_timers(&self) -> Vec<NamedTimerInfo> {
    let mut list: Vec<_> = lock(&self.registry).1.iter().filter(|(_, e)| !e.2.is_disposed()).map(|(n, e)| e.3.to_info(n.clone(), e.1.clone())).collect();
    list.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    list
  }

  pub fn delete_named_timer(&self, name: &str) -> bool {
    let Some(e) = lock(&self.registry).1.remove(name) else {
      return false;
    };
    e.4.abort();
    e.3.next_ms.store(NO_NEXT_RUN, Ordering::Release);
    e.3.paused.store(false, Ordering::Release);
    !e.2.is_disposed()
  }

  pub fn pause_named_timer(&self, name: &str) -> bool {
    self.with_named(name, |e| e.3.paused.store(true, Ordering::Release)).is_some()
  }

  pub fn resume_named_timer(&self, name: &str) -> bool {
    self.with_named(name, |e| e.3.paused.store(false, Ordering::Release)).is_some()
  }
}
