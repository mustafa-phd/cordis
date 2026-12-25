use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::panic::AssertUnwindSafe;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::Poll;
use std::time::Duration;

use cordis_core::lock::lock;
use cordis_core::{AbortSignal, AbortSubscription, BoxFuture, Context, CoreError, FiberState, Service};
use tokio::runtime::{Handle as RuntimeHandle, Id as RuntimeId};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::CronSchedule;

const FX_SEED: u64 = 0x517c_c1b7_2722_0a95;

#[derive(Default)]
struct FxHasher(u64);

impl Hasher for FxHasher {
  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    let mut h = self.0;
    let (chunks, remainder) = bytes.as_chunks::<8>();
    for &c in chunks {
      h = (h.rotate_left(5) ^ u64::from_ne_bytes(c)).wrapping_mul(FX_SEED);
    }
    for &b in remainder {
      h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(FX_SEED);
    }
    self.0 = h;
  }
  #[inline]
  fn write_u64(&mut self, i: u64) {
    self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(FX_SEED);
  }
  #[inline]
  fn write_usize(&mut self, i: usize) {
    self.write_u64(i as u64);
  }
  #[inline]
  fn finish(&self) -> u64 {
    self.0
  }
}

#[derive(Default, Clone, Copy)]
struct FxBuildHasher;

impl BuildHasher for FxBuildHasher {
  type Hasher = FxHasher;
  #[inline]
  fn build_hasher(&self) -> Self::Hasher {
    FxHasher(0)
  }
}

type FxMap<K, V> = HashMap<K, V, FxBuildHasher>;

const MAX_SLEEP_CHUNK: Duration = Duration::from_secs(30 * 86_400);
const MIN_INTERVAL: Duration = Duration::from_millis(1);
const FLAG_CANCELLED: u8 = 1;
const FLAG_FINISHED: u8 = 2;
const FLAG_PAUSED: u8 = 4;
const FLAG_RUNNING: u8 = 8;
const FLAG_COUNTED: u8 = 16;
const NONE_TS: i64 = i64::MIN;

static NEXT_JOB_ID: AtomicU64 = AtomicU64::new(1);
static SCHEDULERS: OnceLock<Mutex<HashMap<RuntimeId, Arc<Scheduler>>>> = OnceLock::new();

thread_local! {
  static CACHED_SCHED: RefCell<Option<(RuntimeId, Weak<Scheduler>)>> = const { RefCell::new(None) };
}

fn schedulers_map() -> &'static Mutex<HashMap<RuntimeId, Arc<Scheduler>>> {
  SCHEDULERS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Kind of scheduled timer job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerKind {
  /// One-shot timer scheduled with [`TimerService::after_in`].
  After,
  /// Repeating interval timer scheduled with [`TimerService::every_in`].
  Every,
  /// Cron-scheduled timer created with [`TimerService::cron_in`].
  Cron,
}

#[derive(Clone)]
enum TimerMeta {
  After,
  Every(Duration),
  Cron(CronSchedule),
}
impl TimerMeta {
  const fn kind(&self) -> TimerKind {
    match self {
      Self::After => TimerKind::After,
      Self::Every(_) => TimerKind::Every,
      Self::Cron(_) => TimerKind::Cron,
    }
  }
}

struct VirtualClock {
  os_start: std::time::Instant,
  tokio_start: Instant,
}
impl VirtualClock {
  fn new() -> Self {
    Self { os_start: std::time::Instant::now(), tokio_start: Instant::now() }
  }
  fn now_ms(&self) -> i64 {
    let lead = self.tokio_start.elapsed().checked_sub(self.os_start.elapsed()).map_or(0, |d| i64::try_from(d.as_nanos().div_ceil(1_000_000)).unwrap_or(i64::MAX));
    (cordis_core::now_epoch_ms() as i64).saturating_add(lead)
  }
}

struct JobState {
  id: u64,
  fiber_id: u64,
  meta: TimerMeta,
  flags: AtomicU8,
  next_run_ms: AtomicI64,
  previous_run_ms: AtomicI64,
  runs: AtomicU64,
  notify: Notify,
  signal: AbortSignal,
  scheduler: Weak<Scheduler>,
}
impl fmt::Debug for JobState {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("JobState")
      .field("id", &self.id)
      .field("kind", &self.meta.kind())
      .field("cancelled", &self.is_cancelled())
      .field("paused", &self.is_paused())
      .field("running", &self.is_running())
      .field("finished", &(self.flags.load(Ordering::Acquire) & FLAG_FINISHED != 0))
      .field("runs", &self.runs())
      .finish()
  }
}
impl JobState {
  fn new(id: u64, fiber_id: u64, meta: TimerMeta, signal: AbortSignal, scheduler: &Arc<Scheduler>) -> Self {
    Self {
      id,
      fiber_id,
      meta,
      flags: AtomicU8::new(0),
      next_run_ms: AtomicI64::new(NONE_TS),
      previous_run_ms: AtomicI64::new(NONE_TS),
      runs: AtomicU64::new(0),
      notify: Notify::new(),
      signal,
      scheduler: Arc::downgrade(scheduler),
    }
  }
  fn mark_counted(&self, sched: &Arc<Scheduler>) {
    if self.flags.fetch_or(FLAG_COUNTED, Ordering::AcqRel) & FLAG_COUNTED == 0 {
      sched.active_count.fetch_add(1, Ordering::AcqRel);
    }
  }
  fn uncount(&self) {
    if self.flags.fetch_and(!FLAG_COUNTED, Ordering::AcqRel) & FLAG_COUNTED != 0
      && let Some(sched) = self.scheduler.upgrade()
    {
      sched.active_count.fetch_sub(1, Ordering::AcqRel);
    }
  }
  fn mark_cancelled(&self) -> bool {
    let changed = self.flags.fetch_or(FLAG_CANCELLED, Ordering::AcqRel) & FLAG_CANCELLED == 0;
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    self.uncount();
    if changed {
      self.notify.notify_waiters();
    }
    changed
  }
  fn mark_cancelled_and_finished_batch(&self) -> usize {
    let prev = self.flags.fetch_or(FLAG_CANCELLED | FLAG_FINISHED, Ordering::AcqRel);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    let was_counted = if prev & FLAG_COUNTED != 0 { usize::from(self.flags.fetch_and(!FLAG_COUNTED, Ordering::AcqRel) & FLAG_COUNTED != 0) } else { 0 };
    if prev & FLAG_CANCELLED == 0 {
      self.notify.notify_waiters();
    }
    was_counted
  }
  fn mark_finished(&self) {
    self.flags.fetch_or(FLAG_FINISHED, Ordering::Release);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    self.uncount();
  }
  fn has_flag(&self, mask: u8) -> bool {
    self.flags.load(Ordering::Acquire) & mask != 0
  }
  fn is_cancelled(&self) -> bool {
    let f = self.flags.load(Ordering::Acquire);
    (f & FLAG_CANCELLED != 0) || (f & FLAG_FINISHED == 0 && self.signal.is_aborted())
  }
  fn is_active(&self) -> bool {
    !self.has_flag(FLAG_CANCELLED | FLAG_FINISHED) && !self.signal.is_aborted()
  }
  fn is_paused(&self) -> bool {
    self.has_flag(FLAG_PAUSED) && self.is_active()
  }
  fn is_running(&self) -> bool {
    self.has_flag(FLAG_RUNNING)
  }
  fn set_next_run_ms(&self, ts: Option<i64>) {
    self.next_run_ms.store(ts.unwrap_or(NONE_TS), Ordering::Release);
  }
  fn next_run_ms(&self) -> Option<i64> {
    (self.is_active() && !self.is_paused()).then(|| self.next_run_ms.load(Ordering::Acquire)).filter(|&ts| ts != NONE_TS)
  }
  fn record_run(&self, ts_ms: i64) {
    self.previous_run_ms.store(ts_ms, Ordering::Release);
    self.runs.fetch_add(1, Ordering::AcqRel);
  }
  fn previous_run_ms(&self) -> Option<i64> {
    let ts = self.previous_run_ms.load(Ordering::Acquire);
    (ts != NONE_TS).then_some(ts)
  }
  fn runs(&self) -> u64 {
    self.runs.load(Ordering::Acquire)
  }
}

/// Cancellable, controllable handle returned by timer scheduling methods.
#[derive(Debug, Clone)]
pub struct TimerHandle(Option<Arc<JobState>>);
impl TimerHandle {
  fn with_sched(&self, f: impl FnOnce(&Arc<Scheduler>, u64) -> bool) -> bool {
    self.0.as_ref().is_some_and(|s| s.scheduler.upgrade().is_some_and(|sched| f(&sched, s.id)))
  }
  /// Returns the unique job ID (`0` for an inactive handle returned on a stale/disposed context).
  pub fn id(&self) -> u64 {
    self.0.as_ref().map_or(0, |s| s.id)
  }
  /// Returns the kind of timer represented by this handle, or `None` if inactive at creation.
  pub fn kind(&self) -> Option<TimerKind> {
    self.0.as_ref().map(|s| s.meta.kind())
  }
  /// Cancels the scheduled timer immediately.
  pub fn cancel(&self) {
    if let Some(s) = &self.0 {
      let changed = s.mark_cancelled();
      if let Some(sched) = s.scheduler.upgrade() {
        sched.remove_job(s.id, changed);
      }
    }
  }
  /// Alias for [`TimerHandle::cancel`].
  pub fn dispose(&self) {
    self.cancel();
  }
  /// Returns `true` if this handle has been cancelled.
  pub fn is_cancelled(&self) -> bool {
    self.0.as_ref().is_none_or(|s| s.is_cancelled())
  }
  /// Returns `true` if the timer job is still active (neither cancelled nor finished).
  pub fn is_active(&self) -> bool {
    self.0.as_ref().is_some_and(|s| s.is_active())
  }
  /// Pauses scheduled execution. Returns `true` if the job transitioned from running/scheduled to paused.
  pub fn pause(&self) -> bool {
    self.with_sched(Scheduler::pause_job)
  }
  /// Resumes scheduled execution after [`TimerHandle::pause`]. Returns `true` if the job transitioned from paused to active.
  pub fn resume(&self) -> bool {
    self.with_sched(Scheduler::resume_job)
  }
  /// Returns `true` if the timer is active and currently paused.
  pub fn is_paused(&self) -> bool {
    self.0.as_ref().is_some_and(|s| s.is_paused())
  }
  /// Returns `true` if a callback invocation for this timer is currently executing.
  pub fn is_running(&self) -> bool {
    self.0.as_ref().is_some_and(|s| s.is_running())
  }
  /// Triggers the timer immediately on demand (even while paused, without unpausing regular scheduling).
  /// Returns `true` if the trigger was accepted, or `false` if cancelled, finished, or already executing.
  pub fn trigger(&self) -> bool {
    self.with_sched(Scheduler::trigger_job)
  }
  /// Returns the next scheduled run timestamp in UTC milliseconds, or `None` if cancelled, finished, paused, or unreachable.
  pub fn next_run(&self) -> Option<i64> {
    self.0.as_ref().and_then(|s| s.next_run_ms())
  }
  /// Returns up to `count` upcoming scheduled run timestamps in UTC milliseconds.
  pub fn next_runs(&self, count: usize) -> Vec<i64> {
    let Some(s) = self.0.as_ref().filter(|_| count > 0) else { return Vec::new() };
    let Some(mut cur) = s.next_run_ms() else { return Vec::new() };
    if matches!(s.meta, TimerMeta::After) {
      return vec![cur];
    }
    let mut out = Vec::with_capacity(count.min(1024));
    out.push(cur);
    for _ in 1..count {
      let next = match &s.meta {
        TimerMeta::Every(period) => i64::try_from(period.as_millis()).ok().filter(|&ms| ms > 0).and_then(|ms| cur.checked_add(ms)),
        TimerMeta::Cron(schedule) => schedule.next_utc_millis_after(cur),
        TimerMeta::After => None,
      };
      let Some(next) = next else { break };
      out.push(next);
      cur = next;
    }
    out
  }
  /// Returns the UTC millisecond timestamp of the most recent firing, or `None` if the job has not run yet.
  pub fn previous_run(&self) -> Option<i64> {
    self.0.as_ref().and_then(|s| s.previous_run_ms())
  }
  /// Returns the total number of times this timer has fired (including on-demand [`TimerHandle::trigger`] runs).
  pub fn runs(&self) -> u64 {
    self.0.as_ref().map_or(0, |s| s.runs())
  }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct HeapEntry {
  deadline: Instant,
  job_id: u64,
  generation: u64,
}

type RepeatCallback = Box<dyn FnMut() -> BoxFuture<'static, ()> + Send>;

enum JobPayload {
  After(Option<BoxFuture<'static, ()>>),
  Every(Option<RepeatCallback>),
  Cron { callback: Option<RepeatCallback>, next_target_ms: Option<i64> },
}

struct JobRecord {
  state: Arc<JobState>,
  ctx: Context,
  generation: u64,
  fiber_slot: usize,
  chunk_deadline: Option<Instant>,
  extra_remaining: Duration,
  paused_remaining: Option<Duration>,
  trigger_queued: bool,
  payload: JobPayload,
}

#[derive(Default)]
struct SchedulerInner {
  jobs: FxMap<u64, JobRecord>,
  by_fiber: FxMap<u64, Vec<u64>>,
  fiber_subs: FxMap<u64, AbortSubscription>,
  heap: BinaryHeap<Reverse<HeapEntry>>,
  immediate_triggers: VecDeque<u64>,
  active_driver: Option<u64>,
  next_driver_gen: u64,
  removed: bool,
}
impl SchedulerInner {
  fn insert_job(&mut self, id: u64, mut record: JobRecord, sched: &Arc<Scheduler>) {
    record.state.mark_counted(sched);
    let list = self.by_fiber.entry(record.state.fiber_id).or_default();
    record.fiber_slot = list.len();
    list.push(id);
    self.jobs.insert(id, record);
  }
  fn evict_job(&mut self, id: u64) -> Option<AbortSubscription> {
    let record = self.jobs.remove(&id)?;
    record.state.uncount();
    let fiber_id = record.state.fiber_id;
    let slot = record.fiber_slot;
    if let Some(list) = self.by_fiber.get_mut(&fiber_id) {
      if slot < list.len() && list[slot] == id {
        list.swap_remove(slot);
        if let Some(&moved_id) = list.get(slot)
          && let Some(moved) = self.jobs.get_mut(&moved_id)
        {
          moved.fiber_slot = slot;
        }
      }
      if list.is_empty() {
        self.by_fiber.remove(&fiber_id);
        return self.fiber_subs.remove(&fiber_id);
      }
    }
    None
  }
  fn cancel_and_evict(&mut self, id: u64) -> Option<AbortSubscription> {
    if let Some(job) = self.jobs.get(&id) {
      job.state.mark_cancelled();
      job.state.mark_finished();
    }
    self.evict_job(id)
  }
  fn schedule_or_evict(&mut self, clock: &VirtualClock, job_id: u64, now: Instant, delay: Option<Duration>, cron_cursor: Option<i64>) -> (Option<u64>, bool, Option<AbortSubscription>) {
    let prev_top = self.heap.peek().map(|Reverse(e)| e.deadline);
    let scheduled_deadline = if let Some(cursor) = cron_cursor {
      schedule_cron_into_heap(self, clock, job_id, now, cursor)
    } else if let Some(d) = delay {
      if let Some(j) = self.jobs.get(&job_id) {
        j.state.set_next_run_ms(i64::try_from(d.as_millis()).ok().and_then(|ms| clock.now_ms().checked_add(ms)));
      }
      Some(schedule_chunk_into_heap(self, job_id, now, d))
    } else {
      None
    };
    if let Some(maybe_deadline) = scheduled_deadline {
      let driver_gen = Scheduler::ensure_driver(self);
      let should_notify = driver_gen.is_none() && (prev_top.is_none() || maybe_deadline.is_some_and(|d| prev_top.is_some_and(|top| d < top)));
      (driver_gen, should_notify, None)
    } else {
      if let Some(j) = self.jobs.get(&job_id) {
        j.state.mark_finished();
      }
      let sub = self.evict_job(job_id);
      (None, self.active_driver.is_some() && self.jobs.is_empty(), sub)
    }
  }
}

struct Scheduler {
  runtime_id: RuntimeId,
  runtime: RuntimeHandle,
  notify: Notify,
  clock: VirtualClock,
  active_count: AtomicUsize,
  removed: AtomicBool,
  inner: Mutex<SchedulerInner>,
}

#[inline]
fn cached_scheduler_for(id: RuntimeId) -> Option<Arc<Scheduler>> {
  CACHED_SCHED.with(|cell| {
    let borrow = cell.borrow();
    let (cached_id, weak) = borrow.as_ref()?;
    if *cached_id != id {
      return None;
    }
    let sched = weak.upgrade()?;
    (!sched.removed.load(Ordering::Acquire)).then_some(sched)
  })
}

#[inline]
fn cache_scheduler(id: RuntimeId, sched: &Arc<Scheduler>) {
  CACHED_SCHED.with(|cell| {
    *cell.borrow_mut() = Some((id, Arc::downgrade(sched)));
  });
}

fn current_scheduler() -> Option<Arc<Scheduler>> {
  let id = RuntimeHandle::try_current().ok()?.id();
  if let Some(sched) = cached_scheduler_for(id) {
    return Some(sched);
  }
  let sched = lock(schedulers_map()).get(&id).cloned()?;
  cache_scheduler(id, &sched);
  Some(sched)
}

fn get_or_create_scheduler_for(handle: &RuntimeHandle) -> Arc<Scheduler> {
  let id = handle.id();
  if let Some(sched) = cached_scheduler_for(id) {
    return sched;
  }
  let sched = lock(schedulers_map())
    .entry(id)
    .or_insert_with(|| {
      Arc::new(Scheduler {
        runtime_id: id,
        runtime: handle.clone(),
        notify: Notify::new(),
        clock: VirtualClock::new(),
        active_count: AtomicUsize::new(0),
        removed: AtomicBool::new(false),
        inner: Mutex::new(SchedulerInner::default()),
      })
    })
    .clone();
  cache_scheduler(id, &sched);
  sched
}

fn schedule_chunk_into_heap(inner: &mut SchedulerInner, job_id: u64, now: Instant, delay: Duration) -> Option<Instant> {
  let job = inner.jobs.get_mut(&job_id)?;
  job.generation = job.generation.wrapping_add(1);
  let (generation, chunk) = (job.generation, delay.min(MAX_SLEEP_CHUNK));
  let res = if let Some(deadline) = now.checked_add(chunk) {
    inner.heap.push(Reverse(HeapEntry { deadline, job_id, generation }));
    (Some(deadline), delay.saturating_sub(chunk))
  } else {
    (None, Duration::ZERO)
  };
  (job.chunk_deadline, job.extra_remaining) = res;
  res.0
}

fn schedule_cron_into_heap(inner: &mut SchedulerInner, clock: &VirtualClock, job_id: u64, now: Instant, cursor_ms: i64) -> Option<Option<Instant>> {
  let job = inner.jobs.get_mut(&job_id)?;
  let (TimerMeta::Cron(schedule), JobPayload::Cron { next_target_ms, .. }) = (&job.state.meta, &mut job.payload) else { return None };
  *next_target_ms = schedule.next_utc_millis_after(cursor_ms);
  job.state.set_next_run_ms(*next_target_ms);
  let target_ms = (*next_target_ms)?;
  Some(schedule_chunk_into_heap(inner, job_id, now, Duration::from_millis(target_ms.saturating_sub(clock.now_ms()).max(0) as u64)))
}

struct Dispatch {
  job_id: u64,
  state: Arc<JobState>,
  ctx: Context,
  due_deadline: Option<Instant>,
  action: DispatchAction,
}

enum DispatchAction {
  After(BoxFuture<'static, ()>),
  Repeat { label: &'static str, callback: RepeatCallback, is_cron: bool, cron_target_ms: Option<i64> },
}

struct CallbackExitGuard {
  state: Arc<JobState>,
  completed_normally: bool,
  is_oneshot: bool,
  running_cleared: bool,
}
impl CallbackExitGuard {
  fn clear_running(&mut self) {
    if !self.running_cleared {
      self.running_cleared = true;
      self.state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
    }
  }
}
impl Drop for CallbackExitGuard {
  fn drop(&mut self) {
    self.clear_running();
    if self.is_oneshot {
      if !self.completed_normally {
        self.state.mark_cancelled();
      }
      self.state.mark_finished();
      if let Some(sched) = self.state.scheduler.upgrade() {
        sched.remove_job(self.state.id, true);
      }
    }
  }
}

fn schedule_job(ctx: &Context, meta: TimerMeta, mut payload: JobPayload, initial_delay: Option<Duration>, use_cron_clock: bool) -> TimerHandle {
  let fiber = ctx.fiber();
  let signal = fiber.signal();
  if signal.is_aborted() || !is_context_live(ctx) {
    return TimerHandle(None);
  }
  let Ok(handle) = RuntimeHandle::try_current() else { return TimerHandle(None) };
  let id = NEXT_JOB_ID.fetch_add(1, Ordering::Relaxed);
  let fiber_id = fiber.id();

  loop {
    let sched = get_or_create_scheduler_for(&handle);
    let state = Arc::new(JobState::new(id, fiber_id, meta.clone(), signal.clone(), &sched));

    let _enter = sched.runtime.enter();
    let (now, cron_cursor_ms) = (Instant::now(), use_cron_clock.then(|| sched.clock.now_ms()));
    let (retry, cancelled, driver_gen, should_notify, drop_sub, needs_prune, needs_fiber_sub) = {
      let mut inner = lock(&sched.inner);
      if inner.removed {
        (Some(payload), false, None, false, None, false, false)
      } else if state.is_cancelled() || !is_context_live(ctx) {
        state.mark_cancelled();
        let needs_prune = inner.active_driver.is_none() && inner.jobs.is_empty();
        (None, true, None, false, None, needs_prune, false)
      } else {
        let record = JobRecord {
          state: Arc::clone(&state),
          ctx: ctx.clone(),
          generation: 0,
          fiber_slot: 0,
          chunk_deadline: None,
          extra_remaining: Duration::ZERO,
          paused_remaining: None,
          trigger_queued: false,
          payload,
        };
        inner.insert_job(id, record, &sched);
        let (driver_gen, should_notify, sub) = inner.schedule_or_evict(&sched.clock, id, now, initial_delay, cron_cursor_ms);
        let needs_fiber_sub = sub.is_none() && inner.by_fiber.contains_key(&fiber_id) && !inner.fiber_subs.contains_key(&fiber_id);
        let needs_prune = driver_gen.is_none() && inner.active_driver.is_none() && inner.jobs.is_empty();
        (None, false, driver_gen, should_notify, sub, needs_prune, needs_fiber_sub)
      }
    };
    drop(drop_sub);
    if let Some(returned) = retry {
      payload = returned;
    } else if cancelled {
      if needs_prune {
        sched.prune_if_idle();
      }
      return TimerHandle(None);
    } else {
      if needs_fiber_sub {
        let abort_sched = Arc::downgrade(&sched);
        let abort_sub = signal.on_abort_scoped(move || {
          if let Some(sched) = abort_sched.upgrade() {
            sched.cancel_fiber(fiber_id);
          }
        });
        if signal.is_aborted() || !is_context_live(ctx) {
          drop(abort_sub);
          sched.cancel_fiber(fiber_id);
          if let Some(driver_gen) = driver_gen {
            sched.spawn_driver(driver_gen);
          } else {
            sched.prune_if_idle();
          }
          return TimerHandle(None);
        }
        let unused_sub = {
          let mut inner = lock(&sched.inner);
          if !inner.removed && !signal.is_aborted() && inner.by_fiber.contains_key(&fiber_id) && !inner.fiber_subs.contains_key(&fiber_id) {
            inner.fiber_subs.insert(fiber_id, abort_sub);
            None
          } else {
            Some(abort_sub)
          }
        };
        drop(unused_sub);
        if signal.is_aborted() || !is_context_live(ctx) {
          sched.cancel_fiber(fiber_id);
          if let Some(driver_gen) = driver_gen {
            sched.spawn_driver(driver_gen);
          } else {
            sched.prune_if_idle();
          }
          return TimerHandle(None);
        }
      }
      if needs_prune {
        sched.prune_if_idle();
      } else if driver_gen.is_some() || should_notify {
        sched.wake_or_spawn(driver_gen);
      }
      return TimerHandle(Some(state));
    }
  }
}

impl Scheduler {
  fn ensure_driver(inner: &mut SchedulerInner) -> Option<u64> {
    inner.active_driver.is_none().then(|| {
      inner.next_driver_gen = inner.next_driver_gen.wrapping_add(1);
      inner.active_driver = Some(inner.next_driver_gen);
      inner.next_driver_gen
    })
  }

  fn spawn_driver(self: &Arc<Self>, driver_gen: u64) {
    let guard = DriverDropGuard { sched: Arc::clone(self), driver_gen, disarmed: false };
    self.runtime.spawn(driver_loop(guard));
  }

  fn wake_or_spawn(self: &Arc<Self>, driver_gen: Option<u64>) {
    if let Some(driver_gen) = driver_gen {
      self.spawn_driver(driver_gen);
    } else {
      self.notify.notify_one();
    }
  }

  fn remove_job(self: &Arc<Self>, job_id: u64, notify_driver: bool) {
    let (drop_sub, should_notify) = {
      let mut inner = lock(&self.inner);
      let was_top = inner.heap.peek().is_some_and(|Reverse(e)| e.job_id == job_id);
      let sub = inner.evict_job(job_id);
      let should_notify = notify_driver && (was_top || inner.jobs.is_empty());
      (sub, should_notify)
    };
    drop(drop_sub);
    if should_notify {
      self.notify.notify_one();
    }
  }

  fn cancel_fiber(self: &Arc<Self>, fiber_id: u64) {
    let (evicted, drop_sub, should_notify) = {
      let mut inner = lock(&self.inner);
      let sub = inner.fiber_subs.remove(&fiber_id);
      let Some(ids) = inner.by_fiber.remove(&fiber_id) else {
        drop(inner);
        drop(sub);
        return;
      };
      let mut evicted = Vec::with_capacity(ids.len());
      let mut uncount_total = 0usize;
      for id in ids {
        if let Some(record) = inner.jobs.remove(&id) {
          uncount_total += record.state.mark_cancelled_and_finished_batch();
          evicted.push(record);
        }
      }
      if uncount_total > 0 {
        self.active_count.fetch_sub(uncount_total, Ordering::AcqRel);
      }
      let should_notify = !evicted.is_empty();
      (evicted, sub, should_notify)
    };
    drop(drop_sub);
    drop(evicted);
    if should_notify {
      self.notify.notify_one();
    }
  }

  fn pause_job(self: &Arc<Self>, job_id: u64) -> bool {
    let _enter = self.runtime.enter();
    let now = Instant::now();
    {
      let mut inner = lock(&self.inner);
      let Some(job) = inner.jobs.get_mut(&job_id).filter(|j| j.state.is_active() && !j.state.is_paused() && !(matches!(j.state.meta, TimerMeta::After) && j.state.is_running())) else {
        return false;
      };
      job.state.flags.fetch_or(FLAG_PAUSED, Ordering::AcqRel);
      job.state.set_next_run_ms(None);
      job.generation = job.generation.wrapping_add(1);
      if !job.state.is_running() {
        job.paused_remaining = Some(job.chunk_deadline.map_or(Duration::ZERO, |d| d.saturating_duration_since(now)).saturating_add(job.extra_remaining));
      }
      (job.chunk_deadline, job.extra_remaining) = (None, Duration::ZERO);
    }
    self.notify.notify_one();
    true
  }

  fn resume_job(self: &Arc<Self>, job_id: u64) -> bool {
    let _enter = self.runtime.enter();
    let now = Instant::now();
    let (spawn_driver, should_notify, drop_sub) = {
      let mut inner = lock(&self.inner);
      let Some(job) = inner.jobs.get_mut(&job_id).filter(|j| j.state.is_active() && j.state.is_paused()) else {
        return false;
      };
      job.state.flags.fetch_and(!FLAG_PAUSED, Ordering::AcqRel);
      if job.state.is_running() {
        return true;
      }
      let saved_rem = job.paused_remaining.take();
      let (delay, cron_cursor) = match &job.state.meta {
        TimerMeta::After => (Some(saved_rem.unwrap_or(Duration::ZERO)), None),
        TimerMeta::Every(period) => (Some(saved_rem.unwrap_or(*period)), None),
        TimerMeta::Cron(_) => (None, Some(self.clock.now_ms())),
      };
      inner.schedule_or_evict(&self.clock, job_id, now, delay, cron_cursor)
    };
    drop(drop_sub);
    if spawn_driver.is_some() || should_notify {
      self.wake_or_spawn(spawn_driver);
    }
    true
  }

  fn trigger_job(self: &Arc<Self>, job_id: u64) -> bool {
    let spawn_driver = {
      let mut inner = lock(&self.inner);
      let Some(job) = inner.jobs.get_mut(&job_id).filter(|j| j.state.is_active() && !j.state.is_running() && !j.trigger_queued) else {
        return false;
      };
      let can_run = match &job.payload {
        JobPayload::After(f) => f.is_some(),
        JobPayload::Every(cb) | JobPayload::Cron { callback: cb, .. } => cb.is_some(),
      };
      if !can_run {
        return false;
      }
      job.trigger_queued = true;
      inner.immediate_triggers.push_back(job_id);
      Self::ensure_driver(&mut inner)
    };
    self.wake_or_spawn(spawn_driver);
    true
  }

  fn complete_repeat_job(self: &Arc<Self>, exit_guard: &mut CallbackExitGuard, job_id: u64, callback: RepeatCallback, due_deadline: Option<Instant>, cron_target_ms: Option<i64>) {
    let _enter = self.runtime.enter();
    let now = Instant::now();
    let (spawn_driver, notify_driver, drop_sub) = {
      let mut inner = lock(&self.inner);
      let Some(job) = inner.jobs.get_mut(&job_id) else {
        exit_guard.clear_running();
        return;
      };
      if job.state.is_cancelled() || !is_context_live(&job.ctx) {
        exit_guard.clear_running();
        (None, true, inner.cancel_and_evict(job_id))
      } else {
        match &mut job.payload {
          JobPayload::Every(slot) | JobPayload::Cron { callback: slot, .. } => *slot = Some(callback),
          JobPayload::After(_) => {}
        }
        exit_guard.clear_running();
        let spec = if job.state.is_paused() {
          if let TimerMeta::Every(period) = job.state.meta {
            job.paused_remaining = Some(period);
          }
          job.state.set_next_run_ms(None);
          None
        } else {
          match &job.state.meta {
            &TimerMeta::Every(period) => {
              let base = due_deadline.filter(|&d| d.checked_add(period).is_some_and(|n| n > now)).unwrap_or(now);
              Some((Some(base.checked_add(period).map_or(period, |t| t.saturating_duration_since(now))), None))
            }
            TimerMeta::Cron(_) => {
              let now_ms = self.clock.now_ms();
              Some((None, Some(cron_target_ms.map_or(now_ms, |t| t.max(now_ms)))))
            }
            TimerMeta::After => None,
          }
        };
        spec.map_or((None, false, None), |(delay, cron_cursor)| inner.schedule_or_evict(&self.clock, job_id, now, delay, cron_cursor))
      }
    };
    drop(drop_sub);
    if spawn_driver.is_some() || notify_driver {
      self.wake_or_spawn(spawn_driver);
    }
  }
  fn cancel_running_job(self: &Arc<Self>, state: &JobState, job_id: u64) {
    state.mark_cancelled();
    state.mark_finished();
    state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
    self.remove_job(job_id, true);
  }

  fn remove_if_empty_locked(self: &Arc<Self>, map: &mut HashMap<RuntimeId, Arc<Self>>, inner: &mut SchedulerInner) {
    if inner.active_driver.is_none() && inner.jobs.is_empty() {
      inner.heap.clear();
      inner.immediate_triggers.clear();
      if map.get(&self.runtime_id).is_some_and(|s| Arc::ptr_eq(s, self)) {
        map.remove(&self.runtime_id);
        inner.removed = true;
        self.removed.store(true, Ordering::Release);
      }
    }
  }

  fn prune_if_idle(self: &Arc<Self>) {
    let mut map = lock(schedulers_map());
    let mut inner = lock(&self.inner);
    self.remove_if_empty_locked(&mut map, &mut inner);
  }
}

struct DriverDropGuard {
  sched: Arc<Scheduler>,
  driver_gen: u64,
  disarmed: bool,
}
impl DriverDropGuard {
  fn release_locked(sched: &Arc<Scheduler>, driver_gen: u64, map: &mut HashMap<RuntimeId, Arc<Scheduler>>, inner: &mut SchedulerInner) {
    if inner.active_driver == Some(driver_gen) {
      inner.active_driver = None;
      sched.remove_if_empty_locked(map, inner);
    }
  }
}
impl Drop for DriverDropGuard {
  fn drop(&mut self) {
    if self.disarmed {
      return;
    }
    let mut map = lock(schedulers_map());
    let mut inner = lock(&self.sched.inner);
    Self::release_locked(&self.sched, self.driver_gen, &mut map, &mut inner);
    self.disarmed = true;
  }
}

fn prepare_dispatch(
  inner: &mut SchedulerInner, clock: &VirtualClock, job_id: u64, now: Instant, is_manual_trigger: bool, due_deadline: Option<Instant>,
) -> (Option<Dispatch>, Option<AbortSubscription>) {
  let Some(job) = inner.jobs.get_mut(&job_id) else {
    return (None, None);
  };
  if job.state.is_cancelled() || !is_context_live(&job.ctx) {
    return (None, inner.cancel_and_evict(job_id));
  }
  if (!is_manual_trigger && job.state.is_paused()) || job.state.is_running() {
    return (None, None);
  }

  // Handle multi-chunk sleep (> MAX_SLEEP_CHUNK) for non-triggered deadlines.
  if !is_manual_trigger && !job.extra_remaining.is_zero() {
    let rem = job.extra_remaining;
    schedule_chunk_into_heap(inner, job_id, now, rem);
    return (None, None);
  }

  // For cron jobs, verify virtual/wall clock reached target (guards against coarse sleep wakeups).
  if !is_manual_trigger && let JobPayload::Cron { next_target_ms: Some(target_ms), .. } = &job.payload {
    let rem_ms = target_ms.saturating_sub(clock.now_ms());
    if rem_ms > 0 {
      schedule_chunk_into_heap(inner, job_id, now, Duration::from_millis(rem_ms as u64));
      return (None, None);
    }
  }

  let fired_at_ms = clock.now_ms();
  job.generation = job.generation.wrapping_add(1);
  job.chunk_deadline = None;
  job.extra_remaining = Duration::ZERO;

  let action = match &mut job.payload {
    JobPayload::After(fut_slot) => {
      let Some(fut) = fut_slot.take() else { return (None, None) };
      job.state.set_next_run_ms(None);
      DispatchAction::After(fut)
    }
    JobPayload::Every(cb) => {
      let Some(callback) = cb.take() else { return (None, None) };
      DispatchAction::Repeat { label: "timer every", callback, is_cron: false, cron_target_ms: None }
    }
    JobPayload::Cron { callback, next_target_ms } => {
      let Some(callback) = callback.take() else { return (None, None) };
      DispatchAction::Repeat { label: "timer cron", callback, is_cron: true, cron_target_ms: (!is_manual_trigger).then_some(*next_target_ms).flatten() }
    }
  };

  job.state.flags.fetch_or(FLAG_RUNNING, Ordering::AcqRel);
  job.state.record_run(fired_at_ms);

  let state = Arc::clone(&job.state);
  let ctx = job.ctx.clone();
  (Some(Dispatch { job_id, state, ctx, due_deadline: if is_manual_trigger { None } else { due_deadline }, action }), None)
}

async fn race_cancel<T>(st: &JobState, task_ctx: &Context, fut: impl Future<Output = T>) -> Option<T> {
  let mut notified = pin!(st.notify.notified());
  notified.as_mut().enable();
  if st.is_cancelled() || !is_context_live(task_ctx) {
    return None;
  }
  let (mut aborted, mut body) = (pin!(st.signal.aborted()), pin!(fut));
  std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || aborted.as_mut().poll(cx).is_ready() { Poll::Ready(None) } else { body.as_mut().poll(cx).map(Some) }).await
}

fn spawn_dispatch(sched: &Arc<Scheduler>, dispatch: Dispatch) {
  let Dispatch { job_id, state, ctx, due_deadline, action } = dispatch;
  let is_oneshot = matches!(action, DispatchAction::After(_));
  let (sched_clone, task_ctx, guard_state) = (Arc::clone(sched), ctx.clone(), Arc::clone(&state));

  let Ok(tracked) = ctx.fiber().task(async move {
    let mut exit_guard = CallbackExitGuard { state: guard_state, completed_normally: false, is_oneshot, running_cleared: false };
    match action {
      DispatchAction::After(fut) => {
        let completed = race_cancel(&exit_guard.state, &task_ctx, run_guarded(&task_ctx, "timer after", move || fut)).await.unwrap_or(false);
        exit_guard.completed_normally = completed && !exit_guard.state.is_cancelled();
      }
      DispatchAction::Repeat { label, mut callback, is_cron, cron_target_ms } => {
        let finished = race_cancel(&exit_guard.state, &task_ctx, run_guarded(&task_ctx, label, &mut callback)).await.is_some();
        exit_guard.completed_normally = finished && !exit_guard.state.is_cancelled();
        if exit_guard.completed_normally {
          sched_clone.complete_repeat_job(&mut exit_guard, job_id, callback, due_deadline, is_cron.then_some(cron_target_ms).flatten());
        } else {
          exit_guard.running_cleared = true;
          sched_clone.cancel_running_job(&exit_guard.state, job_id);
        }
      }
    }
  }) else {
    sched.cancel_running_job(&state, job_id);
    return;
  };
  sched.runtime.spawn(tracked);
}

async fn driver_loop(mut guard: DriverDropGuard) {
  let sched = Arc::clone(&guard.sched);
  let mut sleep = pin!(tokio::time::sleep_until(Instant::now()));
  let mut dispatches = Vec::new();
  let mut drop_subs = Vec::new();

  loop {
    let mut notified = pin!(sched.notify.notified());
    notified.as_mut().enable();

    let next_deadline = {
      let mut inner = lock(&sched.inner);
      let now = Instant::now();

      while let Some(job_id) = inner.immediate_triggers.pop_front() {
        if let Some(job) = inner.jobs.get_mut(&job_id) {
          job.trigger_queued = false;
        }
        let (d, sub) = prepare_dispatch(&mut inner, &sched.clock, job_id, now, true, None);
        drop_subs.extend(sub);
        dispatches.extend(d);
      }

      let mut next = None;
      while let Some(Reverse(top)) = inner.heap.peek().copied() {
        match inner.jobs.get(&top.job_id) {
          Some(job) if job.state.is_cancelled() || !is_context_live(&job.ctx) => {
            inner.heap.pop();
            drop_subs.extend(inner.cancel_and_evict(top.job_id));
          }
          Some(job) if job.generation == top.generation && !job.state.is_paused() && top.deadline > now => {
            next = Some(top.deadline);
            break;
          }
          Some(job) if job.generation == top.generation && !job.state.is_paused() => {
            inner.heap.pop();
            let (d, sub) = prepare_dispatch(&mut inner, &sched.clock, top.job_id, now, false, Some(top.deadline));
            drop_subs.extend(sub);
            dispatches.extend(d);
          }
          _ => {
            inner.heap.pop();
          }
        }
      }

      if inner.heap.len() > inner.jobs.len().saturating_mul(4).saturating_add(64) {
        let inner_ref = &mut *inner;
        let jobs = &inner_ref.jobs;
        inner_ref.heap.retain(|Reverse(e)| jobs.get(&e.job_id).is_some_and(|j| j.generation == e.generation && !j.state.is_cancelled() && !j.state.is_paused()));
      }

      next
    };

    drop_subs.clear();
    for dispatch in dispatches.drain(..) {
      spawn_dispatch(&sched, dispatch);
    }

    match next_deadline {
      Some(deadline) => {
        sleep.as_mut().reset(deadline);
        std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || sleep.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending }).await;
      }
      None => {
        {
          let mut map = lock(schedulers_map());
          let mut inner = lock(&sched.inner);
          if inner.jobs.is_empty() {
            DriverDropGuard::release_locked(&sched, guard.driver_gen, &mut map, &mut inner);
            guard.disarmed = true;
            return;
          }
        }
        notified.await;
      }
    }
  }
}

fn is_context_live(ctx: &Context) -> bool {
  let fiber = ctx.fiber();
  matches!(fiber.state(), FiberState::Loading | FiberState::Active | FiberState::Updating) && (fiber.is_root() || ctx.generation() == fiber.generation())
}

async fn run_guarded<Fut: Future<Output = ()>>(ctx: &Context, label: &str, f: impl FnOnce() -> Fut) -> bool {
  let res = match std::panic::catch_unwind(AssertUnwindSafe(f)) {
    Ok(fut) => {
      let mut fut = pin!(fut);
      std::future::poll_fn(move |cx| match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
        Ok(Poll::Ready(v)) => Poll::Ready(Ok(v)),
        Ok(Poll::Pending) => Poll::Pending,
        Err(payload) => Poll::Ready(Err(payload)),
      })
      .await
    }
    Err(payload) => Err(payload),
  };
  if let Err(payload) = res {
    ctx.report_error(CoreError::from_panic(payload, label));
    return false;
  }
  true
}

fn active_handle(j: &JobRecord) -> Option<TimerHandle> {
  j.state.is_active().then(|| TimerHandle(Some(Arc::clone(&j.state))))
}

/// Stateless `"std:timer"` service delegating to a centralized per-runtime Tokio timer driver.
#[derive(Debug, Default, Clone, Copy)]
pub struct TimerService;
impl TimerService {
  /// Runs `task` once after `delay` scoped to `ctx`, cancelling automatically if `ctx`'s fiber disposes first.
  pub fn after_in<Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: Fut) -> TimerHandle {
    schedule_job(ctx, TimerMeta::After, JobPayload::After(Some(Box::pin(task))), Some(delay), false)
  }

  /// Runs `task` repeatedly every `period` scoped to `ctx` with non-overlapping `MissedTickBehavior::Delay`.
  pub fn every_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, period: Duration, mut task: F) -> TimerHandle {
    let period = period.max(MIN_INTERVAL);
    let callback: RepeatCallback = Box::new(move || Box::pin(task()));
    schedule_job(ctx, TimerMeta::Every(period), JobPayload::Every(Some(callback)), Some(period), false)
  }

  /// Runs `task` on every firing instant matching `schedule` scoped to `ctx`, cancelling on fiber disposal.
  pub fn cron_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, schedule: CronSchedule, mut task: F) -> TimerHandle {
    let callback: RepeatCallback = Box::new(move || Box::pin(task()));
    schedule_job(ctx, TimerMeta::Cron(schedule), JobPayload::Cron { callback: Some(callback), next_target_ms: None }, None, true)
  }

  /// Looks up an active timer job by its [`TimerHandle::id`] on the current Tokio runtime.
  pub fn job(&self, id: u64) -> Option<TimerHandle> {
    (id != 0).then(current_scheduler).flatten().and_then(|s| lock(&s.inner).jobs.get(&id).and_then(active_handle))
  }

  /// Lists all active timer jobs on the current Tokio runtime, sorted by job ID.
  pub fn jobs(&self) -> Vec<TimerHandle> {
    let Some(s) = current_scheduler() else { return Vec::new() };
    let mut out: Vec<TimerHandle> = lock(&s.inner).jobs.values().filter_map(active_handle).collect();
    out.sort_unstable_by_key(TimerHandle::id);
    out
  }

  /// Lists all active timer jobs scoped to `ctx`'s fiber on the current Tokio runtime, sorted by job ID.
  pub fn jobs_in(&self, ctx: &Context) -> Vec<TimerHandle> {
    let Some(sched) = current_scheduler() else { return Vec::new() };
    let inner = lock(&sched.inner);
    let mut out: Vec<TimerHandle> = inner.by_fiber.get(&ctx.fiber().id()).map_or_else(Vec::new, |ids| ids.iter().filter_map(|id| inner.jobs.get(id).and_then(active_handle)).collect());
    out.sort_unstable_by_key(TimerHandle::id);
    out
  }

  /// Returns the number of currently active timer jobs on the current Tokio runtime.
  pub fn active_count(&self) -> usize {
    current_scheduler().map_or(0, |s| s.active_count.load(Ordering::Acquire))
  }
}
impl Service for TimerService {
  const NAME: &'static str = "std:timer";
  type Metadata = ();
}
