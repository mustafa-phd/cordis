use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::pin;
use std::sync::atomic::{AtomicI64, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::Poll;
use std::time::Duration;

use cordis_core::lock::lock;
use cordis_core::{AbortSignal, AbortSubscription, BoxFuture, Context, CoreError, FiberState, Service};
use tokio::runtime::{Handle as RuntimeHandle, Id as RuntimeId};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::CronSchedule;

const MAX_SLEEP_CHUNK: Duration = Duration::from_secs(30 * 86_400);
const MIN_INTERVAL: Duration = Duration::from_millis(1);
const FLAG_CANCELLED: u8 = 1;
const FLAG_FINISHED: u8 = 2;
const FLAG_PAUSED: u8 = 4;
const FLAG_RUNNING: u8 = 8;
const NONE_TS: i64 = i64::MIN;

static NEXT_JOB_ID: AtomicU64 = AtomicU64::new(1);
static SCHEDULERS: OnceLock<Mutex<HashMap<RuntimeId, Arc<Scheduler>>>> = OnceLock::new();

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
  fn mark_cancelled(&self) -> bool {
    let prev = self.flags.fetch_or(FLAG_CANCELLED, Ordering::AcqRel);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    if prev & FLAG_CANCELLED == 0 {
      self.notify.notify_waiters();
      true
    } else {
      false
    }
  }
  fn mark_finished(&self) {
    self.flags.fetch_or(FLAG_FINISHED, Ordering::Release);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
  }
  fn is_cancelled(&self) -> bool {
    let f = self.flags.load(Ordering::Acquire);
    (f & FLAG_CANCELLED != 0) || (f & FLAG_FINISHED == 0 && self.signal.is_aborted())
  }
  fn is_active(&self) -> bool {
    let f = self.flags.load(Ordering::Acquire);
    (f & (FLAG_CANCELLED | FLAG_FINISHED) == 0) && !self.signal.is_aborted()
  }
  fn is_paused(&self) -> bool {
    let f = self.flags.load(Ordering::Acquire);
    (f & FLAG_PAUSED != 0) && (f & (FLAG_CANCELLED | FLAG_FINISHED) == 0) && !self.signal.is_aborted()
  }
  fn is_running(&self) -> bool {
    self.flags.load(Ordering::Acquire) & FLAG_RUNNING != 0
  }
  fn set_next_run_ms(&self, ts: Option<i64>) {
    self.next_run_ms.store(ts.unwrap_or(NONE_TS), Ordering::Release);
  }
  fn next_run_ms(&self) -> Option<i64> {
    if !self.is_active() || self.is_paused() {
      return None;
    }
    let ts = self.next_run_ms.load(Ordering::Acquire);
    (ts != NONE_TS).then_some(ts)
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
    let Some(s) = &self.0 else {
      return false;
    };
    s.scheduler.upgrade().is_some_and(|sched| sched.pause_job(s.id))
  }
  /// Resumes scheduled execution after [`TimerHandle::pause`]. Returns `true` if the job transitioned from paused to active.
  pub fn resume(&self) -> bool {
    let Some(s) = &self.0 else {
      return false;
    };
    s.scheduler.upgrade().is_some_and(|sched| sched.resume_job(s.id))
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
    let Some(s) = &self.0 else {
      return false;
    };
    s.scheduler.upgrade().is_some_and(|sched| sched.trigger_job(s.id))
  }
  /// Returns the next scheduled run timestamp in UTC milliseconds, or `None` if cancelled, finished, paused, or unreachable.
  pub fn next_run(&self) -> Option<i64> {
    self.0.as_ref().and_then(|s| s.next_run_ms())
  }
  /// Returns up to `count` upcoming scheduled run timestamps in UTC milliseconds.
  pub fn next_runs(&self, count: usize) -> Vec<i64> {
    if count == 0 {
      return Vec::new();
    }
    let Some(s) = &self.0 else {
      return Vec::new();
    };
    let Some(first) = s.next_run_ms() else {
      return Vec::new();
    };
    match &s.meta {
      TimerMeta::After => vec![first],
      TimerMeta::Every(period) => {
        let Some(step) = i64::try_from(period.as_millis()).ok().filter(|&ms| ms > 0) else {
          return vec![first];
        };
        let mut out = Vec::with_capacity(count.min(1024));
        let mut cur = first;
        out.push(cur);
        for _ in 1..count {
          let Some(next) = cur.checked_add(step) else {
            break;
          };
          out.push(next);
          cur = next;
        }
        out
      }
      TimerMeta::Cron(schedule) => {
        let mut out = Vec::with_capacity(count.min(1024));
        let mut cur = first;
        out.push(cur);
        for _ in 1..count {
          let Some(next) = schedule.next_utc_millis_after(cur) else {
            break;
          };
          out.push(next);
          cur = next;
        }
        out
      }
    }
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
  Every { period: Duration, callback: Option<RepeatCallback> },
  Cron { schedule: CronSchedule, callback: Option<RepeatCallback>, next_target_ms: Option<i64> },
}

struct JobRecord {
  state: Arc<JobState>,
  ctx: Context,
  generation: u64,
  chunk_deadline: Option<Instant>,
  extra_remaining: Duration,
  paused_remaining: Option<Duration>,
  payload: JobPayload,
  abort_sub: Option<AbortSubscription>,
}

struct SchedulerInner {
  jobs: BTreeMap<u64, JobRecord>,
  heap: BinaryHeap<Reverse<HeapEntry>>,
  immediate_triggers: VecDeque<u64>,
  active_driver: Option<u64>,
  next_driver_gen: u64,
  removed: bool,
}

struct Scheduler {
  runtime_id: RuntimeId,
  runtime: RuntimeHandle,
  notify: Notify,
  clock: VirtualClock,
  inner: Mutex<SchedulerInner>,
}

fn current_scheduler() -> Option<Arc<Scheduler>> {
  let handle = RuntimeHandle::try_current().ok()?;
  let id = handle.id();
  let map = lock(schedulers_map());
  map.get(&id).cloned()
}

fn get_or_create_scheduler_for(handle: &RuntimeHandle) -> Arc<Scheduler> {
  let id = handle.id();
  let mut map = lock(schedulers_map());
  if let Some(existing) = map.get(&id) {
    return Arc::clone(existing);
  }
  let sched = Arc::new(Scheduler {
    runtime_id: id,
    runtime: handle.clone(),
    notify: Notify::new(),
    clock: VirtualClock::new(),
    inner: Mutex::new(SchedulerInner { jobs: BTreeMap::new(), heap: BinaryHeap::new(), immediate_triggers: VecDeque::new(), active_driver: None, next_driver_gen: 0, removed: false }),
  });
  map.insert(id, Arc::clone(&sched));
  sched
}

fn compute_next_ms_from_delay(clock: &VirtualClock, delay: Duration) -> Option<i64> {
  let ms = i64::try_from(delay.as_millis()).ok()?;
  clock.now_ms().checked_add(ms)
}

fn schedule_chunk_into_heap(inner: &mut SchedulerInner, job_id: u64, now: Instant, delay: Duration) {
  let Some(job) = inner.jobs.get_mut(&job_id) else {
    return;
  };
  job.generation = job.generation.wrapping_add(1);
  let generation = job.generation;
  let chunk = delay.min(MAX_SLEEP_CHUNK);
  let extra = delay.saturating_sub(chunk);
  if let Some(deadline) = now.checked_add(chunk) {
    job.chunk_deadline = Some(deadline);
    job.extra_remaining = extra;
    inner.heap.push(Reverse(HeapEntry { deadline, job_id, generation }));
  } else {
    job.chunk_deadline = None;
    job.extra_remaining = Duration::ZERO;
  }
}

fn schedule_cron_into_heap(inner: &mut SchedulerInner, clock: &VirtualClock, job_id: u64, now: Instant, cursor_ms: i64) -> bool {
  let Some(job) = inner.jobs.get_mut(&job_id) else {
    return false;
  };
  let JobPayload::Cron { schedule, next_target_ms, .. } = &mut job.payload else {
    return false;
  };
  let Some(target_ms) = schedule.next_utc_millis_after(cursor_ms) else {
    *next_target_ms = None;
    job.state.set_next_run_ms(None);
    return false;
  };
  *next_target_ms = Some(target_ms);
  job.state.set_next_run_ms(Some(target_ms));
  let rem_ms = target_ms.saturating_sub(clock.now_ms()).max(0) as u64;
  schedule_chunk_into_heap(inner, job_id, now, Duration::from_millis(rem_ms));
  true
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
}
impl Drop for CallbackExitGuard {
  fn drop(&mut self) {
    self.state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
    if self.is_oneshot {
      if !self.completed_normally {
        self.state.mark_cancelled();
      }
      self.state.mark_finished();
    }
  }
}

enum InsertOutcome {
  Retry(JobPayload, AbortSubscription),
  Cancelled(AbortSubscription),
  Inserted(Option<u64>, Option<AbortSubscription>),
}

fn schedule_job(ctx: &Context, meta: TimerMeta, mut payload: JobPayload, initial_delay: Option<Duration>, use_cron_clock: bool) -> TimerHandle {
  let signal = ctx.fiber().signal();
  if signal.is_aborted() || !is_context_live(ctx) {
    return TimerHandle(None);
  }
  let Ok(handle) = RuntimeHandle::try_current() else {
    return TimerHandle(None);
  };
  let id = NEXT_JOB_ID.fetch_add(1, Ordering::Relaxed);

  loop {
    let sched = get_or_create_scheduler_for(&handle);
    let state = Arc::new(JobState::new(id, ctx.fiber().id(), meta.clone(), signal.clone(), &sched));

    let abort_sched = Arc::downgrade(&sched);
    let abort_state = Arc::clone(&state);
    let abort_sub = signal.on_abort_scoped(move || {
      let changed = abort_state.mark_cancelled();
      if let Some(sched) = abort_sched.upgrade() {
        sched.remove_job(id, changed);
      }
    });

    if signal.is_aborted() || !is_context_live(ctx) {
      drop(abort_sub);
      state.mark_cancelled();
      return TimerHandle(None);
    }

    let _enter = sched.runtime.enter();
    let now = Instant::now();
    let cron_cursor_ms = use_cron_clock.then(|| sched.clock.now_ms());

    let outcome = {
      let mut inner = lock(&sched.inner);
      if inner.removed {
        InsertOutcome::Retry(payload, abort_sub)
      } else if state.is_cancelled() || !is_context_live(ctx) {
        state.mark_cancelled();
        InsertOutcome::Cancelled(abort_sub)
      } else {
        let record =
          JobRecord { state: Arc::clone(&state), ctx: ctx.clone(), generation: 0, chunk_deadline: None, extra_remaining: Duration::ZERO, paused_remaining: None, payload, abort_sub: Some(abort_sub) };
        inner.jobs.insert(id, record);
        let scheduled = if let Some(cursor_ms) = cron_cursor_ms {
          schedule_cron_into_heap(&mut inner, &sched.clock, id, now, cursor_ms)
        } else if let Some(delay) = initial_delay {
          state.set_next_run_ms(compute_next_ms_from_delay(&sched.clock, delay));
          schedule_chunk_into_heap(&mut inner, id, now, delay);
          true
        } else {
          false
        };
        if !scheduled {
          let removed = inner.jobs.remove(&id);
          state.mark_finished();
          InsertOutcome::Inserted(None, removed.and_then(|r| r.abort_sub))
        } else {
          let driver_gen = Scheduler::ensure_driver(&mut inner);
          InsertOutcome::Inserted(driver_gen, None)
        }
      }
    };

    match outcome {
      InsertOutcome::Retry(returned_payload, old_sub) => {
        drop(old_sub);
        payload = returned_payload;
      }
      InsertOutcome::Cancelled(old_sub) => {
        drop(old_sub);
        return TimerHandle(None);
      }
      InsertOutcome::Inserted(driver_gen, drop_sub) => {
        drop(drop_sub);
        if let Some(driver_gen) = driver_gen {
          sched.spawn_driver(driver_gen);
        } else {
          sched.notify.notify_one();
        }
        return TimerHandle(Some(state));
      }
    }
  }
}

impl Scheduler {
  fn ensure_driver(inner: &mut SchedulerInner) -> Option<u64> {
    if inner.active_driver.is_none() {
      inner.next_driver_gen = inner.next_driver_gen.wrapping_add(1);
      let driver_gen = inner.next_driver_gen;
      inner.active_driver = Some(driver_gen);
      Some(driver_gen)
    } else {
      None
    }
  }

  fn spawn_driver(self: &Arc<Self>, driver_gen: u64) {
    let guard = DriverDropGuard { sched: Arc::clone(self), driver_gen, disarmed: false };
    self.runtime.spawn(driver_loop(guard));
  }

  fn remove_job(self: &Arc<Self>, job_id: u64, notify_driver: bool) {
    let removed_sub = {
      let mut inner = lock(&self.inner);
      inner.jobs.remove(&job_id).and_then(|mut r| r.abort_sub.take())
    };
    drop(removed_sub);
    if notify_driver {
      self.notify.notify_one();
    }
  }

  fn pause_job(self: &Arc<Self>, job_id: u64) -> bool {
    let _enter = self.runtime.enter();
    let now = Instant::now();
    let paused = {
      let mut inner = lock(&self.inner);
      let Some(job) = inner.jobs.get_mut(&job_id) else {
        return false;
      };
      if !job.state.is_active() || job.state.is_paused() {
        return false;
      }
      job.state.flags.fetch_or(FLAG_PAUSED, Ordering::AcqRel);
      job.state.set_next_run_ms(None);
      job.generation = job.generation.wrapping_add(1);
      if !job.state.is_running() {
        let rem = job.chunk_deadline.map_or(Duration::ZERO, |d| d.saturating_duration_since(now)).saturating_add(job.extra_remaining);
        job.paused_remaining = Some(rem);
      }
      job.chunk_deadline = None;
      job.extra_remaining = Duration::ZERO;
      true
    };
    if paused {
      self.notify.notify_one();
    }
    paused
  }

  fn resume_job(self: &Arc<Self>, job_id: u64) -> bool {
    let _enter = self.runtime.enter();
    let now = Instant::now();
    let (resumed, spawn_driver, drop_sub) = {
      let mut inner = lock(&self.inner);
      let Some(job) = inner.jobs.get_mut(&job_id) else {
        return false;
      };
      if !job.state.is_active() || !job.state.is_paused() {
        return false;
      }
      job.state.flags.fetch_and(!FLAG_PAUSED, Ordering::AcqRel);
      if job.state.is_running() {
        return true;
      }
      let saved_rem = job.paused_remaining.take();
      let is_cron = matches!(job.payload, JobPayload::Cron { .. });
      let delay = match &job.payload {
        JobPayload::After(_) => Some(saved_rem.unwrap_or(Duration::ZERO)),
        JobPayload::Every { period, .. } => Some(saved_rem.unwrap_or(*period)),
        JobPayload::Cron { .. } => None,
      };
      let scheduled = if is_cron {
        let cursor = self.clock.now_ms();
        schedule_cron_into_heap(&mut inner, &self.clock, job_id, now, cursor)
      } else if let Some(d) = delay {
        if let Some(j) = inner.jobs.get(&job_id) {
          j.state.set_next_run_ms(compute_next_ms_from_delay(&self.clock, d));
        }
        schedule_chunk_into_heap(&mut inner, job_id, now, d);
        true
      } else {
        false
      };
      if !scheduled {
        let removed = inner.jobs.remove(&job_id);
        if let Some(r) = &removed {
          r.state.mark_finished();
        }
        (true, None, removed.and_then(|r| r.abort_sub))
      } else {
        let driver_gen = Self::ensure_driver(&mut inner);
        (true, driver_gen, None)
      }
    };
    drop(drop_sub);
    if resumed {
      if let Some(driver_gen) = spawn_driver {
        self.spawn_driver(driver_gen);
      } else {
        self.notify.notify_one();
      }
    }
    resumed
  }

  fn trigger_job(self: &Arc<Self>, job_id: u64) -> bool {
    let (accepted, spawn_driver) = {
      let mut inner = lock(&self.inner);
      let Some(job) = inner.jobs.get(&job_id) else {
        return false;
      };
      if !job.state.is_active() || job.state.is_running() {
        return false;
      }
      let can_run = match &job.payload {
        JobPayload::After(f) => f.is_some(),
        JobPayload::Every { callback, .. } | JobPayload::Cron { callback, .. } => callback.is_some(),
      };
      if !can_run || inner.immediate_triggers.contains(&job_id) {
        return false;
      }
      inner.immediate_triggers.push_back(job_id);
      let driver_gen = Self::ensure_driver(&mut inner);
      (true, driver_gen)
    };
    if accepted {
      if let Some(driver_gen) = spawn_driver {
        self.spawn_driver(driver_gen);
      } else {
        self.notify.notify_one();
      }
    }
    accepted
  }

  fn complete_repeat_job(self: &Arc<Self>, job_id: u64, callback: RepeatCallback, due_deadline: Option<Instant>, cron_target_ms: Option<i64>) {
    let _enter = self.runtime.enter();
    let now = Instant::now();
    let (spawn_driver, notify_driver, drop_sub) = {
      let mut inner = lock(&self.inner);
      let Some(job) = inner.jobs.get_mut(&job_id) else {
        return;
      };
      if job.state.is_cancelled() || !is_context_live(&job.ctx) {
        job.state.mark_cancelled();
        job.state.mark_finished();
        let removed = inner.jobs.remove(&job_id);
        (None, true, removed.and_then(|r| r.abort_sub))
      } else {
        match &mut job.payload {
          JobPayload::Every { period, callback: slot } => {
            let period = *period;
            *slot = Some(callback);
            if job.state.is_paused() {
              job.paused_remaining = Some(period);
              job.state.set_next_run_ms(None);
              (None, false, None)
            } else {
              let base = due_deadline.filter(|&d| d.checked_add(period).is_some_and(|n| n > now)).unwrap_or(now);
              let delay = base.checked_add(period).map_or(period, |target| target.saturating_duration_since(now));
              job.state.set_next_run_ms(compute_next_ms_from_delay(&self.clock, delay));
              schedule_chunk_into_heap(&mut inner, job_id, now, delay);
              let driver_gen = Self::ensure_driver(&mut inner);
              (driver_gen, true, None)
            }
          }
          JobPayload::Cron { callback: slot, .. } => {
            *slot = Some(callback);
            if job.state.is_paused() {
              job.state.set_next_run_ms(None);
              (None, false, None)
            } else {
              let now_ms = self.clock.now_ms();
              let cursor = cron_target_ms.map_or(now_ms, |t| t.max(now_ms));
              if schedule_cron_into_heap(&mut inner, &self.clock, job_id, now, cursor) {
                let driver_gen = Self::ensure_driver(&mut inner);
                (driver_gen, true, None)
              } else {
                let removed = inner.jobs.remove(&job_id);
                if let Some(r) = &removed {
                  r.state.mark_finished();
                }
                (None, true, removed.and_then(|r| r.abort_sub))
              }
            }
          }
          JobPayload::After(_) => (None, false, None),
        }
      }
    };
    drop(drop_sub);
    if let Some(driver_gen) = spawn_driver {
      self.spawn_driver(driver_gen);
    } else if notify_driver {
      self.notify.notify_one();
    }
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
      if inner.jobs.is_empty() {
        inner.heap.clear();
        inner.immediate_triggers.clear();
        if map.get(&sched.runtime_id).is_some_and(|s| Arc::ptr_eq(s, sched)) {
          map.remove(&sched.runtime_id);
          inner.removed = true;
        }
      }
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
    job.state.mark_cancelled();
    job.state.mark_finished();
    let sub = inner.jobs.remove(&job_id).and_then(|r| r.abort_sub);
    return (None, sub);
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
      let Some(fut) = fut_slot.take() else {
        return (None, None);
      };
      job.state.set_next_run_ms(None);
      DispatchAction::After(fut)
    }
    JobPayload::Every { callback, .. } => {
      let Some(cb) = callback.take() else {
        return (None, None);
      };
      DispatchAction::Repeat { label: "timer every", callback: cb, is_cron: false, cron_target_ms: None }
    }
    JobPayload::Cron { callback, next_target_ms, .. } => {
      let Some(cb) = callback.take() else {
        return (None, None);
      };
      let target = if is_manual_trigger { None } else { *next_target_ms };
      DispatchAction::Repeat { label: "timer cron", callback: cb, is_cron: true, cron_target_ms: target }
    }
  };

  job.state.flags.fetch_or(FLAG_RUNNING, Ordering::AcqRel);
  job.state.record_run(fired_at_ms);

  let state = Arc::clone(&job.state);
  let ctx = job.ctx.clone();
  let drop_sub = if matches!(action, DispatchAction::After(_)) { inner.jobs.remove(&job_id).and_then(|r| r.abort_sub) } else { None };
  (Some(Dispatch { job_id, state, ctx, due_deadline: if is_manual_trigger { None } else { due_deadline }, action }), drop_sub)
}

fn spawn_dispatch(sched: &Arc<Scheduler>, dispatch: Dispatch) {
  let Dispatch { job_id, state, ctx, due_deadline, action } = dispatch;
  let is_oneshot = matches!(action, DispatchAction::After(_));
  let sched_clone = Arc::clone(sched);
  let task_ctx = ctx.clone();
  let guard_state = Arc::clone(&state);

  let Ok(tracked) = ctx.fiber().task(async move {
    let mut exit_guard = CallbackExitGuard { state: guard_state, completed_normally: false, is_oneshot };
    let st = &exit_guard.state;
    let mut notified = pin!(st.notify.notified());
    notified.as_mut().enable();
    if st.is_cancelled() || !is_context_live(&task_ctx) {
      return;
    }
    let mut aborted = pin!(st.signal.aborted());
    match action {
      DispatchAction::After(fut) => {
        let mut body = pin!(run_guarded(&task_ctx, "timer after", move || fut));
        let completed = std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || aborted.as_mut().poll(cx).is_ready() { Poll::Ready(false) } else { body.as_mut().poll(cx) }).await;
        exit_guard.completed_normally = completed && !exit_guard.state.is_cancelled();
      }
      DispatchAction::Repeat { label, mut callback, is_cron, cron_target_ms } => {
        let finished = {
          let mut body = pin!(run_guarded(&task_ctx, label, &mut callback));
          std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || aborted.as_mut().poll(cx).is_ready() { Poll::Ready(false) } else { body.as_mut().poll(cx).map(|_| true) }).await
        };
        exit_guard.completed_normally = finished && !exit_guard.state.is_cancelled();
        // Clear FLAG_RUNNING before rescheduling so subsequent trigger/resume sees accurate state.
        exit_guard.state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
        if finished && !exit_guard.state.is_cancelled() {
          sched_clone.complete_repeat_job(job_id, callback, due_deadline, if is_cron { cron_target_ms } else { None });
        } else {
          exit_guard.state.mark_cancelled();
          exit_guard.state.mark_finished();
          sched_clone.remove_job(job_id, true);
        }
      }
    }
  }) else {
    state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
    state.mark_cancelled();
    state.mark_finished();
    sched.remove_job(job_id, true);
    return;
  };
  sched.runtime.spawn(tracked);
}

async fn driver_loop(mut guard: DriverDropGuard) {
  let sched = Arc::clone(&guard.sched);
  let mut sleep = pin!(tokio::time::sleep_until(Instant::now()));

  loop {
    let mut notified = pin!(sched.notify.notified());
    notified.as_mut().enable();

    let (dispatches, drop_subs, next_deadline) = {
      let mut inner = lock(&sched.inner);
      let now = Instant::now();
      let mut dispatches = Vec::new();
      let mut drop_subs = Vec::new();

      while let Some(job_id) = inner.immediate_triggers.pop_front() {
        let (d, sub) = prepare_dispatch(&mut inner, &sched.clock, job_id, now, true, None);
        if let Some(sub) = sub {
          drop_subs.push(sub);
        }
        if let Some(d) = d {
          dispatches.push(d);
        }
      }

      let mut next = None;
      while let Some(Reverse(top)) = inner.heap.peek().copied() {
        let Some(job) = inner.jobs.get(&top.job_id) else {
          inner.heap.pop();
          continue;
        };
        if job.generation != top.generation || job.state.is_cancelled() || job.state.is_paused() {
          inner.heap.pop();
          continue;
        }
        if top.deadline <= now {
          inner.heap.pop();
          let (d, sub) = prepare_dispatch(&mut inner, &sched.clock, top.job_id, now, false, Some(top.deadline));
          if let Some(sub) = sub {
            drop_subs.push(sub);
          }
          if let Some(d) = d {
            dispatches.push(d);
          }
        } else {
          next = Some(top.deadline);
          break;
        }
      }

      if inner.heap.len() > inner.jobs.len().saturating_mul(4).saturating_add(64) {
        let inner_ref = &mut *inner;
        let jobs = &inner_ref.jobs;
        inner_ref.heap.retain(|Reverse(e)| jobs.get(&e.job_id).is_some_and(|j| j.generation == e.generation && !j.state.is_cancelled() && !j.state.is_paused()));
      }

      (dispatches, drop_subs, next)
    };

    drop(drop_subs);
    for dispatch in dispatches {
      spawn_dispatch(&sched, dispatch);
    }

    match next_deadline {
      Some(deadline) => {
        sleep.as_mut().reset(deadline);
        std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || sleep.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending }).await;
      }
      None => {
        let should_exit = {
          let mut map = lock(schedulers_map());
          let mut inner = lock(&sched.inner);
          if inner.jobs.is_empty() {
            DriverDropGuard::release_locked(&sched, guard.driver_gen, &mut map, &mut inner);
            guard.disarmed = true;
            true
          } else {
            false
          }
        };
        if should_exit {
          return;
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

async fn catch_unwind_future<Fut: Future>(fut: Fut) -> std::thread::Result<Fut::Output> {
  let mut fut = pin!(fut);
  std::future::poll_fn(move |cx| match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
    Ok(Poll::Ready(v)) => Poll::Ready(Ok(v)),
    Ok(Poll::Pending) => Poll::Pending,
    Err(payload) => Poll::Ready(Err(payload)),
  })
  .await
}

async fn run_guarded<Fut: Future<Output = ()>>(ctx: &Context, label: &str, f: impl FnOnce() -> Fut) -> bool {
  let res = match std::panic::catch_unwind(AssertUnwindSafe(f)) {
    Ok(fut) => catch_unwind_future(fut).await,
    Err(payload) => Err(payload),
  };
  if let Err(payload) = res {
    ctx.report_error(CoreError::from_panic(payload, label));
    return false;
  }
  true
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
    schedule_job(ctx, TimerMeta::Every(period), JobPayload::Every { period, callback: Some(callback) }, Some(period), false)
  }

  /// Runs `task` on every firing instant matching `schedule` scoped to `ctx`, cancelling on fiber disposal.
  pub fn cron_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, schedule: CronSchedule, mut task: F) -> TimerHandle {
    let callback: RepeatCallback = Box::new(move || Box::pin(task()));
    schedule_job(ctx, TimerMeta::Cron(schedule.clone()), JobPayload::Cron { schedule, callback: Some(callback), next_target_ms: None }, None, true)
  }

  /// Looks up an active timer job by its [`TimerHandle::id`] on the current Tokio runtime.
  pub fn job(&self, id: u64) -> Option<TimerHandle> {
    if id == 0 {
      return None;
    }
    let sched = current_scheduler()?;
    let inner = lock(&sched.inner);
    inner.jobs.get(&id).filter(|j| j.state.is_active()).map(|j| TimerHandle(Some(Arc::clone(&j.state))))
  }

  /// Lists all active timer jobs on the current Tokio runtime, sorted by job ID.
  pub fn jobs(&self) -> Vec<TimerHandle> {
    let Some(sched) = current_scheduler() else {
      return Vec::new();
    };
    let inner = lock(&sched.inner);
    inner.jobs.values().filter(|j| j.state.is_active()).map(|j| TimerHandle(Some(Arc::clone(&j.state)))).collect()
  }

  /// Lists all active timer jobs scoped to `ctx`'s fiber on the current Tokio runtime, sorted by job ID.
  pub fn jobs_in(&self, ctx: &Context) -> Vec<TimerHandle> {
    let Some(sched) = current_scheduler() else {
      return Vec::new();
    };
    let fiber_id = ctx.fiber().id();
    let inner = lock(&sched.inner);
    inner.jobs.values().filter(|j| j.state.fiber_id == fiber_id && j.state.is_active()).map(|j| TimerHandle(Some(Arc::clone(&j.state)))).collect()
  }

  /// Returns the number of currently active timer jobs on the current Tokio runtime.
  pub fn active_count(&self) -> usize {
    let Some(sched) = current_scheduler() else {
      return 0;
    };
    let inner = lock(&sched.inner);
    inner.jobs.values().filter(|j| j.state.is_active()).count()
  }
}
impl Service for TimerService {
  const NAME: &'static str = "std:timer";
  type Metadata = ();
}
