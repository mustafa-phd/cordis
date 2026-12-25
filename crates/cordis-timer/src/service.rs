use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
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

type FiberKey = (u64, u64);

#[inline]
fn fiber_key(ctx: &Context) -> FiberKey {
  let fiber = ctx.fiber();
  (fiber.id(), if fiber.is_root() { 0 } else { ctx.generation() })
}

const MAX_SLEEP_CHUNK: Duration = Duration::from_secs(30 * 86_400);
const MIN_INTERVAL: Duration = Duration::from_millis(1);
const FLAG_CANCELLED: u8 = 1;
const FLAG_FINISHED: u8 = 2;
const FLAG_PAUSED: u8 = 4;
const FLAG_RUNNING: u8 = 8;
const FLAG_COUNTED: u8 = 16;
const FLAG_EVICTED: u8 = 32;
const NONE_TS: i64 = i64::MIN;
const SLOT_BITS: u32 = 24;
const SLOT_MASK: u64 = (1u64 << SLOT_BITS) - 1;
const NONE_SLOT: u32 = u32::MAX;

#[derive(Default, Clone, Copy)]
struct FastBuildHasher;

struct FastHasher(u64);

impl BuildHasher for FastBuildHasher {
  type Hasher = FastHasher;
  #[inline]
  fn build_hasher(&self) -> FastHasher {
    FastHasher(0)
  }
}

impl Hasher for FastHasher {
  #[inline]
  fn finish(&self) -> u64 {
    self.0
  }
  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    for &b in bytes {
      self.0 = (self.0.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
  }
  #[inline]
  fn write_u64(&mut self, i: u64) {
    self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
  }
}

type FastMap<K, V> = HashMap<K, V, FastBuildHasher>;

static NEXT_JOB_SEQ: AtomicU64 = AtomicU64::new(1);
static SCHEDULERS: OnceLock<Mutex<FastMap<RuntimeId, Arc<Scheduler>>>> = OnceLock::new();

thread_local! {
  static CACHED_SCHED: RefCell<Option<(RuntimeId, Weak<Scheduler>)>> = const { RefCell::new(None) };
}

fn schedulers_map() -> &'static Mutex<FastMap<RuntimeId, Arc<Scheduler>>> {
  SCHEDULERS.get_or_init(|| Mutex::new(HashMap::with_hasher(FastBuildHasher)))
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

enum TimerMeta {
  After,
  Every(Duration),
  Cron(Box<CronSchedule>),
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
  tokio_start: Instant,
  epoch_start_ms: i64,
}
impl VirtualClock {
  fn new() -> Self {
    Self { tokio_start: Instant::now(), epoch_start_ms: cordis_core::now_epoch_ms() as i64 }
  }
  #[inline]
  fn now_ms_at(&self, now: Instant) -> i64 {
    let d = now.saturating_duration_since(self.tokio_start);
    let elapsed_ms = i64::try_from(d.as_secs().saturating_mul(1_000).saturating_add(u64::from(d.subsec_nanos().div_ceil(1_000_000)))).unwrap_or(i64::MAX);
    self.epoch_start_ms.saturating_add(elapsed_ms)
  }
}

struct JobState {
  id: u64,
  fiber_key: FiberKey,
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
  fn new(id: u64, fiber_key: FiberKey, meta: TimerMeta, signal: AbortSignal, scheduler: &Arc<Scheduler>) -> Self {
    Self {
      id,
      fiber_key,
      meta,
      flags: AtomicU8::new(FLAG_COUNTED),
      next_run_ms: AtomicI64::new(NONE_TS),
      previous_run_ms: AtomicI64::new(NONE_TS),
      runs: AtomicU64::new(0),
      notify: Notify::new(),
      signal,
      scheduler: Arc::downgrade(scheduler),
    }
  }
  #[inline]
  fn mark_evicted_and_uncount(&self, active_count: &AtomicUsize) {
    let prev = self.flags.fetch_or(FLAG_EVICTED, Ordering::AcqRel);
    if prev & FLAG_COUNTED != 0 && self.flags.fetch_and(!FLAG_COUNTED, Ordering::AcqRel) & FLAG_COUNTED != 0 {
      active_count.fetch_sub(1, Ordering::AcqRel);
    }
  }
  #[inline]
  fn finish_oneshot(&self, completed_normally: bool, sched: &Scheduler) -> bool {
    let set_mask = if completed_normally { FLAG_FINISHED } else { FLAG_FINISHED | FLAG_CANCELLED };
    let clear_mask = FLAG_RUNNING | FLAG_COUNTED;
    let mut cur = self.flags.load(Ordering::Acquire);
    loop {
      let next = (cur | set_mask) & !clear_mask;
      match self.flags.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => {
          if cur & FLAG_COUNTED != 0 {
            sched.active_count.fetch_sub(1, Ordering::AcqRel);
          }
          if !completed_normally && cur & FLAG_CANCELLED == 0 {
            self.notify.notify_waiters();
          }
          return cur & FLAG_EVICTED != 0;
        }
        Err(actual) => cur = actual,
      }
    }
  }
  #[inline]
  fn mark_cancelled_with(&self, sched: Option<&Scheduler>) -> (bool, bool) {
    let prev = self.flags.fetch_or(FLAG_CANCELLED, Ordering::AcqRel);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    if prev & FLAG_COUNTED != 0 {
      if let Some(sched) = sched {
        if self.flags.fetch_and(!FLAG_COUNTED, Ordering::AcqRel) & FLAG_COUNTED != 0 {
          sched.active_count.fetch_sub(1, Ordering::AcqRel);
        }
      } else if let Some(sched) = self.scheduler.upgrade()
        && self.flags.fetch_and(!FLAG_COUNTED, Ordering::AcqRel) & FLAG_COUNTED != 0
      {
        sched.active_count.fetch_sub(1, Ordering::AcqRel);
      }
    }
    let changed = prev & FLAG_CANCELLED == 0;
    if changed {
      self.notify.notify_waiters();
    }
    (changed, prev & FLAG_EVICTED != 0)
  }
  #[inline]
  fn mark_cancelled_and_finished_batch(&self) -> usize {
    let prev = self.flags.fetch_or(FLAG_CANCELLED | FLAG_FINISHED | FLAG_EVICTED, Ordering::AcqRel);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    let was_counted = if prev & FLAG_COUNTED != 0 { usize::from(self.flags.fetch_and(!FLAG_COUNTED, Ordering::AcqRel) & FLAG_COUNTED != 0) } else { 0 };
    if prev & FLAG_CANCELLED == 0 {
      self.notify.notify_waiters();
    }
    was_counted
  }
  #[inline]
  fn mark_finished_with(&self, sched: Option<&Scheduler>) -> bool {
    let prev = self.flags.fetch_or(FLAG_FINISHED, Ordering::AcqRel);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    if prev & FLAG_COUNTED != 0 {
      if let Some(sched) = sched {
        if self.flags.fetch_and(!FLAG_COUNTED, Ordering::AcqRel) & FLAG_COUNTED != 0 {
          sched.active_count.fetch_sub(1, Ordering::AcqRel);
        }
      } else if let Some(sched) = self.scheduler.upgrade()
        && self.flags.fetch_and(!FLAG_COUNTED, Ordering::AcqRel) & FLAG_COUNTED != 0
      {
        sched.active_count.fetch_sub(1, Ordering::AcqRel);
      }
    }
    prev & FLAG_EVICTED != 0
  }
  #[inline]
  fn has_flag(&self, mask: u8) -> bool {
    self.flags.load(Ordering::Acquire) & mask != 0
  }
  #[inline]
  fn is_cancelled(&self) -> bool {
    let f = self.flags.load(Ordering::Acquire);
    (f & FLAG_CANCELLED != 0) || (f & FLAG_FINISHED == 0 && self.signal.is_aborted())
  }
  #[inline]
  fn is_active(&self) -> bool {
    !self.has_flag(FLAG_CANCELLED | FLAG_FINISHED) && !self.signal.is_aborted()
  }
  #[inline]
  fn is_paused(&self) -> bool {
    self.has_flag(FLAG_PAUSED) && self.is_active()
  }
  #[inline]
  fn is_running(&self) -> bool {
    self.has_flag(FLAG_RUNNING)
  }
  #[inline]
  fn set_next_run_ms(&self, ts: Option<i64>) {
    self.next_run_ms.store(ts.unwrap_or(NONE_TS), Ordering::Release);
  }
  #[inline]
  fn next_run_ms(&self) -> Option<i64> {
    (self.is_active() && !self.is_paused()).then(|| self.next_run_ms.load(Ordering::Acquire)).filter(|&ts| ts != NONE_TS)
  }
  #[inline]
  fn record_run(&self, ts_ms: i64) {
    self.previous_run_ms.store(ts_ms, Ordering::Release);
    self.runs.store(self.runs.load(Ordering::Relaxed).wrapping_add(1), Ordering::Release);
  }
  #[inline]
  fn previous_run_ms(&self) -> Option<i64> {
    let ts = self.previous_run_ms.load(Ordering::Acquire);
    (ts != NONE_TS).then_some(ts)
  }
  #[inline]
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
      if s.flags.load(Ordering::Acquire) & FLAG_EVICTED != 0 {
        let _ = s.mark_cancelled_with(None);
        return;
      }
      let sched = s.scheduler.upgrade();
      let (changed, evicted) = s.mark_cancelled_with(sched.as_deref());
      if !evicted && let Some(sched) = sched {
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

#[derive(Clone, Copy, PartialEq, Eq)]
struct HeapEntry {
  deadline: Instant,
  slot: u32,
  generation: u32,
}

#[derive(Default)]
struct TimerHeap(Vec<HeapEntry>);

impl TimerHeap {
  #[inline]
  fn len(&self) -> usize {
    self.0.len()
  }
  #[inline]
  fn clear(&mut self) {
    self.0.clear();
  }
  #[inline]
  fn peek(&self) -> Option<HeapEntry> {
    self.0.first().copied()
  }
  #[inline]
  fn push(&mut self, entry: HeapEntry) {
    let mut idx = self.0.len();
    self.0.push(entry);
    while idx > 0 {
      let parent = (idx - 1) >> 2;
      if self.0[parent].deadline <= entry.deadline {
        break;
      }
      self.0[idx] = self.0[parent];
      idx = parent;
    }
    self.0[idx] = entry;
  }
  #[inline]
  fn pop(&mut self) -> Option<HeapEntry> {
    if self.0.is_empty() {
      return None;
    }
    let last = self.0.pop()?;
    if self.0.is_empty() {
      return Some(last);
    }
    let top = self.0[0];
    self.sift_down(0, last);
    Some(top)
  }
  #[inline]
  fn sift_down(&mut self, mut idx: usize, entry: HeapEntry) {
    let len = self.0.len();
    loop {
      let first = (idx << 2) + 1;
      if first >= len {
        break;
      }
      let end = (first + 4).min(len);
      let mut min_i = first;
      let mut min_d = self.0[first].deadline;
      let mut c = first + 1;
      while c < end {
        let d = self.0[c].deadline;
        if d < min_d {
          min_d = d;
          min_i = c;
        }
        c += 1;
      }
      if entry.deadline <= min_d {
        break;
      }
      self.0[idx] = self.0[min_i];
      idx = min_i;
    }
    self.0[idx] = entry;
  }
  fn retain(&mut self, f: impl FnMut(&HeapEntry) -> bool) {
    self.0.retain(f);
    let len = self.0.len();
    if len > 1 {
      let mut i = (len - 2) >> 2;
      loop {
        let entry = self.0[i];
        self.sift_down(i, entry);
        if i == 0 {
          break;
        }
        i -= 1;
      }
    }
  }
}

type RepeatCallback = Box<dyn FnMut() -> BoxFuture<'static, ()> + Send>;
type EvictedJob = (JobRecord, Option<AbortSubscription>);

enum JobPayload {
  After(Option<BoxFuture<'static, ()>>),
  Every(Option<RepeatCallback>),
  Cron { callback: Option<RepeatCallback>, next_target_ms: Option<i64> },
}

struct JobRecord {
  state: Arc<JobState>,
  ctx: Context,
  generation: u32,
  fiber_prev: u32,
  fiber_next: u32,
  chunk_deadline: Option<Instant>,
  extra_remaining: Duration,
  paused_remaining: Option<Duration>,
  trigger_queued: bool,
  payload: JobPayload,
}

enum Slot {
  Occupied(JobRecord),
  Vacant { next_free: u32 },
}

struct FiberEntry {
  head: u32,
  sub: Option<AbortSubscription>,
}

struct SchedulerInner {
  slots: Vec<Slot>,
  free_head: u32,
  active_len: usize,
  overflow_slots: FastMap<u64, usize>,
  fibers: FastMap<FiberKey, FiberEntry>,
  heap: TimerHeap,
  immediate_triggers: VecDeque<u64>,
  active_driver: Option<u64>,
  next_driver_gen: u64,
  removed: bool,
}

impl Default for SchedulerInner {
  fn default() -> Self {
    Self {
      slots: Vec::new(),
      free_head: NONE_SLOT,
      active_len: 0,
      overflow_slots: HashMap::with_hasher(FastBuildHasher),
      fibers: HashMap::with_hasher(FastBuildHasher),
      heap: TimerHeap::default(),
      immediate_triggers: VecDeque::new(),
      active_driver: None,
      next_driver_gen: 0,
      removed: false,
    }
  }
}

impl SchedulerInner {
  #[inline]
  fn is_empty(&self) -> bool {
    self.active_len == 0
  }

  #[inline]
  fn slot_for_id(&self, id: u64) -> Option<usize> {
    if id == 0 {
      return None;
    }
    let low = (id & SLOT_MASK) as usize;
    if low < SLOT_MASK as usize { Some(low) } else { self.overflow_slots.get(&id).copied() }
  }

  #[inline]
  fn get_by_id(&self, id: u64) -> Option<(usize, &JobRecord)> {
    let slot = self.slot_for_id(id)?;
    match self.slots.get(slot)? {
      Slot::Occupied(rec) if rec.state.id == id => Some((slot, rec)),
      _ => None,
    }
  }

  #[inline]
  fn get_mut_by_id(&mut self, id: u64) -> Option<(usize, &mut JobRecord)> {
    let slot = self.slot_for_id(id)?;
    match self.slots.get_mut(slot)? {
      Slot::Occupied(rec) if rec.state.id == id => Some((slot, rec)),
      _ => None,
    }
  }

  #[inline]
  fn get_slot_mut(&mut self, slot: usize) -> Option<&mut JobRecord> {
    match self.slots.get_mut(slot)? {
      Slot::Occupied(rec) => Some(rec),
      Slot::Vacant { .. } => None,
    }
  }

  #[inline]
  fn alloc_slot(&mut self) -> usize {
    if self.free_head != NONE_SLOT {
      let idx = self.free_head as usize;
      if let Some(Slot::Vacant { next_free }) = self.slots.get(idx) {
        self.free_head = *next_free;
        return idx;
      }
    }
    let idx = self.slots.len();
    self.slots.push(Slot::Vacant { next_free: NONE_SLOT });
    idx
  }

  fn insert_job(&mut self, sched: &Arc<Scheduler>, fiber_key: FiberKey, ctx: Context, meta: TimerMeta, signal: AbortSignal, payload: JobPayload) -> (usize, Arc<JobState>, bool) {
    let slot = self.alloc_slot();
    let seq = NEXT_JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let id = if slot < SLOT_MASK as usize {
      (seq << SLOT_BITS) | (slot as u64)
    } else {
      let overflow_id = (seq << SLOT_BITS) | SLOT_MASK;
      self.overflow_slots.insert(overflow_id, slot);
      overflow_id
    };
    let state = Arc::new(JobState::new(id, fiber_key, meta, signal, sched));
    sched.active_count.fetch_add(1, Ordering::AcqRel);

    let (old_head, needs_sub) = match self.fibers.entry(fiber_key) {
      std::collections::hash_map::Entry::Occupied(mut e) => {
        let entry = e.get_mut();
        let old = entry.head;
        let needs = entry.sub.is_none();
        entry.head = slot as u32;
        (old, needs)
      }
      std::collections::hash_map::Entry::Vacant(e) => {
        e.insert(FiberEntry { head: slot as u32, sub: None });
        (NONE_SLOT, true)
      }
    };
    if old_head != NONE_SLOT
      && let Some(Slot::Occupied(h)) = self.slots.get_mut(old_head as usize)
    {
      h.fiber_prev = slot as u32;
    }

    let record = JobRecord {
      state: Arc::clone(&state),
      ctx,
      generation: 0,
      fiber_prev: NONE_SLOT,
      fiber_next: old_head,
      chunk_deadline: None,
      extra_remaining: Duration::ZERO,
      paused_remaining: None,
      trigger_queued: false,
      payload,
    };
    self.slots[slot] = Slot::Occupied(record);
    self.active_len += 1;
    (slot, state, needs_sub)
  }

  fn evict_slot(&mut self, slot: usize, active_count: &AtomicUsize) -> Option<EvictedJob> {
    let entry = self.slots.get_mut(slot)?;
    if matches!(entry, Slot::Vacant { .. }) {
      return None;
    }
    let prev_free = self.free_head;
    let Slot::Occupied(record) = std::mem::replace(entry, Slot::Vacant { next_free: prev_free }) else {
      return None;
    };
    if slot < NONE_SLOT as usize {
      self.free_head = slot as u32;
    }
    self.active_len -= 1;
    if slot >= SLOT_MASK as usize {
      self.overflow_slots.remove(&record.state.id);
    }
    record.state.mark_evicted_and_uncount(active_count);

    let (prev, next, fk) = (record.fiber_prev, record.fiber_next, record.state.fiber_key);
    let sub = if prev != NONE_SLOT {
      if let Some(Slot::Occupied(p)) = self.slots.get_mut(prev as usize) {
        p.fiber_next = next;
      }
      if next != NONE_SLOT
        && let Some(Slot::Occupied(n)) = self.slots.get_mut(next as usize)
      {
        n.fiber_prev = prev;
      }
      None
    } else if next != NONE_SLOT {
      if let Some(Slot::Occupied(n)) = self.slots.get_mut(next as usize) {
        n.fiber_prev = NONE_SLOT;
      }
      if let Some(f) = self.fibers.get_mut(&fk) {
        f.head = next;
      }
      None
    } else {
      self.fibers.remove(&fk).and_then(|f| f.sub)
    };
    Some((record, sub))
  }

  fn cancel_and_evict_slot(&mut self, slot: usize, sched: &Scheduler) -> Option<EvictedJob> {
    if let Some(Slot::Occupied(job)) = self.slots.get(slot) {
      let _ = job.state.mark_cancelled_with(Some(sched));
      let _ = job.state.mark_finished_with(Some(sched));
    }
    self.evict_slot(slot, &sched.active_count)
  }

  fn schedule_or_evict(&mut self, sched: &Scheduler, slot: usize, now: Instant, now_ms: i64, delay: Option<Duration>, cron_cursor: Option<i64>) -> (Option<u64>, bool, Option<EvictedJob>) {
    let prev_top = self.heap.peek().map(|e| e.deadline);
    let scheduled_deadline = if let Some(cursor) = cron_cursor {
      schedule_cron_into_heap(self, slot, now, now_ms, cursor)
    } else if let Some(d) = delay {
      if let Some(j) = self.get_slot_mut(slot) {
        let delay_ms = d.as_secs().checked_mul(1_000).and_then(|ms| ms.checked_add(u64::from(d.subsec_millis()))).and_then(|ms| i64::try_from(ms).ok());
        j.state.set_next_run_ms(delay_ms.and_then(|ms| now_ms.checked_add(ms)));
      }
      Some(schedule_chunk_into_heap(self, slot, now, d))
    } else {
      None
    };
    if let Some(maybe_deadline) = scheduled_deadline {
      let driver_gen = Scheduler::ensure_driver(self);
      let should_notify = driver_gen.is_none() && (prev_top.is_none() || maybe_deadline.is_some_and(|d| prev_top.is_some_and(|top| d < top)));
      (driver_gen, should_notify, None)
    } else {
      if let Some(Slot::Occupied(j)) = self.slots.get(slot) {
        let _ = j.state.mark_finished_with(Some(sched));
      }
      let evicted = self.evict_slot(slot, &sched.active_count);
      (None, self.active_driver.is_some() && self.is_empty(), evicted)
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

#[inline]
fn schedule_chunk_into_heap(inner: &mut SchedulerInner, slot: usize, now: Instant, delay: Duration) -> Option<Instant> {
  let job = inner.get_slot_mut(slot)?;
  job.generation = job.generation.wrapping_add(1);
  let (generation, chunk) = (job.generation, delay.min(MAX_SLEEP_CHUNK));
  let res = if let Some(deadline) = now.checked_add(chunk) { (Some(deadline), delay.saturating_sub(chunk)) } else { (None, Duration::ZERO) };
  (job.chunk_deadline, job.extra_remaining) = res;
  if let Some(deadline) = res.0 {
    inner.heap.push(HeapEntry { deadline, slot: slot as u32, generation });
  }
  res.0
}

#[inline]
fn schedule_cron_into_heap(inner: &mut SchedulerInner, slot: usize, now: Instant, now_ms: i64, cursor_ms: i64) -> Option<Option<Instant>> {
  let job = inner.get_slot_mut(slot)?;
  let (TimerMeta::Cron(schedule), JobPayload::Cron { next_target_ms, .. }) = (&job.state.meta, &mut job.payload) else { return None };
  let next = schedule.next_utc_millis_after(cursor_ms);
  *next_target_ms = next;
  job.state.set_next_run_ms(next);
  let target_ms = next?;
  Some(schedule_chunk_into_heap(inner, slot, now, Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64)))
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
  Repeat { label: &'static str, callback: RepeatCallback, cron_target_ms: Option<i64> },
}

struct CallbackExitGuard {
  sched: Arc<Scheduler>,
  state: Arc<JobState>,
  completed_normally: bool,
  is_oneshot: bool,
  running_cleared: bool,
}
impl CallbackExitGuard {
  #[inline]
  fn clear_running(&mut self) {
    if !self.running_cleared {
      self.running_cleared = true;
      self.state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
    }
  }
}
impl Drop for CallbackExitGuard {
  fn drop(&mut self) {
    if self.is_oneshot {
      self.running_cleared = true;
      let evicted = self.state.finish_oneshot(self.completed_normally, &self.sched);
      if !evicted {
        self.sched.evict_completed_oneshot(self.state.id);
      }
    } else {
      self.clear_running();
    }
  }
}

fn schedule_job(ctx: &Context, mut meta: TimerMeta, mut payload: JobPayload, initial_delay: Option<Duration>, use_cron_clock: bool) -> TimerHandle {
  let fiber = ctx.fiber();
  let signal = fiber.signal();
  if signal.is_aborted() || !is_context_live(ctx) {
    return TimerHandle(None);
  }
  let Ok(handle) = RuntimeHandle::try_current() else { return TimerHandle(None) };
  let fiber_key = fiber_key(ctx);

  loop {
    let sched = get_or_create_scheduler_for(&handle);
    let now = Instant::now();
    let now_ms = sched.clock.now_ms_at(now);
    let cron_cursor_ms = use_cron_clock.then_some(now_ms);

    let (retry, result) = {
      let mut inner = lock(&sched.inner);
      if inner.removed {
        (Some((meta, payload)), None)
      } else if signal.is_aborted() || !is_context_live(ctx) {
        let needs_prune = inner.active_driver.is_none() && inner.is_empty();
        (None, Some((None, None, false, None, needs_prune, false)))
      } else {
        let (slot, state, needs_sub) = inner.insert_job(&sched, fiber_key, ctx.clone(), meta, signal.clone(), payload);
        let (driver_gen, should_notify, evicted) = inner.schedule_or_evict(&sched, slot, now, now_ms, initial_delay, cron_cursor_ms);
        let needs_fiber_sub = needs_sub && evicted.is_none();
        let needs_prune = driver_gen.is_none() && inner.active_driver.is_none() && inner.is_empty();
        (None, Some((Some(state), driver_gen, should_notify, evicted, needs_prune, needs_fiber_sub)))
      }
    };

    if let Some((returned_meta, returned_payload)) = retry {
      meta = returned_meta;
      payload = returned_payload;
      continue;
    }

    let Some((state, driver_gen, should_notify, evicted, needs_prune, needs_fiber_sub)) = result else {
      return TimerHandle(None);
    };
    drop(evicted);

    let Some(state) = state else {
      if needs_prune {
        sched.prune_if_idle();
      }
      return TimerHandle(None);
    };

    if needs_fiber_sub {
      let abort_sched = Arc::downgrade(&sched);
      let abort_sub = signal.on_abort_scoped(move || {
        if let Some(sched) = abort_sched.upgrade() {
          sched.cancel_fiber(fiber_key);
        }
      });
      let unused_sub = if signal.is_aborted() || !is_context_live(ctx) {
        Some(abort_sub)
      } else {
        let mut inner = lock(&sched.inner);
        if !inner.removed
          && !signal.is_aborted()
          && let Some(entry) = inner.fibers.get_mut(&fiber_key)
          && entry.sub.is_none()
        {
          entry.sub = Some(abort_sub);
          None
        } else {
          Some(abort_sub)
        }
      };
      drop(unused_sub);
      if signal.is_aborted() || !is_context_live(ctx) {
        sched.cancel_fiber(fiber_key);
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

impl Scheduler {
  #[inline]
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

  #[inline]
  fn wake_or_spawn(self: &Arc<Self>, driver_gen: Option<u64>) {
    if let Some(driver_gen) = driver_gen {
      self.spawn_driver(driver_gen);
    } else {
      self.notify.notify_one();
    }
  }

  fn remove_job(self: &Arc<Self>, job_id: u64, notify_driver: bool) {
    let (evicted, should_notify) = {
      let mut inner = lock(&self.inner);
      let Some((slot, rec)) = inner.get_by_id(job_id) else {
        return;
      };
      let rec_gen = rec.generation;
      let was_top = inner.heap.peek().is_some_and(|e| e.slot == slot as u32 && e.generation == rec_gen);
      let evicted = inner.evict_slot(slot, &self.active_count);
      let should_notify = notify_driver && (was_top || inner.is_empty());
      (evicted, should_notify)
    };
    drop(evicted);
    if should_notify {
      self.notify.notify_one();
    }
  }

  fn evict_completed_oneshot(self: &Arc<Self>, job_id: u64) {
    let (evicted, should_notify) = {
      let mut inner = lock(&self.inner);
      let Some((slot, _)) = inner.get_by_id(job_id) else {
        return;
      };
      let evicted = inner.evict_slot(slot, &self.active_count);
      (evicted, inner.is_empty())
    };
    drop(evicted);
    if should_notify {
      self.notify.notify_one();
    }
  }

  fn cancel_fiber(self: &Arc<Self>, fiber_key: FiberKey) {
    let (evicted, drop_sub, should_notify) = {
      let mut inner = lock(&self.inner);
      let Some(entry) = inner.fibers.remove(&fiber_key) else {
        return;
      };
      let mut evicted = Vec::new();
      let mut uncount_total = 0usize;
      let mut cur = entry.head;
      while cur != NONE_SLOT {
        let idx = cur as usize;
        let prev_free = inner.free_head;
        let Some(slot_entry) = inner.slots.get_mut(idx) else {
          break;
        };
        let Slot::Occupied(record) = std::mem::replace(slot_entry, Slot::Vacant { next_free: prev_free }) else {
          break;
        };
        cur = record.fiber_next;
        if idx < NONE_SLOT as usize {
          inner.free_head = idx as u32;
        }
        inner.active_len -= 1;
        if idx >= SLOT_MASK as usize {
          inner.overflow_slots.remove(&record.state.id);
        }
        uncount_total += record.state.mark_cancelled_and_finished_batch();
        evicted.push(record);
      }
      if uncount_total > 0 {
        self.active_count.fetch_sub(uncount_total, Ordering::AcqRel);
      }
      let should_notify = !evicted.is_empty();
      (evicted, entry.sub, should_notify)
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
      let Some((_, job)) = inner.get_mut_by_id(job_id).filter(|(_, j)| j.state.is_active() && !j.state.is_paused() && !(matches!(j.state.meta, TimerMeta::After) && j.state.is_running())) else {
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
    let now_ms = self.clock.now_ms_at(now);
    let (spawn_driver, should_notify, evicted) = {
      let mut inner = lock(&self.inner);
      let Some((slot, job)) = inner.get_mut_by_id(job_id).filter(|(_, j)| j.state.is_active() && j.state.is_paused()) else {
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
        TimerMeta::Cron(_) => (None, Some(now_ms)),
      };
      inner.schedule_or_evict(self, slot, now, now_ms, delay, cron_cursor)
    };
    drop(evicted);
    if spawn_driver.is_some() || should_notify {
      self.wake_or_spawn(spawn_driver);
    }
    true
  }

  fn trigger_job(self: &Arc<Self>, job_id: u64) -> bool {
    let spawn_driver = {
      let mut inner = lock(&self.inner);
      let Some((_, job)) = inner.get_mut_by_id(job_id).filter(|(_, j)| j.state.is_active() && !j.state.is_running() && !j.trigger_queued) else {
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
    let now = Instant::now();
    let now_ms = self.clock.now_ms_at(now);
    let (spawn_driver, notify_driver, evicted) = {
      let mut inner = lock(&self.inner);
      let Some((slot, job)) = inner.get_mut_by_id(job_id) else {
        exit_guard.clear_running();
        return;
      };
      if job.state.is_cancelled() || !is_context_live(&job.ctx) {
        exit_guard.clear_running();
        (None, true, inner.cancel_and_evict_slot(slot, self))
      } else {
        match &mut job.payload {
          JobPayload::Every(slot_cb) | JobPayload::Cron { callback: slot_cb, .. } => *slot_cb = Some(callback),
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
            TimerMeta::Cron(_) => Some((None, Some(cron_target_ms.map_or(now_ms, |t| t.max(now_ms))))),
            TimerMeta::After => None,
          }
        };
        spec.map_or((None, false, None), |(delay, cron_cursor)| inner.schedule_or_evict(self, slot, now, now_ms, delay, cron_cursor))
      }
    };
    drop(evicted);
    if spawn_driver.is_some() || notify_driver {
      self.wake_or_spawn(spawn_driver);
    }
  }

  fn cancel_running_job(self: &Arc<Self>, state: &JobState, job_id: u64) {
    let _ = state.mark_cancelled_with(Some(self));
    let evicted = state.mark_finished_with(Some(self));
    state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
    if !evicted {
      self.remove_job(job_id, true);
    }
  }

  fn remove_if_empty_locked(self: &Arc<Self>, map: &mut FastMap<RuntimeId, Arc<Self>>, inner: &mut SchedulerInner) {
    if inner.active_driver.is_none() && inner.is_empty() {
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
  fn release_locked(sched: &Arc<Scheduler>, driver_gen: u64, map: &mut FastMap<RuntimeId, Arc<Scheduler>>, inner: &mut SchedulerInner) {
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

fn prepare_dispatch_slot(
  inner: &mut SchedulerInner, sched: &Scheduler, slot: usize, now: Instant, now_ms: i64, is_manual_trigger: bool, due_deadline: Option<Instant>,
) -> (Option<Dispatch>, Option<EvictedJob>) {
  let Some(job) = inner.get_slot_mut(slot) else {
    return (None, None);
  };
  if is_manual_trigger {
    if job.state.is_cancelled() || !is_context_live(&job.ctx) {
      return (None, inner.cancel_and_evict_slot(slot, sched));
    }
    if job.state.is_running() {
      return (None, None);
    }
  } else if job.state.is_running() {
    return (None, None);
  }

  // Handle multi-chunk sleep (> MAX_SLEEP_CHUNK) for non-triggered deadlines.
  if !is_manual_trigger && !job.extra_remaining.is_zero() {
    let rem = job.extra_remaining;
    schedule_chunk_into_heap(inner, slot, now, rem);
    return (None, None);
  }

  // For cron jobs, verify virtual/wall clock reached target (guards against coarse sleep wakeups).
  if !is_manual_trigger && let JobPayload::Cron { next_target_ms: Some(target_ms), .. } = &job.payload {
    let rem_ms = target_ms.saturating_sub(now_ms);
    if rem_ms > 0 {
      schedule_chunk_into_heap(inner, slot, now, Duration::from_millis(rem_ms as u64));
      return (None, None);
    }
  }

  let job_id = job.state.id;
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
      DispatchAction::Repeat { label: "timer every", callback, cron_target_ms: None }
    }
    JobPayload::Cron { callback, next_target_ms } => {
      let Some(callback) = callback.take() else { return (None, None) };
      DispatchAction::Repeat { label: "timer cron", callback, cron_target_ms: (!is_manual_trigger).then_some(*next_target_ms).flatten() }
    }
  };

  job.state.flags.fetch_or(FLAG_RUNNING, Ordering::AcqRel);
  job.state.record_run(now_ms);

  let state = Arc::clone(&job.state);
  let ctx = job.ctx.clone();
  (Some(Dispatch { job_id, state, ctx, due_deadline: if is_manual_trigger { None } else { due_deadline }, action }), None)
}

async fn race_cancel<T>(st: &JobState, task_ctx: &Context, fut: impl Future<Output = T>) -> Option<T> {
  if st.is_cancelled() || !is_context_live(task_ctx) {
    return None;
  }
  let mut body = pin!(fut);
  if let Poll::Ready(val) = std::future::poll_fn(|cx| Poll::Ready(body.as_mut().poll(cx))).await {
    return Some(val);
  }
  let mut notified = pin!(st.notify.notified());
  notified.as_mut().enable();
  if st.is_cancelled() || !is_context_live(task_ctx) {
    return None;
  }
  let mut aborted = pin!(st.signal.aborted());
  let mut register_only = true;
  std::future::poll_fn(|cx| {
    if notified.as_mut().poll(cx).is_ready() || aborted.as_mut().poll(cx).is_ready() {
      return Poll::Ready(None);
    }
    if register_only {
      register_only = false;
      return Poll::Pending;
    }
    body.as_mut().poll(cx).map(Some)
  })
  .await
}

async fn run_oneshot_task(mut exit_guard: CallbackExitGuard, task_ctx: Context, fut: BoxFuture<'static, ()>) {
  if exit_guard.state.is_cancelled() || !is_context_live(&task_ctx) {
    return;
  }
  let mut fut = pin!(fut);
  let first = std::future::poll_fn(|cx| Poll::Ready(std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))))).await;
  match first {
    Ok(Poll::Ready(())) => {
      exit_guard.completed_normally = !exit_guard.state.is_cancelled();
      return;
    }
    Err(payload) => {
      task_ctx.report_error(CoreError::from_panic(payload, "timer after"));
      return;
    }
    Ok(Poll::Pending) => {}
  }
  let mut notified = pin!(exit_guard.state.notify.notified());
  notified.as_mut().enable();
  if exit_guard.state.is_cancelled() || !is_context_live(&task_ctx) {
    return;
  }
  let mut aborted = pin!(exit_guard.state.signal.aborted());
  let mut register_only = true;
  let res = std::future::poll_fn(|cx| {
    if notified.as_mut().poll(cx).is_ready() || aborted.as_mut().poll(cx).is_ready() {
      return Poll::Ready(None);
    }
    if register_only {
      register_only = false;
      return Poll::Pending;
    }
    match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
      Ok(Poll::Ready(())) => Poll::Ready(Some(Ok(()))),
      Ok(Poll::Pending) => Poll::Pending,
      Err(payload) => Poll::Ready(Some(Err(payload))),
    }
  })
  .await;
  match res {
    Some(Ok(())) => exit_guard.completed_normally = !exit_guard.state.is_cancelled(),
    Some(Err(payload)) => task_ctx.report_error(CoreError::from_panic(payload, "timer after")),
    None => {}
  }
}

fn spawn_dispatch(sched: &Arc<Scheduler>, dispatch: Dispatch) {
  let Dispatch { job_id, state, ctx, due_deadline, action } = dispatch;
  let (sched_clone, task_ctx, guard_state) = (Arc::clone(sched), ctx.clone(), Arc::clone(&state));

  let tracked = match action {
    DispatchAction::After(fut) => {
      let exit_guard = CallbackExitGuard { sched: sched_clone, state: guard_state, completed_normally: false, is_oneshot: true, running_cleared: false };
      ctx.fiber().task(run_oneshot_task(exit_guard, task_ctx, fut))
    }
    DispatchAction::Repeat { label, mut callback, cron_target_ms } => ctx.fiber().task(async move {
      let mut exit_guard = CallbackExitGuard { sched: sched_clone, state: guard_state, completed_normally: false, is_oneshot: false, running_cleared: false };
      let finished = race_cancel(&exit_guard.state, &task_ctx, run_guarded(&task_ctx, label, &mut callback)).await.is_some();
      exit_guard.completed_normally = finished && !exit_guard.state.is_cancelled();
      let sched = Arc::clone(&exit_guard.sched);
      if exit_guard.completed_normally {
        sched.complete_repeat_job(&mut exit_guard, job_id, callback, due_deadline, cron_target_ms);
      } else {
        exit_guard.running_cleared = true;
        sched.cancel_running_job(&exit_guard.state, job_id);
      }
    }),
  };
  let Ok(tracked) = tracked else {
    sched.cancel_running_job(&state, job_id);
    return;
  };
  sched.runtime.spawn(tracked);
}

async fn driver_loop(mut guard: DriverDropGuard) {
  let sched = Arc::clone(&guard.sched);
  let mut sleep = pin!(tokio::time::sleep_until(Instant::now()));
  let mut dispatches = Vec::new();
  let mut evicted_batch = Vec::new();

  loop {
    let mut notified = pin!(sched.notify.notified());
    notified.as_mut().enable();

    let next_deadline = {
      let mut inner = lock(&sched.inner);
      let now = Instant::now();
      let now_ms = sched.clock.now_ms_at(now);

      while let Some(job_id) = inner.immediate_triggers.pop_front() {
        if let Some((slot, job)) = inner.get_mut_by_id(job_id) {
          job.trigger_queued = false;
          let (d, ev) = prepare_dispatch_slot(&mut inner, &sched, slot, now, now_ms, true, None);
          evicted_batch.extend(ev);
          dispatches.extend(d);
        }
      }

      let mut next = None;
      while let Some(top) = inner.heap.peek() {
        let slot = top.slot as usize;
        if let Some(Slot::Occupied(job)) = inner.slots.get(slot) {
          let flags = job.state.flags.load(Ordering::Acquire);
          let cancelled = (flags & FLAG_CANCELLED != 0) || (flags & FLAG_FINISHED == 0 && job.state.signal.is_aborted());
          if cancelled || !is_context_live(&job.ctx) {
            inner.heap.pop();
            evicted_batch.extend(inner.cancel_and_evict_slot(slot, &sched));
          } else if job.generation != top.generation || (flags & FLAG_PAUSED != 0) {
            inner.heap.pop();
          } else if top.deadline > now {
            next = Some(top.deadline);
            break;
          } else {
            inner.heap.pop();
            if flags & FLAG_RUNNING == 0 {
              let (d, ev) = prepare_dispatch_slot(&mut inner, &sched, slot, now, now_ms, false, Some(top.deadline));
              evicted_batch.extend(ev);
              dispatches.extend(d);
            }
          }
        } else {
          inner.heap.pop();
        }
      }

      if inner.heap.len() > inner.active_len.saturating_mul(4).saturating_add(64) {
        let inner_ref = &mut *inner;
        let slots = &inner_ref.slots;
        inner_ref.heap.retain(|e| {
          matches!(
            slots.get(e.slot as usize),
            Some(Slot::Occupied(j)) if j.generation == e.generation && !j.state.is_cancelled() && !j.state.is_paused()
          )
        });
      }

      next
    };

    evicted_batch.clear();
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
          if inner.is_empty() {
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

#[inline]
fn is_context_live(ctx: &Context) -> bool {
  let fiber = ctx.fiber();
  matches!(fiber.state(), FiberState::Loading | FiberState::Active | FiberState::Updating) && (fiber.is_root() || ctx.generation() == fiber.generation())
}

async fn run_guarded_fut<Fut: Future<Output = ()>>(ctx: &Context, label: &str, fut: Fut) -> bool {
  let mut fut = pin!(fut);
  let res = std::future::poll_fn(move |cx| match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
    Ok(Poll::Ready(v)) => Poll::Ready(Ok(v)),
    Ok(Poll::Pending) => Poll::Pending,
    Err(payload) => Poll::Ready(Err(payload)),
  })
  .await;
  if let Err(payload) = res {
    ctx.report_error(CoreError::from_panic(payload, label));
    return false;
  }
  true
}

async fn run_guarded<Fut: Future<Output = ()>>(ctx: &Context, label: &str, f: impl FnOnce() -> Fut) -> bool {
  match std::panic::catch_unwind(AssertUnwindSafe(f)) {
    Ok(fut) => run_guarded_fut(ctx, label, fut).await,
    Err(payload) => {
      ctx.report_error(CoreError::from_panic(payload, label));
      false
    }
  }
}

#[inline]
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
    schedule_job(ctx, TimerMeta::Cron(Box::new(schedule)), JobPayload::Cron { callback: Some(callback), next_target_ms: None }, None, true)
  }

  /// Looks up an active timer job by its [`TimerHandle::id`] on the current Tokio runtime.
  pub fn job(&self, id: u64) -> Option<TimerHandle> {
    (id != 0).then(current_scheduler).flatten().and_then(|s| lock(&s.inner).get_by_id(id).and_then(|(_, j)| active_handle(j)))
  }

  /// Lists all active timer jobs on the current Tokio runtime, sorted by job ID.
  pub fn jobs(&self) -> Vec<TimerHandle> {
    let Some(s) = current_scheduler() else { return Vec::new() };
    let inner = lock(&s.inner);
    let mut out = Vec::with_capacity(inner.active_len);
    for slot in &inner.slots {
      if let Slot::Occupied(j) = slot
        && let Some(h) = active_handle(j)
      {
        out.push(h);
      }
    }
    drop(inner);
    out.sort_unstable_by_key(TimerHandle::id);
    out
  }

  /// Lists all active timer jobs scoped to `ctx`'s fiber on the current Tokio runtime, sorted by job ID.
  pub fn jobs_in(&self, ctx: &Context) -> Vec<TimerHandle> {
    let Some(sched) = current_scheduler() else { return Vec::new() };
    let inner = lock(&sched.inner);
    let Some(entry) = inner.fibers.get(&fiber_key(ctx)) else {
      return Vec::new();
    };
    let mut out = Vec::new();
    let mut cur = entry.head;
    while cur != NONE_SLOT {
      let Some(Slot::Occupied(j)) = inner.slots.get(cur as usize) else {
        break;
      };
      if let Some(h) = active_handle(j) {
        out.push(h);
      }
      cur = j.fiber_next;
    }
    drop(inner);
    out.reverse();
    if !out.is_sorted_by_key(TimerHandle::id) {
      out.sort_unstable_by_key(TimerHandle::id);
    }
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
