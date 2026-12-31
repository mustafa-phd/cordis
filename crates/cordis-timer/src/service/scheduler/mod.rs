mod driver;
mod exec;
mod shard;
mod task;

pub(super) use exec::{RepeatFireTimes, schedule_after_job, schedule_repeat_job};
pub(super) use shard::{DrainedStep, JobRecord, Shard, ShardInner, ShardSync, Slot};
pub(super) use task::{AfterTask, CtxTask, IntoRunOutcome, JobBody, RepeatBody, RepeatSpec, RepeatTask, RepeatTaskFn, RunOutcome, ZeroArgTask, validate_options};

use super::handle::{FLAG_CANCELLED, FLAG_FINISHED, FLAG_RUNNING, FLAG_STOPPED, JobExtra, JobState, TimerHandle, VirtualClock, wait_until};
use super::types::{DrainOutcome, OverlapPolicy, ScheduleError, TimerRemovalReason, emit_removed};
use crate::{CronSchedule, CustomTrigger};
use cordis_core::lock::lock;
use cordis_core::{AbortSubscription, CachePadded, Context, FastMap, FiberState};
use std::cell::{Cell, RefCell};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, OnceLock, TryLockError, Weak};
use std::time::Duration;
use tokio::{
  runtime::{Handle as RuntimeHandle, Id as RuntimeId},
  sync::Notify,
  time::Instant,
};

pub(super) type FiberKey = (u64, u64);
type FiberSubCell = Arc<OnceLock<AbortSubscription>>;

pub(super) struct FiberMeta {
  pub(super) shard_mask: AtomicU32,
  pub(super) sub: FiberSubCell,
}

impl FiberMeta {
  pub(super) fn new() -> Self {
    Self { shard_mask: AtomicU32::new(0), sub: Arc::new(OnceLock::new()) }
  }
}

pub(super) type EvictedJob = (JobRecord, Option<Arc<FiberMeta>>);
pub(super) const LIST_ACTIVE: usize = 0;
pub(super) const LIST_FIBER: usize = 1;
pub(super) const LIST_GROUP: usize = 2;
pub(super) const REC_FLAG_SAVED_REM: u8 = 1;
pub(super) const REC_FLAG_WC_ANCHORED: u8 = 2;
const MAX_SLEEP_CHUNK: Duration = Duration::from_secs(30 * 86_400);
pub(super) const MIN_INTERVAL: Duration = Duration::from_millis(1);
const NONE_SLOT: u32 = u32::MAX;
const SLOT_BITS: u32 = 24;
const SLOT_MASK: u64 = (1u64 << SLOT_BITS) - 1;
const SHARD_COUNT: usize = 32;
const SHARD_MASK_U64: u64 = 31;
const SEQ_SHIFT: u32 = 29;
const PENDING_EVICT_WAKE_THRESHOLD: usize = 256;
const SHARD_SLOTS_SHRINK_THRESHOLD: usize = 64;
const RECLAIM_GRACE: Duration = Duration::from_millis(500);

static NEXT_SHARD_IDX: AtomicUsize = AtomicUsize::new(0);
static NEXT_JOB_SEQ: CachePadded<AtomicU64> = CachePadded(AtomicU64::new(1));
static SCHEDULERS: LazyLock<Mutex<FastMap<RuntimeId, Arc<Scheduler>>>> = LazyLock::new(|| Mutex::new(FastMap::default()));
static RECLAIMER: LazyLock<Reclaimer> = LazyLock::new(Reclaimer::new);

#[inline]
pub(super) fn name_shard_idx(name: &str) -> usize {
  let mut h: u64 = 0xcbf2_9ce4_8422_2325;
  for &b in name.as_bytes() {
    h ^= u64::from(b);
    h = h.wrapping_mul(0x0000_0100_0000_01b3);
  }
  ((h ^ (h >> 32)) as usize) & (SHARD_COUNT - 1)
}

#[inline]
pub(super) fn fiber_shard_idx(fk: FiberKey) -> usize {
  let h = fk.0.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ fk.1.wrapping_mul(0xbf58_476d_1ce4_e5b9);
  ((h ^ (h >> 32)) as usize) & (SHARD_COUNT - 1)
}

struct ReclaimEntry {
  deadline: std::time::Instant,
  seq: u64,
  expected_gen: u64,
  sched: Weak<Scheduler>,
}

impl PartialEq for ReclaimEntry {
  fn eq(&self, other: &Self) -> bool {
    (self.deadline, self.seq) == (other.deadline, other.seq)
  }
}
impl Eq for ReclaimEntry {}
impl PartialOrd for ReclaimEntry {
  fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
    Some(self.cmp(other))
  }
}
impl Ord for ReclaimEntry {
  fn cmp(&self, other: &Self) -> std::cmp::Ordering {
    (self.deadline, self.seq).cmp(&(other.deadline, other.seq))
  }
}

struct ReclaimerState {
  queue: BinaryHeap<Reverse<ReclaimEntry>>,
  next_seq: u64,
  worker_live: bool,
  #[cfg(feature = "reclaim-test-hooks")]
  stop_requested: bool,
  #[cfg(feature = "reclaim-test-hooks")]
  disable_spawn: bool,
  #[cfg(feature = "reclaim-test-hooks")]
  virtual_now: Option<std::time::Instant>,
}

impl ReclaimerState {
  #[inline]
  fn now(&self) -> std::time::Instant {
    #[cfg(feature = "reclaim-test-hooks")]
    if let Some(now) = self.virtual_now {
      return now;
    }
    std::time::Instant::now()
  }
  #[inline]
  fn stop_requested(&self) -> bool {
    #[cfg(feature = "reclaim-test-hooks")]
    {
      self.stop_requested
    }
    #[cfg(not(feature = "reclaim-test-hooks"))]
    {
      false
    }
  }
  #[inline]
  fn spawn_disabled(&self) -> bool {
    #[cfg(feature = "reclaim-test-hooks")]
    {
      self.disable_spawn
    }
    #[cfg(not(feature = "reclaim-test-hooks"))]
    {
      false
    }
  }
  fn push(&mut self, deadline: std::time::Instant, expected_gen: u64, sched: Weak<Scheduler>) -> bool {
    let is_earliest = self.queue.peek().is_none_or(|Reverse(top)| deadline < top.deadline);
    let seq = self.next_seq;
    self.next_seq = self.next_seq.wrapping_add(1);
    self.queue.push(Reverse(ReclaimEntry { deadline, seq, expected_gen, sched }));
    is_earliest
  }
}

struct Reclaimer {
  state: Mutex<ReclaimerState>,
  cvar: Condvar,
}

impl Reclaimer {
  fn new() -> Self {
    Self {
      state: Mutex::new(ReclaimerState {
        queue: BinaryHeap::new(),
        next_seq: 0,
        worker_live: false,
        #[cfg(feature = "reclaim-test-hooks")]
        stop_requested: false,
        #[cfg(feature = "reclaim-test-hooks")]
        disable_spawn: false,
        #[cfg(feature = "reclaim-test-hooks")]
        virtual_now: None,
      }),
      cvar: Condvar::new(),
    }
  }
}

struct ReclaimerExitGuard(&'static Reclaimer);

impl Drop for ReclaimerExitGuard {
  fn drop(&mut self) {
    let drained: Vec<ReclaimEntry> = {
      let mut st = lock(&self.0.state);
      st.worker_live = false;
      #[cfg(feature = "reclaim-test-hooks")]
      {
        st.stop_requested = false;
      }
      let drained = st.queue.drain().map(|Reverse(e)| e).collect();
      self.0.cvar.notify_all();
      drained
    };
    reclaim_entries_inline(drained);
  }
}

fn reclaim_entries_inline(entries: Vec<ReclaimEntry>) {
  for entry in entries {
    if let Some(s) = entry.sched.upgrade() {
      s.reclaim_inline_fallback(entry.expected_gen);
    }
  }
}

fn reclaimer_loop(reclaimer: &'static Reclaimer) {
  let _exit = ReclaimerExitGuard(reclaimer);
  loop {
    let entry = {
      let mut st = lock(&reclaimer.state);
      loop {
        if st.stop_requested() {
          return;
        }
        let Some(Reverse(top)) = st.queue.peek() else {
          if st.queue.capacity() > SHARD_SLOTS_SHRINK_THRESHOLD {
            st.queue.shrink_to_fit();
          }
          st = reclaimer.cvar.wait(st).unwrap_or_else(std::sync::PoisonError::into_inner);
          continue;
        };
        let now = st.now();
        if top.deadline <= now {
          if let Some(Reverse(ready)) = st.queue.pop() {
            break ready;
          }
          continue;
        }
        #[cfg(feature = "reclaim-test-hooks")]
        if st.virtual_now.is_some() {
          st = reclaimer.cvar.wait(st).unwrap_or_else(std::sync::PoisonError::into_inner);
          continue;
        }
        let wait_dur = top.deadline.saturating_duration_since(now);
        st = reclaimer.cvar.wait_timeout(st, wait_dur).unwrap_or_else(std::sync::PoisonError::into_inner).0;
      }
    };
    if let Some(s) = entry.sched.upgrade()
      && let Some(next_gen) = s.run_deferred_reclaim(entry.expected_gen)
    {
      let mut st = lock(&reclaimer.state);
      if st.stop_requested() {
        drop(st);
        s.reclaim_inline_fallback(next_gen);
        return;
      }
      let deadline = st.now() + RECLAIM_GRACE;
      st.push(deadline, next_gen, Arc::downgrade(&s));
    }
  }
}

fn spawn_reclaimer_thread(reclaimer: &'static Reclaimer) -> bool {
  std::thread::Builder::new().name("cordis-timer-reclaim".into()).spawn(move || reclaimer_loop(reclaimer)).is_ok()
}

fn try_lock<T>(m: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
  match m.try_lock() {
    Ok(g) => Some(g),
    Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
    Err(TryLockError::WouldBlock) => None,
  }
}

fn enqueue_reclaim(sched: &Arc<Scheduler>, expected_gen: u64) {
  let reclaimer = &*RECLAIMER;
  let drained = {
    let mut st = lock(&reclaimer.state);
    let can_enqueue = if st.worker_live && !st.stop_requested() {
      true
    } else if !st.worker_live && !st.spawn_disabled() && spawn_reclaimer_thread(reclaimer) {
      st.worker_live = true;
      #[cfg(feature = "reclaim-test-hooks")]
      {
        st.stop_requested = false;
      }
      true
    } else {
      false
    };
    if can_enqueue {
      let deadline = st.now() + RECLAIM_GRACE;
      if st.push(deadline, expected_gen, Arc::downgrade(sched)) {
        reclaimer.cvar.notify_one();
      }
      return;
    }
    st.queue.drain().map(|Reverse(e)| e).collect::<Vec<_>>()
  };
  reclaim_entries_inline(drained);
  sched.reclaim_inline_fallback(expected_gen);
}

#[cfg(feature = "reclaim-test-hooks")]
#[doc(hidden)]
pub mod __reclaim_test {
  use super::{Duration, RECLAIMER, lock};

  pub fn pending_len() -> usize {
    lock(&RECLAIMER.state).queue.len()
  }

  pub fn is_worker_live() -> bool {
    lock(&RECLAIMER.state).worker_live
  }

  pub fn set_spawn_disabled(disabled: bool) {
    lock(&RECLAIMER.state).disable_spawn = disabled;
  }

  pub fn enable_virtual_clock() {
    let mut st = lock(&RECLAIMER.state);
    st.virtual_now = Some(std::time::Instant::now());
    RECLAIMER.cvar.notify_all();
  }

  pub fn advance_virtual_clock(delta: Duration) {
    let mut st = lock(&RECLAIMER.state);
    if let Some(now) = &mut st.virtual_now {
      *now += delta;
    }
    RECLAIMER.cvar.notify_all();
  }

  pub fn disable_virtual_clock() {
    let mut st = lock(&RECLAIMER.state);
    st.virtual_now = None;
    RECLAIMER.cvar.notify_all();
  }

  pub fn stop_worker() {
    let mut st = lock(&RECLAIMER.state);
    if st.worker_live {
      st.stop_requested = true;
      RECLAIMER.cvar.notify_all();
      while st.worker_live {
        st = RECLAIMER.cvar.wait(st).unwrap_or_else(|e| e.into_inner());
      }
    }
  }
}
thread_local! {
  static THREAD_SHARD_IDX: Cell<usize> = Cell::new(NEXT_SHARD_IDX.fetch_add(1, Ordering::Relaxed) & 31);
  static CACHED_SCHED: RefCell<Option<(RuntimeId, Weak<Scheduler>)>> = const { RefCell::new(None) };
}
pub(super) fn fiber_key_of(fiber: &cordis_core::Fiber, ctx: &Context) -> FiberKey {
  (fiber.id(), if fiber.is_root() { 0 } else { ctx.generation() })
}
fn is_fiber_live(fiber: &cordis_core::Fiber, ctx: &Context) -> bool {
  matches!(fiber.state(), FiberState::Loading | FiberState::Active | FiberState::Updating) && (fiber.is_root() || ctx.generation() == fiber.generation())
}
#[inline]
pub(super) fn is_context_live(ctx: &Context) -> bool {
  is_fiber_live(ctx.fiber(), ctx)
}
fn delay_to_ms(d: Duration) -> Option<i64> {
  d.as_secs().checked_mul(1_000).and_then(|ms| ms.checked_add(if d.subsec_nanos() == 0 { 0 } else { u64::from(d.subsec_millis()) })).and_then(|ms| i64::try_from(ms).ok())
}

pub(super) struct RepeatPlan {
  pub(super) deadline: Option<Instant>,
  pub(super) remaining: Duration,
  pub(super) logical_deadline: Option<Instant>,
  pub(super) target_ms: Option<i64>,
  pub(super) wc_anchored: bool,
}

pub(super) enum NextSchedule {
  None,
  Delay(Duration, Option<Instant>),
  Cursor(i64),
  CustomTarget(i64),
}
fn split_sleep_chunk(now: Instant, delay: Duration) -> (Option<Instant>, Duration) {
  if delay <= MAX_SLEEP_CHUNK {
    (now.checked_add(delay), Duration::ZERO)
  } else {
    now.checked_add(MAX_SLEEP_CHUNK).map_or((None, Duration::ZERO), |dl| (Some(dl), delay.saturating_sub(MAX_SLEEP_CHUNK)))
  }
}
pub(super) fn current_scheduler() -> Option<Arc<Scheduler>> {
  let id = RuntimeHandle::try_current().ok()?.id();
  cached_scheduler(id).or_else(|| {
    lock(&SCHEDULERS).get(&id).filter(|s| !s.sync.detached.load(Ordering::Acquire)).cloned().inspect(|s| {
      let _ = CACHED_SCHED.try_with(|c| *c.borrow_mut() = Some((id, Arc::downgrade(s))));
    })
  })
}
fn cached_scheduler(id: RuntimeId) -> Option<Arc<Scheduler>> {
  CACHED_SCHED
    .try_with(|cell| {
      let evict = match cell.borrow().as_ref() {
        Some((cid, weak)) if *cid == id => match weak.upgrade() {
          Some(s) if !s.sync.detached.load(Ordering::Acquire) => return Some(s),
          _ => true,
        },
        Some((_, weak)) if weak.strong_count() == 0 => true,
        _ => false,
      };
      if evict {
        *cell.borrow_mut() = None;
      }
      None
    })
    .ok()
    .flatten()
}
fn make_scheduler(handle: &RuntimeHandle, id: RuntimeId) -> Arc<Scheduler> {
  let clock = Arc::new(VirtualClock::new());
  let used_shards = Arc::new(AtomicU32::new(0));
  let shards = std::array::from_fn(|index| {
    Arc::new(Shard { index, runtime_id: id, clock: Arc::clone(&clock), used_shards: Arc::clone(&used_shards), sync: ShardSync::default(), inner: Mutex::new(ShardInner::new()) })
  });
  let s = Arc::new(Scheduler { runtime: handle.clone(), runtime_id: id, clock, used_shards, sync: SchedSync::default(), shards });
  s.shards.iter().for_each(|sh| drop(sh.sync.scheduler.set(Arc::downgrade(&s))));
  s
}
fn get_or_create_scheduler_for(handle: &RuntimeHandle) -> Arc<Scheduler> {
  let id = handle.id();
  cached_scheduler(id).unwrap_or_else(|| {
    let sched = {
      let mut map = lock(&SCHEDULERS);
      match map.entry(id) {
        std::collections::hash_map::Entry::Occupied(mut e) => {
          if e.get().sync.detached.load(Ordering::Acquire) {
            let s = make_scheduler(handle, id);
            e.insert(Arc::clone(&s));
            s
          } else {
            Arc::clone(e.get())
          }
        }
        std::collections::hash_map::Entry::Vacant(e) => {
          let s = make_scheduler(handle, id);
          e.insert(Arc::clone(&s));
          s
        }
      }
    };
    let _ = CACHED_SCHED.try_with(|cell| *cell.borrow_mut() = Some((id, Arc::downgrade(&sched))));
    sched
  })
}
fn remove_name_if_matches(by_name: &mut FastMap<Arc<str>, u64>, state: &JobState) {
  state.name().filter(|&n| by_name.get(n) == Some(&state.id)).map(|n| by_name.remove(n));
}
fn note_fiber_disposed(state: &JobState, ctx: &Context) {
  (!is_context_live(ctx) || state.signal.is_aborted()).then(|| state.set_removal_reason(TimerRemovalReason::FiberDisposed));
}
fn check_cancelled_or_disposed(state: &JobState, ctx: &Context) -> bool {
  ret_if!(!state.is_cancelled() && is_context_live(ctx), false);
  note_fiber_disposed(state, ctx);
  true
}
fn drop_one_evicted(sched: &Scheduler, ev: Option<EvictedJob>) {
  if let Some(e) = ev {
    drop_evicted(Some(sched), None, [e])
  }
}
fn drop_evicted<I: AsRef<[EvictedJob]> + IntoIterator<Item = EvictedJob>>(sched: Option<&Scheduler>, shard: Option<&Shard>, items: I) {
  ret_if!(items.as_ref().is_empty());
  if items.as_ref().iter().any(|(rec, _)| rec.state.name().is_some()) {
    let upgraded = sched.is_none().then(|| shard.and_then(Shard::sched)).flatten();
    if let Some(s) = sched.or(upgraded.as_deref()) {
      for (rec, _) in items.as_ref() {
        if let Some(name) = rec.state.name() {
          let mut by_name = lock(&s.sync.by_name[name_shard_idx(name)]);
          remove_name_if_matches(&mut by_name, &rec.state);
        }
      }
    }
  }
  items.into_iter().for_each(|(JobRecord { state, ctx, body, .. }, meta)| {
    drop((meta, body));
    emit_removed(sched, shard, &ctx, &state);
  });
}

#[derive(Default)]
pub(super) struct SchedSync {
  pub(super) idle_notify: CachePadded<Notify>,
  pub(super) drain_notify: CachePadded<Notify>,
  pub(super) idle_waiters: CachePadded<AtomicUsize>,
  pub(super) active_drivers: CachePadded<AtomicUsize>,
  pub(super) activity_gen: CachePadded<AtomicU64>,
  pub(super) reclaim_scheduled: AtomicBool,
  pub(super) idle_clock_stale: AtomicBool,
  pub(super) draining: AtomicBool,
  pub(super) detached: AtomicBool,
  pub(super) standby: AtomicBool,
  pub(super) by_name: [NameShard; SHARD_COUNT],
  pub(super) fiber_meta: [FiberMetaShard; SHARD_COUNT],
}

type NameShard = CachePadded<Mutex<FastMap<Arc<str>, u64>>>;
type FiberMetaShard = CachePadded<Mutex<FastMap<FiberKey, Arc<FiberMeta>>>>;

pub(super) fn standby_current() -> bool {
  let Ok(handle) = RuntimeHandle::try_current() else { return false };
  loop {
    let s = get_or_create_scheduler_for(&handle);
    ret_if!(s.sync.draining.load(Ordering::Acquire), false);
    let changed = {
      let _fm = lock(&s.sync.fiber_meta[0]);
      if s.sync.detached.load(Ordering::Acquire) {
        continue;
      }
      ret_if!(s.sync.draining.load(Ordering::Acquire), false);
      s.sync.activity_gen.fetch_add(1, Ordering::AcqRel);
      !s.sync.standby.swap(true, Ordering::AcqRel)
    };
    if changed {
      let used = s.used_shards.load(Ordering::Acquire);
      s.for_each_shard_in_mask(used, |_, shard| {
        if shard.sync.driver_active.load(Ordering::Acquire) {
          shard.sync.driver_notify.notify_one();
        }
      });
    }
    return changed;
  }
}

#[derive(Default)]
pub(super) struct GroupMutation {
  pub(super) changed: bool,
  pub(super) driver_gen: Option<u64>,
  pub(super) should_notify: bool,
  pub(super) evicted: Option<EvictedJob>,
}

pub(super) struct Scheduler {
  pub(super) runtime: RuntimeHandle,
  pub(super) runtime_id: RuntimeId,
  pub(super) clock: Arc<VirtualClock>,
  pub(super) used_shards: Arc<AtomicU32>,
  pub(super) sync: SchedSync,
  pub(super) shards: [Arc<Shard>; SHARD_COUNT],
}

impl Scheduler {
  pub(super) fn shard_for_id(&self, id: u64) -> &Arc<Shard> {
    &self.shards[((id >> SLOT_BITS) & SHARD_MASK_U64) as usize]
  }
  #[inline]
  pub(super) fn id_by_name(&self, name: &str) -> Option<u64> {
    lock(&self.sync.by_name[name_shard_idx(name)]).get(name).copied()
  }
  #[inline]
  pub(super) fn fiber_shard_mask(&self, fk: FiberKey) -> u32 {
    lock(&self.sync.fiber_meta[fiber_shard_idx(fk)]).get(&fk).map_or(0, |m| m.shard_mask.load(Ordering::Acquire))
  }
  pub(super) fn job_by_id(&self, id: u64) -> Option<TimerHandle> {
    lock(&self.shard_for_id(id).inner).get_by_id(id).and_then(|(_, j)| j.state.is_active().then(|| TimerHandle(Some(Arc::clone(&j.state)))))
  }
  pub(super) fn sum_shards(&self, f: impl Fn(&Shard) -> usize) -> usize {
    let mut sum = 0usize;
    self.for_each_shard_in_mask(self.used_shards.load(Ordering::Acquire), |_, shard| sum += f(shard));
    sum
  }
  pub(super) fn now_on_runtime(&self) -> Instant {
    let _enter = (!RuntimeHandle::try_current().is_ok_and(|h| h.id() == self.runtime_id)).then(|| self.runtime.enter());
    Instant::now()
  }
  pub(super) fn running_count(&self) -> usize {
    let mut sum = 0usize;
    self.for_each_shard_in_mask(self.used_shards.load(Ordering::SeqCst), |_, shard| sum += shard.sync.running_count.load(Ordering::SeqCst));
    sum
  }
  #[inline]
  pub(in crate::service) fn dec_running(&self, shard: &Shard) {
    if shard.sync.running_count.fetch_sub(1, Ordering::SeqCst) == 1 && self.sync.idle_waiters.load(Ordering::SeqCst) != 0 && self.running_count() == 0 {
      self.sync.idle_notify.notify_waiters();
    }
  }
  fn clear_running(&self, state: &JobState, shard: &Shard) -> u8 {
    let prev = state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
    (prev & FLAG_RUNNING != 0).then(|| self.dec_running(shard));
    prev
  }
  pub(super) fn for_each_shard_in_mask(&self, mut mask: u32, mut f: impl FnMut(usize, &Arc<Shard>)) {
    while mask != 0 {
      let idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      f(idx, &self.shards[idx]);
    }
  }
  fn for_each_group_shard(&self, mut f: impl FnMut(usize, &Arc<Shard>)) {
    self.for_each_shard_in_mask(self.used_shards.load(Ordering::Acquire), |idx, shard| {
      if shard.sync.group_count.load(Ordering::Acquire) != 0 {
        f(idx, shard)
      }
    });
  }
  fn cancel_running_job(self: &Arc<Self>, state: &JobState, job_id: u64) {
    let shard = self.shard_for_id(job_id);
    let (_, evicted) = state.mark_terminal(FLAG_CANCELLED | FLAG_FINISHED, Some(shard));
    self.clear_running(state, shard);
    (!evicted).then(|| shard.remove_job_fast(job_id, true));
  }
  pub(super) fn cancel_by_name(self: &Arc<Self>, name: &str) -> bool {
    let Some(id) = self.id_by_name(name) else { return false };
    let shard = self.shard_for_id(id);
    let changed = shard.run_drained(Some(self), |shard, inner| {
      let (changed, evicted, was_top) = inner.cancel_slot(id, shard);
      DrainedStep { result: changed, evicted, driver_gen: None, should_notify: changed && (was_top || !inner.needs_driver()) && inner.take_notify_token() }
    });
    (shard.sync.live_count.load(Ordering::Acquire) == 0).then(|| self.schedule_reclaim_if_idle());
    changed
  }
  fn cancel_fiber(self: &Arc<Self>, fiber_key: FiberKey) {
    let meta = lock(&self.sync.fiber_meta[fiber_shard_idx(fiber_key)]).remove(&fiber_key);
    let mask = meta.as_ref().map_or_else(|| self.used_shards.load(Ordering::Acquire), |m| m.shard_mask.load(Ordering::Acquire));
    self.for_each_shard_in_mask(mask, |_, shard| {
      let (mut evicted, mut drop_metas) = (Vec::new(), [None, None]);
      shard.run_drained(Some(self), |shard, inner| {
        drop_metas[0] = inner.cached_fiber_meta.take_if(|(k, _)| *k == fiber_key).map(|(_, m)| m);
        if let Some(list) = inner.by_fiber.remove(&fiber_key) {
          evicted.reserve(list.len);
          inner.evict_list_batch(shard, list.head, LIST_FIBER, true, false, &mut evicted);
          drop_metas[1] = Some(list.meta);
        }
        DrainedStep { result: (), evicted: None, driver_gen: None, should_notify: !evicted.is_empty() && inner.driver_gen.is_some() && inner.take_notify_token() }
      });
      evicted.iter().for_each(|(r, _)| r.state.set_removal_reason(TimerRemovalReason::FiberDisposed));
      drop_evicted(Some(self), None, evicted);
      drop(drop_metas);
    });
    drop(meta);
    self.schedule_reclaim_if_idle();
  }
  pub(super) fn cancel_group(self: &Arc<Self>, group: &str) -> usize {
    let (mut total, mut all_evicted) = (0usize, Vec::new());
    self.for_each_group_shard(|_, shard| {
      total += shard.run_drained(Some(self), |shard, inner| {
        let Some(list) = inner.by_group.remove(group) else { return DrainedStep::new(0usize) };
        shard.sync.group_count.fetch_sub(1, Ordering::AcqRel);
        let start = all_evicted.len();
        let uncount = inner.evict_list_batch(shard, list.head, LIST_GROUP, false, true, &mut all_evicted);
        DrainedStep { result: uncount, evicted: None, driver_gen: None, should_notify: all_evicted.len() > start && inner.driver_gen.is_some() && inner.take_notify_token() }
      });
    });
    all_evicted.iter().for_each(|(r, _)| r.state.set_removal_reason(TimerRemovalReason::Cancelled));
    drop_evicted(Some(self), None, all_evicted);
    self.schedule_reclaim_if_idle();
    total
  }
  pub(super) fn interrupt_group(&self, group: &str) -> usize {
    let mut total = 0usize;
    self.for_each_group_shard(|_, shard| {
      let inner = lock(&shard.inner);
      let mut cur = inner.by_group.get(group).map_or(NONE_SLOT, |list| list.head);
      while let Some(Slot::Occupied(j)) = (cur != NONE_SLOT).then(|| inner.slots.get(cur as usize)).flatten() {
        total += usize::from(j.state.interrupt());
        cur = j.list_links[LIST_GROUP].next;
      }
    });
    total
  }
  pub(super) fn mutate_group(self: &Arc<Self>, group: &str, mut f: impl FnMut(&Shard, &mut ShardInner, usize) -> GroupMutation) -> usize {
    let (mut total, mut all_evicted) = (0usize, Vec::new());
    self.for_each_group_shard(|_, shard| {
      let (count, spawn_driver, should_notify) = {
        let mut inner = lock(&shard.inner);
        let (mut count, mut spawn_driver, mut should_notify, mut cur) = (0usize, None, false, inner.by_group.get(group).map_or(NONE_SLOT, |list| list.head));
        while let Some(Slot::Occupied(j)) = (cur != NONE_SLOT).then(|| inner.slots.get(cur as usize)).flatten() {
          let slot = std::mem::replace(&mut cur, j.list_links[LIST_GROUP].next) as usize;
          let GroupMutation { changed, driver_gen, should_notify: notify, evicted } = f(shard, &mut inner, slot);
          (count, spawn_driver, should_notify) = (count + usize::from(changed), spawn_driver.or(driver_gen), should_notify || notify);
          all_evicted.extend(evicted);
        }
        (count, spawn_driver, should_notify)
      };
      shard.maybe_wake(Some(self), spawn_driver, should_notify);
      total += count;
    });
    drop_evicted(Some(self), None, all_evicted);
    total
  }
  pub(super) fn is_standby(&self) -> bool {
    self.sync.standby.load(Ordering::Acquire) && !self.sync.draining.load(Ordering::Acquire)
  }
  pub(super) fn resume_all_inner(self: &Arc<Self>) -> bool {
    ret_if!(!self.sync.standby.swap(false, Ordering::AcqRel), false);
    let used = self.used_shards.load(Ordering::Acquire);
    self.for_each_shard_in_mask(used, |_, shard| {
      let (dg, notify) = {
        let mut inner = lock(&shard.inner);
        if inner.needs_driver() {
          inner.ensure_driver_gen(shard).map_or_else(|| (None, inner.take_notify_token()), |dg| (Some(dg), false))
        } else {
          (None, inner.driver_gen.is_some() && inner.take_notify_token())
        }
      };
      shard.maybe_wake(Some(self), dg, notify);
    });
    self.schedule_reclaim_if_idle();
    true
  }
  pub(super) async fn wait_idle_inner(&self, timeout: Option<Duration>) -> bool {
    ret_if!(self.running_count() == 0, true);
    struct IdleWaiterGuard<'a>(&'a AtomicUsize);
    impl Drop for IdleWaiterGuard<'_> {
      fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
      }
    }
    self.sync.idle_waiters.fetch_add(1, Ordering::SeqCst);
    let _guard = IdleWaiterGuard(&self.sync.idle_waiters);
    let wait_fut = wait_until(&self.sync.idle_notify, || self.running_count() == 0);
    if let Some(dur) = timeout {
      tokio::time::timeout(dur, wait_fut).await.is_ok()
    } else {
      wait_fut.await;
      true
    }
  }
  pub(super) async fn drain_inner(self: &Arc<Self>, timeout: Option<Duration>) -> DrainOutcome {
    self.sync.draining.store(true, Ordering::Release);
    self.sync.standby.store(false, Ordering::Release);
    self.shards.iter().for_each(|s| s.sync.draining.store(true, Ordering::SeqCst));
    self.sync.drain_notify.notify_waiters();
    let mut all_evicted = Vec::new();
    for shard in &self.shards {
      shard.run_drained(Some(self), |shard, inner| {
        inner.manual_triggers.clear();
        let mut cur = inner.active_head;
        while let Some(Slot::Occupied(j)) = (cur != NONE_SLOT).then(|| inner.slots.get(cur as usize)).flatten() {
          let slot = std::mem::replace(&mut cur, j.list_links[LIST_ACTIVE].next) as usize;
          let defer_evict = if j.state.overlap_policy() == OverlapPolicy::AllowAll {
            j.state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst);
            j.state.allow_all_active().is_some_and(|c| c.load(Ordering::SeqCst) > 0)
          } else {
            j.state.has_flag(FLAG_RUNNING)
          };
          if !defer_evict {
            j.state.set_removal_reason(TimerRemovalReason::Drained);
            all_evicted.extend(inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED));
          } else {
            j.state.set_next_run_ms(None);
            j.state.set_removal_reason(TimerRemovalReason::Drained);
            let _ = inner.heap_remove_slot(slot);
          }
        }
        DrainedStep { result: (), evicted: None, driver_gen: None, should_notify: inner.driver_gen.is_some() && inner.take_notify_token() }
      });
    }
    drop_evicted(Some(self), None, all_evicted);
    match (self.wait_idle_inner(timeout).await, self.running_count()) {
      (true, _) | (false, 0) => {
        self.detach_drained();
        DrainOutcome::Idle
      }
      (false, remaining) => DrainOutcome::TimedOut { remaining },
    }
  }
  fn unlink_from_registry(self: &Arc<Self>) {
    let mut map = lock(&SCHEDULERS);
    if map.get(&self.runtime_id).is_some_and(|s| Arc::ptr_eq(s, self)) {
      map.remove(&self.runtime_id);
    }
  }
  fn detach_drained(self: &Arc<Self>) {
    self.prune_if_idle();
    ret_if!(self.sync.detached.load(Ordering::Acquire));
    self.sync.detached.store(true, Ordering::Release);
    self.unlink_from_registry();
  }
  #[inline]
  pub(super) fn note_activity(&self, now: Instant) {
    if self.sync.reclaim_scheduled.load(Ordering::Acquire) {
      self.sync.activity_gen.fetch_add(1, Ordering::AcqRel);
    }
    if self.sync.idle_clock_stale.load(Ordering::Relaxed) && self.sync.idle_clock_stale.swap(false, Ordering::AcqRel) {
      self.clock.rebase_if_skewed(now);
    }
  }
  #[inline]
  fn is_busy(&self) -> bool {
    self.sync.detached.load(Ordering::Acquire)
      || (self.sync.standby.load(Ordering::Acquire) && !self.sync.draining.load(Ordering::Acquire))
      || self.sync.active_drivers.load(Ordering::Acquire) != 0
      || self.sum_shards(|s| s.sync.live_count.load(Ordering::Acquire)) != 0
  }
  pub(super) fn schedule_reclaim_if_idle(self: &Arc<Self>) {
    ret_if!(self.is_busy());
    if self.sync.draining.load(Ordering::Acquire) {
      self.prune_if_idle();
      return;
    }
    self.sync.idle_clock_stale.store(true, Ordering::Release);
    if self.sync.reclaim_scheduled.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
      enqueue_reclaim(self, self.sync.activity_gen.load(Ordering::Acquire));
    }
  }
  fn reclaim_inline_fallback(self: &Arc<Self>, expected_gen: u64) {
    if self.try_prune_if_idle(expected_gen) {
      self.sync.reclaim_scheduled.store(false, Ordering::Release);
      return;
    }
    self.sync.reclaim_scheduled.store(false, Ordering::SeqCst);
    if !self.is_busy() {
      let current_gen = self.sync.activity_gen.load(Ordering::Acquire);
      let _ = self.try_prune_if_idle(current_gen);
    }
  }
  fn run_deferred_reclaim(self: &Arc<Self>, expected_gen: u64) -> Option<u64> {
    if !self.is_busy() && self.sync.activity_gen.load(Ordering::Acquire) == expected_gen && self.try_prune_if_idle(expected_gen) {
      self.sync.reclaim_scheduled.store(false, Ordering::Release);
      return None;
    }
    self.sync.reclaim_scheduled.store(false, Ordering::SeqCst);
    if !self.is_busy() && self.sync.reclaim_scheduled.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
      return Some(self.sync.activity_gen.load(Ordering::Acquire));
    }
    None
  }
  /// Idle prune without holding global `SCHEDULERS` across per-runtime locks.
  /// Per-scheduler lock order: `Scheduler::by_name[0..SHARD_COUNT]` -> `Scheduler::fiber_meta[0..SHARD_COUNT]` -> `Shard::inner[0..SHARD_COUNT]`.
  fn prune_if_idle_impl(self: &Arc<Self>, expected_gen: Option<u64>, try_only: bool) -> bool {
    let stale = || self.is_busy() || expected_gen.is_some_and(|g| self.sync.activity_gen.load(Ordering::Acquire) != g);
    ret_if!(stale(), false);
    let mut by_names = Vec::with_capacity(SHARD_COUNT);
    for bn in &self.sync.by_name {
      let Some(g) = (if try_only { try_lock(bn) } else { Some(lock(bn)) }) else { return false };
      by_names.push(g);
    }
    let mut fiber_metas = Vec::with_capacity(SHARD_COUNT);
    for fm in &self.sync.fiber_meta {
      let Some(g) = (if try_only { try_lock(fm) } else { Some(lock(fm)) }) else { return false };
      fiber_metas.push(g);
    }
    ret_if!(stale(), false);
    let mut guards = Vec::with_capacity(SHARD_COUNT);
    for shard in &self.shards {
      let Some(inner) = (if try_only { try_lock(&shard.inner) } else { Some(lock(&shard.inner)) }) else { return false };
      ret_if!(inner.detached || inner.driver_gen.is_some() || inner.live_count != 0, false);
      guards.push(inner);
    }
    ret_if!(stale(), false);
    let mut dropped_metas = Vec::new();
    for fm in &mut fiber_metas {
      dropped_metas.extend(fm.drain().map(|(_, m)| m));
    }
    for inner in &mut guards {
      inner.heap_keys.clear();
      inner.heap_slots.clear();
      inner.manual_triggers.clear();
      inner.by_group.clear();
      inner.detached = true;
      dropped_metas.extend(inner.cached_fiber_meta.take().map(|(_, m)| m));
    }
    for bn in &mut by_names {
      bn.clear();
    }
    self.sync.detached.store(true, Ordering::Release);
    drop((guards, fiber_metas, by_names, dropped_metas));
    self.unlink_from_registry();
    true
  }
  fn try_prune_if_idle(self: &Arc<Self>, expected_gen: u64) -> bool {
    self.prune_if_idle_impl(Some(expected_gen), true)
  }
  fn prune_if_idle(self: &Arc<Self>) {
    let _ = self.prune_if_idle_impl(None, false);
  }
}

pub(super) struct DriverDropGuard {
  pub(super) sched: Arc<Scheduler>,
  pub(super) shard_idx: usize,
  pub(super) driver_gen: u64,
  pub(super) disarmed: bool,
}

impl DriverDropGuard {
  pub(super) fn release_locked(sched: &Arc<Scheduler>, shard: &Shard, inner: &mut ShardInner, dg: u64) {
    if inner.driver_gen == Some(dg) {
      inner.driver_gen = None;
      shard.sync.driver_active.store(false, Ordering::SeqCst);
      sched.sync.active_drivers.fetch_sub(1, Ordering::AcqRel);
    }
  }
}

impl Drop for DriverDropGuard {
  fn drop(&mut self) {
    ret_if!(self.disarmed);
    let shard = &self.sched.shards[self.shard_idx];
    Self::release_locked(&self.sched, shard, &mut lock(&shard.inner), self.driver_gen);
    self.sched.schedule_reclaim_if_idle();
  }
}

pub(super) fn collect_active_list_into(out: &mut Vec<TimerHandle>, slots: &[Slot], mut cur: u32, list: usize, single_fiber: bool) {
  if single_fiber {
    let Some(Slot::Occupied(first)) = slots.get(cur as usize) else { return };
    ret_if!(first.state.signal.is_aborted());
  }
  while let Some(Slot::Occupied(j)) = (cur != NONE_SLOT).then(|| slots.get(cur as usize)).flatten() {
    (if single_fiber { !j.state.has_flag(FLAG_CANCELLED | FLAG_FINISHED) } else { j.state.is_active() }).then(|| out.push(TimerHandle(Some(Arc::clone(&j.state)))));
    cur = j.list_links[list].next;
  }
}

#[cfg(feature = "cron-tz")]
pub(super) fn apply_cron_options(mut cron: CronSchedule, extra: Option<&JobExtra>) -> Result<CronSchedule, ScheduleError> {
  if let Some(ex) = extra {
    if let Some(tz) = ex.options.timezone.clone() {
      cron = cron.with_timezone(tz).map_err(|_| ScheduleError::InvalidTimezone)?;
    }
    if let Some(p) = ex.options.dst_policy {
      cron = cron.with_dst_policy(p);
    }
  }
  Ok(cron)
}

#[cfg(not(feature = "cron-tz"))]
pub(super) fn apply_cron_options(cron: CronSchedule, _extra: Option<&JobExtra>) -> Result<CronSchedule, ScheduleError> {
  Ok(cron)
}

#[cfg(feature = "cron-tz")]
pub(super) fn apply_custom_options(trigger: CustomTrigger, extra: Option<&JobExtra>) -> Result<CustomTrigger, ScheduleError> {
  let Some(ex) = extra else { return Ok(trigger) };
  ret_if!(ex.options.timezone.is_none() && ex.options.dst_policy.is_none(), Ok(trigger));
  trigger.apply_timezone_options(ex.options.timezone.as_ref(), ex.options.dst_policy).map_err(|_| ScheduleError::InvalidTimezone)
}

#[cfg(not(feature = "cron-tz"))]
pub(super) fn apply_custom_options(trigger: CustomTrigger, _extra: Option<&JobExtra>) -> Result<CustomTrigger, ScheduleError> {
  Ok(trigger)
}
