mod driver;
mod exec;
mod shard;

pub(super) use exec::{schedule_after_job, schedule_repeat_job};
pub(super) use shard::{JobRecord, Shard, ShardInner, ShardSync, Slot};

use super::handle::{ActiveCancelHandle, FLAG_CANCELLED, FLAG_FINISHED, FLAG_RUNNING, FLAG_STOPPED, JobContext, JobExtra, JobState, NONE_TS, TimerHandle, VirtualClock, wait_until};
use super::types::{DrainOutcome, FailurePolicy, JobOptions, OverlapPolicy, ScheduleError, TimerRemovalReason, emit_removed};
use crate::CronSchedule;
use cordis_core::lock::lock;
use cordis_core::{AbortSubscription, BoxFuture, Context, CoreError, FastMap, FiberState};
use exec::{compute_bounded_jitter, compute_delay_plan};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, Weak};
use std::time::Duration;
use tokio::{
  runtime::{Handle as RuntimeHandle, Id as RuntimeId},
  sync::Notify,
  time::Instant,
};

pub(super) type FiberKey = (u64, u64);
type FiberSubCell = Arc<OnceLock<AbortSubscription>>;
pub(super) struct FiberMeta(pub(super) AtomicU32, FiberSubCell);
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
static NEXT_SHARD_IDX: AtomicUsize = AtomicUsize::new(0);
#[repr(align(64))]
struct AlignedSeq(AtomicU64);
static NEXT_JOB_SEQ: AlignedSeq = AlignedSeq(AtomicU64::new(1));
static SCHEDULERS: LazyLock<Mutex<FastMap<RuntimeId, Arc<Scheduler>>>> = LazyLock::new(|| Mutex::new(FastMap::default()));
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
pub(super) enum AfterTask {
  Unit(BoxFuture<'static, ()>),
  Outcome(BoxFuture<'static, RunOutcome>),
  WithContext(Box<dyn FnOnce(JobContext) -> BoxFuture<'static, RunOutcome> + Send>),
}
pub(super) type RepeatTaskFn = (bool, Box<dyn FnMut(Option<JobContext>) -> BoxFuture<'static, RunOutcome> + Send>);
pub(super) trait RepeatTask<Fut>: Send + 'static {
  fn into_repeat_fn<Out: IntoRunOutcome + Send + 'static>(self) -> RepeatTaskFn
  where
    Fut: Future<Output = Out> + Send + 'static;
}
macro_rules! impl_repeat_task {
  ($name:ident, $has_ctx:expr, ($($arg:ty)?), |$f:ident, $jctx:ident| $call:expr) => {
    pub(super) struct $name<F>(pub(super) F);
    impl<F: FnMut($($arg)?) -> Fut + Send + 'static, Fut> RepeatTask<Fut> for $name<F> {
      fn into_repeat_fn<Out: IntoRunOutcome + Send + 'static>(mut self) -> RepeatTaskFn
      where
        Fut: Future<Output = Out> + Send + 'static,
      {
        ($has_ctx, Box::new(move |$jctx| {
          let $f = &mut self.0;
          let fut = $call;
          Box::pin(async move { fut.await.into_run_outcome() })
        }))
      }
    }
  };
}
impl_repeat_task!(ZeroArgTask, false, (), |f, _jctx| f());
impl_repeat_task!(CtxTask, true, (JobContext), |f, jctx| f(jctx.expect("job_ctx")));
pub(super) trait IntoRunOutcome {
  fn into_run_outcome(self) -> RunOutcome;
}
impl IntoRunOutcome for () {
  fn into_run_outcome(self) -> RunOutcome {
    RunOutcome::Completed
  }
}
impl<E: Into<CoreError>> IntoRunOutcome for Result<(), E> {
  fn into_run_outcome(self) -> RunOutcome {
    self.map_or_else(|e| RunOutcome::Failed(e.into()), |()| RunOutcome::Completed)
  }
}
pub(super) enum RunOutcome {
  Completed,
  Failed(CoreError),
  Cancelled,
  Interrupted,
  Panicked(Box<dyn std::any::Any + Send>),
  TimedOut(Duration),
}
struct RepeatPlan(Option<Instant>, Duration, Option<Instant>, Option<i64>, bool);
type NextSchedule = Option<Result<(Duration, Option<Instant>), i64>>;
fn split_sleep_chunk(now: Instant, delay: Duration) -> (Option<Instant>, Duration) {
  if delay <= MAX_SLEEP_CHUNK {
    (now.checked_add(delay), Duration::ZERO)
  } else {
    now.checked_add(MAX_SLEEP_CHUNK).map_or((None, Duration::ZERO), |dl| (Some(dl), delay.saturating_sub(MAX_SLEEP_CHUNK)))
  }
}
#[derive(Clone)]
pub(super) enum RepeatSpec {
  Every(Duration),
  Cron(Box<(CronSchedule, i64)>),
}
impl RepeatSpec {
  fn label(&self) -> &'static str {
    if matches!(self, Self::Cron(_)) { "timer cron" } else { "timer every" }
  }
  fn is_wall_clock(&self, opts: Option<&JobOptions>) -> bool {
    matches!(self, Self::Cron(_)) || opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some() || o.exclusion_calendar.is_some())
  }
  fn initial_next(&self, now: Instant, now_ms: i64, saved_rem: Option<Duration>) -> NextSchedule {
    match self {
      Self::Every(period) => Some(Ok((saved_rem.unwrap_or(*period), None))),
      Self::Cron(_) => saved_rem.map_or(Some(Err(now_ms)), |delay| Some(Ok((delay, now.checked_add(delay))))),
    }
  }
  fn plan(&mut self, state: &JobState, now: Instant, now_ms: i64, next: NextSchedule) -> Option<RepeatPlan> {
    match next {
      Some(Ok((delay, logical))) => {
        let period_ms = match self {
          Self::Every(p) => i64::try_from(p.as_millis()).ok().filter(|&ms| ms > 0),
          Self::Cron(_) => None,
        };
        compute_delay_plan(state, now, now_ms, delay, logical, period_ms)
      }
      Some(Err(cursor)) => {
        let Self::Cron(cs) = self else { return None };
        ret_if!(state.has_reached_max_runs(), (state.set_removal_reason(TimerRemovalReason::MaxRuns), None).1);
        let end_at_ms = state.opts().and_then(|o| o.end_at_ms);
        let eff = state.opts().and_then(|o| o.start_at_ms).map_or(cursor, |s| cursor.max(s.saturating_sub(1)));
        let next = if let Some(cal) = state.exclusion_calendar() {
          let mut candidate = cal.next_allowed_cron_ms(&cs.0, eff, end_at_ms);
          if let Some(ts) = candidate
            && ts <= now_ms
            && cal.is_excluded_ms(now_ms)
          {
            candidate = cal.next_allowed_ms(now_ms, end_at_ms);
          }
          candidate
        } else {
          cs.0.next_utc_millis_after(eff)
        }
        .filter(|&ts| state.is_within_end_at(ts));
        cs.1 = next.unwrap_or(NONE_TS);
        state.set_next_run_ms(next);
        let target_ms = next?;
        let base_delay = Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64);
        let (chunk, rem) = split_sleep_chunk(now, base_delay.saturating_add(compute_bounded_jitter(state, now_ms, Some(target_ms))));
        Some(RepeatPlan(chunk, rem, None, Some(target_ms), false))
      }
      None => None,
    }
  }
}
pub(super) struct RepeatBody(pub(super) RepeatSpec, Option<RepeatTaskFn>, Option<Instant>, Option<i64>, [u64; 2], Option<ActiveCancelHandle>);
impl RepeatBody {
  fn new(spec: RepeatSpec, task: RepeatTaskFn) -> Self {
    Self(spec, Some(task), None, None, [0, 0], None)
  }
  fn cron_target(&self) -> Option<i64> {
    if let RepeatSpec::Cron(cs) = &self.0
      && cs.1 != NONE_TS
    {
      Some(cs.1)
    } else {
      None
    }
  }
  fn can_dispatch(&self, policy: OverlapPolicy) -> bool {
    self.1.is_some() || (policy == OverlapPolicy::CancelOther && self.5.is_some())
  }
}
pub(super) enum JobBody {
  After(Option<AfterTask>, Option<i64>),
  Repeat(Box<RepeatBody>),
}
impl JobBody {
  fn is_wall_clock(&self, opts: Option<&JobOptions>) -> bool {
    match self {
      Self::After(_, target) => target.is_some() || opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some() || o.exclusion_calendar.is_some()),
      Self::Repeat(rb) => rb.0.is_wall_clock(opts),
    }
  }
}
pub(super) fn current_scheduler() -> Option<Arc<Scheduler>> {
  let id = RuntimeHandle::try_current().ok()?.id();
  cached_scheduler(id).or_else(|| {
    lock(&SCHEDULERS).get(&id).cloned().inspect(|s| {
      let _ = CACHED_SCHED.try_with(|c| *c.borrow_mut() = Some((id, Arc::downgrade(s))));
    })
  })
}
fn cached_scheduler(id: RuntimeId) -> Option<Arc<Scheduler>> {
  CACHED_SCHED
    .try_with(|cell| {
      let evict = match cell.borrow().as_ref() {
        Some((cid, weak)) if *cid == id => match weak.upgrade() {
          Some(s) if !s.4.3[1].load(Ordering::Acquire) => return Some(s),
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
fn get_or_create_scheduler_for(handle: &RuntimeHandle) -> Arc<Scheduler> {
  let id = handle.id();
  cached_scheduler(id).unwrap_or_else(|| {
    let sched = lock(&SCHEDULERS)
      .entry(id)
      .or_insert_with(|| {
        let (clock, used_shards) =
          (Arc::new(VirtualClock(Instant::now(), std::time::Instant::now(), cordis_core::now_epoch_ms() as i64, AtomicI64::new(0), AtomicU64::new(0))), Arc::new(AtomicU32::new(0)));
        let shards = std::array::from_fn(|index| Arc::new(Shard(index, id, Arc::clone(&clock), Arc::clone(&used_shards), ShardSync::default(), Mutex::new(ShardInner::new()))));
        let s = Arc::new(Scheduler(handle.clone(), id, clock, used_shards, SchedSync::default(), shards));
        s.5.iter().for_each(|sh| drop(sh.4.1.set(Arc::downgrade(&s))));
        s
      })
      .clone();
    let _ = CACHED_SCHED.try_with(|cell| *cell.borrow_mut() = Some((id, Arc::downgrade(&sched))));
    sched
  })
}
fn remove_name_if_matches(by_name: &mut FastMap<Arc<str>, u64>, state: &JobState) {
  state.name().filter(|&n| by_name.get(n) == Some(&state.0)).map(|n| by_name.remove(n));
}
fn note_fiber_disposed(state: &JobState, ctx: &Context) {
  (!is_context_live(ctx) || state.7.is_aborted()).then(|| state.set_removal_reason(TimerRemovalReason::FiberDisposed));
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
  if items.as_ref().iter().any(|(rec, _)| rec.0.name().is_some()) {
    let upgraded = sched.is_none().then(|| shard.and_then(Shard::sched)).flatten();
    if let Some(s) = sched.or(upgraded.as_deref()) {
      let mut by_name = lock(&s.4.4);
      items.as_ref().iter().for_each(|(rec, _)| remove_name_if_matches(&mut by_name, &rec.0));
    }
  }
  items.into_iter().for_each(|(JobRecord(state, ctx, body, ..), meta)| (drop((meta, body)), emit_removed(sched, shard, &ctx, &state)).1);
}
pub(super) fn validate_options(mut options: JobOptions) -> Result<Option<Box<JobExtra>>, ScheduleError> {
  ensure!(options.start_at_ms.zip(options.end_at_ms).is_none_or(|(s, e)| s <= e), ScheduleError::InvalidWindow);
  ensure!(!options.run_timeout.is_some_and(|d| d.is_zero()), ScheduleError::InvalidTimeout);
  ensure!(options.max_consecutive_failures != Some(0), ScheduleError::InvalidFailurePolicy);
  ensure!(options.max_concurrent_runs != Some(0) && options.max_pending_triggers != Some(0), ScheduleError::InvalidConcurrencyLimit);
  ensure!(
    !matches!(options.failure_policy, Some(FailurePolicy::Backoff { initial_delay, max_delay, multiplier }) if initial_delay.is_zero() || max_delay < initial_delay || multiplier == 0),
    ScheduleError::InvalidFailurePolicy
  );
  #[cfg(feature = "cron-tz")]
  if let Some(tz) = options.timezone.take() {
    options.timezone = Some(tz.validate().map_err(|_| ScheduleError::InvalidTimezone)?);
  }
  if let Some(cal) = options.exclusion_calendar.as_deref() {
    cal.validate().map_err(|_| ScheduleError::InvalidCalendar)?;
  }
  Ok((options != JobOptions::default()).then(|| {
    let (name, group) = (options.name.take().map(Arc::from), options.group.take().map(Arc::from));
    Box::new(JobExtra(name, group, options, AtomicUsize::new(0)))
  }))
}
#[derive(Default)]
pub(super) struct SchedSync(pub(super) Notify, Notify, pub(super) [AtomicUsize; 2], pub(super) [AtomicBool; 3], Mutex<FastMap<Arc<str>, u64>>, pub(super) Mutex<FastMap<FiberKey, Arc<FiberMeta>>>);
pub(super) fn standby_current() -> bool {
  let Ok(handle) = RuntimeHandle::try_current() else { return false };
  loop {
    let s = get_or_create_scheduler_for(&handle);
    ret_if!(s.4.3[0].load(Ordering::Acquire), false);
    let changed = !s.4.3[2].swap(true, Ordering::AcqRel);
    if s.4.3[1].load(Ordering::Acquire) {
      s.4.3[2].store(false, Ordering::Release);
      continue;
    }
    if s.4.3[0].load(Ordering::Acquire) {
      s.4.3[2].store(false, Ordering::Release);
      return false;
    }
    if changed {
      let used = s.3.load(Ordering::Acquire);
      s.for_each_shard_in_mask(used, |_, shard| {
        if shard.4.3[1].load(Ordering::Acquire) {
          shard.4.0.notify_one();
        }
      });
    }
    return changed;
  }
}
pub(super) struct Scheduler(RuntimeHandle, RuntimeId, pub(super) Arc<VirtualClock>, pub(super) Arc<AtomicU32>, pub(super) SchedSync, [Arc<Shard>; SHARD_COUNT]);
impl Scheduler {
  pub(super) fn shard_for_id(&self, id: u64) -> &Arc<Shard> {
    &self.5[((id >> SLOT_BITS) & SHARD_MASK_U64) as usize]
  }
  #[inline]
  pub(super) fn id_by_name(&self, name: &str) -> Option<u64> {
    lock(&self.4.4).get(name).copied()
  }
  pub(super) fn job_by_id(&self, id: u64) -> Option<TimerHandle> {
    lock(&self.shard_for_id(id).5).get_by_id(id).and_then(|(_, j)| j.0.is_active().then(|| TimerHandle(Some(Arc::clone(&j.0)))))
  }
  pub(super) fn sum_shards(&self, f: impl Fn(&Shard) -> usize) -> usize {
    let mut sum = 0usize;
    self.for_each_shard_in_mask(self.3.load(Ordering::Acquire), |_, shard| sum += f(shard));
    sum
  }
  pub(super) fn now_on_runtime(&self) -> Instant {
    let _enter = (!RuntimeHandle::try_current().is_ok_and(|h| h.id() == self.1)).then(|| self.0.enter());
    Instant::now()
  }
  #[inline]
  fn dec_running(&self) {
    (self.4.2[0].fetch_sub(1, Ordering::AcqRel) == 1).then(|| self.4.0.notify_waiters());
  }
  fn clear_running(&self, state: &JobState) -> u8 {
    let prev = state.3[1].fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
    (prev & FLAG_RUNNING != 0).then(|| self.dec_running());
    prev
  }
  pub(super) fn for_each_shard_in_mask(&self, mut mask: u32, mut f: impl FnMut(usize, &Arc<Shard>)) {
    while mask != 0 {
      let idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      f(idx, &self.5[idx]);
    }
  }
  fn for_each_group_shard(&self, mut f: impl FnMut(usize, &Arc<Shard>)) {
    self.for_each_shard_in_mask(self.3.load(Ordering::Acquire), |idx, shard| {
      if shard.4.2[2].load(Ordering::Acquire) != 0 {
        f(idx, shard)
      }
    });
  }
  fn cancel_running_job(self: &Arc<Self>, state: &JobState, job_id: u64) {
    let shard = self.shard_for_id(job_id);
    let (_, evicted) = state.mark_terminal(FLAG_CANCELLED | FLAG_FINISHED, Some(shard));
    self.clear_running(state);
    (!evicted).then(|| shard.remove_job_fast(job_id, true));
  }
  pub(super) fn cancel_by_name(self: &Arc<Self>, name: &str) -> bool {
    let Some(id) = lock(&self.4.4).get(name).copied() else { return false };
    let shard = self.shard_for_id(id);
    let changed = shard.run_drained(Some(self), |shard, inner| {
      let (changed, ev, was_top) = inner.cancel_slot(id, shard);
      (changed, ev, None, changed && (was_top || !inner.needs_driver()) && inner.take_notify_token())
    });
    (shard.4.2[1].load(Ordering::Acquire) == 0).then(|| self.prune_if_idle());
    changed
  }
  fn cancel_fiber(self: &Arc<Self>, fiber_key: FiberKey) {
    let meta = lock(&self.4.5).remove(&fiber_key);
    let mask = meta.as_ref().map_or_else(|| self.3.load(Ordering::Acquire), |m| m.0.load(Ordering::Acquire));
    self.for_each_shard_in_mask(mask, |_, shard| {
      let (mut evicted, mut drop_metas) = (Vec::new(), [None, None]);
      shard.run_drained(Some(self), |shard, inner| {
        drop_metas[0] = inner.6.take_if(|(k, _)| *k == fiber_key).map(|(_, m)| m);
        if let Some((head, len, meta)) = inner.5.remove(&fiber_key) {
          evicted.reserve(len);
          inner.evict_list_batch(shard, head, LIST_FIBER, true, false, &mut evicted);
          drop_metas[1] = Some(meta);
        }
        ((), None, None, !evicted.is_empty() && inner.10.0.is_some() && inner.take_notify_token())
      });
      evicted.iter().for_each(|(r, _)| r.0.set_removal_reason(TimerRemovalReason::FiberDisposed));
      drop_evicted(Some(self), None, evicted);
      drop(drop_metas);
    });
    (drop(meta), self.prune_if_idle()).1
  }
  pub(super) fn cancel_group(self: &Arc<Self>, group: &str) -> usize {
    let (mut total, mut all_evicted) = (0usize, Vec::new());
    self.for_each_group_shard(|_, shard| {
      total += shard.run_drained(Some(self), |shard, inner| {
        let Some((head, _)) = inner.7.remove(group) else { return (0usize, None, None, false) };
        shard.4.2[2].fetch_sub(1, Ordering::AcqRel);
        let start = all_evicted.len();
        let uncount = inner.evict_list_batch(shard, head, LIST_GROUP, false, true, &mut all_evicted);
        (uncount, None, None, all_evicted.len() > start && inner.10.0.is_some() && inner.take_notify_token())
      });
    });
    all_evicted.iter().for_each(|(r, _)| r.0.set_removal_reason(TimerRemovalReason::Cancelled));
    drop_evicted(Some(self), None, all_evicted);
    self.prune_if_idle();
    total
  }
  pub(super) fn interrupt_group(&self, group: &str) -> usize {
    let mut total = 0usize;
    self.for_each_group_shard(|_, shard| {
      let inner = lock(&shard.5);
      let mut cur = inner.7.get(group).map_or(NONE_SLOT, |&(h, _)| h);
      while let Some(Slot::Occupied(j)) = (cur != NONE_SLOT).then(|| inner.0.get(cur as usize)).flatten() {
        total += usize::from(j.0.interrupt());
        cur = j.4[LIST_GROUP].1;
      }
    });
    total
  }
  pub(super) fn mutate_group(self: &Arc<Self>, group: &str, mut f: impl FnMut(&Shard, &mut ShardInner, usize) -> (bool, Option<u64>, bool, Option<EvictedJob>)) -> usize {
    let (mut total, mut all_evicted) = (0usize, Vec::new());
    self.for_each_group_shard(|_, shard| {
      let (count, spawn_driver, should_notify) = {
        let mut inner = lock(&shard.5);
        let (mut count, mut spawn_driver, mut should_notify, mut cur) = (0usize, None, false, inner.7.get(group).map_or(NONE_SLOT, |&(h, _)| h));
        while let Some(Slot::Occupied(j)) = (cur != NONE_SLOT).then(|| inner.0.get(cur as usize)).flatten() {
          let slot = std::mem::replace(&mut cur, j.4[LIST_GROUP].1) as usize;
          let (changed, dg, notify, ev) = f(shard, &mut inner, slot);
          (count, spawn_driver, should_notify) = (count + usize::from(changed), spawn_driver.or(dg), should_notify || notify);
          all_evicted.extend(ev);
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
    self.4.3[2].load(Ordering::Acquire) && !self.4.3[0].load(Ordering::Acquire)
  }
  pub(super) fn resume_all_inner(self: &Arc<Self>) -> bool {
    ret_if!(!self.4.3[2].swap(false, Ordering::AcqRel), false);
    let used = self.3.load(Ordering::Acquire);
    self.for_each_shard_in_mask(used, |_, shard| {
      let (dg, notify) = {
        let mut inner = lock(&shard.5);
        if inner.needs_driver() {
          inner.ensure_driver_gen(shard).map_or_else(|| (None, inner.take_notify_token()), |dg| (Some(dg), false))
        } else {
          (None, inner.10.0.is_some() && inner.take_notify_token())
        }
      };
      shard.maybe_wake(Some(self), dg, notify);
    });
    self.prune_if_idle();
    true
  }
  pub(super) async fn wait_idle_inner(&self, timeout: Option<Duration>) -> bool {
    let wait_fut = wait_until(&self.4.0, || self.4.2[0].load(Ordering::Acquire) == 0);
    if let Some(dur) = timeout { tokio::time::timeout(dur, wait_fut).await.is_ok() } else { (wait_fut.await, true).1 }
  }
  pub(super) async fn drain_inner(self: &Arc<Self>, timeout: Option<Duration>) -> DrainOutcome {
    self.4.3[0].store(true, Ordering::Release);
    self.4.3[2].store(false, Ordering::Release);
    self.5.iter().for_each(|s| s.4.3[0].store(true, Ordering::SeqCst));
    self.4.1.notify_waiters();
    let mut all_evicted = Vec::new();
    for shard in &self.5 {
      shard.run_drained(Some(self), |shard, inner| {
        inner.9.clear();
        let mut cur = inner.1[1];
        while let Some(Slot::Occupied(j)) = (cur != NONE_SLOT).then(|| inner.0.get(cur as usize)).flatten() {
          let slot = std::mem::replace(&mut cur, j.4[LIST_ACTIVE].1) as usize;
          let defer_evict = if j.0.overlap_policy() == OverlapPolicy::AllowAll {
            j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst);
            j.0.allow_all_active().is_some_and(|c| c.load(Ordering::SeqCst) > 0)
          } else {
            j.0.has_flag(FLAG_RUNNING)
          };
          if !defer_evict {
            j.0.set_removal_reason(TimerRemovalReason::Drained);
            all_evicted.extend(inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED));
          } else {
            j.0.set_next_run_ms(None);
            j.0.set_removal_reason(TimerRemovalReason::Drained);
            let _ = inner.heap_remove_slot(slot);
          }
        }
        ((), None, None, inner.10.0.is_some() && inner.take_notify_token())
      });
    }
    drop_evicted(Some(self), None, all_evicted);
    match (self.wait_idle_inner(timeout).await, self.4.2[0].load(Ordering::Acquire)) {
      (true, _) | (false, 0) => (self.detach_drained(), DrainOutcome::Idle).1,
      (false, remaining) => DrainOutcome::TimedOut { remaining },
    }
  }
  fn detach_drained(self: &Arc<Self>) {
    self.prune_if_idle();
    ret_if!(self.4.3[1].load(Ordering::Acquire));
    let mut map = lock(&SCHEDULERS);
    if map.get(&self.1).is_some_and(|s| Arc::ptr_eq(s, self)) {
      map.remove(&self.1);
      self.4.3[1].store(true, Ordering::Release);
    }
  }
  /// Strict global lock order: `SCHEDULERS` -> `Scheduler::by_name` -> `Scheduler::fiber_meta` -> `Shard::inner[0..SHARD_COUNT]`.
  fn prune_if_idle(self: &Arc<Self>) {
    let is_busy = || {
      self.4.3[1].load(Ordering::Acquire)
        || (self.4.3[2].load(Ordering::Acquire) && !self.4.3[0].load(Ordering::Acquire))
        || self.4.2[1].load(Ordering::Acquire) != 0
        || self.sum_shards(|s| s.4.2[1].load(Ordering::Acquire)) != 0
    };
    ret_if!(is_busy());
    let mut map = lock(&SCHEDULERS);
    ret_if!(is_busy());
    let (mut by_name, mut fiber_meta, mut guards) = (lock(&self.4.4), lock(&self.4.5), Vec::with_capacity(SHARD_COUNT));
    for shard in &self.5 {
      let inner = lock(&shard.5);
      ret_if!(inner.10.0.is_some() || inner.2 != 0);
      guards.push(inner);
    }
    ret_if!(self.4.2[1].load(Ordering::Acquire) != 0);
    let mut dropped_metas: Vec<_> = fiber_meta.drain().map(|(_, m)| m).collect();
    for inner in &mut guards {
      inner.8.0.clear();
      inner.8.1.clear();
      inner.9.clear();
      inner.7.clear();
      inner.11[1] = true;
      dropped_metas.extend(inner.6.take().map(|(_, m)| m));
    }
    by_name.clear();
    if map.get(&self.1).is_some_and(|s| Arc::ptr_eq(s, self)) {
      map.remove(&self.1);
      self.4.3[1].store(true, Ordering::Release);
    }
    drop((guards, fiber_meta, by_name, map, dropped_metas));
  }
}
struct DriverDropGuard(Arc<Scheduler>, usize, u64, bool);
impl DriverDropGuard {
  fn release_locked(sched: &Arc<Scheduler>, shard: &Shard, inner: &mut ShardInner, dg: u64) {
    if inner.10.0 == Some(dg) {
      inner.10.0 = None;
      shard.4.3[1].store(false, Ordering::SeqCst);
      sched.4.2[1].fetch_sub(1, Ordering::AcqRel);
    }
  }
}
impl Drop for DriverDropGuard {
  fn drop(&mut self) {
    ret_if!(self.3);
    let shard = &self.0.5[self.1];
    Self::release_locked(&self.0, shard, &mut lock(&shard.5), self.2);
    self.0.prune_if_idle();
  }
}
pub(super) fn collect_active_list_into(out: &mut Vec<TimerHandle>, slots: &[Slot], mut cur: u32, list: usize, single_fiber: bool) {
  if single_fiber {
    let Some(Slot::Occupied(first)) = slots.get(cur as usize) else { return };
    ret_if!(first.0.7.is_aborted());
  }
  while let Some(Slot::Occupied(j)) = (cur != NONE_SLOT).then(|| slots.get(cur as usize)).flatten() {
    (if single_fiber { !j.0.has_flag(FLAG_CANCELLED | FLAG_FINISHED) } else { j.0.is_active() }).then(|| out.push(TimerHandle(Some(Arc::clone(&j.0)))));
    cur = j.4[list].1;
  }
}
#[cfg(feature = "cron-tz")]
pub(super) fn apply_cron_options(mut cron: CronSchedule, extra: Option<&JobExtra>) -> Result<CronSchedule, ScheduleError> {
  if let Some(ex) = extra {
    if let Some(tz) = ex.2.timezone.clone() {
      cron = cron.with_timezone(tz).map_err(|_| ScheduleError::InvalidTimezone)?;
    }
    if let Some(p) = ex.2.dst_policy {
      cron = cron.with_dst_policy(p);
    }
  }
  Ok(cron)
}
#[cfg(not(feature = "cron-tz"))]
pub(super) fn apply_cron_options(cron: CronSchedule, _extra: Option<&JobExtra>) -> Result<CronSchedule, ScheduleError> {
  Ok(cron)
}
