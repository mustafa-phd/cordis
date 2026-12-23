use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cordis_core::{AbortController, AbortSignal, Context, Disposable, EffectOutput, Fiber, Scoped, Service, lock::lock};
use tokio::sync::Notify;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::{ConflictPolicy, CronSchedule, NamedTimerError, NamedTimerInfo, NamedTimerKind, OverlapPolicy};

const WALL_CLOCK_RESYNC_MS: i64 = 1_000;
const HEAP_COMPACT_MIN: usize = 64;
const DRIVER_YIELD_BUDGET: usize = 128;

type NamedResult = Result<TimerHandle, NamedTimerError>;
type TimerScope = Arc<ScopeInner>;
type BoxFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
type OnceAsyncCb = Box<dyn FnOnce() -> BoxFuture + Send>;
type RepeatingAsyncCb = Arc<dyn Fn() -> BoxFuture + Send + Sync>;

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

fn cron_deadline(anchor: &mut Instant, base: &mut i64, due: i64) -> Option<Instant> {
  let now_ms = resolve_cron_now_ms(anchor, base);
  if now_ms < due { anchor.checked_add(Duration::from_millis(u64::try_from(due.saturating_sub(*base)).unwrap_or(0))) } else { Some(Instant::now()) }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct HeapItem {
  deadline: Instant,
  id: u64,
  seq: u64,
}

enum Callback {
  Once(Option<Box<dyn FnOnce() + Send>>),
  Repeating(Option<Box<dyn Fn() + Send + Sync>>),
  OnceAsync(Option<OnceAsyncCb>),
  RepeatingAsync(OverlapPolicy, RepeatingAsyncCb),
}

enum Schedule {
  Once,
  Interval { period: Duration, sched_ms: Option<i64>, track: bool },
  Cron { sched: CronSchedule, anchor: Instant, base: i64, due: i64 },
}

struct NamedMeta {
  name: String,
  kind: NamedTimerKind,
  next_ms: Option<i64>,
  paused: bool,
  last_ms: Option<i64>,
  runs: u64,
  skipped: u64,
  running: bool,
}

impl NamedMeta {
  fn new(name: String, kind: NamedTimerKind, next_ms: Option<i64>) -> Self {
    Self { name, kind, next_ms, paused: false, last_ms: None, runs: 0, skipped: 0, running: false }
  }

  fn to_info(&self) -> NamedTimerInfo {
    NamedTimerInfo {
      name: self.name.clone(),
      kind: self.kind.clone(),
      next_run_utc_ms: self.next_ms,
      paused: self.paused,
      last_run_utc_ms: self.last_ms,
      run_count: self.runs,
      skipped_count: self.skipped,
      running: self.running,
    }
  }
}

struct TimerEntry {
  scope: TimerScope,
  scope_idx: usize,
  seq: u64,
  schedule: Schedule,
  callback: Callback,
  named: Option<NamedMeta>,
}

#[derive(Default)]
struct DriverState {
  next_id: u64,
  entries: HashMap<u64, TimerEntry>,
  heap: BinaryHeap<Reverse<HeapItem>>,
  scopes: HashMap<u64, Vec<u64>>,
  named: HashMap<(u64, String), u64>,
  next_wakeup: Option<Instant>,
  driver_running: bool,
  in_flight: HashMap<u64, usize>,
  in_flight_waiters: HashMap<u64, usize>,
  active_by_timer: HashMap<u64, HashMap<u64, (u64, Option<AbortHandle>)>>,
  active_by_scope: HashMap<u64, HashMap<u64, (u64, Option<AbortHandle>)>>,
}

enum ScheduleAction {
  None,
  Wake,
  Spawn,
}

impl ScheduleAction {
  fn merge(self, other: Self) -> Self {
    match (self, other) {
      (Self::Spawn, _) | (_, Self::Spawn) => Self::Spawn,
      (Self::Wake, _) | (_, Self::Wake) => Self::Wake,
      (Self::None, Self::None) => Self::None,
    }
  }
}

enum NextDeadline {
  Fixed(Option<Instant>),
  AfterInterval(Duration),
}

enum FireCallback {
  Once { named: bool, cb: Box<dyn FnOnce() + Send> },
  Repeating { id: u64, cb: Box<dyn Fn() + Send + Sync>, next_deadline: NextDeadline },
}

struct FireTask {
  id: u64,
  scope_id: u64,
  cb: FireCallback,
}

enum AsyncFireCallback {
  Once(OnceAsyncCb),
  Repeating(RepeatingAsyncCb),
}

struct AsyncFireTask {
  timer_id: u64,
  scope_id: u64,
  run_id: u64,
  remove_entry_on_drop: bool,
  cb: AsyncFireCallback,
}

enum PreparedFire {
  DropOnly(Callback),
  Fire(FireTask),
  FireAsync { task: AsyncFireTask, aborts: Vec<AbortHandle> },
}

impl DriverState {
  fn alloc_id(&mut self) -> u64 {
    self.next_id = self.next_id.wrapping_add(1).max(1);
    self.next_id
  }

  fn inc_in_flight(&mut self, scope_id: u64) {
    *self.in_flight.entry(scope_id).or_insert(0) += 1;
  }

  fn dec_in_flight(&mut self, scope_id: u64, count: usize) -> bool {
    if count == 0 {
      return false;
    }
    let Some(slot) = self.in_flight.get_mut(&scope_id) else {
      return false;
    };
    *slot = slot.saturating_sub(count);
    if *slot == 0 {
      self.in_flight.remove(&scope_id);
      self.in_flight_waiters.get(&scope_id).copied().unwrap_or(0) > 0
    } else {
      false
    }
  }

  fn has_in_flight(&self, scope_id: u64) -> bool {
    self.in_flight.get(&scope_id).copied().unwrap_or(0) > 0
  }

  fn schedule_action_for(&mut self, deadline: Instant) -> ScheduleAction {
    if !self.driver_running {
      self.driver_running = true;
      ScheduleAction::Spawn
    } else if self.next_wakeup.is_some_and(|w| deadline < w) {
      self.next_wakeup = None;
      ScheduleAction::Wake
    } else {
      ScheduleAction::None
    }
  }

  fn maybe_compact_heap(&mut self) {
    if self.entries.is_empty() {
      self.heap.clear();
    } else if self.heap.len() > HEAP_COMPACT_MIN && self.heap.len() > self.entries.len().saturating_mul(4) {
      self.heap.retain(|Reverse(item)| self.entries.get(&item.id).is_some_and(|e| e.seq == item.seq));
    }
  }

  fn has_active_runs(&self, timer_id: u64) -> bool {
    self.active_by_timer.get(&timer_id).is_some_and(|m| !m.is_empty())
  }

  fn reserve_async_run(&mut self, timer_id: u64, scope_id: u64) -> u64 {
    let run_id = self.alloc_id();
    self.inc_in_flight(scope_id);
    self.active_by_timer.entry(timer_id).or_default().insert(run_id, (scope_id, None));
    self.active_by_scope.entry(scope_id).or_default().insert(run_id, (timer_id, None));
    run_id
  }

  fn attach_abort_handle(&mut self, timer_id: u64, scope_id: u64, run_id: u64, handle: AbortHandle) -> bool {
    let Some(scope_runs) = self.active_by_scope.get_mut(&scope_id) else {
      return false;
    };
    let Some(scope_slot) = scope_runs.get_mut(&run_id) else {
      return false;
    };
    scope_slot.1 = Some(handle.clone());
    if let Some(timer_runs) = self.active_by_timer.get_mut(&timer_id)
      && let Some(timer_slot) = timer_runs.get_mut(&run_id)
    {
      timer_slot.1 = Some(handle);
    }
    true
  }

  fn clear_async_run(&mut self, timer_id: u64, scope_id: u64, run_id: u64) {
    if let Some(timer_runs) = self.active_by_timer.get_mut(&timer_id) {
      timer_runs.remove(&run_id);
      if timer_runs.is_empty() {
        self.active_by_timer.remove(&timer_id);
      }
    }
    if let Some(scope_runs) = self.active_by_scope.get_mut(&scope_id) {
      scope_runs.remove(&run_id);
      if scope_runs.is_empty() {
        self.active_by_scope.remove(&scope_id);
      }
    }
  }

  fn take_timer_aborts(&mut self, timer_id: u64) -> Vec<AbortHandle> {
    let Some(runs) = self.active_by_timer.remove(&timer_id) else {
      return Vec::new();
    };
    let mut aborts = Vec::with_capacity(runs.len());
    for (run_id, (scope_id, handle)) in runs {
      if let Some(scope_runs) = self.active_by_scope.get_mut(&scope_id) {
        scope_runs.remove(&run_id);
        if scope_runs.is_empty() {
          self.active_by_scope.remove(&scope_id);
        }
      }
      if let Some(h) = handle {
        aborts.push(h);
      }
    }
    aborts
  }

  fn take_scope_aborts(&mut self, scope_id: u64) -> Vec<AbortHandle> {
    let Some(runs) = self.active_by_scope.remove(&scope_id) else {
      return Vec::new();
    };
    let mut aborts = Vec::with_capacity(runs.len());
    for (run_id, (timer_id, handle)) in runs {
      if let Some(timer_runs) = self.active_by_timer.get_mut(&timer_id) {
        timer_runs.remove(&run_id);
        if timer_runs.is_empty() {
          self.active_by_timer.remove(&timer_id);
        }
      }
      if let Some(h) = handle {
        aborts.push(h);
      }
    }
    aborts
  }

  fn insert_entry(&mut self, id: u64, deadline: Instant, scope: TimerScope, schedule: Schedule, callback: Callback, named: Option<NamedMeta>) -> ScheduleAction {
    let scope_id = scope.id;
    let list = self.scopes.entry(scope_id).or_default();
    let scope_idx = list.len();
    list.push(id);
    if let Some(ref meta) = named {
      self.named.insert((scope_id, meta.name.clone()), id);
    }
    self.entries.insert(id, TimerEntry { scope, scope_idx, seq: 0, schedule, callback, named });
    self.heap.push(Reverse(HeapItem { deadline, id, seq: 0 }));
    self.schedule_action_for(deadline)
  }

  fn remove_entry(&mut self, id: u64) -> Option<TimerEntry> {
    let entry = self.entries.remove(&id)?;
    let scope_id = entry.scope.id;
    if let Some(list) = self.scopes.get_mut(&scope_id) {
      list.swap_remove(entry.scope_idx);
      if entry.scope_idx < list.len() {
        let moved_id = list[entry.scope_idx];
        if let Some(moved) = self.entries.get_mut(&moved_id) {
          moved.scope_idx = entry.scope_idx;
        }
      }
      if list.is_empty() {
        self.scopes.remove(&scope_id);
      }
    }
    if let Some(ref meta) = entry.named {
      let key = (scope_id, meta.name.clone());
      if self.named.get(&key).copied() == Some(id) {
        self.named.remove(&key);
      }
    }
    self.maybe_compact_heap();
    Some(entry)
  }

  fn remove_scope_entries(&mut self, scope_id: u64) -> Vec<Callback> {
    let Some(ids) = self.scopes.remove(&scope_id) else {
      return Vec::new();
    };
    let mut dropped = Vec::with_capacity(ids.len());
    for id in ids {
      if let Some(entry) = self.entries.remove(&id) {
        if let Some(ref meta) = entry.named {
          let key = (scope_id, meta.name.clone());
          if self.named.get(&key).copied() == Some(id) {
            self.named.remove(&key);
          }
        }
        dropped.push(entry.callback);
      }
    }
    self.maybe_compact_heap();
    dropped
  }

  fn prepare_repeating_async(&mut self, id: u64, scope_id: u64, next_ms: Option<i64>, next_deadline: Option<Instant>) -> Option<PreparedFire> {
    let (overlap, cb) = match &self.entries.get(&id)?.callback {
      Callback::RepeatingAsync(overlap, cb) => (*overlap, Arc::clone(cb)),
      _ => {
        let _ = self.remove_entry(id);
        return None;
      }
    };
    let is_running = self.has_active_runs(id);
    if is_running && overlap == OverlapPolicy::SkipIfRunning {
      if let Some(entry) = self.entries.get_mut(&id) {
        if let Some(ref mut meta) = entry.named {
          meta.next_ms = next_ms;
          meta.skipped += 1;
        }
        if let Some(dl) = next_deadline {
          entry.seq = entry.seq.wrapping_add(1);
          let seq = entry.seq;
          self.heap.push(Reverse(HeapItem { deadline: dl, id, seq }));
        }
      }
      return None;
    }

    let aborts = if overlap == OverlapPolicy::CancelPrevious { self.take_timer_aborts(id) } else { Vec::new() };

    let remove_entry_on_drop = next_deadline.is_none();
    if let Some(entry) = self.entries.get_mut(&id) {
      if let Some(ref mut meta) = entry.named {
        meta.next_ms = next_ms;
        meta.last_ms = Some(current_utc_ms());
        meta.runs += 1;
        meta.running = true;
      }
      if let Some(dl) = next_deadline {
        entry.seq = entry.seq.wrapping_add(1);
        let seq = entry.seq;
        self.heap.push(Reverse(HeapItem { deadline: dl, id, seq }));
      } else if entry.named.is_none() {
        let _ = self.remove_entry(id);
      }
    }

    let run_id = self.reserve_async_run(id, scope_id);
    Some(PreparedFire::FireAsync { task: AsyncFireTask { timer_id: id, scope_id, run_id, remove_entry_on_drop, cb: AsyncFireCallback::Repeating(cb) }, aborts })
  }

  fn prepare_fire(&mut self, id: u64, now: Instant) -> Option<PreparedFire> {
    let entry = self.entries.get_mut(&id)?;
    let scope_id = entry.scope.id;
    let is_paused = entry.named.as_ref().is_some_and(|m| m.paused);

    match &mut entry.schedule {
      Schedule::Once => {
        if is_paused {
          let removed = self.remove_entry(id)?;
          return Some(PreparedFire::DropOnly(removed.callback));
        }
        match &mut entry.callback {
          Callback::Once(slot) => {
            let Some(cb) = slot.take() else {
              let _ = self.remove_entry(id);
              return None;
            };
            let is_named = if let Some(ref mut meta) = entry.named {
              meta.next_ms = None;
              meta.last_ms = Some(current_utc_ms());
              meta.runs += 1;
              meta.running = true;
              true
            } else {
              // Anonymous one-shot: remove immediately before firing so entries stays clean.
              let _ = self.remove_entry(id);
              false
            };
            self.inc_in_flight(scope_id);
            Some(PreparedFire::Fire(FireTask { id, scope_id, cb: FireCallback::Once { named: is_named, cb } }))
          }
          Callback::OnceAsync(slot) => {
            let Some(cb) = slot.take() else {
              let _ = self.remove_entry(id);
              return None;
            };
            let is_named = if let Some(ref mut meta) = entry.named {
              meta.next_ms = None;
              meta.last_ms = Some(current_utc_ms());
              meta.runs += 1;
              meta.running = true;
              true
            } else {
              let _ = self.remove_entry(id);
              false
            };
            let run_id = self.reserve_async_run(id, scope_id);
            Some(PreparedFire::FireAsync { task: AsyncFireTask { timer_id: id, scope_id, run_id, remove_entry_on_drop: is_named, cb: AsyncFireCallback::Once(cb) }, aborts: Vec::new() })
          }
          _ => {
            let _ = self.remove_entry(id);
            None
          }
        }
      }
      Schedule::Interval { period, sched_ms, track } => {
        let period = *period;
        if *track {
          *sched_ms = add_delay_ms(sched_ms.map_or_else(current_utc_ms, |ms| current_utc_ms().max(ms)), period);
        }
        let next_ms = *sched_ms;
        if is_paused {
          let next_deadline = now.checked_add(period);
          if let Some(ref mut meta) = entry.named {
            meta.next_ms = next_ms;
            meta.skipped += 1;
          }
          if let Some(dl) = next_deadline {
            entry.seq = entry.seq.wrapping_add(1);
            let seq = entry.seq;
            self.heap.push(Reverse(HeapItem { deadline: dl, id, seq }));
          } else if let Some(removed) = self.remove_entry(id) {
            return Some(PreparedFire::DropOnly(removed.callback));
          }
          return None;
        }
        match &mut entry.callback {
          Callback::Repeating(slot) => {
            let Some(cb) = slot.take() else {
              let _ = self.remove_entry(id);
              return None;
            };
            if let Some(ref mut meta) = entry.named {
              meta.next_ms = next_ms;
              meta.last_ms = Some(current_utc_ms());
              meta.runs += 1;
              meta.running = true;
            }
            self.inc_in_flight(scope_id);
            Some(PreparedFire::Fire(FireTask { id, scope_id, cb: FireCallback::Repeating { id, cb, next_deadline: NextDeadline::AfterInterval(period) } }))
          }
          Callback::RepeatingAsync(..) => self.prepare_repeating_async(id, scope_id, next_ms, now.checked_add(period)),
          _ => {
            let _ = self.remove_entry(id);
            None
          }
        }
      }
      Schedule::Cron { sched, anchor, base, due } => {
        let now_ms = resolve_cron_now_ms(anchor, base);
        let next = sched.next_utc_millis_after((*due).max(now_ms));
        let next_deadline = next.and_then(|next_due| {
          *due = next_due;
          cron_deadline(anchor, base, next_due)
        });
        if is_paused {
          if let Some(ref mut meta) = entry.named {
            meta.next_ms = next;
            meta.skipped += 1;
          }
          if let Some(dl) = next_deadline {
            entry.seq = entry.seq.wrapping_add(1);
            let seq = entry.seq;
            self.heap.push(Reverse(HeapItem { deadline: dl, id, seq }));
          } else if let Some(removed) = self.remove_entry(id) {
            return Some(PreparedFire::DropOnly(removed.callback));
          }
          return None;
        }
        match &mut entry.callback {
          Callback::Repeating(slot) => {
            let Some(cb) = slot.take() else {
              let _ = self.remove_entry(id);
              return None;
            };
            if let Some(ref mut meta) = entry.named {
              meta.next_ms = next;
              meta.last_ms = Some(current_utc_ms());
              meta.runs += 1;
              meta.running = true;
            }
            self.inc_in_flight(scope_id);
            Some(PreparedFire::Fire(FireTask { id, scope_id, cb: FireCallback::Repeating { id, cb, next_deadline: NextDeadline::Fixed(next_deadline) } }))
          }
          Callback::RepeatingAsync(..) => self.prepare_repeating_async(id, scope_id, next, next_deadline),
          _ => {
            let _ = self.remove_entry(id);
            None
          }
        }
      }
    }
  }
}

struct Driver {
  next_scope_id: AtomicU64,
  state: Mutex<DriverState>,
  notify: Notify,
  in_flight_done: Notify,
}

impl Driver {
  fn new() -> Arc<Self> {
    Arc::new(Self { next_scope_id: AtomicU64::new(1), state: Mutex::default(), notify: Notify::new(), in_flight_done: Notify::new() })
  }

  fn alloc_scope_id(&self) -> u64 {
    self.next_scope_id.fetch_add(1, Ordering::Relaxed)
  }

  fn apply_action(self: &Arc<Self>, action: ScheduleAction) {
    struct SpawnGuard<'a> {
      driver: &'a Driver,
      armed: bool,
    }
    impl Drop for SpawnGuard<'_> {
      fn drop(&mut self) {
        if self.armed {
          let mut st = lock(&self.driver.state);
          st.driver_running = false;
          st.next_wakeup = None;
        }
      }
    }

    match action {
      ScheduleAction::None => {}
      ScheduleAction::Wake => self.notify.notify_one(),
      ScheduleAction::Spawn => {
        let mut guard = SpawnGuard { driver: self, armed: true };
        tokio::spawn(run_driver(Arc::clone(self)));
        guard.armed = false;
      }
    }
  }

  fn cancel_timer(&self, id: u64) {
    let (removed, aborts, wake) = {
      let mut st = lock(&self.state);
      let removed = st.remove_entry(id);
      let aborts = st.take_timer_aborts(id);
      let wake = removed.is_some() && st.entries.is_empty() && st.driver_running;
      if wake {
        st.next_wakeup = None;
      }
      (removed, aborts, wake)
    };
    for h in aborts {
      h.abort();
    }
    drop(removed);
    if wake {
      self.notify.notify_one();
    }
  }

  async fn dispose_scope(self: &Arc<Self>, scope_id: u64) {
    struct WaiterGuard<'a> {
      driver: &'a Driver,
      scope_id: u64,
    }
    impl Drop for WaiterGuard<'_> {
      fn drop(&mut self) {
        let mut st = lock(&self.driver.state);
        if let Some(slot) = st.in_flight_waiters.get_mut(&self.scope_id) {
          *slot = slot.saturating_sub(1);
          if *slot == 0 {
            st.in_flight_waiters.remove(&self.scope_id);
          }
        }
      }
    }

    let (to_drop, aborts, wake, wait_in_flight) = {
      let mut st = lock(&self.state);
      let dropped = st.remove_scope_entries(scope_id);
      let aborts = st.take_scope_aborts(scope_id);
      let wake = st.entries.is_empty() && st.driver_running;
      if wake {
        st.next_wakeup = None;
      }
      let wait = st.has_in_flight(scope_id);
      if wait {
        *st.in_flight_waiters.entry(scope_id).or_insert(0) += 1;
      }
      (dropped, aborts, wake, wait)
    };
    let _waiter_guard = wait_in_flight.then(|| WaiterGuard { driver: self, scope_id });
    for h in aborts {
      h.abort();
    }
    drop(to_drop);
    if wake {
      self.notify.notify_one();
    }
    if !wait_in_flight {
      return;
    }
    loop {
      let notified = self.in_flight_done.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      if !lock(&self.state).has_in_flight(scope_id) {
        break;
      }
      notified.await;
    }
  }
}

struct InFlightGuard {
  driver: Arc<Driver>,
  scope_id: u64,
  count: usize,
}

impl InFlightGuard {
  fn finish(mut self, st: &mut DriverState) -> bool {
    let count = std::mem::take(&mut self.count);
    st.dec_in_flight(self.scope_id, count)
  }
}

impl Drop for InFlightGuard {
  fn drop(&mut self) {
    if self.count == 0 {
      return;
    }
    let notify = {
      let mut st = lock(&self.driver.state);
      st.dec_in_flight(self.scope_id, self.count)
    };
    if notify {
      self.driver.in_flight_done.notify_waiters();
    }
  }
}

struct AsyncRunGuard {
  driver: Arc<Driver>,
  timer_id: u64,
  scope_id: u64,
  run_id: u64,
  remove_entry_on_drop: bool,
}

impl Drop for AsyncRunGuard {
  fn drop(&mut self) {
    let (removed, notify) = {
      let mut st = lock(&self.driver.state);
      st.clear_async_run(self.timer_id, self.scope_id, self.run_id);
      let still_running = st.has_active_runs(self.timer_id);
      let removed = if self.remove_entry_on_drop && !still_running {
        st.remove_entry(self.timer_id)
      } else {
        if let Some(entry) = st.entries.get_mut(&self.timer_id)
          && let Some(ref mut meta) = entry.named
        {
          meta.running = still_running;
        }
        None
      };
      let notify = st.dec_in_flight(self.scope_id, 1);
      (removed, notify)
    };
    drop(removed);
    if notify {
      self.driver.in_flight_done.notify_waiters();
    }
  }
}

fn spawn_async_fire(driver: &Arc<Driver>, task: AsyncFireTask) {
  let timer_id = task.timer_id;
  let scope_id = task.scope_id;
  let run_id = task.run_id;
  let guard = AsyncRunGuard { driver: Arc::clone(driver), timer_id, scope_id, run_id, remove_entry_on_drop: task.remove_entry_on_drop };
  let cb = task.cb;
  let join = tokio::spawn(async move {
    let _guard = guard;
    let fut = match cb {
      AsyncFireCallback::Once(f) => f(),
      AsyncFireCallback::Repeating(f) => f(),
    };
    fut.await;
  });
  let abort_handle = join.abort_handle();
  let attached = lock(&driver.state).attach_abort_handle(timer_id, scope_id, run_id, abort_handle.clone());
  if !attached {
    abort_handle.abort();
  }
}

fn spawn_scope_batch(driver: &Arc<Driver>, scope_id: u64, batch: Vec<FireTask>) {
  let guard = InFlightGuard { driver: Arc::clone(driver), scope_id, count: batch.len() };
  tokio::spawn(async move {
    finish_fire(guard, batch);
  });
}

fn dispatch_fires(driver: &Arc<Driver>, fires: Vec<FireTask>, async_fires: Vec<AsyncFireTask>, aborts: Vec<AbortHandle>) {
  for h in aborts {
    h.abort();
  }
  for task in async_fires {
    spawn_async_fire(driver, task);
  }
  let Some(first_scope) = fires.first().map(|f| f.scope_id) else {
    return;
  };
  if fires.iter().all(|f| f.scope_id == first_scope) {
    spawn_scope_batch(driver, first_scope, fires);
    return;
  }
  let mut by_scope: HashMap<u64, Vec<FireTask>> = HashMap::new();
  for task in fires {
    by_scope.entry(task.scope_id).or_default().push(task);
  }
  for (scope_id, batch) in by_scope {
    spawn_scope_batch(driver, scope_id, batch);
  }
}

async fn run_driver(driver: Arc<Driver>) {
  let mut burst = 0usize;
  loop {
    let (fires, async_fires, aborts, drops, next_sleep) = {
      let mut st = lock(&driver.state);
      let now = Instant::now();
      let mut fires = Vec::new();
      let mut async_fires = Vec::new();
      let mut aborts = Vec::new();
      let mut drops = Vec::new();
      let mut next_sleep = None;
      while let Some(Reverse(top)) = st.heap.peek().copied() {
        let Some(entry) = st.entries.get(&top.id) else {
          st.heap.pop();
          continue;
        };
        if entry.seq != top.seq {
          st.heap.pop();
          continue;
        }
        if entry.scope.is_disposed() {
          st.heap.pop();
          if let Some(removed) = st.remove_entry(top.id) {
            drops.push(removed.callback);
          }
          aborts.extend(st.take_timer_aborts(top.id));
          continue;
        }
        if top.deadline <= now {
          st.heap.pop();
          match st.prepare_fire(top.id, now) {
            Some(PreparedFire::Fire(task)) => fires.push(task),
            Some(PreparedFire::FireAsync { task, aborts: task_aborts }) => {
              aborts.extend(task_aborts);
              async_fires.push(task);
            }
            Some(PreparedFire::DropOnly(cb)) => drops.push(cb),
            None => {}
          }
          continue;
        }
        st.next_wakeup = Some(top.deadline);
        next_sleep = Some(top.deadline);
        break;
      }
      if next_sleep.is_none() {
        st.next_wakeup = None;
        st.heap.clear();
        st.driver_running = false;
      }
      (fires, async_fires, aborts, drops, next_sleep)
    };

    dispatch_fires(&driver, fires, async_fires, aborts);
    for cb in drops {
      let _ = catch_unwind(AssertUnwindSafe(|| drop(cb)));
    }

    let Some(deadline) = next_sleep else {
      return;
    };

    let notified = driver.notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if lock(&driver.state).next_wakeup != Some(deadline) {
      burst += 1;
      if burst >= DRIVER_YIELD_BUDGET {
        burst = 0;
        tokio::task::yield_now().await;
      }
      continue;
    }
    burst = 0;
    let sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep);
    std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || sleep.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending }).await;
  }
}

fn finish_fire(guard: InFlightGuard, batch: Vec<FireTask>) {
  let driver = Arc::clone(&guard.driver);
  let mut named_once_done = Vec::new();
  let mut repeating_done = Vec::new();

  for fire in batch {
    match fire.cb {
      FireCallback::Once { named, cb } => {
        let _ = catch_unwind(AssertUnwindSafe(cb));
        if named {
          named_once_done.push(fire.id);
        }
      }
      FireCallback::Repeating { id, cb, next_deadline } => {
        let ok = catch_unwind(AssertUnwindSafe(&cb)).is_ok();
        let next_dl = match next_deadline {
          NextDeadline::Fixed(dl) => dl,
          NextDeadline::AfterInterval(period) => Instant::now().checked_add(period),
        };
        repeating_done.push((id, ok, cb, next_dl));
      }
    }
  }

  let mut to_drop = Vec::new();
  let (schedule_action, notify_waiters, remaining_guard) = {
    let mut st = lock(&driver.state);
    for id in named_once_done {
      let _ = st.remove_entry(id);
    }
    let mut action = ScheduleAction::None;
    for (id, ok, cb, next_dl) in repeating_done {
      if ok
        && let Some(dl) = next_dl
        && let Some(entry) = st.entries.get_mut(&id).filter(|e| !e.scope.is_disposed())
      {
        entry.callback = Callback::Repeating(Some(cb));
        if let Some(ref mut meta) = entry.named {
          meta.running = false;
        }
        entry.seq = entry.seq.wrapping_add(1);
        let seq = entry.seq;
        st.heap.push(Reverse(HeapItem { deadline: dl, id, seq }));
        action = action.merge(st.schedule_action_for(dl));
      } else {
        let _ = st.remove_entry(id);
        to_drop.push(cb);
      }
    }
    if to_drop.is_empty() {
      let notify = guard.finish(&mut st);
      (action, notify, None)
    } else {
      (action, false, Some(guard))
    }
  };

  driver.apply_action(schedule_action);

  let notify_waiters = if let Some(guard) = remaining_guard {
    for cb in to_drop {
      let _ = catch_unwind(AssertUnwindSafe(|| drop(cb)));
    }
    let mut st = lock(&driver.state);
    guard.finish(&mut st)
  } else {
    notify_waiters
  };

  if notify_waiters {
    driver.in_flight_done.notify_waiters();
  }
}

struct ScopeInner {
  id: u64,
  driver: Arc<Driver>,
  primary: AbortSignal,
  secondary: Option<AbortSignal>,
  peers: Mutex<Vec<(Fiber, Disposable)>>,
}

impl ScopeInner {
  fn new(driver: Arc<Driver>, primary: &Fiber, secondary: Option<&Fiber>) -> TimerScope {
    let p_sig = primary.signal();
    let sec = secondary.filter(|f| !p_sig.ptr_eq(&f.signal()));
    let id = driver.alloc_scope_id();
    let inner = Arc::new(Self { id, driver: Arc::clone(&driver), primary: p_sig, secondary: sec.map(Fiber::signal), peers: Mutex::default() });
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
        return Arc::new(Self { id, driver, primary: c.signal(), secondary: None, peers: Mutex::default() });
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
    self.driver.dispose_scope(self.id).await;
  }
}

impl Drop for ScopeInner {
  fn drop(&mut self) {
    Self::leak_peers(std::mem::take(self.peers.get_mut().unwrap_or_else(|e| e.into_inner())));
  }
}

#[derive(Clone)]
pub struct TimerHandle(Option<(Weak<Driver>, u64)>);

impl TimerHandle {
  const fn noop() -> Self {
    Self(None)
  }

  pub fn dispose(&self) {
    if let Some((driver, id)) = &self.0
      && let Some(driver) = driver.upgrade()
    {
      driver.cancel_timer(*id);
    }
  }
}

/// Fiber-scoped timer service backed by a single shared min-heap driver with an O(1) named timer registry.
#[derive(Clone)]
pub struct TimerService {
  scope: TimerScope,
  driver: Arc<Driver>,
}

impl Service for TimerService {
  const NAME: &'static str = "std:timer";
  type Metadata = ();
}

impl TimerService {
  pub fn for_context(ctx: &Context) -> Self {
    let driver = Driver::new();
    Self { scope: ScopeInner::new(Arc::clone(&driver), ctx.fiber(), None), driver }
  }

  pub fn from_scoped(scoped: &Scoped<TimerService>) -> Self {
    let driver = Arc::clone(&scoped.inner().driver);
    Self { scope: ScopeInner::new(Arc::clone(&driver), scoped.use_site().fiber(), Some(scoped.def_site().fiber())), driver }
  }

  #[inline]
  pub fn is_disposed(&self) -> bool {
    self.scope.is_disposed()
  }

  fn schedule_anon(&self, deadline: Instant, schedule: Schedule, callback: Callback) -> TimerHandle {
    if self.is_disposed() {
      return TimerHandle::noop();
    }
    let (id, action) = {
      let mut st = lock(&self.driver.state);
      if self.is_disposed() {
        return TimerHandle::noop();
      }
      let id = st.alloc_id();
      let action = st.insert_entry(id, deadline, Arc::clone(&self.scope), schedule, callback, None);
      (id, action)
    };
    self.driver.apply_action(action);
    TimerHandle(Some((Arc::downgrade(&self.driver), id)))
  }

  pub fn timeout_cb<F: FnOnce() + Send + 'static>(&self, delay: Duration, cb: F) -> TimerHandle {
    let Some(dl) = (!self.is_disposed()).then(|| Instant::now().checked_add(delay)).flatten() else {
      return TimerHandle::noop();
    };
    self.schedule_anon(dl, Schedule::Once, Callback::Once(Some(Box::new(cb))))
  }

  pub fn interval_cb<F: Fn() + Send + Sync + 'static>(&self, delay: Duration, cb: F) -> TimerHandle {
    let d = delay.max(Duration::from_millis(1));
    let Some(start) = (!self.is_disposed()).then(|| Instant::now().checked_add(d)).flatten() else {
      return TimerHandle::noop();
    };
    self.schedule_anon(start, Schedule::Interval { period: d, sched_ms: None, track: false }, Callback::Repeating(Some(Box::new(cb))))
  }

  pub fn cron_cb<F: Fn() + Send + Sync + 'static>(&self, sched: &CronSchedule, cb: F) -> TimerHandle {
    if self.is_disposed() {
      return TimerHandle::noop();
    }
    let (mut anchor, mut base) = (Instant::now(), current_utc_ms());
    let Some(due) = sched.next_utc_millis_after(base) else {
      return TimerHandle::noop();
    };
    let Some(dl) = cron_deadline(&mut anchor, &mut base, due) else {
      return TimerHandle::noop();
    };
    self.schedule_anon(dl, Schedule::Cron { sched: sched.clone(), anchor, base, due }, Callback::Repeating(Some(Box::new(cb))))
  }

  pub fn timeout_async<F, Fut>(&self, delay: Duration, cb: F) -> TimerHandle
  where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
  {
    let Some(dl) = (!self.is_disposed()).then(|| Instant::now().checked_add(delay)).flatten() else {
      return TimerHandle::noop();
    };
    self.schedule_anon(dl, Schedule::Once, Callback::OnceAsync(Some(Box::new(move || Box::pin(cb())))))
  }

  pub fn interval_async<F, Fut>(&self, delay: Duration, overlap: OverlapPolicy, cb: F) -> TimerHandle
  where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
  {
    let d = delay.max(Duration::from_millis(1));
    let Some(start) = (!self.is_disposed()).then(|| Instant::now().checked_add(d)).flatten() else {
      return TimerHandle::noop();
    };
    self.schedule_anon(start, Schedule::Interval { period: d, sched_ms: None, track: false }, Callback::RepeatingAsync(overlap, Arc::new(move || Box::pin(cb()))))
  }

  pub fn cron_async<F, Fut>(&self, sched: &CronSchedule, overlap: OverlapPolicy, cb: F) -> TimerHandle
  where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
  {
    if self.is_disposed() {
      return TimerHandle::noop();
    }
    let (mut anchor, mut base) = (Instant::now(), current_utc_ms());
    let Some(due) = sched.next_utc_millis_after(base) else {
      return TimerHandle::noop();
    };
    let Some(dl) = cron_deadline(&mut anchor, &mut base, due) else {
      return TimerHandle::noop();
    };
    self.schedule_anon(dl, Schedule::Cron { sched: sched.clone(), anchor, base, due }, Callback::RepeatingAsync(overlap, Arc::new(move || Box::pin(cb()))))
  }

  fn register_named(&self, meta: NamedMeta, deadline: Option<Instant>, policy: ConflictPolicy, schedule: Schedule, callback: Callback) -> NamedResult {
    if meta.name.is_empty() {
      return Err(NamedTimerError::EmptyName);
    }
    let (scheduled, old_entry, old_aborts) = {
      let mut st = lock(&self.driver.state);
      if self.is_disposed() {
        return Err(NamedTimerError::Disposed);
      }
      let key = (self.scope.id, meta.name.clone());
      let existing_id = st.named.get(&key).copied();
      if let Some(old_id) = existing_id
        && st.entries.get(&old_id).is_some_and(|e| !e.scope.is_disposed())
        && policy == ConflictPolicy::Reject
      {
        return Err(NamedTimerError::AlreadyExists(meta.name));
      }
      let old = existing_id.and_then(|old_id| st.remove_entry(old_id));
      let old_aborts = existing_id.map(|old_id| st.take_timer_aborts(old_id)).unwrap_or_default();
      let scheduled = deadline.map(|dl| {
        let id = st.alloc_id();
        let action = st.insert_entry(id, dl, Arc::clone(&self.scope), schedule, callback, Some(meta));
        (id, action)
      });
      (scheduled, old, old_aborts)
    };
    for h in old_aborts {
      h.abort();
    }
    drop(old_entry);
    match scheduled {
      Some((id, action)) => {
        self.driver.apply_action(action);
        Ok(TimerHandle(Some((Arc::downgrade(&self.driver), id))))
      }
      None => Ok(TimerHandle::noop()),
    }
  }

  pub fn named_cron_cb<F: Fn() + Send + Sync + 'static>(&self, name: impl Into<String>, sched: CronSchedule, policy: ConflictPolicy, cb: F) -> NamedResult {
    let (mut anchor, mut base) = (Instant::now(), current_utc_ms());
    let kind = NamedTimerKind::Cron { expression: sched.expression().to_owned(), utc_offset_secs: sched.utc_offset_secs() };
    let next = sched.next_utc_millis_after(base);
    let dl = next.and_then(|due| cron_deadline(&mut anchor, &mut base, due));
    let due = next.unwrap_or(base);
    self.register_named(NamedMeta::new(name.into(), kind, next), dl, policy, Schedule::Cron { sched, anchor, base, due }, Callback::Repeating(Some(Box::new(cb))))
  }

  pub fn named_interval_cb<F: Fn() + Send + Sync + 'static>(&self, name: impl Into<String>, delay: Duration, policy: ConflictPolicy, cb: F) -> NamedResult {
    let d = delay.max(Duration::from_millis(1));
    let start = Instant::now().checked_add(d).ok_or(NamedTimerError::InvalidDelay)?;
    let init = add_delay_ms(current_utc_ms(), d);
    let kind = NamedTimerKind::Interval { delay_ms: d.as_millis().min(u128::from(u64::MAX)) as u64 };
    self.register_named(NamedMeta::new(name.into(), kind, init), Some(start), policy, Schedule::Interval { period: d, sched_ms: init, track: true }, Callback::Repeating(Some(Box::new(cb))))
  }

  pub fn named_timeout_cb<F: FnOnce() + Send + 'static>(&self, name: impl Into<String>, delay: Duration, policy: ConflictPolicy, cb: F) -> NamedResult {
    let dl = Instant::now().checked_add(delay).ok_or(NamedTimerError::InvalidDelay)?;
    let init = add_delay_ms(current_utc_ms(), delay);
    let kind = NamedTimerKind::Timeout { delay_ms: delay.as_millis().min(u128::from(u64::MAX)) as u64 };
    self.register_named(NamedMeta::new(name.into(), kind, init), Some(dl), policy, Schedule::Once, Callback::Once(Some(Box::new(cb))))
  }

  pub fn named_cron_async<F, Fut>(&self, name: impl Into<String>, sched: CronSchedule, policy: ConflictPolicy, overlap: OverlapPolicy, cb: F) -> NamedResult
  where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
  {
    let (mut anchor, mut base) = (Instant::now(), current_utc_ms());
    let kind = NamedTimerKind::Cron { expression: sched.expression().to_owned(), utc_offset_secs: sched.utc_offset_secs() };
    let next = sched.next_utc_millis_after(base);
    let dl = next.and_then(|due| cron_deadline(&mut anchor, &mut base, due));
    let due = next.unwrap_or(base);
    self.register_named(NamedMeta::new(name.into(), kind, next), dl, policy, Schedule::Cron { sched, anchor, base, due }, Callback::RepeatingAsync(overlap, Arc::new(move || Box::pin(cb()))))
  }

  pub fn named_interval_async<F, Fut>(&self, name: impl Into<String>, delay: Duration, policy: ConflictPolicy, overlap: OverlapPolicy, cb: F) -> NamedResult
  where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
  {
    let d = delay.max(Duration::from_millis(1));
    let start = Instant::now().checked_add(d).ok_or(NamedTimerError::InvalidDelay)?;
    let init = add_delay_ms(current_utc_ms(), d);
    let kind = NamedTimerKind::Interval { delay_ms: d.as_millis().min(u128::from(u64::MAX)) as u64 };
    self.register_named(
      NamedMeta::new(name.into(), kind, init),
      Some(start),
      policy,
      Schedule::Interval { period: d, sched_ms: init, track: true },
      Callback::RepeatingAsync(overlap, Arc::new(move || Box::pin(cb()))),
    )
  }

  pub fn named_timeout_async<F, Fut>(&self, name: impl Into<String>, delay: Duration, policy: ConflictPolicy, cb: F) -> NamedResult
  where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
  {
    let dl = Instant::now().checked_add(delay).ok_or(NamedTimerError::InvalidDelay)?;
    let init = add_delay_ms(current_utc_ms(), delay);
    let kind = NamedTimerKind::Timeout { delay_ms: delay.as_millis().min(u128::from(u64::MAX)) as u64 };
    self.register_named(NamedMeta::new(name.into(), kind, init), Some(dl), policy, Schedule::Once, Callback::OnceAsync(Some(Box::new(move || Box::pin(cb())))))
  }

  pub fn get_named_timer(&self, name: &str) -> Option<NamedTimerInfo> {
    if self.is_disposed() {
      return None;
    }
    let st = lock(&self.driver.state);
    let id = *st.named.get(&(self.scope.id, name.to_owned()))?;
    let entry = st.entries.get(&id).filter(|e| !e.scope.is_disposed())?;
    entry.named.as_ref().map(NamedMeta::to_info)
  }

  pub fn list_named_timers(&self) -> Vec<NamedTimerInfo> {
    if self.is_disposed() {
      return Vec::new();
    }
    let mut list: Vec<_> = {
      let st = lock(&self.driver.state);
      st.scopes.get(&self.scope.id).into_iter().flatten().filter_map(|id| st.entries.get(id)).filter(|e| !e.scope.is_disposed()).filter_map(|e| e.named.as_ref().map(NamedMeta::to_info)).collect()
    };
    list.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    list
  }

  pub fn delete_named_timer(&self, name: &str) -> bool {
    if self.is_disposed() {
      return false;
    }
    let (removed, aborts, wake) = {
      let mut st = lock(&self.driver.state);
      if self.is_disposed() {
        return false;
      }
      let Some(id) = st.named.remove(&(self.scope.id, name.to_owned())) else {
        return false;
      };
      let removed = st.remove_entry(id);
      let aborts = st.take_timer_aborts(id);
      let wake = removed.is_some() && st.entries.is_empty() && st.driver_running;
      if wake {
        st.next_wakeup = None;
      }
      (removed, aborts, wake)
    };
    let was_live = removed.as_ref().is_some_and(|e| !e.scope.is_disposed());
    for h in aborts {
      h.abort();
    }
    drop(removed);
    if wake {
      self.driver.notify.notify_one();
    }
    was_live
  }

  fn set_named_timer_paused(&self, name: &str, paused: bool) -> bool {
    if self.is_disposed() {
      return false;
    }
    let mut st = lock(&self.driver.state);
    if self.is_disposed() {
      return false;
    }
    let Some(&id) = st.named.get(&(self.scope.id, name.to_owned())) else {
      return false;
    };
    let Some(entry) = st.entries.get_mut(&id).filter(|e| !e.scope.is_disposed()) else {
      return false;
    };
    if let Some(ref mut meta) = entry.named {
      meta.paused = paused;
      true
    } else {
      false
    }
  }

  pub fn pause_named_timer(&self, name: &str) -> bool {
    self.set_named_timer_paused(name, true)
  }

  pub fn resume_named_timer(&self, name: &str) -> bool {
    self.set_named_timer_paused(name, false)
  }
}
