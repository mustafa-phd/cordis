use super::{FiberSlotList, GroupSlotList, JobRecord, ListLink, Slot, SlotPlanOutcome, list_link_head, list_unlink};
use crate::service::handle::{FLAG_CANCELLED, FLAG_COUNTED, FLAG_EVICTED, FLAG_FINISHED, FLAG_STOPPED, JobExtra, JobState, NONE_TS, load_ts};
use crate::service::scheduler::exec::{apply_start_and_calendar, compute_at_plan, compute_delay_plan, compute_next_repeat_schedule};
use crate::service::scheduler::{
  EvictedJob, FiberKey, FiberMeta, JobBody, LIST_ACTIVE, LIST_FIBER, LIST_GROUP, MAX_SLEEP_CHUNK, NEXT_JOB_SEQ, NONE_SLOT, NextSchedule, REC_FLAG_SAVED_REM, REC_FLAG_WC_ANCHORED, RepeatSpec,
  SEQ_SHIFT, SHARD_MASK_U64, SHARD_SLOTS_SHRINK_THRESHOLD, SLOT_BITS, SLOT_MASK, Shard, ShardInner, delay_to_ms, split_sleep_chunk,
};
use crate::service::types::{DEFAULT_PRIORITY, JobOptions, MisfireNotice, OverlapPolicy, TimerKind, TimerRemovalReason};
use cordis_core::{AbortSignal, Context};
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;
use tokio::time::Instant;

impl ShardInner {
  pub(in crate::service::scheduler) fn new() -> Self {
    Self { free_head: NONE_SLOT, active_head: NONE_SLOT, ..Default::default() }
  }
  pub(in crate::service::scheduler) fn needs_driver(&self) -> bool {
    !self.heap_keys.is_empty() || !self.manual_triggers.is_empty()
  }
  #[inline]
  pub(in crate::service::scheduler) fn defer_slot(&mut self, slot: usize, deadline: Instant) {
    self.deferred_slots.get_or_insert_with(Default::default).insert(slot as u32, deadline);
  }
  #[inline]
  pub(in crate::service::scheduler) fn remove_deferred_slot(&mut self, slot: usize) -> Option<Instant> {
    self.deferred_slots.as_mut().and_then(|d| d.remove(&(slot as u32)))
  }
  pub(in crate::service::scheduler) fn requeue_deferred_slot(&mut self, shard: &Shard, slot: usize) -> (Option<u64>, bool) {
    if self.deferred_slots.as_ref().is_none_or(|d| !d.contains_key(&(slot as u32))) {
      return (None, false);
    }
    let Some(job) = self.get_slot_mut(slot) else {
      let _ = self.remove_deferred_slot(slot);
      return (None, false);
    };
    let allow_all_saturated = job.state.overlap_policy() == OverlapPolicy::AllowAll && job.state.allow_all_active().load(Ordering::SeqCst) >= job.state.max_concurrent_runs();
    if shard.sync.draining.load(Ordering::Acquire) || !job.state.is_active() || job.state.is_paused() || job.state.has_flag(FLAG_STOPPED) || !job.can_dispatch_heap() || allow_all_saturated {
      return (None, false);
    }
    let h_idx = job.heap_index;
    let Some(dl) = self.remove_deferred_slot(slot) else {
      return (None, false);
    };
    let prev_top = self.heap_keys.first().map(|&(d, _)| d);
    self.heap_upsert_at(slot, h_idx, dl);
    let dg = self.ensure_driver_gen(shard);
    (dg, dg.is_none() && prev_top.is_none_or(|top| dl <= top) && self.take_notify_token())
  }
  #[inline]
  fn slot_for_id(id: u64) -> Option<usize> {
    (id != 0).then_some((id & SLOT_MASK) as usize)
  }
  #[inline]
  pub(in crate::service) fn get_by_id(&self, id: u64) -> Option<(usize, &JobRecord)> {
    let slot = Self::slot_for_id(id)?;
    match self.slots.get(slot)? {
      Slot::Occupied(r) if r.state.id == id => Some((slot, r)),
      _ => None,
    }
  }
  pub(in crate::service) fn take_notify_token(&mut self) -> bool {
    !std::mem::replace(&mut self.notify_pending, true)
  }
  #[inline]
  pub(in crate::service::scheduler) fn get_mut_by_id(&mut self, id: u64) -> Option<(usize, &mut JobRecord)> {
    let slot = Self::slot_for_id(id)?;
    match self.slots.get_mut(slot)? {
      Slot::Occupied(r) if r.state.id == id => Some((slot, r)),
      _ => None,
    }
  }
  #[inline]
  pub(in crate::service::scheduler) fn get_slot_mut(&mut self, slot: usize) -> Option<&mut JobRecord> {
    if let Slot::Occupied(rec) = self.slots.get_mut(slot)? { Some(rec) } else { None }
  }
  #[inline]
  pub(in crate::service::scheduler) fn heap_remove_slot(&mut self, slot: usize) -> bool {
    let Some(Slot::Occupied(rec)) = self.slots.get_mut(slot) else { return false };
    let idx = std::mem::replace(&mut rec.heap_index, NONE_SLOT);
    idx != NONE_SLOT && self.heap_remove_at(idx as usize)
  }
  #[inline(always)]
  fn heap_write(&mut self, idx: usize, key: (Instant, i32), slot: u32) {
    (self.heap_keys[idx], self.heap_slots[idx]) = (key, slot);
    if let Some(Slot::Occupied(r)) = self.slots.get_mut(slot as usize) {
      r.heap_index = idx as u32;
    }
  }
  #[inline]
  pub(super) fn set_slot_wall_clock(&mut self, shard: &Shard, slot: usize, is_now_wc: bool) {
    if is_now_wc {
      self.wall_clock_slots.get_or_insert_with(Default::default).insert(slot as u32, ());
      (self.wall_clock_count == 0).then(|| self.last_clock_drift_ms = shard.clock.drift_ms.load(Ordering::Acquire));
      self.wall_clock_count += 1;
    } else {
      if let Some(wc) = &mut self.wall_clock_slots {
        wc.remove(&(slot as u32));
      }
      self.wall_clock_count -= 1;
    }
  }
  pub(in crate::service::scheduler) fn cancel_slot(&mut self, id: u64, shard: &Shard) -> (bool, Option<EvictedJob>, bool) {
    self
      .get_by_id(id)
      .filter(|(_, j)| j.state.is_active())
      .map(|(s, r)| {
        r.state.set_removal_reason(TimerRemovalReason::Cancelled);
        (s, r.state.mark_terminal(FLAG_CANCELLED, Some(shard)).0)
      })
      .map_or((false, None, false), |(slot, notify)| self.evict_slot(slot, shard, true).map_or((notify, None, false), |(ev, top)| (notify, Some(ev), top)))
  }
  pub(in crate::service::scheduler) fn terminal_evict_slot(&mut self, slot: usize, shard: &Shard, mask: u8) -> Option<EvictedJob> {
    let _ = self.get_slot_mut(slot).map(|j| j.state.mark_terminal(mask, Some(shard)));
    self.evict_slot(slot, shard, true).map(|(ev, _)| ev)
  }
  pub(in crate::service::scheduler) fn rearm_slot_delay(&mut self, slot: usize, now: Instant, delay: Duration) -> Option<Instant> {
    let job = self.get_slot_mut(slot)?;
    let (dl, rem) = split_sleep_chunk(now, delay);
    job.remaining_delay = rem;
    job.rec_flags &= !REC_FLAG_SAVED_REM;
    let h_idx = job.heap_index;
    if let Some(dl) = dl {
      self.heap_upsert_at(slot, h_idx, dl);
    } else if h_idx != NONE_SLOT {
      let _ = self.heap_remove_slot(slot);
    }
    dl
  }
  fn finish_schedule_slot(&mut self, shard: &Shard, slot: usize, h_idx: u32, dl: Option<Instant>, prev_top: Option<Instant>) -> (Option<u64>, bool, Option<EvictedJob>) {
    if let Some(d) = dl {
      self.heap_upsert_at(slot, h_idx, d);
    } else if h_idx != NONE_SLOT {
      let _ = self.heap_remove_slot(slot);
    }
    let dg = self.ensure_driver_gen(shard);
    (dg, dg.is_none() && (prev_top.is_none() || dl.is_some_and(|d| prev_top.is_some_and(|top| d < top))) && self.take_notify_token(), None)
  }
  pub(in crate::service::scheduler) fn mark_stopped_if_unscheduled(&mut self, slot: usize, clear_next: bool) {
    if let Some(j) = self.get_slot_mut(slot)
      && j.heap_index == NONE_SLOT
      && !j.state.is_paused()
    {
      j.state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst);
      clear_next.then(|| j.state.set_next_run_ms(None));
    }
  }
  pub(in crate::service::scheduler) fn idle_notify(&mut self) -> bool {
    self.driver_gen.is_some() && !self.needs_driver() && self.take_notify_token()
  }
  pub(in crate::service::scheduler) fn replan_repeat_slot(
    &mut self, shard: &Shard, slot: usize, (now, now_ms): (Instant, i64), was_rescheduled: bool, (dd, ct): (Option<Instant>, Option<i64>), evict_if_none: bool,
  ) -> SlotPlanOutcome {
    let Some((next, misfired)) = self.get_slot_mut(slot).and_then(|j| {
      if let JobBody::Repeat(rb) = &mut j.body {
        let (next, info) = compute_next_repeat_schedule(&mut rb.spec, &j.state, now, now_ms, was_rescheduled, dd, ct);
        let notice = info.map(|info| MisfireNotice { ctx: j.ctx.clone(), state: Arc::clone(&j.state), timestamp_ms: now_ms, info });
        Some((next, notice))
      } else {
        None
      }
    }) else {
      return SlotPlanOutcome::empty();
    };
    let (driver_gen, should_notify, evicted) = self.schedule_repeat_or_evict(shard, slot, now, now_ms, next, evict_if_none);
    SlotPlanOutcome { driver_gen, should_notify, evicted, misfired }
  }
  pub(in crate::service::scheduler) fn apply_repeat_backoff_slot(
    &mut self, shard: &Shard, slot: usize, (now, now_ms): (Instant, i64), delay: Duration, evict_if_none: bool,
  ) -> (Option<u64>, bool, Option<EvictedJob>) {
    let Some(job) = self.get_slot_mut(slot) else { return (None, false, None) };
    if let JobBody::Repeat(rb) = &mut job.body {
      rb.buffered_tick = false;
      rb.buffered_ticks.clear();
      if let RepeatSpec::Cron(_, ts) | RepeatSpec::Custom(_, ts) = &mut rb.spec {
        *ts = NONE_TS;
      }
    }
    job.sync_pending_work();
    if job.state.is_paused() {
      job.remaining_delay = delay;
      job.rec_flags = REC_FLAG_SAVED_REM;
      job.state.set_next_run_ms(None);
      self.heap_remove_slot(slot);
      return (None, false, None);
    }
    self.schedule_repeat_or_evict(shard, slot, now, now_ms, NextSchedule::Delay(delay, now.checked_add(delay)), evict_if_none)
  }
  pub(in crate::service::scheduler) fn schedule_repeat_or_evict(
    &mut self, shard: &Shard, slot: usize, now: Instant, now_ms: i64, next: NextSchedule, evict_if_none: bool,
  ) -> (Option<u64>, bool, Option<EvictedJob>) {
    let prev_top = self.heap_keys.first().map(|&(d, _)| d);
    let Some((h_idx, dl)) = self.get_slot_mut(slot).and_then(|j| j.plan_repeat_body(now, now_ms, next).map(|p| (j.heap_index, p.deadline))) else {
      let (defer_evict, on_heap) = self.get_slot_mut(slot).map_or((!evict_if_none, false), |j| {
        j.state.set_next_run_ms(None);
        (!evict_if_none || j.defer_evict_if_inflight(), j.heap_index != NONE_SLOT)
      });
      on_heap.then(|| self.heap_remove_slot(slot));
      let ev = (!defer_evict).then(|| self.terminal_evict_slot(slot, shard, FLAG_FINISHED)).flatten();
      return (None, self.idle_notify(), ev);
    };
    self.finish_schedule_slot(shard, slot, h_idx, dl, prev_top)
  }
  pub(in crate::service::scheduler) fn ensure_driver_gen(&mut self, shard: &Shard) -> Option<u64> {
    self.driver_gen.is_none().then(|| {
      let g = self.next_driver_gen.wrapping_add(1);
      self.next_driver_gen = g;
      self.driver_gen = Some(g);
      self.notify_pending = true;
      shard.sync.driver_active.store(true, Ordering::Release);
      g
    })
  }
  #[inline]
  fn heap_sift_up(&mut self, mut idx: usize, key: (Instant, i32), slot: u32) {
    while idx > 0 && self.heap_keys[(idx - 1) >> 2] > key {
      let p = (idx - 1) >> 2;
      self.heap_write(idx, self.heap_keys[p], self.heap_slots[p]);
      idx = p;
    }
    self.heap_write(idx, key, slot);
  }
  #[inline]
  pub(in crate::service::scheduler) fn heap_remove_at(&mut self, idx: usize) -> bool {
    if let Some(&s) = self.heap_slots.get(idx)
      && let Some(Slot::Occupied(r)) = self.slots.get_mut(s as usize)
    {
      r.heap_index = NONE_SLOT;
    }
    let (Some(last_k), Some(last_s)) = (self.heap_keys.pop(), self.heap_slots.pop()) else { return false };
    if idx < self.heap_keys.len() {
      if idx > 0 && last_k < self.heap_keys[(idx - 1) >> 2] { self.heap_sift_up(idx, last_k, last_s) } else { self.heap_sift_down(idx, last_k, last_s) }
    }
    idx == 0
  }
  pub(in crate::service::scheduler) fn evict_ids(&mut self, ids: &[u64], shard: &Shard, out: &mut Vec<EvictedJob>) {
    ret_if!(ids.is_empty());
    let before = self.live_count;
    ids.iter().for_each(|&id| out.extend(self.get_by_id(id).map(|(s, _)| s).and_then(|s| self.evict_slot(s, shard, false)).map(|(ev, _)| ev)));
    (self.live_count != before).then(|| shard.sync.live_count.store(self.live_count, Ordering::Release));
  }
  #[inline]
  fn heap_sift_down(&mut self, mut idx: usize, key: (Instant, i32), slot: u32) {
    let len = self.heap_keys.len();
    while (idx << 2) + 1 < len {
      let first = (idx << 2) + 1;
      let (mut min_i, mut min_k) = (first, self.heap_keys[first]);
      for (off, &k) in self.heap_keys[(first + 1)..(first + 4).min(len)].iter().enumerate() {
        (k < min_k).then(|| (min_i, min_k) = (first + 1 + off, k));
      }
      if key <= min_k {
        break;
      }
      self.heap_write(idx, min_k, self.heap_slots[min_i]);
      idx = min_i;
    }
    self.heap_write(idx, key, slot);
  }
  #[inline]
  pub(super) fn heap_upsert_at(&mut self, slot: usize, existing_idx: u32, deadline: Instant) {
    if self.deferred_slots.is_some() {
      let _ = self.remove_deferred_slot(slot);
    }
    let priority = match self.slots.get(slot) {
      Some(Slot::Occupied(r)) => r.state.priority(),
      _ => DEFAULT_PRIORITY,
    };
    let key = (deadline, priority);
    if (existing_idx as usize) < self.heap_keys.len() {
      let (idx, old) = (existing_idx as usize, self.heap_keys[existing_idx as usize]);
      if key < old {
        self.heap_sift_up(idx, key, slot as u32)
      } else if key > old {
        self.heap_sift_down(idx, key, slot as u32)
      }
      return;
    }
    let idx = self.heap_keys.len();
    self.heap_keys.push(key);
    self.heap_slots.push(slot as u32);
    if idx > 0 && self.heap_keys[(idx - 1) >> 2] > key {
      self.heap_sift_up(idx, key, slot as u32);
    } else if let Some(Slot::Occupied(r)) = self.slots.get_mut(slot) {
      r.heap_index = idx as u32;
    }
  }
  fn heap_compact_marked(&mut self) {
    let mut write = 0usize;
    for read in 0..self.heap_slots.len() {
      let s = self.heap_slots[read];
      if s != NONE_SLOT {
        self.heap_write(write, self.heap_keys[read], s);
        write += 1;
      }
    }
    self.heap_keys.truncate(write);
    self.heap_slots.truncate(write);
    (0..if write > 1 { ((write - 2) >> 2) + 1 } else { 0 }).rev().for_each(|i| self.heap_sift_down(i, self.heap_keys[i], self.heap_slots[i]));
  }
  pub(in crate::service::scheduler) fn insert_job(
    &mut self, shard: &Arc<Shard>, ctx: Context, (fiber_key, meta_opt): (FiberKey, Option<Arc<FiberMeta>>), body: JobBody, (extra, opts): (Option<Box<JobExtra>>, Option<JobOptions>),
    signal: AbortSignal,
  ) -> (usize, Arc<JobState>) {
    let slot = if let Some(&Slot::Vacant(next_free)) = self.slots.get(self.free_head as usize) {
      std::mem::replace(&mut self.free_head, next_free) as usize
    } else {
      self.slots.push(Slot::Vacant(NONE_SLOT));
      self.slots.len() - 1
    };
    if self.seq_next == self.seq_end {
      let base = NEXT_JOB_SEQ.0.fetch_add(256, Ordering::Relaxed);
      self.seq_next = base;
      self.seq_end = base.wrapping_add(256);
    }
    let next_seq = self.seq_next.wrapping_add(1);
    let seq = std::mem::replace(&mut self.seq_next, next_seq);
    let id = (seq << SEQ_SHIFT) | (((shard.index as u64) & SHARD_MASK_U64) << SLOT_BITS) | ((slot as u64) & SLOT_MASK);
    let kind = match &body {
      JobBody::After(_, Some(_)) => TimerKind::At,
      JobBody::After(_, None) => TimerKind::After,
      JobBody::Repeat(rb) => match rb.spec {
        RepeatSpec::Every(_) => TimerKind::Every,
        RepeatSpec::FixedDelay(_) => TimerKind::FixedDelay,
        RepeatSpec::Cron(..) => TimerKind::Cron,
        RepeatSpec::Custom(..) => TimerKind::Custom,
      },
    };
    let is_wc = body.is_wall_clock(opts.as_ref());
    let options = OnceLock::new();
    if let Some(o) = opts {
      let _ = options.set(RwLock::new(o));
    }
    let state = Arc::new(JobState {
      id,
      fiber_key,
      extra,
      options,
      allow_all_active: AtomicUsize::new(0),
      kind: AtomicU8::new(kind as u8),
      flags: AtomicU8::new(FLAG_COUNTED),
      removal_reason: AtomicU8::new(0),
      has_pending_work: AtomicBool::new(false),
      next_run_ms: AtomicI64::new(NONE_TS),
      previous_run_ms: AtomicI64::new(NONE_TS),
      last_scheduled_ms: AtomicI64::new(NONE_TS),
      last_completion_ms: AtomicI64::new(NONE_TS),
      last_error_at_ms: AtomicI64::new(NONE_TS),
      last_run_duration_ms: AtomicI64::new(NONE_TS),
      runs: AtomicU64::new(0),
      error_count: AtomicU64::new(0),
      consecutive_failures: AtomicU64::new(0),
      interrupt_gen: AtomicU64::new(0),
      cancel_notify: OnceLock::new(),
      signal,
      shard: Arc::downgrade(shard),
    });
    let bit = 1u32 << shard.index;
    shard.sync.active_count.fetch_add(1, Ordering::AcqRel);
    (!std::mem::replace(&mut self.used_bit_set, true)).then(|| shard.used_shards.fetch_or(bit, Ordering::Release));
    let old_fiber = match self.by_fiber.entry(fiber_key) {
      Entry::Occupied(mut e) => {
        e.get_mut().len += 1;
        list_link_head(&mut self.slots, &mut e.get_mut().head, slot as u32, LIST_FIBER)
      }
      Entry::Vacant(e) => {
        let meta = self.cached_fiber_meta.take_if(|(k, _)| *k == fiber_key).map(|(_, m)| m).or(meta_opt).unwrap_or_else(|| Arc::new(FiberMeta::new()));
        (meta.shard_mask.load(Ordering::Relaxed) & bit == 0).then(|| meta.shard_mask.fetch_or(bit, Ordering::SeqCst));
        e.insert(FiberSlotList { head: slot as u32, len: 1, meta });
        NONE_SLOT
      }
    };
    let old_group = state.extra.as_deref().and_then(|ex| ex.group.as_ref()).map_or(NONE_SLOT, |g| match self.by_group.entry(Arc::clone(g)) {
      Entry::Occupied(mut e) => {
        e.get_mut().len += 1;
        list_link_head(&mut self.slots, &mut e.get_mut().head, slot as u32, LIST_GROUP)
      }
      Entry::Vacant(e) => {
        e.insert(GroupSlotList { head: slot as u32, len: 1 });
        shard.sync.group_count.fetch_add(1, Ordering::AcqRel);
        NONE_SLOT
      }
    });
    let old_active = list_link_head(&mut self.slots, &mut self.active_head, slot as u32, LIST_ACTIVE);
    if is_wc {
      self.set_slot_wall_clock(shard, slot, true);
    }
    self.slots[slot] = Slot::Occupied(JobRecord {
      state: Arc::clone(&state),
      ctx,
      body,
      heap_index: NONE_SLOT,
      list_links: [ListLink::new(NONE_SLOT, old_active), ListLink::new(NONE_SLOT, old_fiber), ListLink::new(NONE_SLOT, old_group)],
      remaining_delay: Duration::ZERO,
      rec_flags: 0,
      pending_triggers: 0,
    });
    self.live_count += 1;
    shard.sync.live_count.store(self.live_count, Ordering::Release);
    (slot, state)
  }
  fn unlink_fiber_slot(&mut self, slot: usize, record: &JobRecord, shard: &Shard) -> Option<Arc<FiberMeta>> {
    let fk = record.state.fiber_key;
    let empty = self.by_fiber.get_mut(&fk).is_some_and(|list| {
      list.len = list.len.saturating_sub(1);
      list_unlink(&mut self.slots, slot as u32, record.list_links[LIST_FIBER], &mut list.head, LIST_FIBER)
    });
    empty.then(|| self.by_fiber.remove(&fk)).flatten().and_then(|list| self.cached_fiber_meta.replace((fk, list.meta))).map(|(_, m)| {
      m.shard_mask.fetch_and(!(1u32 << shard.index), Ordering::AcqRel);
      m
    })
  }
  fn cleanup_evicted_maps(&mut self, slot: usize, record: &JobRecord, shard: &Shard, unlink_group: bool, store_live: bool) {
    let _ = self.remove_deferred_slot(slot);
    (slot < NONE_SLOT as usize).then(|| self.free_head = slot as u32);
    let _ = list_unlink(&mut self.slots, slot as u32, record.list_links[LIST_ACTIVE], &mut self.active_head, LIST_ACTIVE);
    self.live_count -= 1;
    store_live.then(|| shard.sync.live_count.store(self.live_count, Ordering::Release));
    if record.state.with_opts(|o| record.body.is_wall_clock(Some(o))).unwrap_or_else(|| record.body.is_wall_clock(None)) {
      self.set_slot_wall_clock(shard, slot, false);
    }
    if unlink_group
      && let Some(group) = record.state.group()
      && self.by_group.get_mut(group).is_some_and(|list| {
        list.len = list.len.saturating_sub(1);
        list_unlink(&mut self.slots, slot as u32, record.list_links[LIST_GROUP], &mut list.head, LIST_GROUP)
      })
    {
      self.by_group.remove(group);
      shard.sync.group_count.fetch_sub(1, Ordering::AcqRel);
    }
  }
  fn reclaim_empty_slots(&mut self) {
    ret_if!(self.live_count != 0);
    if self.slots.capacity() > SHARD_SLOTS_SHRINK_THRESHOLD {
      self.slots.clear();
      self.slots.shrink_to_fit();
      self.free_head = NONE_SLOT;
    }
    self.heap_keys.clear();
    self.heap_slots.clear();
    if self.heap_keys.capacity() > SHARD_SLOTS_SHRINK_THRESHOLD {
      self.heap_keys.shrink_to_fit();
      self.heap_slots.shrink_to_fit();
    }
    self.manual_triggers.clear();
    if self.manual_triggers.capacity() > SHARD_SLOTS_SHRINK_THRESHOLD {
      self.manual_triggers.shrink_to_fit();
    }
    self.deferred_slots = None;
  }
  pub(super) fn evict_slot(&mut self, slot: usize, shard: &Shard, store_live: bool) -> Option<(EvictedJob, bool)> {
    let record = self.slots.get_mut(slot)?.take_occupied(self.free_head)?;
    let was_top = record.heap_index != NONE_SLOT && self.heap_remove_at(record.heap_index as usize);
    self.cleanup_evicted_maps(slot, &record, shard, true, store_live);
    let prev = if record.state.flags.load(Ordering::Acquire) & FLAG_COUNTED == 0 {
      record.state.flags.fetch_or(FLAG_EVICTED, Ordering::AcqRel)
    } else {
      record.state.transition_flags(FLAG_EVICTED, FLAG_COUNTED)
    };
    (prev & FLAG_COUNTED != 0).then(|| shard.sync.active_count.fetch_sub(1, Ordering::AcqRel));
    let sub = self.unlink_fiber_slot(slot, &record, shard);
    self.reclaim_empty_slots();
    Some(((record, sub), was_top))
  }
  pub(in crate::service::scheduler) fn realign_wall_clock_jobs(&mut self, shard: &Shard, now: Instant, now_ms: i64, evicted: &mut Vec<EvictedJob>) {
    ret_if!(self.wall_clock_count == 0);
    let Some(wc_slots): Option<Vec<u32>> = self.wall_clock_slots.as_ref().map(|wc| wc.keys().copied().collect()) else {
      return;
    };
    for slot_u32 in wc_slots {
      let slot = slot_u32 as usize;
      let Some(Slot::Occupied(j)) = self.slots.get_mut(slot) else { continue };
      if j.state.is_active() && !j.state.is_paused() && j.heap_index != NONE_SLOT {
        let rem = j.remaining_delay.saturating_add(self.heap_keys[j.heap_index as usize].0.saturating_duration_since(now));
        let wc_anchored = j.rec_flags & REC_FLAG_WC_ANCHORED != 0;
        let (action, set_logical) = match &j.body {
          JobBody::After(_, Some(target_ms)) => {
            let effective_target = load_ts(&j.state.next_run_ms).unwrap_or(*target_ms);
            let d = if !j.state.is_within_end_at(now_ms) { Duration::ZERO } else { Duration::from_millis(effective_target.saturating_sub(now_ms).max(0) as u64) };
            (RealignAction::Rearm { delay: d, target_ms: None, wc_anchored }, false)
          }
          JobBody::After(_, None) => (realign_window(&j.state, now_ms, wc_anchored, None, || rem), false),
          JobBody::Repeat(rb) => match &rb.spec {
            RepeatSpec::Cron(_, ts) | RepeatSpec::Custom(_, ts) if *ts != NONE_TS => {
              let d = if !j.state.is_within_end_at(now_ms) { Duration::ZERO } else { Duration::from_millis(ts.saturating_sub(now_ms).max(0) as u64) };
              (RealignAction::Rearm { delay: d, target_ms: None, wc_anchored }, false)
            }
            RepeatSpec::Every(p) if j.state.with_opts(|o| rb.spec.is_wall_clock(Some(o))).unwrap_or(false) => {
              let p_ms = i64::try_from(p.as_millis()).ok().filter(|&ms| ms > 0);
              (realign_window(&j.state, now_ms, wc_anchored, p_ms, || rem), true)
            }
            RepeatSpec::FixedDelay(_) if j.state.with_opts(|o| rb.spec.is_wall_clock(Some(o))).unwrap_or(false) => (realign_window(&j.state, now_ms, wc_anchored, None, || rem), true),
            _ => (RealignAction::Keep, false),
          },
        };
        match action {
          RealignAction::Keep => {}
          RealignAction::UpdateTarget(ts) => {
            j.state.set_next_run_ms(Some(ts));
            if let JobBody::Repeat(rb) = &mut j.body {
              rb.scheduled_ms = Some(ts);
            }
          }
          RealignAction::Rearm { delay, target_ms, wc_anchored: new_anchored } => {
            if let Some(ts) = target_ms {
              j.state.set_next_run_ms(Some(ts));
              if let JobBody::Repeat(rb) = &mut j.body {
                rb.scheduled_ms = Some(ts);
              }
            }
            if new_anchored {
              j.rec_flags |= REC_FLAG_WC_ANCHORED;
            } else {
              j.rec_flags &= !REC_FLAG_WC_ANCHORED;
            }
            let dl = self.rearm_slot_delay(slot, now, delay);
            if set_logical
              && let Some(Slot::Occupied(j2)) = self.slots.get_mut(slot)
              && let JobBody::Repeat(rb2) = &mut j2.body
            {
              rb2.logical_deadline = if delay <= MAX_SLEEP_CHUNK { dl } else { now.checked_add(delay) };
            }
          }
          RealignAction::Evict => {
            j.state.set_next_run_ms(None);
            let defer = j.defer_evict_if_inflight();
            let _ = self.heap_remove_slot(slot);
            if !defer {
              evicted.extend(self.terminal_evict_slot(slot, shard, FLAG_FINISHED));
            }
          }
        }
      }
    }
  }
  pub(in crate::service::scheduler) fn evict_list_batch(&mut self, shard: &Shard, mut cur: u32, list: usize, unlink_group: bool, unlink_fiber: bool, out: &mut Vec<EvictedJob>) -> usize {
    let (mut uncount_total, mut marked, mut first_heap) = (0usize, 0usize, NONE_SLOT);
    while let Some(record) = self.slots.get_mut(cur as usize).and_then(|s| s.take_occupied(self.free_head)) {
      let idx = std::mem::replace(&mut cur, record.list_links[list].next) as usize;
      if record.heap_index != NONE_SLOT {
        match marked {
          0 => first_heap = record.heap_index,
          1 => (self.heap_slots[first_heap as usize], self.heap_slots[record.heap_index as usize]) = (NONE_SLOT, NONE_SLOT),
          _ => self.heap_slots[record.heap_index as usize] = NONE_SLOT,
        }
        marked += 1;
      }
      self.cleanup_evicted_maps(idx, &record, shard, unlink_group, false);
      let meta = unlink_fiber.then(|| self.unlink_fiber_slot(idx, &record, shard)).flatten();
      let prev = record.state.transition_flags(FLAG_CANCELLED | FLAG_FINISHED | FLAG_EVICTED, FLAG_COUNTED);
      record.state.next_run_ms.store(NONE_TS, Ordering::Release);
      (prev & FLAG_CANCELLED == 0).then(|| record.state.wake_cancel_waiters(prev));
      uncount_total += usize::from(prev & FLAG_COUNTED != 0);
      out.push((record, meta));
    }
    shard.sync.live_count.store(self.live_count, Ordering::Release);
    if self.live_count == 0 {
      self.reclaim_empty_slots();
    } else if marked == 1 {
      let _ = self.heap_remove_at(first_heap as usize);
    } else if marked > 1 {
      self.heap_compact_marked();
    }
    (uncount_total > 0).then(|| shard.sync.active_count.fetch_sub(uncount_total, Ordering::AcqRel));
    uncount_total
  }
  pub(in crate::service::scheduler) fn schedule_after_or_evict(&mut self, shard: &Shard, slot: usize, now: Instant, now_ms: i64, target: Result<Duration, i64>) -> SlotPlanOutcome {
    let prev_top = self.heap_keys.first().map(|&(d, _)| d);
    let mut misfired = None;
    let Some((h_idx, dl)) = self.get_slot_mut(slot).and_then(|j| {
      let plan = match target {
        Ok(delay) => compute_delay_plan(&j.state, now, now_ms, delay, None, None),
        Err(ts) => {
          let (plan, info) = compute_at_plan(&j.state, now, now_ms, ts);
          misfired = info.map(|info| MisfireNotice { ctx: j.ctx.clone(), state: Arc::clone(&j.state), timestamp_ms: now_ms, info });
          plan
        }
      }?;
      j.remaining_delay = plan.remaining;
      j.rec_flags = if plan.wc_anchored { REC_FLAG_WC_ANCHORED } else { 0 };
      j.state.set_next_run_ms(plan.target_ms);
      Some((j.heap_index, plan.deadline))
    }) else {
      return SlotPlanOutcome { driver_gen: None, should_notify: self.idle_notify(), evicted: self.terminal_evict_slot(slot, shard, FLAG_FINISHED), misfired };
    };
    let (driver_gen, should_notify, evicted) = self.finish_schedule_slot(shard, slot, h_idx, dl, prev_top);
    SlotPlanOutcome { driver_gen, should_notify, evicted, misfired }
  }
}

enum RealignAction {
  Keep,
  UpdateTarget(i64),
  Rearm { delay: Duration, target_ms: Option<i64>, wc_anchored: bool },
  Evict,
}

fn realign_window(state: &JobState, now_ms: i64, wc_anchored: bool, period_ms: Option<i64>, rem_dl: impl FnOnce() -> Duration) -> RealignAction {
  let Some(opts) = state.opts_cloned() else { return RealignAction::Keep };
  let opts = &opts;
  ret_if!(opts.end_at_ms.is_some_and(|end| now_ms > end), RealignAction::Evict);
  if wc_anchored {
    let Some(mut target) = load_ts(&state.next_run_ms) else { return RealignAction::Keep };
    if let Some(start) = opts.start_at_ms {
      target = target.max(start);
    }
    if let Some(cal) = opts.exclusion_calendar.as_deref() {
      if target <= now_ms && cal.is_excluded_ms(now_ms) {
        let Some(allowed) = cal.next_allowed_ms(now_ms, opts.end_at_ms) else { return RealignAction::Evict };
        target = allowed;
      } else if cal.is_excluded_ms(target) {
        let allowed = match period_ms {
          Some(p) => cal.next_allowed_every_ms(target, p, opts.end_at_ms),
          None => cal.next_allowed_ms(target, opts.end_at_ms),
        };
        let Some(allowed) = allowed else { return RealignAction::Evict };
        target = allowed;
      }
    }
    ret_if!(opts.end_at_ms.is_some_and(|end| target > end), RealignAction::Evict);
    let delay = Duration::from_millis(target.saturating_sub(now_ms).max(0) as u64);
    return RealignAction::Rearm { delay, target_ms: Some(target), wc_anchored: true };
  }
  let rem = rem_dl();
  let Some(cand_ms) = delay_to_ms(rem).and_then(|ms| now_ms.checked_add(ms)) else {
    return if opts.end_at_ms.is_some() { RealignAction::Evict } else { RealignAction::Keep };
  };
  let Some((cand_ms, anchored)) = apply_start_and_calendar(opts, cand_ms, period_ms, !rem.is_zero()) else {
    return RealignAction::Evict;
  };
  if anchored {
    let delay = Duration::from_millis(cand_ms.saturating_sub(now_ms).max(0) as u64);
    RealignAction::Rearm { delay, target_ms: Some(cand_ms), wc_anchored: true }
  } else {
    RealignAction::UpdateTarget(cand_ms)
  }
}
