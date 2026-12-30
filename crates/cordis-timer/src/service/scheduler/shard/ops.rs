use super::{JobRecord, Slot, list_link_head, list_unlink};
use crate::service::handle::{FLAG_CANCELLED, FLAG_COUNTED, FLAG_EVICTED, FLAG_FINISHED, FLAG_RUNNING, FLAG_STOPPED, JobExtra, JobState, NONE_TS, load_ts};
use crate::service::scheduler::exec::{compute_at_plan, compute_delay_plan, compute_next_repeat_schedule};
use crate::service::scheduler::{
  EvictedJob, FiberKey, FiberMeta, JobBody, LIST_ACTIVE, LIST_FIBER, LIST_GROUP, MAX_SLEEP_CHUNK, NEXT_JOB_SEQ, NONE_SLOT, NextSchedule, REC_FLAG_SAVED_REM, REC_FLAG_WC_ANCHORED, RepeatSpec,
  SEQ_SHIFT, SHARD_MASK_U64, SHARD_SLOTS_SHRINK_THRESHOLD, SLOT_BITS, SLOT_MASK, Shard, ShardInner, delay_to_ms, split_sleep_chunk,
};
use crate::service::types::{DEFAULT_PRIORITY, OverlapPolicy, TimerKind, TimerRemovalReason};
use cordis_core::{AbortSignal, Context};
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicI64, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::time::Instant;

impl ShardInner {
  pub(in crate::service::scheduler) fn new() -> Self {
    Self { 1: [NONE_SLOT; 2], ..Default::default() }
  }
  pub(in crate::service::scheduler) fn needs_driver(&self) -> bool {
    !self.8.0.is_empty() || !self.9.is_empty()
  }
  #[inline]
  pub(super) fn slot_for_id(id: u64) -> Option<usize> {
    (id != 0).then_some((id & SLOT_MASK) as usize)
  }
  #[inline]
  pub(in crate::service) fn get_by_id(&self, id: u64) -> Option<(usize, &JobRecord)> {
    let slot = Self::slot_for_id(id)?;
    match self.0.get(slot)? {
      Slot::Occupied(r) if r.0.0 == id => Some((slot, r)),
      _ => None,
    }
  }
  pub(in crate::service) fn take_notify_token(&mut self) -> bool {
    !std::mem::replace(&mut self.10.2, true)
  }
  #[inline]
  pub(in crate::service::scheduler) fn get_mut_by_id(&mut self, id: u64) -> Option<(usize, &mut JobRecord)> {
    let slot = Self::slot_for_id(id)?;
    match self.0.get_mut(slot)? {
      Slot::Occupied(r) if r.0.0 == id => Some((slot, r)),
      _ => None,
    }
  }
  #[inline]
  pub(in crate::service::scheduler) fn get_slot_mut(&mut self, slot: usize) -> Option<&mut JobRecord> {
    if let Slot::Occupied(rec) = self.0.get_mut(slot)? { Some(rec) } else { None }
  }
  #[inline]
  pub(in crate::service::scheduler) fn heap_remove_slot(&mut self, slot: usize) -> bool {
    let Some(Slot::Occupied(rec)) = self.0.get_mut(slot) else { return false };
    let idx = std::mem::replace(&mut rec.3, NONE_SLOT);
    idx != NONE_SLOT && self.heap_remove_at(idx as usize)
  }
  #[inline(always)]
  fn heap_write(&mut self, idx: usize, key: (Instant, i32), slot: u32) {
    (self.8.0[idx], self.8.1[idx]) = (key, slot);
    if let Some(Slot::Occupied(r)) = self.0.get_mut(slot as usize) {
      r.3 = idx as u32;
    }
  }
  #[inline]
  fn adjust_wall_clock_flag(&mut self, shard: &Shard, add: bool) {
    if add {
      (self.4.0 == 0).then(|| self.4.1 = shard.2.3.load(Ordering::Acquire));
      self.4.0 += 1;
    } else {
      self.4.0 -= 1;
    }
  }
  #[inline]
  pub(super) fn set_slot_wall_clock(&mut self, shard: &Shard, slot: usize, is_now_wc: bool) {
    if is_now_wc {
      self.12.get_or_insert_with(Default::default).insert(slot as u32, ());
      self.adjust_wall_clock_flag(shard, true);
    } else {
      if let Some(wc) = &mut self.12 {
        wc.remove(&(slot as u32));
      }
      self.adjust_wall_clock_flag(shard, false);
    }
  }
  pub(in crate::service::scheduler) fn cancel_slot(&mut self, id: u64, shard: &Shard) -> (bool, Option<EvictedJob>, bool) {
    self
      .get_by_id(id)
      .filter(|(_, j)| j.0.is_active())
      .map(|(s, r)| (r.0.set_removal_reason(TimerRemovalReason::Cancelled), (s, r.0.mark_terminal(FLAG_CANCELLED, Some(shard)).0)).1)
      .map_or((false, None, false), |(slot, notify)| self.evict_slot(slot, shard, true).map_or((notify, None, false), |(ev, top)| (notify, Some(ev), top)))
  }
  pub(in crate::service::scheduler) fn terminal_evict_slot(&mut self, slot: usize, shard: &Shard, mask: u8) -> Option<EvictedJob> {
    let _ = self.get_slot_mut(slot).map(|j| j.0.mark_terminal(mask, Some(shard)));
    self.evict_slot(slot, shard, true).map(|(ev, _)| ev)
  }
  pub(in crate::service::scheduler) fn rearm_slot_delay(&mut self, slot: usize, now: Instant, delay: Duration) -> Option<Instant> {
    let job = self.get_slot_mut(slot)?;
    let (dl, rem) = split_sleep_chunk(now, delay);
    (job.5, job.6) = (rem, job.6 & !REC_FLAG_SAVED_REM);
    let h_idx = job.3;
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
      && j.3 == NONE_SLOT
      && !j.0.is_paused()
    {
      j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst);
      clear_next.then(|| j.0.set_next_run_ms(None));
    }
  }
  pub(in crate::service::scheduler) fn idle_notify(&mut self) -> bool {
    self.10.0.is_some() && !self.needs_driver() && self.take_notify_token()
  }
  pub(in crate::service::scheduler) fn replan_repeat_slot(
    &mut self, shard: &Shard, slot: usize, (now, now_ms): (Instant, i64), was_rescheduled: bool, (dd, ct): (Option<Instant>, Option<i64>), evict_if_none: bool,
  ) -> (Option<u64>, bool, Option<EvictedJob>) {
    let Some(next) =
      self.get_slot_mut(slot).and_then(|j| if let JobBody::Repeat(rb) = &mut j.2 { Some(compute_next_repeat_schedule(&mut rb.0, &j.0, now, now_ms, was_rescheduled, dd, ct)) } else { None })
    else {
      return (None, false, None);
    };
    self.schedule_repeat_or_evict(shard, slot, now, now_ms, next, evict_if_none)
  }
  pub(in crate::service::scheduler) fn apply_repeat_backoff_slot(
    &mut self, shard: &Shard, slot: usize, (now, now_ms): (Instant, i64), delay: Duration, evict_if_none: bool,
  ) -> (Option<u64>, bool, Option<EvictedJob>) {
    let Some(job) = self.get_slot_mut(slot) else { return (None, false, None) };
    if let JobBody::Repeat(rb) = &mut job.2
      && let RepeatSpec::Cron(cs) = &mut rb.0
    {
      cs.1 = NONE_TS;
    }
    ret_if!(job.0.is_paused(), ((job.5, job.6) = (delay, REC_FLAG_SAVED_REM), job.0.set_next_run_ms(None), self.heap_remove_slot(slot), (None, false, None)).3);
    self.schedule_repeat_or_evict(shard, slot, now, now_ms, Some(Ok((delay, now.checked_add(delay)))), evict_if_none)
  }
  pub(in crate::service::scheduler) fn schedule_repeat_or_evict(
    &mut self, shard: &Shard, slot: usize, now: Instant, now_ms: i64, next: NextSchedule, evict_if_none: bool,
  ) -> (Option<u64>, bool, Option<EvictedJob>) {
    let prev_top = self.8.0.first().map(|&(d, _)| d);
    let Some((h_idx, dl)) = self.get_slot_mut(slot).and_then(|j| j.plan_repeat_body(now, now_ms, next).map(|p| (j.3, p.0))) else {
      let (defer_evict, on_heap) = self.get_slot_mut(slot).map_or((!evict_if_none, false), |j| {
        j.0.set_next_run_ms(None);
        let defer = !evict_if_none
          || match (j.0.overlap_policy(), &j.2) {
            (OverlapPolicy::AllowAll, JobBody::Repeat(_)) => {
              j.0.allow_all_active().is_some_and(|c| c.load(Ordering::Acquire) > 0 && (j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst), c.load(Ordering::SeqCst) > 0).1)
            }
            (OverlapPolicy::CancelOther, JobBody::Repeat(_)) => j.0.has_flag(FLAG_RUNNING) && (j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst), true).1,
            _ => false,
          };
        (defer, j.3 != NONE_SLOT)
      });
      on_heap.then(|| self.heap_remove_slot(slot));
      let ev = (!defer_evict).then(|| self.terminal_evict_slot(slot, shard, FLAG_FINISHED)).flatten();
      return (None, self.idle_notify(), ev);
    };
    self.finish_schedule_slot(shard, slot, h_idx, dl, prev_top)
  }
  pub(in crate::service::scheduler) fn ensure_driver_gen(&mut self, shard: &Shard) -> Option<u64> {
    self.10.0.is_none().then(|| {
      let g = self.10.1.wrapping_add(1);
      (self.10.1, self.10.0, self.10.2) = (g, Some(g), true);
      (shard.4.3[1].store(true, Ordering::Release), g).1
    })
  }
  #[inline]
  fn heap_sift_up(&mut self, mut idx: usize, key: (Instant, i32), slot: u32) {
    while idx > 0 && self.8.0[(idx - 1) >> 2] > key {
      let p = (idx - 1) >> 2;
      self.heap_write(idx, self.8.0[p], self.8.1[p]);
      idx = p;
    }
    self.heap_write(idx, key, slot);
  }
  #[inline]
  pub(in crate::service::scheduler) fn heap_remove_at(&mut self, idx: usize) -> bool {
    if let Some(&s) = self.8.1.get(idx)
      && let Some(Slot::Occupied(r)) = self.0.get_mut(s as usize)
    {
      r.3 = NONE_SLOT;
    }
    let (Some(last_k), Some(last_s)) = (self.8.0.pop(), self.8.1.pop()) else { return false };
    if idx < self.8.0.len() {
      if idx > 0 && last_k < self.8.0[(idx - 1) >> 2] { self.heap_sift_up(idx, last_k, last_s) } else { self.heap_sift_down(idx, last_k, last_s) }
    }
    idx == 0
  }
  pub(in crate::service::scheduler) fn evict_ids(&mut self, ids: &[u64], shard: &Shard, out: &mut Vec<EvictedJob>) {
    ret_if!(ids.is_empty());
    let before = self.2;
    ids.iter().for_each(|&id| out.extend(self.get_by_id(id).map(|(s, _)| s).and_then(|s| self.evict_slot(s, shard, false)).map(|(ev, _)| ev)));
    (self.2 != before).then(|| shard.4.2[1].store(self.2, Ordering::Release));
  }
  #[inline]
  fn heap_sift_down(&mut self, mut idx: usize, key: (Instant, i32), slot: u32) {
    let len = self.8.0.len();
    while (idx << 2) + 1 < len {
      let first = (idx << 2) + 1;
      let (mut min_i, mut min_k) = (first, self.8.0[first]);
      for (off, &k) in self.8.0[(first + 1)..(first + 4).min(len)].iter().enumerate() {
        (k < min_k).then(|| (min_i, min_k) = (first + 1 + off, k));
      }
      if key <= min_k {
        break;
      }
      self.heap_write(idx, min_k, self.8.1[min_i]);
      idx = min_i;
    }
    self.heap_write(idx, key, slot);
  }
  #[inline]
  fn heap_upsert_at(&mut self, slot: usize, existing_idx: u32, deadline: Instant) {
    let priority = match self.0.get(slot) {
      Some(Slot::Occupied(r)) => r.0.priority(),
      _ => DEFAULT_PRIORITY,
    };
    let key = (deadline, priority);
    if (existing_idx as usize) < self.8.0.len() {
      let (idx, old) = (existing_idx as usize, self.8.0[existing_idx as usize]);
      if key < old {
        self.heap_sift_up(idx, key, slot as u32)
      } else if key > old {
        self.heap_sift_down(idx, key, slot as u32)
      }
      return;
    }
    let idx = self.8.0.len();
    self.8.0.push(key);
    self.8.1.push(slot as u32);
    if idx > 0 && self.8.0[(idx - 1) >> 2] > key {
      self.heap_sift_up(idx, key, slot as u32);
    } else if let Some(Slot::Occupied(r)) = self.0.get_mut(slot) {
      r.3 = idx as u32;
    }
  }
  fn heap_compact_marked(&mut self) {
    let mut write = 0usize;
    for read in 0..self.8.1.len() {
      let s = self.8.1[read];
      (s != NONE_SLOT).then(|| (self.heap_write(write, self.8.0[read], s), write += 1));
    }
    self.8.0.truncate(write);
    self.8.1.truncate(write);
    (0..if write > 1 { ((write - 2) >> 2) + 1 } else { 0 }).rev().for_each(|i| self.heap_sift_down(i, self.8.0[i], self.8.1[i]));
  }
  pub(in crate::service::scheduler) fn insert_job(
    &mut self, shard: &Arc<Shard>, ctx: Context, (fiber_key, meta_opt): (FiberKey, Option<Arc<FiberMeta>>), body: JobBody, extra: Option<Box<JobExtra>>, signal: AbortSignal,
  ) -> (usize, Arc<JobState>) {
    let slot = if let Some(&Slot::Vacant(next_free)) = self.0.get(self.1[0] as usize) {
      std::mem::replace(&mut self.1[0], next_free) as usize
    } else {
      self.0.push(Slot::Vacant(NONE_SLOT));
      self.0.len() - 1
    };
    if self.3.0 == self.3.1 {
      let base = NEXT_JOB_SEQ.0.fetch_add(256, Ordering::Relaxed);
      (self.3.0, self.3.1) = (base, base.wrapping_add(256));
    }
    let next_seq = self.3.0.wrapping_add(1);
    let seq = std::mem::replace(&mut self.3.0, next_seq);
    let id = (seq << SEQ_SHIFT) | (((shard.0 as u64) & SHARD_MASK_U64) << SLOT_BITS) | ((slot as u64) & SLOT_MASK);
    let kind = match &body {
      JobBody::After(_, Some(_)) => TimerKind::At,
      JobBody::After(_, None) => TimerKind::After,
      JobBody::Repeat(rb) if matches!(rb.0, RepeatSpec::Cron(_)) => TimerKind::Cron,
      JobBody::Repeat(_) => TimerKind::Every,
    };
    let state = Arc::new(JobState(
      id,
      fiber_key,
      extra,
      [AtomicU8::new(kind as u8), AtomicU8::new(FLAG_COUNTED), AtomicU8::new(0)],
      [const { AtomicI64::new(NONE_TS) }; 4],
      Default::default(),
      OnceLock::new(),
      signal,
      Arc::downgrade(shard),
    ));
    let bit = 1u32 << shard.0;
    shard.4.2[0].fetch_add(1, Ordering::AcqRel);
    (!std::mem::replace(&mut self.11[0], true)).then(|| shard.3.fetch_or(bit, Ordering::Release));
    let old_fiber = match self.5.entry(fiber_key) {
      Entry::Occupied(mut e) => {
        e.get_mut().1 += 1;
        list_link_head(&mut self.0, &mut e.get_mut().0, slot as u32, LIST_FIBER)
      }
      Entry::Vacant(e) => {
        let meta = self.6.take_if(|(k, _)| *k == fiber_key).map(|(_, m)| m).or(meta_opt).unwrap_or_else(|| Arc::new(FiberMeta(AtomicU32::new(0), Arc::new(OnceLock::new()))));
        (meta.0.load(Ordering::Relaxed) & bit == 0).then(|| meta.0.fetch_or(bit, Ordering::SeqCst));
        (e.insert((slot as u32, 1, meta)), NONE_SLOT).1
      }
    };
    let old_group = state.2.as_deref().and_then(|ex| ex.1.as_ref()).map_or(NONE_SLOT, |g| match self.7.entry(Arc::clone(g)) {
      Entry::Occupied(mut e) => {
        e.get_mut().1 += 1;
        list_link_head(&mut self.0, &mut e.get_mut().0, slot as u32, LIST_GROUP)
      }
      Entry::Vacant(e) => (e.insert((slot as u32, 1)), shard.4.2[2].fetch_add(1, Ordering::AcqRel), NONE_SLOT).2,
    });
    let old_active = list_link_head(&mut self.0, &mut self.1[1], slot as u32, LIST_ACTIVE);
    if body.is_wall_clock(state.opts()) {
      self.12.get_or_insert_with(Default::default).insert(slot as u32, ());
      self.adjust_wall_clock_flag(shard, true);
    }
    self.0[slot] = Slot::Occupied(JobRecord(Arc::clone(&state), ctx, body, NONE_SLOT, [(NONE_SLOT, old_active), (NONE_SLOT, old_fiber), (NONE_SLOT, old_group)], Duration::ZERO, 0, 0));
    self.2 += 1;
    shard.4.2[1].store(self.2, Ordering::Release);
    (slot, state)
  }
  fn unlink_fiber_slot(&mut self, slot: usize, record: &JobRecord, shard: &Shard) -> Option<Arc<FiberMeta>> {
    let fk = record.0.1;
    let empty = self.5.get_mut(&fk).is_some_and(|(head, len, _)| {
      *len = len.saturating_sub(1);
      list_unlink(&mut self.0, slot as u32, record.4[LIST_FIBER], head, LIST_FIBER)
    });
    empty.then(|| self.5.remove(&fk)).flatten().and_then(|(_, _, meta)| self.6.replace((fk, meta))).map(|(_, m)| {
      m.0.fetch_and(!(1u32 << shard.0), Ordering::AcqRel);
      m
    })
  }
  fn cleanup_evicted_maps(&mut self, slot: usize, record: &JobRecord, shard: &Shard, unlink_group: bool, store_live: bool) {
    (slot < NONE_SLOT as usize).then(|| self.1[0] = slot as u32);
    let _ = list_unlink(&mut self.0, slot as u32, record.4[LIST_ACTIVE], &mut self.1[1], LIST_ACTIVE);
    self.2 -= 1;
    store_live.then(|| shard.4.2[1].store(self.2, Ordering::Release));
    if record.2.is_wall_clock(record.0.opts()) {
      if let Some(wc) = &mut self.12 {
        wc.remove(&(slot as u32));
      }
      self.adjust_wall_clock_flag(shard, false);
    }
    if unlink_group
      && let Some(group) = record.0.group()
      && self.7.get_mut(group).is_some_and(|(head, len)| {
        *len = len.saturating_sub(1);
        list_unlink(&mut self.0, slot as u32, record.4[LIST_GROUP], head, LIST_GROUP)
      })
    {
      self.7.remove(group);
      shard.4.2[2].fetch_sub(1, Ordering::AcqRel);
    }
  }
  fn reclaim_empty_slots(&mut self) {
    ret_if!(self.2 != 0);
    if self.0.capacity() > SHARD_SLOTS_SHRINK_THRESHOLD {
      self.0.clear();
      self.0.shrink_to_fit();
      self.1[0] = NONE_SLOT;
    }
    self.8.0.clear();
    self.8.1.clear();
    if self.8.0.capacity() > SHARD_SLOTS_SHRINK_THRESHOLD {
      self.8.0.shrink_to_fit();
      self.8.1.shrink_to_fit();
    }
    self.9.clear();
    if self.9.capacity() > SHARD_SLOTS_SHRINK_THRESHOLD {
      self.9.shrink_to_fit();
    }
  }
  pub(super) fn evict_slot(&mut self, slot: usize, shard: &Shard, store_live: bool) -> Option<(EvictedJob, bool)> {
    let record = self.0.get_mut(slot)?.take_occupied(self.1[0])?;
    let was_top = record.3 != NONE_SLOT && self.heap_remove_at(record.3 as usize);
    self.cleanup_evicted_maps(slot, &record, shard, true, store_live);
    let prev = if record.0.3[1].load(Ordering::Acquire) & FLAG_COUNTED == 0 { record.0.3[1].fetch_or(FLAG_EVICTED, Ordering::AcqRel) } else { record.0.transition_flags(FLAG_EVICTED, FLAG_COUNTED) };
    (prev & FLAG_COUNTED != 0).then(|| shard.4.2[0].fetch_sub(1, Ordering::AcqRel));
    let sub = self.unlink_fiber_slot(slot, &record, shard);
    self.reclaim_empty_slots();
    Some(((record, sub), was_top))
  }
  pub(in crate::service::scheduler) fn realign_wall_clock_jobs(&mut self, shard: &Shard, now: Instant, now_ms: i64, evicted: &mut Vec<EvictedJob>) {
    ret_if!(self.4.0 == 0);
    let Some(wc_slots): Option<Vec<u32>> = self.12.as_ref().map(|wc| wc.keys().copied().collect()) else {
      return;
    };
    for slot_u32 in wc_slots {
      let slot = slot_u32 as usize;
      let Some(Slot::Occupied(j)) = self.0.get_mut(slot) else { continue };
      if j.0.is_active() && !j.0.is_paused() && j.3 != NONE_SLOT {
        let rem = j.5.saturating_add(self.8.0[j.3 as usize].0.saturating_duration_since(now));
        let wc_anchored = j.6 & REC_FLAG_WC_ANCHORED != 0;
        let (action, set_logical) = match &j.2 {
          JobBody::After(_, Some(target_ms)) => {
            let effective_target = load_ts(&j.0.4[0]).unwrap_or(*target_ms);
            let d = if !j.0.is_within_end_at(now_ms) { Duration::ZERO } else { Duration::from_millis(effective_target.saturating_sub(now_ms).max(0) as u64) };
            (RealignAction::Rearm { delay: d, target_ms: None, wc_anchored }, false)
          }
          JobBody::After(_, None) => (realign_window(&j.0, now_ms, wc_anchored, None, || rem), false),
          JobBody::Repeat(rb) => match &rb.0 {
            RepeatSpec::Cron(cs) if cs.1 != NONE_TS => {
              let d = if !j.0.is_within_end_at(now_ms) { Duration::ZERO } else { Duration::from_millis(cs.1.saturating_sub(now_ms).max(0) as u64) };
              (RealignAction::Rearm { delay: d, target_ms: None, wc_anchored }, false)
            }
            RepeatSpec::Every(p) if rb.0.is_wall_clock(j.0.opts()) => {
              let p_ms = i64::try_from(p.as_millis()).ok().filter(|&ms| ms > 0);
              (realign_window(&j.0, now_ms, wc_anchored, p_ms, || rem), true)
            }
            _ => (RealignAction::Keep, false),
          },
        };
        match action {
          RealignAction::Keep => {}
          RealignAction::UpdateTarget(ts) => {
            j.0.set_next_run_ms(Some(ts));
            if let JobBody::Repeat(rb) = &mut j.2 {
              rb.3 = Some(ts);
            }
          }
          RealignAction::Rearm { delay, target_ms, wc_anchored: new_anchored } => {
            if let Some(ts) = target_ms {
              j.0.set_next_run_ms(Some(ts));
              if let JobBody::Repeat(rb) = &mut j.2 {
                rb.3 = Some(ts);
              }
            }
            if new_anchored {
              j.6 |= REC_FLAG_WC_ANCHORED;
            } else {
              j.6 &= !REC_FLAG_WC_ANCHORED;
            }
            let dl = self.rearm_slot_delay(slot, now, delay);
            if set_logical
              && let Some(Slot::Occupied(j2)) = self.0.get_mut(slot)
              && let JobBody::Repeat(rb2) = &mut j2.2
            {
              rb2.2 = if delay <= MAX_SLEEP_CHUNK { dl } else { now.checked_add(delay) };
            }
          }
          RealignAction::Evict => {
            j.0.set_next_run_ms(None);
            let defer = match (j.0.overlap_policy(), &j.2) {
              (OverlapPolicy::AllowAll, JobBody::Repeat(_)) => {
                j.0.allow_all_active().is_some_and(|c| c.load(Ordering::Acquire) > 0 && (j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst), c.load(Ordering::SeqCst) > 0).1)
              }
              (OverlapPolicy::CancelOther, JobBody::Repeat(_)) => j.0.has_flag(FLAG_RUNNING) && (j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst), true).1,
              _ => false,
            };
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
    while let Some(record) = self.0.get_mut(cur as usize).and_then(|s| s.take_occupied(self.1[0])) {
      let idx = std::mem::replace(&mut cur, record.4[list].1) as usize;
      if record.3 != NONE_SLOT {
        match marked {
          0 => first_heap = record.3,
          1 => (self.8.1[first_heap as usize], self.8.1[record.3 as usize]) = (NONE_SLOT, NONE_SLOT),
          _ => self.8.1[record.3 as usize] = NONE_SLOT,
        }
        marked += 1;
      }
      self.cleanup_evicted_maps(idx, &record, shard, unlink_group, false);
      let meta = unlink_fiber.then(|| self.unlink_fiber_slot(idx, &record, shard)).flatten();
      let prev = record.0.transition_flags(FLAG_CANCELLED | FLAG_FINISHED | FLAG_EVICTED, FLAG_COUNTED);
      record.0.4[0].store(NONE_TS, Ordering::Release);
      (prev & FLAG_CANCELLED == 0).then(|| record.0.wake_cancel_waiters(prev));
      uncount_total += usize::from(prev & FLAG_COUNTED != 0);
      out.push((record, meta));
    }
    shard.4.2[1].store(self.2, Ordering::Release);
    if self.2 == 0 {
      self.reclaim_empty_slots();
    } else if marked == 1 {
      let _ = self.heap_remove_at(first_heap as usize);
    } else if marked > 1 {
      self.heap_compact_marked();
    }
    (uncount_total > 0).then(|| shard.4.2[0].fetch_sub(uncount_total, Ordering::AcqRel));
    uncount_total
  }
  pub(in crate::service::scheduler) fn schedule_after_or_evict(
    &mut self, shard: &Shard, slot: usize, now: Instant, now_ms: i64, target: Result<Duration, i64>,
  ) -> (Option<u64>, bool, Option<EvictedJob>) {
    let prev_top = self.8.0.first().map(|&(d, _)| d);
    let Some((h_idx, dl)) = self.get_slot_mut(slot).and_then(|j| {
      let plan = match target {
        Ok(delay) => compute_delay_plan(&j.0, now, now_ms, delay, None, None),
        Err(ts) => compute_at_plan(&j.0, now, now_ms, ts),
      }?;
      ((j.5, j.6) = (plan.1, if plan.4 { REC_FLAG_WC_ANCHORED } else { 0 }), j.0.set_next_run_ms(plan.3), Some((j.3, plan.0))).2
    }) else {
      return (None, self.idle_notify(), self.terminal_evict_slot(slot, shard, FLAG_FINISHED));
    };
    self.finish_schedule_slot(shard, slot, h_idx, dl, prev_top)
  }
}
enum RealignAction {
  Keep,
  UpdateTarget(i64),
  Rearm { delay: Duration, target_ms: Option<i64>, wc_anchored: bool },
  Evict,
}
fn realign_window(state: &JobState, now_ms: i64, wc_anchored: bool, period_ms: Option<i64>, rem_dl: impl FnOnce() -> Duration) -> RealignAction {
  let Some(opts) = state.opts() else { return RealignAction::Keep };
  ret_if!(opts.end_at_ms.is_some_and(|end| now_ms > end), RealignAction::Evict);
  if wc_anchored {
    let Some(mut target) = load_ts(&state.4[0]) else { return RealignAction::Keep };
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
  let Some(mut cand_ms) = delay_to_ms(rem).and_then(|ms| now_ms.checked_add(ms)) else {
    return if opts.end_at_ms.is_some() { RealignAction::Evict } else { RealignAction::Keep };
  };
  let mut anchored = false;
  if let Some(start) = opts.start_at_ms
    && cand_ms < start
  {
    cand_ms = start;
    anchored = true;
  }
  if let Some(cal) = opts.exclusion_calendar.as_deref() {
    let allowed = match period_ms {
      Some(p) if !rem.is_zero() => cal.next_allowed_every_ms(cand_ms, p, opts.end_at_ms),
      _ => cal.next_allowed_ms(cand_ms, opts.end_at_ms),
    };
    let Some(allowed_ts) = allowed else { return RealignAction::Evict };
    if allowed_ts != cand_ms {
      cand_ms = allowed_ts;
      anchored = true;
    }
  }
  ret_if!(opts.end_at_ms.is_some_and(|end| cand_ms > end), RealignAction::Evict);
  if anchored {
    let delay = Duration::from_millis(cand_ms.saturating_sub(now_ms).max(0) as u64);
    RealignAction::Rearm { delay, target_ms: Some(cand_ms), wc_anchored: true }
  } else {
    RealignAction::UpdateTarget(cand_ms)
  }
}
