use super::exec::{
  CancelOtherRun, DispatchItem, FinishRepeatCtx, PendingRepeatRun, RepeatDispatchMode, apply_allow_all_disposition_locked, eval_oneshot_outcome, eval_repeat_disposition, finish_cooperative_cancel,
  finish_repeat_locked, invoke_repeat_fn, poll_once_caught, post_allow_all_release_locked, prepare_after_dispatch_slot, prepare_repeat_dispatch_slot, return_repeat_task_locked,
  spawn_cancel_other_task, spawn_pending_oneshot, spawn_pending_repeat, start_and_invoke,
};
use super::{AfterTask, DriverDropGuard, EvictedJob, JobBody, PENDING_EVICT_WAKE_THRESHOLD, RunOutcome, Shard, ShardInner, Slot, drop_evicted, drop_one_evicted, is_context_live, note_fiber_disposed};
use crate::service::box_unit;
use crate::service::handle::{ActiveCancelHandle, FLAG_CANCELLED, FLAG_FINISHED, FLAG_PAUSED, FLAG_RUNNING, release_allow_all_counter};
use crate::service::types::emit_removed;
use cordis_core::lock::lock;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::{future::Future, pin::pin, task::Poll, time::Duration};
use tokio::time::Instant;

fn cap_wall_clock_deadline(now: Instant, dl: Instant, is_wall_clock: bool) -> Instant {
  if is_wall_clock { now.checked_add(Duration::from_secs(60)).map_or(dl, |cap| dl.min(cap)) } else { dl }
}

fn evict_inactive_heap_top(inner: &mut ShardInner, shard: &Shard, mut on_evict: impl FnMut(Option<EvictedJob>)) {
  while let Some(&top_slot) = inner.8.1.first() {
    let slot = top_slot as usize;
    let Some(Slot::Occupied(job)) = inner.0.get(slot) else {
      let _ = inner.heap_remove_at(0);
      continue;
    };
    let flags = job.0.3[1].load(Ordering::Acquire);
    if (flags & FLAG_CANCELLED != 0) || (flags & FLAG_FINISHED == 0 && job.0.7.is_aborted()) || !is_context_live(&job.1) {
      note_fiber_disposed(&job.0, &job.1);
      on_evict(inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED));
    } else if flags & FLAG_PAUSED != 0 {
      let _ = inner.heap_remove_at(0);
    } else {
      break;
    }
  }
}

pub(super) async fn driver_loop(mut guard: DriverDropGuard) {
  let (sched, mut sleep) = (Arc::clone(&guard.0), pin!(tokio::time::sleep_until(Instant::now())));
  let (shard, mut dispatches, mut evicted_batch, mut pending_ids, mut requeue_triggers) = (&sched.5[guard.1], Vec::new(), Vec::new(), Vec::new(), Vec::new());
  loop {
    let mut notified = pin!(shard.4.0.notified());
    notified.as_mut().enable();
    shard.drain_pending_evictions_into(&mut pending_ids);
    let mut inline_has_named = false;
    let (next_deadline, sleep_anchor, has_wall_clock, park_standby) = {
      let mut inner = lock(&shard.5);
      inner.evict_ids(&pending_ids, shard, &mut evicted_batch);
      pending_ids.clear();
      let now = Instant::now();
      let now_ms = if inner.4.0 > 0 {
        let (nms, drift_ms) = sched.2.now_ms_impl(now, true);
        ((drift_ms != inner.4.1).then(|| (inner.4.1 = drift_ms, inner.realign_wall_clock_jobs(shard, now, nms, &mut evicted_batch))), nms).1
      } else {
        sched.2.now_ms_at(now)
      };
      let (mut newly_running_batch, mut next) = (0usize, None);
      let mut push_item = |item: Option<DispatchItem>, nr: usize, ev: Option<EvictedJob>| {
        newly_running_batch += nr;
        evicted_batch.extend(ev);
        dispatches.extend(item);
      };
      let park_standby = if shard.4.3[0].load(Ordering::Acquire) {
        inner.9.clear();
        false
      } else if sched.4.3[2].load(Ordering::Acquire) {
        evict_inactive_heap_top(&mut inner, shard, |ev| push_item(None, 0, ev));
        inner.needs_driver()
      } else {
        while let Some(job_id) = inner.9.pop_front() {
          match inner.get_by_id(job_id).map(|(s, j)| match &j.2 {
            JobBody::After(..) => (s, true, true),
            JobBody::Repeat(rb) => (s, false, rb.can_dispatch(j.0.overlap_policy())),
          }) {
            Some((slot, true, _)) if inner.get_slot_mut(slot).is_some_and(|j| std::mem::take(&mut j.7) != 0) => {
              let (d, nr, ev) = prepare_after_dispatch_slot(&mut inner, shard, slot, now, now_ms, true);
              push_item(d.map(DispatchItem::After), usize::from(nr), ev);
            }
            Some((_, false, false)) => requeue_triggers.push(job_id),
            Some((slot, false, true)) => {
              let (d, nr, ev) = prepare_repeat_dispatch_slot(&mut inner, shard, slot, now, now_ms, true, None);
              if d.is_some() && inner.get_by_id(job_id).is_some_and(|(_, j)| j.7 > 0) {
                requeue_triggers.push(job_id);
              }
              push_item(d.map(|rd| DispatchItem::Repeat(Box::new(rd))), nr, ev);
            }
            _ => {}
          }
        }
        inner.9.extend(requeue_triggers.drain(..));
        loop {
          evict_inactive_heap_top(&mut inner, shard, |ev| push_item(None, 0, ev));
          let Some(((top_deadline, _), top_slot)) = inner.8.0.first().copied().zip(inner.8.1.first().copied()) else {
            break;
          };
          let slot = top_slot as usize;
          let Some(Slot::Occupied(job)) = inner.0.get(slot) else {
            continue;
          };
          let flags = job.0.3[1].load(Ordering::Acquire);
          if top_deadline > now || matches!(&job.2, JobBody::Repeat(rb) if !rb.can_dispatch(job.0.overlap_policy())) {
            next = Some(top_deadline);
            break;
          }
          let is_after = matches!(job.2, JobBody::After(..));
          inner.heap_remove_at(0);
          if is_after && flags & FLAG_RUNNING == 0 {
            let (d, nr, ev) = prepare_after_dispatch_slot(&mut inner, shard, slot, now, now_ms, false);
            push_item(d.map(DispatchItem::After), usize::from(nr), ev);
          } else if !is_after {
            let (d, nr, ev) = prepare_repeat_dispatch_slot(&mut inner, shard, slot, now, now_ms, false, Some(top_deadline));
            push_item(d.map(|rd| DispatchItem::Repeat(Box::new(rd))), nr, ev);
          }
        }
        false
      };
      ((newly_running_batch > 0).then(|| sched.4.2[0].fetch_add(newly_running_batch, Ordering::AcqRel)), inner.10.2 = false, (next, now, inner.4.0 > 0, park_standby)).2
    };
    drop_evicted(Some(&sched), None, std::mem::take(&mut evicted_batch));
    let (mut started_at, mut had_repeat_work) = ((!dispatches.is_empty()).then(Instant::now), false);
    for item in dispatches.drain(..) {
      match item {
        DispatchItem::After((state, ctx, run_number, fire_time_ms, is_manual_trigger, task, job_ctx)) => {
          let (mut fut_opt, start, start_gen) = (None, *started_at.get_or_insert_with(Instant::now), state.interrupt_gen());
          let invoked = start_and_invoke(&ctx, &state, run_number, fire_time_ms, is_manual_trigger, || match task {
            AfterTask::Unit(fut) => (None, None, Ok(fut)),
            AfterTask::Outcome(fut) => (None, None, Err(fut)),
            AfterTask::WithContext(factory) => {
              let Some(jctx) = job_ctx else {
                return (None, None, Err(Box::pin(std::future::ready(RunOutcome::Cancelled)) as cordis_core::BoxFuture<'static, RunOutcome>));
              };
              sched.4.3[0].load(Ordering::Acquire).then(|| jctx.cancel());
              (state.opts().and_then(|o| o.run_timeout).and_then(|d| jctx.deadline().map(|dl| (d, dl))), Some(jctx.clone()), Err(factory(jctx)))
            }
          });
          let ready_outcome = match invoked {
            None => RunOutcome::Cancelled,
            Some(Err(payload)) => RunOutcome::Panicked(payload),
            Some(Ok((timeout_at, job_ctx, mut fut))) => {
              let p = std::future::poll_fn(|cx| {
                Poll::Ready(poll_once_caught(cx, &mut |cx| match &mut fut {
                  Ok(f) => f.as_mut().poll(cx).map(|()| RunOutcome::Completed),
                  Err(f) => f.as_mut().poll(cx),
                }))
              })
              .await;
              match p {
                Poll::Ready(outcome) => (fut_opt = Some(fut), outcome).1,
                Poll::Pending => {
                  spawn_pending_oneshot(&sched, state, ctx, run_number, (start, timeout_at, start_gen), job_ctx, fut.map_or_else(|f| f, box_unit));
                  started_at = Some(Instant::now());
                  continue;
                }
              }
            }
          };
          let ok = eval_oneshot_outcome(&sched.2, &ctx, &state, run_number, start, *started_at.insert(Instant::now()), ready_outcome);
          if !state.finish_oneshot(ok, shard, &sched) {
            pending_ids.push(state.0);
            if state.name().is_some() { inline_has_named = true } else { emit_removed(Some(&sched), Some(shard), &ctx, &state) }
          }
          drop(fut_opt);
        }
        DispatchItem::Repeat(rd) => {
          had_repeat_work = true;
          let (state, ctx, label, run_number, scheduled_ms, fire_time_ms, is_manual_trigger, mode) = *rd;
          let (mut task_fn, kind) = match mode {
            RepeatDispatchMode::CancelOtherChained(prev, handle, resched_gen, was_cron_backoff) => {
              spawn_cancel_other_task(&sched, CancelOtherRun { state, ctx, label, run_number, handle, resched_gen, is_manual_trigger, was_cron_backoff, init: Err((scheduled_ms, prev)) });
              continue;
            }
            RepeatDispatchMode::Serial(tf, dd, ct, rg, wcb) => (tf, Ok((Some((dd, ct, rg)), wcb))),
            RepeatDispatchMode::AllowAll(tf, wcb) => (tf, Ok((None, wcb))),
            RepeatDispatchMode::CancelOtherFresh(tf, run_gen, rg, wcb) => (tf, Err((run_gen, rg, wcb))),
          };
          let (start, start_gen) = (*started_at.get_or_insert_with(Instant::now), state.interrupt_gen());
          let (timeout_at, job_ctx, inv) = invoke_repeat_fn(&sched, &ctx, &state, &mut task_fn, (run_number, is_manual_trigger), (scheduled_ms, fire_time_ms), start);
          let ready_outcome = match inv {
            Ok(out) => out,
            Err(mut fut) => match std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, &mut |cx| fut.as_mut().poll(cx)))).await {
              Poll::Ready(out) => (drop(fut), out).1,
              Poll::Pending => {
                match kind {
                  Ok((pk, wcb)) => {
                    drop(return_repeat_task_locked(&mut lock(&shard.5), state.0, task_fn));
                    spawn_pending_repeat(&sched, PendingRepeatRun { state, ctx, label, run_number, started_at: start, timeout_at, start_gen, was_cron_backoff: wcb, job_ctx, fut, kind: pk });
                  }
                  Err((run_gen, rg, wcb)) => {
                    let handle = ActiveCancelHandle::new(run_gen);
                    let (stored, evicted, dt) = {
                      let mut inner = lock(&shard.5);
                      let dt = return_repeat_task_locked(&mut inner, state.0, task_fn);
                      let (stored, evicted) = match inner.get_mut_by_id(state.0) {
                        Some((_, j)) => match &mut j.2 {
                          JobBody::Repeat(rb) if rb.4[1] == run_gen => (rb.5 = Some(handle.clone()), (true, false)).1,
                          _ => (false, false),
                        },
                        None => (false, true),
                      };
                      (stored, evicted, dt)
                    };
                    drop(dt);
                    if stored {
                      spawn_cancel_other_task(
                        &sched,
                        CancelOtherRun { state, ctx, label, run_number, handle, resched_gen: rg, is_manual_trigger, was_cron_backoff: wcb, init: Ok((start, timeout_at, job_ctx, fut, start_gen)) },
                      );
                    } else {
                      finish_cooperative_cancel(job_ctx.as_ref(), state.cancel_grace_period(), &mut |cx| fut.as_mut().poll(cx)).await;
                      drop(fut);
                      evicted.then(|| state.3[1].fetch_and(!FLAG_RUNNING, Ordering::AcqRel));
                      sched.dec_running();
                    }
                  }
                }
                started_at = Some(Instant::now());
                continue;
              }
            },
          };
          let end = *started_at.insert(Instant::now());
          let end_ms = sched.2.now_ms_at(end);
          let disposition = eval_repeat_disposition(&ctx, &state, label, run_number, (start, end), || end_ms, ready_outcome);
          let (ev, dt, dec) = match kind {
            Ok((None, wcb)) => {
              let prev_active = state.allow_all_active().map_or(0, release_allow_all_counter);
              let mut inner = lock(&shard.5);
              let dt = return_repeat_task_locked(&mut inner, state.0, task_fn);
              let _ = apply_allow_all_disposition_locked(shard, &mut inner, &state, (end, end_ms), wcb, disposition);
              let ev = state.allow_all_active().and_then(|counter| post_allow_all_release_locked(shard, &mut inner, &state, counter, prev_active).2);
              (ev, dt, true)
            }
            Ok((Some((dd, ct, rg)), wcb)) => {
              let (_, _, ev, dt) = finish_repeat_locked(
                &sched,
                shard,
                &mut lock(&shard.5),
                &state,
                Some(task_fn),
                FinishRepeatCtx { now: end, now_ms: end_ms, resched_gen: rg, was_cron_backoff: wcb, disposition, mode: Ok((dd, ct)) },
              );
              (ev, dt, false)
            }
            Err((run_gen, rg, wcb)) => {
              let (_, _, ev, dt) = finish_repeat_locked(
                &sched,
                shard,
                &mut lock(&shard.5),
                &state,
                Some(task_fn),
                FinishRepeatCtx { now: end, now_ms: end_ms, resched_gen: rg, was_cron_backoff: wcb, disposition, mode: Err(run_gen) },
              );
              (ev, dt, true)
            }
          };
          drop(dt);
          drop_one_evicted(&sched, ev);
          dec.then(|| sched.dec_running());
        }
      }
    }
    if had_repeat_work || (!pending_ids.is_empty() && (next_deadline.is_none() || inline_has_named || pending_ids.len() >= PENDING_EVICT_WAKE_THRESHOLD)) {
      continue;
    }
    if let Some(deadline) = next_deadline {
      sleep.as_mut().reset(cap_wall_clock_deadline(sleep_anchor, deadline, has_wall_clock));
      std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || sleep.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending }).await;
    } else if park_standby {
      if !shard.4.3[2].load(Ordering::Acquire) && pending_ids.is_empty() {
        notified.await;
      }
    } else if !shard.4.3[2].load(Ordering::Acquire) && pending_ids.is_empty() {
      let mut inner = lock(&shard.5);
      if !inner.needs_driver() && !shard.4.3[2].load(Ordering::Acquire) {
        DriverDropGuard::release_locked(&sched, shard, &mut inner, guard.2);
        guard.3 = true;
        drop(inner);
        if shard.4.3[2].load(Ordering::SeqCst) {
          shard.drain_pending_evictions_into(&mut pending_ids);
          lock(&shard.5).evict_ids(&pending_ids, shard, &mut evicted_batch);
          drop_evicted(Some(&sched), None, std::mem::take(&mut evicted_batch));
        }
        return sched.prune_if_idle();
      }
      inner.10.2 = false;
    }
  }
}
