use crate::common::{adv_ms, clock_now_ms, make_child_context, ms, yield_n, yield_until};
use cordis_core::Context;
use cordis_timer::{
  CronSchedule, DrainOutcome, FailurePolicy, JobOptions, JobOptionsUpdate, OverlapPolicy, RetryPolicy, ScheduleError, TimerCompletedEvent, TimerFailedEvent, TimerFailureReason, TimerRemovalReason,
  TimerRemovedEvent, TimerSchedule, TimerService,
};
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::time::Instant;

#[tokio::test(start_paused = true)]
async fn retry_policy_validation_and_backoff_math() {
  let exp = RetryPolicy::new(4, ms(10), ms(35), 2);
  assert_eq!(exp.delay_for_retry(0), ms(10));
  assert_eq!(exp.delay_for_retry(1), ms(20));
  assert_eq!(exp.delay_for_retry(2), ms(35));
  assert_eq!(exp.delay_for_retry(3), ms(35));
  assert_eq!(exp.delay_for_retry(1_000), ms(35));

  let fixed = RetryPolicy::fixed(3, ms(25));
  assert_eq!(fixed.delay_for_retry(0), ms(25));
  assert_eq!(fixed.delay_for_retry(1), ms(25));
  assert_eq!(fixed.with_max_attempts(5).with_initial_delay(ms(5)).with_max_delay(ms(50)).with_multiplier(3), RetryPolicy::new(5, ms(5), ms(50), 3));

  let ctx = Context::new();
  let timer = TimerService;
  let invalid_policies = [RetryPolicy::new(0, ms(10), ms(100), 2), RetryPolicy::new(3, Duration::ZERO, ms(100), 2), RetryPolicy::new(3, ms(50), ms(20), 2), RetryPolicy::new(3, ms(10), ms(100), 0)];
  for bad in invalid_policies {
    assert_eq!(timer.schedule_in(&ctx, TimerSchedule::After(ms(10)), JobOptions::new().with_retry_policy(bad), || async {}).unwrap_err(), ScheduleError::InvalidRetryPolicy);
  }

  let handle = timer.schedule_in(&ctx, TimerSchedule::Every(ms(100)), JobOptions::new(), || async {}).unwrap();
  for bad in invalid_policies {
    assert_eq!(handle.update_options(JobOptionsUpdate::new().with_retry_policy(Some(bad))), Err(ScheduleError::InvalidRetryPolicy));
  }
  handle.cancel();
}

#[tokio::test(start_paused = true)]
async fn oneshot_after_retries_with_bounded_backoff_and_succeeds() {
  let ctx = Context::new();
  let timer = TimerService;

  let failed_events = Arc::new(Mutex::new(Vec::<(u64, u64)>::new()));
  let failed_cb = Arc::clone(&failed_events);
  let _df = ctx
    .on_default::<TimerFailedEvent, _>(move |p| {
      failed_cb.lock().unwrap().push((p.run_number, p.consecutive_failures));
      Ok(())
    })
    .unwrap();

  let completed_count = Arc::new(AtomicUsize::new(0));
  let completed_cb = Arc::clone(&completed_count);
  let _dc = ctx
    .on_default::<TimerCompletedEvent, _>(move |_| {
      completed_cb.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  let removed_reason = Arc::new(Mutex::new(None::<TimerRemovalReason>));
  let removed_cb = Arc::clone(&removed_reason);
  let _dr = ctx
    .on_default::<TimerRemovedEvent, _>(move |p| {
      *removed_cb.lock().unwrap() = Some(p.reason);
      Ok(())
    })
    .unwrap();

  let start = Instant::now();
  let log = Arc::new(Mutex::new(Vec::<(u64, u32, bool, Duration)>::new()));
  let log_cb = Arc::clone(&log);

  let policy = RetryPolicy::new(4, ms(20), ms(50), 2);
  let handle = timer
    .try_schedule_in_with_context(&ctx, TimerSchedule::After(ms(50)), JobOptions::new().with_retry_policy(policy), move |jctx| {
      let log_cb = Arc::clone(&log_cb);
      async move {
        let elapsed = Instant::now().duration_since(start);
        log_cb.lock().unwrap().push((jctx.run_number(), jctx.attempt(), jctx.is_retry(), elapsed));
        if jctx.attempt() < 4 { Err::<(), String>(format!("transient #{}", jctx.attempt())) } else { Ok(()) }
      }
    })
    .unwrap();

  assert_eq!(handle.retry_policy(), Some(policy));

  // Attempt 1 at 50ms -> fails, schedules retry after 20ms (at 70ms).
  adv_ms(50).await;
  yield_until(|| log.lock().unwrap().len() == 1, "attempt 1").await;
  assert!(handle.is_active(), "one-shot job must stay active while retrying");

  // Attempt 2 at 70ms -> fails, schedules retry after 40ms (at 110ms).
  adv_ms(20).await;
  yield_until(|| log.lock().unwrap().len() == 2, "attempt 2").await;

  // Attempt 3 at 110ms -> fails, schedules retry after capped 50ms (at 160ms).
  adv_ms(40).await;
  yield_until(|| log.lock().unwrap().len() == 3, "attempt 3").await;

  // Not yet at 160ms.
  adv_ms(49).await;
  assert_eq!(log.lock().unwrap().len(), 3);

  // Attempt 4 at 160ms -> succeeds!
  adv_ms(1).await;
  yield_until(|| !handle.is_active(), "one-shot completed on attempt 4").await;

  let entries = log.lock().unwrap().clone();
  assert_eq!(entries, vec![(1, 1, false, ms(50)), (1, 2, true, ms(70)), (1, 3, true, ms(110)), (1, 4, true, ms(160))]);
  assert_eq!(handle.runs(), 1);
  assert_eq!(handle.error_count(), 3);
  assert_eq!(handle.consecutive_failures(), 0);
  assert!(!handle.is_cancelled());
  assert_eq!(completed_count.load(Ordering::SeqCst), 1);
  assert_eq!(*failed_events.lock().unwrap(), vec![(1, 0), (1, 0), (1, 0)]);
  assert_eq!(*removed_reason.lock().unwrap(), Some(TimerRemovalReason::Completed));
}

#[tokio::test(start_paused = true)]
async fn oneshot_at_retries_timeout_panic_and_async_error() {
  let ctx = Context::new();
  let timer = TimerService;

  let reasons = Arc::new(Mutex::new(Vec::<TimerFailureReason>::new()));
  let reasons_cb = Arc::clone(&reasons);
  let _df = ctx
    .on_default::<TimerFailedEvent, _>(move |p| {
      reasons_cb.lock().unwrap().push(p.reason.clone());
      Ok(())
    })
    .unwrap();

  let removed_reason = Arc::new(Mutex::new(None::<TimerRemovalReason>));
  let removed_cb = Arc::clone(&removed_reason);
  let _dr = ctx
    .on_default::<TimerRemovedEvent, _>(move |p| {
      *removed_cb.lock().unwrap() = Some(p.reason);
      Ok(())
    })
    .unwrap();

  let attempts = Arc::new(AtomicUsize::new(0));
  let attempts_cb = Arc::clone(&attempts);
  let now = clock_now_ms(&ctx, &timer);

  let handle = timer
    .try_schedule_in_with_context(&ctx, TimerSchedule::At(now + 50), JobOptions::new().with_run_timeout(ms(30)).with_retry_policy(RetryPolicy::fixed(4, ms(25))), move |jctx| {
      let attempts_cb = Arc::clone(&attempts_cb);
      async move {
        let a = jctx.attempt();
        attempts_cb.fetch_add(1, Ordering::SeqCst);
        match a {
          1 => {
            std::future::pending::<()>().await;
            Ok(())
          }
          2 => panic!("boom on attempt 2"),
          3 => {
            tokio::task::yield_now().await;
            Err::<(), String>("async fail".into())
          }
          _ => {
            tokio::task::yield_now().await;
            Ok(())
          }
        }
      }
    })
    .unwrap();

  // Attempt 1 fires at +50ms and times out at +80ms.
  adv_ms(50).await;
  yield_until(|| attempts.load(Ordering::SeqCst) == 1, "attempt 1 started").await;
  adv_ms(30).await;
  yield_until(|| reasons.lock().unwrap().len() == 1, "attempt 1 timed out").await;

  // Attempt 2 fires after 25ms backoff and panics immediately.
  adv_ms(25).await;
  yield_until(|| reasons.lock().unwrap().len() == 2, "attempt 2 panicked").await;

  // Attempt 3 fires after 25ms backoff and fails asynchronously.
  adv_ms(25).await;
  yield_until(|| reasons.lock().unwrap().len() == 3, "attempt 3 failed").await;

  // Attempt 4 fires after 25ms backoff and succeeds.
  adv_ms(25).await;
  yield_until(|| !handle.is_active(), "attempt 4 succeeded").await;

  let snap = reasons.lock().unwrap().clone();
  assert!(matches!(snap[0], TimerFailureReason::Timeout(d) if d == ms(30)));
  assert!(matches!(snap[1], TimerFailureReason::Panic(_)));
  assert!(matches!(snap[2], TimerFailureReason::Error(_)));
  assert_eq!(attempts.load(Ordering::SeqCst), 4);
  assert_eq!(handle.runs(), 1);
  assert_eq!(handle.error_count(), 3);
  assert_eq!(handle.consecutive_failures(), 0);
  assert_eq!(*removed_reason.lock().unwrap(), Some(TimerRemovalReason::Completed));
}

#[tokio::test(start_paused = true)]
async fn oneshot_exhausts_max_attempts_and_terminates_failure_stopped() {
  let ctx = Context::new();
  let timer = TimerService;

  let removed_reason = Arc::new(Mutex::new(None::<TimerRemovalReason>));
  let removed_cb = Arc::clone(&removed_reason);
  let _dr = ctx
    .on_default::<TimerRemovedEvent, _>(move |p| {
      *removed_cb.lock().unwrap() = Some(p.reason);
      Ok(())
    })
    .unwrap();

  let start = Instant::now();
  let times = Arc::new(Mutex::new(Vec::<Duration>::new()));
  let times_cb = Arc::clone(&times);

  let handle = timer
    .try_schedule_in(&ctx, TimerSchedule::After(ms(50)), JobOptions::new().with_retry_policy(RetryPolicy::new(3, ms(15), ms(100), 2)), move || {
      let times_cb = Arc::clone(&times_cb);
      async move {
        times_cb.lock().unwrap().push(Instant::now().duration_since(start));
        Err::<(), String>("permanent failure".into())
      }
    })
    .unwrap();

  adv_ms(50).await;
  adv_ms(15).await;
  adv_ms(30).await;
  yield_until(|| !handle.is_active(), "one-shot exhausted retries").await;

  // Advancing further must not invoke a 4th attempt.
  adv_ms(500).await;
  assert_eq!(*times.lock().unwrap(), vec![ms(50), ms(65), ms(95)]);
  assert_eq!(handle.runs(), 1);
  assert_eq!(handle.error_count(), 3);
  assert_eq!(handle.consecutive_failures(), 1);
  assert!(handle.is_cancelled());
  assert_eq!(*removed_reason.lock().unwrap(), Some(TimerRemovalReason::FailureStopped));
}

#[tokio::test(start_paused = true)]
async fn recurring_every_retries_preserve_schedule_cadence_and_max_runs() {
  let ctx = Context::new();
  let timer = TimerService;

  let removed_reason = Arc::new(Mutex::new(None::<TimerRemovalReason>));
  let removed_cb = Arc::clone(&removed_reason);
  let _dr = ctx
    .on_default::<TimerRemovedEvent, _>(move |p| {
      *removed_cb.lock().unwrap() = Some(p.reason);
      Ok(())
    })
    .unwrap();

  let start = Instant::now();
  let log = Arc::new(Mutex::new(Vec::<(u64, u32, Duration)>::new()));
  let log_cb = Arc::clone(&log);

  let handle = timer
    .try_schedule_in_with_context(&ctx, TimerSchedule::Every(ms(1_000)), JobOptions::new().with_max_runs(3).with_retry_policy(RetryPolicy::new(3, ms(100), ms(500), 2)), move |jctx| {
      let log_cb = Arc::clone(&log_cb);
      async move {
        let elapsed = Instant::now().duration_since(start);
        log_cb.lock().unwrap().push((jctx.run_number(), jctx.attempt(), elapsed));
        match (jctx.run_number(), jctx.attempt()) {
          (1, 1 | 2) | (3, 1) => Err::<(), String>("flaky".into()),
          _ => Ok(()),
        }
      }
    })
    .unwrap();

  // Occurrence 1: 1000ms (fail), 1100ms (fail), 1300ms (ok).
  adv_ms(1_000).await;
  adv_ms(100).await;
  adv_ms(200).await;
  yield_until(|| log.lock().unwrap().len() == 3, "occurrence 1 recovered on attempt 3").await;
  assert_eq!(handle.runs(), 1);
  assert_eq!(handle.consecutive_failures(), 0);

  // Occurrence 2 must fire on exact cadence at 2000ms (+700ms from 1300ms).
  adv_ms(700).await;
  yield_until(|| log.lock().unwrap().len() == 4, "occurrence 2 fired at 2000ms").await;
  assert_eq!(handle.runs(), 2);

  // Occurrence 3 fires at 3000ms (fail), retries at 3100ms (ok), then terminates with MaxRuns.
  adv_ms(1_000).await;
  yield_until(|| log.lock().unwrap().len() == 5, "occurrence 3 attempt 1").await;
  adv_ms(100).await;
  yield_until(|| !handle.is_active(), "occurrence 3 recovered and reached max_runs").await;

  assert_eq!(*log.lock().unwrap(), vec![(1, 1, ms(1_000)), (1, 2, ms(1_100)), (1, 3, ms(1_300)), (2, 1, ms(2_000)), (3, 1, ms(3_000)), (3, 2, ms(3_100))]);
  assert_eq!(handle.runs(), 3);
  assert_eq!(handle.error_count(), 3);
  assert_eq!(handle.consecutive_failures(), 0);
  assert_eq!(*removed_reason.lock().unwrap(), Some(TimerRemovalReason::MaxRuns));
}

#[tokio::test(start_paused = true)]
async fn recurring_cron_retries_preserve_cron_cadence() {
  let ctx = Context::new();
  let timer = TimerService;

  let log = Arc::new(Mutex::new(Vec::<(u64, u32, i64)>::new()));
  let log_cb = Arc::clone(&log);

  let handle = timer
    .try_schedule_in_with_context(&ctx, TimerSchedule::Cron(CronSchedule::parse("* * * * * *").unwrap()), JobOptions::new().with_retry_policy(RetryPolicy::fixed(3, ms(100))), move |jctx| {
      let log_cb = Arc::clone(&log_cb);
      async move {
        log_cb.lock().unwrap().push((jctx.run_number(), jctx.attempt(), jctx.scheduled_fire_time_ms()));
        if jctx.run_number() == 1 && jctx.attempt() == 1 { Err::<(), String>("transient cron err".into()) } else { Ok(()) }
      }
    })
    .unwrap();

  adv_ms(1_100).await;
  yield_until(|| !log.lock().unwrap().is_empty(), "cron occurrence 1 attempt 1").await;
  adv_ms(100).await;
  yield_until(|| log.lock().unwrap().len() >= 2, "cron occurrence 1 attempt 2").await;
  adv_ms(1_000).await;
  yield_until(|| log.lock().unwrap().len() >= 3, "cron occurrence 2").await;

  let snap = log.lock().unwrap().clone();
  assert_eq!((snap[0].0, snap[0].1), (1, 1));
  assert_eq!((snap[1].0, snap[1].1), (1, 2));
  assert_eq!(snap[0].2, snap[1].2, "retry attempt must preserve scheduled_fire_time_ms");
  assert_eq!((snap[2].0, snap[2].1), (2, 1));
  assert_eq!(snap[2].2 - snap[0].2, 1_000, "next cron occurrence must stay on exact 1s cadence");

  handle.cancel();
}

#[tokio::test(start_paused = true)]
async fn recurring_fixed_delay_measures_next_delay_after_retry_completion() {
  let ctx = Context::new();
  let timer = TimerService;

  let start = Instant::now();
  let log = Arc::new(Mutex::new(Vec::<(u64, u32, Duration)>::new()));
  let log_cb = Arc::clone(&log);

  let handle = timer
    .try_schedule_in_with_context(&ctx, TimerSchedule::FixedDelay(ms(200)), JobOptions::new().with_retry_policy(RetryPolicy::fixed(3, ms(50))), move |jctx| {
      let log_cb = Arc::clone(&log_cb);
      async move {
        log_cb.lock().unwrap().push((jctx.run_number(), jctx.attempt(), Instant::now().duration_since(start)));
        if jctx.run_number() == 1 && jctx.attempt() == 1 { Err::<(), String>("retry me".into()) } else { Ok(()) }
      }
    })
    .unwrap();

  // Occurrence 1 at 200ms (fail), retry at 250ms (ok).
  adv_ms(200).await;
  adv_ms(50).await;
  yield_until(|| log.lock().unwrap().len() == 2, "fixed delay occurrence 1 recovered").await;

  // Next occurrence fires 200ms after 250ms -> at 450ms.
  adv_ms(199).await;
  assert_eq!(log.lock().unwrap().len(), 2);
  adv_ms(1).await;
  yield_until(|| log.lock().unwrap().len() == 3, "fixed delay occurrence 2").await;

  assert_eq!(*log.lock().unwrap(), vec![(1, 1, ms(200)), (1, 2, ms(250)), (2, 1, ms(450))]);
  handle.cancel();
}

#[tokio::test(start_paused = true)]
async fn retry_policy_interacts_with_failure_policy_per_occurrence() {
  let ctx = Context::new();
  let timer = TimerService;

  let removed = Arc::new(Mutex::new(Vec::<(u64, TimerRemovalReason)>::new()));
  let removed_cb = Arc::clone(&removed);
  let _dr = ctx
    .on_default::<TimerRemovedEvent, _>(move |p| {
      removed_cb.lock().unwrap().push((p.job_id, p.reason));
      Ok(())
    })
    .unwrap();

  // 1. max_consecutive_failures(2) counts exhausted occurrences, not individual retry attempts.
  let a = timer
    .try_schedule_in_with_context(
      &ctx,
      TimerSchedule::Every(ms(500)),
      JobOptions::new().with_failure_policy(FailurePolicy::Continue).with_max_consecutive_failures(2).with_retry_policy(RetryPolicy::fixed(2, ms(20))),
      move |jctx| async move { if jctx.run_number() == 1 && jctx.attempt() == 2 { Ok(()) } else { Err::<(), String>("fail".into()) } },
    )
    .unwrap();

  // Occurrence 1 recovers on attempt 2 -> consecutive_failures stays 0.
  adv_ms(500).await;
  adv_ms(20).await;
  yield_until(|| a.runs() == 1 && a.error_count() == 1, "occ 1 recovered").await;
  assert_eq!(a.consecutive_failures(), 0);
  assert!(a.is_active());

  // Occurrence 2 exhausts both attempts -> consecutive_failures == 1, still active.
  adv_ms(480).await;
  adv_ms(20).await;
  yield_until(|| a.consecutive_failures() == 1, "occ 2 exhausted").await;
  assert!(a.is_active());

  // Occurrence 3 exhausts both attempts -> consecutive_failures == 2 -> FailureStopped.
  adv_ms(480).await;
  adv_ms(20).await;
  yield_until(|| !a.is_active(), "occ 3 hit max_consecutive_failures").await;
  assert_eq!(a.consecutive_failures(), 2);
  assert_eq!(a.error_count(), 5);
  assert!(removed.lock().unwrap().contains(&(a.id(), TimerRemovalReason::FailureStopped)));

  // 2. StopOnError does not stop when retries recover, but stops when retries exhaust.
  let b = timer
    .try_schedule_in_with_context(
      &ctx,
      TimerSchedule::Every(ms(500)),
      JobOptions::new().with_failure_policy(FailurePolicy::StopOnError).with_retry_policy(RetryPolicy::fixed(2, ms(20))),
      move |jctx| async move { if jctx.run_number() == 1 && jctx.attempt() == 2 { Ok(()) } else { Err::<(), String>("fail".into()) } },
    )
    .unwrap();

  adv_ms(500).await;
  adv_ms(20).await;
  yield_until(|| b.runs() == 1 && b.error_count() == 1, "b occ 1 recovered").await;
  assert!(b.is_active(), "StopOnError must not stop when per-occurrence retry succeeds");

  adv_ms(480).await;
  adv_ms(20).await;
  yield_until(|| !b.is_active(), "b occ 2 exhausted and stopped").await;
  assert!(removed.lock().unwrap().contains(&(b.id(), TimerRemovalReason::FailureStopped)));
}

#[tokio::test(start_paused = true)]
async fn overlap_allow_all_and_cancel_other_preemption_during_retry_backoff() {
  let ctx = Context::new();
  let timer = TimerService;

  // 1. AllowAll: occurrence 2 fires on cadence at 200ms while occurrence 1 is in 250ms retry backoff.
  let allow_log = Arc::new(Mutex::new(Vec::<(u64, u32)>::new()));
  let allow_cb = Arc::clone(&allow_log);
  let allow_handle = timer
    .try_schedule_in_with_context(
      &ctx,
      TimerSchedule::Every(ms(100)),
      JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_runs(2).with_retry_policy(RetryPolicy::fixed(2, ms(250))),
      move |jctx| {
        let allow_cb = Arc::clone(&allow_cb);
        async move {
          allow_cb.lock().unwrap().push((jctx.run_number(), jctx.attempt()));
          if jctx.run_number() == 1 && jctx.attempt() == 1 { Err::<(), String>("slow retry".into()) } else { Ok(()) }
        }
      },
    )
    .unwrap();

  adv_ms(100).await;
  yield_until(|| allow_log.lock().unwrap().len() == 1, "allow_all occ 1 attempt 1").await;
  adv_ms(100).await;
  yield_until(|| allow_log.lock().unwrap().len() == 2, "allow_all occ 2 fires while occ 1 is in backoff").await;
  adv_ms(150).await;
  yield_until(|| !allow_handle.is_active(), "allow_all occ 1 retry completes").await;
  assert_eq!(*allow_log.lock().unwrap(), vec![(1, 1), (2, 1), (1, 2)]);

  // 2. CancelOther: occurrence 2 at 200ms preempts occurrence 1 during its 250ms retry backoff.
  let cancel_log = Arc::new(Mutex::new(Vec::<(u64, u32)>::new()));
  let cancel_cb = Arc::clone(&cancel_log);
  let cancel_handle = timer
    .try_schedule_in_with_context(
      &ctx,
      TimerSchedule::Every(ms(100)),
      JobOptions::new().with_overlap(OverlapPolicy::CancelOther).with_max_runs(2).with_retry_policy(RetryPolicy::fixed(3, ms(250))),
      move |jctx| {
        let cancel_cb = Arc::clone(&cancel_cb);
        async move {
          cancel_cb.lock().unwrap().push((jctx.run_number(), jctx.attempt()));
          if jctx.run_number() == 1 { Err::<(), String>("preempted in backoff".into()) } else { Ok(()) }
        }
      },
    )
    .unwrap();

  adv_ms(100).await;
  yield_until(|| cancel_log.lock().unwrap().len() == 1, "cancel_other occ 1 attempt 1").await;
  adv_ms(100).await;
  yield_until(|| !cancel_handle.is_active(), "cancel_other occ 2 preempts occ 1 and completes").await;
  adv_ms(500).await;
  assert_eq!(*cancel_log.lock().unwrap(), vec![(1, 1), (2, 1)], "preempted occurrence must not run retry attempts");
}

#[tokio::test(start_paused = true)]
async fn cancel_interrupt_dispose_and_drain_abort_retry_backoff_immediately() {
  let ctx = Context::new();
  let timer = TimerService;

  // 1. handle.cancel() during one-shot retry backoff prevents further attempts.
  let c_attempts = Arc::new(AtomicUsize::new(0));
  let c_cb = Arc::clone(&c_attempts);
  let c_handle = timer
    .try_schedule_in(&ctx, TimerSchedule::After(ms(20)), JobOptions::new().with_retry_policy(RetryPolicy::fixed(5, ms(1_000))), move || {
      let c_cb = Arc::clone(&c_cb);
      async move {
        c_cb.fetch_add(1, Ordering::SeqCst);
        Err::<(), String>("fail".into())
      }
    })
    .unwrap();
  adv_ms(20).await;
  yield_until(|| c_attempts.load(Ordering::SeqCst) == 1, "cancel test attempt 1").await;
  c_handle.cancel();
  adv_ms(5_000).await;
  assert_eq!(c_attempts.load(Ordering::SeqCst), 1);

  // 2. handle.interrupt() during recurring retry backoff aborts current occurrence without failure and preserves next tick.
  let i_log = Arc::new(Mutex::new(Vec::<(u64, u32)>::new()));
  let i_cb = Arc::clone(&i_log);
  let i_handle = timer
    .try_schedule_in_with_context(&ctx, TimerSchedule::Every(ms(500)), JobOptions::new().with_retry_policy(RetryPolicy::fixed(5, ms(100))), move |jctx| {
      let i_cb = Arc::clone(&i_cb);
      async move {
        i_cb.lock().unwrap().push((jctx.run_number(), jctx.attempt()));
        if jctx.run_number() == 1 { Err::<(), String>("fail".into()) } else { Ok(()) }
      }
    })
    .unwrap();
  adv_ms(500).await;
  yield_until(|| i_log.lock().unwrap().len() == 1, "interrupt test occ 1 attempt 1").await;
  assert!(i_handle.interrupt());
  yield_n(8).await;
  assert_eq!(i_handle.consecutive_failures(), 0);
  adv_ms(500).await;
  yield_until(|| i_log.lock().unwrap().len() == 2, "interrupt test occ 2 fires on cadence").await;
  assert_eq!(*i_log.lock().unwrap(), vec![(1, 1), (2, 1)]);
  i_handle.cancel();

  // 3. Fiber disposal during retry backoff aborts immediately.
  let child_ctx = make_child_context(&ctx).await;
  let d_attempts = Arc::new(AtomicUsize::new(0));
  let d_cb = Arc::clone(&d_attempts);
  let _d_handle = timer
    .try_schedule_in(&child_ctx, TimerSchedule::After(ms(20)), JobOptions::new().with_retry_policy(RetryPolicy::fixed(5, ms(1_000))), move || {
      let d_cb = Arc::clone(&d_cb);
      async move {
        d_cb.fetch_add(1, Ordering::SeqCst);
        Err::<(), String>("fail".into())
      }
    })
    .unwrap();
  adv_ms(20).await;
  yield_until(|| d_attempts.load(Ordering::SeqCst) == 1, "dispose test attempt 1").await;
  child_ctx.fiber().dispose().await.unwrap();
  adv_ms(5_000).await;
  assert_eq!(d_attempts.load(Ordering::SeqCst), 1);

  // 4. drain() during a 60s retry backoff wakes and finishes immediately.
  let dr_attempts = Arc::new(AtomicUsize::new(0));
  let dr_cb = Arc::clone(&dr_attempts);
  let _dr_handle = timer
    .try_schedule_in(&ctx, TimerSchedule::After(ms(20)), JobOptions::new().with_retry_policy(RetryPolicy::fixed(5, Duration::from_secs(60))), move || {
      let dr_cb = Arc::clone(&dr_cb);
      async move {
        dr_cb.fetch_add(1, Ordering::SeqCst);
        Err::<(), String>("fail".into())
      }
    })
    .unwrap();
  adv_ms(20).await;
  yield_until(|| dr_attempts.load(Ordering::SeqCst) == 1, "drain test attempt 1").await;
  assert_eq!(timer.drain(Some(ms(50))).await, DrainOutcome::Idle);
  assert_eq!(dr_attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn live_update_retry_policy_add_replace_and_clear() {
  let ctx = Context::new();
  let timer = TimerService;

  let log = Arc::new(Mutex::new(Vec::<(u64, u32)>::new()));
  let log_cb = Arc::clone(&log);

  let handle = timer
    .try_schedule_in_with_context(&ctx, TimerSchedule::Every(ms(200)), JobOptions::new(), move |jctx| {
      let log_cb = Arc::clone(&log_cb);
      async move {
        log_cb.lock().unwrap().push((jctx.run_number(), jctx.attempt()));
        if jctx.attempt() == 1 { Err::<(), String>("fail first attempt".into()) } else { Ok(()) }
      }
    })
    .unwrap();

  assert_eq!(handle.retry_policy(), None);

  // Occurrence 1 without retry_policy: fails once, no retry.
  adv_ms(200).await;
  yield_until(|| log.lock().unwrap().len() == 1, "occ 1 without retry policy").await;
  assert_eq!(handle.consecutive_failures(), 1);

  // Enable retry_policy live.
  let policy = RetryPolicy::fixed(3, ms(25));
  handle.update_options(JobOptionsUpdate::new().with_retry_policy(Some(policy))).unwrap();
  assert_eq!(handle.retry_policy(), Some(policy));

  // Occurrence 2 fails attempt 1, retries after 25ms, succeeds on attempt 2.
  adv_ms(200).await;
  adv_ms(25).await;
  yield_until(|| log.lock().unwrap().len() == 3, "occ 2 retried and recovered").await;
  assert_eq!(handle.consecutive_failures(), 0);

  // Clear retry_policy live.
  handle.update_options(JobOptionsUpdate::new().with_retry_policy(None)).unwrap();
  assert_eq!(handle.retry_policy(), None);

  // Occurrence 3 fails attempt 1 and does not retry.
  adv_ms(175).await;
  yield_until(|| log.lock().unwrap().len() == 4, "occ 3 without retry policy").await;
  adv_ms(50).await;
  assert_eq!(log.lock().unwrap().len(), 4);
  assert_eq!(handle.consecutive_failures(), 1);

  assert_eq!(*log.lock().unwrap(), vec![(1, 1), (2, 1), (2, 2), (3, 1)]);
  handle.cancel();
}
