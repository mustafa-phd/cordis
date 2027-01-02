use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use cordis_core::Context;
use cordis_timer::{BackfillRequest, CronSchedule, JobContext, JobOptions, JobOptionsUpdate, OverlapPolicy, ScheduleError, TimerSchedule, TimerService};
use tokio::sync::Notify;

use crate::common::{utc_ms, yield_until};

#[tokio::test]
async fn backfill_cron_and_every_replays_deterministic_scheduled_times() {
  tokio::time::pause();
  let root = Context::new();
  let timer = TimerService;

  // 1. Cron hourly backfill across 00:00..=04:00 UTC.
  let cron = CronSchedule::parse("0 * * * *").unwrap();
  let seen = Arc::new(Mutex::new(Vec::<(i64, bool, bool)>::new()));
  let seen_cl = Arc::clone(&seen);
  let handle = timer
    .schedule_in_with_context(&root, TimerSchedule::Cron(cron), JobOptions::new(), move |jctx: JobContext| {
      let seen = Arc::clone(&seen_cl);
      async move {
        seen.lock().unwrap().push((jctx.scheduled_fire_time_ms(), jctx.is_backfill(), jctx.is_manual_trigger()));
      }
    })
    .unwrap();

  let start = utc_ms(2025, 1, 1, 0, 0, 0);
  let end = utc_ms(2025, 1, 1, 4, 0, 0);
  let outcome = handle.backfill(BackfillRequest::new(start, end)).unwrap();
  let expected = vec![utc_ms(2025, 1, 1, 0, 0, 0), utc_ms(2025, 1, 1, 1, 0, 0), utc_ms(2025, 1, 1, 2, 0, 0), utc_ms(2025, 1, 1, 3, 0, 0), utc_ms(2025, 1, 1, 4, 0, 0)];
  assert_eq!(outcome.scheduled_times_ms, expected);
  assert_eq!(outcome.enqueued(), 5);
  assert_eq!(outcome.skipped, 0);
  assert!(!outcome.truncated);

  yield_until(|| seen.lock().unwrap().len() == 5, "cron backfill completions").await;
  let recorded = seen.lock().unwrap().clone();
  assert_eq!(recorded, expected.into_iter().map(|ts| (ts, true, false)).collect::<Vec<_>>());
  handle.cancel();

  // 2. Every(10s) backfill across [1_000_000, 1_030_000] -> 4 occurrences.
  let every_seen = Arc::new(Mutex::new(Vec::<i64>::new()));
  let every_cl = Arc::clone(&every_seen);
  let every_handle = timer
    .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(10)), JobOptions::new(), move |jctx: JobContext| {
      let s = Arc::clone(&every_cl);
      async move {
        assert!(jctx.is_backfill());
        s.lock().unwrap().push(jctx.scheduled_fire_time_ms());
      }
    })
    .unwrap();
  let every_out = every_handle.backfill(BackfillRequest::new(1_000_000, 1_030_000)).unwrap();
  assert_eq!(every_out.scheduled_times_ms, vec![1_000_000, 1_010_000, 1_020_000, 1_030_000]);
  yield_until(|| every_seen.lock().unwrap().len() == 4, "every backfill completions").await;
  assert_eq!(*every_seen.lock().unwrap(), vec![1_000_000, 1_010_000, 1_020_000, 1_030_000]);
  every_handle.cancel();
}

#[tokio::test]
async fn backfill_overlap_policies_skip_buffer_one_cancel_other_and_allow_all() {
  tokio::time::pause();
  let root = Context::new();
  let timer = TimerService;

  // 1. Skip while running: all candidate backfill occurrences are skipped.
  {
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (st_cl, rel_cl) = (Arc::clone(&started), Arc::clone(&release));
    let h = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::Skip), move |_jctx| {
        let (st, rel) = (Arc::clone(&st_cl), Arc::clone(&rel_cl));
        async move {
          st.notify_one();
          rel.notified().await;
        }
      })
      .unwrap();
    assert!(h.trigger());
    started.notified().await;

    let out = h.backfill(BackfillRequest::new(10_000, 130_000)).unwrap();
    assert_eq!(out.enqueued(), 0);
    assert_eq!(out.skipped, 3);
    release.notify_waiters();
    h.cancel();
  }

  // 2. BufferOne while running: buffers 1 occurrence, skips the rest, and runs it once in-flight completes.
  {
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let seen = Arc::new(Mutex::new(Vec::<(i64, bool)>::new()));
    let (st_cl, rel_cl, seen_cl) = (Arc::clone(&started), Arc::clone(&release), Arc::clone(&seen));
    let h = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::BufferOne), move |jctx| {
        let (st, rel, seen) = (Arc::clone(&st_cl), Arc::clone(&rel_cl), Arc::clone(&seen_cl));
        async move {
          if !jctx.is_backfill() {
            st.notify_one();
            rel.notified().await;
          }
          seen.lock().unwrap().push((jctx.scheduled_fire_time_ms(), jctx.is_backfill()));
        }
      })
      .unwrap();
    assert!(h.trigger());
    started.notified().await;

    let out = h.backfill(BackfillRequest::new(10_000, 130_000)).unwrap();
    assert_eq!(out.scheduled_times_ms, vec![10_000]);
    assert_eq!(out.skipped, 2);
    release.notify_waiters();
    yield_until(|| seen.lock().unwrap().len() == 2, "buffer-one backfill completion").await;
    assert_eq!(seen.lock().unwrap()[1], (10_000, true));
    h.cancel();
  }

  // 3. CancelOther override while a Serial job is running: interrupts in-flight run and replays backfill.
  {
    let started = Arc::new(Notify::new());
    let cancelled_count = Arc::new(AtomicUsize::new(0));
    let backfill_seen = Arc::new(Mutex::new(Vec::<i64>::new()));
    let (st_cl, cc_cl, bf_cl) = (Arc::clone(&started), Arc::clone(&cancelled_count), Arc::clone(&backfill_seen));
    let h = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::Skip), move |jctx| {
        let (st, cc, bf) = (Arc::clone(&st_cl), Arc::clone(&cc_cl), Arc::clone(&bf_cl));
        async move {
          if !jctx.is_backfill() {
            st.notify_one();
            jctx.cancelled().await;
            cc.fetch_add(1, Ordering::SeqCst);
          } else {
            bf.lock().unwrap().push(jctx.scheduled_fire_time_ms());
          }
        }
      })
      .unwrap();
    assert!(h.trigger());
    started.notified().await;

    let out = h.backfill(BackfillRequest::new(10_000, 70_000).with_overlap(OverlapPolicy::CancelOther)).unwrap();
    assert_eq!(out.scheduled_times_ms, vec![10_000, 70_000]);
    assert_eq!(out.skipped, 0);
    yield_until(|| backfill_seen.lock().unwrap().len() == 2, "cancel-other backfill completions").await;
    assert_eq!(cancelled_count.load(Ordering::SeqCst), 1);
    assert_eq!(*backfill_seen.lock().unwrap(), vec![10_000, 70_000]);
    h.cancel();
  }

  // 4. AllowAll with max_concurrent_runs=2: runs up to 2 concurrently and drains remaining backfill entries.
  {
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());
    let (act_cl, max_cl, done_cl, rel_cl) = (Arc::clone(&active), Arc::clone(&max_active), Arc::clone(&done), Arc::clone(&release));
    let h = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(2), move |_jctx| {
        let (act, max_a, dn, rel) = (Arc::clone(&act_cl), Arc::clone(&max_cl), Arc::clone(&done_cl), Arc::clone(&rel_cl));
        async move {
          let cur = act.fetch_add(1, Ordering::SeqCst) + 1;
          max_a.fetch_max(cur, Ordering::SeqCst);
          rel.notified().await;
          act.fetch_sub(1, Ordering::SeqCst);
          dn.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    let out = h.backfill(BackfillRequest::new(0, 180_000)).unwrap();
    assert_eq!(out.enqueued(), 4);
    yield_until(|| active.load(Ordering::SeqCst) == 2, "two concurrent backfill runs").await;
    assert_eq!(max_active.load(Ordering::SeqCst), 2);
    release.notify_waiters();
    yield_until(|| done.load(Ordering::SeqCst) == 2 && active.load(Ordering::SeqCst) == 2, "next two concurrent backfill runs").await;
    release.notify_waiters();
    yield_until(|| done.load(Ordering::SeqCst) == 4, "all four allow-all backfill runs").await;
    assert_eq!(max_active.load(Ordering::SeqCst), 2);
    h.cancel();
  }
}

#[tokio::test]
async fn backfill_bounds_truncation_paused_by_name_and_validation_errors() {
  tokio::time::pause();
  let root = Context::new();
  let timer = TimerService;

  // 1. Bounded max_runs truncation + paused job backfill + backfill_by_name.
  let seen = Arc::new(Mutex::new(Vec::<i64>::new()));
  let seen_cl = Arc::clone(&seen);
  let h = timer
    .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(10)), JobOptions::new().with_name("backfill-named").with_max_runs(3), move |jctx| {
      let s = Arc::clone(&seen_cl);
      async move {
        s.lock().unwrap().push(jctx.scheduled_fire_time_ms());
      }
    })
    .unwrap();

  assert!(h.pause());
  assert!(h.is_paused());

  // Request max_runs=2 on a window of 5 occurrences -> truncated=true, 2 enqueued, job remains paused.
  let out1 = timer.backfill_by_name("backfill-named", BackfillRequest::new(100_000, 140_000).with_max_runs(2)).unwrap().expect("named job found");
  assert_eq!(out1.scheduled_times_ms, vec![100_000, 110_000]);
  assert!(out1.truncated);
  yield_until(|| seen.lock().unwrap().len() == 2, "first bounded backfill").await;
  assert!(h.is_paused(), "backfill must not unpause a paused job");

  // Job max_runs=3 leaves only 1 run remaining -> next backfill of 3 occurrences is truncated to 1.
  let out2 = h.backfill(BackfillRequest::new(200_000, 220_000)).unwrap();
  assert_eq!(out2.scheduled_times_ms, vec![200_000]);
  assert!(out2.truncated);
  yield_until(|| seen.lock().unwrap().len() == 3, "job max_runs cap").await;

  // Missing named job returns Ok(None).
  assert_eq!(timer.backfill_by_name("does-not-exist", BackfillRequest::new(0, 10_000)).unwrap(), None);

  // 2. Validation errors.
  let h_valid = timer.every_in(&root, Duration::from_secs(10), || async {});
  assert_eq!(h_valid.backfill(BackfillRequest::new(200, 100)), Err(ScheduleError::InvalidWindow));
  assert_eq!(h_valid.backfill(BackfillRequest::new(100, 200).with_max_runs(0)), Err(ScheduleError::InvalidConcurrencyLimit));
  h_valid.cancel();
  assert_eq!(h_valid.backfill(BackfillRequest::new(100, 200)), Err(ScheduleError::UnsupportedReschedule));

  // Unsupported schedule kinds: After, At, FixedDelay.
  let h_after = timer.after_in(&root, Duration::from_secs(60), async {});
  let h_at = timer.at_in(&root, utc_ms(2099, 1, 1, 0, 0, 0), async {});
  let h_fixed = timer.fixed_delay_in(&root, Duration::from_secs(10), || async {});
  assert_eq!(h_after.backfill(BackfillRequest::new(0, 10_000)), Err(ScheduleError::UnsupportedReschedule));
  assert_eq!(h_at.backfill(BackfillRequest::new(0, 10_000)), Err(ScheduleError::UnsupportedReschedule));
  assert_eq!(h_fixed.backfill(BackfillRequest::new(0, 10_000)), Err(ScheduleError::UnsupportedReschedule));
  h_after.cancel();
  h_at.cancel();
  h_fixed.cancel();
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancel_other_backfill_async_runs_all_entries_in_order_and_preserves_paused() {
  let root = Context::new();
  let timer = TimerService;

  let seen = Arc::new(Mutex::new(Vec::<i64>::new()));
  let seen_cl = Arc::clone(&seen);
  let h = timer
    .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(10)), JobOptions::new().with_overlap(OverlapPolicy::CancelOther), move |jctx: JobContext| {
      let seen = Arc::clone(&seen_cl);
      async move {
        tokio::task::yield_now().await;
        seen.lock().unwrap().push(jctx.scheduled_fire_time_ms());
      }
    })
    .unwrap();

  let out = h.backfill(BackfillRequest::new(1_000_000, 1_030_000)).unwrap();
  let expected = vec![1_000_000, 1_010_000, 1_020_000, 1_030_000];
  assert_eq!(out.scheduled_times_ms, expected);
  assert_eq!(out.skipped, 0);
  yield_until(|| seen.lock().unwrap().len() == 4, "all async cancel-other backfill entries").await;
  assert_eq!(*seen.lock().unwrap(), expected);

  // Paused CancelOther job stays paused after serial trailing backfill entries finish.
  assert!(h.pause());
  assert!(h.is_paused());
  let out_paused = h.backfill(BackfillRequest::new(2_000_000, 2_020_000)).unwrap();
  assert_eq!(out_paused.scheduled_times_ms, vec![2_000_000, 2_010_000, 2_020_000]);
  assert_eq!(out_paused.skipped, 0);
  yield_until(|| seen.lock().unwrap().len() == 7, "paused cancel-other backfill entries").await;
  assert!(h.is_paused(), "CancelOther backfill must keep a paused job paused");
  assert_eq!(*seen.lock().unwrap(), vec![1_000_000, 1_010_000, 1_020_000, 1_030_000, 2_000_000, 2_010_000, 2_020_000]);
  h.cancel();
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancel_other_backfill_preempts_inflight_once_and_runs_all_entries_in_order() {
  let root = Context::new();
  let timer = TimerService;

  let started = Arc::new(Notify::new());
  let preempted = Arc::new(AtomicUsize::new(0));
  let backfill_seen = Arc::new(Mutex::new(Vec::<i64>::new()));
  let (st_cl, pr_cl, bf_cl) = (Arc::clone(&started), Arc::clone(&preempted), Arc::clone(&backfill_seen));

  let h = timer
    .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::CancelOther), move |jctx: JobContext| {
      let (st, pr, bf) = (Arc::clone(&st_cl), Arc::clone(&pr_cl), Arc::clone(&bf_cl));
      async move {
        if !jctx.is_backfill() {
          st.notify_one();
          jctx.cancelled().await;
          pr.fetch_add(1, Ordering::SeqCst);
        } else {
          tokio::task::yield_now().await;
          bf.lock().unwrap().push(jctx.scheduled_fire_time_ms());
        }
      }
    })
    .unwrap();

  assert!(h.trigger());
  started.notified().await;
  assert!(h.is_running());

  let out = h.backfill(BackfillRequest::new(10_000, 190_000)).unwrap();
  let expected = vec![10_000, 70_000, 130_000, 190_000];
  assert_eq!(out.scheduled_times_ms, expected);
  assert_eq!(out.skipped, 0);

  yield_until(|| backfill_seen.lock().unwrap().len() == 4, "in-flight cancel-other backfill entries").await;
  assert_eq!(preempted.load(Ordering::SeqCst), 1, "in-flight CancelOther run should be preempted exactly once");
  assert_eq!(*backfill_seen.lock().unwrap(), expected);
  h.cancel();
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn parallel_backfill_on_non_allow_all_job_refills_freed_slots_without_wave_barrier() {
  let timer = TimerService;
  for base_policy in [OverlapPolicy::Skip, OverlapPolicy::BufferOne, OverlapPolicy::BufferAll] {
    let root = Context::new();
    let gates: Arc<Vec<Notify>> = Arc::new((0..4).map(|_| Notify::new()).collect());
    let started = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicUsize::new(0));

    let (gates_cl, st_cl, act_cl, dn_cl) = (Arc::clone(&gates), Arc::clone(&started), Arc::clone(&active), Arc::clone(&done));
    let h = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(base_policy).with_max_concurrent_runs(2), move |_jctx: JobContext| {
        let (gates, st, act, dn) = (Arc::clone(&gates_cl), Arc::clone(&st_cl), Arc::clone(&act_cl), Arc::clone(&dn_cl));
        async move {
          let idx = st.fetch_add(1, Ordering::SeqCst);
          act.fetch_add(1, Ordering::SeqCst);
          gates[idx].notified().await;
          act.fetch_sub(1, Ordering::SeqCst);
          dn.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    let out = h.backfill(BackfillRequest::new(0, 180_000).with_overlap(OverlapPolicy::AllowAll)).unwrap();
    assert_eq!(out.enqueued(), 4);

    // Wave 1: entries 0 and 1 run concurrently.
    yield_until(|| started.load(Ordering::SeqCst) == 2 && active.load(Ordering::SeqCst) == 2, "first two parallel backfill runs started").await;

    // Release ONLY entry 0 while entry 1 remains blocked: entry 2 must start immediately without waiting for entry 1.
    gates[0].notify_one();
    yield_until(|| done.load(Ordering::SeqCst) == 1 && started.load(Ordering::SeqCst) == 3 && active.load(Ordering::SeqCst) == 2, "entry 2 refilled freed slot while entry 1 still running").await;

    // Release ONLY entry 2 while entry 1 is still blocked: entry 3 must start immediately too.
    gates[2].notify_one();
    yield_until(|| done.load(Ordering::SeqCst) == 2 && started.load(Ordering::SeqCst) == 4 && active.load(Ordering::SeqCst) == 2, "entry 3 refilled freed slot while entry 1 still running").await;

    // Release remaining entries 1 and 3.
    gates[1].notify_one();
    gates[3].notify_one();
    yield_until(|| done.load(Ordering::SeqCst) == 4 && active.load(Ordering::SeqCst) == 0, "all four parallel backfill runs completed").await;

    h.cancel();
    root.fiber().dispose().await.unwrap();
  }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn live_concurrency_increase_immediately_refills_queued_parallel_backfill_on_active_and_paused_jobs() {
  let timer = TimerService;
  for pause_job in [false, true] {
    let root = Context::new();
    let started = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());

    let (st_cl, act_cl, dn_cl, rel_cl) = (Arc::clone(&started), Arc::clone(&active), Arc::clone(&done), Arc::clone(&release));
    let h = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::Skip).with_max_concurrent_runs(1), move |_jctx: JobContext| {
        let (st, act, dn, rel) = (Arc::clone(&st_cl), Arc::clone(&act_cl), Arc::clone(&dn_cl), Arc::clone(&rel_cl));
        async move {
          st.fetch_add(1, Ordering::SeqCst);
          act.fetch_add(1, Ordering::SeqCst);
          rel.notified().await;
          act.fetch_sub(1, Ordering::SeqCst);
          dn.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    if pause_job {
      assert!(h.pause());
      assert!(h.is_paused());
    }

    let out = h.backfill(BackfillRequest::new(0, 180_000).with_overlap(OverlapPolicy::AllowAll)).unwrap();
    assert_eq!(out.enqueued(), 4);
    yield_until(|| started.load(Ordering::SeqCst) == 1 && active.load(Ordering::SeqCst) == 1, "initial single-slot backfill run started").await;

    // Increase max_concurrent_runs live from 1 -> 3 while entry 0 is still blocked.
    h.update_options(JobOptionsUpdate::new().with_max_concurrent_runs(Some(3))).unwrap();
    if pause_job {
      // Raising max_concurrent_runs on a paused job must NOT wake queued work on update_options.
      for _ in 0..8 {
        tokio::task::yield_now().await;
      }
      assert!(h.is_paused());
      assert_eq!(started.load(Ordering::SeqCst), 1, "paused job must not wake queued backfill on update_options");
      assert_eq!(active.load(Ordering::SeqCst), 1);

      // Completing entry 0 drops active below the raised cap and must immediately refill all 3 remaining parallel backfill runs.
      release.notify_one();
      yield_until(
        || done.load(Ordering::SeqCst) == 1 && started.load(Ordering::SeqCst) == 4 && active.load(Ordering::SeqCst) == 3,
        "releasing a slot on a paused job refilled queued parallel backfill up to the raised cap",
      )
      .await;
    } else {
      yield_until(|| started.load(Ordering::SeqCst) == 3 && active.load(Ordering::SeqCst) == 3, "live concurrency increase refilled 2 queued backfill slots").await;
      assert_eq!(done.load(Ordering::SeqCst), 0);

      // Release all in-flight runs; entry 3 drains and finishes.
      release.notify_waiters();
      yield_until(|| done.load(Ordering::SeqCst) == 3 && started.load(Ordering::SeqCst) == 4 && active.load(Ordering::SeqCst) == 1, "final backfill run started").await;
    }
    release.notify_waiters();
    yield_until(|| done.load(Ordering::SeqCst) == 4 && active.load(Ordering::SeqCst) == 0, "all four backfill runs completed").await;
    assert_eq!(h.is_paused(), pause_job, "paused state must be preserved");

    h.cancel();
    root.fiber().dispose().await.unwrap();
  }
}
