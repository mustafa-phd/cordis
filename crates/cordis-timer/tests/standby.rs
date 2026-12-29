#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use cordis_core::{Context, EffectOutput, Inject};
use cordis_timer::{CronSchedule, DrainOutcome, ExclusionCalendar, JobOptions, MisfirePolicy, TimerSchedule, TimerService};
use std::sync::{
  Arc,
  atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::{Barrier, Notify};

async fn adv_ms(ms: u64) {
  tokio::time::advance(Duration::from_millis(ms)).await;
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
}

async fn yield_n(n: usize) {
  for _ in 0..n {
    tokio::task::yield_now().await;
  }
}

fn clock_now_ms(ctx: &Context, timer: &TimerService) -> i64 {
  let probe = timer.after_in(ctx, Duration::ZERO, async {});
  let now = probe.next_run().unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
  probe.cancel();
  now
}

async fn make_child_context(root: &Context) -> Context {
  let slot = Arc::new(std::sync::Mutex::new(None));
  let slot_c = Arc::clone(&slot);
  let fork = root
    .inject(Inject::default(), move |ctx| {
      *slot_c.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .unwrap();
  fork.await_active().await.unwrap();
  slot.lock().unwrap().take().unwrap()
}

#[tokio::test(start_paused = true)]
async fn standby_single_shard_state_transitions_and_queuing() {
  let (root, timer) = (Context::new(), TimerService);
  assert!(!timer.is_standby());
  assert!(!timer.resume_all());

  let after_runs = Arc::new(AtomicUsize::new(0));
  let every_runs = Arc::new(AtomicUsize::new(0));
  let cron_runs = Arc::new(AtomicUsize::new(0));

  let a = Arc::clone(&after_runs);
  let h_after = timer.after_in(&root, Duration::from_millis(50), async move {
    a.fetch_add(1, Ordering::SeqCst);
  });
  let e = Arc::clone(&every_runs);
  let h_every = timer.every_in(&root, Duration::from_millis(100), move || {
    let e = Arc::clone(&e);
    async move {
      e.fetch_add(1, Ordering::SeqCst);
    }
  });
  let c = Arc::clone(&cron_runs);
  let h_cron = timer.cron_in(&root, CronSchedule::parse("* * * * * *").unwrap(), move || {
    let c = Arc::clone(&c);
    async move {
      c.fetch_add(1, Ordering::SeqCst);
    }
  });

  // Transition into standby returns true once, then false on idempotent repeat.
  assert!(timer.standby());
  assert!(!timer.standby());
  assert!(timer.is_standby());

  // Advance well past all deadlines while in standby -> zero dispatches.
  adv_ms(5_000).await;
  assert_eq!(after_runs.load(Ordering::SeqCst), 0);
  assert_eq!(every_runs.load(Ordering::SeqCst), 0);
  assert_eq!(cron_runs.load(Ordering::SeqCst), 0);
  assert!(h_after.is_active());
  assert!(h_every.is_active());
  assert!(h_cron.is_active());

  // Resume returns true once, then false; queued overdue jobs fire.
  assert!(timer.resume_all());
  assert!(!timer.resume_all());
  assert!(!timer.is_standby());
  yield_n(12).await;

  assert_eq!(after_runs.load(Ordering::SeqCst), 1);
  assert!(every_runs.load(Ordering::SeqCst) >= 1);
  assert!(cron_runs.load(Ordering::SeqCst) >= 1);

  h_every.cancel();
  h_cron.cancel();
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn standby_empty_runtime_retains_state_and_queues_new_registrations() {
  let (root, timer) = (Context::new(), TimerService);

  // Standby on a completely empty runtime initializes and retains the scheduler in standby.
  assert!(timer.standby());
  assert!(timer.is_standby());
  adv_ms(1_000).await;
  assert!(timer.is_standby());

  // Scheduling and cancelling a job must not cause prune_if_idle to detach the standby scheduler.
  let tmp = timer.after_in(&root, Duration::from_secs(10), async {});
  tmp.cancel();
  yield_n(8).await;
  assert!(timer.is_standby());

  // New registrations of all kinds succeed during standby and remain queued.
  let hits = Arc::new(AtomicUsize::new(0));
  let h1 = {
    let hits = Arc::clone(&hits);
    timer.after_in(&root, Duration::from_millis(10), async move {
      hits.fetch_add(1, Ordering::SeqCst);
    })
  };
  let h2 = {
    let hits = Arc::clone(&hits);
    timer.every_in(&root, Duration::from_millis(20), move || {
      let hits = Arc::clone(&hits);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
      }
    })
  };
  let h3 = {
    let hits = Arc::clone(&hits);
    timer.cron_in(&root, CronSchedule::parse("* * * * * *").unwrap(), move || {
      let hits = Arc::clone(&hits);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
      }
    })
  };
  let h4 = {
    let hits = Arc::clone(&hits);
    timer
      .schedule_in(&root, TimerSchedule::After(Duration::from_secs(60)), JobOptions::new().with_name("manual-during-standby"), move || {
        let hits = Arc::clone(&hits);
        async move {
          hits.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap()
  };

  assert!(h1.is_active() && h2.is_active() && h3.is_active() && h4.is_active());
  assert_eq!(timer.active_count(), 4);
  // Manual trigger during standby is queued, not dispatched until resume_all.
  assert!(h4.trigger());

  adv_ms(3_000).await;
  assert_eq!(hits.load(Ordering::SeqCst), 0);

  assert!(timer.resume_all());
  assert!(!timer.is_standby());
  yield_n(16).await;
  assert!(hits.load(Ordering::SeqCst) >= 4, "all 4 queued jobs (including manual trigger) must run on resume");

  h2.cancel();
  h3.cancel();
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn standby_preserves_per_job_and_group_pause_bits() {
  let (root, timer) = (Context::new(), TimerService);

  let active_runs = Arc::new(AtomicUsize::new(0));
  let ind_paused_runs = Arc::new(AtomicUsize::new(0));
  let grp_paused_runs = Arc::new(AtomicUsize::new(0));

  let a = Arc::clone(&active_runs);
  let h_active = timer.after_in(&root, Duration::from_millis(50), async move {
    a.fetch_add(1, Ordering::SeqCst);
  });
  let p = Arc::clone(&ind_paused_runs);
  let h_ind = timer.after_in(&root, Duration::from_millis(50), async move {
    p.fetch_add(1, Ordering::SeqCst);
  });
  let g = Arc::clone(&grp_paused_runs);
  let h_grp = timer
    .schedule_in(&root, TimerSchedule::After(Duration::from_millis(50)), JobOptions::new().with_group("paused-grp"), move || {
      let g = Arc::clone(&g);
      async move {
        g.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  assert!(h_ind.pause());
  assert_eq!(timer.pause_group("paused-grp"), 1);

  assert!(timer.standby());
  adv_ms(500).await;
  assert_eq!(active_runs.load(Ordering::SeqCst), 0);
  assert_eq!(ind_paused_runs.load(Ordering::SeqCst), 0);
  assert_eq!(grp_paused_runs.load(Ordering::SeqCst), 0);

  assert!(timer.resume_all());
  yield_n(12).await;

  assert_eq!(active_runs.load(Ordering::SeqCst), 1);
  assert!(!h_active.is_active());
  assert!(h_ind.is_paused());
  assert!(h_grp.is_paused());
  assert_eq!(ind_paused_runs.load(Ordering::SeqCst), 0);
  assert_eq!(grp_paused_runs.load(Ordering::SeqCst), 0);

  // Explicitly resuming individual/group jobs after resume_all allows them to fire.
  assert!(h_ind.resume());
  assert_eq!(timer.resume_group("paused-grp"), 1);
  adv_ms(100).await;
  assert_eq!(ind_paused_runs.load(Ordering::SeqCst), 1);
  assert_eq!(grp_paused_runs.load(Ordering::SeqCst), 1);

  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn standby_inflight_completion_with_wait_idle() {
  let (root, timer) = (Context::new(), TimerService);
  let started = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let runs = Arc::new(AtomicUsize::new(0));

  let (s_cb, r_cb, runs_cb) = (Arc::clone(&started), Arc::clone(&release), Arc::clone(&runs));
  let h = timer.every_in(&root, Duration::from_millis(50), move || {
    let (s_cb, r_cb, runs_cb) = (Arc::clone(&s_cb), Arc::clone(&r_cb), Arc::clone(&runs_cb));
    async move {
      let n = runs_cb.fetch_add(1, Ordering::SeqCst);
      if n == 0 {
        s_cb.notify_one();
        r_cb.notified().await;
      }
    }
  });

  // Let the first run start and block in-flight.
  adv_ms(50).await;
  started.notified().await;
  assert_eq!(runs.load(Ordering::SeqCst), 1);
  assert!(h.is_running());

  // Enter standby while the first run is still in-flight.
  assert!(timer.standby());
  assert!(!timer.wait_idle(Some(Duration::from_millis(10))).await);

  // Release the in-flight run -> wait_idle succeeds, and no 2nd run dispatches during standby.
  release.notify_one();
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  adv_ms(500).await;
  assert_eq!(runs.load(Ordering::SeqCst), 1);

  // Resume allows subsequent ticks to fire.
  assert!(timer.resume_all());
  adv_ms(100).await;
  assert!(runs.load(Ordering::SeqCst) >= 2);

  h.cancel();
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn standby_misfire_policies_and_exclusion_calendar_on_resume() {
  let (root, timer) = (Context::new(), TimerService);
  let base_ms = clock_now_ms(&root, &timer);

  // 1. Burst catches up missed ticks; Skip does not burst.
  let burst_runs = Arc::new(AtomicUsize::new(0));
  let skip_runs = Arc::new(AtomicUsize::new(0));
  let b = Arc::clone(&burst_runs);
  let h_burst = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_secs(1)), JobOptions::new().with_misfire(MisfirePolicy::Burst), move || {
      let b = Arc::clone(&b);
      async move {
        b.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  let s = Arc::clone(&skip_runs);
  let h_skip = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_secs(1)), JobOptions::new().with_misfire(MisfirePolicy::Skip), move || {
      let s = Arc::clone(&s);
      async move {
        s.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  // 2. Job with ExclusionCalendar covering [base_ms + 3_000, base_ms + 10_000).
  let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(base_ms + 3_000, base_ms + 10_000).unwrap());
  let cal_runs = Arc::new(AtomicUsize::new(0));
  let c = Arc::clone(&cal_runs);
  let h_cal = timer
    .schedule_in(&root, TimerSchedule::After(Duration::from_secs(1)), JobOptions::new().with_exclusion_calendar(cal), move || {
      let c = Arc::clone(&c);
      async move {
        c.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  assert!(timer.standby());
  // Advance 4.5s: 4 ticks overdue for Every(1s); wall clock is now inside [base+3s, base+10s) exclusion window!
  adv_ms(4_500).await;
  assert_eq!(burst_runs.load(Ordering::SeqCst), 0);
  assert_eq!(skip_runs.load(Ordering::SeqCst), 0);
  assert_eq!(cal_runs.load(Ordering::SeqCst), 0);

  assert!(timer.resume_all());
  yield_n(16).await;

  assert_eq!(burst_runs.load(Ordering::SeqCst), 4, "Burst must catch up all 4 missed ticks on resume");
  assert_eq!(skip_runs.load(Ordering::SeqCst), 1, "Skip must fire once without bursting");
  assert_eq!(cal_runs.load(Ordering::SeqCst), 0, "calendar job must not fire inside excluded window on resume");
  assert_eq!(h_cal.next_run(), Some(base_ms + 10_000));

  // Advance past exclusion end -> calendar job fires.
  adv_ms(5_500).await;
  assert_eq!(cal_runs.load(Ordering::SeqCst), 1);

  h_burst.cancel();
  h_skip.cancel();
  h_cal.cancel();
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn standby_to_drain_overrides_standby_and_detaches() {
  let (root, timer) = (Context::new(), TimerService);

  // Case 1: Empty runtime in standby -> drain clears standby and detaches.
  assert!(timer.standby());
  assert!(timer.is_standby());
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  assert!(!timer.is_standby());

  // Case 2: Queued jobs in standby -> drain evicts them, clears standby, and detaches.
  let fired = Arc::new(AtomicUsize::new(0));
  assert!(timer.standby());
  let f = Arc::clone(&fired);
  let h = timer.after_in(&root, Duration::from_millis(10), async move {
    f.fetch_add(1, Ordering::SeqCst);
  });
  adv_ms(100).await;
  assert_eq!(fired.load(Ordering::SeqCst), 0);

  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  assert!(!timer.is_standby());
  assert!(!h.is_active());
  assert_eq!(timer.active_count(), 0);
  assert_eq!(fired.load(Ordering::SeqCst), 0);

  // Fresh scheduler after drain is NOT in standby and executes timers normally.
  let after_drain = Arc::new(AtomicUsize::new(0));
  let ad = Arc::clone(&after_drain);
  let _h2 = timer.after_in(&root, Duration::from_millis(10), async move {
    ad.fetch_add(1, Ordering::SeqCst);
  });
  adv_ms(20).await;
  assert_eq!(after_drain.load(Ordering::SeqCst), 1);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn standby_multi_shard_and_concurrent_scheduling() {
  let (root, timer) = (Context::new(), TimerService);
  let mut ctxs = Vec::with_capacity(12);
  for _ in 0..12 {
    ctxs.push(make_child_context(&root).await);
  }

  assert!(timer.standby());
  assert!(timer.is_standby());

  let surviving_runs = Arc::new(AtomicUsize::new(0));
  let disposed_runs = Arc::new(AtomicUsize::new(0));
  let all_done = Arc::new(Notify::new());
  let barrier = Arc::new(Barrier::new(ctxs.len()));

  // Spawn tasks across worker threads (hitting multiple shards) to schedule during standby.
  let mut joins = Vec::new();
  for (i, ctx) in ctxs.iter().enumerate() {
    let ctx = ctx.clone();
    let b = Arc::clone(&barrier);
    let sr = Arc::clone(&surviving_runs);
    let dr = Arc::clone(&disposed_runs);
    let done = Arc::clone(&all_done);
    joins.push(tokio::spawn(async move {
      b.wait().await;
      if i < 8 {
        let h = timer.after_in(&ctx, Duration::from_millis(1), async move {
          if sr.fetch_add(1, Ordering::SeqCst) + 1 == 8 {
            done.notify_one();
          }
        });
        assert!(h.is_active());
      } else {
        let h = timer.after_in(&ctx, Duration::from_millis(1), async move {
          dr.fetch_add(1, Ordering::SeqCst);
        });
        assert!(h.is_active());
      }
    }));
  }
  for j in joins {
    j.await.unwrap();
  }
  assert_eq!(timer.active_count(), 12);

  // Dispose 4 fibers while in standby -> their jobs must be evicted cleanly during standby.
  for ctx in ctxs.drain(8..) {
    ctx.fiber().dispose().await.unwrap();
  }
  assert_eq!(timer.active_count(), 8);
  assert_eq!(surviving_runs.load(Ordering::SeqCst), 0);
  assert_eq!(disposed_runs.load(Ordering::SeqCst), 0);

  // Resume all shards -> all 8 surviving jobs across all shards fire.
  assert!(timer.resume_all());
  if surviving_runs.load(Ordering::SeqCst) < 8 {
    tokio::time::timeout(Duration::from_secs(5), all_done.notified()).await.expect("all surviving multi-shard jobs must fire after resume_all");
  }
  assert_eq!(surviving_runs.load(Ordering::SeqCst), 8);
  assert_eq!(disposed_runs.load(Ordering::SeqCst), 0);
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);

  for ctx in ctxs {
    ctx.fiber().dispose().await.unwrap();
  }
  root.fiber().dispose().await.unwrap();
}
