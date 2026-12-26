use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::{Context, EffectOutput, Inject};
use cordis_timer::{CronSchedule, DrainOutcome, JobOptions, ScheduleError, TimerSchedule, TimerService};
use tokio::sync::{Barrier, Notify};

async fn make_child_context(root: &Context) -> Context {
  let slot = Arc::new(std::sync::Mutex::new(None));
  let slot_clone = Arc::clone(&slot);
  let fork = root
    .inject(Inject::default(), move |ctx| {
      *slot_clone.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .unwrap();
  fork.await_active().await.unwrap();
  slot.lock().unwrap().take().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_multi_shard_after_and_cancel_across_fibers() {
  let root = Context::new();
  let timer = TimerService;
  let mut ctxs = Vec::with_capacity(16);
  for _ in 0..16 {
    ctxs.push(make_child_context(&root).await);
  }

  let barrier = Arc::new(Barrier::new(ctxs.len()));
  let mut joins = Vec::with_capacity(ctxs.len());
  for ctx in &ctxs {
    let ctx = ctx.clone();
    let b = Arc::clone(&barrier);
    joins.push(tokio::spawn(async move {
      let mut ids = Vec::with_capacity(200);
      b.wait().await;
      for _ in 0..200 {
        let h = timer.after_in(&ctx, Duration::from_secs(60), async {});
        let id = h.id();
        assert_ne!(id, 0);
        ids.push(id);
        h.cancel();
        assert!(h.is_cancelled());
      }
      ids
    }));
  }

  let mut all_ids = Vec::with_capacity(16 * 200);
  for j in joins {
    all_ids.extend(j.await.unwrap());
  }
  all_ids.sort_unstable();
  all_ids.dedup();
  assert_eq!(all_ids.len(), 16 * 200, "all job IDs across shards must be globally unique");
  assert!(timer.jobs().is_empty(), "all cancelled jobs must be evicted");
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);

  for c in ctxs {
    c.fiber().dispose().await.unwrap();
  }
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_first_timer_vs_fiber_disposal_race() {
  let root = Context::new();
  let timer = TimerService;
  let fired = Arc::new(AtomicUsize::new(0));

  for _ in 0..64 {
    let ctx = make_child_context(&root).await;
    let barrier = Arc::new(Barrier::new(3));

    let ctx_a = ctx.clone();
    let b_a = Arc::clone(&barrier);
    let f_a = Arc::clone(&fired);
    let t_a = tokio::spawn(async move {
      b_a.wait().await;
      let _ = timer.after_in(&ctx_a, Duration::from_secs(60), async move {
        f_a.fetch_add(1, Ordering::Relaxed);
      });
    });

    let ctx_b = ctx.clone();
    let b_b = Arc::clone(&barrier);
    let f_b = Arc::clone(&fired);
    let t_b = tokio::spawn(async move {
      b_b.wait().await;
      let _ = timer.after_in(&ctx_b, Duration::from_secs(60), async move {
        f_b.fetch_add(1, Ordering::Relaxed);
      });
    });

    let dispose_fiber = ctx.fiber().clone();
    let b_c = Arc::clone(&barrier);
    let t_c = tokio::spawn(async move {
      b_c.wait().await;
      let _ = dispose_fiber.dispose().await;
    });

    t_a.await.unwrap();
    t_b.await.unwrap();
    t_c.await.unwrap();
  }

  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert!(timer.jobs().is_empty(), "disposed fibers must not leak active timers");
  assert_eq!(fired.load(Ordering::Relaxed), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cross_shard_jobs_global_id_sorting_and_jobs_in_scale() {
  let root = Context::new();
  let timer = TimerService;

  let mut ctxs = Vec::with_capacity(40);
  for _ in 0..40 {
    ctxs.push(make_child_context(&root).await);
  }

  let mut per_fiber_ids: Vec<Vec<u64>> = vec![Vec::new(); ctxs.len()];
  let mut handles = Vec::new();
  for round in 0..30 {
    for (i, ctx) in ctxs.iter().enumerate() {
      let h = timer.after_in(ctx, Duration::from_secs(60 + round as u64), async {});
      per_fiber_ids[i].push(h.id());
      handles.push((i, h));
    }
  }

  let all_jobs = timer.jobs();
  assert_eq!(all_jobs.len(), 40 * 30);
  assert!(all_jobs.windows(2).all(|w| w[0].id() < w[1].id()), "jobs() must return strictly ascending global IDs across all shards");

  // Cancel every third timer out of order and verify jobs_in ordering and exact counts.
  let mut expected_per_fiber: Vec<Vec<u64>> = vec![Vec::new(); ctxs.len()];
  for (idx, (fiber_idx, h)) in handles.into_iter().enumerate() {
    if idx % 3 == 0 {
      h.cancel();
    } else {
      expected_per_fiber[fiber_idx].push(h.id());
    }
  }

  for (i, ctx) in ctxs.iter().enumerate() {
    let listed: Vec<u64> = timer.jobs_in(ctx).into_iter().map(|h| h.id()).collect();
    assert_eq!(listed, expected_per_fiber[i]);
  }

  // Verify single-fiber scale (1000 timers) preserves exact order.
  let bulk_ctx = make_child_context(&root).await;
  let mut bulk_expected = Vec::with_capacity(1_000);
  let mut bulk_handles = Vec::with_capacity(1_000);
  for _ in 0..1_000 {
    let h = timer.after_in(&bulk_ctx, Duration::from_secs(300), async {});
    bulk_expected.push(h.id());
    bulk_handles.push(h);
  }
  let bulk_listed: Vec<u64> = timer.jobs_in(&bulk_ctx).into_iter().map(|h| h.id()).collect();
  assert_eq!(bulk_listed, bulk_expected);

  for h in bulk_handles {
    h.cancel();
  }
  assert!(timer.jobs_in(&bulk_ctx).is_empty());

  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  for c in ctxs {
    c.fiber().dispose().await.unwrap();
  }
  bulk_ctx.fiber().dispose().await.unwrap();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cross_shard_by_name_uniqueness_stale_eviction_and_controls() {
  let root = Context::new();
  let timer = TimerService;

  let mut ctxs = Vec::with_capacity(8);
  for _ in 0..8 {
    ctxs.push(make_child_context(&root).await);
  }

  let h1 = timer.schedule_in(&ctxs[0], TimerSchedule::After(Duration::from_secs(30)), JobOptions::new().with_name("shared-job"), || async {}).unwrap();

  // Duplicate name on every other fiber (different shards) must be rejected.
  for ctx in &ctxs[1..] {
    let err = timer.schedule_in(ctx, TimerSchedule::After(Duration::from_secs(30)), JobOptions::new().with_name("shared-job"), || async {}).unwrap_err();
    assert_eq!(err, ScheduleError::DuplicateName);
  }

  assert!(timer.has_job("shared-job"));
  assert_eq!(timer.job_by_name("shared-job").unwrap().id(), h1.id());
  assert!(timer.reschedule_by_name("shared-job", TimerSchedule::After(Duration::from_secs(60))).unwrap());

  // Dispose owning fiber -> name becomes immediately reusable on another shard.
  ctxs[0].fiber().dispose().await.unwrap();
  assert!(!timer.has_job("shared-job"));

  let h2 = timer.schedule_in(&ctxs[5], TimerSchedule::After(Duration::from_secs(10)), JobOptions::new().with_name("shared-job"), || async {}).unwrap();
  assert_ne!(h2.id(), h1.id());
  assert_eq!(timer.job_by_name("shared-job").unwrap().id(), h2.id());
  assert!(timer.cancel_by_name("shared-job"));
  assert!(!timer.has_job("shared-job"));
  assert!(!timer.cancel_by_name("shared-job"));

  for c in ctxs.into_iter().skip(1) {
    c.fiber().dispose().await.unwrap();
  }
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cross_shard_groups_pause_resume_cancel_and_drain() {
  let root = Context::new();
  let timer = TimerService;

  let mut ctxs = Vec::with_capacity(16);
  for _ in 0..16 {
    ctxs.push(make_child_context(&root).await);
  }

  let cron: CronSchedule = "* * * * *".parse().unwrap();
  let mut expected_ids = Vec::new();
  for (i, ctx) in ctxs.iter().enumerate() {
    let sched = match i % 3 {
      0 => TimerSchedule::After(Duration::from_secs(60)),
      1 => TimerSchedule::Every(Duration::from_secs(10)),
      _ => TimerSchedule::Cron(cron.clone()),
    };
    let h = timer.schedule_in(ctx, sched, JobOptions::new().with_group("fleet"), || async {}).unwrap();
    expected_ids.push(h.id());
  }

  let listed: Vec<u64> = timer.jobs_in_group("fleet").into_iter().map(|h| h.id()).collect();
  assert_eq!(listed, expected_ids);

  assert_eq!(timer.pause_group("fleet"), 16);
  assert_eq!(timer.pause_group("fleet"), 0);
  assert!(timer.jobs_in_group("fleet").iter().all(|h| h.is_paused()));

  assert_eq!(timer.resume_group("fleet"), 16);
  assert_eq!(timer.resume_group("fleet"), 0);
  assert!(timer.jobs_in_group("fleet").iter().all(|h| !h.is_paused()));

  assert_eq!(timer.cancel_group("fleet"), 16);
  assert!(timer.jobs_in_group("fleet").is_empty());
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);

  for c in ctxs {
    c.fiber().dispose().await.unwrap();
  }
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn persistent_repeat_every_and_cron_concurrent_control_transitions() {
  let root = Context::new();
  let timer = TimerService;

  let every_runs = Arc::new(AtomicUsize::new(0));
  let every_runs_c = Arc::clone(&every_runs);
  let every_h = timer.every_in(&root, Duration::from_millis(50), move || {
    let c = Arc::clone(&every_runs_c);
    async move {
      c.fetch_add(1, Ordering::Relaxed);
    }
  });

  // Steady-state lock-free ticks.
  tokio::time::advance(Duration::from_millis(50)).await;
  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(50)).await;
  tokio::task::yield_now().await;
  assert_eq!(every_runs.load(Ordering::Relaxed), 2);

  // Pause -> advance -> no firing.
  assert!(every_h.pause());
  tokio::time::advance(Duration::from_millis(200)).await;
  tokio::task::yield_now().await;
  assert_eq!(every_runs.load(Ordering::Relaxed), 2);

  // Trigger while paused fires once and stays paused.
  assert!(every_h.trigger());
  tokio::task::yield_now().await;
  tokio::task::yield_now().await;
  assert_eq!(every_runs.load(Ordering::Relaxed), 3);
  assert!(every_h.is_paused());

  // Reschedule while paused and resume.
  every_h.reschedule(TimerSchedule::Every(Duration::from_millis(25))).unwrap();
  assert!(every_h.resume());
  tokio::time::advance(Duration::from_millis(25)).await;
  tokio::task::yield_now().await;
  assert_eq!(every_runs.load(Ordering::Relaxed), 4);

  every_h.cancel();
  assert!(every_h.is_cancelled());

  // Cron persistent loop: trigger + cancel.
  let cron_runs = Arc::new(AtomicUsize::new(0));
  let cron_runs_c = Arc::clone(&cron_runs);
  let cron: CronSchedule = "0 0 1 1 *".parse().unwrap();
  let cron_h = timer.cron_in(&root, cron, move || {
    let c = Arc::clone(&cron_runs_c);
    async move {
      c.fetch_add(1, Ordering::Relaxed);
    }
  });
  assert!(cron_h.next_run().is_some());
  assert!(cron_h.trigger());
  tokio::task::yield_now().await;
  tokio::task::yield_now().await;
  assert_eq!(cron_runs.load(Ordering::Relaxed), 1);

  cron_h.cancel();
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert!(timer.jobs().is_empty());
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn inline_oneshot_ready_and_pending_future_dispatch_across_shards() {
  let root = Context::new();
  let timer = TimerService;

  let mut ctxs = Vec::with_capacity(8);
  for _ in 0..8 {
    ctxs.push(make_child_context(&root).await);
  }

  let ready_count = Arc::new(AtomicUsize::new(0));
  for ctx in &ctxs {
    let c = Arc::clone(&ready_count);
    timer.after_in(ctx, Duration::from_millis(10), async move {
      c.fetch_add(1, Ordering::Relaxed);
    });
  }

  let gate = Arc::new(Notify::new());
  let pending_started = Arc::new(Notify::new());
  let pending_finished = Arc::new(AtomicUsize::new(0));

  let gate_c = Arc::clone(&gate);
  let started_c = Arc::clone(&pending_started);
  let finished_c = Arc::clone(&pending_finished);
  let pending_h = timer.after_in(&ctxs[0], Duration::from_millis(10), async move {
    started_c.notify_one();
    gate_c.notified().await;
    finished_c.fetch_add(1, Ordering::Relaxed);
  });

  tokio::time::advance(Duration::from_millis(10)).await;
  pending_started.notified().await;
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }

  assert_eq!(ready_count.load(Ordering::Relaxed), 8);
  assert_eq!(pending_finished.load(Ordering::Relaxed), 0);
  assert!(pending_h.is_active());

  // Complete the pending future.
  gate.notify_one();
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert_eq!(pending_finished.load(Ordering::Relaxed), 1);
  assert!(!pending_h.is_active());

  for c in ctxs {
    c.fiber().dispose().await.unwrap();
  }
  root.fiber().dispose().await.unwrap();
}
