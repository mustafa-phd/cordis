#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::{Context, EffectOutput, Inject};
use cordis_timer::{CronSchedule, DrainOutcome, JobOptions, ScheduleError, TimerHandle, TimerSchedule, TimerService};
use tokio::sync::{Barrier, Notify};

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
async fn make_children(root: &Context, n: usize) -> Vec<Context> {
  let mut out = Vec::with_capacity(n);
  for _ in 0..n {
    out.push(make_child_context(root).await);
  }
  out
}
async fn dispose_all(ctxs: impl IntoIterator<Item = Context>) {
  for c in ctxs {
    c.fiber().dispose().await.unwrap();
  }
}
fn ids_of(handles: Vec<TimerHandle>) -> Vec<u64> {
  handles.into_iter().map(|h| h.id()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_multi_shard_after_and_cancel_across_fibers() {
  let (root, timer) = (Context::new(), TimerService);
  let ctxs = make_children(&root, 16).await;
  let barrier = Arc::new(Barrier::new(ctxs.len()));
  let joins: Vec<_> = ctxs
    .iter()
    .map(|ctx| {
      let (ctx, b) = (ctx.clone(), Arc::clone(&barrier));
      tokio::spawn(async move {
        let mut ids = Vec::with_capacity(200);
        b.wait().await;
        for _ in 0..200 {
          let h = timer.after_in(&ctx, Duration::from_secs(60), async {});
          assert_ne!(h.id(), 0);
          ids.push(h.id());
          h.cancel();
          assert!(h.is_cancelled());
        }
        ids
      })
    })
    .collect();
  let mut all_ids = Vec::with_capacity(16 * 200);
  for j in joins {
    all_ids.extend(j.await.unwrap());
  }
  all_ids.sort_unstable();
  all_ids.dedup();
  assert_eq!(all_ids.len(), 16 * 200, "all job IDs across shards must be globally unique");
  assert!(timer.jobs().is_empty(), "all cancelled jobs must be evicted");
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  dispose_all(ctxs).await;
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_first_timer_vs_fiber_disposal_race() {
  let (root, timer, fired) = (Context::new(), TimerService, Arc::new(AtomicUsize::new(0)));
  for _ in 0..64 {
    let (ctx, barrier) = (make_child_context(&root).await, Arc::new(Barrier::new(3)));
    let spawn_sched = || {
      let (ctx, b, f) = (ctx.clone(), Arc::clone(&barrier), Arc::clone(&fired));
      tokio::spawn(async move {
        b.wait().await;
        let _ = timer.after_in(&ctx, Duration::from_secs(60), async move {
          f.fetch_add(1, Ordering::Relaxed);
        });
      })
    };
    let (t_a, t_b) = (spawn_sched(), spawn_sched());
    let (dispose_fiber, b_c) = (ctx.fiber().clone(), Arc::clone(&barrier));
    let t_c = tokio::spawn(async move {
      b_c.wait().await;
      let _ = dispose_fiber.dispose().await;
    });
    for t in [t_a, t_b, t_c] {
      t.await.unwrap();
    }
  }
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert!(timer.jobs().is_empty(), "disposed fibers must not leak active timers");
  assert_eq!(fired.load(Ordering::Relaxed), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cross_shard_jobs_global_id_sorting_and_jobs_in_scale() {
  let (root, timer) = (Context::new(), TimerService);
  let ctxs = make_children(&root, 40).await;
  let mut handles = Vec::new();
  for round in 0..30 {
    for (i, ctx) in ctxs.iter().enumerate() {
      handles.push((i, timer.after_in(ctx, Duration::from_secs(60 + round as u64), async {})));
    }
  }
  let all_jobs = timer.jobs();
  assert_eq!(all_jobs.len(), 40 * 30);
  assert!(all_jobs.windows(2).all(|w| w[0].id() < w[1].id()), "jobs() must return strictly ascending global IDs across all shards");
  let mut expected_per_fiber: Vec<Vec<u64>> = vec![Vec::new(); ctxs.len()];
  for (idx, (fiber_idx, h)) in handles.into_iter().enumerate() {
    if idx % 3 == 0 {
      h.cancel();
    } else {
      expected_per_fiber[fiber_idx].push(h.id());
    }
  }
  for (i, ctx) in ctxs.iter().enumerate() {
    assert_eq!(ids_of(timer.jobs_in(ctx)), expected_per_fiber[i]);
  }
  let bulk_ctx = make_child_context(&root).await;
  let bulk_handles: Vec<_> = (0..1_000).map(|_| timer.after_in(&bulk_ctx, Duration::from_secs(300), async {})).collect();
  let bulk_expected: Vec<u64> = bulk_handles.iter().map(TimerHandle::id).collect();
  assert_eq!(ids_of(timer.jobs_in(&bulk_ctx)), bulk_expected);
  bulk_handles.into_iter().for_each(|h| h.cancel());
  assert!(timer.jobs_in(&bulk_ctx).is_empty());
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  dispose_all(ctxs).await;
  dispose_all([bulk_ctx, root]).await;
}

#[tokio::test(start_paused = true)]
async fn cross_shard_by_name_uniqueness_stale_eviction_and_controls() {
  let (root, timer) = (Context::new(), TimerService);
  let ctxs = make_children(&root, 8).await;
  let sched = |ctx, secs| timer.schedule_in(ctx, TimerSchedule::After(Duration::from_secs(secs)), JobOptions::new().with_name("shared-job"), || async {});
  let h1 = sched(&ctxs[0], 30).unwrap();
  for ctx in &ctxs[1..] {
    assert_eq!(sched(ctx, 30).unwrap_err(), ScheduleError::DuplicateName);
  }
  assert!(timer.has_job("shared-job"));
  assert_eq!(timer.job_by_name("shared-job").unwrap().id(), h1.id());
  assert!(timer.reschedule_by_name("shared-job", TimerSchedule::After(Duration::from_secs(60))).unwrap());
  ctxs[0].fiber().dispose().await.unwrap();
  assert!(!timer.has_job("shared-job"));
  let h2 = sched(&ctxs[5], 10).unwrap();
  assert_ne!(h2.id(), h1.id());
  assert_eq!(timer.job_by_name("shared-job").unwrap().id(), h2.id());
  assert!(timer.cancel_by_name("shared-job"));
  assert!(!timer.has_job("shared-job"));
  assert!(!timer.cancel_by_name("shared-job"));
  dispose_all(ctxs.into_iter().skip(1)).await;
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cross_shard_groups_pause_resume_cancel_and_drain() {
  let (root, timer) = (Context::new(), TimerService);
  let ctxs = make_children(&root, 16).await;
  let cron: CronSchedule = "* * * * *".parse().unwrap();
  let expected_ids: Vec<u64> = ctxs
    .iter()
    .enumerate()
    .map(|(i, ctx)| {
      let sched = match i % 3 {
        0 => TimerSchedule::After(Duration::from_secs(60)),
        1 => TimerSchedule::Every(Duration::from_secs(10)),
        _ => TimerSchedule::Cron(cron.clone()),
      };
      timer.schedule_in(ctx, sched, JobOptions::new().with_group("fleet"), || async {}).unwrap().id()
    })
    .collect();
  assert_eq!(ids_of(timer.jobs_in_group("fleet")), expected_ids);
  assert_eq!((timer.pause_group("fleet"), timer.pause_group("fleet")), (16, 0));
  assert!(timer.jobs_in_group("fleet").iter().all(TimerHandle::is_paused));
  assert_eq!((timer.resume_group("fleet"), timer.resume_group("fleet")), (16, 0));
  assert!(timer.jobs_in_group("fleet").iter().all(|h| !h.is_paused()));
  assert_eq!(timer.cancel_group("fleet"), 16);
  assert!(timer.jobs_in_group("fleet").is_empty());
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  dispose_all(ctxs).await;
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn persistent_repeat_every_and_cron_concurrent_control_transitions() {
  let (root, timer) = (Context::new(), TimerService);
  let (every_runs, every_ran) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
  let (c, ran) = (Arc::clone(&every_runs), Arc::clone(&every_ran));
  let every_h = timer.every_in(&root, Duration::from_millis(50), move || {
    let (c, ran) = (Arc::clone(&c), Arc::clone(&ran));
    async move {
      c.fetch_add(1, Ordering::Relaxed);
      ran.notify_one();
    }
  });
  for _ in 0..2 {
    tokio::time::advance(Duration::from_millis(50)).await;
    every_ran.notified().await;
    assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  }
  assert_eq!(every_runs.load(Ordering::Relaxed), 2);
  assert!(every_h.pause());
  tokio::time::advance(Duration::from_millis(200)).await;
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert_eq!(every_runs.load(Ordering::Relaxed), 2);
  assert!(every_h.trigger());
  every_ran.notified().await;
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert_eq!(every_runs.load(Ordering::Relaxed), 3);
  assert!(every_h.is_paused());
  every_h.reschedule(TimerSchedule::Every(Duration::from_millis(25))).unwrap();
  assert!(every_h.resume());
  tokio::time::advance(Duration::from_millis(25)).await;
  every_ran.notified().await;
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert_eq!(every_runs.load(Ordering::Relaxed), 4);
  every_h.cancel();
  assert!(every_h.is_cancelled());
  let (cron_runs, cron_ran) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
  let (c, ran) = (Arc::clone(&cron_runs), Arc::clone(&cron_ran));
  let cron_h = timer.cron_in(&root, "0 0 1 1 *".parse().unwrap(), move || {
    let (c, ran) = (Arc::clone(&c), Arc::clone(&ran));
    async move {
      c.fetch_add(1, Ordering::Relaxed);
      ran.notify_one();
    }
  });
  assert!(cron_h.next_run().is_some());
  assert!(cron_h.trigger());
  cron_ran.notified().await;
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert_eq!(cron_runs.load(Ordering::Relaxed), 1);
  cron_h.cancel();
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert!(timer.jobs().is_empty());
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn inline_oneshot_ready_and_pending_future_dispatch_across_shards() {
  let (root, timer) = (Context::new(), TimerService);
  let ctxs = make_children(&root, 8).await;
  let (ready_count, ready_done) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
  let expected_ready = ctxs.len();
  for ctx in &ctxs {
    let (c, done) = (Arc::clone(&ready_count), Arc::clone(&ready_done));
    timer.after_in(ctx, Duration::from_millis(10), async move {
      if c.fetch_add(1, Ordering::AcqRel) + 1 == expected_ready {
        done.notify_one();
      }
    });
  }
  let (gate, pending_started, pending_finished) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)));
  let (gate_c, started_c, finished_c) = (Arc::clone(&gate), Arc::clone(&pending_started), Arc::clone(&pending_finished));
  let pending_h = timer.after_in(&ctxs[0], Duration::from_millis(10), async move {
    started_c.notify_one();
    gate_c.notified().await;
    finished_c.fetch_add(1, Ordering::Relaxed);
  });
  tokio::time::advance(Duration::from_millis(10)).await;
  pending_started.notified().await;
  ready_done.notified().await;
  assert_eq!((ready_count.load(Ordering::Acquire), pending_finished.load(Ordering::Relaxed)), (8, 0));
  assert!(pending_h.is_active());
  gate.notify_one();
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert_eq!(pending_finished.load(Ordering::Relaxed), 1);
  assert!(!pending_h.is_active());
  dispose_all(ctxs).await;
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_named_schedule_vs_prune_if_idle_no_deadlock() {
  let (root, timer) = (Context::new(), TimerService);
  let ctxs = make_children(&root, 8).await;
  let barrier = Arc::new(Barrier::new(ctxs.len()));
  let joins: Vec<_> = ctxs
    .iter()
    .enumerate()
    .map(|(task_idx, ctx)| {
      let (ctx, b) = (ctx.clone(), Arc::clone(&barrier));
      tokio::spawn(async move {
        b.wait().await;
        for iter in 0..250usize {
          let name = format!("prune-race-{task_idx}-{}", iter % 4);
          let h = timer.schedule_in(&ctx, TimerSchedule::After(Duration::from_secs(60)), JobOptions::new().with_name(name), || async {}).unwrap();
          h.cancel();
          assert!(h.is_cancelled());
        }
      })
    })
    .collect();
  for j in joins {
    j.await.unwrap();
  }
  assert!(timer.wait_idle(Some(Duration::from_secs(2))).await);
  assert!(timer.jobs().is_empty(), "all cancelled named timers must be evicted");
  dispose_all(ctxs).await;
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_shard_jobs_in_and_single_sub_cross_shard_fiber_disposal() {
  let (root, timer) = (Context::new(), TimerService);
  let ctxs = make_children(&root, 12).await;
  let shared = make_child_context(&root).await;
  let barrier = Arc::new(Barrier::new(4));
  let mut shared_ids = Vec::new();
  let joins: Vec<_> = (0..4)
    .map(|worker| {
      let (b, shared, slice) = (Arc::clone(&barrier), shared.clone(), ctxs[worker * 3..(worker + 1) * 3].to_vec());
      tokio::spawn(async move {
        b.wait().await;
        let mut s_ids = Vec::new();
        for _ in 0..25 {
          s_ids.push(timer.after_in(&shared, Duration::from_secs(120), async {}).id());
        }
        let mut own = Vec::new();
        for c in &slice {
          let mut ids = Vec::new();
          for _ in 0..10 {
            ids.push(timer.after_in(c, Duration::from_secs(120), async {}).id());
          }
          own.push((c.clone(), ids));
        }
        (s_ids, own)
      })
    })
    .collect();
  for j in joins {
    let (s_ids, own) = j.await.unwrap();
    shared_ids.extend(s_ids);
    for (c, mut expected) in own {
      expected.sort_unstable();
      assert_eq!(ids_of(timer.jobs_in(&c)), expected);
    }
  }
  shared_ids.sort_unstable();
  assert_eq!(ids_of(timer.jobs_in(&shared)), shared_ids);
  shared.fiber().dispose().await.unwrap();
  assert!(timer.jobs_in(&shared).is_empty(), "disposing a fiber active across multiple shards must evict all its jobs");
  assert_eq!(timer.active_count(), 12 * 10);
  dispose_all(ctxs).await;
  assert!(timer.jobs().is_empty());
  root.fiber().dispose().await.unwrap();
}
