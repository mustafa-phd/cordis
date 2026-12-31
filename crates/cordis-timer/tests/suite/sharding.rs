use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::common::make_child_context;
use cordis_core::Context;
use cordis_timer::{CronSchedule, DrainOutcome, JobOptions, OverlapPolicy, ScheduleError, TimerHandle, TimerSchedule, TimerService};
use tokio::sync::{Barrier, Notify, watch};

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_shard_wait_idle_wakes_when_concurrent_jobs_complete() {
  let (root, timer) = (Context::new(), TimerService);
  let ctxs = make_children(&root, 4).await;
  for _ in 0..16 {
    let (gate_tx, gate_rx) = watch::channel(false);
    let (started, completed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let all_started = Arc::new(Notify::new());
    let total_jobs = 8usize;
    let spawn_barrier = Arc::new(Barrier::new(4));
    let joins: Vec<_> = ctxs
      .iter()
      .map(|ctx| {
        let (ctx, b, rx, s, c, ns) = (ctx.clone(), Arc::clone(&spawn_barrier), gate_rx.clone(), Arc::clone(&started), Arc::clone(&completed), Arc::clone(&all_started));
        tokio::spawn(async move {
          b.wait().await;
          let (mut rx1, s1, c1, ns1) = (rx.clone(), Arc::clone(&s), Arc::clone(&c), Arc::clone(&ns));
          let _h1 = timer.after_in(&ctx, Duration::ZERO, async move {
            if s1.fetch_add(1, Ordering::AcqRel) + 1 == total_jobs {
              ns1.notify_one();
            }
            let _ = rx1.wait_for(|&open| open).await;
            c1.fetch_add(1, Ordering::AcqRel);
          });
          let (rx2, s2, c2, ns2) = (rx, s, c, ns);
          let _h2 = timer
            .schedule_in(&ctx, TimerSchedule::Every(Duration::from_millis(1)), JobOptions::new().with_max_runs(1), move || {
              let (mut rx, s, c, ns) = (rx2.clone(), Arc::clone(&s2), Arc::clone(&c2), Arc::clone(&ns2));
              async move {
                if s.fetch_add(1, Ordering::AcqRel) + 1 == total_jobs {
                  ns.notify_one();
                }
                let _ = rx.wait_for(|&open| open).await;
                c.fetch_add(1, Ordering::AcqRel);
              }
            })
            .unwrap();
          let _ = _h2.trigger();
        })
      })
      .collect();
    for j in joins {
      j.await.unwrap();
    }
    while started.load(Ordering::Acquire) < total_jobs {
      let n = all_started.notified();
      if started.load(Ordering::Acquire) >= total_jobs {
        break;
      }
      n.await;
    }
    let w1 = tokio::spawn(async move { timer.wait_idle(Some(Duration::from_secs(5))).await });
    let w2 = tokio::spawn(async move { timer.wait_idle(Some(Duration::from_secs(5))).await });
    let _ = gate_tx.send(true);
    assert!(w1.await.unwrap(), "first wait_idle must wake once all shards reach zero");
    assert!(w2.await.unwrap(), "second wait_idle must wake once all shards reach zero");
    assert_eq!(completed.load(Ordering::Acquire), total_jobs);
    assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  }
  dispose_all(ctxs).await;
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wait_idle_timeout_and_cancellation_cleanup_waiters() {
  let (root, timer) = (Context::new(), TimerService);
  let ctxs = make_children(&root, 4).await;
  let (gate_tx, gate_rx) = watch::channel(false);
  let started = Arc::new(AtomicUsize::new(0));
  let all_started = Arc::new(Notify::new());
  let total_jobs = ctxs.len();
  let spawn_barrier = Arc::new(Barrier::new(total_jobs));
  let joins: Vec<_> = ctxs
    .iter()
    .map(|ctx| {
      let (ctx, b, mut rx, s, ns) = (ctx.clone(), Arc::clone(&spawn_barrier), gate_rx.clone(), Arc::clone(&started), Arc::clone(&all_started));
      tokio::spawn(async move {
        b.wait().await;
        let _h = timer.after_in(&ctx, Duration::ZERO, async move {
          if s.fetch_add(1, Ordering::AcqRel) + 1 == total_jobs {
            ns.notify_one();
          }
          let _ = rx.wait_for(|&open| open).await;
        });
      })
    })
    .collect();
  for j in joins {
    j.await.unwrap();
  }
  while started.load(Ordering::Acquire) < total_jobs {
    let n = all_started.notified();
    if started.load(Ordering::Acquire) >= total_jobs {
      break;
    }
    n.await;
  }
  for _ in 0..8 {
    assert!(!timer.wait_idle(Some(Duration::from_millis(2))).await, "wait_idle must time out while multi-shard jobs are running");
  }
  for _ in 0..8 {
    let mut fut = std::pin::pin!(timer.wait_idle(None));
    let polled_once = std::future::poll_fn(|cx| std::task::Poll::Ready(fut.as_mut().poll(cx).is_pending())).await;
    assert!(polled_once, "wait_idle must be pending while jobs are running");
  }
  let waiter = tokio::spawn(async move { timer.wait_idle(Some(Duration::from_secs(5))).await });
  let _ = gate_tx.send(true);
  assert!(waiter.await.unwrap(), "wait_idle must still wake cleanly after timed-out and dropped waiters");
  assert!(timer.wait_idle(None).await);
  dispose_all(ctxs).await;
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_shard_drain_remaining_counts_overlapping_oneshot_and_repeat() {
  let (root, timer) = (Context::new(), TimerService);
  let ctxs = make_children(&root, 4).await;
  let (gate_tx, gate_rx) = watch::channel(false);
  let (started, completed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let all_started = Arc::new(Notify::new());
  // 4 oneshots + 2 serial repeats + 2 concurrent AllowAll runs + 1 CancelOther run = 9 in-flight runs.
  let expected_running = 9usize;
  let spawn_barrier = Arc::new(Barrier::new(4));
  let joins: Vec<_> = ctxs
    .iter()
    .enumerate()
    .map(|(idx, ctx)| {
      let (ctx, b, rx, s, c, ns) = (ctx.clone(), Arc::clone(&spawn_barrier), gate_rx.clone(), Arc::clone(&started), Arc::clone(&completed), Arc::clone(&all_started));
      tokio::spawn(async move {
        b.wait().await;
        let (mut rx_o, s_o, c_o, ns_o) = (rx.clone(), Arc::clone(&s), Arc::clone(&c), Arc::clone(&ns));
        let _oneshot = timer.after_in(&ctx, Duration::ZERO, async move {
          if s_o.fetch_add(1, Ordering::AcqRel) + 1 == expected_running {
            ns_o.notify_one();
          }
          let _ = rx_o.wait_for(|&open| open).await;
          c_o.fetch_add(1, Ordering::AcqRel);
        });
        match idx {
          0 | 1 => {
            let h = timer
              .schedule_in(&ctx, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::Skip), move || {
                let (mut rx, s, c, ns) = (rx.clone(), Arc::clone(&s), Arc::clone(&c), Arc::clone(&ns));
                async move {
                  if s.fetch_add(1, Ordering::AcqRel) + 1 == expected_running {
                    ns.notify_one();
                  }
                  let _ = rx.wait_for(|&open| open).await;
                  c.fetch_add(1, Ordering::AcqRel);
                }
              })
              .unwrap();
            assert!(h.trigger());
          }
          2 => {
            let h = timer
              .schedule_in(&ctx, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(4), move || {
                let (mut rx, s, c, ns) = (rx.clone(), Arc::clone(&s), Arc::clone(&c), Arc::clone(&ns));
                async move {
                  if s.fetch_add(1, Ordering::AcqRel) + 1 == expected_running {
                    ns.notify_one();
                  }
                  let _ = rx.wait_for(|&open| open).await;
                  c.fetch_add(1, Ordering::AcqRel);
                }
              })
              .unwrap();
            assert!(h.trigger());
            assert!(h.trigger());
          }
          _ => {
            let h = timer
              .schedule_in(&ctx, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::CancelOther), move || {
                let (mut rx, s, c, ns) = (rx.clone(), Arc::clone(&s), Arc::clone(&c), Arc::clone(&ns));
                async move {
                  if s.fetch_add(1, Ordering::AcqRel) + 1 == expected_running {
                    ns.notify_one();
                  }
                  let _ = rx.wait_for(|&open| open).await;
                  c.fetch_add(1, Ordering::AcqRel);
                }
              })
              .unwrap();
            assert!(h.trigger());
          }
        }
      })
    })
    .collect();
  for j in joins {
    j.await.unwrap();
  }
  while started.load(Ordering::Acquire) < expected_running {
    let n = all_started.notified();
    if started.load(Ordering::Acquire) >= expected_running {
      break;
    }
    n.await;
  }
  assert_eq!(timer.drain(Some(Duration::from_millis(10))).await, DrainOutcome::TimedOut { remaining: expected_running });
  let _ = gate_tx.send(true);
  assert_eq!(timer.drain(Some(Duration::from_secs(5))).await, DrainOutcome::Idle);
  assert_eq!(completed.load(Ordering::Acquire), expected_running);
  dispose_all(ctxs).await;
  root.fiber().dispose().await.unwrap();
}
