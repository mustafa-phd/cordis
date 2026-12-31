use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::common::make_child_context;
use cordis_core::Context;
use cordis_timer::{DrainOutcome, TimerHandle, TimerSchedule, TimerService};
use tokio::sync::Notify;

fn schedule_anchor_on_other_shard(ctx: &Context) -> TimerHandle {
  let handle = tokio::runtime::Handle::current();
  let ctx = ctx.clone();
  std::thread::spawn(move || {
    let _enter = handle.enter();
    TimerService.after_in(&ctx, Duration::from_secs(3_600), async {})
  })
  .join()
  .unwrap()
}

#[test]
fn cached_scheduler_releases_after_runtime_disposal_without_tls_leak() {
  std::thread::spawn(|| {
    let timer = TimerService;

    let rt1 = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
    rt1.block_on(async {
      let root = Context::new();
      let h = timer.after_in(&root, Duration::from_secs(60), async {});
      assert!(h.is_active());
      h.cancel();
      assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
      root.fiber().dispose().await.unwrap();
    });
    drop(rt1);

    // Reusing the same OS thread for a new runtime must evict the dead Weak ref and work cleanly.
    let rt2 = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
    rt2.block_on(async {
      let root = Context::new();
      let fired = Arc::new(AtomicUsize::new(0));
      let done = Arc::new(Notify::new());
      let (f, d) = (Arc::clone(&fired), Arc::clone(&done));
      let h = timer.after_in(&root, Duration::from_millis(25), async move {
        f.fetch_add(1, Ordering::Relaxed);
        d.notify_one();
      });
      assert!(h.is_active());
      tokio::time::advance(Duration::from_millis(25)).await;
      done.notified().await;
      assert_eq!(fired.load(Ordering::Relaxed), 1);
      assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
      root.fiber().dispose().await.unwrap();
    });
    drop(rt2);
  })
  .join()
  .unwrap();
}

#[tokio::test(start_paused = true)]
async fn burst_cancel_reclaims_shard_slots_and_preserves_aba_safety() {
  let (root, timer) = (Context::new(), TimerService);
  let anchor = schedule_anchor_on_other_shard(&root);
  assert!(anchor.is_active());

  let burst_handles: Vec<_> = (0..512).map(|_| timer.after_in(&root, Duration::from_secs(300), async {})).collect();
  let max_old_id = burst_handles.iter().map(TimerHandle::id).max().unwrap();
  assert_eq!(timer.active_count(), 513);

  for h in &burst_handles {
    h.cancel();
  }
  assert_eq!(timer.active_count(), 1, "anchor must keep scheduler alive");

  // Stale handles from before reclamation must be harmless no-ops.
  assert!(!burst_handles[0].pause());
  assert!(!burst_handles[0].resume());
  assert!(!burst_handles[0].trigger());
  assert_eq!(burst_handles[0].reschedule(TimerSchedule::After(Duration::from_secs(1))), Err(cordis_timer::ScheduleError::UnsupportedReschedule));

  // Subsequent scheduling on the reclaimed shard must work cleanly without ABA collisions.
  let fired = Arc::new(AtomicUsize::new(0));
  let done = Arc::new(Notify::new());
  let mut new_handles = Vec::with_capacity(20);
  for _ in 0..20 {
    let (f, d) = (Arc::clone(&fired), Arc::clone(&done));
    let h = timer.after_in(&root, Duration::from_millis(10), async move {
      if f.fetch_add(1, Ordering::AcqRel) + 1 == 20 {
        d.notify_one();
      }
    });
    assert!(h.id() > max_old_id, "new job ID must be strictly greater than evicted burst IDs");
    new_handles.push(h);
  }

  // Re-cancelling old handles must not disturb the newly allocated slots.
  for old in &burst_handles {
    old.cancel();
  }
  assert!(new_handles.iter().all(TimerHandle::is_active));

  tokio::time::advance(Duration::from_millis(10)).await;
  done.notified().await;
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert_eq!(fired.load(Ordering::Acquire), 20);

  anchor.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn burst_completion_and_fiber_disposal_reclaim_shard_slots() {
  let (root, timer) = (Context::new(), TimerService);
  let anchor = schedule_anchor_on_other_shard(&root);
  assert!(anchor.is_active());

  // 1. Burst completion path (driver_loop -> evict_ids -> evict_slot).
  let burst_n = 512usize;
  let fired = Arc::new(AtomicUsize::new(0));
  let done = Arc::new(Notify::new());
  for _ in 0..burst_n {
    let (f, d) = (Arc::clone(&fired), Arc::clone(&done));
    timer.after_in(&root, Duration::from_millis(10), async move {
      if f.fetch_add(1, Ordering::AcqRel) + 1 == burst_n {
        d.notify_one();
      }
    });
  }
  assert_eq!(timer.active_count(), burst_n + 1);

  tokio::time::advance(Duration::from_millis(10)).await;
  done.notified().await;
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  // Allow the driver task to finish its final pending eviction pass.
  tokio::task::yield_now().await;
  assert_eq!(fired.load(Ordering::Acquire), burst_n);
  assert_eq!(timer.active_count(), 1);

  // 2. Burst fiber disposal path (cancel_fiber -> evict_list_batch).
  let child = make_child_context(&root).await;
  for _ in 0..burst_n {
    let h = timer.after_in(&child, Duration::from_secs(600), async {});
    assert!(h.is_active());
  }
  assert_eq!(timer.active_count(), burst_n + 1);
  child.fiber().dispose().await.unwrap();
  assert_eq!(timer.active_count(), 1);

  // 3. Subsequent repeating timer on the reclaimed shard continues to work cleanly.
  let (rep_runs, rep_done) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
  let (c, n) = (Arc::clone(&rep_runs), Arc::clone(&rep_done));
  let rep = timer.every_in(&root, Duration::from_millis(25), move || {
    let (c, n) = (Arc::clone(&c), Arc::clone(&n));
    async move {
      c.fetch_add(1, Ordering::AcqRel);
      n.notify_one();
    }
  });
  for expected in 1..=2 {
    tokio::time::advance(Duration::from_millis(25)).await;
    rep_done.notified().await;
    assert_eq!(rep_runs.load(Ordering::Acquire), expected);
  }

  rep.cancel();
  anchor.cancel();
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  root.fiber().dispose().await.unwrap();
}

const JOB_SEQ_SHIFT: u32 = 29;
const SHARD_SEQ_BLOCK: u64 = 256;

fn job_seq(h: &TimerHandle) -> u64 {
  h.id() >> JOB_SEQ_SHIFT
}

fn wait_for_grace(dur: Duration) {
  let pair = (std::sync::Mutex::new(false), std::sync::Condvar::new());
  let guard = pair.0.lock().unwrap();
  let _ = pair.1.wait_timeout(guard, dur).unwrap();
}

#[tokio::test]
async fn warm_scheduler_reused_across_1000_zero_to_one_burst_cycles() {
  let (root, timer) = (Context::new(), TimerService);
  let first = timer.after_in(&root, Duration::from_secs(60), async {});
  let mut prev_seq = job_seq(&first);
  first.cancel();
  tokio::task::yield_now().await;

  let mut consecutive_reuses = 0usize;
  for _ in 0..1_000usize {
    let h = timer.after_in(&root, Duration::from_secs(60), async {});
    let seq = job_seq(&h);
    if seq == prev_seq + 1 {
      consecutive_reuses += 1;
    }
    prev_seq = seq;
    h.cancel();
    tokio::task::yield_now().await;
  }

  // A warm shard refills its 256-seq batch at most 4 times in 1,000 cycles, so at least 995 cycles must reuse the exact same shard with seq == prev_seq + 1.
  assert!(consecutive_reuses >= 995, "expected warm scheduler reuse across 1,000 zero-to-one burst cycles (got {consecutive_reuses}/1000 consecutive +1 seq reuses)");
  assert_eq!(timer.active_count(), 0);
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn drain_detaches_idle_scheduler_immediately_without_grace_wait() {
  let (root, timer) = (Context::new(), TimerService);
  let h1 = timer.after_in(&root, Duration::from_secs(60), async {});
  let seq1 = job_seq(&h1);
  h1.cancel();
  tokio::task::yield_now().await;

  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);

  // Immediately after drain, scheduling must allocate a fresh scheduler/shard (new 256-seq block).
  let h2 = timer.after_in(&root, Duration::from_secs(60), async {});
  let seq2 = job_seq(&h2);
  assert!(seq2.saturating_sub(seq1) >= SHARD_SEQ_BLOCK - 1, "drain must detach immediately so next schedule gets a fresh shard (seq1={seq1}, seq2={seq2})");
  h2.cancel();
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn deferred_reclaim_detaches_after_grace_and_preserves_standby() {
  let (root, timer) = (Context::new(), TimerService);

  // 1. Standby must prevent deferred reclamation across the grace window.
  assert!(timer.standby());
  let hs1 = timer.after_in(&root, Duration::from_secs(60), async {});
  let s_seq1 = job_seq(&hs1);
  hs1.cancel();
  tokio::task::yield_now().await;
  wait_for_grace(Duration::from_millis(650));
  assert!(timer.is_standby(), "standby scheduler must not be detached by deferred reclaim");
  let hs2 = timer.after_in(&root, Duration::from_secs(60), async {});
  let s_seq2 = job_seq(&hs2);
  assert!(s_seq2.saturating_sub(s_seq1) < SHARD_SEQ_BLOCK, "standby scheduler must stay warm without reallocation (s_seq1={s_seq1}, s_seq2={s_seq2})");
  hs2.cancel();
  assert!(timer.resume_all());
  tokio::task::yield_now().await;

  // 2. Non-standby idle scheduler stays warm during short gaps and detaches after grace window.
  let h1 = timer.after_in(&root, Duration::from_secs(60), async {});
  let seq1 = job_seq(&h1);
  h1.cancel();
  tokio::task::yield_now().await;

  let h2 = timer.after_in(&root, Duration::from_secs(60), async {});
  let seq2 = job_seq(&h2);
  assert!(seq2.saturating_sub(seq1) < SHARD_SEQ_BLOCK, "scheduler must stay warm across transient idle gap");
  h2.cancel();
  tokio::task::yield_now().await;

  // Wait past up to 2x RECLAIM_GRACE (500ms) to allow single-flight re-arm after h1/h2 bumped activity_gen -> scheduler must detach.
  wait_for_grace(Duration::from_millis(1_150));
  let h3 = timer.after_in(&root, Duration::from_secs(60), async {});
  let seq3 = job_seq(&h3);
  assert!(seq3.saturating_sub(seq2) >= SHARD_SEQ_BLOCK - 1, "idle scheduler must detach after deferred reclaim grace window (seq2={seq2}, seq3={seq3})");
  h3.cancel();

  // 3. Ephemeral runtime dropped without calling drain() shuts down cleanly.
  std::thread::spawn(|| {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
      let ctx = Context::new();
      let h = TimerService.after_in(&ctx, Duration::from_secs(60), async {});
      h.cancel();
      tokio::task::yield_now().await;
      ctx.fiber().dispose().await.unwrap();
    });
    drop(rt);
  })
  .join()
  .unwrap();

  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  root.fiber().dispose().await.unwrap();
}

#[test]
fn concurrent_other_runtime_lookups_unblocked_during_idle_pruning() {
  let timer = TimerService;
  let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let barrier = Arc::new(std::sync::Barrier::new(2));

  // Runtime A continuously schedules, cancels, and drains/prunes all 32 shards.
  let (stop_a, barrier_a) = (Arc::clone(&stop), Arc::clone(&barrier));
  let pruner = std::thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
      let root = Context::new();
      barrier_a.wait();
      let mut prunes = 0usize;
      while !stop_a.load(Ordering::Acquire) {
        let h = timer.after_in(&root, Duration::from_secs(60), async {});
        h.cancel();
        assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
        prunes += 1;
      }
      root.fiber().dispose().await.unwrap();
      prunes
    })
  });

  // Runtime B performs concurrent scheduler lookups and timer ops while Runtime A prunes.
  let (stop_b, barrier_b) = (Arc::clone(&stop), Arc::clone(&barrier));
  let lookup = std::thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    rt.block_on(async {
      let root = Context::new();
      let _anchor = timer.after_in(&root, Duration::from_secs(3600), async {});
      barrier_b.wait();
      for _ in 0..2_000usize {
        assert_eq!(timer.active_count(), 1);
        let h = timer.after_in(&root, Duration::from_secs(60), async {});
        assert!(h.is_active());
        h.cancel();
      }
      stop_b.store(true, Ordering::Release);
      _anchor.cancel();
      assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
      root.fiber().dispose().await.unwrap();
    });
  });

  lookup.join().unwrap();
  let prunes = pruner.join().unwrap();
  assert!(prunes > 0, "pruner runtime must execute idle prunes concurrently");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_scheduling_during_idle_pruning_never_loses_active_timers() {
  let (root, timer) = (Context::new(), TimerService);
  let fired = Arc::new(AtomicUsize::new(0));
  let scheduled = Arc::new(AtomicUsize::new(0));
  let barrier = Arc::new(tokio::sync::Barrier::new(4));

  // 3 workers schedule short-lived timers while 1 worker repeatedly drives idle transitions.
  let mut joins = Vec::new();
  for _ in 0..3 {
    let (ctx, b, f, s) = (root.clone(), Arc::clone(&barrier), Arc::clone(&fired), Arc::clone(&scheduled));
    joins.push(tokio::spawn(async move {
      b.wait().await;
      for _ in 0..200usize {
        let f_inner = Arc::clone(&f);
        let h = timer.after_in(&ctx, Duration::ZERO, async move {
          f_inner.fetch_add(1, Ordering::AcqRel);
        });
        if h.id() != 0 {
          s.fetch_add(1, Ordering::AcqRel);
        }
        tokio::task::yield_now().await;
      }
    }));
  }
  {
    let (ctx, b) = (root.clone(), Arc::clone(&barrier));
    joins.push(tokio::spawn(async move {
      b.wait().await;
      for _ in 0..100usize {
        let h = timer.after_in(&ctx, Duration::from_secs(60), async {});
        h.cancel();
        tokio::task::yield_now().await;
      }
    }));
  }

  for j in joins {
    j.await.unwrap();
  }

  assert!(timer.wait_idle(Some(Duration::from_secs(5))).await);
  let deadline = std::time::Instant::now() + Duration::from_secs(5);
  while fired.load(Ordering::Acquire) < scheduled.load(Ordering::Acquire) {
    assert!(std::time::Instant::now() < deadline, "active timers were lost during concurrent idle pruning (fired={}, scheduled={})", fired.load(Ordering::Acquire), scheduled.load(Ordering::Acquire));
    tokio::task::yield_now().await;
  }
  assert_eq!(fired.load(Ordering::Acquire), scheduled.load(Ordering::Acquire));
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  root.fiber().dispose().await.unwrap();
}
