#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::{Context, EffectOutput, Inject};
use cordis_timer::{DrainOutcome, TimerHandle, TimerSchedule, TimerService};
use tokio::sync::Notify;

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
    assert!(!timer.__test_cached_scheduler_alive());

    let rt1 = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
    rt1.block_on(async {
      let root = Context::new();
      let h = timer.after_in(&root, Duration::from_secs(60), async {});
      assert!(h.is_active());
      assert!(timer.__test_cached_scheduler_alive(), "TLS cache should point to active scheduler");
      h.cancel();
      assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
      root.fiber().dispose().await.unwrap();
    });
    drop(rt1);

    assert!(!timer.__test_cached_scheduler_alive(), "disposed scheduler must be dropped immediately without being retained by CACHED_SCHED TLS");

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
      assert!(timer.__test_cached_scheduler_alive());
      tokio::time::advance(Duration::from_millis(25)).await;
      done.notified().await;
      assert_eq!(fired.load(Ordering::Relaxed), 1);
      assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
      root.fiber().dispose().await.unwrap();
    });
    drop(rt2);

    assert!(!timer.__test_cached_scheduler_alive());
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
  assert!(timer.__test_max_shard_slots_capacity() >= 512, "expected burst shard slots capacity >= 512, got {}", timer.__test_max_shard_slots_capacity());

  for h in &burst_handles {
    h.cancel();
  }
  assert_eq!(timer.active_count(), 1, "anchor must keep scheduler alive");
  assert!(timer.__test_max_shard_slots_capacity() <= 64, "empty shard slots should shrink to <= 64 after burst cancel, got {}", timer.__test_max_shard_slots_capacity());

  // Stale handles from before reclamation must be harmless no-ops.
  assert!(!burst_handles[0].pause());
  assert!(!burst_handles[0].resume());
  assert!(!burst_handles[0].trigger());
  assert!(burst_handles[0].reschedule(TimerSchedule::After(Duration::from_secs(1))).is_err());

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
  assert!(timer.__test_max_shard_slots_capacity() >= burst_n);

  tokio::time::advance(Duration::from_millis(10)).await;
  done.notified().await;
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  // Allow the driver task to finish its final pending eviction pass.
  tokio::task::yield_now().await;
  assert_eq!(fired.load(Ordering::Acquire), burst_n);
  assert_eq!(timer.active_count(), 1);
  assert!(timer.__test_max_shard_slots_capacity() <= 64, "empty shard slots should shrink to <= 64 after burst completion, got {}", timer.__test_max_shard_slots_capacity());

  // 2. Burst fiber disposal path (cancel_fiber -> evict_list_batch).
  let child = make_child_context(&root).await;
  for _ in 0..burst_n {
    let h = timer.after_in(&child, Duration::from_secs(600), async {});
    assert!(h.is_active());
  }
  assert!(timer.__test_max_shard_slots_capacity() >= burst_n);
  child.fiber().dispose().await.unwrap();
  assert_eq!(timer.active_count(), 1);
  assert!(timer.__test_max_shard_slots_capacity() <= 64, "empty shard slots should shrink to <= 64 after fiber disposal, got {}", timer.__test_max_shard_slots_capacity());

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
