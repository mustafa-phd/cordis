#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

use cordis_core::Context;
use cordis_timer::{__reclaim_test, DrainOutcome, TimerHandle, TimerService};

const JOB_SEQ_SHIFT: u32 = 29;
const SHARD_SEQ_BLOCK: u64 = 256;

static RECLAIM_TEST_LOCK: Mutex<()> = Mutex::new(());

struct ReclaimTestGuard {
  _lock: MutexGuard<'static, ()>,
}

impl ReclaimTestGuard {
  fn acquire() -> Self {
    let lock = RECLAIM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    __reclaim_test::disable_virtual_clock();
    __reclaim_test::set_spawn_disabled(false);
    __reclaim_test::stop_worker();
    Self { _lock: lock }
  }
}

impl Drop for ReclaimTestGuard {
  fn drop(&mut self) {
    __reclaim_test::disable_virtual_clock();
    __reclaim_test::set_spawn_disabled(false);
    __reclaim_test::stop_worker();
  }
}

fn job_seq(h: &TimerHandle) -> u64 {
  h.id() >> JOB_SEQ_SHIFT
}

fn wait_until_cond(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
  let deadline = std::time::Instant::now() + timeout;
  let pair = (Mutex::new(false), Condvar::new());
  while !cond() {
    let now = std::time::Instant::now();
    if now >= deadline {
      return false;
    }
    let step = (deadline - now).min(Duration::from_millis(10));
    let guard = pair.0.lock().unwrap();
    let _ = pair.1.wait_timeout(guard, step).unwrap();
  }
  true
}

#[test]
fn reclaim_falls_back_inline_when_worker_spawn_unavailable_and_recovers() {
  let _guard = ReclaimTestGuard::acquire();
  __reclaim_test::enable_virtual_clock();
  __reclaim_test::set_spawn_disabled(true);
  assert!(!__reclaim_test::is_worker_live());
  assert_eq!(__reclaim_test::pending_len(), 0);

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  rt.block_on(async {
    let (root, timer) = (Context::new(), TimerService);

    // Repeated idle transitions with spawn disabled must reclaim inline and never leak entries.
    let mut prev_seq = 0u64;
    for cycle in 0..16usize {
      let h = timer.after_in(&root, Duration::from_secs(60), async {});
      let seq = job_seq(&h);
      if cycle > 0 {
        assert!(seq.saturating_sub(prev_seq) >= SHARD_SEQ_BLOCK - 1, "cycle {cycle}: inline fallback must detach idle scheduler immediately (prev_seq={prev_seq}, seq={seq})");
      }
      prev_seq = seq;
      h.cancel();
      tokio::task::yield_now().await;
      assert!(!__reclaim_test::is_worker_live());
      assert_eq!(__reclaim_test::pending_len(), 0, "cycle {cycle}: pending queue must remain empty when worker cannot spawn");
    }

    // Re-enable worker spawning: reclaimer must NOT be wedged and must resume deferred grace reclamation.
    __reclaim_test::set_spawn_disabled(false);
    let h1 = timer.after_in(&root, Duration::from_secs(60), async {});
    let seq1 = job_seq(&h1);
    h1.cancel();
    tokio::task::yield_now().await;
    assert!(__reclaim_test::is_worker_live(), "reclaimer worker must start once spawning is available again");

    // Within grace window, scheduler stays warm.
    let h2 = timer.after_in(&root, Duration::from_secs(60), async {});
    let seq2 = job_seq(&h2);
    assert!(seq2.saturating_sub(seq1) < SHARD_SEQ_BLOCK, "recovered deferred reclaimer must keep scheduler warm during grace window");
    h2.cancel();
    tokio::task::yield_now().await;

    // After grace window, background worker detaches the idle scheduler and drains the queue.
    assert!(
      wait_until_cond(Duration::from_secs(3), || {
        if __reclaim_test::pending_len() == 0 {
          return true;
        }
        __reclaim_test::advance_virtual_clock(Duration::from_millis(600));
        false
      }),
      "deferred reclaimer must drain pending entries after grace window"
    );
    let h3 = timer.after_in(&root, Duration::from_secs(60), async {});
    let seq3 = job_seq(&h3);
    assert!(seq3.saturating_sub(seq2) >= SHARD_SEQ_BLOCK - 1, "idle scheduler must detach after grace window (seq2={seq2}, seq3={seq3})");
    h3.cancel();

    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    root.fiber().dispose().await.unwrap();
  });
}

#[test]
fn reclaim_worker_exit_drains_pending_entries_inline_and_respawns() {
  let _guard = ReclaimTestGuard::acquire();
  let timer = TimerService;

  let mut runtimes: Vec<(tokio::runtime::Runtime, Context, u64)> = (0..8)
    .map(|_| {
      let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
      let (root, seq) = rt.block_on(async {
        let root = Context::new();
        let h = timer.after_in(&root, Duration::from_secs(60), async {});
        let seq = job_seq(&h);
        h.cancel();
        tokio::task::yield_now().await;
        (root, seq)
      });
      (rt, root, seq)
    })
    .collect();

  assert!(__reclaim_test::is_worker_live(), "reclaimer worker must be live");
  assert!(__reclaim_test::pending_len() >= 8, "expected at least 8 queued entries, got {}", __reclaim_test::pending_len());

  // Stop the worker while entries are queued -> exit guard must drain and reclaim inline with zero leak.
  __reclaim_test::stop_worker();
  assert!(!__reclaim_test::is_worker_live());
  assert_eq!(__reclaim_test::pending_len(), 0, "worker exit must drain all pending entries inline");

  // All 8 idle runtimes must have been detached inline by the exit guard.
  for (idx, (rt, root, prev_seq)) in runtimes.iter_mut().enumerate() {
    rt.block_on(async {
      let h = timer.after_in(root, Duration::from_secs(60), async {});
      let seq = job_seq(&h);
      assert!(seq.saturating_sub(*prev_seq) >= SHARD_SEQ_BLOCK - 1, "runtime {idx}: worker exit must reclaim idle scheduler inline (prev_seq={prev_seq}, seq={seq})");
      *prev_seq = seq;
      h.cancel();
      tokio::task::yield_now().await;
    });
  }

  // Subsequent idle transitions must respawn a fresh live worker cleanly.
  assert!(__reclaim_test::is_worker_live(), "reclaimer worker must respawn after previous exit");

  for (rt, root, _) in runtimes {
    rt.block_on(async {
      assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
      root.fiber().dispose().await.unwrap();
    });
  }
}

#[test]
fn reclaim_heap_orders_earliest_ready_entries_first() {
  let _guard = ReclaimTestGuard::acquire();
  __reclaim_test::enable_virtual_clock();
  let timer = TimerService;

  let make_wave = |count: usize| -> Vec<(tokio::runtime::Runtime, Context, u64)> {
    (0..count)
      .map(|_| {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (root, seq) = rt.block_on(async {
          let root = Context::new();
          let h = timer.after_in(&root, Duration::from_secs(60), async {});
          let seq = job_seq(&h);
          h.cancel();
          tokio::task::yield_now().await;
          (root, seq)
        });
        (rt, root, seq)
      })
      .collect()
  };

  // Wave A goes idle at t0 (deadline t0 + 500ms).
  let wave_a = make_wave(12);
  __reclaim_test::advance_virtual_clock(Duration::from_millis(250));
  // Wave B goes idle at t0 + 250ms (deadline t0 + 750ms).
  let wave_b = make_wave(12);

  // Advance to t0 + 580ms: Wave A's deadlines are due, Wave B's deadlines are still in the future.
  __reclaim_test::advance_virtual_clock(Duration::from_millis(330));
  assert!(wait_until_cond(Duration::from_secs(3), || __reclaim_test::pending_len() == 12), "wave A entries must be reclaimed while wave B remains pending");

  for (idx, (rt, root, seq_before)) in wave_a.iter().enumerate() {
    rt.block_on(async {
      let h = timer.after_in(root, Duration::from_secs(60), async {});
      let seq_after = job_seq(&h);
      assert!(seq_after.saturating_sub(*seq_before) >= SHARD_SEQ_BLOCK - 1, "wave A runtime {idx} must be reclaimed first (before={seq_before}, after={seq_after})");
      h.cancel();
      assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    });
  }

  for (idx, (rt, root, seq_before)) in wave_b.iter().enumerate() {
    rt.block_on(async {
      let h = timer.after_in(root, Duration::from_secs(60), async {});
      let seq_after = job_seq(&h);
      assert!(seq_after.saturating_sub(*seq_before) < SHARD_SEQ_BLOCK, "wave B runtime {idx} must still be warm before its deadline (before={seq_before}, after={seq_after})");
      h.cancel();
      tokio::task::yield_now().await;
    });
  }

  // Advance past Wave B's original deadline and its re-armed grace window (500ms) to drain cleanly to 0 pending entries.
  assert!(
    wait_until_cond(Duration::from_secs(3), || {
      if __reclaim_test::pending_len() == 0 {
        return true;
      }
      __reclaim_test::advance_virtual_clock(Duration::from_millis(600));
      false
    }),
    "wave B entries must drain cleanly after grace window"
  );

  for (rt, root, _) in wave_a.into_iter().chain(wave_b) {
    rt.block_on(async {
      let _ = timer.drain(Some(Duration::from_secs(1))).await;
      root.fiber().dispose().await.unwrap();
    });
  }
}

#[test]
fn deferred_reclaim_detaches_after_grace_and_preserves_standby() {
  let _guard = ReclaimTestGuard::acquire();
  __reclaim_test::enable_virtual_clock();

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  rt.block_on(async {
    let (root, timer) = (Context::new(), TimerService);

    // 1. Standby must prevent deferred reclamation across the grace window.
    assert!(timer.standby());
    let hs1 = timer.after_in(&root, Duration::from_secs(60), async {});
    let s_seq1 = job_seq(&hs1);
    hs1.cancel();
    tokio::task::yield_now().await;
    __reclaim_test::advance_virtual_clock(Duration::from_millis(650));
    assert!(wait_until_cond(Duration::from_secs(3), || __reclaim_test::pending_len() == 0), "standby grace entry must drain without detaching");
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

    // Advance virtual clock past up to 2x RECLAIM_GRACE (500ms) to allow single-flight re-arm -> scheduler must detach.
    assert!(
      wait_until_cond(Duration::from_secs(3), || {
        if __reclaim_test::pending_len() == 0 {
          return true;
        }
        __reclaim_test::advance_virtual_clock(Duration::from_millis(600));
        false
      }),
      "idle scheduler must drain pending reclaim entries after grace window"
    );
    let h3 = timer.after_in(&root, Duration::from_secs(60), async {});
    let seq3 = job_seq(&h3);
    assert!(
      (seq3 - 1) / SHARD_SEQ_BLOCK > (seq2 - 1) / SHARD_SEQ_BLOCK && seq3.saturating_sub(s_seq1) >= SHARD_SEQ_BLOCK,
      "idle scheduler must detach after deferred reclaim grace window (s_seq1={s_seq1}, seq2={seq2}, seq3={seq3})"
    );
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
  });
}
