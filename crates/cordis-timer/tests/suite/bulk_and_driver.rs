use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::Context;
use cordis_timer::{ConflictPolicy, CronSchedule, NamedTimerKind, TimerService};

use crate::common::{DropCounter, advance_ticks, scoped_pair, yield_rounds};

#[tokio::test(start_paused = true)]
async fn bulk_scheduling_and_scope_disposal_drops_all_callbacks_without_firing() {
  const TOTAL_A: usize = 2_000;
  let (provider, caller_a, caller_b, base, scoped_a, scoped_b) = scoped_pair();

  let dropped_a = Arc::new(AtomicUsize::new(0));
  let hits_a = Arc::new(AtomicUsize::new(0));
  let hits_b = Arc::new(AtomicUsize::new(0));
  let sched = CronSchedule::parse("* * * * * *").unwrap();

  for i in 0..TOTAL_A {
    let guard = DropCounter(Arc::clone(&dropped_a));
    let ha = Arc::clone(&hits_a);
    let delay = Duration::from_millis((i % 250) as u64 + 50);
    match i % 6 {
      0 => {
        let _ = scoped_a.timeout_cb(delay, move || {
          let _keep = &guard;
          ha.fetch_add(1, Ordering::SeqCst);
        });
      }
      1 => {
        let _ = scoped_a.interval_cb(delay, move || {
          let _keep = &guard;
          ha.fetch_add(1, Ordering::SeqCst);
        });
      }
      2 => {
        let _ = scoped_a.cron_cb(&sched, move || {
          let _keep = &guard;
          ha.fetch_add(1, Ordering::SeqCst);
        });
      }
      3 => {
        let _ = scoped_a
          .named_timeout_cb(format!("bulk-t-{i}"), delay, ConflictPolicy::Reject, move || {
            let _keep = &guard;
            ha.fetch_add(1, Ordering::SeqCst);
          })
          .unwrap();
      }
      4 => {
        let _ = scoped_a
          .named_interval_cb(format!("bulk-i-{i}"), delay, ConflictPolicy::Reject, move || {
            let _keep = &guard;
            ha.fetch_add(1, Ordering::SeqCst);
          })
          .unwrap();
      }
      _ => {
        let _ = scoped_a
          .named_cron_cb(format!("bulk-c-{i}"), sched.clone(), ConflictPolicy::Reject, move || {
            let _keep = &guard;
            ha.fetch_add(1, Ordering::SeqCst);
          })
          .unwrap();
      }
    }
  }

  let hb = Arc::clone(&hits_b);
  let _b_handle = scoped_b
    .named_interval_cb("survivor-b", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      hb.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();

  // Bulk dispose caller_a: all 2,000 callbacks must be dropped immediately before dispose() returns.
  caller_a.fiber().dispose().await.unwrap();
  assert_eq!(dropped_a.load(Ordering::SeqCst), TOTAL_A);
  let remaining: Vec<String> = base.list_named_timers().into_iter().map(|t| t.name).collect();
  assert_eq!(remaining, vec!["survivor-b"]);

  // Advancing virtual time fires survivor-b and zero timers from caller_a.
  advance_ticks(3, Duration::from_millis(20)).await;
  assert_eq!(hits_a.load(Ordering::SeqCst), 0);
  assert_eq!(hits_b.load(Ordering::SeqCst), 3);

  provider.fiber().dispose().await.unwrap();
  caller_b.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn bulk_scheduling_with_half_cancelled_compacts_heap_and_fires_remaining() {
  const COUNT: usize = 1_000;
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  let fired = Arc::new(AtomicUsize::new(0));
  let cancelled_drops = Arc::new(AtomicUsize::new(0));

  for i in 0..COUNT {
    let f = Arc::clone(&fired);
    let delay = Duration::from_millis((i % 100) as u64 + 1);
    if i % 2 == 0 {
      let guard = DropCounter(Arc::clone(&cancelled_drops));
      let h = timer.timeout_cb(delay, move || {
        let _keep = &guard;
        f.fetch_add(10_000, Ordering::SeqCst);
      });
      h.dispose();
    } else {
      let _h = timer.timeout_cb(delay, move || {
        f.fetch_add(1, Ordering::SeqCst);
      });
    }
  }

  assert_eq!(cancelled_drops.load(Ordering::SeqCst), COUNT / 2);

  tokio::time::advance(Duration::from_millis(120)).await;
  yield_rounds(4).await;
  assert_eq!(fired.load(Ordering::SeqCst), COUNT / 2);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn driver_shuts_down_when_idle_and_restarts_cleanly_on_new_timers() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  // Wave 1: schedule and let all timers finish so driver exits cleanly.
  let wave1 = Arc::new(AtomicUsize::new(0));
  for i in 1..=10u64 {
    let w = Arc::clone(&wave1);
    let _ = timer.timeout_cb(Duration::from_millis(i * 5), move || {
      w.fetch_add(1, Ordering::SeqCst);
    });
  }
  tokio::time::advance(Duration::from_millis(60)).await;
  yield_rounds(4).await;
  assert_eq!(wave1.load(Ordering::SeqCst), 10);

  // Wave 2: schedule timeout, interval, and cron after idle shutdown; driver must restart cleanly.
  let wave2_timeout = Arc::new(AtomicUsize::new(0));
  let wave2_interval = Arc::new(AtomicUsize::new(0));
  let wave2_cron = Arc::new(AtomicUsize::new(0));
  let (wt, wi, wc) = (Arc::clone(&wave2_timeout), Arc::clone(&wave2_interval), Arc::clone(&wave2_cron));

  let _t = timer.timeout_cb(Duration::from_millis(25), move || {
    wt.fetch_add(1, Ordering::SeqCst);
  });
  let ih = timer.interval_cb(Duration::from_millis(50), move || {
    wi.fetch_add(1, Ordering::SeqCst);
  });
  let sched = CronSchedule::parse("* * * * * *").unwrap();
  let ch = timer.cron_cb(&sched, move || {
    wc.fetch_add(1, Ordering::SeqCst);
  });

  advance_ticks(2, Duration::from_millis(50)).await;
  assert_eq!(wave2_timeout.load(Ordering::SeqCst), 1);
  assert_eq!(wave2_interval.load(Ordering::SeqCst), 2);
  ih.dispose();

  tokio::time::advance(Duration::from_secs(1)).await;
  yield_rounds(4).await;
  assert!(wave2_cron.load(Ordering::SeqCst) >= 1);
  ch.dispose();
  yield_rounds(4).await;

  // Wave 3: after cancelling all Wave 2 timers, scheduling again must still work.
  let wave3 = Arc::new(AtomicUsize::new(0));
  let w3 = Arc::clone(&wave3);
  let _ = timer.named_timeout_cb("wave3", Duration::from_millis(10), ConflictPolicy::Reject, move || {
    w3.fetch_add(1, Ordering::SeqCst);
  });
  tokio::time::advance(Duration::from_millis(15)).await;
  yield_rounds(4).await;
  assert_eq!(wave3.load(Ordering::SeqCst), 1);
  assert!(timer.get_named_timer("wave3").is_none());

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cross_scope_named_timer_replacement_isolates_owner_disposal() {
  let (provider, caller_a, caller_b, base, scoped_a, scoped_b) = scoped_pair();

  let dropped_a = Arc::new(AtomicUsize::new(0));
  let hits_a = Arc::new(AtomicUsize::new(0));
  let hits_b = Arc::new(AtomicUsize::new(0));

  let guard_a = DropCounter(Arc::clone(&dropped_a));
  let ha = Arc::clone(&hits_a);
  let old_handle = scoped_a
    .named_interval_cb("shared", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      let _keep = &guard_a;
      ha.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();

  // scoped_b replaces caller_a's named timer; caller_a's callback is dropped immediately.
  let hb = Arc::clone(&hits_b);
  let _new_handle = scoped_b
    .named_interval_cb("shared", Duration::from_millis(30), ConflictPolicy::Replace, move || {
      hb.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
  assert_eq!(dropped_a.load(Ordering::SeqCst), 1);
  assert_eq!(base.get_named_timer("shared").unwrap().kind, NamedTimerKind::Interval { delay_ms: 30 });

  // Stale handle from caller_a must not affect caller_b's replacement.
  old_handle.dispose();
  assert!(base.get_named_timer("shared").is_some());

  // Disposing caller_a must not cancel caller_b's replacement.
  caller_a.fiber().dispose().await.unwrap();
  advance_ticks(2, Duration::from_millis(30)).await;
  assert_eq!(hits_a.load(Ordering::SeqCst), 0);
  assert_eq!(hits_b.load(Ordering::SeqCst), 2);

  // Disposing caller_b cancels and removes "shared".
  caller_b.fiber().dispose().await.unwrap();
  assert!(base.get_named_timer("shared").is_none());
  advance_ticks(2, Duration::from_millis(30)).await;
  assert_eq!(hits_b.load(Ordering::SeqCst), 2);

  provider.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn reentrant_named_replacement_and_drop_callback_scheduling_do_not_deadlock() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  // 1. Named interval replaces itself from inside its own callback.
  let gen1_hits = Arc::new(AtomicUsize::new(0));
  let gen2_hits = Arc::new(AtomicUsize::new(0));
  let (g1, g2, t_cb) = (Arc::clone(&gen1_hits), Arc::clone(&gen2_hits), timer.clone());

  let _h = timer
    .named_interval_cb("self-replace", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      g1.fetch_add(1, Ordering::SeqCst);
      let g2_inner = Arc::clone(&g2);
      let _ = t_cb.named_interval_cb("self-replace", Duration::from_millis(20), ConflictPolicy::Replace, move || {
        g2_inner.fetch_add(1, Ordering::SeqCst);
      });
    })
    .unwrap();

  advance_ticks(3, Duration::from_millis(20)).await;
  assert_eq!(gen1_hits.load(Ordering::SeqCst), 1);
  assert_eq!(gen2_hits.load(Ordering::SeqCst), 2);

  // 2. Dropping a cancelled callback re-entrantly schedules a new timer without deadlocking.
  struct ScheduleOnDrop {
    timer: TimerService,
    hits: Arc<AtomicUsize>,
  }
  impl Drop for ScheduleOnDrop {
    fn drop(&mut self) {
      let hits = Arc::clone(&self.hits);
      let _ = self.timer.timeout_cb(Duration::from_millis(10), move || {
        hits.fetch_add(1, Ordering::SeqCst);
      });
    }
  }

  let drop_scheduled_hits = Arc::new(AtomicUsize::new(0));
  let guard = ScheduleOnDrop { timer: timer.clone(), hits: Arc::clone(&drop_scheduled_hits) };
  let cancel_me = timer.timeout_cb(Duration::from_secs(60), move || {
    let _keep = guard;
  });
  cancel_me.dispose();

  tokio::time::advance(Duration::from_millis(15)).await;
  yield_rounds(4).await;
  assert_eq!(drop_scheduled_hits.load(Ordering::SeqCst), 1);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn overrunning_interval_does_not_starve_current_thread_dispose() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  let hits = Arc::new(AtomicUsize::new(0));
  let ticked = Arc::new(tokio::sync::Notify::new());
  let (h_ref, t_ref) = (Arc::clone(&hits), Arc::clone(&ticked));

  let handle = timer.interval_cb(Duration::from_millis(1), move || {
    std::thread::sleep(Duration::from_millis(2));
    if h_ref.fetch_add(1, Ordering::SeqCst) == 1 {
      t_ref.notify_one();
    }
  });

  tokio::time::timeout(Duration::from_secs(2), ticked.notified()).await.expect("overrunning interval must yield to current_thread tasks");
  handle.dispose();
  let after_dispose = hits.load(Ordering::SeqCst);
  assert!(after_dispose >= 2);

  tokio::time::sleep(Duration::from_millis(15)).await;
  assert_eq!(hits.load(Ordering::SeqCst), after_dispose);

  root.fiber().dispose().await.unwrap();
}

#[test]
fn schedule_panic_outside_tokio_runtime_does_not_wedge_driver() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  let panic_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let _ = timer.timeout_cb(Duration::from_millis(10), || {});
  }));
  assert!(panic_result.is_err(), "scheduling outside a Tokio runtime should panic");

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  rt.block_on(async {
    let fired = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(tokio::sync::Notify::new());
    let (f_ref, d_ref) = (Arc::clone(&fired), Arc::clone(&done));

    let _h = timer.timeout_cb(Duration::from_millis(5), move || {
      f_ref.fetch_add(1, Ordering::SeqCst);
      d_ref.notify_one();
    });

    tokio::time::timeout(Duration::from_secs(2), done.notified()).await.expect("subsequent timer inside Tokio runtime must still fire");
    assert_eq!(fired.load(Ordering::SeqCst), 1);

    root.fiber().dispose().await.unwrap();
  });
}
