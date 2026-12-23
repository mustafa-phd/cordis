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
  assert!(scoped_a.list_named_timers().is_empty());
  assert!(base.list_named_timers().is_empty());
  let remaining: Vec<String> = scoped_b.list_named_timers().into_iter().map(|t| t.name).collect();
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

  // scoped_b registers the same name in its own isolated scope; caller_a's timer is untouched.
  let hb = Arc::clone(&hits_b);
  let _new_handle = scoped_b
    .named_interval_cb("shared", Duration::from_millis(30), ConflictPolicy::Replace, move || {
      hb.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
  assert_eq!(dropped_a.load(Ordering::SeqCst), 0);
  assert_eq!(scoped_a.get_named_timer("shared").unwrap().kind, NamedTimerKind::Interval { delay_ms: 20 });
  assert_eq!(scoped_b.get_named_timer("shared").unwrap().kind, NamedTimerKind::Interval { delay_ms: 30 });
  assert!(base.get_named_timer("shared").is_none());

  // Disposing caller_a's handle only removes caller_a's timer and does not affect caller_b.
  old_handle.dispose();
  assert_eq!(dropped_a.load(Ordering::SeqCst), 1);
  assert!(scoped_a.get_named_timer("shared").is_none());
  assert!(scoped_b.get_named_timer("shared").is_some());

  // Disposing caller_a must not cancel caller_b's timer.
  caller_a.fiber().dispose().await.unwrap();
  advance_ticks(2, Duration::from_millis(30)).await;
  assert_eq!(hits_a.load(Ordering::SeqCst), 0);
  assert_eq!(hits_b.load(Ordering::SeqCst), 2);

  // Disposing caller_b cancels and removes its "shared".
  caller_b.fiber().dispose().await.unwrap();
  assert!(scoped_b.get_named_timer("shared").is_none());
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

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn slow_callback_in_scope_a_does_not_delay_timers_in_scope_b() {
  use std::sync::atomic::AtomicBool;
  use std::sync::mpsc;
  use tokio::sync::{Notify, oneshot};

  let (provider, caller_a, caller_b, _base, scoped_a, scoped_b) = scoped_pair();

  let (a_entered_tx, a_entered_rx) = oneshot::channel::<()>();
  let (a_release_tx, a_release_rx) = mpsc::sync_channel::<()>(1);
  let a_done = Arc::new(AtomicBool::new(false));
  let a_finished = Arc::new(Notify::new());
  let (ad, af) = (Arc::clone(&a_done), Arc::clone(&a_finished));

  let _a = scoped_a.timeout_cb(Duration::from_millis(1), move || {
    let _ = a_entered_tx.send(());
    let _ = a_release_rx.recv();
    ad.store(true, Ordering::SeqCst);
    af.notify_one();
  });

  tokio::time::timeout(Duration::from_secs(5), a_entered_rx).await.expect("scope A callback must enter").unwrap();

  let b_hits = Arc::new(AtomicUsize::new(0));
  let b_done = Arc::new(Notify::new());
  for _ in 0..3 {
    let (bh, bd) = (Arc::clone(&b_hits), Arc::clone(&b_done));
    let _b = scoped_b.timeout_cb(Duration::from_millis(1), move || {
      if bh.fetch_add(1, Ordering::SeqCst) + 1 == 3 {
        bd.notify_one();
      }
    });
  }

  tokio::time::timeout(Duration::from_secs(2), b_done.notified()).await.expect("scope B timers must not be delayed by blocked scope A callback");
  assert_eq!(b_hits.load(Ordering::SeqCst), 3);
  assert!(!a_done.load(Ordering::SeqCst), "scope A callback must still be blocked while scope B completes");

  a_release_tx.send(()).unwrap();
  tokio::time::timeout(Duration::from_secs(2), a_finished.notified()).await.expect("scope A callback must finish once released");
  assert!(a_done.load(Ordering::SeqCst));

  caller_a.fiber().dispose().await.unwrap();
  caller_b.fiber().dispose().await.unwrap();
  provider.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dispose_scope_waits_for_all_concurrent_in_flight_callbacks_of_its_scope() {
  use std::sync::Mutex;
  use std::sync::atomic::AtomicBool;
  use std::sync::mpsc;
  use tokio::sync::{Notify, oneshot};

  let (provider, caller_a, caller_b, _base, scoped_a, scoped_b) = scoped_pair();

  let (entered1_tx, entered1_rx) = oneshot::channel::<()>();
  let (release1_tx, release1_rx) = mpsc::sync_channel::<()>(1);
  let done1 = Arc::new(AtomicBool::new(false));
  let finished1 = Arc::new(Notify::new());
  let (d1, f1) = (Arc::clone(&done1), Arc::clone(&finished1));

  let _h1 = scoped_a.timeout_cb(Duration::from_millis(1), move || {
    let _ = entered1_tx.send(());
    let _ = release1_rx.recv();
    d1.store(true, Ordering::SeqCst);
    f1.notify_one();
  });
  tokio::time::timeout(Duration::from_secs(5), entered1_rx).await.expect("first scope A callback must start").unwrap();

  let (entered2_tx, entered2_rx) = oneshot::channel::<()>();
  let (release2_tx, release2_rx) = mpsc::sync_channel::<()>(1);
  let entered2_tx = Mutex::new(Some(entered2_tx));
  let release2_rx = Mutex::new(Some(release2_rx));
  let cb2_ticks = Arc::new(AtomicUsize::new(0));
  let done2 = Arc::new(AtomicBool::new(false));
  let (t2, d2) = (Arc::clone(&cb2_ticks), Arc::clone(&done2));

  let _h2 = scoped_a.interval_cb(Duration::from_millis(1), move || {
    if t2.fetch_add(1, Ordering::SeqCst) == 0 {
      if let Some(tx) = entered2_tx.lock().unwrap().take() {
        let _ = tx.send(());
      }
      if let Some(rx) = release2_rx.lock().unwrap().take() {
        let _ = rx.recv();
      }
    }
    d2.store(true, Ordering::SeqCst);
  });
  tokio::time::timeout(Duration::from_secs(5), entered2_rx).await.expect("second scope A callback must start").unwrap();

  let dispose_done = Arc::new(AtomicBool::new(false));
  let (dd, ca) = (Arc::clone(&dispose_done), caller_a.clone());
  let dispose_handle = tokio::spawn(async move {
    ca.fiber().dispose().await.unwrap();
    dd.store(true, Ordering::SeqCst);
  });

  while !scoped_a.is_disposed() {
    tokio::task::yield_now().await;
  }
  yield_rounds(8).await;
  assert!(!dispose_done.load(Ordering::SeqCst), "dispose_scope must wait while both callbacks are in-flight");

  // Releasing only the first callback must keep dispose_scope pending until the second finishes too.
  release1_tx.send(()).unwrap();
  tokio::time::timeout(Duration::from_secs(2), finished1.notified()).await.expect("first callback must finish");
  yield_rounds(8).await;
  assert!(done1.load(Ordering::SeqCst));
  assert!(!done2.load(Ordering::SeqCst));
  assert!(!dispose_done.load(Ordering::SeqCst), "dispose_scope must still wait for the second in-flight callback");
  assert!(!dispose_handle.is_finished());

  // Unrelated scope B continues firing normally while scope A is draining disposal.
  let b_done = Arc::new(Notify::new());
  let bd = Arc::clone(&b_done);
  let _hb = scoped_b.timeout_cb(Duration::from_millis(1), move || {
    bd.notify_one();
  });
  tokio::time::timeout(Duration::from_secs(2), b_done.notified()).await.expect("scope B must keep firing while scope A drains");

  // Releasing the second callback allows dispose_scope to complete.
  release2_tx.send(()).unwrap();
  tokio::time::timeout(Duration::from_secs(5), dispose_handle).await.expect("dispose_scope must complete once all in-flight callbacks finish").unwrap();
  assert!(done2.load(Ordering::SeqCst));
  assert!(dispose_done.load(Ordering::SeqCst));
  assert_eq!(cb2_ticks.load(Ordering::SeqCst), 1);

  caller_b.fiber().dispose().await.unwrap();
  provider.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panicking_callbacks_release_in_flight_counts_without_wedging_disposal_or_timers() {
  use tokio::sync::Notify;

  struct PanicOnDrop;
  impl Drop for PanicOnDrop {
    fn drop(&mut self) {
      panic!("intentional drop panic");
    }
  }

  let (provider, caller_a, caller_b, _base, scoped_a, scoped_b) = scoped_pair();

  let panics_entered = Arc::new(AtomicUsize::new(0));
  let (p1, p2, p3) = (Arc::clone(&panics_entered), Arc::clone(&panics_entered), Arc::clone(&panics_entered));

  let _p_anon = scoped_a.timeout_cb(Duration::from_millis(1), move || {
    p1.fetch_add(1, Ordering::SeqCst);
    panic!("intentional anonymous timeout panic");
  });
  let _p_named = scoped_a
    .named_timeout_cb("panic-once", Duration::from_millis(1), ConflictPolicy::Reject, move || {
      p2.fetch_add(1, Ordering::SeqCst);
      panic!("intentional named timeout panic");
    })
    .unwrap();
  let panic_drop = PanicOnDrop;
  let _p_repeat = scoped_a
    .named_interval_cb("panic-repeat", Duration::from_millis(1), ConflictPolicy::Reject, move || {
      let _keep = &panic_drop;
      p3.fetch_add(1, Ordering::SeqCst);
      panic!("intentional named interval panic");
    })
    .unwrap();

  let a_after = Arc::new(Notify::new());
  let aa = Arc::clone(&a_after);
  let _ok_a = scoped_a.timeout_cb(Duration::from_millis(10), move || {
    aa.notify_one();
  });
  tokio::time::timeout(Duration::from_secs(2), a_after.notified()).await.expect("subsequent timer in scope A must still fire after panics");
  assert_eq!(panics_entered.load(Ordering::SeqCst), 3, "all three panicking callbacks must have executed");

  tokio::time::timeout(Duration::from_secs(2), caller_a.fiber().dispose()).await.expect("disposing scope A must not wedge after panicking callbacks").unwrap();

  let b_after = Arc::new(Notify::new());
  let ba = Arc::clone(&b_after);
  let _ok_b = scoped_b.timeout_cb(Duration::from_millis(1), move || {
    ba.notify_one();
  });
  tokio::time::timeout(Duration::from_secs(2), b_after.notified()).await.expect("scope B timers must keep firing after scope A panics and disposal");

  caller_b.fiber().dispose().await.unwrap();
  provider.fiber().dispose().await.unwrap();
}
