use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::{Context, Scoped};
use cordis_timer::{ConflictPolicy, CronSchedule, NamedTimerError, NamedTimerKind, TimerService};
use tokio::sync::Notify;

use crate::common::{DropCounter, advance_ticks, yield_rounds};

#[tokio::test(start_paused = true)]
async fn timeout_cb_interval_cb_and_cron_cb_respect_dispose() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  // timeout_cb fires once
  let hits = Arc::new(AtomicUsize::new(0));
  let h_hits = Arc::clone(&hits);
  let _cb = timer.timeout_cb(Duration::from_millis(30), move || {
    h_hits.fetch_add(1, Ordering::SeqCst);
  });
  tokio::time::advance(Duration::from_millis(30)).await;
  tokio::task::yield_now().await;
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  // disposed timeout_cb does not fire
  let cancelled_hits = Arc::new(AtomicUsize::new(0));
  let c_hits = Arc::clone(&cancelled_hits);
  let h = timer.timeout_cb(Duration::from_millis(20), move || {
    c_hits.fetch_add(1, Ordering::SeqCst);
  });
  h.dispose();
  tokio::time::advance(Duration::from_millis(30)).await;
  tokio::task::yield_now().await;
  assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);

  // interval_cb ticks until disposed
  let ticks = Arc::new(AtomicUsize::new(0));
  let t_ref = Arc::clone(&ticks);
  let ih = timer.interval_cb(Duration::from_millis(25), move || {
    t_ref.fetch_add(1, Ordering::SeqCst);
  });
  advance_ticks(2, Duration::from_millis(25)).await;
  assert_eq!(ticks.load(Ordering::SeqCst), 2);
  ih.dispose();
  advance_ticks(2, Duration::from_millis(25)).await;
  assert_eq!(ticks.load(Ordering::SeqCst), 2);

  // cron_cb ticks every second until disposed
  let cron_hits = Arc::new(AtomicUsize::new(0));
  let ch_ref = Arc::clone(&cron_hits);
  let sched = CronSchedule::parse("* * * * * *").unwrap();
  let ch = timer.cron_cb(&sched, move || {
    ch_ref.fetch_add(1, Ordering::SeqCst);
  });
  tokio::time::advance(Duration::from_secs(2)).await;
  tokio::task::yield_now().await;
  assert!(cron_hits.load(Ordering::SeqCst) >= 1);
  let before = cron_hits.load(Ordering::SeqCst);
  ch.dispose();
  tokio::time::advance(Duration::from_secs(3)).await;
  tokio::task::yield_now().await;
  assert_eq!(cron_hits.load(Ordering::SeqCst), before);

  // disposing fiber marks service disposed and prevents future timers
  let after_dispose = Arc::new(AtomicUsize::new(0));
  let ad = Arc::clone(&after_dispose);
  root.fiber().dispose().await.unwrap();
  assert!(timer.is_disposed());
  let _noop = timer.timeout_cb(Duration::from_millis(10), move || {
    ad.fetch_add(1, Ordering::SeqCst);
  });
  tokio::time::advance(Duration::from_millis(20)).await;
  tokio::task::yield_now().await;
  assert_eq!(after_dispose.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn named_timer_registry_crud_conflict_pause_and_metrics() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  assert_eq!(timer.named_timeout_cb("", Duration::from_millis(10), ConflictPolicy::Reject, || {}).err(), Some(NamedTimerError::EmptyName));

  // Named interval with metrics and pause/resume
  let runs = Arc::new(AtomicUsize::new(0));
  let r_ref = Arc::clone(&runs);
  let h1 = timer
    .named_interval_cb("job", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      r_ref.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();

  let initial = timer.get_named_timer("job").unwrap();
  assert_eq!(initial.name, "job");
  assert_eq!(initial.kind, NamedTimerKind::Interval { delay_ms: 20 });
  assert!(initial.next_run_utc_ms.is_some());
  assert!(!initial.paused);
  assert_eq!(initial.run_count, 0);
  assert_eq!(initial.skipped_count, 0);
  assert!(!initial.running);

  // Reject conflict
  assert_eq!(timer.named_interval_cb("job", Duration::from_millis(20), ConflictPolicy::Reject, || {}).err(), Some(NamedTimerError::AlreadyExists("job".into())));

  // Advance and check metrics
  advance_ticks(2, Duration::from_millis(20)).await;
  assert_eq!(runs.load(Ordering::SeqCst), 2);
  let info = timer.get_named_timer("job").unwrap();
  assert_eq!(info.run_count, 2);
  assert_eq!(info.skipped_count, 0);
  assert!(!info.running);
  assert!(info.last_run_utc_ms.is_some());

  // Pause stops ticks, resume restarts them
  assert!(timer.pause_named_timer("job"));
  assert!(timer.get_named_timer("job").unwrap().paused);
  advance_ticks(3, Duration::from_millis(20)).await;
  assert_eq!(runs.load(Ordering::SeqCst), 2);

  assert!(timer.resume_named_timer("job"));
  assert!(!timer.get_named_timer("job").unwrap().paused);
  advance_ticks(1, Duration::from_millis(20)).await;
  assert_eq!(runs.load(Ordering::SeqCst), 3);

  // Unknown timer pause/resume returns false
  assert!(!timer.pause_named_timer("missing"));
  assert!(!timer.resume_named_timer("missing"));

  h1.dispose();
  assert!(timer.get_named_timer("job").is_none());

  // Replace policy & named timeout auto-removal
  let fired = Arc::new(AtomicUsize::new(0));
  let f1 = Arc::clone(&fired);
  let _old = timer
    .named_timeout_cb("once", Duration::from_millis(50), ConflictPolicy::Replace, move || {
      f1.fetch_add(10, Ordering::SeqCst);
    })
    .unwrap();
  let f2 = Arc::clone(&fired);
  let _new = timer
    .named_timeout_cb("once", Duration::from_millis(20), ConflictPolicy::Replace, move || {
      f2.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
  assert!(timer.get_named_timer("once").is_some());
  tokio::time::advance(Duration::from_millis(60)).await;
  tokio::task::yield_now().await;
  assert_eq!(fired.load(Ordering::SeqCst), 1);
  assert!(timer.get_named_timer("once").is_none());

  // Named cron registration + handle dispose
  let sched = CronSchedule::parse("*/5 * * * * *").unwrap();
  let cron_h = timer.named_cron_cb("cron-job", sched, ConflictPolicy::Reject, || {}).unwrap();
  assert!(matches!(timer.get_named_timer("cron-job").unwrap().kind, NamedTimerKind::Cron { .. }));
  cron_h.dispose();
  assert!(timer.get_named_timer("cron-job").is_none());

  // Disposed service rejects new named timers
  root.fiber().dispose().await.unwrap();
  assert_eq!(timer.named_timeout_cb("late", Duration::from_millis(10), ConflictPolicy::Reject, || {}).err(), Some(NamedTimerError::Disposed));
}

#[tokio::test(start_paused = true)]
async fn dual_signal_fiber_scoping_isolates_callers_and_cleans_up_on_provider_dispose() {
  let provider_ctx = Context::new();
  let caller_a = Context::new();
  let caller_b = Context::new();

  let base = Arc::new(TimerService::for_context(&provider_ctx));
  let scoped_a = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider_ctx.clone(), caller_a.clone(), caller_a.clone()));
  let scoped_b = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider_ctx.clone(), caller_b.clone(), caller_b.clone()));

  let hits_a = Arc::new(AtomicUsize::new(0));
  let hits_b = Arc::new(AtomicUsize::new(0));
  let (ha, hb) = (Arc::clone(&hits_a), Arc::clone(&hits_b));
  let _ta = scoped_a
    .named_interval_cb("a", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      ha.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
  let _tb = scoped_b
    .named_interval_cb("b", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      hb.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();

  tokio::time::advance(Duration::from_millis(25)).await;
  tokio::task::yield_now().await;
  assert_eq!(hits_a.load(Ordering::SeqCst), 1);
  assert_eq!(hits_b.load(Ordering::SeqCst), 1);

  // Disposing caller_a stops "a" without affecting "b"
  caller_a.fiber().dispose().await.unwrap();
  assert!(scoped_a.is_disposed());
  assert!(!scoped_b.is_disposed());
  assert!(scoped_a.get_named_timer("a").is_none());
  assert!(base.get_named_timer("b").is_none());
  assert!(scoped_b.get_named_timer("b").is_some());

  tokio::time::advance(Duration::from_millis(25)).await;
  tokio::task::yield_now().await;
  assert_eq!(hits_a.load(Ordering::SeqCst), 1);
  assert_eq!(hits_b.load(Ordering::SeqCst), 2);

  // Disposing provider stops "b" too
  provider_ctx.fiber().dispose().await.unwrap();
  assert!(scoped_b.is_disposed());
  assert!(scoped_b.get_named_timer("b").is_none());
  caller_b.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn timeout_cb_wakeup_panic_isolation_reentrancy_and_drop() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  // Earlier deadline wakes shard driver sleeping for a much longer deadline
  let long_hits = Arc::new(AtomicUsize::new(0));
  let short_hits = Arc::new(AtomicUsize::new(0));
  let (lh, sh) = (Arc::clone(&long_hits), Arc::clone(&short_hits));
  let long_h = timer.timeout_cb(Duration::from_secs(60), move || {
    lh.fetch_add(1, Ordering::SeqCst);
  });
  tokio::task::yield_now().await;
  let _short_h = timer.timeout_cb(Duration::from_millis(15), move || {
    sh.fetch_add(1, Ordering::SeqCst);
  });
  tokio::time::advance(Duration::from_millis(15)).await;
  tokio::task::yield_now().await;
  assert_eq!(short_hits.load(Ordering::SeqCst), 1);
  assert_eq!(long_hits.load(Ordering::SeqCst), 0);
  long_h.dispose();

  // Panic in one timeout_cb does not kill subsequent timers on the same shard
  let after_panic = Arc::new(AtomicUsize::new(0));
  let ap = Arc::clone(&after_panic);
  let _p = timer.timeout_cb(Duration::from_millis(10), || {
    panic!("intentional test panic");
  });
  let _ok = timer.timeout_cb(Duration::from_millis(20), move || {
    ap.fetch_add(1, Ordering::SeqCst);
  });
  tokio::time::advance(Duration::from_millis(25)).await;
  tokio::task::yield_now().await;
  assert_eq!(after_panic.load(Ordering::SeqCst), 1);

  // Re-entrant timeout_cb scheduled from inside a callback runs without deadlock
  let nested = Arc::new(AtomicUsize::new(0));
  let (n_ref, t_nested) = (Arc::clone(&nested), timer.clone());
  let _outer = timer.timeout_cb(Duration::from_millis(10), move || {
    let _inner = t_nested.timeout_cb(Duration::from_millis(10), move || {
      n_ref.fetch_add(1, Ordering::SeqCst);
    });
  });
  tokio::time::advance(Duration::from_millis(10)).await;
  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(10)).await;
  tokio::task::yield_now().await;
  assert_eq!(nested.load(Ordering::SeqCst), 1);

  // Dropping TimerService allows already-scheduled timeout_cb to finish firing
  let after_drop = Arc::new(AtomicUsize::new(0));
  let ad = Arc::clone(&after_drop);
  let drop_ctx = Context::new();
  let drop_timer = TimerService::for_context(&drop_ctx);
  let _keep = drop_timer.timeout_cb(Duration::from_millis(25), move || {
    ad.fetch_add(1, Ordering::SeqCst);
  });
  drop(drop_timer);
  tokio::time::advance(Duration::from_millis(30)).await;
  tokio::task::yield_now().await;
  assert_eq!(after_drop.load(Ordering::SeqCst), 1);

  drop_ctx.fiber().dispose().await.unwrap();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn timeout_cb_scoped_caller_and_provider_disposal_drops_callbacks() {
  let provider = Context::new();
  let caller_a = Context::new();
  let caller_b = Context::new();
  let base = Arc::new(TimerService::for_context(&provider));
  let scoped_a = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider.clone(), caller_a.clone(), caller_a.clone()));
  let scoped_b = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider.clone(), caller_b.clone(), caller_b.clone()));

  let hits_a = Arc::new(AtomicUsize::new(0));
  let hits_b = Arc::new(AtomicUsize::new(0));
  let (ha, hb) = (Arc::clone(&hits_a), Arc::clone(&hits_b));
  let _a = scoped_a.timeout_cb(Duration::from_millis(20), move || {
    ha.fetch_add(1, Ordering::SeqCst);
  });
  let _b = scoped_b.timeout_cb(Duration::from_millis(20), move || {
    hb.fetch_add(1, Ordering::SeqCst);
  });

  caller_a.fiber().dispose().await.unwrap();
  tokio::time::advance(Duration::from_millis(25)).await;
  tokio::task::yield_now().await;
  assert_eq!(hits_a.load(Ordering::SeqCst), 0);
  assert_eq!(hits_b.load(Ordering::SeqCst), 1);

  // Disposing provider immediately drops queued callbacks without firing them
  let dropped = Arc::new(AtomicUsize::new(0));
  let guard = DropCounter(Arc::clone(&dropped));
  let hb2 = Arc::clone(&hits_b);
  let _b2 = scoped_b.timeout_cb(Duration::from_secs(300), move || {
    let _keep = &guard;
    hb2.fetch_add(1, Ordering::SeqCst);
  });
  tokio::task::yield_now().await;
  provider.fiber().dispose().await.unwrap();
  tokio::task::yield_now().await;
  assert_eq!(dropped.load(Ordering::SeqCst), 1);
  assert_eq!(hits_b.load(Ordering::SeqCst), 1);
  caller_b.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn concurrent_multithreaded_timeout_cb_under_load() {
  let provider = Context::new();
  let caller_b = Context::new();
  let base = Arc::new(TimerService::for_context(&provider));
  let scoped_b = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider.clone(), caller_b.clone(), caller_b.clone()));

  let rt = tokio::runtime::Handle::current();
  let fired = Arc::new(AtomicUsize::new(0));
  let cancelled_drops = Arc::new(AtomicUsize::new(0));
  let done = Arc::new(Notify::new());
  const THREADS: usize = 4;
  const PER_THREAD_ACTIVE: usize = 50;
  const PER_THREAD_CANCELLED: usize = 50;
  const TOTAL_ACTIVE: usize = THREADS * PER_THREAD_ACTIVE;

  let mut os_threads = Vec::with_capacity(THREADS);
  for _ in 0..THREADS {
    let t = scoped_b.clone();
    let rt = rt.clone();
    let fired = Arc::clone(&fired);
    let cancelled_drops = Arc::clone(&cancelled_drops);
    let done = Arc::clone(&done);
    os_threads.push(std::thread::spawn(move || {
      let _enter = rt.enter();
      for _ in 0..PER_THREAD_CANCELLED {
        let guard = DropCounter(Arc::clone(&cancelled_drops));
        let f = Arc::clone(&fired);
        let h = t.timeout_cb(Duration::from_secs(30), move || {
          let _g = &guard;
          f.fetch_add(1000, Ordering::SeqCst);
        });
        h.dispose();
      }
      for i in 0..PER_THREAD_ACTIVE {
        let f = Arc::clone(&fired);
        let done = Arc::clone(&done);
        let _h = t.timeout_cb(Duration::from_millis((i % 5) as u64 + 1), move || {
          if f.fetch_add(1, Ordering::SeqCst) + 1 == TOTAL_ACTIVE {
            done.notify_waiters();
          }
        });
      }
    }));
  }

  for th in os_threads {
    th.join().unwrap();
  }

  // All cancelled timeout_cb callbacks were dropped immediately on handle.dispose()
  assert_eq!(cancelled_drops.load(Ordering::SeqCst), THREADS * PER_THREAD_CANCELLED);

  // Wait for all active timeout_cb callbacks to complete
  tokio::time::timeout(Duration::from_secs(5), async {
    while fired.load(Ordering::SeqCst) < TOTAL_ACTIVE {
      let mut n = std::pin::pin!(done.notified());
      n.as_mut().enable();
      if fired.load(Ordering::SeqCst) >= TOTAL_ACTIVE {
        break;
      }
      n.await;
    }
  })
  .await
  .expect("all concurrent timeout_cb callbacks should fire");
  assert_eq!(fired.load(Ordering::SeqCst), TOTAL_ACTIVE);

  provider.fiber().dispose().await.unwrap();
  caller_b.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn panicked_named_timers_clean_up_registry_and_allow_reject_reregistration() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  // 1. Panicking named_timeout_cb cleans up its entry and allows ConflictPolicy::Reject re-registration
  let _th = timer.named_timeout_cb("panic-timeout", Duration::from_millis(15), ConflictPolicy::Reject, || panic!("intentional named timeout panic")).unwrap();
  assert!(timer.get_named_timer("panic-timeout").unwrap().next_run_utc_ms.is_some());
  tokio::time::advance(Duration::from_millis(20)).await;
  tokio::task::yield_now().await;
  assert!(timer.get_named_timer("panic-timeout").is_none());

  let timeout_recovered = Arc::new(AtomicUsize::new(0));
  let tr = Arc::clone(&timeout_recovered);
  let _th2 = timer
    .named_timeout_cb("panic-timeout", Duration::from_millis(10), ConflictPolicy::Reject, move || {
      tr.fetch_add(1, Ordering::SeqCst);
    })
    .expect("re-registering panicked named timeout with Reject should succeed");
  tokio::time::advance(Duration::from_millis(15)).await;
  tokio::task::yield_now().await;
  assert_eq!(timeout_recovered.load(Ordering::SeqCst), 1);
  assert!(timer.get_named_timer("panic-timeout").is_none());

  // 2. Panicking named_interval_cb stops fail-fast, cleans up its entry, and allows re-registration
  let interval_calls = Arc::new(AtomicUsize::new(0));
  let ic = Arc::clone(&interval_calls);
  let _ih = timer
    .named_interval_cb("panic-interval", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      if ic.fetch_add(1, Ordering::SeqCst) == 1 {
        panic!("intentional named interval panic");
      }
    })
    .unwrap();
  tokio::time::advance(Duration::from_millis(25)).await;
  tokio::task::yield_now().await;
  assert_eq!(interval_calls.load(Ordering::SeqCst), 1);
  assert!(timer.get_named_timer("panic-interval").is_some());

  tokio::time::advance(Duration::from_millis(25)).await;
  tokio::task::yield_now().await;
  assert_eq!(interval_calls.load(Ordering::SeqCst), 2);
  assert!(timer.get_named_timer("panic-interval").is_none());

  // Fail-fast: panicked interval does not run again on subsequent ticks
  tokio::time::advance(Duration::from_millis(60)).await;
  tokio::task::yield_now().await;
  assert_eq!(interval_calls.load(Ordering::SeqCst), 2);

  let interval_recovered = Arc::new(AtomicUsize::new(0));
  let ir = Arc::clone(&interval_recovered);
  let ih2 = timer
    .named_interval_cb("panic-interval", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      ir.fetch_add(1, Ordering::SeqCst);
    })
    .expect("re-registering panicked named interval with Reject should succeed");
  advance_ticks(2, Duration::from_millis(20)).await;
  assert_eq!(interval_recovered.load(Ordering::SeqCst), 2);
  ih2.dispose();
  assert!(timer.get_named_timer("panic-interval").is_none());

  // 3. Panicking named_cron_cb cleans up its entry and allows re-registration
  let sched = CronSchedule::parse("* * * * * *").unwrap();
  let _ch = timer.named_cron_cb("panic-cron", sched.clone(), ConflictPolicy::Reject, || panic!("intentional named cron panic")).unwrap();
  assert!(timer.get_named_timer("panic-cron").unwrap().next_run_utc_ms.is_some());
  tokio::time::advance(Duration::from_secs(2)).await;
  tokio::task::yield_now().await;
  assert!(timer.get_named_timer("panic-cron").is_none());

  let cron_recovered = Arc::new(AtomicUsize::new(0));
  let cr = Arc::clone(&cron_recovered);
  let ch2 = timer
    .named_cron_cb("panic-cron", sched, ConflictPolicy::Reject, move || {
      cr.fetch_add(1, Ordering::SeqCst);
    })
    .expect("re-registering panicked named cron with Reject should succeed");
  tokio::time::advance(Duration::from_secs(2)).await;
  tokio::task::yield_now().await;
  assert!(cron_recovered.load(Ordering::SeqCst) >= 1);
  ch2.dispose();
  assert!(timer.get_named_timer("panic-cron").is_none());

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn paused_named_timers_track_skipped_count_and_stop_on_resume() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  // Named interval skipped_count
  let interval_runs = Arc::new(AtomicUsize::new(0));
  let ir = Arc::clone(&interval_runs);
  let ih = timer
    .named_interval_cb("skip-interval", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      ir.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
  advance_ticks(2, Duration::from_millis(20)).await;
  let before_pause = timer.get_named_timer("skip-interval").unwrap();
  assert_eq!(before_pause.run_count, 2);
  assert_eq!(before_pause.skipped_count, 0);

  assert!(timer.pause_named_timer("skip-interval"));
  advance_ticks(3, Duration::from_millis(20)).await;
  let while_paused = timer.get_named_timer("skip-interval").unwrap();
  assert_eq!(interval_runs.load(Ordering::SeqCst), 2);
  assert_eq!(while_paused.run_count, 2);
  assert_eq!(while_paused.skipped_count, 3);

  assert!(timer.resume_named_timer("skip-interval"));
  advance_ticks(2, Duration::from_millis(20)).await;
  let after_resume = timer.get_named_timer("skip-interval").unwrap();
  assert_eq!(interval_runs.load(Ordering::SeqCst), 4);
  assert_eq!(after_resume.run_count, 4);
  assert_eq!(after_resume.skipped_count, 3);
  ih.dispose();

  // Named cron skipped_count
  let cron_runs = Arc::new(AtomicUsize::new(0));
  let cr = Arc::clone(&cron_runs);
  let sched = CronSchedule::parse("* * * * * *").unwrap();
  let ch = timer
    .named_cron_cb("skip-cron", sched, ConflictPolicy::Reject, move || {
      cr.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
  assert!(timer.pause_named_timer("skip-cron"));
  for _ in 0..3 {
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
  }
  let cron_paused = timer.get_named_timer("skip-cron").unwrap();
  assert_eq!(cron_runs.load(Ordering::SeqCst), 0);
  assert_eq!(cron_paused.run_count, 0);
  assert_eq!(cron_paused.skipped_count, 3);

  assert!(timer.resume_named_timer("skip-cron"));
  for _ in 0..2 {
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
  }
  let cron_resumed = timer.get_named_timer("skip-cron").unwrap();
  assert_eq!(cron_runs.load(Ordering::SeqCst), 2);
  assert_eq!(cron_resumed.run_count, 2);
  assert_eq!(cron_resumed.skipped_count, 3);
  ch.dispose();

  // Paused named timeout does not fire and cleans up after waking
  let timeout_runs = Arc::new(AtomicUsize::new(0));
  let tr = Arc::clone(&timeout_runs);
  let _th = timer
    .named_timeout_cb("skip-timeout", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      tr.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
  assert!(timer.pause_named_timer("skip-timeout"));
  tokio::time::advance(Duration::from_millis(25)).await;
  tokio::task::yield_now().await;
  assert_eq!(timeout_runs.load(Ordering::SeqCst), 0);
  assert!(timer.get_named_timer("skip-timeout").is_none());

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cancel_and_replace_named_timer_preserves_newer_generation() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  // Replace active running generation; aborted old guard must not remove new generation
  let old_hits = Arc::new(AtomicUsize::new(0));
  let new_hits = Arc::new(AtomicUsize::new(0));
  let (oh, nh) = (Arc::clone(&old_hits), Arc::clone(&new_hits));
  let old_h = timer
    .named_interval_cb("gen-job", Duration::from_millis(20), ConflictPolicy::Replace, move || {
      oh.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
  // Yield so the first generation task is polled and its RAII guard is constructed
  tokio::task::yield_now().await;

  let new_h = timer
    .named_interval_cb("gen-job", Duration::from_millis(20), ConflictPolicy::Replace, move || {
      nh.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
  // Yield so the aborted old task drops its RAII guard
  tokio::task::yield_now().await;

  // Disposing the stale handle must also be a no-op for the newer generation
  old_h.dispose();
  let info = timer.get_named_timer("gen-job").expect("newer generation must remain registered");
  assert!(info.next_run_utc_ms.is_some());

  advance_ticks(2, Duration::from_millis(20)).await;
  assert_eq!(old_hits.load(Ordering::SeqCst), 0);
  assert_eq!(new_hits.load(Ordering::SeqCst), 2);
  assert_eq!(timer.get_named_timer("gen-job").unwrap().run_count, 2);

  new_h.dispose();
  tokio::task::yield_now().await;
  assert!(timer.get_named_timer("gen-job").is_none());

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn interval_cb_uses_delay_missed_tick_behavior_without_bursting() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  let hits = Arc::new(AtomicUsize::new(0));
  let h_ref = Arc::clone(&hits);
  let handle = timer.interval_cb(Duration::from_millis(20), move || {
    h_ref.fetch_add(1, Ordering::SeqCst);
  });

  // Poll the spawned interval task once so its initial 20ms deadline is registered.
  tokio::task::yield_now().await;
  assert_eq!(hits.load(Ordering::SeqCst), 0);

  // Jump virtual time by 95ms (> 3 periods past the 20ms deadline, off the 20ms grid).
  // With MissedTickBehavior::Delay, only a single tick fires (no burst of catch-up ticks)
  // and the next deadline is scheduled for now + period (95ms + 20ms = 115ms).
  tokio::time::advance(Duration::from_millis(95)).await;
  yield_rounds(4).await;
  assert_eq!(hits.load(Ordering::SeqCst), 1, "expected exactly 1 tick after 95ms jump (no burst)");

  // Advancing 19ms to t = 114ms crosses the 100ms grid boundary (where Skip would fire),
  // but remains 1ms before the Delay deadline at 115ms.
  tokio::time::advance(Duration::from_millis(19)).await;
  tokio::task::yield_now().await;
  assert_eq!(hits.load(Ordering::SeqCst), 1, "expected Delay behavior to wait a full 20ms period rather than aligning to 100ms");

  // Advancing the final 1ms to t = 115ms fires the second tick.
  tokio::time::advance(Duration::from_millis(1)).await;
  tokio::task::yield_now().await;
  assert_eq!(hits.load(Ordering::SeqCst), 2);

  handle.dispose();
  tokio::time::advance(Duration::from_millis(40)).await;
  tokio::task::yield_now().await;
  assert_eq!(hits.load(Ordering::SeqCst), 2);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn list_named_timers_returns_sorted_active_entries_and_filters_disposed() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  // Empty registry returns empty list
  assert!(timer.list_named_timers().is_empty());

  // Register timeout, interval, and cron in unsorted name order
  let sched = CronSchedule::parse("*/5 * * * * *").unwrap();
  let _h_zeta = timer.named_timeout_cb("zeta", Duration::from_millis(50), ConflictPolicy::Reject, || {}).unwrap();
  let h_alpha = timer.named_interval_cb("alpha", Duration::from_millis(20), ConflictPolicy::Reject, || {}).unwrap();
  let _h_mid = timer.named_cron_cb("mid", sched, ConflictPolicy::Reject, || {}).unwrap();

  assert!(timer.pause_named_timer("mid"));

  let listed = timer.list_named_timers();
  let names: Vec<&str> = listed.iter().map(|i| i.name.as_str()).collect();
  assert_eq!(names, vec!["alpha", "mid", "zeta"]);
  assert_eq!(listed[0].kind, NamedTimerKind::Interval { delay_ms: 20 });
  assert!(!listed[0].paused);
  assert!(listed[0].next_run_utc_ms.is_some());
  assert!(matches!(listed[1].kind, NamedTimerKind::Cron { .. }));
  assert!(listed[1].paused);
  assert_eq!(listed[2].kind, NamedTimerKind::Timeout { delay_ms: 50 });
  assert!(!listed[2].paused);

  // Handle disposal removes the entry from list_named_timers
  h_alpha.dispose();
  let names: Vec<String> = timer.list_named_timers().into_iter().map(|i| i.name).collect();
  assert_eq!(names, vec!["mid", "zeta"]);

  // Expired timeout auto-removes from list_named_timers
  tokio::time::advance(Duration::from_millis(60)).await;
  tokio::task::yield_now().await;
  let names: Vec<String> = timer.list_named_timers().into_iter().map(|i| i.name).collect();
  assert_eq!(names, vec!["mid"]);

  // delete_named_timer removes remaining entry
  assert!(timer.delete_named_timer("mid"));
  assert!(timer.list_named_timers().is_empty());

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn delete_named_timer_cancels_all_kinds_and_allows_immediate_reregistration() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  // Deleting an unknown timer returns false
  assert!(!timer.delete_named_timer("nonexistent"));

  // 1. Timeout cancelled before firing
  let timeout_hits = Arc::new(AtomicUsize::new(0));
  let th = Arc::clone(&timeout_hits);
  let _t_handle = timer
    .named_timeout_cb("del-timeout", Duration::from_millis(30), ConflictPolicy::Reject, move || {
      th.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
  assert!(timer.pause_named_timer("del-timeout"));
  assert!(timer.get_named_timer("del-timeout").unwrap().paused);
  assert!(timer.delete_named_timer("del-timeout"));
  assert!(!timer.delete_named_timer("del-timeout"));
  assert!(timer.get_named_timer("del-timeout").is_none());
  assert!(!timer.pause_named_timer("del-timeout"));
  assert!(!timer.resume_named_timer("del-timeout"));

  tokio::time::advance(Duration::from_millis(50)).await;
  tokio::task::yield_now().await;
  assert_eq!(timeout_hits.load(Ordering::SeqCst), 0);

  // 2. Interval cancelled after initial ticks; no further ticks fire
  let interval_hits = Arc::new(AtomicUsize::new(0));
  let ih = Arc::clone(&interval_hits);
  let old_interval_handle = timer
    .named_interval_cb("del-interval", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      ih.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
  advance_ticks(2, Duration::from_millis(20)).await;
  assert_eq!(interval_hits.load(Ordering::SeqCst), 2);
  assert!(timer.pause_named_timer("del-interval"));
  assert!(timer.delete_named_timer("del-interval"));
  assert!(timer.get_named_timer("del-interval").is_none());
  advance_ticks(3, Duration::from_millis(20)).await;
  assert_eq!(interval_hits.load(Ordering::SeqCst), 2);

  // Immediate re-registration with ConflictPolicy::Reject succeeds and is isolated from stale handle / guard
  let new_hits = Arc::new(AtomicUsize::new(0));
  let nh = Arc::clone(&new_hits);
  let new_interval_handle = timer
    .named_interval_cb("del-interval", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      nh.fetch_add(1, Ordering::SeqCst);
    })
    .expect("re-registering after delete_named_timer with Reject should succeed");
  tokio::task::yield_now().await;

  // Stale handle disposal from the deleted generation must not affect the new generation
  old_interval_handle.dispose();
  let info = timer.get_named_timer("del-interval").expect("new generation must remain active");
  assert!(!info.paused);
  assert_eq!(info.run_count, 0);
  assert!(info.next_run_utc_ms.is_some());

  advance_ticks(2, Duration::from_millis(20)).await;
  assert_eq!(interval_hits.load(Ordering::SeqCst), 2);
  assert_eq!(new_hits.load(Ordering::SeqCst), 2);
  assert_eq!(timer.get_named_timer("del-interval").unwrap().run_count, 2);
  new_interval_handle.dispose();

  // 3. Cron cancelled before firing
  let cron_hits = Arc::new(AtomicUsize::new(0));
  let ch = Arc::clone(&cron_hits);
  let sched = CronSchedule::parse("* * * * * *").unwrap();
  let _c_handle = timer
    .named_cron_cb("del-cron", sched, ConflictPolicy::Reject, move || {
      ch.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
  assert!(timer.delete_named_timer("del-cron"));
  assert!(!timer.delete_named_timer("del-cron"));
  assert!(timer.get_named_timer("del-cron").is_none());
  tokio::time::advance(Duration::from_secs(3)).await;
  tokio::task::yield_now().await;
  assert_eq!(cron_hits.load(Ordering::SeqCst), 0);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn delete_named_timer_from_running_callback_preserves_active_guard_and_stops_future_ticks() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  let runs = Arc::new(AtomicUsize::new(0));
  let deleted = Arc::new(AtomicUsize::new(0));
  let saw_running_before_delete = Arc::new(AtomicUsize::new(0));
  let (r_ref, d_ref, run_ref, t_cb) = (Arc::clone(&runs), Arc::clone(&deleted), Arc::clone(&saw_running_before_delete), timer.clone());

  let _h = timer
    .named_interval_cb("self-delete", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      r_ref.fetch_add(1, Ordering::SeqCst);
      if t_cb.get_named_timer("self-delete").is_some_and(|i| i.running) {
        run_ref.fetch_add(1, Ordering::SeqCst);
      }
      if t_cb.delete_named_timer("self-delete") {
        d_ref.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  advance_ticks(1, Duration::from_millis(20)).await;
  assert_eq!(runs.load(Ordering::SeqCst), 1);
  assert_eq!(saw_running_before_delete.load(Ordering::SeqCst), 1);
  assert_eq!(deleted.load(Ordering::SeqCst), 1);
  assert!(timer.get_named_timer("self-delete").is_none());
  assert!(timer.list_named_timers().is_empty());

  // Subsequent ticks must never fire
  advance_ticks(3, Duration::from_millis(20)).await;
  assert_eq!(runs.load(Ordering::SeqCst), 1);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn list_and_delete_named_timers_respect_scoped_fiber_disposal() {
  let provider = Context::new();
  let caller_a = Context::new();
  let caller_b = Context::new();

  let base = Arc::new(TimerService::for_context(&provider));
  let scoped_a = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider.clone(), caller_a.clone(), caller_a.clone()));
  let scoped_b = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider.clone(), caller_b.clone(), caller_b.clone()));

  let _ta = scoped_a.named_interval_cb("caller-a-job", Duration::from_millis(20), ConflictPolicy::Reject, || {}).unwrap();
  let _tb = scoped_b.named_interval_cb("caller-b-job", Duration::from_millis(20), ConflictPolicy::Reject, || {}).unwrap();

  let names_a: Vec<String> = scoped_a.list_named_timers().into_iter().map(|i| i.name).collect();
  let names_b: Vec<String> = scoped_b.list_named_timers().into_iter().map(|i| i.name).collect();
  assert_eq!(names_a, vec!["caller-a-job"]);
  assert_eq!(names_b, vec!["caller-b-job"]);
  assert!(base.list_named_timers().is_empty());

  // Disposing caller_a hides its timer from list_named_timers and makes delete_named_timer return false
  caller_a.fiber().dispose().await.unwrap();
  assert!(scoped_a.list_named_timers().is_empty());
  let names_b: Vec<String> = scoped_b.list_named_timers().into_iter().map(|i| i.name).collect();
  assert_eq!(names_b, vec!["caller-b-job"]);
  assert!(!scoped_a.delete_named_timer("caller-a-job"));
  assert!(!base.delete_named_timer("caller-b-job"));

  // caller_b's timer is still live and deletable from its own scope
  assert!(scoped_b.delete_named_timer("caller-b-job"));
  assert!(scoped_b.list_named_timers().is_empty());

  provider.fiber().dispose().await.unwrap();
  caller_b.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn duration_overflow_does_not_panic_or_leave_partial_named_entries() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  // Anonymous timeout_cb and interval_cb with Duration::MAX return noop handles without panicking.
  let h1 = timer.timeout_cb(Duration::MAX, || {});
  let h2 = timer.interval_cb(Duration::MAX, || {});
  h1.dispose();
  h2.dispose();

  // Named timeout_cb and interval_cb with Duration::MAX return InvalidDelay and insert nothing into registry.
  assert_eq!(timer.named_timeout_cb("overflow-to", Duration::MAX, ConflictPolicy::Reject, || {}).err(), Some(NamedTimerError::InvalidDelay));
  assert_eq!(timer.named_interval_cb("overflow-iv", Duration::MAX, ConflictPolicy::Reject, || {}).err(), Some(NamedTimerError::InvalidDelay));
  assert!(timer.get_named_timer("overflow-to").is_none());
  assert!(timer.get_named_timer("overflow-iv").is_none());
  assert!(timer.list_named_timers().is_empty());

  // Duration::from_millis(u64::MAX) must never panic on any platform.
  let h3 = timer.timeout_cb(Duration::from_millis(u64::MAX), || {});
  h3.dispose();
  let _ = timer.named_timeout_cb("max-ms", Duration::from_millis(u64::MAX), ConflictPolicy::Replace, || {});
  let _ = timer.delete_named_timer("max-ms");

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn disposed_consumer_scope_cannot_mutate_other_scopes_named_timers() {
  let provider = Context::new();
  let caller_a = Context::new();
  let caller_b = Context::new();

  let base = Arc::new(TimerService::for_context(&provider));
  let scoped_a = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider.clone(), caller_a.clone(), caller_a.clone()));
  let scoped_b = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider.clone(), caller_b.clone(), caller_b.clone()));

  let hits_b = Arc::new(AtomicUsize::new(0));
  let hb = Arc::clone(&hits_b);
  let _tb = scoped_b
    .named_interval_cb("active-b", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      hb.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();

  caller_a.fiber().dispose().await.unwrap();
  assert!(scoped_a.is_disposed());

  // Disposed caller_a cannot pause or delete caller_b's active named timer.
  assert!(!scoped_a.pause_named_timer("active-b"));
  assert!(!scoped_b.get_named_timer("active-b").unwrap().paused);
  assert!(!scoped_a.delete_named_timer("active-b"));
  assert!(scoped_b.get_named_timer("active-b").is_some());

  // Even when paused by active caller_b, disposed caller_a cannot resume or delete it.
  assert!(scoped_b.pause_named_timer("active-b"));
  assert!(scoped_b.get_named_timer("active-b").unwrap().paused);
  assert!(!scoped_a.resume_named_timer("active-b"));
  assert!(scoped_b.get_named_timer("active-b").unwrap().paused);
  assert!(!scoped_a.delete_named_timer("active-b"));
  assert!(scoped_b.get_named_timer("active-b").is_some());

  // Active caller_b can still resume and run its timer normally.
  assert!(scoped_b.resume_named_timer("active-b"));
  assert!(!scoped_b.get_named_timer("active-b").unwrap().paused);
  advance_ticks(2, Duration::from_millis(20)).await;
  assert_eq!(hits_b.load(Ordering::SeqCst), 2);

  provider.fiber().dispose().await.unwrap();
  caller_b.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn provider_disposal_blocks_named_timer_mutations_from_scoped_consumers() {
  let provider = Context::new();
  let caller_a = Context::new();
  let independent = Context::new();

  let base = Arc::new(TimerService::for_context(&provider));
  let scoped_a = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider.clone(), caller_a.clone(), caller_a.clone()));
  let scoped_independent = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), independent.clone(), independent.clone(), independent.clone()));

  let hits = Arc::new(AtomicUsize::new(0));
  let h_ref = Arc::clone(&hits);
  let _t = scoped_independent
    .named_interval_cb("live-job", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      h_ref.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();

  // Disposing provider disposes scoped_a via its def-site signal while caller_a and live-job stay active.
  provider.fiber().dispose().await.unwrap();
  assert!(scoped_a.is_disposed());
  assert!(!caller_a.fiber().signal().is_aborted());
  assert!(scoped_independent.get_named_timer("live-job").is_some());

  assert!(!scoped_a.pause_named_timer("live-job"));
  assert!(!scoped_independent.get_named_timer("live-job").unwrap().paused);
  assert!(!scoped_a.delete_named_timer("live-job"));
  assert!(scoped_independent.get_named_timer("live-job").is_some());

  assert!(scoped_independent.pause_named_timer("live-job"));
  assert!(!scoped_a.resume_named_timer("live-job"));
  assert!(scoped_independent.get_named_timer("live-job").unwrap().paused);
  assert!(scoped_independent.resume_named_timer("live-job"));

  advance_ticks(2, Duration::from_millis(20)).await;
  assert_eq!(hits.load(Ordering::SeqCst), 2);

  caller_a.fiber().dispose().await.unwrap();
  independent.fiber().dispose().await.unwrap();
}
