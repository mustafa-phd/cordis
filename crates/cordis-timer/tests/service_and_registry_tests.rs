#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::{Context, Scoped};
use cordis_timer::{
    ConflictPolicy, CronSchedule, NamedTimerError, NamedTimerKind, OverlapPolicy, TimerError,
    TimerService,
};
use tokio::sync::Notify;

#[tokio::test(start_paused = true)]
async fn timeout_and_timeout_cb_respect_dispose_and_pause() {
    let root = Context::new();
    let timer = TimerService::for_context(&root);

    // timeout resolves after delay
    let t = timer.clone();
    let handle = tokio::spawn(async move { t.timeout(Duration::from_millis(50)).await });
    tokio::time::advance(Duration::from_millis(50)).await;
    assert_eq!(handle.await.unwrap(), Ok(()));

    // timeout_cb fires once
    let hits = Arc::new(AtomicUsize::new(0));
    let h_hits = Arc::clone(&hits);
    let _cb = timer.timeout_cb(Duration::from_millis(30), move || {
        h_hits.fetch_add(1, Ordering::SeqCst);
    });
    tokio::time::advance(Duration::from_millis(30)).await;
    tokio::task::yield_now().await;
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // paused timeout_cb does not fire
    let paused_hits = Arc::new(AtomicUsize::new(0));
    let p_hits = Arc::clone(&paused_hits);
    let h = timer.timeout_cb(Duration::from_millis(20), move || {
        p_hits.fetch_add(1, Ordering::SeqCst);
    });
    h.pause();
    assert!(h.is_paused());
    tokio::time::advance(Duration::from_millis(30)).await;
    tokio::task::yield_now().await;
    assert_eq!(paused_hits.load(Ordering::SeqCst), 0);

    // disposing fiber cancels pending timeout
    let pending = {
        let t = timer.clone();
        tokio::spawn(async move { t.timeout(Duration::from_secs(10)).await })
    };
    tokio::task::yield_now().await;
    root.fiber().dispose().await.unwrap();
    assert_eq!(pending.await.unwrap(), Err(TimerError::Disposed));
    assert!(timer.is_disposed());
    assert_eq!(
        timer.timeout(Duration::from_millis(1)).await,
        Err(TimerError::Disposed)
    );
}

#[tokio::test(start_paused = true)]
async fn interval_cb_and_async_overlap_pause_resume() {
    let root = Context::new();
    let timer = TimerService::for_context(&root);

    let ticks = Arc::new(AtomicUsize::new(0));
    let t_ref = Arc::clone(&ticks);
    let handle = timer.interval_cb(Duration::from_millis(25), move || {
        t_ref.fetch_add(1, Ordering::SeqCst);
    });

    tokio::time::advance(Duration::from_millis(55)).await;
    tokio::task::yield_now().await;
    assert_eq!(ticks.load(Ordering::SeqCst), 2);

    handle.pause();
    tokio::time::advance(Duration::from_millis(75)).await;
    tokio::task::yield_now().await;
    assert_eq!(ticks.load(Ordering::SeqCst), 2);

    handle.resume();
    tokio::time::advance(Duration::from_millis(30)).await;
    tokio::task::yield_now().await;
    assert!(ticks.load(Ordering::SeqCst) >= 3);
    handle.dispose();

    // OverlapPolicy::Skip prevents concurrent runs
    let started = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());
    let (s_ref, r_ref) = (Arc::clone(&started), Arc::clone(&release));
    let async_handle =
        timer.interval_async(Duration::from_millis(10), OverlapPolicy::Skip, move || {
            let s = Arc::clone(&s_ref);
            let r = Arc::clone(&r_ref);
            async move {
                s.fetch_add(1, Ordering::SeqCst);
                r.notified().await;
            }
        });

    tokio::time::advance(Duration::from_millis(55)).await;
    tokio::task::yield_now().await;
    assert_eq!(started.load(Ordering::SeqCst), 1);

    // dispose_and_wait_timeout times out while in-flight, then succeeds once released
    assert_eq!(
        async_handle
            .dispose_and_wait_timeout(Duration::from_millis(15))
            .await,
        Err(TimerError::Timeout)
    );
    release.notify_waiters();
    async_handle.dispose_and_wait().await;
    root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn named_timer_registry_crud_conflict_pause_metrics_and_drain() {
    let root = Context::new();
    let timer = TimerService::for_context(&root);

    assert_eq!(
        timer
            .named_timeout_cb("", Duration::from_millis(10), ConflictPolicy::Reject, || {})
            .err(),
        Some(NamedTimerError::EmptyName)
    );

    // Named interval with OverlapPolicy::Skip and metrics
    let gate = Arc::new(Notify::new());
    let g_ref = Arc::clone(&gate);
    let _h1 = timer
        .named_interval_async(
            "job",
            Duration::from_millis(20),
            ConflictPolicy::Reject,
            OverlapPolicy::Skip,
            move || {
                let g = Arc::clone(&g_ref);
                async move {
                    g.notified().await;
                }
            },
        )
        .unwrap();

    assert!(timer.has_named_timer("job"));
    assert_eq!(timer.named_timer_count(), 1);
    assert!(timer.next_run_utc_ms("job").is_some());
    assert_eq!(timer.is_named_timer_paused("job"), Some(false));

    // Reject conflict
    assert_eq!(
        timer
            .named_interval_cb(
                "job",
                Duration::from_millis(20),
                ConflictPolicy::Reject,
                || {}
            )
            .err(),
        Some(NamedTimerError::AlreadyExists("job".into()))
    );

    // Trigger first run + 2 skipped ticks
    tokio::time::advance(Duration::from_millis(65)).await;
    tokio::task::yield_now().await;
    let info = timer.get_named_timer("job").unwrap();
    assert_eq!(info.kind, NamedTimerKind::Interval { delay_ms: 20 });
    assert_eq!(info.run_count, 1);
    assert!(info.skipped_count >= 1);
    assert!(info.running);
    assert!(info.last_run_utc_ms.is_some());

    // Pause / resume
    assert!(timer.pause_named_timer("job"));
    assert_eq!(timer.is_named_timer_paused("job"), Some(true));
    assert!(timer.resume_named_timer("job"));
    assert_eq!(timer.is_named_timer_paused("job"), Some(false));

    // Service-wide drain_timeout times out while job is blocked, then drain completes after release
    assert_eq!(
        timer.drain_timeout(Duration::from_millis(10)).await,
        Err(TimerError::Timeout)
    );
    assert_eq!(timer.named_timer_count(), 0);
    gate.notify_waiters();
    timer.drain().await;

    // Replace policy & named timeout auto-removal
    let fired = Arc::new(AtomicUsize::new(0));
    let f1 = Arc::clone(&fired);
    let _old = timer
        .named_timeout_cb(
            "once",
            Duration::from_millis(50),
            ConflictPolicy::Replace,
            move || {
                f1.fetch_add(10, Ordering::SeqCst);
            },
        )
        .unwrap();
    let f2 = Arc::clone(&fired);
    let _new = timer
        .named_timeout_cb(
            "once",
            Duration::from_millis(20),
            ConflictPolicy::Replace,
            move || {
                f2.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();
    assert_eq!(timer.list_named_timers().len(), 1);
    tokio::time::advance(Duration::from_millis(60)).await;
    tokio::task::yield_now().await;
    assert_eq!(fired.load(Ordering::SeqCst), 1);
    assert!(!timer.has_named_timer("once"));

    // Named cron registration + cancel
    let sched = CronSchedule::parse("*/5 * * * * *").unwrap();
    let _cron_h = timer
        .named_cron_cb("cron-job", sched, ConflictPolicy::Reject, || {})
        .unwrap();
    assert!(matches!(
        timer.get_named_timer("cron-job").unwrap().kind,
        NamedTimerKind::Cron { .. }
    ));
    assert!(timer.cancel_named_timer("cron-job"));
    assert!(!timer.cancel_named_timer("cron-job"));

    root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn dual_signal_fiber_scoping_isolates_callers_and_cleans_up_on_provider_dispose() {
    let provider_ctx = Context::new();
    let caller_a = Context::new();
    let caller_b = Context::new();

    let base = Arc::new(TimerService::for_context(&provider_ctx));
    let scoped_a = TimerService::from_scoped(&Scoped::new(
        Arc::clone(&base),
        provider_ctx.clone(),
        caller_a.clone(),
        caller_a.clone(),
    ));
    let scoped_b = TimerService::from_scoped(&Scoped::new(
        Arc::clone(&base),
        provider_ctx.clone(),
        caller_b.clone(),
        caller_b.clone(),
    ));

    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let (ha, hb) = (Arc::clone(&hits_a), Arc::clone(&hits_b));
    let _ta = scoped_a
        .named_interval_cb(
            "a",
            Duration::from_millis(20),
            ConflictPolicy::Reject,
            move || {
                ha.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();
    let _tb = scoped_b
        .named_interval_cb(
            "b",
            Duration::from_millis(20),
            ConflictPolicy::Reject,
            move || {
                hb.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();

    tokio::time::advance(Duration::from_millis(25)).await;
    tokio::task::yield_now().await;
    assert_eq!(hits_a.load(Ordering::SeqCst), 1);
    assert_eq!(hits_b.load(Ordering::SeqCst), 1);

    // Disposing caller_a stops "a" without affecting "b"
    caller_a.fiber().dispose().await.unwrap();
    assert!(scoped_a.is_disposed());
    assert!(!scoped_b.is_disposed());
    assert!(!base.has_named_timer("a"));
    assert!(base.has_named_timer("b"));

    tokio::time::advance(Duration::from_millis(25)).await;
    tokio::task::yield_now().await;
    assert_eq!(hits_a.load(Ordering::SeqCst), 1);
    assert_eq!(hits_b.load(Ordering::SeqCst), 2);

    // Disposing provider stops "b" too
    provider_ctx.fiber().dispose().await.unwrap();
    assert!(scoped_b.is_disposed());
    assert!(!base.has_named_timer("b"));
    caller_b.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn timeout_cb_wakeup_panic_isolation_reentrancy_drain_and_drop() {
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

    // drain() cancels pending timeout_cb timers
    let drained_hits = Arc::new(AtomicUsize::new(0));
    let dh = Arc::clone(&drained_hits);
    let _pending = timer.timeout_cb(Duration::from_millis(30), move || {
        dh.fetch_add(1, Ordering::SeqCst);
    });
    timer.drain().await;
    tokio::time::advance(Duration::from_millis(50)).await;
    tokio::task::yield_now().await;
    assert_eq!(drained_hits.load(Ordering::SeqCst), 0);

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
    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let provider = Context::new();
    let caller_a = Context::new();
    let caller_b = Context::new();
    let base = Arc::new(TimerService::for_context(&provider));
    let scoped_a = TimerService::from_scoped(&Scoped::new(
        Arc::clone(&base),
        provider.clone(),
        caller_a.clone(),
        caller_a.clone(),
    ));
    let scoped_b = TimerService::from_scoped(&Scoped::new(
        Arc::clone(&base),
        provider.clone(),
        caller_b.clone(),
        caller_b.clone(),
    ));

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
async fn concurrent_multithreaded_timeouts_and_timeout_cb_under_load() {
    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let provider = Context::new();
    let caller_a = Context::new();
    let caller_b = Context::new();
    let base = Arc::new(TimerService::for_context(&provider));
    let scoped_a = TimerService::from_scoped(&Scoped::new(
        Arc::clone(&base),
        provider.clone(),
        caller_a.clone(),
        caller_a.clone(),
    ));
    let scoped_b = TimerService::from_scoped(&Scoped::new(
        Arc::clone(&base),
        provider.clone(),
        caller_b.clone(),
        caller_b.clone(),
    ));

    let rt = tokio::runtime::Handle::current();
    let fired = Arc::new(AtomicUsize::new(0));
    let cancelled_drops = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(Notify::new());
    const THREADS: usize = 4;
    const PER_THREAD_ACTIVE: usize = 50;
    const PER_THREAD_CANCELLED: usize = 50;
    const TOTAL_ACTIVE: usize = THREADS * PER_THREAD_ACTIVE;

    // Schedule timeout_cb and timeout() concurrently across 4 OS threads (4 disjoint shards)
    let mut os_threads = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let t = scoped_b.clone();
        let rt = rt.clone();
        let fired = Arc::clone(&fired);
        let cancelled_drops = Arc::clone(&cancelled_drops);
        let done = Arc::clone(&done);
        os_threads.push(std::thread::spawn(move || {
            let _enter = rt.enter();
            let mut join_handles = Vec::with_capacity(20);
            for i in 0..20 {
                let t_fut = t.clone();
                let d = if i % 2 == 0 {
                    Duration::ZERO
                } else {
                    Duration::from_millis(1)
                };
                join_handles.push(rt.spawn(async move { t_fut.timeout(d).await }));
            }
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
            join_handles
        }));
    }

    // Spawn long scoped timeouts on caller_a and cancel via caller_a disposal
    let mut cancelled_timeouts = Vec::with_capacity(16);
    for _ in 0..16 {
        let ta = scoped_a.clone();
        cancelled_timeouts.push(tokio::spawn(async move {
            ta.timeout(Duration::from_secs(30)).await
        }));
    }
    tokio::task::yield_now().await;
    caller_a.fiber().dispose().await.unwrap();
    for jh in cancelled_timeouts {
        assert_eq!(jh.await.unwrap(), Err(TimerError::Disposed));
    }

    let mut short_timeouts = Vec::new();
    for th in os_threads {
        short_timeouts.extend(th.join().unwrap());
    }
    for jh in short_timeouts {
        assert_eq!(jh.await.unwrap(), Ok(()));
    }

    // All cancelled timeout_cb callbacks were dropped immediately on handle.dispose()
    assert_eq!(
        cancelled_drops.load(Ordering::SeqCst),
        THREADS * PER_THREAD_CANCELLED
    );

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

    // Provider disposal cancels remaining pending scoped_b timeouts
    let long_b = {
        let tb = scoped_b.clone();
        tokio::spawn(async move { tb.timeout(Duration::from_secs(30)).await })
    };
    tokio::task::yield_now().await;
    provider.fiber().dispose().await.unwrap();
    assert_eq!(long_b.await.unwrap(), Err(TimerError::Disposed));
    caller_b.fiber().dispose().await.unwrap();
}
