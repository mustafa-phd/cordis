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
