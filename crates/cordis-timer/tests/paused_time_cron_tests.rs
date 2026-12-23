#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::Context;
use cordis_timer::{ConflictPolicy, CronSchedule, NamedTimerKind, TimerService};

async fn yield_rounds(n: usize) {
    for _ in 0..n {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn cron_cb_executes_deterministically_and_stops_on_dispose() {
    let root = Context::new();
    let timer = TimerService::for_context(&root);

    // 1. 6-field every-second cron: exact invocation count per virtual second + handle dispose
    let sec_hits = Arc::new(AtomicUsize::new(0));
    let sh = Arc::clone(&sec_hits);
    let every_sec = CronSchedule::parse("* * * * * *").unwrap();
    let h_sec = timer.cron_cb(&every_sec, move || {
        sh.fetch_add(1, Ordering::SeqCst);
    });

    for expected in 1..=5 {
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_rounds(4).await;
        assert_eq!(sec_hits.load(Ordering::SeqCst), expected);
    }

    h_sec.dispose();
    tokio::time::advance(Duration::from_secs(5)).await;
    yield_rounds(4).await;
    assert_eq!(sec_hits.load(Ordering::SeqCst), 5);

    // 2. 6-field every-5-seconds cron + 5-field every-2-minutes cron + fiber disposal
    let five_sec_hits = Arc::new(AtomicUsize::new(0));
    let fsh = Arc::clone(&five_sec_hits);
    let every_5s = CronSchedule::parse("*/5 * * * * *").unwrap();
    let _h_5s = timer.cron_cb(&every_5s, move || {
        fsh.fetch_add(1, Ordering::SeqCst);
    });

    let two_min_hits = Arc::new(AtomicUsize::new(0));
    let tmh = Arc::clone(&two_min_hits);
    let every_2m = CronSchedule::parse("*/2 * * * *").unwrap();
    let _h_2m = timer.cron_cb(&every_2m, move || {
        tmh.fetch_add(1, Ordering::SeqCst);
    });

    for expected in 1..=3 {
        tokio::time::advance(Duration::from_secs(5)).await;
        yield_rounds(4).await;
        assert_eq!(five_sec_hits.load(Ordering::SeqCst), expected);
    }

    // Advance 6 virtual minutes (3 steps of 120s): 2-minute cron must fire 3 more times
    let before_2m = two_min_hits.load(Ordering::SeqCst);
    for step in 1..=3 {
        tokio::time::advance(Duration::from_secs(120)).await;
        yield_rounds(4).await;
        assert_eq!(two_min_hits.load(Ordering::SeqCst), before_2m + step);
    }

    // Disposing root fiber cancels all active cron_cb timers
    let hits_5s_before = five_sec_hits.load(Ordering::SeqCst);
    let hits_2m_before = two_min_hits.load(Ordering::SeqCst);
    root.fiber().dispose().await.unwrap();
    yield_rounds(4).await;

    tokio::time::advance(Duration::from_secs(240)).await;
    yield_rounds(4).await;
    assert_eq!(five_sec_hits.load(Ordering::SeqCst), hits_5s_before);
    assert_eq!(two_min_hits.load(Ordering::SeqCst), hits_2m_before);
}

#[tokio::test(start_paused = true)]
async fn named_cron_cb_executes_deterministically_tracks_metrics_and_stops_on_dispose() {
    let root = Context::new();
    let timer = TimerService::for_context(&root);

    let hits = Arc::new(AtomicUsize::new(0));
    let h_ref = Arc::clone(&hits);
    let sched = CronSchedule::parse("*/5 * * * * *").unwrap();
    let handle = timer
        .named_cron_cb(
            "named-cron-sync",
            sched,
            ConflictPolicy::Reject,
            move || {
                h_ref.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();

    let initial = timer.get_named_timer("named-cron-sync").unwrap();
    assert_eq!(
        initial.kind,
        NamedTimerKind::Cron {
            expression: "*/5 * * * * *".into(),
            utc_offset_secs: 0,
        }
    );
    assert_eq!(initial.run_count, 0);
    assert_eq!(initial.skipped_count, 0);
    assert!(!initial.paused);
    assert!(!initial.running);
    assert!(initial.last_run_utc_ms.is_none());
    let mut prev_next = initial.next_run_utc_ms.expect("initial next_run_utc_ms");

    for expected in 1..=3u64 {
        tokio::time::advance(Duration::from_secs(5)).await;
        yield_rounds(4).await;
        assert_eq!(hits.load(Ordering::SeqCst), expected as usize);
        let info = timer.get_named_timer("named-cron-sync").unwrap();
        assert_eq!(info.run_count, expected);
        assert_eq!(info.skipped_count, 0);
        assert!(!info.running);
        assert!(info.last_run_utc_ms.is_some());
        let next = info.next_run_utc_ms.expect("updated next_run_utc_ms");
        assert_eq!(next, prev_next + 5_000);
        prev_next = next;
    }

    // Handle disposal removes registry entry and prevents further firing
    handle.dispose();
    assert!(timer.get_named_timer("named-cron-sync").is_none());
    tokio::time::advance(Duration::from_secs(15)).await;
    yield_rounds(4).await;
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    // Second named_cron_cb stopped by fiber disposal
    let fiber_hits = Arc::new(AtomicUsize::new(0));
    let fh_ref = Arc::clone(&fiber_hits);
    let every_sec = CronSchedule::parse("* * * * * *").unwrap();
    let _h2 = timer
        .named_cron_cb(
            "named-cron-fiber",
            every_sec,
            ConflictPolicy::Reject,
            move || {
                fh_ref.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();

    for expected in 1..=2 {
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_rounds(4).await;
        assert_eq!(fiber_hits.load(Ordering::SeqCst), expected);
    }

    root.fiber().dispose().await.unwrap();
    yield_rounds(4).await;
    assert!(timer.get_named_timer("named-cron-fiber").is_none());
    tokio::time::advance(Duration::from_secs(5)).await;
    yield_rounds(4).await;
    assert_eq!(fiber_hits.load(Ordering::SeqCst), 2);
}
