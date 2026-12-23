#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::Context;
use cordis_timer::{ConflictPolicy, CronSchedule, NamedTimerKind, OverlapPolicy, TimerService};
use tokio::sync::{Barrier, Notify};

struct DropFlag(Arc<AtomicUsize>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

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
async fn cron_async_executes_deterministically_and_cancels_in_flight_on_dispose() {
    let root = Context::new();
    let timer = TimerService::for_context(&root);

    // 1. Exact invocation count per virtual second + handle dispose
    let hits = Arc::new(AtomicUsize::new(0));
    let h_ref = Arc::clone(&hits);
    let every_sec = CronSchedule::parse("* * * * * *").unwrap();
    let handle = timer.cron_async(&every_sec, OverlapPolicy::SkipIfRunning, move || {
        let h_ref = Arc::clone(&h_ref);
        async move {
            h_ref.fetch_add(1, Ordering::SeqCst);
        }
    });

    for expected in 1..=4 {
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_rounds(4).await;
        assert_eq!(hits.load(Ordering::SeqCst), expected);
    }

    handle.dispose();
    tokio::time::advance(Duration::from_secs(5)).await;
    yield_rounds(4).await;
    assert_eq!(hits.load(Ordering::SeqCst), 4);

    // 2. Disposing handle while an async cron callback is in flight drops the future
    let dropped = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(AtomicUsize::new(0));
    let (d_ref, s_ref) = (Arc::clone(&dropped), Arc::clone(&started));
    let in_flight_handle = timer.cron_async(&every_sec, OverlapPolicy::SkipIfRunning, move || {
        let (d_ref, s_ref) = (Arc::clone(&d_ref), Arc::clone(&s_ref));
        async move {
            let _flag = DropFlag(d_ref);
            s_ref.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
        }
    });

    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(4).await;
    assert_eq!(started.load(Ordering::SeqCst), 1);
    assert_eq!(dropped.load(Ordering::SeqCst), 0);

    in_flight_handle.dispose();
    yield_rounds(4).await;
    assert_eq!(dropped.load(Ordering::SeqCst), 1);

    tokio::time::advance(Duration::from_secs(3)).await;
    yield_rounds(4).await;
    assert_eq!(started.load(Ordering::SeqCst), 1);

    // 3. Multi-second cron_async stops on fiber dispose
    let five_hits = Arc::new(AtomicUsize::new(0));
    let fh_ref = Arc::clone(&five_hits);
    let every_5s = CronSchedule::parse("*/5 * * * * *").unwrap();
    let _h5 = timer.cron_async(&every_5s, OverlapPolicy::AllowConcurrent, move || {
        let fh_ref = Arc::clone(&fh_ref);
        async move {
            fh_ref.fetch_add(1, Ordering::SeqCst);
        }
    });

    for expected in 1..=3 {
        tokio::time::advance(Duration::from_secs(5)).await;
        yield_rounds(4).await;
        assert_eq!(five_hits.load(Ordering::SeqCst), expected);
    }

    root.fiber().dispose().await.unwrap();
    yield_rounds(4).await;
    tokio::time::advance(Duration::from_secs(15)).await;
    yield_rounds(4).await;
    assert_eq!(five_hits.load(Ordering::SeqCst), 3);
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

#[tokio::test(start_paused = true)]
async fn named_cron_async_executes_deterministically_and_stops_on_dispose() {
    let root = Context::new();
    let timer = TimerService::for_context(&root);

    let hits = Arc::new(AtomicUsize::new(0));
    let h_ref = Arc::clone(&hits);
    let every_sec = CronSchedule::parse("* * * * * *").unwrap();
    let handle = timer
        .named_cron_async(
            "named-cron-async",
            every_sec.clone(),
            ConflictPolicy::Reject,
            OverlapPolicy::SkipIfRunning,
            move || {
                let h_ref = Arc::clone(&h_ref);
                async move {
                    h_ref.fetch_add(1, Ordering::SeqCst);
                }
            },
        )
        .unwrap();

    for expected in 1..=3u64 {
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_rounds(4).await;
        assert_eq!(hits.load(Ordering::SeqCst), expected as usize);
        let info = timer.get_named_timer("named-cron-async").unwrap();
        assert_eq!(info.run_count, expected);
        assert_eq!(info.skipped_count, 0);
        assert!(!info.running);
    }

    // Handle disposal removes registry entry and stops firing
    handle.dispose();
    assert!(timer.get_named_timer("named-cron-async").is_none());
    tokio::time::advance(Duration::from_secs(4)).await;
    yield_rounds(4).await;
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    // Fiber disposal cancels an in-flight named_cron_async callback and stops future ticks
    let dropped = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(AtomicUsize::new(0));
    let (d_ref, s_ref) = (Arc::clone(&dropped), Arc::clone(&started));
    let _h2 = timer
        .named_cron_async(
            "named-cron-async-in-flight",
            every_sec,
            ConflictPolicy::Reject,
            OverlapPolicy::SkipIfRunning,
            move || {
                let (d_ref, s_ref) = (Arc::clone(&d_ref), Arc::clone(&s_ref));
                async move {
                    let _flag = DropFlag(d_ref);
                    s_ref.fetch_add(1, Ordering::SeqCst);
                    std::future::pending::<()>().await;
                }
            },
        )
        .unwrap();

    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(4).await;
    assert_eq!(started.load(Ordering::SeqCst), 1);
    assert!(
        timer
            .get_named_timer("named-cron-async-in-flight")
            .unwrap()
            .running
    );

    root.fiber().dispose().await.unwrap();
    yield_rounds(4).await;
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert!(
        timer
            .get_named_timer("named-cron-async-in-flight")
            .is_none()
    );

    tokio::time::advance(Duration::from_secs(4)).await;
    yield_rounds(4).await;
    assert_eq!(started.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn cron_async_overlap_allow_concurrent_vs_skip_if_running() {
    let root = Context::new();
    let timer = TimerService::for_context(&root);
    let every_sec = CronSchedule::parse("* * * * * *").unwrap();

    // AllowConcurrent on cron_async
    let allow_barrier = Arc::new(Barrier::new(2));
    let allow_gate = Arc::new(Notify::new());
    let allow_active = Arc::new(AtomicUsize::new(0));
    let allow_max = Arc::new(AtomicUsize::new(0));
    let allow_started = Arc::new(AtomicUsize::new(0));

    let (ab, ag, aa, am, ast) = (
        Arc::clone(&allow_barrier),
        Arc::clone(&allow_gate),
        Arc::clone(&allow_active),
        Arc::clone(&allow_max),
        Arc::clone(&allow_started),
    );
    let h_allow = timer.cron_async(&every_sec, OverlapPolicy::AllowConcurrent, move || {
        let idx = ast.fetch_add(1, Ordering::SeqCst);
        let (ab, ag, aa, am) = (
            Arc::clone(&ab),
            Arc::clone(&ag),
            Arc::clone(&aa),
            Arc::clone(&am),
        );
        async move {
            let cur = aa.fetch_add(1, Ordering::SeqCst) + 1;
            am.fetch_max(cur, Ordering::SeqCst);
            if idx < 2 {
                ab.wait().await;
            }
            ag.notified().await;
            aa.fetch_sub(1, Ordering::SeqCst);
        }
    });

    // SkipIfRunning on cron_async
    let skip_gate = Arc::new(Notify::new());
    let skip_active = Arc::new(AtomicUsize::new(0));
    let skip_max = Arc::new(AtomicUsize::new(0));
    let skip_started = Arc::new(AtomicUsize::new(0));

    let (sg, sa, sm, sst) = (
        Arc::clone(&skip_gate),
        Arc::clone(&skip_active),
        Arc::clone(&skip_max),
        Arc::clone(&skip_started),
    );
    let h_skip = timer.cron_async(&every_sec, OverlapPolicy::SkipIfRunning, move || {
        let (sg, sa, sm, sst) = (
            Arc::clone(&sg),
            Arc::clone(&sa),
            Arc::clone(&sm),
            Arc::clone(&sst),
        );
        async move {
            let cur = sa.fetch_add(1, Ordering::SeqCst) + 1;
            sm.fetch_max(cur, Ordering::SeqCst);
            sst.fetch_add(1, Ordering::SeqCst);
            sg.notified().await;
            sa.fetch_sub(1, Ordering::SeqCst);
        }
    });

    // Advance 2 virtual seconds one tick at a time so both cron timers tick twice
    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(4).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(4).await;

    assert_eq!(allow_started.load(Ordering::SeqCst), 2);
    assert_eq!(allow_active.load(Ordering::SeqCst), 2);
    assert_eq!(allow_max.load(Ordering::SeqCst), 2);
    assert_eq!(skip_started.load(Ordering::SeqCst), 1);
    assert_eq!(skip_active.load(Ordering::SeqCst), 1);
    assert_eq!(skip_max.load(Ordering::SeqCst), 1);

    allow_gate.notify_waiters();
    skip_gate.notify_one();
    yield_rounds(4).await;
    assert_eq!(allow_active.load(Ordering::SeqCst), 0);
    assert_eq!(skip_active.load(Ordering::SeqCst), 0);

    h_allow.dispose();
    h_skip.dispose();
    root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn named_cron_async_allow_concurrent_overlaps_and_tracks_running_state() {
    let root = Context::new();
    let timer = TimerService::for_context(&root);

    let gate1 = Arc::new(Notify::new());
    let gate2 = Arc::new(Notify::new());
    let barrier = Arc::new(Barrier::new(2));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_concurrent = Arc::new(AtomicUsize::new(0));
    let call_idx = Arc::new(AtomicUsize::new(0));

    let (g1, g2, bar, cur, max_c, idx) = (
        Arc::clone(&gate1),
        Arc::clone(&gate2),
        Arc::clone(&barrier),
        Arc::clone(&in_flight),
        Arc::clone(&max_concurrent),
        Arc::clone(&call_idx),
    );
    let sched = CronSchedule::parse("* * * * * *").unwrap();
    let handle = timer
        .named_cron_async(
            "concurrent-cron",
            sched,
            ConflictPolicy::Reject,
            OverlapPolicy::AllowConcurrent,
            move || {
                let my_idx = idx.fetch_add(1, Ordering::SeqCst);
                let gate = if my_idx == 0 {
                    Arc::clone(&g1)
                } else {
                    Arc::clone(&g2)
                };
                let (bar, cur, max_c) = (Arc::clone(&bar), Arc::clone(&cur), Arc::clone(&max_c));
                async move {
                    let active = cur.fetch_add(1, Ordering::SeqCst) + 1;
                    max_c.fetch_max(active, Ordering::SeqCst);
                    if my_idx < 2 {
                        bar.wait().await;
                    }
                    gate.notified().await;
                    cur.fetch_sub(1, Ordering::SeqCst);
                }
            },
        )
        .unwrap();

    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(4).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(4).await;

    assert_eq!(in_flight.load(Ordering::SeqCst), 2);
    assert_eq!(max_concurrent.load(Ordering::SeqCst), 2);
    let info = timer.get_named_timer("concurrent-cron").unwrap();
    assert!(info.running);
    assert_eq!(info.run_count, 2);
    assert_eq!(info.skipped_count, 0);

    // Pause so no 3rd tick starts while draining
    assert!(timer.pause_named_timer("concurrent-cron"));

    gate1.notify_one();
    yield_rounds(4).await;
    assert_eq!(in_flight.load(Ordering::SeqCst), 1);
    assert!(timer.get_named_timer("concurrent-cron").unwrap().running);

    gate2.notify_one();
    yield_rounds(4).await;
    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
    assert!(!timer.get_named_timer("concurrent-cron").unwrap().running);

    handle.dispose();
    assert!(timer.get_named_timer("concurrent-cron").is_none());
    root.fiber().dispose().await.unwrap();
}
