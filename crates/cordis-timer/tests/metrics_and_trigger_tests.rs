use cordis_timer::{NamedTimerInfo, NamedTimerKind};

#[test]
fn postcard_roundtrip_preserves_all_named_timer_telemetry_fields() {
    let cases = [
        NamedTimerInfo {
            name: "never-run".into(),
            kind: NamedTimerKind::Timeout { delay_ms: 5_000 },
            next_run_utc_ms: Some(1_781_514_000_000),
            paused: false,
            last_run_utc_ms: None,
            run_count: 0,
            skipped_count: 0,
            running: false,
        },
        NamedTimerInfo {
            name: "active-async-cron".into(),
            kind: NamedTimerKind::Cron {
                expression: "*/5 * * * *".into(),
                utc_offset_secs: 10_800,
            },
            next_run_utc_ms: Some(1_781_514_300_000),
            paused: true,
            last_run_utc_ms: Some(1_781_514_000_000),
            run_count: 42,
            skipped_count: 3,
            running: true,
        },
    ];

    for info in cases {
        let bytes = info.to_postcard().unwrap();
        let decoded = NamedTimerInfo::from_postcard(&bytes).unwrap();
        assert_eq!(decoded, info);
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_metrics_and_trigger_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use cordis_timer::{CancellationScope, ConflictPolicy, OverlapPolicy, TimerService};
    use tokio::sync::Notify;

    async fn advance_and_settle(ms: u64) {
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(ms)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }

    async fn settle() {
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn async_named_timer_tracks_last_run_run_count_skipped_count_and_running() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope);

        let gate = Arc::new(Notify::new());
        let g = Arc::clone(&gate);
        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);

        let handle = timer
            .named_interval_async(
                "sync-worker",
                Duration::from_millis(100),
                ConflictPolicy::Reject,
                OverlapPolicy::Skip,
                move || {
                    let g = Arc::clone(&g);
                    let h = Arc::clone(&h);
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        g.notified().await;
                    }
                },
            )
            .unwrap();

        // Initial metrics before any tick.
        let initial = timer.get_named_timer("sync-worker").unwrap();
        assert_eq!(initial.last_run_utc_ms, None);
        assert_eq!(initial.run_count, 0);
        assert_eq!(initial.skipped_count, 0);
        assert!(!initial.running);

        // First tick starts async execution and blocks on `gate`.
        advance_and_settle(100).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let while_running = timer.get_named_timer("sync-worker").unwrap();
        assert!(while_running.last_run_utc_ms.is_some());
        assert_eq!(while_running.run_count, 1);
        assert_eq!(while_running.skipped_count, 0);
        assert!(while_running.running);

        // Next 3 ticks while still running increment `skipped_count` without incrementing `run_count`.
        advance_and_settle(100).await;
        advance_and_settle(100).await;
        advance_and_settle(100).await;

        let after_skips = timer.get_named_timer("sync-worker").unwrap();
        assert_eq!(after_skips.run_count, 1);
        assert_eq!(after_skips.skipped_count, 3);
        assert!(after_skips.running);

        // `list_named_timers` reports the same live telemetry.
        let listed = timer.list_named_timers();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].run_count, 1);
        assert_eq!(listed[0].skipped_count, 3);
        assert!(listed[0].running);

        // Complete the in-flight execution; `running` drops back to `false`.
        gate.notify_one();
        settle().await;
        let after_finish = timer.get_named_timer("sync-worker").unwrap();
        assert!(!after_finish.running);
        assert_eq!(after_finish.run_count, 1);
        assert_eq!(after_finish.skipped_count, 3);

        // Next tick runs normally and increments `run_count` to 2.
        advance_and_settle(100).await;
        let second_run = timer.get_named_timer("sync-worker").unwrap();
        assert_eq!(second_run.run_count, 2);
        assert_eq!(second_run.skipped_count, 3);
        assert!(second_run.running);

        handle.dispose();
        gate.notify_one();
        settle().await;
    }

    #[tokio::test(start_paused = true)]
    async fn async_named_timer_running_recovers_after_panic_and_handles_concurrent_allow() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope);

        // 1. Panic recovery resets `running` to false via ActiveRunGuard.
        let should_panic = Arc::new(AtomicBool::new(true));
        let sp = Arc::clone(&should_panic);
        let h_panic = timer
            .named_interval_async(
                "panicky",
                Duration::from_millis(50),
                ConflictPolicy::Reject,
                OverlapPolicy::Skip,
                move || {
                    let sp = Arc::clone(&sp);
                    async move {
                        if sp.swap(false, Ordering::SeqCst) {
                            panic!("boom");
                        }
                    }
                },
            )
            .unwrap();

        advance_and_settle(50).await;
        let info = timer.get_named_timer("panicky").unwrap();
        assert_eq!(info.run_count, 1);
        assert_eq!(info.skipped_count, 0);
        assert!(!info.running);
        h_panic.dispose();

        // 2. OverlapPolicy::Allow stays `running == true` until ALL concurrent runs finish.
        let gate1 = Arc::new(Notify::new());
        let g1 = Arc::clone(&gate1);
        let h_allow = timer
            .named_interval_async(
                "concurrent",
                Duration::from_millis(50),
                ConflictPolicy::Reject,
                OverlapPolicy::Allow,
                move || {
                    let g1 = Arc::clone(&g1);
                    async move {
                        g1.notified().await;
                    }
                },
            )
            .unwrap();

        advance_and_settle(50).await;
        advance_and_settle(50).await;
        let info = timer.get_named_timer("concurrent").unwrap();
        assert_eq!(info.run_count, 2);
        assert_eq!(info.skipped_count, 0);
        assert!(info.running);

        // Release only one of the two active runs: still running.
        gate1.notify_one();
        settle().await;
        assert!(timer.get_named_timer("concurrent").unwrap().running);

        // Release the second run: now idle.
        gate1.notify_one();
        settle().await;
        assert!(!timer.get_named_timer("concurrent").unwrap().running);
        h_allow.dispose();
    }

    #[tokio::test(start_paused = true)]
    async fn trigger_named_timer_works_for_cron_interval_and_paused_without_unpausing() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope);

        // Missing timer returns false.
        assert!(!timer.trigger_named_timer("does-not-exist"));

        // 1. Named cron job triggered on demand before its scheduled time.
        let cron_hits = Arc::new(AtomicUsize::new(0));
        let ch = Arc::clone(&cron_hits);
        let _cron = timer
            .named_cron_expr_cb(
                "daily-job",
                "0 0 1 1 *",
                ConflictPolicy::Reject,
                move || {
                    ch.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();

        assert!(timer.trigger_named_timer("daily-job"));
        assert_eq!(cron_hits.load(Ordering::SeqCst), 1);
        let cron_info = timer.get_named_timer("daily-job").unwrap();
        assert_eq!(cron_info.run_count, 1);
        assert!(cron_info.last_run_utc_ms.is_some());
        assert!(!cron_info.running);

        // 2. Named interval triggered on demand, including while paused.
        let int_hits = Arc::new(AtomicUsize::new(0));
        let ih = Arc::clone(&int_hits);
        let _interval = timer
            .named_interval_cb(
                "poll-job",
                Duration::from_millis(100),
                ConflictPolicy::Reject,
                move || {
                    ih.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();

        assert!(timer.trigger_named_timer("poll-job"));
        assert_eq!(int_hits.load(Ordering::SeqCst), 1);

        // Pause the interval; triggering fires immediately WITHOUT unpausing its schedule.
        assert!(timer.pause_named_timer("poll-job"));
        assert!(timer.trigger_named_timer("poll-job"));
        assert_eq!(int_hits.load(Ordering::SeqCst), 2);
        assert_eq!(timer.is_named_timer_paused("poll-job"), Some(true));

        let poll_info = timer.get_named_timer("poll-job").unwrap();
        assert!(poll_info.paused);
        assert_eq!(poll_info.run_count, 2);
        assert!(poll_info.last_run_utc_ms.is_some());

        // Advancing time while paused must NOT fire scheduled ticks.
        advance_and_settle(300).await;
        assert_eq!(int_hits.load(Ordering::SeqCst), 2);
        assert_eq!(timer.get_named_timer("poll-job").unwrap().run_count, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn trigger_named_timer_oneshot_timeout_fires_once_and_cleans_up() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope.clone());

        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let _handle = timer
            .named_timeout_cb(
                "oneshot",
                Duration::from_secs(10),
                ConflictPolicy::Reject,
                move || {
                    h.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();

        assert!(timer.has_named_timer("oneshot"));

        // Manual trigger fires immediately, removes entry, aborts sleep task, and removes disposer.
        assert!(timer.trigger_named_timer("oneshot"));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(!timer.has_named_timer("oneshot"));
        assert_eq!(timer.named_timer_count(), 0);

        // Subsequent manual trigger returns false and does not double-fire.
        assert!(!timer.trigger_named_timer("oneshot"));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Advancing past the original 10s deadline must NOT double-fire.
        advance_and_settle(15_000).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn trigger_named_timer_on_disposed_service_returns_false() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope.clone());

        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let _handle = timer
            .named_interval_cb(
                "job",
                Duration::from_secs(5),
                ConflictPolicy::Reject,
                move || {
                    h.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();

        scope.dispose();
        assert!(!timer.trigger_named_timer("job"));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn trigger_named_timer_allows_reentrant_get_and_cancel_without_deadlock() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope);

        let observed_running = Arc::new(AtomicBool::new(false));
        let observed_run_count = Arc::new(AtomicUsize::new(0));
        let observed_last_run = Arc::new(AtomicBool::new(false));
        let canceled_inside = Arc::new(AtomicBool::new(false));

        let timer_cb = timer.clone();
        let obs_running = Arc::clone(&observed_running);
        let obs_count = Arc::clone(&observed_run_count);
        let obs_last = Arc::clone(&observed_last_run);
        let canceled = Arc::clone(&canceled_inside);

        let _handle = timer
            .named_interval_cb(
                "self-inspecting",
                Duration::from_secs(60),
                ConflictPolicy::Reject,
                move || {
                    // Re-entrant `get_named_timer` must not deadlock and must see live `running == true`.
                    let info = timer_cb.get_named_timer("self-inspecting").unwrap();
                    obs_running.store(info.running, Ordering::SeqCst);
                    obs_count.store(info.run_count as usize, Ordering::SeqCst);
                    obs_last.store(info.last_run_utc_ms.is_some(), Ordering::SeqCst);
                    // Re-entrant `cancel_named_timer` must not deadlock.
                    canceled.store(
                        timer_cb.cancel_named_timer("self-inspecting"),
                        Ordering::SeqCst,
                    );
                },
            )
            .unwrap();

        assert!(timer.trigger_named_timer("self-inspecting"));
        assert!(observed_running.load(Ordering::SeqCst));
        assert_eq!(observed_run_count.load(Ordering::SeqCst), 1);
        assert!(observed_last_run.load(Ordering::SeqCst));
        assert!(canceled_inside.load(Ordering::SeqCst));
        assert!(!timer.has_named_timer("self-inspecting"));
    }
}
