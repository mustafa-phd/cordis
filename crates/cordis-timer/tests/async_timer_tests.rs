use cordis_timer::OverlapPolicy;

#[test]
fn overlap_policy_default_and_postcard_round_trip() {
    assert_eq!(OverlapPolicy::default(), OverlapPolicy::SkipIfRunning);
    for policy in [OverlapPolicy::SkipIfRunning, OverlapPolicy::AllowConcurrent] {
        let bytes = postcard::to_allocvec(&policy).expect("serialize OverlapPolicy");
        let decoded: OverlapPolicy =
            postcard::from_bytes(&bytes).expect("deserialize OverlapPolicy");
        assert_eq!(decoded, policy);
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use cordis_core::{Context, Scoped};
    use cordis_timer::{
        ConflictPolicy, CronSchedule, NamedTimerError, NamedTimerKind, OverlapPolicy, TimerService,
    };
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
    async fn timeout_async_interval_async_and_cron_async_execute_and_respect_dispose() {
        let root = Context::new();
        let timer = TimerService::for_context(&root);

        // 1. timeout_async fires once and does not block sync timeout_cb
        let gate = Arc::new(Notify::new());
        let async_started = Arc::new(AtomicUsize::new(0));
        let async_finished = Arc::new(AtomicUsize::new(0));
        let sync_hits = Arc::new(AtomicUsize::new(0));

        let (g, a_start, a_fin) = (
            Arc::clone(&gate),
            Arc::clone(&async_started),
            Arc::clone(&async_finished),
        );
        let _ta = timer.timeout_async(Duration::from_millis(10), move || async move {
            a_start.fetch_add(1, Ordering::SeqCst);
            g.notified().await;
            a_fin.fetch_add(1, Ordering::SeqCst);
        });
        let sh = Arc::clone(&sync_hits);
        let _ts = timer.timeout_cb(Duration::from_millis(20), move || {
            sh.fetch_add(1, Ordering::SeqCst);
        });

        tokio::time::advance(Duration::from_millis(10)).await;
        yield_rounds(4).await;
        assert_eq!(async_started.load(Ordering::SeqCst), 1);
        assert_eq!(async_finished.load(Ordering::SeqCst), 0);

        // Sync timeout fires while async timeout is still awaiting
        tokio::time::advance(Duration::from_millis(15)).await;
        yield_rounds(4).await;
        assert_eq!(sync_hits.load(Ordering::SeqCst), 1);
        assert_eq!(async_finished.load(Ordering::SeqCst), 0);

        gate.notify_one();
        yield_rounds(4).await;
        assert_eq!(async_finished.load(Ordering::SeqCst), 1);

        // 2. interval_async runs and stops on dispose
        let interval_hits = Arc::new(AtomicUsize::new(0));
        let ih_hits = Arc::clone(&interval_hits);
        let ih = timer.interval_async(
            Duration::from_millis(25),
            OverlapPolicy::SkipIfRunning,
            move || {
                let ih_hits = Arc::clone(&ih_hits);
                async move {
                    ih_hits.fetch_add(1, Ordering::SeqCst);
                }
            },
        );
        tokio::time::advance(Duration::from_millis(25)).await;
        yield_rounds(4).await;
        tokio::time::advance(Duration::from_millis(25)).await;
        yield_rounds(4).await;
        assert_eq!(interval_hits.load(Ordering::SeqCst), 2);
        ih.dispose();
        tokio::time::advance(Duration::from_millis(60)).await;
        yield_rounds(4).await;
        assert_eq!(interval_hits.load(Ordering::SeqCst), 2);

        // 3. cron_async runs every second and stops on dispose
        let cron_hits = Arc::new(AtomicUsize::new(0));
        let ch_hits = Arc::clone(&cron_hits);
        let sched = CronSchedule::parse("* * * * * *").unwrap();
        let ch = timer.cron_async(&sched, OverlapPolicy::SkipIfRunning, move || {
            let ch_hits = Arc::clone(&ch_hits);
            async move {
                ch_hits.fetch_add(1, Ordering::SeqCst);
            }
        });
        tokio::time::advance(Duration::from_secs(2)).await;
        yield_rounds(4).await;
        assert!(cron_hits.load(Ordering::SeqCst) >= 1);
        let before = cron_hits.load(Ordering::SeqCst);
        ch.dispose();
        tokio::time::advance(Duration::from_secs(3)).await;
        yield_rounds(4).await;
        assert_eq!(cron_hits.load(Ordering::SeqCst), before);

        root.fiber().dispose().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn named_timeout_async_tracks_running_state_and_cleans_up() {
        let root = Context::new();
        let timer = TimerService::for_context(&root);

        let gate = Arc::new(Notify::new());
        let g = Arc::clone(&gate);
        let _h = timer
            .named_timeout_async(
                "async-once",
                Duration::from_millis(20),
                ConflictPolicy::Reject,
                move || async move {
                    g.notified().await;
                },
            )
            .unwrap();

        let initial = timer.get_named_timer("async-once").unwrap();
        assert_eq!(initial.kind, NamedTimerKind::Timeout { delay_ms: 20 });
        assert!(!initial.running);
        assert_eq!(initial.run_count, 0);
        assert!(initial.next_run_utc_ms.is_some());

        // Advance to fire the timeout; future is now awaiting gate
        tokio::time::advance(Duration::from_millis(20)).await;
        yield_rounds(4).await;
        let while_running = timer.get_named_timer("async-once").unwrap();
        assert!(while_running.running);
        assert_eq!(while_running.run_count, 1);
        assert!(while_running.last_run_utc_ms.is_some());
        assert!(while_running.next_run_utc_ms.is_none());

        // Reject duplicate while running
        assert_eq!(
            timer
                .named_timeout_async(
                    "async-once",
                    Duration::from_millis(10),
                    ConflictPolicy::Reject,
                    || async {}
                )
                .err(),
            Some(NamedTimerError::AlreadyExists("async-once".into()))
        );

        // Complete the future -> entry is cleaned up
        gate.notify_one();
        yield_rounds(4).await;
        assert!(timer.get_named_timer("async-once").is_none());

        root.fiber().dispose().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn skip_if_running_prevents_overlap_tracks_running_skipped_and_next_run() {
        let root = Context::new();
        let timer = TimerService::for_context(&root);

        let gate = Arc::new(Notify::new());
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));

        let (g, cur, max_c, st) = (
            Arc::clone(&gate),
            Arc::clone(&in_flight),
            Arc::clone(&max_concurrent),
            Arc::clone(&started),
        );
        let handle = timer
            .named_interval_async(
                "slow-interval",
                Duration::from_millis(20),
                ConflictPolicy::Reject,
                OverlapPolicy::SkipIfRunning,
                move || {
                    let (g, cur, max_c, st) = (
                        Arc::clone(&g),
                        Arc::clone(&cur),
                        Arc::clone(&max_c),
                        Arc::clone(&st),
                    );
                    async move {
                        let active = cur.fetch_add(1, Ordering::SeqCst) + 1;
                        max_c.fetch_max(active, Ordering::SeqCst);
                        st.fetch_add(1, Ordering::SeqCst);
                        g.notified().await;
                        cur.fetch_sub(1, Ordering::SeqCst);
                    }
                },
            )
            .unwrap();

        // First tick starts the async job
        tokio::time::advance(Duration::from_millis(20)).await;
        yield_rounds(4).await;
        let info1 = timer.get_named_timer("slow-interval").unwrap();
        assert!(info1.running);
        assert_eq!(info1.run_count, 1);
        assert_eq!(info1.skipped_count, 0);
        let next1 = info1.next_run_utc_ms.expect("next_run_utc_ms must be set");

        // Next 3 ticks overlap and must be skipped while advancing next_run_utc_ms
        for expected_skips in 1..=3u64 {
            tokio::time::advance(Duration::from_millis(20)).await;
            yield_rounds(4).await;
            let info = timer.get_named_timer("slow-interval").unwrap();
            assert!(info.running);
            assert_eq!(info.run_count, 1);
            assert_eq!(info.skipped_count, expected_skips);
            assert!(
                info.next_run_utc_ms.unwrap() >= next1 + (expected_skips as i64) * 20,
                "next_run_utc_ms should advance on skipped ticks"
            );
        }
        assert_eq!(started.load(Ordering::SeqCst), 1);
        assert_eq!(max_concurrent.load(Ordering::SeqCst), 1);

        // Finish first run -> running becomes false
        gate.notify_one();
        yield_rounds(4).await;
        let after_finish = timer.get_named_timer("slow-interval").unwrap();
        assert!(!after_finish.running);
        assert_eq!(after_finish.run_count, 1);
        assert_eq!(after_finish.skipped_count, 3);

        // Next tick runs cleanly
        tokio::time::advance(Duration::from_millis(20)).await;
        yield_rounds(4).await;
        let second_run = timer.get_named_timer("slow-interval").unwrap();
        assert!(second_run.running);
        assert_eq!(second_run.run_count, 2);
        assert_eq!(second_run.skipped_count, 3);
        assert_eq!(max_concurrent.load(Ordering::SeqCst), 1);

        gate.notify_one();
        yield_rounds(4).await;
        assert!(!timer.get_named_timer("slow-interval").unwrap().running);

        handle.dispose();
        assert!(timer.get_named_timer("slow-interval").is_none());
        root.fiber().dispose().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn named_cron_async_skip_if_running_tracks_skipped_and_next_run() {
        let root = Context::new();
        let timer = TimerService::for_context(&root);

        let gate = Arc::new(Notify::new());
        let g = Arc::clone(&gate);
        let sched = CronSchedule::parse("* * * * * *").unwrap();
        let handle = timer
            .named_cron_async(
                "slow-cron",
                sched,
                ConflictPolicy::Reject,
                OverlapPolicy::SkipIfRunning,
                move || {
                    let g = Arc::clone(&g);
                    async move {
                        g.notified().await;
                    }
                },
            )
            .unwrap();

        // Advance 1s to trigger first cron tick
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_rounds(4).await;
        let info1 = timer.get_named_timer("slow-cron").unwrap();
        assert!(info1.running);
        assert_eq!(info1.run_count, 1);
        assert_eq!(info1.skipped_count, 0);
        let next1 = info1.next_run_utc_ms.unwrap();

        // Advance 2 more seconds while first run is blocked
        for expected_skips in 1..=2u64 {
            tokio::time::advance(Duration::from_secs(1)).await;
            yield_rounds(4).await;
            let info = timer.get_named_timer("slow-cron").unwrap();
            assert!(info.running);
            assert_eq!(info.run_count, 1);
            assert_eq!(info.skipped_count, expected_skips);
            assert!(info.next_run_utc_ms.unwrap() > next1);
        }

        gate.notify_one();
        yield_rounds(4).await;
        assert!(!timer.get_named_timer("slow-cron").unwrap().running);

        // Next second fires run #2
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_rounds(4).await;
        let info2 = timer.get_named_timer("slow-cron").unwrap();
        assert!(info2.running);
        assert_eq!(info2.run_count, 2);
        assert_eq!(info2.skipped_count, 2);

        handle.dispose();
        assert!(timer.get_named_timer("slow-cron").is_none());
        root.fiber().dispose().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn allow_concurrent_runs_overlapping_ticks_and_tracks_active_count() {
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
        let handle = timer
            .named_interval_async(
                "concurrent-interval",
                Duration::from_millis(20),
                ConflictPolicy::Reject,
                OverlapPolicy::AllowConcurrent,
                move || {
                    let my_idx = idx.fetch_add(1, Ordering::SeqCst);
                    let gate = if my_idx == 0 {
                        Arc::clone(&g1)
                    } else {
                        Arc::clone(&g2)
                    };
                    let (bar, cur, max_c) =
                        (Arc::clone(&bar), Arc::clone(&cur), Arc::clone(&max_c));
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

        // Trigger two overlapping ticks
        tokio::time::advance(Duration::from_millis(20)).await;
        yield_rounds(4).await;
        tokio::time::advance(Duration::from_millis(20)).await;
        yield_rounds(4).await;

        assert_eq!(in_flight.load(Ordering::SeqCst), 2);
        assert_eq!(max_concurrent.load(Ordering::SeqCst), 2);
        let info = timer.get_named_timer("concurrent-interval").unwrap();
        assert!(info.running);
        assert_eq!(info.run_count, 2);
        assert_eq!(info.skipped_count, 0);

        // Pause so no 3rd tick starts while we drain the two active runs
        assert!(timer.pause_named_timer("concurrent-interval"));

        // Finish run #1 -> run #2 is still active so running must remain true
        gate1.notify_one();
        yield_rounds(4).await;
        assert_eq!(in_flight.load(Ordering::SeqCst), 1);
        assert!(
            timer
                .get_named_timer("concurrent-interval")
                .unwrap()
                .running
        );

        // Finish run #2 -> all runs finished so running becomes false
        gate2.notify_one();
        yield_rounds(4).await;
        assert_eq!(in_flight.load(Ordering::SeqCst), 0);
        assert!(
            !timer
                .get_named_timer("concurrent-interval")
                .unwrap()
                .running
        );

        handle.dispose();
        assert!(timer.get_named_timer("concurrent-interval").is_none());
        root.fiber().dispose().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn handle_dispose_and_fiber_dispose_cancel_in_flight_async_futures() {
        // 1. TimerHandle::dispose cancels all in-flight concurrent runs and cleans up registry
        let root = Context::new();
        let timer = TimerService::for_context(&root);

        let dropped = Arc::new(AtomicUsize::new(0));
        let d = Arc::clone(&dropped);
        let handle = timer
            .named_interval_async(
                "dispose-me",
                Duration::from_millis(15),
                ConflictPolicy::Reject,
                OverlapPolicy::AllowConcurrent,
                move || {
                    let d = Arc::clone(&d);
                    async move {
                        let _flag = DropFlag(d);
                        std::future::pending::<()>().await;
                    }
                },
            )
            .unwrap();

        tokio::time::advance(Duration::from_millis(15)).await;
        yield_rounds(4).await;
        tokio::time::advance(Duration::from_millis(15)).await;
        yield_rounds(4).await;
        assert!(timer.get_named_timer("dispose-me").unwrap().running);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);

        handle.dispose();
        assert!(timer.get_named_timer("dispose-me").is_none());
        yield_rounds(4).await;
        assert_eq!(dropped.load(Ordering::SeqCst), 2);

        // 2. Disposing caller fiber cancels its in-flight async future without affecting sibling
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

        let dropped_a = Arc::new(AtomicUsize::new(0));
        let da = Arc::clone(&dropped_a);
        let _ha = scoped_a
            .named_interval_async(
                "fiber-a",
                Duration::from_millis(15),
                ConflictPolicy::Reject,
                OverlapPolicy::SkipIfRunning,
                move || {
                    let da = Arc::clone(&da);
                    async move {
                        let _flag = DropFlag(da);
                        std::future::pending::<()>().await;
                    }
                },
            )
            .unwrap();

        let hits_b = Arc::new(AtomicUsize::new(0));
        let hb = Arc::clone(&hits_b);
        let _hb = scoped_b
            .named_interval_async(
                "fiber-b",
                Duration::from_millis(15),
                ConflictPolicy::Reject,
                OverlapPolicy::SkipIfRunning,
                move || {
                    let hb = Arc::clone(&hb);
                    async move {
                        hb.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .unwrap();

        tokio::time::advance(Duration::from_millis(15)).await;
        yield_rounds(4).await;
        assert!(base.get_named_timer("fiber-a").unwrap().running);
        assert_eq!(hits_b.load(Ordering::SeqCst), 1);

        caller_a.fiber().dispose().await.unwrap();
        yield_rounds(4).await;
        assert!(base.get_named_timer("fiber-a").is_none());
        assert_eq!(dropped_a.load(Ordering::SeqCst), 1);

        // Sibling caller_b continues running
        tokio::time::advance(Duration::from_millis(15)).await;
        yield_rounds(4).await;
        assert_eq!(hits_b.load(Ordering::SeqCst), 2);

        // 3. Disposing provider fiber cancels remaining async timeout & interval futures
        let dropped_timeout = Arc::new(AtomicUsize::new(0));
        let dt = Arc::clone(&dropped_timeout);
        let _ht = scoped_b
            .named_timeout_async(
                "fiber-b-timeout",
                Duration::from_millis(10),
                ConflictPolicy::Reject,
                move || async move {
                    let _flag = DropFlag(dt);
                    std::future::pending::<()>().await;
                },
            )
            .unwrap();
        tokio::time::advance(Duration::from_millis(10)).await;
        yield_rounds(4).await;
        assert!(base.get_named_timer("fiber-b-timeout").unwrap().running);

        provider.fiber().dispose().await.unwrap();
        yield_rounds(4).await;
        assert_eq!(dropped_timeout.load(Ordering::SeqCst), 1);
        assert!(base.get_named_timer("fiber-b-timeout").is_none());
        assert!(base.get_named_timer("fiber-b").is_none());

        caller_b.fiber().dispose().await.unwrap();
        root.fiber().dispose().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn panicking_async_callback_resets_running_and_does_not_lock_out_future_ticks() {
        let root = Context::new();
        let timer = TimerService::for_context(&root);

        // 1. Panic inside awaited future resets running=false and next ticks still run
        let attempts = Arc::new(AtomicUsize::new(0));
        let successes = Arc::new(AtomicUsize::new(0));
        let (att, suc) = (Arc::clone(&attempts), Arc::clone(&successes));
        let handle = timer
            .named_interval_async(
                "panic-async",
                Duration::from_millis(20),
                ConflictPolicy::Reject,
                OverlapPolicy::SkipIfRunning,
                move || {
                    let (att, suc) = (Arc::clone(&att), Arc::clone(&suc));
                    async move {
                        let n = att.fetch_add(1, Ordering::SeqCst);
                        tokio::task::yield_now().await;
                        if n == 0 {
                            panic!("intentional async callback panic");
                        }
                        suc.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .unwrap();

        tokio::time::advance(Duration::from_millis(20)).await;
        yield_rounds(6).await;
        let after_panic = timer.get_named_timer("panic-async").unwrap();
        assert!(!after_panic.running);
        assert_eq!(after_panic.run_count, 1);
        assert_eq!(after_panic.skipped_count, 0);
        assert_eq!(successes.load(Ordering::SeqCst), 0);

        // Subsequent tick must NOT be locked out
        tokio::time::advance(Duration::from_millis(20)).await;
        yield_rounds(6).await;
        let after_recovery = timer.get_named_timer("panic-async").unwrap();
        assert!(!after_recovery.running);
        assert_eq!(after_recovery.run_count, 2);
        assert_eq!(after_recovery.skipped_count, 0);
        assert_eq!(successes.load(Ordering::SeqCst), 1);
        handle.dispose();

        // 2. Sync panic inside closure factory also resets running=false and allows future ticks
        let factory_attempts = Arc::new(AtomicUsize::new(0));
        let factory_successes = Arc::new(AtomicUsize::new(0));
        let (fa, fs) = (
            Arc::clone(&factory_attempts),
            Arc::clone(&factory_successes),
        );
        let handle2 = timer
            .named_interval_async(
                "panic-factory",
                Duration::from_millis(20),
                ConflictPolicy::Reject,
                OverlapPolicy::SkipIfRunning,
                move || {
                    let n = fa.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        panic!("intentional factory panic");
                    }
                    let fs = Arc::clone(&fs);
                    async move {
                        fs.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .unwrap();

        tokio::time::advance(Duration::from_millis(20)).await;
        yield_rounds(6).await;
        let info_p = timer.get_named_timer("panic-factory").unwrap();
        assert!(!info_p.running);
        assert_eq!(info_p.skipped_count, 0);

        tokio::time::advance(Duration::from_millis(20)).await;
        yield_rounds(6).await;
        let info_ok = timer.get_named_timer("panic-factory").unwrap();
        assert!(!info_ok.running);
        assert_eq!(factory_successes.load(Ordering::SeqCst), 1);
        handle2.dispose();

        root.fiber().dispose().await.unwrap();
    }
}
