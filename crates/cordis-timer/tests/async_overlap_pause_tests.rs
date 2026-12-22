use cordis_timer::{NamedTimerInfo, NamedTimerKind, OverlapPolicy, TimerError};

#[test]
fn postcard_roundtrip_for_overlap_policy_and_named_timer_info_paused() {
    for policy in [OverlapPolicy::Allow, OverlapPolicy::Skip] {
        let bytes = policy.to_postcard().unwrap();
        assert_eq!(OverlapPolicy::from_postcard(&bytes).unwrap(), policy);
        let raw = postcard::to_allocvec(&policy).unwrap();
        assert_eq!(postcard::from_bytes::<OverlapPolicy>(&raw).unwrap(), policy);
    }

    assert_eq!(OverlapPolicy::default(), OverlapPolicy::Allow);

    for err in [
        TimerError::Disposed,
        TimerError::Thrown("aborted".into()),
        TimerError::Timeout,
    ] {
        let raw = postcard::to_allocvec(&err).unwrap();
        assert_eq!(postcard::from_bytes::<TimerError>(&raw).unwrap(), err);
    }
    assert_eq!(TimerError::Timeout.to_string(), "Timer drain timed out");

    for paused in [false, true] {
        let info = NamedTimerInfo {
            name: "sync-job".into(),
            kind: NamedTimerKind::Interval { delay_ms: 500 },
            next_run_utc_ms: Some(1_781_514_000_000),
            paused,
            last_run_utc_ms: Some(1_781_513_999_500),
            run_count: 7,
            skipped_count: 2,
            running: !paused,
        };
        let bytes = info.to_postcard().unwrap();
        let decoded = NamedTimerInfo::from_postcard(&bytes).unwrap();
        assert_eq!(decoded, info);
        assert_eq!(decoded.paused, paused);
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_async_overlap_pause_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use cordis_core::Context;
    use cordis_timer::{
        ConflictPolicy, CronSchedule, NamedTimerError, NamedTimerKind, OverlapPolicy, TimerError,
        TimerExt, TimerService,
    };
    use tokio::sync::Notify;

    async fn advance_and_settle(ms: u64) {
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(ms)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn interval_async_allow_runs_concurrently_without_stalling_scheduler_ticks() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        let started = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));

        let s = Arc::clone(&started);
        let a = Arc::clone(&active);
        let m = Arc::clone(&max_active);
        let c = Arc::clone(&completed);

        // Each tick takes 250ms while the interval is 100ms.
        let handle = timer.interval_async(
            Duration::from_millis(100),
            OverlapPolicy::Allow,
            move || {
                let s = Arc::clone(&s);
                let a = Arc::clone(&a);
                let m = Arc::clone(&m);
                let c = Arc::clone(&c);
                async move {
                    s.fetch_add(1, Ordering::SeqCst);
                    let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
                    m.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    a.fetch_sub(1, Ordering::SeqCst);
                    c.fetch_add(1, Ordering::SeqCst);
                }
            },
        );

        // At 100ms, 200ms, 300ms: 3 ticks must have started even though each takes 250ms.
        advance_and_settle(100).await;
        assert_eq!(started.load(Ordering::SeqCst), 1);
        advance_and_settle(100).await;
        assert_eq!(started.load(Ordering::SeqCst), 2);
        advance_and_settle(100).await;
        assert_eq!(started.load(Ordering::SeqCst), 3);
        assert!(
            max_active.load(Ordering::SeqCst) >= 2,
            "slow async jobs under OverlapPolicy::Allow must overlap concurrently"
        );

        handle.dispose();
        advance_and_settle(500).await;
        assert_eq!(started.load(Ordering::SeqCst), 3);
        assert_eq!(completed.load(Ordering::SeqCst), 3);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn interval_async_skip_enforces_single_flight_and_recovers_after_completion() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        let started = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());

        let s = Arc::clone(&started);
        let a = Arc::clone(&active);
        let m = Arc::clone(&max_active);
        let r = Arc::clone(&release);

        let handle =
            timer.interval_async(Duration::from_millis(100), OverlapPolicy::Skip, move || {
                let s = Arc::clone(&s);
                let a = Arc::clone(&a);
                let m = Arc::clone(&m);
                let r = Arc::clone(&r);
                async move {
                    s.fetch_add(1, Ordering::SeqCst);
                    let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
                    m.fetch_max(cur, Ordering::SeqCst);
                    r.notified().await;
                    a.fetch_sub(1, Ordering::SeqCst);
                }
            });

        // First tick starts the job.
        advance_and_settle(100).await;
        assert_eq!(started.load(Ordering::SeqCst), 1);
        assert_eq!(active.load(Ordering::SeqCst), 1);

        // Next 3 ticks occur while the first job is still active and must be skipped.
        advance_and_settle(100).await;
        advance_and_settle(100).await;
        advance_and_settle(100).await;
        assert_eq!(started.load(Ordering::SeqCst), 1);
        assert_eq!(max_active.load(Ordering::SeqCst), 1);

        // Complete the active job; the very next tick must run again.
        release.notify_one();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(active.load(Ordering::SeqCst), 0);

        advance_and_settle(100).await;
        assert_eq!(started.load(Ordering::SeqCst), 2);
        assert_eq!(max_active.load(Ordering::SeqCst), 1);

        handle.dispose();
        release.notify_one();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overlap_skip_recovers_after_panic_in_async_handler() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        let attempts = Arc::new(AtomicUsize::new(0));
        let should_panic = Arc::new(AtomicBool::new(true));

        let att = Arc::clone(&attempts);
        let sp = Arc::clone(&should_panic);

        let handle =
            timer.interval_async(Duration::from_millis(50), OverlapPolicy::Skip, move || {
                let att = Arc::clone(&att);
                let sp = Arc::clone(&sp);
                async move {
                    att.fetch_add(1, Ordering::SeqCst);
                    if sp.swap(false, Ordering::SeqCst) {
                        panic!("boom inside async job");
                    }
                }
            });

        // First tick panics; RAII guard must release in_flight.
        advance_and_settle(50).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        // Second tick must succeed cleanly.
        advance_and_settle(50).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);

        handle.dispose();
    }

    #[tokio::test(start_paused = true)]
    async fn cron_async_and_named_cron_async_run_without_stalling_and_respect_overlap() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        // Anonymous cron_async with OverlapPolicy::Allow
        let anon_hits = Arc::new(AtomicUsize::new(0));
        let ah = Arc::clone(&anon_hits);
        let sched = CronSchedule::parse("* * * * * *").unwrap();
        let anon_handle = timer.cron_async(&sched, OverlapPolicy::Allow, move || {
            let ah = Arc::clone(&ah);
            async move {
                ah.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(2500)).await;
            }
        });

        // Named cron_expr_async with OverlapPolicy::Skip
        let named_hits = Arc::new(AtomicUsize::new(0));
        let nh = Arc::clone(&named_hits);
        let gate = Arc::new(Notify::new());
        let g = Arc::clone(&gate);
        let _named_handle = timer
            .named_cron_expr_async(
                "db-sync",
                "* * * * * *",
                ConflictPolicy::Reject,
                OverlapPolicy::Skip,
                move || {
                    let nh = Arc::clone(&nh);
                    let g = Arc::clone(&g);
                    async move {
                        nh.fetch_add(1, Ordering::SeqCst);
                        g.notified().await;
                    }
                },
            )
            .unwrap();

        let info = timer.get_named_timer("db-sync").unwrap();
        assert!(!info.paused);
        assert_eq!(
            info.kind,
            NamedTimerKind::Cron {
                expression: "* * * * * *".into(),
                utc_offset_secs: 0,
            }
        );

        // Advance 2 seconds: anon (Allow) fires twice, named (Skip) fires once.
        advance_and_settle(1000).await;
        assert_eq!(anon_hits.load(Ordering::SeqCst), 1);
        assert_eq!(named_hits.load(Ordering::SeqCst), 1);

        advance_and_settle(1000).await;
        assert_eq!(anon_hits.load(Ordering::SeqCst), 2);
        assert_eq!(named_hits.load(Ordering::SeqCst), 1);

        // Release gate, advance 1 more second: named (Skip) fires a second time.
        gate.notify_one();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        advance_and_settle(1000).await;
        assert_eq!(named_hits.load(Ordering::SeqCst), 2);

        anon_handle.dispose();
        ctx.fiber().dispose().await.unwrap();
        gate.notify_one();
        assert_eq!(timer.named_timer_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn timer_handle_pause_and_resume_work_on_sync_and_async_timers() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        let sync_hits = Arc::new(AtomicUsize::new(0));
        let sh = Arc::clone(&sync_hits);
        let sync_handle = timer.interval_cb(Duration::from_millis(100), move || {
            sh.fetch_add(1, Ordering::SeqCst);
        });

        let async_hits = Arc::new(AtomicUsize::new(0));
        let ah = Arc::clone(&async_hits);
        let async_handle =
            timer.interval_async(Duration::from_millis(100), OverlapPolicy::Skip, move || {
                let ah = Arc::clone(&ah);
                async move {
                    ah.fetch_add(1, Ordering::SeqCst);
                }
            });

        assert!(!sync_handle.is_paused());
        assert!(!async_handle.is_paused());

        advance_and_settle(100).await;
        assert_eq!(sync_hits.load(Ordering::SeqCst), 1);
        assert_eq!(async_hits.load(Ordering::SeqCst), 1);

        // Pause both handles in O(1) time.
        sync_handle.pause();
        async_handle.pause();
        assert!(sync_handle.is_paused());
        assert!(async_handle.is_paused());

        advance_and_settle(300).await;
        assert_eq!(sync_hits.load(Ordering::SeqCst), 1);
        assert_eq!(async_hits.load(Ordering::SeqCst), 1);

        // Resume both handles; subsequent ticks fire again.
        sync_handle.resume();
        async_handle.resume();
        assert!(!sync_handle.is_paused());
        assert!(!async_handle.is_paused());

        advance_and_settle(100).await;
        advance_and_settle(100).await;
        assert_eq!(sync_hits.load(Ordering::SeqCst), 3);
        assert_eq!(async_hits.load(Ordering::SeqCst), 3);

        sync_handle.dispose();
        async_handle.dispose();
    }

    #[tokio::test(start_paused = true)]
    async fn named_timer_pause_resume_and_metadata_reporting() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        // Missing timer returns false / None.
        assert!(!timer.pause_named_timer("missing"));
        assert!(!timer.resume_named_timer("missing"));
        assert_eq!(timer.is_named_timer_paused("missing"), None);

        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let handle = timer
            .named_interval_async(
                "maintenance-sync",
                Duration::from_millis(100),
                ConflictPolicy::Reject,
                OverlapPolicy::Skip,
                move || {
                    let h = Arc::clone(&h);
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .unwrap();

        assert_eq!(timer.is_named_timer_paused("maintenance-sync"), Some(false));
        assert!(!timer.get_named_timer("maintenance-sync").unwrap().paused);
        assert!(!handle.is_paused());

        advance_and_settle(100).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Pause by name: stays registered, NamedTimerInfo.paused == true, handle.is_paused() == true.
        assert!(timer.pause_named_timer("maintenance-sync"));
        assert!(timer.has_named_timer("maintenance-sync"));
        assert_eq!(timer.is_named_timer_paused("maintenance-sync"), Some(true));
        assert!(timer.get_named_timer("maintenance-sync").unwrap().paused);
        assert!(handle.is_paused());
        let listed = timer.list_named_timers();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].paused);

        // Ticks do not fire while paused.
        advance_and_settle(300).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Resume by name: firing restores and paused becomes false.
        assert!(timer.resume_named_timer("maintenance-sync"));
        assert_eq!(timer.is_named_timer_paused("maintenance-sync"), Some(false));
        assert!(!timer.get_named_timer("maintenance-sync").unwrap().paused);
        assert!(!handle.is_paused());

        advance_and_settle(100).await;
        advance_and_settle(100).await;
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        // ConflictPolicy::Reject still rejects while paused.
        assert!(timer.pause_named_timer("maintenance-sync"));
        assert_eq!(
            timer
                .named_interval_async(
                    "maintenance-sync",
                    Duration::from_millis(50),
                    ConflictPolicy::Reject,
                    OverlapPolicy::Allow,
                    || async {},
                )
                .err(),
            Some(NamedTimerError::AlreadyExists("maintenance-sync".into()))
        );

        // ConflictPolicy::Replace starts fresh with paused == false.
        let new_hits = Arc::new(AtomicUsize::new(0));
        let nh = Arc::clone(&new_hits);
        let _replacement = timer
            .named_cron_async(
                "maintenance-sync",
                CronSchedule::parse("* * * * * *").unwrap(),
                ConflictPolicy::Replace,
                OverlapPolicy::Skip,
                move || {
                    let nh = Arc::clone(&nh);
                    async move {
                        nh.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .unwrap();
        assert_eq!(timer.is_named_timer_paused("maintenance-sync"), Some(false));

        // Pausing the stale handle must NOT pause the replacement.
        handle.pause();
        assert_eq!(timer.is_named_timer_paused("maintenance-sync"), Some(false));

        advance_and_settle(1000).await;
        assert_eq!(new_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn cron_immediate_advance_before_first_poll_fires_deterministically() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let sched = CronSchedule::parse("* * * * * *").unwrap();
        let handle = timer.cron_cb(&sched, move || {
            h.fetch_add(1, Ordering::SeqCst);
        });

        // Intentionally advance paused time BEFORE yielding so the spawned cron task is first
        // polled after the 1000ms virtual jump.
        tokio::time::advance(Duration::from_millis(1000)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Subsequent 1000ms ticks must fire exactly once per second.
        for expected in 2..=5 {
            advance_and_settle(1000).await;
            assert_eq!(hits.load(Ordering::SeqCst), expected);
        }

        handle.dispose();
    }

    #[tokio::test(start_paused = true)]
    async fn cron_repeated_paused_ticks_ignore_sub_second_wall_clock_ticks() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let sched = CronSchedule::parse("* * * * * *").unwrap();
        let handle = timer.cron_cb(&sched, move || {
            h.fetch_add(1, Ordering::SeqCst);
        });

        // Allow real OS wall clock to tick by a sub-second amount while Tokio paused time stays
        // at 0ms: this must not shift anchor_instant or trigger early firing.
        std::thread::sleep(Duration::from_millis(25));
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        for expected in 1..=5 {
            std::thread::sleep(Duration::from_millis(10));
            advance_and_settle(1000).await;
            assert_eq!(hits.load(Ordering::SeqCst), expected);
        }

        handle.dispose();
    }

    #[tokio::test(start_paused = true)]
    async fn interval_async_and_cron_async_dispose_and_wait_drain_in_flight_jobs() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        // Idle drain returns immediately in O(1) even with zero timeout.
        timer.drain().await;
        assert_eq!(timer.drain_timeout(Duration::ZERO).await, Ok(()));

        // 1. interval_async: dispose_and_wait stops new ticks and awaits active job.
        let int_started = Arc::new(AtomicUsize::new(0));
        let int_done = Arc::new(AtomicUsize::new(0));
        let int_gate = Arc::new(Notify::new());
        let (is, id, ig) = (
            Arc::clone(&int_started),
            Arc::clone(&int_done),
            Arc::clone(&int_gate),
        );
        let int_handle =
            timer.interval_async(Duration::from_millis(100), OverlapPolicy::Skip, move || {
                let (is, id, ig) = (Arc::clone(&is), Arc::clone(&id), Arc::clone(&ig));
                async move {
                    is.fetch_add(1, Ordering::SeqCst);
                    ig.notified().await;
                    id.fetch_add(1, Ordering::SeqCst);
                }
            });

        advance_and_settle(100).await;
        assert_eq!(int_started.load(Ordering::SeqCst), 1);
        assert_eq!(int_done.load(Ordering::SeqCst), 0);

        let drain_task = tokio::spawn({
            let h = int_handle.clone();
            async move { h.dispose_and_wait().await }
        });
        advance_and_settle(300).await;
        assert!(!drain_task.is_finished());
        assert_eq!(int_started.load(Ordering::SeqCst), 1);

        int_gate.notify_one();
        drain_task.await.unwrap();
        assert_eq!(int_done.load(Ordering::SeqCst), 1);

        // Already-idle handle returns immediately even with zero timeout.
        assert_eq!(
            int_handle.dispose_and_wait_timeout(Duration::ZERO).await,
            Ok(())
        );

        // 2. cron_async: dispose_and_wait stops cron ticks and awaits active job.
        let cron_started = Arc::new(AtomicUsize::new(0));
        let cron_done = Arc::new(AtomicUsize::new(0));
        let cron_gate = Arc::new(Notify::new());
        let (cs, cd, cg) = (
            Arc::clone(&cron_started),
            Arc::clone(&cron_done),
            Arc::clone(&cron_gate),
        );
        let sched = CronSchedule::parse("* * * * * *").unwrap();
        let cron_handle = timer.cron_async(&sched, OverlapPolicy::Skip, move || {
            let (cs, cd, cg) = (Arc::clone(&cs), Arc::clone(&cd), Arc::clone(&cg));
            async move {
                cs.fetch_add(1, Ordering::SeqCst);
                cg.notified().await;
                cd.fetch_add(1, Ordering::SeqCst);
            }
        });

        advance_and_settle(1000).await;
        assert_eq!(cron_started.load(Ordering::SeqCst), 1);

        let cron_drain = tokio::spawn({
            let h = cron_handle.clone();
            async move { h.dispose_and_wait().await }
        });
        advance_and_settle(2000).await;
        assert!(!cron_drain.is_finished());
        assert_eq!(cron_started.load(Ordering::SeqCst), 1);

        cron_gate.notify_one();
        cron_drain.await.unwrap();
        assert_eq!(cron_done.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn named_interval_async_and_named_cron_async_drain_via_handle_and_service() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        let int_done = Arc::new(AtomicUsize::new(0));
        let int_gate = Arc::new(Notify::new());
        let (id, ig) = (Arc::clone(&int_done), Arc::clone(&int_gate));
        let int_handle = timer
            .named_interval_async(
                "named-int",
                Duration::from_millis(100),
                ConflictPolicy::Reject,
                OverlapPolicy::Skip,
                move || {
                    let (id, ig) = (Arc::clone(&id), Arc::clone(&ig));
                    async move {
                        ig.notified().await;
                        id.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .unwrap();

        let cron_done = Arc::new(AtomicUsize::new(0));
        let cron_gate = Arc::new(Notify::new());
        let (cd, cg) = (Arc::clone(&cron_done), Arc::clone(&cron_gate));
        let _cron_handle = timer
            .named_cron_async(
                "named-cron",
                CronSchedule::parse("* * * * * *").unwrap(),
                ConflictPolicy::Reject,
                OverlapPolicy::Skip,
                move || {
                    let (cd, cg) = (Arc::clone(&cd), Arc::clone(&cg));
                    async move {
                        cg.notified().await;
                        cd.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .unwrap();

        advance_and_settle(1000).await;
        assert!(timer.get_named_timer("named-int").unwrap().running);
        assert!(timer.get_named_timer("named-cron").unwrap().running);

        // Drain the named interval via its TimerHandle first.
        let h_drain = tokio::spawn({
            let h = int_handle.clone();
            async move { h.dispose_and_wait().await }
        });
        tokio::task::yield_now().await;
        assert!(!h_drain.is_finished());
        assert!(!timer.has_named_timer("named-int"));
        int_gate.notify_one();
        h_drain.await.unwrap();
        assert_eq!(int_done.load(Ordering::SeqCst), 1);

        // Drain the remaining named cron via TimerService::drain.
        let svc_drain = tokio::spawn({
            let t = timer.clone();
            async move { t.drain().await }
        });
        advance_and_settle(2000).await;
        assert!(!svc_drain.is_finished());
        assert_eq!(timer.named_timer_count(), 0);

        cron_gate.notify_one();
        svc_drain.await.unwrap();
        assert_eq!(cron_done.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn overlap_allow_concurrent_drain_waits_for_all_in_flight_jobs() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        let started = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Notify::new());
        let (s, c, g) = (
            Arc::clone(&started),
            Arc::clone(&completed),
            Arc::clone(&gate),
        );

        let handle =
            timer.interval_async(Duration::from_millis(50), OverlapPolicy::Allow, move || {
                let (s, c, g) = (Arc::clone(&s), Arc::clone(&c), Arc::clone(&g));
                async move {
                    s.fetch_add(1, Ordering::SeqCst);
                    g.notified().await;
                    c.fetch_add(1, Ordering::SeqCst);
                }
            });

        // Start 3 concurrent overlapping executions.
        for expected in 1..=3 {
            advance_and_settle(50).await;
            assert_eq!(started.load(Ordering::SeqCst), expected);
        }

        let drain_task = tokio::spawn({
            let h = handle.clone();
            async move { h.dispose_and_wait().await }
        });
        advance_and_settle(200).await;
        assert_eq!(started.load(Ordering::SeqCst), 3);
        assert!(!drain_task.is_finished());

        // Completing 2 of 3 jobs must NOT unblock drain_task.
        gate.notify_one();
        gate.notify_one();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(completed.load(Ordering::SeqCst), 2);
        assert!(!drain_task.is_finished());

        // Completing the 3rd job unblocks drain_task immediately.
        gate.notify_one();
        drain_task.await.unwrap();
        assert_eq!(completed.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn drain_timeout_returns_timeout_on_stalled_jobs_and_recovers_when_unblocked() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        let gate = Arc::new(Notify::new());
        let done = Arc::new(AtomicUsize::new(0));
        let (g, d) = (Arc::clone(&gate), Arc::clone(&done));

        let handle =
            timer.interval_async(Duration::from_millis(50), OverlapPolicy::Skip, move || {
                let (g, d) = (Arc::clone(&g), Arc::clone(&d));
                async move {
                    g.notified().await;
                    d.fetch_add(1, Ordering::SeqCst);
                }
            });

        advance_and_settle(50).await;

        // Handle timeout fails with TimerError::Timeout while job is stalled.
        let h_res = tokio::spawn({
            let h = handle.clone();
            async move { h.dispose_and_wait_timeout(Duration::from_millis(100)).await }
        });
        advance_and_settle(100).await;
        assert_eq!(h_res.await.unwrap(), Err(TimerError::Timeout));
        assert_eq!(done.load(Ordering::SeqCst), 0);

        // Service drain_timeout also returns TimerError::Timeout while the job remains stalled.
        let s_res = tokio::spawn({
            let t = timer.clone();
            async move { t.drain_timeout(Duration::from_millis(100)).await }
        });
        advance_and_settle(100).await;
        assert_eq!(s_res.await.unwrap(), Err(TimerError::Timeout));

        // Once unblocked, drain completes cleanly.
        gate.notify_one();
        timer.drain().await;
        assert_eq!(done.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn panic_unwind_releases_in_flight_trackers_cleanly() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        let gate = Arc::new(Notify::new());
        let g = Arc::clone(&gate);
        let handle =
            timer.interval_async(Duration::from_millis(50), OverlapPolicy::Skip, move || {
                let g = Arc::clone(&g);
                async move {
                    g.notified().await;
                    panic!("simulated async job panic during drain");
                }
            });

        advance_and_settle(50).await;

        let h_drain = tokio::spawn({
            let h = handle.clone();
            async move { h.dispose_and_wait().await }
        });
        let s_drain = tokio::spawn({
            let t = timer.clone();
            async move { t.drain().await }
        });
        tokio::task::yield_now().await;
        assert!(!h_drain.is_finished());
        assert!(!s_drain.is_finished());

        // Unblock the job so it panics; RAII guards must release both trackers on unwind.
        gate.notify_one();
        h_drain.await.unwrap();
        s_drain.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn scoped_timer_ext_drain_and_drain_timeout_share_in_flight_tracking() {
        let ctx = Context::new();
        let service = Arc::new(TimerService::for_context(&ctx));
        ctx.provide(service).unwrap();
        let scoped = ctx.get_service::<TimerService>().unwrap();

        let gate = Arc::new(Notify::new());
        let done = Arc::new(AtomicUsize::new(0));
        let (g, d) = (Arc::clone(&gate), Arc::clone(&done));
        let _handle = scoped
            .named_cron_expr_async(
                "scoped-job",
                "* * * * * *",
                ConflictPolicy::Reject,
                OverlapPolicy::Skip,
                move || {
                    let (g, d) = (Arc::clone(&g), Arc::clone(&d));
                    async move {
                        g.notified().await;
                        d.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .unwrap();

        advance_and_settle(1000).await;

        let timed = tokio::spawn({
            let sc = scoped.clone();
            async move { sc.drain_timeout(Duration::from_millis(50)).await }
        });
        advance_and_settle(50).await;
        assert_eq!(timed.await.unwrap(), Err(TimerError::Timeout));
        assert_eq!(scoped.named_timer_count(), 0);

        let drain_task = tokio::spawn({
            let sc = scoped.clone();
            async move { sc.drain().await }
        });
        tokio::task::yield_now().await;
        assert!(!drain_task.is_finished());

        gate.notify_one();
        drain_task.await.unwrap();
        assert_eq!(done.load(Ordering::SeqCst), 1);
    }
}
