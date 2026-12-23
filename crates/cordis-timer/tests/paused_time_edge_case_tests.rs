use cordis_timer::NamedTimerError;

#[test]
fn named_timer_error_disposed_display_and_postcard_round_trip() {
    let err = NamedTimerError::Disposed;
    assert_eq!(err.to_string(), "Context has been disposed");
    let bytes = postcard::to_allocvec(&err).expect("serialize NamedTimerError::Disposed");
    let decoded: NamedTimerError =
        postcard::from_bytes(&bytes).expect("deserialize NamedTimerError::Disposed");
    assert_eq!(decoded, NamedTimerError::Disposed);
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

    async fn yield_rounds(n: usize) {
        for _ in 0..n {
            tokio::task::yield_now().await;
        }
    }

    fn assert_all_named_apis_return_disposed(timer: &TimerService, policy: ConflictPolicy) {
        let sched = CronSchedule::parse("* * * * * *").unwrap();

        assert_eq!(
            timer
                .named_timeout_cb("t-sync", Duration::from_millis(10), policy, || {})
                .err(),
            Some(NamedTimerError::Disposed)
        );
        assert_eq!(
            timer
                .named_timeout_async("t-async", Duration::from_millis(10), policy, || async {})
                .err(),
            Some(NamedTimerError::Disposed)
        );
        assert_eq!(
            timer
                .named_interval_cb("i-sync", Duration::from_millis(10), policy, || {})
                .err(),
            Some(NamedTimerError::Disposed)
        );
        assert_eq!(
            timer
                .named_interval_async(
                    "i-async",
                    Duration::from_millis(10),
                    policy,
                    OverlapPolicy::SkipIfRunning,
                    || async {},
                )
                .err(),
            Some(NamedTimerError::Disposed)
        );
        assert_eq!(
            timer
                .named_cron_cb("c-sync", sched.clone(), policy, || {})
                .err(),
            Some(NamedTimerError::Disposed)
        );
        assert_eq!(
            timer
                .named_cron_async(
                    "c-async",
                    sched,
                    policy,
                    OverlapPolicy::SkipIfRunning,
                    || async {},
                )
                .err(),
            Some(NamedTimerError::Disposed)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn interval_async_overlap_allow_concurrent_vs_skip_if_running() {
        let root = Context::new();
        let timer = TimerService::for_context(&root);

        // AllowConcurrent: two invocations overlap and synchronize on Barrier::new(2)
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
        let h_allow = timer.interval_async(
            Duration::from_millis(20),
            OverlapPolicy::AllowConcurrent,
            move || {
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
            },
        );

        // SkipIfRunning: subsequent ticks while first is in flight are skipped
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
        let h_skip = timer.interval_async(
            Duration::from_millis(20),
            OverlapPolicy::SkipIfRunning,
            move || {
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
            },
        );

        // Tick 1 (20ms): both start their first invocation
        tokio::time::advance(Duration::from_millis(20)).await;
        yield_rounds(4).await;
        assert_eq!(allow_started.load(Ordering::SeqCst), 1);
        assert_eq!(allow_active.load(Ordering::SeqCst), 1);
        assert_eq!(skip_started.load(Ordering::SeqCst), 1);
        assert_eq!(skip_active.load(Ordering::SeqCst), 1);

        // Tick 2 (40ms): AllowConcurrent spawns a 2nd concurrent run (passing Barrier::new(2));
        // SkipIfRunning skips the tick
        tokio::time::advance(Duration::from_millis(20)).await;
        yield_rounds(4).await;
        assert_eq!(allow_started.load(Ordering::SeqCst), 2);
        assert_eq!(allow_active.load(Ordering::SeqCst), 2);
        assert_eq!(allow_max.load(Ordering::SeqCst), 2);
        assert_eq!(skip_started.load(Ordering::SeqCst), 1);
        assert_eq!(skip_active.load(Ordering::SeqCst), 1);
        assert_eq!(skip_max.load(Ordering::SeqCst), 1);

        // Release both concurrent AllowConcurrent runs and the single SkipIfRunning run
        allow_gate.notify_waiters();
        skip_gate.notify_one();
        yield_rounds(4).await;
        assert_eq!(allow_active.load(Ordering::SeqCst), 0);
        assert_eq!(skip_active.load(Ordering::SeqCst), 0);

        // Tick 3 (60ms): SkipIfRunning can now start its 2nd invocation
        tokio::time::advance(Duration::from_millis(20)).await;
        yield_rounds(4).await;
        assert_eq!(skip_started.load(Ordering::SeqCst), 2);
        assert_eq!(skip_max.load(Ordering::SeqCst), 1);

        h_allow.dispose();
        h_skip.dispose();
        root.fiber().dispose().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn disposed_service_returns_named_timer_error_disposed_for_all_named_apis() {
        let root = Context::new();
        let timer = TimerService::for_context(&root);

        let _existing = timer
            .named_interval_cb(
                "existing",
                Duration::from_millis(50),
                ConflictPolicy::Reject,
                || {},
            )
            .unwrap();
        assert!(timer.get_named_timer("existing").is_some());

        root.fiber().dispose().await.unwrap();
        assert!(timer.is_disposed());

        // Previously registered timers are no longer accessible or mutable after disposal
        assert!(timer.get_named_timer("existing").is_none());
        assert!(!timer.pause_named_timer("existing"));
        assert!(!timer.resume_named_timer("existing"));

        // All 6 named scheduling APIs return NamedTimerError::Disposed under both conflict policies
        assert_all_named_apis_return_disposed(&timer, ConflictPolicy::Reject);
        assert_all_named_apis_return_disposed(&timer, ConflictPolicy::Replace);
    }

    #[tokio::test(start_paused = true)]
    async fn scoped_disposal_returns_named_timer_error_disposed_for_caller_and_provider() {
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

        // Disposing caller_a makes scoped_a return Disposed while scoped_b still succeeds
        caller_a.fiber().dispose().await.unwrap();
        assert!(scoped_a.is_disposed());
        assert!(!scoped_b.is_disposed());
        assert_all_named_apis_return_disposed(&scoped_a, ConflictPolicy::Reject);
        assert_all_named_apis_return_disposed(&scoped_a, ConflictPolicy::Replace);

        let h_b = scoped_b
            .named_interval_cb(
                "still-alive",
                Duration::from_millis(20),
                ConflictPolicy::Reject,
                || {},
            )
            .expect("sibling caller must still be able to schedule named timers");
        assert!(base.get_named_timer("still-alive").is_some());

        // Disposing provider makes scoped_b return Disposed too
        provider.fiber().dispose().await.unwrap();
        assert!(scoped_b.is_disposed());
        assert!(base.get_named_timer("still-alive").is_none());
        assert_all_named_apis_return_disposed(&scoped_b, ConflictPolicy::Reject);
        assert_all_named_apis_return_disposed(&scoped_b, ConflictPolicy::Replace);

        h_b.dispose();
        caller_b.fiber().dispose().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn zero_duration_intervals_clamp_to_one_ms_without_spinning_or_hanging() {
        let root = Context::new();
        let timer = TimerService::for_context(&root);

        // 1. interval_cb(Duration::ZERO) clamps to 1ms
        let sync_hits = Arc::new(AtomicUsize::new(0));
        let sh = Arc::clone(&sync_hits);
        let h_sync = timer.interval_cb(Duration::ZERO, move || {
            sh.fetch_add(1, Ordering::SeqCst);
        });

        // 2. interval_async(Duration::ZERO, SkipIfRunning) clamps to 1ms
        let async_hits = Arc::new(AtomicUsize::new(0));
        let ah = Arc::clone(&async_hits);
        let h_async =
            timer.interval_async(Duration::ZERO, OverlapPolicy::SkipIfRunning, move || {
                let ah = Arc::clone(&ah);
                async move {
                    ah.fetch_add(1, Ordering::SeqCst);
                }
            });

        // 3. named_interval_cb(Duration::ZERO) clamps to delay_ms = 1
        let named_sync_hits = Arc::new(AtomicUsize::new(0));
        let nsh = Arc::clone(&named_sync_hits);
        let h_named_sync = timer
            .named_interval_cb(
                "zero-sync",
                Duration::ZERO,
                ConflictPolicy::Reject,
                move || {
                    nsh.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();
        assert_eq!(
            timer.get_named_timer("zero-sync").unwrap().kind,
            NamedTimerKind::Interval { delay_ms: 1 }
        );

        // 4. named_interval_async(Duration::ZERO) clamps to delay_ms = 1
        let named_async_hits = Arc::new(AtomicUsize::new(0));
        let nah = Arc::clone(&named_async_hits);
        let h_named_async = timer
            .named_interval_async(
                "zero-async",
                Duration::ZERO,
                ConflictPolicy::Reject,
                OverlapPolicy::SkipIfRunning,
                move || {
                    let nah = Arc::clone(&nah);
                    async move {
                        nah.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .unwrap();
        assert_eq!(
            timer.get_named_timer("zero-async").unwrap().kind,
            NamedTimerKind::Interval { delay_ms: 1 }
        );

        // 5. Sub-millisecond duration (500us) also clamps to delay_ms = 1
        let sub_ms_hits = Arc::new(AtomicUsize::new(0));
        let smh = Arc::clone(&sub_ms_hits);
        let h_sub_ms = timer
            .named_interval_cb(
                "sub-ms",
                Duration::from_micros(500),
                ConflictPolicy::Reject,
                move || {
                    smh.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();
        assert_eq!(
            timer.get_named_timer("sub-ms").unwrap().kind,
            NamedTimerKind::Interval { delay_ms: 1 }
        );

        // At t = 0, yielding must not spin or fire prematurely
        yield_rounds(8).await;
        assert_eq!(sync_hits.load(Ordering::SeqCst), 0);
        assert_eq!(async_hits.load(Ordering::SeqCst), 0);
        assert_eq!(named_sync_hits.load(Ordering::SeqCst), 0);
        assert_eq!(named_async_hits.load(Ordering::SeqCst), 0);
        assert_eq!(sub_ms_hits.load(Ordering::SeqCst), 0);

        // Advance 1ms at a time for 3ms: each clamped interval fires once per ms
        for expected in 1..=3usize {
            tokio::time::advance(Duration::from_millis(1)).await;
            yield_rounds(4).await;
            assert_eq!(sync_hits.load(Ordering::SeqCst), expected);
            assert_eq!(async_hits.load(Ordering::SeqCst), expected);
            assert_eq!(named_sync_hits.load(Ordering::SeqCst), expected);
            assert_eq!(named_async_hits.load(Ordering::SeqCst), expected);
            assert_eq!(sub_ms_hits.load(Ordering::SeqCst), expected);
            assert_eq!(
                timer.get_named_timer("zero-sync").unwrap().run_count,
                expected as u64
            );
            assert_eq!(
                timer.get_named_timer("zero-async").unwrap().run_count,
                expected as u64
            );
        }

        // Disposing stops all of them cleanly
        h_sync.dispose();
        h_async.dispose();
        h_named_sync.dispose();
        h_named_async.dispose();
        h_sub_ms.dispose();
        assert!(timer.get_named_timer("zero-sync").is_none());
        assert!(timer.get_named_timer("zero-async").is_none());
        assert!(timer.get_named_timer("sub-ms").is_none());

        tokio::time::advance(Duration::from_millis(10)).await;
        yield_rounds(4).await;
        assert_eq!(sync_hits.load(Ordering::SeqCst), 3);
        assert_eq!(async_hits.load(Ordering::SeqCst), 3);
        assert_eq!(named_sync_hits.load(Ordering::SeqCst), 3);
        assert_eq!(named_async_hits.load(Ordering::SeqCst), 3);
        assert_eq!(sub_ms_hits.load(Ordering::SeqCst), 3);

        // 6. interval_async(Duration::ZERO, AllowConcurrent) also clamps to 1ms and overlaps
        let barrier = Arc::new(Barrier::new(2));
        let gate = Arc::new(Notify::new());
        let active = Arc::new(AtomicUsize::new(0));
        let max_c = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let (bar, g, cur, mc, st) = (
            Arc::clone(&barrier),
            Arc::clone(&gate),
            Arc::clone(&active),
            Arc::clone(&max_c),
            Arc::clone(&started),
        );
        let h_zero_allow =
            timer.interval_async(Duration::ZERO, OverlapPolicy::AllowConcurrent, move || {
                let my_idx = st.fetch_add(1, Ordering::SeqCst);
                let (bar, g, cur, mc) = (
                    Arc::clone(&bar),
                    Arc::clone(&g),
                    Arc::clone(&cur),
                    Arc::clone(&mc),
                );
                async move {
                    let n = cur.fetch_add(1, Ordering::SeqCst) + 1;
                    mc.fetch_max(n, Ordering::SeqCst);
                    if my_idx < 2 {
                        bar.wait().await;
                    }
                    g.notified().await;
                    cur.fetch_sub(1, Ordering::SeqCst);
                }
            });

        tokio::time::advance(Duration::from_millis(1)).await;
        yield_rounds(4).await;
        tokio::time::advance(Duration::from_millis(1)).await;
        yield_rounds(4).await;
        assert_eq!(active.load(Ordering::SeqCst), 2);
        assert_eq!(max_c.load(Ordering::SeqCst), 2);

        gate.notify_waiters();
        yield_rounds(4).await;
        assert_eq!(active.load(Ordering::SeqCst), 0);

        h_zero_allow.dispose();
        root.fiber().dispose().await.unwrap();
    }
}
