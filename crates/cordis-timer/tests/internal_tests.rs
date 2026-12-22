#![cfg(not(target_arch = "wasm32"))]

use std::sync::{Mutex, MutexGuard, PoisonError};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

mod native_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use cordis_core::{Component, Context, EffectOutput};
    use tokio::sync::{Notify, oneshot};
    use tokio::time::Instant;

    use super::lock;
    use cordis_timer::__internal::{
        InFlightGuard, IntervalState, StreamDone, TickerDropGuard, WALL_CLOCK_RESYNC_THRESHOLD_MS,
        WaiterQueue, normalize_interval_delay, resolve_cron_now_ms,
    };
    use cordis_timer::{ConflictPolicy, CronSchedule, OverlapPolicy, TimerError, TimerService};

    async fn spawn_child(parent: &Context) -> Context {
        let child_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&child_slot);
        let fiber = parent
            .use_component(Component::new(move |ctx: Context| {
                *lock(&slot) = Some(ctx);
                Ok(EffectOutput::None)
            }))
            .unwrap();
        let _ = fiber.settle().await;
        let ctx = lock(&child_slot).take();
        ctx.unwrap()
    }

    #[test]
    fn normalize_interval_delay_clamps_only_zero() {
        assert_eq!(
            normalize_interval_delay(Duration::ZERO),
            Duration::from_millis(1)
        );
        assert_eq!(
            normalize_interval_delay(Duration::from_nanos(1)),
            Duration::from_nanos(1)
        );
        assert_eq!(
            normalize_interval_delay(Duration::from_micros(500)),
            Duration::from_micros(500)
        );
        assert_eq!(
            normalize_interval_delay(Duration::from_millis(25)),
            Duration::from_millis(25)
        );
    }

    #[tokio::test]
    async fn ticker_drop_guard_marks_done_and_wakes_waiters() {
        let state = Arc::new(Mutex::new(IntervalState {
            done: None,
            waiters: WaiterQueue::new(),
            abort: None,
            subscription: None,
        }));
        let (tx, rx) = oneshot::channel();
        let _ = lock(&state).waiters.push_back(tx);

        drop(TickerDropGuard {
            state: Arc::clone(&state),
        });

        assert_eq!(rx.await.unwrap(), Err(TimerError::Disposed));
        assert!(matches!(
            lock(&state).done,
            Some(StreamDone::Error(TimerError::Disposed))
        ));
    }

    #[tokio::test]
    async fn ticker_drop_guard_recovers_from_poisoned_mutex() {
        let state = Arc::new(Mutex::new(IntervalState {
            done: None,
            waiters: WaiterQueue::new(),
            abort: None,
            subscription: None,
        }));
        let (tx, rx) = oneshot::channel();
        let _ = lock(&state).waiters.push_back(tx);

        let state_poison = Arc::clone(&state);
        let _ = std::panic::catch_unwind(move || {
            let _guard = lock(&state_poison);
            panic!("poison interval state mutex");
        });
        assert!(state.is_poisoned());

        drop(TickerDropGuard {
            state: Arc::clone(&state),
        });

        assert_eq!(rx.await.unwrap(), Err(TimerError::Disposed));
        let guard = state.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(matches!(
            guard.done,
            Some(StreamDone::Error(TimerError::Disposed))
        ));
    }

    #[tokio::test]
    async fn ticker_drop_guard_preserves_existing_done_state() {
        let state = Arc::new(Mutex::new(IntervalState {
            done: Some(StreamDone::Returned),
            waiters: WaiterQueue::new(),
            abort: None,
            subscription: None,
        }));

        drop(TickerDropGuard {
            state: Arc::clone(&state),
        });

        assert!(matches!(lock(&state).done, Some(StreamDone::Returned)));
    }

    #[tokio::test(start_paused = true)]
    async fn scheduled_worker_is_lazy_and_exits_promptly_on_dispose() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);

        // Unused debounce and no_trailing throttle spawn zero workers.
        let unused_debounce = timer.debounce(Duration::from_millis(100), |_: usize| {});
        assert!(!unused_debounce.is_worker_started());

        let no_trailing = timer.throttle(Duration::from_millis(100), true, |_: usize| {});
        no_trailing.call(1);
        no_trailing.call(2);
        assert!(!no_trailing.is_worker_started());

        // First debounce call spawns the persistent worker.
        let fired = Arc::new(Mutex::new(Vec::<usize>::new()));
        let f = Arc::clone(&fired);
        let debounced = timer.debounce(Duration::from_millis(100), move |v| {
            lock(&f).push(v);
        });
        assert!(!debounced.is_worker_started());
        debounced.call(1);
        assert!(debounced.is_worker_started());
        tokio::task::yield_now().await;

        // Disposing wakes the worker so it exits promptly and clears worker_started via Drop guard.
        debounced.dispose();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(!debounced.is_worker_started());
        assert!(lock(&fired).is_empty());

        // Fiber disposal also exits a running worker promptly.
        let child = spawn_child(&ctx).await;
        let child_timer = TimerService::for_context(&child);
        let debounced2 = child_timer.debounce(Duration::from_millis(100), |_: usize| {});
        debounced2.call(42);
        assert!(debounced2.is_worker_started());
        tokio::task::yield_now().await;
        child.fiber().dispose().await.unwrap();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(!debounced2.is_worker_started());
    }

    #[tokio::test]
    async fn zero_delay_timeout_cb_leaves_zero_stale_disposers() {
        const ITERATIONS: usize = 10_000;
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);
        let fired = Arc::new(AtomicUsize::new(0));
        let all_done = Arc::new(Notify::new());

        for _ in 0..ITERATIONS {
            let f = Arc::clone(&fired);
            let done = Arc::clone(&all_done);
            timer.timeout_cb(Duration::ZERO, move || {
                if f.fetch_add(1, Ordering::AcqRel) + 1 == ITERATIONS {
                    done.notify_one();
                }
            });
        }

        while fired.load(Ordering::Acquire) < ITERATIONS {
            all_done.notified().await;
        }
        tokio::task::yield_now().await;

        assert_eq!(fired.load(Ordering::Acquire), ITERATIONS);
        assert_eq!(ctx.fiber().signal().listener_count(), 0);
    }

    #[tokio::test]
    async fn concurrent_zero_delay_timeout_cb_completions_leave_zero_stale_disposers() {
        const ITERATIONS: usize = 2_000;
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);
        let fired = Arc::new(AtomicUsize::new(0));
        let all_done = Arc::new(Notify::new());

        // Schedule zero-delay timeouts from a separate OS thread while this runtime
        // thread polls and completes spawned tasks concurrently, exercising the race
        // between task completion and `on_abort_scoped` registration.
        let handle = tokio::runtime::Handle::current();
        let producer_timer = timer.clone();
        let producer_fired = Arc::clone(&fired);
        let producer_done = Arc::clone(&all_done);
        let producer = std::thread::spawn(move || {
            let _guard = handle.enter();
            for _ in 0..ITERATIONS {
                let f = Arc::clone(&producer_fired);
                let done = Arc::clone(&producer_done);
                producer_timer.timeout_cb(Duration::ZERO, move || {
                    if f.fetch_add(1, Ordering::AcqRel) + 1 == ITERATIONS {
                        done.notify_one();
                    }
                });
            }
        });

        tokio::time::timeout(Duration::from_secs(10), async {
            while fired.load(Ordering::Acquire) < ITERATIONS {
                all_done.notified().await;
            }
        })
        .await
        .expect("all concurrent zero-delay timeouts should complete");

        producer.join().unwrap();
        tokio::task::yield_now().await;

        assert_eq!(fired.load(Ordering::Acquire), ITERATIONS);
        assert_eq!(ctx.fiber().signal().listener_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn named_timer_replace_cancel_and_oneshot_leave_zero_leaked_disposers() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);
        let signal = ctx.fiber().signal();

        // Register and replace 200 times under the same name.
        for _ in 0..200 {
            timer
                .named_interval_cb(
                    "hot-reload",
                    Duration::from_secs(60),
                    ConflictPolicy::Replace,
                    || {},
                )
                .unwrap();
            assert_eq!(signal.listener_count(), 1);
            assert_eq!(timer.named_timer_count(), 1);
        }

        // Cancel by name removes abort listener and entry in O(1).
        assert!(timer.cancel_named_timer("hot-reload"));
        assert_eq!(signal.listener_count(), 0);
        assert_eq!(timer.named_timer_count(), 0);
        assert!(
            signal.listener_slot_count() <= 2,
            "abort listener slab should reuse slots (got {})",
            signal.listener_slot_count()
        );

        // One-shot named timeout auto-cleans both registry entry and abort listener.
        let done = Arc::new(Notify::new());
        let done_cb = Arc::clone(&done);
        timer
            .named_timeout_cb(
                "oneshot",
                Duration::from_millis(50),
                ConflictPolicy::Reject,
                move || {
                    done_cb.notify_one();
                },
            )
            .unwrap();
        assert_eq!(signal.listener_count(), 1);
        tokio::time::advance(Duration::from_millis(50)).await;
        done.notified().await;
        assert_eq!(signal.listener_count(), 0);
        assert_eq!(timer.named_timer_count(), 0);

        // Fiber disposal clears all active named timers and abort listeners.
        timer
            .named_cron_expr_cb("daily", "@daily", ConflictPolicy::Reject, || {})
            .unwrap();
        timer
            .named_interval_cb(
                "poll",
                Duration::from_secs(5),
                ConflictPolicy::Reject,
                || {},
            )
            .unwrap();
        assert_eq!(signal.listener_count(), 2);
        assert_eq!(timer.named_timer_count(), 2);

        ctx.fiber().dispose().await.unwrap();
        assert_eq!(signal.listener_count(), 0);
        assert_eq!(timer.named_timer_count(), 0);
    }

    #[tokio::test]
    async fn in_flight_guard_releases_on_completion_panic_and_task_abort() {
        use std::sync::atomic::AtomicBool;

        let flag = Arc::new(AtomicBool::new(false));

        // 1. Normal acquire & drop
        {
            let guard = InFlightGuard::try_acquire(&flag).expect("first acquire should succeed");
            assert!(flag.load(Ordering::Acquire));
            assert!(
                InFlightGuard::try_acquire(&flag).is_none(),
                "second acquire while active must fail"
            );
            drop(guard);
        }
        assert!(!flag.load(Ordering::Acquire));

        // 2. Release on panic unwind
        let flag_panic = Arc::clone(&flag);
        let res = tokio::spawn(async move {
            let _guard = InFlightGuard::try_acquire(&flag_panic).unwrap();
            panic!("simulated async job panic");
        })
        .await;
        assert!(res.is_err());
        assert!(
            !flag.load(Ordering::Acquire),
            "guard must release flag after panic"
        );

        // 3. Release on task abort
        let started = Arc::new(Notify::new());
        let started_task = Arc::clone(&started);
        let flag_abort = Arc::clone(&flag);
        let handle = tokio::spawn(async move {
            let _guard = InFlightGuard::try_acquire(&flag_abort).unwrap();
            started_task.notify_one();
            std::future::pending::<()>().await;
        });
        started.notified().await;
        assert!(flag.load(Ordering::Acquire));
        handle.abort();
        let _ = handle.await;
        assert!(
            !flag.load(Ordering::Acquire),
            "guard must release flag after task abort"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn async_timers_leave_zero_leaked_disposers_on_handle_and_scope_dispose() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);
        let signal = ctx.fiber().signal();

        let h1 = timer.interval_async(Duration::from_millis(50), OverlapPolicy::Skip, || async {});
        let sched = CronSchedule::parse("* * * * * *").unwrap();
        let h2 = timer.cron_async(&sched, OverlapPolicy::Allow, || async {});
        let h3 = timer
            .named_interval_async(
                "async-int",
                Duration::from_millis(50),
                ConflictPolicy::Reject,
                OverlapPolicy::Skip,
                || async {},
            )
            .unwrap();
        let h4 = timer
            .named_cron_expr_async(
                "async-cron",
                "* * * * * *",
                ConflictPolicy::Reject,
                OverlapPolicy::Skip,
                || async {},
            )
            .unwrap();

        assert_eq!(signal.listener_count(), 4);
        assert_eq!(timer.named_timer_count(), 2);

        h1.dispose();
        h3.dispose();
        assert_eq!(signal.listener_count(), 2);
        assert_eq!(timer.named_timer_count(), 1);

        // Idempotent re-dispose does nothing.
        h1.dispose();
        h3.dispose();
        assert_eq!(signal.listener_count(), 2);

        // Fiber disposal cleans up remaining async timers (h2, h4) and registry.
        ctx.fiber().dispose().await.unwrap();
        assert_eq!(signal.listener_count(), 0);
        assert_eq!(timer.named_timer_count(), 0);
        h2.dispose();
        h4.dispose();
        assert_eq!(signal.listener_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn trigger_named_timeout_removes_disposer_without_leaks() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);
        let signal = ctx.fiber().signal();
        let fired = Arc::new(AtomicUsize::new(0));
        let f = Arc::clone(&fired);

        let _handle = timer
            .named_timeout_cb(
                "oneshot-trigger",
                Duration::from_secs(30),
                ConflictPolicy::Reject,
                move || {
                    f.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();
        assert_eq!(signal.listener_count(), 1);
        assert_eq!(timer.named_timer_count(), 1);

        assert!(timer.trigger_named_timer("oneshot-trigger"));
        assert_eq!(fired.load(Ordering::SeqCst), 1);
        assert_eq!(signal.listener_count(), 0);
        assert_eq!(timer.named_timer_count(), 0);

        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(fired.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn resolve_cron_now_ms_ignores_sub_threshold_wall_clock_ticks() {
        let initial_anchor = Instant::now();
        let initial_base_ms = 1_700_000_000_000_i64;
        let mut anchor = initial_anchor;
        let mut base_ms = initial_base_ms;

        // 1ms and exact-threshold (1000ms) wall-clock ticks must not shift the anchor.
        let now_1ms = resolve_cron_now_ms(
            &mut anchor,
            &mut base_ms,
            initial_anchor,
            initial_base_ms + 1,
        );
        assert_eq!(now_1ms, initial_base_ms);
        assert_eq!(anchor, initial_anchor);
        assert_eq!(base_ms, initial_base_ms);

        let now_threshold = resolve_cron_now_ms(
            &mut anchor,
            &mut base_ms,
            initial_anchor,
            initial_base_ms + WALL_CLOCK_RESYNC_THRESHOLD_MS,
        );
        assert_eq!(now_threshold, initial_base_ms);
        assert_eq!(anchor, initial_anchor);
        assert_eq!(base_ms, initial_base_ms);

        // Monotonic elapsed time advances virtual_now_ms even when wall clock barely moves.
        tokio::time::advance(Duration::from_millis(750)).await;
        let advanced = Instant::now();
        let now_after_advance =
            resolve_cron_now_ms(&mut anchor, &mut base_ms, advanced, initial_base_ms + 5);
        assert_eq!(now_after_advance, initial_base_ms + 750);
        assert_eq!(anchor, initial_anchor);
        assert_eq!(base_ms, initial_base_ms);
    }

    #[tokio::test(start_paused = true)]
    async fn resolve_cron_now_ms_resyncs_on_forward_wall_jump_above_threshold() {
        let initial_anchor = Instant::now();
        let mut anchor = initial_anchor;
        let mut base_ms = 1_700_000_000_000_i64;

        tokio::time::advance(Duration::from_millis(500)).await;
        let after_500 = Instant::now();
        let jumped_wall_ms = base_ms + 500 + WALL_CLOCK_RESYNC_THRESHOLD_MS + 1;

        let resolved = resolve_cron_now_ms(&mut anchor, &mut base_ms, after_500, jumped_wall_ms);
        assert_eq!(resolved, jumped_wall_ms);
        assert_eq!(anchor, after_500);
        assert_eq!(base_ms, jumped_wall_ms);
    }

    #[tokio::test(start_paused = true)]
    async fn resolve_cron_now_ms_stays_monotonic_on_backward_wall_clock_step() {
        let initial_anchor = Instant::now();
        let mut anchor = initial_anchor;
        let mut base_ms = 1_700_000_000_000_i64;

        tokio::time::advance(Duration::from_millis(400)).await;
        let after_400 = Instant::now();
        let backward_wall_ms = base_ms - 60_000;

        let resolved = resolve_cron_now_ms(&mut anchor, &mut base_ms, after_400, backward_wall_ms);
        assert_eq!(resolved, 1_700_000_000_400);
        assert_eq!(anchor, initial_anchor);
        assert_eq!(base_ms, 1_700_000_000_000);
    }

    #[test]
    fn waiter_queue_preserves_fifo_reuses_slots_and_guards_stale_tokens() {
        let mut queue = WaiterQueue::new();
        assert!(queue.is_empty());
        assert_eq!(queue.len(), 0);
        assert_eq!(queue.slot_count(), 0);

        let (tx1, mut rx1) = oneshot::channel();
        let (tx2, mut rx2) = oneshot::channel();
        let (tx3, mut rx3) = oneshot::channel();
        let (tx4, mut rx4) = oneshot::channel();

        let tok1 = queue.push_back(tx1);
        let tok2 = queue.push_back(tx2);
        let tok3 = queue.push_back(tx3);
        let tok4 = queue.push_back(tx4);
        assert_eq!(queue.len(), 4);
        assert_eq!(queue.slot_count(), 4);

        // Remove middle (tok2), head (tok1), and tail (tok4) in O(1).
        assert!(queue.remove(tok2).is_some());
        assert!(queue.remove(tok2).is_none());
        assert!(queue.remove(tok1).is_some());
        assert!(queue.remove(tok4).is_some());
        assert_eq!(queue.len(), 1);

        // Reuse freed slots without growing the backing Vec.
        let (tx5, mut rx5) = oneshot::channel();
        let (tx6, mut rx6) = oneshot::channel();
        let _tok5 = queue.push_back(tx5);
        let _tok6 = queue.push_back(tx6);
        assert_eq!(queue.len(), 3);
        assert_eq!(queue.slot_count(), 4);

        // Stale tokens from reused slots must not remove the new occupants.
        assert!(queue.remove(tok1).is_none());
        assert!(queue.remove(tok2).is_none());
        assert!(queue.remove(tok4).is_none());
        assert_eq!(queue.len(), 3);

        // Remaining items pop in FIFO order: tx3, tx5, tx6.
        queue.pop_front().unwrap().send(Ok(Some(()))).unwrap();
        assert_eq!(rx3.try_recv().unwrap(), Ok(Some(())));
        assert!(rx5.try_recv().is_err());
        assert!(rx6.try_recv().is_err());

        // Stale token for popped head must also be ignored.
        assert!(queue.remove(tok3).is_none());

        // IntoIterator drains remaining items in FIFO order.
        let drained: Vec<_> = queue.into_iter().collect();
        assert_eq!(drained.len(), 2);
        let mut iter = drained.into_iter();
        iter.next().unwrap().send(Ok(None)).unwrap();
        assert_eq!(rx5.try_recv().unwrap(), Ok(None));
        iter.next()
            .unwrap()
            .send(Err(TimerError::Disposed))
            .unwrap();
        assert_eq!(rx6.try_recv().unwrap(), Err(TimerError::Disposed));

        // Removed senders were dropped cleanly.
        assert!(rx1.try_recv().is_err());
        assert!(rx2.try_recv().is_err());
        assert!(rx4.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn scheduled_drop_last_clone_stops_worker_drops_callback_and_clears_subscription() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);
        let signal = ctx.fiber().signal();

        // 1. Debounce handle with multiple clones.
        let callback_sentinel = Arc::new(AtomicUsize::new(0));
        let cb_ref = Arc::clone(&callback_sentinel);
        let debounced = timer.debounce(Duration::from_millis(100), move |v: usize| {
            cb_ref.fetch_add(v, Ordering::SeqCst);
        });
        let debounced_clone = debounced.clone();
        let probe = debounced.worker_probe();

        assert_eq!(signal.listener_count(), 1);
        debounced.call(7);
        assert!(probe.is_worker_started());
        tokio::task::yield_now().await;

        // Dropping a non-last clone keeps the worker and abort subscription alive.
        drop(debounced_clone);
        tokio::task::yield_now().await;
        assert!(probe.is_worker_started());
        assert_eq!(signal.listener_count(), 1);
        assert_eq!(Arc::strong_count(&callback_sentinel), 2);

        // Dropping the last clone disposes pending work, removes subscription, stops worker, and drops callback.
        drop(debounced);
        assert_eq!(signal.listener_count(), 0);
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(!probe.is_worker_started());
        assert_eq!(Arc::strong_count(&callback_sentinel), 1);

        tokio::time::advance(Duration::from_millis(200)).await;
        tokio::task::yield_now().await;
        assert_eq!(callback_sentinel.load(Ordering::SeqCst), 0);

        // 2. Trailing throttle handle with multiple clones.
        let throttle_sentinel = Arc::new(AtomicUsize::new(0));
        let th_ref = Arc::clone(&throttle_sentinel);
        let throttled = timer.throttle(Duration::from_millis(100), false, move |v: usize| {
            th_ref.fetch_add(v, Ordering::SeqCst);
        });
        let throttled_clone = throttled.clone();
        let th_probe = throttled.worker_probe();

        assert_eq!(signal.listener_count(), 1);
        // Leading call fires immediately; second call schedules trailing worker.
        throttled.call(1);
        assert_eq!(throttle_sentinel.load(Ordering::SeqCst), 1);
        throttled.call(10);
        assert!(th_probe.is_worker_started());
        tokio::task::yield_now().await;

        drop(throttled_clone);
        assert!(th_probe.is_worker_started());
        assert_eq!(signal.listener_count(), 1);

        drop(throttled);
        assert_eq!(signal.listener_count(), 0);
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(!th_probe.is_worker_started());
        assert_eq!(Arc::strong_count(&throttle_sentinel), 1);

        tokio::time::advance(Duration::from_millis(200)).await;
        tokio::task::yield_now().await;
        assert_eq!(throttle_sentinel.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn interval_stream_drop_last_clone_aborts_ticker_and_clears_subscription() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);
        let signal = ctx.fiber().signal();

        let stream = timer.interval(Duration::from_millis(100));
        let stream_clone = stream.clone();
        let probe = stream.probe();

        assert_eq!(signal.listener_count(), 1);
        assert!(!probe.is_ticker_finished());

        // Dropping a non-last clone keeps the stream alive and functional.
        drop(stream_clone);
        tokio::task::yield_now().await;
        assert_eq!(signal.listener_count(), 1);
        assert!(!probe.is_ticker_finished());

        // Dropping the last clone aborts the ticker and unregisters the abort subscription.
        drop(stream);
        assert_eq!(signal.listener_count(), 0);
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(probe.is_ticker_finished());
        assert!(probe.is_state_dropped());

        // Idempotent return_stream and throw_stream before drop.
        let s_ret = timer.interval(Duration::from_millis(100));
        let p_ret = s_ret.probe();
        assert_eq!(signal.listener_count(), 1);
        s_ret.return_stream();
        s_ret.return_stream();
        s_ret.throw_stream("ignored after return");
        assert_eq!(signal.listener_count(), 0);
        assert_eq!(s_ret.next().await, Ok(None));
        drop(s_ret);
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(p_ret.is_ticker_finished());
        assert!(p_ret.is_state_dropped());
        assert_eq!(signal.listener_count(), 0);

        let s_throw = timer.interval(Duration::from_millis(100));
        let p_throw = s_throw.probe();
        assert_eq!(signal.listener_count(), 1);
        s_throw.throw_stream("boom");
        s_throw.throw_stream("second");
        s_throw.return_stream();
        assert_eq!(signal.listener_count(), 0);
        assert_eq!(s_throw.next().await, Err(TimerError::Thrown("boom".into())));
        drop(s_throw);
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(p_throw.is_ticker_finished());
        assert!(p_throw.is_state_dropped());
        assert_eq!(signal.listener_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn interval_stream_repeated_next_cancellations_keep_waiters_at_zero_and_preserve_fifo() {
        let ctx = Context::new();
        let timer = TimerService::for_context(&ctx);
        let stream = timer.interval(Duration::from_millis(100));

        // Repeatedly spawn and abort next() futures before any tick arrives.
        for _ in 0..1_000 {
            let s = stream.clone();
            let handle = tokio::spawn(async move { s.next().await });
            tokio::task::yield_now().await;
            assert_eq!(stream.waiter_count(), 1);
            handle.abort();
            let _ = handle.await;
            assert_eq!(stream.waiter_count(), 0);
        }

        // Free-list slot reuse keeps backing storage bounded.
        assert!(
            stream.waiter_slot_count() <= 2,
            "cancelled waiter slots must be reused (got {})",
            stream.waiter_slot_count()
        );

        // Interleave live waiters with cancelled waiters and verify immediate FIFO delivery.
        let live_1 = {
            let s = stream.clone();
            tokio::spawn(async move { s.next().await })
        };
        tokio::task::yield_now().await;

        let cancelled_mid = {
            let s = stream.clone();
            tokio::spawn(async move { s.next().await })
        };
        tokio::task::yield_now().await;

        let live_2 = {
            let s = stream.clone();
            tokio::spawn(async move { s.next().await })
        };
        tokio::task::yield_now().await;

        assert_eq!(stream.waiter_count(), 3);
        cancelled_mid.abort();
        let _ = cancelled_mid.await;
        assert_eq!(stream.waiter_count(), 2);

        tokio::time::advance(Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert!(live_1.is_finished());
        assert_eq!(live_1.await.unwrap(), Ok(Some(())));
        assert!(!live_2.is_finished());
        assert_eq!(stream.waiter_count(), 1);

        tokio::time::advance(Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert!(live_2.is_finished());
        assert_eq!(live_2.await.unwrap(), Ok(Some(())));
        assert_eq!(stream.waiter_count(), 0);

        drop(stream);
        assert_eq!(ctx.fiber().signal().listener_count(), 0);
    }
}
