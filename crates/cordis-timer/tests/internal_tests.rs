use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use cordis_timer::CancellationScope;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[test]
fn disposing_short_lived_child_scopes_leaves_zero_leaked_parent_callbacks() {
    let parent = CancellationScope::new();

    for _ in 0..2_000 {
        let child = parent.child();
        assert_eq!(parent.disposer_count(), 1);
        child.dispose();
        assert!(child.is_disposed());
        assert_eq!(parent.disposer_count(), 0);
    }

    assert_eq!(parent.disposer_count(), 0);
    assert!(
        parent.slab_slot_count() <= 1,
        "parent DisposerSlab should reuse freed slot instead of growing unboundedly (got {})",
        parent.slab_slot_count()
    );
}

#[test]
fn parent_disposal_cascades_to_live_children_in_lifo_and_child_after_parent_is_noop() {
    let parent = CancellationScope::new();
    let order = Arc::new(Mutex::new(Vec::<usize>::new()));

    let c1 = parent.child();
    let c2 = parent.child();
    let c3 = parent.child();
    let c4 = parent.child();

    for (idx, child) in [(1, &c1), (2, &c2), (3, &c3), (4, &c4)] {
        let ord = Arc::clone(&order);
        child.on_dispose(move || {
            lock(&ord).push(idx);
        });
    }
    assert_eq!(parent.disposer_count(), 4);

    // Dispose child #2 early; it unregisters from parent in O(1).
    c2.dispose();
    assert_eq!(parent.disposer_count(), 3);
    assert_eq!(*lock(&order), vec![2]);

    // Parent disposal cascades to live children (#4, #3, #1) in strict LIFO order.
    parent.dispose();
    assert!(parent.is_disposed());
    assert!(c1.is_disposed());
    assert!(c3.is_disposed());
    assert!(c4.is_disposed());
    assert_eq!(parent.disposer_count(), 0);
    assert_eq!(*lock(&order), vec![2, 4, 3, 1]);

    // Disposing children after their parent is a safe no-op.
    c1.dispose();
    c2.dispose();
    c3.dispose();
    c4.dispose();
    assert_eq!(*lock(&order), vec![2, 4, 3, 1]);
}

#[test]
fn child_of_already_disposed_parent_is_disposed_without_leaking() {
    let parent = CancellationScope::new();
    parent.dispose();

    let child = parent.child();
    assert!(child.is_disposed());
    assert_eq!(parent.disposer_count(), 0);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_parent_and_child_disposal_never_deadlocks() {
    for _ in 0..200 {
        let parent = CancellationScope::new();
        let child = parent.child();
        let barrier = Arc::new(std::sync::Barrier::new(2));

        let b = Arc::clone(&barrier);
        let p = parent.clone();
        let t1 = std::thread::spawn(move || {
            b.wait();
            p.dispose();
        });

        barrier.wait();
        child.dispose();
        t1.join().unwrap();

        assert!(parent.is_disposed());
        assert!(child.is_disposed());
        assert_eq!(parent.disposer_count(), 0);
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use tokio::sync::{Notify, oneshot};
    use tokio::time::Instant;

    use super::lock;
    use cordis_timer::__internal::{
        InFlightGuard, IntervalState, StreamDone, TickerDropGuard, WALL_CLOCK_RESYNC_THRESHOLD_MS,
        normalize_interval_delay, resolve_cron_now_ms,
    };
    use cordis_timer::{
        CancellationScope, ConflictPolicy, CronSchedule, OverlapPolicy, TimerError, TimerService,
    };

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
            waiters: VecDeque::new(),
            abort: None,
            disposer_id: None,
        }));
        let (tx, rx) = oneshot::channel();
        lock(&state).waiters.push_back(tx);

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
            waiters: VecDeque::new(),
            abort: None,
            disposer_id: None,
        }));
        let (tx, rx) = oneshot::channel();
        lock(&state).waiters.push_back(tx);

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
            waiters: VecDeque::new(),
            abort: None,
            disposer_id: None,
        }));

        drop(TickerDropGuard {
            state: Arc::clone(&state),
        });

        assert!(matches!(lock(&state).done, Some(StreamDone::Returned)));
    }

    #[test]
    fn cancellation_scope_disposes_remaining_callbacks_in_strict_lifo_after_removals() {
        let scope = CancellationScope::new();
        let order = Arc::new(Mutex::new(Vec::<usize>::new()));

        let mut ids = Vec::new();
        for i in 1..=6 {
            let ord = Arc::clone(&order);
            let id = scope
                .on_dispose(move || {
                    lock(&ord).push(i);
                })
                .unwrap();
            ids.push(id);
        }

        // Remove callbacks out of order: #4, #1, #5.
        scope.remove_disposer(ids[3]);
        scope.remove_disposer(ids[0]);
        scope.remove_disposer(ids[4]);

        // Remaining callbacks (#2, #3, #6) must run in strict LIFO order: 6, 3, 2.
        scope.dispose();
        assert_eq!(*lock(&order), vec![6, 3, 2]);
    }

    #[test]
    fn disposer_slab_reuses_slots_with_generation_tags_and_preserves_lifo() {
        let scope = CancellationScope::new();
        let order = Arc::new(Mutex::new(Vec::<usize>::new()));

        let mut ids = Vec::new();
        for i in 1..=5 {
            let ord = Arc::clone(&order);
            ids.push(
                scope
                    .on_dispose(move || {
                        lock(&ord).push(i);
                    })
                    .unwrap(),
            );
        }

        // Remove head (#1), middle (#3), and tail (#5).
        scope.remove_disposer(ids[0]);
        scope.remove_disposer(ids[2]);
        scope.remove_disposer(ids[4]);

        // Duplicate removals and invalid ID 0 are safe no-ops.
        scope.remove_disposer(ids[0]);
        scope.remove_disposer(0);

        // Register new callbacks that reuse the freed slab slots.
        let mut reused_ids = Vec::new();
        for i in 6..=8 {
            let ord = Arc::clone(&order);
            reused_ids.push(
                scope
                    .on_dispose(move || {
                        lock(&ord).push(i);
                    })
                    .unwrap(),
            );
        }

        // Removing stale IDs from freed slots must NOT remove the newly registered callbacks.
        scope.remove_disposer(ids[0]);
        scope.remove_disposer(ids[2]);
        scope.remove_disposer(ids[4]);

        // Remove one of the reused callbacks (#7).
        scope.remove_disposer(reused_ids[1]);

        // Remaining callbacks (#2, #4, #6, #8) must run in strict LIFO order: 8, 6, 4, 2.
        scope.dispose();
        assert!(scope.is_disposed());
        assert_eq!(*lock(&order), vec![8, 6, 4, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn scheduled_worker_is_lazy_and_exits_promptly_on_dispose() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope.clone());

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

        // Scope disposal also exits a running worker promptly.
        let child = scope.child();
        let child_timer = TimerService::new(child.clone());
        let debounced2 = child_timer.debounce(Duration::from_millis(100), |_: usize| {});
        debounced2.call(42);
        assert!(debounced2.is_worker_started());
        tokio::task::yield_now().await;
        child.dispose();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(!debounced2.is_worker_started());
    }

    #[tokio::test]
    async fn zero_delay_timeout_cb_leaves_zero_stale_disposers() {
        const ITERATIONS: usize = 10_000;
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope.clone());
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
        assert_eq!(scope.disposer_count(), 0);
    }

    #[tokio::test]
    async fn concurrent_zero_delay_timeout_cb_completions_leave_zero_stale_disposers() {
        const ITERATIONS: usize = 2_000;
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope.clone());
        let fired = Arc::new(AtomicUsize::new(0));
        let all_done = Arc::new(Notify::new());

        // Schedule zero-delay timeouts from a separate OS thread while this runtime
        // thread polls and completes spawned tasks concurrently, exercising the race
        // between task completion and `on_dispose` registration.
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
        assert_eq!(scope.disposer_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn named_timer_replace_cancel_and_oneshot_leave_zero_leaked_disposers() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope.clone());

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
            assert_eq!(scope.disposer_count(), 1);
            assert_eq!(timer.named_timer_count(), 1);
        }

        // Cancel by name removes disposer and entry in O(1).
        assert!(timer.cancel_named_timer("hot-reload"));
        assert_eq!(scope.disposer_count(), 0);
        assert_eq!(timer.named_timer_count(), 0);
        assert!(
            scope.slab_slot_count() <= 2,
            "disposer slab should reuse slots (got {})",
            scope.slab_slot_count()
        );

        // One-shot named timeout auto-cleans both registry entry and scope disposer.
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
        assert_eq!(scope.disposer_count(), 1);
        tokio::time::advance(Duration::from_millis(50)).await;
        done.notified().await;
        assert_eq!(scope.disposer_count(), 0);
        assert_eq!(timer.named_timer_count(), 0);

        // Scope disposal clears all active named timers and disposers.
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
        assert_eq!(scope.disposer_count(), 2);
        assert_eq!(timer.named_timer_count(), 2);

        scope.dispose();
        assert_eq!(scope.disposer_count(), 0);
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
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope.clone());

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

        assert_eq!(scope.disposer_count(), 4);
        assert_eq!(timer.named_timer_count(), 2);

        h1.dispose();
        h3.dispose();
        assert_eq!(scope.disposer_count(), 2);
        assert_eq!(timer.named_timer_count(), 1);

        // Idempotent re-dispose does nothing.
        h1.dispose();
        h3.dispose();
        assert_eq!(scope.disposer_count(), 2);

        // Scope disposal cleans up remaining async timers (h2, h4) and registry.
        scope.dispose();
        assert_eq!(scope.disposer_count(), 0);
        assert_eq!(timer.named_timer_count(), 0);
        h2.dispose();
        h4.dispose();
        assert_eq!(scope.disposer_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn trigger_named_timeout_removes_disposer_without_leaks() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope.clone());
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
        assert_eq!(scope.disposer_count(), 1);
        assert_eq!(timer.named_timer_count(), 1);

        assert!(timer.trigger_named_timer("oneshot-trigger"));
        assert_eq!(fired.load(Ordering::SeqCst), 1);
        assert_eq!(scope.disposer_count(), 0);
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
}
