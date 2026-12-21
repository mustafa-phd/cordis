#![cfg(not(target_arch = "wasm32"))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_timer::{CancellationScope, Scheduled, TimerConfig, TimerError, TimerService};

async fn advance(ms: u64) {
    tokio::time::advance(Duration::from_millis(ms)).await;
    tokio::task::yield_now().await;
}

#[tokio::test(start_paused = true)]
async fn timeout_callback_fires_once_and_can_be_disposed() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope);

    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    timer.timeout_cb(Duration::from_millis(1000), move || {
        c.fetch_add(1, Ordering::SeqCst);
    });
    assert_eq!(count.load(Ordering::SeqCst), 0);
    advance(1000).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
    advance(1000).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);

    // Disposed before firing
    let count2 = Arc::new(AtomicUsize::new(0));
    let c2 = Arc::clone(&count2);
    let handle = timer.timeout_cb(Duration::from_millis(1000), move || {
        c2.fetch_add(1, Ordering::SeqCst);
    });
    handle.dispose();
    advance(2000).await;
    assert_eq!(count2.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn timeout_future_resolves_or_rejects_on_scope_dispose() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope.clone());

    let done = Arc::new(AtomicUsize::new(0));
    let d = Arc::clone(&done);
    let t = timer.clone();
    tokio::spawn(async move {
        if t.timeout(Duration::from_millis(1000)).await.is_ok() {
            d.fetch_add(1, Ordering::SeqCst);
        }
    });
    tokio::task::yield_now().await;
    advance(500).await;
    assert_eq!(done.load(Ordering::SeqCst), 0);
    advance(500).await;
    assert_eq!(done.load(Ordering::SeqCst), 1);

    // Disposed before firing rejects with TimerError::Disposed
    let child = scope.child();
    let child_timer = TimerService::new(child.clone());
    let fut = tokio::spawn(async move { child_timer.timeout(Duration::from_millis(1000)).await });
    tokio::task::yield_now().await;
    child.dispose();
    let res = fut.await.unwrap();
    assert_eq!(res, Err(TimerError::Disposed));
}

#[tokio::test(start_paused = true)]
async fn interval_callback_repeats_until_disposed() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope);

    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    let handle = timer.interval_cb(Duration::from_millis(1000), move || {
        c.fetch_add(1, Ordering::SeqCst);
    });
    assert_eq!(count.load(Ordering::SeqCst), 0);
    advance(1000).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
    advance(1000).await;
    assert_eq!(count.load(Ordering::SeqCst), 2);
    handle.dispose();
    advance(2000).await;
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn interval_stream_concurrent_reads_return_throw_and_dispose() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope.clone());

    // Concurrent reads served in FIFO order
    let stream = timer.interval(Duration::from_millis(1000));
    let s1 = stream.clone();
    let s2 = stream.clone();
    let first = tokio::spawn(async move { s1.next().await });
    let second = tokio::spawn(async move { s2.next().await });
    tokio::task::yield_now().await;

    advance(1000).await;
    assert_eq!(first.await.unwrap(), Ok(Some(())));
    assert!(!second.is_finished());

    advance(1000).await;
    assert_eq!(second.await.unwrap(), Ok(Some(())));
    stream.return_stream();
    assert_eq!(stream.next().await, Ok(None));

    // Return with concurrent reads
    let stream2 = timer.interval(Duration::from_millis(1000));
    let mut handles = Vec::new();
    for _ in 0..3 {
        let s = stream2.clone();
        handles.push(tokio::spawn(async move { s.next().await }));
    }
    tokio::task::yield_now().await;
    stream2.return_stream();
    for h in handles {
        assert_eq!(h.await.unwrap(), Ok(None));
    }

    // Throw with concurrent reads
    let stream3 = timer.interval(Duration::from_millis(1000));
    let mut handles = Vec::new();
    for _ in 0..3 {
        let s = stream3.clone();
        handles.push(tokio::spawn(async move { s.next().await }));
    }
    tokio::task::yield_now().await;
    stream3.throw_stream("boom");
    for h in handles {
        assert_eq!(h.await.unwrap(), Err(TimerError::Thrown("boom".into())));
    }
    assert_eq!(stream3.next().await, Err(TimerError::Thrown("boom".into())));

    // Context dispose with concurrent reads
    let child = scope.child();
    let child_timer = TimerService::new(child.clone());
    let stream4 = child_timer.interval(Duration::from_millis(1000));
    let mut handles = Vec::new();
    for _ in 0..3 {
        let s = stream4.clone();
        handles.push(tokio::spawn(async move { s.next().await }));
    }
    tokio::task::yield_now().await;
    child.dispose();
    for h in handles {
        assert_eq!(h.await.unwrap(), Err(TimerError::Disposed));
    }
}

#[tokio::test(start_paused = true)]
async fn interval_callback_clamps_zero_delay_and_repeats_until_disposed() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope.clone());

    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    let handle = timer.interval_cb(Duration::ZERO, move || {
        c.fetch_add(1, Ordering::SeqCst);
    });
    assert_eq!(count.load(Ordering::SeqCst), 0);
    advance(1).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
    advance(1).await;
    assert_eq!(count.load(Ordering::SeqCst), 2);
    handle.dispose();
    advance(5).await;
    assert_eq!(count.load(Ordering::SeqCst), 2);

    // Already-disposed scope does not spawn or invoke callback
    let disposed_scope = CancellationScope::new();
    disposed_scope.dispose();
    let disposed_timer = TimerService::new(disposed_scope);
    let disposed_count = Arc::new(AtomicUsize::new(0));
    let dc = Arc::clone(&disposed_count);
    let _ = disposed_timer.interval_cb(Duration::ZERO, move || {
        dc.fetch_add(1, Ordering::SeqCst);
    });
    advance(5).await;
    assert_eq!(disposed_count.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn interval_stream_clamps_zero_delay_serves_concurrent_reads_and_closes_cleanly() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope.clone());

    let stream = timer.interval(Duration::ZERO);
    let s1 = stream.clone();
    let s2 = stream.clone();
    let first = tokio::spawn(async move { s1.next().await });
    let second = tokio::spawn(async move { s2.next().await });
    tokio::task::yield_now().await;

    advance(1).await;
    assert_eq!(first.await.unwrap(), Ok(Some(())));
    assert!(!second.is_finished());

    advance(1).await;
    assert_eq!(second.await.unwrap(), Ok(Some(())));
    stream.return_stream();
    assert_eq!(stream.next().await, Ok(None));

    // Context dispose with zero-delay stream
    let child = scope.child();
    let child_timer = TimerService::new(child.clone());
    let stream2 = child_timer.interval(Duration::ZERO);
    let pending = {
        let s = stream2.clone();
        tokio::spawn(async move { s.next().await })
    };
    tokio::task::yield_now().await;
    child.dispose();
    assert_eq!(pending.await.unwrap(), Err(TimerError::Disposed));

    // Already-disposed scope returns Err(TimerError::Disposed) immediately
    let disposed_scope = CancellationScope::new();
    disposed_scope.dispose();
    let disposed_stream = TimerService::new(disposed_scope).interval(Duration::ZERO);
    assert_eq!(disposed_stream.next().await, Err(TimerError::Disposed));
}

#[tokio::test(start_paused = true)]
async fn interval_preserves_nonzero_sub_millisecond_delay() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope);

    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    let handle = timer.interval_cb(Duration::from_micros(500), move || {
        c.fetch_add(1, Ordering::SeqCst);
    });

    let stream = timer.interval(Duration::from_micros(500));
    let s1 = stream.clone();
    let s2 = stream.clone();
    let first = tokio::spawn(async move { s1.next().await });
    let second = tokio::spawn(async move { s2.next().await });
    tokio::task::yield_now().await;

    // Tokio's timer wheel advances in 1ms slots; a 500us interval fires twice by 1ms
    // (at 500us and 1000us), whereas clamping to 1ms would only fire once.
    advance(1).await;
    tokio::task::yield_now().await;
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert_eq!(first.await.unwrap(), Ok(Some(())));
    assert_eq!(second.await.unwrap(), Ok(Some(())));

    handle.dispose();
    stream.return_stream();
}

#[tokio::test(start_paused = true)]
async fn throttle_trailing_no_trailing_dispose_and_reentrant() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope.clone());

    // Basic trailing throttle
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    let throttled = timer.throttle(Duration::from_millis(1000), false, move |()| {
        c.fetch_add(1, Ordering::SeqCst);
    });
    throttled.call(());
    assert_eq!(count.load(Ordering::SeqCst), 1);
    advance(600).await;
    throttled.call(());
    assert_eq!(count.load(Ordering::SeqCst), 1);
    advance(600).await;
    throttled.call(());
    assert_eq!(count.load(Ordering::SeqCst), 2);
    advance(2000).await;
    assert_eq!(count.load(Ordering::SeqCst), 3);

    // No-trailing mode
    let count_nt = Arc::new(AtomicUsize::new(0));
    let c_nt = Arc::clone(&count_nt);
    let throttled_nt = timer.throttle(Duration::from_millis(1000), true, move |()| {
        c_nt.fetch_add(1, Ordering::SeqCst);
    });
    throttled_nt.call(());
    assert_eq!(count_nt.load(Ordering::SeqCst), 1);
    advance(500).await;
    throttled_nt.call(());
    assert_eq!(count_nt.load(Ordering::SeqCst), 1);
    advance(2000).await;
    assert_eq!(count_nt.load(Ordering::SeqCst), 1);
    throttled_nt.call(());
    assert_eq!(count_nt.load(Ordering::SeqCst), 2);

    // Context dispose with re-entrant callback
    let child = scope.child();
    let child_timer = TimerService::new(child.clone());
    let reentrant_count = Arc::new(AtomicUsize::new(0));
    let rc = Arc::clone(&reentrant_count);
    let holder: Arc<Mutex<Option<Scheduled<()>>>> = Arc::new(Mutex::new(None));
    let holder_cb = Arc::clone(&holder);
    let reentrant = child_timer.throttle(Duration::from_millis(1000), false, move |()| {
        rc.fetch_add(1, Ordering::SeqCst);
        if let Some(s) = holder_cb.lock().unwrap().as_ref().cloned() {
            s.call(());
        }
    });
    *holder.lock().unwrap() = Some(reentrant.clone());

    reentrant.call(());
    assert_eq!(reentrant_count.load(Ordering::SeqCst), 1);
    child.dispose();
    advance(2000).await;
    // The re-entrantly scheduled trailing timer must have been cancelled on dispose.
    assert_eq!(reentrant_count.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn debounce_delays_and_cancels_on_dispose() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope.clone());

    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    let debounced = timer.debounce(Duration::from_millis(1000), move |()| {
        c.fetch_add(1, Ordering::SeqCst);
    });
    debounced.call(());
    assert_eq!(count.load(Ordering::SeqCst), 0);
    advance(400).await;
    debounced.call(());
    assert_eq!(count.load(Ordering::SeqCst), 0);
    advance(400).await;
    debounced.call(());
    assert_eq!(count.load(Ordering::SeqCst), 0);
    advance(1000).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);

    // Disposed debounce ignores calls
    debounced.dispose();
    debounced.call(());
    advance(2000).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);

    // Scope disposal cancels pending debounce
    let child = scope.child();
    let child_timer = TimerService::new(child.clone());
    let count2 = Arc::new(AtomicUsize::new(0));
    let c2 = Arc::clone(&count2);
    let debounced2 = child_timer.debounce(Duration::from_millis(1000), move |()| {
        c2.fetch_add(1, Ordering::SeqCst);
    });
    debounced2.call(());
    child.dispose();
    advance(2000).await;
    assert_eq!(count2.load(Ordering::SeqCst), 0);
}

#[test]
fn timer_config_postcard_round_trip() {
    let cfg = TimerConfig {
        delay_ms: 500,
        no_trailing: true,
    };
    let bytes = cfg.to_postcard().unwrap();
    let back = TimerConfig::from_postcard(&bytes).unwrap();
    assert_eq!(back, cfg);
}

#[tokio::test(start_paused = true)]
async fn timeout_concurrent_cancellation_wakes_all_waiters_on_scope_and_parent_dispose() {
    let parent = CancellationScope::new();
    let child = parent.child();
    let timer = TimerService::new(child);

    let mut handles = Vec::with_capacity(64);
    for _ in 0..64 {
        let t = timer.clone();
        handles.push(tokio::spawn(async move {
            t.timeout(Duration::from_secs(60)).await
        }));
    }
    tokio::task::yield_now().await;

    parent.dispose();
    for handle in handles {
        assert_eq!(handle.await.unwrap(), Err(TimerError::Disposed));
    }

    // Already-disposed scope rejects even zero-delay timeouts immediately.
    assert_eq!(
        timer.timeout(Duration::ZERO).await,
        Err(TimerError::Disposed)
    );
}

#[tokio::test]
async fn timeout_race_free_concurrent_disposal_never_hangs() {
    for _ in 0..200 {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope.clone());
        let barrier = Arc::new(std::sync::Barrier::new(2));

        let b = Arc::clone(&barrier);
        let dispose_thread = std::thread::spawn(move || {
            b.wait();
            scope.dispose();
        });

        barrier.wait();
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            timer.timeout(Duration::from_secs(30)),
        )
        .await
        .expect("timeout future must never hang on concurrent dispose");
        dispose_thread.join().unwrap();
        assert_eq!(res, Err(TimerError::Disposed));
    }
}

#[tokio::test(start_paused = true)]
async fn timeout_dropped_futures_leave_scope_healthy() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope.clone());

    // Start and drop many pending timeout futures before they complete.
    for _ in 0..100 {
        let t = timer.clone();
        let dropped =
            tokio::time::timeout(Duration::from_millis(1), t.timeout(Duration::from_secs(60)));
        let res = dropped.await;
        assert!(
            res.is_err(),
            "outer 1ms timeout should drop inner 60s timeout"
        );
    }

    // Subsequent timeouts on the same scope still resolve normally.
    let t = timer.clone();
    let handle = tokio::spawn(async move { t.timeout(Duration::from_millis(50)).await });
    tokio::task::yield_now().await;
    advance(50).await;
    assert_eq!(handle.await.unwrap(), Ok(()));

    // Scope disposal still runs registered callbacks cleanly.
    let disposed = Arc::new(AtomicUsize::new(0));
    let d = Arc::clone(&disposed);
    scope.on_dispose(move || {
        d.fetch_add(1, Ordering::SeqCst);
    });
    scope.dispose();
    assert_eq!(disposed.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn debounce_rapid_burst_fires_only_final_args_once() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope);

    let seen = Arc::new(Mutex::new(Vec::<usize>::new()));
    let s = Arc::clone(&seen);
    let debounced = timer.debounce(Duration::from_millis(100), move |v| {
        s.lock().unwrap().push(v);
    });

    for i in 0..10_000 {
        debounced.call(i);
    }

    advance(99).await;
    assert!(seen.lock().unwrap().is_empty());

    advance(1).await;
    assert_eq!(*seen.lock().unwrap(), vec![9_999]);

    advance(500).await;
    assert_eq!(*seen.lock().unwrap(), vec![9_999]);
}

#[tokio::test(start_paused = true)]
async fn throttle_rapid_trailing_burst_fires_leading_and_final_trailing_once() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope);

    let seen = Arc::new(Mutex::new(Vec::<usize>::new()));
    let s = Arc::clone(&seen);
    let throttled = timer.throttle(Duration::from_millis(100), false, move |v| {
        s.lock().unwrap().push(v);
    });

    // First call executes immediately; subsequent burst updates trailing args.
    for i in 0..=10_000 {
        throttled.call(i);
    }
    assert_eq!(*seen.lock().unwrap(), vec![0]);

    advance(99).await;
    assert_eq!(*seen.lock().unwrap(), vec![0]);

    advance(1).await;
    assert_eq!(*seen.lock().unwrap(), vec![0, 10_000]);

    advance(500).await;
    assert_eq!(*seen.lock().unwrap(), vec![0, 10_000]);
}

#[tokio::test(start_paused = true)]
async fn debounce_paused_clock_resets_across_multiple_cycles() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope);

    let seen = Arc::new(Mutex::new(Vec::<usize>::new()));
    let s = Arc::clone(&seen);
    let debounced = timer.debounce(Duration::from_millis(100), move |v| {
        s.lock().unwrap().push(v);
    });

    // Cycle 1: repeated resets push the deadline forward each time.
    debounced.call(1);
    advance(60).await;
    debounced.call(2);
    advance(60).await;
    assert!(seen.lock().unwrap().is_empty());
    debounced.call(3);
    advance(99).await;
    assert!(seen.lock().unwrap().is_empty());
    advance(1).await;
    assert_eq!(*seen.lock().unwrap(), vec![3]);

    // Worker goes idle, then handles Cycle 2 cleanly with fresh deadline resets.
    advance(500).await;
    debounced.call(10);
    advance(50).await;
    debounced.call(20);
    advance(99).await;
    assert_eq!(*seen.lock().unwrap(), vec![3]);
    advance(1).await;
    assert_eq!(*seen.lock().unwrap(), vec![3, 20]);
}

#[tokio::test(start_paused = true)]
async fn reentrant_call_dispose_and_arg_drop_do_not_deadlock() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope);

    // 1. Re-entrant `call` and `dispose` inside a debounce callback.
    let seen = Arc::new(Mutex::new(Vec::<usize>::new()));
    let holder: Arc<Mutex<Option<Scheduled<usize>>>> = Arc::new(Mutex::new(None));
    let s = Arc::clone(&seen);
    let h = Arc::clone(&holder);
    let debounced = timer.debounce(Duration::from_millis(50), move |v| {
        s.lock().unwrap().push(v);
        if let Some(sched) = h.lock().unwrap().as_ref().cloned() {
            if v == 1 {
                sched.call(2);
            } else if v == 2 {
                sched.dispose();
                sched.call(3);
            }
        }
    });
    *holder.lock().unwrap() = Some(debounced.clone());

    debounced.call(1);
    advance(50).await;
    assert_eq!(*seen.lock().unwrap(), vec![1]);
    advance(50).await;
    assert_eq!(*seen.lock().unwrap(), vec![1, 2]);
    advance(200).await;
    assert_eq!(*seen.lock().unwrap(), vec![1, 2]);

    // 2. Replaced `pending_args` with a re-entrant Drop implementation must not deadlock.
    struct ReentrantDropArg {
        value: usize,
        on_drop: Option<Box<dyn FnOnce() + Send>>,
    }

    impl Drop for ReentrantDropArg {
        fn drop(&mut self) {
            if let Some(f) = self.on_drop.take() {
                f();
            }
        }
    }

    let drop_ran = Arc::new(AtomicUsize::new(0));
    let drop_seen = Arc::new(Mutex::new(Vec::<usize>::new()));
    let ds = Arc::clone(&drop_seen);
    let drop_debounced = timer.debounce(Duration::from_millis(50), move |arg: ReentrantDropArg| {
        ds.lock().unwrap().push(arg.value);
    });

    let dd_clone = drop_debounced.clone();
    let dr = Arc::clone(&drop_ran);
    drop_debounced.call(ReentrantDropArg {
        value: 1,
        on_drop: Some(Box::new(move || {
            dr.fetch_add(1, Ordering::SeqCst);
            // Re-entrantly call the same Scheduled handle from inside Drop of replaced arg.
            dd_clone.call(ReentrantDropArg {
                value: 3,
                on_drop: None,
            });
        })),
    });

    // Replacing arg 1 drops it outside the mutex, triggering the re-entrant call(3).
    drop_debounced.call(ReentrantDropArg {
        value: 2,
        on_drop: None,
    });
    assert_eq!(drop_ran.load(Ordering::SeqCst), 1);

    advance(50).await;
    assert_eq!(*drop_seen.lock().unwrap(), vec![3]);
}

#[tokio::test(start_paused = true)]
async fn cancellation_scope_lifo_order_with_repeated_remove_disposer() {
    let scope = CancellationScope::new();
    let order = Arc::new(Mutex::new(Vec::<usize>::new()));
    let mut ids = Vec::new();

    for i in 0..20 {
        let ord = Arc::clone(&order);
        ids.push(
            scope
                .on_dispose(move || {
                    ord.lock().unwrap().push(i);
                })
                .unwrap(),
        );
    }

    // Remove all even-numbered disposers, plus repeat removals to confirm idempotency.
    for i in (0..20).step_by(2) {
        scope.remove_disposer(ids[i]);
        scope.remove_disposer(ids[i]);
    }

    // Register more disposers after removals to exercise slab slot reuse.
    for i in 20..25 {
        let ord = Arc::clone(&order);
        scope.on_dispose(move || {
            ord.lock().unwrap().push(i);
        });
    }

    // Re-removing old IDs must not affect newly registered disposers.
    for i in (0..20).step_by(2) {
        scope.remove_disposer(ids[i]);
    }

    assert!(!scope.is_disposed());
    scope.dispose();
    assert!(scope.is_disposed());

    let expected: Vec<usize> = (20..25)
        .rev()
        .chain((0..20).filter(|i| i % 2 == 1).rev())
        .collect();
    assert_eq!(*order.lock().unwrap(), expected);
}

#[tokio::test(start_paused = true)]
async fn cancellation_scope_isolates_panics_in_dispose_and_on_dispose() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope.clone());

    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let sibling_timer_fired = Arc::new(AtomicUsize::new(0));

    // Register a sibling timeout before a panicking disposer.
    let stf = Arc::clone(&sibling_timer_fired);
    let _timeout_handle = timer.timeout_cb(Duration::from_millis(50), move || {
        stf.fetch_add(1, Ordering::SeqCst);
    });

    let o1 = Arc::clone(&order);
    scope.on_dispose(move || {
        o1.lock().unwrap().push("first");
    });

    scope.on_dispose(|| {
        panic!("simulated disposer panic #1");
    });

    // Register a sibling debounce between two panicking disposers.
    let stf2 = Arc::clone(&sibling_timer_fired);
    let debounced = timer.debounce(Duration::from_millis(50), move |()| {
        stf2.fetch_add(1, Ordering::SeqCst);
    });
    debounced.call(());

    let o2 = Arc::clone(&order);
    scope.on_dispose(move || {
        o2.lock().unwrap().push("middle");
    });

    scope.on_dispose(|| {
        panic!("simulated disposer panic #2");
    });

    let o3 = Arc::clone(&order);
    scope.on_dispose(move || {
        o3.lock().unwrap().push("last");
    });

    // dispose() must not unwind, and all non-panicking callbacks & sibling timers must run/cancel.
    scope.dispose();
    assert!(scope.is_disposed());
    assert_eq!(*order.lock().unwrap(), vec!["last", "middle", "first"]);

    advance(200).await;
    assert_eq!(
        sibling_timer_fired.load(Ordering::SeqCst),
        0,
        "sibling timers must still be cancelled even when another disposer panics"
    );

    // Calling on_dispose on an already-disposed scope must also isolate panics and return None.
    let id = scope.on_dispose(|| {
        panic!("simulated immediate on_dispose panic");
    });
    assert_eq!(id, None);
}

#[tokio::test(start_paused = true)]
async fn interval_stream_skips_cancelled_waiters_and_delivers_ticks_in_fifo_order() {
    let scope = CancellationScope::new();
    let timer = TimerService::new(scope);
    let stream = timer.interval(Duration::from_millis(100));

    // Enqueue waiters in deterministic FIFO order:
    // [cancelled_1, cancelled_2, live_1, cancelled_3, live_2]
    let cancelled_1 = {
        let s = stream.clone();
        tokio::spawn(async move { s.next().await })
    };
    tokio::task::yield_now().await;

    let cancelled_2 = {
        let s = stream.clone();
        tokio::spawn(async move { s.next().await })
    };
    tokio::task::yield_now().await;

    let live_1 = {
        let s = stream.clone();
        tokio::spawn(async move { s.next().await })
    };
    tokio::task::yield_now().await;

    let cancelled_3 = {
        let s = stream.clone();
        tokio::spawn(async move { s.next().await })
    };
    tokio::task::yield_now().await;

    let live_2 = {
        let s = stream.clone();
        tokio::spawn(async move { s.next().await })
    };
    tokio::task::yield_now().await;

    // Cancel pending futures before the next tick arrives.
    cancelled_1.abort();
    cancelled_2.abort();
    cancelled_3.abort();
    let _ = cancelled_1.await;
    let _ = cancelled_2.await;
    let _ = cancelled_3.await;

    // First tick must skip cancelled_1 & cancelled_2 and immediately wake live_1.
    advance(100).await;
    assert!(
        live_1.is_finished(),
        "live_1 must receive the first tick without losing it to cancelled waiters"
    );
    assert_eq!(live_1.await.unwrap(), Ok(Some(())));
    assert!(!live_2.is_finished());

    // Second tick must skip cancelled_3 and immediately wake live_2.
    advance(100).await;
    assert!(
        live_2.is_finished(),
        "live_2 must receive the second tick without losing it to cancelled_3"
    );
    assert_eq!(live_2.await.unwrap(), Ok(Some(())));

    // Cancelling all waiters before a tick leaves the stream healthy for future waiters.
    let timed_out = tokio::time::timeout(Duration::from_millis(50), stream.next()).await;
    assert!(
        timed_out.is_err(),
        "outer timeout should cancel stream.next()"
    );

    let live_3 = {
        let s = stream.clone();
        tokio::spawn(async move { s.next().await })
    };
    tokio::task::yield_now().await;

    advance(50).await;
    assert!(
        live_3.is_finished(),
        "live_3 must receive the tick after an earlier waiter was cancelled via timeout"
    );
    assert_eq!(live_3.await.unwrap(), Ok(Some(())));

    stream.return_stream();
}
