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
