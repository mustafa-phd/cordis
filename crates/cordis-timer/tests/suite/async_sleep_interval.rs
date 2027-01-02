use crate::common::spawn_child_ctx;
use cordis_core::{Context, CoreError};
use cordis_timer::{MissedTickBehavior, TimerService};
use std::pin::pin;
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;
use tokio::time::Instant;

#[tokio::test(start_paused = true)]
async fn sleep_in_completes_after_delay() {
  let (root, timer) = (Context::new(), TimerService);
  let start = Instant::now();

  let task = tokio::spawn({
    let ctx = root.clone();
    async move { timer.sleep_in(&ctx, Duration::from_millis(250)).await }
  });

  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(249)).await;
  tokio::task::yield_now().await;
  assert!(!task.is_finished(), "sleep_in must not complete before delay elapses");

  tokio::time::advance(Duration::from_millis(1)).await;
  let res = task.await.unwrap();
  assert!(res.is_ok());
  assert!(start.elapsed() >= Duration::from_millis(250));

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn sleep_in_zero_duration_completes_on_live_context() {
  let (root, timer) = (Context::new(), TimerService);
  assert!(timer.sleep_in(&root, Duration::ZERO).await.is_ok());
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn sleep_in_disposed_context_returns_disposed_immediately() {
  let (root, timer) = (Context::new(), TimerService);
  let (_f, child) = spawn_child_ctx(&root).await;
  child.fiber().dispose().await.unwrap();

  let start = Instant::now();
  assert!(matches!(timer.sleep_in(&child, Duration::from_secs(3600)).await, Err(CoreError::Disposed)));
  assert!(matches!(timer.sleep_in(&child, Duration::ZERO).await, Err(CoreError::Disposed)));
  assert_eq!(start.elapsed(), Duration::ZERO, "disposed sleep_in must not arm or wait on a timer");

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn sleep_in_cancelled_mid_sleep_by_fiber_disposal() {
  let (root, timer) = (Context::new(), TimerService);
  let (_f, child) = spawn_child_ctx(&root).await;

  let task = tokio::spawn({
    let ctx = child.clone();
    async move { timer.sleep_in(&ctx, Duration::from_secs(60)).await }
  });

  tokio::task::yield_now().await;
  assert!(!task.is_finished());

  let start = Instant::now();
  child.fiber().dispose().await.unwrap();
  let res = task.await.unwrap();
  assert!(matches!(res, Err(CoreError::Disposed)));
  assert_eq!(start.elapsed(), Duration::ZERO);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn sleep_in_disposal_wins_on_simultaneous_readiness() {
  let (root, timer) = (Context::new(), TimerService);
  let (_f, child) = spawn_child_ctx(&root).await;

  let mut fut = pin!(timer.sleep_in(&child, Duration::from_millis(100)));
  let waker = Waker::noop();
  let mut cx = TaskContext::from_waker(waker);

  // First poll registers the Tokio sleep and abort future, returning Pending.
  assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));

  // Advance past the sleep deadline AND dispose the fiber before polling again.
  tokio::time::advance(Duration::from_millis(200)).await;
  child.fiber().dispose().await.unwrap();

  // Both the sleep timer and abort signal are now ready; disposal must win.
  match fut.as_mut().poll(&mut cx) {
    Poll::Ready(Err(CoreError::Disposed)) => {}
    other => panic!("expected Poll::Ready(Err(CoreError::Disposed)), got {other:?}"),
  }

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn interval_in_waits_for_first_tick_and_repeats() {
  let (root, timer) = (Context::new(), TimerService);
  let start = Instant::now();
  let mut iv = timer.interval_in(&root, Duration::from_millis(50));
  assert!(!iv.is_disposed());

  let task = tokio::spawn(async move {
    let t1 = iv.tick().await.unwrap();
    let t2 = iv.tick().await.unwrap();
    let t3 = iv.tick().await.unwrap();
    (t1, t2, t3, iv.is_disposed())
  });

  tokio::task::yield_now().await;
  assert!(!task.is_finished(), "interval_in must not fire immediately at t=0");

  tokio::time::advance(Duration::from_millis(50)).await;
  tokio::task::yield_now().await;
  assert!(!task.is_finished());

  tokio::time::advance(Duration::from_millis(50)).await;
  tokio::task::yield_now().await;
  assert!(!task.is_finished());

  tokio::time::advance(Duration::from_millis(50)).await;
  let (t1, t2, t3, disposed) = task.await.unwrap();
  assert!(!disposed);
  assert!(t1.duration_since(start) >= Duration::from_millis(50));
  assert!(t2.duration_since(t1) >= Duration::from_millis(50));
  assert!(t3.duration_since(t2) >= Duration::from_millis(50));

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn interval_in_zero_period_clamps_to_min_interval() {
  let (root, timer) = (Context::new(), TimerService);
  let start = Instant::now();
  let mut iv = timer.interval_in(&root, Duration::ZERO);

  let task = tokio::spawn(async move { iv.tick().await });
  tokio::task::yield_now().await;
  assert!(!task.is_finished());

  tokio::time::advance(Duration::from_millis(1)).await;
  let ticked = task.await.unwrap().unwrap();
  assert!(ticked.duration_since(start) >= Duration::from_millis(1));

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn interval_in_disposed_context_and_mid_wait_cancellation() {
  let (root, timer) = (Context::new(), TimerService);

  // Already-disposed context returns Err(CoreError::Disposed) immediately without arming.
  let (_f_dead, dead) = spawn_child_ctx(&root).await;
  dead.fiber().dispose().await.unwrap();
  let mut dead_iv = timer.interval_in(&dead, Duration::from_secs(60));
  assert!(dead_iv.is_disposed());
  let start = Instant::now();
  assert!(matches!(dead_iv.tick().await, Err(CoreError::Disposed)));
  assert_eq!(start.elapsed(), Duration::ZERO);

  // Live context cancelled mid-wait.
  let (_f_child, child) = spawn_child_ctx(&root).await;
  let mut live_iv = timer.interval_in(&child, Duration::from_secs(60));
  assert!(!live_iv.is_disposed());

  let task = tokio::spawn(async move {
    let res = live_iv.tick().await;
    (res, live_iv.is_disposed())
  });

  tokio::task::yield_now().await;
  assert!(!task.is_finished());

  child.fiber().dispose().await.unwrap();
  let (res, is_disposed) = task.await.unwrap();
  assert!(matches!(res, Err(CoreError::Disposed)));
  assert!(is_disposed);

  // Early drop of an active TimerInterval leaves the fiber clean.
  let early = timer.interval_in(&root, Duration::from_secs(10));
  drop(early);

  root.fiber().dispose().await.unwrap();
}

#[test]
fn sleep_in_and_interval_in_outside_tokio_runtime_do_not_panic() {
  let (root, timer) = (Context::new(), TimerService);
  let mut iv = timer.interval_in(&root, Duration::from_millis(10));
  assert!(iv.is_disposed(), "interval_in outside Tokio runtime must return disposed interval");

  let waker = Waker::noop();
  let mut cx = TaskContext::from_waker(waker);

  let mut tick_fut = pin!(iv.tick());
  assert!(matches!(tick_fut.as_mut().poll(&mut cx), Poll::Ready(Err(CoreError::Disposed))));

  let mut sleep_fut = pin!(timer.sleep_in(&root, Duration::from_secs(1)));
  assert!(matches!(sleep_fut.as_mut().poll(&mut cx), Poll::Ready(Err(CoreError::Disposed))));

  let mut zero_fut = pin!(timer.sleep_in(&root, Duration::ZERO));
  assert!(matches!(zero_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
}

#[tokio::test(start_paused = true)]
async fn sleep_in_and_interval_in_duration_max_do_not_overflow_and_cancel_on_disposal() {
  let (root, timer) = (Context::new(), TimerService);
  let (_f1, child1) = spawn_child_ctx(&root).await;
  let (_f2, child2) = spawn_child_ctx(&root).await;

  let sleep_task = tokio::spawn({
    let ctx = child1.clone();
    async move { timer.sleep_in(&ctx, Duration::MAX).await }
  });
  let mut max_iv = timer.interval_in(&child2, Duration::MAX);
  assert!(!max_iv.is_disposed());
  let iv_task = tokio::spawn(async move {
    let res = max_iv.tick().await;
    (res, max_iv.is_disposed())
  });

  tokio::task::yield_now().await;
  assert!(!sleep_task.is_finished());
  assert!(!iv_task.is_finished());

  // Advance across one 30-day chunk boundary to verify chunked loop continues cleanly without completing.
  tokio::time::advance(Duration::from_secs(31 * 86_400)).await;
  tokio::task::yield_now().await;
  assert!(!sleep_task.is_finished());
  assert!(!iv_task.is_finished());

  // Disposing fibers must abort immediately without waiting for chunk boundaries.
  child1.fiber().dispose().await.unwrap();
  child2.fiber().dispose().await.unwrap();
  assert!(matches!(sleep_task.await.unwrap(), Err(CoreError::Disposed)));
  let (iv_res, iv_disposed) = iv_task.await.unwrap();
  assert!(matches!(iv_res, Err(CoreError::Disposed)));
  assert!(iv_disposed);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn interval_in_chunked_preserves_progress_across_select_cancellation() {
  let (root, timer) = (Context::new(), TimerService);
  let start = Instant::now();
  let day = Duration::from_secs(86_400);
  let mut iv = timer.interval_in(&root, day * 35);
  let mut fast = tokio::time::interval(day * 10);
  fast.tick().await; // consume initial immediate tick

  let horizon = start + day * 200;
  let mut fired_days = Vec::new();
  let mut fast_ticks = 0usize;

  loop {
    tokio::select! {
      res = iv.tick() => {
        let at = res.unwrap();
        fired_days.push(at.duration_since(start).as_secs() / 86_400);
      }
      at = fast.tick() => {
        if at >= horizon {
          break;
        }
        fast_ticks += 1;
      }
    }
  }

  assert_eq!(fired_days, vec![35, 70, 105, 140, 175], "35-day chunked interval must preserve elapsed progress across select! cancellations");
  assert!(fast_ticks >= 19, "competing 10-day branch should have cancelled tick() repeatedly across 200 days");

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn timeout_in_completes_or_times_out_with_specific_error() {
  let (root, timer) = (Context::new(), TimerService);

  // 1. Future completes before timeout.
  let ok_task = tokio::spawn({
    let ctx = root.clone();
    async move {
      timer
        .timeout_in(&ctx, Duration::from_millis(200), async {
          tokio::time::sleep(Duration::from_millis(50)).await;
          42usize
        })
        .await
    }
  });
  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(50)).await;
  assert_eq!(ok_task.await.unwrap().unwrap(), 42);

  // 2. Future stays pending past timeout -> CoreError::Timeout with exact metadata.
  let to_task = tokio::spawn({
    let ctx = root.clone();
    async move { timer.timeout_in(&ctx, Duration::from_millis(150), std::future::pending::<()>()).await }
  });
  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(149)).await;
  tokio::task::yield_now().await;
  assert!(!to_task.is_finished(), "timeout_in must not fire before duration elapses");

  tokio::time::advance(Duration::from_millis(1)).await;
  let err = to_task.await.unwrap().unwrap_err();
  assert!(matches!(err, CoreError::Timeout { component: Some(_), ref phase, timeout_ms: Some(150) } if phase == "timer timeout"), "expected CoreError::Timeout after 150ms, got {err:?}");

  // 3. Zero duration: immediately-ready future succeeds; pending future times out immediately.
  assert_eq!(timer.timeout_in(&root, Duration::ZERO, std::future::ready(7u32)).await.unwrap(), 7);
  let zero_err = timer.timeout_in(&root, Duration::ZERO, std::future::pending::<()>()).await.unwrap_err();
  assert!(matches!(zero_err, CoreError::Timeout { component: Some(_), ref phase, timeout_ms: Some(0) } if phase == "timer timeout"), "expected CoreError::Timeout(0ms), got {zero_err:?}");

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn timeout_in_disposal_precedence_and_duration_max() {
  let (root, timer) = (Context::new(), TimerService);

  // 1. Already-disposed context returns CoreError::Disposed without polling the future.
  let (_f_dead, dead) = spawn_child_ctx(&root).await;
  dead.fiber().dispose().await.unwrap();
  let mut polled = false;
  let res = timer
    .timeout_in(
      &dead,
      Duration::from_secs(10),
      std::future::poll_fn(|_| {
        polled = true;
        Poll::Ready(())
      }),
    )
    .await;
  assert!(matches!(res, Err(CoreError::Disposed)));
  assert!(!polled, "disposed timeout_in must not poll inner future");

  // 2. Mid-wait fiber disposal aborts immediately.
  let (_f_mid, mid) = spawn_child_ctx(&root).await;
  let start = Instant::now();
  let task = tokio::spawn({
    let ctx = mid.clone();
    async move { timer.timeout_in(&ctx, Duration::from_secs(60), std::future::pending::<()>()).await }
  });
  tokio::task::yield_now().await;
  assert!(!task.is_finished());
  mid.fiber().dispose().await.unwrap();
  assert!(matches!(task.await.unwrap(), Err(CoreError::Disposed)));
  assert_eq!(start.elapsed(), Duration::ZERO);

  // 3. Simultaneous readiness: disposal wins over both ready future and elapsed timeout.
  let (_f_sim, sim) = spawn_child_ctx(&root).await;
  let mut fut = pin!(timer.timeout_in(&sim, Duration::from_millis(50), tokio::time::sleep(Duration::from_millis(50))));
  let waker = Waker::noop();
  let mut cx = TaskContext::from_waker(waker);
  assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
  tokio::time::advance(Duration::from_millis(100)).await;
  sim.fiber().dispose().await.unwrap();
  assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Err(CoreError::Disposed))));

  // 4. Simultaneous readiness (live fiber): ready future wins over elapsed timeout.
  let mut live_fut = pin!(timer.timeout_in(&root, Duration::from_millis(50), async {
    tokio::time::sleep(Duration::from_millis(50)).await;
    99u8
  }));
  assert!(matches!(live_fut.as_mut().poll(&mut cx), Poll::Pending));
  tokio::time::advance(Duration::from_millis(100)).await;
  assert!(matches!(live_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(99))));

  // 5. Duration::MAX crosses 30-day chunk boundary cleanly and cancels on disposal.
  let (_f_max, max_ctx) = spawn_child_ctx(&root).await;
  let max_task = tokio::spawn({
    let ctx = max_ctx.clone();
    async move { timer.timeout_in(&ctx, Duration::MAX, std::future::pending::<()>()).await }
  });
  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_secs(31 * 86_400)).await;
  tokio::task::yield_now().await;
  assert!(!max_task.is_finished());
  max_ctx.fiber().dispose().await.unwrap();
  assert!(matches!(max_task.await.unwrap(), Err(CoreError::Disposed)));

  root.fiber().dispose().await.unwrap();
}

#[test]
fn timeout_in_outside_tokio_runtime_does_not_panic() {
  let (root, timer) = (Context::new(), TimerService);
  let waker = Waker::noop();
  let mut cx = TaskContext::from_waker(waker);

  let mut nonzero = pin!(timer.timeout_in(&root, Duration::from_secs(1), std::future::pending::<()>()));
  assert!(matches!(nonzero.as_mut().poll(&mut cx), Poll::Ready(Err(CoreError::Disposed))));

  let mut zero_ready = pin!(timer.timeout_in(&root, Duration::ZERO, std::future::ready(123u32)));
  assert!(matches!(zero_ready.as_mut().poll(&mut cx), Poll::Ready(Ok(123))));

  let mut zero_pending = pin!(timer.timeout_in(&root, Duration::ZERO, std::future::pending::<()>()));
  assert!(matches!(zero_pending.as_mut().poll(&mut cx), Poll::Ready(Err(CoreError::Timeout { timeout_ms: Some(0), .. }))));
}

#[tokio::test(start_paused = true)]
async fn interval_in_missed_tick_behaviors_native_and_chunked() {
  let (root, timer) = (Context::new(), TimerService);
  let day = Duration::from_secs(86_400);

  for (period, half_period) in [(Duration::from_millis(50), Duration::from_millis(25)), (day * 36, day * 18)] {
    // Default is Skip.
    let mut skip_iv = timer.interval_in(&root, period);
    assert_eq!(skip_iv.period(), period);
    assert_eq!(skip_iv.missed_tick_behavior(), MissedTickBehavior::Skip);
    let skip_start = Instant::now();
    // Advance 2.5 periods without polling -> 1st tick fires immediately, 2nd tick aligns to 3.0 periods (0.5 period later).
    tokio::time::advance(period * 2 + half_period).await;
    skip_iv.tick().await.unwrap();
    let t2_task = tokio::spawn(async move {
      let at = skip_iv.tick().await.unwrap();
      (at, skip_iv)
    });
    tokio::task::yield_now().await;
    assert!(!t2_task.is_finished(), "Skip must wait for the next aligned multiple of period");
    tokio::time::advance(half_period).await;
    let (t2, _) = t2_task.await.unwrap();
    assert_eq!(t2.duration_since(skip_start), period * 3);

    // Delay: after advancing 1.5 periods, 1st tick fires immediately, 2nd tick waits a FULL period from now (2.5 periods total).
    let mut delay_iv = timer.interval_in(&root, period).with_missed_tick_behavior(MissedTickBehavior::Delay);
    assert_eq!(delay_iv.missed_tick_behavior(), MissedTickBehavior::Delay);
    let delay_start = Instant::now();
    tokio::time::advance(period + half_period).await;
    delay_iv.tick().await.unwrap();
    let delay_task = tokio::spawn(async move { delay_iv.tick().await.unwrap() });
    tokio::task::yield_now().await;
    tokio::time::advance(half_period).await;
    tokio::task::yield_now().await;
    assert!(!delay_task.is_finished(), "Delay must wait a full period from the late tick, not the original phase");
    tokio::time::advance(half_period).await;
    let delay_t2 = delay_task.await.unwrap();
    assert_eq!(delay_t2.duration_since(delay_start), period * 2 + half_period);

    // Burst: after advancing 3 periods, 3 ticks fire immediately with zero additional advance, then 4th waits 1 period.
    let mut burst_iv = timer.interval_in(&root, period);
    burst_iv.set_missed_tick_behavior(MissedTickBehavior::Burst);
    assert_eq!(burst_iv.missed_tick_behavior(), MissedTickBehavior::Burst);
    let burst_start = Instant::now();
    tokio::time::advance(period * 3).await;
    let before_burst = Instant::now();
    burst_iv.tick().await.unwrap();
    burst_iv.tick().await.unwrap();
    burst_iv.tick().await.unwrap();
    assert_eq!(before_burst.elapsed(), Duration::ZERO, "Burst must immediately deliver all 3 missed ticks");
    let burst_task = tokio::spawn(async move { burst_iv.tick().await.unwrap() });
    tokio::task::yield_now().await;
    assert!(!burst_task.is_finished(), "4th tick after catching up must wait for the next period");
    tokio::time::advance(period).await;
    let burst_t4 = burst_task.await.unwrap();
    assert_eq!(burst_t4.duration_since(burst_start), period * 4);
  }

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn interval_in_reset_controls_native_chunked_and_disposed() {
  let (root, timer) = (Context::new(), TimerService);
  let day = Duration::from_secs(86_400);

  // 1. Native interval: reset(), reset_immediately(), reset_after(), and cross-chunk reset_after().
  let mut iv = timer.interval_in(&root, Duration::from_millis(100));
  let start = Instant::now();
  tokio::time::advance(Duration::from_millis(60)).await;
  iv.reset(); // next tick now at t=160ms instead of t=100ms
  let task = tokio::spawn(async move {
    let at = iv.tick().await.unwrap();
    (at, iv)
  });
  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(40)).await; // t=100ms
  tokio::task::yield_now().await;
  assert!(!task.is_finished(), "reset() must postpone the tick to a full period from reset time");
  tokio::time::advance(Duration::from_millis(60)).await; // t=160ms
  let (t1, mut iv) = task.await.unwrap();
  assert_eq!(t1.duration_since(start), Duration::from_millis(160));

  // reset_immediately() fires at t=160ms without advancing time, then resumes 100ms cadence.
  iv.reset_immediately();
  let imm = iv.tick().await.unwrap();
  assert_eq!(imm.duration_since(start), Duration::from_millis(160));

  // reset_after(25ms) fires at t=185ms, then next tick fires at t=285ms.
  iv.reset_after(Duration::from_millis(25));
  let after_task = tokio::spawn(async move {
    let a = iv.tick().await.unwrap();
    let b = iv.tick().await.unwrap();
    (a, b, iv)
  });
  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(25)).await;
  tokio::task::yield_now().await;
  assert!(!after_task.is_finished());
  tokio::time::advance(Duration::from_millis(100)).await;
  let (a, b, mut iv) = after_task.await.unwrap();
  assert_eq!(a.duration_since(start), Duration::from_millis(185));
  assert_eq!(b.duration_since(a), Duration::from_millis(100));

  // Transition native -> chunked via reset_after(35 days) and back to native via reset_after(20ms).
  iv.reset_after(day * 35);
  let long_start = Instant::now();
  let long_task = tokio::spawn(async move {
    let at = iv.tick().await.unwrap();
    (at, iv)
  });
  tokio::task::yield_now().await;
  tokio::time::advance(day * 34).await;
  tokio::task::yield_now().await;
  assert!(!long_task.is_finished());
  tokio::time::advance(day).await;
  let (long_at, mut iv) = long_task.await.unwrap();
  assert_eq!(long_at.duration_since(long_start), day * 35);

  iv.reset_after(Duration::from_millis(20));
  let back_start = Instant::now();
  let back_task = tokio::spawn(async move { iv.tick().await.unwrap() });
  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(20)).await;
  assert_eq!(back_task.await.unwrap().duration_since(back_start), Duration::from_millis(20));

  // 2. Chunked interval: reset(), reset_immediately(), reset_after().
  let mut civ = timer.interval_in(&root, day * 35);
  let cstart = Instant::now();
  tokio::time::advance(day * 20).await;
  civ.reset(); // next tick at day 55
  let ctask = tokio::spawn(async move {
    let at = civ.tick().await.unwrap();
    (at, civ)
  });
  tokio::task::yield_now().await;
  tokio::time::advance(day * 15).await; // day 35
  tokio::task::yield_now().await;
  assert!(!ctask.is_finished());
  tokio::time::advance(day * 20).await; // day 55
  let (ct1, mut civ) = ctask.await.unwrap();
  assert_eq!(ct1.duration_since(cstart), day * 55);

  civ.reset_immediately();
  let cimm = civ.tick().await.unwrap();
  assert_eq!(cimm.duration_since(cstart), day * 55);

  // 3. Disposed interval: reset methods are safe no-ops and tick() returns CoreError::Disposed.
  let (_f_dead, dead) = spawn_child_ctx(&root).await;
  let mut dead_iv = timer.interval_in(&dead, Duration::from_millis(50));
  dead.fiber().dispose().await.unwrap();
  dead_iv.reset();
  dead_iv.reset_immediately();
  dead_iv.reset_after(Duration::from_millis(10));
  assert!(dead_iv.is_disposed());
  assert!(matches!(dead_iv.tick().await, Err(CoreError::Disposed)));

  root.fiber().dispose().await.unwrap();
}
