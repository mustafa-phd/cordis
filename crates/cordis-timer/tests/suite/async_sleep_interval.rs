use crate::common::spawn_child_ctx;
use cordis_core::{Context, CoreError};
use cordis_timer::TimerService;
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
