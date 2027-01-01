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
