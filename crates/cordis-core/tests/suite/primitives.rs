use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use cordis_core::{AbortController, AbortSignal, AggregateError, Component, Context, CoreError, EffectOutput, EventOptions, event_key, lock, now_epoch_ms};

event_key!(WaitPing => "abort-test/ping");

#[tokio::test]
async fn abort_controller_listeners_wakers_and_scoped_cleanup() {
  let ctrl = AbortController::new();
  let sig = ctrl.signal();
  assert!(!ctrl.is_aborted() && !sig.is_aborted() && sig.ptr_eq(&ctrl.signal()));

  let fired = Arc::new(AtomicUsize::new(0));
  let (f1, f2) = (fired.clone(), fired.clone());
  let sub = sig.on_abort_scoped(move || _ = f1.fetch_add(1, Ordering::SeqCst));
  assert_eq!(sig.listener_count(), 1);
  drop(sub);
  assert_eq!(sig.listener_count(), 0);
  sig.on_abort_scoped(move || _ = f2.fetch_add(1, Ordering::SeqCst)).detach();

  let seen_reason = Arc::new(Mutex::new(String::new()));
  let sr = seen_reason.clone();
  sig.on_abort_with_reason_scoped(move |r| *sr.lock().unwrap() = r.to_owned()).detach();

  {
    let fut = sig.aborted();
    tokio::pin!(fut);
    assert!(futures_util::poll!(fut.as_mut()).is_pending());
  }
  let wait_fut = sig.aborted_with_reason();
  tokio::pin!(wait_fut);
  assert!(futures_util::poll!(wait_fut.as_mut()).is_pending());
  ctrl.abort_with_reason("shutdown");
  assert!(sig.is_aborted());
  assert_eq!(sig.reason().as_deref(), Some("shutdown"));
  assert_eq!(wait_fut.await, "shutdown");
  assert_eq!((fired.load(Ordering::SeqCst), seen_reason.lock().unwrap().as_str(), sig.listener_count()), (1, "shutdown", 0));

  let late = Arc::new(AtomicBool::new(false));
  let l = late.clone();
  sig.on_abort(move || l.store(true, Ordering::SeqCst));
  assert!(late.load(Ordering::SeqCst));
}

#[tokio::test]
async fn abort_signal_pre_aborted_constructors() {
  let sig = AbortSignal::abort();
  assert!(sig.is_aborted());
  assert_eq!(sig.reason(), None);
  assert_eq!(sig.listener_count(), 0);
  assert_eq!(sig.aborted_with_reason().await, "aborted");

  let seen = Arc::new(Mutex::new(String::new()));
  let s = seen.clone();
  let _sub = sig.on_abort_with_reason_scoped(move |r| *s.lock().unwrap() = r.to_owned());
  assert_eq!(seen.lock().unwrap().as_str(), "aborted");
  assert_eq!(sig.listener_count(), 0);

  let sig_r = AbortSignal::abort_with_reason("manual");
  assert!(sig_r.is_aborted());
  assert_eq!(sig_r.reason().as_deref(), Some("manual"));
  assert_eq!(sig_r.listener_count(), 0);
  assert_eq!(sig_r.aborted_with_reason().await, "manual");

  let s2 = seen.clone();
  let _sub2 = sig_r.on_abort_with_reason_scoped(move |r| *s2.lock().unwrap() = r.to_owned());
  assert_eq!(seen.lock().unwrap().as_str(), "manual");
}

#[tokio::test(start_paused = true)]
async fn abort_signal_timeout_virtual_time_and_early_drop() {
  let zero = AbortSignal::timeout(Duration::ZERO);
  assert!(zero.is_aborted());
  assert_eq!(zero.reason().as_deref(), Some("timeout"));
  assert_eq!(zero.listener_count(), 0);

  let timed = AbortSignal::timeout(Duration::from_secs(5));
  assert!(!timed.is_aborted());
  assert_eq!(timed.reason(), None);
  tokio::time::advance(Duration::from_secs(4)).await;
  tokio::task::yield_now().await;
  assert!(!timed.is_aborted());

  tokio::time::advance(Duration::from_secs(1)).await;
  assert_eq!(timed.aborted_with_reason().await, "timeout");
  assert!(timed.is_aborted());
  assert_eq!(timed.reason().as_deref(), Some("timeout"));

  let dropped = AbortSignal::timeout(Duration::from_secs(10));
  let fired = Arc::new(AtomicBool::new(false));
  let f = fired.clone();
  dropped.on_abort(move || f.store(true, Ordering::SeqCst));
  drop(dropped);
  tokio::time::advance(Duration::from_secs(15)).await;
  tokio::task::yield_now().await;
  assert!(!fired.load(Ordering::SeqCst));
}

#[tokio::test]
async fn abort_signal_any_fast_paths_dedup_precedence_and_cleanup() {
  let empty = AbortSignal::any(std::iter::empty());
  assert!(!empty.is_aborted() && empty.reason().is_none() && empty.listener_count() == 0);

  let c1 = AbortController::new();
  let s1 = c1.signal();
  let single = AbortSignal::any([s1.clone()]);
  assert!(single.ptr_eq(&s1) && s1.listener_count() == 0);

  let dup_single = AbortSignal::any([s1.clone(), s1.clone()]);
  assert!(dup_single.ptr_eq(&s1) && s1.listener_count() == 0);

  let pre = AbortSignal::any([s1.clone(), AbortSignal::abort_with_reason("first"), AbortSignal::abort_with_reason("second")]);
  assert!(pre.is_aborted());
  assert_eq!(pre.reason().as_deref(), Some("first"));
  assert_eq!(s1.listener_count(), 0);

  let c2 = AbortController::new();
  let s2 = c2.signal();
  let comp = AbortSignal::any([s1.clone(), s1.clone(), s2.clone()]);
  assert!(!comp.is_aborted());
  assert_eq!((s1.listener_count(), s2.listener_count()), (1, 1));

  c2.abort_with_reason("second-won");
  assert!(comp.is_aborted());
  assert_eq!(comp.reason().as_deref(), Some("second-won"));
  assert_eq!((s1.listener_count(), s2.listener_count()), (0, 0));

  c1.abort_with_reason("first-late");
  assert_eq!(comp.reason().as_deref(), Some("second-won"));

  let (ca, cb) = (AbortController::new(), AbortController::new());
  let (sa, sb) = (ca.signal(), cb.signal());
  let reasonless = AbortSignal::any([sa.clone(), sb.clone()]);
  ca.abort();
  assert!(reasonless.is_aborted());
  assert_eq!(reasonless.reason(), None);
  assert_eq!((sa.listener_count(), sb.listener_count()), (0, 0));

  let (cx, cy) = (AbortController::new(), AbortController::new());
  let (sx, sy) = (cx.signal(), cy.signal());
  let scoped = AbortSignal::any([sx.clone(), sy.clone()]);
  assert_eq!((sx.listener_count(), sy.listener_count()), (1, 1));
  drop(scoped);
  assert_eq!((sx.listener_count(), sy.listener_count()), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn abort_signal_any_with_fiber_signal_and_timeout_in_wait_for() {
  let ctx = Context::new();
  let fiber_sig = ctx.fiber().signal();
  let combined = AbortSignal::any([fiber_sig.clone(), AbortSignal::timeout(Duration::from_secs(2))]);
  assert_eq!(fiber_sig.listener_count(), 1);

  let mut wait = ctx.wait_for::<WaitPing>(EventOptions::default(), Some(combined));
  assert!(futures_util::poll!(wait.as_mut()).is_pending());
  tokio::time::advance(Duration::from_secs(2)).await;
  let err = wait.await.unwrap_err();
  assert!(matches!(err, CoreError::Custom(ref m) if m == "timeout"), "unexpected error: {err:?}");
  assert_eq!(fiber_sig.listener_count(), 0);

  let child = ctx.use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  child.await_active().await.unwrap();
  let child_sig = child.signal();
  let combined2 = AbortSignal::any([child_sig.clone(), AbortSignal::timeout(Duration::from_secs(10))]);
  let mut wait2 = ctx.wait_for::<WaitPing>(EventOptions::default(), Some(combined2));
  assert!(futures_util::poll!(wait2.as_mut()).is_pending());
  child.dispose().await.unwrap();
  let err2 = wait2.await.unwrap_err();
  assert!(matches!(err2, CoreError::Aborted), "unexpected error: {err2:?}");
  assert_eq!(child_sig.listener_count(), 0);
}

#[tokio::test]
async fn disposable_sync_async_children_and_panic_handling() {
  let ctx = Context::new();
  let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let push_sync = |tag: &'static str, lbl: Option<&str>| {
    let l = log.clone();
    ctx
      .effect(
        move || {
          Ok(EffectOutput::sync(move || {
            l.lock().unwrap().push(tag);
            Ok(())
          }))
        },
        lbl,
      )
      .unwrap()
  };

  let d_sync = push_sync("sync", Some("sync"));
  assert!(d_sync.id() > 0);
  d_sync.dispose_sync().unwrap();
  d_sync.dispose_sync().unwrap();

  let l2 = log.clone();
  let d_async = ctx
    .effect(
      move || {
        Ok(EffectOutput::async_fn(move || async move {
          l2.lock().unwrap().push("async");
          Ok(())
        }))
      },
      Some("async"),
    )
    .unwrap();
  d_async.dispose().await.unwrap();

  let c1 = push_sync("child", None);
  ctx.effect(move || Ok(EffectOutput::children(vec![c1])), None).unwrap().dispose().await.unwrap();

  let err = ctx.effect(|| Ok(EffectOutput::sync(|| panic!("boom"))), None).unwrap().dispose_sync().unwrap_err();
  assert!(matches!(err, CoreError::Panic(ref m) if m.contains("boom")), "unexpected error: {err:?}");
  assert_eq!(*log.lock().unwrap(), vec!["sync", "async", "child"]);
}

#[test]
fn lock_poison_recovery_time_helpers_and_errors() {
  let m = Arc::new(Mutex::new(41_u32));
  let m2 = m.clone();
  assert!(
    std::thread::spawn(move || {
      *m2.lock().unwrap() = 42;
      panic!("poison mutex");
    })
    .join()
    .is_err()
  );
  assert_eq!(*lock::lock(&m), 42);

  let rw = Arc::new(RwLock::new(7_u32));
  let rw2 = rw.clone();
  assert!(
    std::thread::spawn(move || {
      *rw2.write().unwrap() = 8;
      panic!("poison rwlock");
    })
    .join()
    .is_err()
  );
  assert_eq!(*lock::read(&rw), 8);
  *lock::write(&rw) = 9;
  assert_eq!(*lock::read(&rw), 9);

  assert!(now_epoch_ms() > 1_700_000_000_000);
  assert!(AggregateError::new("ev", vec!["e1".into(), "e2".into()]).to_string().contains("ev"));
  assert!(CoreError::aborted().to_string().to_lowercase().contains("abort"));
  assert_eq!(CoreError::custom("hi").to_string(), "hi");
}
