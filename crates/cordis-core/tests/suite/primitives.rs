use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use cordis_core::{AbortController, AggregateError, Context, CoreError, EffectOutput, lock, now_epoch_ms};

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
