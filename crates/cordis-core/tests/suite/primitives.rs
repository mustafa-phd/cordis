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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abort_signal_any_multithreaded_construction_race_and_nested_cleanup() {
  // 1. Multi-threaded construction race: sources abort concurrently with AbortSignal::any setup.
  for round in 0..120usize {
    let ctrls: Vec<_> = (0..4).map(|_| AbortController::new()).collect();
    let sigs: Vec<_> = ctrls.iter().map(AbortController::signal).collect();
    let barrier = Arc::new(tokio::sync::Barrier::new(5));
    let mut aborters = Vec::with_capacity(4);
    for (idx, ctrl) in ctrls.into_iter().enumerate() {
      let b = Arc::clone(&barrier);
      aborters.push(tokio::spawn(async move {
        b.wait().await;
        if (round + idx) % 2 == 0 {
          ctrl.abort_with_reason(format!("r{round}-s{idx}"));
        } else {
          ctrl.abort();
        }
      }));
    }
    let b = Arc::clone(&barrier);
    let builder_sigs = sigs.clone();
    let combined = tokio::spawn(async move {
      b.wait().await;
      AbortSignal::any(builder_sigs)
    })
    .await
    .unwrap();
    for h in aborters {
      h.await.unwrap();
    }
    assert!(combined.is_aborted(), "combined signal must be aborted in round {round}");
    for (idx, sig) in sigs.iter().enumerate() {
      assert_eq!(sig.listener_count(), 0, "leaked listener on source {idx} in round {round}");
    }
  }

  // 2. Nested AbortSignal::any drop cleanup leaves zero listeners on every leaf and intermediate signal.
  let (c1, c2, c3, c4, c5) = (AbortController::new(), AbortController::new(), AbortController::new(), AbortController::new(), AbortController::new());
  let (s1, s2, s3, s4, s5) = (c1.signal(), c2.signal(), c3.signal(), c4.signal(), c5.signal());
  let inner_a = AbortSignal::any([s1.clone(), s2.clone()]);
  let inner_b = AbortSignal::any([s3.clone(), s4.clone()]);
  let outer_drop = AbortSignal::any([inner_a.clone(), inner_b.clone(), s5.clone()]);
  assert_eq!((s1.listener_count(), s2.listener_count(), s3.listener_count(), s4.listener_count(), s5.listener_count()), (1, 1, 1, 1, 1));
  assert_eq!((inner_a.listener_count(), inner_b.listener_count()), (1, 1));
  drop(outer_drop);
  assert_eq!((inner_a.listener_count(), inner_b.listener_count(), s5.listener_count()), (0, 0, 0));
  drop(inner_a);
  drop(inner_b);
  assert_eq!((s1.listener_count(), s2.listener_count(), s3.listener_count(), s4.listener_count(), s5.listener_count()), (0, 0, 0, 0, 0));

  // 3. Nested AbortSignal::any abort propagation cleans up all leaf and intermediate listeners.
  let inner_a2 = AbortSignal::any([s1.clone(), s2.clone()]);
  let inner_b2 = AbortSignal::any([s3.clone(), s4.clone()]);
  let outer_abort = AbortSignal::any([inner_a2.clone(), inner_b2.clone(), s5.clone()]);
  c2.abort_with_reason("nested-leaf-win");
  assert!(inner_a2.is_aborted() && outer_abort.is_aborted());
  assert_eq!(outer_abort.reason().as_deref(), Some("nested-leaf-win"));
  assert_eq!((s1.listener_count(), s2.listener_count(), s5.listener_count()), (0, 0, 0));
  assert_eq!((inner_a2.listener_count(), inner_b2.listener_count(), outer_abort.listener_count()), (0, 0, 0));
  drop(inner_b2);
  assert_eq!((s3.listener_count(), s4.listener_count()), (0, 0));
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

#[test]
fn abort_signal_timeout_outside_tokio_runtime() {
  use std::sync::mpsc;

  // Non-zero timeout fires with "timeout" outside Tokio runtime.
  let (tx, rx) = mpsc::channel();
  let sig = AbortSignal::timeout(Duration::from_millis(15));
  sig.on_abort(move || {
    let _ = tx.send(());
  });
  rx.recv_timeout(Duration::from_secs(2)).expect("sync timeout must fire");
  assert!(sig.is_aborted());
  assert_eq!(sig.reason().as_deref(), Some("timeout"));

  // Early drop cancels fallback thread without firing on_abort.
  let fired = Arc::new(AtomicUsize::new(0));
  let f2 = Arc::clone(&fired);
  {
    let sig_drop = AbortSignal::timeout(Duration::from_millis(20));
    sig_drop.on_abort(move || {
      f2.fetch_add(1, Ordering::SeqCst);
    });
    drop(sig_drop);
  }
  let (sentinel_tx, sentinel_rx) = mpsc::channel();
  let sentinel = AbortSignal::timeout(Duration::from_millis(50));
  sentinel.on_abort(move || {
    let _ = sentinel_tx.send(());
  });
  sentinel_rx.recv_timeout(Duration::from_secs(2)).expect("sentinel timeout must fire");
  assert_eq!(fired.load(Ordering::SeqCst), 0);

  // Duration::MAX does not panic outside Tokio runtime.
  let sig_max = AbortSignal::timeout(Duration::MAX);
  assert!(!sig_max.is_aborted());
  drop(sig_max);

  // AbortSignal::any combines sync timeout with AbortController.
  let ctrl = AbortController::new();
  let (tx_any, rx_any) = mpsc::channel();
  let combined = AbortSignal::any([ctrl.signal(), AbortSignal::timeout(Duration::from_millis(15))]);
  combined.on_abort(move || {
    let _ = tx_any.send(());
  });
  rx_any.recv_timeout(Duration::from_secs(2)).expect("combined timeout must fire");
  assert!(combined.is_aborted());
  assert_eq!(combined.reason().as_deref(), Some("timeout"));
  assert!(!ctrl.signal().is_aborted());
}

#[test]
fn cache_padded_public_api_and_alignment() {
  use cordis_core::CachePadded;

  const CONST_VAL: CachePadded<u32> = CachePadded::new(42);
  assert_eq!(*CONST_VAL, 42);
  assert_eq!(CONST_VAL.0, 42);
  assert!(format!("{CONST_VAL:?}").contains("42"));
  assert!(align_of::<CachePadded<u8>>() >= 64);

  let mut padded = CachePadded::<u32>::default();
  assert_eq!(*padded, 0);
  *padded = 99;
  assert_eq!(*padded, 99);
}

#[test]
fn inject_iter_reports_required_and_optional_entries() {
  use cordis_core::Inject;

  assert_eq!(Inject::empty().iter().collect::<Vec<_>>(), Vec::<(&str, bool)>::new());

  let inject = Inject::empty().with_name("beta").optional_name("alpha").with_name("gamma");
  assert_eq!(inject.iter().collect::<Vec<_>>(), vec![("alpha", false), ("beta", true), ("gamma", true)]);

  let overwritten = inject.with_name("alpha").optional_name("beta");
  assert_eq!(overwritten.iter().collect::<Vec<_>>(), vec![("alpha", true), ("beta", false), ("gamma", true)]);
}

#[test]
fn lock_try_lock_and_try_write_handle_contention_and_poison() {
  use cordis_core::lock::{try_lock, try_write};
  use std::sync::{Mutex, RwLock};

  let mu = Mutex::new(10u32);
  {
    let mut g = try_lock(&mu).expect("uncontended mutex");
    assert!(try_lock(&mu).is_none());
    *g = 20;
  }
  assert_eq!(*try_lock(&mu).unwrap(), 20);

  let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let mut g = mu.lock().unwrap();
    *g = 30;
    panic!("poison mutex");
  }));
  assert_eq!(*try_lock(&mu).expect("recover poisoned mutex"), 30);

  let rw = RwLock::new(1u32);
  {
    let _r = rw.read().unwrap();
    assert!(try_write(&rw).is_none());
  }
  {
    let mut g = try_write(&rw).expect("uncontended rwlock");
    assert!(try_write(&rw).is_none());
    *g = 2;
  }
  assert_eq!(*try_write(&rw).unwrap(), 2);

  let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let mut g = rw.write().unwrap();
    *g = 3;
    panic!("poison rwlock");
  }));
  assert_eq!(*try_write(&rw).expect("recover poisoned rwlock"), 3);
}

#[test]
fn lru_cache_insert_with_evicted_reports_capacity_evictions_only() {
  use cordis_core::LruCache;

  let mut zero = LruCache::<&str, u32>::with_capacity(0);
  assert_eq!(zero.insert_with_evicted("a", 1), None);
  assert!(zero.is_empty());

  let mut lru = LruCache::<&str, u32>::with_capacity(2);
  assert_eq!(lru.insert_with_evicted("a", 1), None);
  assert_eq!(lru.insert_with_evicted("b", 2), None);
  // Updating an existing key refreshes recency and does not report an eviction.
  assert_eq!(lru.insert_with_evicted("a", 10), None);
  assert_eq!(lru.len(), 2);
  // Capacity eviction returns the least-recently-used (key, value) pair ("b", 2).
  assert_eq!(lru.insert_with_evicted("c", 3), Some(("b", 2)));
  assert_eq!(lru.get("b"), None);
  assert_eq!(lru.get("a"), Some(&10));
  assert_eq!(lru.get("c"), Some(&3));
  // Existing insert() behavior remains unchanged (returns old value on update).
  assert_eq!(lru.insert("a", 100), Some(10));
  assert_eq!(lru.get("a"), Some(&100));
}
