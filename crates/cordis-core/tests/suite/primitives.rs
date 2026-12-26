use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use cordis_core::chain::Chain;
use cordis_core::{AbortController, AggregateError, Context, CoreError, EffectOutput, LruCache, civil_from_days, lock, now_epoch_ms};

#[test]
fn chain_operations_slot_reuse_and_stale_key_rejection() {
  let mut chain = Chain::new();
  assert!(chain.is_empty() && chain.pop_front().is_none() && chain.pop_back().is_none());
  let (k1, k2, k0) = (chain.push_back(10), chain.push_back(20), chain.push_front(5));
  assert_eq!((chain.len(), chain.iter().map(|(_, &v)| v).collect::<Vec<_>>()), (3, vec![5, 10, 20]));

  chain.move_to_back(k0);
  *chain.get_mut(k1).unwrap() = 11;
  assert_eq!(chain.iter().map(|(_, &v)| v).collect::<Vec<_>>(), vec![11, 20, 5]);

  assert_eq!(chain.remove(k2), Some(20));
  assert_eq!(chain.get(k2), None);
  assert_eq!(chain.remove(k2), None);
  let k3 = chain.push_back(30);
  assert_eq!((chain.slot_count(), chain.get(k2), chain.get(k3)), (3, None, Some(&30)));
  assert_eq!((chain.pop_front(), chain.pop_back(), chain.drain_values()), (Some(11), Some(30), vec![5]));
  assert!(chain.is_empty());
}

#[test]
fn lru_cache_eviction_promotion_and_bounded_slab() {
  let mut c = LruCache::with_capacity(3);
  assert!(c.is_empty());
  for (k, v) in [("a", 1), ("b", 2), ("c", 3)] {
    assert_eq!(c.insert(k.to_owned(), v), None);
  }
  assert_eq!(c.get("a"), Some(&1));
  *c.get_mut("c").unwrap() = 30;
  assert_eq!(c.insert("d".to_owned(), 4), Some(2));
  assert_eq!(c.get("b"), None);
  assert_eq!(c.get("c"), Some(&30));
  assert_eq!(c.len(), 3);
  assert_eq!((c.insert("a".to_owned(), 10), c.remove("d"), c.len()), (Some(1), Some(4), 2));

  for i in 0..500 {
    c.insert(format!("k{i}"), i);
  }
  assert_eq!(c.len(), 3);
  assert!(c.slab_len() <= 3, "slab leaked: {}", c.slab_len());
  assert_eq!(c.drain_all().len(), 3);
  assert!(c.is_empty());
  c.clear();
  assert!(c.is_empty());
}

#[test]
fn lru_cache_sustained_evictions_rehash_no_duplicate_slots() {
  for cap in [1usize, 3, 4] {
    let mut c = LruCache::with_capacity(cap);
    for i in 0..300usize {
      assert_eq!(c.insert(format!("k{i}"), i), (i >= cap).then(|| i - cap));
      assert_eq!(c.len(), (i + 1).min(cap));
      assert!(c.slab_len() <= cap);
      assert_eq!(c.get(format!("k{i}").as_str()), Some(&i));
      if i >= cap {
        assert_eq!(c.get(format!("k{}", i - cap).as_str()), None);
      }
    }
    for i in (300 - cap)..300 {
      let k = format!("k{i}");
      assert_eq!(c.get(k.as_str()), Some(&i));
      *c.get_mut(k.as_str()).unwrap() = i + 1000;
      assert_eq!((c.remove(k.as_str()), c.remove(k.as_str()), c.get(k.as_str())), (Some(i + 1000), None, None));
    }
    assert!(c.is_empty());
    for i in 0..120usize {
      c.insert(format!("r{i}"), i);
      if i % 5 == 0 {
        let _ = c.remove(format!("r{i}").as_str());
        assert_eq!(c.get(format!("r{i}").as_str()), None);
        c.insert(format!("r{i}"), i + 1);
      }
      assert_eq!(c.get(format!("r{i}").as_str()), Some(&(if i % 5 == 0 { i + 1 } else { i })));
    }
    assert_eq!(c.len(), cap);
    assert!(c.slab_len() <= cap);

    c.clear();
    assert!(c.is_empty());
    for i in 0..100usize {
      c.insert(format!("c{i}"), i);
      assert_eq!((c.len(), c.get(format!("c{i}").as_str())), ((i + 1).min(cap), Some(&i)));
    }
    assert_eq!(c.drain_all().len(), cap);
    assert!(c.is_empty());
    for i in 0..100usize {
      c.insert(format!("d{i}"), i);
      assert_eq!((c.len(), c.get(format!("d{i}").as_str())), ((i + 1).min(cap), Some(&i)));
    }
    for i in (100 - cap)..100 {
      assert_eq!(c.remove(format!("d{i}").as_str()), Some(i));
    }
    assert!(c.is_empty());
  }
}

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

  assert_eq!((civil_from_days(0), civil_from_days(19_782)), ((1970, 1, 1), (2024, 2, 29)));
  assert!(now_epoch_ms() > 1_700_000_000_000);
  assert!(AggregateError::new("ev", vec!["e1".into(), "e2".into()]).to_string().contains("ev"));
  assert!(CoreError::aborted().to_string().to_lowercase().contains("abort"));
  assert_eq!(CoreError::custom("hi").to_string(), "hi");
}
