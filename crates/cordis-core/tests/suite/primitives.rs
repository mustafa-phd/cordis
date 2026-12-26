use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use cordis_core::chain::Chain;
use cordis_core::{AbortController, AggregateError, Context, CoreError, EffectOutput, LruCache, civil_from_days, lock, now_epoch_ms};

#[test]
fn chain_operations_slot_reuse_and_stale_key_rejection() {
  let mut chain = Chain::new();
  assert!(chain.is_empty());
  assert_eq!(chain.pop_front(), None);
  assert_eq!(chain.pop_back(), None);

  let k1 = chain.push_back(10);
  let k2 = chain.push_back(20);
  let k0 = chain.push_front(5);
  assert_eq!(chain.len(), 3);
  assert_eq!(chain.iter().map(|(_, &v)| v).collect::<Vec<_>>(), vec![5, 10, 20]);

  // Move to back and mutate.
  chain.move_to_back(k0);
  *chain.get_mut(k1).unwrap() = 11;
  assert_eq!(chain.iter().map(|(_, &v)| v).collect::<Vec<_>>(), vec![11, 20, 5]);

  // Remove k2 and verify stale key is rejected even after slot reuse.
  assert_eq!(chain.remove(k2), Some(20));
  assert_eq!(chain.get(k2), None);
  assert_eq!(chain.remove(k2), None);

  let k3 = chain.push_back(30);
  assert_eq!(chain.slot_count(), 3);
  assert_eq!(chain.get(k2), None);
  assert_eq!(chain.get(k3), Some(&30));

  assert_eq!(chain.pop_front(), Some(11));
  assert_eq!(chain.pop_back(), Some(30));
  assert_eq!(chain.drain_values(), vec![5]);
  assert!(chain.is_empty());
}

#[test]
fn lru_cache_eviction_promotion_and_bounded_slab() {
  let mut cache = LruCache::with_capacity(3);
  assert!(cache.is_empty());
  assert_eq!(cache.insert("a".to_owned(), 1), None);
  assert_eq!(cache.insert("b".to_owned(), 2), None);
  assert_eq!(cache.insert("c".to_owned(), 3), None);

  // Access "a" so "b" becomes LRU.
  assert_eq!(cache.get("a"), Some(&1));
  *cache.get_mut("c").unwrap() = 30;
  // Inserting "d" evicts "b" and returns its value.
  assert_eq!(cache.insert("d".to_owned(), 4), Some(2));
  assert_eq!(cache.get("b"), None);
  assert_eq!(cache.get("c"), Some(&30));
  assert_eq!(cache.len(), 3);

  // Overwriting existing key returns old value and does not grow slab.
  assert_eq!(cache.insert("a".to_owned(), 10), Some(1));
  assert_eq!(cache.remove("d"), Some(4));
  assert_eq!(cache.len(), 2);

  // Churn 500 keys; slab_len must stay bounded at capacity (3).
  for i in 0..500 {
    cache.insert(format!("k{i}"), i);
  }
  assert_eq!(cache.len(), 3);
  assert!(cache.slab_len() <= 3, "slab leaked: {}", cache.slab_len());

  let drained = cache.drain_all();
  assert_eq!(drained.len(), 3);
  assert!(cache.is_empty());
  cache.clear();
  assert!(cache.is_empty());
}

#[test]
fn lru_cache_sustained_evictions_rehash_no_duplicate_slots() {
  for cap in [1usize, 3, 4] {
    let mut cache = LruCache::with_capacity(cap);

    // Hundreds of sequential evictions triggering repeated tombstone rehashes.
    for i in 0..300usize {
      let evicted = cache.insert(format!("k{i}"), i);
      if i < cap {
        assert_eq!(evicted, None);
      } else {
        assert_eq!(evicted, Some(i - cap));
      }
      assert_eq!(cache.len(), (i + 1).min(cap));
      assert!(cache.slab_len() <= cap);
      assert_eq!(cache.get(format!("k{i}").as_str()), Some(&i));
      if i >= cap {
        assert_eq!(cache.get(format!("k{}", i - cap).as_str()), None);
      }
    }

    // Verify all live keys can be looked up, mutated, removed, and reinserted without duplicates.
    let live_start = 300 - cap;
    for i in live_start..300 {
      let key = format!("k{i}");
      assert_eq!(cache.get(key.as_str()), Some(&i));
      *cache.get_mut(key.as_str()).unwrap() = i + 1000;
      assert_eq!(cache.remove(key.as_str()), Some(i + 1000));
      assert_eq!(cache.remove(key.as_str()), None);
      assert_eq!(cache.get(key.as_str()), None);
    }
    assert!(cache.is_empty());

    // Non-eviction insert after remove (free-list reuse), then sustained evictions again.
    for i in 0..120usize {
      cache.insert(format!("r{i}"), i);
      if i % 5 == 0 {
        let _ = cache.remove(format!("r{i}").as_str());
        assert_eq!(cache.get(format!("r{i}").as_str()), None);
        cache.insert(format!("r{i}"), i + 1);
      }
      assert_eq!(cache.get(format!("r{i}").as_str()), Some(&(if i % 5 == 0 { i + 1 } else { i })));
    }
    assert_eq!(cache.len(), cap);
    assert!(cache.slab_len() <= cap);

    // clear() followed by sustained evictions.
    cache.clear();
    assert!(cache.is_empty());
    for i in 0..100usize {
      cache.insert(format!("c{i}"), i);
      assert_eq!(cache.len(), (i + 1).min(cap));
      assert_eq!(cache.get(format!("c{i}").as_str()), Some(&i));
    }

    // drain_all() followed by sustained evictions.
    let drained = cache.drain_all();
    assert_eq!(drained.len(), cap);
    assert!(cache.is_empty());
    for i in 0..100usize {
      cache.insert(format!("d{i}"), i);
      assert_eq!(cache.len(), (i + 1).min(cap));
      assert_eq!(cache.get(format!("d{i}").as_str()), Some(&i));
    }
    for i in (100 - cap)..100 {
      assert_eq!(cache.remove(format!("d{i}").as_str()), Some(i));
    }
    assert!(cache.is_empty());
  }
}

#[tokio::test]
async fn abort_controller_listeners_wakers_and_scoped_cleanup() {
  let ctrl = AbortController::new();
  let sig = ctrl.signal();
  assert!(!ctrl.is_aborted());
  assert!(!sig.is_aborted());
  assert!(sig.ptr_eq(&ctrl.signal()));

  // Scoped subscription unregisters on drop.
  let fired = Arc::new(AtomicUsize::new(0));
  let f1 = fired.clone();
  let sub = sig.on_abort_scoped(move || {
    f1.fetch_add(1, Ordering::SeqCst);
  });
  assert_eq!(sig.listener_count(), 1);
  drop(sub);
  assert_eq!(sig.listener_count(), 0);

  // Detached subscription stays registered.
  let f2 = fired.clone();
  sig
    .on_abort_scoped(move || {
      f2.fetch_add(1, Ordering::SeqCst);
    })
    .detach();

  // Reason listener + async waiters.
  let seen_reason = Arc::new(Mutex::new(String::new()));
  let sr = seen_reason.clone();
  sig
    .on_abort_with_reason_scoped(move |r| {
      *sr.lock().unwrap() = r.to_owned();
    })
    .detach();

  // Dropped future does not panic or leak.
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
  assert_eq!(fired.load(Ordering::SeqCst), 1);
  assert_eq!(seen_reason.lock().unwrap().as_str(), "shutdown");
  assert_eq!(sig.listener_count(), 0);

  // Registering after abort fires immediately.
  let late = Arc::new(AtomicBool::new(false));
  let l = late.clone();
  sig.on_abort(move || l.store(true, Ordering::SeqCst));
  assert!(late.load(Ordering::SeqCst));
}

#[tokio::test]
async fn disposable_sync_async_children_and_panic_handling() {
  let ctx = Context::new();
  let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  let l1 = log.clone();
  let d_sync = ctx
    .effect(
      move || {
        Ok(EffectOutput::sync(move || {
          l1.lock().unwrap().push("sync");
          Ok(())
        }))
      },
      Some("sync"),
    )
    .unwrap();
  assert!(d_sync.id() > 0);
  d_sync.dispose_sync().unwrap();
  // Idempotent second dispose.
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

  // Children disposer disposes all children.
  let l3 = log.clone();
  let c1 = ctx
    .effect(
      move || {
        Ok(EffectOutput::sync(move || {
          l3.lock().unwrap().push("child");
          Ok(())
        }))
      },
      None,
    )
    .unwrap();
  let parent = ctx.effect(move || Ok(EffectOutput::children(vec![c1])), None).unwrap();
  parent.dispose().await.unwrap();

  // Panicking disposer converts into CoreError instead of unwinding.
  let d_panic = ctx.effect(|| Ok(EffectOutput::sync(|| panic!("boom"))), None).unwrap();
  let err = d_panic.dispose_sync().unwrap_err();
  assert!(matches!(err, CoreError::Panic(ref m) if m.contains("boom")), "unexpected error: {err:?}");

  assert_eq!(*log.lock().unwrap(), vec!["sync", "async", "child"]);
}

#[test]
fn lock_poison_recovery_time_helpers_and_errors() {
  let m = Arc::new(Mutex::new(41_u32));
  let m2 = m.clone();
  assert!(
    std::thread::spawn(move || {
      let mut g = m2.lock().unwrap();
      *g = 42;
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
      let mut g = rw2.write().unwrap();
      *g = 8;
      panic!("poison rwlock");
    })
    .join()
    .is_err()
  );
  assert_eq!(*lock::read(&rw), 8);
  *lock::write(&rw) = 9;
  assert_eq!(*lock::read(&rw), 9);

  assert_eq!(civil_from_days(0), (1970, 1, 1));
  assert_eq!(civil_from_days(19_782), (2024, 2, 29));
  assert!(now_epoch_ms() > 1_700_000_000_000);

  let agg = AggregateError::new("ev", vec!["e1".into(), "e2".into()]);
  assert!(agg.to_string().contains("ev"));
  assert!(CoreError::aborted().to_string().to_lowercase().contains("abort"));
  assert_eq!(CoreError::custom("hi").to_string(), "hi");
}
