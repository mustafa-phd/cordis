use crate::common::noop_component;
use crate::{define_event, define_service};
use cordis_core::chain::{Chain, Key};
use cordis_core::lock::*;
use cordis_core::{AbortController, AbortedFuture, AbortedReasonFuture, Component, Context, EffectOutput, EventKey, EventOptions, SyncMode};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll, Wake, Waker};
use std::thread;

// ---------------------------------------------------------------------------
// Lock poisoning recovery
// ---------------------------------------------------------------------------

#[test]
fn lock_recovers_from_poisoned_mutex() {
  let mutex = Arc::new(Mutex::new(41_u32));
  let poisoned_ref = Arc::clone(&mutex);
  let result = std::panic::catch_unwind(move || {
    let mut guard = lock(&poisoned_ref);
    *guard = 42;
    panic!("simulated plugin panic while holding mutex");
  });
  assert!(result.is_err());
  assert!(mutex.is_poisoned());

  let mut guard = lock(&mutex);
  assert_eq!(*guard, 42);
  *guard = 43;
  drop(guard);
  assert_eq!(*lock(&mutex), 43);
}

#[test]
fn read_and_write_recover_from_poisoned_rwlock() {
  let rw = Arc::new(RwLock::new(vec![1_u32, 2]));
  let poisoned_ref = Arc::clone(&rw);
  let result = std::panic::catch_unwind(move || {
    let mut guard = write(&poisoned_ref);
    guard.push(3);
    panic!("simulated plugin panic while holding rwlock");
  });
  assert!(result.is_err());
  assert!(rw.is_poisoned());

  assert_eq!(&*read(&rw), &[1, 2, 3]);
  write(&rw).push(4);
  assert_eq!(&*read(&rw), &[1, 2, 3, 4]);
}

#[test]
fn into_inner_recovers_from_unpoisoned_and_poisoned_mutex() {
  let clean = Mutex::new(String::from("healthy"));
  assert_eq!(into_inner(clean), "healthy");

  let mutex = Mutex::new(vec![10_u32, 20]);
  let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let mut guard = lock(&mutex);
    guard.push(30);
    panic!("simulated panic while holding mutex");
  }));
  assert!(res.is_err());
  assert!(mutex.is_poisoned());
  assert_eq!(into_inner(mutex), vec![10, 20, 30]);
}

// ---------------------------------------------------------------------------
// AbortSignal wakers
// ---------------------------------------------------------------------------

struct CountingWake {
  wakes: AtomicUsize,
}

impl CountingWake {
  fn new() -> Arc<Self> {
    Arc::new(Self { wakes: AtomicUsize::new(0) })
  }

  fn count(&self) -> usize {
    self.wakes.load(Ordering::SeqCst)
  }
}

impl Wake for CountingWake {
  fn wake(self: Arc<Self>) {
    self.wakes.fetch_add(1, Ordering::SeqCst);
  }

  fn wake_by_ref(self: &Arc<Self>) {
    self.wakes.fetch_add(1, Ordering::SeqCst);
  }
}

fn assert_send_sync_unpin<T: Send + Sync + Unpin>() {}

#[test]
fn aborted_futures_preserve_send_sync_unpin() {
  assert_send_sync_unpin::<AbortedFuture>();
  assert_send_sync_unpin::<AbortedReasonFuture>();
}

#[test]
fn poll_drop_20k_cycles_retains_zero_wakers_and_triggers_zero_spurious_wakes() {
  let controller = AbortController::new();
  let signal = controller.signal();

  let wake_counter = CountingWake::new();
  let waker = Waker::from(Arc::clone(&wake_counter));
  let mut cx = TaskContext::from_waker(&waker);

  for i in 0..20_000usize {
    if i % 2 == 0 {
      let mut fut = signal.aborted();
      assert!(matches!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending));
      assert_eq!(signal.waker_count(), 1);
      drop(fut);
    } else {
      let mut fut = signal.aborted_with_reason();
      assert!(matches!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending));
      assert_eq!(signal.waker_count(), 1);
      drop(fut);
    }
    assert_eq!(signal.waker_count(), 0);
  }

  assert_eq!(signal.waker_count(), 0);
  assert!(signal.waker_slot_count() <= 2, "expected O(1) slot reuse, got {} slots", signal.waker_slot_count());

  controller.abort_with_reason("shutdown");
  assert_eq!(wake_counter.count(), 0);
  assert_eq!(signal.waker_count(), 0);
}

#[test]
fn repoll_replaces_waker_in_place_without_leaking_or_spurious_wakes() {
  let controller = AbortController::new();
  let signal = controller.signal();

  let wake_a = CountingWake::new();
  let wake_b = CountingWake::new();
  let waker_a = Waker::from(Arc::clone(&wake_a));
  let waker_b = Waker::from(Arc::clone(&wake_b));
  let mut cx_a = TaskContext::from_waker(&waker_a);
  let mut cx_b = TaskContext::from_waker(&waker_b);

  let mut fut1 = signal.aborted();
  let mut fut2 = signal.aborted_with_reason();

  assert!(matches!(Pin::new(&mut fut1).poll(&mut cx_a), Poll::Pending));
  assert!(matches!(Pin::new(&mut fut2).poll(&mut cx_a), Poll::Pending));
  assert_eq!(signal.waker_count(), 2);

  assert!(matches!(Pin::new(&mut fut1).poll(&mut cx_a), Poll::Pending));
  assert!(matches!(Pin::new(&mut fut2).poll(&mut cx_a), Poll::Pending));
  assert_eq!(signal.waker_count(), 2);
  assert_eq!(signal.waker_slot_count(), 2);

  assert!(matches!(Pin::new(&mut fut1).poll(&mut cx_b), Poll::Pending));
  assert!(matches!(Pin::new(&mut fut2).poll(&mut cx_b), Poll::Pending));
  assert_eq!(signal.waker_count(), 2);
  assert_eq!(signal.waker_slot_count(), 2);

  controller.abort_with_reason("replaced");
  assert_eq!(wake_a.count(), 0);
  assert_eq!(wake_b.count(), 2);
  assert_eq!(signal.waker_count(), 0);

  assert!(matches!(Pin::new(&mut fut1).poll(&mut cx_b), Poll::Ready(())));
  assert!(matches!(Pin::new(&mut fut2).poll(&mut cx_b), Poll::Ready(r) if r == "replaced"));
  drop(fut1);
  drop(fut2);
  assert_eq!(signal.waker_count(), 0);
}

#[test]
fn concurrent_poll_drop_and_abort_race_safety() {
  for round in 0..64usize {
    let controller = AbortController::new();
    let signal = controller.signal();
    let barrier = Arc::new(Barrier::new(5));
    let mut handles = Vec::with_capacity(4);

    for tid in 0..4usize {
      let sig = signal.clone();
      let bar = Arc::clone(&barrier);
      handles.push(thread::spawn(move || {
        let wake = CountingWake::new();
        let waker = Waker::from(Arc::clone(&wake));
        let mut cx = TaskContext::from_waker(&waker);
        bar.wait();

        for iter in 0..200usize {
          if (tid + iter) % 2 == 0 {
            let mut f = sig.aborted();
            if Pin::new(&mut f).poll(&mut cx).is_ready() {
              break;
            }
          } else {
            let mut f = sig.aborted_with_reason();
            if let Poll::Ready(reason) = Pin::new(&mut f).poll(&mut cx) {
              assert_eq!(reason, format!("race-{round}"));
              break;
            }
          }
        }

        let mut live = sig.aborted_with_reason();
        loop {
          match Pin::new(&mut live).poll(&mut cx) {
            Poll::Ready(reason) => {
              assert_eq!(reason, format!("race-{round}"));
              break;
            }
            Poll::Pending => thread::yield_now(),
          }
        }
      }));
    }

    barrier.wait();
    controller.abort_with_reason(format!("race-{round}"));

    for h in handles {
      h.join().unwrap();
    }
    assert_eq!(signal.waker_count(), 0);
  }
}

#[tokio::test]
async fn abort_signal_default_reason_idempotence_and_scoped_listeners() {
  let ctrl = AbortController::new();
  let sig = ctrl.signal();
  assert!(!ctrl.is_aborted());
  assert_eq!(sig.reason(), None);

  let fired = Arc::new(AtomicUsize::new(0));
  let dropped_sub = {
    let f = Arc::clone(&fired);
    sig.on_abort_scoped(move || {
      f.fetch_add(1, Ordering::SeqCst);
    })
  };
  assert_eq!(sig.listener_count(), 1);
  drop(dropped_sub);
  assert_eq!(sig.listener_count(), 0);

  let seen_reason = Arc::new(std::sync::Mutex::new(String::new()));
  let r_clone = Arc::clone(&seen_reason);
  let f_clone = Arc::clone(&fired);
  sig
    .on_abort_with_reason_scoped(move |r| {
      *r_clone.lock().unwrap() = r.to_owned();
      f_clone.fetch_add(1, Ordering::SeqCst);
    })
    .detach();
  assert_eq!(sig.listener_count(), 1);

  ctrl.abort();
  ctrl.abort_with_reason("ignored-second");
  assert!(ctrl.is_aborted());
  assert_eq!(sig.reason(), None);
  assert_eq!(sig.listener_count(), 0);
  assert_eq!(fired.load(Ordering::SeqCst), 1);
  assert_eq!(*seen_reason.lock().unwrap(), "aborted");

  // Pre-aborted futures resolve immediately with zero wakers.
  sig.aborted().await;
  assert_eq!(sig.aborted_with_reason().await, "aborted");
  assert_eq!(sig.waker_count(), 0);

  // Registering a listener after abort fires immediately with the resolved reason.
  let post = Arc::new(std::sync::Mutex::new(String::new()));
  let post_clone = Arc::clone(&post);
  let _ = sig.on_abort_with_reason_scoped(move |r| {
    *post_clone.lock().unwrap() = r.to_owned();
  });
  assert_eq!(*post.lock().unwrap(), "aborted");
}

// ---------------------------------------------------------------------------
// Chain<T> arena, EventBus & Fiber high-churn scaling, ComponentRuntime order
// ---------------------------------------------------------------------------

define_event!(ChurnEvent, "chain-arena/churn", SyncMode, u32);
define_event!(OnceRecreateEvent, "chain-arena/once-recreate", SyncMode, &'static str);
define_service!(AlphaService(u32), "chain-arena-alpha");
define_service!(BetaService(u32), "chain-arena-beta");

fn collect_values<T: Copy>(chain: &Chain<T>) -> Vec<T> {
  chain.iter().map(|(_, &v)| v).collect()
}

#[test]
fn chain_preserves_order_through_front_back_middle_removals_and_lifo_pop() {
  let mut chain = Chain::new();
  assert!(chain.is_empty());
  assert_eq!(chain.len(), 0);
  assert_eq!(chain.pop_back(), None);

  let k1 = chain.push_back(1);
  let k2 = chain.push_back(2);
  let k3 = chain.push_back(3);
  let k0 = chain.push_front(0);
  assert_eq!(chain.len(), 4);
  assert!(!chain.is_empty());
  assert_eq!(collect_values(&chain), vec![0, 1, 2, 3]);

  assert_eq!(chain.get(k2), Some(&2));
  *chain.get_mut(k2).unwrap() = 20;
  assert_eq!(chain.get(k2), Some(&20));

  let pairs: Vec<(Key, i32)> = (&chain).into_iter().map(|(k, &v)| (k, v)).collect();
  assert_eq!(pairs, vec![(k0, 0), (k1, 1), (k2, 20), (k3, 3)]);

  assert_eq!(chain.remove(k2), Some(20));
  assert_eq!(collect_values(&chain), vec![0, 1, 3]);
  assert_eq!(chain.remove(k0), Some(0));
  assert_eq!(collect_values(&chain), vec![1, 3]);
  assert_eq!(chain.pop_back(), Some(3));
  assert_eq!(chain.pop_back(), Some(1));
  assert_eq!(chain.pop_back(), None);
  assert!(chain.is_empty());
  assert_eq!(chain.len(), 0);
}

#[test]
fn chain_stale_keys_and_foreign_keys_cannot_access_or_remove_reused_slots() {
  let mut chain = Chain::new();
  let old = chain.push_back("first");
  assert_eq!(chain.remove(old), Some("first"));

  let fresh = chain.push_back("second");
  assert_ne!(old, fresh);
  assert_ne!(old.as_u64(), fresh.as_u64());

  assert_eq!(chain.get(old), None);
  assert_eq!(chain.get_mut(old), None);
  assert_eq!(chain.remove(old), None);
  assert_eq!(chain.get(fresh), Some(&"second"));
  assert_eq!(chain.len(), 1);

  let mut bigger = Chain::new();
  let _ = bigger.push_back(10);
  let _ = bigger.push_back(20);
  let oob = bigger.push_back(30);
  assert_eq!(chain.get(oob), None);
  assert_eq!(chain.get_mut(oob), None);
  assert_eq!(chain.remove(oob), None);
  assert_eq!(chain.len(), 1);
}

#[test]
fn chain_high_churn_reuses_slots_without_unbounded_growth() {
  let mut chain = Chain::new();
  for round in 0..10_000u32 {
    let key = if round.is_multiple_of(2) { chain.push_back(round) } else { chain.push_front(round) };
    assert_eq!(chain.remove(key), Some(round));
  }
  assert!(chain.is_empty());
  assert_eq!(chain.slot_count(), 1);

  let mut keys = Vec::with_capacity(64);
  for _ in 0..100 {
    keys.clear();
    for i in 0..64u32 {
      keys.push(chain.push_back(i));
    }
    for k in keys.drain(..) {
      assert!(chain.remove(k).is_some());
    }
  }
  assert!(chain.is_empty());
  assert_eq!(chain.slot_count(), 64);
}

#[tokio::test]
async fn event_bus_disposing_fired_once_listener_after_bucket_recreation_is_safe() {
  let root = Context::new();
  let emitter = root.events();
  let log = Arc::new(Mutex::new(Vec::<String>::new()));

  let log_once = Arc::clone(&log);
  let d_once = emitter
    .once::<OnceRecreateEvent, _>(
      move |msg| {
        log_once.lock().unwrap().push(format!("once:{msg}"));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  emitter.emit::<OnceRecreateEvent>(&"first").unwrap();
  assert!(!emitter.has_hooks(OnceRecreateEvent::NAME));
  assert_eq!(emitter.listener_count(OnceRecreateEvent::NAME), 0);

  let log_fresh = Arc::clone(&log);
  let d_fresh = emitter
    .on::<OnceRecreateEvent, _>(
      move |msg| {
        log_fresh.lock().unwrap().push(format!("fresh:{msg}"));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  d_once.dispose().await.unwrap();
  assert_eq!(emitter.listener_count(OnceRecreateEvent::NAME), 1);

  emitter.emit::<OnceRecreateEvent>(&"second").unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["once:first", "fresh:second"]);

  d_fresh.dispose().await.unwrap();
  assert!(!emitter.has_hooks(OnceRecreateEvent::NAME));
}

#[tokio::test]
async fn event_bus_high_churn_scaling_without_quadratic_slowdown() {
  let root = Context::new();
  let emitter = root.events();
  let hits = Arc::new(AtomicUsize::new(0));

  const TOTAL: usize = 4_000;
  let mut disposables = Vec::with_capacity(TOTAL);
  for i in 0..TOTAL {
    let hits = Arc::clone(&hits);
    let opts = EventOptions { prepend: i.is_multiple_of(3), global: false };
    let cb = move |_: &u32| {
      hits.fetch_add(1, Ordering::Relaxed);
      Ok(())
    };
    let d = if i.is_multiple_of(4) { emitter.once::<ChurnEvent, _>(cb, opts).unwrap() } else { emitter.on::<ChurnEvent, _>(cb, opts).unwrap() };
    disposables.push(d);
  }
  assert_eq!(emitter.listener_count(ChurnEvent::NAME), TOTAL);

  let mut remaining = Vec::with_capacity(TOTAL / 2);
  for (i, d) in disposables.into_iter().enumerate() {
    if i % 2 == 1 {
      d.dispose_sync().unwrap();
    } else {
      remaining.push(d);
    }
  }
  assert_eq!(emitter.listener_count(ChurnEvent::NAME), TOTAL / 2);

  emitter.emit::<ChurnEvent>(&1).unwrap();
  assert_eq!(hits.load(Ordering::Relaxed), TOTAL / 2);
  assert_eq!(emitter.listener_count(ChurnEvent::NAME), TOTAL / 4);

  emitter.emit::<ChurnEvent>(&2).unwrap();
  assert_eq!(hits.load(Ordering::Relaxed), TOTAL / 2 + TOTAL / 4);

  for d in remaining {
    d.dispose_sync().unwrap();
  }
  assert!(!emitter.has_hooks(ChurnEvent::NAME));
  assert_eq!(emitter.listener_count(ChurnEvent::NAME), 0);
}

#[tokio::test]
async fn fiber_lifo_disposal_order_with_mixed_early_disposals_and_leak() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  let order_comp = Arc::clone(&order);
  let comp = Component::new(move |ctx| {
    let fiber = ctx.fiber();
    let make = |tag: &'static str| {
      let order = Arc::clone(&order_comp);
      fiber
        .effect(
          move || {
            Ok(EffectOutput::sync(move || {
              order.lock().unwrap().push(tag);
              Ok(())
            }))
          },
          Some(tag),
        )
        .unwrap()
    };

    let d1 = make("e1");
    let _d2 = make("e2");
    let d3 = make("e3");
    let d4 = make("e4-leaked");
    let _d5 = make("e5");
    let d6 = make("e6");

    d3.dispose_sync().unwrap();
    d1.dispose_sync().unwrap();
    d6.dispose_sync().unwrap();
    fiber.leak(&d4);

    Ok(EffectOutput::None)
  })
  .with_name("LifoParent");

  let fiber = root.use_component(comp).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["e3", "e1", "e6"]);

  fiber.dispose().await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["e3", "e1", "e6", "e5", "e2"]);
}

#[tokio::test]
async fn fiber_disposables_high_churn_scaling() {
  let root = Context::new();
  let disposed_count = Arc::new(AtomicUsize::new(0));
  let fiber = root.fiber();

  const N: usize = 5_000;
  let mut disposables = Vec::with_capacity(N);
  for _ in 0..N {
    let counter = Arc::clone(&disposed_count);
    let d = fiber
      .effect(
        move || {
          Ok(EffectOutput::sync(move || {
            counter.fetch_add(1, Ordering::Relaxed);
            Ok(())
          }))
        },
        None,
      )
      .unwrap();
    disposables.push(d);
  }

  for d in disposables {
    d.dispose_sync().unwrap();
  }
  assert_eq!(disposed_count.load(Ordering::Relaxed), N);
}

#[tokio::test]
async fn fiber_provision_realm_counting_across_isolated_realms() {
  let root = Context::new();
  let realm_b_holder: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let realm_b_set = Arc::clone(&realm_b_holder);

  let comp = Component::with_config_async::<(), _>(move |ctx, _| {
    let realm_b_set = Arc::clone(&realm_b_set);
    Box::pin(async move {
      let realm_b = ctx.isolate::<AlphaService>(None);
      *realm_b_set.lock().unwrap() = Some(realm_b.clone());

      let d_alpha_root = ctx.provide(Arc::new(AlphaService(1)))?;
      let _d_beta_root = ctx.provide(Arc::new(BetaService(10)))?;
      let _d_alpha_b = realm_b.provide(Arc::new(AlphaService(2)))?;

      assert_eq!(ctx.service::<AlphaService>().unwrap().0, 1);
      assert_eq!(ctx.service::<BetaService>().unwrap().0, 10);
      assert_eq!(realm_b.service::<AlphaService>().unwrap().0, 2);

      d_alpha_root.dispose().await?;
      assert!(ctx.service::<AlphaService>().is_err());
      assert_eq!(ctx.service::<BetaService>().unwrap().0, 10);
      assert_eq!(realm_b.service::<AlphaService>().unwrap().0, 2);

      Ok(EffectOutput::None)
    })
  })
  .with_name("MultiRealmProvider");

  let fiber = root.use_component(comp).unwrap();
  fiber.await_active().await.unwrap();
  let realm_b = realm_b_holder.lock().unwrap().clone().unwrap();

  assert!(root.service::<AlphaService>().is_err());
  assert_eq!(root.service::<BetaService>().unwrap().0, 10);
  assert_eq!(realm_b.service::<AlphaService>().unwrap().0, 2);

  fiber.dispose().await.unwrap();
  assert!(root.service::<BetaService>().is_err());
  assert!(realm_b.service::<AlphaService>().is_err());
}

#[tokio::test]
async fn component_runtime_fibers_preserve_insertion_order_through_removals() {
  let root = Context::new();
  let comp = noop_component("OrderedComp");

  let f1 = root.use_component(comp.clone()).unwrap();
  let f2 = root.use_component(comp.clone()).unwrap();
  let f3 = root.use_component(comp.clone()).unwrap();
  let f4 = root.use_component(comp.clone()).unwrap();
  for f in [&f1, &f2, &f3, &f4] {
    f.await_active().await.unwrap();
  }

  let rt = root.components().get(&comp).expect("runtime present");
  let ids = |rt: &cordis_core::component::ComponentRuntime| -> Vec<u64> { rt.fibers().into_iter().map(|f| f.id()).collect() };
  assert_eq!(ids(&rt), vec![f1.id(), f2.id(), f3.id(), f4.id()]);

  f2.dispose().await.unwrap();
  assert_eq!(ids(&rt), vec![f1.id(), f3.id(), f4.id()]);

  f1.dispose().await.unwrap();
  assert_eq!(ids(&rt), vec![f3.id(), f4.id()]);

  let f5 = root.use_component(comp.clone()).unwrap();
  f5.await_active().await.unwrap();
  assert_eq!(ids(&rt), vec![f3.id(), f4.id(), f5.id()]);

  f4.dispose().await.unwrap();
  assert_eq!(ids(&rt), vec![f3.id(), f5.id()]);
  f3.dispose().await.unwrap();
  f5.dispose().await.unwrap();
  assert!(rt.fibers().is_empty());
  assert!(!root.components().has(&comp));
}

// ---------------------------------------------------------------------------
// LruCache<K, V>
// ---------------------------------------------------------------------------

#[cfg(not(target_arch = "wasm32"))]
mod lru_cache {
  use cordis_core::LruCache;

  #[test]
  fn insert_get_mru_promotion_and_eviction_order() {
    let mut cache = LruCache::with_capacity(3);
    assert!(cache.is_empty());
    assert_eq!(cache.len(), 0);
    assert_eq!(cache.slab_len(), 0);
    assert_eq!(cache.get(&"missing"), None);

    assert_eq!(cache.insert("a", 1), None);
    assert_eq!(cache.insert("b", 2), None);
    assert_eq!(cache.insert("c", 3), None);
    assert!(!cache.is_empty());
    assert_eq!(cache.len(), 3);
    assert_eq!(cache.slab_len(), 3);

    // Misses must not disturb LRU order (a -> b -> c).
    assert_eq!(cache.get(&"absent"), None);

    // Accessing "a" promotes it to MRU; order becomes b -> c -> a.
    assert_eq!(cache.get(&"a"), Some(&1));

    // Inserting "d" evicts LRU ("b"); order becomes c -> a -> d.
    assert_eq!(cache.insert("d", 4), Some(2));
    assert_eq!(cache.len(), 3);
    assert_eq!(cache.slab_len(), 3);
    assert_eq!(cache.get(&"b"), None);

    // Accessing "c" via get_mut mutates in place and promotes to MRU; order becomes a -> d -> c.
    let c_val = cache.get_mut(&"c").expect("c should be present");
    *c_val = 30;
    assert_eq!(cache.get_mut(&"missing"), None);

    // Inserting "e" evicts "a"; order becomes d -> c -> e.
    assert_eq!(cache.insert("e", 5), Some(1));
    assert_eq!(cache.get(&"a"), None);
    assert_eq!(cache.get(&"c"), Some(&30));
    assert_eq!(cache.get(&"d"), Some(&4));
    assert_eq!(cache.get(&"e"), Some(&5));
    assert_eq!(cache.len(), 3);
  }

  #[test]
  fn update_in_place_promotes_to_mru_and_returns_previous_value() {
    let mut cache = LruCache::with_capacity(2);
    assert_eq!(cache.insert("a", 10), None);
    assert_eq!(cache.insert("b", 20), None);

    // Updating "a" replaces its value and promotes it ahead of "b" without eviction.
    assert_eq!(cache.insert("a", 11), Some(10));
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.slab_len(), 2);

    // Updating current MRU ("a") again stays valid and keeps "b" as LRU.
    assert_eq!(cache.insert("a", 12), Some(11));
    assert_eq!(cache.len(), 2);

    // Inserting "c" must evict "b", not "a".
    assert_eq!(cache.insert("c", 30), Some(20));
    assert_eq!(cache.get(&"b"), None);
    assert_eq!(cache.get(&"a"), Some(&12));
    assert_eq!(cache.get(&"c"), Some(&30));
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.slab_len(), 2);
  }

  #[test]
  fn borrowed_key_lookups_work_for_get_get_mut_and_remove() {
    let mut cache: LruCache<String, i32> = LruCache::with_capacity(2);
    assert_eq!(cache.insert(String::from("alpha"), 1), None);
    assert_eq!(cache.insert(String::from("beta"), 2), None);

    assert_eq!(cache.get("alpha"), Some(&1));
    *cache.get_mut("alpha").expect("alpha present") = 10;
    assert_eq!(cache.get("alpha"), Some(&10));
    assert_eq!(cache.remove("beta"), Some(2));
    assert_eq!(cache.remove("beta"), None);
    assert_eq!(cache.len(), 1);
  }

  #[test]
  fn capacity_zero_and_one_edge_cases() {
    let mut zero = LruCache::with_capacity(0);
    assert!(zero.is_empty());
    assert_eq!(zero.len(), 0);
    assert_eq!(zero.slab_len(), 0);
    assert_eq!(zero.insert("a", 1), None);
    assert_eq!(zero.insert("b", 2), None);
    assert_eq!(zero.get(&"a"), None);
    assert_eq!(zero.get_mut(&"a"), None);
    assert_eq!(zero.remove(&"a"), None);
    assert!(zero.is_empty());
    assert_eq!(zero.len(), 0);
    assert_eq!(zero.slab_len(), 0);
    assert!(zero.drain_all().is_empty());
    zero.clear();
    assert!(zero.is_empty());

    let mut one = LruCache::with_capacity(1);
    assert_eq!(one.insert("a", 1), None);
    assert_eq!(one.len(), 1);
    assert!(!one.is_empty());
    assert_eq!(one.get(&"a"), Some(&1));

    // Update-in-place at capacity 1 replaces without evicting anything else.
    assert_eq!(one.insert("a", 2), Some(1));
    assert_eq!(one.get(&"a"), Some(&2));
    assert_eq!(one.len(), 1);
    assert_eq!(one.slab_len(), 1);

    // Distinct key evicts the sole entry.
    assert_eq!(one.insert("b", 3), Some(2));
    assert_eq!(one.get(&"a"), None);
    assert_eq!(one.get(&"b"), Some(&3));
    assert_eq!(one.len(), 1);
    assert_eq!(one.slab_len(), 1);

    // Removing leaves cache empty and reusable without growing slab.
    assert_eq!(one.remove(&"b"), Some(3));
    assert!(one.is_empty());
    assert_eq!(one.insert("c", 4), None);
    assert_eq!(one.get(&"c"), Some(&4));
    assert_eq!(one.len(), 1);
    assert_eq!(one.slab_len(), 1);
  }

  #[test]
  fn remove_head_middle_tail_and_clear_drain_all_preserve_invariants() {
    let mut cache = LruCache::with_capacity(4);
    for (k, v) in [("a", 1), ("b", 2), ("c", 3), ("d", 4)] {
      assert_eq!(cache.insert(k, v), None);
    }

    // Remove middle ("b"), head/LRU ("a"), tail/MRU ("d"), and missing key.
    assert_eq!(cache.remove(&"b"), Some(2));
    assert_eq!(cache.remove(&"missing"), None);
    assert_eq!(cache.remove(&"a"), Some(1));
    assert_eq!(cache.remove(&"d"), Some(4));
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.get(&"c"), Some(&3));

    // Refill to capacity; "c" must now be LRU and evicted first.
    assert_eq!(cache.insert("e", 5), None);
    assert_eq!(cache.insert("f", 6), None);
    assert_eq!(cache.insert("g", 7), None);
    assert_eq!(cache.len(), 4);
    assert_eq!(cache.slab_len(), 4);
    assert_eq!(cache.insert("h", 8), Some(3));
    assert_eq!(cache.get(&"c"), None);

    // clear() resets all state and allows reuse.
    cache.clear();
    assert!(cache.is_empty());
    assert_eq!(cache.len(), 0);
    assert_eq!(cache.slab_len(), 0);
    assert_eq!(cache.get(&"e"), None);
    assert_eq!(cache.get(&"h"), None);

    assert_eq!(cache.insert("x", 10), None);
    assert_eq!(cache.insert("y", 20), None);
    assert_eq!(cache.insert("z", 30), None);
    let mut drained = cache.drain_all();
    drained.sort_unstable();
    assert_eq!(drained, vec![10, 20, 30]);
    assert!(cache.is_empty());
    assert_eq!(cache.len(), 0);
    assert_eq!(cache.slab_len(), 0);

    assert_eq!(cache.insert("after", 99), None);
    assert_eq!(cache.get(&"after"), Some(&99));
    assert_eq!(cache.len(), 1);
  }

  #[test]
  fn large_scale_eviction_stability_and_slot_reuse() {
    const CAP: usize = 64;
    const TOTAL: usize = 10_000;
    let mut cache = LruCache::with_capacity(CAP);

    // Phase 1: Pure sequential churn verifies exact FIFO eviction order and O(1) slot reuse.
    for i in 0..TOTAL {
      let evicted = cache.insert(i, i * 3);
      if i < CAP {
        assert_eq!(evicted, None);
      } else {
        assert_eq!(evicted, Some((i - CAP) * 3));
      }
      assert_eq!(cache.len(), (i + 1).min(CAP));
      assert!(cache.slab_len() <= CAP, "slab grew beyond capacity {CAP}: {}", cache.slab_len());
    }
    assert_eq!(cache.len(), CAP);
    assert_eq!(cache.slab_len(), CAP);
    for i in (TOTAL - CAP)..TOTAL {
      assert_eq!(cache.get(&i), Some(&(i * 3)));
    }
    for i in 0..(TOTAL - CAP) {
      assert_eq!(cache.get(&i), None);
    }

    // Phase 2: Mixed hot-key pinning, updates-in-place, removals, and evictions.
    cache.clear();
    assert_eq!(cache.insert(usize::MAX, 777), None);
    for i in 0..TOTAL {
      // Periodically touch the hot key so it is never evicted.
      if i % (CAP / 2) == 0 {
        assert_eq!(cache.get(&usize::MAX), Some(&777));
      }
      let _ = cache.insert(i, i);
      if i % 17 == 0 {
        assert_eq!(cache.insert(i, i + 1), Some(i));
      }
      if i % 29 == 0 {
        let _ = cache.remove(&i);
      }
      assert!(cache.len() <= CAP);
      assert!(cache.slab_len() <= CAP, "slab grew beyond capacity {CAP}: {}", cache.slab_len());
    }
    assert_eq!(cache.get(&usize::MAX), Some(&777));
    assert!(cache.len() <= CAP);
    assert!(cache.slab_len() <= CAP);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn now_epoch_ms_returns_positive_timestamp_on_native() {
  let t1 = cordis_core::now_epoch_ms();
  let t2 = cordis_core::now_epoch_ms();
  assert!(t1 > 1_700_000_000_000, "expected post-2023 epoch ms timestamp, got {t1}");
  assert!(t2 >= t1);
}

#[test]
fn wildcard_match_empty_wildcards_and_literals() {
  use cordis_core::wildcard_match;

  // Empty pattern & empty text
  assert!(wildcard_match("", ""));
  assert!(!wildcard_match("", "a"));
  assert!(wildcard_match("*", ""));
  assert!(wildcard_match("***", ""));
  assert!(!wildcard_match("?", ""));
  assert!(!wildcard_match("?*", ""));
  assert!(!wildcard_match("*?", ""));

  // Exact literals and `?`
  assert!(wildcard_match("hello", "hello"));
  assert!(!wildcard_match("hello", "hell"));
  assert!(!wildcard_match("hello", "hello!"));
  assert!(wildcard_match("?", "a"));
  assert!(!wildcard_match("?", "ab"));
  assert!(wildcard_match("a?c", "abc"));
  assert!(!wildcard_match("a?c", "ac"));
  assert!(!wildcard_match("a?c", "abbc"));

  // `*` and multi-`*` patterns
  assert!(wildcard_match("*", "anything"));
  assert!(wildcard_match("foo*", "foo"));
  assert!(wildcard_match("foo*", "foobar"));
  assert!(!wildcard_match("foo*", "fobar"));
  assert!(wildcard_match("*bar", "bar"));
  assert!(wildcard_match("*bar", "foobar"));
  assert!(!wildcard_match("*bar", "foobar!"));
  assert!(wildcard_match("a*b", "ab"));
  assert!(wildcard_match("a*b", "axxxb"));
  assert!(wildcard_match("a*b*", "ab"));
  assert!(!wildcard_match("a*b", "a"));
  assert!(wildcard_match("*a*b*c*", "xxayybzzcww"));
  assert!(wildcard_match("*a*b*c*", "abc"));
  assert!(!wildcard_match("*a*b*c*", "acb"));
  assert!(wildcard_match("a***b??d*", "abccd"));
  assert!(wildcard_match("a***b??d*", "a123bxydef"));
  assert!(!wildcard_match("a***b??d*", "a123bxd"));
}

#[test]
fn wildcard_match_utf8_scalar_boundaries() {
  use cordis_core::wildcard_match;

  // `?` matches exactly one Unicode scalar value, not one UTF-8 byte.
  assert!(wildcard_match("?", "é"));
  assert!(wildcard_match("?", "中"));
  assert!(wildcard_match("?", "🦀"));
  assert!(!wildcard_match("??", "🦀"));
  assert!(!wildcard_match("????", "🦀"));
  assert!(wildcard_match("caf?_?", "café_🦀"));
  assert!(!wildcard_match("caf?_?", "café_🦀🦀"));

  // `*` backtracking preserves UTF-8 scalar boundaries.
  assert!(wildcard_match("*é*🦀", "αβéγéδ🦀"));
  assert!(!wildcard_match("*é*🦀", "αβéγéδ🔥"));
  assert!(wildcard_match("🦀*é*", "🦀αβéγ"));
  assert!(wildcard_match("日本語*", "日本語テスト"));
}

#[test]
fn wildcard_match_resists_adversarial_backtracking() {
  use cordis_core::wildcard_match;

  // Classic exponential-blowup pattern for naive recursive matchers.
  let many_stars_pat = format!("{}b", "*a".repeat(40));
  let many_as = "a".repeat(4_000);
  assert!(!wildcard_match(&many_stars_pat, &many_as));
  assert!(wildcard_match(&many_stars_pat, &format!("{many_as}b")));

  // Repeated partial prefix matches before mismatching suffix.
  let prefix_pat = format!("*{}b", "a".repeat(200));
  let text = "a".repeat(1_000);
  assert!(!wildcard_match(&prefix_pat, &text));
  assert!(wildcard_match(&prefix_pat, &format!("{text}b")));
}

// ---------------------------------------------------------------------------
// AbortSignal::trigger_with_reason panic isolation and re-entrancy
// ---------------------------------------------------------------------------

#[test]
fn abort_signal_trigger_isolates_panicking_listeners_and_runs_remaining() {
  let controller = AbortController::new();
  let signal = controller.signal();

  let observed = Arc::new(Mutex::new(Vec::<(usize, String)>::new()));

  // Mix panicking and non-panicking listeners across both on_abort and on_abort_with_reason_scoped.
  signal.on_abort(|| panic!("first abort listener panic"));

  let obs1 = Arc::clone(&observed);
  signal
    .on_abort_with_reason_scoped(move |r| {
      obs1.lock().unwrap().push((1, r.to_owned()));
    })
    .detach();

  signal
    .on_abort_with_reason_scoped(|_| {
      panic!("middle reason listener panic");
    })
    .detach();

  let obs2 = Arc::clone(&observed);
  signal
    .on_abort_with_reason_scoped(move |r| {
      obs2.lock().unwrap().push((2, r.to_owned()));
    })
    .detach();

  let plain_ran = Arc::new(AtomicUsize::new(0));
  let plain_ran_c = Arc::clone(&plain_ran);
  signal.on_abort(move || {
    plain_ran_c.fetch_add(1, Ordering::SeqCst);
  });

  assert_eq!(signal.listener_count(), 5);
  controller.abort_with_reason("fatal-stop");

  assert!(signal.is_aborted());
  assert_eq!(signal.reason().as_deref(), Some("fatal-stop"));
  assert_eq!(signal.listener_count(), 0);
  assert_eq!(plain_ran.load(Ordering::SeqCst), 1);

  let mut entries = observed.lock().unwrap().clone();
  entries.sort_by_key(|(id, _)| *id);
  assert_eq!(entries, vec![(1, "fatal-stop".to_owned()), (2, "fatal-stop".to_owned())]);

  // Also verify default abort() isolates panicking listeners and delivers "aborted".
  let ctrl2 = AbortController::new();
  let sig2 = ctrl2.signal();
  let seen = Arc::new(Mutex::new(None::<String>));
  let seen_c = Arc::clone(&seen);
  sig2.on_abort(|| panic!("default abort panic"));
  sig2
    .on_abort_with_reason_scoped(move |r| {
      *seen_c.lock().unwrap() = Some(r.to_owned());
    })
    .detach();
  ctrl2.abort();
  assert!(sig2.is_aborted());
  assert_eq!(sig2.reason(), None);
  assert_eq!(sig2.listener_count(), 0);
  assert_eq!(seen.lock().unwrap().as_deref(), Some("aborted"));
}

#[test]
fn abort_signal_trigger_handles_reentrant_abort_registration_and_unsubscribe() {
  let controller = AbortController::new();
  let signal = controller.signal();

  let log = Arc::new(Mutex::new(Vec::<(&'static str, String)>::new()));
  let outer_calls = Arc::new(AtomicUsize::new(0));

  // Listener A: re-entrantly triggers abort_with_reason and abort while draining.
  let ctrl_a = controller.clone();
  let log_a = Arc::clone(&log);
  let calls_a = Arc::clone(&outer_calls);
  signal
    .on_abort_with_reason_scoped(move |r| {
      calls_a.fetch_add(1, Ordering::SeqCst);
      log_a.lock().unwrap().push(("reentrant-trigger", r.to_owned()));
      ctrl_a.abort_with_reason("reentrant-override");
      ctrl_a.abort();
    })
    .detach();

  // Listener B: registers additional listeners while draining (must run immediately with outer reason and not deadlock).
  let sig_b = signal.clone();
  let log_b = Arc::clone(&log);
  let calls_b = Arc::clone(&outer_calls);
  signal
    .on_abort_with_reason_scoped(move |r| {
      calls_b.fetch_add(1, Ordering::SeqCst);
      log_b.lock().unwrap().push(("register-during-drain", r.to_owned()));
      let log_nested_reason = Arc::clone(&log_b);
      let sub = sig_b.on_abort_with_reason_scoped(move |nested_r| {
        log_nested_reason.lock().unwrap().push(("nested-reason", nested_r.to_owned()));
      });
      drop(sub);
      let log_nested_plain = Arc::clone(&log_b);
      sig_b.on_abort(move || {
        log_nested_plain.lock().unwrap().push(("nested-plain", "ok".to_owned()));
      });
    })
    .detach();

  // Listener C: drops another AbortSubscription while draining (must not deadlock).
  let sibling_sub = Arc::new(Mutex::new(Some(signal.on_abort_scoped(|| {}))));
  let sibling_sub_c = Arc::clone(&sibling_sub);
  let log_c = Arc::clone(&log);
  let calls_c = Arc::clone(&outer_calls);
  signal
    .on_abort_with_reason_scoped(move |r| {
      calls_c.fetch_add(1, Ordering::SeqCst);
      drop(sibling_sub_c.lock().unwrap().take());
      log_c.lock().unwrap().push(("drop-sibling-sub", r.to_owned()));
    })
    .detach();

  assert_eq!(signal.listener_count(), 4);
  controller.abort_with_reason("outer-reason");

  assert!(signal.is_aborted());
  assert_eq!(signal.reason().as_deref(), Some("outer-reason"));
  assert_eq!(signal.listener_count(), 0);
  assert_eq!(outer_calls.load(Ordering::SeqCst), 3);

  let mut entries = log.lock().unwrap().clone();
  entries.sort();
  assert_eq!(
    entries,
    vec![
      ("drop-sibling-sub", "outer-reason".to_owned()),
      ("nested-plain", "ok".to_owned()),
      ("nested-reason", "outer-reason".to_owned()),
      ("reentrant-trigger", "outer-reason".to_owned()),
      ("register-during-drain", "outer-reason".to_owned()),
    ]
  );
}
