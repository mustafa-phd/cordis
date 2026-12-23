use crate::common::noop_component;
use crate::{define_event, define_service};
use cordis_core::chain::{Chain, Key};
use cordis_core::codec::*;
use cordis_core::lock::*;
use cordis_core::{AbortController, AbortedFuture, AbortedReasonFuture, Component, Context, EffectOutput, EventKey, EventOptions, SyncMode};
use serde::{Deserialize, Serialize};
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
// Postcard & hex codecs
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Sample {
  id: u32,
  name: String,
}

#[test]
fn round_trip_and_rejects_trailing_bytes() {
  let value = Sample { id: 7, name: "cordis".to_owned() };
  let encoded = encode_postcard(&value).unwrap();
  assert_eq!(decode_postcard::<Sample>(&encoded).unwrap(), value);
  assert_eq!(<Sample as PostcardCodec>::from_postcard(&encoded).unwrap(), value);

  let mut trailing = encoded;
  trailing.push(0xFF);
  assert_eq!(decode_postcard::<Sample>(&trailing), Err(postcard::Error::DeserializeBadEncoding));
}

#[test]
fn hex_codecs_encode_and_decode_strictly() {
  assert_eq!(encode_hex_lower(&[]), "");
  assert_eq!(encode_hex_lower(&[0x00, 0x0a, 0xde, 0xad, 0xff]), "000adeadff");

  assert_eq!(decode_hex_bytes("").unwrap(), Vec::<u8>::new());
  assert_eq!(decode_hex_bytes("000aDEadFF").unwrap(), vec![0x00, 0x0a, 0xde, 0xad, 0xff]);
  assert_eq!(decode_hex_bytes("abc"), Err(HexDecodeError::OddLength { actual: 3 }));
  assert_eq!(decode_hex_bytes("0aZZ"), Err(HexDecodeError::InvalidByte { offset: 2, byte: b'Z' }));

  let digest_bytes = [0xab; 32];
  let digest_hex = encode_hex_lower(&digest_bytes);
  assert_eq!(digest_hex.len(), 64);
  assert_eq!(decode_hex_array::<32>(&digest_hex).unwrap(), digest_bytes);
  assert_eq!(decode_hex_array::<32>(&digest_hex.to_uppercase()).unwrap(), digest_bytes);
  assert_eq!(decode_hex_array::<32>("deadbeef"), Err(HexDecodeError::InvalidLength { expected: 64, actual: 8 }));
  let mut bad_hex = digest_hex;
  bad_hex.replace_range(5..6, "g");
  assert_eq!(decode_hex_array::<32>(&bad_hex), Err(HexDecodeError::InvalidByte { offset: 5, byte: b'g' }));
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Nested {
  Leaf(u32),
  Wrap(Box<Nested>),
}

#[test]
fn bounded_postcard_enforces_byte_depth_and_trailing_byte_limits() {
  let shallow = Nested::Wrap(Box::new(Nested::Wrap(Box::new(Nested::Leaf(9)))));
  let bytes = encode_postcard(&shallow).unwrap();
  assert_eq!(decode_postcard_bounded::<Nested>(&bytes).unwrap(), shallow);
  assert_eq!(decode_postcard_with_limits::<Nested>(&bytes, bytes.len(), DEFAULT_MAX_POSTCARD_DEPTH).unwrap(), shallow);

  assert_eq!(decode_postcard_with_limits::<Nested>(&bytes, bytes.len() - 1, DEFAULT_MAX_POSTCARD_DEPTH), Err(PostcardDecodeError::PayloadTooLarge { actual: bytes.len(), max: bytes.len() - 1 }));
  assert_eq!(decode_postcard_with_limits::<Nested>(&bytes, DEFAULT_MAX_POSTCARD_BYTES, 2), Err(PostcardDecodeError::DepthExceeded { max: 2 }));

  let mut deep = vec![1u8; 200];
  deep.extend_from_slice(&[0, 0]);
  assert_eq!(decode_postcard_bounded::<Nested>(&deep), Err(PostcardDecodeError::DepthExceeded { max: DEFAULT_MAX_POSTCARD_DEPTH }));

  let mut trailing = bytes;
  trailing.extend_from_slice(&[0xAA, 0xBB]);
  assert_eq!(decode_postcard_bounded::<Nested>(&trailing), Err(PostcardDecodeError::TrailingBytes { count: 2 }));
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
