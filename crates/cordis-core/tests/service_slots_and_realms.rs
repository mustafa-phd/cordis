use cordis_core::{AccessErrorKind, Component, Context, EffectOutput, FiberState, RealmId, Service};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

#[derive(Debug)]
struct SlotSvcA {
  val: u64,
}
impl Service for SlotSvcA {
  const NAME: &'static str = "slot-svc-a";
  type Metadata = ();
}

#[derive(Debug)]
struct SlotSvcB {
  tag: &'static str,
}
impl Service for SlotSvcB {
  const NAME: &'static str = "slot-svc-b";
  type Metadata = ();
}

#[tokio::test]
async fn typed_and_named_slot_lifecycle_and_isolation() {
  let root = Context::new();

  // Default realm is RealmId::SHARED (0), allocated with zero map clones.
  assert_eq!(RealmId::SHARED.raw(), 0);
  assert!(RealmId::SHARED.is_shared());
  assert_eq!(root.realm_of(SlotSvcA::NAME), Some(RealmId::SHARED));
  assert_eq!(root.realm_of("dynamic-svc"), Some(RealmId::SHARED));

  // Register typed and named services in shared realm.
  let d_typed = root.provide(Arc::new(SlotSvcA { val: 10 })).unwrap();
  let d_named = root.provide_named("dynamic-svc", Arc::new(42u64)).unwrap();

  assert_eq!(root.service::<SlotSvcA>().unwrap().val, 10);
  assert_eq!(root.get_service::<SlotSvcA>().unwrap().val, 10);
  assert_eq!(root.service_named::<SlotSvcA>(SlotSvcA::NAME).unwrap().val, 10);
  assert_eq!(*root.service_named::<u64>("dynamic-svc").unwrap(), 42);
  assert_eq!(*root.get_named::<u64>("dynamic-svc").unwrap(), 42);

  // Duplicate registration on the same slot fails with AlreadyRegistered.
  assert!(root.provide(Arc::new(SlotSvcA { val: 11 })).is_err());
  assert!(root.provide_named(SlotSvcA::NAME, Arc::new(SlotSvcA { val: 11 })).is_err());

  // In-place set_service updates both typed and named views of the slot.
  root.set_service(Arc::new(SlotSvcA { val: 20 })).unwrap();
  assert_eq!(root.service::<SlotSvcA>().unwrap().val, 20);
  assert_eq!(root.service_named::<SlotSvcA>(SlotSvcA::NAME).unwrap().val, 20);

  // Isolated realms allocate distinct non-shared IDs in O(1) without affecting shared slots.
  let iso1 = root.isolate::<SlotSvcA>(None);
  let iso2 = root.isolate::<SlotSvcA>(None);
  let r1 = iso1.realm_of(SlotSvcA::NAME).unwrap();
  let r2 = iso2.realm_of(SlotSvcA::NAME).unwrap();
  assert!(!r1.is_shared());
  assert!(!r2.is_shared());
  assert_ne!(r1, r2);

  let d_iso1 = iso1.provide(Arc::new(SlotSvcA { val: 100 })).unwrap();
  let d_iso2 = iso2.provide(Arc::new(SlotSvcA { val: 200 })).unwrap();
  assert_eq!(root.service::<SlotSvcA>().unwrap().val, 20);
  assert_eq!(iso1.service::<SlotSvcA>().unwrap().val, 100);
  assert_eq!(iso2.service::<SlotSvcA>().unwrap().val, 200);

  // Disposing one realm's slot leaves other realms intact.
  d_iso1.dispose().await.unwrap();
  assert!(iso1.get_service::<SlotSvcA>().is_none());
  assert_eq!(iso2.service::<SlotSvcA>().unwrap().val, 200);
  assert_eq!(root.service::<SlotSvcA>().unwrap().val, 20);

  d_iso2.dispose().await.unwrap();
  d_named.dispose().await.unwrap();
  d_typed.dispose().await.unwrap();
  assert!(root.get_service::<SlotSvcA>().is_none());
  assert!(root.get_named::<u64>("dynamic-svc").is_none());
}

#[tokio::test]
async fn scoped_def_site_tracks_provider_fiber_disposal_without_shadow_chain() {
  let root = Context::new();

  let provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SlotSvcB { tag: "timer-like" }))?;
        Ok(EffectOutput::None)
      })
      .with_name("ProviderFiber"),
    )
    .unwrap();
  provider.await_active().await.unwrap();

  let consumer = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("ConsumerFiber").with_inject([SlotSvcB::NAME])).unwrap();
  consumer.await_active().await.unwrap();

  let scoped = consumer.ctx().service::<SlotSvcB>().unwrap();
  assert_eq!(scoped.tag, "timer-like");
  assert!(scoped.def_site().ptr_eq(&provider.ctx()));
  assert!(scoped.use_site().ptr_eq(&consumer.ctx()));
  assert_eq!(scoped.def_site().fiber().id(), provider.id());
  assert_eq!(scoped.use_site().fiber().id(), consumer.id());

  // Mirror cordis-timer's pattern: subscribe to both caller and provider fiber signals.
  let provider_sig = scoped.def_site().fiber().signal();
  let caller_sig = scoped.use_site().fiber().signal();
  assert!(!provider_sig.is_aborted());
  assert!(!caller_sig.is_aborted());

  // Disposing provider aborts provider_sig and transitions dependent consumer back to Pending.
  provider.dispose().await.unwrap();
  root.flush().await;

  assert!(provider_sig.is_aborted());
  assert_eq!(provider.state(), FiberState::Disposed);
  assert_eq!(consumer.state(), FiberState::Pending);
  assert!(root.get_service::<SlotSvcB>().is_none());
}

#[tokio::test]
async fn concurrent_typed_and_named_registration_mutation_and_lookup() {
  let root = Context::new();
  let _base = root.provide(Arc::new(SlotSvcA { val: 1 })).unwrap();
  let _named_base = root.provide_named("concurrent-named", Arc::new(10u64)).unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let reads = Arc::new(AtomicUsize::new(0));
  let barrier = Arc::new(Barrier::new(5));

  let mut readers = Vec::new();
  for idx in 0..4usize {
    let ctx = root.clone();
    let stop_c = Arc::clone(&stop);
    let reads_c = Arc::clone(&reads);
    let bar = Arc::clone(&barrier);
    readers.push(thread::spawn(move || {
      bar.wait();
      let mut count = 0usize;
      while !stop_c.load(Ordering::Relaxed) {
        if idx % 2 == 0 {
          if let Ok(s) = ctx.service::<SlotSvcA>() {
            assert!(s.val >= 1);
          }
        } else if let Ok(v) = ctx.service_named::<u64>("concurrent-named") {
          assert_eq!(*v, 10);
        }
        count += 1;
      }
      reads_c.fetch_add(count, Ordering::Relaxed);
    }));
  }

  barrier.wait();

  // Concurrently mutate typed service and churn ephemeral isolated + named slots.
  for i in 2..=120u64 {
    root.set_service(Arc::new(SlotSvcA { val: i })).unwrap();
    let iso = root.isolate::<SlotSvcA>(None);
    let d = iso.provide(Arc::new(SlotSvcA { val: 10_000 + i })).unwrap();
    assert_eq!(iso.service::<SlotSvcA>().unwrap().val, 10_000 + i);
    d.dispose().await.unwrap();
  }

  stop.store(true, Ordering::Relaxed);
  for h in readers {
    h.join().unwrap();
  }

  assert!(reads.load(Ordering::Relaxed) > 0);
  assert_eq!(root.service::<SlotSvcA>().unwrap().val, 120);
  assert_eq!(*root.service_named::<u64>("concurrent-named").unwrap(), 10);
}

#[tokio::test]
async fn fiber_disposal_cleans_slots_watchers_and_wakes_contenders() {
  let root = Context::new();

  let p1 = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SlotSvcA { val: 1 }))?;
        Ok(EffectOutput::None)
      })
      .with_name("P1"),
    )
    .unwrap();
  p1.await_active().await.unwrap();

  // Contender fails initially because P1 owns the slot.
  let p2 = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SlotSvcA { val: 2 }))?;
        Ok(EffectOutput::None)
      })
      .with_name("P2"),
    )
    .unwrap();
  let _ = p2.settle().await;
  assert_eq!(p2.state(), FiberState::Failed);

  let watcher = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("Watcher").with_inject([SlotSvcA::NAME])).unwrap();
  watcher.await_active().await.unwrap();
  assert_eq!(root.components().subscriber_bucket_count(), 1);

  // Disposing P1 unregisters slot and wakes contender P2.
  p1.dispose().await.unwrap();
  p2.await_active().await.unwrap();
  root.flush().await;
  assert_eq!(root.service::<SlotSvcA>().unwrap().val, 2);
  assert_eq!(watcher.state(), FiberState::Active);

  // Disposing watcher cleans up watcher buckets cleanly.
  watcher.dispose().await.unwrap();
  assert_eq!(root.components().subscriber_bucket_count(), 0);

  // Disposing P2 leaves slot vacant.
  p2.dispose().await.unwrap();
  assert_eq!(root.service::<SlotSvcA>().unwrap_err().kind, AccessErrorKind::NotProvided);
}
