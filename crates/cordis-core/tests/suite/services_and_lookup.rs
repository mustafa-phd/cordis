use crate::common::{Counter, EventLog, Flag, Slot, mount, noop_component, postcard_roundtrip, provide_named_component, provide_typed_component, silence_errors, sync_component};
use crate::{define_event, define_service};
use cordis_core::{Component, Context, CoreError, EffectOutput, EventOptions, Fiber, FiberOptions, FiberSnapshot, FiberState, Inject, RealmId, Service, SyncMode};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

async fn mount_chain(start: &Context, depth: usize, prefix: &str, leaf_inject: Option<Inject>) -> (Context, Vec<Fiber>) {
  let mut cur = start.clone();
  let mut fibers = Vec::with_capacity(depth);
  for i in 0..depth {
    let mut comp = noop_component(&format!("{prefix}{i}"));
    if i + 1 == depth
      && let Some(inject) = leaf_inject.clone()
    {
      comp = comp.with_inject(inject);
    }
    let f = mount(&cur, comp).await;
    cur = f.ctx();
    fibers.push(f);
  }
  (cur, fibers)
}

// ---------------------------------------------------------------------------
// Service slots, realms & lifecycle
// ---------------------------------------------------------------------------

define_service!(SlotSvcA(u64), "slot-svc-a");
define_service!(SlotSvcB(&'static str), "slot-svc-b");

#[tokio::test]
async fn typed_and_named_slot_lifecycle_and_isolation() {
  let root = Context::new();

  assert_eq!(RealmId::SHARED.raw(), 0);
  assert!(RealmId::SHARED.is_shared());
  assert_eq!(root.realm_of(SlotSvcA::NAME), Some(RealmId::SHARED));
  assert_eq!(root.realm_of("dynamic-svc"), Some(RealmId::SHARED));

  let d_typed = root.provide(Arc::new(SlotSvcA(10))).unwrap();
  let d_named = root.provide_named("dynamic-svc", Arc::new(42u64)).unwrap();

  assert_eq!(root.service::<SlotSvcA>().unwrap().0, 10);
  assert_eq!(root.get_service::<SlotSvcA>().unwrap().0, 10);
  assert_eq!(root.service_named::<SlotSvcA>(SlotSvcA::NAME).unwrap().0, 10);
  assert_eq!(*root.service_named::<u64>("dynamic-svc").unwrap(), 42);
  assert_eq!(*root.get_named::<u64>("dynamic-svc").unwrap(), 42);

  assert!(root.provide(Arc::new(SlotSvcA(11))).is_err());
  assert!(root.provide_named(SlotSvcA::NAME, Arc::new(SlotSvcA(11))).is_err());

  root.set_service(Arc::new(SlotSvcA(20))).unwrap();
  assert_eq!(root.service::<SlotSvcA>().unwrap().0, 20);
  assert_eq!(root.service_named::<SlotSvcA>(SlotSvcA::NAME).unwrap().0, 20);

  let (iso1, iso2) = (root.isolate::<SlotSvcA>(None), root.isolate::<SlotSvcA>(None));
  let (r1, r2) = (iso1.realm_of(SlotSvcA::NAME).unwrap(), iso2.realm_of(SlotSvcA::NAME).unwrap());
  assert!(!r1.is_shared() && !r2.is_shared() && r1 != r2);

  let d_iso1 = iso1.provide(Arc::new(SlotSvcA(100))).unwrap();
  let d_iso2 = iso2.provide(Arc::new(SlotSvcA(200))).unwrap();
  assert_eq!(root.service::<SlotSvcA>().unwrap().0, 20);
  assert_eq!(iso1.service::<SlotSvcA>().unwrap().0, 100);
  assert_eq!(iso2.service::<SlotSvcA>().unwrap().0, 200);

  d_iso1.dispose().await.unwrap();
  assert!(iso1.get_service::<SlotSvcA>().is_none());
  assert_eq!(iso2.service::<SlotSvcA>().unwrap().0, 200);
  assert_eq!(root.service::<SlotSvcA>().unwrap().0, 20);

  d_iso2.dispose().await.unwrap();
  d_named.dispose().await.unwrap();
  d_typed.dispose().await.unwrap();
  assert!(root.get_service::<SlotSvcA>().is_none());
  assert!(root.get_named::<u64>("dynamic-svc").is_none());
}

#[tokio::test]
async fn scoped_def_site_tracks_provider_fiber_disposal_without_shadow_chain() {
  let root = Context::new();
  let provider = mount(&root, sync_component("ProviderFiber", |ctx| ctx.provide(Arc::new(SlotSvcB("timer-like"))).map(|_| ()))).await;
  let consumer = mount(&root, noop_component("ConsumerFiber").with_inject([SlotSvcB::NAME])).await;

  let scoped = consumer.ctx().service::<SlotSvcB>().unwrap();
  assert_eq!(scoped.0, "timer-like");
  assert!(scoped.def_site().ptr_eq(&provider.ctx()));
  assert!(scoped.use_site().ptr_eq(&consumer.ctx()));
  assert_eq!(scoped.def_site().fiber().id(), provider.id());
  assert_eq!(scoped.use_site().fiber().id(), consumer.id());

  let (provider_sig, caller_sig) = (scoped.def_site().fiber().signal(), scoped.use_site().fiber().signal());
  assert!(!provider_sig.is_aborted() && !caller_sig.is_aborted());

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
  let _base = root.provide(Arc::new(SlotSvcA(1))).unwrap();
  let _named_base = root.provide_named("concurrent-named", Arc::new(10u64)).unwrap();

  let stop = Flag::new();
  let reads = Counter::new();
  let barrier = Arc::new(Barrier::new(5));

  let mut readers = Vec::new();
  for idx in 0..4usize {
    let (ctx, stop_c, reads_c, bar) = (root.clone(), stop.clone(), reads.clone(), Arc::clone(&barrier));
    readers.push(thread::spawn(move || {
      bar.wait();
      let mut count = 0usize;
      while !stop_c.get() {
        if idx % 2 == 0 {
          if let Ok(s) = ctx.service::<SlotSvcA>() {
            assert!(s.0 >= 1);
          }
        } else if let Ok(v) = ctx.service_named::<u64>("concurrent-named") {
          assert_eq!(*v, 10);
        }
        count += 1;
      }
      reads_c.add(count);
    }));
  }

  barrier.wait();
  for i in 2..=120u64 {
    root.set_service(Arc::new(SlotSvcA(i))).unwrap();
    let iso = root.isolate::<SlotSvcA>(None);
    let d = iso.provide(Arc::new(SlotSvcA(10_000 + i))).unwrap();
    assert_eq!(iso.service::<SlotSvcA>().unwrap().0, 10_000 + i);
    d.dispose().await.unwrap();
  }

  stop.set();
  for h in readers {
    h.join().unwrap();
  }

  assert!(reads.get() > 0);
  assert_eq!(root.service::<SlotSvcA>().unwrap().0, 120);
  assert_eq!(*root.service_named::<u64>("concurrent-named").unwrap(), 10);
}

#[tokio::test]
async fn fiber_disposal_cleans_slots_watchers_and_wakes_contenders() {
  let root = Context::new();
  let p1 = mount(&root, sync_component("P1", |ctx| ctx.provide(Arc::new(SlotSvcA(1))).map(|_| ()))).await;
  let p2 = root.use_component(sync_component("P2", |ctx| ctx.provide(Arc::new(SlotSvcA(2))).map(|_| ()))).unwrap();
  let _ = p2.settle().await;
  assert_eq!(p2.state(), FiberState::Failed);

  let watcher = mount(&root, noop_component("Watcher").with_inject([SlotSvcA::NAME])).await;
  assert_eq!(root.subscriber_bucket_count(), 1);

  p1.dispose().await.unwrap();
  p2.await_active().await.unwrap();
  root.flush().await;
  assert_eq!(root.service::<SlotSvcA>().unwrap().0, 2);
  assert_eq!(watcher.state(), FiberState::Active);

  watcher.dispose().await.unwrap();
  assert_eq!(root.subscriber_bucket_count(), 0);

  p2.dispose().await.unwrap();
  assert!(matches!(root.service::<SlotSvcA>().unwrap_err(), CoreError::NotProvided(_)));
}

// ---------------------------------------------------------------------------
// Wait-free service lookup, per-fiber cache & Scoped
// ---------------------------------------------------------------------------

define_service!(BenchService(u64), "bench-service");
define_service!(InnerSvc(&'static str), "wf-inner");
define_service!(OuterSvc, "wf-outer");
define_service!(TypedTargetSvc(&'static str), "typed-target-svc");

#[derive(Debug)]
struct CheckedSvc {
  version: u64,
  allow_root: bool,
}
impl Service for CheckedSvc {
  const NAME: &'static str = "checked-svc";
  type Metadata = ();

  fn check(&self, dependent_ctx: &Context) -> bool {
    if dependent_ctx.fiber().is_root() { self.allow_root } else { true }
  }
}

#[tokio::test]
async fn lean_scoped_preserves_def_site_use_site_caller_and_shadow() {
  let root = Context::new();
  let _d = root.provide(Arc::new(BenchService(1))).unwrap();

  let s = root.service::<BenchService>().unwrap();
  assert!(s.def_site().ptr_eq(&root) && s.use_site().ptr_eq(&root) && s.caller().ptr_eq(&root));
  assert_eq!(s.0, 1);

  let cloned = s.clone();
  assert!(cloned.def_site().ptr_eq(&root) && cloned.caller().ptr_eq(&root));

  let extended = s.extend(Arc::new(42u32));
  assert_eq!(*extended, 42);
  assert!(extended.def_site().ptr_eq(&root) && extended.caller().ptr_eq(&root));
  assert!(format!("{extended:?}").contains("Scoped"));

  let inner_fiber = mount(&root, sync_component("inner", |ctx| ctx.provide(Arc::new(InnerSvc("ok"))).map(|_| ()))).await;
  let outer_fiber = mount(&root, sync_component("outer", |ctx| ctx.provide(Arc::new(OuterSvc)).map(|_| ())).with_inject([InnerSvc::NAME])).await;

  let outer = root.service::<OuterSvc>().unwrap();
  assert!(outer.def_site().ptr_eq(&outer_fiber.ctx()) && outer.use_site().ptr_eq(&root) && outer.caller().ptr_eq(&root));

  let inner_via_shadow = outer.def_site().service::<InnerSvc>().unwrap();
  assert_eq!(inner_via_shadow.0, "ok");
  assert!(inner_via_shadow.def_site().ptr_eq(&inner_fiber.ctx()));
  assert!(inner_via_shadow.use_site().ptr_eq(&outer_fiber.ctx()));
  assert!(inner_via_shadow.caller().ptr_eq(&outer_fiber.ctx()));
}

#[tokio::test]
async fn concurrent_multithreaded_lookup_and_mutation_with_isolation_and_child_cache() {
  let root = Context::new();
  let provider = mount(&root, sync_component("ConcurrentProvider", |ctx| ctx.provide(Arc::new(BenchService(1))).map(|_| ()))).await;

  let iso_ctx = root.isolate::<BenchService>(Some(RealmId::new()));
  let _iso_disp = iso_ctx.provide(Arc::new(BenchService(999_999))).unwrap();

  let (leaf, _fibers) = mount_chain(&root, 8, "C", Some(Inject::from_names([BenchService::NAME]))).await;
  assert_eq!(leaf.service::<BenchService>().unwrap().0, 1);

  let stop = Flag::new();
  let total_reads = Counter::new();
  let barrier = Arc::new(Barrier::new(9));

  let mut handles = Vec::with_capacity(8);
  for tid in 0..8usize {
    let (r, l, iso) = (root.clone(), leaf.clone(), iso_ctx.clone());
    let (stop_c, reads_c, bar) = (stop.clone(), total_reads.clone(), Arc::clone(&barrier));
    handles.push(thread::spawn(move || {
      bar.wait();
      let mut local = 0usize;
      while !stop_c.get() {
        let target = if tid % 2 == 0 { &r } else { &l };
        match target.service::<BenchService>() {
          Ok(svc) => assert!(svc.0 >= 1 && svc.0 <= 10_000, "unexpected version {} (isolation leak?)", svc.0),
          Err(err) => {
            assert!(matches!(err, CoreError::NotProvided(_) | CoreError::InactiveContext(_)));
            if local.is_multiple_of(64) {
              postcard_roundtrip(&err);
            }
          }
        }
        if local.is_multiple_of(32) {
          assert_eq!(iso.service::<BenchService>().unwrap().0, 999_999);
        }
        local += 1;
      }
      reads_c.add(local);
    }));
  }

  barrier.wait();
  let provider_ctx = provider.ctx();
  for v in 2..=200u64 {
    provider_ctx.set_service(Arc::new(BenchService(v))).unwrap();
  }

  provider.dispose().await.unwrap();
  let replacement = mount(&root, sync_component("ReplacementProvider", |ctx| ctx.provide(Arc::new(BenchService(500))).map(|_| ()))).await;
  for v in 501..=600u64 {
    replacement.ctx().set_service(Arc::new(BenchService(v))).unwrap();
  }

  stop.set();
  for h in handles {
    h.join().unwrap();
  }

  assert!(total_reads.get() > 0);
  assert_eq!(root.service::<BenchService>().unwrap().0, 600);
  assert_eq!(leaf.service::<BenchService>().unwrap().0, 600);
  assert_eq!(iso_ctx.service::<BenchService>().unwrap().0, 999_999);
}

#[tokio::test]
async fn named_service_registrations_do_not_hijack_typed_lookups() {
  let root = Context::new();
  let other_disp = root.provide_named("other", Arc::new(TypedTargetSvc("other-v1"))).unwrap();

  assert!(matches!(root.service::<TypedTargetSvc>(), Err(CoreError::NotProvided(_))));
  assert!(root.get_service::<TypedTargetSvc>().is_none());
  assert_eq!(root.service_named::<TypedTargetSvc>("other").unwrap().0, "other-v1");

  let canonical_disp = root.provide(Arc::new(TypedTargetSvc("canonical-v1"))).unwrap();
  assert_eq!(root.service::<TypedTargetSvc>().unwrap().0, "canonical-v1");
  assert_eq!(root.get_service::<TypedTargetSvc>().unwrap().0, "canonical-v1");

  let other_extra_disp = root.provide_named("other-after", Arc::new(TypedTargetSvc("after"))).unwrap();
  assert_eq!(root.service::<TypedTargetSvc>().unwrap().0, "canonical-v1");
  assert_eq!(root.get_service::<TypedTargetSvc>().unwrap().0, "canonical-v1");

  other_disp.dispose().await.unwrap();
  other_extra_disp.dispose().await.unwrap();
  assert_eq!(root.service::<TypedTargetSvc>().unwrap().0, "canonical-v1");

  root.set_service(Arc::new(TypedTargetSvc("canonical-v2"))).unwrap();
  assert_eq!(root.service::<TypedTargetSvc>().unwrap().0, "canonical-v2");
  assert_eq!(root.get_service::<TypedTargetSvc>().unwrap().0, "canonical-v2");

  canonical_disp.dispose().await.unwrap();
  assert!(root.get_service::<TypedTargetSvc>().is_none());
}

#[tokio::test]
async fn provide_named_with_canonical_service_name_remains_reachable_by_typed_lookup() {
  let root = Context::new();
  let disp = root.provide_named(TypedTargetSvc::NAME, Arc::new(TypedTargetSvc("named-canonical-v1"))).unwrap();

  assert_eq!(root.service::<TypedTargetSvc>().unwrap().0, "named-canonical-v1");
  assert_eq!(root.get_service::<TypedTargetSvc>().unwrap().0, "named-canonical-v1");

  let consumer = mount(&root, noop_component("Consumer").with_inject([TypedTargetSvc::NAME])).await;
  let consumer_ctx = consumer.ctx();
  for _ in 0..8 {
    assert_eq!(consumer_ctx.service::<TypedTargetSvc>().unwrap().0, "named-canonical-v1");
  }

  root.set_service(Arc::new(TypedTargetSvc("named-canonical-v2"))).unwrap();
  assert_eq!(root.service::<TypedTargetSvc>().unwrap().0, "named-canonical-v2");
  for _ in 0..8 {
    assert_eq!(consumer_ctx.service::<TypedTargetSvc>().unwrap().0, "named-canonical-v2");
  }

  let alias_disp = root.provide_named("other-alias", Arc::new(TypedTargetSvc("alias"))).unwrap();
  assert_eq!(consumer_ctx.service::<TypedTargetSvc>().unwrap().0, "named-canonical-v2");
  alias_disp.dispose().await.unwrap();

  disp.dispose().await.unwrap();
  assert!(root.get_service::<TypedTargetSvc>().is_none());
  assert!(matches!(root.service::<TypedTargetSvc>().unwrap_err(), CoreError::NotProvided(_)));
  assert!(matches!(consumer_ctx.service::<TypedTargetSvc>().unwrap_err(), CoreError::InactiveContext(_)));
}

#[tokio::test]
async fn per_fiber_service_cache_invalidates_on_set_dispose_reprovide_isolate_and_reload() {
  let root = Context::new();
  let provider = mount(&root, sync_component("CacheProvider", |ctx| ctx.provide(Arc::new(BenchService(1))).map(|_| ()))).await;

  let parent = mount(&root, noop_component("Parent").with_inject([BenchService::NAME])).await;
  let child = mount(&parent.ctx(), noop_component("Child")).await;
  let child_ctx = child.ctx();

  for _ in 0..8 {
    assert_eq!(child_ctx.service::<BenchService>().unwrap().0, 1);
    assert_eq!(child_ctx.get_service::<BenchService>().unwrap().0, 1);
  }
  let v2 = Arc::new(BenchService(2));
  let v2_weak = Arc::downgrade(&v2);
  provider.ctx().set_service(v2).unwrap();
  for _ in 0..8 {
    assert_eq!(child_ctx.service::<BenchService>().unwrap().0, 2);
  }

  provider.ctx().set_service(Arc::new(BenchService(3))).unwrap();
  assert_eq!(v2_weak.strong_count(), 0, "per-fiber cache must not retain replaced Arc");
  assert_eq!(child_ctx.service::<BenchService>().unwrap().0, 3);

  let iso_ctx = child_ctx.isolate::<BenchService>(None);
  let iso_disp = iso_ctx.provide(Arc::new(BenchService(77))).unwrap();
  assert_eq!(iso_ctx.service::<BenchService>().unwrap().0, 77);
  assert_eq!(child_ctx.service::<BenchService>().unwrap().0, 3);
  iso_disp.dispose().await.unwrap();

  provider.dispose().await.unwrap();
  parent.settle().await;
  assert!(matches!(child_ctx.service::<BenchService>().unwrap_err(), CoreError::InactiveContext(_)));

  let _provider2 = mount(&root, sync_component("CacheProvider2", |ctx| ctx.provide(Arc::new(BenchService(3))).map(|_| ()))).await;
  parent.await_active().await.unwrap();
  let child2 = mount(&parent.ctx(), noop_component("Child2")).await;
  assert_eq!(child2.ctx().service::<BenchService>().unwrap().0, 3);

  child2.restart().unwrap();
  child2.await_active().await.unwrap();
  assert_eq!(child2.ctx().service::<BenchService>().unwrap().0, 3);

  parent.dispose().await.unwrap();
  assert!(matches!(child2.ctx().service::<BenchService>().unwrap_err(), CoreError::NotInjected(_)));
}

#[tokio::test]
async fn depth_64_isolated_and_non_root_cached_lifecycle_correctness() {
  let root = Context::new();
  let root_disp = root.provide(Arc::new(BenchService(10))).unwrap();

  let mut iso64 = root.clone();
  for i in 0..63u32 {
    iso64 = iso64.isolate_named(format!("iso-depth-{i}"), Some(RealmId::new()));
  }
  iso64 = iso64.isolate::<BenchService>(Some(RealmId::new()));
  let iso_v1 = Arc::new(BenchService(64));
  let iso_v1_weak = Arc::downgrade(&iso_v1);
  let iso_disp = iso64.provide(iso_v1).unwrap();

  for (ctx, expected) in [(&root, 10), (&iso64, 64)] {
    assert_eq!(ctx.service::<BenchService>().unwrap().0, expected);
    assert_eq!(ctx.get_service::<BenchService>().unwrap().0, expected);
    assert_eq!(ctx.service_named::<BenchService>(BenchService::NAME).unwrap().0, expected);
    assert_eq!(ctx.get_named::<BenchService>(BenchService::NAME).unwrap().0, expected);
  }

  let iso_parent = mount(&iso64, noop_component("IsoParent").with_inject([BenchService::NAME])).await;
  let iso_child = mount(&iso_parent.ctx(), noop_component("IsoChild")).await;
  let iso_child_ctx = iso_child.ctx();

  for _ in 0..8 {
    assert_eq!(iso_child_ctx.service::<BenchService>().unwrap().0, 64);
    assert_eq!(iso_child_ctx.get_service::<BenchService>().unwrap().0, 64);
  }

  iso64.set_service(Arc::new(BenchService(65))).unwrap();
  assert_eq!(iso_v1_weak.strong_count(), 0, "replaced isolated service Arc must be dropped immediately");
  assert_eq!(root.service::<BenchService>().unwrap().0, 10);
  assert_eq!(iso64.service::<BenchService>().unwrap().0, 65);
  for _ in 0..8 {
    assert_eq!(iso_child_ctx.service::<BenchService>().unwrap().0, 65);
  }

  iso_disp.dispose().await.unwrap();
  iso_parent.settle().await;
  assert_eq!(root.service::<BenchService>().unwrap().0, 10);
  assert!(matches!(iso64.service::<BenchService>().unwrap_err(), CoreError::NotProvided(_)));
  assert!(iso64.get_service::<BenchService>().is_none());
  assert!(matches!(iso_child_ctx.service::<BenchService>().unwrap_err(), CoreError::InactiveContext(_)));

  let iso_provider = mount(&iso64, sync_component("IsoProvider", |ctx| ctx.provide(Arc::new(BenchService(66))).map(|_| ()))).await;
  iso_parent.await_active().await.unwrap();
  let iso_child2 = mount(&iso_parent.ctx(), noop_component("IsoChild2")).await;
  assert_eq!(iso64.service::<BenchService>().unwrap().0, 66);
  assert_eq!(iso_child2.ctx().service::<BenchService>().unwrap().0, 66);

  let checked_disp = root.provide(Arc::new(CheckedSvc { version: 1, allow_root: false })).unwrap();
  assert!(matches!(root.service::<CheckedSvc>().unwrap_err(), CoreError::NotProvided(_)));
  assert!(root.get_service::<CheckedSvc>().is_none());
  let checked_child = mount(&root, noop_component("CheckedChild").with_inject([CheckedSvc::NAME])).await;
  for _ in 0..4 {
    assert_eq!(checked_child.ctx().service::<CheckedSvc>().unwrap().version, 1);
  }
  root.set_service(Arc::new(CheckedSvc { version: 2, allow_root: true })).unwrap();
  assert_eq!(root.service::<CheckedSvc>().unwrap().version, 2);
  assert_eq!(checked_child.ctx().service::<CheckedSvc>().unwrap().version, 2);

  iso_parent.dispose().await.unwrap();
  assert!(matches!(iso_child2.ctx().service::<BenchService>().unwrap_err(), CoreError::NotInjected(_)));

  checked_child.dispose().await.unwrap();
  checked_disp.dispose().await.unwrap();
  iso_provider.dispose().await.unwrap();
  root_disp.dispose().await.unwrap();
}

// ---------------------------------------------------------------------------
// Zero-allocation hot lookups
// ---------------------------------------------------------------------------

define_service!(HotSvc(u64), "hot-lookup-svc", Metadata = u32);

#[tokio::test]
async fn hot_lookups_borrow_dynamic_str_without_interning_unknown_names() {
  let root = Context::new();
  let provider = mount(
    &root,
    sync_component("HotProvider", |ctx| {
      ctx.provide(Arc::new(HotSvc(77)))?;
      ctx.provide_named("hot-named-svc", Arc::new(99u64))?;
      Ok(())
    })
    .with_provide([HotSvc::NAME, "hot-named-svc"]),
  )
  .await;

  let consumer = mount(&root.intercept::<HotSvc>(123).extend_with("hot-meta-key", 555u64), noop_component("HotConsumer").with_inject([HotSvc::NAME, "hot-named-svc"])).await;
  let consumer_ctx = consumer.ctx();
  let isolated_ctx = consumer_ctx.isolate::<HotSvc>(Some(RealmId::new()));

  let (known_typed, known_named, meta_key) = (String::from(HotSvc::NAME), String::from("hot-named-svc"), String::from("hot-meta-key"));

  for i in 0..10_000usize {
    assert_eq!(root.service::<HotSvc>().unwrap().0, 77);
    assert_eq!(root.get_service::<HotSvc>().unwrap().0, 77);
    assert_eq!(consumer_ctx.service::<HotSvc>().unwrap().0, 77);
    assert_eq!(*consumer_ctx.get_named::<u64>(known_named.as_str()).unwrap(), 99);
    assert_eq!(*consumer_ctx.service_named::<u64>(known_named.as_str()).unwrap(), 99);
    assert_eq!(root.realm_of(known_typed.as_str()), Some(RealmId::SHARED));
    assert_ne!(isolated_ctx.realm_of(known_typed.as_str()), Some(RealmId::SHARED));
    assert_eq!(*consumer_ctx.meta::<u64>(meta_key.as_str()).unwrap(), 555);
    assert_eq!(consumer_ctx.service::<HotSvc>().unwrap().resolve_intercept(), 123);

    let unknown = if i % 2 == 0 { "unknown-service-alpha" } else { "unknown-service-beta" };
    assert!(root.get_named::<u64>(unknown).is_none());
    assert_eq!(root.realm_of(unknown), Some(RealmId::SHARED));
  }

  consumer.dispose().await.unwrap();
  provider.dispose().await.unwrap();
  assert_eq!((consumer.state(), provider.state()), (FiberState::Disposed, FiberState::Disposed));
}

// ---------------------------------------------------------------------------
// Hotpath optimizations (epochs, bail, deadline coordinator, single-slot cache)
// ---------------------------------------------------------------------------

define_service!(TargetService(String), "target-service");
define_service!(SiblingService(u32), "sibling-service");
define_event!(RichBailEvent, "hotpath/rich-bail", SyncMode, u32, Option<String>);
define_event!(SyncPingEvent, "hotpath/sync-ping", SyncMode, u32);

#[tokio::test]
async fn per_service_epochs_and_value_epoch_refresh_on_set_service() {
  let root = Context::new();
  let provider_fiber = mount(&root, sync_component("TargetProvider", |ctx| ctx.provide(Arc::new(TargetService("v1".to_owned()))).map(|_| ()))).await;

  let (leaf, _fibers) = mount_chain(&root, 32, "Depth", Some(Inject::from_names([TargetService::NAME]))).await;

  let first = leaf.service::<TargetService>().unwrap();
  assert_eq!(first.0, "v1");

  for i in 0..16u32 {
    let name = format!("unrelated-{i}");
    mount(&root, sync_component("unrelated", move |ctx| ctx.provide_named(name.clone(), Arc::new(i)).map(|_| ()))).await;
  }
  let after_siblings = leaf.service::<TargetService>().unwrap();
  assert_eq!(after_siblings.0, "v1");
  assert!(std::ptr::eq(&*first, &*after_siblings));

  provider_fiber.ctx().set_service(Arc::new(TargetService("v2".to_owned()))).unwrap();
  let updated = leaf.service::<TargetService>().unwrap();
  assert_eq!(updated.0, "v2");
  assert!(!std::ptr::eq(&*first, &*updated));
}

#[tokio::test]
async fn direct_service_lookup_respects_isolation_boundaries() {
  let root = Context::new();
  mount(&root, sync_component("sibling", |ctx| ctx.provide(Arc::new(SiblingService(42))).map(|_| ()))).await;

  let isolated = root.isolate::<SiblingService>(None);
  assert_eq!(root.service::<SiblingService>().unwrap().0, 42);
  assert!(isolated.service::<SiblingService>().is_err());
  assert!(isolated.get_service::<SiblingService>().is_none());
}

#[tokio::test]
async fn typed_bail_returns_non_zst_output_with_order_and_once() {
  let root = Context::new();
  let order = EventLog::<&'static str>::new();

  let o1 = order.clone();
  root
    .on::<RichBailEvent, _>(
      move |v| {
        o1.push("append-none");
        Ok((*v == 99).then(|| "matched-99".to_owned()))
      },
      EventOptions::default(),
    )
    .unwrap();

  let o2 = order.clone();
  root
    .on::<RichBailEvent, _>(
      move |v| {
        o2.push("prepend-hit");
        Ok((*v == 7).then(|| format!("hit-{v}")))
      },
      EventOptions::prepend(),
    )
    .unwrap();

  let o3 = order.clone();
  root
    .once::<RichBailEvent, _>(
      move |v| {
        o3.push("once-fallback");
        Ok(Some(format!("once-{v}")))
      },
      EventOptions::default(),
    )
    .unwrap();

  assert_eq!(root.bail::<RichBailEvent, _>(&7).unwrap().as_deref(), Some("hit-7"));
  assert_eq!(order.take(), vec!["prepend-hit"]);

  assert_eq!(root.bail::<RichBailEvent, _>(&1).unwrap().as_deref(), Some("once-1"));
  assert_eq!(order.take(), vec!["prepend-hit", "append-none", "once-fallback"]);

  assert_eq!(root.bail::<RichBailEvent, _>(&1).unwrap(), None);
  assert_eq!(order.take(), vec!["prepend-hit", "append-none"]);
}

#[tokio::test(start_paused = true)]
async fn shared_root_deadline_coordinator_preempts_later_deadline() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);

  let hung = |name: &'static str| {
    Component::new_async(|_| async {
      futures_util::future::pending::<()>().await;
      Ok(EffectOutput::None)
    })
    .with_name(name)
  };
  let opts = |apply_ms| FiberOptions { apply_timeout: Some(Duration::from_millis(apply_ms)), dispose_timeout: Some(Duration::from_millis(50)) };

  let slow_fiber = root.use_component_with(hung("SlowHung"), Arc::new(()), opts(500)).unwrap();
  tokio::task::yield_now().await;

  let started = tokio::time::Instant::now();
  let fast_fiber = root.use_component_with(hung("FastHung"), Arc::new(()), opts(30)).unwrap();

  let fast_err = fast_fiber.await_active().await.unwrap_err();
  let elapsed = started.elapsed();
  assert!(fast_err.to_string().contains("timed out"), "expected timeout error, got {fast_err:?}");
  assert!(elapsed < Duration::from_millis(250), "earlier 30ms deadline must preempt 500ms deadline (elapsed {elapsed:?})");

  slow_fiber.dispose().await.unwrap();
}

#[test]
fn empty_emitter_short_circuit_and_total_hooks_accuracy_across_dispose_and_once() {
  let ctx = Context::new();
  ctx.emit::<SyncPingEvent>(&1).unwrap();

  let count = Counter::new();
  let add_cb = |c: Counter| {
    move |v: &u32| {
      c.add(*v as usize);
      Ok(())
    }
  };

  let d1 = ctx.on::<SyncPingEvent, _>(add_cb(count.clone()), EventOptions::default()).unwrap();
  ctx.emit::<SyncPingEvent>(&2).unwrap();
  assert_eq!(count.get(), 2);

  d1.dispose_sync().unwrap();
  d1.dispose_sync().unwrap();
  ctx.emit::<SyncPingEvent>(&4).unwrap();
  assert_eq!(count.get(), 2);

  ctx.once::<SyncPingEvent, _>(add_cb(count.clone()), EventOptions::default()).unwrap();
  ctx.emit::<SyncPingEvent>(&10).unwrap();
  assert_eq!(count.get(), 12);
  ctx.emit::<SyncPingEvent>(&10).unwrap();
  assert_eq!(count.get(), 12);

  let d2 = ctx.on::<SyncPingEvent, _>(add_cb(count.clone()), EventOptions::default()).unwrap();
  ctx.emit::<SyncPingEvent>(&3).unwrap();
  assert_eq!(count.get(), 15);
  d2.dispose_sync().unwrap();
}

#[test]
fn hook_bucket_single_slot_fast_path_and_invalidation_on_register_and_dispose() {
  let ctx = Context::new();
  let sum = Counter::new();

  let s1 = sum.clone();
  let d1 = ctx
    .on::<SyncPingEvent, _>(
      move |v| {
        s1.add(*v as usize);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  ctx.emit::<SyncPingEvent>(&1).unwrap();
  ctx.emit::<SyncPingEvent>(&2).unwrap();
  assert_eq!(sum.get(), 3);

  let s2 = sum.clone();
  let d2 = ctx
    .on::<SyncPingEvent, _>(
      move |v| {
        s2.add((*v as usize) * 10);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  ctx.emit::<SyncPingEvent>(&1).unwrap();
  assert_eq!(sum.get(), 14);

  d1.dispose_sync().unwrap();
  ctx.emit::<SyncPingEvent>(&2).unwrap();
  assert_eq!(sum.get(), 34);

  d2.dispose_sync().unwrap();
  ctx.emit::<SyncPingEvent>(&5).unwrap();
  assert_eq!(sum.get(), 34);
}

#[test]
fn root_realm_flag_transitions_from_empty_to_populated_and_builtin_std_namespace_is_seeded() {
  let ctx = Context::new();
  assert_eq!(ctx.realm_of(TargetService::NAME), Some(RealmId::SHARED));
  assert_eq!(ctx.realm_of("custom-service"), Some(RealmId::SHARED));

  let _d1 = ctx.provide(Arc::new(TargetService("root".to_owned()))).unwrap();
  assert_eq!(ctx.realm_of(TargetService::NAME), Some(RealmId::SHARED));

  let _d2 = ctx.provide_named("custom-service", Arc::new(99u32)).unwrap();
  assert_eq!(ctx.realm_of("custom-service"), Some(RealmId::SHARED));

  let iso_realm = ctx.isolate::<TargetService>(None).realm_of(TargetService::NAME).unwrap();
  assert!(!iso_realm.is_shared() && iso_realm != RealmId::SHARED);
}

#[tokio::test]
async fn lock_free_fiber_state_rejects_operations_after_disposal() {
  let root = Context::new();
  let fiber = mount(&root, noop_component("TempChild")).await;
  let child_ctx = fiber.ctx();

  assert_eq!(fiber.state(), FiberState::Active);
  fiber.dispose().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);

  assert!(child_ctx.effect(|| Ok(EffectOutput::None), None).is_err());
  assert!(child_ctx.on::<SyncPingEvent, _>(|_| Ok(()), EventOptions::default()).is_err());
  assert!(child_ctx.provide(Arc::new(SiblingService(1))).is_err());
}

// ---------------------------------------------------------------------------
// Optional inject dependencies
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TelemetryMeta {
  tag: String,
  priority: u8,
}

define_service!(CoreSvc(&'static str), "core");
define_service!(UndeclaredSvc, "undeclared");

#[derive(Clone)]
struct TelemetrySvc {
  label: String,
}
impl Service for TelemetrySvc {
  const NAME: &'static str = "telemetry";
  type Metadata = TelemetryMeta;

  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    let mut merged = TelemetryMeta::default();
    for v in values {
      if !v.tag.is_empty() {
        if !merged.tag.is_empty() {
          merged.tag.push(':');
        }
        merged.tag.push_str(&v.tag);
      }
      if v.priority > 0 {
        merged.priority = v.priority;
      }
    }
    merged
  }
}

#[test]
fn inject_builders_and_query_helpers() {
  let inject = Inject::empty().require::<CoreSvc>().with_name("req_named").with_named_meta("req_meta", 42u32).optional::<TelemetrySvc>().optional_name("opt_named");
  for name in ["core", "req_named", "req_meta", "telemetry", "opt_named"] {
    assert!(inject.contains(name));
  }
  assert!(!inject.contains("missing"));
  assert_eq!(inject.names(), vec!["core", "opt_named", "req_meta", "req_named", "telemetry"]);
}

#[tokio::test]
async fn optional_dependency_activates_immediately_when_absent() {
  let root = Context::new();
  let seen = EventLog::<Option<String>>::new();
  let seen_c = seen.clone();

  let fiber = mount(
    &root,
    sync_component("consumer", move |ctx| {
      let opt = ctx.get_service::<TelemetrySvc>();
      assert!(opt.is_none());
      assert!(matches!(ctx.service::<TelemetrySvc>().expect_err("strict service() must fail when optional service is absent"), CoreError::NotProvided(_)));
      seen_c.push(opt.map(|s| s.label.clone()));
      Ok(())
    })
    .with_inject(Inject::empty().optional::<TelemetrySvc>()),
  )
  .await;

  assert_eq!(fiber.state(), FiberState::Active);
  assert_eq!(seen.snapshot(), vec![None]);
}

#[tokio::test]
async fn optional_provider_register_swap_and_unload_trigger_reactive_reload_with_intercept_metadata() {
  let root = Context::new();
  let intercepted = root.intercept::<TelemetrySvc>(TelemetryMeta { tag: "outer".to_owned(), priority: 2 });

  let runs = Counter::new();
  let observed = EventLog::<Option<(String, TelemetryMeta)>>::new();
  let (runs_c, observed_c) = (runs.clone(), observed.clone());

  let consumer_fiber = mount(
    &intercepted,
    sync_component("consumer", move |ctx| {
      runs_c.inc();
      observed_c.push(ctx.get_service::<TelemetrySvc>().map(|scoped| (scoped.label.clone(), scoped.resolve_intercept_with_caller(&ctx, Some(&ctx)))));
      Ok(())
    })
    .with_inject(Inject::empty().optional::<TelemetrySvc>()),
  )
  .await;
  assert_eq!(runs.get(), 1);
  assert_eq!(observed.snapshot(), vec![None]);

  let make_provider = |name: &'static str, label: &'static str| provide_typed_component(name, TelemetrySvc { label: label.to_owned() }).with_provide(["telemetry"]);

  let provider_v1 = make_provider("telemetry-v1", "v1");
  let p1_fiber = mount(&root, provider_v1.clone()).await;
  consumer_fiber.await_active().await.unwrap();
  assert_eq!(runs.get(), 2);
  assert_eq!(observed.snapshot().last().cloned().unwrap(), Some(("v1".to_owned(), TelemetryMeta { tag: "outer".to_owned(), priority: 2 })));

  root.replace(&provider_v1, make_provider("telemetry-v2", "v2"));
  root.flush().await;
  p1_fiber.await_active().await.unwrap();
  consumer_fiber.await_active().await.unwrap();
  assert_eq!(observed.snapshot().last().cloned().unwrap(), Some(("v2".to_owned(), TelemetryMeta { tag: "outer".to_owned(), priority: 2 })));
  assert!(runs.get() >= 3);

  p1_fiber.dispose().await.unwrap();
  root.flush().await;
  consumer_fiber.await_active().await.unwrap();
  assert_eq!(consumer_fiber.state(), FiberState::Active);
  assert_eq!(observed.snapshot().last().cloned().unwrap(), None);
}

#[tokio::test]
async fn undeclared_service_is_rejected_while_optional_inject_resolves_when_present() {
  let root = Context::new();
  mount(
    &root,
    sync_component("sibling-provider", |ctx| {
      ctx.provide(Arc::new(TelemetrySvc { label: "live".to_owned() }))?;
      ctx.provide(Arc::new(UndeclaredSvc))?;
      Ok(())
    })
    .with_provide(["telemetry", "undeclared"]),
  )
  .await;

  let fiber = mount(
    &root,
    sync_component("checked-consumer", |ctx| {
      assert!(matches!(ctx.service::<UndeclaredSvc>().expect_err("undeclared service must fail"), CoreError::NotInjected(_)));
      assert_eq!(ctx.service::<TelemetrySvc>()?.label, "live");
      Ok(())
    })
    .with_inject(Inject::empty().optional::<TelemetrySvc>()),
  )
  .await;
  assert_eq!(fiber.state(), FiberState::Active);
}

#[tokio::test]
async fn optional_inject_is_excluded_from_pending_blockers_and_reloads_when_provided() {
  let root = Context::new();
  let comp = sync_component("mixed-consumer", |ctx| {
    assert_eq!(ctx.service::<CoreSvc>()?.0, "c1");
    let _opt = ctx.get_service::<TelemetrySvc>();
    Ok(())
  })
  .with_inject(Inject::empty().require::<CoreSvc>().optional::<TelemetrySvc>());

  let fiber = root.use_component(comp).unwrap();
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Pending);
  assert_eq!(fiber.snapshot(), FiberSnapshot::Pending { missing: vec!["core".to_owned()] });

  root.provide(Arc::new(CoreSvc("c1"))).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);

  root.provide(Arc::new(TelemetrySvc { label: "t1".to_owned() })).unwrap();
  root.flush().await;
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
}

#[tokio::test]
async fn wait_free_concurrent_service_lookup_set_dispose_and_cache_invalidation() {
  let root = Context::new();
  let iso_ctx = root.isolate::<TargetService>(Some(RealmId::new()));

  let provider = mount(&root, sync_component("WaitFreeProvider", |ctx| ctx.provide(Arc::new(TargetService("r0".to_owned()))).map(|_| ()))).await;
  let provider_ctx = provider.ctx();
  let _iso_disp = iso_ctx.provide(Arc::new(TargetService("i0".to_owned()))).unwrap();
  let _named_disp = root.provide_named("wait-free-named", Arc::new(42u64)).unwrap();

  let child_fiber = mount(&root, noop_component("WaitFreeChild").with_inject([TargetService::NAME])).await;
  let child_ctx = child_fiber.ctx();
  assert_eq!(child_ctx.service::<TargetService>().unwrap().0, "r0");

  let bar = Arc::new(Barrier::new(5));
  let mut threads = Vec::new();
  for t in 0..4usize {
    let (r, c, iso, b) = (root.clone(), child_ctx.clone(), iso_ctx.clone(), Arc::clone(&bar));
    threads.push(thread::spawn(move || {
      b.wait();
      for i in 0..500usize {
        assert!(r.service::<TargetService>().unwrap().0.starts_with('r'));
        assert!(c.service::<TargetService>().unwrap().0.starts_with('r'));
        assert_eq!(iso.get_service::<TargetService>().unwrap().0, "i0");
        assert_eq!(*r.service_named::<u64>("wait-free-named").unwrap(), 42);
        assert_eq!(*r.get_named::<u64>("wait-free-named").unwrap(), 42);
        if i % 50 == 0 {
          assert!(r.get_named::<u64>(&format!("missing-{t}-{i}")).is_none());
        }
      }
    }));
  }
  {
    let (p, b) = (provider_ctx.clone(), Arc::clone(&bar));
    threads.push(thread::spawn(move || {
      b.wait();
      for i in 1..=100usize {
        p.set_service(Arc::new(TargetService(format!("r{i}")))).unwrap();
      }
    }));
  }
  for h in threads {
    h.join().unwrap();
  }
  assert_eq!(child_ctx.service::<TargetService>().unwrap().0, "r100");

  child_fiber.dispose().await.unwrap();
  assert_eq!(child_fiber.state(), FiberState::Disposed);
  assert!(matches!(child_ctx.service::<TargetService>().expect_err("disposed child fiber must not return stale cached hit"), CoreError::NotInjected(_)));

  provider.dispose().await.unwrap();
  assert!(matches!(root.service::<TargetService>().expect_err("disposed provider service must fail"), CoreError::NotProvided(_)));
  assert_eq!(iso_ctx.service::<TargetService>().unwrap().0, "i0");
}

#[tokio::test]
async fn deep_tree_named_admission_cache_isolation_prefix_and_invalidation() {
  let root = Context::new();
  mount(
    &root,
    sync_component("SiblingProvider", |ctx| {
      ctx.provide_named("db", Arc::new(10u64))?;
      ctx.provide_named("db.pool", Arc::new(20u64))?;
      ctx.provide_named("metrics", Arc::new(30u64))?;
      Ok(())
    }),
  )
  .await;

  let top = mount(&root, noop_component("TopAdmitter").with_inject(Inject::from_names(["db"]).optional_name("metrics"))).await;
  let (leaf_ctx, fibers) = mount_chain(&top.ctx(), 96, "DeepNode", None).await;

  // Cold and warm service_named() including prefix injection ("db" -> "db.pool").
  for _ in 0..4 {
    assert_eq!(*leaf_ctx.service_named::<u64>("db").unwrap(), 10);
    assert_eq!(*leaf_ctx.service_named::<u64>("db.pool").unwrap(), 20);
    assert_eq!(*leaf_ctx.service_named::<u64>("metrics").unwrap(), 30);
  }
  assert!(matches!(leaf_ctx.service_named::<u64>("totally.unknown.service").unwrap_err(), CoreError::NotInjected(_)));

  // Isolation version boundaries must not be bypassed by warm named admission cache.
  let iso_leaf = leaf_ctx.isolate_named("db.pool", Some(RealmId::new()));
  assert!(matches!(iso_leaf.service_named::<u64>("db.pool").unwrap_err(), CoreError::NotInjected(_)));

  // Providing in the isolated realm admits and caches independently for that isolation version.
  let d_iso = iso_leaf.provide_named("db.pool", Arc::new(999u64)).unwrap();
  for _ in 0..3 {
    assert_eq!(*iso_leaf.service_named::<u64>("db.pool").unwrap(), 999);
    assert_eq!(*leaf_ctx.service_named::<u64>("db.pool").unwrap(), 20);
  }

  // Removing the isolated provision bumps admission_epoch and invalidates the cache.
  d_iso.dispose().await.unwrap();
  assert!(matches!(iso_leaf.service_named::<u64>("db.pool").unwrap_err(), CoreError::NotInjected(_)));
  assert_eq!(*leaf_ctx.service_named::<u64>("db.pool").unwrap(), 20);

  // Disposing the admitting ancestor invalidates cached lookups on the leaf.
  top.dispose().await.unwrap();
  root.flush().await;
  assert!(matches!(leaf_ctx.service_named::<u64>("db.pool").unwrap_err(), CoreError::NotInjected(_)));
  drop(fibers);
}

#[tokio::test]
async fn multi_provision_validation_order_undeclared_and_refcount_cleanup() {
  let root = Context::new();

  // 1. Multi-provision component (P = 256) activates cleanly and passes O(P) post-apply validation.
  let declared_all: Vec<String> = (0..256).map(|i| format!("bulk-svc-{i:03}")).collect();
  let declared_cb = declared_all.clone();
  let bulk = mount(
    &root,
    sync_component("BulkProvider", move |ctx| {
      for (i, name) in declared_cb.iter().enumerate() {
        ctx.provide_named(name.clone(), Arc::new(i as u64))?;
      }
      Ok(())
    })
    .with_provide(declared_all),
  )
  .await;
  assert_eq!(*bulk.ctx().service_named::<u64>("bulk-svc-000").unwrap(), 0);
  assert_eq!(*bulk.ctx().service_named::<u64>("bulk-svc-255").unwrap(), 255);

  // 2. Missing declared provisions preserve exact error message and declaration order.
  let declared_subset: Vec<String> = (0..64).map(|i| format!("ord-svc-{i:03}")).collect();
  let missing_set = [3usize, 17, 42];
  let declared_missing = declared_subset.clone();
  let failing = root
    .use_component(
      sync_component("MissingOrder", move |ctx| {
        for (i, name) in declared_missing.iter().enumerate() {
          if !missing_set.contains(&i) {
            ctx.provide_named(name.clone(), Arc::new(i as u64))?;
          }
        }
        Ok(())
      })
      .with_provide(declared_subset),
    )
    .unwrap();
  assert_eq!(failing.await_active().await.unwrap_err().to_string(), "component `MissingOrder` did not provide declared service(s): ord-svc-003, ord-svc-017, ord-svc-042 (at MissingOrder)");

  // 3. Undeclared provision is rejected in O(1) via ComponentRuntime::provide_set.
  let undeclared = root.use_component(provide_named_component("StrictProvider", "undeclared-c", 1u64).with_provide(["allowed-a", "allowed-b"])).unwrap();
  assert_eq!(undeclared.await_active().await.unwrap_err().to_string(), "component `StrictProvider` attempted to provide undeclared service `undeclared-c` (at StrictProvider)");

  // 4. Reference-counted secondary provision indexes stay consistent across multi-realm provide & remove.
  let multi_realm = mount(&root, noop_component("MultiRealmHolder")).await;
  let shared_ctx = multi_realm.ctx();
  let iso_ctx = shared_ctx.isolate_named("dual-svc", Some(RealmId::new()));
  let d_shared = shared_ctx.provide_named("dual-svc", Arc::new(1u64)).unwrap();
  let d_iso = iso_ctx.provide_named("dual-svc", Arc::new(2u64)).unwrap();
  assert_eq!(*shared_ctx.service_named::<u64>("dual-svc").unwrap(), 1);
  assert_eq!(*iso_ctx.service_named::<u64>("dual-svc").unwrap(), 2);

  d_shared.dispose().await.unwrap();
  assert!(shared_ctx.get_named::<u64>("dual-svc").is_none());
  assert_eq!(*iso_ctx.service_named::<u64>("dual-svc").unwrap(), 2);

  d_iso.dispose().await.unwrap();
  assert!(iso_ctx.get_named::<u64>("dual-svc").is_none());

  bulk.dispose().await.unwrap();
  multi_realm.dispose().await.unwrap();
}

#[tokio::test]
async fn deep_tree_dispose_during_active_apply_uses_ancestry_correctly() {
  let root = Context::new();
  let sibling = mount(&root, noop_component("UnrelatedSibling")).await;
  let top = mount(&root, noop_component("DeepRoot")).await;
  let (cur_ctx, _chain) = mount_chain(&top.ctx(), 96, "Chain", None).await;

  // Trigger disposal of both an ancestor (`top`) and an unrelated sibling (`sibling`) from inside a deep descendant's apply.
  let (top_c, sibling_c, apply_done) = (top.clone(), sibling.clone(), Flag::new());
  let apply_done_c = apply_done.clone();
  let leaf = cur_ctx
    .use_component(
      Component::new_async(move |_ctx| {
        let (top_c, sibling_c, apply_done_c) = (top_c.clone(), sibling_c.clone(), apply_done_c.clone());
        async move {
          sibling_c.dispose().await?;
          assert_eq!(sibling_c.state(), FiberState::Disposed);
          top_c.dispose().await?;
          apply_done_c.set();
          Ok(EffectOutput::None)
        }
      })
      .with_name("DeepLeafDisposer"),
    )
    .unwrap();

  root.flush().await;
  assert!(apply_done.get());
  assert_eq!((sibling.state(), top.state(), leaf.state()), (FiberState::Disposed, FiberState::Disposed, FiberState::Disposed));
}

#[tokio::test]
async fn bound_dependency_index_fallback_and_cleanup_consistency() {
  let root = Context::new();
  let prov_a = mount(&root, provide_named_component("ProvA", "dep-a", 111u64)).await;
  let prov_b = mount(&root, provide_named_component("ProvB", "dep-b", 222u64)).await;

  let unload_reads = Counter::new();
  let unload_reads_c = unload_reads.clone();
  let consumer = mount(
    &root,
    sync_component("BoundNamedConsumer", move |ctx| {
      let (ctx_c, reads) = (ctx.clone(), unload_reads_c.clone());
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            assert_eq!(*ctx_c.service_named::<u64>("dep-a").unwrap(), 111);
            reads.inc();
            Ok(())
          }))
        },
        Some("bound-dep-check"),
      )?;
      Ok(())
    })
    .with_inject(Inject::from_names(["dep-a"]).optional_name("dep-b")),
  )
  .await;
  let consumer_ctx = consumer.ctx();
  assert_eq!(*consumer_ctx.service_named::<u64>("dep-a").unwrap(), 111);
  assert_eq!(*consumer_ctx.service_named::<u64>("dep-b").unwrap(), 222);

  prov_a.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(unload_reads.get(), 1);
  assert_eq!(consumer.state(), FiberState::Pending);
  assert!(matches!(consumer_ctx.service_named::<u64>("dep-a").unwrap_err(), CoreError::InactiveContext(_)));

  prov_b.dispose().await.unwrap();
  consumer.dispose().await.unwrap();
}

#[tokio::test]
async fn set_named_inserts_when_absent_emits_service_event_and_cleans_up_on_disposal() {
  use cordis_core::{ServiceChangePayload, ServiceEvent};

  let root = Context::new();
  let events = EventLog::<ServiceChangePayload>::new();
  let events_c = events.clone();
  let _sub = root
    .on::<ServiceEvent, _>(
      move |payload| {
        events_c.push(payload.clone());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let v1 = Arc::new(10u64);
  let v1_weak = Arc::downgrade(&v1);
  root.set_named("fresh-named", v1).unwrap();
  assert_eq!(*root.service_named::<u64>("fresh-named").unwrap(), 10);
  assert_eq!(*root.get_named::<u64>("fresh-named").unwrap(), 10);
  assert_eq!(events.snapshot(), vec![ServiceChangePayload { name: "fresh-named".into(), realm: RealmId::SHARED }]);

  root.set_named("fresh-named", Arc::new(20u64)).unwrap();
  assert_eq!(v1_weak.strong_count(), 0, "replaced named Arc must drop immediately");
  assert_eq!(*root.service_named::<u64>("fresh-named").unwrap(), 20);
  assert_eq!(events.len(), 2);

  // Non-root fiber insert via set_named cleans up on disposal and rejects cross-fiber set_named.
  let owner = mount(&root, sync_component("NamedOwner", |ctx| ctx.set_named("fiber-named", Arc::new("v1")))).await;
  assert_eq!(*root.service_named::<&'static str>("fiber-named").unwrap(), "v1");

  let err = root.set_named("fiber-named", Arc::new("hijack")).unwrap_err();
  assert!(matches!(err, CoreError::CannotSetInMultipleFibers(_)));
  assert_eq!(*root.service_named::<&'static str>("fiber-named").unwrap(), "v1");

  owner.ctx().set_named("fiber-named", Arc::new("v2")).unwrap();
  assert_eq!(*root.service_named::<&'static str>("fiber-named").unwrap(), "v2");

  owner.dispose().await.unwrap();
  assert!(root.get_named::<&'static str>("fiber-named").is_none());

  // Superseding a typed service via set_named removes the stale typed slot.
  let typed_disp = root.provide(Arc::new(SlotSvcA(1))).unwrap();
  assert_eq!(root.service::<SlotSvcA>().unwrap().0, 1);
  root.set_named(SlotSvcA::NAME, Arc::new(99u64)).unwrap();
  assert!(root.get_service::<SlotSvcA>().is_none());
  assert_eq!(*root.get_named::<u64>(SlotSvcA::NAME).unwrap(), 99);
  typed_disp.dispose().await.unwrap();
}

#[tokio::test]
async fn set_named_atomic_swap_has_zero_empty_lookup_window_under_concurrent_readers() {
  use cordis_core::ServiceEvent;

  let root = Context::new();
  root.set_named("atomic-named", Arc::new(1u64)).unwrap();

  let event_count = Counter::new();
  let ec = event_count.clone();
  let _sub = root
    .on::<ServiceEvent, _>(
      move |payload| {
        if payload.name == "atomic-named" {
          ec.inc();
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let stop = Flag::new();
  let reads = Counter::new();
  let barrier = Arc::new(Barrier::new(5));

  let mut handles = Vec::with_capacity(4);
  for _ in 0..4usize {
    let (ctx, stop_c, reads_c, bar) = (root.clone(), stop.clone(), reads.clone(), Arc::clone(&barrier));
    handles.push(thread::spawn(move || {
      bar.wait();
      let mut local = 0usize;
      while !stop_c.get() {
        let v = ctx.get_named::<u64>("atomic-named").expect("atomic-named must never be missing during set_named swap");
        assert!((1..=500).contains(&*v), "unexpected value {}", *v);
        let s = ctx.service_named::<u64>("atomic-named").expect("service_named must never fail during set_named swap");
        assert!((1..=500).contains(&*s), "unexpected value {}", *s);
        local += 1;
      }
      reads_c.add(local);
    }));
  }

  barrier.wait();
  for v in 2..=500u64 {
    root.set_named("atomic-named", Arc::new(v)).unwrap();
  }

  stop.set();
  for h in handles {
    h.join().unwrap();
  }

  assert!(reads.get() > 0);
  assert_eq!(*root.service_named::<u64>("atomic-named").unwrap(), 500);
  assert_eq!(event_count.get(), 499);
}

#[tokio::test]
async fn set_named_concurrent_first_insert_retries_already_registered_deterministically() {
  // Same-fiber concurrent first-insert: racers hit AlreadyRegistered in provide_inner and retry via set_inner.
  let root = Context::new();
  for round in 0..32usize {
    let name = format!("race-same-fiber-{round}");
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::with_capacity(4);
    for tid in 0..4u64 {
      let (ctx, svc_name, bar) = (root.clone(), name.clone(), Arc::clone(&barrier));
      handles.push(thread::spawn(move || {
        bar.wait();
        ctx.set_named(svc_name, Arc::new(tid + 1))
      }));
    }
    for h in handles {
      h.join().unwrap().expect("same-fiber concurrent first-insert set_named must succeed via retry");
    }
    let final_val = *root.service_named::<u64>(&name).unwrap();
    assert!((1..=4).contains(&final_val), "unexpected value {final_val} for {name}");
  }

  // Cross-fiber concurrent first-insert: exactly one fiber wins and the other gets CannotSetInMultipleFibers.
  let f1 = mount(&root, noop_component("RaceFiber1")).await;
  let f2 = mount(&root, noop_component("RaceFiber2")).await;

  for round in 0..32usize {
    let name = format!("race-cross-fiber-{round}");
    let barrier = Arc::new(Barrier::new(2));
    let (c1, c2) = (f1.ctx(), f2.ctx());
    let (n1, n2, b1, b2) = (name.clone(), name.clone(), Arc::clone(&barrier), Arc::clone(&barrier));

    let h1 = thread::spawn(move || {
      b1.wait();
      c1.set_named(n1, Arc::new(100u64))
    });
    let h2 = thread::spawn(move || {
      b2.wait();
      c2.set_named(n2, Arc::new(200u64))
    });

    match (h1.join().unwrap(), h2.join().unwrap()) {
      (Ok(()), Err(err)) => {
        assert!(matches!(err, CoreError::CannotSetInMultipleFibers(_)), "expected CannotSetInMultipleFibers, got {err}");
        assert_eq!(*root.service_named::<u64>(&name).unwrap(), 100);
      }
      (Err(err), Ok(())) => {
        assert!(matches!(err, CoreError::CannotSetInMultipleFibers(_)), "expected CannotSetInMultipleFibers, got {err}");
        assert_eq!(*root.service_named::<u64>(&name).unwrap(), 200);
      }
      (a, b) => panic!("expected exactly one winner and one CannotSetInMultipleFibers, got ({a:?}, {b:?})"),
    }
  }

  f1.dispose().await.unwrap();
  f2.dispose().await.unwrap();
}

#[tokio::test]
async fn set_named_rejects_disposed_fiber_and_undeclared_with_provide_and_isolates_realms() {
  let root = Context::new();

  // 1. Disposed fiber rejection (both absent and previously owned service names).
  let fiber = mount(&root, sync_component("DisposableSetter", |ctx| ctx.set_named("owned-before-dispose", Arc::new(7u64)))).await;
  let stale_ctx = fiber.ctx();
  assert_eq!(*root.service_named::<u64>("owned-before-dispose").unwrap(), 7);

  fiber.dispose().await.unwrap();
  assert!(root.get_named::<u64>("owned-before-dispose").is_none());

  for (name, val) in [("never-registered", 1u64), ("owned-before-dispose", 8u64)] {
    let err = stale_ctx.set_named(name, Arc::new(val)).unwrap_err();
    assert!(matches!(err, CoreError::InactiveContext(_)), "expected InactiveContext, got {err}");
    assert!(root.get_named::<u64>(name).is_none());
  }

  // 2. Missing with_provide denial on fallback provide_inner path.
  let restricted = mount(
    &root,
    sync_component("RestrictedProvider", |ctx| {
      let err_in_setup = ctx.set_named("undeclared-named", Arc::new(9u64)).unwrap_err();
      assert!(matches!(err_in_setup, CoreError::Custom(ref msg) if msg.contains("undeclared-named")), "expected undeclared provide denial, got {err_in_setup}");
      ctx.set_named("declared-named", Arc::new(11u64))
    })
    .with_provide(["declared-named"]),
  )
  .await;

  let err_undeclared = restricted.ctx().set_named("undeclared-named", Arc::new(10u64)).unwrap_err();
  assert!(matches!(err_undeclared, CoreError::Custom(ref msg) if msg.contains("undeclared-named")), "expected undeclared provide denial, got {err_undeclared}");
  assert!(root.get_named::<u64>("undeclared-named").is_none());

  assert_eq!(*root.service_named::<u64>("declared-named").unwrap(), 11);
  restricted.ctx().set_named("declared-named", Arc::new(12u64)).unwrap();
  assert_eq!(*root.service_named::<u64>("declared-named").unwrap(), 12);
  restricted.dispose().await.unwrap();
  assert!(root.get_named::<u64>("declared-named").is_none());

  // 3. Distinct RealmId isolation for insert and update via set_named.
  let iso1 = root.isolate_named("realm-named", Some(RealmId::new()));
  let iso2 = root.isolate_named("realm-named", Some(RealmId::new()));

  root.set_named("realm-named", Arc::new(1u64)).unwrap();
  iso1.set_named("realm-named", Arc::new(10u64)).unwrap();
  iso2.set_named("realm-named", Arc::new(20u64)).unwrap();
  assert_eq!((*root.service_named::<u64>("realm-named").unwrap(), *iso1.service_named::<u64>("realm-named").unwrap(), *iso2.service_named::<u64>("realm-named").unwrap()), (1, 10, 20));

  iso1.set_named("realm-named", Arc::new(11u64)).unwrap();
  assert_eq!((*root.service_named::<u64>("realm-named").unwrap(), *iso1.service_named::<u64>("realm-named").unwrap(), *iso2.service_named::<u64>("realm-named").unwrap()), (1, 11, 20));

  root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn borrowed_with_service_and_with_service_named_cover_realms_injection_and_errors() {
  struct CheckedBorrowedSvc(u64);
  impl Service for CheckedBorrowedSvc {
    const NAME: &'static str = "checked-borrowed-svc";
    type Metadata = ();
    fn check(&self, ctx: &Context) -> bool {
      ctx.meta::<bool>("allow-borrowed").map(|v| *v).unwrap_or(true)
    }
  }

  let root = Context::new();
  assert!(matches!(root.with_service::<SlotSvcA, _>(|s| s.0), Err(CoreError::NotProvided(_))));
  assert!(matches!(root.with_service_named::<u64, _>("missing-named", |v| *v), Err(CoreError::NotProvided(_))));

  let typed_arc = Arc::new(SlotSvcA(100));
  let named_arc = Arc::new(200u64);
  let _d1 = root.provide(Arc::clone(&typed_arc)).unwrap();
  let _d2 = root.provide_named("borrowed-named", Arc::clone(&named_arc)).unwrap();
  let _d3 = root.provide(Arc::new(CheckedBorrowedSvc(300))).unwrap();

  // Verify zero-clone borrow: Arc::strong_count is unchanged inside the closure.
  let typed_before = Arc::strong_count(&typed_arc);
  assert_eq!(
    root
      .with_service::<SlotSvcA, _>(|s| {
        assert_eq!(Arc::strong_count(&typed_arc), typed_before);
        s.0
      })
      .unwrap(),
    100
  );
  assert_eq!(root.with_service::<SlotSvcA, _>(|s| s.0).unwrap(), 100);

  let named_before = Arc::strong_count(&named_arc);
  assert_eq!(
    root
      .with_service_named::<u64, _>("borrowed-named", |v| {
        assert_eq!(Arc::strong_count(&named_arc), named_before);
        *v
      })
      .unwrap(),
    200
  );
  assert_eq!(root.with_service_named::<u64, _>("borrowed-named", |v| *v).unwrap(), 200);

  // TypeMismatch on wrong downcast type.
  assert!(matches!(root.with_service_named::<String, _>("borrowed-named", |s| s.len()), Err(CoreError::TypeMismatch { .. })));

  // Custom Service::check denial on derived context.
  let denied = root.extend_with("allow-borrowed", false);
  assert_eq!(root.with_service::<CheckedBorrowedSvc, _>(|s| s.0).unwrap(), 300);
  assert!(matches!(denied.with_service::<CheckedBorrowedSvc, _>(|s| s.0), Err(CoreError::NotProvided(_))));

  // Isolation boundaries.
  let iso = root.isolate::<SlotSvcA>(None).isolate_named("borrowed-named", None);
  let _d_iso1 = iso.provide(Arc::new(SlotSvcA(101))).unwrap();
  let _d_iso2 = iso.provide_named("borrowed-named", Arc::new(201u64)).unwrap();
  assert_eq!(iso.with_service::<SlotSvcA, _>(|s| s.0).unwrap(), 101);
  assert_eq!(iso.with_service_named::<u64, _>("borrowed-named", |v| *v).unwrap(), 201);
  assert_eq!(root.with_service::<SlotSvcA, _>(|s| s.0).unwrap(), 100);

  // Non-root fiber injection enforcement + post-disposal parity with Context::service.
  let provider = mount(
    &root,
    sync_component("provider", |ctx| {
      ctx.provide(Arc::new(SlotSvcB("from-provider")))?;
      ctx.provide_named("provider-only-named", Arc::new(999u64))?;
      Ok(())
    }),
  )
  .await;

  let child_ctx_slot = Slot::new();
  let child_ctx_cap = child_ctx_slot.clone();
  let child = mount(
    &root,
    sync_component("child", move |ctx| {
      assert_eq!(ctx.with_service::<SlotSvcA, _>(|s| s.0)?, 100);
      assert_eq!(ctx.with_service::<SlotSvcB, _>(|s| s.0)?, "from-provider");
      assert!(matches!(ctx.with_service_named::<u64, _>("provider-only-named", |v| *v), Err(CoreError::NotInjected(_))));
      child_ctx_cap.set(ctx);
      Ok(())
    })
    .with_inject(Inject::empty().require::<SlotSvcA>().require::<SlotSvcB>()),
  )
  .await;

  let stale_child_ctx = child_ctx_slot.take().unwrap();
  assert_eq!(stale_child_ctx.with_service::<SlotSvcB, _>(|s| s.0).unwrap(), "from-provider");
  child.dispose().await.unwrap();
  assert!(matches!(stale_child_ctx.service::<SlotSvcB>(), Err(CoreError::NotInjected(_))));
  assert!(matches!(stale_child_ctx.with_service::<SlotSvcB, _>(|s| s.0), Err(CoreError::NotInjected(_))));
  assert!(matches!(stale_child_ctx.with_service_named::<u64, _>("provider-only-named", |v| *v), Err(CoreError::NotInjected(_))));
  provider.dispose().await.unwrap();

  root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn isolated_lookup_ancestor_admission_inactive_context_and_mt_child_with_service() {
  define_service!(AdmSvc(u64), "adm-test-svc");

  let root = Context::new();
  let _d_root = root.provide(Arc::new(AdmSvc(1))).unwrap();
  let realm = RealmId::new();
  let iso = root.isolate::<AdmSvc>(Some(realm));
  let _d_iso = iso.provide(Arc::new(AdmSvc(99))).unwrap();

  // 1. Isolated lookup resolves realm-specific binding.
  assert_eq!(root.with_service::<AdmSvc, _>(|s| s.0).unwrap(), 1);
  assert_eq!(iso.with_service::<AdmSvc, _>(|s| s.0).unwrap(), 99);

  // 2. Ancestor-delegated admission: parent injects AdmSvc, child does not inject it directly.
  let parent = mount(&iso, noop_component("AdmParent").with_inject([AdmSvc::NAME])).await;
  let child = mount(&parent.ctx(), noop_component("AdmChild")).await;
  let child_ctx = child.ctx();
  assert_eq!(child_ctx.with_service::<AdmSvc, _>(|s| s.0).unwrap(), 99);

  // 3. Multi-thread concurrent child with_service() hits zero-refcount admission path safely.
  let barrier = Arc::new(std::sync::Barrier::new(4));
  let mut handles = Vec::new();
  for _ in 0..4 {
    let (ctx, b) = (child_ctx.clone(), Arc::clone(&barrier));
    handles.push(std::thread::spawn(move || {
      b.wait();
      for _ in 0..10_000 {
        assert_eq!(ctx.with_service::<AdmSvc, _>(|s| s.0).unwrap(), 99);
      }
    }));
  }
  for h in handles {
    h.join().unwrap();
  }

  // 4. Pending (inactive) fiber returns CoreError::InactiveContext for required injected service.
  define_service!(MissingDepSvc, "missing-dep-svc");
  let pending = root.use_component(noop_component("PendingFiber").with_inject([MissingDepSvc::NAME, AdmSvc::NAME])).unwrap();
  root.flush().await;
  assert_eq!(pending.state(), FiberState::Pending);
  assert!(matches!(pending.ctx().with_service::<AdmSvc, _>(|s| s.0), Err(CoreError::InactiveContext(_))));

  pending.dispose().await.unwrap();
  child.dispose().await.unwrap();
  parent.dispose().await.unwrap();
  root.fiber().dispose().await.unwrap();
}
