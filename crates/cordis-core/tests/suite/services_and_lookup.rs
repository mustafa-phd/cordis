use crate::common::{noop_component, postcard_roundtrip};
use crate::{define_event, define_service};
use cordis_core::{AccessError, AccessErrorKind, Component, Context, EffectOutput, EventOptions, FiberOptions, FiberSnapshot, FiberState, Inject, RealmId, Scoped, Service, SyncMode, locate};
use std::error::Error;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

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

  let iso1 = root.isolate::<SlotSvcA>(None);
  let iso2 = root.isolate::<SlotSvcA>(None);
  let r1 = iso1.realm_of(SlotSvcA::NAME).unwrap();
  let r2 = iso2.realm_of(SlotSvcA::NAME).unwrap();
  assert!(!r1.is_shared());
  assert!(!r2.is_shared());
  assert_ne!(r1, r2);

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

  let provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SlotSvcB("timer-like")))?;
        Ok(EffectOutput::None)
      })
      .with_name("ProviderFiber"),
    )
    .unwrap();
  provider.await_active().await.unwrap();

  let consumer = root.use_component(noop_component("ConsumerFiber").with_inject([SlotSvcB::NAME])).unwrap();
  consumer.await_active().await.unwrap();

  let scoped = consumer.ctx().service::<SlotSvcB>().unwrap();
  assert_eq!(scoped.0, "timer-like");
  assert!(scoped.def_site().ptr_eq(&provider.ctx()));
  assert!(scoped.use_site().ptr_eq(&consumer.ctx()));
  assert_eq!(scoped.def_site().fiber().id(), provider.id());
  assert_eq!(scoped.use_site().fiber().id(), consumer.id());

  let provider_sig = scoped.def_site().fiber().signal();
  let caller_sig = scoped.use_site().fiber().signal();
  assert!(!provider_sig.is_aborted());
  assert!(!caller_sig.is_aborted());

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
            assert!(s.0 >= 1);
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

  for i in 2..=120u64 {
    root.set_service(Arc::new(SlotSvcA(i))).unwrap();
    let iso = root.isolate::<SlotSvcA>(None);
    let d = iso.provide(Arc::new(SlotSvcA(10_000 + i))).unwrap();
    assert_eq!(iso.service::<SlotSvcA>().unwrap().0, 10_000 + i);
    d.dispose().await.unwrap();
  }

  stop.store(true, Ordering::Relaxed);
  for h in readers {
    h.join().unwrap();
  }

  assert!(reads.load(Ordering::Relaxed) > 0);
  assert_eq!(root.service::<SlotSvcA>().unwrap().0, 120);
  assert_eq!(*root.service_named::<u64>("concurrent-named").unwrap(), 10);
}

#[tokio::test]
async fn fiber_disposal_cleans_slots_watchers_and_wakes_contenders() {
  let root = Context::new();

  let p1 = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SlotSvcA(1)))?;
        Ok(EffectOutput::None)
      })
      .with_name("P1"),
    )
    .unwrap();
  p1.await_active().await.unwrap();

  let p2 = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SlotSvcA(2)))?;
        Ok(EffectOutput::None)
      })
      .with_name("P2"),
    )
    .unwrap();
  let _ = p2.settle().await;
  assert_eq!(p2.state(), FiberState::Failed);

  let watcher = root.use_component(noop_component("Watcher").with_inject([SlotSvcA::NAME])).unwrap();
  watcher.await_active().await.unwrap();
  assert_eq!(root.components().subscriber_bucket_count(), 1);

  p1.dispose().await.unwrap();
  p2.await_active().await.unwrap();
  root.flush().await;
  assert_eq!(root.service::<SlotSvcA>().unwrap().0, 2);
  assert_eq!(watcher.state(), FiberState::Active);

  watcher.dispose().await.unwrap();
  assert_eq!(root.components().subscriber_bucket_count(), 0);

  p2.dispose().await.unwrap();
  assert_eq!(root.service::<SlotSvcA>().unwrap_err().kind, AccessErrorKind::NotProvided);
}

// ---------------------------------------------------------------------------
// Wait-free service lookup, per-fiber cache & compact AccessError/Scoped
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

#[test]
fn access_error_and_result_scoped_sizes_are_compact() {
  assert_eq!(size_of::<AccessError>(), 8);
  assert_eq!(size_of::<Scoped<BenchService>>(), 32);
  assert_eq!(size_of::<Result<Scoped<BenchService>, AccessError>>(), 32);
}

#[test]
fn access_error_preserves_fields_display_error_and_postcard_roundtrip() {
  let cases = [
    AccessError::not_injected("svc.a"),
    AccessError::inactive_context("svc.b"),
    AccessError::not_provided("svc.c"),
    AccessError::cannot_set_without_provide("svc.d"),
    AccessError::cannot_set_in_multiple_fibers("svc.e"),
    AccessError::already_registered("svc.f", "OwnerFiber"),
    AccessError::type_mismatch("svc.g", "u64"),
  ];
  for err in cases {
    assert!(!err.service.is_empty());
    assert!(!err.message.is_empty());
    assert_eq!(err.to_string(), err.message);
    let dyn_err: &dyn Error = &err;
    assert_eq!(dyn_err.to_string(), err.message);

    let decoded = postcard_roundtrip(&err);
    assert_eq!(decoded.kind, err.kind);
    assert_eq!(decoded.service, err.service);
    assert_eq!(decoded.message, err.message);
  }

  let inner = AccessError::not_provided("svc.z").into_inner();
  assert_eq!(inner.kind, AccessErrorKind::NotProvided);
  assert_eq!(inner.service, "svc.z");
}

#[tokio::test]
async fn lean_scoped_preserves_def_site_use_site_caller_and_shadow() {
  let root = Context::new();
  let _d = root.provide(Arc::new(BenchService(1))).unwrap();

  let s = root.service::<BenchService>().unwrap();
  assert!(s.def_site().ptr_eq(&root));
  assert!(s.use_site().ptr_eq(&root));
  assert!(s.caller().ptr_eq(&root));
  assert_eq!(s.0, 1);

  let cloned = s.clone();
  assert!(cloned.def_site().ptr_eq(&root));
  assert!(cloned.caller().ptr_eq(&root));

  let extended = s.extend(Arc::new(42u32));
  assert_eq!(*extended, 42);
  assert!(extended.def_site().ptr_eq(&root));
  assert!(extended.caller().ptr_eq(&root));
  assert!(format!("{extended:?}").contains("Scoped"));

  let inner_fiber = root
    .use_component(Component::new(|ctx| {
      ctx.provide(Arc::new(InnerSvc("ok")))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  inner_fiber.await_active().await.unwrap();

  let outer_fiber = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(OuterSvc))?;
        Ok(EffectOutput::None)
      })
      .with_inject([InnerSvc::NAME]),
    )
    .unwrap();
  outer_fiber.await_active().await.unwrap();

  let outer = root.service::<OuterSvc>().unwrap();
  assert!(outer.def_site().ptr_eq(&outer_fiber.ctx()));
  assert!(outer.use_site().ptr_eq(&root));
  assert!(outer.caller().ptr_eq(&root));

  let inner_via_shadow = outer.shadow_ctx().service::<InnerSvc>().unwrap();
  assert_eq!(inner_via_shadow.0, "ok");
  assert!(inner_via_shadow.def_site().ptr_eq(&inner_fiber.ctx()));
  assert!(inner_via_shadow.use_site().ptr_eq(&outer_fiber.ctx()));
  assert!(inner_via_shadow.caller().ptr_eq(&outer_fiber.ctx()));
}

#[tokio::test]
async fn concurrent_multithreaded_lookup_and_mutation_with_isolation_and_child_cache() {
  let root = Context::new();
  let provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(BenchService(1)))?;
        Ok(EffectOutput::None)
      })
      .with_name("ConcurrentProvider"),
    )
    .unwrap();
  provider.await_active().await.unwrap();

  let iso_ctx = root.isolate::<BenchService>(Some(RealmId::new()));
  let _iso_disp = iso_ctx.provide(Arc::new(BenchService(999_999))).unwrap();

  let mut leaf = root.clone();
  for depth in 0..8 {
    let mut comp = noop_component(&format!("C{depth}"));
    if depth == 7 {
      comp = comp.with_inject([BenchService::NAME]);
    }
    let f = leaf.use_component(comp).unwrap();
    f.await_active().await.unwrap();
    leaf = f.ctx();
  }
  assert_eq!(leaf.service::<BenchService>().unwrap().0, 1);

  let stop = Arc::new(AtomicBool::new(false));
  let total_reads = Arc::new(AtomicUsize::new(0));
  let barrier = Arc::new(Barrier::new(9));

  let mut handles = Vec::with_capacity(8);
  for tid in 0..8usize {
    let (r, l, iso) = (root.clone(), leaf.clone(), iso_ctx.clone());
    let (stop_c, reads_c, bar) = (Arc::clone(&stop), Arc::clone(&total_reads), Arc::clone(&barrier));
    handles.push(thread::spawn(move || {
      bar.wait();
      let mut local = 0usize;
      while !stop_c.load(Ordering::Relaxed) {
        let target = if tid % 2 == 0 { &r } else { &l };
        match target.service::<BenchService>() {
          Ok(svc) => assert!(svc.0 >= 1 && svc.0 <= 10_000, "unexpected version {} (isolation leak?)", svc.0),
          Err(err) => {
            assert!(matches!(err.kind, AccessErrorKind::NotProvided | AccessErrorKind::InactiveContext));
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
      reads_c.fetch_add(local, Ordering::Relaxed);
    }));
  }

  barrier.wait();

  let provider_ctx = provider.ctx();
  for v in 2..=200u64 {
    provider_ctx.set_service(Arc::new(BenchService(v))).unwrap();
  }

  provider.dispose().await.unwrap();
  let replacement = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(BenchService(500)))?;
        Ok(EffectOutput::None)
      })
      .with_name("ReplacementProvider"),
    )
    .unwrap();
  replacement.await_active().await.unwrap();

  for v in 501..=600u64 {
    replacement.ctx().set_service(Arc::new(BenchService(v))).unwrap();
  }

  stop.store(true, Ordering::Relaxed);
  for h in handles {
    h.join().unwrap();
  }

  assert!(total_reads.load(Ordering::Relaxed) > 0);
  assert_eq!(root.service::<BenchService>().unwrap().0, 600);
  assert_eq!(leaf.service::<BenchService>().unwrap().0, 600);
  assert_eq!(iso_ctx.service::<BenchService>().unwrap().0, 999_999);
}

#[tokio::test]
async fn named_service_registrations_do_not_hijack_typed_lookups() {
  let root = Context::new();
  let other_disp = root.provide_named("other", Arc::new(TypedTargetSvc("other-v1"))).unwrap();

  assert_eq!(root.service::<TypedTargetSvc>().unwrap_err().kind, AccessErrorKind::NotProvided);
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

  let consumer = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_inject([TypedTargetSvc::NAME])).unwrap();
  consumer.await_active().await.unwrap();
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
  assert_eq!(root.service::<TypedTargetSvc>().unwrap_err().kind, AccessErrorKind::NotProvided);
  assert_eq!(consumer_ctx.service::<TypedTargetSvc>().unwrap_err().kind, AccessErrorKind::InactiveContext);
}

#[tokio::test]
async fn per_fiber_service_cache_invalidates_on_set_dispose_reprovide_isolate_and_reload() {
  let root = Context::new();
  let provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(BenchService(1)))?;
        Ok(EffectOutput::None)
      })
      .with_name("CacheProvider"),
    )
    .unwrap();
  provider.await_active().await.unwrap();

  let parent = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_inject([BenchService::NAME])).unwrap();
  parent.await_active().await.unwrap();
  let child = parent.ctx().use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  child.await_active().await.unwrap();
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
  assert_eq!(child_ctx.service::<BenchService>().unwrap_err().kind, AccessErrorKind::InactiveContext);

  let provider2 = root
    .use_component(Component::new(|ctx| {
      ctx.provide(Arc::new(BenchService(3)))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  provider2.await_active().await.unwrap();
  parent.await_active().await.unwrap();
  let child2 = parent.ctx().use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  child2.await_active().await.unwrap();
  assert_eq!(child2.ctx().service::<BenchService>().unwrap().0, 3);

  child2.restart().unwrap();
  child2.await_active().await.unwrap();
  assert_eq!(child2.ctx().service::<BenchService>().unwrap().0, 3);

  parent.dispose().await.unwrap();
  assert_eq!(child2.ctx().service::<BenchService>().unwrap_err().kind, AccessErrorKind::NotInjected);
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

  assert_eq!(root.service::<BenchService>().unwrap().0, 10);
  assert_eq!(root.get_service::<BenchService>().unwrap().0, 10);
  assert_eq!(root.service_named::<BenchService>(BenchService::NAME).unwrap().0, 10);
  assert_eq!(root.get_named::<BenchService>(BenchService::NAME).unwrap().0, 10);

  assert_eq!(iso64.service::<BenchService>().unwrap().0, 64);
  assert_eq!(iso64.get_service::<BenchService>().unwrap().0, 64);
  assert_eq!(iso64.service_named::<BenchService>(BenchService::NAME).unwrap().0, 64);
  assert_eq!(iso64.get_named::<BenchService>(BenchService::NAME).unwrap().0, 64);

  let iso_parent = iso64.use_component(Component::new(|_| Ok(EffectOutput::None)).with_inject([BenchService::NAME])).unwrap();
  iso_parent.await_active().await.unwrap();
  let iso_child = iso_parent.ctx().use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  iso_child.await_active().await.unwrap();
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
  assert_eq!(iso64.service::<BenchService>().unwrap_err().kind, AccessErrorKind::NotProvided);
  assert!(iso64.get_service::<BenchService>().is_none());
  assert_eq!(iso_child_ctx.service::<BenchService>().unwrap_err().kind, AccessErrorKind::InactiveContext);

  let iso_provider = iso64
    .use_component(Component::new(|ctx| {
      ctx.provide(Arc::new(BenchService(66)))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  iso_provider.await_active().await.unwrap();
  iso_parent.await_active().await.unwrap();
  let iso_child2 = iso_parent.ctx().use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  iso_child2.await_active().await.unwrap();
  assert_eq!(iso64.service::<BenchService>().unwrap().0, 66);
  assert_eq!(iso_child2.ctx().service::<BenchService>().unwrap().0, 66);

  let checked_disp = root.provide(Arc::new(CheckedSvc { version: 1, allow_root: false })).unwrap();
  assert_eq!(root.service::<CheckedSvc>().unwrap_err().kind, AccessErrorKind::NotProvided);
  assert!(root.get_service::<CheckedSvc>().is_none());
  let checked_child = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_inject([CheckedSvc::NAME])).unwrap();
  checked_child.await_active().await.unwrap();
  for _ in 0..4 {
    assert_eq!(checked_child.ctx().service::<CheckedSvc>().unwrap().version, 1);
  }
  root.set_service(Arc::new(CheckedSvc { version: 2, allow_root: true })).unwrap();
  assert_eq!(root.service::<CheckedSvc>().unwrap().version, 2);
  assert_eq!(checked_child.ctx().service::<CheckedSvc>().unwrap().version, 2);

  iso_parent.dispose().await.unwrap();
  assert_eq!(iso_child2.ctx().service::<BenchService>().unwrap_err().kind, AccessErrorKind::NotInjected);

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
  let provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(HotSvc(77)))?;
        ctx.provide_named("hot-named-svc", Arc::new(99u64))?;
        Ok(EffectOutput::None)
      })
      .with_name("HotProvider")
      .with_provide([HotSvc::NAME, "hot-named-svc"]),
    )
    .unwrap();
  provider.await_active().await.unwrap();

  let consumer = root.intercept::<HotSvc>(123).extend_with("hot-meta-key", 555u64).use_component(noop_component("HotConsumer").with_inject([HotSvc::NAME, "hot-named-svc"])).unwrap();
  consumer.await_active().await.unwrap();

  let consumer_ctx = consumer.ctx();
  let isolated_ctx = consumer_ctx.isolate::<HotSvc>(Some(RealmId::new()));
  let baseline_interned = root.services().interned_name_count();

  let known_typed = String::from(HotSvc::NAME);
  let known_named = String::from("hot-named-svc");
  let meta_key = String::from("hot-meta-key");

  for i in 0..10_000usize {
    assert_eq!(root.service::<HotSvc>().unwrap().0, 77);
    assert_eq!(root.get_service::<HotSvc>().unwrap().0, 77);
    assert_eq!(consumer_ctx.service::<HotSvc>().unwrap().0, 77);
    assert_eq!(*consumer_ctx.get_named::<u64>(known_named.as_str()).unwrap(), 99);
    assert_eq!(*consumer_ctx.service_named::<u64>(known_named.as_str()).unwrap(), 99);
    assert!(locate(&consumer_ctx, known_typed.as_str()).is_some());
    assert_eq!(root.realm_of(known_typed.as_str()), Some(RealmId::SHARED));
    assert_ne!(isolated_ctx.realm_of(known_typed.as_str()), Some(RealmId::SHARED));
    assert_eq!(*consumer_ctx.meta::<u64>(meta_key.as_str()).unwrap(), 555);
    assert_eq!(consumer_ctx.service::<HotSvc>().unwrap().resolve_intercept(), 123);

    let unknown = if i % 2 == 0 { "unknown-service-alpha" } else { "unknown-service-beta" };
    assert!(root.get_named::<u64>(unknown).is_none());
    assert!(locate(&consumer_ctx, unknown).is_none());
    assert_eq!(root.realm_of(unknown), Some(RealmId::SHARED));
  }

  assert_eq!(root.services().interned_name_count(), baseline_interned, "hot lookups must not intern or grow NameInterner on known or unknown names");

  consumer.dispose().await.unwrap();
  provider.dispose().await.unwrap();
  assert_eq!(consumer.state(), FiberState::Disposed);
  assert_eq!(provider.state(), FiberState::Disposed);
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
  let provider_fiber = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(TargetService("v1".to_owned())))?;
        Ok(EffectOutput::None)
      })
      .with_name("TargetProvider"),
    )
    .unwrap();
  provider_fiber.await_active().await.unwrap();

  let mut leaf = root.clone();
  for depth in 0..32 {
    let mut comp = noop_component(&format!("Depth{depth}"));
    if depth == 31 {
      comp = comp.with_inject([TargetService::NAME]);
    }
    let fiber = leaf.use_component(comp).unwrap();
    fiber.await_active().await.unwrap();
    leaf = fiber.ctx();
  }

  let first = leaf.service::<TargetService>().unwrap();
  assert_eq!(first.0, "v1");

  for i in 0..16u32 {
    let name = format!("unrelated-{i}");
    let comp = Component::new(move |ctx| {
      ctx.provide_named(name.clone(), Arc::new(i))?;
      Ok(EffectOutput::None)
    });
    root.use_component(comp).unwrap().await_active().await.unwrap();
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
  root
    .use_component(Component::new(|ctx| {
      ctx.provide(Arc::new(SiblingService(42)))?;
      Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();

  let isolated = root.isolate::<SiblingService>(None);
  assert_eq!(root.service::<SiblingService>().unwrap().0, 42);
  assert!(isolated.service::<SiblingService>().is_err());
  assert!(isolated.services().get::<SiblingService>().is_none());
}

#[tokio::test]
async fn typed_bail_returns_non_zst_output_with_order_and_once() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  let o1 = Arc::clone(&order);
  root
    .on::<RichBailEvent, _>(
      move |v| {
        o1.lock().unwrap().push("append-none");
        Ok((*v == 99).then(|| "matched-99".to_owned()))
      },
      EventOptions::default(),
    )
    .unwrap();

  let o2 = Arc::clone(&order);
  root
    .on::<RichBailEvent, _>(
      move |v| {
        o2.lock().unwrap().push("prepend-hit");
        Ok((*v == 7).then(|| format!("hit-{v}")))
      },
      EventOptions::prepend(),
    )
    .unwrap();

  let o3 = Arc::clone(&order);
  root
    .events()
    .once::<RichBailEvent, _>(
      move |v| {
        o3.lock().unwrap().push("once-fallback");
        Ok(Some(format!("once-{v}")))
      },
      EventOptions::default(),
    )
    .unwrap();

  assert_eq!(root.events().bail::<RichBailEvent, _>(&7).unwrap().as_deref(), Some("hit-7"));
  assert_eq!(*order.lock().unwrap(), vec!["prepend-hit"]);

  order.lock().unwrap().clear();
  assert_eq!(root.events().bail::<RichBailEvent, _>(&1).unwrap().as_deref(), Some("once-1"));
  assert_eq!(*order.lock().unwrap(), vec!["prepend-hit", "append-none", "once-fallback"]);

  order.lock().unwrap().clear();
  assert_eq!(root.events().bail::<RichBailEvent, _>(&1).unwrap(), None);
  assert_eq!(*order.lock().unwrap(), vec!["prepend-hit", "append-none"]);
}

#[tokio::test(start_paused = true)]
async fn shared_root_deadline_coordinator_preempts_later_deadline() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();

  let hung = |name: &'static str| {
    Component::with_config_async::<(), _>(|_, _| {
      Box::pin(async {
        futures_util::future::pending::<()>().await;
        Ok(EffectOutput::None)
      })
    })
    .with_name(name)
  };

  let slow_fiber = root.use_component_with(hung("SlowHung"), Arc::new(()), FiberOptions { apply_timeout: Some(Duration::from_millis(500)), dispose_timeout: Some(Duration::from_millis(50)) }).unwrap();
  tokio::task::yield_now().await;

  let started = tokio::time::Instant::now();
  let fast_fiber = root.use_component_with(hung("FastHung"), Arc::new(()), FiberOptions { apply_timeout: Some(Duration::from_millis(30)), dispose_timeout: Some(Duration::from_millis(50)) }).unwrap();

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

  let count = Arc::new(AtomicUsize::new(0));
  let c1 = Arc::clone(&count);
  let d1 = ctx
    .on::<SyncPingEvent, _>(
      move |v| {
        c1.fetch_add(*v as usize, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  ctx.emit::<SyncPingEvent>(&2).unwrap();
  assert_eq!(count.load(Ordering::SeqCst), 2);

  d1.dispose_sync().unwrap();
  d1.dispose_sync().unwrap();

  ctx.emit::<SyncPingEvent>(&4).unwrap();
  assert_eq!(count.load(Ordering::SeqCst), 2);

  let c2 = Arc::clone(&count);
  ctx
    .events()
    .once::<SyncPingEvent, _>(
      move |v| {
        c2.fetch_add(*v as usize, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  ctx.emit::<SyncPingEvent>(&10).unwrap();
  assert_eq!(count.load(Ordering::SeqCst), 12);
  ctx.emit::<SyncPingEvent>(&10).unwrap();
  assert_eq!(count.load(Ordering::SeqCst), 12);

  let c3 = Arc::clone(&count);
  let d2 = ctx
    .on::<SyncPingEvent, _>(
      move |v| {
        c3.fetch_add(*v as usize, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  ctx.emit::<SyncPingEvent>(&3).unwrap();
  assert_eq!(count.load(Ordering::SeqCst), 15);
  d2.dispose_sync().unwrap();
}

#[test]
fn hook_bucket_single_slot_fast_path_and_invalidation_on_register_and_dispose() {
  let ctx = Context::new();
  let sum = Arc::new(AtomicUsize::new(0));

  let s1 = Arc::clone(&sum);
  let d1 = ctx
    .on::<SyncPingEvent, _>(
      move |v| {
        s1.fetch_add(*v as usize, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  ctx.emit::<SyncPingEvent>(&1).unwrap();
  ctx.emit::<SyncPingEvent>(&2).unwrap();
  assert_eq!(sum.load(Ordering::SeqCst), 3);

  let s2 = Arc::clone(&sum);
  let d2 = ctx
    .on::<SyncPingEvent, _>(
      move |v| {
        s2.fetch_add((*v as usize) * 10, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  ctx.emit::<SyncPingEvent>(&1).unwrap();
  assert_eq!(sum.load(Ordering::SeqCst), 14);

  d1.dispose_sync().unwrap();
  ctx.emit::<SyncPingEvent>(&2).unwrap();
  assert_eq!(sum.load(Ordering::SeqCst), 34);

  d2.dispose_sync().unwrap();
  ctx.emit::<SyncPingEvent>(&5).unwrap();
  assert_eq!(sum.load(Ordering::SeqCst), 34);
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

  let iso = ctx.isolate::<TargetService>(None);
  let iso_realm = iso.realm_of(TargetService::NAME).unwrap();
  assert!(!iso_realm.is_shared());
  assert_ne!(iso_realm, RealmId::SHARED);
}

#[tokio::test]
async fn lock_free_fiber_state_rejects_operations_after_disposal() {
  let root = Context::new();
  let fiber = root.use_component(noop_component("TempChild")).unwrap();
  fiber.await_active().await.unwrap();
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
  assert!(inject.contains("core"));
  assert!(inject.contains("req_named"));
  assert!(inject.contains("req_meta"));
  assert!(inject.contains("telemetry"));
  assert!(inject.contains("opt_named"));
  assert!(!inject.contains("missing"));
  assert_eq!(inject.names(), vec!["core", "opt_named", "req_meta", "req_named", "telemetry"]);
}

#[tokio::test]
async fn optional_dependency_activates_immediately_when_absent() {
  let root = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
  let seen_clone = Arc::clone(&seen);

  let comp = Component::new(move |ctx| {
    let opt = ctx.get_service::<TelemetrySvc>();
    assert!(opt.is_none());
    assert_eq!(ctx.service::<TelemetrySvc>().expect_err("strict service() must fail when optional service is absent").kind, AccessErrorKind::NotProvided);
    assert!(locate(&ctx, TelemetrySvc::NAME).expect("optional inject must be located").fiber.is_some());
    seen_clone.lock().unwrap().push(opt.map(|s| s.label.clone()));
    Ok(EffectOutput::None)
  })
  .with_name("consumer")
  .with_inject(Inject::empty().optional::<TelemetrySvc>());

  let fiber = root.use_component(comp).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
  assert_eq!(*seen.lock().unwrap(), vec![None]);
}

#[tokio::test]
async fn optional_provider_register_swap_and_unload_trigger_reactive_reload_with_intercept_metadata() {
  let root = Context::new();
  let intercepted = root.intercept::<TelemetrySvc>(TelemetryMeta { tag: "outer".to_owned(), priority: 2 });

  let runs = Arc::new(AtomicUsize::new(0));
  let observed = Arc::new(Mutex::new(Vec::<Option<(String, TelemetryMeta)>>::new()));
  let (runs_clone, observed_clone) = (Arc::clone(&runs), Arc::clone(&observed));

  let consumer = Component::new(move |ctx| {
    runs_clone.fetch_add(1, Ordering::SeqCst);
    let entry = ctx.get_service::<TelemetrySvc>().map(|scoped| (scoped.label.clone(), scoped.resolve_intercept_with_caller(&ctx, Some(&ctx))));
    observed_clone.lock().unwrap().push(entry);
    Ok(EffectOutput::None)
  })
  .with_name("consumer")
  .with_inject(Inject::empty().optional::<TelemetrySvc>());

  let consumer_fiber = intercepted.use_component(consumer).unwrap();
  consumer_fiber.await_active().await.unwrap();
  assert_eq!(runs.load(Ordering::SeqCst), 1);
  assert_eq!(*observed.lock().unwrap(), vec![None]);

  let make_provider = |name: &'static str, label: &'static str| {
    Component::new(move |ctx| {
      ctx.provide(Arc::new(TelemetrySvc { label: label.to_owned() }))?;
      Ok(EffectOutput::None)
    })
    .with_name(name)
    .with_provide(["telemetry"])
  };

  let provider_v1 = make_provider("telemetry-v1", "v1");
  let p1_fiber = root.use_component(provider_v1.clone()).unwrap();
  p1_fiber.await_active().await.unwrap();
  consumer_fiber.await_active().await.unwrap();
  assert_eq!(runs.load(Ordering::SeqCst), 2);
  assert_eq!(observed.lock().unwrap().last().cloned().unwrap(), Some(("v1".to_owned(), TelemetryMeta { tag: "outer".to_owned(), priority: 2 })));

  root.components().replace(&provider_v1, make_provider("telemetry-v2", "v2"));
  root.flush().await;
  p1_fiber.await_active().await.unwrap();
  consumer_fiber.await_active().await.unwrap();
  assert_eq!(observed.lock().unwrap().last().cloned().unwrap(), Some(("v2".to_owned(), TelemetryMeta { tag: "outer".to_owned(), priority: 2 })));
  assert!(runs.load(Ordering::SeqCst) >= 3);

  p1_fiber.dispose().await.unwrap();
  root.flush().await;
  consumer_fiber.await_active().await.unwrap();
  assert_eq!(consumer_fiber.state(), FiberState::Active);
  assert_eq!(observed.lock().unwrap().last().cloned().unwrap(), None);
}

#[tokio::test]
async fn undeclared_service_is_rejected_while_optional_inject_resolves_when_present() {
  let root = Context::new();
  root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(TelemetrySvc { label: "live".to_owned() }))?;
        ctx.provide(Arc::new(UndeclaredSvc))?;
        Ok(EffectOutput::None)
      })
      .with_name("sibling-provider")
      .with_provide(["telemetry", "undeclared"]),
    )
    .unwrap()
    .await_active()
    .await
    .unwrap();

  let comp = Component::new(|ctx| {
    assert_eq!(ctx.service::<UndeclaredSvc>().expect_err("undeclared service must fail").kind, AccessErrorKind::NotInjected);
    assert_eq!(ctx.service::<TelemetrySvc>()?.label, "live");
    Ok(EffectOutput::None)
  })
  .with_name("checked-consumer")
  .with_inject(Inject::empty().optional::<TelemetrySvc>());

  let fiber = root.use_component(comp).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
}

#[tokio::test]
async fn optional_inject_is_excluded_from_pending_blockers_and_reloads_when_provided() {
  let root = Context::new();
  let comp = Component::new(|ctx| {
    assert_eq!(ctx.service::<CoreSvc>()?.0, "c1");
    let _opt = ctx.get_service::<TelemetrySvc>();
    Ok(EffectOutput::None)
  })
  .with_name("mixed-consumer")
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
  let iso_realm = RealmId::new();
  let iso_ctx = root.isolate::<TargetService>(Some(iso_realm));

  let provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(TargetService("r0".to_owned())))?;
        Ok(EffectOutput::None)
      })
      .with_name("WaitFreeProvider"),
    )
    .unwrap();
  provider.await_active().await.unwrap();
  let provider_ctx = provider.ctx();
  let _iso_disp = iso_ctx.provide(Arc::new(TargetService("i0".to_owned()))).unwrap();
  let _named_disp = root.provide_named("wait-free-named", Arc::new(42u64)).unwrap();

  let child_fiber = root.use_component(noop_component("WaitFreeChild").with_inject([TargetService::NAME])).unwrap();
  child_fiber.await_active().await.unwrap();
  let child_ctx = child_fiber.ctx();
  assert_eq!(child_ctx.service::<TargetService>().unwrap().0, "r0");

  let bar = Arc::new(std::sync::Barrier::new(5));
  let mut threads = Vec::new();
  for t in 0..4usize {
    let (r, c, iso, b) = (root.clone(), child_ctx.clone(), iso_ctx.clone(), Arc::clone(&bar));
    threads.push(std::thread::spawn(move || {
      b.wait();
      for i in 0..500usize {
        let rv = r.service::<TargetService>().unwrap();
        assert!(rv.0.starts_with('r'));
        let cv = c.service::<TargetService>().unwrap();
        assert!(cv.0.starts_with('r'));
        let iv = iso.get_service::<TargetService>().unwrap();
        assert_eq!(iv.0, "i0");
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
    threads.push(std::thread::spawn(move || {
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
  assert_eq!(child_ctx.service::<TargetService>().expect_err("disposed child fiber must not return stale cached hit").kind, AccessErrorKind::NotInjected);

  provider.dispose().await.unwrap();
  assert_eq!(root.service::<TargetService>().expect_err("disposed provider service must fail").kind, AccessErrorKind::NotProvided);
  assert_eq!(iso_ctx.service::<TargetService>().unwrap().0, "i0");
}

// ---------------------------------------------------------------------------
// Zero-clone borrowed service lookup closures
// ---------------------------------------------------------------------------

#[tokio::test]
async fn borrowed_service_lookups_avoid_arc_clone_and_preserve_errors_isolation_and_checks() {
  let root = Context::new();
  let svc_arc = Arc::new(BenchService(123));
  let _d_svc = root.provide(Arc::clone(&svc_arc)).unwrap();
  let named_arc = Arc::new(456u64);
  let _d_named = root.provide_named("borrowed-named", Arc::clone(&named_arc)).unwrap();

  // Zero Arc::clone proof on root typed and named borrowed paths.
  let baseline_svc_count = Arc::strong_count(&svc_arc);
  let baseline_named_count = Arc::strong_count(&named_arc);
  let v = root
    .with_service::<BenchService, _>(|s| {
      assert_eq!(Arc::strong_count(&svc_arc), baseline_svc_count, "with_service must not clone service Arc");
      s.0
    })
    .unwrap();
  assert_eq!(v, 123);
  assert_eq!(
    root.try_with_service::<BenchService, _>(|s| {
      assert_eq!(Arc::strong_count(&svc_arc), baseline_svc_count);
      s.0
    }),
    Some(123)
  );
  assert_eq!(
    root
      .with_service_named::<u64, _>("borrowed-named", |n| {
        assert_eq!(Arc::strong_count(&named_arc), baseline_named_count, "with_service_named must not clone named Arc");
        *n
      })
      .unwrap(),
    456
  );
  assert_eq!(
    root.try_with_named::<u64, _>("borrowed-named", |n| {
      assert_eq!(Arc::strong_count(&named_arc), baseline_named_count);
      *n
    }),
    Some(456)
  );

  // ServiceRegistry borrowed methods match Context methods.
  let reg = root.services();
  assert_eq!(reg.with_service::<BenchService, _>(|s| s.0).unwrap(), 123);
  assert_eq!(reg.try_with_service::<BenchService, _>(|s| s.0), Some(123));
  assert_eq!(reg.with_service_named::<u64, _>("borrowed-named", |n| *n).unwrap(), 456);
  assert_eq!(reg.try_with_named::<u64, _>("borrowed-named", |n| *n), Some(456));

  // Type mismatch and NotProvided errors.
  assert_eq!(root.with_service_named::<String, _>("borrowed-named", |s| s.len()).unwrap_err().kind, AccessErrorKind::TypeMismatch);
  assert!(root.try_with_named::<String, _>("borrowed-named", |s| s.len()).is_none());
  assert_eq!(root.with_service::<OuterSvc, _>(|_| ()).unwrap_err().kind, AccessErrorKind::NotProvided);
  assert!(root.try_with_service::<OuterSvc, _>(|_| ()).is_none());
  assert_eq!(root.with_service_named::<u64, _>("no-such-svc", |n| *n).unwrap_err().kind, AccessErrorKind::NotProvided);

  // Service::check rejection returns None / NotProvided without cloning.
  let checked_arc = Arc::new(CheckedSvc { version: 9, allow_root: false });
  let _d_chk = root.provide(Arc::clone(&checked_arc)).unwrap();
  assert_eq!(root.with_service::<CheckedSvc, _>(|s| s.version).unwrap_err().kind, AccessErrorKind::NotProvided);
  assert!(root.try_with_service::<CheckedSvc, _>(|s| s.version).is_none());
  assert_eq!(root.service::<CheckedSvc>().unwrap_err().kind, AccessErrorKind::NotProvided);

  // Isolation realms and non-root admission / NotInjected / InactiveContext.
  let iso = root.isolate::<BenchService>(None);
  let _d_iso = iso.provide(Arc::new(BenchService(999))).unwrap();
  assert_eq!(iso.with_service::<BenchService, _>(|s| s.0).unwrap(), 999);
  assert_eq!(root.with_service::<BenchService, _>(|s| s.0).unwrap(), 123);

  let sibling_provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SlotSvcB("sibling-only")))?;
        ctx.provide_named("sibling-named", Arc::new(789u64))?;
        Ok(EffectOutput::None)
      })
      .with_name("SiblingProviderBorrowed"),
    )
    .unwrap();
  sibling_provider.await_active().await.unwrap();

  let uninjected = root.use_component(noop_component("UninjectedBorrowed")).unwrap();
  uninjected.await_active().await.unwrap();
  assert_eq!(uninjected.ctx().with_service::<SlotSvcB, _>(|s| s.0).unwrap_err().kind, AccessErrorKind::NotInjected);
  assert_eq!(uninjected.ctx().with_service_named::<u64, _>("sibling-named", |n| *n).unwrap_err().kind, AccessErrorKind::NotInjected);

  let injected = root.use_component(noop_component("InjectedBorrowed").with_inject([BenchService::NAME, CheckedSvc::NAME, SlotSvcB::NAME, "sibling-named"])).unwrap();
  injected.await_active().await.unwrap();
  let ic = injected.ctx();
  // First call populates per-fiber cache; second call hits cached fast path with zero Arc::clone.
  assert_eq!(ic.with_service::<BenchService, _>(|s| s.0).unwrap(), 123);
  assert_eq!(
    ic.with_service::<BenchService, _>(|s| {
      assert_eq!(Arc::strong_count(&svc_arc), baseline_svc_count, "cached non-root with_service must not clone service Arc");
      s.0
    })
    .unwrap(),
    123
  );
  assert_eq!(ic.with_service::<CheckedSvc, _>(|s| s.version).unwrap(), 9);
  assert_eq!(ic.with_service::<SlotSvcB, _>(|s| s.0).unwrap(), "sibling-only");
  assert_eq!(ic.with_service_named::<u64, _>("sibling-named", |n| *n).unwrap(), 789);

  // InactiveContext for pending fiber.
  let pending = root.use_component(noop_component("PendingBorrowed").with_inject([OuterSvc::NAME])).unwrap();
  root.flush().await;
  assert_eq!(pending.state(), FiberState::Pending);
  assert_eq!(pending.ctx().with_service::<OuterSvc, _>(|_| ()).unwrap_err().kind, AccessErrorKind::InactiveContext);

  // Bound-dependency fallback during unloading when provider slot is already removed.
  let bound_seen = Arc::new(AtomicUsize::new(0));
  let bound_seen_c = Arc::clone(&bound_seen);
  let provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(InnerSvc("bound-ok")))?;
        Ok(EffectOutput::None)
      })
      .with_name("BoundProvider"),
    )
    .unwrap();
  provider.await_active().await.unwrap();
  let consumer = root
    .use_component(
      Component::new(move |ctx| {
        let ctx_c = ctx.clone();
        let seen = Arc::clone(&bound_seen_c);
        ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              let label = ctx_c.with_service::<InnerSvc, _>(|s| s.0).unwrap();
              assert_eq!(label, "bound-ok");
              seen.fetch_add(1, Ordering::SeqCst);
              Ok(())
            }))
          },
          Some("read-bound-on-unload"),
        )?;
        Ok(EffectOutput::None)
      })
      .with_name("BoundConsumer")
      .with_inject([InnerSvc::NAME]),
    )
    .unwrap();
  consumer.await_active().await.unwrap();
  provider.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(bound_seen.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn concurrent_multithreaded_borrowed_lookups_with_isolation_and_child_cache() {
  let root = Context::new();
  let _d_root = root.provide(Arc::new(BenchService(7))).unwrap();
  let iso = root.isolate::<BenchService>(Some(RealmId::new()));
  let _d_iso = iso.provide(Arc::new(BenchService(77))).unwrap();
  let _d_named = root.provide_named("mt-borrowed-named", Arc::new(99u64)).unwrap();

  let child = root.use_component(noop_component("MtBorrowedChild").with_inject([BenchService::NAME])).unwrap();
  child.await_active().await.unwrap();
  let child_ctx = child.ctx();
  assert_eq!(child_ctx.with_service::<BenchService, _>(|s| s.0).unwrap(), 7);

  let bar = Arc::new(Barrier::new(4));
  let mut handles = Vec::new();
  for _ in 0..4 {
    let (r, i, c, b) = (root.clone(), iso.clone(), child_ctx.clone(), Arc::clone(&bar));
    handles.push(thread::spawn(move || {
      b.wait();
      for _ in 0..5_000 {
        assert_eq!(r.with_service::<BenchService, _>(|s| s.0).unwrap(), 7);
        assert_eq!(i.with_service::<BenchService, _>(|s| s.0).unwrap(), 77);
        assert_eq!(c.with_service::<BenchService, _>(|s| s.0).unwrap(), 7);
        assert_eq!(r.try_with_named::<u64, _>("mt-borrowed-named", |n| *n), Some(99));
      }
    }));
  }
  for h in handles {
    h.join().unwrap();
  }
}

#[tokio::test]
async fn deep_tree_named_admission_cache_isolation_prefix_and_invalidation() {
  let root = Context::new();
  let provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("db", Arc::new(10u64))?;
        ctx.provide_named("db.pool", Arc::new(20u64))?;
        ctx.provide_named("metrics", Arc::new(30u64))?;
        Ok(EffectOutput::None)
      })
      .with_name("SiblingProvider"),
    )
    .unwrap();
  provider.await_active().await.unwrap();

  let top = root.use_component(noop_component("TopAdmitter").with_inject(Inject::from_names(["db"]).optional_name("metrics"))).unwrap();
  top.await_active().await.unwrap();

  let mut cur_ctx = top.ctx();
  let mut fibers = vec![top.clone()];
  for i in 0..96 {
    let child = cur_ctx.use_component(noop_component(&format!("DeepNode{i}"))).unwrap();
    child.await_active().await.unwrap();
    cur_ctx = child.ctx();
    fibers.push(child);
  }
  let leaf_ctx = cur_ctx;

  // Cold and warm locate() / service_named() / with_service_named() including prefix injection ("db" -> "db.pool").
  for _ in 0..4 {
    let loc_db = locate(&leaf_ctx, "db").expect("db must be located");
    assert_eq!(loc_db.fiber.as_ref().unwrap().id(), top.id());
    assert!(!loc_db.optional);
    let loc_pool = locate(&leaf_ctx, "db.pool").expect("db.pool must be located via prefix");
    assert_eq!(loc_pool.fiber.as_ref().unwrap().id(), top.id());
    assert!(!loc_pool.optional);
    let loc_metrics = locate(&leaf_ctx, "metrics").expect("optional metrics must be located");
    assert_eq!(loc_metrics.fiber.as_ref().unwrap().id(), top.id());
    assert!(loc_metrics.optional);

    assert_eq!(*leaf_ctx.service_named::<u64>("db").unwrap(), 10);
    assert_eq!(*leaf_ctx.service_named::<u64>("db.pool").unwrap(), 20);
    assert_eq!(leaf_ctx.with_service_named::<u64, _>("db.pool", |v| *v).unwrap(), 20);
    assert_eq!(*leaf_ctx.service_named::<u64>("metrics").unwrap(), 30);
  }

  // Unknown names must not be interned even when prefix-admitted or uninjected.
  let interned_before = root.services().interned_name_count();
  assert!(locate(&leaf_ctx, "db.unknown_child_service").is_some());
  assert!(locate(&leaf_ctx, "totally.unknown.service").is_none());
  assert_eq!(leaf_ctx.service_named::<u64>("totally.unknown.service").unwrap_err().kind, AccessErrorKind::NotInjected);
  assert_eq!(root.services().interned_name_count(), interned_before);

  // Isolation version boundaries must not be bypassed by warm named admission cache.
  let iso_realm = RealmId::new();
  let iso_leaf = leaf_ctx.isolate_named("db.pool", Some(iso_realm));
  assert!(locate(&iso_leaf, "db.pool").is_none());
  assert_eq!(iso_leaf.service_named::<u64>("db.pool").unwrap_err().kind, AccessErrorKind::NotInjected);

  // Providing in the isolated realm admits and caches independently for that isolation version.
  let d_iso = iso_leaf.provide_named("db.pool", Arc::new(999u64)).unwrap();
  for _ in 0..3 {
    let loc_iso = locate(&iso_leaf, "db.pool").expect("own isolated provision must locate");
    assert_eq!(loc_iso.fiber.as_ref().unwrap().id(), fibers.last().unwrap().id());
    assert_eq!(*iso_leaf.service_named::<u64>("db.pool").unwrap(), 999);
    assert_eq!(*leaf_ctx.service_named::<u64>("db.pool").unwrap(), 20);
  }

  // Removing the isolated provision bumps admission_epoch and invalidates the cache.
  d_iso.dispose().await.unwrap();
  assert!(locate(&iso_leaf, "db.pool").is_none());
  assert_eq!(iso_leaf.service_named::<u64>("db.pool").unwrap_err().kind, AccessErrorKind::NotInjected);
  assert_eq!(*leaf_ctx.service_named::<u64>("db.pool").unwrap(), 20);

  // Disposing the admitting ancestor invalidates cached lookups on the leaf.
  top.dispose().await.unwrap();
  root.flush().await;
  assert!(locate(&leaf_ctx, "db.pool").is_none());
  assert_eq!(leaf_ctx.service_named::<u64>("db.pool").unwrap_err().kind, AccessErrorKind::NotInjected);
}

#[tokio::test]
async fn multi_provision_validation_order_undeclared_and_refcount_cleanup() {
  let root = Context::new();

  // 1. Multi-provision component (P = 256) activates cleanly and passes O(P) post-apply validation.
  let declared_all: Vec<String> = (0..256).map(|i| format!("bulk-svc-{i:03}")).collect();
  let declared_for_cb = declared_all.clone();
  let bulk = root
    .use_component(
      Component::new(move |ctx| {
        for (i, name) in declared_for_cb.iter().enumerate() {
          ctx.provide_named(name.clone(), Arc::new(i as u64))?;
        }
        Ok(EffectOutput::None)
      })
      .with_name("BulkProvider")
      .with_provide(declared_all.clone()),
    )
    .unwrap();
  bulk.await_active().await.unwrap();
  assert_eq!(*bulk.ctx().service_named::<u64>("bulk-svc-000").unwrap(), 0);
  assert_eq!(*bulk.ctx().service_named::<u64>("bulk-svc-255").unwrap(), 255);

  // 2. Missing declared provisions preserve exact error message and declaration order.
  let declared_subset: Vec<String> = (0..64).map(|i| format!("ord-svc-{i:03}")).collect();
  let missing_set = [3usize, 17, 42];
  let declared_for_missing = declared_subset.clone();
  let failing = root
    .use_component(
      Component::new(move |ctx| {
        for (i, name) in declared_for_missing.iter().enumerate() {
          if !missing_set.contains(&i) {
            ctx.provide_named(name.clone(), Arc::new(i as u64))?;
          }
        }
        Ok(EffectOutput::None)
      })
      .with_name("MissingOrder")
      .with_provide(declared_subset),
    )
    .unwrap();
  let err = failing.await_active().await.unwrap_err();
  assert_eq!(err.to_string(), "component `MissingOrder` did not provide declared service(s): ord-svc-003, ord-svc-017, ord-svc-042 (at MissingOrder)");

  // 3. Undeclared provision is rejected in O(1) via ComponentRuntime::provide_set.
  let undeclared = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("undeclared-c", Arc::new(1u64))?;
        Ok(EffectOutput::None)
      })
      .with_name("StrictProvider")
      .with_provide(["allowed-a", "allowed-b"]),
    )
    .unwrap();
  let err = undeclared.await_active().await.unwrap_err();
  assert_eq!(err.to_string(), "component `StrictProvider` attempted to provide undeclared service `undeclared-c` (at StrictProvider)");

  // 4. Reference-counted secondary provision indexes stay consistent across multi-realm provide & remove.
  let multi_realm = root.use_component(noop_component("MultiRealmHolder")).unwrap();
  multi_realm.await_active().await.unwrap();
  let shared_ctx = multi_realm.ctx();
  let iso_ctx = shared_ctx.isolate_named("dual-svc", Some(RealmId::new()));
  let d_shared = shared_ctx.provide_named("dual-svc", Arc::new(1u64)).unwrap();
  let d_iso = iso_ctx.provide_named("dual-svc", Arc::new(2u64)).unwrap();
  assert_eq!(*shared_ctx.service_named::<u64>("dual-svc").unwrap(), 1);
  assert_eq!(*iso_ctx.service_named::<u64>("dual-svc").unwrap(), 2);

  d_shared.dispose().await.unwrap();
  assert!(locate(&shared_ctx, "dual-svc").is_none());
  assert_eq!(*iso_ctx.service_named::<u64>("dual-svc").unwrap(), 2);

  d_iso.dispose().await.unwrap();
  assert!(locate(&iso_ctx, "dual-svc").is_none());

  bulk.dispose().await.unwrap();
  multi_realm.dispose().await.unwrap();
}

#[tokio::test]
async fn deep_tree_dispose_during_active_apply_uses_ancestry_correctly() {
  let root = Context::new();
  let sibling = root.use_component(noop_component("UnrelatedSibling")).unwrap();
  sibling.await_active().await.unwrap();

  let top = root.use_component(noop_component("DeepRoot")).unwrap();
  top.await_active().await.unwrap();
  let mut cur_ctx = top.ctx();
  for i in 0..96 {
    let child = cur_ctx.use_component(noop_component(&format!("Chain{i}"))).unwrap();
    child.await_active().await.unwrap();
    cur_ctx = child.ctx();
  }

  // Trigger disposal of both an ancestor (`top`) and an unrelated sibling (`sibling`) from inside a deep descendant's apply.
  let top_c = top.clone();
  let sibling_c = sibling.clone();
  let apply_done = Arc::new(AtomicBool::new(false));
  let apply_done_c = Arc::clone(&apply_done);
  let leaf = cur_ctx
    .use_component(
      Component::with_config_async::<(), _>(move |_ctx, _| {
        let top_c = top_c.clone();
        let sibling_c = sibling_c.clone();
        let apply_done_c = Arc::clone(&apply_done_c);
        Box::pin(async move {
          // Sibling is NOT an ancestor of leaf -> disposes and settles inline without deadlock.
          sibling_c.dispose().await?;
          assert_eq!(sibling_c.state(), FiberState::Disposed);
          // Ancestor IS an ancestor of leaf -> marks disposed without deadlocking on wait_disposed().
          top_c.dispose().await?;
          apply_done_c.store(true, Ordering::SeqCst);
          Ok(EffectOutput::None)
        })
      })
      .with_name("DeepLeafDisposer"),
    )
    .unwrap();

  root.flush().await;
  assert!(apply_done.load(Ordering::SeqCst));
  assert_eq!(sibling.state(), FiberState::Disposed);
  assert_eq!(top.state(), FiberState::Disposed);
  assert_eq!(leaf.state(), FiberState::Disposed);
}

#[tokio::test]
async fn bound_dependency_index_fallback_and_cleanup_consistency() {
  let root = Context::new();
  let prov_a = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("dep-a", Arc::new(111u64))?;
        Ok(EffectOutput::None)
      })
      .with_name("ProvA"),
    )
    .unwrap();
  prov_a.await_active().await.unwrap();

  let prov_b = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("dep-b", Arc::new(222u64))?;
        Ok(EffectOutput::None)
      })
      .with_name("ProvB"),
    )
    .unwrap();
  prov_b.await_active().await.unwrap();

  let unload_reads = Arc::new(AtomicUsize::new(0));
  let unload_reads_c = Arc::clone(&unload_reads);
  let consumer = root
    .use_component(
      Component::new(move |ctx| {
        let ctx_c = ctx.clone();
        let reads = Arc::clone(&unload_reads_c);
        ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              // During unload after ProvA's slot is unregistered, bound_dependency must still resolve dep-a via dependencies_by_key.
              assert_eq!(*ctx_c.service_named::<u64>("dep-a").unwrap(), 111);
              assert_eq!(ctx_c.with_service_named::<u64, _>("dep-a", |v| *v).unwrap(), 111);
              reads.fetch_add(1, Ordering::SeqCst);
              Ok(())
            }))
          },
          Some("bound-dep-check"),
        )?;
        Ok(EffectOutput::None)
      })
      .with_name("BoundNamedConsumer")
      .with_inject(Inject::from_names(["dep-a"]).optional_name("dep-b")),
    )
    .unwrap();
  consumer.await_active().await.unwrap();
  let consumer_ctx = consumer.ctx();
  assert_eq!(*consumer_ctx.service_named::<u64>("dep-a").unwrap(), 111);
  assert_eq!(*consumer_ctx.service_named::<u64>("dep-b").unwrap(), 222);

  // Disposing ProvA triggers consumer unload where bound_dependency serves dep-a, then cleans up dependencies_by_key.
  prov_a.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(unload_reads.load(Ordering::SeqCst), 1);
  assert_eq!(consumer.state(), FiberState::Pending);
  assert_eq!(consumer_ctx.service_named::<u64>("dep-a").unwrap_err().kind, AccessErrorKind::InactiveContext);

  prov_b.dispose().await.unwrap();
  consumer.dispose().await.unwrap();
}

#[tokio::test]
async fn set_named_inserts_when_absent_emits_service_event_and_cleans_up_on_disposal() {
  use cordis_core::{CoreErrorKind, ServiceChangePayload, ServiceEvent};

  let root = Context::new();
  let events = Arc::new(Mutex::new(Vec::<ServiceChangePayload>::new()));
  let events_c = Arc::clone(&events);
  let _sub = root
    .on::<ServiceEvent, _>(
      move |payload| {
        events_c.lock().unwrap().push(payload.clone());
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
  assert_eq!(*events.lock().unwrap(), vec![ServiceChangePayload { name: "fresh-named".into(), realm: RealmId::SHARED }]);

  root.services().set_named("fresh-named", Arc::new(20u64)).unwrap();
  assert_eq!(v1_weak.strong_count(), 0, "replaced named Arc must drop immediately");
  assert_eq!(*root.service_named::<u64>("fresh-named").unwrap(), 20);
  assert_eq!(events.lock().unwrap().len(), 2);

  // Non-root fiber insert via set_named cleans up on disposal and rejects cross-fiber set_named.
  let owner = root
    .use_component(
      Component::new(|ctx| {
        ctx.set_named("fiber-named", Arc::new("v1"))?;
        Ok(EffectOutput::None)
      })
      .with_name("NamedOwner"),
    )
    .unwrap();
  owner.await_active().await.unwrap();
  assert_eq!(*root.service_named::<&'static str>("fiber-named").unwrap(), "v1");

  let err = root.set_named("fiber-named", Arc::new("hijack")).unwrap_err();
  assert!(matches!(err.kind(), CoreErrorKind::Access(a) if a.kind == AccessErrorKind::CannotSetInMultipleFibers));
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

  let event_count = Arc::new(AtomicUsize::new(0));
  let event_count_c = Arc::clone(&event_count);
  let _sub = root
    .on::<ServiceEvent, _>(
      move |payload| {
        if payload.name == "atomic-named" {
          event_count_c.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let reads = Arc::new(AtomicUsize::new(0));
  let barrier = Arc::new(Barrier::new(5));

  let mut handles = Vec::with_capacity(4);
  for _ in 0..4usize {
    let ctx = root.clone();
    let stop_c = Arc::clone(&stop);
    let reads_c = Arc::clone(&reads);
    let bar = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
      bar.wait();
      let mut local = 0usize;
      while !stop_c.load(Ordering::Relaxed) {
        let v = ctx.get_named::<u64>("atomic-named").expect("atomic-named must never be missing during set_named swap");
        assert!((1..=500).contains(&*v), "unexpected value {}", *v);
        let s = ctx.service_named::<u64>("atomic-named").expect("service_named must never fail during set_named swap");
        assert!((1..=500).contains(&*s), "unexpected value {}", *s);
        local += 1;
      }
      reads_c.fetch_add(local, Ordering::Relaxed);
    }));
  }

  barrier.wait();
  for v in 2..=500u64 {
    root.set_named("atomic-named", Arc::new(v)).unwrap();
  }

  stop.store(true, Ordering::Relaxed);
  for h in handles {
    h.join().unwrap();
  }

  assert!(reads.load(Ordering::Relaxed) > 0);
  assert_eq!(*root.service_named::<u64>("atomic-named").unwrap(), 500);
  assert_eq!(event_count.load(Ordering::Relaxed), 499);
}

#[tokio::test]
async fn set_named_concurrent_first_insert_retries_already_registered_deterministically() {
  use cordis_core::CoreErrorKind;

  // Same-fiber concurrent first-insert: racers hit AlreadyRegistered in provide_inner and retry via set_inner.
  let root = Context::new();
  for round in 0..32usize {
    let name = format!("race-same-fiber-{round}");
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::with_capacity(4);
    for tid in 0..4u64 {
      let ctx = root.clone();
      let svc_name = name.clone();
      let bar = Arc::clone(&barrier);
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
  let f1 = root.use_component(noop_component("RaceFiber1")).unwrap();
  let f2 = root.use_component(noop_component("RaceFiber2")).unwrap();
  f1.await_active().await.unwrap();
  f2.await_active().await.unwrap();

  for round in 0..32usize {
    let name = format!("race-cross-fiber-{round}");
    let barrier = Arc::new(Barrier::new(2));
    let c1 = f1.ctx();
    let c2 = f2.ctx();
    let n1 = name.clone();
    let n2 = name.clone();
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);

    let h1 = thread::spawn(move || {
      b1.wait();
      c1.set_named(n1, Arc::new(100u64))
    });
    let h2 = thread::spawn(move || {
      b2.wait();
      c2.set_named(n2, Arc::new(200u64))
    });

    let r1 = h1.join().unwrap();
    let r2 = h2.join().unwrap();
    match (r1, r2) {
      (Ok(()), Err(err)) => {
        assert!(matches!(err.kind(), CoreErrorKind::Access(a) if a.kind == AccessErrorKind::CannotSetInMultipleFibers), "expected CannotSetInMultipleFibers, got {err}");
        assert_eq!(*root.service_named::<u64>(&name).unwrap(), 100);
      }
      (Err(err), Ok(())) => {
        assert!(matches!(err.kind(), CoreErrorKind::Access(a) if a.kind == AccessErrorKind::CannotSetInMultipleFibers), "expected CannotSetInMultipleFibers, got {err}");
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
  use cordis_core::CoreErrorKind;

  let root = Context::new();

  // 1. Disposed fiber rejection (both absent and previously owned service names).
  let fiber = root
    .use_component(
      Component::new(|ctx| {
        ctx.set_named("owned-before-dispose", Arc::new(7u64))?;
        Ok(EffectOutput::None)
      })
      .with_name("DisposableSetter"),
    )
    .unwrap();
  fiber.await_active().await.unwrap();
  let stale_ctx = fiber.ctx();
  assert_eq!(*root.service_named::<u64>("owned-before-dispose").unwrap(), 7);

  fiber.dispose().await.unwrap();
  assert!(root.get_named::<u64>("owned-before-dispose").is_none());

  let err_absent = stale_ctx.set_named("never-registered", Arc::new(1u64)).unwrap_err();
  assert!(matches!(err_absent.kind(), CoreErrorKind::Access(a) if a.kind == AccessErrorKind::InactiveContext), "expected InactiveContext, got {err_absent}");
  assert!(root.get_named::<u64>("never-registered").is_none());

  let err_prev = stale_ctx.set_named("owned-before-dispose", Arc::new(8u64)).unwrap_err();
  assert!(matches!(err_prev.kind(), CoreErrorKind::Access(a) if a.kind == AccessErrorKind::InactiveContext), "expected InactiveContext, got {err_prev}");
  assert!(root.get_named::<u64>("owned-before-dispose").is_none());

  // 2. Missing with_provide denial on fallback provide_inner path.
  let restricted = root
    .use_component(
      Component::new(|ctx| {
        let err_in_setup = ctx.set_named("undeclared-named", Arc::new(9u64)).unwrap_err();
        assert!(matches!(err_in_setup.kind(), CoreErrorKind::Custom(msg) if msg.contains("undeclared-named")), "expected undeclared provide denial, got {err_in_setup}");
        ctx.set_named("declared-named", Arc::new(11u64))?;
        Ok(EffectOutput::None)
      })
      .with_name("RestrictedProvider")
      .with_provide(["declared-named"]),
    )
    .unwrap();
  restricted.await_active().await.unwrap();

  let err_undeclared = restricted.ctx().set_named("undeclared-named", Arc::new(10u64)).unwrap_err();
  assert!(matches!(err_undeclared.kind(), CoreErrorKind::Custom(msg) if msg.contains("undeclared-named")), "expected undeclared provide denial, got {err_undeclared}");
  assert!(root.get_named::<u64>("undeclared-named").is_none());

  assert_eq!(*root.service_named::<u64>("declared-named").unwrap(), 11);
  restricted.ctx().set_named("declared-named", Arc::new(12u64)).unwrap();
  assert_eq!(*root.service_named::<u64>("declared-named").unwrap(), 12);
  restricted.dispose().await.unwrap();
  assert!(root.get_named::<u64>("declared-named").is_none());

  // 3. Distinct RealmId isolation for insert and update via set_named.
  let r1 = RealmId::new();
  let r2 = RealmId::new();
  let iso1 = root.isolate_named("realm-named", Some(r1));
  let iso2 = root.isolate_named("realm-named", Some(r2));

  root.set_named("realm-named", Arc::new(1u64)).unwrap();
  iso1.set_named("realm-named", Arc::new(10u64)).unwrap();
  iso2.set_named("realm-named", Arc::new(20u64)).unwrap();

  assert_eq!(*root.service_named::<u64>("realm-named").unwrap(), 1);
  assert_eq!(*iso1.service_named::<u64>("realm-named").unwrap(), 10);
  assert_eq!(*iso2.service_named::<u64>("realm-named").unwrap(), 20);

  iso1.set_named("realm-named", Arc::new(11u64)).unwrap();
  assert_eq!(*root.service_named::<u64>("realm-named").unwrap(), 1);
  assert_eq!(*iso1.service_named::<u64>("realm-named").unwrap(), 11);
  assert_eq!(*iso2.service_named::<u64>("realm-named").unwrap(), 20);

  root.fiber().dispose().await.unwrap();
}
