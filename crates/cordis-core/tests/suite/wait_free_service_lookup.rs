use std::error::Error;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use cordis_core::{AccessError, AccessErrorKind, Component, Context, EffectOutput, RealmId, Scoped, Service};

#[derive(Debug)]
struct BenchService {
  version: u64,
}

impl Service for BenchService {
  const NAME: &'static str = "bench-service";
  type Metadata = ();
}

#[derive(Debug)]
struct InnerSvc(&'static str);

impl Service for InnerSvc {
  const NAME: &'static str = "wf-inner";
  type Metadata = ();
}

#[derive(Debug)]
struct OuterSvc;

impl Service for OuterSvc {
  const NAME: &'static str = "wf-outer";
  type Metadata = ();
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

    let bytes = postcard::to_allocvec(&err).expect("serialize AccessError");
    let decoded: AccessError = postcard::from_bytes(&bytes).expect("deserialize AccessError");
    assert_eq!(decoded, err);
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
  let _d = root.provide(Arc::new(BenchService { version: 1 })).unwrap();

  // Same-context root lookup: def_site and caller delegate to use_site.
  let s = root.service::<BenchService>().unwrap();
  assert!(s.def_site().ptr_eq(&root));
  assert!(s.use_site().ptr_eq(&root));
  assert!(s.caller().ptr_eq(&root));
  assert_eq!(s.version, 1);

  let cloned = s.clone();
  assert!(cloned.def_site().ptr_eq(&root));
  assert!(cloned.caller().ptr_eq(&root));

  let extended = s.extend(Arc::new(42u32));
  assert_eq!(*extended, 42);
  assert!(extended.def_site().ptr_eq(&root));
  assert!(extended.caller().ptr_eq(&root));
  assert!(format!("{extended:?}").contains("Scoped"));

  // Distinct provider + consumer + shadow context.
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
        ctx.provide(Arc::new(BenchService { version: 1 }))?;
        Ok(EffectOutput::None)
      })
      .with_name("ConcurrentProvider"),
    )
    .unwrap();
  provider.await_active().await.unwrap();

  // Isolated realm with a distinct value that must never leak to root or child.
  let iso_ctx = root.isolate::<BenchService>(Some(RealmId::new()));
  let _iso_disp = iso_ctx.provide(Arc::new(BenchService { version: 999_999 })).unwrap();

  // Warm child fiber chain of depth 8.
  let mut leaf = root.clone();
  for depth in 0..8 {
    let mut comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("C{depth}"));
    if depth == 7 {
      comp = comp.with_inject([BenchService::NAME]);
    }
    let f = leaf.use_component(comp).unwrap();
    f.await_active().await.unwrap();
    leaf = f.ctx();
  }
  assert_eq!(leaf.service::<BenchService>().unwrap().version, 1);

  let stop = Arc::new(AtomicBool::new(false));
  let total_reads = Arc::new(AtomicUsize::new(0));
  let barrier = Arc::new(Barrier::new(9));

  let mut handles = Vec::with_capacity(8);
  for tid in 0..8usize {
    let r = root.clone();
    let l = leaf.clone();
    let iso = iso_ctx.clone();
    let stop_c = Arc::clone(&stop);
    let reads_c = Arc::clone(&total_reads);
    let bar = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
      bar.wait();
      let mut local = 0usize;
      while !stop_c.load(Ordering::Relaxed) {
        let target = if tid % 2 == 0 { &r } else { &l };
        match target.service::<BenchService>() {
          Ok(svc) => {
            assert!(svc.version >= 1 && svc.version <= 10_000, "unexpected version {} (isolation leak?)", svc.version);
          }
          Err(err) => {
            // Acceptable during dispose/re-provide transition; verify postcard roundtrip.
            assert!(matches!(err.kind, AccessErrorKind::NotProvided | AccessErrorKind::InactiveContext));
            if local.is_multiple_of(64) {
              let bytes = postcard::to_allocvec(&err).unwrap();
              let dec: AccessError = postcard::from_bytes(&bytes).unwrap();
              assert_eq!(dec, err);
            }
          }
        }
        if local.is_multiple_of(32) {
          let iso_svc = iso.service::<BenchService>().unwrap();
          assert_eq!(iso_svc.version, 999_999);
        }
        local += 1;
      }
      reads_c.fetch_add(local, Ordering::Relaxed);
    }));
  }

  barrier.wait();

  // Mutate via set_service while 8 threads read concurrently.
  let provider_ctx = provider.ctx();
  for v in 2..=200u64 {
    provider_ctx.set_service(Arc::new(BenchService { version: v })).unwrap();
  }

  // Dispose and re-provide while readers are active.
  provider.dispose().await.unwrap();
  let replacement = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(BenchService { version: 500 }))?;
        Ok(EffectOutput::None)
      })
      .with_name("ReplacementProvider"),
    )
    .unwrap();
  replacement.await_active().await.unwrap();

  // Let readers observe the replacement.
  for v in 501..=600u64 {
    replacement.ctx().set_service(Arc::new(BenchService { version: v })).unwrap();
  }

  stop.store(true, Ordering::Relaxed);
  for h in handles {
    h.join().unwrap();
  }

  assert!(total_reads.load(Ordering::Relaxed) > 0);
  assert_eq!(root.service::<BenchService>().unwrap().version, 600);
  assert_eq!(leaf.service::<BenchService>().unwrap().version, 600);
  assert_eq!(iso_ctx.service::<BenchService>().unwrap().version, 999_999);
}

#[derive(Debug)]
struct TypedTargetSvc {
  label: &'static str,
}

impl Service for TypedTargetSvc {
  const NAME: &'static str = "typed-target-svc";
  type Metadata = ();
}

#[tokio::test]
async fn named_service_registrations_do_not_hijack_typed_lookups() {
  let root = Context::new();

  // 1. provide_named("other", ...) must NEVER hijack typed lookups when canonical Service::NAME is absent.
  let other_disp = root.provide_named("other", Arc::new(TypedTargetSvc { label: "other-v1" })).unwrap();

  assert_eq!(root.service::<TypedTargetSvc>().unwrap_err().kind, AccessErrorKind::NotProvided);
  assert!(root.get_service::<TypedTargetSvc>().is_none());
  assert_eq!(root.service_named::<TypedTargetSvc>("other").unwrap().label, "other-v1");

  // 2. Registering canonical Service::NAME works alongside named registrations,
  //    and subsequent named mutations/disposals never overwrite or evict it.
  let canonical_disp = root.provide(Arc::new(TypedTargetSvc { label: "canonical-v1" })).unwrap();
  assert_eq!(root.service::<TypedTargetSvc>().unwrap().label, "canonical-v1");
  assert_eq!(root.get_service::<TypedTargetSvc>().unwrap().label, "canonical-v1");

  let other_extra_disp = root.provide_named("other-after", Arc::new(TypedTargetSvc { label: "after" })).unwrap();
  assert_eq!(root.service::<TypedTargetSvc>().unwrap().label, "canonical-v1");
  assert_eq!(root.get_service::<TypedTargetSvc>().unwrap().label, "canonical-v1");

  other_disp.dispose().await.unwrap();
  other_extra_disp.dispose().await.unwrap();
  assert_eq!(root.service::<TypedTargetSvc>().unwrap().label, "canonical-v1");

  // Updating canonical service via set_service must be visible to typed lookups.
  root.set_service(Arc::new(TypedTargetSvc { label: "canonical-v2" })).unwrap();
  assert_eq!(root.service::<TypedTargetSvc>().unwrap().label, "canonical-v2");
  assert_eq!(root.get_service::<TypedTargetSvc>().unwrap().label, "canonical-v2");

  canonical_disp.dispose().await.unwrap();
  assert!(root.get_service::<TypedTargetSvc>().is_none());
}

#[tokio::test]
async fn provide_named_with_canonical_service_name_remains_reachable_by_typed_lookup() {
  let root = Context::new();
  let disp = root.provide_named(TypedTargetSvc::NAME, Arc::new(TypedTargetSvc { label: "named-canonical-v1" })).unwrap();

  // Root typed lookups resolve via by_realm fallback.
  assert_eq!(root.service::<TypedTargetSvc>().unwrap().label, "named-canonical-v1");
  assert_eq!(root.get_service::<TypedTargetSvc>().unwrap().label, "named-canonical-v1");

  // Child consumer with inject resolves cleanly via O(1) in-place slot lookup.
  let consumer = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_inject([TypedTargetSvc::NAME])).unwrap();
  consumer.await_active().await.unwrap();
  let consumer_ctx = consumer.ctx();
  for _ in 0..8 {
    assert_eq!(consumer_ctx.service::<TypedTargetSvc>().unwrap().label, "named-canonical-v1");
  }

  // Updating via typed set_service updates the in-place slot cleanly.
  root.set_service(Arc::new(TypedTargetSvc { label: "named-canonical-v2" })).unwrap();
  assert_eq!(root.service::<TypedTargetSvc>().unwrap().label, "named-canonical-v2");
  for _ in 0..8 {
    assert_eq!(consumer_ctx.service::<TypedTargetSvc>().unwrap().label, "named-canonical-v2");
  }

  // Non-canonical alias registered alongside canonical named service must stay isolated.
  let alias_disp = root.provide_named("other-alias", Arc::new(TypedTargetSvc { label: "alias" })).unwrap();
  assert_eq!(consumer_ctx.service::<TypedTargetSvc>().unwrap().label, "named-canonical-v2");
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
        ctx.provide(Arc::new(BenchService { version: 1 }))?;
        Ok(EffectOutput::None)
      })
      .with_name("CacheProvider"),
    )
    .unwrap();
  provider.await_active().await.unwrap();

  // Parent injects BenchService; grandchild inherits admission without declaring its own inject.
  let parent = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_inject([BenchService::NAME])).unwrap();
  parent.await_active().await.unwrap();
  let child = parent.ctx().use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  child.await_active().await.unwrap();
  let child_ctx = child.ctx();

  // Warm the per-fiber lock-free cache with v1, then swap to v2 and warm again.
  for _ in 0..8 {
    assert_eq!(child_ctx.service::<BenchService>().unwrap().version, 1);
    assert_eq!(child_ctx.get_service::<BenchService>().unwrap().version, 1);
  }
  let v2 = Arc::new(BenchService { version: 2 });
  let v2_weak = Arc::downgrade(&v2);
  provider.ctx().set_service(v2).unwrap();
  for _ in 0..8 {
    assert_eq!(child_ctx.service::<BenchService>().unwrap().version, 2);
  }

  // Replacing v2 with v3 invalidates the cached value and drops v2 immediately.
  provider.ctx().set_service(Arc::new(BenchService { version: 3 })).unwrap();
  assert_eq!(v2_weak.strong_count(), 0, "per-fiber cache must not retain replaced Arc");
  assert_eq!(child_ctx.service::<BenchService>().unwrap().version, 3);

  // Isolated realm on the same context must not collide with the cached default-realm entry.
  let iso_ctx = child_ctx.isolate::<BenchService>(None);
  let iso_disp = iso_ctx.provide(Arc::new(BenchService { version: 77 })).unwrap();
  assert_eq!(iso_ctx.service::<BenchService>().unwrap().version, 77);
  assert_eq!(child_ctx.service::<BenchService>().unwrap().version, 3);
  iso_disp.dispose().await.unwrap();

  // Provider disposal invalidates the cache; re-providing restores access.
  provider.dispose().await.unwrap();
  parent.settle().await;
  assert_eq!(child_ctx.service::<BenchService>().unwrap_err().kind, AccessErrorKind::InactiveContext);

  let provider2 = root
    .use_component(Component::new(|ctx| {
      ctx.provide(Arc::new(BenchService { version: 3 }))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  provider2.await_active().await.unwrap();
  parent.await_active().await.unwrap();
  let child2 = parent.ctx().use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  child2.await_active().await.unwrap();
  assert_eq!(child2.ctx().service::<BenchService>().unwrap().version, 3);

  // Reloading child2 invalidates its cache cleanly.
  child2.restart().unwrap();
  child2.await_active().await.unwrap();
  assert_eq!(child2.ctx().service::<BenchService>().unwrap().version, 3);

  // Disposing parent cascades disposal to child2, invalidating its cache and clearing inherited admission.
  parent.dispose().await.unwrap();
  assert_eq!(child2.ctx().service::<BenchService>().unwrap_err().kind, AccessErrorKind::NotInjected);
}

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
async fn depth_64_isolated_and_non_root_cached_lifecycle_correctness() {
  let root = Context::new();
  let root_disp = root.provide(Arc::new(BenchService { version: 10 })).unwrap();

  // Build a depth-64 isolated context chain with distinct realms.
  let mut iso64 = root.clone();
  for i in 0..63u32 {
    iso64 = iso64.isolate_named(format!("iso-depth-{i}"), Some(RealmId::new()));
  }
  iso64 = iso64.isolate::<BenchService>(Some(RealmId::new()));
  let iso_v1 = Arc::new(BenchService { version: 64 });
  let iso_v1_weak = Arc::downgrade(&iso_v1);
  let iso_disp = iso64.provide(iso_v1).unwrap();

  // Root and depth-64 isolated lookups resolve independently via typed and named APIs.
  assert_eq!(root.service::<BenchService>().unwrap().version, 10);
  assert_eq!(root.get_service::<BenchService>().unwrap().version, 10);
  assert_eq!(root.service_named::<BenchService>(BenchService::NAME).unwrap().version, 10);
  assert_eq!(root.get_named::<BenchService>(BenchService::NAME).unwrap().version, 10);

  assert_eq!(iso64.service::<BenchService>().unwrap().version, 64);
  assert_eq!(iso64.get_service::<BenchService>().unwrap().version, 64);
  assert_eq!(iso64.service_named::<BenchService>(BenchService::NAME).unwrap().version, 64);
  assert_eq!(iso64.get_named::<BenchService>(BenchService::NAME).unwrap().version, 64);

  // Build an isolated non-root child chain (parent injects, grandchild inherits).
  let iso_parent = iso64.use_component(Component::new(|_| Ok(EffectOutput::None)).with_inject([BenchService::NAME])).unwrap();
  iso_parent.await_active().await.unwrap();
  let iso_child = iso_parent.ctx().use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  iso_child.await_active().await.unwrap();
  let iso_child_ctx = iso_child.ctx();

  // Warm the per-fiber cache on the isolated non-root child.
  for _ in 0..8 {
    assert_eq!(iso_child_ctx.service::<BenchService>().unwrap().version, 64);
    assert_eq!(iso_child_ctx.get_service::<BenchService>().unwrap().version, 64);
  }

  // Updating isolated service via set_service drops v1 immediately and updates both root and cached child.
  iso64.set_service(Arc::new(BenchService { version: 65 })).unwrap();
  assert_eq!(iso_v1_weak.strong_count(), 0, "replaced isolated service Arc must be dropped immediately");
  assert_eq!(root.service::<BenchService>().unwrap().version, 10);
  assert_eq!(iso64.service::<BenchService>().unwrap().version, 65);
  for _ in 0..8 {
    assert_eq!(iso_child_ctx.service::<BenchService>().unwrap().version, 65);
  }

  // Disposing isolated service invalidates isolated lookups while leaving shared root untouched.
  iso_disp.dispose().await.unwrap();
  iso_parent.settle().await;
  assert_eq!(root.service::<BenchService>().unwrap().version, 10);
  assert_eq!(iso64.service::<BenchService>().unwrap_err().kind, AccessErrorKind::NotProvided);
  assert!(iso64.get_service::<BenchService>().is_none());
  assert_eq!(iso_child_ctx.service::<BenchService>().unwrap_err().kind, AccessErrorKind::InactiveContext);

  // Re-providing in the depth-64 isolated realm via a provider fiber restores both isolated root and child lookups.
  let iso_provider = iso64
    .use_component(Component::new(|ctx| {
      ctx.provide(Arc::new(BenchService { version: 66 }))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  iso_provider.await_active().await.unwrap();
  iso_parent.await_active().await.unwrap();
  let iso_child2 = iso_parent.ctx().use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  iso_child2.await_active().await.unwrap();
  assert_eq!(iso64.service::<BenchService>().unwrap().version, 66);
  assert_eq!(iso_child2.ctx().service::<BenchService>().unwrap().version, 66);

  // Custom Service::check() is respected on root, get_service, and cached non-root paths.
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

  // Disposing parent fiber cascades and clears cached child admission cleanly.
  iso_parent.dispose().await.unwrap();
  assert_eq!(iso_child2.ctx().service::<BenchService>().unwrap_err().kind, AccessErrorKind::NotInjected);

  checked_child.dispose().await.unwrap();
  checked_disp.dispose().await.unwrap();
  iso_provider.dispose().await.unwrap();
  root_disp.dispose().await.unwrap();
}
