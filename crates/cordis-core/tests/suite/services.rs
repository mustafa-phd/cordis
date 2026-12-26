use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::{CallableService, Context, CoreError, Inject, RealmId, Service};

struct Db {
  url: String,
}
impl Service for Db {
  const NAME: &'static str = "db";
  type Metadata = String;
}

struct Calc {
  factor: i32,
}
impl Service for Calc {
  const NAME: &'static str = "calc";
  type Metadata = i32;
}
impl CallableService for Calc {
  type Input = i32;
  type Output = i32;
  fn invoke(&self, _scoped: &cordis_core::Scoped<Self>, input: i32) -> i32 {
    input * self.factor
  }
}

#[tokio::test]
async fn provide_lookup_scoped_callable_and_intercept_resolution() {
  let root = Context::new();
  assert!(root.get_service::<Db>().is_none());
  assert_eq!(root.service::<Db>().unwrap_err(), CoreError::NotProvided("db".into()));

  let d_db = root.provide(Arc::new(Db { url: "pg://main".into() })).unwrap();
  assert_eq!(root.with_service::<Db, _>(|db| db.url.clone()).unwrap(), "pg://main");
  assert_eq!(root.service::<Db>().unwrap().url, "pg://main");

  // Named service API.
  let d_named = root.provide_named("custom.num", Arc::new(42_u32)).unwrap();
  assert_eq!(*root.get_named::<u32>("custom.num").unwrap(), 42);
  assert_eq!(root.with_service_named::<u32, _>("custom.num", |n| *n + 1).unwrap(), 43);

  // Scoped::extend preserves def/use sites and CallableService::call dispatches with caller.
  let _d_calc = root.provide(Arc::new(Calc { factor: 3 })).unwrap();
  let child = root.intercept::<Calc>(10);
  let scoped = child.service::<Calc>().unwrap();
  assert_eq!(scoped.call(7), 21);
  assert_eq!(scoped.resolve_intercept(), 10);
  assert!(scoped.caller().ptr_eq(&child));
  let derived = scoped.extend(Arc::new("derived"));
  assert_eq!(*derived.into_inner(), "derived");

  // Batch intercept & metadata lookup.
  let batched = root.intercept_named_batch([("db", Arc::new("ro".to_owned()) as Arc<dyn std::any::Any + Send + Sync>)]);
  assert_eq!(batched.service::<Db>().unwrap().resolve_intercept(), "ro");

  // Disposing provider removes service.
  d_db.dispose().await.unwrap();
  d_named.dispose().await.unwrap();
  assert!(root.get_service::<Db>().is_none());
  assert!(root.get_named::<u32>("custom.num").is_none());
}

#[tokio::test]
async fn realm_isolation_service_filter_and_contender_lifecycle() {
  let root = Context::new();
  let r1 = RealmId::new();
  let r2 = RealmId::new();
  assert!(RealmId::SHARED.is_shared());
  assert!(!r1.is_shared());
  assert_ne!(r1.raw(), r2.raw());

  let c1 = root.isolate::<Db>(Some(r1));
  let c2 = root.isolate_named_batch([("db", Some(r2))]);
  assert_eq!(c1.realm_id("db"), r1);
  assert_eq!(c2.realm_id("db"), r2);

  let _d_shared = root.provide(Arc::new(Db { url: "shared".into() })).unwrap();
  let d_r1 = c1.provide(Arc::new(Db { url: "r1".into() })).unwrap();
  let _d_r2 = c2.provide(Arc::new(Db { url: "r2".into() })).unwrap();

  assert_eq!(root.service::<Db>().unwrap().url, "shared");
  assert_eq!(c1.service::<Db>().unwrap().url, "r1");
  assert_eq!(c2.service::<Db>().unwrap().url, "r2");

  // Service::filter checks realm compatibility.
  let db_inst = root.service::<Db>().unwrap();
  assert!(db_inst.filter(&root, &root));
  assert!(!db_inst.filter(&c1, &c2));

  // Contender lifecycle: second provider on same realm fails initially, then succeeds after first disposes.
  let changes = Arc::new(Mutex::new(Vec::<(String, RealmId)>::new()));
  let ch = changes.clone();
  let _d_watch = root
    .on_service(move |p| {
      ch.lock().unwrap().push((p.name.clone(), p.realm));
      Ok(())
    })
    .unwrap();

  let dup = c1.provide(Arc::new(Db { url: "r1-second".into() }));
  assert!(matches!(dup, Err(CoreError::AlreadyRegistered { ref service, .. }) if service == "db"), "unexpected duplicate provide result: {dup:?}");

  // set_service replaces existing provider in place.
  c1.set_service(Arc::new(Db { url: "r1-updated".into() })).unwrap();
  assert_eq!(c1.service::<Db>().unwrap().url, "r1-updated");
  assert_eq!(changes.lock().unwrap().as_slice(), &[("db".to_owned(), r1)]);

  // Disposing first provider on r1 releases the slot so the second provider succeeds and transitions are recorded.
  d_r1.dispose().await.unwrap();
  assert!(c1.get_service::<Db>().is_none());
  assert_eq!(changes.lock().unwrap().len(), 2);

  let d_r1_second = c1.provide(Arc::new(Db { url: "r1-second".into() })).unwrap();
  assert_eq!(c1.service::<Db>().unwrap().url, "r1-second");
  assert_eq!(changes.lock().unwrap().as_slice(), &[("db".to_owned(), r1), ("db".to_owned(), r1), ("db".to_owned(), r1)]);
  d_r1_second.dispose().await.unwrap();
}

#[test]
fn persistent_context_sharding_deep_derivation_and_inject_builder() {
  let root = Context::new();
  let mut ctx = root.clone();
  for i in 0..64_u32 {
    ctx = ctx.extend_with(format!("k{i}"), i);
  }
  assert_eq!(ctx.meta::<u32>("k0").as_deref(), Some(&0));
  assert_eq!(ctx.meta::<u32>("k63").as_deref(), Some(&63));
  assert!(root.meta::<u32>("k0").is_none());

  // Inject builder API.
  let inj = Inject::empty().require::<Db>().optional::<Calc>().with_name("extra").optional_name("opt_extra").with_named_meta("meta_dep", 99_u32);
  assert!(inj.contains("db"));
  assert!(inj.contains("calc"));
  assert!(inj.contains("extra"));
  assert!(inj.contains("opt_extra"));
  assert!(inj.contains("meta_dep"));
  assert_eq!(inj.names().len(), 5);
}

#[tokio::test]
async fn inject_waits_for_required_service_and_restarts_on_provider_dispose() {
  let root = Context::new();
  let runs = Arc::new(AtomicUsize::new(0));
  let disposals = Arc::new(AtomicUsize::new(0));

  let r = runs.clone();
  let d = disposals.clone();
  let fiber = root
    .inject(Inject::empty().require::<Db>(), move |ctx| {
      let _db = ctx.service::<Db>()?;
      r.fetch_add(1, Ordering::SeqCst);
      let d2 = d.clone();
      Ok(cordis_core::EffectOutput::sync(move || {
        d2.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }))
    })
    .unwrap();

  root.flush().await;
  assert_eq!(runs.load(Ordering::SeqCst), 0);

  let prov = root.provide(Arc::new(Db { url: "v1".into() })).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(runs.load(Ordering::SeqCst), 1);

  // Disposing provider triggers dependent disposal and returns fiber to Pending.
  prov.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(disposals.load(Ordering::SeqCst), 1);

  // Providing again reactivates the fiber.
  let prov2 = root.provide(Arc::new(Db { url: "v2".into() })).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(runs.load(Ordering::SeqCst), 2);

  fiber.dispose().await.unwrap();
  prov2.dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn service_set_named_and_dispose_roundtrip() -> Result<(), CoreError> {
  let root = Context::new();
  let d = root.provide_named("tmp", Arc::new(1_i32))?;
  root.set_named("tmp", Arc::new(2_i32))?;
  assert_eq!(*root.service_named::<i32>("tmp")?, 2);
  d.dispose().await?;
  assert!(root.get_named::<i32>("tmp").is_none());
  Ok(())
}

#[tokio::test]
async fn bulk_service_lifecycle_and_concurrent_child_lookup_under_writes() -> Result<(), CoreError> {
  let root = Context::new();
  let names: Vec<String> = (0..1_024_usize).map(|i| format!("bulk.svc.{i}")).collect();
  let mut disposables = Vec::with_capacity(names.len());
  for (i, name) in names.iter().enumerate() {
    disposables.push(root.provide_named(name.clone(), Arc::new(i))?);
  }
  for (i, name) in names.iter().enumerate() {
    root.set_named(name.clone(), Arc::new(i + 10_000))?;
  }
  assert_eq!(*root.service_named::<usize>("bulk.svc.0")?, 10_000);
  assert_eq!(*root.service_named::<usize>("bulk.svc.511")?, 10_511);
  assert_eq!(*root.service_named::<usize>("bulk.svc.1023")?, 11_023);
  for d in disposables {
    d.dispose().await?;
  }
  assert!(root.get_named::<usize>("bulk.svc.0").is_none());
  assert!(root.get_named::<usize>("bulk.svc.1023").is_none());

  let d_db = root.provide(Arc::new(Db { url: "v1".into() }))?;
  let child_slot = Arc::new(Mutex::new(None::<Context>));
  let cs = Arc::clone(&child_slot);
  let fiber = root.inject(Inject::empty().require::<Db>(), move |ctx| {
    *cs.lock().unwrap() = Some(ctx.clone());
    Ok(cordis_core::EffectOutput::None)
  })?;
  fiber.await_active().await?;
  let child = child_slot.lock().unwrap().clone().expect("child ctx");
  assert_eq!(child.with_service::<Db, _>(|db| db.url.clone())?, "v1");

  let barrier = Arc::new(std::sync::Barrier::new(6));
  std::thread::scope(|s| {
    for _ in 0..4 {
      let c = child.clone();
      let b = Arc::clone(&barrier);
      s.spawn(move || {
        b.wait();
        for _ in 0..2_000 {
          assert!(c.with_service::<Db, _>(|db| db.url == "v1").unwrap());
          assert_eq!(c.service::<Db>().unwrap().url, "v1");
        }
      });
    }
    for w in 0..2_usize {
      let r = root.clone();
      let b = Arc::clone(&barrier);
      s.spawn(move || {
        let local_rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        b.wait();
        for i in 0..256_usize {
          let key = format!("unrelated.{w}.{}", i % 16);
          let d = r.provide_named(key.clone(), Arc::new(i)).unwrap();
          r.set_named(key, Arc::new(i + 1)).unwrap();
          local_rt.block_on(d.dispose()).unwrap();
        }
      });
    }
  });

  // Target service update must invalidate the cached shard entry immediately.
  root.set_service(Arc::new(Db { url: "v2".into() }))?;
  assert_eq!(child.with_service::<Db, _>(|db| db.url.clone())?, "v2");
  assert_eq!(child.service::<Db>()?.url, "v2");

  fiber.dispose().await?;
  d_db.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn fiber_adm_cache_inline_to_map_transition_and_512_eviction() -> Result<(), CoreError> {
  let root = Context::new();
  let fiber = root.use_component(cordis_core::Component::new(|_| Ok(cordis_core::EffectOutput::None)))?;
  fiber.await_active().await?;
  let fctx = fiber.ctx();

  // Provide 520 isolated realms on the child fiber so all lookups share one cache epoch on the same fiber:
  // 1..=8 populate Inline, 9 promotes Inline -> Map, 513 triggers 512-entry cap eviction and repopulation.
  let mut contexts = Vec::with_capacity(520);
  let mut disposables = Vec::with_capacity(520);
  for i in 0..520usize {
    let c = fctx.isolate::<Db>(Some(RealmId::new()));
    disposables.push(c.provide(Arc::new(Db { url: format!("db-{i}") }))?);
    contexts.push(c);
  }

  for (i, c) in contexts.iter().enumerate() {
    assert_eq!(c.service::<Db>()?.url, format!("db-{i}"));
  }
  // Second pass verifies cached hits and post-eviction repopulation across all 520 entries.
  for (i, c) in contexts.iter().enumerate() {
    assert_eq!(c.with_service::<Db, _>(|db| db.url.clone())?, format!("db-{i}"));
  }

  drop(disposables);
  fiber.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn sharded_isolated_lookups_contended_conflicts_and_striped_invalidation() -> Result<(), CoreError> {
  let root = Context::new();
  let d_db = root.provide(Arc::new(Db { url: "shared".into() }))?;

  // Depth-64 isolated context resolves typed service in its own shard without colliding with shared realm.
  let mut iso64 = root.clone();
  for i in 0..63u32 {
    iso64 = iso64.isolate_named(format!("iso-shard-{i}"), Some(RealmId::new()));
  }
  iso64 = iso64.isolate::<Db>(Some(RealmId::new()));
  let d_iso = iso64.provide(Arc::new(Db { url: "iso-64".into() }))?;
  assert_eq!(root.service::<Db>()?.url, "shared");
  assert_eq!(iso64.service::<Db>()?.url, "iso-64");
  assert_eq!(iso64.with_service::<Db, _>(|db| db.url.clone())?, "iso-64");
  d_iso.dispose().await?;
  assert!(matches!(iso64.service::<Db>(), Err(CoreError::NotProvided(_))));

  // Targeted contender pruning: many contended services across shards; disposing one wakes only its contender.
  let d_err = root.on_error(|_| Ok(()))?;
  let mut owner_disps = Vec::new();
  let mut contender_fibers = Vec::new();
  for i in 0..64usize {
    let key = format!("contend.svc.{i}");
    owner_disps.push(root.provide_named(key.clone(), Arc::new(i))?);
    let k = key.clone();
    let f = root.use_component(cordis_core::Component::new(move |ctx| {
      ctx.provide_named(k.clone(), Arc::new(i + 100))?;
      Ok(cordis_core::EffectOutput::None)
    }))?;
    assert!(matches!(f.await_active().await, Err(CoreError::AlreadyRegistered { .. })));
    contender_fibers.push(f);
  }
  owner_disps.remove(17).dispose().await?;
  contender_fibers[17].await_active().await?;
  assert_eq!(*root.service_named::<usize>("contend.svc.17")?, 117);
  for f in contender_fibers {
    f.dispose().await?;
  }
  for d in owner_disps {
    d.dispose().await?;
  }
  d_err.dispose_sync()?;

  // Striped + structural admission invalidation: sibling fiber provides Db so child_fiber relies on inject.
  d_db.dispose().await?;
  let provider_fiber = root.use_component(cordis_core::Component::new(|ctx| {
    ctx.provide(Arc::new(Db { url: "sibling".into() }))?;
    Ok(cordis_core::EffectOutput::None)
  }))?;
  provider_fiber.await_active().await?;

  let comp_v1 = cordis_core::Component::new(|_| Ok(cordis_core::EffectOutput::None)).with_inject(Inject::of::<Db>());
  let child_fiber = root.use_component(comp_v1.clone())?;
  child_fiber.await_active().await?;
  let stale_ctx = child_fiber.ctx();
  assert_eq!(stale_ctx.with_service::<Db, _>(|db| db.url.clone())?, "sibling");

  // Unrelated service churn must not break child's cached Db lookup.
  let d_other = root.provide_named("unrelated.stripe.svc", Arc::new(1u32))?;
  assert_eq!(stale_ctx.with_service::<Db, _>(|db| db.url.clone())?, "sibling");
  d_other.dispose().await?;
  assert_eq!(stale_ctx.with_service::<Db, _>(|db| db.url.clone())?, "sibling");

  // Structural replace removing Db from inject invalidates admission cache immediately.
  let comp_v2 = cordis_core::Component::new(|_| Ok(cordis_core::EffectOutput::None));
  let replaced = root.try_replace(&comp_v1, comp_v2)?;
  assert_eq!(replaced.len(), 1);
  child_fiber.await_active().await?;
  assert!(matches!(child_fiber.ctx().service::<Db>(), Err(CoreError::NotInjected(_))));
  // Stale context from prior generation is rejected by atomic generation fast path.
  assert!(matches!(stale_ctx.on_dispose(|| Ok(())), Err(CoreError::StaleContext { .. })));
  child_fiber.dispose().await?;

  // Concurrent shared-component mounts across 8 threads exercise read-lock runtime lookup & batched mount.
  let shared_comp = cordis_core::Component::new(|_| Ok(cordis_core::EffectOutput::None)).with_inject(Inject::of::<Db>());
  let rt_handle = tokio::runtime::Handle::current();
  let barrier = Arc::new(std::sync::Barrier::new(8));
  let mounted: Vec<cordis_core::Fiber> = std::thread::scope(|s| {
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
      let r = root.clone();
      let c = shared_comp.clone();
      let b = Arc::clone(&barrier);
      let h = rt_handle.clone();
      handles.push(s.spawn(move || {
        let _enter = h.enter();
        b.wait();
        let mut local = Vec::with_capacity(16);
        for _ in 0..16 {
          local.push(r.use_component(c.clone()).unwrap());
        }
        local
      }));
    }
    handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
  });
  assert_eq!(mounted.len(), 128);
  for f in mounted {
    f.await_active().await?;
    assert_eq!(f.ctx().with_service::<Db, _>(|db| db.url.clone())?, "sibling");
    f.dispose().await?;
  }

  provider_fiber.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn concurrent_admission_seqlock_stress_and_alternating_two_service_promotion() -> Result<(), CoreError> {
  struct SvcAlpha(u64);
  impl Service for SvcAlpha {
    const NAME: &'static str = "adm.alpha";
    type Metadata = ();
  }
  struct SvcBeta(u64);
  impl Service for SvcBeta {
    const NAME: &'static str = "adm.beta";
    type Metadata = ();
  }
  struct SvcLongName(u64);
  impl Service for SvcLongName {
    const NAME: &'static str = "adm.service.name.exceeding.twenty.four.bytes";
    type Metadata = ();
  }

  let root = Context::new();
  let f_prov_root = root.use_component(cordis_core::Component::new(|ctx| {
    ctx.provide(Arc::new(SvcAlpha(101)))?;
    ctx.provide(Arc::new(SvcBeta(202)))?;
    ctx.provide(Arc::new(SvcLongName(303)))?;
    Ok(cordis_core::EffectOutput::None)
  }))?;

  let realm_a = RealmId::new();
  let realm_b = RealmId::new();
  let iso_a = root.isolate::<SvcAlpha>(Some(realm_a)).isolate::<SvcBeta>(Some(realm_a));
  let iso_b = root.isolate::<SvcAlpha>(Some(realm_b)).isolate::<SvcBeta>(Some(realm_b));
  let f_prov_a = iso_a.use_component(cordis_core::Component::new(|ctx| {
    ctx.provide(Arc::new(SvcAlpha(1001)))?;
    ctx.provide(Arc::new(SvcBeta(1002)))?;
    Ok(cordis_core::EffectOutput::None)
  }))?;
  let f_prov_b = iso_b.use_component(cordis_core::Component::new(|ctx| {
    ctx.provide(Arc::new(SvcAlpha(2001)))?;
    ctx.provide(Arc::new(SvcBeta(2002)))?;
    Ok(cordis_core::EffectOutput::None)
  }))?;
  for f in [&f_prov_root, &f_prov_a, &f_prov_b] {
    f.await_active().await?;
  }

  // Child fiber with SelfFiber admission for SvcAlpha, SvcBeta, and SvcLongName (not injected for "adm.denied").
  let make_worker = || cordis_core::Component::new(|_| Ok(cordis_core::EffectOutput::None)).with_inject([SvcAlpha::NAME, SvcBeta::NAME, SvcLongName::NAME]);
  let f_root = root.use_component(make_worker())?;
  let f_iso_a = iso_a.use_component(make_worker())?;
  let f_iso_b = iso_b.use_component(make_worker())?;
  // Grandchild fiber that inherits SvcAlpha via ancestor injection (AdmTarget::Ancestor, stays in adm_cache).
  let f_parent = root.use_component(cordis_core::Component::new(|_| Ok(cordis_core::EffectOutput::None)).with_inject(Inject::of::<SvcAlpha>()))?;
  f_parent.await_active().await?;
  let f_grandchild = f_parent.ctx().use_component(cordis_core::Component::new(|_| Ok(cordis_core::EffectOutput::None)))?;
  for f in [&f_root, &f_iso_a, &f_iso_b, &f_grandchild] {
    f.await_active().await?;
  }

  // 1. Alternating two-service lookups exercise fast_adm eviction + adm_cache -> fast_adm promotion,
  // plus >24-byte name (packed == None), Denied, and Ancestor cases.
  let ctx_root = f_root.ctx();
  let ctx_grand = f_grandchild.ctx();
  for _ in 0..64 {
    assert_eq!(ctx_root.with_service::<SvcAlpha, _>(|s| s.0)?, 101);
    assert_eq!(ctx_root.with_service::<SvcBeta, _>(|s| s.0)?, 202);
    assert_eq!(ctx_root.with_service::<SvcLongName, _>(|s| s.0)?, 303);
    assert!(matches!(ctx_root.service_named::<u64>("adm.denied"), Err(CoreError::NotInjected(_))));
    assert_eq!(ctx_grand.with_service::<SvcAlpha, _>(|s| s.0)?, 101);
    assert!(matches!(ctx_grand.service::<SvcBeta>(), Err(CoreError::NotInjected(_))));
  }

  // 2. Multi-threaded stress test: concurrent alternating lookups across shared fiber and isolated realms
  // while another thread churns an unrelated service to exercise FastAdmSlot seqlock reads/writes.
  let contexts = [f_root.ctx(), f_iso_a.ctx(), f_iso_b.ctx()];
  let expected = [(101u64, 202u64), (1001u64, 1002u64), (2001u64, 2002u64)];
  let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let barrier = Arc::new(std::sync::Barrier::new(7));
  std::thread::scope(|s| {
    let stop_w = Arc::clone(&stop);
    let b_w = Arc::clone(&barrier);
    let root_w = root.clone();
    let writer = s.spawn(move || {
      b_w.wait();
      let mut i = 0u64;
      while !stop_w.load(std::sync::atomic::Ordering::Relaxed) {
        let _ = root_w.set_named("adm.unrelated.churn", Arc::new(i));
        i = i.wrapping_add(1);
      }
    });

    let mut readers = Vec::with_capacity(6);
    for tid in 0..6usize {
      let c = contexts[tid % contexts.len()].clone();
      let (exp_a, exp_b) = expected[tid % expected.len()];
      let b = Arc::clone(&barrier);
      readers.push(s.spawn(move || {
        b.wait();
        for iter in 0..2_000usize {
          if (iter + tid).is_multiple_of(2) {
            assert_eq!(c.with_service::<SvcAlpha, _>(|s| s.0).unwrap(), exp_a);
            assert_eq!(c.with_service::<SvcBeta, _>(|s| s.0).unwrap(), exp_b);
          } else {
            assert_eq!(c.with_service::<SvcBeta, _>(|s| s.0).unwrap(), exp_b);
            assert_eq!(c.with_service::<SvcAlpha, _>(|s| s.0).unwrap(), exp_a);
          }
          if iter.is_multiple_of(16) {
            assert_eq!(c.with_service::<SvcLongName, _>(|s| s.0).unwrap(), 303);
            assert!(matches!(c.service_named::<u64>("adm.denied"), Err(CoreError::NotInjected(_))));
          }
        }
      }));
    }
    for r in readers {
      r.join().unwrap();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    writer.join().unwrap();
  });

  for f in [f_grandchild, f_parent, f_iso_b, f_iso_a, f_root, f_prov_b, f_prov_a, f_prov_root] {
    f.dispose().await?;
  }
  Ok(())
}

struct DropCounter(Arc<AtomicUsize>);
impl Drop for DropCounter {
  fn drop(&mut self) {
    self.0.fetch_add(1, Ordering::SeqCst);
  }
}

struct CyclicSvc {
  _ctx: Context,
  _drop: DropCounter,
}
impl Service for CyclicSvc {
  const NAME: &'static str = "cyclic.svc";
  type Metadata = ();
}

#[tokio::test]
async fn cross_thread_service_lookup_and_context_cycle_drop_immediately() {
  let svc_drops = Arc::new(AtomicUsize::new(0));
  let ctx_drops = Arc::new(AtomicUsize::new(0));
  let root = Context::new();
  let cd = DropCounter(Arc::clone(&ctx_drops));
  let d_sentinel = root
    .effect(
      move || {
        Ok(cordis_core::EffectOutput::sync(move || {
          let _ = &cd;
          Ok(())
        }))
      },
      None,
    )
    .unwrap();
  let d_svc = root.provide(Arc::new(CyclicSvc { _ctx: root.clone(), _drop: DropCounter(Arc::clone(&svc_drops)) })).unwrap();

  let after_lookup = Arc::new(std::sync::Barrier::new(2));
  let allow_exit = Arc::new(std::sync::Barrier::new(2));
  let worker = {
    let ctx = root.clone();
    let b1 = Arc::clone(&after_lookup);
    let b2 = Arc::clone(&allow_exit);
    std::thread::spawn(move || {
      ctx.with_service::<CyclicSvc, _>(|_| ()).unwrap();
      let scoped = ctx.service::<CyclicSvc>().unwrap();
      drop(scoped);
      drop(ctx);
      b1.wait();
      b2.wait();
    })
  };

  after_lookup.wait();
  d_svc.dispose().await.unwrap();
  assert_eq!(svc_drops.load(Ordering::SeqCst), 1);

  drop(d_sentinel);
  drop(root);
  // Worker thread is STILL alive waiting on allow_exit; Context must already be dropped.
  assert_eq!(ctx_drops.load(Ordering::SeqCst), 1);

  allow_exit.wait();
  worker.join().unwrap();
}

struct Svc24Bytes(u32);
impl Service for Svc24Bytes {
  const NAME: &'static str = "123456789012345678901234"; // exactly 24 bytes (pack_short_name = Some)
  type Metadata = ();
}

struct Svc25Bytes(u32);
impl Service for Svc25Bytes {
  const NAME: &'static str = "1234567890123456789012345"; // 25 bytes (pack_short_name = None)
  type Metadata = ();
}

#[tokio::test]
async fn pack_short_name_24_vs_25_byte_boundary() -> Result<(), CoreError> {
  assert_eq!(Svc24Bytes::NAME.len(), 24);
  assert_eq!(Svc25Bytes::NAME.len(), 25);

  let root = Context::new();
  // Table-driven named lengths spanning <= 24 (FastAdmSlot) and > 24 (FiberAdmCache fallback),
  // including shared-prefix 24-byte vs 25-byte names.
  let cases: Vec<(String, u32)> = [1usize, 8, 16, 23, 24, 25, 32].into_iter().map(|len| ("a".repeat(len), len as u32)).collect();
  let cases_prov = cases.clone();
  let provider = root.use_component(cordis_core::Component::new(move |ctx| {
    let _ = ctx.provide(Arc::new(Svc24Bytes(24)))?;
    let _ = ctx.provide(Arc::new(Svc25Bytes(25)))?;
    for (name, val) in &cases_prov {
      let _ = ctx.provide_named(name.clone(), Arc::new(*val))?;
    }
    Ok(cordis_core::EffectOutput::None)
  }))?;
  provider.await_active().await?;

  let mut inject = Inject::empty().require::<Svc24Bytes>().require::<Svc25Bytes>();
  for (name, _) in &cases {
    inject = inject.with_name(name.clone());
  }
  let admitted = root.use_component(cordis_core::Component::new(|_| Ok(cordis_core::EffectOutput::None)).with_inject(inject))?;
  let denied = root.use_component(cordis_core::Component::new(|_| Ok(cordis_core::EffectOutput::None)))?;
  admitted.await_active().await?;
  denied.await_active().await?;

  // Typed 24B vs 25B resolution on root, admitted child, and denied child.
  for ctx in [&root, &admitted.ctx()] {
    assert_eq!(ctx.with_service::<Svc24Bytes, _>(|s| s.0)?, 24);
    assert_eq!(ctx.with_service::<Svc25Bytes, _>(|s| s.0)?, 25);
    assert_eq!(ctx.service::<Svc24Bytes>()?.0, 24);
    assert_eq!(ctx.service::<Svc25Bytes>()?.0, 25);
  }
  assert!(matches!(denied.ctx().service::<Svc24Bytes>(), Err(CoreError::NotInjected(_))));
  assert!(matches!(denied.ctx().service::<Svc25Bytes>(), Err(CoreError::NotInjected(_))));

  // Named table-driven verification (repeated twice to exercise warm cache on both FastAdmSlot and FiberAdmCache).
  for _ in 0..2 {
    for (name, expected) in &cases {
      assert_eq!(root.with_service_named::<u32, _>(name, |v| *v)?, *expected);
      assert_eq!(admitted.ctx().with_service_named::<u32, _>(name, |v| *v)?, *expected);
      assert_eq!(*admitted.ctx().service_named::<u32>(name)?, *expected);
      assert!(matches!(denied.ctx().with_service_named::<u32, _>(name, |v| *v), Err(CoreError::NotInjected(_))));
    }
  }

  admitted.dispose().await?;
  denied.dispose().await?;
  provider.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn fast_adm_slot_concurrent_epoch_invalidation() -> Result<(), CoreError> {
  const SVC_NAME: &str = "fast.adm.epoch.24b"; // 18 bytes <= 24 -> FastAdmSlot
  const READERS: usize = 4;
  const ROUNDS: u32 = 32;

  let root = Context::new();
  let child_fiber = root.use_component(cordis_core::Component::new(|_| Ok(cordis_core::EffectOutput::None)))?;
  child_fiber.await_active().await?;
  let child = child_fiber.ctx();

  let b_after_provide = Arc::new(std::sync::Barrier::new(READERS + 1));
  let b_before_dispose = Arc::new(std::sync::Barrier::new(READERS + 1));
  let b_after_dispose = Arc::new(std::sync::Barrier::new(READERS + 1));
  let b_round_done = Arc::new(std::sync::Barrier::new(READERS + 1));

  let mut handles = Vec::with_capacity(READERS);
  for _ in 0..READERS {
    let c = child.clone();
    let bp = Arc::clone(&b_after_provide);
    let bbd = Arc::clone(&b_before_dispose);
    let bad = Arc::clone(&b_after_dispose);
    let brd = Arc::clone(&b_round_done);
    handles.push(std::thread::spawn(move || {
      for round in 0..ROUNDS {
        bp.wait();
        // Warm FastAdmSlot and assert admitted value matches this round.
        for _ in 0..8 {
          assert_eq!(c.with_service_named::<u32, _>(SVC_NAME, |v| *v).unwrap(), round);
        }
        bbd.wait();
        bad.wait();
        // Immediately after disposal bumps svc_ep, FastAdmSlot must NEVER return a stale admission hit.
        for _ in 0..8 {
          assert!(matches!(c.with_service_named::<u32, _>(SVC_NAME, |v| *v), Err(CoreError::NotInjected(_))));
        }
        brd.wait();
      }
    }));
  }

  for round in 0..ROUNDS {
    let d = child.provide_named(SVC_NAME, Arc::new(round))?;
    b_after_provide.wait();
    b_before_dispose.wait();
    d.dispose().await?;
    b_after_dispose.wait();
    b_round_done.wait();
  }

  for h in handles {
    h.join().unwrap();
  }

  child_fiber.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn named_shard_single_map_empty_transitions() -> Result<(), CoreError> {
  // SVC_SHARDS == 128; registering 200 distinct names guarantees multiple Empty -> Single -> Map transitions.
  const N: usize = 200;
  let root = Context::new();
  let mut disps = Vec::with_capacity(N);
  for i in 0..N {
    disps.push((format!("shard.svc.{i}"), root.provide_named(format!("shard.svc.{i}"), Arc::new(i))?));
  }

  // Exercise in-place replacement (Single -> Single and Map -> Map) via set_named.
  for i in 0..N {
    root.set_named(format!("shard.svc.{i}"), Arc::new(i + 1000))?;
  }
  for i in 0..N {
    assert_eq!(root.with_service_named::<usize, _>(&format!("shard.svc.{i}"), |v| *v)?, i + 1000);
  }

  // Dispose first half: remaining half must stay intact.
  for (name, d) in disps.drain(..N / 2) {
    d.dispose().await?;
    assert!(root.get_named::<usize>(&name).is_none());
  }
  for i in (N / 2)..N {
    assert_eq!(root.with_service_named::<usize, _>(&format!("shard.svc.{i}"), |v| *v)?, i + 1000);
  }

  // Dispose second half: all shards transition Map -> Empty / Single -> Empty.
  for (name, d) in disps {
    d.dispose().await?;
    assert!(root.get_named::<usize>(&name).is_none());
  }

  // Re-register after Empty to verify clean Empty -> Single transition.
  let d_re = root.provide_named("shard.svc.0", Arc::new(999usize))?;
  assert_eq!(root.with_service_named::<usize, _>("shard.svc.0", |v| *v)?, 999);
  d_re.dispose().await?;
  assert!(root.get_named::<usize>("shard.svc.0").is_none());
  Ok(())
}

#[tokio::test]
async fn realm_slot_one_many_remove_transitions() -> Result<(), CoreError> {
  const NAME: &str = "realm.slot.svc";
  let root = Context::new();
  let realms = [RealmId::SHARED, RealmId::new(), RealmId::new(), RealmId::new()];
  let ctxs: Vec<Context> = realms.iter().map(|&r| if r.is_shared() { root.clone() } else { root.isolate_named(NAME, Some(r)) }).collect();

  // Transition RealmSlot: One (SHARED) -> Many (SHARED, r1, r2, r3) on the same root fiber.
  let mut disps = Vec::with_capacity(ctxs.len());
  for (idx, ctx) in ctxs.iter().enumerate() {
    disps.push(ctx.provide_named(NAME, Arc::new(idx))?);
  }
  for (idx, ctx) in ctxs.iter().enumerate() {
    assert_eq!(ctx.with_service_named::<usize, _>(NAME, |v| *v)?, idx);
  }

  // Update in Many state.
  ctxs[1].set_named(NAME, Arc::new(101usize))?;
  assert_eq!(ctxs[1].with_service_named::<usize, _>(NAME, |v| *v)?, 101);

  // Remove realms one by one (Many -> remove until empty), asserting remaining realms stay visible.
  for (idx, d) in disps.into_iter().enumerate() {
    d.dispose().await?;
    assert!(ctxs[idx].get_named::<usize>(NAME).is_none());
    for (rem_idx, rem_ctx) in ctxs.iter().enumerate().skip(idx + 1) {
      let expected = if rem_idx == 1 { 101 } else { rem_idx };
      assert_eq!(rem_ctx.with_service_named::<usize, _>(NAME, |v| *v)?, expected);
    }
  }

  // Exercise direct One -> remove transition and clean re-insertion.
  let d_one = ctxs[2].provide_named(NAME, Arc::new(202usize))?;
  assert_eq!(ctxs[2].with_service_named::<usize, _>(NAME, |v| *v)?, 202);
  d_one.dispose().await?;
  assert!(ctxs[2].get_named::<usize>(NAME).is_none());
  Ok(())
}

#[tokio::test]
async fn service_has_check_gating_and_borrowed_set_named() -> Result<(), CoreError> {
  struct GatedSvc {
    allow: Arc<std::sync::atomic::AtomicBool>,
    val: u32,
  }
  impl Service for GatedSvc {
    const NAME: &'static str = "gated.check.svc";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _dependent_ctx: &Context) -> bool {
      self.allow.load(Ordering::SeqCst)
    }
  }

  let root = Context::new();
  let allow = Arc::new(std::sync::atomic::AtomicBool::new(true));
  let _d = root.provide(Arc::new(GatedSvc { allow: Arc::clone(&allow), val: 99 }))?;

  // Warm TLS fast path while allowed.
  assert_eq!(root.with_service::<GatedSvc, _>(|s| s.val)?, 99);
  assert_eq!(root.service::<GatedSvc>()?.val, 99);

  // Flip check to false: both borrowed and owned fast paths must reject with NotProvided.
  allow.store(false, Ordering::SeqCst);
  assert!(matches!(root.with_service::<GatedSvc, _>(|s| s.val), Err(CoreError::NotProvided(_))));
  assert!(matches!(root.service::<GatedSvc>(), Err(CoreError::NotProvided(_))));

  // Flip back to true: immediately visible again.
  allow.store(true, Ordering::SeqCst);
  assert_eq!(root.with_service::<GatedSvc, _>(|s| s.val)?, 99);

  // set_named accepts borrowed &str directly.
  let name: &str = "borrowed.set.named";
  root.set_named(name, Arc::new(1u32))?;
  assert_eq!(root.with_service_named::<u32, _>(name, |v| *v)?, 1);
  root.set_named(name, Arc::new(2u32))?;
  assert_eq!(root.with_service_named::<u32, _>(name, |v| *v)?, 2);
  Ok(())
}

#[test]
fn intercept_zero_default_alloc_on_miss_and_per_service_ordering() -> Result<(), CoreError> {
  static DEFAULT_CALLS: AtomicUsize = AtomicUsize::new(0);

  #[derive(Clone, Debug, PartialEq, Eq)]
  struct TrackedMeta(Vec<u32>);
  impl Default for TrackedMeta {
    fn default() -> Self {
      DEFAULT_CALLS.fetch_add(1, Ordering::SeqCst);
      Self(Vec::new())
    }
  }

  struct TrackedSvc;
  impl Service for TrackedSvc {
    const NAME: &'static str = "tracked.svc";
    type Metadata = TrackedMeta;
    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
      TrackedMeta(values.iter().flat_map(|m| m.0.iter().copied()).collect())
    }
  }

  let root = Context::new();
  let _d = root.provide(Arc::new(TrackedSvc))?;

  // Populate 64 unrelated service intercepts so the map is in Many mode.
  let crowded = root.intercept_named_batch((0..64u32).map(|i| (format!("other.svc.{i}"), Arc::new(i) as Arc<dyn std::any::Any + Send + Sync>)));

  DEFAULT_CALLS.store(0, Ordering::SeqCst);
  let missed = crowded.service::<TrackedSvc>()?.resolve_intercept();
  assert!(missed.0.is_empty());
  assert_eq!(DEFAULT_CALLS.load(Ordering::SeqCst), 0, "intercept miss must not construct default metadata slots");

  // Single, double, and deep per-service intercepts preserve oldest-to-newest order without calling Default.
  let one = crowded.intercept::<TrackedSvc>(TrackedMeta(vec![1]));
  assert_eq!(one.service::<TrackedSvc>()?.resolve_intercept().0, vec![1]);

  let two = one.intercept::<TrackedSvc>(TrackedMeta(vec![2]));
  assert_eq!(two.service::<TrackedSvc>()?.resolve_intercept().0, vec![1, 2]);

  let four = two.intercept::<TrackedSvc>(TrackedMeta(vec![3])).intercept::<TrackedSvc>(TrackedMeta(vec![4]));
  assert_eq!(four.service::<TrackedSvc>()?.resolve_intercept().0, vec![1, 2, 3, 4]);
  assert_eq!(DEFAULT_CALLS.load(Ordering::SeqCst), 0);

  // Wrong-typed batch entry for the same service is ignored cleanly.
  let mixed = four.intercept_named_batch([("tracked.svc", Arc::new("wrong-type".to_owned()) as Arc<dyn std::any::Any + Send + Sync>)]);
  assert_eq!(mixed.service::<TrackedSvc>()?.resolve_intercept().0, vec![1, 2, 3, 4]);
  assert_eq!(DEFAULT_CALLS.load(Ordering::SeqCst), 0);
  Ok(())
}
