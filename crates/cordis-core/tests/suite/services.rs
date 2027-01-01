use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use cordis_core::{CallableService, Component, Context, CoreError, EffectOutput, Fiber, FiberSnapshot, FiberState, Inject, RealmId, Service};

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
  fn invoke(&self, _: &cordis_core::Scoped<Self>, input: i32) -> i32 {
    input * self.factor
  }
}

use crate::common::{DropCounter, noop_comp};

#[tokio::test]
async fn provide_lookup_scoped_callable_and_intercept_resolution() {
  let root = Context::new();
  assert!(root.get_service::<Db>().is_none());
  assert_eq!(root.service::<Db>().unwrap_err(), CoreError::NotProvided("db".into()));

  let d_db = root.provide(Arc::new(Db { url: "pg://main".into() })).unwrap();
  assert_eq!(root.with_service::<Db, _>(|db| db.url.clone()).unwrap(), "pg://main");
  assert_eq!(root.service::<Db>().unwrap().url, "pg://main");

  let d_named = root.provide_named("custom.num", Arc::new(42_u32)).unwrap();
  assert_eq!((*root.get_named::<u32>("custom.num").unwrap(), root.with_service_named::<u32, _>("custom.num", |n| *n + 1).unwrap()), (42, 43));

  let _d_calc = root.provide(Arc::new(Calc { factor: 3 })).unwrap();
  let child = root.intercept::<Calc>(10);
  let scoped = child.service::<Calc>().unwrap();
  assert_eq!((scoped.call(7), scoped.resolve_intercept()), (21, 10));
  assert!(scoped.caller().ptr_eq(&child));
  assert_eq!(*scoped.extend(Arc::new("derived")).into_inner(), "derived");

  let batched = root.intercept_named_batch([("db", Arc::new("ro".to_owned()) as Arc<dyn std::any::Any + Send + Sync>)]);
  assert_eq!(batched.service::<Db>().unwrap().resolve_intercept(), "ro");

  d_db.dispose().await.unwrap();
  d_named.dispose().await.unwrap();
  assert!(root.get_service::<Db>().is_none() && root.get_named::<u32>("custom.num").is_none());
}

#[tokio::test]
async fn realm_isolation_service_filter_and_contender_lifecycle() {
  let root = Context::new();
  let (r1, r2) = (RealmId::new(), RealmId::new());
  assert!(RealmId::SHARED.is_shared() && !r1.is_shared() && r1.raw() != r2.raw());

  let (c1, c2) = (root.isolate::<Db>(Some(r1)), root.isolate_named_batch([("db", Some(r2))]));
  assert_eq!((c1.realm_id("db"), c2.realm_id("db")), (r1, r2));

  let _d_shared = root.provide(Arc::new(Db { url: "shared".into() })).unwrap();
  let d_r1 = c1.provide(Arc::new(Db { url: "r1".into() })).unwrap();
  let _d_r2 = c2.provide(Arc::new(Db { url: "r2".into() })).unwrap();
  assert_eq!((root.service::<Db>().unwrap().url.as_str(), c1.service::<Db>().unwrap().url.as_str(), c2.service::<Db>().unwrap().url.as_str()), ("shared", "r1", "r2"));

  let db_inst = root.service::<Db>().unwrap();
  assert!(db_inst.filter(&root, &root) && !db_inst.filter(&c1, &c2));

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

  c1.set_service(Arc::new(Db { url: "r1-updated".into() })).unwrap();
  assert_eq!(c1.service::<Db>().unwrap().url, "r1-updated");
  assert_eq!(changes.lock().unwrap().as_slice(), &[("db".to_owned(), r1)]);

  d_r1.dispose().await.unwrap();
  assert!(c1.get_service::<Db>().is_none() && changes.lock().unwrap().len() == 2);

  let d_r1_second = c1.provide(Arc::new(Db { url: "r1-second".into() })).unwrap();
  assert_eq!(c1.service::<Db>().unwrap().url, "r1-second");
  assert_eq!(changes.lock().unwrap().as_slice(), &[("db".to_owned(), r1), ("db".to_owned(), r1), ("db".to_owned(), r1)]);
  d_r1_second.dispose().await.unwrap();
}

#[test]
fn persistent_context_sharding_deep_derivation_and_inject_builder() {
  let root = Context::new();
  let ctx = (0..64_u32).fold(root.clone(), |c, i| c.extend_with(format!("k{i}"), i));
  assert_eq!((ctx.meta::<u32>("k0").as_deref(), ctx.meta::<u32>("k63").as_deref()), (Some(&0), Some(&63)));
  assert!(root.meta::<u32>("k0").is_none());

  let inj = Inject::empty().require::<Db>().optional::<Calc>().with_name("extra").optional_name("opt_extra").with_named_meta("meta_dep", 99_u32);
  for n in ["db", "calc", "extra", "opt_extra", "meta_dep"] {
    assert!(inj.contains(n));
  }
  assert_eq!(inj.names().len(), 5);
}

#[tokio::test]
async fn inject_waits_for_required_service_and_restarts_on_provider_dispose() {
  let root = Context::new();
  let (runs, disposals) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (r, d) = (runs.clone(), disposals.clone());
  let fiber = root
    .inject(Inject::empty().require::<Db>(), move |ctx| {
      let _db = ctx.service::<Db>()?;
      r.fetch_add(1, Ordering::SeqCst);
      let d2 = d.clone();
      Ok(EffectOutput::sync(move || {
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

  prov.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(disposals.load(Ordering::SeqCst), 1);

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
  let disposables: Vec<_> = names.iter().enumerate().map(|(i, n)| root.provide_named(n.clone(), Arc::new(i))).collect::<Result<_, _>>()?;
  for (i, n) in names.iter().enumerate() {
    root.set_named(n.clone(), Arc::new(i + 10_000))?;
  }
  for (k, v) in [("bulk.svc.0", 10_000), ("bulk.svc.511", 10_511), ("bulk.svc.1023", 11_023)] {
    assert_eq!(*root.service_named::<usize>(k)?, v);
  }
  for d in disposables {
    d.dispose().await?;
  }
  assert!(root.get_named::<usize>("bulk.svc.0").is_none() && root.get_named::<usize>("bulk.svc.1023").is_none());

  let d_db = root.provide(Arc::new(Db { url: "v1".into() }))?;
  let child_slot = Arc::new(Mutex::new(None::<Context>));
  let cs = Arc::clone(&child_slot);
  let fiber = root.inject(Inject::empty().require::<Db>(), move |ctx| {
    *cs.lock().unwrap() = Some(ctx.clone());
    Ok(EffectOutput::None)
  })?;
  fiber.await_active().await?;
  let child = child_slot.lock().unwrap().clone().expect("child ctx");
  assert_eq!(child.with_service::<Db, _>(|db| db.url.clone())?, "v1");

  let barrier = Arc::new(Barrier::new(6));
  std::thread::scope(|s| {
    for _ in 0..4 {
      let (c, b) = (child.clone(), Arc::clone(&barrier));
      s.spawn(move || {
        b.wait();
        for _ in 0..2_000 {
          assert!(c.with_service::<Db, _>(|db| db.url == "v1").unwrap());
          assert_eq!(c.service::<Db>().unwrap().url, "v1");
        }
      });
    }
    for w in 0..2_usize {
      let (r, b) = (root.clone(), Arc::clone(&barrier));
      s.spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        b.wait();
        for i in 0..256_usize {
          let key = format!("unrelated.{w}.{}", i % 16);
          let d = r.provide_named(key.clone(), Arc::new(i)).unwrap();
          r.set_named(key, Arc::new(i + 1)).unwrap();
          rt.block_on(d.dispose()).unwrap();
        }
      });
    }
  });

  root.set_service(Arc::new(Db { url: "v2".into() }))?;
  assert_eq!((child.with_service::<Db, _>(|db| db.url.clone())?, child.service::<Db>()?.url.clone()), ("v2".into(), "v2".into()));
  fiber.dispose().await?;
  d_db.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn fiber_adm_cache_inline_to_map_transition_and_512_eviction() -> Result<(), CoreError> {
  let root = Context::new();
  let fiber = root.use_component(noop_comp())?;
  fiber.await_active().await?;
  let fctx = root.fiber_context(&fiber).unwrap();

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

  let iso64 = (0..63u32).fold(root.clone(), |c, i| c.isolate_named(format!("iso-shard-{i}"), Some(RealmId::new()))).isolate::<Db>(Some(RealmId::new()));
  let d_iso = iso64.provide(Arc::new(Db { url: "iso-64".into() }))?;
  assert_eq!((root.service::<Db>()?.url.as_str(), iso64.service::<Db>()?.url.as_str(), iso64.with_service::<Db, _>(|db| db.url.clone())?.as_str()), ("shared", "iso-64", "iso-64"));
  d_iso.dispose().await?;
  assert!(matches!(iso64.service::<Db>(), Err(CoreError::NotProvided(_))));

  let d_err = root.on_error(|_| Ok(()))?;
  let (mut owner_disps, mut contender_fibers) = (Vec::new(), Vec::new());
  for i in 0..64usize {
    let key = format!("contend.svc.{i}");
    owner_disps.push(root.provide_named(key.clone(), Arc::new(i))?);
    let f = root.use_component(Component::new(move |ctx| {
      ctx.provide_named(key.clone(), Arc::new(i + 100))?;
      Ok(EffectOutput::None)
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

  d_db.dispose().await?;
  let provider_fiber = root.use_component(Component::new(|ctx| {
    ctx.provide(Arc::new(Db { url: "sibling".into() }))?;
    Ok(EffectOutput::None)
  }))?;
  provider_fiber.await_active().await?;

  let comp_v1 = noop_comp().with_inject(Inject::of::<Db>());
  let child_fiber = root.use_component(comp_v1.clone())?;
  child_fiber.await_active().await?;
  let stale_ctx = root.fiber_context(&child_fiber).unwrap();
  assert_eq!(stale_ctx.with_service::<Db, _>(|db| db.url.clone())?, "sibling");

  let d_other = root.provide_named("unrelated.stripe.svc", Arc::new(1u32))?;
  assert_eq!(stale_ctx.with_service::<Db, _>(|db| db.url.clone())?, "sibling");
  d_other.dispose().await?;
  assert_eq!(stale_ctx.with_service::<Db, _>(|db| db.url.clone())?, "sibling");

  assert_eq!(root.try_replace(&comp_v1, noop_comp())?.len(), 1);
  child_fiber.await_active().await?;
  assert!(matches!(root.fiber_context(&child_fiber).unwrap().service::<Db>(), Err(CoreError::NotInjected(_))));
  assert!(matches!(stale_ctx.on_dispose(|| Ok(())), Err(CoreError::StaleContext { .. })));
  child_fiber.dispose().await?;

  let shared_comp = noop_comp().with_inject(Inject::of::<Db>());
  let (rt_handle, barrier) = (tokio::runtime::Handle::current(), Arc::new(Barrier::new(8)));
  let mounted: Vec<Fiber> = std::thread::scope(|s| {
    let handles: Vec<_> = (0..8)
      .map(|_| {
        let (r, c, b, h) = (root.clone(), shared_comp.clone(), Arc::clone(&barrier), rt_handle.clone());
        s.spawn(move || {
          let _e = h.enter();
          b.wait();
          (0..16).map(|_| r.use_component(c.clone()).unwrap()).collect::<Vec<_>>()
        })
      })
      .collect();
    handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
  });
  assert_eq!(mounted.len(), 128);
  for f in mounted {
    f.await_active().await?;
    assert_eq!(root.fiber_context(&f).unwrap().with_service::<Db, _>(|db| db.url.clone())?, "sibling");
    f.dispose().await?;
  }
  provider_fiber.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn concurrent_admission_seqlock_stress_and_alternating_two_service_promotion() -> Result<(), CoreError> {
  struct SvcAlpha(u64);
  cordis_core::impl_service!(SvcAlpha => "adm.alpha");
  struct SvcBeta(u64);
  cordis_core::impl_service!(SvcBeta => "adm.beta");
  struct SvcLongName(u64);
  cordis_core::impl_service!(SvcLongName => "adm.service.name.exceeding.twenty.four.bytes");

  let root = Context::new();
  let f_prov_root = root.use_component(Component::new(|ctx| {
    ctx.provide(Arc::new(SvcAlpha(101)))?;
    ctx.provide(Arc::new(SvcBeta(202)))?;
    ctx.provide(Arc::new(SvcLongName(303)))?;
    Ok(EffectOutput::None)
  }))?;

  let (iso_a, iso_b) =
    (root.isolate::<SvcAlpha>(Some(RealmId::new())).isolate::<SvcBeta>(Some(RealmId::new())), root.isolate::<SvcAlpha>(Some(RealmId::new())).isolate::<SvcBeta>(Some(RealmId::new())));
  let (ra, rb) = (RealmId::new(), RealmId::new());
  let (iso_a, iso_b) = (iso_a.isolate::<SvcAlpha>(Some(ra)).isolate::<SvcBeta>(Some(ra)), iso_b.isolate::<SvcAlpha>(Some(rb)).isolate::<SvcBeta>(Some(rb)));
  let f_prov_a = iso_a.use_component(Component::new(|ctx| {
    ctx.provide(Arc::new(SvcAlpha(1001)))?;
    ctx.provide(Arc::new(SvcBeta(1002)))?;
    Ok(EffectOutput::None)
  }))?;
  let f_prov_b = iso_b.use_component(Component::new(|ctx| {
    ctx.provide(Arc::new(SvcAlpha(2001)))?;
    ctx.provide(Arc::new(SvcBeta(2002)))?;
    Ok(EffectOutput::None)
  }))?;
  for f in [&f_prov_root, &f_prov_a, &f_prov_b] {
    f.await_active().await?;
  }

  let make_worker = || noop_comp().with_inject([SvcAlpha::NAME, SvcBeta::NAME, SvcLongName::NAME]);
  let (f_root, f_iso_a, f_iso_b) = (root.use_component(make_worker())?, iso_a.use_component(make_worker())?, iso_b.use_component(make_worker())?);
  let f_parent = root.use_component(noop_comp().with_inject(Inject::of::<SvcAlpha>()))?;
  f_parent.await_active().await?;
  let f_grandchild = root.fiber_context(&f_parent).unwrap().use_component(noop_comp())?;
  for f in [&f_root, &f_iso_a, &f_iso_b, &f_grandchild] {
    f.await_active().await?;
  }

  let (ctx_root, ctx_grand) = (root.fiber_context(&f_root).unwrap(), root.fiber_context(&f_grandchild).unwrap());
  for _ in 0..64 {
    assert_eq!((ctx_root.with_service::<SvcAlpha, _>(|s| s.0)?, ctx_root.with_service::<SvcBeta, _>(|s| s.0)?, ctx_root.with_service::<SvcLongName, _>(|s| s.0)?), (101, 202, 303));
    assert!(matches!(ctx_root.service_named::<u64>("adm.denied"), Err(CoreError::NotInjected(_))));
    assert_eq!(ctx_grand.with_service::<SvcAlpha, _>(|s| s.0)?, 101);
    assert!(matches!(ctx_grand.service::<SvcBeta>(), Err(CoreError::NotInjected(_))));
  }

  let contexts = [root.fiber_context(&f_root).unwrap(), root.fiber_context(&f_iso_a).unwrap(), root.fiber_context(&f_iso_b).unwrap()];
  let expected = [(101u64, 202u64), (1001u64, 1002u64), (2001u64, 2002u64)];
  let (stop, barrier) = (Arc::new(AtomicBool::new(false)), Arc::new(Barrier::new(7)));
  std::thread::scope(|s| {
    let (stop_w, b_w, root_w) = (Arc::clone(&stop), Arc::clone(&barrier), root.clone());
    let writer = s.spawn(move || {
      b_w.wait();
      let mut i = 0u64;
      while !stop_w.load(Ordering::Relaxed) {
        let _ = root_w.set_named("adm.unrelated.churn", Arc::new(i));
        i = i.wrapping_add(1);
      }
    });
    let readers: Vec<_> = (0..6usize)
      .map(|tid| {
        let (c, (ea, eb), b) = (contexts[tid % 3].clone(), expected[tid % 3], Arc::clone(&barrier));
        s.spawn(move || {
          b.wait();
          for iter in 0..2_000usize {
            if (iter + tid).is_multiple_of(2) {
              assert_eq!((c.with_service::<SvcAlpha, _>(|s| s.0).unwrap(), c.with_service::<SvcBeta, _>(|s| s.0).unwrap()), (ea, eb));
            } else {
              assert_eq!((c.with_service::<SvcBeta, _>(|s| s.0).unwrap(), c.with_service::<SvcAlpha, _>(|s| s.0).unwrap()), (eb, ea));
            }
            if iter.is_multiple_of(16) {
              assert_eq!(c.with_service::<SvcLongName, _>(|s| s.0).unwrap(), 303);
              assert!(matches!(c.service_named::<u64>("adm.denied"), Err(CoreError::NotInjected(_))));
            }
          }
        })
      })
      .collect();
    for r in readers {
      r.join().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
  });

  for f in [f_grandchild, f_parent, f_iso_b, f_iso_a, f_root, f_prov_b, f_prov_a, f_prov_root] {
    f.dispose().await?;
  }
  Ok(())
}

struct CyclicSvc {
  _ctx: Context,
  _drop: DropCounter,
}
cordis_core::impl_service!(CyclicSvc => "cyclic.svc");

#[tokio::test]
async fn cross_thread_service_lookup_and_context_cycle_drop_immediately() {
  let (svc_drops, ctx_drops, root) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Context::new());
  let cd = DropCounter(Arc::clone(&ctx_drops));
  let d_sentinel = root
    .effect(
      move || {
        Ok(EffectOutput::sync(move || {
          let _ = &cd;
          Ok(())
        }))
      },
      None,
    )
    .unwrap();
  let d_svc = root.provide(Arc::new(CyclicSvc { _ctx: root.clone(), _drop: DropCounter(Arc::clone(&svc_drops)) })).unwrap();

  let (after_lookup, allow_exit) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
  let (ctx, b1, b2) = (root.clone(), Arc::clone(&after_lookup), Arc::clone(&allow_exit));
  let worker = std::thread::spawn(move || {
    ctx.with_service::<CyclicSvc, _>(|_| ()).unwrap();
    drop(ctx.service::<CyclicSvc>().unwrap());
    drop(ctx);
    b1.wait();
    b2.wait();
  });

  after_lookup.wait();
  d_svc.dispose().await.unwrap();
  assert_eq!(svc_drops.load(Ordering::SeqCst), 1);
  drop((d_sentinel, root));
  assert_eq!(ctx_drops.load(Ordering::SeqCst), 1);
  allow_exit.wait();
  worker.join().unwrap();
}

struct Svc24Bytes(u32);
cordis_core::impl_service!(Svc24Bytes => "123456789012345678901234");
struct Svc25Bytes(u32);
cordis_core::impl_service!(Svc25Bytes => "1234567890123456789012345");

#[tokio::test]
async fn pack_short_name_24_vs_25_byte_boundary() -> Result<(), CoreError> {
  assert_eq!((Svc24Bytes::NAME.len(), Svc25Bytes::NAME.len()), (24, 25));
  let root = Context::new();
  let cases: Vec<(String, u32)> = [1usize, 8, 16, 23, 24, 25, 32].into_iter().map(|len| ("a".repeat(len), len as u32)).collect();
  let cases_prov = cases.clone();
  let provider = root.use_component(Component::new(move |ctx| {
    ctx.provide(Arc::new(Svc24Bytes(24)))?;
    ctx.provide(Arc::new(Svc25Bytes(25)))?;
    for (n, v) in &cases_prov {
      ctx.provide_named(n.clone(), Arc::new(*v))?;
    }
    Ok(EffectOutput::None)
  }))?;
  provider.await_active().await?;

  let inject = cases.iter().fold(Inject::empty().require::<Svc24Bytes>().require::<Svc25Bytes>(), |inj, (n, _)| inj.with_name(n.clone()));
  let (admitted, denied) = (root.use_component(noop_comp().with_inject(inject))?, root.use_component(noop_comp())?);
  admitted.await_active().await?;
  denied.await_active().await?;

  let admitted_ctx = root.fiber_context(&admitted).unwrap();
  let denied_ctx = root.fiber_context(&denied).unwrap();
  for ctx in [&root, &admitted_ctx] {
    assert_eq!((ctx.with_service::<Svc24Bytes, _>(|s| s.0)?, ctx.with_service::<Svc25Bytes, _>(|s| s.0)?, ctx.service::<Svc24Bytes>()?.0, ctx.service::<Svc25Bytes>()?.0), (24, 25, 24, 25));
  }
  assert!(matches!(denied_ctx.service::<Svc24Bytes>(), Err(CoreError::NotInjected(_))));
  assert!(matches!(denied_ctx.service::<Svc25Bytes>(), Err(CoreError::NotInjected(_))));

  for _ in 0..2 {
    for (n, exp) in &cases {
      assert_eq!((root.with_service_named::<u32, _>(n, |v| *v)?, admitted_ctx.with_service_named::<u32, _>(n, |v| *v)?, *admitted_ctx.service_named::<u32>(n)?), (*exp, *exp, *exp));
      assert!(matches!(denied_ctx.with_service_named::<u32, _>(n, |v| *v), Err(CoreError::NotInjected(_))));
    }
  }
  for f in [admitted, denied, provider] {
    f.dispose().await?;
  }
  Ok(())
}

#[tokio::test]
async fn fast_adm_slot_concurrent_epoch_invalidation() -> Result<(), CoreError> {
  const SVC_NAME: &str = "fast.adm.epoch.24b";
  const READERS: usize = 4;
  const ROUNDS: u32 = 32;
  let root = Context::new();
  let child_fiber = root.use_component(noop_comp())?;
  child_fiber.await_active().await?;
  let child = root.fiber_context(&child_fiber).unwrap();

  let [b_ap, b_bd, b_ad, b_rd] = std::array::from_fn(|_| Arc::new(Barrier::new(READERS + 1)));
  let handles: Vec<_> = (0..READERS)
    .map(|_| {
      let (c, bp, bbd, bad, brd) = (child.clone(), Arc::clone(&b_ap), Arc::clone(&b_bd), Arc::clone(&b_ad), Arc::clone(&b_rd));
      std::thread::spawn(move || {
        for round in 0..ROUNDS {
          bp.wait();
          for _ in 0..8 {
            assert_eq!(c.with_service_named::<u32, _>(SVC_NAME, |v| *v).unwrap(), round);
          }
          bbd.wait();
          bad.wait();
          for _ in 0..8 {
            assert!(matches!(c.with_service_named::<u32, _>(SVC_NAME, |v| *v), Err(CoreError::NotInjected(_))));
          }
          brd.wait();
        }
      })
    })
    .collect();

  for round in 0..ROUNDS {
    let d = child.provide_named(SVC_NAME, Arc::new(round))?;
    b_ap.wait();
    b_bd.wait();
    d.dispose().await?;
    b_ad.wait();
    b_rd.wait();
  }
  for h in handles {
    h.join().unwrap();
  }
  child_fiber.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn named_shard_single_map_empty_transitions() -> Result<(), CoreError> {
  const N: usize = 200;
  let root = Context::new();
  let mut disps: Vec<_> = (0..N).map(|i| Ok((format!("shard.svc.{i}"), root.provide_named(format!("shard.svc.{i}"), Arc::new(i))?))).collect::<Result<_, CoreError>>()?;
  for i in 0..N {
    root.set_named(format!("shard.svc.{i}"), Arc::new(i + 1000))?;
  }
  for i in 0..N {
    assert_eq!(root.with_service_named::<usize, _>(&format!("shard.svc.{i}"), |v| *v)?, i + 1000);
  }
  for (name, d) in disps.drain(..N / 2) {
    d.dispose().await?;
    assert!(root.get_named::<usize>(&name).is_none());
  }
  for i in (N / 2)..N {
    assert_eq!(root.with_service_named::<usize, _>(&format!("shard.svc.{i}"), |v| *v)?, i + 1000);
  }
  for (name, d) in disps {
    d.dispose().await?;
    assert!(root.get_named::<usize>(&name).is_none());
  }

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
  let ctxs: Vec<Context> =
    [RealmId::SHARED, RealmId::new(), RealmId::new(), RealmId::new()].into_iter().map(|r| if r.is_shared() { root.clone() } else { root.isolate_named(NAME, Some(r)) }).collect();
  let disps: Vec<_> = ctxs.iter().enumerate().map(|(i, c)| c.provide_named(NAME, Arc::new(i))).collect::<Result<_, _>>()?;
  for (i, c) in ctxs.iter().enumerate() {
    assert_eq!(c.with_service_named::<usize, _>(NAME, |v| *v)?, i);
  }
  ctxs[1].set_named(NAME, Arc::new(101usize))?;
  assert_eq!(ctxs[1].with_service_named::<usize, _>(NAME, |v| *v)?, 101);
  for (idx, d) in disps.into_iter().enumerate() {
    d.dispose().await?;
    assert!(ctxs[idx].get_named::<usize>(NAME).is_none());
    for (ri, rc) in ctxs.iter().enumerate().skip(idx + 1) {
      assert_eq!(rc.with_service_named::<usize, _>(NAME, |v| *v)?, if ri == 1 { 101 } else { ri });
    }
  }
  let d_one = ctxs[2].provide_named(NAME, Arc::new(202usize))?;
  assert_eq!(ctxs[2].with_service_named::<usize, _>(NAME, |v| *v)?, 202);
  d_one.dispose().await?;
  assert!(ctxs[2].get_named::<usize>(NAME).is_none());
  Ok(())
}

#[tokio::test]
async fn service_has_check_gating_and_borrowed_set_named() -> Result<(), CoreError> {
  struct GatedSvc {
    allow: Arc<AtomicBool>,
    val: u32,
  }
  impl Service for GatedSvc {
    const NAME: &'static str = "gated.check.svc";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _: &Context) -> bool {
      self.allow.load(Ordering::SeqCst)
    }
  }
  let (root, allow) = (Context::new(), Arc::new(AtomicBool::new(true)));
  let _d = root.provide(Arc::new(GatedSvc { allow: Arc::clone(&allow), val: 99 }))?;
  assert_eq!((root.with_service::<GatedSvc, _>(|s| s.val)?, root.service::<GatedSvc>()?.val), (99, 99));
  allow.store(false, Ordering::SeqCst);
  assert!(matches!(root.with_service::<GatedSvc, _>(|s| s.val), Err(CoreError::NotProvided(_))));
  assert!(matches!(root.service::<GatedSvc>(), Err(CoreError::NotProvided(_))));
  allow.store(true, Ordering::SeqCst);
  assert_eq!(root.with_service::<GatedSvc, _>(|s| s.val)?, 99);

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
  let crowded = root.intercept_named_batch((0..64u32).map(|i| (format!("other.svc.{i}"), Arc::new(i) as Arc<dyn std::any::Any + Send + Sync>)));
  DEFAULT_CALLS.store(0, Ordering::SeqCst);
  assert!(crowded.service::<TrackedSvc>()?.resolve_intercept().0.is_empty());
  assert_eq!(DEFAULT_CALLS.load(Ordering::SeqCst), 0, "intercept miss must not construct default metadata slots");

  let one = crowded.intercept::<TrackedSvc>(TrackedMeta(vec![1]));
  let two = one.intercept::<TrackedSvc>(TrackedMeta(vec![2]));
  let four = two.intercept::<TrackedSvc>(TrackedMeta(vec![3])).intercept::<TrackedSvc>(TrackedMeta(vec![4]));
  assert_eq!(
    (one.service::<TrackedSvc>()?.resolve_intercept().0, two.service::<TrackedSvc>()?.resolve_intercept().0, four.service::<TrackedSvc>()?.resolve_intercept().0),
    (vec![1], vec![1, 2], vec![1, 2, 3, 4])
  );
  let mixed = four.intercept_named_batch([("tracked.svc", Arc::new("wrong-type".to_owned()) as Arc<dyn std::any::Any + Send + Sync>)]);
  assert_eq!((mixed.service::<TrackedSvc>()?.resolve_intercept().0, DEFAULT_CALLS.load(Ordering::SeqCst)), (vec![1, 2, 3, 4], 0));
  Ok(())
}

#[tokio::test]
async fn lazy_typed_and_named_services_defer_factory_until_first_access_and_promote_eager() -> Result<(), CoreError> {
  let root = Context::new();
  let typed_calls = Arc::new(AtomicUsize::new(0));
  let named_calls = Arc::new(AtomicUsize::new(0));
  let disposed_calls = Arc::new(AtomicUsize::new(0));

  let dc = Arc::clone(&disposed_calls);
  let d_unused = root.provide_lazy::<Db, _>(move |_| {
    dc.fetch_add(1, Ordering::SeqCst);
    Ok(Arc::new(Db { url: "never".into() }))
  })?;
  assert_eq!(disposed_calls.load(Ordering::SeqCst), 0);
  d_unused.dispose().await?;
  assert_eq!(disposed_calls.load(Ordering::SeqCst), 0);
  assert!(root.get_service::<Db>().is_none());

  let tc = Arc::clone(&typed_calls);
  let _d_db = root.provide_lazy::<Db, _>(move |_ctx| {
    let n = tc.fetch_add(1, Ordering::SeqCst) + 1;
    Ok(Arc::new(Db { url: format!("pg://lazy-{n}") }))
  })?;
  let nc = Arc::clone(&named_calls);
  let _d_named = root.provide_named_lazy::<u64, _>("lazy.num", move |_| {
    let n = nc.fetch_add(1, Ordering::SeqCst) as u64 + 100;
    Ok(Arc::new(n))
  })?;
  assert_eq!((typed_calls.load(Ordering::SeqCst), named_calls.load(Ordering::SeqCst)), (0, 0));

  let first = root.service::<Db>()?;
  assert_eq!((first.url.as_str(), typed_calls.load(Ordering::SeqCst)), ("pg://lazy-1", 1));
  let second = root.get_service::<Db>().expect("promoted typed service");
  assert!(Arc::ptr_eq(first.inner(), second.inner()));
  assert_eq!(root.with_service::<Db, _>(|db| db.url.clone())?, "pg://lazy-1");
  assert_eq!(typed_calls.load(Ordering::SeqCst), 1);

  let n1 = root.service_named::<u64>("lazy.num")?;
  let n2 = root.get_named::<u64>("lazy.num").expect("promoted named service");
  assert!(Arc::ptr_eq(n1.inner(), n2.inner()));
  assert_eq!((*n1, root.with_service_named::<u64, _>("lazy.num", |v| *v)?, named_calls.load(Ordering::SeqCst)), (100, 100, 1));
  Ok(())
}

#[test]
fn lazy_service_multithreaded_first_access_runs_factory_exactly_once() -> Result<(), CoreError> {
  let root = Context::new();
  let typed_calls = Arc::new(AtomicUsize::new(0));
  let named_calls = Arc::new(AtomicUsize::new(0));
  let tc = Arc::clone(&typed_calls);
  let _d_db = root.provide_lazy::<Db, _>(move |_| {
    let n = tc.fetch_add(1, Ordering::SeqCst) + 1;
    Ok(Arc::new(Db { url: format!("pg://mt-{n}") }))
  })?;
  let nc = Arc::clone(&named_calls);
  let _d_named = root.provide_named_lazy::<u64, _>("lazy.mt", move |_| {
    let n = nc.fetch_add(1, Ordering::SeqCst) as u64 + 1;
    Ok(Arc::new(n))
  })?;

  let threads = 8;
  let barrier = Arc::new(Barrier::new(threads));
  let results = Arc::new(Mutex::new(Vec::<(Arc<Db>, Arc<u64>)>::new()));
  std::thread::scope(|s| {
    for _ in 0..threads {
      let (ctx, b, out) = (root.clone(), Arc::clone(&barrier), Arc::clone(&results));
      s.spawn(move || {
        b.wait();
        let db = ctx.service::<Db>().unwrap().into_inner();
        let num = ctx.service_named::<u64>("lazy.mt").unwrap().into_inner();
        out.lock().unwrap().push((db, num));
      });
    }
  });
  assert_eq!((typed_calls.load(Ordering::SeqCst), named_calls.load(Ordering::SeqCst)), (1, 1));
  let guard = results.lock().unwrap();
  assert_eq!(guard.len(), threads);
  for (db, num) in guard.iter() {
    assert!(Arc::ptr_eq(db, &guard[0].0));
    assert!(Arc::ptr_eq(num, &guard[0].1));
    assert_eq!((db.url.as_str(), **num), ("pg://mt-1", 1));
  }
  Ok(())
}

#[test]
fn lazy_service_reentrant_self_and_mutual_cycle_returns_circular_dependency() -> Result<(), CoreError> {
  struct MutualA;
  struct MutualB;
  cordis_core::impl_service!(MutualA => "lazy.mutual.a");
  cordis_core::impl_service!(MutualB => "lazy.mutual.b");

  let root = Context::new();
  let _d_self = root.provide_lazy::<Db, _>(|ctx| {
    let _ = ctx.service::<Db>()?;
    Ok(Arc::new(Db { url: "unreachable".into() }))
  })?;
  assert!(matches!(root.service::<Db>(), Err(CoreError::CircularDependency { .. })));

  let _da = root.provide_lazy::<MutualA, _>(|ctx| {
    let _ = ctx.service::<MutualB>()?;
    Ok(Arc::new(MutualA))
  })?;
  let _db = root.provide_lazy::<MutualB, _>(|ctx| {
    let _ = ctx.service::<MutualA>()?;
    Ok(Arc::new(MutualB))
  })?;
  assert!(matches!(root.service::<MutualA>(), Err(CoreError::CircularDependency { .. })));
  Ok(())
}

#[test]
fn lazy_service_fallible_and_panicking_factory_retries_cleanly() -> Result<(), CoreError> {
  let root = Context::new();
  let attempts = Arc::new(AtomicUsize::new(0));
  let att = Arc::clone(&attempts);
  let _d = root.provide_lazy::<Db, _>(move |_| match att.fetch_add(1, Ordering::SeqCst) {
    0 => Err(CoreError::custom("transient init failure")),
    1 => panic!("transient init panic"),
    _ => Ok(Arc::new(Db { url: "pg://recovered".into() })),
  })?;

  assert_eq!(root.service::<Db>().unwrap_err(), CoreError::Custom("transient init failure".into()));
  assert!(matches!(root.service::<Db>(), Err(CoreError::Panic(ref m)) if m.contains("transient init panic")));
  let ok1 = root.service::<Db>()?;
  let ok2 = root.service::<Db>()?;
  assert_eq!((ok1.url.as_str(), attempts.load(Ordering::SeqCst)), ("pg://recovered", 3));
  assert!(Arc::ptr_eq(ok1.inner(), ok2.inner()));
  Ok(())
}

#[tokio::test]
async fn lazy_service_set_replacement_check_gating_realm_and_inject_resolution() -> Result<(), CoreError> {
  struct CheckedLazy {
    allow: bool,
  }
  impl Service for CheckedLazy {
    const NAME: &'static str = "lazy.checked";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, dependent_ctx: &Context) -> bool {
      self.allow && dependent_ctx.meta::<bool>("authorized").as_deref().copied().unwrap_or(false)
    }
  }

  let root = Context::new();
  let unmaterialized_calls = Arc::new(AtomicUsize::new(0));
  let uc = Arc::clone(&unmaterialized_calls);
  let _d_db = root.provide_lazy::<Db, _>(move |_| {
    uc.fetch_add(1, Ordering::SeqCst);
    Ok(Arc::new(Db { url: "never".into() }))
  })?;
  root.set_service(Arc::new(Db { url: "replaced-eager".into() }))?;
  assert_eq!((root.service::<Db>()?.url.as_str(), unmaterialized_calls.load(Ordering::SeqCst)), ("replaced-eager", 0));

  let named_calls = Arc::new(AtomicUsize::new(0));
  let nc = Arc::clone(&named_calls);
  let _d_named = root.provide_named_lazy::<u32, _>("lazy.replace", move |_| {
    nc.fetch_add(1, Ordering::SeqCst);
    Ok(Arc::new(1_u32))
  })?;
  root.set_named("lazy.replace", Arc::new(99_u32))?;
  assert_eq!((*root.service_named::<u32>("lazy.replace")?, named_calls.load(Ordering::SeqCst)), (99, 0));

  let check_calls = Arc::new(AtomicUsize::new(0));
  let cc = Arc::clone(&check_calls);
  let _d_chk = root.provide_lazy::<CheckedLazy, _>(move |_| {
    cc.fetch_add(1, Ordering::SeqCst);
    Ok(Arc::new(CheckedLazy { allow: true }))
  })?;
  assert_eq!(root.service::<CheckedLazy>().unwrap_err(), CoreError::NotProvided("lazy.checked".into()));
  assert_eq!(check_calls.load(Ordering::SeqCst), 1);
  let authed = root.extend_with("authorized", true);
  assert!(authed.service::<CheckedLazy>().is_ok());
  assert_eq!(check_calls.load(Ordering::SeqCst), 1);

  let dup_calls = Arc::new(AtomicUsize::new(0));
  let dupc = Arc::clone(&dup_calls);
  let dup = root.provide_lazy::<Db, _>(move |_| {
    dupc.fetch_add(1, Ordering::SeqCst);
    Ok(Arc::new(Db { url: "dup".into() }))
  });
  assert!(matches!(dup, Err(CoreError::AlreadyRegistered { ref service, .. }) if service == "db"));
  assert_eq!(dup_calls.load(Ordering::SeqCst), 0);

  let r1 = RealmId::new();
  let iso = root.isolate::<Db>(Some(r1));
  let iso_calls = Arc::new(AtomicUsize::new(0));
  let ic = Arc::clone(&iso_calls);
  let _d_iso = iso.provide_lazy::<Db, _>(move |_| {
    ic.fetch_add(1, Ordering::SeqCst);
    Ok(Arc::new(Db { url: "iso-lazy".into() }))
  })?;
  assert_eq!(iso_calls.load(Ordering::SeqCst), 0);
  assert_eq!((iso.service::<Db>()?.url.as_str(), root.service::<Db>()?.url.as_str(), iso_calls.load(Ordering::SeqCst)), ("iso-lazy", "replaced-eager", 1));

  let undeclared_fiber = root.use_component(
    Component::new(|ctx| {
      ctx.provide_lazy::<Calc, _>(|_| Ok(Arc::new(Calc { factor: 2 })))?;
      Ok(EffectOutput::None)
    })
    .with_name("UndeclaredLazy")
    .with_provide(["undeclared.lazy.other"]),
  )?;
  let undeclared_err = undeclared_fiber.await_active().await.unwrap_err().to_string();
  assert!(undeclared_err.contains("calc") || undeclared_err.contains("provide") || undeclared_err.contains("declare"), "unexpected undeclared lazy error: {undeclared_err}");

  let dep_calls = Arc::new(AtomicUsize::new(0));
  let dc = Arc::clone(&dep_calls);
  let _d_calc = root.provide_lazy::<Calc, _>(move |_| {
    dc.fetch_add(1, Ordering::SeqCst);
    Ok(Arc::new(Calc { factor: 5 }))
  })?;
  assert_eq!(dep_calls.load(Ordering::SeqCst), 0);
  let computed = Arc::new(AtomicUsize::new(0));
  let comp_out = Arc::clone(&computed);
  let consumer = root.inject(Inject::of::<Calc>(), move |ctx| {
    let val = ctx.service::<Calc>()?.call(6);
    comp_out.store(val as usize, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })?;
  consumer.await_active().await?;
  assert_eq!((computed.load(Ordering::SeqCst), dep_calls.load(Ordering::SeqCst)), (30, 1));
  consumer.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn lazy_lookup_defers_materialization_during_snapshot_and_step_eval() -> Result<(), CoreError> {
  struct CheckedLazyDep {
    allow: Arc<AtomicBool>,
    val: u32,
  }
  impl Service for CheckedLazyDep {
    const NAME: &'static str = "lazy.checked.dep";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _: &Context) -> bool {
      self.allow.load(Ordering::SeqCst)
    }
  }

  let root = Context::new();

  // 1. Pending fiber with available unchecked lazy service + missing required service:
  //    neither step_eval nor snapshot should invoke the lazy factory.
  let db_calls = Arc::new(AtomicUsize::new(0));
  let dc = Arc::clone(&db_calls);
  let d_db = root.provide_lazy::<Db, _>(move |_| {
    dc.fetch_add(1, Ordering::SeqCst);
    Ok(Arc::new(Db { url: "pg://deferred".into() }))
  })?;

  let pending = root.inject(Inject::of::<Db>().require::<Calc>(), |_| Ok(EffectOutput::None))?;
  root.flush().await;
  assert_eq!(pending.state(), FiberState::Pending);
  assert_eq!(pending.snapshot(), FiberSnapshot::Pending { missing: vec!["calc".to_owned()], contended: Vec::new() });
  assert_eq!(db_calls.load(Ordering::SeqCst), 0);

  // 2. Active fiber with optional unchecked lazy dependency that it never reads during setup:
  //    factory stays at 0 until consumer reads it, then invokes once without reloading the fiber.
  let opt_runs = Arc::new(AtomicUsize::new(0));
  let opt_unloads = Arc::new(AtomicUsize::new(0));
  let opt_ctx_slot = Arc::new(Mutex::new(None::<Context>));
  let (or, ou, oc) = (Arc::clone(&opt_runs), Arc::clone(&opt_unloads), Arc::clone(&opt_ctx_slot));
  let opt_fiber = root.inject(Inject::empty().optional::<Db>(), move |ctx| {
    or.fetch_add(1, Ordering::SeqCst);
    *oc.lock().unwrap() = Some(ctx.clone());
    let ou2 = Arc::clone(&ou);
    Ok(EffectOutput::sync(move || {
      ou2.fetch_add(1, Ordering::SeqCst);
      Ok(())
    }))
  })?;
  opt_fiber.await_active().await?;
  assert_eq!((opt_runs.load(Ordering::SeqCst), opt_unloads.load(Ordering::SeqCst), db_calls.load(Ordering::SeqCst)), (1, 0, 0));

  let consumer_ctx = opt_ctx_slot.lock().unwrap().clone().expect("captured consumer ctx");
  assert_eq!(consumer_ctx.with_service::<Db, _>(|db| db.url.clone())?, "pg://deferred");
  assert_eq!(consumer_ctx.service::<Db>()?.url, "pg://deferred");
  assert_eq!(consumer_ctx.get_service::<Db>().expect("promoted db").url, "pg://deferred");
  root.flush().await;
  assert_eq!((db_calls.load(Ordering::SeqCst), opt_runs.load(Ordering::SeqCst), opt_unloads.load(Ordering::SeqCst)), (1, 1, 0));

  // 3. Unchecked alias chain targeting a lazy service through snapshot and step_eval:
  //    factory stays at 0 until consumer accesses the alias, then runs once without fiber reload.
  let alias_calls = Arc::new(AtomicUsize::new(0));
  let ac = Arc::clone(&alias_calls);
  let d_raw = root.provide_named_lazy::<u64, _>("lazy.alias.raw", move |_| {
    ac.fetch_add(1, Ordering::SeqCst);
    Ok(Arc::new(4242_u64))
  })?;
  let d_mid = root.provide_named_alias("lazy.alias.mid", "lazy.alias.raw")?;
  let d_top = root.provide_named_alias("lazy.alias.top", "lazy.alias.mid")?;

  let alias_runs = Arc::new(AtomicUsize::new(0));
  let alias_unloads = Arc::new(AtomicUsize::new(0));
  let alias_ctx_slot = Arc::new(Mutex::new(None::<Context>));
  let (ar, au, actx) = (Arc::clone(&alias_runs), Arc::clone(&alias_unloads), Arc::clone(&alias_ctx_slot));
  let alias_fiber = root.inject(Inject::empty().with_name("lazy.alias.top").with_name("lazy.alias.gate"), move |ctx| {
    ar.fetch_add(1, Ordering::SeqCst);
    *actx.lock().unwrap() = Some(ctx.clone());
    let au2 = Arc::clone(&au);
    Ok(EffectOutput::sync(move || {
      au2.fetch_add(1, Ordering::SeqCst);
      Ok(())
    }))
  })?;
  root.flush().await;
  assert_eq!(alias_fiber.snapshot(), FiberSnapshot::Pending { missing: vec!["lazy.alias.gate".to_owned()], contended: Vec::new() });
  assert_eq!(alias_calls.load(Ordering::SeqCst), 0);

  let d_gate = root.provide_named("lazy.alias.gate", Arc::new(true))?;
  alias_fiber.await_active().await?;
  assert_eq!((alias_runs.load(Ordering::SeqCst), alias_unloads.load(Ordering::SeqCst), alias_calls.load(Ordering::SeqCst)), (1, 0, 0));

  let captured_alias_ctx = alias_ctx_slot.lock().unwrap().clone().expect("captured alias ctx");
  assert_eq!(*captured_alias_ctx.service_named::<u64>("lazy.alias.top")?, 4242);
  root.flush().await;
  assert_eq!((alias_calls.load(Ordering::SeqCst), alias_runs.load(Ordering::SeqCst), alias_unloads.load(Ordering::SeqCst)), (1, 1, 0));

  // 4. Checked lazy service (HAS_CHECK = true) still enforces Service::check during
  //    dependency evaluation (snapshot/step_eval) and resolution, directly and via alias.
  let allow = Arc::new(AtomicBool::new(false));
  let chk_calls = Arc::new(AtomicUsize::new(0));
  let (al, cc) = (Arc::clone(&allow), Arc::clone(&chk_calls));
  let d_chk = root.provide_lazy::<CheckedLazyDep, _>(move |_| {
    cc.fetch_add(1, Ordering::SeqCst);
    Ok(Arc::new(CheckedLazyDep { allow: Arc::clone(&al), val: 99 }))
  })?;
  let d_chk_alias = root.provide_named_alias("lazy.checked.alias", CheckedLazyDep::NAME)?;

  let chk_fiber = root.inject(Inject::of::<CheckedLazyDep>(), |_| Ok(EffectOutput::None))?;
  let chk_alias_fiber = root.inject(Inject::empty().with_name("lazy.checked.alias"), |_| Ok(EffectOutput::None))?;
  root.flush().await;
  assert_eq!(chk_calls.load(Ordering::SeqCst), 1);
  assert_eq!(chk_fiber.snapshot(), FiberSnapshot::Pending { missing: vec![CheckedLazyDep::NAME.to_owned()], contended: Vec::new() });
  assert_eq!(chk_alias_fiber.snapshot(), FiberSnapshot::Pending { missing: vec!["lazy.checked.alias".to_owned()], contended: Vec::new() });
  assert!(root.get_service::<CheckedLazyDep>().is_none());
  assert_eq!(root.service::<CheckedLazyDep>().unwrap_err(), CoreError::NotProvided(CheckedLazyDep::NAME.into()));
  assert_eq!(root.with_service::<CheckedLazyDep, _>(|s| s.val).unwrap_err(), CoreError::NotProvided(CheckedLazyDep::NAME.into()));

  allow.store(true, Ordering::SeqCst);
  assert_eq!(root.service::<CheckedLazyDep>()?.val, 99);
  assert_eq!(root.with_service::<CheckedLazyDep, _>(|s| s.val)?, 99);
  assert_eq!(root.get_service::<CheckedLazyDep>().expect("checked lazy allowed").val, 99);
  assert_eq!(chk_calls.load(Ordering::SeqCst), 1);
  let chk_fiber_ok = root.inject(Inject::of::<CheckedLazyDep>(), |_| Ok(EffectOutput::None))?;
  chk_fiber_ok.await_active().await?;

  for f in [chk_fiber_ok, chk_alias_fiber, chk_fiber, alias_fiber, opt_fiber, pending] {
    f.dispose().await?;
  }
  for d in [d_chk_alias, d_chk, d_gate, d_top, d_mid, d_raw, d_db] {
    d.dispose().await?;
  }
  Ok(())
}

#[tokio::test]
async fn alias_eager_typed_and_named_resolution_and_disposal_leaves_target_intact() -> Result<(), CoreError> {
  let root = Context::new();
  let primary = Arc::new(Db { url: "pg://primary".into() });
  let d_target = root.provide_named("postgres.db", Arc::clone(&primary))?;

  let d_typed = root.provide_alias::<Db>("postgres.db")?;
  let d_named = root.provide_named_alias("primary.db", "postgres.db")?;

  let by_typed = root.service::<Db>()?;
  let by_get = root.get_service::<Db>().expect("mirrored typed alias");
  let by_named = root.service_named::<Db>("primary.db")?;
  assert!(Arc::ptr_eq(by_typed.inner(), &primary));
  assert!(Arc::ptr_eq(by_get.inner(), &primary));
  assert!(Arc::ptr_eq(by_named.inner(), &primary));
  assert_eq!(root.with_service::<Db, _>(|db| db.url.clone())?, "pg://primary");
  assert_eq!(root.with_service_named::<Db, _>("primary.db", |db| db.url.clone())?, "pg://primary");

  let _d_wrong_target = root.provide_named("wrong.target", Arc::new(123_u32))?;
  let d_wrong_alias = root.provide_alias::<Calc>("wrong.target")?;
  assert!(matches!(root.service::<Calc>(), Err(CoreError::TypeMismatch { ref service, .. }) if service == "calc"));
  d_wrong_alias.dispose().await?;

  let events = Arc::new(Mutex::new(Vec::<String>::new()));
  let ev = Arc::clone(&events);
  let _d_on = root.on_service(move |p| {
    ev.lock().unwrap().push(p.name.clone());
    Ok(())
  })?;

  d_typed.dispose().await?;
  d_named.dispose().await?;
  assert!(root.get_service::<Db>().is_none());
  assert!(root.get_named::<Db>("primary.db").is_none());
  assert_eq!(root.service::<Db>().unwrap_err(), CoreError::NotProvided("db".into()));
  assert!(Arc::ptr_eq(root.service_named::<Db>("postgres.db")?.inner(), &primary));

  events.lock().unwrap().clear();
  root.set_named("postgres.db", Arc::new(Db { url: "pg://after-alias-dispose".into() }))?;
  assert_eq!(root.service_named::<Db>("postgres.db")?.url, "pg://after-alias-dispose");
  assert_eq!(events.lock().unwrap().as_slice(), &["postgres.db".to_owned()]);

  d_target.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn alias_preserves_lazy_factory_and_promotes_on_first_lookup() -> Result<(), CoreError> {
  let root = Context::new();
  let heavy_calls = Arc::new(AtomicUsize::new(0));
  let hc = Arc::clone(&heavy_calls);
  let d_heavy = root.provide_named_lazy::<Db, _>("heavy.db", move |_| {
    let n = hc.fetch_add(1, Ordering::SeqCst) + 1;
    Ok(Arc::new(Db { url: format!("pg://lazy-{n}") }))
  })?;

  let calc_calls = Arc::new(AtomicUsize::new(0));
  let cc = Arc::clone(&calc_calls);
  let d_calc = root.provide_lazy::<Calc, _>(move |_| {
    let n = cc.fetch_add(1, Ordering::SeqCst) as i32 + 4;
    Ok(Arc::new(Calc { factor: n }))
  })?;

  let d_db_alias = root.provide_alias::<Db>("heavy.db")?;
  let d_named_alias = root.provide_named_alias("heavy.alias", "heavy.db")?;
  let d_calc_alias = root.provide_named_alias("calc.alias", Calc::NAME)?;
  assert_eq!((heavy_calls.load(Ordering::SeqCst), calc_calls.load(Ordering::SeqCst)), (0, 0));

  let promo_events = Arc::new(Mutex::new(Vec::<String>::new()));
  let pe = Arc::clone(&promo_events);
  let _d_ev = root.on_service(move |p| {
    pe.lock().unwrap().push(p.name.clone());
    Ok(())
  })?;

  let first = root.service::<Db>()?;
  assert_eq!((first.url.as_str(), heavy_calls.load(Ordering::SeqCst)), ("pg://lazy-1", 1));
  assert!(Arc::ptr_eq(first.inner(), root.get_service::<Db>().expect("promoted typed mirror").inner()));
  assert!(Arc::ptr_eq(first.inner(), root.service_named::<Db>("heavy.alias")?.inner()));
  assert!(Arc::ptr_eq(first.inner(), root.service_named::<Db>("heavy.db")?.inner()));
  assert_eq!(heavy_calls.load(Ordering::SeqCst), 1);
  {
    let seen = promo_events.lock().unwrap();
    assert!(seen.iter().any(|n| n == "db") && seen.iter().any(|n| n == "heavy.alias"));
  }

  let calc_via_alias = root.service_named::<Calc>("calc.alias")?;
  assert_eq!((calc_via_alias.factor, calc_calls.load(Ordering::SeqCst)), (4, 1));
  assert!(Arc::ptr_eq(calc_via_alias.inner(), root.get_service::<Calc>().expect("promoted calc").inner()));

  for d in [d_calc_alias, d_named_alias, d_db_alias, d_calc, d_heavy] {
    d.dispose().await?;
  }
  Ok(())
}

#[tokio::test]
async fn alias_forward_registration_chained_hops_and_snapshot_missing() -> Result<(), CoreError> {
  let root = Context::new();
  let d_db = root.provide_alias::<Db>("postgres.db")?;
  let d_legacy = root.provide_named_alias("legacy.db", "db")?;

  let seen_typed = Arc::new(Mutex::new(String::new()));
  let st = Arc::clone(&seen_typed);
  let f_typed = root.inject(Inject::of::<Db>(), move |ctx| {
    *st.lock().unwrap() = ctx.service::<Db>()?.url.clone();
    Ok(EffectOutput::None)
  })?;

  let seen_legacy = Arc::new(Mutex::new(String::new()));
  let sl = Arc::clone(&seen_legacy);
  let f_legacy = root.inject(Inject::empty().with_name("legacy.db"), move |ctx| {
    *sl.lock().unwrap() = ctx.service_named::<Db>("legacy.db")?.url.clone();
    Ok(EffectOutput::None)
  })?;

  root.flush().await;
  assert_eq!(f_typed.snapshot(), FiberSnapshot::Pending { missing: vec!["db".to_owned()], contended: Vec::new() });
  assert_eq!(f_legacy.snapshot(), FiberSnapshot::Pending { missing: vec!["legacy.db".to_owned()], contended: Vec::new() });

  let provider = root.use_component(Component::new(|ctx| {
    ctx.provide_named("postgres.db", Arc::new(Db { url: "pg://delayed".into() }))?;
    Ok(EffectOutput::None)
  }))?;
  provider.await_active().await?;
  f_typed.await_active().await?;
  f_legacy.await_active().await?;
  assert_eq!((seen_typed.lock().unwrap().as_str(), seen_legacy.lock().unwrap().as_str()), ("pg://delayed", "pg://delayed"));

  // Exactly 8 alias hops succeed; 9 hops fail with CircularDependency without hanging.
  let mut chain_disps = Vec::new();
  chain_disps.push(root.provide_named("hop.target", Arc::new(777_u64))?);
  for i in (0..8).rev() {
    let next = if i == 7 { "hop.target".to_owned() } else { format!("hop.{}", i + 1) };
    chain_disps.push(root.provide_named_alias(format!("hop.{i}"), next)?);
  }
  assert_eq!(*root.service_named::<u64>("hop.0")?, 777);
  assert_eq!(*root.get_named::<u64>("hop.0").expect("8-hop alias"), 777);

  // 9th hop is rejected immediately at registration time with CircularDependency.
  assert!(matches!(root.provide_named_alias("hop.over", "hop.0"), Err(CoreError::CircularDependency { .. })));
  assert!(root.get_named::<u64>("hop.over").is_none());

  for d in chain_disps {
    d.dispose().await?;
  }
  for f in [f_legacy, f_typed, provider] {
    f.dispose().await?;
  }
  d_legacy.dispose().await?;
  d_db.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn alias_hot_swap_event_propagation_and_target_disposal_reactivation() -> Result<(), CoreError> {
  let root = Context::new();
  let d_pg = root.provide_named("postgres.db", Arc::new(Db { url: "pg://v1".into() }))?;
  let d_db = root.provide_alias::<Db>("postgres.db")?;
  let d_v1 = root.provide_named_alias("db.v1", "db")?;

  let d_calc = root.provide(Arc::new(Calc { factor: 2 }))?;
  let d_calc_alias = root.provide_named_alias("calc.alias", Calc::NAME)?;

  // Warm up typed fast path & TLS cache before hot-swap.
  assert_eq!(root.service::<Db>()?.url, "pg://v1");
  assert_eq!(root.with_service::<Db, _>(|d| d.url.clone())?, "pg://v1");

  let events = Arc::new(Mutex::new(Vec::<String>::new()));
  let ev = Arc::clone(&events);
  let _d_ev = root.on_service(move |p| {
    ev.lock().unwrap().push(p.name.clone());
    Ok(())
  })?;

  let runs = Arc::new(AtomicUsize::new(0));
  let unloads = Arc::new(AtomicUsize::new(0));
  let last_url = Arc::new(Mutex::new(String::new()));
  let (r, u, lu) = (Arc::clone(&runs), Arc::clone(&unloads), Arc::clone(&last_url));
  let consumer = root.inject(Inject::of::<Db>(), move |ctx| {
    *lu.lock().unwrap() = ctx.service::<Db>()?.url.clone();
    r.fetch_add(1, Ordering::SeqCst);
    let u2 = Arc::clone(&u);
    Ok(EffectOutput::sync(move || {
      u2.fetch_add(1, Ordering::SeqCst);
      Ok(())
    }))
  })?;
  consumer.await_active().await?;
  assert_eq!((runs.load(Ordering::SeqCst), last_url.lock().unwrap().as_str()), (1, "pg://v1"));

  events.lock().unwrap().clear();
  root.set_named("postgres.db", Arc::new(Db { url: "pg://v2".into() }))?;
  assert_eq!(root.service::<Db>()?.url, "pg://v2");
  assert_eq!(root.with_service::<Db, _>(|d| d.url.clone())?, "pg://v2");
  assert_eq!(root.get_service::<Db>().expect("updated mirror").url, "pg://v2");
  assert_eq!(root.service_named::<Db>("db.v1")?.url, "pg://v2");
  {
    let seen = events.lock().unwrap();
    assert!(seen.iter().any(|n| n == "postgres.db") && seen.iter().any(|n| n == "db") && seen.iter().any(|n| n == "db.v1"), "events={seen:?}");
  }

  events.lock().unwrap().clear();
  root.set_service(Arc::new(Calc { factor: 9 }))?;
  assert_eq!(root.service_named::<Calc>("calc.alias")?.factor, 9);
  {
    let seen = events.lock().unwrap();
    assert!(seen.iter().any(|n| n == "calc") && seen.iter().any(|n| n == "calc.alias"), "events={seen:?}");
  }

  // Disposing target transitions dependent fiber to Pending and clears mirrored by_type.
  d_pg.dispose().await?;
  root.flush().await;
  assert_eq!(consumer.state(), FiberState::Pending);
  assert_eq!(consumer.snapshot(), FiberSnapshot::Pending { missing: vec!["db".to_owned()], contended: Vec::new() });
  assert_eq!(unloads.load(Ordering::SeqCst), 1);
  assert!(root.get_service::<Db>().is_none());

  // Re-providing target reactivates dependent fiber with the new instance.
  let d_pg2 = root.provide_named("postgres.db", Arc::new(Db { url: "pg://v3".into() }))?;
  consumer.await_active().await?;
  assert_eq!((runs.load(Ordering::SeqCst), last_url.lock().unwrap().as_str()), (2, "pg://v3"));
  assert_eq!(root.service::<Db>()?.url, "pg://v3");

  consumer.dispose().await?;
  for d in [d_calc_alias, d_calc, d_v1, d_db, d_pg2] {
    d.dispose().await?;
  }
  Ok(())
}

#[tokio::test]
async fn alias_self_cycle_multi_hop_cycle_and_check_gating() -> Result<(), CoreError> {
  struct GatedAliasSvc {
    allow: Arc<AtomicBool>,
    val: u32,
  }
  impl Service for GatedAliasSvc {
    const NAME: &'static str = "gated.alias.svc";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _: &Context) -> bool {
      self.allow.load(Ordering::SeqCst)
    }
  }

  let root = Context::new();
  assert!(matches!(root.provide_named_alias("self.svc", "self.svc"), Err(CoreError::CircularDependency { .. })));
  assert!(matches!(root.provide_alias::<Db>("db"), Err(CoreError::CircularDependency { .. })));

  let d_ab = root.provide_named_alias("cyc.a", "cyc.b")?;
  assert!(matches!(root.provide_named_alias("cyc.b", "cyc.a"), Err(CoreError::CircularDependency { .. })));

  let d_c1 = root.provide_named_alias("cyc.1", "cyc.2")?;
  let d_c2 = root.provide_named_alias("cyc.2", "cyc.3")?;
  assert!(matches!(root.provide_named_alias("cyc.3", "cyc.1"), Err(CoreError::CircularDependency { .. })));

  // Rejected cycle registration left cyc.3 clean so it can now be provided normally.
  let d_c3 = root.provide_named("cyc.3", Arc::new(42_u32))?;
  assert_eq!(*root.service_named::<u32>("cyc.1")?, 42);

  let allow = Arc::new(AtomicBool::new(true));
  let d_gated_target = root.provide_named("gated.raw", Arc::new(GatedAliasSvc { allow: Arc::clone(&allow), val: 88 }))?;
  let d_gated_alias = root.provide_alias::<GatedAliasSvc>("gated.raw")?;
  assert_eq!(root.service::<GatedAliasSvc>()?.val, 88);
  allow.store(false, Ordering::SeqCst);
  assert_eq!(root.service::<GatedAliasSvc>().unwrap_err(), CoreError::NotProvided("gated.alias.svc".into()));
  allow.store(true, Ordering::SeqCst);
  assert_eq!(root.with_service::<GatedAliasSvc, _>(|s| s.val)?, 88);

  for d in [d_gated_alias, d_gated_target, d_c3, d_c2, d_c1, d_ab] {
    d.dispose().await?;
  }
  Ok(())
}

#[tokio::test]
async fn alias_typed_lookup_enforces_checked_intermediate_hops_and_dynamic_replacement() -> Result<(), CoreError> {
  struct OuterCheckedSvc {
    allow: Arc<AtomicBool>,
    val: u32,
  }
  impl Service for OuterCheckedSvc {
    const NAME: &'static str = "outer.checked.svc";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _: &Context) -> bool {
      self.allow.load(Ordering::SeqCst)
    }
  }

  struct MiddleCheckedSvc;
  impl Service for MiddleCheckedSvc {
    const NAME: &'static str = "middle.checked.svc";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _: &Context) -> bool {
      true
    }
  }

  let root = Context::new();
  let outer_allow = Arc::new(AtomicBool::new(true));
  let d_raw = root.provide_named("hop.checked.raw", Arc::new(OuterCheckedSvc { allow: Arc::clone(&outer_allow), val: 77 }))?;

  // 1. Checked outer alias -> checked middle hop -> raw target:
  //    middle hop check must NOT be bypassed by by_type mirroring on service/with_service/get_service.
  let d_mid_checked = root.provide_alias::<MiddleCheckedSvc>("hop.checked.raw")?;
  let d_outer = root.provide_alias::<OuterCheckedSvc>(MiddleCheckedSvc::NAME)?;
  assert_eq!(root.service::<OuterCheckedSvc>().unwrap_err(), CoreError::NotProvided(OuterCheckedSvc::NAME.into()));
  assert_eq!(root.with_service::<OuterCheckedSvc, _>(|s| s.val).unwrap_err(), CoreError::NotProvided(OuterCheckedSvc::NAME.into()));
  assert!(root.get_service::<OuterCheckedSvc>().is_none());

  // 2. Replace middle hop with an unchecked named alias:
  //    downstream hops are now unchecked, so outer typed alias mirrors cleanly into by_type
  //    and honors outer check on all typed fast paths.
  d_mid_checked.dispose().await?;
  let d_mid_unchecked = root.provide_named_alias(MiddleCheckedSvc::NAME, "hop.checked.raw")?;
  assert_eq!(root.service::<OuterCheckedSvc>()?.val, 77);
  assert_eq!(root.with_service::<OuterCheckedSvc, _>(|s| s.val)?, 77);
  assert_eq!(root.get_service::<OuterCheckedSvc>().expect("mirrored unchecked downstream chain").val, 77);

  outer_allow.store(false, Ordering::SeqCst);
  assert_eq!(root.service::<OuterCheckedSvc>().unwrap_err(), CoreError::NotProvided(OuterCheckedSvc::NAME.into()));
  assert_eq!(root.with_service::<OuterCheckedSvc, _>(|s| s.val).unwrap_err(), CoreError::NotProvided(OuterCheckedSvc::NAME.into()));
  assert!(root.get_service::<OuterCheckedSvc>().is_none());
  outer_allow.store(true, Ordering::SeqCst);
  // Warm up by_type + TLS cache again before dynamic replacement.
  assert_eq!(root.service::<OuterCheckedSvc>()?.val, 77);
  assert_eq!(root.with_service::<OuterCheckedSvc, _>(|s| s.val)?, 77);

  // 3. Dynamically replace middle hop from unchecked back to checked:
  //    stale by_type mirror must be evicted so service/with_service/get_service enforce middle hop check.
  d_mid_unchecked.dispose().await?;
  let d_mid_checked2 = root.provide_alias::<MiddleCheckedSvc>("hop.checked.raw")?;
  assert_eq!(root.service::<OuterCheckedSvc>().unwrap_err(), CoreError::NotProvided(OuterCheckedSvc::NAME.into()));
  assert_eq!(root.with_service::<OuterCheckedSvc, _>(|s| s.val).unwrap_err(), CoreError::NotProvided(OuterCheckedSvc::NAME.into()));
  assert!(root.get_service::<OuterCheckedSvc>().is_none());

  for d in [d_outer, d_mid_checked2, d_raw] {
    d.dispose().await?;
  }
  Ok(())
}

#[tokio::test]
async fn alias_multi_fiber_mirror_confinement_and_hop_cap() -> Result<(), CoreError> {
  struct ConfinedSvc {
    tag: &'static str,
  }
  impl Service for ConfinedSvc {
    const NAME: &'static str = "confined.svc";
    type Metadata = ();
  }

  let root = Context::new();
  // Fiber A provides the target service with an async dispose hook so we can observe the Unloading window.
  let (unloading_tx, unloading_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let utx = Arc::new(Mutex::new(Some(unloading_tx)));
  let rrx = Arc::new(Mutex::new(Some(release_rx)));
  let fiber_a = root.use_component(Component::new(move |ctx| {
    ctx.provide_named("confined.raw", Arc::new(ConfinedSvc { tag: "from-a" }))?;
    let (utx, rrx) = (Arc::clone(&utx), Arc::clone(&rrx));
    ctx.effect(
      move || {
        Ok(EffectOutput::async_disposer(move || {
          let utx = utx.lock().unwrap().take();
          let rrx = rrx.lock().unwrap().take();
          Box::pin(async move {
            if let Some(tx) = utx {
              let _ = tx.send(());
            }
            if let Some(rx) = rrx {
              let _ = rx.await;
            }
            Ok(())
          })
        }))
      },
      Some("hold-unloading"),
    )?;
    Ok(EffectOutput::None)
  }))?;
  fiber_a.await_active().await?;

  // Fiber B (distinct non-root fiber) registers a typed alias pointing to Fiber A's service.
  let fiber_b = root.use_component(Component::new(|ctx| {
    ctx.provide_alias::<ConfinedSvc>("confined.raw")?;
    Ok(EffectOutput::None)
  }))?;
  fiber_b.await_active().await?;

  // While both fibers are Active, all typed resolution paths work.
  assert_eq!(root.service::<ConfinedSvc>()?.tag, "from-a");
  assert_eq!(root.with_service::<ConfinedSvc, _>(|s| s.tag)?, "from-a");
  assert_eq!(root.get_service::<ConfinedSvc>().expect("active multi-fiber alias").tag, "from-a");

  // Start disposing Fiber A; once Fiber A enters Unloading, multi-fiber alias must NOT be mirrored in by_type
  // so resolve_typed, checked_resolve_typed (with_service/service), and try_get (get) all deny access.
  let mut dispose_fut = Box::pin(fiber_a.dispose());
  tokio::select! {
    res = &mut dispose_fut => panic!("fiber_a disposal finished prematurely: {res:?}"),
    _ = unloading_rx => {}
  }
  assert!(root.get_service::<ConfinedSvc>().is_none(), "try_get must deny unloading target across multi-fiber alias");
  assert!(matches!(root.service::<ConfinedSvc>(), Err(CoreError::NotProvided(_))), "resolve_typed must deny unloading target");
  assert!(matches!(root.with_service::<ConfinedSvc, _>(|s| s.tag), Err(CoreError::NotProvided(_))), "checked_resolve_typed must deny unloading target");

  let _ = release_tx.send(());
  dispose_fut.await?;
  fiber_b.dispose().await?;

  // Single-fiber chain (both target and alias in same fiber) still works cleanly.
  let single = root.use_component(Component::new(|ctx| {
    ctx.provide_named("confined.single.raw", Arc::new(ConfinedSvc { tag: "single-fiber" }))?;
    ctx.provide_alias::<ConfinedSvc>("confined.single.raw")?;
    Ok(EffectOutput::None)
  }))?;
  single.await_active().await?;
  assert_eq!(root.service::<ConfinedSvc>()?.tag, "single-fiber");
  assert_eq!(root.with_service::<ConfinedSvc, _>(|s| s.tag)?, "single-fiber");
  single.dispose().await?;

  // Alias chains exceeding MAX_ALIAS_HOPS (8) fail immediately at registration time.
  let mut disps = Vec::new();
  disps.push(root.provide_named("cap.target", Arc::new(99_u64))?);
  for i in (0..8).rev() {
    let next = if i == 7 { "cap.target".to_owned() } else { format!("cap.{}", i + 1) };
    disps.push(root.provide_named_alias(format!("cap.{i}"), next)?);
  }
  assert_eq!(*root.service_named::<u64>("cap.0")?, 99);
  assert!(matches!(root.provide_named_alias("cap.9", "cap.0"), Err(CoreError::CircularDependency { .. })));
  for d in disps {
    d.dispose().await?;
  }
  Ok(())
}

#[tokio::test]
async fn alias_provider_disposal_waits_for_dependent_fiber_async_dispose() -> Result<(), CoreError> {
  let root = Context::new();
  let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  let target_provider = root.use_component(Component::new(|ctx| {
    ctx.provide_named("order.pg", Arc::new(Db { url: "pg://order".into() }))?;
    Ok(EffectOutput::None)
  }))?;
  target_provider.await_active().await?;

  let ev_alias = Arc::clone(&events);
  let alias_provider = root.use_component(Component::new(move |ctx| {
    ctx.provide_alias::<Db>("order.pg")?;
    let ev = Arc::clone(&ev_alias);
    ctx.effect(
      move || {
        Ok(EffectOutput::async_fn(move || async move {
          ev.lock().unwrap().push("alias:disposed");
          Ok(())
        }))
      },
      Some("alias-dispose"),
    )?;
    Ok(EffectOutput::None)
  }))?;
  alias_provider.await_active().await?;

  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let etx = Arc::new(Mutex::new(Some(entered_tx)));
  let rrx = Arc::new(Mutex::new(Some(release_rx)));
  let ev_consumer = Arc::clone(&events);
  let consumer = root.inject(Inject::of::<Db>(), move |ctx| {
    let _db = ctx.service::<Db>()?;
    let (etx, rrx, ev) = (Arc::clone(&etx), Arc::clone(&rrx), Arc::clone(&ev_consumer));
    Ok(EffectOutput::async_disposer(move || {
      let etx = etx.lock().unwrap().take();
      let rrx = rrx.lock().unwrap().take();
      Box::pin(async move {
        if let Some(tx) = etx {
          let _ = tx.send(());
        }
        if let Some(rx) = rrx {
          let _ = rx.await;
        }
        ev.lock().unwrap().push("consumer:disposed");
        Ok(())
      })
    }))
  })?;
  consumer.await_active().await?;

  let mut dispose_fut = Box::pin(alias_provider.dispose());
  tokio::select! {
    res = &mut dispose_fut => panic!("alias provider disposed before dependent fiber unloaded: {res:?}"),
    _ = entered_rx => {}
  }
  assert!(events.lock().unwrap().is_empty(), "alias provider dispose hook must not run before consumer finishes unloading");

  let _ = release_tx.send(());
  dispose_fut.await?;
  assert_eq!(events.lock().unwrap().as_slice(), &["consumer:disposed", "alias:disposed"]);
  assert_eq!(consumer.state(), FiberState::Pending);

  consumer.dispose().await?;
  target_provider.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn alias_multi_hop_intermediate_disposal_and_replacement_ordering() -> Result<(), CoreError> {
  let root = Context::new();
  let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  let prov_c = root.use_component(Component::new(|ctx| {
    ctx.provide_named("chain.c", Arc::new(10_u32))?;
    Ok(EffectOutput::None)
  }))?;
  prov_c.await_active().await?;

  let ev_b = Arc::clone(&events);
  let prov_b = root.use_component(Component::new(move |ctx| {
    ctx.provide_named_alias("chain.b", "chain.c")?;
    let ev = Arc::clone(&ev_b);
    ctx.effect(
      move || {
        Ok(EffectOutput::async_fn(move || async move {
          ev.lock().unwrap().push("b:disposed");
          Ok(())
        }))
      },
      Some("b-dispose"),
    )?;
    Ok(EffectOutput::None)
  }))?;
  prov_b.await_active().await?;

  let prov_a = root.use_component(Component::new(|ctx| {
    ctx.provide_named_alias("chain.a", "chain.b")?;
    Ok(EffectOutput::None)
  }))?;
  prov_a.await_active().await?;

  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let etx = Arc::new(Mutex::new(Some(entered_tx)));
  let rrx = Arc::new(Mutex::new(Some(release_rx)));
  let ev_consumer = Arc::clone(&events);
  let runs = Arc::new(AtomicUsize::new(0));
  let r = Arc::clone(&runs);
  let consumer = root.inject(Inject::empty().with_name("chain.a"), move |ctx| {
    assert_eq!(*ctx.service_named::<u32>("chain.a")?, 10);
    r.fetch_add(1, Ordering::SeqCst);
    let (etx, rrx, ev) = (Arc::clone(&etx), Arc::clone(&rrx), Arc::clone(&ev_consumer));
    Ok(EffectOutput::async_disposer(move || {
      let etx = etx.lock().unwrap().take();
      let rrx = rrx.lock().unwrap().take();
      Box::pin(async move {
        if let Some(tx) = etx {
          let _ = tx.send(());
        }
        if let Some(rx) = rrx {
          let _ = rx.await;
        }
        ev.lock().unwrap().push("consumer:disposed");
        Ok(())
      })
    }))
  })?;
  consumer.await_active().await?;
  assert_eq!(runs.load(Ordering::SeqCst), 1);

  let mut dispose_b = Box::pin(prov_b.dispose());
  tokio::select! {
    res = &mut dispose_b => panic!("middle alias provider disposed before consumer unloaded: {res:?}"),
    _ = entered_rx => {}
  }
  assert!(events.lock().unwrap().is_empty());

  let _ = release_tx.send(());
  dispose_b.await?;
  assert_eq!(events.lock().unwrap().as_slice(), &["consumer:disposed", "b:disposed"]);
  assert_eq!(consumer.state(), FiberState::Pending);

  // Re-providing intermediate hop reactivates consumer cleanly.
  let prov_b2 = root.use_component(Component::new(|ctx| {
    ctx.provide_named_alias("chain.b", "chain.c")?;
    Ok(EffectOutput::None)
  }))?;
  prov_b2.await_active().await?;
  consumer.await_active().await?;
  assert_eq!(runs.load(Ordering::SeqCst), 2);

  consumer.dispose().await?;
  prov_a.dispose().await?;
  prov_b2.dispose().await?;
  prov_c.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn alias_optional_dependency_disposal_waits_for_consumer_unload() -> Result<(), CoreError> {
  let root = Context::new();
  let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  let target = root.use_component(Component::new(|ctx| {
    ctx.provide_named("opt.raw", Arc::new(55_u32))?;
    Ok(EffectOutput::None)
  }))?;
  target.await_active().await?;

  let ev_alias = Arc::clone(&events);
  let alias_prov = root.use_component(Component::new(move |ctx| {
    ctx.provide_named_alias("opt.alias", "opt.raw")?;
    let ev = Arc::clone(&ev_alias);
    ctx.effect(
      move || {
        Ok(EffectOutput::async_fn(move || async move {
          ev.lock().unwrap().push("opt-alias:disposed");
          Ok(())
        }))
      },
      Some("opt-alias-dispose"),
    )?;
    Ok(EffectOutput::None)
  }))?;
  alias_prov.await_active().await?;

  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let etx = Arc::new(Mutex::new(Some(entered_tx)));
  let rrx = Arc::new(Mutex::new(Some(release_rx)));
  let ev_consumer = Arc::clone(&events);
  let seen = Arc::new(Mutex::new(Vec::<Option<u32>>::new()));
  let s = Arc::clone(&seen);
  let consumer = root.inject(Inject::empty().optional_name("opt.alias"), move |ctx| {
    let val = ctx.get_named::<u32>("opt.alias").map(|v| *v);
    s.lock().unwrap().push(val);
    let (etx, rrx, ev) = (Arc::clone(&etx), Arc::clone(&rrx), Arc::clone(&ev_consumer));
    Ok(EffectOutput::async_disposer(move || {
      let etx = etx.lock().unwrap().take();
      let rrx = rrx.lock().unwrap().take();
      Box::pin(async move {
        if let Some(tx) = etx {
          let _ = tx.send(());
        }
        if let Some(rx) = rrx {
          let _ = rx.await;
        }
        ev.lock().unwrap().push("opt-consumer:disposed");
        Ok(())
      })
    }))
  })?;
  consumer.await_active().await?;
  assert_eq!(seen.lock().unwrap().as_slice(), &[Some(55)]);

  let mut dispose_alias = Box::pin(alias_prov.dispose());
  tokio::select! {
    res = &mut dispose_alias => panic!("optional alias provider disposed before consumer unloaded: {res:?}"),
    _ = entered_rx => {}
  }
  assert!(events.lock().unwrap().is_empty());

  let _ = release_tx.send(());
  dispose_alias.await?;
  assert_eq!(events.lock().unwrap().as_slice(), &["opt-consumer:disposed", "opt-alias:disposed"]);

  consumer.await_active().await?;
  assert_eq!(seen.lock().unwrap().as_slice(), &[Some(55), None]);

  consumer.dispose().await?;
  target.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn alias_concurrent_disposal_during_run_apply_rolls_back_and_reevaluates() -> Result<(), CoreError> {
  let root = Context::new();
  let target = root.use_component(Component::new(|ctx| {
    ctx.provide_named("race.target", Arc::new(7_u32))?;
    Ok(EffectOutput::None)
  }))?;
  target.await_active().await?;

  for _ in 0..64 {
    let alias_prov = root.use_component(Component::new(|ctx| {
      ctx.provide_named_alias("race.alias", "race.target")?;
      Ok(EffectOutput::None)
    }))?;
    alias_prov.await_active().await?;

    let consumer = root.inject(Inject::empty().with_name("race.alias"), |ctx| {
      let _ = ctx.service_named::<u32>("race.alias")?;
      Ok(EffectOutput::None)
    })?;

    alias_prov.dispose().await?;
    root.flush().await;
    assert_eq!(consumer.state(), FiberState::Pending);
    consumer.dispose().await?;
  }

  target.dispose().await?;
  Ok(())
}

#[test]
fn lazy_service_cross_thread_two_node_cycle_returns_circular_dependency() -> Result<(), CoreError> {
  struct XThreadA;
  struct XThreadB;
  cordis_core::impl_service!(XThreadA => "lazy.xthread.a");
  cordis_core::impl_service!(XThreadB => "lazy.xthread.b");

  let root = Context::new();
  let barrier = Arc::new(Barrier::new(2));
  let (b1, b2) = (Arc::clone(&barrier), Arc::clone(&barrier));
  let (first_a, first_b) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true)));
  let _da = root.provide_lazy::<XThreadA, _>(move |ctx| {
    if first_a.swap(false, Ordering::SeqCst) {
      b1.wait();
    }
    let _ = ctx.service::<XThreadB>()?;
    Ok(Arc::new(XThreadA))
  })?;
  let _db = root.provide_lazy::<XThreadB, _>(move |ctx| {
    if first_b.swap(false, Ordering::SeqCst) {
      b2.wait();
    }
    let _ = ctx.service::<XThreadA>()?;
    Ok(Arc::new(XThreadB))
  })?;

  let (r1, r2) = (root.clone(), root.clone());
  let (res_a, res_b) = std::thread::scope(|s| {
    let ha = s.spawn(move || r1.service::<XThreadA>().map(|_| ()));
    let hb = s.spawn(move || r2.service::<XThreadB>().map(|_| ()));
    (ha.join().unwrap(), hb.join().unwrap())
  });

  assert!(matches!(res_a, Err(CoreError::CircularDependency { .. })), "expected CircularDependency for A, got {res_a:?}");
  assert!(matches!(res_b, Err(CoreError::CircularDependency { .. })), "expected CircularDependency for B, got {res_b:?}");
  let has_both =
    [&res_a, &res_b].iter().any(|r| matches!(r, Err(CoreError::CircularDependency { cycle, .. }) if cycle.iter().any(|n| n == "lazy.xthread.a") && cycle.iter().any(|n| n == "lazy.xthread.b")));
  assert!(has_both, "expected cross-thread cycle names in error: a={res_a:?}, b={res_b:?}");
  Ok(())
}

#[test]
fn lazy_service_cross_thread_three_node_cycle_returns_circular_dependency() -> Result<(), CoreError> {
  struct X3A;
  struct X3B;
  struct X3C;
  cordis_core::impl_service!(X3A => "lazy.x3.a");
  cordis_core::impl_service!(X3B => "lazy.x3.b");
  cordis_core::impl_service!(X3C => "lazy.x3.c");

  let root = Context::new();
  let barrier = Arc::new(Barrier::new(3));
  let (ba, bb, bc) = (Arc::clone(&barrier), Arc::clone(&barrier), Arc::clone(&barrier));
  let (fa, fb, fc) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true)));
  let _da = root.provide_lazy::<X3A, _>(move |ctx| {
    if fa.swap(false, Ordering::SeqCst) {
      ba.wait();
    }
    let _ = ctx.service::<X3B>()?;
    Ok(Arc::new(X3A))
  })?;
  let _db = root.provide_lazy::<X3B, _>(move |ctx| {
    if fb.swap(false, Ordering::SeqCst) {
      bb.wait();
    }
    let _ = ctx.service::<X3C>()?;
    Ok(Arc::new(X3B))
  })?;
  let _dc = root.provide_lazy::<X3C, _>(move |ctx| {
    if fc.swap(false, Ordering::SeqCst) {
      bc.wait();
    }
    let _ = ctx.service::<X3A>()?;
    Ok(Arc::new(X3C))
  })?;

  let (ra, rb, rc) = (root.clone(), root.clone(), root.clone());
  let (ea, eb, ec) = std::thread::scope(|s| {
    let ha = s.spawn(move || ra.service::<X3A>().map(|_| ()));
    let hb = s.spawn(move || rb.service::<X3B>().map(|_| ()));
    let hc = s.spawn(move || rc.service::<X3C>().map(|_| ()));
    (ha.join().unwrap(), hb.join().unwrap(), hc.join().unwrap())
  });

  for res in [&ea, &eb, &ec] {
    assert!(matches!(res, Err(CoreError::CircularDependency { .. })), "expected CircularDependency, got {res:?}");
  }
  let has_all_three = [&ea, &eb, &ec].iter().any(|r| {
    matches!(
      r,
      Err(CoreError::CircularDependency { cycle, .. })
        if cycle.iter().any(|n| n == "lazy.x3.a")
          && cycle.iter().any(|n| n == "lazy.x3.b")
          && cycle.iter().any(|n| n == "lazy.x3.c")
    )
  });
  assert!(has_all_three, "expected 3-node cycle names in error: a={ea:?}, b={eb:?}, c={ec:?}");
  Ok(())
}

#[test]
fn lazy_service_independent_factories_initialize_concurrently() -> Result<(), CoreError> {
  struct IndepA(u32);
  struct IndepB(u32);
  cordis_core::impl_service!(IndepA => "lazy.indep.a");
  cordis_core::impl_service!(IndepB => "lazy.indep.b");

  let root = Context::new();
  let overlap_barrier = Arc::new(Barrier::new(2));
  let (ba, bb) = (Arc::clone(&overlap_barrier), Arc::clone(&overlap_barrier));
  let calls_a = Arc::new(AtomicUsize::new(0));
  let calls_b = Arc::new(AtomicUsize::new(0));
  let (ca, cb) = (Arc::clone(&calls_a), Arc::clone(&calls_b));

  let _da = root.provide_lazy::<IndepA, _>(move |_| {
    ca.fetch_add(1, Ordering::SeqCst);
    ba.wait();
    Ok(Arc::new(IndepA(101)))
  })?;
  let _db = root.provide_lazy::<IndepB, _>(move |_| {
    cb.fetch_add(1, Ordering::SeqCst);
    bb.wait();
    Ok(Arc::new(IndepB(202)))
  })?;

  let start = Arc::new(Barrier::new(4));
  let (a1, a2, b1, b2) = std::thread::scope(|s| {
    let (r1, r2, r3, r4) = (root.clone(), root.clone(), root.clone(), root.clone());
    let (s1, s2, s3, s4) = (Arc::clone(&start), Arc::clone(&start), Arc::clone(&start), Arc::clone(&start));
    let h1 = s.spawn(move || {
      s1.wait();
      r1.service::<IndepA>().unwrap().into_inner()
    });
    let h2 = s.spawn(move || {
      s2.wait();
      r2.service::<IndepA>().unwrap().into_inner()
    });
    let h3 = s.spawn(move || {
      s3.wait();
      r3.service::<IndepB>().unwrap().into_inner()
    });
    let h4 = s.spawn(move || {
      s4.wait();
      r4.service::<IndepB>().unwrap().into_inner()
    });
    (h1.join().unwrap(), h2.join().unwrap(), h3.join().unwrap(), h4.join().unwrap())
  });

  assert_eq!((calls_a.load(Ordering::SeqCst), calls_b.load(Ordering::SeqCst)), (1, 1));
  assert!(Arc::ptr_eq(&a1, &a2) && a1.0 == 101);
  assert!(Arc::ptr_eq(&b1, &b2) && b1.0 == 202);
  Ok(())
}

#[test]
fn lazy_service_panic_unwind_wakes_waiters_cleanly() -> Result<(), CoreError> {
  struct PanicLazy(u32);
  cordis_core::impl_service!(PanicLazy => "lazy.panic.wake");

  for _ in 0..32 {
    let root = Context::new();
    let attempts = Arc::new(AtomicUsize::new(0));
    let factory_entered = Arc::new(Barrier::new(2));
    let (att, fe) = (Arc::clone(&attempts), Arc::clone(&factory_entered));
    let _d = root.provide_lazy::<PanicLazy, _>(move |_| {
      if att.fetch_add(1, Ordering::SeqCst) == 0 {
        fe.wait();
        panic!("boom during lazy init");
      }
      Ok(Arc::new(PanicLazy(42)))
    })?;

    let (r1, r2, fe2) = (root.clone(), root.clone(), Arc::clone(&factory_entered));
    let (res1, res2) = std::thread::scope(|s| {
      let h1 = s.spawn(move || r1.service::<PanicLazy>().map(|v| v.0));
      let h2 = s.spawn(move || {
        fe2.wait();
        r2.service::<PanicLazy>().map(|v| v.0)
      });
      (h1.join().unwrap(), h2.join().unwrap())
    });

    assert!(matches!(res1, Err(CoreError::Panic(ref m)) if m.contains("boom during lazy init")), "unexpected res1: {res1:?}");
    assert_eq!(res2?, 42);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(root.service::<PanicLazy>()?.0, 42);
  }
  Ok(())
}

#[tokio::test]
async fn contender_wake_gated_on_restart_and_update_until_disposal() -> Result<(), CoreError> {
  let root = Context::new();
  let _d_err = root.on_error(|_| Ok(()))?;

  // 1. restart(): provider with async disposer keeps ownership while contender stays Failed
  let entered = Arc::new(Mutex::new(None::<tokio::sync::oneshot::Sender<()>>));
  let release = Arc::new(Mutex::new(None::<tokio::sync::oneshot::Receiver<()>>));
  let gen_counter = Arc::new(AtomicUsize::new(0));
  let (e_in, r_in, g_in) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&gen_counter));
  let provider = root.use_component(Component::new(move |ctx| {
    let n = g_in.fetch_add(1, Ordering::SeqCst) + 1;
    ctx.provide(Arc::new(Db { url: format!("owner-{n}") }))?;
    let (etx, rrx) = (Arc::clone(&e_in), Arc::clone(&r_in));
    Ok(EffectOutput::async_disposer(move || {
      let tx = etx.lock().unwrap().take();
      let rx = rrx.lock().unwrap().take();
      Box::pin(async move {
        if let Some(tx) = tx {
          let _ = tx.send(());
        }
        if let Some(rx) = rx {
          let _ = rx.await;
        }
        Ok(())
      })
    }))
  }))?;
  provider.await_active().await?;

  let contender_runs = Arc::new(AtomicUsize::new(0));
  let cr = Arc::clone(&contender_runs);
  let contender = root.use_component(Component::new(move |ctx| {
    cr.fetch_add(1, Ordering::SeqCst);
    ctx.provide(Arc::new(Db { url: "contender".into() }))?;
    Ok(EffectOutput::None)
  }))?;
  assert!(matches!(contender.await_active().await, Err(CoreError::AlreadyRegistered { .. })));
  assert_eq!(contender_runs.load(Ordering::SeqCst), 1);

  let (tx, rx) = tokio::sync::oneshot::channel();
  let (rel_tx, rel_rx) = tokio::sync::oneshot::channel();
  *entered.lock().unwrap() = Some(tx);
  *release.lock().unwrap() = Some(rel_rx);

  provider.restart()?;
  rx.await.unwrap();
  // While provider is mid-restart inside its async disposer, contender must not wake.
  assert_eq!(contender.state(), FiberState::Failed);
  assert_eq!(contender_runs.load(Ordering::SeqCst), 1);

  let _ = rel_tx.send(());
  provider.await_active().await?;
  assert_eq!(root.service::<Db>()?.url, "owner-2");
  assert_eq!(contender.state(), FiberState::Failed);
  assert_eq!(contender_runs.load(Ordering::SeqCst), 1);

  // Disposing provider wakes contender only after disposer completes.
  let (tx2, rx2) = tokio::sync::oneshot::channel();
  let (rel_tx2, rel_rx2) = tokio::sync::oneshot::channel();
  *entered.lock().unwrap() = Some(tx2);
  *release.lock().unwrap() = Some(rel_rx2);

  let mut disp_fut = Box::pin(provider.dispose());
  tokio::select! {
    res = &mut disp_fut => panic!("provider disposed before async disposer released: {res:?}"),
    _ = rx2 => {}
  }
  assert_eq!(contender.state(), FiberState::Failed);
  assert_eq!(contender_runs.load(Ordering::SeqCst), 1);

  let _ = rel_tx2.send(());
  disp_fut.await?;
  contender.await_active().await?;
  assert_eq!(root.service::<Db>()?.url, "contender");
  contender.dispose().await?;

  // 2. update(): config update restart must not let contender steal the service
  let upd_entered = Arc::new(Mutex::new(None::<tokio::sync::oneshot::Sender<()>>));
  let upd_release = Arc::new(Mutex::new(None::<tokio::sync::oneshot::Receiver<()>>));
  let (ue, ur) = (Arc::clone(&upd_entered), Arc::clone(&upd_release));
  let upd_provider = root.use_component_with(
    Component::with_config::<String, _>(move |ctx, cfg| {
      ctx.provide(Arc::new(Db { url: (*cfg).clone() }))?;
      let (etx, rrx) = (Arc::clone(&ue), Arc::clone(&ur));
      Ok(EffectOutput::async_disposer(move || {
        let tx = etx.lock().unwrap().take();
        let rx = rrx.lock().unwrap().take();
        Box::pin(async move {
          if let Some(tx) = tx {
            let _ = tx.send(());
          }
          if let Some(rx) = rx {
            let _ = rx.await;
          }
          Ok(())
        })
      }))
    }),
    Arc::new("cfg-v1".to_owned()),
    cordis_core::FiberOptions::default(),
  )?;
  upd_provider.await_active().await?;

  let upd_contender = root.use_component(Component::new(|ctx| {
    ctx.provide(Arc::new(Db { url: "upd-contender".into() }))?;
    Ok(EffectOutput::None)
  }))?;
  assert!(matches!(upd_contender.await_active().await, Err(CoreError::AlreadyRegistered { .. })));

  let (utx, urx) = tokio::sync::oneshot::channel();
  let (urel_tx, urel_rx) = tokio::sync::oneshot::channel();
  *upd_entered.lock().unwrap() = Some(utx);
  *upd_release.lock().unwrap() = Some(urel_rx);

  let mut upd_fut = upd_provider.update(Arc::new("cfg-v2".to_owned()));
  tokio::select! {
    res = &mut upd_fut => panic!("update finished before async disposer released: {res:?}"),
    _ = urx => {}
  }
  assert_eq!(upd_contender.state(), FiberState::Failed);

  let _ = urel_tx.send(());
  upd_fut.await?;
  assert_eq!(root.service::<Db>()?.url, "cfg-v2");
  assert_eq!(upd_contender.state(), FiberState::Failed);

  upd_provider.dispose().await?;
  upd_contender.await_active().await?;
  assert_eq!(root.service::<Db>()?.url, "upd-contender");
  upd_contender.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn contender_wake_gated_on_temp_dep_loss_mid_unload_and_pending_disposal() -> Result<(), CoreError> {
  let root = Context::new();
  let _d_err = root.on_error(|_| Ok(()))?;

  // 1. Temporary dependency loss + disposal while Pending
  let calc_d1 = root.provide(Arc::new(Calc { factor: 2 }))?;
  let provider = root.use_component(
    Component::new(|ctx| {
      let c = ctx.service::<Calc>()?;
      ctx.provide(Arc::new(Db { url: format!("dep-owner-{}", c.factor) }))?;
      Ok(EffectOutput::None)
    })
    .require::<Calc>(),
  )?;
  provider.await_active().await?;

  let contender = root.use_component(Component::new(|ctx| {
    ctx.provide(Arc::new(Db { url: "dep-contender".into() }))?;
    Ok(EffectOutput::None)
  }))?;
  assert!(matches!(contender.await_active().await, Err(CoreError::AlreadyRegistered { .. })));

  // Lose Calc: provider settles into Pending, so withheld keys wake contender to claim Db.
  calc_d1.dispose().await?;
  root.flush().await;
  assert_eq!(provider.state(), FiberState::Pending);
  contender.await_active().await?;
  assert_eq!(root.service::<Db>()?.url, "dep-contender");

  // Restore Calc while contender owns Db: provider fails with AlreadyRegistered.
  let calc_d2 = root.provide(Arc::new(Calc { factor: 5 }))?;
  assert!(matches!(provider.await_active().await, Err(CoreError::AlreadyRegistered { .. })));
  assert_eq!(root.service::<Db>()?.url, "dep-contender");

  // Dispose contender: provider wakes up and reclaims Db.
  contender.dispose().await?;
  provider.await_active().await?;
  assert_eq!(root.service::<Db>()?.url, "dep-owner-5");

  // Clean up before section 2.
  provider.dispose().await?;
  calc_d2.dispose().await?;

  // 2. Mid-unload disposal: restart begins unloading, then dispose() arrives during async disposer
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let etx = Arc::new(Mutex::new(Some(entered_tx)));
  let rrx = Arc::new(Mutex::new(Some(release_rx)));
  let mid_provider = root.use_component(Component::new(move |ctx| {
    ctx.provide(Arc::new(Db { url: "mid-owner".into() }))?;
    let (e, r) = (Arc::clone(&etx), Arc::clone(&rrx));
    Ok(EffectOutput::async_disposer(move || {
      let tx = e.lock().unwrap().take();
      let rx = r.lock().unwrap().take();
      Box::pin(async move {
        if let Some(tx) = tx {
          let _ = tx.send(());
        }
        if let Some(rx) = rx {
          let _ = rx.await;
        }
        Ok(())
      })
    }))
  }))?;
  mid_provider.await_active().await?;

  let mid_contender = root.use_component(Component::new(|ctx| {
    ctx.provide(Arc::new(Db { url: "mid-contender".into() }))?;
    Ok(EffectOutput::None)
  }))?;
  assert!(matches!(mid_contender.await_active().await, Err(CoreError::AlreadyRegistered { .. })));

  mid_provider.restart()?;
  entered_rx.await.unwrap();
  let mut mid_disp = Box::pin(mid_provider.dispose());
  tokio::select! {
    biased;
    res = &mut mid_disp => panic!("mid-unload provider disposed before async disposer released: {res:?}"),
    () = std::future::ready(()) => {}
  }
  assert!(mid_provider.is_disposed());
  assert_eq!(mid_contender.state(), FiberState::Failed);

  let _ = release_tx.send(());
  mid_disp.await?;
  mid_contender.await_active().await?;
  assert_eq!(root.service::<Db>()?.url, "mid-contender");
  mid_contender.dispose().await?;

  // 3. Manual Disposable::dispose() on active fiber with async disposer wakes contender immediately
  let manual_disp = Arc::new(Mutex::new(None::<cordis_core::Disposable>));
  let disposer_ran = Arc::new(AtomicBool::new(false));
  let (md, dr) = (Arc::clone(&manual_disp), Arc::clone(&disposer_ran));
  let active_provider = root.use_component(Component::new(move |ctx| {
    let d = ctx.provide(Arc::new(Db { url: "manual-owner".into() }))?;
    *md.lock().unwrap() = Some(d);
    let dr2 = Arc::clone(&dr);
    Ok(EffectOutput::async_fn(move || async move {
      dr2.store(true, Ordering::SeqCst);
      Ok(())
    }))
  }))?;
  active_provider.await_active().await?;

  let manual_contender = root.use_component(Component::new(|ctx| {
    ctx.provide(Arc::new(Db { url: "manual-contender".into() }))?;
    Ok(EffectOutput::None)
  }))?;
  assert!(matches!(manual_contender.await_active().await, Err(CoreError::AlreadyRegistered { .. })));

  let d = manual_disp.lock().unwrap().take().expect("provider disposable");
  d.dispose().await?;
  manual_contender.await_active().await?;
  assert_eq!(root.service::<Db>()?.url, "manual-contender");
  assert_eq!(active_provider.state(), FiberState::Active);
  assert!(!disposer_ran.load(Ordering::SeqCst));

  manual_contender.dispose().await?;
  active_provider.dispose().await?;
  assert!(disposer_ran.load(Ordering::SeqCst));
  Ok(())
}

#[test]
fn alias_multihop_mirror_sync_concurrent_intermediate_unregister_never_serves_stale() -> Result<(), CoreError> {
  struct MirrorHopSvc(usize);
  cordis_core::impl_service!(MirrorHopSvc => "alias.race.top");

  let root = Context::new();
  let _d_target = root.provide_named("alias.race.target", Arc::new(MirrorHopSvc(0)))?;

  for round in 1..=256usize {
    let d_mid = root.provide_named_alias("alias.race.mid", "alias.race.target")?;
    let d_top = root.provide_alias::<MirrorHopSvc>("alias.race.mid")?;
    assert_eq!(root.service::<MirrorHopSvc>()?.0, round - 1);

    let barrier = Arc::new(Barrier::new(2));
    let (r1, b1, b2) = (root.clone(), Arc::clone(&barrier), Arc::clone(&barrier));
    std::thread::scope(|s| {
      let h_sync = s.spawn(move || {
        b1.wait();
        for step in 0..8usize {
          let _ = r1.set_named("alias.race.target", Arc::new(MirrorHopSvc(round * 10 + step)));
        }
      });
      let h_unreg = s.spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        b2.wait();
        rt.block_on(d_mid.dispose()).unwrap();
      });
      h_sync.join().unwrap();
      h_unreg.join().unwrap();
    });

    assert!(root.get_service::<MirrorHopSvc>().is_none(), "stale typed mirror survived intermediate unregister in round {round}");
    assert!(matches!(root.service::<MirrorHopSvc>(), Err(CoreError::NotProvided(_))), "stale service() survived intermediate unregister in round {round}");

    root.set_named("alias.race.target", Arc::new(MirrorHopSvc(round)))?;
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    rt.block_on(d_top.dispose())?;
  }
  Ok(())
}

#[tokio::test]
async fn fiber_and_component_reconciliation_helpers() -> Result<(), CoreError> {
  let root = Context::new();
  assert!(!root.fiber().is_disposed());
  // begin_dispose is a no-op on root
  root.fiber().begin_dispose();
  assert!(!root.fiber().is_disposed());
  assert!(root.fiber().is_ready());

  let comp = Component::new(|ctx| {
    ctx.provide(Arc::new(Db { url: "helper-db".into() }))?;
    Ok(EffectOutput::None)
  })
  .provide_service::<Db>()
  .with_provide(["db", "extra.svc"]);
  assert_eq!(comp.provide_deps(), &["db".to_owned(), "extra.svc".to_owned()]);

  let provider_comp = Component::new(|ctx| {
    ctx.provide(Arc::new(Db { url: "helper-db".into() }))?;
    Ok(EffectOutput::None)
  })
  .provide_service::<Db>();
  assert_eq!(provider_comp.provide_deps(), &["db".to_owned()]);

  assert!(root.service_provider("db").is_none());
  let fiber = root.use_component(provider_comp)?;
  fiber.await_active().await?;
  assert!(!fiber.is_disposed());
  assert_eq!(root.service_provider("db").map(|f| f.id()), Some(fiber.id()));

  let iso = root.isolate::<Db>(Some(RealmId::new()));
  assert!(iso.service_provider("db").is_none());
  let d_iso = iso.provide(Arc::new(Db { url: "iso-db".into() }))?;
  assert_ne!(iso.fiber().id(), root.fiber().id());
  assert_eq!(iso.service_provider("db").map(|f| f.id()), Some(iso.fiber().id()));
  d_iso.dispose().await?;
  assert!(iso.service_provider("db").is_none());

  assert!(fiber.is_ready());
  assert!(root.get_service::<Db>().is_some());
  fiber.begin_dispose();
  assert!(fiber.is_disposed());
  assert!(!fiber.is_ready());
  assert!(root.get_service::<Db>().is_none());
  assert!(matches!(fiber.restart(), Err(CoreError::Disposed)));
  fiber.dispose().await?;
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert!(root.service_provider("db").is_none());
  Ok(())
}

#[tokio::test]
async fn fiber_begin_dispose_blocks_readiness_lookups_dependents_and_preserves_updating_readiness() -> Result<(), CoreError> {
  use tokio::sync::Notify;

  let root = Context::new();
  assert!(root.fiber().is_ready());
  root.fiber().begin_dispose();
  assert!(root.fiber().is_ready());
  assert!(!root.fiber().is_disposed());

  let update_entered = Arc::new(Notify::new());
  let update_gate = Arc::new(Notify::new());
  let ue = Arc::clone(&update_entered);
  let ug = Arc::clone(&update_gate);
  let provider_comp = Component::new(move |ctx| {
    ctx.provide(Arc::new(Db { url: "teardown-db".into() }))?;
    let ue = Arc::clone(&ue);
    let ug = Arc::clone(&ug);
    ctx.fiber().on_update(move |_, next| {
      let ue = Arc::clone(&ue);
      let ug = Arc::clone(&ug);
      Box::pin(async move {
        ue.notify_one();
        ug.notified().await;
        next().await
      })
    })?;
    Ok(EffectOutput::None)
  })
  .provide_service::<Db>();

  let provider_fiber = root.use_component_with(provider_comp, Arc::new(1u32), cordis_core::FiberOptions::default())?;
  provider_fiber.await_active().await?;
  assert!(provider_fiber.is_ready());
  assert!(root.get_service::<Db>().is_some());

  // Enter Updating state: non-disposed Updating fiber must remain ready.
  let upd_fiber = provider_fiber.clone();
  let upd_task = tokio::spawn(async move { upd_fiber.update(Arc::new(2u32)).await });
  update_entered.notified().await;
  assert_eq!(provider_fiber.state(), FiberState::Updating);
  assert!(provider_fiber.is_ready());
  assert!(root.get_service::<Db>().is_some());

  // Calling begin_dispose while Updating must immediately clear readiness and hide services.
  provider_fiber.begin_dispose();
  assert!(provider_fiber.is_disposed());
  assert!(!provider_fiber.is_ready());
  assert!(root.get_service::<Db>().is_none());

  // A new dependent component started during teardown must stay Pending rather than attaching.
  let dep_ran = Arc::new(AtomicBool::new(false));
  let dr = Arc::clone(&dep_ran);
  let dep_comp = Component::new(move |_| {
    dr.store(true, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_inject(Inject::of::<Db>());
  let dep_fiber = root.use_component(dep_comp)?;
  assert_eq!(dep_fiber.settle().await, FiberSnapshot::Pending { missing: vec!["db".to_owned()], contended: Vec::new() });
  assert!(!dep_ran.load(Ordering::SeqCst));

  update_gate.notify_waiters();
  let _ = upd_task.await.unwrap();
  provider_fiber.dispose().await?;
  dep_fiber.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn transient_service_providers_distinct_instances_cycles_panics_check_realm_and_disposal() -> Result<(), CoreError> {
  struct TrSvc(usize);
  cordis_core::impl_service!(TrSvc => "tr_svc");

  struct CheckedTr(usize);
  impl Service for CheckedTr {
    const NAME: &'static str = "checked_tr";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, ctx: &Context) -> bool {
      ctx.get_service::<Db>().is_some()
    }
  }

  struct CycA;
  cordis_core::impl_service!(CycA => "cyc_a");
  struct CycB;
  cordis_core::impl_service!(CycB => "cyc_b");

  let root = Context::new();
  let calls = Arc::new(AtomicUsize::new(0));
  let c1 = Arc::clone(&calls);
  let d_tr = root.provide_transient::<TrSvc, _>(move |_| {
    let n = c1.fetch_add(1, Ordering::SeqCst) + 1;
    Ok(Arc::new(TrSvc(n)))
  })?;

  // Every lookup creates a fresh distinct Arc without promoting to eager.
  let a = root.service::<TrSvc>()?;
  let b = root.get_service::<TrSvc>().unwrap();
  let c = root.with_service::<TrSvc, _>(|s| s.0)?;
  assert_eq!((a.0, b.0, c), (1, 2, 3));
  assert!(!std::ptr::eq(&*a, &*b));
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  // Named transient service + alias to transient service
  let named_calls = Arc::new(AtomicUsize::new(0));
  let nc = Arc::clone(&named_calls);
  let d_named = root.provide_named_transient("tr.named", move |_| {
    let n = nc.fetch_add(1, Ordering::SeqCst) + 1;
    Ok(Arc::new(n))
  })?;
  let n1 = root.service_named::<usize>("tr.named")?;
  let n2 = root.get_named::<usize>("tr.named").unwrap();
  let n3 = root.with_service_named::<usize, _>("tr.named", |v| *v)?;
  assert_eq!((*n1, *n2, n3), (1, 2, 3));
  assert!(!std::ptr::eq(&*n1, &*n2));

  let d_alias = root.provide_named_alias("tr.alias", "tr.named")?;
  let al1 = root.service_named::<usize>("tr.alias")?;
  let al2 = root.service_named::<usize>("tr.alias")?;
  assert_eq!((*al1, *al2), (4, 5));
  assert!(!std::ptr::eq(&*al1, &*al2));
  d_alias.dispose().await?;
  d_named.dispose().await?;
  assert!(root.get_named::<usize>("tr.named").is_none());

  // Re-entrant self cycle and mutual cycle detection
  let d_self = root.provide_transient::<CycA, _>(move |ctx| {
    let _ = ctx.service::<CycA>()?;
    Ok(Arc::new(CycA))
  })?;
  assert!(matches!(root.service::<CycA>(), Err(CoreError::CircularDependency { .. })));
  d_self.dispose().await?;

  let d_ca = root.provide_transient::<CycA, _>(move |ctx| {
    let _ = ctx.service::<CycB>()?;
    Ok(Arc::new(CycA))
  })?;
  let d_cb = root.provide_transient::<CycB, _>(move |ctx| {
    let _ = ctx.service::<CycA>()?;
    Ok(Arc::new(CycB))
  })?;
  assert!(matches!(root.service::<CycA>(), Err(CoreError::CircularDependency { .. })));
  d_ca.dispose().await?;
  d_cb.dispose().await?;

  // Panic catching in transient factory
  let d_panic = root.provide_named_transient::<usize, _>("tr.panic", |_| panic!("transient factory boom"))?;
  assert!(matches!(root.service_named::<usize>("tr.panic"), Err(CoreError::Panic(ref msg)) if msg.contains("transient factory boom")));
  d_panic.dispose().await?;

  // Service::check gating
  let d_chk = root.provide_transient::<CheckedTr, _>(|_| Ok(Arc::new(CheckedTr(7))))?;
  assert!(root.get_service::<CheckedTr>().is_none());
  let d_db = root.provide(Arc::new(Db { url: "ok".into() }))?;
  assert_eq!(root.service::<CheckedTr>()?.0, 7);
  d_db.dispose().await?;
  d_chk.dispose().await?;

  // Realm isolation
  let iso = root.isolate::<TrSvc>(Some(RealmId::new()));
  assert!(iso.get_service::<TrSvc>().is_none());
  let d_iso = iso.provide_transient::<TrSvc, _>(|_| Ok(Arc::new(TrSvc(99))))?;
  assert_eq!(iso.service::<TrSvc>()?.0, 99);
  assert_eq!(root.service::<TrSvc>()?.0, 4);
  d_iso.dispose().await?;

  // Disposal unregisters transient provider
  d_tr.dispose().await?;
  assert!(root.get_service::<TrSvc>().is_none());
  assert_eq!(root.service::<TrSvc>().unwrap_err(), CoreError::NotProvided("tr_svc".into()));
  Ok(())
}

#[tokio::test]
async fn striped_admission_epochs_and_concurrent_service_cell_churn() -> Result<(), CoreError> {
  use std::sync::atomic::AtomicBool;

  struct StableSvc(u64);
  cordis_core::impl_service!(StableSvc => "w34.stable.svc");

  struct ChurnSvc(u64);
  cordis_core::impl_service!(ChurnSvc => "w34.churn.svc");

  let root = cordis_core::RootHandle::new();
  let _d_stable = root.provide(Arc::new(StableSvc(42)))?;

  let child_ctx_slot = Arc::new(Mutex::new(None::<Context>));
  let ccs = Arc::clone(&child_ctx_slot);
  let consumer = root.use_component(
    Component::new(move |ctx| {
      *ccs.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .with_name("w34-consumer")
    .with_inject(Inject::from_names([StableSvc::NAME])),
  )?;
  assert_eq!(consumer.settle().await, FiberSnapshot::Active);
  let child_ctx = child_ctx_slot.lock().unwrap().clone().unwrap();
  assert_eq!(child_ctx.service::<StableSvc>()?.0, 42);

  // Churn an unrelated service concurrently while worker threads resolve StableSvc and ChurnSvc.
  let done = Arc::new(AtomicBool::new(false));
  let mut workers = Vec::new();
  for _ in 0..4 {
    let c = child_ctx.clone();
    let r = root.context().clone();
    let d = Arc::clone(&done);
    workers.push(std::thread::spawn(move || {
      let mut reads = 0usize;
      while !d.load(Ordering::Relaxed) {
        assert_eq!(c.with_service::<StableSvc, _>(|s| s.0).unwrap(), 42);
        if let Ok(v) = r.with_service::<ChurnSvc, _>(|s| s.0) {
          assert!(v >= 1);
        }
        reads += 1;
      }
      reads
    }));
  }

  for i in 1..=200u64 {
    let d_churn = root.provide(Arc::new(ChurnSvc(i)))?;
    root.set_service(Arc::new(ChurnSvc(i + 1000)))?;
    d_churn.dispose().await?;
  }

  // Also exercise unique-key churn to trigger dormant cell pruning on COW inserts.
  for i in 0..128usize {
    let name = format!("w34.ephemeral.{i}");
    let d = root.provide_named(name.clone(), Arc::new(i))?;
    assert_eq!(*root.service_named::<usize>(&name)?, i);
    d.dispose().await?;
    assert!(root.get_named::<usize>(&name).is_none());
  }

  done.store(true, Ordering::Relaxed);
  for w in workers {
    assert!(w.join().unwrap() > 0);
  }

  consumer.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn scoped_service_shared_across_descendants_aliases_and_meta() -> Result<(), CoreError> {
  struct ReqLogger {
    req_id: String,
    seq: usize,
  }
  impl Service for ReqLogger {
    const NAME: &'static str = "w34b.req_logger";
    type Metadata = String;
  }
  struct ReqHandler {
    logger: Arc<ReqLogger>,
  }
  impl Service for ReqHandler {
    const NAME: &'static str = "w34b.req_handler";
    type Metadata = ();
  }
  struct LoggerAlias;
  impl Service for LoggerAlias {
    const NAME: &'static str = "w34b.req_logger_alias";
    type Metadata = ();
  }
  struct OtherSvc;
  impl Service for OtherSvc {
    const NAME: &'static str = "w34b.other_iso";
    type Metadata = ();
  }

  let root = Context::new();
  let logger_calls = Arc::new(AtomicUsize::new(0));
  let lc = Arc::clone(&logger_calls);
  let _d_logger = root.provide_scoped::<ReqLogger, _>(move |ctx| {
    let seq = lc.fetch_add(1, Ordering::SeqCst) + 1;
    let req_id = ctx.meta::<String>("req_id").map_or_else(|| "missing".to_owned(), |s| (*s).clone());
    Ok(Arc::new(ReqLogger { req_id, seq }))
  })?;
  let _d_alias = root.provide_named_alias("w34b.logger_named_alias", ReqLogger::NAME)?;
  let _d_typed_alias = root.provide_alias::<LoggerAlias>(ReqLogger::NAME)?;
  let _d_handler = root.provide_scoped::<ReqHandler, _>(|ctx| {
    let logger = ctx.service::<ReqLogger>()?.into_inner();
    Ok(Arc::new(ReqHandler { logger }))
  })?;
  let named_calls = Arc::new(AtomicUsize::new(0));
  let nc = Arc::clone(&named_calls);
  let _d_named = root.provide_named_scoped("w34b.named_scoped", move |ctx| {
    let n = nc.fetch_add(1, Ordering::SeqCst) + 1;
    let tag = ctx.meta::<String>("req_id").map_or_else(|| "none".to_owned(), |s| (*s).clone());
    Ok(Arc::new(format!("{tag}:{n}")))
  })?;

  let req = root.with_child_scope().extend_with("req_id", "req-42".to_owned());
  let ext = req.extend();
  let iso = req.isolate::<OtherSvc>(Some(RealmId::new()));
  let icp = req.intercept::<ReqLogger>("trace".to_owned());

  let h = req.service::<ReqHandler>()?.into_inner();
  let l1 = req.service::<ReqLogger>()?.into_inner();
  let l2 = ext.service::<ReqLogger>()?.into_inner();
  let l3 = iso.service::<ReqLogger>()?.into_inner();
  let l4 = icp.service::<ReqLogger>()?.into_inner();
  let l_alias = ext.service_named::<ReqLogger>("w34b.logger_named_alias")?.into_inner();
  let l_with_seq = icp.with_service::<ReqLogger, _>(|l| (l.req_id.clone(), l.seq))?;
  let l_with_named_seq = iso.with_service_named::<ReqLogger, _>(ReqLogger::NAME, |l| l.seq)?;

  assert_eq!(logger_calls.load(Ordering::SeqCst), 1);
  assert!(Arc::ptr_eq(&h.logger, &l1));
  assert!(Arc::ptr_eq(&l1, &l2));
  assert!(Arc::ptr_eq(&l1, &l3));
  assert!(Arc::ptr_eq(&l1, &l4));
  assert!(Arc::ptr_eq(&l1, &l_alias));
  assert_eq!(l_with_seq, ("req-42".to_owned(), 1));
  assert_eq!(l_with_named_seq, 1);
  assert_eq!(icp.service::<ReqLogger>()?.resolve_intercept(), "trace");

  let n1 = req.service_named::<String>("w34b.named_scoped")?.into_inner();
  let n2 = ext.service_named::<String>("w34b.named_scoped")?.into_inner();
  let n3 = icp.with_service_named::<String, _>("w34b.named_scoped", Clone::clone)?;
  assert_eq!(named_calls.load(Ordering::SeqCst), 1);
  assert!(Arc::ptr_eq(&n1, &n2));
  assert_eq!(n3, "req-42:1");
  Ok(())
}

#[tokio::test]
async fn scoped_service_sibling_nested_isolation_and_deterministic_drop() -> Result<(), CoreError> {
  struct TrackedScoped {
    id: usize,
    drops: Arc<AtomicUsize>,
  }
  impl Drop for TrackedScoped {
    fn drop(&mut self) {
      self.drops.fetch_add(1, Ordering::SeqCst);
    }
  }
  impl Service for TrackedScoped {
    const NAME: &'static str = "w34b.tracked_scoped";
    type Metadata = ();
  }

  let root = Context::new();
  let next_id = Arc::new(AtomicUsize::new(0));
  let drops = Arc::new(AtomicUsize::new(0));
  let ni = Arc::clone(&next_id);
  let dr = Arc::clone(&drops);
  let _d = root.provide_scoped::<TrackedScoped, _>(move |_| {
    let id = ni.fetch_add(1, Ordering::SeqCst) + 1;
    Ok(Arc::new(TrackedScoped { id, drops: Arc::clone(&dr) }))
  })?;

  let scope_a = root.with_child_scope();
  let scope_a_clone = scope_a.extend();
  let scope_b = root.with_child_scope();
  let scope_nested = scope_a.with_child_scope();

  let a1 = scope_a.service::<TrackedScoped>()?.into_inner();
  let a2 = scope_a_clone.service::<TrackedScoped>()?.into_inner();
  let b1 = scope_b.service::<TrackedScoped>()?.into_inner();
  let n1 = scope_nested.service::<TrackedScoped>()?.into_inner();

  assert!(Arc::ptr_eq(&a1, &a2));
  assert!(!Arc::ptr_eq(&a1, &b1));
  assert!(!Arc::ptr_eq(&a1, &n1));
  assert!(!Arc::ptr_eq(&b1, &n1));
  assert_eq!((a1.id, b1.id, n1.id), (1, 2, 3));
  assert_eq!(drops.load(Ordering::SeqCst), 0);

  drop((a1, a2, scope_a));
  assert_eq!(drops.load(Ordering::SeqCst), 0, "scope_a_clone still keeps scope_a alive");
  drop(scope_a_clone);
  assert_eq!(drops.load(Ordering::SeqCst), 1, "dropping last handle of scope_a drops its scoped instance");

  drop((n1, scope_nested));
  assert_eq!(drops.load(Ordering::SeqCst), 2, "dropping nested scope drops its isolated instance");

  drop((b1, scope_b));
  assert_eq!(drops.load(Ordering::SeqCst), 3, "dropping sibling scope drops its instance");
  Ok(())
}

#[tokio::test]
async fn scoped_service_root_error_cycles_replacement_and_component_inject() -> Result<(), CoreError> {
  struct ScopedVal(usize);
  impl Service for ScopedVal {
    const NAME: &'static str = "w34b.scoped_val";
    type Metadata = ();
  }
  struct CycleA;
  impl Service for CycleA {
    const NAME: &'static str = "w34b.cycle_a";
    type Metadata = ();
  }
  struct CycleB;
  impl Service for CycleB {
    const NAME: &'static str = "w34b.cycle_b";
    type Metadata = ();
  }

  let root = Context::new();
  let d1 = root.provide_scoped::<ScopedVal, _>(|_| Ok(Arc::new(ScopedVal(1))))?;
  let _da = root.provide_named_alias("w34b.scoped_val_alias", ScopedVal::NAME)?;

  // Resolving on root Context without a child scope must return an explicit CoreError.
  let root_err = root.service::<ScopedVal>().unwrap_err();
  assert!(matches!(root_err, CoreError::Custom(ref m) if m.contains("child scope")), "unexpected root error: {root_err:?}");
  let alias_root_err = root.service_named::<ScopedVal>("w34b.scoped_val_alias").unwrap_err();
  assert!(matches!(alias_root_err, CoreError::Custom(ref m) if m.contains("child scope")), "unexpected alias root error: {alias_root_err:?}");

  // Provider unregistration & re-registration invalidates cached binding_id in an existing child scope.
  let req = root.with_child_scope();
  assert_eq!(req.service::<ScopedVal>()?.0, 1);
  d1.dispose().await?;
  assert!(matches!(req.service::<ScopedVal>(), Err(CoreError::NotProvided(_))));

  let d2 = root.provide_scoped::<ScopedVal, _>(|_| Ok(Arc::new(ScopedVal(2))))?;
  assert_eq!(req.service::<ScopedVal>()?.0, 2);

  // Component with Inject::of::<ScopedVal>() activates without materializing on root, then resolves in child scope.
  let comp_ctx_slot = Arc::new(Mutex::new(None::<Context>));
  let ccs = Arc::clone(&comp_ctx_slot);
  let fiber = root.use_component(
    Component::new(move |ctx| {
      *ccs.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .with_name("w34b-scoped-consumer")
    .with_inject(Inject::of::<ScopedVal>()),
  )?;
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let comp_ctx = comp_ctx_slot.lock().unwrap().clone().unwrap();
  assert!(matches!(comp_ctx.service::<ScopedVal>(), Err(CoreError::Custom(ref m)) if m.contains("child scope")));
  assert_eq!(comp_ctx.with_child_scope().service::<ScopedVal>()?.0, 2);
  fiber.dispose().await?;
  d2.dispose().await?;

  // Circular dependencies (mutual A -> B -> A) return CoreError::CircularDependency.
  let _ca = root.provide_scoped::<CycleA, _>(|ctx| {
    let _ = ctx.service::<CycleB>()?;
    Ok(Arc::new(CycleA))
  })?;
  let _cb = root.provide_scoped::<CycleB, _>(|ctx| {
    let _ = ctx.service::<CycleA>()?;
    Ok(Arc::new(CycleB))
  })?;
  let cyc_err = req.service::<CycleA>().unwrap_err();
  assert!(matches!(cyc_err, CoreError::CircularDependency { .. }), "expected CircularDependency, got {cyc_err:?}");
  Ok(())
}

#[test]
fn scoped_service_concurrent_single_flight_and_cross_thread_cycle() -> Result<(), CoreError> {
  struct SingleFlightSvc(usize);
  impl Service for SingleFlightSvc {
    const NAME: &'static str = "w34b.single_flight";
    type Metadata = ();
  }

  let root = Context::new();
  let calls = Arc::new(AtomicUsize::new(0));
  let c = Arc::clone(&calls);
  let _d = root.provide_scoped::<SingleFlightSvc, _>(move |_| {
    let n = c.fetch_add(1, Ordering::SeqCst) + 1;
    std::thread::yield_now();
    Ok(Arc::new(SingleFlightSvc(n)))
  })?;

  let req = root.with_child_scope();
  let barrier = Arc::new(Barrier::new(8));
  let results: Vec<Arc<SingleFlightSvc>> = std::thread::scope(|s| {
    let handles: Vec<_> = (0..8)
      .map(|_| {
        let ctx = req.extend();
        let b = Arc::clone(&barrier);
        s.spawn(move || {
          b.wait();
          ctx.service::<SingleFlightSvc>().unwrap().into_inner()
        })
      })
      .collect();
    handles.into_iter().map(|h| h.join().unwrap()).collect()
  });

  assert_eq!(calls.load(Ordering::SeqCst), 1);
  for r in &results[1..] {
    assert!(Arc::ptr_eq(&results[0], r));
    assert_eq!(r.0, 1);
  }

  // Cross-thread two-node cycle within the same child scope must detect CircularDependency without deadlock.
  struct CrossA;
  impl Service for CrossA {
    const NAME: &'static str = "w34b.cross_a";
    type Metadata = ();
  }
  struct CrossB;
  impl Service for CrossB {
    const NAME: &'static str = "w34b.cross_b";
    type Metadata = ();
  }
  let cyc_bar = Arc::new(Barrier::new(2));
  let b1 = Arc::clone(&cyc_bar);
  let a_waited = Arc::new(AtomicBool::new(false));
  let aw = Arc::clone(&a_waited);
  let _da = root.provide_scoped::<CrossA, _>(move |ctx| {
    if !aw.swap(true, Ordering::AcqRel) {
      b1.wait();
    }
    let _ = ctx.service::<CrossB>()?;
    Ok(Arc::new(CrossA))
  })?;
  let b2 = Arc::clone(&cyc_bar);
  let b_waited = Arc::new(AtomicBool::new(false));
  let bw = Arc::clone(&b_waited);
  let _db = root.provide_scoped::<CrossB, _>(move |ctx| {
    if !bw.swap(true, Ordering::AcqRel) {
      b2.wait();
    }
    let _ = ctx.service::<CrossA>()?;
    Ok(Arc::new(CrossB))
  })?;
  let req2 = root.with_child_scope();
  let (r1, r2) = std::thread::scope(|s| {
    let c1 = req2.extend();
    let c2 = req2.extend();
    let t1 = s.spawn(move || c1.service::<CrossA>().map(|_| ()));
    let t2 = s.spawn(move || c2.service::<CrossB>().map(|_| ()));
    (t1.join().unwrap(), t2.join().unwrap())
  });
  assert!(
    matches!(r1, Err(CoreError::CircularDependency { .. })) || matches!(r2, Err(CoreError::CircularDependency { .. })),
    "expected CircularDependency in cross-thread cycle, got ({r1:?}, {r2:?})"
  );
  Ok(())
}

#[tokio::test]
async fn wave35a_async_factory_providers_coalescing_cancellation_cycles_and_promotion() -> Result<(), CoreError> {
  use tokio::sync::Notify;

  struct AsyncLazySvc(usize);
  impl Service for AsyncLazySvc {
    const NAME: &'static str = "w35a.async_lazy";
    type Metadata = ();
  }
  struct AsyncLazyAlias;
  impl Service for AsyncLazyAlias {
    const NAME: &'static str = "w35a.async_lazy_alias";
    type Metadata = ();
  }
  struct AsyncTransientSvc(usize);
  impl Service for AsyncTransientSvc {
    const NAME: &'static str = "w35a.async_transient";
    type Metadata = ();
  }
  struct AsyncScopedSvc(usize, String);
  impl Service for AsyncScopedSvc {
    const NAME: &'static str = "w35a.async_scoped";
    type Metadata = ();
  }
  struct AsyncCycA;
  impl Service for AsyncCycA {
    const NAME: &'static str = "w35a.async_cyc_a";
    type Metadata = ();
  }
  struct AsyncCycB;
  impl Service for AsyncCycB {
    const NAME: &'static str = "w35a.async_cyc_b";
    type Metadata = ();
  }
  struct CancelSvc(usize);
  impl Service for CancelSvc {
    const NAME: &'static str = "w35a.cancel_svc";
    type Metadata = ();
  }

  let root = Context::new();

  // 1. AsyncLazy + Alias: sync lookup before materialization returns AsyncResolutionRequired,
  //    concurrent tokio::join! coalesces single-flight, and after promotion sync lookup is O(1)!
  let lazy_runs = Arc::new(AtomicUsize::new(0));
  let lazy_gate = Arc::new(Notify::new());
  let lazy_entered = Arc::new(Notify::new());
  let lr = Arc::clone(&lazy_runs);
  let lg = Arc::clone(&lazy_gate);
  let le = Arc::clone(&lazy_entered);
  let _d_lazy = root.provide_lazy_async::<AsyncLazySvc, _, _>(move |_| {
    let lr = Arc::clone(&lr);
    let lg = Arc::clone(&lg);
    let le = Arc::clone(&le);
    async move {
      let n = lr.fetch_add(1, Ordering::SeqCst) + 1;
      le.notify_one();
      lg.notified().await;
      Ok(Arc::new(AsyncLazySvc(n)))
    }
  })?;
  let _d_alias = root.provide_named_alias("w35a.async_lazy_named_alias", AsyncLazySvc::NAME)?;
  let _d_talias = root.provide_alias::<AsyncLazyAlias>(AsyncLazySvc::NAME)?;

  // Sync lookups before materialization must return AsyncResolutionRequired (and Option getters return None)
  assert!(matches!(root.service::<AsyncLazySvc>(), Err(CoreError::AsyncResolutionRequired(_))));
  assert!(matches!(root.service_named::<AsyncLazySvc>("w35a.async_lazy_named_alias"), Err(CoreError::AsyncResolutionRequired(_))));
  assert!(root.get_service::<AsyncLazySvc>().is_none());
  assert_eq!(lazy_runs.load(Ordering::SeqCst), 0);

  // Concurrent tokio::join! coalescing
  let c1 = root.clone();
  let c2 = root.clone();
  let c3 = root.clone();
  let lg_wake = Arc::clone(&lazy_gate);
  let le_wait = Arc::clone(&lazy_entered);
  let (r1, r2, r3, _) = tokio::join!(
    async move { c1.service_async::<AsyncLazySvc>().await },
    async move { c2.get_service_async::<AsyncLazySvc>().await },
    async move { c3.service_named_async::<AsyncLazySvc>("w35a.async_lazy_named_alias").await },
    async move {
      le_wait.notified().await;
      tokio::task::yield_now().await;
      lg_wake.notify_waiters();
    }
  );
  let (v1, v2, v3) = (r1?.into_inner(), r2.unwrap().into_inner(), r3?.into_inner());
  assert_eq!(lazy_runs.load(Ordering::SeqCst), 1, "AsyncLazy factory must run exactly once under concurrent join!");
  assert!(Arc::ptr_eq(&v1, &v2) && Arc::ptr_eq(&v1, &v3) && v1.0 == 1);

  // After promotion, sync lookup succeeds O(1) directly and via alias!
  assert!(Arc::ptr_eq(&root.service::<AsyncLazySvc>()?.into_inner(), &v1));
  assert!(Arc::ptr_eq(&root.get_named::<AsyncLazySvc>("w35a.async_lazy_named_alias").unwrap().into_inner(), &v1));

  // Named AsyncLazy
  let _d_nlazy = root.provide_named_lazy_async("w35a.named_lazy", |_| async { Ok(Arc::new("hello-async".to_owned())) })?;
  assert!(matches!(root.service_named::<String>("w35a.named_lazy"), Err(CoreError::AsyncResolutionRequired(_))));
  assert_eq!(*root.get_named_async::<String>("w35a.named_lazy").await.unwrap(), "hello-async");
  assert_eq!(*root.get_named::<String>("w35a.named_lazy").unwrap(), "hello-async");

  // 2. AsyncTransient + Named AsyncTransient: distinct instances per call
  let tr_runs = Arc::new(AtomicUsize::new(0));
  let tr = Arc::clone(&tr_runs);
  let _d_tr = root.provide_transient_async::<AsyncTransientSvc, _, _>(move |_| {
    let tr = Arc::clone(&tr);
    async move {
      tokio::task::yield_now().await;
      Ok(Arc::new(AsyncTransientSvc(tr.fetch_add(1, Ordering::SeqCst) + 1)))
    }
  })?;
  let _d_ntr = root.provide_named_transient_async("w35a.named_tr", |_| async { Ok(Arc::new(7u32)) })?;
  assert!(matches!(root.service::<AsyncTransientSvc>(), Err(CoreError::AsyncResolutionRequired(_))));
  let t1 = root.service_async::<AsyncTransientSvc>().await?.into_inner();
  let t2 = root.service_async::<AsyncTransientSvc>().await?.into_inner();
  assert!(!Arc::ptr_eq(&t1, &t2) && (t1.0, t2.0) == (1, 2));
  assert_eq!(*root.service_named_async::<u32>("w35a.named_tr").await?, 7);

  // 3. AsyncScoped + Named AsyncScoped: single-flight within scope, isolated across sibling scopes, carries caller meta
  let sc_runs = Arc::new(AtomicUsize::new(0));
  let sr = Arc::clone(&sc_runs);
  let _d_sc = root.provide_scoped_async::<AsyncScopedSvc, _, _>(move |ctx| {
    let sr = Arc::clone(&sr);
    async move {
      tokio::task::yield_now().await;
      let tag = ctx.meta::<String>("req").map_or_else(|| "none".to_owned(), |s| (*s).clone());
      Ok(Arc::new(AsyncScopedSvc(sr.fetch_add(1, Ordering::SeqCst) + 1, tag)))
    }
  })?;
  let _d_nsc = root.provide_named_scoped_async("w35a.named_sc", |ctx| async move {
    let tag = ctx.meta::<String>("req").map_or_else(|| "none".to_owned(), |s| (*s).clone());
    Ok(Arc::new(tag))
  })?;

  let req_a = root.with_child_scope().extend_with("req", "A".to_owned());
  let req_b = root.with_child_scope().extend_with("req", "B".to_owned());
  assert!(matches!(req_a.service::<AsyncScopedSvc>(), Err(CoreError::AsyncResolutionRequired(_))));

  let (sa1, sa2, sb) = tokio::join!(req_a.service_async::<AsyncScopedSvc>(), req_a.service_async::<AsyncScopedSvc>(), req_b.service_async::<AsyncScopedSvc>());
  let (sa1, sa2, sb) = (sa1?.into_inner(), sa2?.into_inner(), sb?.into_inner());
  assert!(Arc::ptr_eq(&sa1, &sa2));
  assert!(!Arc::ptr_eq(&sa1, &sb));
  assert_ne!(sa1.0, sb.0);
  assert_eq!((sa1.1.as_str(), sb.1.as_str()), ("A", "B"));
  assert_eq!(sc_runs.load(Ordering::SeqCst), 2);
  assert_eq!(*req_a.service_named_async::<String>("w35a.named_sc").await?, "A");

  // 4. Cancellation safety on dropped future: first caller starts factory and is dropped mid-await;
  //    second caller must not hang and must cleanly run the factory to completion!
  let cancel_runs = Arc::new(AtomicUsize::new(0));
  let cancel_entered = Arc::new(Notify::new());
  let cr = Arc::clone(&cancel_runs);
  let ce = Arc::clone(&cancel_entered);
  let _d_cancel = root.provide_lazy_async::<CancelSvc, _, _>(move |_| {
    let cr = Arc::clone(&cr);
    let ce = Arc::clone(&ce);
    async move {
      let attempt = cr.fetch_add(1, Ordering::SeqCst) + 1;
      if attempt == 1 {
        ce.notify_one();
        std::future::pending::<()>().await;
      }
      Ok(Arc::new(CancelSvc(attempt)))
    }
  })?;
  let fut_cancel = root.service_async::<CancelSvc>();
  tokio::select! {
    _ = fut_cancel => panic!("attempt 1 should stay pending"),
    _ = cancel_entered.notified() => {}
  }
  // fut_cancel was dropped here; DropGuard must release the in-flight slot cleanly!
  let recovered = root.service_async::<CancelSvc>().await?.into_inner();
  assert_eq!(recovered.0, 2);

  // 5. Cross-await CircularDependency detection
  let _d_ca = root.provide_lazy_async::<AsyncCycA, _, _>(|ctx| async move {
    tokio::task::yield_now().await;
    let _ = ctx.service_async::<AsyncCycB>().await?;
    Ok(Arc::new(AsyncCycA))
  })?;
  let _d_cb = root.provide_lazy_async::<AsyncCycB, _, _>(|ctx| async move {
    tokio::task::yield_now().await;
    let _ = ctx.service_async::<AsyncCycA>().await?;
    Ok(Arc::new(AsyncCycB))
  })?;
  let cyc_err = root.service_async::<AsyncCycA>().await.expect_err("cyclic async providers must return CircularDependency");
  assert!(matches!(cyc_err, CoreError::CircularDependency { .. }), "expected CircularDependency, got {cyc_err:?}");

  Ok(())
}

#[tokio::test]
async fn async_coordinator_cross_task_cycles_fanout_and_mixed_stores() -> Result<(), CoreError> {
  use tokio::sync::{Barrier, Notify};

  struct LazyA;
  struct LazyB;
  struct LazyC;
  struct ScopedA;
  struct ScopedB;
  struct MixLazy;
  struct MixScoped;
  struct JoinA;
  struct JoinB;
  struct FanParent;
  struct FanLeaf(usize);
  struct FanOther(usize);
  cordis_core::impl_service!(LazyA => "async_coord.lazy_a");
  cordis_core::impl_service!(LazyB => "async_coord.lazy_b");
  cordis_core::impl_service!(LazyC => "async_coord.lazy_c");
  cordis_core::impl_service!(ScopedA => "async_coord.scoped_a");
  cordis_core::impl_service!(ScopedB => "async_coord.scoped_b");
  cordis_core::impl_service!(MixLazy => "async_coord.mix_lazy");
  cordis_core::impl_service!(MixScoped => "async_coord.mix_scoped");
  cordis_core::impl_service!(JoinA => "async_coord.join_a");
  cordis_core::impl_service!(JoinB => "async_coord.join_b");
  cordis_core::impl_service!(FanParent => "async_coord.fan_parent");
  cordis_core::impl_service!(FanLeaf => "async_coord.fan_leaf");
  cordis_core::impl_service!(FanOther => "async_coord.fan_other");

  let root = Context::new();

  // 1. Two tokio::spawn tasks resolving circular AsyncLazySlot providers A <-> B
  let bar2 = Arc::new(Barrier::new(2));
  let (ba, bb) = (Arc::clone(&bar2), Arc::clone(&bar2));
  let (fa, fb) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true)));
  let _da = root.provide_lazy_async::<LazyA, _, _>(move |ctx| {
    let ba = Arc::clone(&ba);
    let fa = Arc::clone(&fa);
    async move {
      if fa.swap(false, Ordering::SeqCst) {
        ba.wait().await;
      }
      let _ = ctx.service_async::<LazyB>().await?;
      Ok(Arc::new(LazyA))
    }
  })?;
  let _db = root.provide_lazy_async::<LazyB, _, _>(move |ctx| {
    let bb = Arc::clone(&bb);
    let fb = Arc::clone(&fb);
    async move {
      if fb.swap(false, Ordering::SeqCst) {
        bb.wait().await;
      }
      let _ = ctx.service_async::<LazyA>().await?;
      Ok(Arc::new(LazyB))
    }
  })?;
  let (ra, rb) = (root.clone(), root.clone());
  let ha = tokio::spawn(async move { ra.service_async::<LazyA>().await.map(|_| ()) });
  let hb = tokio::spawn(async move { rb.service_async::<LazyB>().await.map(|_| ()) });
  let (ea, eb) = (ha.await.unwrap(), hb.await.unwrap());
  assert!(matches!(ea, Err(CoreError::CircularDependency { .. })), "expected CircularDependency for A, got {ea:?}");
  assert!(matches!(eb, Err(CoreError::CircularDependency { .. })), "expected CircularDependency for B, got {eb:?}");
  let has_both =
    [&ea, &eb].iter().any(|r| matches!(r, Err(CoreError::CircularDependency { cycle, .. }) if cycle.iter().any(|n| n == "async_coord.lazy_a") && cycle.iter().any(|n| n == "async_coord.lazy_b")));
  assert!(has_both, "expected both service names in cycle: a={ea:?}, b={eb:?}");

  // 2. Three-node cross-task AsyncLazySlot cycle A -> B -> C -> A
  let root3 = Context::new();
  let bar3 = Arc::new(Barrier::new(3));
  let (b3a, b3b, b3c) = (Arc::clone(&bar3), Arc::clone(&bar3), Arc::clone(&bar3));
  let (f3a, f3b, f3c) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true)));
  let _d3a = root3.provide_lazy_async::<LazyA, _, _>(move |ctx| {
    let (b, f) = (Arc::clone(&b3a), Arc::clone(&f3a));
    async move {
      if f.swap(false, Ordering::SeqCst) {
        b.wait().await;
      }
      let _ = ctx.service_async::<LazyB>().await?;
      Ok(Arc::new(LazyA))
    }
  })?;
  let _d3b = root3.provide_lazy_async::<LazyB, _, _>(move |ctx| {
    let (b, f) = (Arc::clone(&b3b), Arc::clone(&f3b));
    async move {
      if f.swap(false, Ordering::SeqCst) {
        b.wait().await;
      }
      let _ = ctx.service_async::<LazyC>().await?;
      Ok(Arc::new(LazyB))
    }
  })?;
  let _d3c = root3.provide_lazy_async::<LazyC, _, _>(move |ctx| {
    let (b, f) = (Arc::clone(&b3c), Arc::clone(&f3c));
    async move {
      if f.swap(false, Ordering::SeqCst) {
        b.wait().await;
      }
      let _ = ctx.service_async::<LazyA>().await?;
      Ok(Arc::new(LazyC))
    }
  })?;
  let (r3a, r3b, r3c) = (root3.clone(), root3.clone(), root3.clone());
  let (h3a, h3b, h3c) = (
    tokio::spawn(async move { r3a.service_async::<LazyA>().await.map(|_| ()) }),
    tokio::spawn(async move { r3b.service_async::<LazyB>().await.map(|_| ()) }),
    tokio::spawn(async move { r3c.service_async::<LazyC>().await.map(|_| ()) }),
  );
  let (e3a, e3b, e3c) = (h3a.await.unwrap(), h3b.await.unwrap(), h3c.await.unwrap());
  for r in [&e3a, &e3b, &e3c] {
    assert!(matches!(r, Err(CoreError::CircularDependency { .. })), "expected CircularDependency, got {r:?}");
  }
  let has_all3 = [&e3a, &e3b, &e3c].iter().any(|r| {
    matches!(
      r,
      Err(CoreError::CircularDependency { cycle, .. })
        if cycle.iter().any(|n| n == "async_coord.lazy_a")
          && cycle.iter().any(|n| n == "async_coord.lazy_b")
          && cycle.iter().any(|n| n == "async_coord.lazy_c")
    )
  });
  assert!(has_all3, "expected 3-node cycle names: a={e3a:?}, b={e3b:?}, c={e3c:?}");

  // 3. Two tokio::spawn tasks resolving circular AsyncScopedSlot providers in the same child scope
  let sc_bar = Arc::new(Barrier::new(2));
  let (sba, sbb) = (Arc::clone(&sc_bar), Arc::clone(&sc_bar));
  let (sfa, sfb) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true)));
  let _dsa = root.provide_scoped_async::<ScopedA, _, _>(move |ctx| {
    let (b, f) = (Arc::clone(&sba), Arc::clone(&sfa));
    async move {
      if f.swap(false, Ordering::SeqCst) {
        b.wait().await;
      }
      let _ = ctx.service_async::<ScopedB>().await?;
      Ok(Arc::new(ScopedA))
    }
  })?;
  let _dsb = root.provide_scoped_async::<ScopedB, _, _>(move |ctx| {
    let (b, f) = (Arc::clone(&sbb), Arc::clone(&sfb));
    async move {
      if f.swap(false, Ordering::SeqCst) {
        b.wait().await;
      }
      let _ = ctx.service_async::<ScopedA>().await?;
      Ok(Arc::new(ScopedB))
    }
  })?;
  let req = root.with_child_scope();
  let (c1, c2) = (req.extend(), req.extend());
  let (hs1, hs2) = (tokio::spawn(async move { c1.service_async::<ScopedA>().await.map(|_| ()) }), tokio::spawn(async move { c2.service_async::<ScopedB>().await.map(|_| ()) }));
  let (es1, es2) = (hs1.await.unwrap(), hs2.await.unwrap());
  assert!(matches!(es1, Err(CoreError::CircularDependency { .. })), "expected CircularDependency for ScopedA, got {es1:?}");
  assert!(matches!(es2, Err(CoreError::CircularDependency { .. })), "expected CircularDependency for ScopedB, got {es2:?}");

  // 4. Cross-store mixed cycle between AsyncLazySlot and AsyncScopedSlot across concurrent tasks
  let mix_req = root.with_child_scope();
  let mix_bar = Arc::new(Barrier::new(2));
  let (mba, mbb) = (Arc::clone(&mix_bar), Arc::clone(&mix_bar));
  let (mfa, mfb) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true)));
  let mix_req_for_lazy = mix_req.extend();
  let _dml = root.provide_lazy_async::<MixLazy, _, _>(move |_| {
    let (b, f, sc) = (Arc::clone(&mba), Arc::clone(&mfa), mix_req_for_lazy.clone());
    async move {
      if f.swap(false, Ordering::SeqCst) {
        b.wait().await;
      }
      let _ = sc.service_async::<MixScoped>().await?;
      Ok(Arc::new(MixLazy))
    }
  })?;
  let _dms = root.provide_scoped_async::<MixScoped, _, _>(move |ctx| {
    let (b, f) = (Arc::clone(&mbb), Arc::clone(&mfb));
    async move {
      if f.swap(false, Ordering::SeqCst) {
        b.wait().await;
      }
      let _ = ctx.service_async::<MixLazy>().await?;
      Ok(Arc::new(MixScoped))
    }
  })?;
  let (ml_ctx, ms_ctx) = (root.clone(), mix_req.extend());
  let (hml, hms) = (tokio::spawn(async move { ml_ctx.service_async::<MixLazy>().await.map(|_| ()) }), tokio::spawn(async move { ms_ctx.service_async::<MixScoped>().await.map(|_| ()) }));
  let (eml, ems) = (hml.await.unwrap(), hms.await.unwrap());
  assert!(matches!(eml, Err(CoreError::CircularDependency { .. })), "expected CircularDependency for MixLazy, got {eml:?}");
  assert!(matches!(ems, Err(CoreError::CircularDependency { .. })), "expected CircularDependency for MixScoped, got {ems:?}");

  // 5. Concurrent tokio::join! resolving circular async providers returns CircularDependency
  let jbar = Arc::new(Barrier::new(2));
  let (jba, jbb) = (Arc::clone(&jbar), Arc::clone(&jbar));
  let (jfa, jfb) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true)));
  let _dja = root.provide_lazy_async::<JoinA, _, _>(move |ctx| {
    let (b, f) = (Arc::clone(&jba), Arc::clone(&jfa));
    async move {
      if f.swap(false, Ordering::SeqCst) {
        b.wait().await;
      }
      let _ = ctx.service_async::<JoinB>().await?;
      Ok(Arc::new(JoinA))
    }
  })?;
  let _djb = root.provide_lazy_async::<JoinB, _, _>(move |ctx| {
    let (b, f) = (Arc::clone(&jbb), Arc::clone(&jfb));
    async move {
      if f.swap(false, Ordering::SeqCst) {
        b.wait().await;
      }
      let _ = ctx.service_async::<JoinA>().await?;
      Ok(Arc::new(JoinB))
    }
  })?;
  let (ej1, ej2) = tokio::join!(root.service_async::<JoinA>(), root.service_async::<JoinB>());
  assert!(matches!(ej1, Err(CoreError::CircularDependency { .. })), "expected CircularDependency for JoinA, got {ej1:?}");
  assert!(matches!(ej2, Err(CoreError::CircularDependency { .. })), "expected CircularDependency for JoinB, got {ej2:?}");

  // 6. Non-cyclic tokio::join! fan-out inside a parent async factory to the same service and another service
  let leaf_calls = Arc::new(AtomicUsize::new(0));
  let leaf_entered = Arc::new(Notify::new());
  let leaf_gate = Arc::new(Notify::new());
  let (lc, le, lg) = (Arc::clone(&leaf_calls), Arc::clone(&leaf_entered), Arc::clone(&leaf_gate));
  let _dleaf = root.provide_lazy_async::<FanLeaf, _, _>(move |_| {
    let (lc, le, lg) = (Arc::clone(&lc), Arc::clone(&le), Arc::clone(&lg));
    async move {
      let n = lc.fetch_add(1, Ordering::SeqCst) + 1;
      le.notify_one();
      lg.notified().await;
      Ok(Arc::new(FanLeaf(n)))
    }
  })?;
  let _dother = root.provide_lazy_async::<FanOther, _, _>(|_| async {
    tokio::task::yield_now().await;
    Ok(Arc::new(FanOther(42)))
  })?;
  let _dparent = root.provide_lazy_async::<FanParent, _, _>(move |ctx| {
    let le = Arc::clone(&leaf_entered);
    let lg = Arc::clone(&leaf_gate);
    async move {
      let (l1, l2, other, _) = tokio::join!(ctx.service_async::<FanLeaf>(), ctx.service_async::<FanLeaf>(), ctx.service_async::<FanOther>(), async move {
        le.notified().await;
        tokio::task::yield_now().await;
        lg.notify_waiters();
      });
      let (l1, l2, other) = (l1?.into_inner(), l2?.into_inner(), other?.into_inner());
      assert!(Arc::ptr_eq(&l1, &l2));
      assert_eq!((l1.0, other.0), (1, 42));
      Ok(Arc::new(FanParent))
    }
  })?;
  let _ = root.service_async::<FanParent>().await?;
  assert_eq!(leaf_calls.load(Ordering::SeqCst), 1);

  Ok(())
}

#[tokio::test(start_paused = true)]
async fn async_coordinator_cancellation_cleans_up_waiter_and_in_flight_state() -> Result<(), CoreError> {
  use tokio::sync::Notify;

  struct SlowTarget(usize);
  struct CancelParent;
  struct ScopedSlow(usize);
  cordis_core::impl_service!(SlowTarget => "async_cancel.target");
  cordis_core::impl_service!(CancelParent => "async_cancel.parent");
  cordis_core::impl_service!(ScopedSlow => "async_cancel.scoped_slow");

  let root = Context::new();
  let target_entered = Arc::new(Notify::new());
  let target_gate = Arc::new(Notify::new());
  let target_runs = Arc::new(AtomicUsize::new(0));
  let (te, tg, tr) = (Arc::clone(&target_entered), Arc::clone(&target_gate), Arc::clone(&target_runs));
  let _dt = root.provide_lazy_async::<SlowTarget, _, _>(move |_| {
    let (te, tg, tr) = (Arc::clone(&te), Arc::clone(&tg), Arc::clone(&tr));
    async move {
      let n = tr.fetch_add(1, Ordering::SeqCst) + 1;
      te.notify_one();
      tg.notified().await;
      Ok(Arc::new(SlowTarget(n)))
    }
  })?;

  // Parent registers a waiter edge on SlowTarget and then cancels that wait via timeout.
  let _dp = root.provide_lazy_async::<CancelParent, _, _>(move |ctx| async move {
    let timed_out = tokio::time::timeout(std::time::Duration::from_millis(10), ctx.service_async::<SlowTarget>()).await;
    assert!(timed_out.is_err(), "waiting branch should time out while SlowTarget is blocked");
    Ok(Arc::new(CancelParent))
  })?;

  let r_target = root.clone();
  let holder = tokio::spawn(async move { r_target.service_async::<SlowTarget>().await });
  target_entered.notified().await;

  // CancelParent starts, waits on SlowTarget (adding a wait-for edge), times out (dropping wait_guard), and completes cleanly.
  let _ = root.service_async::<CancelParent>().await?;

  // Now release SlowTarget and verify both the holder and subsequent callers receive the single instance.
  target_gate.notify_waiters();
  let v1 = holder.await.unwrap()?.into_inner();
  let v2 = root.service_async::<SlowTarget>().await?.into_inner();
  assert!(Arc::ptr_eq(&v1, &v2));
  assert_eq!((v1.0, target_runs.load(Ordering::SeqCst)), (1, 1));

  // Cancel an initializing AsyncScopedSlot future via timeout and verify subsequent resolution in the same scope succeeds cleanly.
  let sc_runs = Arc::new(AtomicUsize::new(0));
  let sc_entered = Arc::new(Notify::new());
  let (sr, se) = (Arc::clone(&sc_runs), Arc::clone(&sc_entered));
  let _dsc = root.provide_scoped_async::<ScopedSlow, _, _>(move |_| {
    let (sr, se) = (Arc::clone(&sr), Arc::clone(&se));
    async move {
      let attempt = sr.fetch_add(1, Ordering::SeqCst) + 1;
      if attempt == 1 {
        se.notify_one();
        std::future::pending::<()>().await;
      }
      Ok(Arc::new(ScopedSlow(attempt)))
    }
  })?;
  let req = root.with_child_scope();
  let res = tokio::time::timeout(std::time::Duration::from_millis(10), req.service_async::<ScopedSlow>()).await;
  assert!(res.is_err(), "first scoped attempt should time out and release in-flight slot");
  let recovered = req.service_async::<ScopedSlow>().await?.into_inner();
  assert_eq!(recovered.0, 2);

  Ok(())
}

#[tokio::test]
async fn checked_async_and_scoped_services_activate_and_enforce_runtime_check() -> Result<(), CoreError> {
  fn allow_meta(ctx: &Context) -> bool {
    ctx.meta::<bool>("allow").as_deref().copied().unwrap_or(false)
  }

  struct CheckedAsyncLazy(&'static str);
  impl Service for CheckedAsyncLazy {
    const NAME: &'static str = "checked_di.async_lazy";
    type Metadata = ();
    const HAS_CHECK: bool = true;
    fn check(&self, dependent_ctx: &Context) -> bool {
      allow_meta(dependent_ctx)
    }
  }

  struct CheckedAsyncScoped(usize);
  impl Service for CheckedAsyncScoped {
    const NAME: &'static str = "checked_di.async_scoped";
    type Metadata = ();
    const HAS_CHECK: bool = true;
    fn check(&self, dependent_ctx: &Context) -> bool {
      allow_meta(dependent_ctx)
    }
  }

  struct CheckedScoped(usize);
  impl Service for CheckedScoped {
    const NAME: &'static str = "checked_di.scoped";
    type Metadata = ();
    const HAS_CHECK: bool = true;
    fn check(&self, dependent_ctx: &Context) -> bool {
      allow_meta(dependent_ctx)
    }
  }

  struct CheckedSyncLazy;
  impl Service for CheckedSyncLazy {
    const NAME: &'static str = "checked_di.sync_lazy";
    type Metadata = ();
    const HAS_CHECK: bool = true;
    fn check(&self, dependent_ctx: &Context) -> bool {
      allow_meta(dependent_ctx)
    }
  }

  const ASYNC_ALIAS: &str = "checked_di.async_alias";
  const SCOPED_ALIAS: &str = "checked_di.scoped_alias";

  let root = Context::new();
  let _d1 = root.provide_lazy_async::<CheckedAsyncLazy, _, _>(|_| async { Ok(Arc::new(CheckedAsyncLazy("ok"))) })?;
  let _d2 = root.provide_scoped_async::<CheckedAsyncScoped, _, _>(|_| async { Ok(Arc::new(CheckedAsyncScoped(11))) })?;
  let _d3 = root.provide_scoped::<CheckedScoped, _>(|_| Ok(Arc::new(CheckedScoped(22))))?;
  let _d4 = root.provide_named_alias(ASYNC_ALIAS, CheckedAsyncLazy::NAME)?;
  let _d5 = root.provide_named_alias(SCOPED_ALIAS, CheckedScoped::NAME)?;
  let _d6 = root.provide_lazy::<CheckedSyncLazy, _>(|_| Ok(Arc::new(CheckedSyncLazy)))?;

  let inj = Inject::empty().require::<CheckedAsyncLazy>().require::<CheckedAsyncScoped>().require::<CheckedScoped>().with_name(ASYNC_ALIAS).with_name(SCOPED_ALIAS);

  // Mount both allowed and denied fibers before CheckedAsyncLazy is materialized/promoted:
  // neither deadlocks in Pending, and both report FiberSnapshot::Active.
  let allowed_ctx = root.extend_with("allow", true);
  let denied_ctx = root.extend_with("allow", false);
  let allowed_fiber = allowed_ctx.inject(inj.clone(), |_| Ok(EffectOutput::None))?;
  let denied_fiber = denied_ctx.inject(inj, |_| Ok(EffectOutput::None))?;
  allowed_fiber.await_active().await?;
  denied_fiber.await_active().await?;
  assert_eq!(allowed_fiber.snapshot(), FiberSnapshot::Active);
  assert_eq!(denied_fiber.snapshot(), FiberSnapshot::Active);

  // Runtime Service::check enforcement on denied fiber returns NotProvided for async, scoped, and aliased slots.
  let dc = root.fiber_context(&denied_fiber).unwrap();
  let dc_scope = dc.with_child_scope();
  assert_eq!(dc_scope.service_async::<CheckedAsyncScoped>().await.unwrap_err(), CoreError::NotProvided(CheckedAsyncScoped::NAME.into()));
  assert_eq!(dc_scope.service::<CheckedScoped>().unwrap_err(), CoreError::NotProvided(CheckedScoped::NAME.into()));
  assert_eq!(dc_scope.service_named::<CheckedScoped>(SCOPED_ALIAS).unwrap_err(), CoreError::NotProvided(SCOPED_ALIAS.into()));
  assert_eq!(dc.service_named_async::<CheckedAsyncLazy>(ASYNC_ALIAS).await.unwrap_err(), CoreError::NotProvided(ASYNC_ALIAS.into()));
  assert_eq!(dc.service_async::<CheckedAsyncLazy>().await.unwrap_err(), CoreError::NotProvided(CheckedAsyncLazy::NAME.into()));

  // Allowed fiber resolves all checked async, scoped, and aliased services cleanly.
  let ac = root.fiber_context(&allowed_fiber).unwrap();
  assert_eq!(ac.service_async::<CheckedAsyncLazy>().await?.0, "ok");
  assert_eq!(ac.service_named_async::<CheckedAsyncLazy>(ASYNC_ALIAS).await?.0, "ok");
  let ac_scope = ac.with_child_scope();
  assert_eq!(ac_scope.service_async::<CheckedAsyncScoped>().await?.0, 11);
  assert_eq!(ac_scope.service::<CheckedScoped>()?.0, 22);
  assert_eq!(ac_scope.service_named::<CheckedScoped>(SCOPED_ALIAS)?.0, 22);

  // Synchronous checked Lazy still evaluates Service::check during lookup_slot.
  let sync_denied = denied_ctx.inject(Inject::empty().require::<CheckedSyncLazy>(), |_| Ok(EffectOutput::None))?;
  root.flush().await;
  assert_eq!(sync_denied.snapshot(), FiberSnapshot::Pending { missing: vec![CheckedSyncLazy::NAME.into()], contended: Vec::new() });

  let sync_allowed = allowed_ctx.inject(Inject::empty().require::<CheckedSyncLazy>(), |_| Ok(EffectOutput::None))?;
  sync_allowed.await_active().await?;
  assert_eq!(sync_allowed.snapshot(), FiberSnapshot::Active);

  Ok(())
}

#[tokio::test]
async fn promote_lazy_slot_notifies_direct_watchers_and_respects_provider_readiness() -> Result<(), CoreError> {
  struct PromoLazy(&'static str);
  impl Service for PromoLazy {
    const NAME: &'static str = "promo.lazy";
    type Metadata = ();
  }

  struct PromoAsyncLazy(&'static str);
  impl Service for PromoAsyncLazy {
    const NAME: &'static str = "promo.async_lazy";
    type Metadata = ();
    const HAS_CHECK: bool = true;
    fn check(&self, dependent_ctx: &Context) -> bool {
      dependent_ctx.meta::<bool>("allow").as_deref().copied().unwrap_or(false)
    }
  }

  struct PromoAlias;
  impl Service for PromoAlias {
    const NAME: &'static str = "promo.alias";
    type Metadata = ();
  }

  let root = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let s_cb = Arc::clone(&seen);
  let _dw = root.on_service(move |ev| {
    s_cb.lock().unwrap().push(ev.name.clone());
    Ok(())
  })?;

  let _d_lazy = root.provide_lazy::<PromoLazy, _>(|_| Ok(Arc::new(PromoLazy("v1"))))?;
  let _d_alias = root.provide_alias::<PromoAlias>(PromoLazy::NAME)?;
  let _d_alazy = root.provide_lazy_async::<PromoAsyncLazy, _, _>(|_| async { Ok(Arc::new(PromoAsyncLazy("v2"))) })?;
  seen.lock().unwrap().clear();

  // Direct fiber watcher on PromoLazy (kept pending by an unsatisfied companion dep, then checked after promotion).
  // Promote PromoLazy: direct service event fires for PromoLazy before PromoAlias.
  assert_eq!(root.service::<PromoLazy>()?.0, "v1");
  assert_eq!(seen.lock().unwrap().as_slice(), &[PromoLazy::NAME.to_owned(), PromoAlias::NAME.to_owned()]);
  seen.lock().unwrap().clear();

  // Promote PromoAsyncLazy via root: direct watcher on PromoAsyncLazy wakes up and receives the change event.
  let denied_fiber = root.extend_with("allow", false).inject(Inject::empty().require::<PromoAsyncLazy>(), |_| Ok(EffectOutput::None))?;
  denied_fiber.await_active().await?;
  assert_eq!(denied_fiber.snapshot(), FiberSnapshot::Active);

  let allowed_root = root.extend_with("allow", true);
  assert_eq!(allowed_root.service_async::<PromoAsyncLazy>().await?.0, "v2");
  root.flush().await;
  // Direct service event fired for PromoAsyncLazy, and denied_fiber was re-evaluated (now Pending because Eager check fails).
  assert_eq!(seen.lock().unwrap().as_slice(), &[PromoAsyncLazy::NAME.to_owned()]);
  assert_eq!(denied_fiber.snapshot(), FiberSnapshot::Pending { missing: vec![PromoAsyncLazy::NAME.into()], contended: Vec::new() });

  // Promotion while provider fiber is not ready must NOT notify direct watchers.
  seen.lock().unwrap().clear();
  struct UnreadyLazy;
  impl Service for UnreadyLazy {
    const NAME: &'static str = "promo.unready_lazy";
    type Metadata = ();
  }
  let provider = root.use_component(Component::new(|ctx| {
    let _d = ctx.provide_lazy::<UnreadyLazy, _>(|_| Ok(Arc::new(UnreadyLazy)))?;
    // Materialize while this provider fiber is still Loading (not ready).
    let _ = ctx.service::<UnreadyLazy>()?;
    Ok(EffectOutput::None)
  }))?;
  provider.await_active().await?;
  // Only the post-activation readiness notification (not the mid-Loading promotion) should have fired.
  assert_eq!(seen.lock().unwrap().iter().filter(|n| n.as_str() == UnreadyLazy::NAME).count(), 1);

  Ok(())
}

#[tokio::test]
async fn withheld_contenders_wake_on_reload_without_reprovide_failed_reload_and_dep_loss() -> Result<(), CoreError> {
  let root = Context::new();
  let _d_err = root.on_error(|_| Ok(()))?;

  // 1. Reload settles Active without re-providing Db (while still re-providing Calc):
  //    Db contender wakes up, Calc contender stays Failed.
  let provide_db = Arc::new(AtomicBool::new(true));
  let pdb = Arc::clone(&provide_db);
  let provider = root.use_component(Component::new(move |ctx| {
    ctx.provide(Arc::new(Calc { factor: 10 }))?;
    if pdb.load(Ordering::SeqCst) {
      ctx.provide(Arc::new(Db { url: "primary-db".into() }))?;
    }
    Ok(EffectOutput::None)
  }))?;
  provider.await_active().await?;

  let db_contender = root.use_component(Component::new(|ctx| {
    ctx.provide(Arc::new(Db { url: "fallback-db".into() }))?;
    Ok(EffectOutput::None)
  }))?;
  let calc_contender = root.use_component(Component::new(|ctx| {
    ctx.provide(Arc::new(Calc { factor: 99 }))?;
    Ok(EffectOutput::None)
  }))?;
  assert!(matches!(db_contender.await_active().await, Err(CoreError::AlreadyRegistered { .. })));
  assert!(matches!(calc_contender.await_active().await, Err(CoreError::AlreadyRegistered { .. })));

  provide_db.store(false, Ordering::SeqCst);
  provider.restart()?;
  provider.await_active().await?;
  db_contender.await_active().await?;
  assert_eq!(root.service::<Db>()?.url, "fallback-db");
  assert_eq!(root.service::<Calc>()?.factor, 10);
  assert_eq!(calc_contender.state(), FiberState::Failed);

  provider.dispose().await?;
  calc_contender.await_active().await?;
  assert_eq!(root.service::<Calc>()?.factor, 99);
  db_contender.dispose().await?;
  calc_contender.dispose().await?;

  // 2. Reload fails (settles Failed): withheld contender wakes up and claims Db.
  let should_fail = Arc::new(AtomicBool::new(false));
  let sf = Arc::clone(&should_fail);
  let failing_provider = root.use_component(Component::new(move |ctx| {
    if sf.load(Ordering::SeqCst) {
      return Err(CoreError::custom("reload-failed"));
    }
    ctx.provide(Arc::new(Db { url: "initial-db".into() }))?;
    Ok(EffectOutput::None)
  }))?;
  failing_provider.await_active().await?;

  let fail_contender = root.use_component(Component::new(|ctx| {
    ctx.provide(Arc::new(Db { url: "after-fail-db".into() }))?;
    Ok(EffectOutput::None)
  }))?;
  assert!(matches!(fail_contender.await_active().await, Err(CoreError::AlreadyRegistered { .. })));

  should_fail.store(true, Ordering::SeqCst);
  failing_provider.restart()?;
  assert!(matches!(failing_provider.settle().await, FiberSnapshot::Failed { .. }));
  fail_contender.await_active().await?;
  assert_eq!(root.service::<Db>()?.url, "after-fail-db");

  failing_provider.dispose().await?;
  fail_contender.dispose().await?;

  // 3. Dependency loss settles Pending: withheld contender wakes up and claims Db.
  let calc_disp = root.provide(Arc::new(Calc { factor: 3 }))?;
  let dep_provider = root.use_component(
    Component::new(|ctx| {
      let c = ctx.service::<Calc>()?;
      ctx.provide(Arc::new(Db { url: format!("dep-db-{}", c.factor) }))?;
      Ok(EffectOutput::None)
    })
    .require::<Calc>(),
  )?;
  dep_provider.await_active().await?;

  let dep_contender = root.use_component(Component::new(|ctx| {
    ctx.provide(Arc::new(Db { url: "after-pending-db".into() }))?;
    Ok(EffectOutput::None)
  }))?;
  assert!(matches!(dep_contender.await_active().await, Err(CoreError::AlreadyRegistered { .. })));

  calc_disp.dispose().await?;
  assert!(matches!(dep_provider.settle().await, FiberSnapshot::Pending { .. }));
  dep_contender.await_active().await?;
  assert_eq!(root.service::<Db>()?.url, "after-pending-db");

  dep_provider.dispose().await?;
  dep_contender.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn async_alias_teardown_falls_back_to_bound_dep_and_preserves_errors() -> Result<(), CoreError> {
  let root = Context::new();

  // 1. Eager target unregistered during unload while alias remains registered:
  //    async disposal hook resolves via service_async and service_named_async using bound dep fallback.
  let eager_target = root.use_component(Component::new(|ctx| {
    ctx.provide_named("async.alias.eager_target", Arc::new(Db { url: "eager-bound".into() }))?;
    Ok(EffectOutput::None)
  }))?;
  eager_target.await_active().await?;
  let eager_alias = root.provide_alias::<Db>("async.alias.eager_target")?;

  let eager_results = Arc::new(Mutex::new(Vec::<String>::new()));
  let er = Arc::clone(&eager_results);
  let eager_consumer = root.inject(Inject::of::<Db>(), move |ctx| {
    let c = ctx.clone();
    let er = Arc::clone(&er);
    Ok(EffectOutput::async_fn(move || async move {
      let typed = c.service_async::<Db>().await?;
      let named = c.service_named_async::<Db>(Db::NAME).await?;
      let mut g = er.lock().unwrap();
      g.push(typed.url.clone());
      g.push(named.url.clone());
      Ok(())
    }))
  })?;
  eager_consumer.await_active().await?;

  eager_target.dispose().await?;
  assert_eq!(eager_results.lock().unwrap().as_slice(), &["eager-bound".to_owned(), "eager-bound".to_owned()]);
  eager_consumer.dispose().await?;
  eager_alias.dispose().await?;

  // 2. Async-lazy target unregistered during unload while alias remains registered:
  //    async disposal hook materializes the bound terminal async-lazy slot via service_async and service_named_async.
  struct AsyncAliasTarget(&'static str);
  impl Service for AsyncAliasTarget {
    const NAME: &'static str = "async.alias.lazy_alias";
    type Metadata = ();
  }

  let lazy_target = root.use_component(Component::new(|ctx| {
    ctx.provide_named_lazy_async::<AsyncAliasTarget, _, _>("async.alias.lazy_target", |_| async { Ok(Arc::new(AsyncAliasTarget("lazy-bound"))) })?;
    Ok(EffectOutput::None)
  }))?;
  lazy_target.await_active().await?;
  let lazy_alias = root.provide_alias::<AsyncAliasTarget>("async.alias.lazy_target")?;

  let lazy_results = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let lr = Arc::clone(&lazy_results);
  let lazy_consumer = root.inject(Inject::of::<AsyncAliasTarget>(), move |ctx| {
    let c = ctx.clone();
    let lr = Arc::clone(&lr);
    Ok(EffectOutput::async_fn(move || async move {
      let typed = c.service_async::<AsyncAliasTarget>().await?;
      let named = c.service_named_async::<AsyncAliasTarget>(AsyncAliasTarget::NAME).await?;
      let mut g = lr.lock().unwrap();
      g.push(typed.0);
      g.push(named.0);
      Ok(())
    }))
  })?;
  lazy_consumer.await_active().await?;

  lazy_target.dispose().await?;
  assert_eq!(lazy_results.lock().unwrap().as_slice(), &["lazy-bound", "lazy-bound"]);
  lazy_consumer.dispose().await?;
  lazy_alias.dispose().await?;

  // 3. Error preservation: alias cycles, failed Service::check, and missing non-bound aliases.
  let cyc_a = root.provide_named_alias("async.alias.cyc_a", "async.alias.cyc_b")?;
  assert!(matches!(root.provide_named_alias("async.alias.cyc_b", "async.alias.cyc_a"), Err(CoreError::CircularDependency { .. })));
  let cyc_target = root.provide_named_lazy_async::<Db, _, _>("async.alias.cyc_b", |ctx| async move {
    let _ = ctx.service_named_async::<Db>("async.alias.cyc_a").await?;
    Ok(Arc::new(Db { url: "unreachable".into() }))
  })?;
  assert!(matches!(root.service_named_async::<Db>("async.alias.cyc_a").await, Err(CoreError::CircularDependency { .. })));
  cyc_target.dispose().await?;
  cyc_a.dispose().await?;

  let missing_alias = root.provide_named_alias("async.alias.dangling", "async.alias.nonexistent")?;
  assert!(matches!(root.service_named_async::<Db>("async.alias.dangling").await, Err(CoreError::NotProvided(_))));
  missing_alias.dispose().await?;

  struct CheckedTarget(&'static str);
  impl Service for CheckedTarget {
    const NAME: &'static str = "async.alias.checked_alias";
    type Metadata = ();
    const HAS_CHECK: bool = true;
    fn check(&self, dependent_ctx: &Context) -> bool {
      dependent_ctx.meta::<bool>("allow").as_deref().copied().unwrap_or(false)
    }
  }
  let _d_chk_target = root.provide_named("async.alias.checked_target", Arc::new(CheckedTarget("ok")))?;
  let _d_chk_alias = root.provide_alias::<CheckedTarget>("async.alias.checked_target")?;
  assert_eq!(root.extend_with("allow", true).service_async::<CheckedTarget>().await?.0, "ok");
  assert!(matches!(root.extend_with("allow", false).service_async::<CheckedTarget>().await, Err(CoreError::NotProvided(_))));

  Ok(())
}

#[tokio::test]
async fn wave43a_unloading_fiber_enforces_service_check_along_alias_chain() -> Result<(), CoreError> {
  struct CheckedAliasSvc {
    val: u32,
    allow: Arc<AtomicBool>,
  }
  impl Service for CheckedAliasSvc {
    const NAME: &'static str = "w43a.chain.hop1";
    type Metadata = ();
    const HAS_CHECK: bool = true;
    fn check(&self, _dependent_ctx: &Context) -> bool {
      self.allow.load(Ordering::SeqCst)
    }
  }

  let root = Context::new();
  let hop_allowed = Arc::new(AtomicBool::new(true));
  let _d_target = root.provide_named("w43a.chain.target", Arc::new(CheckedAliasSvc { val: 77, allow: Arc::clone(&hop_allowed) }))?;
  // Typed alias with Service::check (hop1 -> target), then outer named alias (outer -> hop1).
  let _d_hop = root.provide_alias::<CheckedAliasSvc>("w43a.chain.target")?;
  let _d_outer = root.provide_named_alias("w43a.chain.outer", "w43a.chain.hop1")?;

  let sync_direct = Arc::new(Mutex::new(None::<bool>));
  let async_direct = Arc::new(Mutex::new(None::<bool>));
  let sync_multi = Arc::new(Mutex::new(None::<bool>));
  let async_multi = Arc::new(Mutex::new(None::<bool>));
  let (sd, ad, sm, am, allow_cl) = (Arc::clone(&sync_direct), Arc::clone(&async_direct), Arc::clone(&sync_multi), Arc::clone(&async_multi), Arc::clone(&hop_allowed));

  let consumer = Component::new(move |ctx| {
    // Verify normal active lookup succeeds while check is true.
    assert_eq!(ctx.service::<CheckedAliasSvc>()?.val, 77);
    assert_eq!(ctx.service_named::<CheckedAliasSvc>("w43a.chain.outer")?.val, 77);
    let (c2, sd, ad, sm, am, allow_cl) = (ctx.clone(), Arc::clone(&sd), Arc::clone(&ad), Arc::clone(&sm), Arc::clone(&am), Arc::clone(&allow_cl));
    Ok(EffectOutput::async_fn(move || async move {
      // Flip Service::check to deny while this dependent fiber is unloading!
      allow_cl.store(false, Ordering::SeqCst);
      *sd.lock().unwrap() = Some(c2.get_service::<CheckedAliasSvc>().is_some());
      *ad.lock().unwrap() = Some(c2.service_async::<CheckedAliasSvc>().await.is_ok());
      *sm.lock().unwrap() = Some(c2.get_named::<CheckedAliasSvc>("w43a.chain.outer").is_some());
      *am.lock().unwrap() = Some(c2.service_named_async::<CheckedAliasSvc>("w43a.chain.outer").await.is_ok());
      Ok(())
    }))
  })
  .with_inject(["w43a.chain.hop1", "w43a.chain.outer"]);

  let fiber = root.use_component(consumer)?;
  fiber.await_active().await?;
  fiber.dispose().await?;

  assert_eq!(*sync_direct.lock().unwrap(), Some(false), "unloading fiber must not bypass Service::check on direct typed alias (sync)");
  assert_eq!(*async_direct.lock().unwrap(), Some(false), "unloading fiber must not bypass Service::check on direct typed alias (async)");
  assert_eq!(*sync_multi.lock().unwrap(), Some(false), "unloading fiber must not bypass intermediate Service::check on multi-hop alias (sync)");
  assert_eq!(*async_multi.lock().unwrap(), Some(false), "unloading fiber must not bypass intermediate Service::check on multi-hop alias (async)");
  Ok(())
}

#[tokio::test]
async fn async_init_coordinator_per_key_wakeup_has_zero_cross_service_wakeups() -> Result<(), CoreError> {
  struct SlowSvc(u32);
  cordis_core::impl_service!(SlowSvc => "init.perkey.slow");

  struct CountingFuture<F> {
    inner: std::pin::Pin<Box<F>>,
    polls: Arc<AtomicUsize>,
  }
  impl<F: Future> Future for CountingFuture<F> {
    type Output = F::Output;
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> {
      self.polls.fetch_add(1, Ordering::SeqCst);
      self.inner.as_mut().poll(cx)
    }
  }

  let root = Context::new();
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let etx = Arc::new(Mutex::new(Some(entered_tx)));
  let rrx = Arc::new(Mutex::new(Some(release_rx)));
  let _d_slow = root.provide_lazy_async::<SlowSvc, _, _>(move |_| {
    let tx = etx.lock().unwrap().take();
    let rx = rrx.lock().unwrap().take();
    async move {
      if let Some(tx) = tx {
        let _ = tx.send(());
      }
      if let Some(rx) = rx {
        let _ = rx.await;
      }
      Ok(Arc::new(SlowSvc(77)))
    }
  })?;

  let mut unrelated_disps = Vec::new();
  for i in 0..32u32 {
    unrelated_disps.push(root.provide_named_lazy_async::<u32, _, _>(format!("init.perkey.indep.{i}"), move |_| async move {
      tokio::task::yield_now().await;
      Ok(Arc::new(i))
    })?);
  }

  let first = tokio::spawn({
    let r = root.clone();
    async move { r.service_async::<SlowSvc>().await.map(|s| s.0) }
  });
  entered_rx.await.unwrap();

  let waiter_polls = Arc::new(AtomicUsize::new(0));
  let waiter = tokio::spawn({
    let r = root.clone();
    let polls = Arc::clone(&waiter_polls);
    CountingFuture { inner: Box::pin(async move { r.service_async::<SlowSvc>().await.map(|s| s.0) }), polls }
  });
  tokio::task::yield_now().await;
  let polls_before = waiter_polls.load(Ordering::SeqCst);
  assert_eq!(polls_before, 1, "waiter should poll once to park on SlowSvc");

  // Complete 32 unrelated async lazy services with concurrent waiters; SlowSvc waiter must see 0 wakeups.
  let mut tasks = Vec::new();
  for i in 0..32u32 {
    for _ in 0..4 {
      let r = root.clone();
      tasks.push(tokio::spawn(async move { *r.service_named_async::<u32>(&format!("init.perkey.indep.{i}")).await.unwrap() }));
    }
  }
  for t in tasks {
    let _ = t.await.unwrap();
  }
  assert_eq!(waiter_polls.load(Ordering::SeqCst), polls_before, "completing unrelated services must trigger zero wakeups on SlowSvc waiter");

  let _ = release_tx.send(());
  assert_eq!(first.await.unwrap()?, 77);
  assert_eq!(waiter.await.unwrap()?, 77);
  Ok(())
}

#[tokio::test]
async fn sync_init_coordinator_current_thread_runtime_returns_error_instead_of_deadlocking() -> Result<(), CoreError> {
  struct ContendedCurrentThread(u32);
  cordis_core::impl_service!(ContendedCurrentThread => "init.sync.ct");

  let root = Context::new();
  let entered = Arc::new(Barrier::new(2));
  let release = Arc::new(Barrier::new(2));
  let (e_in, r_in) = (Arc::clone(&entered), Arc::clone(&release));
  let _d = root.provide_lazy::<ContendedCurrentThread, _>(move |_| {
    e_in.wait();
    r_in.wait();
    Ok(Arc::new(ContendedCurrentThread(99)))
  })?;

  let r_bg = root.clone();
  let bg = std::thread::spawn(move || r_bg.service::<ContendedCurrentThread>().map(|s| s.0));
  entered.wait();

  let err = root.service::<ContendedCurrentThread>().expect_err("contended sync init on current-thread Tokio runtime must return CoreError");
  assert!(matches!(err, CoreError::Custom(ref msg) if msg.contains("current-thread")), "unexpected error: {err:?}");

  release.wait();
  assert_eq!(bg.join().unwrap()?, 99);
  assert_eq!(root.service::<ContendedCurrentThread>()?.0, 99);
  Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_init_coordinator_multi_thread_runtime_uses_block_in_place_without_starving() -> Result<(), CoreError> {
  struct ContendedMultiThread(u32);
  cordis_core::impl_service!(ContendedMultiThread => "init.sync.mt");

  let root = Context::new();
  let entered = Arc::new(Barrier::new(2));
  let release = Arc::new(Barrier::new(2));
  let (e_in, r_in) = (Arc::clone(&entered), Arc::clone(&release));
  let _d = root.provide_lazy::<ContendedMultiThread, _>(move |_| {
    e_in.wait();
    r_in.wait();
    Ok(Arc::new(ContendedMultiThread(123)))
  })?;

  let r_bg = root.clone();
  let bg = std::thread::spawn(move || r_bg.service::<ContendedMultiThread>().map(|s| s.0));
  entered.wait();

  let waiter = tokio::spawn({
    let r = root.clone();
    async move { r.service::<ContendedMultiThread>().map(|s| s.0) }
  });

  // Verify other async tasks still execute on the multi-thread runtime while waiter is blocked in place.
  let progress = tokio::spawn(async { 7u32 + 5u32 }).await.unwrap();
  assert_eq!(progress, 12);

  release.wait();
  assert_eq!(bg.join().unwrap()?, 123);
  assert_eq!(waiter.await.unwrap()?, 123);
  Ok(())
}

#[test]
fn cross_scope_and_lazy_to_scoped_sync_init_cycles_and_parallel_scopes() -> Result<(), CoreError> {
  use std::sync::atomic::AtomicBool;
  struct LazyA(u32);
  cordis_core::impl_service!(LazyA => "cross.lazy.a");
  struct ScopedB(u32);
  cordis_core::impl_service!(ScopedB => "cross.scoped.b");
  struct ScopedC(u32);
  cordis_core::impl_service!(ScopedC => "cross.scoped.c");

  // 1. Cross-thread cycle between a lazy service and a scoped service must return CircularDependency.
  let root = Context::new();
  let scope_ctx = root.with_child_scope();
  let bar_ls = Arc::new(Barrier::new(2));
  let (f_la, f_sb) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true)));
  let (b1, b2, sc_for_lazy) = (Arc::clone(&bar_ls), Arc::clone(&bar_ls), scope_ctx.clone());
  let _d_la = root.provide_lazy::<LazyA, _>(move |_| {
    if f_la.swap(false, Ordering::SeqCst) {
      b1.wait();
    }
    let _ = sc_for_lazy.service::<ScopedB>()?;
    Ok(Arc::new(LazyA(1)))
  })?;
  let _d_sb = root.provide_scoped::<ScopedB, _>(move |ctx| {
    if f_sb.swap(false, Ordering::SeqCst) {
      b2.wait();
    }
    let _ = ctx.service::<LazyA>()?;
    Ok(Arc::new(ScopedB(2)))
  })?;
  let (t1_ctx, t2_ctx) = (root.clone(), scope_ctx.clone());
  let h1 = std::thread::spawn(move || t1_ctx.service::<LazyA>().map(|s| s.0));
  let h2 = std::thread::spawn(move || t2_ctx.service::<ScopedB>().map(|s| s.0));
  let (r1, r2) = (h1.join().unwrap(), h2.join().unwrap());
  assert!(
    matches!(r1, Err(CoreError::CircularDependency { .. })) || matches!(r2, Err(CoreError::CircularDependency { .. })),
    "expected CircularDependency across lazy-to-scoped cycle, got r1={r1:?}, r2={r2:?}"
  );

  // 2. Cross-thread cycle across two distinct scopes must return CircularDependency.
  let root2 = Context::new();
  let (scope1, scope2) = (root2.with_child_scope(), root2.with_child_scope());
  let bar_cs = Arc::new(Barrier::new(2));
  let (f_b, f_c) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true)));
  let (bc1, bc2, s2_for_b, s1_for_c) = (Arc::clone(&bar_cs), Arc::clone(&bar_cs), scope2.clone(), scope1.clone());
  let _d_b = root2.provide_scoped::<ScopedB, _>(move |_| {
    if f_b.swap(false, Ordering::SeqCst) {
      bc1.wait();
    }
    let _ = s2_for_b.service::<ScopedC>()?;
    Ok(Arc::new(ScopedB(10)))
  })?;
  let _d_c = root2.provide_scoped::<ScopedC, _>(move |_| {
    if f_c.swap(false, Ordering::SeqCst) {
      bc2.wait();
    }
    let _ = s1_for_c.service::<ScopedB>()?;
    Ok(Arc::new(ScopedC(20)))
  })?;
  let (c1, c2) = (scope1.clone(), scope2.clone());
  let h3 = std::thread::spawn(move || c1.service::<ScopedB>().map(|s| s.0));
  let h4 = std::thread::spawn(move || c2.service::<ScopedC>().map(|s| s.0));
  let (r3, r4) = (h3.join().unwrap(), h4.join().unwrap());
  assert!(
    matches!(r3, Err(CoreError::CircularDependency { .. })) || matches!(r4, Err(CoreError::CircularDependency { .. })),
    "expected CircularDependency across two scopes, got r3={r3:?}, r4={r4:?}"
  );

  // 3. Independent concurrent initialization of the same scoped service in two distinct scopes runs in parallel.
  let root3 = Context::new();
  let (pa, pb) = (root3.with_child_scope(), root3.with_child_scope());
  let bar_par = Arc::new(Barrier::new(2));
  let bp = Arc::clone(&bar_par);
  let _d_par = root3.provide_scoped::<ScopedB, _>(move |ctx| {
    bp.wait();
    Ok(Arc::new(ScopedB(ctx.fiber().id() as u32)))
  })?;
  let (pa2, pb2) = (pa.clone(), pb.clone());
  let hp1 = std::thread::spawn(move || pa2.service::<ScopedB>().map(|s| s.0));
  let hp2 = std::thread::spawn(move || pb2.service::<ScopedB>().map(|s| s.0));
  assert!(hp1.join().unwrap().is_ok());
  assert!(hp2.join().unwrap().is_ok());
  Ok(())
}

#[tokio::test]
async fn declarative_provide_contention_pends_without_apply_and_wakes_on_dispose() -> Result<(), CoreError> {
  let root_handle = cordis_core::RootHandle::new();
  let root = (*root_handle).clone();
  let errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let err_c = Arc::clone(&errors);
  let _d_err = root.on_error(move |rep| {
    err_c.lock().unwrap().push(rep.error.to_string());
    Ok(())
  })?;

  let primary = root.use_component(
    Component::new(|ctx| {
      ctx.provide(Arc::new(Db { url: "primary".into() }))?;
      Ok(EffectOutput::None)
    })
    .with_static_name("primary-db")
    .provide_service::<Db>(),
  )?;
  primary.await_active().await?;

  let fallback_runs = Arc::new(AtomicUsize::new(0));
  let fr = Arc::clone(&fallback_runs);
  let fallback = root.use_component(
    Component::new(move |ctx| {
      fr.fetch_add(1, Ordering::SeqCst);
      ctx.provide(Arc::new(Db { url: "fallback".into() }))?;
      Ok(EffectOutput::None)
    })
    .with_static_name("fallback-db")
    .provide_service::<Db>(),
  )?;

  assert_eq!(fallback.settle().await, FiberSnapshot::Pending { missing: Vec::new(), contended: vec!["db".to_owned()] });
  assert_eq!(fallback.state(), FiberState::Pending);
  assert_eq!(fallback_runs.load(Ordering::SeqCst), 0);
  assert!(errors.lock().unwrap().is_empty());

  let err = fallback.await_active().await.unwrap_err();
  assert_eq!(err, CoreError::Pending { missing: Vec::new(), contended: vec!["db".to_owned()] });
  assert_eq!(err.to_string(), "fiber is pending: contended db");

  let svcs = root_handle.services();
  let db_info = svcs.iter().find(|s| s.name == "db").unwrap();
  assert_eq!(db_info.provider_fiber_id, primary.id());
  assert_eq!(db_info.contenders, vec![fallback.id()]);

  let report = root_handle.validate(cordis_core::ValidationOptions::strict());
  assert!(report.issues.iter().any(|i| matches!(
    i,
    cordis_core::ValidationIssue::PendingFiber { fiber_id, missing, contended, .. }
      if *fiber_id == fallback.id() && missing.is_empty() && contended == &["db"]
  )));

  primary.dispose().await?;
  fallback.await_active().await?;
  assert_eq!(fallback_runs.load(Ordering::SeqCst), 1);
  assert_eq!(root.service::<Db>()?.url, "fallback");
  assert!(errors.lock().unwrap().is_empty());

  fallback.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn declarative_provide_pending_reports_both_missing_inject_and_contended_provide() -> Result<(), CoreError> {
  let root = Context::new();
  let primary = root.use_component(
    Component::new(|ctx| {
      ctx.provide(Arc::new(Db { url: "primary".into() }))?;
      Ok(EffectOutput::None)
    })
    .provide_service::<Db>(),
  )?;
  primary.await_active().await?;

  let runs = Arc::new(AtomicUsize::new(0));
  let rc = Arc::clone(&runs);
  let waiting = root.use_component(
    Component::new(move |ctx| {
      rc.fetch_add(1, Ordering::SeqCst);
      let _ = ctx.service::<Calc>()?;
      ctx.provide(Arc::new(Db { url: "waiting".into() }))?;
      Ok(EffectOutput::None)
    })
    .require::<Calc>()
    .provide_service::<Db>(),
  )?;

  assert_eq!(waiting.settle().await, FiberSnapshot::Pending { missing: vec!["calc".to_owned()], contended: vec!["db".to_owned()] });
  let err = waiting.await_active().await.unwrap_err();
  assert_eq!(err, CoreError::Pending { missing: vec!["calc".to_owned()], contended: vec!["db".to_owned()] });
  assert_eq!(err.to_string(), "fiber is pending: missing calc; contended db");
  assert_eq!(runs.load(Ordering::SeqCst), 0);

  let _d_calc = root.provide(Arc::new(Calc { factor: 3 }))?;
  root.flush().await;
  assert_eq!(waiting.snapshot(), FiberSnapshot::Pending { missing: Vec::new(), contended: vec!["db".to_owned()] });
  assert_eq!(runs.load(Ordering::SeqCst), 0);

  primary.dispose().await?;
  waiting.await_active().await?;
  assert_eq!(runs.load(Ordering::SeqCst), 1);
  assert_eq!(root.service::<Db>()?.url, "waiting");

  waiting.dispose().await?;
  Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declarative_multi_slot_atomic_reservation_concurrent_no_partial_leak() -> Result<(), CoreError> {
  for round in 0..8usize {
    let root = Context::new();
    let barrier = Arc::new(Barrier::new(2));
    let runs_a = Arc::new(AtomicUsize::new(0));
    let runs_b = Arc::new(AtomicUsize::new(0));

    let (r1, b1, ra) = (root.clone(), Arc::clone(&barrier), Arc::clone(&runs_a));
    let h1 = std::thread::spawn(move || {
      let comp = Component::new(move |ctx| {
        ra.fetch_add(1, Ordering::SeqCst);
        ctx.provide_named("multi.a", Arc::new(format!("a-{round}")))?;
        ctx.provide_named("multi.b", Arc::new(format!("b-{round}")))?;
        ctx.provide_named("multi.c", Arc::new(format!("c-{round}")))?;
        Ok(EffectOutput::None)
      })
      .with_provide(["multi.a", "multi.b", "multi.c"]);
      b1.wait();
      r1.use_component(comp)
    });

    let (r2, b2, rb) = (root.clone(), Arc::clone(&barrier), Arc::clone(&runs_b));
    let h2 = std::thread::spawn(move || {
      let comp = Component::new(move |ctx| {
        rb.fetch_add(1, Ordering::SeqCst);
        ctx.provide_named("multi.c", Arc::new(format!("c2-{round}")))?;
        ctx.provide_named("multi.b", Arc::new(format!("b2-{round}")))?;
        ctx.provide_named("multi.a", Arc::new(format!("a2-{round}")))?;
        Ok(EffectOutput::None)
      })
      .with_provide(["multi.c", "multi.b", "multi.a"]);
      b2.wait();
      r2.use_component(comp)
    });

    let f1 = h1.join().unwrap()?;
    let f2 = h2.join().unwrap()?;
    let s1 = f1.settle().await;
    let s2 = f2.settle().await;

    let (winner, loser, loser_runs) = match (&s1, &s2) {
      (FiberSnapshot::Active, FiberSnapshot::Pending { missing, contended }) => {
        assert!(missing.is_empty());
        assert_eq!(contended.len(), 3);
        (f1, f2, Arc::clone(&runs_b))
      }
      (FiberSnapshot::Pending { missing, contended }, FiberSnapshot::Active) => {
        assert!(missing.is_empty());
        assert_eq!(contended.len(), 3);
        (f2, f1, Arc::clone(&runs_a))
      }
      other => panic!("round {round}: expected exactly one Active and one Pending, got {other:?}"),
    };
    assert_eq!(loser_runs.load(Ordering::SeqCst), 0);

    winner.dispose().await?;
    loser.await_active().await?;
    assert_eq!(loser_runs.load(Ordering::SeqCst), 1);
    loser.dispose().await?;
  }

  // Partial overlap: releasing one of two contended slots must not leak a partial reservation.
  let root = Context::new();
  let d_a = root.provide_named("part.a", Arc::new(1u32))?;
  let d_b = root.provide_named("part.b", Arc::new(2u32))?;
  let runs = Arc::new(AtomicUsize::new(0));
  let rc = Arc::clone(&runs);
  let contender = root.use_component(
    Component::new(move |ctx| {
      rc.fetch_add(1, Ordering::SeqCst);
      ctx.provide_named("part.a", Arc::new(10u32))?;
      ctx.provide_named("part.b", Arc::new(20u32))?;
      Ok(EffectOutput::None)
    })
    .with_provide(["part.a", "part.b"]),
  )?;
  assert_eq!(contender.settle().await, FiberSnapshot::Pending { missing: Vec::new(), contended: vec!["part.a".to_owned(), "part.b".to_owned()] });

  d_a.dispose().await?;
  root.flush().await;
  assert_eq!(contender.snapshot(), FiberSnapshot::Pending { missing: Vec::new(), contended: vec!["part.b".to_owned()] });
  assert_eq!(runs.load(Ordering::SeqCst), 0);
  // "part.a" must still be free (not partially reserved by contender).
  let temp_a = root.provide_named("part.a", Arc::new(99u32))?;
  temp_a.dispose().await?;

  d_b.dispose().await?;
  contender.await_active().await?;
  assert_eq!(runs.load(Ordering::SeqCst), 1);
  assert_eq!(*root.service_named::<u32>("part.a")?, 10);
  assert_eq!(*root.service_named::<u32>("part.b")?, 20);
  contender.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn declarative_provide_multiple_contenders_and_disposal_cleans_waiters() -> Result<(), CoreError> {
  let root_handle = cordis_core::RootHandle::new();
  let root = (*root_handle).clone();
  let primary = root.use_component(
    Component::new(|ctx| {
      ctx.provide(Arc::new(Db { url: "p0".into() }))?;
      Ok(EffectOutput::None)
    })
    .provide_service::<Db>(),
  )?;
  primary.await_active().await?;

  let mk_contender = |label: &'static str, counter: Arc<AtomicUsize>| {
    Component::new(move |ctx| {
      counter.fetch_add(1, Ordering::SeqCst);
      ctx.provide(Arc::new(Db { url: label.into() }))?;
      Ok(EffectOutput::None)
    })
    .with_static_name(label)
    .provide_service::<Db>()
  };
  let (r1, r2, r3) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let c1 = root.use_component(mk_contender("c1", Arc::clone(&r1)))?;
  let c2 = root.use_component(mk_contender("c2", Arc::clone(&r2)))?;
  let c3 = root.use_component(mk_contender("c3", Arc::clone(&r3)))?;
  for c in [&c1, &c2, &c3] {
    assert_eq!(c.settle().await, FiberSnapshot::Pending { missing: Vec::new(), contended: vec!["db".to_owned()] });
  }
  assert_eq!((r1.load(Ordering::SeqCst), r2.load(Ordering::SeqCst), r3.load(Ordering::SeqCst)), (0, 0, 0));

  // Dispose waiting contender c2 and verify it is removed from contenders list (no waiter leak).
  c2.dispose().await?;
  let db_info = root_handle.services().into_iter().find(|s| s.name == "db").unwrap();
  assert!(!db_info.contenders.contains(&c2.id()));
  assert!(db_info.contenders.contains(&c1.id()));
  assert!(db_info.contenders.contains(&c3.id()));

  primary.dispose().await?;
  root.flush().await;
  let (active, pending, active_url, pending_runs) = match (c1.state(), c3.state()) {
    (FiberState::Active, FiberState::Pending) => (c1, c3, "c1", Arc::clone(&r3)),
    (FiberState::Pending, FiberState::Active) => (c3, c1, "c3", Arc::clone(&r1)),
    other => panic!("expected one Active and one Pending contender, got {other:?}"),
  };
  assert_eq!(root.service::<Db>()?.url, active_url);
  assert_eq!(pending_runs.load(Ordering::SeqCst), 0);
  assert_eq!(pending.snapshot(), FiberSnapshot::Pending { missing: Vec::new(), contended: vec!["db".to_owned()] });

  active.dispose().await?;
  pending.await_active().await?;
  assert_eq!(pending_runs.load(Ordering::SeqCst), 1);
  pending.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn declarative_provide_failed_apply_releases_unupgraded_reservations_and_wakes_contender() -> Result<(), CoreError> {
  let root = Context::new();
  let entered = Arc::new(tokio::sync::Notify::new());
  let release = Arc::new(tokio::sync::Notify::new());
  let (e1, r1) = (Arc::clone(&entered), Arc::clone(&release));

  let failing = root.use_component(
    Component::new_async(move |ctx| {
      let (e, r) = (Arc::clone(&e1), Arc::clone(&r1));
      async move {
        ctx.provide_named("res.a", Arc::new(1u32))?;
        e.notify_one();
        r.notified().await;
        Err(CoreError::custom("boom before providing res.b"))
      }
    })
    .with_provide(["res.a", "res.b"]),
  )?;
  entered.notified().await;

  let contender_runs = Arc::new(AtomicUsize::new(0));
  let cr = Arc::clone(&contender_runs);
  let contender = root.use_component(
    Component::new(move |ctx| {
      cr.fetch_add(1, Ordering::SeqCst);
      ctx.provide_named("res.a", Arc::new(2u32))?;
      ctx.provide_named("res.b", Arc::new(3u32))?;
      Ok(EffectOutput::None)
    })
    .with_provide(["res.a", "res.b"]),
  )?;
  assert_eq!(contender.settle().await, FiberSnapshot::Pending { missing: Vec::new(), contended: vec!["res.a".to_owned(), "res.b".to_owned()] });
  assert_eq!(contender_runs.load(Ordering::SeqCst), 0);

  release.notify_one();
  assert!(failing.await_active().await.is_err());
  assert_eq!(failing.state(), FiberState::Failed);

  contender.await_active().await?;
  assert_eq!(contender_runs.load(Ordering::SeqCst), 1);
  assert_eq!(*root.service_named::<u32>("res.a")?, 2);
  assert_eq!(*root.service_named::<u32>("res.b")?, 3);

  failing.dispose().await?;
  contender.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn inject_provide_full_disjointness_enforced_for_optional_on_mount_replace_and_runtime() -> Result<(), CoreError> {
  let root_handle = cordis_core::RootHandle::new();
  let root = (*root_handle).clone();

  // 1. Mount rejects optional inject + provide overlap immediately before any fiber mounts.
  let overlap = Component::new(|_| Ok(EffectOutput::None)).optional::<Db>().provide_service::<Db>();
  let err = root.use_component(overlap).unwrap_err();
  assert!(err.to_string().contains("cannot inject and provide"), "unexpected error: {err}");

  // 2. Replacement rejects optional inject + provide overlap (both unmounted and mounted).
  let base = Component::new(|_| Ok(EffectOutput::None)).with_static_name("disjoint-base");
  let bad_replacement = base.clone().optional::<Db>().provide_service::<Db>();
  let err_unmounted = root.try_replace(&base, bad_replacement.clone()).unwrap_err();
  assert!(err_unmounted.to_string().contains("cannot inject and provide"), "unexpected error: {err_unmounted}");

  let mounted = root.use_component(base.clone())?;
  mounted.await_active().await?;
  let err_mounted = root.try_replace(&base, bad_replacement).unwrap_err();
  assert!(err_mounted.to_string().contains("cannot inject and provide"), "unexpected error: {err_mounted}");
  mounted.dispose().await?;

  // 3. Runtime ctx.provide rejects providing an optionally-injected service in the same realm,
  //    while providing it in an isolated realm succeeds.
  let runtime_overlap = root.use_component(
    Component::new(|ctx| {
      ctx.provide(Arc::new(Db { url: "self-opt".into() }))?;
      Ok(EffectOutput::None)
    })
    .optional::<Db>(),
  )?;
  let rt_err = runtime_overlap.await_active().await.unwrap_err();
  assert!(rt_err.to_string().contains("cannot inject and provide"), "unexpected runtime error: {rt_err}");
  runtime_overlap.dispose().await?;

  let iso_ok = root.use_component(
    Component::new(|ctx| {
      ctx.isolate::<Db>(Some(RealmId::new())).provide(Arc::new(Db { url: "isolated-realm".into() }))?;
      Ok(EffectOutput::None)
    })
    .optional::<Db>(),
  )?;
  iso_ok.await_active().await?;
  iso_ok.dispose().await?;
  Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declarative_provide_contention_races_concurrent_dispose_no_leak() -> Result<(), CoreError> {
  let slots = ["race.a", "race.b", "race.c"];
  for round in 0..8usize {
    let root_handle = cordis_core::RootHandle::new();
    let root = (*root_handle).clone();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (e1, r1) = (Arc::clone(&entered), Arc::clone(&release));

    let primary = root.use_component(
      Component::new_async(move |ctx| {
        let (e, r) = (Arc::clone(&e1), Arc::clone(&r1));
        async move {
          ctx.provide_named("race.a", Arc::new(format!("p-a-{round}")))?;
          e.notify_one();
          r.notified().await;
          ctx.provide_named("race.b", Arc::new(format!("p-b-{round}")))?;
          ctx.provide_named("race.c", Arc::new(format!("p-c-{round}")))?;
          Ok(EffectOutput::None)
        }
      })
      .with_provide(slots),
    )?;
    entered.notified().await;

    let barrier = Arc::new(Barrier::new(3));
    let rt = tokio::runtime::Handle::current();

    let (ctx1, b1) = (root.clone(), Arc::clone(&barrier));
    let t1 = std::thread::spawn(move || {
      let comp = Component::new(move |ctx| {
        ctx.provide_named("race.a", Arc::new(format!("c1-a-{round}")))?;
        ctx.provide_named("race.b", Arc::new(format!("c1-b-{round}")))?;
        ctx.provide_named("race.c", Arc::new(format!("c1-c-{round}")))?;
        Ok(EffectOutput::None)
      })
      .with_provide(["race.a", "race.b", "race.c"]);
      b1.wait();
      ctx1.use_component(comp)
    });

    let (ctx2, b2) = (root.clone(), Arc::clone(&barrier));
    let t2 = std::thread::spawn(move || {
      let comp = Component::new(move |ctx| {
        ctx.provide_named("race.c", Arc::new(format!("c2-c-{round}")))?;
        ctx.provide_named("race.b", Arc::new(format!("c2-b-{round}")))?;
        ctx.provide_named("race.a", Arc::new(format!("c2-a-{round}")))?;
        Ok(EffectOutput::None)
      })
      .with_provide(["race.c", "race.b", "race.a"]);
      b2.wait();
      ctx2.use_component(comp)
    });

    let (p_disp, rel, b3, rt3) = (primary.clone(), Arc::clone(&release), Arc::clone(&barrier), rt.clone());
    let t3 = std::thread::spawn(move || {
      b3.wait();
      rel.notify_one();
      rt3.block_on(p_disp.dispose())
    });

    let c1 = t1.join().unwrap()?;
    let c2 = t2.join().unwrap()?;
    t3.join().unwrap()?;
    root.flush().await;

    // Verify atomic slot ownership: if all 3 slots are active, one single provider owns all 3.
    let live_owners: Vec<u64> = root_handle.services().into_iter().filter(|s| slots.contains(&s.name.as_str())).map(|s| s.provider_fiber_id).collect();
    if !live_owners.is_empty() {
      assert_eq!(live_owners.len(), 3, "round {round}: partial slot ownership detected: {live_owners:?}");
      assert!(live_owners.iter().all(|&id| id == live_owners[0]), "round {round}: split slot ownership: {live_owners:?}");
    }

    // Race disposal of both contenders concurrently.
    let disp_barrier = Arc::new(Barrier::new(2));
    let (dc1, db1, rt_d1) = (c1.clone(), Arc::clone(&disp_barrier), rt.clone());
    let (dc2, db2, rt_d2) = (c2.clone(), Arc::clone(&disp_barrier), rt);
    let dt1 = std::thread::spawn(move || {
      db1.wait();
      rt_d1.block_on(dc1.dispose())
    });
    let dt2 = std::thread::spawn(move || {
      db2.wait();
      rt_d2.block_on(dc2.dispose())
    });
    dt1.join().unwrap()?;
    dt2.join().unwrap()?;
    root.flush().await;

    // Assert zero leaked reservations and empty contender lists after teardown.
    for svc in root_handle.services() {
      assert!(!slots.contains(&svc.name.as_str()), "round {round}: leaked service slot {}", svc.name);
      assert!(svc.contenders.is_empty(), "round {round}: leaked contenders on {}: {:?}", svc.name, svc.contenders);
    }
    for slot in slots {
      let probe = root.provide_named(slot, Arc::new(round))?;
      probe.dispose().await?;
    }
  }
  Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declarative_provide_contention_races_concurrent_restart_and_update_no_leak() -> Result<(), CoreError> {
  let slots = ["ru.a", "ru.b", "ru.c"];
  for round in 0..8usize {
    let root_handle = cordis_core::RootHandle::new();
    let root = (*root_handle).clone();
    let entered = Arc::new(tokio::sync::Notify::new());
    let e1 = Arc::clone(&entered);

    let primary = root.use_component(
      Component::new_async(move |ctx| {
        let e = Arc::clone(&e1);
        async move {
          ctx.provide_named("ru.a", Arc::new(format!("p-a-{round}")))?;
          e.notify_one();
          ctx.provide_named("ru.b", Arc::new(format!("p-b-{round}")))?;
          ctx.provide_named("ru.c", Arc::new(format!("p-c-{round}")))?;
          Ok(EffectOutput::None)
        }
      })
      .with_provide(slots),
    )?;
    entered.notified().await;
    primary.await_active().await?;

    let rt = tokio::runtime::Handle::current();
    let barrier = Arc::new(Barrier::new(4));

    let (ctx1, b1) = (root.clone(), Arc::clone(&barrier));
    let t1 = std::thread::spawn(move || {
      let comp = Component::new(move |ctx| {
        ctx.provide_named("ru.a", Arc::new(format!("c1-a-{round}")))?;
        ctx.provide_named("ru.b", Arc::new(format!("c1-b-{round}")))?;
        ctx.provide_named("ru.c", Arc::new(format!("c1-c-{round}")))?;
        Ok(EffectOutput::None)
      })
      .with_provide(["ru.a", "ru.b", "ru.c"]);
      b1.wait();
      ctx1.use_component(comp)
    });

    let (ctx2, b2) = (root.clone(), Arc::clone(&barrier));
    let t2 = std::thread::spawn(move || {
      let comp = Component::new(move |ctx| {
        ctx.provide_named("ru.c", Arc::new(format!("c2-c-{round}")))?;
        ctx.provide_named("ru.b", Arc::new(format!("c2-b-{round}")))?;
        ctx.provide_named("ru.a", Arc::new(format!("c2-a-{round}")))?;
        Ok(EffectOutput::None)
      })
      .with_provide(["ru.c", "ru.b", "ru.a"]);
      b2.wait();
      ctx2.use_component(comp)
    });

    let (p_rst, b3) = (primary.clone(), Arc::clone(&barrier));
    let t3 = std::thread::spawn(move || {
      b3.wait();
      p_rst.restart()
    });

    let (p_upd, b4, rt4) = (primary.clone(), Arc::clone(&barrier), rt.clone());
    let t4 = std::thread::spawn(move || {
      b4.wait();
      rt4.block_on(p_upd.update(Arc::new(round + 100)))
    });

    let c1 = t1.join().unwrap()?;
    let c2 = t2.join().unwrap()?;
    let _ = t3.join().unwrap();
    let _ = t4.join().unwrap();
    root.flush().await;

    // Verify atomic ownership: all 3 slots belong to the same provider fiber.
    let live_owners: Vec<u64> = root_handle.services().into_iter().filter(|s| slots.contains(&s.name.as_str())).map(|s| s.provider_fiber_id).collect();
    assert_eq!(live_owners.len(), 3, "round {round}: expected all 3 slots active, got {live_owners:?}");
    assert!(live_owners.iter().all(|&id| id == live_owners[0]), "round {round}: split slot ownership: {live_owners:?}");

    // Phase 2: race primary.dispose() against contender restart() and update().
    let barrier2 = Arc::new(Barrier::new(3));
    let (pd, b2_1, rt_p) = (primary.clone(), Arc::clone(&barrier2), rt.clone());
    let (c1_r, b2_2) = (c1.clone(), Arc::clone(&barrier2));
    let (c2_u, b2_3, rt_u) = (c2.clone(), Arc::clone(&barrier2), rt);
    let p_disp = std::thread::spawn(move || {
      b2_1.wait();
      rt_p.block_on(pd.dispose())
    });
    let c1_rst = std::thread::spawn(move || {
      b2_2.wait();
      c1_r.restart()
    });
    let c2_upd = std::thread::spawn(move || {
      b2_3.wait();
      rt_u.block_on(c2_u.update(Arc::new(round + 200)))
    });
    p_disp.join().unwrap()?;
    let _ = c1_rst.join().unwrap();
    let _ = c2_upd.join().unwrap();

    c1.dispose().await?;
    c2.dispose().await?;
    root.flush().await;

    for svc in root_handle.services() {
      assert!(!slots.contains(&svc.name.as_str()), "round {round}: leaked service slot {}", svc.name);
      assert!(svc.contenders.is_empty(), "round {round}: leaked contenders on {}: {:?}", svc.name, svc.contenders);
    }
    for slot in slots {
      let probe = root.provide_named(slot, Arc::new(round))?;
      probe.dispose().await?;
    }
  }
  Ok(())
}

#[tokio::test]
async fn service_visibility_private_subtree_isolation_watchers_and_snapshot() -> Result<(), CoreError> {
  struct PrivSvc(u32);
  impl Service for PrivSvc {
    const NAME: &'static str = "vis/priv-svc";
    type Metadata = ();
  }
  struct PrivFac(u32);
  impl Service for PrivFac {
    const NAME: &'static str = "vis/priv-fac";
    type Metadata = ();
  }
  struct PrivAsyncFac(u32);
  impl Service for PrivAsyncFac {
    const NAME: &'static str = "vis/priv-async-fac";
    type Metadata = ();
  }
  struct PrivMulti(u32);
  impl Service for PrivMulti {
    const NAME: &'static str = "vis/priv-multi";
    type Metadata = ();
  }
  struct PubSvc(u32);
  impl Service for PubSvc {
    const NAME: &'static str = "vis/pub-svc";
    type Metadata = ();
  }

  let root_handle = cordis_core::RootHandle::new();
  let root = root_handle.context();
  let _d_pub = root.provide(Arc::new(PubSvc(1)))?;

  let owner_ctx_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let child_ctx_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let child_fiber_slot: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let (oc, cc, cf) = (Arc::clone(&owner_ctx_slot), Arc::clone(&child_ctx_slot), Arc::clone(&child_fiber_slot));
  let owner = root.use_component(
    Component::new(move |ctx| {
      ctx.provide_private(Arc::new(PrivSvc(42)))?;
      ctx.provide_named_private("vis/priv-named", Arc::new(99u32))?;
      ctx.provide_private_factory::<PrivFac, _>(cordis_core::MultiLifetime::Lazy, |_| Ok(Arc::new(PrivFac(7))))?;
      ctx.provide_private_factory_async::<PrivAsyncFac, _, _>(cordis_core::MultiLifetime::Lazy, |_| async { Ok(Arc::new(PrivAsyncFac(8))) })?;
      ctx.provide_named_private_alias("vis/priv-alias", PrivSvc::NAME)?;
      ctx.provide_multi_private(Arc::new(PrivMulti(10)), 0)?;
      *oc.lock().unwrap() = Some(ctx.clone());
      let cc2 = Arc::clone(&cc);
      let child_f = ctx.use_component(
        Component::new(move |cctx| {
          *cc2.lock().unwrap() = Some(cctx);
          Ok(EffectOutput::None)
        })
        .with_name("priv-child")
        .with_inject(Inject::empty().require::<PrivSvc>().require::<PrivFac>().require::<PrivAsyncFac>().with_name("vis/priv-alias").with_name("vis/priv-named").optional::<PrivMulti>()),
      )?;
      *cf.lock().unwrap() = Some(child_f);
      Ok(EffectOutput::None)
    })
    .with_name("priv-owner"),
  )?;
  owner.await_active().await?;
  let child_fiber = child_fiber_slot.lock().unwrap().clone().expect("priv-child spawned");
  child_fiber.await_active().await?;
  root.flush().await;

  // Sibling fiber waiting on PrivSvc must remain Pending (private service does not wake or bind siblings).
  let sibling_waiter = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("priv-sibling-waiter").require::<PrivSvc>())?;
  assert_eq!(sibling_waiter.settle().await, FiberSnapshot::Pending { missing: vec![PrivSvc::NAME.to_owned()], contended: Vec::new() });

  // Active sibling fiber cannot resolve private services.
  let sibling_ctx_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let sc = Arc::clone(&sibling_ctx_slot);
  let sibling = root.use_component(
    Component::new(move |ctx| {
      *sc.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .with_name("priv-sibling")
    .with_inject(Inject::empty().optional::<PrivSvc>().optional::<PrivFac>().optional::<PrivAsyncFac>().optional_name("vis/priv-alias").optional_name("vis/priv-named").optional::<PrivMulti>()),
  )?;
  sibling.await_active().await?;

  let owner_ctx = owner_ctx_slot.lock().unwrap().clone().unwrap();
  let child_ctx = child_ctx_slot.lock().unwrap().clone().unwrap();
  let sibling_ctx = sibling_ctx_slot.lock().unwrap().clone().unwrap();

  // Owner and descendant resolve all private services (including repeated TLS fast-path hits).
  for ctx in [&owner_ctx, &child_ctx] {
    for _ in 0..4 {
      assert_eq!(ctx.service::<PrivSvc>()?.0, 42);
    }
    assert_eq!(*ctx.service_named::<u32>("vis/priv-named")?, 99);
    assert_eq!(ctx.service::<PrivFac>()?.0, 7);
    assert_eq!(ctx.service_async::<PrivAsyncFac>().await?.0, 8);
    assert_eq!(ctx.service_named::<PrivSvc>("vis/priv-alias")?.0, 42);
    assert_eq!(ctx.multi_services::<PrivMulti>()?.iter().map(|s| s.0).collect::<Vec<_>>(), vec![10]);
    assert_eq!(root.service::<PubSvc>()?.0, 1);
    assert!(ctx.service_provider(PrivSvc::NAME).is_some());
  }

  // Sibling and root (parent) cannot see private services.
  for ctx in [&sibling_ctx, root] {
    assert!(matches!(ctx.service::<PrivSvc>(), Err(CoreError::NotProvided(_))));
    assert!(ctx.get_service::<PrivSvc>().is_none());
    assert!(matches!(ctx.service_named::<u32>("vis/priv-named"), Err(CoreError::NotProvided(_))));
    assert!(matches!(ctx.service::<PrivFac>(), Err(CoreError::NotProvided(_))));
    assert!(matches!(ctx.service_async::<PrivAsyncFac>().await, Err(CoreError::NotProvided(_))));
    assert!(matches!(ctx.service_named::<PrivSvc>("vis/priv-alias"), Err(CoreError::NotProvided(_))));
    assert!(ctx.multi_services::<PrivMulti>()?.is_empty());
    assert!(ctx.service_provider(PrivSvc::NAME).is_none());
  }

  // ContainerSnapshot accurately reports Public vs Private visibility.
  let snap = root_handle.container_snapshot();
  let pub_info = snap.services.iter().find(|s| s.name == PubSvc::NAME).expect("PubSvc in snapshot");
  assert_eq!(pub_info.visibility, cordis_core::ServiceVisibility::Public);
  let priv_info = snap.services.iter().find(|s| s.name == PrivSvc::NAME).expect("PrivSvc in snapshot");
  assert_eq!(priv_info.visibility, cordis_core::ServiceVisibility::Private);

  sibling.dispose().await?;
  sibling_waiter.dispose().await?;
  owner.dispose().await?;
  root.flush().await;
  Ok(())
}

#[tokio::test]
async fn wave4a_keyed_service_locator_full_lifecycle_visibility_check_inject_realm_and_dedup() -> Result<(), CoreError> {
  #[derive(Debug)]
  struct KeyedStore {
    tag: String,
    allow_root_only: bool,
  }
  impl Service for KeyedStore {
    const NAME: &'static str = "wave4a.keyed.store";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, dependent_ctx: &Context) -> bool {
      !self.allow_root_only || dependent_ctx.fiber().is_root()
    }
  }

  let root = Context::new();
  let loc = root.service_locator::<KeyedStore>();
  assert!(loc.keys()?.is_empty());
  assert!(!loc.contains("alpha")?);
  assert!(matches!(root.service_keyed::<KeyedStore>("alpha"), Err(CoreError::NotProvided(_))));

  // Eager + duplicate key rejection + Disposable cleanup
  let d_alpha = root.provide_keyed("alpha", Arc::new(KeyedStore { tag: "a1".into(), allow_root_only: false }))?;
  let dup = root.provide_keyed("alpha", Arc::new(KeyedStore { tag: "a2".into(), allow_root_only: false }));
  assert!(matches!(dup, Err(CoreError::AlreadyRegistered { .. })));
  assert!(loc.contains("alpha")?);
  assert_eq!(loc.get("alpha")?.tag, "a1");
  assert_eq!(root.service_keyed::<KeyedStore>("alpha")?.tag, "a1");

  // Sync factory (Lazy + Transient) & Async factory (Lazy)
  let lazy_calls = Arc::new(AtomicUsize::new(0));
  let lc = Arc::clone(&lazy_calls);
  let _d_lazy = root.provide_keyed_factory("lazy", cordis_core::MultiLifetime::Lazy, move |_| {
    let n = lc.fetch_add(1, Ordering::SeqCst) + 1;
    Ok(Arc::new(KeyedStore { tag: format!("lazy-{n}"), allow_root_only: false }))
  })?;
  let trans_calls = Arc::new(AtomicUsize::new(0));
  let tc = Arc::clone(&trans_calls);
  let _d_trans = root.provide_keyed_factory("trans", cordis_core::MultiLifetime::Transient, move |_| {
    let n = tc.fetch_add(1, Ordering::SeqCst) + 1;
    Ok(Arc::new(KeyedStore { tag: format!("trans-{n}"), allow_root_only: false }))
  })?;
  let _d_async = root.provide_keyed_factory_async("async_k", cordis_core::MultiLifetime::Lazy, |_| async { Ok(Arc::new(KeyedStore { tag: "async-ok".into(), allow_root_only: false })) })?;
  assert_eq!(loc.get("lazy")?.tag, "lazy-1");
  assert_eq!(loc.get("lazy")?.tag, "lazy-1");
  assert_eq!(lazy_calls.load(Ordering::SeqCst), 1);
  assert_eq!(loc.get("trans")?.tag, "trans-1");
  assert_eq!(loc.get("trans")?.tag, "trans-2");
  assert!(matches!(loc.get("async_k"), Err(CoreError::AsyncResolutionRequired(_))));
  assert_eq!(loc.get_async("async_k").await?.tag, "async-ok");

  // Service::check gating
  let _d_root_only = root.provide_keyed("root_only", Arc::new(KeyedStore { tag: "secret".into(), allow_root_only: true }))?;
  assert_eq!(loc.get("root_only")?.tag, "secret");
  assert_eq!(loc.keys()?, vec!["alpha", "async_k", "lazy", "root_only", "trans"]);

  // Inject enforcement + Service::check + ServiceVisibility::Private
  let no_inject_res = Arc::new(Mutex::new(None));
  let nir = Arc::clone(&no_inject_res);
  let f_no_inj = root.use_component(Component::new(move |ctx| {
    *nir.lock().unwrap() = Some(ctx.service_keyed::<KeyedStore>("alpha").map(|s| s.tag.clone()));
    Ok(EffectOutput::None)
  }))?;
  f_no_inj.await_active().await?;
  assert!(matches!(no_inject_res.lock().unwrap().take(), Some(Err(CoreError::NotInjected(_)))));
  f_no_inj.dispose().await?;

  let with_inj_out = Arc::new(Mutex::new(None));
  let wio = Arc::clone(&with_inj_out);
  let f_inj = root.use_component(
    Component::new(move |ctx| {
      ctx.provide_keyed_private("priv_k", Arc::new(KeyedStore { tag: "mine".into(), allow_root_only: false }))?;
      let l = ctx.service_locator::<KeyedStore>();
      let alpha = l.get("alpha")?.tag.clone();
      let priv_v = l.get("priv_k")?.tag.clone();
      let root_only_denied = matches!(l.get("root_only"), Err(CoreError::NotProvided(_)));
      let contains_root_only = l.contains("root_only")?;
      *wio.lock().unwrap() = Some((alpha, priv_v, root_only_denied, contains_root_only));
      Ok(EffectOutput::None)
    })
    .optional::<KeyedStore>(),
  )?;
  f_inj.await_active().await?;
  assert_eq!(with_inj_out.lock().unwrap().take(), Some(("a1".into(), "mine".into(), true, false)));
  // Root cannot see child's private keyed service
  assert!(!loc.contains("priv_k")?);
  assert!(matches!(loc.get("priv_k"), Err(CoreError::NotProvided(_))));
  f_inj.dispose().await?;

  // Realm isolation
  let iso = root.isolate_named(KeyedStore::NAME, Some(RealmId::new()));
  let iso_loc = iso.service_locator::<KeyedStore>();
  assert!(!iso_loc.contains("alpha")?);
  let _d_iso = iso.provide_keyed("alpha", Arc::new(KeyedStore { tag: "iso-a".into(), allow_root_only: false }))?;
  assert_eq!(iso_loc.get("alpha")?.tag, "iso-a");
  assert_eq!(loc.get("alpha")?.tag, "a1");

  // Disposal removes entry and allows re-registration
  d_alpha.dispose_sync()?;
  assert!(!loc.contains("alpha")?);
  let d_alpha2 = root.provide_keyed("alpha", Arc::new(KeyedStore { tag: "a2".into(), allow_root_only: false }))?;
  assert_eq!(loc.get("alpha")?.tag, "a2");
  d_alpha2.dispose_sync()?;
  Ok(())
}

#[tokio::test]
async fn scope_owned_override_notifies_dependents_on_activation_and_cleans_up() -> Result<(), CoreError> {
  struct ScopeTrigger;
  cordis_core::impl_service!(ScopeTrigger => "scope.override.trigger");
  struct ScopedTarget(String);
  cordis_core::impl_service!(ScopedTarget => "scope.override.target");

  let root = Context::new();
  let scope_slot = Arc::new(Mutex::new(None::<Context>));
  let ss = Arc::clone(&scope_slot);
  let dep_seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let ds = Arc::clone(&dep_seen);
  let dep_fiber_slot = Arc::new(Mutex::new(None::<cordis_core::Fiber>));
  let dfs = Arc::clone(&dep_fiber_slot);

  // Provider fiber registers a scope-owned override while Loading (before becoming Active).
  // A child dependent requiring ScopedTarget is spawned before the provider activates and must
  // receive the activation notification once the provider finishes loading.
  let provider = root.use_component(Component::new(move |ctx| {
    let _d_trig = ctx.provide_scoped::<ScopeTrigger, _>(move |exec_ctx| {
      let _ov = exec_ctx.override_service(Arc::new(ScopedTarget("from-scope-override".into())))?;
      Ok(Arc::new(ScopeTrigger))
    })?;
    let child_scope = ctx.with_child_scope();
    let _ = child_scope.service::<ScopeTrigger>()?;
    *ss.lock().unwrap() = Some(child_scope);

    let ds2 = Arc::clone(&ds);
    let dep = ctx.use_component(
      Component::new(move |c| {
        let t = c.service::<ScopedTarget>()?;
        ds2.lock().unwrap().push(t.0.clone());
        Ok(EffectOutput::None)
      })
      .require::<ScopedTarget>(),
    )?;
    *dfs.lock().unwrap() = Some(dep);
    Ok(EffectOutput::None)
  }))?;

  provider.await_active().await?;
  let dep = dep_fiber_slot.lock().unwrap().clone().expect("dependent fiber");
  dep.await_active().await?;
  assert_eq!(*dep_seen.lock().unwrap(), vec!["from-scope-override".to_owned()]);

  // Disposing the child scope removes the scope-owned override cleanly and moves dependent to Pending.
  let child_scope = scope_slot.lock().unwrap().take().expect("child scope");
  child_scope.dispose_scope().await?;
  root.flush().await;
  assert_eq!(dep.state(), FiberState::Pending);

  // Attempting to register a scope-owned override on an already-disposed scope fails with Disposed and rolls back cleanly.
  let disposed_err = child_scope.service::<ScopeTrigger>();
  assert!(matches!(disposed_err, Err(CoreError::Disposed)));

  provider.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn scoped_service_seeding_resolution_isolation_errors_and_disposal() -> Result<(), CoreError> {
  struct ReqEnv {
    id: String,
  }
  cordis_core::impl_service!(ReqEnv => "seed.req_env");

  struct AuthPrincipal {
    user: String,
  }
  cordis_core::impl_service!(AuthPrincipal => "seed.auth_principal");

  struct DerivedHandler {
    summary: String,
  }
  cordis_core::impl_service!(DerivedHandler => "seed.derived_handler");

  struct AsyncDerived {
    summary: String,
  }
  cordis_core::impl_service!(AsyncDerived => "seed.async_derived");

  struct CheckedSeed {
    allowed: bool,
  }
  impl Service for CheckedSeed {
    const NAME: &'static str = "seed.checked";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _ctx: &Context) -> bool {
      self.allowed
    }
  }

  let root = Context::new();
  // Global fallback for ReqEnv to verify late seeding does not hit stale TLS cache.
  let global_req = Arc::new(ReqEnv { id: "global-req".into() });
  let _d_global = root.provide(Arc::clone(&global_req))?;

  // Scoped factories (sync + async) resolve seeded values from their execution context.
  let _d_sync_fac = root.provide_scoped::<DerivedHandler, _>(|ctx| {
    let req = ctx.service::<ReqEnv>()?;
    let auth = ctx.service::<AuthPrincipal>()?;
    Ok(Arc::new(DerivedHandler { summary: format!("{}:{}", req.id, auth.user) }))
  })?;
  let _d_async_fac = root.provide_scoped_async::<AsyncDerived, _, _>(|ctx| async move {
    let req = ctx.service_async::<ReqEnv>().await?;
    let tag = ctx.service_named_async::<String>("seed.named.tag").await?;
    Ok(Arc::new(AsyncDerived { summary: format!("{}:{}", req.id, *tag) }))
  })?;

  // 1. Seeding on root without a child scope returns InactiveContext.
  assert!(matches!(root.seed_scoped(Arc::new(AuthPrincipal { user: "nope".into() })), Err(CoreError::InactiveContext(_))));
  assert!(matches!(root.seed_scoped_named("seed.named.tag", Arc::new("nope".to_owned())), Err(CoreError::InactiveContext(_))));

  // 2. Late seeding after prior global resolution on the same child scope must NOT return stale TLS-cached global.
  let scope = root.with_child_scope();
  assert!(std::ptr::eq(&*scope.service::<ReqEnv>()?, &*global_req));
  assert_eq!(scope.with_service::<ReqEnv, _>(|r| r.id.clone())?, "global-req");

  let req1 = Arc::new(ReqEnv { id: "req-1".into() });
  let auth1 = Arc::new(AuthPrincipal { user: "alice".into() });
  let tag1 = Arc::new("v1".to_owned());
  scope.seed_scoped(Arc::clone(&req1))?;
  scope.seed_scoped(Arc::clone(&auth1))?;
  scope.seed_scoped_named("seed.named.tag", Arc::clone(&tag1))?;

  // Duplicate seed in same scope returns AlreadyRegistered.
  assert!(matches!(scope.seed_scoped(Arc::new(ReqEnv { id: "dup".into() })), Err(CoreError::AlreadyRegistered { .. })));
  assert!(matches!(scope.seed_scoped_named("seed.named.tag", Arc::new("dup".to_owned())), Err(CoreError::AlreadyRegistered { .. })));

  // Exact Arc resolution via all sync & async APIs.
  assert!(std::ptr::eq(&*scope.service::<ReqEnv>()?, &*req1));
  assert!(std::ptr::eq(&*scope.service_async::<ReqEnv>().await?, &*req1));
  assert_eq!(scope.with_service::<ReqEnv, _>(|r| r.id.clone())?, "req-1");
  assert!(std::ptr::eq(&*scope.service_named::<String>("seed.named.tag")?, &*tag1));
  assert!(std::ptr::eq(&*scope.service_named_async::<String>("seed.named.tag").await?, &*tag1));
  assert_eq!(scope.with_service_named::<String, _>("seed.named.tag", |s| s.clone())?, "v1");

  // Service::check gating works on seeded services.
  scope.seed_scoped(Arc::new(CheckedSeed { allowed: false }))?;
  assert!(matches!(scope.service::<CheckedSeed>(), Err(CoreError::NotProvided(_))));

  // Scoped sync and async factories resolve seeded values cleanly.
  assert_eq!(scope.service::<DerivedHandler>()?.summary, "req-1:alice");
  assert_eq!(scope.service_async::<AsyncDerived>().await?.summary, "req-1:v1");

  // Child fiber spawned from seeded scope inherits seeded values.
  let child_seen = Arc::new(Mutex::new(None::<String>));
  let cs = Arc::clone(&child_seen);
  let child_fiber = scope.use_component(
    Component::new(move |ctx| {
      *cs.lock().unwrap() = Some(ctx.service::<ReqEnv>()?.id.clone());
      Ok(EffectOutput::None)
    })
    .optional::<ReqEnv>(),
  )?;
  child_fiber.await_active().await?;
  assert_eq!(child_seen.lock().unwrap().as_deref(), Some("req-1"));
  child_fiber.dispose().await?;

  // Parent root is unaffected by child scope seeding.
  assert!(std::ptr::eq(&*root.service::<ReqEnv>()?, &*global_req));
  assert!(root.get_service::<AuthPrincipal>().is_none());

  // 3. Concurrent sibling scopes on the same fiber isolate seeded instances cleanly.
  let sib_a = root.with_child_scope();
  let sib_b = root.with_child_scope();
  sib_a.seed_scoped(Arc::new(ReqEnv { id: "sib-a".into() }))?;
  sib_a.seed_scoped(Arc::new(AuthPrincipal { user: "u-a".into() }))?;
  sib_b.seed_scoped(Arc::new(ReqEnv { id: "sib-b".into() }))?;
  sib_b.seed_scoped(Arc::new(AuthPrincipal { user: "u-b".into() }))?;
  let (res_a, res_b) = tokio::join!(async { sib_a.service::<DerivedHandler>().map(|s| s.summary.clone()) }, async { sib_b.service::<DerivedHandler>().map(|s| s.summary.clone()) });
  assert_eq!(res_a?, "sib-a:u-a");
  assert_eq!(res_b?, "sib-b:u-b");

  // 4. dispose_scope and dispose_scope_sync drop strong Arc refs and reject further seeding/resolution.
  let weak_req1 = Arc::downgrade(&req1);
  drop(req1);
  assert!(weak_req1.upgrade().is_some(), "scope holds strong reference before disposal");
  scope.dispose_scope().await?;
  assert!(weak_req1.upgrade().is_none(), "dispose_scope must drop strong Arc refs to seeded values");
  assert!(matches!(scope.seed_scoped(Arc::new(ReqEnv { id: "after".into() })), Err(CoreError::Disposed)));
  assert!(matches!(scope.service::<ReqEnv>(), Err(CoreError::Disposed)));
  assert!(matches!(scope.service_async::<ReqEnv>().await, Err(CoreError::Disposed)));

  let sync_val = Arc::new(ReqEnv { id: "sync-drop".into() });
  let weak_sync = Arc::downgrade(&sync_val);
  let sync_scope = root.with_child_scope();
  sync_scope.seed_scoped(sync_val)?;
  assert!(weak_sync.upgrade().is_some());
  sync_scope.dispose_scope_sync()?;
  assert!(weak_sync.upgrade().is_none(), "dispose_scope_sync must drop strong Arc refs to seeded values");
  assert!(matches!(sync_scope.seed_scoped(Arc::new(ReqEnv { id: "after-sync".into() })), Err(CoreError::Disposed)));
  assert!(matches!(sync_scope.service::<ReqEnv>(), Err(CoreError::Disposed)));

  sib_a.dispose_scope().await?;
  sib_b.dispose_scope().await?;
  Ok(())
}

#[tokio::test]
async fn alias_hops_honor_subtree_overrides_decorators_checks_async_admission_and_isolation() -> Result<(), CoreError> {
  struct TargetSvc(String);
  cordis_core::impl_service!(TargetSvc => "alias.ov.target");

  struct CheckedTarget(String);
  impl Service for CheckedTarget {
    const NAME: &'static str = "alias.ov.checked_top";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _ctx: &Context) -> bool {
      !self.0.contains("blocked")
    }
  }

  struct OverrideOnlyAlias(String);
  cordis_core::impl_service!(OverrideOnlyAlias => "alias.ov.only_alias");

  async fn mount_scope(parent: &Context, name: &str) -> Result<(Fiber, Context), CoreError> {
    let slot = Arc::new(Mutex::new(None::<Context>));
    let s = Arc::clone(&slot);
    let f = parent.use_component(
      Component::new(move |ctx| {
        *s.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name(name),
    )?;
    f.await_active().await?;
    let ctx = slot.lock().unwrap().take().expect("scope context");
    Ok((f, ctx))
  }

  let root = Context::new();
  let _d_base = root.provide(Arc::new(TargetSvc("base".into())))?;
  let _d_mid = root.provide_named_alias("alias.ov.mid", TargetSvc::NAME)?;
  let _d_top = root.provide_named_alias("alias.ov.top", "alias.ov.mid")?;
  // Typed alias with Service::check targeting a multi-hop chain.
  let _d_chk_base = root.provide_named("alias.ov.checked_target", Arc::new(CheckedTarget("ok-base".into())))?;
  let _d_chk_mid = root.provide_named_alias("alias.ov.checked_mid", "alias.ov.checked_target")?;
  let _d_chk_top = root.provide_alias::<CheckedTarget>("alias.ov.checked_mid")?;
  // Alias targeting a service name that has no global base provider (override-only target).
  let _d_only = root.provide_alias::<OverrideOnlyAlias>("alias.ov.only_target")?;
  // Decorator on the top alias must still run when an intermediate or terminal hop resolves to an override.
  let _d_dec = root.decorate_named::<TargetSvc, _>("alias.ov.top", |v, _| Ok(Arc::new(TargetSvc(format!("dec({})", v.0)))))?;

  let (f_sub, sub) = mount_scope(&root, "Sub").await?;
  let (f_sib, sib) = mount_scope(&root, "Sib").await?;
  let (f_child, child) = mount_scope(&sub, "Child").await?;

  // Baseline: all scopes resolve through alias chain to base + decorator.
  assert_eq!(root.service_named::<TargetSvc>("alias.ov.top")?.0, "dec(base)");
  assert_eq!(child.service_named::<TargetSvc>("alias.ov.top")?.0, "dec(base)");
  assert_eq!(sib.service_named::<TargetSvc>("alias.ov.top")?.0, "dec(base)");
  assert_eq!(child.service::<CheckedTarget>()?.0, "ok-base");
  assert!(root.get_named::<TargetSvc>(OverrideOnlyAlias::NAME).is_none());

  // 1. Terminal hop override in `sub` is visible to `sub` and `child`, isolated from `root` and `sib`.
  let d_term_ov = sub.override_service(Arc::new(TargetSvc("sub-term".into())))?;
  assert_eq!(sub.service_named::<TargetSvc>("alias.ov.top")?.0, "dec(sub-term)");
  assert_eq!(child.service_named::<TargetSvc>("alias.ov.top")?.0, "dec(sub-term)");
  assert_eq!(child.service_named_async::<TargetSvc>("alias.ov.top").await?.0, "dec(sub-term)");
  assert_eq!(root.service_named::<TargetSvc>("alias.ov.top")?.0, "dec(base)");
  assert_eq!(sib.service_named::<TargetSvc>("alias.ov.top")?.0, "dec(base)");
  assert_eq!(sib.service_named_async::<TargetSvc>("alias.ov.top").await?.0, "dec(base)");

  // 2. Intermediate hop override (`alias.ov.mid`) in `child` shadows terminal hop for `child`, preserving `alias.ov.top` decorator.
  let d_mid_ov = child.override_service_named("alias.ov.mid", Arc::new(TargetSvc("child-mid".into())))?;
  assert_eq!(child.service_named::<TargetSvc>("alias.ov.top")?.0, "dec(child-mid)");
  assert_eq!(child.service_named_async::<TargetSvc>("alias.ov.top").await?.0, "dec(child-mid)");
  assert_eq!(sub.service_named::<TargetSvc>("alias.ov.top")?.0, "dec(sub-term)");
  d_mid_ov.dispose().await?;
  assert_eq!(child.service_named::<TargetSvc>("alias.ov.top")?.0, "dec(sub-term)");

  // 3. CheckedTarget `Service::check` on the top alias still gates values coming from overridden alias hops.
  let d_ok_ov = child.override_service_named("alias.ov.checked_mid", Arc::new(CheckedTarget("ok-ov".into())))?;
  assert_eq!(child.service::<CheckedTarget>()?.0, "ok-ov");
  assert_eq!(child.service_async::<CheckedTarget>().await?.0, "ok-ov");
  d_ok_ov.dispose().await?;

  let d_blocked = child.override_service_named("alias.ov.checked_mid", Arc::new(CheckedTarget("blocked-val".into())))?;
  assert!(matches!(child.service::<CheckedTarget>(), Err(CoreError::NotProvided(_))));
  assert!(matches!(child.service_async::<CheckedTarget>().await, Err(CoreError::NotProvided(_))));
  d_blocked.dispose().await?;
  assert_eq!(child.service::<CheckedTarget>()?.0, "ok-base");

  // 4. Disposing terminal override restores base resolution through aliases.
  d_term_ov.dispose().await?;
  assert_eq!(child.service_named::<TargetSvc>("alias.ov.top")?.0, "dec(base)");
  assert_eq!(child.service_named_async::<TargetSvc>("alias.ov.top").await?.0, "dec(base)");

  // 5. Override-only target via alias: dependency admission (`lookup_slot`), sync/async resolution, and disposal teardown.
  let seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let sn = Arc::clone(&seen);
  let consumer = sub.use_component(
    Component::new(move |ctx| {
      sn.lock().unwrap().push(ctx.service::<OverrideOnlyAlias>()?.0.clone());
      Ok(EffectOutput::None)
    })
    .require::<OverrideOnlyAlias>(),
  )?;
  assert_eq!(consumer.settle().await.state(), FiberState::Pending);

  let d_only_ov = sub.override_service_named("alias.ov.only_target", Arc::new(OverrideOnlyAlias("only-v1".into())))?;
  consumer.await_active().await?;
  assert_eq!(*seen.lock().unwrap(), vec!["only-v1".to_owned()]);
  assert_eq!(sub.service::<OverrideOnlyAlias>()?.0, "only-v1");
  assert_eq!(sub.service_async::<OverrideOnlyAlias>().await?.0, "only-v1");
  assert!(sib.get_service::<OverrideOnlyAlias>().is_none());
  assert!(root.get_service::<OverrideOnlyAlias>().is_none());

  d_only_ov.dispose().await?;
  assert_eq!(consumer.settle().await.state(), FiberState::Pending);
  assert!(sub.get_service::<OverrideOnlyAlias>().is_none());

  consumer.dispose().await?;
  f_child.dispose().await?;
  f_sib.dispose().await?;
  f_sub.dispose().await?;
  Ok(())
}

#[tokio::test]
async fn sharded_override_fast_path_isolation_check_fallback_and_service_provider() -> Result<(), CoreError> {
  struct FastCoreSvc(&'static str);
  cordis_core::impl_service!(FastCoreSvc => "shard.ov.fast_core");

  struct OtherDiagSvc(&'static str);
  cordis_core::impl_service!(OtherDiagSvc => "shard.ov.other_diag");

  struct GuardedSvc {
    tag: &'static str,
    allow: bool,
  }
  impl Service for GuardedSvc {
    const NAME: &'static str = "shard.ov.guarded";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _ctx: &Context) -> bool {
      self.allow
    }
  }

  async fn mount_scope(parent: &Context, name: &str) -> Result<(Fiber, Context), CoreError> {
    let slot = Arc::new(Mutex::new(None::<Context>));
    let s = Arc::clone(&slot);
    let f = parent.use_component(
      Component::new(move |ctx| {
        *s.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name(name),
    )?;
    f.await_active().await?;
    let ctx = slot.lock().unwrap().take().expect("scope context");
    Ok((f, ctx))
  }

  let root = Context::new();
  let _d_core = root.provide(Arc::new(FastCoreSvc("core-v1")))?;
  let _d_diag = root.provide(Arc::new(OtherDiagSvc("diag-base")))?;
  let _d_guard = root.provide(Arc::new(GuardedSvc { tag: "base", allow: true }))?;

  let (f_outer, outer) = mount_scope(&root, "Outer").await?;
  let (f_inner, inner) = mount_scope(&outer, "Inner").await?;
  let (f_sib, sib) = mount_scope(&root, "Sibling").await?;

  // Prime TLS fast path for FastCoreSvc and OtherDiagSvc on root & inner.
  assert_eq!(root.service::<FastCoreSvc>()?.0, "core-v1");
  assert_eq!(root.with_service::<FastCoreSvc, _>(|s| s.0)?, "core-v1");
  assert_eq!(root.service_async::<FastCoreSvc>().await?.0, "core-v1");
  assert_eq!(inner.service::<OtherDiagSvc>()?.0, "diag-base");

  // Mounting an override on OtherDiagSvc invalidates its shard's TLS cache on `inner`
  // while leaving `FastCoreSvc` on its unaffected shard and `sib` unaffected.
  let d_diag_ov = outer.override_service(Arc::new(OtherDiagSvc("diag-outer")))?;
  assert_eq!(inner.service::<OtherDiagSvc>()?.0, "diag-outer");
  assert_eq!(inner.with_service::<OtherDiagSvc, _>(|s| s.0)?, "diag-outer");
  assert_eq!(inner.service_async::<OtherDiagSvc>().await?.0, "diag-outer");
  assert_eq!(sib.service::<OtherDiagSvc>()?.0, "diag-base");
  assert_eq!(root.service::<FastCoreSvc>()?.0, "core-v1");
  assert_eq!(root.with_service::<FastCoreSvc, _>(|s| s.0)?, "core-v1");
  assert_eq!(root.service_async::<FastCoreSvc>().await?.0, "core-v1");

  // Context::service_provider sees active override fiber in overridden subtree and base fiber outside.
  assert_eq!(outer.service_provider(OtherDiagSvc::NAME).map(|f| f.id()), Some(f_outer.id()));
  assert_eq!(inner.service_provider(OtherDiagSvc::NAME).map(|f| f.id()), Some(f_outer.id()));
  assert_eq!(sib.service_provider(OtherDiagSvc::NAME).map(|f| f.id()), Some(root.fiber().id()));
  assert_eq!(root.service_provider(OtherDiagSvc::NAME).map(|f| f.id()), Some(root.fiber().id()));

  d_diag_ov.dispose().await?;
  assert_eq!(inner.service::<OtherDiagSvc>()?.0, "diag-base");
  assert_eq!(inner.service_provider(OtherDiagSvc::NAME).map(|f| f.id()), Some(root.fiber().id()));

  // Nested Service::check fallback:
  // inner (allow=false) -> falls back to outer (allow=true) across sync, async, service_provider, and lookup_slot.
  let d_outer_g = outer.override_service(Arc::new(GuardedSvc { tag: "outer", allow: true }))?;
  let d_inner_g = inner.override_service(Arc::new(GuardedSvc { tag: "inner-reject", allow: false }))?;

  assert_eq!(inner.service::<GuardedSvc>()?.tag, "outer");
  assert_eq!(inner.with_service::<GuardedSvc, _>(|g| g.tag)?, "outer");
  assert_eq!(inner.service_named::<GuardedSvc>(GuardedSvc::NAME)?.tag, "outer");
  assert_eq!(inner.service_async::<GuardedSvc>().await?.tag, "outer");
  assert_eq!(inner.service_named_async::<GuardedSvc>(GuardedSvc::NAME).await?.tag, "outer");
  assert_eq!(inner.service_provider(GuardedSvc::NAME).map(|f| f.id()), Some(f_outer.id()));

  let dep_seen = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let ds = Arc::clone(&dep_seen);
  let dep_child = inner.use_component(
    Component::new(move |ctx| {
      ds.lock().unwrap().push(ctx.service::<GuardedSvc>()?.tag);
      Ok(EffectOutput::None)
    })
    .require::<GuardedSvc>(),
  )?;
  dep_child.await_active().await?;
  assert_eq!(*dep_seen.lock().unwrap(), vec!["outer"]);

  // When outer's passing override is replaced by a rejecting one, resolution falls all the way back to base.
  d_outer_g.dispose().await?;
  let d_outer_reject = outer.override_service(Arc::new(GuardedSvc { tag: "outer-reject", allow: false }))?;
  assert_eq!(inner.service::<GuardedSvc>()?.tag, "base");
  assert_eq!(inner.with_service::<GuardedSvc, _>(|g| g.tag)?, "base");
  assert_eq!(inner.service_async::<GuardedSvc>().await?.tag, "base");
  assert_eq!(inner.service_named_async::<GuardedSvc>(GuardedSvc::NAME).await?.tag, "base");
  assert_eq!(inner.service_provider(GuardedSvc::NAME).map(|f| f.id()), Some(root.fiber().id()));
  dep_child.await_active().await?;
  assert_eq!(dep_seen.lock().unwrap().last().copied(), Some("base"));

  dep_child.dispose().await?;
  d_inner_g.dispose().await?;
  d_outer_reject.dispose().await?;
  f_inner.dispose().await?;
  f_outer.dispose().await?;
  f_sib.dispose().await?;
  Ok(())
}
