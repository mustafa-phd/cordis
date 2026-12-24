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
  assert_eq!(c1.realm_of("db"), Some(r1));
  assert_eq!(c2.realm_of("db"), Some(r2));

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

  // Shimmed accessors return &Self without breaking call sites.
  assert!(ctx.events().ptr_eq(&ctx));
  assert!(ctx.services().ptr_eq(&ctx));
  assert!(ctx.components().ptr_eq(&ctx));
  assert!(ctx.use_site().ptr_eq(&ctx));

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
  assert_eq!(root.subscriber_bucket_count(), 0);
  assert_eq!(root.provider_bucket_count(), 0);
  assert_eq!(root.contender_bucket_count(), 0);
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
  assert_eq!(root.provider_bucket_count(), 0);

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
  assert_eq!(root.provider_bucket_count(), 0);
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
