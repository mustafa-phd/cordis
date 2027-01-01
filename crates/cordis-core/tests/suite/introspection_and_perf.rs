use cordis_core::prelude::*;
use std::sync::{
  Arc, Barrier, Mutex,
  atomic::{AtomicBool, AtomicUsize, Ordering},
};

struct DerivedSvc(u32);
impl_service!(DerivedSvc => "test.derived_svc");

struct TypedEagerSvc;
impl_service!(TypedEagerSvc => "inspect.typed_eager");

struct TypedLazySvc;
impl_service!(TypedLazySvc => "inspect.typed_lazy");

struct SyncTestPlugin(Arc<AtomicUsize>);
impl Plugin for SyncTestPlugin {
  const NAME: &'static str = "sync-test-plugin";
  type Config = u32;
  fn apply(&self, _ctx: Context, config: Arc<u32>) -> Result<EffectOutput, CoreError> {
    self.0.fetch_add(*config as usize, Ordering::AcqRel);
    Ok(EffectOutput::None)
  }
}

struct AsyncTestPlugin(Arc<AtomicUsize>);
impl Plugin for AsyncTestPlugin {
  const NAME: &'static str = "async-test-plugin";
  const IS_ASYNC: bool = true;
  type Config = u32;
  fn apply_async(&self, _ctx: Context, config: Arc<u32>) -> BoxFuture<'static, Result<EffectOutput, CoreError>> {
    let hits = Arc::clone(&self.0);
    Box::pin(async move {
      tokio::task::yield_now().await;
      hits.fetch_add(*config as usize, Ordering::AcqRel);
      Ok(EffectOutput::None)
    })
  }
}

#[test]
fn wildcard_active_exact_merged_and_wild_only_priority_panic_once_and_8t() {
  cordis_core::event_key!(ExactEv => "app.exact", u32);
  cordis_core::event_key!(MergedEv => "wild.merged", u32);
  cordis_core::event_key!(WildOnlyEv => "wild.only", u32);

  let root = RootHandle::new();
  let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  let _unrelated = root.on_pattern_default("other.*", |_| Ok(())).unwrap();
  let exact_hits = Arc::new(AtomicUsize::new(0));
  let eh = Arc::clone(&exact_hits);
  let _d_exact = root
    .on_default::<ExactEv, _>(move |v| {
      eh.fetch_add(*v as usize, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();

  root.emit::<ExactEv>(&3).unwrap();
  assert_eq!(exact_hits.load(Ordering::Relaxed), 3);

  let (o1, o2, o3) = (Arc::clone(&order), Arc::clone(&order), Arc::clone(&order));
  let _w_low = root
    .on_pattern(
      "wild.*",
      move |_| {
        o1.lock().unwrap().push("wild:-10");
        Ok(())
      },
      EventOptions::priority(-10),
    )
    .unwrap();
  let _e_mid = root
    .on::<MergedEv, _>(
      move |_| {
        o2.lock().unwrap().push("exact:0");
        Ok(())
      },
      EventOptions::priority(0),
    )
    .unwrap();
  let w_panic = root
    .on_pattern(
      "wild.*",
      |_| {
        panic!("wild-panic");
      },
      EventOptions::priority(5),
    )
    .unwrap();
  let _w_high = root
    .on_pattern(
      "wild.*",
      move |_| {
        o3.lock().unwrap().push("wild:10");
        Ok(())
      },
      EventOptions::priority(10),
    )
    .unwrap();

  let err = root.emit::<MergedEv>(&1).unwrap_err();
  assert_eq!(err.errors.len(), 1);
  assert_eq!(*order.lock().unwrap(), vec!["wild:-10", "exact:0", "wild:10"]);

  w_panic.dispose_sync().unwrap();
  let once_hits = Arc::new(AtomicUsize::new(0));
  let oh = Arc::clone(&once_hits);
  let _w_once = root
    .on_pattern(
      "*.only",
      move |_| {
        oh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default().with_max_calls(1),
    )
    .unwrap();
  root.emit::<WildOnlyEv>(&1).unwrap();
  root.emit::<WildOnlyEv>(&1).unwrap();
  assert_eq!(once_hits.load(Ordering::Relaxed), 1);

  let barrier = Arc::new(Barrier::new(8));
  let handles: Vec<_> = (0..8)
    .map(|_| {
      let (ctx, b) = (root.context().clone(), Arc::clone(&barrier));
      std::thread::spawn(move || {
        b.wait();
        for i in 0..200u32 {
          ctx.emit::<ExactEv>(&1).unwrap();
          ctx.emit::<MergedEv>(&i).unwrap();
          ctx.emit::<WildOnlyEv>(&i).unwrap();
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
}

#[tokio::test]
async fn derived_root_tls_invalidation_expiration_and_depth64_leased_8t() {
  let root = RootHandle::new();
  let derived = root.isolate::<DerivedSvc>(None);

  let d1 = derived.provide(Arc::new(DerivedSvc(10))).unwrap();
  assert_eq!(derived.service::<DerivedSvc>().unwrap().0, 10);
  assert_eq!(derived.service::<DerivedSvc>().unwrap().0, 10);

  // Replace service on derived root: must invalidate SVC_TLS_FAST_WEAK immediately.
  derived.set_service(Arc::new(DerivedSvc(20))).unwrap();
  assert_eq!(derived.service::<DerivedSvc>().unwrap().0, 20);

  // Cross-thread invalidation after disposal.
  let barrier = Arc::new(Barrier::new(2));
  let (d_clone, b_clone) = (derived.clone(), Arc::clone(&barrier));
  let reader = std::thread::spawn(move || {
    assert_eq!(d_clone.service::<DerivedSvc>().unwrap().0, 20);
    b_clone.wait();
    b_clone.wait();
    matches!(d_clone.service::<DerivedSvc>(), Err(CoreError::NotProvided(_)))
  });
  barrier.wait();
  d1.dispose().await.unwrap();
  barrier.wait();
  assert!(reader.join().unwrap(), "cross-thread TLS cache must invalidate after derived-root disposal");
  assert!(matches!(derived.service::<DerivedSvc>(), Err(CoreError::NotProvided(_))));

  // Depth-64 isolated context owned lookup across 8 threads.
  let mut deep = root.context().clone();
  for i in 0..64 {
    deep = deep.isolate_named(format!("iso.{i}"), None);
  }
  let _deep_svc = deep.provide(Arc::new(DerivedSvc(99))).unwrap();
  let b8 = Arc::new(Barrier::new(8));
  let threads: Vec<_> = (0..8)
    .map(|_| {
      let (c, b) = (deep.clone(), Arc::clone(&b8));
      std::thread::spawn(move || {
        b.wait();
        for _ in 0..500 {
          assert_eq!(c.service::<DerivedSvc>().unwrap().0, 99);
        }
      })
    })
    .collect();
  for t in threads {
    t.join().unwrap();
  }

  // Disposed derived root returns InactiveContext and cannot bypass admin checks.
  derived.fiber().dispose().await.unwrap();
  assert!(matches!(derived.service::<DerivedSvc>(), Err(CoreError::InactiveContext(_))));
}

#[tokio::test]
async fn shared_shard_multi_topic_dispatch_and_dynamic_churn() {
  macro_rules! def_topics {
    ($($t:ident => $n:literal),+ $(,)?) => {
      $(cordis_core::event_key!($t => $n, u32);)+
    };
  }
  def_topics!(
    T00 => "ss/00", T01 => "ss/01", T02 => "ss/02", T03 => "ss/03", T04 => "ss/04", T05 => "ss/05", T06 => "ss/06", T07 => "ss/07",
    T08 => "ss/08", T09 => "ss/09", T10 => "ss/10", T11 => "ss/11", T12 => "ss/12", T13 => "ss/13", T14 => "ss/14", T15 => "ss/15",
    T16 => "ss/16", T17 => "ss/17", T18 => "ss/18", T19 => "ss/19", T20 => "ss/20", T21 => "ss/21", T22 => "ss/22", T23 => "ss/23",
    T24 => "ss/24", T25 => "ss/25", T26 => "ss/26", T27 => "ss/27", T28 => "ss/28", T29 => "ss/29", T30 => "ss/30", T31 => "ss/31",
    T32 => "ss/32", T33 => "ss/33", T34 => "ss/34", T35 => "ss/35", T36 => "ss/36", T37 => "ss/37", T38 => "ss/38", T39 => "ss/39",
    T40 => "ss/40", T41 => "ss/41", T42 => "ss/42", T43 => "ss/43", T44 => "ss/44", T45 => "ss/45", T46 => "ss/46", T47 => "ss/47",
    T48 => "ss/48", T49 => "ss/49", T50 => "ss/50", T51 => "ss/51", T52 => "ss/52", T53 => "ss/53", T54 => "ss/54", T55 => "ss/55",
    T56 => "ss/56", T57 => "ss/57", T58 => "ss/58", T59 => "ss/59", T60 => "ss/60", T61 => "ss/61", T62 => "ss/62", T63 => "ss/63",
    T64 => "ss/64", T65 => "ss/65", T66 => "ss/66", T67 => "ss/67", T68 => "ss/68", T69 => "ss/69"
  );

  let root = RootHandle::new();
  let sum = Arc::new(AtomicUsize::new(0));
  let mut disps = Vec::new();
  macro_rules! reg_all {
    ($($t:ident),+ $(,)?) => {
      $(
        let s = Arc::clone(&sum);
        disps.push(root.on_default::<$t, _>(move |v| { s.fetch_add(*v as usize, Ordering::Relaxed); Ok(()) }).unwrap());
      )+
    };
  }
  reg_all!(
    T00, T01, T02, T03, T04, T05, T06, T07, T08, T09, T10, T11, T12, T13, T14, T15, T16, T17, T18, T19, T20, T21, T22, T23, T24, T25, T26, T27, T28, T29, T30, T31, T32, T33, T34, T35, T36, T37, T38,
    T39, T40, T41, T42, T43, T44, T45, T46, T47, T48, T49, T50, T51, T52, T53, T54, T55, T56, T57, T58, T59, T60, T61, T62, T63, T64, T65, T66, T67, T68, T69
  );
  root.emit::<T00>(&1).unwrap();
  root.emit::<T69>(&2).unwrap();
  assert_eq!(sum.load(Ordering::Relaxed), 3);

  // Dispose half of the topics, verify remaining topics still dispatch via FastShard.
  for d in disps.drain(..35) {
    d.dispose_sync().unwrap();
  }
  root.emit::<T00>(&1).unwrap();
  root.emit::<T69>(&4).unwrap();
  assert_eq!(sum.load(Ordering::Relaxed), 7);
}

#[tokio::test]
async fn plugin_is_async_static_name_and_sharded_component_replace_concurrency() {
  let root = RootHandle::new();
  let sync_hits = Arc::new(AtomicUsize::new(0));
  let async_hits = Arc::new(AtomicUsize::new(0));

  let f_sync = root.plugin_with(SyncTestPlugin(Arc::clone(&sync_hits)), 7).unwrap();
  assert_eq!(f_sync.name(), "sync-test-plugin");
  assert_eq!(sync_hits.load(Ordering::Acquire), 7);

  let f_async = root.plugin_with(AsyncTestPlugin(Arc::clone(&async_hits)), 11).unwrap();
  f_async.await_active().await.unwrap();
  assert_eq!(f_async.name(), "async-test-plugin");
  assert_eq!(async_hits.load(Ordering::Acquire), 11);

  let static_comp = Component::new(|_| Ok(EffectOutput::None)).with_static_name("static-comp");
  let f_static = root.use_component(static_comp).unwrap();
  assert_eq!(f_static.name(), "static-comp");

  let dyn_comp = Component::new(|_| Ok(EffectOutput::None)).with_name(String::from("dyn-comp"));
  let f_dyn = root.use_component(dyn_comp).unwrap();
  assert_eq!(f_dyn.name(), "dyn-comp");

  // Concurrent mount, dispose, and try_replace across shards.
  let c_a = Component::new(|_| Ok(EffectOutput::None)).with_static_name("replace-a");
  let c_b = Component::new(|_| Ok(EffectOutput::None)).with_static_name("replace-b");
  let _f_a = root.use_component(c_a.clone()).unwrap();
  let (r1, r2) = (root.clone(), root.clone());
  let (ca1, cb1) = (c_a.clone(), c_b.clone());
  let h1 = tokio::spawn(async move {
    for _ in 0..50 {
      let f = r1.use_component(Component::new(|_| Ok(EffectOutput::None)).with_static_name("ephemeral")).unwrap();
      f.dispose().await.unwrap();
    }
  });
  let h2 = tokio::spawn(async move {
    r2.try_replace(&ca1, cb1).unwrap();
  });
  h1.await.unwrap();
  h2.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_double_dispose_lazy_notify_race_and_zero_dep_inline() {
  let root = RootHandle::new();

  // Zero-dependent provider disposal runs inline.
  let d_zero = root.provide_named("zero.dep", Arc::new(42u32)).unwrap();
  d_zero.dispose().await.unwrap();
  assert!(root.get_named::<u32>("zero.dep").is_none());

  // Provider with active dependent that waits on a oneshot during async dispose:
  // two concurrent callers calling dispose().await exercise lazy Notify wakeup.
  let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
  let gate_rx = Arc::new(Mutex::new(Some(gate_rx)));
  let started = Arc::new(tokio::sync::Notify::new());
  let started_c = Arc::clone(&started);
  let consumer = Component::new(move |ctx| {
    let gate_rx = Arc::clone(&gate_rx);
    let started_c = Arc::clone(&started_c);
    let _d = ctx.effect(
      move || {
        let rx = gate_rx.lock().unwrap().take();
        let started_c = Arc::clone(&started_c);
        Ok(EffectOutput::async_fn(move || async move {
          started_c.notify_one();
          if let Some(rx) = rx {
            let _ = rx.await;
          }
          Ok(())
        }))
      },
      Some("slow-dispose"),
    )?;
    Ok(EffectOutput::None)
  })
  .with_static_name("slow-consumer")
  .require_name("shared.dep");

  let d_prov = root.provide_named("shared.dep", Arc::new(7u32)).unwrap();
  let f_cons = root.use_component(consumer).unwrap();
  f_cons.await_active().await.unwrap();

  let d_prov_clone = d_prov.clone();
  let t1 = tokio::spawn(async move { d_prov.dispose().await });
  let t2 = tokio::spawn(async move { d_prov_clone.dispose().await });
  started.notified().await;
  let _ = gate_tx.send(());
  t1.await.unwrap().unwrap();
  t2.await.unwrap().unwrap();
  assert!(root.get_named::<u32>("shared.dep").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn root_handle_container_snapshot_services_fibers_edges_postcard_and_concurrency() {
  let root = RootHandle::new();

  // Register eager typed, lazy typed, named, and alias services across shared and isolated realms.
  let _d_eager = root.provide(Arc::new(TypedEagerSvc)).unwrap();
  let _d_lazy = root.provide_lazy::<TypedLazySvc, _>(|_| Ok(Arc::new(TypedLazySvc))).unwrap();
  let _d_named = root.provide_named("cfg.db", Arc::new(String::from("pg"))).unwrap();
  let _d_alias = root.provide_named_alias("cfg.db.primary", "cfg.db").unwrap();

  let iso = root.isolate_named("cfg.db", None);
  let _d_iso = iso.provide_named("cfg.db", Arc::new(String::from("sqlite"))).unwrap();

  // Active consumer with required + optional deps.
  let active_comp = Component::new(|_| Ok(EffectOutput::None)).with_static_name("active-consumer").require::<TypedEagerSvc>().optional_name("missing.optional");
  let f_active = root.use_component(active_comp).unwrap();
  f_active.await_active().await.unwrap();

  // Pending consumer waiting on a missing service.
  let pending_comp = Component::new(|_| Ok(EffectOutput::None)).with_static_name("pending-consumer").require_name("not.yet.provided").with_provide(["pending.out"]);
  let f_pending = root.use_component(pending_comp).unwrap();
  let _ = f_pending.settle().await;

  // Contender fiber competing for "cfg.db".
  let contender_comp = Component::new(|ctx| {
    let _ = ctx.provide_named("cfg.db", Arc::new(String::from("contender")))?;
    Ok(EffectOutput::None)
  })
  .with_static_name("db-contender")
  .with_provide(["cfg.db"]);
  let f_contender = root.use_component(contender_comp).unwrap();
  let _ = f_contender.settle().await;

  let snap = root.container_snapshot();
  let services = root.services();
  let fibers = root.fibers();
  assert_eq!(snap.services, services);
  assert_eq!(snap.fibers, fibers);

  // Verify deterministic sorting of services by (name, realm, provider_fiber_id).
  let mut sorted_svcs = snap.services.clone();
  sorted_svcs.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.realm.cmp(&b.realm)).then_with(|| a.provider_fiber_id.cmp(&b.provider_fiber_id)));
  assert_eq!(snap.services, sorted_svcs);

  // Verify service records, kinds, aliases, and contenders.
  let db_shared = snap.services.iter().find(|s| s.name == "cfg.db" && s.realm.is_shared()).unwrap();
  assert_eq!(db_shared.kind, ServiceKind::Eager);
  assert_eq!(db_shared.provider_fiber_id, 0);
  assert_eq!(db_shared.aliases, vec![ServiceTarget { name: "cfg.db.primary".to_owned(), realm: RealmId::SHARED }]);
  assert!(db_shared.contenders.contains(&f_contender.id()));

  let db_alias = snap.services.iter().find(|s| s.name == "cfg.db.primary").unwrap();
  assert_eq!(db_alias.kind, ServiceKind::Alias);
  assert_eq!(db_alias.alias_target, Some(ServiceTarget { name: "cfg.db".to_owned(), realm: RealmId::SHARED }));

  let db_iso = snap.services.iter().find(|s| s.name == "cfg.db" && !s.realm.is_shared()).unwrap();
  assert_eq!(db_iso.kind, ServiceKind::Eager);

  let lazy_svc = snap.services.iter().find(|s| s.name == TypedLazySvc::NAME).unwrap();
  assert_eq!(lazy_svc.kind, ServiceKind::Lazy);

  // Verify fiber records (root + active + pending + contender).
  assert!(snap.fibers.iter().any(|f| f.id == 0 && f.name == "root" && f.snapshot == FiberSnapshot::Active));
  let active_info = snap.fibers.iter().find(|f| f.id == f_active.id()).unwrap();
  assert_eq!(active_info.name, "active-consumer");
  assert_eq!(active_info.snapshot, FiberSnapshot::Active);
  assert_eq!(active_info.required, vec![TypedEagerSvc::NAME.to_owned()]);
  assert_eq!(active_info.optional, vec!["missing.optional".to_owned()]);

  let pending_info = snap.fibers.iter().find(|f| f.id == f_pending.id()).unwrap();
  assert_eq!(pending_info.name, "pending-consumer");
  assert_eq!(pending_info.snapshot, FiberSnapshot::Pending { missing: vec!["not.yet.provided".to_owned()], contended: Vec::new() });
  assert_eq!(pending_info.provisions, vec!["pending.out".to_owned()]);

  // Verify resolved and unresolved dependency edges.
  assert!(snap.edges.iter().any(|e| e.consumer_fiber_id == f_active.id() && e.service_name == TypedEagerSvc::NAME && e.required && e.provider_fiber_id == Some(0)));
  assert!(snap.edges.iter().any(|e| e.consumer_fiber_id == f_active.id() && e.service_name == "missing.optional" && !e.required && e.provider_fiber_id.is_none()));
  assert!(snap.edges.iter().any(|e| e.consumer_fiber_id == f_pending.id() && e.service_name == "not.yet.provided" && e.required && e.provider_fiber_id.is_none()));

  // Verify postcard binary serialization roundtrip.
  let encoded = postcard::to_allocvec(&snap).unwrap();
  let decoded: ContainerSnapshot = postcard::from_bytes(&encoded).unwrap();
  assert_eq!(decoded, snap);

  // Concurrent snapshot reads during active provide/dispose/mount/unload mutations.
  let stop = Arc::new(AtomicBool::new(false));
  let mut readers = Vec::new();
  for _ in 0..3 {
    let (r, s) = (root.clone(), Arc::clone(&stop));
    readers.push(tokio::spawn(async move {
      let mut count = 0usize;
      while !s.load(Ordering::Relaxed) {
        let cs = r.container_snapshot();
        assert!(!cs.fibers.is_empty());
        count += 1;
        tokio::task::yield_now().await;
      }
      count
    }));
  }
  for i in 0..40 {
    let name = format!("churn.svc.{i}");
    let d = root.provide_named(name.clone(), Arc::new(i as u32)).unwrap();
    let c = Component::new(|_| Ok(EffectOutput::None)).with_static_name("churn-comp").require_name(&name);
    let f = root.use_component(c).unwrap();
    f.await_active().await.unwrap();
    f.dispose().await.unwrap();
    d.dispose().await.unwrap();
  }
  stop.store(true, Ordering::Relaxed);
  for h in readers {
    assert!(h.await.unwrap() > 0);
  }
}

#[tokio::test]
async fn startup_validation_healthy_and_all_defect_classes() {
  struct ScopedDb;
  impl_service!(ScopedDb => "val.scoped_db");
  struct AsyncScopedDb;
  impl_service!(AsyncScopedDb => "val.async_scoped_db");
  struct SingletonOut;
  impl_service!(SingletonOut => "val.singleton_out");

  // 1. Healthy container with eager, lazy, transient, alias, and child-scoped consumer.
  let root = RootHandle::new();
  root.provide(Arc::new(TypedEagerSvc)).unwrap();
  root.provide_lazy::<TypedLazySvc, _>(|_| Ok(Arc::new(TypedLazySvc))).unwrap();
  root.provide_named_transient("val.transient", |_| Ok(Arc::new(1u32))).unwrap();
  root.provide_named_alias("val.eager_alias", TypedEagerSvc::NAME).unwrap();
  root.provide_scoped::<ScopedDb, _>(|_| Ok(Arc::new(ScopedDb))).unwrap();
  root.provide_scoped_async::<AsyncScopedDb, _, _>(|_| async { Ok(Arc::new(AsyncScopedDb)) }).unwrap();

  let child_scope = root.with_child_scope();
  let f_scoped_ok = child_scope.use_component(Component::new(|_| Ok(EffectOutput::None)).with_static_name("scoped-consumer").require::<ScopedDb>().require_name("val.eager_alias")).unwrap();
  f_scoped_ok.await_active().await.unwrap();

  let snap = root.container_snapshot();
  assert!(snap.fibers.iter().find(|f| f.id == f_scoped_ok.id()).unwrap().is_scoped);
  assert!(!snap.fibers.iter().find(|f| f.id == 0).unwrap().is_scoped);
  root.flush_and_validate(ValidationOptions::strict()).await.unwrap();
  root.validate_strict().unwrap();

  // 2. Pending fiber with missing required Inject dependency.
  let f_pending = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_static_name("pending-svc-user").require_name("val.missing_dep")).unwrap();
  let pending_err = root.validate_strict().unwrap_err();
  assert!(matches!(pending_err, CoreError::ValidationFailed(ref lines) if lines.iter().any(|l| l.contains("pending-svc-user") && l.contains("val.missing_dep"))));
  let pending_rep = root.validate(ValidationOptions::strict());
  assert!(pending_rep.issues.iter().any(|i| matches!(i, ValidationIssue::PendingFiber { fiber_name, missing, .. } if fiber_name == "pending-svc-user" && missing == &["val.missing_dep"])));
  assert!(
    pending_rep
      .issues
      .iter()
      .any(|i| matches!(i, ValidationIssue::MissingRequiredDependency { fiber_name, service_name, .. } if fiber_name == "pending-svc-user" && service_name == "val.missing_dep"))
  );
  assert!(root.validate(ValidationOptions::strict().with_pending(false)).is_ok());
  f_pending.dispose().await.unwrap();

  // 3. Failed fiber.
  let f_failed = root.use_component(Component::new(|_| Err(CoreError::custom("boom startup"))).with_static_name("failing-comp")).unwrap();
  root.flush().await;
  let failed_err = root.validate_strict().unwrap_err();
  assert!(matches!(failed_err, CoreError::ValidationFailed(ref lines) if lines.iter().any(|l| l.contains("failing-comp") && l.contains("boom startup"))));
  assert!(root.validate(ValidationOptions::strict().with_failed(false)).is_ok());
  f_failed.dispose().await.unwrap();

  // 4. Dangling alias (missing target).
  let d_alias = root.provide_named_alias("val.dangling", "val.nonexistent_target").unwrap();
  let alias_rep = root.validate(ValidationOptions::strict());
  assert!(
    alias_rep.issues.iter().any(|i| matches!(i, ValidationIssue::DanglingAlias { alias, target, hop_limit_exceeded: false, .. } if alias == "val.dangling" && target == "val.nonexistent_target"))
  );
  assert!(root.validate(ValidationOptions::strict().with_dangling_aliases(false)).is_ok());
  d_alias.dispose().await.unwrap();

  // 5. Captive scoped dependencies: root-mounted direct, via alias, AsyncScoped, and singleton provider in child scope.
  let d_scoped_alias = root.provide_named_alias("val.scoped_alias", ScopedDb::NAME).unwrap();
  let f_root_captive =
    root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_static_name("root-captive").require::<ScopedDb>().require_name("val.scoped_alias").require::<AsyncScopedDb>()).unwrap();
  f_root_captive.await_active().await.unwrap();

  let f_singleton_captive = child_scope
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SingletonOut))?;
        Ok(EffectOutput::None)
      })
      .with_static_name("singleton-in-scope")
      .require::<ScopedDb>(),
    )
    .unwrap();
  f_singleton_captive.await_active().await.unwrap();

  let captive_rep = root.validate(ValidationOptions::strict());
  assert!(!captive_rep.is_ok());
  assert!(captive_rep.issues.iter().any(|i| matches!(i, ValidationIssue::CaptiveScopedDependency { fiber_name, service_name, target_service, .. } if fiber_name == "root-captive" && service_name == ScopedDb::NAME && target_service == ScopedDb::NAME)));
  assert!(captive_rep.issues.iter().any(|i| matches!(i, ValidationIssue::CaptiveScopedDependency { fiber_name, service_name, target_service, .. } if fiber_name == "root-captive" && service_name == "val.scoped_alias" && target_service == ScopedDb::NAME)));
  assert!(captive_rep.issues.iter().any(|i| matches!(i, ValidationIssue::CaptiveScopedDependency { fiber_name, service_name, target_service, .. } if fiber_name == "root-captive" && service_name == AsyncScopedDb::NAME && target_service == AsyncScopedDb::NAME)));
  assert!(
    captive_rep
      .issues
      .iter()
      .any(|i| matches!(i, ValidationIssue::CaptiveScopedDependency { fiber_name, target_service, .. } if fiber_name == "singleton-in-scope" && target_service == ScopedDb::NAME))
  );
  assert!(!captive_rep.issues.iter().any(|i| matches!(i, ValidationIssue::CaptiveScopedDependency { fiber_name, .. } if fiber_name == "scoped-consumer")));
  assert!(root.validate(ValidationOptions::strict().with_captive_scopes(false)).is_ok());
  assert!(root.validate(ValidationOptions::none()).is_ok());

  // 6. Serialization roundtrip for ValidationOptions and ValidationReport.
  let encoded = postcard::to_allocvec(&captive_rep).unwrap();
  let decoded: ValidationReport = postcard::from_bytes(&encoded).unwrap();
  assert_eq!(decoded, captive_rep);

  f_singleton_captive.dispose().await.unwrap();
  f_root_captive.dispose().await.unwrap();
  d_scoped_alias.dispose().await.unwrap();
  root.flush_and_validate(ValidationOptions::strict()).await.unwrap();
}

#[tokio::test]
async fn fiber_name_inheritance_in_fiber_api_introspection_and_validation() {
  let root = RootHandle::new();
  assert_eq!(root.fiber().name(), "root");

  // Multi-level inheritance: "parent-svc" -> "" -> "apply" -> unnamed (pending on missing dep).
  let leaf_slot: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let mid_empty_slot: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let mid_apply_slot: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let (ls, mes, mas) = (Arc::clone(&leaf_slot), Arc::clone(&mid_empty_slot), Arc::clone(&mid_apply_slot));

  let f_parent = root
    .use_component(
      Component::new(move |ctx| {
        let (ls, mas) = (Arc::clone(&ls), Arc::clone(&mas));
        let f_empty = ctx.use_component(
          Component::new(move |ctx| {
            let ls = Arc::clone(&ls);
            let f_apply = ctx.use_component(
              Component::new(move |ctx| {
                let f_leaf = ctx.use_component(Component::new(|_| Ok(EffectOutput::None)).require_name("missing.inherited"))?;
                *ls.lock().unwrap() = Some(f_leaf);
                Ok(EffectOutput::None)
              })
              .with_name("apply"),
            )?;
            *mas.lock().unwrap() = Some(f_apply);
            Ok(EffectOutput::None)
          })
          .with_name(""),
        )?;
        *mes.lock().unwrap() = Some(f_empty);
        Ok(EffectOutput::None)
      })
      .with_name("parent-svc"),
    )
    .unwrap();
  f_parent.await_active().await.unwrap();

  let f_empty = mid_empty_slot.lock().unwrap().clone().unwrap();
  let f_apply = mid_apply_slot.lock().unwrap().clone().unwrap();
  let f_leaf = leaf_slot.lock().unwrap().clone().unwrap();

  assert_eq!(f_parent.name(), "parent-svc");
  assert_eq!(f_empty.name(), "parent-svc");
  assert_eq!(f_apply.name(), "parent-svc");
  assert_eq!(f_leaf.name(), "parent-svc");

  // Direct unnamed / "apply" / "" children of root fall back to "root".
  let f_unnamed_root = root.use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  let f_apply_root = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("apply")).unwrap();
  let f_empty_root = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("")).unwrap();
  assert_eq!(f_unnamed_root.name(), "root");
  assert_eq!(f_apply_root.name(), "root");
  assert_eq!(f_empty_root.name(), "root");

  // Introspection & validation report inherited names (never "fiber#<id>").
  let snap = root.container_snapshot();
  assert_eq!(snap.fibers.iter().find(|f| f.id == f_leaf.id()).unwrap().name, "parent-svc");
  assert_eq!(snap.fibers.iter().find(|f| f.id == f_unnamed_root.id()).unwrap().name, "root");
  let rep = snap.validate(ValidationOptions::strict());
  assert!(rep.issues.iter().any(|i| matches!(i, ValidationIssue::PendingFiber { fiber_id, fiber_name, .. } if *fiber_id == f_leaf.id() && fiber_name == "parent-svc")));
  assert!(rep.issues.iter().any(|i| matches!(i, ValidationIssue::MissingRequiredDependency { fiber_id, fiber_name, .. } if *fiber_id == f_leaf.id() && fiber_name == "parent-svc")));

  // Synthetic snapshot with an edge whose consumer fiber is missing from fiber_map falls back to "root".
  let orphan_snap = ContainerSnapshot {
    fibers: Vec::new(),
    services: Vec::new(),
    edges: vec![DependencyEdge { consumer_fiber_id: 9999, service_name: "orphan.dep".to_owned(), realm: RealmId::SHARED, required: true, provider_fiber_id: None }],
  };
  let orphan_rep = orphan_snap.validate(ValidationOptions::strict());
  assert!(orphan_rep.issues.iter().any(|i| matches!(i, ValidationIssue::MissingRequiredDependency { fiber_id: 9999, fiber_name, .. } if fiber_name == "root")));

  for f in [f_empty_root, f_apply_root, f_unnamed_root, f_parent] {
    f.dispose().await.unwrap();
  }
  root.flush().await;
}
