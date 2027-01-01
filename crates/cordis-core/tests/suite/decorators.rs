use cordis_core::prelude::*;
use std::sync::{
  Arc, Barrier, Mutex,
  atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct MsgService(String);
impl Service for MsgService {
  const NAME: &'static str = "dec.msg";
  type Metadata = String;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TagService(String);
impl_service!(TagService => "dec.tag");

#[derive(Debug, Clone, PartialEq, Eq)]
struct CounterService(usize);
impl_service!(CounterService => "dec.counter");

#[tokio::test]
async fn multi_fiber_typed_and_named_decoration_priority_ordering_and_dynamic_disposal() {
  let root = RootHandle::new();
  let _base = root.provide(Arc::new(MsgService("base".into()))).unwrap();
  let _named_base = root.provide_named("dec.named", Arc::new(String::from("base"))).unwrap();

  // Warm TLS cache before decorating.
  assert_eq!(root.service::<MsgService>().unwrap().0, "base");
  assert_eq!(root.with_service::<MsgService, _>(|s| s.0.clone()).unwrap(), "base");

  // Two distinct child fibers in the same realm decorate both typed and named services.
  let f1 = root
    .use_component(
      Component::new(|ctx| {
        ctx.decorate_priority::<MsgService, _>(10, |inner, _| Ok(Arc::new(MsgService(format!("outer({})", inner.0)))))?;
        ctx.decorate_named_priority::<String, _>("dec.named", 10, |inner, _| Ok(Arc::new(format!("outer({inner})"))))?;
        Ok(EffectOutput::None)
      })
      .with_name("dec-outer"),
    )
    .unwrap();
  f1.await_active().await.unwrap();

  let f2 = root
    .use_component(
      Component::new(|ctx| {
        ctx.decorate_priority::<MsgService, _>(-5, |inner, _| Ok(Arc::new(MsgService(format!("inner({})", inner.0)))))?;
        ctx.decorate_named_priority::<String, _>("dec.named", -5, |inner, _| Ok(Arc::new(format!("inner({inner})"))))?;
        Ok(EffectOutput::None)
      })
      .with_name("dec-inner"),
    )
    .unwrap();
  f2.await_active().await.unwrap();

  // Two priority-0 decorators verify tie-breaking by ascending registration id.
  let d_mid1 = root.decorate::<MsgService, _>(|inner, _| Ok(Arc::new(MsgService(format!("mid1({})", inner.0))))).unwrap();
  let d_mid2 = root.decorate::<MsgService, _>(|inner, _| Ok(Arc::new(MsgService(format!("mid2({})", inner.0))))).unwrap();
  let d_named_mid = root.decorate_named::<String, _>("dec.named", |inner, _| Ok(Arc::new(format!("mid({inner})")))).unwrap();

  assert_eq!(root.service::<MsgService>().unwrap().0, "outer(mid2(mid1(inner(base))))");
  assert_eq!(root.with_service::<MsgService, _>(|s| s.0.clone()).unwrap(), "outer(mid2(mid1(inner(base))))");
  assert_eq!(root.service_named::<String>("dec.named").unwrap().as_str(), "outer(mid(inner(base)))");

  // Dispose middle decorator: recomposes cleanly from base.
  d_mid1.dispose().await.unwrap();
  assert_eq!(root.service::<MsgService>().unwrap().0, "outer(mid2(inner(base)))");
  assert_eq!(root.with_service::<MsgService, _>(|s| s.0.clone()).unwrap(), "outer(mid2(inner(base)))");

  // Dispose outer fiber: recomposes cleanly without outer.
  f1.dispose().await.unwrap();
  assert_eq!(root.service::<MsgService>().unwrap().0, "mid2(inner(base))");
  assert_eq!(root.service_named::<String>("dec.named").unwrap().as_str(), "mid(inner(base))");

  // Dispose remaining decorators: restores original base service.
  d_mid2.dispose().await.unwrap();
  d_named_mid.dispose().await.unwrap();
  f2.dispose().await.unwrap();
  assert_eq!(root.service::<MsgService>().unwrap().0, "base");
  assert_eq!(root.with_service::<MsgService, _>(|s| s.0.clone()).unwrap(), "base");
  assert_eq!(root.service_named::<String>("dec.named").unwrap().as_str(), "base");
}

#[tokio::test]
async fn decorator_registered_before_base_provider_attaches_and_re_applies_on_set() {
  let root = RootHandle::new();

  let d_hi = root.decorate_priority::<MsgService, _>(5, |inner, _| Ok(Arc::new(MsgService(format!("[{}]", inner.0))))).unwrap();
  let d_lo = root.decorate_priority::<MsgService, _>(-5, |inner, _| Ok(Arc::new(MsgService(format!("({})", inner.0))))).unwrap();

  assert!(matches!(root.service::<MsgService>(), Err(CoreError::NotProvided(_))));

  let prov = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(MsgService("v1".into())))?;
        Ok(EffectOutput::None)
      })
      .with_name("base-provider"),
    )
    .unwrap();
  prov.await_active().await.unwrap();

  assert_eq!(root.service::<MsgService>().unwrap().0, "[(v1)]");

  // Provider replacing base value via set_service recomposes through active decorators.
  let prov_ctx = root.fiber_context(&prov).unwrap();
  prov_ctx.set_service(Arc::new(MsgService("v2".into()))).unwrap();
  assert_eq!(root.service::<MsgService>().unwrap().0, "[(v2)]");

  // Dispose base provider and provide again: decorators still attach automatically.
  prov.dispose().await.unwrap();
  assert!(matches!(root.service::<MsgService>(), Err(CoreError::NotProvided(_))));

  let _base2 = root.provide(Arc::new(MsgService("v3".into()))).unwrap();
  assert_eq!(root.service::<MsgService>().unwrap().0, "[(v3)]");

  d_lo.dispose().await.unwrap();
  assert_eq!(root.service::<MsgService>().unwrap().0, "[v3]");
  d_hi.dispose().await.unwrap();
  assert_eq!(root.service::<MsgService>().unwrap().0, "v3");
}

#[tokio::test]
async fn decorator_resolves_other_service_during_composition_without_deadlock() {
  let root = RootHandle::new();
  let _tag = root.provide_lazy::<TagService, _>(|_| Ok(Arc::new(TagService("prod".into())))).unwrap();
  let _base = root.provide(Arc::new(MsgService("hello".into()))).unwrap();

  let f = root
    .use_component(
      Component::new(|ctx| {
        ctx.decorate::<MsgService, _>(|inner, dctx| {
          let tag = dctx.service::<TagService>()?;
          Ok(Arc::new(MsgService(format!("{}:{}", tag.0, inner.0))))
        })?;
        Ok(EffectOutput::None)
      })
      .with_name("tag-decorator")
      .with_inject([TagService::NAME]),
    )
    .unwrap();
  f.await_active().await.unwrap();

  assert_eq!(root.service::<MsgService>().unwrap().0, "prod:hello");

  // Updating base triggers re-composition which again resolves TagService without deadlocking.
  root.set_service(Arc::new(MsgService("world".into()))).unwrap();
  assert_eq!(root.service::<MsgService>().unwrap().0, "prod:world");
}

#[tokio::test]
async fn lazy_async_lazy_transient_scoped_and_async_factory_decoration() {
  let root = RootHandle::new();

  // 1. Lazy service: decorator runs on first materialization, promotes to eager slot, and recomposes on disposal.
  let lazy_runs = Arc::new(AtomicUsize::new(0));
  let lr = Arc::clone(&lazy_runs);
  let _d_lazy = root
    .provide_lazy::<MsgService, _>(move |_| {
      lr.fetch_add(1, Ordering::AcqRel);
      Ok(Arc::new(MsgService("lazy-base".into())))
    })
    .unwrap();
  let dec_lazy = root.decorate::<MsgService, _>(|inner, _| Ok(Arc::new(MsgService(format!("dec({})", inner.0))))).unwrap();
  assert_eq!(lazy_runs.load(Ordering::Acquire), 0);

  let s1 = root.service::<MsgService>().unwrap();
  let s2 = root.service::<MsgService>().unwrap();
  assert_eq!(s1.0, "dec(lazy-base)");
  assert_eq!(lazy_runs.load(Ordering::Acquire), 1);
  assert!(Arc::ptr_eq(s1.inner(), s2.inner()));

  dec_lazy.dispose().await.unwrap();
  assert_eq!(root.service::<MsgService>().unwrap().0, "lazy-base");
  assert_eq!(lazy_runs.load(Ordering::Acquire), 1);

  // 2. AsyncLazy service.
  let _d_alazy = root.provide_named_lazy_async::<String, _, _>("dec.async_lazy", |_| async { Ok(Arc::new(String::from("alazy"))) }).unwrap();
  let dec_alazy = root.decorate_named::<String, _>("dec.async_lazy", |inner, _| Ok(Arc::new(format!("wrap({inner})")))).unwrap();
  assert_eq!(root.service_named_async::<String>("dec.async_lazy").await.unwrap().as_str(), "wrap(alazy)");
  dec_alazy.dispose().await.unwrap();
  assert_eq!(root.service_named_async::<String>("dec.async_lazy").await.unwrap().as_str(), "alazy");

  // 3. Transient & AsyncTransient services.
  let seq = Arc::new(AtomicUsize::new(0));
  let s_t = Arc::clone(&seq);
  let _d_trans = root.provide_transient::<CounterService, _>(move |_| Ok(Arc::new(CounterService(s_t.fetch_add(1, Ordering::AcqRel) + 1)))).unwrap();
  let dec_t = root.decorate::<CounterService, _>(|inner, _| Ok(Arc::new(CounterService(inner.0 * 10)))).unwrap();
  assert_eq!(root.service::<CounterService>().unwrap().0, 10);
  assert_eq!(root.service::<CounterService>().unwrap().0, 20);
  dec_t.dispose().await.unwrap();
  assert_eq!(root.service::<CounterService>().unwrap().0, 3);

  let aseq = Arc::new(AtomicUsize::new(0));
  let as_t = Arc::clone(&aseq);
  let _d_atrans = root
    .provide_named_transient_async::<usize, _, _>("dec.atrans", move |_| {
      let n = as_t.fetch_add(1, Ordering::AcqRel) + 1;
      async move { Ok(Arc::new(n)) }
    })
    .unwrap();
  let dec_at = root.decorate_named::<usize, _>("dec.atrans", |inner, _| Ok(Arc::new(*inner + 100))).unwrap();
  assert_eq!(*root.service_named_async::<usize>("dec.atrans").await.unwrap(), 101);
  assert_eq!(*root.service_named_async::<usize>("dec.atrans").await.unwrap(), 102);
  dec_at.dispose().await.unwrap();
  assert_eq!(*root.service_named_async::<usize>("dec.atrans").await.unwrap(), 3);

  // 4. Scoped & AsyncScoped services.
  let scoped_seq = Arc::new(AtomicUsize::new(0));
  let ss = Arc::clone(&scoped_seq);
  let _d_scoped = root.provide_named_scoped::<usize, _>("dec.scoped", move |_| Ok(Arc::new(ss.fetch_add(1, Ordering::AcqRel) + 1))).unwrap();
  let dec_sc = root.decorate_named::<usize, _>("dec.scoped", |inner, _| Ok(Arc::new(*inner * 10))).unwrap();
  let scope_a = root.with_child_scope();
  let scope_b = root.with_child_scope();
  assert_eq!(*scope_a.service_named::<usize>("dec.scoped").unwrap(), 10);
  assert_eq!(*scope_a.service_named::<usize>("dec.scoped").unwrap(), 10);
  assert_eq!(*scope_b.service_named::<usize>("dec.scoped").unwrap(), 20);
  dec_sc.dispose().await.unwrap();
  assert_eq!(*scope_a.service_named::<usize>("dec.scoped").unwrap(), 1);
  assert_eq!(*scope_b.service_named::<usize>("dec.scoped").unwrap(), 2);

  let ascoped_seq = Arc::new(AtomicUsize::new(0));
  let ass = Arc::clone(&ascoped_seq);
  let _d_ascoped = root
    .provide_named_scoped_async::<usize, _, _>("dec.ascoped", move |_| {
      let n = ass.fetch_add(1, Ordering::AcqRel) + 1;
      async move { Ok(Arc::new(n)) }
    })
    .unwrap();
  let dec_asc = root.decorate_named::<usize, _>("dec.ascoped", |inner, _| Ok(Arc::new(*inner + 50))).unwrap();
  assert_eq!(*scope_a.service_named_async::<usize>("dec.ascoped").await.unwrap(), 51);
  assert_eq!(*scope_b.service_named_async::<usize>("dec.ascoped").await.unwrap(), 52);
  dec_asc.dispose().await.unwrap();
  assert_eq!(*scope_a.service_named_async::<usize>("dec.ascoped").await.unwrap(), 1);
}

#[tokio::test]
async fn service_events_and_introspection_report_decorators_in_priority_order() {
  let root = RootHandle::new();
  let events = Arc::new(Mutex::new(Vec::<ServiceChangePayload>::new()));
  let ev_ref = Arc::clone(&events);
  let _sub = root
    .on_service(move |p| {
      ev_ref.lock().unwrap().push(p.clone());
      Ok(())
    })
    .unwrap();

  let _base = root.provide(Arc::new(MsgService("base".into()))).unwrap();
  events.lock().unwrap().clear();

  let f_hi = root
    .use_component(
      Component::new(|ctx| {
        ctx.decorate_priority::<MsgService, _>(20, |inner, _| Ok(Arc::new(MsgService(format!("hi({})", inner.0)))))?;
        Ok(EffectOutput::None)
      })
      .with_name("hi-dec"),
    )
    .unwrap();
  f_hi.await_active().await.unwrap();

  let f_lo = root
    .use_component(
      Component::new(|ctx| {
        ctx.decorate_priority::<MsgService, _>(-10, |inner, _| Ok(Arc::new(MsgService(format!("lo({})", inner.0)))))?;
        Ok(EffectOutput::None)
      })
      .with_name("lo-dec"),
    )
    .unwrap();
  f_lo.await_active().await.unwrap();

  let d_root = root.decorate_priority::<MsgService, _>(0, |inner, _| Ok(Arc::new(MsgService(format!("mid({})", inner.0))))).unwrap();

  // Three attaches should have emitted 3 ServiceEvent notifications.
  assert_eq!(events.lock().unwrap().iter().filter(|p| p.name == MsgService::NAME && p.realm == RealmId::SHARED).count(), 3);

  let expected_stack =
    vec![ServiceDecoratorInfo { fiber_id: f_lo.id(), priority: -10 }, ServiceDecoratorInfo { fiber_id: root.fiber().id(), priority: 0 }, ServiceDecoratorInfo { fiber_id: f_hi.id(), priority: 20 }];

  let svc_info = root.services().into_iter().find(|s| s.name == MsgService::NAME).unwrap();
  assert_eq!(svc_info.decorators, expected_stack);

  let snap = root.container_snapshot();
  let snap_info = snap.services.into_iter().find(|s| s.name == MsgService::NAME).unwrap();
  assert_eq!(snap_info.decorators, expected_stack);

  events.lock().unwrap().clear();
  d_root.dispose().await.unwrap();
  f_lo.dispose().await.unwrap();
  assert_eq!(events.lock().unwrap().iter().filter(|p| p.name == MsgService::NAME && p.realm == RealmId::SHARED).count(), 2);

  let svc_info_after = root.services().into_iter().find(|s| s.name == MsgService::NAME).unwrap();
  assert_eq!(svc_info_after.decorators, vec![ServiceDecoratorInfo { fiber_id: f_hi.id(), priority: 20 }]);

  f_hi.dispose().await.unwrap();
  let svc_info_final = root.services().into_iter().find(|s| s.name == MsgService::NAME).unwrap();
  assert!(svc_info_final.decorators.is_empty());
}

#[tokio::test]
async fn realm_isolation_and_intercept_behavior_unchanged() {
  let root = RootHandle::new();
  let iso = root.isolate::<MsgService>(Some(RealmId::new()));

  let _shared_base = root.provide(Arc::new(MsgService("shared".into()))).unwrap();
  let _iso_base = iso.provide(Arc::new(MsgService("isolated".into()))).unwrap();

  let _d_iso = iso.decorate::<MsgService, _>(|inner, _| Ok(Arc::new(MsgService(format!("iso-dec({})", inner.0))))).unwrap();

  assert_eq!(root.service::<MsgService>().unwrap().0, "shared");
  assert_eq!(iso.service::<MsgService>().unwrap().0, "iso-dec(isolated)");

  // Intercept metadata resolution still works transparently on decorated services.
  let intercepted = iso.intercept::<MsgService>("meta-tag".into());
  let scoped = intercepted.service::<MsgService>().unwrap();
  assert_eq!(scoped.0, "iso-dec(isolated)");
  assert_eq!(scoped.resolve_intercept(), "meta-tag");
}

#[tokio::test]
async fn decorator_errors_panics_type_mismatch_and_inactive_context_rollback() {
  let root = RootHandle::new();
  let _base = root.provide(Arc::new(MsgService("ok".into()))).unwrap();
  let _named = root.provide_named("dec.num", Arc::new(42u32)).unwrap();

  // Type mismatch rolls back cleanly.
  let err = root.decorate_named::<String, _>("dec.num", |s, _| Ok(s)).unwrap_err();
  assert!(matches!(err, CoreError::TypeMismatch { .. }));
  assert_eq!(*root.service_named::<u32>("dec.num").unwrap(), 42);

  // Fallible decorator rolls back cleanly.
  let err = root.decorate::<MsgService, _>(|_, _| Err(CoreError::custom("dec-fail"))).unwrap_err();
  assert!(matches!(err, CoreError::Custom(ref m) if m == "dec-fail"));
  assert_eq!(root.service::<MsgService>().unwrap().0, "ok");

  // Panicking decorator is caught and rolled back cleanly.
  let err = root.decorate::<MsgService, _>(|_, _| panic!("dec-boom")).unwrap_err();
  assert!(matches!(err, CoreError::Panic(_)));
  assert_eq!(root.service::<MsgService>().unwrap().0, "ok");

  // No stale decorator entries remain in introspection.
  let info = root.services().into_iter().find(|s| s.name == MsgService::NAME).unwrap();
  assert!(info.decorators.is_empty());

  // Disposed fiber context cannot register decorators.
  let f = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("dead-dec")).unwrap();
  f.await_active().await.unwrap();
  let fctx = root.fiber_context(&f).unwrap();
  f.dispose().await.unwrap();
  assert!(matches!(fctx.decorate::<MsgService, _>(|s, _| Ok(s)), Err(CoreError::Disposed | CoreError::InactiveContext(_))));
}

#[test]
fn concurrent_reads_and_decorator_churn_invalidates_tls_cache() {
  let root = RootHandle::new();
  let _base = root.provide(Arc::new(MsgService("base".into()))).unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let start_bar = Arc::new(Barrier::new(5));
  let mut readers = Vec::new();
  for _ in 0..4 {
    let ctx = root.context().clone();
    let st = Arc::clone(&stop);
    let b = Arc::clone(&start_bar);
    readers.push(std::thread::spawn(move || {
      b.wait();
      while !st.load(Ordering::Acquire) {
        let v = ctx.service::<MsgService>().unwrap().0.clone();
        assert!(matches!(v.as_str(), "base" | "d1(base)" | "d2(d1(base))" | "d2(base)"), "unexpected value: {v}");
        let v2 = ctx.with_service::<MsgService, _>(|s| s.0.clone()).unwrap();
        assert!(matches!(v2.as_str(), "base" | "d1(base)" | "d2(d1(base))" | "d2(base)"), "unexpected value: {v2}");
      }
      ctx.service::<MsgService>().unwrap().0.clone()
    }));
  }

  start_bar.wait();
  for _ in 0..200 {
    let d1 = root.decorate_priority::<MsgService, _>(1, |s, _| Ok(Arc::new(MsgService(format!("d1({})", s.0))))).unwrap();
    let d2 = root.decorate_priority::<MsgService, _>(2, |s, _| Ok(Arc::new(MsgService(format!("d2({})", s.0))))).unwrap();
    d1.dispose_sync().unwrap();
    d2.dispose_sync().unwrap();
  }
  stop.store(true, Ordering::Release);

  for h in readers {
    assert_eq!(h.join().unwrap(), "base");
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Alias1Service(String);
impl_service!(Alias1Service => "dec.alias1");

#[derive(Debug, Clone, PartialEq, Eq)]
struct Alias2Service(String);
impl_service!(Alias2Service => "dec.alias2");

#[tokio::test]
async fn alias_decorators_apply_sync_async_chained_and_before_or_after_binding() {
  let root = RootHandle::new();

  // Register decorator on alias1 BEFORE alias or target is bound.
  let d_a1 = root.decorate::<Alias1Service, _>(|inner, _| Ok(Arc::new(Alias1Service(format!("a1({})", inner.0))))).unwrap();
  // Named alias chain: n_a1 -> n_a2 -> n_target, with decorator registered before binding.
  let d_na1 = root.decorate_named::<String, _>("dec.n_a1", |inner, _| Ok(Arc::new(format!("na1({inner})")))).unwrap();

  let _base = root.provide(Arc::new(Alias1Service("base".into()))).unwrap();
  // Provide named target and chained named aliases.
  let _n_target = root.provide_named("dec.n_target", Arc::new(String::from("nbase"))).unwrap();
  let _n_a2 = root.provide_named_alias("dec.n_a2", "dec.n_target").unwrap();
  let _n_a1 = root.provide_named_alias("dec.n_a1", "dec.n_a2").unwrap();

  // Decorate target and intermediate alias AFTER binding.
  let d_ntarget = root.decorate_named::<String, _>("dec.n_target", |inner, _| Ok(Arc::new(format!("nt({inner})")))).unwrap();
  let d_na2 = root.decorate_named::<String, _>("dec.n_a2", |inner, _| Ok(Arc::new(format!("na2({inner})")))).unwrap();

  // Sync resolution at every hop of the chain.
  assert_eq!(root.service_named::<String>("dec.n_target").unwrap().as_str(), "nt(nbase)");
  assert_eq!(root.service_named::<String>("dec.n_a2").unwrap().as_str(), "na2(nt(nbase))");
  assert_eq!(root.service_named::<String>("dec.n_a1").unwrap().as_str(), "na1(na2(nt(nbase)))");
  assert_eq!(root.with_service_named::<String, _>("dec.n_a1", |s| s.clone()).unwrap(), "na1(na2(nt(nbase)))");

  // Async resolution at every hop of the chain.
  assert_eq!(root.service_named_async::<String>("dec.n_target").await.unwrap().as_str(), "nt(nbase)");
  assert_eq!(root.service_named_async::<String>("dec.n_a2").await.unwrap().as_str(), "na2(nt(nbase))");
  assert_eq!(root.service_named_async::<String>("dec.n_a1").await.unwrap().as_str(), "na1(na2(nt(nbase)))");

  // Typed alias pointing to an async-lazy target decorated before and after binding.
  let _alazy = root.provide_named_lazy_async::<Alias2Service, _, _>("dec.alazy_target", |_| async { Ok(Arc::new(Alias2Service("alazy".into()))) }).unwrap();
  let d_a2_pre = root.decorate_priority::<Alias2Service, _>(-1, |inner, _| Ok(Arc::new(Alias2Service(format!("pre({})", inner.0))))).unwrap();
  let _a2_alias = root.provide_alias::<Alias2Service>("dec.alazy_target").unwrap();
  let d_a2_post = root.decorate_priority::<Alias2Service, _>(1, |inner, _| Ok(Arc::new(Alias2Service(format!("post({})", inner.0))))).unwrap();

  assert_eq!(root.service_async::<Alias2Service>().await.unwrap().0, "post(pre(alazy))");
  // Once materialized to eager, sync resolution through typed alias also applies alias decorators.
  assert_eq!(root.service::<Alias2Service>().unwrap().0, "post(pre(alazy))");
  assert_eq!(root.with_service::<Alias2Service, _>(|s| s.0.clone()).unwrap(), "post(pre(alazy))");

  // Disposing alias decorators cleanly removes only the disposed decorators.
  d_na2.dispose().await.unwrap();
  assert_eq!(root.service_named::<String>("dec.n_a1").unwrap().as_str(), "na1(nt(nbase))");
  assert_eq!(root.service_named_async::<String>("dec.n_a1").await.unwrap().as_str(), "na1(nt(nbase))");

  d_na1.dispose().await.unwrap();
  assert_eq!(root.service_named::<String>("dec.n_a1").unwrap().as_str(), "nt(nbase)");
  d_ntarget.dispose().await.unwrap();
  assert_eq!(root.service_named::<String>("dec.n_a1").unwrap().as_str(), "nbase");

  d_a2_post.dispose().await.unwrap();
  assert_eq!(root.service::<Alias2Service>().unwrap().0, "pre(alazy)");
  d_a2_pre.dispose().await.unwrap();
  assert_eq!(root.service::<Alias2Service>().unwrap().0, "alazy");

  d_a1.dispose().await.unwrap();
  assert_eq!(root.service::<Alias1Service>().unwrap().0, "base");
}

#[tokio::test]
async fn failed_decorator_disposal_never_leaves_stale_wrapper_published() {
  let root = RootHandle::new();
  let events = Arc::new(Mutex::new(Vec::<ServiceChangePayload>::new()));
  let ev_ref = Arc::clone(&events);
  let _sub = root
    .on_service(move |p| {
      ev_ref.lock().unwrap().push(p.clone());
      Ok(())
    })
    .unwrap();

  // Case 1: remaining decorator returns Err on recomposition during disposal.
  let _base = root.provide(Arc::new(MsgService("base".into()))).unwrap();
  let fail_d1 = Arc::new(AtomicBool::new(false));
  let f1 = Arc::clone(&fail_d1);
  let d1 = root
    .decorate_priority::<MsgService, _>(1, move |inner, _| {
      if f1.load(Ordering::Acquire) {
        return Err(CoreError::custom("d1-recompose-failed"));
      }
      Ok(Arc::new(MsgService(format!("d1({})", inner.0))))
    })
    .unwrap();
  let d2 = root.decorate_priority::<MsgService, _>(2, |inner, _| Ok(Arc::new(MsgService(format!("d2({})", inner.0))))).unwrap();
  let d3 = root.decorate_priority::<MsgService, _>(3, |inner, _| Ok(Arc::new(MsgService(format!("d3({})", inner.0))))).unwrap();

  // Warm TLS and typed caches with d3(d2(d1(base))).
  assert_eq!(root.service::<MsgService>().unwrap().0, "d3(d2(d1(base)))");
  assert_eq!(root.with_service::<MsgService, _>(|s| s.0.clone()).unwrap(), "d3(d2(d1(base)))");
  events.lock().unwrap().clear();

  // Arm d1 to fail, then dispose d3.
  fail_d1.store(true, Ordering::Release);
  let err = d3.dispose().await.unwrap_err();
  assert!(matches!(err, CoreError::Custom(ref m) if m == "d1-recompose-failed"));

  // Exactly one change notification because the slot transitioned from Eager to invalidated.
  assert_eq!(events.lock().unwrap().iter().filter(|p| p.name == MsgService::NAME).count(), 1);
  events.lock().unwrap().clear();

  // Disposed wrapper d3 MUST NEVER be returned from any sync or async lookup path.
  assert!(matches!(root.service::<MsgService>(), Err(CoreError::Custom(ref m)) if m == "d1-recompose-failed"));
  assert!(matches!(root.with_service::<MsgService, _>(|s| s.0.clone()), Err(CoreError::Custom(ref m)) if m == "d1-recompose-failed"));
  assert!(matches!(root.service_named::<MsgService>(MsgService::NAME), Err(CoreError::Custom(ref m)) if m == "d1-recompose-failed"));
  assert!(matches!(root.service_async::<MsgService>().await, Err(CoreError::Custom(ref m)) if m == "d1-recompose-failed"));

  // Disposing d2 while still invalidated must NOT broadcast a redundant change notification.
  let err2 = d2.dispose().await.unwrap_err();
  assert!(matches!(err2, CoreError::Custom(ref m) if m == "d1-recompose-failed"));
  assert_eq!(events.lock().unwrap().iter().filter(|p| p.name == MsgService::NAME).count(), 0);

  // Once d1 recovers, service recomposes cleanly without d2 or d3.
  fail_d1.store(false, Ordering::Release);
  assert_eq!(root.service::<MsgService>().unwrap().0, "d1(base)");
  assert_eq!(root.with_service::<MsgService, _>(|s| s.0.clone()).unwrap(), "d1(base)");
  d1.dispose().await.unwrap();
  assert_eq!(root.service::<MsgService>().unwrap().0, "base");

  // Case 2: remaining decorator panics on recomposition during disposal.
  let panic_d = Arc::new(AtomicBool::new(false));
  let pd = Arc::clone(&panic_d);
  let dp1 = root
    .decorate_priority::<MsgService, _>(1, move |inner, _| {
      if pd.load(Ordering::Acquire) {
        panic!("d1-recompose-panic");
      }
      Ok(Arc::new(MsgService(format!("p1({})", inner.0))))
    })
    .unwrap();
  let dp2 = root.decorate_priority::<MsgService, _>(2, |inner, _| Ok(Arc::new(MsgService(format!("p2({})", inner.0))))).unwrap();
  assert_eq!(root.service::<MsgService>().unwrap().0, "p2(p1(base))");

  panic_d.store(true, Ordering::Release);
  let perr = dp2.dispose().await.unwrap_err();
  assert!(matches!(perr, CoreError::Panic(_)));
  assert!(matches!(root.service::<MsgService>(), Err(CoreError::Panic(_))));
  assert!(matches!(root.with_service::<MsgService, _>(|s| s.0.clone()), Err(CoreError::Panic(_))));

  // Disposing the panicking decorator restores base cleanly.
  dp1.dispose().await.unwrap();
  assert_eq!(root.service::<MsgService>().unwrap().0, "base");
  assert_eq!(root.with_service::<MsgService, _>(|s| s.0.clone()).unwrap(), "base");
}

#[tokio::test]
async fn arcswap_multi_service_and_decorator_disposal_idempotency_partial_removal_and_recomposition() {
  #[derive(Debug, PartialEq, Eq)]
  struct TagSvc(u32);
  impl Service for TagSvc {
    const NAME: &'static str = "arcswap-tag-svc";
    type Metadata = ();
  }

  let root = RootHandle::new();

  // 1. Multi-service partial removal reuses keys and keeps remaining entries intact; disposal is idempotent.
  let m1 = root.provide_multi_priority(Arc::new(TagSvc(1)), 1).unwrap();
  let m2 = root.provide_multi_priority(Arc::new(TagSvc(2)), 2).unwrap();
  let m3 = root.provide_multi_priority(Arc::new(TagSvc(3)), 3).unwrap();
  assert_eq!(root.multi_service_count::<TagSvc>().unwrap(), 3);
  assert_eq!(root.with_multi_services::<TagSvc, _>(|s| s.iter().map(|v| v.0).collect::<Vec<_>>()).unwrap(), vec![1, 2, 3]);

  m2.dispose_sync().unwrap();
  m2.dispose_sync().unwrap(); // idempotent
  assert_eq!(root.multi_service_count::<TagSvc>().unwrap(), 2);
  assert_eq!(root.with_multi_services::<TagSvc, _>(|s| s.iter().map(|v| v.0).collect::<Vec<_>>()).unwrap(), vec![1, 3]);

  // 2. Scoped child fiber multi-service + decorator cleanup via dedicated sync InternalDisposer.
  let _base = root.provide(Arc::new(TagSvc(10))).unwrap();
  let f = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_multi_priority(Arc::new(TagSvc(4)), 4)?;
        ctx.decorate::<TagSvc, _>(|prev, _| Ok(Arc::new(TagSvc(prev.0 + 100))))?;
        Ok(EffectOutput::None)
      })
      .with_static_name("scoped-multi-dec"),
    )
    .unwrap();
  root.flush().await;
  assert_eq!(root.multi_service_count::<TagSvc>().unwrap(), 3);
  assert_eq!(root.service::<TagSvc>().unwrap().0, 110);

  // Disposing the fiber removes both multi-service and decorator and recomposes the eager slot back to 10.
  f.dispose().await.unwrap();
  assert_eq!(root.multi_service_count::<TagSvc>().unwrap(), 2);
  assert_eq!(root.service::<TagSvc>().unwrap().0, 10);

  // 3. Direct decorator partial removal + idempotent dispose_sync + eager recomposition.
  let d1 = root.decorate_priority::<TagSvc, _>(1, |prev, _| Ok(Arc::new(TagSvc(prev.0 + 1)))).unwrap();
  let d2 = root.decorate_priority::<TagSvc, _>(2, |prev, _| Ok(Arc::new(TagSvc(prev.0 * 2)))).unwrap();
  assert_eq!(root.service::<TagSvc>().unwrap().0, 22);
  d1.dispose_sync().unwrap();
  d1.dispose_sync().unwrap(); // idempotent
  assert_eq!(root.service::<TagSvc>().unwrap().0, 20);
  d2.dispose_sync().unwrap();
  assert_eq!(root.service::<TagSvc>().unwrap().0, 10);

  m1.dispose_sync().unwrap();
  m3.dispose_sync().unwrap();
  assert_eq!(root.multi_service_count::<TagSvc>().unwrap(), 0);
}

#[tokio::test]
async fn wave4a_private_service_decorator_visibility_and_notifications() {
  let root = Context::new();
  let sibling_events = Arc::new(Mutex::new(Vec::<String>::new()));
  let se = Arc::clone(&sibling_events);

  let (tx_child, rx_child) = tokio::sync::oneshot::channel::<Context>();
  let tx_child = Arc::new(Mutex::new(Some(tx_child)));
  let tc = Arc::clone(&tx_child);
  let fiber_a = root
    .use_component(
      Component::new(move |ctx| {
        ctx.provide_private(Arc::new(MsgService("priv-base".into())))?;
        let child = ctx.with_child_scope();
        let _ = child.decorate_priority::<MsgService, _>(1, |inner, _| Ok(Arc::new(MsgService(format!("in-subtree({})", inner.0)))))?;
        if let Some(tx) = tc.lock().unwrap().take() {
          let _ = tx.send(ctx.clone());
        }
        Ok(EffectOutput::None)
      })
      .with_static_name("priv-provider"),
    )
    .unwrap();
  fiber_a.await_active().await.unwrap();
  let ctx_a = rx_child.await.unwrap();
  assert_eq!(ctx_a.service::<MsgService>().unwrap().0, "in-subtree(priv-base)");

  let (tx_b, rx_b) = tokio::sync::oneshot::channel::<Context>();
  let tx_b = Arc::new(Mutex::new(Some(tx_b)));
  let tb = Arc::clone(&tx_b);
  let fiber_b = root
    .use_component(
      Component::new(move |ctx| {
        let se2 = Arc::clone(&se);
        ctx.on_default::<ServiceEvent, _>(move |p| {
          se2.lock().unwrap().push(p.name.clone());
          Ok(())
        })?;
        if let Some(tx) = tb.lock().unwrap().take() {
          let _ = tx.send(ctx.clone());
        }
        Ok(EffectOutput::None)
      })
      .with_static_name("unrelated-sibling"),
    )
    .unwrap();
  fiber_b.await_active().await.unwrap();
  let ctx_b = rx_b.await.unwrap();
  sibling_events.lock().unwrap().clear();

  // Unrelated sibling B registers a decorator on MsgService — MUST NOT wrap private service OR trigger notifications.
  let dec_b_called = Arc::new(AtomicUsize::new(0));
  let dbc = Arc::clone(&dec_b_called);
  let d_b = ctx_b
    .decorate_priority::<MsgService, _>(2, move |inner, _| {
      dbc.fetch_add(1, Ordering::SeqCst);
      Ok(Arc::new(MsgService(format!("hijacked({})", inner.0))))
    })
    .unwrap();
  assert_eq!(dec_b_called.load(Ordering::SeqCst), 0, "invisible decorator must not run on private service");
  assert_eq!(ctx_a.service::<MsgService>().unwrap().0, "in-subtree(priv-base)");
  assert!(sibling_events.lock().unwrap().is_empty(), "invisible decorator must not emit ServiceEvent");

  d_b.dispose_sync().unwrap();
  assert!(sibling_events.lock().unwrap().is_empty());
  assert_eq!(ctx_a.service::<MsgService>().unwrap().0, "in-subtree(priv-base)");

  // Visible in-subtree decorator wraps private service without waking unrelated sibling watcher.
  let sibling_restarts = Arc::new(AtomicUsize::new(0));
  let sr = Arc::clone(&sibling_restarts);
  let sibling_watcher = root
    .use_component(
      Component::new(move |_| {
        sr.fetch_add(1, Ordering::SeqCst);
        Ok(EffectOutput::None)
      })
      .with_inject(cordis_core::Inject::empty().optional::<MsgService>())
      .with_static_name("sibling-watcher"),
    )
    .unwrap();
  sibling_watcher.await_active().await.unwrap();
  assert_eq!(sibling_restarts.load(Ordering::SeqCst), 1);

  let d_a2 = ctx_a.decorate_priority::<MsgService, _>(3, |inner, _| Ok(Arc::new(MsgService(format!("a2({})", inner.0))))).unwrap();
  assert_eq!(ctx_a.service::<MsgService>().unwrap().0, "a2(in-subtree(priv-base))");
  tokio::task::yield_now().await;
  sibling_watcher.await_active().await.unwrap();
  assert_eq!(sibling_restarts.load(Ordering::SeqCst), 1, "private service decorator change must not wake unrelated sibling watcher");
  d_a2.dispose_sync().unwrap();
  assert_eq!(ctx_a.service::<MsgService>().unwrap().0, "in-subtree(priv-base)");

  sibling_watcher.dispose().await.unwrap();
  fiber_b.dispose().await.unwrap();
  fiber_a.dispose().await.unwrap();
}
