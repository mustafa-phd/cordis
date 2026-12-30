use cordis_core::prelude::*;
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};

#[derive(Debug, PartialEq, Eq)]
struct ChainSvc(String);
impl_service!(ChainSvc => "test.decorate.chain");

#[derive(Debug)]
struct TagSvc(String);
impl_service!(TagSvc => "test.decorate.tag");

#[derive(Debug)]
struct CounterSvc {
  id: usize,
  trace: Vec<String>,
}
impl_service!(CounterSvc => "test.decorate.counter");

#[derive(Debug)]
struct ScopedDep(String);
impl_service!(ScopedDep => "test.decorate.scoped_dep");

#[tokio::test]
async fn eager_typed_decoration_multi_fiber_priority_and_disposal() {
  let root = RootHandle::new();
  let base_fiber = root
    .use_component(Component::new(|ctx| {
      ctx.provide(Arc::new(ChainSvc("base".to_owned())))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  base_fiber.await_active().await.unwrap();

  // Warm TLS cache before any decorator is attached.
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "base");

  // Two distinct child fibers decorate the same service in the same realm without conflict.
  let dec_outer_fiber = root
    .use_component(Component::new(|ctx| {
      ctx.decorate_priority::<ChainSvc, _>(|_, inner| Ok(Arc::new(ChainSvc(format!("outer({})", inner.0)))), 10)?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  dec_outer_fiber.await_active().await.unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "outer(base)");

  let dec_inner_fiber = root
    .use_component(Component::new(|ctx| {
      ctx.decorate_priority::<ChainSvc, _>(|_, inner| Ok(Arc::new(ChainSvc(format!("inner({})", inner.0)))), -5)?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  dec_inner_fiber.await_active().await.unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "outer(inner(base))");

  // Same priority tie-breaks by registration id (ascending).
  let d_mid1 = root.decorate_priority::<ChainSvc, _>(|_, inner| Ok(Arc::new(ChainSvc(format!("mid1({})", inner.0)))), 0).unwrap();
  let d_mid2 = root.decorate_priority::<ChainSvc, _>(|_, inner| Ok(Arc::new(ChainSvc(format!("mid2({})", inner.0)))), 0).unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "outer(mid2(mid1(inner(base))))");

  // Disposing a middle decorator recomposes the remaining stack cleanly.
  d_mid1.dispose_sync().unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "outer(mid2(inner(base)))");

  // Disposing a fiber automatically disposes its decorator and recomposes.
  dec_outer_fiber.dispose().await.unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "mid2(inner(base))");

  d_mid2.dispose_sync().unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "inner(base)");

  dec_inner_fiber.dispose().await.unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "base");

  base_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn pre_registration_before_base_provider_and_set_service_recompose() {
  let root = RootHandle::new();

  // Register decorators before the base service exists.
  let d_outer = root.decorate_priority::<ChainSvc, _>(|_, inner| Ok(Arc::new(ChainSvc(format!("B({})", inner.0)))), 5).unwrap();
  let d_inner = root.decorate_priority::<ChainSvc, _>(|_, inner| Ok(Arc::new(ChainSvc(format!("A({})", inner.0)))), -1).unwrap();
  assert!(matches!(root.service::<ChainSvc>(), Err(CoreError::NotProvided(_))));

  // Base provider registers later and is automatically wrapped.
  let d_base = root.provide(Arc::new(ChainSvc("v1".to_owned()))).unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "B(A(v1))");

  // Updating base value via set_service recomposes over the new base.
  root.set_service(Arc::new(ChainSvc("v2".to_owned()))).unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "B(A(v2))");

  // Unregistering and re-providing base still applies active decorators.
  d_base.dispose().await.unwrap();
  d_inner.dispose_sync().unwrap();
  let _d_base2 = root.provide(Arc::new(ChainSvc("v3".to_owned()))).unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "B(v3)");

  d_outer.dispose_sync().unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "v3");
}

#[test]
fn named_decoration_priority_isolation_and_type_mismatch() {
  let root = RootHandle::new();
  let _d_base = root.provide_named("named.svc", Arc::new("root".to_owned())).unwrap();

  let d1 = root.decorate_named_priority::<String, _>("named.svc", |_, inner| Ok(Arc::new(format!("p10({inner})"))), 10).unwrap();
  let d2 = root.decorate_named_priority::<String, _>("named.svc", |_, inner| Ok(Arc::new(format!("p1({inner})"))), 1).unwrap();
  assert_eq!(root.service_named::<String>("named.svc").unwrap().as_str(), "p10(p1(root))");

  // set_named recomposes over the new base value.
  root.set_named("named.svc", Arc::new("updated".to_owned())).unwrap();
  assert_eq!(root.service_named::<String>("named.svc").unwrap().as_str(), "p10(p1(updated))");

  // Realm isolation: isolated realm has independent decorators.
  let iso = root.isolate_named("named.svc", Some(RealmId::new()));
  let _d_iso_base = iso.provide_named("named.svc", Arc::new("iso".to_owned())).unwrap();
  assert_eq!(iso.service_named::<String>("named.svc").unwrap().as_str(), "iso");
  let _d_iso_dec = iso.decorate_named::<String, _>("named.svc", |_, inner| Ok(Arc::new(format!("iso_wrap({inner})")))).unwrap();
  assert_eq!(iso.service_named::<String>("named.svc").unwrap().as_str(), "iso_wrap(iso)");
  assert_eq!(root.service_named::<String>("named.svc").unwrap().as_str(), "p10(p1(updated))");

  // Wrong type in decorate_named fails with TypeMismatch and rolls back cleanly.
  let err = root.decorate_named::<u32, _>("named.svc", |_, v| Ok(v)).unwrap_err();
  assert!(matches!(err, CoreError::TypeMismatch { .. }));
  assert_eq!(root.service_named::<String>("named.svc").unwrap().as_str(), "p10(p1(updated))");

  d1.dispose_sync().unwrap();
  d2.dispose_sync().unwrap();
  assert_eq!(root.service_named::<String>("named.svc").unwrap().as_str(), "updated");
}

#[tokio::test]
async fn lazy_and_async_lazy_decoration() {
  let root = RootHandle::new();
  let sync_calls = Arc::new(AtomicUsize::new(0));
  let sc = Arc::clone(&sync_calls);
  let _d_lazy = root
    .provide_lazy::<ChainSvc, _>(move |_| {
      sc.fetch_add(1, Ordering::AcqRel);
      Ok(Arc::new(ChainSvc("lazy_base".to_owned())))
    })
    .unwrap();

  let d1 = root.decorate_priority::<ChainSvc, _>(|_, inner| Ok(Arc::new(ChainSvc(format!("d1({})", inner.0)))), 1).unwrap();
  assert_eq!(sync_calls.load(Ordering::Acquire), 0);

  // First resolution materializes and promotes decorated instance.
  let first = root.service::<ChainSvc>().unwrap();
  assert_eq!(first.0, "d1(lazy_base)");
  assert_eq!(sync_calls.load(Ordering::Acquire), 1);

  // Second resolution hits promoted wait-free slot (same Arc).
  let second = root.service::<ChainSvc>().unwrap();
  assert!(Arc::ptr_eq(first.inner(), second.inner()));

  // Adding a decorator after promotion recomposes from stored base without re-running factory.
  let d2 = root.decorate_priority::<ChainSvc, _>(|_, inner| Ok(Arc::new(ChainSvc(format!("d2({})", inner.0)))), 2).unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "d2(d1(lazy_base))");
  assert_eq!(sync_calls.load(Ordering::Acquire), 1);

  d1.dispose_sync().unwrap();
  d2.dispose_sync().unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "lazy_base");
  assert_eq!(sync_calls.load(Ordering::Acquire), 1);

  // AsyncLazy decoration.
  let async_calls = Arc::new(AtomicUsize::new(0));
  let ac = Arc::clone(&async_calls);
  let _d_alazy = root
    .provide_named_lazy_async::<String, _, _>("async.lazy", move |_| {
      let ac = Arc::clone(&ac);
      async move {
        tokio::task::yield_now().await;
        ac.fetch_add(1, Ordering::AcqRel);
        Ok(Arc::new("async_base".to_owned()))
      }
    })
    .unwrap();
  let da = root.decorate_named::<String, _>("async.lazy", |_, inner| Ok(Arc::new(format!("awrap({inner})")))).unwrap();
  assert_eq!(root.service_named_async::<String>("async.lazy").await.unwrap().as_str(), "awrap(async_base)");
  assert_eq!(async_calls.load(Ordering::Acquire), 1);
  da.dispose_sync().unwrap();
  assert_eq!(root.service_named_async::<String>("async.lazy").await.unwrap().as_str(), "async_base");
  assert_eq!(async_calls.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn transient_scoped_and_async_factory_decoration() {
  let root = RootHandle::new();

  // Sync transient.
  let seq = Arc::new(AtomicUsize::new(0));
  let sq = Arc::clone(&seq);
  let _d_tr = root
    .provide_transient::<CounterSvc, _>(move |_| {
      let id = sq.fetch_add(1, Ordering::AcqRel) + 1;
      Ok(Arc::new(CounterSvc { id, trace: vec!["base".to_owned()] }))
    })
    .unwrap();
  let d_tr1 = root
    .decorate_priority::<CounterSvc, _>(
      |_, inner| {
        let mut trace = inner.trace.clone();
        trace.push("p1".to_owned());
        Ok(Arc::new(CounterSvc { id: inner.id, trace }))
      },
      1,
    )
    .unwrap();
  let d_tr2 = root
    .decorate_priority::<CounterSvc, _>(
      |_, inner| {
        let mut trace = inner.trace.clone();
        trace.push("p2".to_owned());
        Ok(Arc::new(CounterSvc { id: inner.id, trace }))
      },
      2,
    )
    .unwrap();

  let a = root.service::<CounterSvc>().unwrap();
  let b = root.service::<CounterSvc>().unwrap();
  assert_eq!(a.id, 1);
  assert_eq!(b.id, 2);
  assert_eq!(a.trace, vec!["base", "p1", "p2"]);
  assert_eq!(b.trace, vec!["base", "p1", "p2"]);

  d_tr1.dispose_sync().unwrap();
  let c = root.service::<CounterSvc>().unwrap();
  assert_eq!(c.id, 3);
  assert_eq!(c.trace, vec!["base", "p2"]);
  d_tr2.dispose_sync().unwrap();

  // Sync scoped with decorator resolving another scoped service via exec_ctx.
  let scoped_seq = Arc::new(AtomicUsize::new(0));
  let ssq = Arc::clone(&scoped_seq);
  let _d_sdep = root
    .provide_scoped::<ScopedDep, _>(move |_| {
      let n = ssq.fetch_add(1, Ordering::AcqRel) + 1;
      Ok(Arc::new(ScopedDep(format!("sdep-{n}"))))
    })
    .unwrap();
  let base_scoped_calls = Arc::new(AtomicUsize::new(0));
  let bsc = Arc::clone(&base_scoped_calls);
  let _d_sc = root
    .provide_scoped::<ChainSvc, _>(move |_| {
      let n = bsc.fetch_add(1, Ordering::AcqRel) + 1;
      Ok(Arc::new(ChainSvc(format!("scoped-{n}"))))
    })
    .unwrap();
  let d_sc_dec = root
    .decorate::<ChainSvc, _>(|ctx, inner| {
      let dep = ctx.service::<ScopedDep>()?;
      Ok(Arc::new(ChainSvc(format!("{}+{}", inner.0, dep.0))))
    })
    .unwrap();

  let scope1 = root.with_child_scope();
  let scope2 = root.with_child_scope();
  assert_eq!(scope1.service::<ChainSvc>().unwrap().0, "scoped-1+sdep-1");
  assert_eq!(scope1.service::<ChainSvc>().unwrap().0, "scoped-1+sdep-1");
  assert_eq!(scope2.service::<ChainSvc>().unwrap().0, "scoped-2+sdep-2");
  assert_eq!(base_scoped_calls.load(Ordering::Acquire), 2);

  d_sc_dec.dispose_sync().unwrap();
  assert_eq!(scope1.service::<ChainSvc>().unwrap().0, "scoped-1");
  assert_eq!(base_scoped_calls.load(Ordering::Acquire), 2);

  // Async transient and async scoped.
  let atr_seq = Arc::new(AtomicUsize::new(0));
  let atq = Arc::clone(&atr_seq);
  let _d_atr = root
    .provide_named_transient_async::<String, _, _>("async.tr", move |_| {
      let atq = Arc::clone(&atq);
      async move {
        tokio::task::yield_now().await;
        Ok(Arc::new(format!("atr-{}", atq.fetch_add(1, Ordering::AcqRel) + 1)))
      }
    })
    .unwrap();
  let _d_atr_dec = root.decorate_named::<String, _>("async.tr", |_, inner| Ok(Arc::new(format!("wrap({inner})")))).unwrap();
  assert_eq!(root.service_named_async::<String>("async.tr").await.unwrap().as_str(), "wrap(atr-1)");
  assert_eq!(root.service_named_async::<String>("async.tr").await.unwrap().as_str(), "wrap(atr-2)");

  let asc_seq = Arc::new(AtomicUsize::new(0));
  let asq = Arc::clone(&asc_seq);
  let _d_asc = root
    .provide_named_scoped_async::<String, _, _>("async.sc", move |_| {
      let asq = Arc::clone(&asq);
      async move {
        tokio::task::yield_now().await;
        Ok(Arc::new(format!("asc-{}", asq.fetch_add(1, Ordering::AcqRel) + 1)))
      }
    })
    .unwrap();
  let _d_asc_dec = root.decorate_named::<String, _>("async.sc", |_, inner| Ok(Arc::new(format!("swrap({inner})")))).unwrap();
  let ascope = root.with_child_scope();
  assert_eq!(ascope.service_named_async::<String>("async.sc").await.unwrap().as_str(), "swrap(asc-1)");
  assert_eq!(ascope.service_named_async::<String>("async.sc").await.unwrap().as_str(), "swrap(asc-1)");
  assert_eq!(asc_seq.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn decorator_resolves_other_service_no_deadlock_and_error_rollback() {
  let root = RootHandle::new();
  let _d_tag = root.provide(Arc::new(TagSvc("v42".to_owned()))).unwrap();
  let _d_chain = root.provide(Arc::new(ChainSvc("core".to_owned()))).unwrap();

  // Decorator runs outside shard write locks, so resolving another service inside it never deadlocks.
  let dec_fiber = root
    .use_component(
      Component::new(|ctx| {
        ctx.decorate::<ChainSvc, _>(|dctx, inner| {
          let tag = dctx.service::<TagSvc>()?;
          Ok(Arc::new(ChainSvc(format!("{}[{}]", inner.0, tag.0))))
        })?;
        Ok(EffectOutput::None)
      })
      .with_inject([TagSvc::NAME]),
    )
    .unwrap();
  dec_fiber.await_active().await.unwrap();
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "core[v42]");

  // Decorator returning Err rolls back cleanly and preserves previous published service.
  let err = root.decorate::<ChainSvc, _>(|_, _| Err(CoreError::custom("boom"))).unwrap_err();
  assert!(err.to_string().contains("boom"));
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "core[v42]");

  // Decorator panicking is caught and rolled back cleanly.
  let panic_err = root.decorate::<ChainSvc, _>(|_, _| panic!("decorator panic")).unwrap_err();
  assert!(panic_err.to_string().contains("decorator panic"));
  assert_eq!(root.service::<ChainSvc>().unwrap().0, "core[v42]");

  // Only the healthy decorator remains in inspection metadata.
  let info = root.services().into_iter().find(|s| s.name == ChainSvc::NAME).unwrap();
  assert_eq!(info.decorators.len(), 1);
  assert_eq!(info.decorators[0].fiber_id, dec_fiber.id());

  dec_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn events_and_inspection_metadata() {
  let root = RootHandle::new();
  let events = Arc::new(Mutex::new(Vec::<ServiceChangePayload>::new()));
  let ev_ref = Arc::clone(&events);
  let _d_ev = root
    .on_service(move |payload| {
      ev_ref.lock().unwrap().push(payload.clone());
      Ok(())
    })
    .unwrap();

  let _d_base = root.provide(Arc::new(ChainSvc("base".to_owned()))).unwrap();
  events.lock().unwrap().clear();

  let f_outer = root
    .use_component(Component::new(|ctx| {
      ctx.decorate_priority::<ChainSvc, _>(|_, inner| Ok(Arc::new(ChainSvc(format!("O({})", inner.0)))), 20)?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  f_outer.await_active().await.unwrap();

  let f_inner = root
    .use_component(Component::new(|ctx| {
      ctx.decorate_priority::<ChainSvc, _>(|_, inner| Ok(Arc::new(ChainSvc(format!("I({})", inner.0)))), -10)?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  f_inner.await_active().await.unwrap();

  // ServiceEvent fired on both attaches.
  {
    let evs = events.lock().unwrap();
    assert_eq!(evs.len(), 2);
    assert!(evs.iter().all(|e| e.name == ChainSvc::NAME && e.realm == RealmId::SHARED));
  }

  // RootHandle::services and container_snapshot report active decorators in ascending priority order.
  let snap = root.container_snapshot();
  let svc = snap.services.iter().find(|s| s.name == ChainSvc::NAME).unwrap();
  assert_eq!(svc.decorators.len(), 2);
  assert_eq!(svc.decorators[0].priority, -10);
  assert_eq!(svc.decorators[0].fiber_id, f_inner.id());
  assert_eq!(svc.decorators[1].priority, 20);
  assert_eq!(svc.decorators[1].fiber_id, f_outer.id());
  assert_eq!(root.services(), snap.services);

  events.lock().unwrap().clear();
  f_inner.dispose().await.unwrap();
  assert_eq!(events.lock().unwrap().len(), 1);

  let svc_after = root.services().into_iter().find(|s| s.name == ChainSvc::NAME).unwrap();
  assert_eq!(svc_after.decorators.len(), 1);
  assert_eq!(svc_after.decorators[0].fiber_id, f_outer.id());
  assert_eq!(svc_after.decorators[0].priority, 20);

  f_outer.dispose().await.unwrap();
  let svc_final = root.services().into_iter().find(|s| s.name == ChainSvc::NAME).unwrap();
  assert!(svc_final.decorators.is_empty());
}
