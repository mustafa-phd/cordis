use cordis_core::{
  Component, Context, CoreError, EffectOutput, EventOptions, FiberState, Inject, InternalFiberEvent, InternalReplaceEvent, InternalServiceEvent, InternalStatusEvent, Service, WildcardEvent,
};
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::sync::Notify;

#[derive(Debug)]
struct TeardownPublicSvc(&'static str);
cordis_core::impl_service!(TeardownPublicSvc => "teardown_public_svc");

#[derive(Debug)]
struct TeardownPrivateSvc(&'static str);
cordis_core::impl_service!(TeardownPrivateSvc => "teardown_private_svc");

#[tokio::test]
async fn typed_sync_lookup_during_public_and_private_provider_teardown() {
  let root = Context::new();

  let dep_cleanup_entered = Arc::new(Notify::new());
  let dep_cleanup_release = Arc::new(Notify::new());
  let dep_sync_ok = Arc::new(AtomicBool::new(false));
  let dep_with_ok = Arc::new(AtomicBool::new(false));
  let dep_async_ok = Arc::new(AtomicBool::new(false));
  let child_sync_ok = Arc::new(AtomicBool::new(false));
  let child_with_ok = Arc::new(AtomicBool::new(false));
  let child_fiber_slot: Arc<Mutex<Option<cordis_core::Fiber>>> = Arc::new(Mutex::new(None));

  let child_sync_cl = Arc::clone(&child_sync_ok);
  let child_with_cl = Arc::clone(&child_with_ok);
  let child_fiber_cl = Arc::clone(&child_fiber_slot);
  let provider = root
    .use_component(
      Component::new(move |ctx| {
        let cs = Arc::clone(&child_sync_cl);
        let cw = Arc::clone(&child_with_cl);
        ctx.provide(Arc::new(TeardownPublicSvc("pub-ok")))?;
        let child = ctx.use_component(
          Component::new(move |cctx| {
            let cs = Arc::clone(&cs);
            let cw = Arc::clone(&cw);
            let c = cctx.clone();
            Ok(EffectOutput::async_fn(move || async move {
              if let Ok(s) = c.service::<TeardownPublicSvc>() {
                cs.store(s.0 == "pub-ok", Ordering::SeqCst);
              }
              if let Ok(v) = c.with_service::<TeardownPublicSvc, _>(|s| s.0) {
                cw.store(v == "pub-ok", Ordering::SeqCst);
              }
              Ok(())
            }))
          })
          .with_name("pub_child")
          .with_inject(Inject::default().with_name(TeardownPublicSvc::NAME)),
        )?;
        *child_fiber_cl.lock().unwrap() = Some(child);
        Ok(EffectOutput::None)
      })
      .with_name("pub_provider"),
    )
    .unwrap();
  provider.await_active().await.unwrap();
  let child_fiber = child_fiber_slot.lock().unwrap().clone().unwrap();
  child_fiber.await_active().await.unwrap();

  let entered_cl = Arc::clone(&dep_cleanup_entered);
  let release_cl = Arc::clone(&dep_cleanup_release);
  let sync_ok_cl = Arc::clone(&dep_sync_ok);
  let with_ok_cl = Arc::clone(&dep_with_ok);
  let async_ok_cl = Arc::clone(&dep_async_ok);
  let dependent = root
    .use_component(
      Component::new(move |ctx| {
        let entered = Arc::clone(&entered_cl);
        let release = Arc::clone(&release_cl);
        let sync_ok = Arc::clone(&sync_ok_cl);
        let with_ok = Arc::clone(&with_ok_cl);
        let async_ok = Arc::clone(&async_ok_cl);
        let _ = ctx.service::<TeardownPublicSvc>()?;
        let c = ctx.clone();
        Ok(EffectOutput::async_fn(move || async move {
          entered.notify_one();
          release.notified().await;
          if let Ok(s) = c.service::<TeardownPublicSvc>() {
            sync_ok.store(s.0 == "pub-ok", Ordering::SeqCst);
          }
          if let Ok(v) = c.with_service::<TeardownPublicSvc, _>(|s| s.0) {
            with_ok.store(v == "pub-ok", Ordering::SeqCst);
          }
          if let Ok(s) = c.service_async::<TeardownPublicSvc>().await {
            async_ok.store(s.0 == "pub-ok", Ordering::SeqCst);
          }
          Ok(())
        }))
      })
      .with_name("pub_dependent")
      .with_inject(Inject::default().with_name(TeardownPublicSvc::NAME)),
    )
    .unwrap();
  dependent.await_active().await.unwrap();

  let sibling_ctx_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let sib_cl = Arc::clone(&sibling_ctx_slot);
  let sibling = root
    .use_component(
      Component::new(move |ctx| {
        *sib_cl.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("pub_sibling")
      .with_inject(Inject::default().optional_name(TeardownPublicSvc::NAME)),
    )
    .unwrap();
  sibling.await_active().await.unwrap();

  let dispose_task = tokio::spawn({
    let p = provider.clone();
    async move { p.dispose().await }
  });
  dep_cleanup_entered.notified().await;

  // During closing: unrelated sibling cannot resolve the closing service.
  let sibling_ctx = sibling_ctx_slot.lock().unwrap().clone().unwrap();
  assert!(matches!(sibling_ctx.service::<TeardownPublicSvc>(), Err(CoreError::NotProvided(_))));

  dep_cleanup_release.notify_one();
  dispose_task.await.unwrap().unwrap();
  assert!(child_sync_ok.load(Ordering::SeqCst));
  assert!(child_with_ok.load(Ordering::SeqCst));
  assert!(dep_sync_ok.load(Ordering::SeqCst));
  assert!(dep_with_ok.load(Ordering::SeqCst));
  assert!(dep_async_ok.load(Ordering::SeqCst));

  // Private provider closing visibility: descendant succeeds, unrelated fails.
  let priv_entered = Arc::new(Notify::new());
  let priv_release = Arc::new(Notify::new());
  let priv_desc_sync_ok = Arc::new(AtomicBool::new(false));
  let priv_child_slot: Arc<Mutex<Option<cordis_core::Fiber>>> = Arc::new(Mutex::new(None));
  let pe_cl = Arc::clone(&priv_entered);
  let pr_cl = Arc::clone(&priv_release);
  let pd_cl = Arc::clone(&priv_desc_sync_ok);
  let pc_cl = Arc::clone(&priv_child_slot);

  let priv_provider = root
    .use_component(
      Component::new(move |ctx| {
        let pe = Arc::clone(&pe_cl);
        let pr = Arc::clone(&pr_cl);
        let pd = Arc::clone(&pd_cl);
        ctx.provide_private(Arc::new(TeardownPrivateSvc("priv-ok")))?;
        let child = ctx.use_component(
          Component::new(move |cctx| {
            let pe = Arc::clone(&pe);
            let pr = Arc::clone(&pr);
            let pd = Arc::clone(&pd);
            let c = cctx.clone();
            Ok(EffectOutput::async_fn(move || async move {
              pe.notify_one();
              pr.notified().await;
              if let Ok(s) = c.service::<TeardownPrivateSvc>() {
                pd.store(s.0 == "priv-ok", Ordering::SeqCst);
              }
              Ok(())
            }))
          })
          .with_name("priv_child")
          .with_inject(Inject::default().with_name(TeardownPrivateSvc::NAME)),
        )?;
        *pc_cl.lock().unwrap() = Some(child);
        Ok(EffectOutput::None)
      })
      .with_name("priv_provider"),
    )
    .unwrap();
  priv_provider.await_active().await.unwrap();
  let priv_child = priv_child_slot.lock().unwrap().clone().unwrap();
  priv_child.await_active().await.unwrap();

  let priv_dispose = tokio::spawn({
    let p = priv_provider.clone();
    async move { p.dispose().await }
  });
  priv_entered.notified().await;
  assert!(matches!(root.service::<TeardownPrivateSvc>(), Err(CoreError::NotProvided(_))));
  priv_release.notify_one();
  priv_dispose.await.unwrap().unwrap();
  assert!(priv_desc_sync_ok.load(Ordering::SeqCst));
}

#[derive(Debug)]
struct CancelSvc(u32);
cordis_core::impl_service!(CancelSvc => "cancel_svc");

#[test]
fn cancelled_fiber_unload_releases_service_slot_without_zombification() {
  use std::future::Future;
  use std::pin::pin;
  use std::task::{Context as TaskContext, Poll, Waker};

  let root = Context::new();

  let sync_disposed = Arc::new(AtomicBool::new(false));
  let entered = Arc::new(AtomicBool::new(false));
  let sync_cl = Arc::clone(&sync_disposed);
  let entered_cl = Arc::clone(&entered);

  let fiber = root
    .use_component(
      Component::new(move |ctx| {
        let sync_cl = Arc::clone(&sync_cl);
        let entered_cl = Arc::clone(&entered_cl);
        ctx.provide(Arc::new(CancelSvc(1)))?;
        ctx.on_dispose(move || {
          sync_cl.store(true, Ordering::SeqCst);
          Ok(())
        })?;
        // LIFO: this async disposable runs before the sync disposable above.
        Ok(EffectOutput::async_fn(move || async move {
          entered_cl.store(true, Ordering::SeqCst);
          std::future::pending::<()>().await;
          Ok(())
        }))
      })
      .with_name("cancel_provider"),
    )
    .unwrap();

  // Drive activation inline (no Tokio runtime handle captured).
  let mut wcx = TaskContext::from_waker(Waker::noop());
  assert!(matches!(pin!(fiber.await_active()).poll(&mut wcx), Poll::Ready(Ok(()))));
  assert_eq!(root.service::<CancelSvc>().unwrap().0, 1);

  // Start unloading inline and cancel (drop) the future once inside the pending async disposable.
  {
    let mut dispose_fut = pin!(fiber.dispose());
    assert!(matches!(dispose_fut.as_mut().poll(&mut wcx), Poll::Pending));
    assert!(entered.load(Ordering::SeqCst));
  }

  // CleanupGuard must have drained remaining sync disposables and unregistered the slot.
  assert!(sync_disposed.load(Ordering::SeqCst));
  assert!(matches!(root.service::<CancelSvc>(), Err(CoreError::NotProvided(_))));

  // Re-providing CancelSvc on root must succeed (not zombified).
  root.provide(Arc::new(CancelSvc(2))).unwrap();
  assert_eq!(root.service::<CancelSvc>().unwrap().0, 2);
}

#[derive(Debug)]
struct UnrelatedSingleton(&'static str);
cordis_core::impl_service!(UnrelatedSingleton => "unrelated_singleton");

#[derive(Debug)]
struct SeededItem(u32);
cordis_core::impl_service!(SeededItem => "seeded_item");

#[tokio::test]
async fn seeded_scope_disposal_preserves_unrelated_services_and_rejects_seeded() {
  let root = Context::new();
  root.provide(Arc::new(UnrelatedSingleton("alive"))).unwrap();

  // Async disposal path
  let seeded = Arc::new(SeededItem(42));
  let weak_seeded = Arc::downgrade(&seeded);
  let scope = root.with_child_scope();
  scope.seed_scoped(seeded).unwrap();
  assert_eq!(scope.service::<SeededItem>().unwrap().0, 42);
  assert_eq!(scope.service::<UnrelatedSingleton>().unwrap().0, "alive");

  let unrelated_in_hook = Arc::new(AtomicBool::new(false));
  let seeded_disposed_in_hook = Arc::new(AtomicBool::new(false));
  let u_cl = Arc::clone(&unrelated_in_hook);
  let s_cl = Arc::clone(&seeded_disposed_in_hook);
  let scope_cl = scope.clone();
  scope
    .on_dispose(move || {
      if let Ok(u) = scope_cl.service::<UnrelatedSingleton>() {
        u_cl.store(u.0 == "alive", Ordering::SeqCst);
      }
      if matches!(scope_cl.service::<SeededItem>(), Err(CoreError::Disposed)) {
        s_cl.store(true, Ordering::SeqCst);
      }
      Ok(())
    })
    .unwrap();

  scope.dispose_scope().await.unwrap();
  assert!(unrelated_in_hook.load(Ordering::SeqCst));
  assert!(seeded_disposed_in_hook.load(Ordering::SeqCst));
  assert!(weak_seeded.upgrade().is_none(), "seeded Arc must be dropped on disposal");
  assert_eq!(scope.service::<UnrelatedSingleton>().unwrap().0, "alive");
  assert!(matches!(scope.service::<SeededItem>(), Err(CoreError::Disposed)));

  // Sync disposal path
  let seeded2 = Arc::new(SeededItem(99));
  let weak_seeded2 = Arc::downgrade(&seeded2);
  let scope2 = root.with_child_scope();
  scope2.seed_scoped(seeded2).unwrap();
  scope2.dispose_scope_sync().unwrap();
  assert!(weak_seeded2.upgrade().is_none());
  assert_eq!(scope2.service::<UnrelatedSingleton>().unwrap().0, "alive");
  assert!(matches!(scope2.service::<SeededItem>(), Err(CoreError::Disposed)));
}

#[derive(Debug)]
struct CheckedService {
  allow: Arc<AtomicBool>,
  tag: &'static str,
}
impl Service for CheckedService {
  const NAME: &'static str = "checked_service";
  type Metadata = ();
  const HAS_CHECK: bool = true;
  fn check(&self, _ctx: &Context) -> bool {
    self.allow.load(Ordering::SeqCst)
  }
}

#[tokio::test]
async fn alias_and_named_overrides_enforce_service_check_and_preserve_type_mismatch() {
  let root = Context::new();
  let root_allow = Arc::new(AtomicBool::new(true));
  root.provide(Arc::new(CheckedService { allow: Arc::clone(&root_allow), tag: "root" })).unwrap();
  root.provide_named_alias("checked_alias", CheckedService::NAME).unwrap();

  let override_allow = Arc::new(AtomicBool::new(false));
  let ov_allow_cl = Arc::clone(&override_allow);
  let child_ctx_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let cc_cl = Arc::clone(&child_ctx_slot);

  let child = root
    .use_component(
      Component::new(move |ctx| {
        let ov_allow = Arc::clone(&ov_allow_cl);
        ctx.override_service_named(CheckedService::NAME, Arc::new(CheckedService { allow: ov_allow, tag: "child" }))?;
        *cc_cl.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("override_child")
      .with_inject(Inject::default().with_name(CheckedService::NAME).with_name("checked_alias")),
    )
    .unwrap();
  child.await_active().await.unwrap();

  let child_ctx = child_ctx_slot.lock().unwrap().clone().unwrap();

  // While override_allow == false and root_allow == true, override is rejected by CheckedService::check
  // and falls back to root (never returning the denied "child" override).
  assert_eq!(child_ctx.service::<CheckedService>().unwrap().tag, "root");
  assert_eq!(child_ctx.with_service::<CheckedService, _>(|s| s.tag).unwrap(), "root");
  assert_eq!(child_ctx.service_async::<CheckedService>().await.unwrap().tag, "root");
  assert_eq!(child_ctx.service_named::<CheckedService>("checked_alias").unwrap().tag, "root");
  assert_eq!(child_ctx.service_named_async::<CheckedService>("checked_alias").await.unwrap().tag, "root");

  // When both root_allow == false and override_allow == false, all lookups deny access.
  root_allow.store(false, Ordering::SeqCst);
  assert!(matches!(child_ctx.service::<CheckedService>(), Err(CoreError::NotProvided(_))));
  assert!(matches!(child_ctx.with_service::<CheckedService, _>(|s| s.tag), Err(CoreError::NotProvided(_))));
  assert!(matches!(child_ctx.service_async::<CheckedService>().await, Err(CoreError::NotProvided(_))));
  assert!(matches!(child_ctx.service_named::<CheckedService>("checked_alias"), Err(CoreError::NotProvided(_))));
  assert!(matches!(child_ctx.service_named_async::<CheckedService>("checked_alias").await, Err(CoreError::NotProvided(_))));

  // Flip override_allow -> true: all lookups now succeed with the overridden instance.
  override_allow.store(true, Ordering::SeqCst);
  assert_eq!(child_ctx.service::<CheckedService>().unwrap().tag, "child");
  assert_eq!(child_ctx.with_service::<CheckedService, _>(|s| s.tag).unwrap(), "child");
  assert_eq!(child_ctx.service_async::<CheckedService>().await.unwrap().tag, "child");
  assert_eq!(child_ctx.service_named::<CheckedService>("checked_alias").unwrap().tag, "child");
  assert_eq!(child_ctx.service_named_async::<CheckedService>("checked_alias").await.unwrap().tag, "child");

  // Wrong-type named override must still report TypeMismatch (not NotProvided).
  root_allow.store(true, Ordering::SeqCst);
  let bad_ctx_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let bc_cl = Arc::clone(&bad_ctx_slot);
  let bad_child = root
    .use_component(
      Component::new(move |ctx| {
        ctx.override_service_named(CheckedService::NAME, Arc::new(123u64))?;
        *bc_cl.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("bad_type_child")
      .with_inject(Inject::default().with_name(CheckedService::NAME)),
    )
    .unwrap();
  bad_child.await_active().await.unwrap();
  let bad_ctx = bad_ctx_slot.lock().unwrap().clone().unwrap();
  assert!(matches!(bad_ctx.service::<CheckedService>(), Err(CoreError::TypeMismatch { .. })));
  assert!(matches!(bad_ctx.service_async::<CheckedService>().await, Err(CoreError::TypeMismatch { .. })));
}

#[derive(Debug)]
struct EventTestSvc;
cordis_core::impl_service!(EventTestSvc => "event_test_svc");

#[tokio::test]
async fn internal_lifecycle_events_fire_with_exact_payloads_and_no_wildcard_hijack() {
  let root = Context::new();

  let fiber_events = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));
  let replace_events = Arc::new(Mutex::new(Vec::<String>::new()));
  let status_events = Arc::new(Mutex::new(Vec::<(String, FiberState, FiberState)>::new()));
  let service_events = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));
  let wildcard_names = Arc::new(Mutex::new(Vec::<String>::new()));

  let fe = Arc::clone(&fiber_events);
  root
    .on::<InternalFiberEvent, _>(
      move |p| {
        fe.lock().unwrap().push((p.fiber.name(), p.disposed));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let re = Arc::clone(&replace_events);
  root
    .on::<InternalReplaceEvent, _>(
      move |p| {
        re.lock().unwrap().push(p.fiber.name());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let se = Arc::clone(&status_events);
  root
    .on::<InternalStatusEvent, _>(
      move |p| {
        se.lock().unwrap().push((p.fiber.name(), p.old_state, p.new_state));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let svce = Arc::clone(&service_events);
  root
    .on::<InternalServiceEvent, _>(
      move |p| {
        svce.lock().unwrap().push((p.name.to_string(), p.ready));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let wn = Arc::clone(&wildcard_names);
  root
    .on_any_default(move |ev: &WildcardEvent<'_>| {
      wn.lock().unwrap().push(ev.name.to_owned());
      Ok(())
    })
    .unwrap();

  let comp_v1 = Component::new(|ctx| {
    ctx.provide(Arc::new(EventTestSvc))?;
    Ok(EffectOutput::None)
  })
  .with_name("evt_comp");
  let fiber = root.use_component(comp_v1.clone()).unwrap();
  fiber.await_active().await.unwrap();

  let comp_v2 = Component::new(|ctx| {
    ctx.provide(Arc::new(EventTestSvc))?;
    Ok(EffectOutput::None)
  })
  .with_name("evt_comp");
  let replaced = root.try_replace(&comp_v1, comp_v2).unwrap();
  assert_eq!(replaced.len(), 1);
  fiber.await_active().await.unwrap();

  fiber.dispose().await.unwrap();

  let fe = fiber_events.lock().unwrap().clone();
  assert_eq!(fe, vec![("evt_comp".to_owned(), false), ("evt_comp".to_owned(), true)]);

  let re = replace_events.lock().unwrap().clone();
  assert_eq!(re, vec!["evt_comp".to_owned()]);

  let se = status_events.lock().unwrap().clone();
  assert!(se.contains(&("evt_comp".to_owned(), FiberState::Pending, FiberState::Loading)));
  assert!(se.contains(&("evt_comp".to_owned(), FiberState::Loading, FiberState::Active)));
  assert!(se.contains(&("evt_comp".to_owned(), FiberState::Active, FiberState::Unloading)));
  assert!(se.contains(&("evt_comp".to_owned(), FiberState::Unloading, FiberState::Disposed)));

  let svce = service_events.lock().unwrap().clone();
  assert!(svce.iter().any(|(n, ready)| n == EventTestSvc::NAME && *ready));
  assert!(svce.iter().any(|(n, ready)| n == EventTestSvc::NAME && !*ready));

  // Internal events must not hijack wildcard catch-all listeners.
  let wn = wildcard_names.lock().unwrap();
  assert!(wn.iter().all(|name| !name.starts_with("internal/")), "unexpected internal events in wildcard listener: {wn:?}");
}

#[derive(Debug)]
struct TenantSeed(&'static str);
cordis_core::impl_service!(TenantSeed => "tenant_seed");

#[derive(Debug)]
struct TenantPool(usize);
cordis_core::impl_service!(TenantPool => "tenant_pool");

#[derive(Debug)]
struct AsyncTenantCache(usize);
cordis_core::impl_service!(AsyncTenantCache => "async_tenant_cache");

#[derive(Debug)]
struct RequestTrace(usize);
cordis_core::impl_service!(RequestTrace => "request_trace");

#[derive(Debug)]
struct MissingTagSvc;
cordis_core::impl_service!(MissingTagSvc => "missing_tag_svc");

#[tokio::test]
async fn nested_and_tagged_scopes_sharing_shadowing_disposables_and_lifo_cascade() {
  let root = Context::new();

  let tenant_builds = Arc::new(AtomicUsize::new(0));
  let async_tenant_builds = Arc::new(AtomicUsize::new(0));
  let req_builds = Arc::new(AtomicUsize::new(0));
  let dispose_log = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  let tb = Arc::clone(&tenant_builds);
  let dl1 = Arc::clone(&dispose_log);
  root
    .provide_tagged_scoped::<TenantPool, _>("tenant", move |ctx| {
      let id = tb.fetch_add(1, Ordering::SeqCst) + 1;
      let dl = Arc::clone(&dl1);
      ctx.on_dispose(move || {
        dl.lock().unwrap().push("tenant_pool");
        Ok(())
      })?;
      Ok(Arc::new(TenantPool(id)))
    })
    .unwrap();

  let atb = Arc::clone(&async_tenant_builds);
  root
    .provide_tagged_scoped_async::<AsyncTenantCache, _, _>("tenant", move |_ctx| {
      let id = atb.fetch_add(1, Ordering::SeqCst) + 1;
      async move { Ok(Arc::new(AsyncTenantCache(id))) }
    })
    .unwrap();

  let rb = Arc::clone(&req_builds);
  let dl2 = Arc::clone(&dispose_log);
  root
    .provide_scoped::<RequestTrace, _>(move |ctx| {
      let id = rb.fetch_add(1, Ordering::SeqCst) + 1;
      let dl = Arc::clone(&dl2);
      ctx.on_dispose(move || {
        dl.lock().unwrap().push("request_trace");
        Ok(())
      })?;
      Ok(Arc::new(RequestTrace(id)))
    })
    .unwrap();

  root.provide_tagged_scoped::<MissingTagSvc, _>("nonexistent", |_| Ok(Arc::new(MissingTagSvc))).unwrap();

  let tenant = root.with_tagged_scope("tenant");
  tenant.seed_scoped(Arc::new(TenantSeed("t1"))).unwrap();
  assert_eq!(tenant.scope_tag(), Some("tenant"));
  assert_eq!(root.scope_tag(), None);

  let req1 = tenant.with_tagged_scope("request");
  let req2 = tenant.with_tagged_scope("request");
  req2.seed_scoped(Arc::new(TenantSeed("t1-shadow"))).unwrap();
  assert_eq!(req1.scope_tag(), Some("request"));

  // Parent seed inheritance and child shadowing.
  assert_eq!(req1.service::<TenantSeed>().unwrap().0, "t1");
  assert_eq!(req2.service::<TenantSeed>().unwrap().0, "t1-shadow");

  // Tenant-tagged service is shared across sibling request scopes (built once).
  let p1 = req1.service::<TenantPool>().unwrap();
  let p2 = req2.service::<TenantPool>().unwrap();
  assert_eq!(p1.0, 1);
  assert_eq!(p2.0, 1);
  assert_eq!(tenant_builds.load(Ordering::SeqCst), 1);

  // Async tenant-tagged service is also shared across sibling request scopes.
  let c1 = req1.service_async::<AsyncTenantCache>().await.unwrap();
  let c2 = req2.service_async::<AsyncTenantCache>().await.unwrap();
  assert_eq!(c1.0, 1);
  assert_eq!(c2.0, 1);
  assert_eq!(async_tenant_builds.load(Ordering::SeqCst), 1);

  // Untagged scoped service is isolated per request scope.
  let r1 = req1.service::<RequestTrace>().unwrap();
  let r2 = req2.service::<RequestTrace>().unwrap();
  assert_eq!(r1.0, 1);
  assert_eq!(r2.0, 2);

  // Missing tag returns an error.
  assert!(req1.service::<MissingTagSvc>().is_err());

  // Disposing req1 disposes req1's request_trace, NOT tenant_pool.
  req1.dispose_scope().await.unwrap();
  assert_eq!(*dispose_log.lock().unwrap(), vec!["request_trace"]);
  assert_eq!(req2.service::<TenantPool>().unwrap().0, 1);

  // Disposing tenant cascades to req2 BEFORE tenant's own disposables (LIFO).
  tenant.dispose_scope().await.unwrap();
  assert_eq!(*dispose_log.lock().unwrap(), vec!["request_trace", "request_trace", "tenant_pool"]);

  // Chained tagged scopes without holding intermediate variable keep parent tagged scope alive.
  let chained_req = root.with_tagged_scope("tenant").with_tagged_scope("request");
  assert_eq!(chained_req.service::<TenantPool>().unwrap().0, 2);

  // Sync cascading disposal also disposes child before parent.
  let sync_log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let t_sync = root.with_tagged_scope("tenant");
  let r_sync = t_sync.with_tagged_scope("request");
  let sl1 = Arc::clone(&sync_log);
  t_sync
    .on_dispose(move || {
      sl1.lock().unwrap().push("parent");
      Ok(())
    })
    .unwrap();
  let sl2 = Arc::clone(&sync_log);
  r_sync
    .on_dispose(move || {
      sl2.lock().unwrap().push("child");
      Ok(())
    })
    .unwrap();
  t_sync.dispose_scope_sync().unwrap();
  assert_eq!(*sync_log.lock().unwrap(), vec!["child", "parent"]);
}

#[tokio::test]
async fn scope_store_sync_disposal_rollback_preserves_all_unvisited_children_and_lifo_order() {
  let root = Context::new();
  let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  let parent = root.with_child_scope();
  for tag in ["p1", "p2"] {
    let l = Arc::clone(&log);
    parent
      .on_dispose(move || {
        l.lock().unwrap().push(tag);
        Ok(())
      })
      .unwrap();
  }

  // Three child scopes: c1 (sync, unvisited when c2 fails), c2 (async), c3 (sync).
  let c1 = parent.with_child_scope();
  {
    let l = Arc::clone(&log);
    c1.on_dispose(move || {
      l.lock().unwrap().push("c1");
      Ok(())
    })
    .unwrap();
  }
  let c2 = parent.with_child_scope();
  {
    let l = Arc::clone(&log);
    c2.effect(
      move || {
        let l = Arc::clone(&l);
        Ok(EffectOutput::async_fn(move || async move {
          l.lock().unwrap().push("c2_async");
          Ok(())
        }))
      },
      None,
    )
    .unwrap();
  }
  let c3 = parent.with_child_scope();
  {
    let l = Arc::clone(&log);
    c3.on_dispose(move || {
      l.lock().unwrap().push("c3");
      Ok(())
    })
    .unwrap();
  }

  // Sync disposal must fail with AsyncDisposalRequired without orphaning c1 or reversing p1/p2.
  assert!(matches!(parent.dispose_scope_sync(), Err(CoreError::AsyncDisposalRequired)));
  assert!(log.lock().unwrap().is_empty(), "pre-check must not partially dispose before failing");

  // Subsequent async disposal must dispose all children and parent disposables in exact LIFO order.
  parent.dispose_scope().await.unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["c3", "c2_async", "c1", "p2", "p1"]);
}

#[test]
fn scope_store_concurrent_is_sync_disposable_and_dispose_sync_never_deadlocks() {
  use std::sync::Barrier;
  for _ in 0..25 {
    let root = Context::new();
    let parent = root.with_child_scope();
    let child = parent.with_child_scope();
    parent.on_dispose(|| Ok(())).unwrap();
    child.on_dispose(|| Ok(())).unwrap();

    let barrier = Arc::new(Barrier::new(3));
    let (b1, b2) = (Arc::clone(&barrier), Arc::clone(&barrier));
    let (p1, p2) = (parent.clone(), parent.clone());

    let t1 = std::thread::spawn(move || {
      b1.wait();
      for _ in 0..20 {
        let _ = p1.dispose_scope_sync();
      }
    });
    let t2 = std::thread::spawn(move || {
      b2.wait();
      for _ in 0..20 {
        let sub = p2.with_child_scope();
        let _ = sub.on_dispose(|| Ok(()));
        let _ = sub.dispose_scope_sync();
      }
    });

    barrier.wait();
    for _ in 0..20 {
      let _ = child.dispose_scope_sync();
    }
    t1.join().unwrap();
    t2.join().unwrap();
  }
}

#[tokio::test]
async fn disposed_child_scope_rejects_parent_seeds_and_tagged_scoped_services() {
  #[derive(Debug)]
  struct ParentTaggedSvc(u32);
  cordis_core::impl_service!(ParentTaggedSvc => "parent_tagged_svc");

  #[derive(Debug)]
  struct LocalScopedSvc(u32);
  cordis_core::impl_service!(LocalScopedSvc => "local_scoped_svc");

  let root = Context::new();
  root.provide(Arc::new(UnrelatedSingleton("still-live"))).unwrap();
  root.provide_tagged_scoped("tenant", |_ctx| Ok(Arc::new(ParentTaggedSvc(7)))).unwrap();
  root.provide_scoped(|_ctx| Ok(Arc::new(LocalScopedSvc(9)))).unwrap();

  let parent = root.with_tagged_scope("tenant");
  parent.seed_scoped(Arc::new(SeededItem(77))).unwrap();
  let child = parent.with_child_scope();

  assert_eq!(child.service::<SeededItem>().unwrap().0, 77);
  assert_eq!(child.service::<ParentTaggedSvc>().unwrap().0, 7);
  assert_eq!(child.service::<LocalScopedSvc>().unwrap().0, 9);

  // Dispose only the child scope while parent remains open.
  child.dispose_scope().await.unwrap();

  assert!(matches!(child.service::<SeededItem>(), Err(CoreError::Disposed)));
  assert!(matches!(child.service::<ParentTaggedSvc>(), Err(CoreError::Disposed)));
  assert!(matches!(child.service::<LocalScopedSvc>(), Err(CoreError::Disposed)));
  // Unrelated root singleton remains accessible.
  assert_eq!(child.service::<UnrelatedSingleton>().unwrap().0, "still-live");

  // Parent scope itself remains live and unaffected.
  assert_eq!(parent.service::<SeededItem>().unwrap().0, 77);
  assert_eq!(parent.service::<ParentTaggedSvc>().unwrap().0, 7);
}

#[tokio::test]
async fn transient_factories_bind_to_caller_child_scope_across_primary_multi_and_keyed() {
  use cordis_core::MultiLifetime;
  #[derive(Debug)]
  struct SyncPrimaryTransient(u32);
  cordis_core::impl_service!(SyncPrimaryTransient => "sync_primary_transient");

  #[derive(Debug)]
  struct AsyncPrimaryTransient(u32);
  cordis_core::impl_service!(AsyncPrimaryTransient => "async_primary_transient");

  #[derive(Debug)]
  struct MultiTransient(u32);
  cordis_core::impl_service!(MultiTransient => "multi_transient");

  #[derive(Debug)]
  struct KeyedTransient(u32);
  cordis_core::impl_service!(KeyedTransient => "keyed_transient");

  let root = Context::new();
  let disposed = Arc::new(Mutex::new(Vec::<String>::new()));

  let d1 = Arc::clone(&disposed);
  root
    .provide_transient(move |ctx| {
      let id = ctx.service::<SeededItem>()?.0;
      let d = Arc::clone(&d1);
      ctx.on_dispose(move || {
        d.lock().unwrap().push(format!("primary_sync:{id}"));
        Ok(())
      })?;
      Ok(Arc::new(SyncPrimaryTransient(id)))
    })
    .unwrap();

  let d2 = Arc::clone(&disposed);
  root
    .provide_transient_async(move |ctx| {
      let d = Arc::clone(&d2);
      async move {
        let id = ctx.service::<SeededItem>()?.0;
        ctx.on_dispose(move || {
          d.lock().unwrap().push(format!("primary_async:{id}"));
          Ok(())
        })?;
        Ok(Arc::new(AsyncPrimaryTransient(id)))
      }
    })
    .unwrap();

  let d3 = Arc::clone(&disposed);
  root
    .provide_multi_factory(MultiLifetime::Transient, 0, move |ctx| {
      let id = ctx.service::<SeededItem>()?.0;
      let d = Arc::clone(&d3);
      ctx.on_dispose(move || {
        d.lock().unwrap().push(format!("multi_sync:{id}"));
        Ok(())
      })?;
      Ok(Arc::new(MultiTransient(id)))
    })
    .unwrap();

  let d4 = Arc::clone(&disposed);
  root
    .provide_multi_factory_async(MultiLifetime::Transient, 1, move |ctx| {
      let d = Arc::clone(&d4);
      async move {
        let id = ctx.service::<SeededItem>()?.0;
        ctx.on_dispose(move || {
          d.lock().unwrap().push(format!("multi_async:{id}"));
          Ok(())
        })?;
        Ok(Arc::new(MultiTransient(id + 1000)))
      }
    })
    .unwrap();

  let d5 = Arc::clone(&disposed);
  root
    .provide_keyed_factory("sync", MultiLifetime::Transient, move |ctx| {
      let id = ctx.service::<SeededItem>()?.0;
      let d = Arc::clone(&d5);
      ctx.on_dispose(move || {
        d.lock().unwrap().push(format!("keyed_sync:{id}"));
        Ok(())
      })?;
      Ok(Arc::new(KeyedTransient(id)))
    })
    .unwrap();

  let d6 = Arc::clone(&disposed);
  root
    .provide_keyed_factory_async("async", MultiLifetime::Transient, move |ctx| {
      let d = Arc::clone(&d6);
      async move {
        let id = ctx.service::<SeededItem>()?.0;
        ctx.on_dispose(move || {
          d.lock().unwrap().push(format!("keyed_async:{id}"));
          Ok(())
        })?;
        Ok(Arc::new(KeyedTransient(id + 2000)))
      }
    })
    .unwrap();

  let s1 = root.with_child_scope();
  s1.seed_scoped(Arc::new(SeededItem(101))).unwrap();
  let s2 = root.with_child_scope();
  s2.seed_scoped(Arc::new(SeededItem(202))).unwrap();

  assert_eq!(s1.service::<SyncPrimaryTransient>().unwrap().0, 101);
  assert_eq!(s1.service_async::<AsyncPrimaryTransient>().await.unwrap().0, 101);
  let m1: Vec<u32> = s1.multi_services_async::<MultiTransient>().await.unwrap().into_iter().map(|s| s.0).collect();
  assert_eq!(m1, vec![101, 1101]);
  assert_eq!(s1.service_keyed::<KeyedTransient>("sync").unwrap().0, 101);
  assert_eq!(s1.service_keyed_async::<KeyedTransient>("async").await.unwrap().0, 2101);

  assert_eq!(s2.service::<SyncPrimaryTransient>().unwrap().0, 202);
  assert_eq!(s2.service_async::<AsyncPrimaryTransient>().await.unwrap().0, 202);
  assert_eq!(s2.service_keyed::<KeyedTransient>("sync").unwrap().0, 202);

  // Disposing s1 cleans up only s1's transient disposables (not s2's and not leaked onto root).
  s1.dispose_scope().await.unwrap();
  let mut after_s1 = disposed.lock().unwrap().clone();
  after_s1.sort();
  assert_eq!(after_s1, vec!["keyed_async:101", "keyed_sync:101", "multi_async:101", "multi_sync:101", "primary_async:101", "primary_sync:101",]);

  // Disposed child scope rejects further transient resolution with CoreError::Disposed.
  assert!(matches!(s1.service::<SyncPrimaryTransient>(), Err(CoreError::Disposed)));
  assert!(matches!(s1.service_async::<AsyncPrimaryTransient>().await, Err(CoreError::Disposed)));

  // Disposing s2 cleans up s2's transient disposables.
  s2.dispose_scope().await.unwrap();
  let after_s2 = disposed.lock().unwrap().clone();
  assert!(after_s2.contains(&"primary_sync:202".to_owned()));
  assert!(after_s2.contains(&"primary_async:202".to_owned()));
  assert!(after_s2.contains(&"keyed_sync:202".to_owned()));
}
