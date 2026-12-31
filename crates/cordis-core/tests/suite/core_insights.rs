use cordis_core::{
  AsyncCascadeMode, AsyncMode, Component, Context, CoreError, EffectOutput, EventKey, EventListenerObserver, Inject, ListenerEvent, MutAsyncMode, MutSyncMode, RootHandle, Service, SyncMode,
};
use std::{
  sync::{
    Arc, Barrier,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  thread,
};

struct SyncEv;
impl EventKey for SyncEv {
  const NAME: &'static str = "ci/sync-ev";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = u64;
}

struct MutSyncEv;
impl EventKey for MutSyncEv {
  const NAME: &'static str = "ci/mut-sync-ev";
  type Mode = MutSyncMode;
  type Payload = u64;
  type Output = ();
}

struct AsyncEv;
impl EventKey for AsyncEv {
  const NAME: &'static str = "ci/async-ev";
  type Mode = AsyncMode;
  type Payload = u64;
  type Output = u64;
}

struct MutAsyncEv;
impl EventKey for MutAsyncEv {
  const NAME: &'static str = "ci/mut-async-ev";
  type Mode = MutAsyncMode;
  type Payload = u64;
  type Output = ();
}

struct CascadeEv;
impl EventKey for CascadeEv {
  const NAME: &'static str = "ci/cascade-ev";
  type Mode = AsyncCascadeMode;
  type Payload = u64;
  type Output = u64;
}

struct BailSyncEv;
impl EventKey for BailSyncEv {
  const NAME: &'static str = "ci/bail-zero-sync";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = Option<u64>;
}

struct BailAsyncEv;
impl EventKey for BailAsyncEv {
  const NAME: &'static str = "ci/bail-zero-async";
  type Mode = AsyncMode;
  type Payload = u64;
  type Output = Option<u64>;
}

struct AdmSvc(u64);
impl Service for AdmSvc {
  const NAME: &'static str = "ci/adm-svc";
  type Metadata = ();
}

struct HandlerPlugin {
  tag: &'static str,
  allow_all: bool,
}
impl Service for HandlerPlugin {
  const NAME: &'static str = "ci/handler-plugin";
  const HAS_CHECK: bool = true;
  type Metadata = ();
  fn check(&self, dependent_ctx: &Context) -> bool {
    self.allow_all || dependent_ctx.fiber().is_root()
  }
}

struct CountingObserver(Arc<AtomicUsize>);
impl EventListenerObserver for CountingObserver {
  fn on_enter(&self, _listener: &ListenerEvent<'_>) {
    self.0.fetch_add(1, Ordering::AcqRel);
  }
}

#[test]
fn eventbus_tls_concurrent_on_never_poisons_stale_snapshot() {
  let root = Context::new();
  let base_hits = Arc::new(AtomicUsize::new(0));
  let b_hits = Arc::clone(&base_hits);
  let _d0 = root
    .on_default::<SyncEv, _>(move |_| {
      b_hits.fetch_add(1, Ordering::Relaxed);
      Ok(1)
    })
    .unwrap();
  // Prime TLS on main thread.
  root.emit::<SyncEv>(&1).unwrap();

  let rounds = 64;
  let stop = Arc::new(AtomicBool::new(false));
  let barrier = Arc::new(Barrier::new(3));
  let mut workers = Vec::new();
  for _ in 0..2 {
    let r = root.clone();
    let st = Arc::clone(&stop);
    let b = Arc::clone(&barrier);
    workers.push(thread::spawn(move || {
      b.wait();
      let mut i = 0u64;
      while !st.load(Ordering::Acquire) {
        r.emit::<SyncEv>(&i).unwrap();
        i = i.wrapping_add(1);
      }
    }));
  }
  barrier.wait();
  for r in 0..rounds {
    let new_hits = Arc::new(AtomicUsize::new(0));
    let nh = Arc::clone(&new_hits);
    let d = root
      .on_default::<SyncEv, _>(move |_| {
        nh.fetch_add(1, Ordering::Relaxed);
        Ok(r as u64)
      })
      .unwrap();
    // Immediately after on() returns, emitting on main thread MUST observe the newly registered listener.
    root.emit::<SyncEv>(&(r as u64)).unwrap();
    assert!(new_hits.load(Ordering::Acquire) >= 1, "round {r}: newly registered listener was missed due to stale TLS");
    d.dispose_sync().unwrap();
  }
  stop.store(true, Ordering::Release);
  for w in workers {
    w.join().unwrap();
  }
}

#[tokio::test]
async fn eventbus_tracing_and_observer_never_bypassed_on_fast_path_miss() {
  let root = RootHandle::new();
  let _d1 = root.on_default::<SyncEv, _>(|_| Ok(1)).unwrap();
  let _d2 = root
    .on_mut_default::<MutSyncEv, _>(|v, _| {
      *v += 1;
      Ok(())
    })
    .unwrap();
  let _d3 = root.on_async_default::<AsyncEv, _, _>(|_| async { Ok(1) }).unwrap();
  let _d4 = root.on_mut_async_default::<MutAsyncEv, _, _>(|v, c| async move { Ok((v + 1, c)) }).unwrap();
  let _d5 = root.on_cascade_async_default::<CascadeEv, _>(|v, next| Box::pin(async move { Ok(next().await? + *v) })).unwrap();

  // Warm up all TLS fast paths before enabling tracing.
  root.emit::<SyncEv>(&1).unwrap();
  let mut m = 0u64;
  root.emit_mut::<MutSyncEv>(&mut m).unwrap();
  root.emit_async::<AsyncEv>(Arc::new(1)).await.unwrap();
  let _ = root.emit_mut_async::<MutAsyncEv>(0).await.unwrap();
  let _ = root.cascade_async::<CascadeEv, _>(Arc::new(1), || Box::pin(async { Ok(10) })).await.unwrap();

  // Enable tracing and verify every mode is traced.
  root.set_event_tracing(true);
  root.emit::<SyncEv>(&2).unwrap();
  root.emit_mut::<MutSyncEv>(&mut m).unwrap();
  root.emit_async::<AsyncEv>(Arc::new(2)).await.unwrap();
  let _ = root.emit_mut_async::<MutAsyncEv>(1).await.unwrap();
  let _ = root.cascade_async::<CascadeEv, _>(Arc::new(2), || Box::pin(async { Ok(20) })).await.unwrap();

  let rep = root.event_trace_report();
  assert_eq!(rep.dispatches.len(), 5, "all 5 dispatches must be traced, got {:?}", rep.dispatches.iter().map(|d| &d.event).collect::<Vec<_>>());
  assert!(rep.dispatches.iter().all(|d| d.called.len() == 1));
  root.set_event_tracing(false);
  root.clear_event_trace();

  // Re-warm TLS fast path, then enable listener observer without manual tracing.
  root.emit::<SyncEv>(&3).unwrap();
  let obs_calls = Arc::new(AtomicUsize::new(0));
  root.set_event_listener_observer(CountingObserver(Arc::clone(&obs_calls)));
  root.emit::<SyncEv>(&4).unwrap();
  root.emit_mut::<MutSyncEv>(&mut m).unwrap();
  root.emit_async::<AsyncEv>(Arc::new(4)).await.unwrap();
  let _ = root.emit_mut_async::<MutAsyncEv>(2).await.unwrap();
  let _ = root.cascade_async::<CascadeEv, _>(Arc::new(4), || Box::pin(async { Ok(30) })).await.unwrap();
  assert_eq!(obs_calls.load(Ordering::Acquire), 5, "listener observer must fire for every dispatch");
  root.clear_event_listener_observer();
}

#[tokio::test]
async fn zero_listener_bail_and_bail_async_record_trace_and_orphaned_events() {
  let root = RootHandle::new();
  root.set_event_tracing(true);

  let sync_res = root.bail::<BailSyncEv, u64>(&42).unwrap();
  assert_eq!(sync_res, None);
  let async_res = root.bail_async::<BailAsyncEv, u64>(Arc::new(99)).await.unwrap();
  assert_eq!(async_res, None);

  let rep = root.event_trace_report();
  assert_eq!(rep.dispatches.len(), 2, "zero-listener bail and bail_async must record trace dispatches");
  assert!(rep.orphaned_events.contains(&BailSyncEv::NAME.to_owned()), "orphaned_events missing sync bail: {:?}", rep.orphaned_events);
  assert!(rep.orphaned_events.contains(&BailAsyncEv::NAME.to_owned()), "orphaned_events missing async bail: {:?}", rep.orphaned_events);
}

#[tokio::test]
async fn combined_service_tls_denies_lookup_when_admitting_ancestor_is_disposed() {
  let root = Context::new();
  let _d_svc = root.provide(Arc::new(AdmSvc(77))).unwrap();

  let captured_child: Arc<std::sync::Mutex<Option<Context>>> = Arc::new(std::sync::Mutex::new(None));
  let cap = Arc::clone(&captured_child);
  let ancestor_comp = Component::new(move |ctx: Context| {
    // Child component without its own inject inherits admission from ancestor.
    let cap2 = Arc::clone(&cap);
    let _child = ctx.use_component(
      Component::new(move |cctx: Context| {
        *cap2.lock().unwrap() = Some(cctx);
        Ok(EffectOutput::None)
      })
      .with_name("child-inheriting-adm"),
    )?;
    Ok(EffectOutput::None)
  })
  .with_name("admitting-ancestor")
  .with_inject(Inject::of::<AdmSvc>());

  let ancestor_fiber = root.use_component(ancestor_comp).unwrap();
  ancestor_fiber.await_active().await.unwrap();

  let child_ctx = captured_child.lock().unwrap().clone().expect("child context captured");
  // Warm combined TLS cache on child_ctx.
  assert_eq!(child_ctx.service::<AdmSvc>().unwrap().0, 77);
  assert_eq!(child_ctx.service::<AdmSvc>().unwrap().0, 77);

  // Dispose the admitting ancestor fiber (which disposes the subtree).
  ancestor_fiber.dispose().await.unwrap();

  // Subsequent lookup on child_ctx MUST fail (InactiveContext or NotInjected), never returning a cached handle.
  let res_owned = child_ctx.service::<AdmSvc>();
  assert!(matches!(res_owned, Err(CoreError::InactiveContext(_) | CoreError::NotInjected(_))), "expected InactiveContext/NotInjected, got {:?}", res_owned.map(|s| s.0));
  let res_borr = child_ctx.with_service::<AdmSvc, _>(|s| s.0);
  assert!(matches!(res_borr, Err(CoreError::InactiveContext(_) | CoreError::NotInjected(_))), "expected InactiveContext/NotInjected, got {res_borr:?}");
}

#[tokio::test]
async fn combined_service_tls_denies_lookup_when_admitting_ancestor_becomes_pending() {
  struct GateSvc;
  impl Service for GateSvc {
    const NAME: &'static str = "ci/gate-svc";
    type Metadata = ();
  }
  let root = Context::new();
  let _d_adm = root.provide(Arc::new(AdmSvc(88))).unwrap();
  let d_gate = root.provide(Arc::new(GateSvc)).unwrap();

  let captured_child: Arc<std::sync::Mutex<Option<Context>>> = Arc::new(std::sync::Mutex::new(None));
  let cap = Arc::clone(&captured_child);
  let ancestor_comp = Component::new(move |ctx: Context| {
    // Capture a child context on a child fiber that does not inject AdmSvc itself.
    let cap2 = Arc::clone(&cap);
    let _child = ctx.use_component(
      Component::new(move |cctx: Context| {
        *cap2.lock().unwrap() = Some(cctx);
        Ok(EffectOutput::None)
      })
      .with_name("child-under-gated-ancestor"),
    )?;
    Ok(EffectOutput::None)
  })
  .with_name("gated-ancestor")
  .with_inject(Inject::from_names([AdmSvc::NAME, GateSvc::NAME]));

  let ancestor_fiber = root.use_component(ancestor_comp).unwrap();
  ancestor_fiber.await_active().await.unwrap();

  let child_ctx = captured_child.lock().unwrap().clone().expect("child context captured");
  // Warm combined TLS cache on child_ctx.
  assert_eq!(child_ctx.service::<AdmSvc>().unwrap().0, 88);
  assert_eq!(child_ctx.service::<AdmSvc>().unwrap().0, 88);

  // Dispose GateSvc -> admitting ancestor transitions to Pending (not Active).
  d_gate.dispose().await.unwrap();

  let res = child_ctx.service::<AdmSvc>();
  assert!(matches!(res, Err(CoreError::InactiveContext(_) | CoreError::NotInjected(_))), "expected error while ancestor is pending, got {:?}", res.map(|s| s.0));
}

#[tokio::test]
async fn multi_binding_services_priority_isolation_lifecycle_and_single_slot_compat() {
  let root = Context::new();

  // Single-slot provide still rejects duplicates with AlreadyRegistered.
  let _single = root.provide(Arc::new(AdmSvc(1))).unwrap();
  assert!(matches!(root.provide(Arc::new(AdmSvc(2))), Err(CoreError::AlreadyRegistered { .. })));

  // Empty multi-binding queries return empty collections / 0 count.
  assert_eq!(root.multi_service_count::<HandlerPlugin>().unwrap(), 0);
  assert!(root.multi_services::<HandlerPlugin>().unwrap().is_empty());
  assert_eq!(root.multi_service_count_named("ci/tags").unwrap(), 0);

  // Priority ordering (lower first) + FIFO tie-breaking.
  let d_late = root.provide_multi_priority(Arc::new(HandlerPlugin { tag: "late", allow_all: true }), 10).unwrap();
  let _d_mid1 = root.provide_multi(Arc::new(HandlerPlugin { tag: "mid-1", allow_all: true })).unwrap();
  let _d_mid2 = root.provide_multi(Arc::new(HandlerPlugin { tag: "mid-2", allow_all: false })).unwrap();
  let _d_early = root.provide_multi_priority(Arc::new(HandlerPlugin { tag: "early", allow_all: true }), -5).unwrap();

  let tags: Vec<&str> = root.with_multi_services::<HandlerPlugin, _>(|list| list.iter().map(|p| p.tag).collect()).unwrap();
  assert_eq!(tags, vec!["early", "mid-1", "mid-2", "late"]);
  assert_eq!(root.multi_services::<HandlerPlugin>().unwrap().len(), 4);

  // Disposable removes individual binding immediately and idempotently.
  d_late.dispose_sync().unwrap();
  d_late.dispose_sync().unwrap();
  let tags_after: Vec<&str> = root.with_multi_services::<HandlerPlugin, _>(|list| list.iter().map(|p| p.tag).collect()).unwrap();
  assert_eq!(tags_after, vec!["early", "mid-1", "mid-2"]);

  // Component fiber contribution + check() gating + automatic disposal on fiber unload.
  let child_ctx_holder: Arc<std::sync::Mutex<Option<Context>>> = Arc::new(std::sync::Mutex::new(None));
  let holder = Arc::clone(&child_ctx_holder);
  let fiber = root
    .use_component(
      Component::new(move |ctx: Context| {
        ctx.provide_multi_priority(Arc::new(HandlerPlugin { tag: "plugin-a", allow_all: true }), -1)?;
        ctx.provide_multi_named_priority("ci/tags", Arc::new(String::from("tag-from-plugin")), 1)?;
        *holder.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("multi-contributor"),
    )
    .unwrap();
  fiber.await_active().await.unwrap();

  // Root sees all 4 (including mid-2 whose check allows root).
  let root_tags: Vec<&str> = root.with_multi_services::<HandlerPlugin, _>(|list| list.iter().map(|p| p.tag).collect()).unwrap();
  assert_eq!(root_tags, vec!["early", "plugin-a", "mid-1", "mid-2"]);

  // Non-root child fiber does NOT see mid-2 (filtered out by S::check).
  let cctx = child_ctx_holder.lock().unwrap().clone().unwrap();
  let child_tags: Vec<&str> = cctx.with_multi_services::<HandlerPlugin, _>(|list| list.iter().map(|p| p.tag).collect()).unwrap();
  assert_eq!(child_tags, vec!["early", "plugin-a", "mid-1"]);
  assert_eq!(root.multi_services_named::<String>("ci/tags").unwrap().iter().map(|s| s.as_str()).collect::<Vec<_>>(), vec!["tag-from-plugin"]);

  // Realm isolation: isolated context has its own multi-binding bucket.
  let iso = root.isolate::<HandlerPlugin>(None);
  assert_eq!(iso.multi_service_count::<HandlerPlugin>().unwrap(), 0);
  let _d_iso = iso.provide_multi(Arc::new(HandlerPlugin { tag: "iso-only", allow_all: true })).unwrap();
  let iso_tags: Vec<&str> = iso.with_multi_services::<HandlerPlugin, _>(|list| list.iter().map(|p| p.tag).collect()).unwrap();
  assert_eq!(iso_tags, vec!["iso-only"]);
  assert_eq!(root.multi_service_count::<HandlerPlugin>().unwrap(), 4);

  // Disposing the child fiber automatically removes its multi-bindings.
  fiber.dispose().await.unwrap();
  let root_tags_after_dispose: Vec<&str> = root.with_multi_services::<HandlerPlugin, _>(|list| list.iter().map(|p| p.tag).collect()).unwrap();
  assert_eq!(root_tags_after_dispose, vec!["early", "mid-1", "mid-2"]);
  assert_eq!(root.multi_service_count_named("ci/tags").unwrap(), 0);

  // Disposed context is rejected on both multi-binding registration and lookup.
  assert!(matches!(cctx.provide_multi(Arc::new(HandlerPlugin { tag: "dead", allow_all: true })), Err(CoreError::Disposed | CoreError::InactiveContext(_))));
  assert!(matches!(cctx.multi_services::<HandlerPlugin>(), Err(CoreError::InactiveContext(_))));
  assert!(matches!(cctx.multi_services_named::<String>("ci/tags"), Err(CoreError::InactiveContext(_))));
}

struct LeaseDropProbe(Arc<AtomicUsize>);
impl Drop for LeaseDropProbe {
  fn drop(&mut self) {
    self.0.fetch_add(1, Ordering::SeqCst);
  }
}

#[tokio::test]
async fn service_lease_disposed_child_context_is_not_pinned_by_provider() {
  let root = Context::new();
  let _provider_disp = root.provide(Arc::new(AdmSvc(42))).unwrap();

  // 1. Child fiber context with a Drop probe attached via context metadata.
  let fiber_probe_dropped = Arc::new(AtomicUsize::new(0));
  {
    let parent_with_probe = root.extend_with("child-probe", LeaseDropProbe(Arc::clone(&fiber_probe_dropped)));
    let f = parent_with_probe
      .use_component(
        Component::new(|ctx: Context| {
          let svc = ctx.service::<AdmSvc>()?;
          assert_eq!(svc.0, 42);
          Ok(EffectOutput::None)
        })
        .with_name("lease-child")
        .with_inject([AdmSvc::NAME]),
      )
      .unwrap();
    f.await_active().await.unwrap();
    let child_ctx = root.fiber_context(&f).unwrap();
    for _ in 0..8 {
      let svc = child_ctx.service::<AdmSvc>().unwrap();
      assert_eq!(svc.0, 42);
      assert!(svc.caller().ptr_eq(&child_ctx));
    }
    drop(child_ctx);
    drop(parent_with_probe);
    f.dispose().await.unwrap();
    drop(f);
  }
  // Provider TypedEntry is STILL alive and no other context has resolved AdmSvc:
  // the disposed child context must already be released.
  assert_eq!(fiber_probe_dropped.load(Ordering::SeqCst), 1, "disposed child fiber context must not be strongly pinned by provider TypedEntry");

  // 2. Non-fiber child contexts (with_child_scope / extend_with) dropped without explicit dispose.
  let scope_probe_dropped = Arc::new(AtomicUsize::new(0));
  {
    let scoped_ctx = root.with_child_scope().extend_with("scope-probe", LeaseDropProbe(Arc::clone(&scope_probe_dropped)));
    for _ in 0..8 {
      let svc = scoped_ctx.service::<AdmSvc>().unwrap();
      assert_eq!(svc.0, 42);
      assert!(svc.caller().ptr_eq(&scoped_ctx));
    }
  }
  assert_eq!(scope_probe_dropped.load(Ordering::SeqCst), 1, "dropped child scope context must not be strongly pinned by provider TypedEntry");

  let ext_probe_dropped = Arc::new(AtomicUsize::new(0));
  {
    let ext_ctx = root.extend_with("ext-probe", LeaseDropProbe(Arc::clone(&ext_probe_dropped)));
    for _ in 0..8 {
      let svc = ext_ctx.service::<AdmSvc>().unwrap();
      assert_eq!(svc.0, 42);
      assert!(svc.caller().ptr_eq(&ext_ctx));
    }
  }
  assert_eq!(ext_probe_dropped.load(Ordering::SeqCst), 1, "dropped extended context must not be strongly pinned by provider TypedEntry");
}

#[tokio::test]
async fn service_lease_alternating_multi_scope_lookups_and_lifecycle() {
  let root = Context::new();
  let disp = root.provide(Arc::new(AdmSvc(10))).unwrap();

  let mut fibers = Vec::with_capacity(8);
  let mut contexts = Vec::with_capacity(8);
  for i in 0..8usize {
    let f = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name(format!("alt-child-{i}")).with_inject([AdmSvc::NAME])).unwrap();
    f.await_active().await.unwrap();
    contexts.push(root.fiber_context(&f).unwrap());
    fibers.push(f);
  }

  // Alternating lookups across 2, 4, and 8 non-provider child contexts.
  for count in [2usize, 4, 8] {
    for iter in 0..256usize {
      let ctx = &contexts[iter % count];
      let svc = ctx.service::<AdmSvc>().unwrap();
      assert_eq!(svc.0, 10);
      assert!(svc.caller().ptr_eq(ctx));
    }
  }

  // Provider replacement immediately visible across all alternating child contexts.
  root.set_service(Arc::new(AdmSvc(20))).unwrap();
  for iter in 0..64usize {
    let ctx = &contexts[iter % 8];
    let svc = ctx.service::<AdmSvc>().unwrap();
    assert_eq!(svc.0, 20);
    assert!(svc.caller().ptr_eq(ctx));
  }

  // Disposing odd children rejects only disposed children while even children stay fast and valid.
  for i in (1..8).step_by(2) {
    fibers[i].dispose().await.unwrap();
  }
  for (i, ctx) in contexts.iter().enumerate() {
    if i % 2 == 1 {
      assert!(matches!(ctx.service::<AdmSvc>(), Err(CoreError::InactiveContext(_))));
    } else {
      let svc = ctx.service::<AdmSvc>().unwrap();
      assert_eq!(svc.0, 20);
      assert!(svc.caller().ptr_eq(ctx));
    }
  }

  // Unregistering provider immediately invalidates surviving children.
  disp.dispose().await.unwrap();
  for i in (0..8).step_by(2) {
    let res = contexts[i].service::<AdmSvc>();
    assert!(matches!(res, Err(CoreError::NotProvided(_) | CoreError::InactiveContext(_))), "unexpected result after provider dispose: {res:?}");
  }
}

#[tokio::test]
async fn service_lease_multithreaded_alternating_children_and_concurrent_disposal() {
  let root = Context::new();
  let _disp = root.provide(Arc::new(AdmSvc(77))).unwrap();

  let mut live_contexts = Vec::with_capacity(4);
  let mut live_fibers = Vec::with_capacity(4);
  for i in 0..4usize {
    let f = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name(format!("mt-child-{i}")).with_inject([AdmSvc::NAME])).unwrap();
    f.await_active().await.unwrap();
    live_contexts.push(root.fiber_context(&f).unwrap());
    live_fibers.push(f);
  }

  let probe_dropped = Arc::new(AtomicUsize::new(0));
  let ephemeral_fiber = {
    let p = root.extend_with("mt-probe", LeaseDropProbe(Arc::clone(&probe_dropped)));
    let f = p.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("mt-ephemeral").with_inject([AdmSvc::NAME])).unwrap();
    f.await_active().await.unwrap();
    let c = root.fiber_context(&f).unwrap();
    assert_eq!(c.service::<AdmSvc>().unwrap().0, 77);
    f
  };

  let barrier = Arc::new(Barrier::new(4));
  let mut handles = Vec::with_capacity(4);
  for _ in 0..4 {
    let ctxs = live_contexts.clone();
    let b = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
      b.wait();
      for i in 0..4_000usize {
        let c = &ctxs[i & 3];
        let svc = c.service::<AdmSvc>().unwrap();
        assert_eq!(svc.0, 77);
        assert!(svc.caller().ptr_eq(c));
      }
    }));
  }

  ephemeral_fiber.dispose().await.unwrap();
  drop(ephemeral_fiber);
  assert_eq!(probe_dropped.load(Ordering::SeqCst), 1, "ephemeral child context must drop immediately even during concurrent lookups");

  for h in handles {
    h.join().unwrap();
  }
  for f in live_fibers {
    f.dispose().await.unwrap();
  }
}

struct SharedWildSyncEv;
impl EventKey for SharedWildSyncEv {
  const NAME: &'static str = "ci/tls-wild-alias";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = u64;
}

struct SharedWildAsyncEv;
impl EventKey for SharedWildAsyncEv {
  const NAME: &'static str = "ci/tls-wild-alias";
  type Mode = AsyncMode;
  type Payload = u64;
  type Output = ();
}

#[tokio::test]
async fn eventbus_tls_does_not_alias_sync_and_async_wildcard_epochs() {
  let root = Context::new();
  let exact_hits = Arc::new(AtomicUsize::new(0));
  let eh = Arc::clone(&exact_hits);
  let _d_exact = root
    .on_default::<SharedWildSyncEv, _>(move |v| {
      eh.fetch_add(1, Ordering::AcqRel);
      Ok(*v + 1)
    })
    .unwrap();

  // Advance async wildcard epoch to 2 (sync stays 1) with a non-matching async wildcard.
  let _d_other_async = root.on_pattern_async_default("other-async/*", |_| async { Ok(()) }).unwrap();
  // Advance sync wildcard epoch to 2 and async wildcard epoch to 3 with a non-matching sync wildcard.
  let _d_other_sync = root.on_pattern_default("other-sync/*", |_| Ok(())).unwrap();

  // Warm the EventTlsSlot via async dispatch (wild_sync_only = Some(false), async epoch = 3).
  // First emit marks clean_ep[1] = 3; second emit populates EventTlsSlot with the async epoch.
  let _ = root.emit_async::<SharedWildAsyncEv>(Arc::new(10)).await;
  let _ = root.emit_async::<SharedWildAsyncEv>(Arc::new(10)).await;

  // Register a matching sync wildcard: sync epoch advances 2 -> 3 (matching the cached async epoch 3),
  // while WILD_ACTIVE_BIT was already set so shard.version does not change.
  let wild_hits = Arc::new(AtomicUsize::new(0));
  let wh = Arc::clone(&wild_hits);
  let _d_match_sync = root
    .on_pattern_default("ci/*", move |_| {
      wh.fetch_add(1, Ordering::AcqRel);
      Ok(())
    })
    .unwrap();

  // Sync dispatch using try_fast_snap_tls (emit_collect) MUST NOT treat the async epoch 3 slot as valid.
  let outs = root.emit_collect::<SharedWildSyncEv>(&41).unwrap();
  assert_eq!(outs, vec![42]);
  assert_eq!(wild_hits.load(Ordering::Acquire), 1, "newly registered sync wildcard listener was skipped due to TLS wildcard epoch aliasing");
  assert_eq!(exact_hits.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn parallel_async_and_collect_fast_paths_do_not_double_poll_pending_futures() {
  struct YieldOnce {
    polls: Arc<AtomicUsize>,
    yielded: bool,
  }
  impl std::future::Future for YieldOnce {
    type Output = Result<usize, CoreError>;
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> {
      let n = self.polls.fetch_add(1, Ordering::SeqCst) + 1;
      if !self.yielded {
        self.yielded = true;
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
      } else {
        std::task::Poll::Ready(Ok(n))
      }
    }
  }

  struct ParUnitEv;
  impl EventKey for ParUnitEv {
    const NAME: &'static str = "ci/par-no-double-poll-unit";
    type Mode = AsyncMode;
    type Payload = ();
    type Output = ();
  }
  struct ParCollectEv;
  impl EventKey for ParCollectEv {
    const NAME: &'static str = "ci/par-no-double-poll-collect";
    type Mode = AsyncMode;
    type Payload = ();
    type Output = usize;
  }

  let root = Context::new();
  let mut unit_polls = Vec::new();
  let mut unit_disps = Vec::new();
  for _ in 0..4 {
    let polls = Arc::new(AtomicUsize::new(0));
    let p = Arc::clone(&polls);
    unit_disps.push(
      root
        .on_async_default::<ParUnitEv, _, _>(move |_| {
          let p = Arc::clone(&p);
          async move {
            let _ = YieldOnce { polls: p, yielded: false }.await?;
            Ok(())
          }
        })
        .unwrap(),
    );
    unit_polls.push(polls);
  }
  root.emit_async_parallel::<ParUnitEv>(Arc::new(()), 2).await.unwrap();
  for (i, p) in unit_polls.iter().enumerate() {
    assert_eq!(p.load(Ordering::SeqCst), 2, "parallel emit listener {i} was double-polled in same poll");
  }

  let mut collect_polls = Vec::new();
  let mut collect_disps = Vec::new();
  for _ in 0..4 {
    let polls = Arc::new(AtomicUsize::new(0));
    let p = Arc::clone(&polls);
    collect_disps.push(root.on_async_default::<ParCollectEv, _, _>(move |_| YieldOnce { polls: Arc::clone(&p), yielded: false }).unwrap());
    collect_polls.push(polls);
  }
  let outs = root.parallel_collect::<ParCollectEv>(Arc::new(()), 2).await.unwrap();
  assert_eq!(outs, vec![2, 2, 2, 2]);
  for (i, p) in collect_polls.iter().enumerate() {
    assert_eq!(p.load(Ordering::SeqCst), 2, "parallel_collect listener {i} was double-polled in same poll");
  }
}

#[tokio::test]
async fn child_scope_disposal_lifo_sync_async_and_zero_provider_fiber_leak() {
  struct ScopedRes {
    id: usize,
    dropped: Arc<AtomicUsize>,
  }
  impl Drop for ScopedRes {
    fn drop(&mut self) {
      self.dropped.fetch_add(1, Ordering::SeqCst);
    }
  }
  cordis_core::impl_service!(ScopedRes => "ci-scoped-res");

  struct AsyncScopedRes(usize);
  cordis_core::impl_service!(AsyncScopedRes => "ci-async-scoped-res");

  struct ScopeEv;
  impl EventKey for ScopeEv {
    const NAME: &'static str = "ci/scope-ev";
    type Mode = SyncMode;
    type Payload = usize;
    type Output = ();
  }

  let root = Context::new();
  let order = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
  let dropped = Arc::new(AtomicUsize::new(0));
  let ev_hits = Arc::new(AtomicUsize::new(0));

  let ord_s = Arc::clone(&order);
  let drp_s = Arc::clone(&dropped);
  let eh_s = Arc::clone(&ev_hits);
  let _p1 = root
    .provide_scoped::<ScopedRes, _>(move |ctx| {
      let o1 = Arc::clone(&ord_s);
      ctx
        .on_dispose(move || {
          o1.lock().unwrap().push("sync-1");
          Ok(())
        })
        .unwrap();
      let eh = Arc::clone(&eh_s);
      ctx
        .on_default::<ScopeEv, _>(move |v| {
          eh.fetch_add(*v, Ordering::SeqCst);
          Ok(())
        })
        .unwrap();
      let o2 = Arc::clone(&ord_s);
      ctx
        .on_dispose(move || {
          o2.lock().unwrap().push("sync-2");
          Ok(())
        })
        .unwrap();
      Ok(Arc::new(ScopedRes { id: 1, dropped: Arc::clone(&drp_s) }))
    })
    .unwrap();

  let ord_a = Arc::clone(&order);
  let _p2 = root
    .provide_scoped_async::<AsyncScopedRes, _, _>(move |ctx| {
      let oa = Arc::clone(&ord_a);
      async move {
        ctx
          .effect(
            move || {
              Ok(EffectOutput::async_fn(move || async move {
                tokio::task::yield_now().await;
                oa.lock().unwrap().push("async-3");
                Ok(())
              }))
            },
            Some("async-scoped-hook"),
          )
          .unwrap();
        Ok(Arc::new(AsyncScopedRes(2)))
      }
    })
    .unwrap();

  // 1. Sync-only child scope disposes cleanly via dispose_scope_sync in LIFO order.
  {
    let s1 = root.with_child_scope();
    let res = s1.service::<ScopedRes>().unwrap();
    assert_eq!(res.id, 1);
    drop(res);
    s1.emit::<ScopeEv>(&5).unwrap();
    assert_eq!(ev_hits.load(Ordering::SeqCst), 5);
    assert!(!s1.is_scope_disposed());
    s1.dispose_scope_sync().unwrap();
    assert!(s1.is_scope_disposed());
    assert_eq!(*order.lock().unwrap(), vec!["sync-2", "sync-1"]);
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    s1.emit::<ScopeEv>(&5).unwrap();
    assert_eq!(ev_hits.load(Ordering::SeqCst), 5, "event listener from disposed child scope must be removed");
    assert!(matches!(s1.service::<ScopedRes>(), Err(CoreError::Disposed)));
    assert!(matches!(s1.on_dispose(|| Ok(())), Err(CoreError::Disposed)));
  }

  // 2. Mixed sync + async child scope rejects dispose_scope_sync with AsyncDisposalRequired without partial teardown,
  //    then tears down cleanly in exact LIFO order with dispose_scope().await.
  order.lock().unwrap().clear();
  {
    let s2 = root.with_child_scope();
    let _ = s2.service::<ScopedRes>().unwrap();
    assert_eq!(s2.service_async::<AsyncScopedRes>().await.unwrap().0, 2);
    assert!(matches!(s2.dispose_scope_sync(), Err(CoreError::AsyncDisposalRequired)));
    assert!(!s2.is_scope_disposed(), "failed sync dispose must not mark scope disposed");
    assert!(order.lock().unwrap().is_empty(), "failed sync dispose must not run partial teardown");

    s2.dispose_scope().await.unwrap();
    assert!(s2.is_scope_disposed());
    assert_eq!(*order.lock().unwrap(), vec!["async-3", "sync-2", "sync-1"]);
    assert_eq!(dropped.load(Ordering::SeqCst), 2);
  }
}

#[test]
fn abort_signal_already_aborted_listener_panic_isolated_and_any_dedups_linearly() {
  let aborted_ctrl = cordis_core::AbortController::new();
  aborted_ctrl.abort();
  let sig = aborted_ctrl.signal();
  let ran_after = Arc::new(AtomicUsize::new(0));
  let ra = Arc::clone(&ran_after);

  // Registering a panicking listener on an already-aborted signal must not unwind the caller.
  sig.on_abort(|| panic!("already-aborted listener boom"));
  sig.on_abort(move || {
    ra.fetch_add(1, Ordering::SeqCst);
  });
  assert_eq!(ran_after.load(Ordering::SeqCst), 1);

  // AbortSignal::any deduplicates many repeated signals linearly and fires once.
  let ctrl = cordis_core::AbortController::new();
  let base = ctrl.signal();
  let dupes: Vec<cordis_core::AbortSignal> = (0..128).map(|_| base.clone()).collect();
  let combined = cordis_core::AbortSignal::any(dupes);
  let hits = Arc::new(AtomicUsize::new(0));
  let h = Arc::clone(&hits);
  combined.on_abort(move || {
    h.fetch_add(1, Ordering::SeqCst);
  });
  ctrl.abort();
  assert!(combined.is_aborted());
  assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn derived_contexts_isolated_scoped_extended_intercepted_fast_path_without_pinning() {
  #[derive(Clone, Default, Debug, PartialEq, Eq)]
  struct MetaTag(u32);
  struct DerivedSvc(u32);
  impl Service for DerivedSvc {
    const NAME: &'static str = "ci-derived-svc";
    type Metadata = MetaTag;
  }

  let root = Context::new();
  let _p = root.provide(Arc::new(DerivedSvc(100))).unwrap();

  let iso_realm = cordis_core::RealmId::new();
  let iso_ctx = root.isolate::<DerivedSvc>(Some(iso_realm));
  let _p_iso = iso_ctx.provide(Arc::new(DerivedSvc(200))).unwrap();

  let drop_count = Arc::new(AtomicUsize::new(0));
  {
    let scoped = root.with_child_scope().extend_with("p1", LeaseDropProbe(Arc::clone(&drop_count)));
    let extended = root.extend_with("p2", LeaseDropProbe(Arc::clone(&drop_count)));
    let intercepted = root.intercept::<DerivedSvc>(MetaTag(7)).extend_with("p3", LeaseDropProbe(Arc::clone(&drop_count)));
    let isolated = iso_ctx.extend_with("p4", LeaseDropProbe(Arc::clone(&drop_count)));

    for _ in 0..16 {
      assert_eq!(scoped.service::<DerivedSvc>().unwrap().0, 100);
      assert_eq!(extended.service::<DerivedSvc>().unwrap().0, 100);
      let s_int = intercepted.service::<DerivedSvc>().unwrap();
      assert_eq!(s_int.0, 100);
      assert_eq!(s_int.resolve_intercept(), MetaTag(7));
      assert_eq!(isolated.service::<DerivedSvc>().unwrap().0, 200);
    }
  }
  assert_eq!(drop_count.load(Ordering::SeqCst), 4, "all 4 derived contexts must drop immediately without being pinned by TypedEntry");
}
