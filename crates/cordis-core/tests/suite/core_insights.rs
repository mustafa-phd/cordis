use cordis_core::{AsyncCascadeMode, AsyncMode, Component, Context, CoreError, EffectOutput, EventKey, Inject, MultiLifetime, MutAsyncMode, MutSyncMode, RootHandle, Service, SyncMode};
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

use crate::common::CountingObserver;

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
  use crate::common::YieldOnce;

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
            let _ = YieldOnce::new(p, Ok::<_, CoreError>).await?;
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
    collect_disps.push(root.on_async_default::<ParCollectEv, _, _>(move |_| YieldOnce::new(Arc::clone(&p), Ok)).unwrap());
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scope_store_concurrent_dispose_vs_attach_and_get_or_init_never_leaks() {
  struct Probe(Arc<AtomicUsize>);
  impl Drop for Probe {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }
  struct RaceScopedSvc {
    _probe: Probe,
  }
  impl Service for RaceScopedSvc {
    const NAME: &'static str = "ci/race-scoped-svc";
    type Metadata = ();
  }

  let root = Context::new();
  let created_instances = Arc::new(AtomicUsize::new(0));
  let dropped_instances = Arc::new(AtomicUsize::new(0));
  let created_disposables = Arc::new(AtomicUsize::new(0));
  let ran_disposables = Arc::new(AtomicUsize::new(0));

  let (ci, di, cd, rd) = (Arc::clone(&created_instances), Arc::clone(&dropped_instances), Arc::clone(&created_disposables), Arc::clone(&ran_disposables));
  let _prov = root
    .provide_scoped::<RaceScopedSvc, _>(move |exec_ctx| {
      ci.fetch_add(1, Ordering::SeqCst);
      let rd_clone = Arc::clone(&rd);
      let cd_clone = Arc::clone(&cd);
      let _ = exec_ctx.on_dispose(move || {
        rd_clone.fetch_add(1, Ordering::SeqCst);
        Ok(())
      });
      // Count every disposable whose setup succeeded; if on_dispose returned Err(Disposed),
      // cleanup_detached_entry already ran it, so only count when we actually registered or ran.
      // Instead, use effect() so setup increments created_disposables iff setup ran.
      let rd_clone2 = Arc::clone(&rd);
      let _ = exec_ctx.effect(
        move || {
          cd_clone.fetch_add(1, Ordering::SeqCst);
          Ok(EffectOutput::sync(move || {
            rd_clone2.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        None,
      );
      Ok(Arc::new(RaceScopedSvc { _probe: Probe(Arc::clone(&di)) }))
    })
    .unwrap();

  for round in 0..64 {
    created_instances.store(0, Ordering::SeqCst);
    dropped_instances.store(0, Ordering::SeqCst);
    created_disposables.store(0, Ordering::SeqCst);
    ran_disposables.store(0, Ordering::SeqCst);

    let scope = root.with_child_scope();
    let barrier = Arc::new(Barrier::new(2));
    let scope_worker = scope.clone();
    let barrier_worker = Arc::clone(&barrier);
    let cd_direct = Arc::clone(&created_disposables);
    let rd_direct = Arc::clone(&ran_disposables);

    let handle = thread::spawn(move || {
      barrier_worker.wait();
      let _svc = scope_worker.service::<RaceScopedSvc>();
      let rd_c = Arc::clone(&rd_direct);
      let cd_c = Arc::clone(&cd_direct);
      let _ = scope_worker.effect(
        move || {
          cd_c.fetch_add(1, Ordering::SeqCst);
          Ok(EffectOutput::sync(move || {
            rd_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        None,
      );
    });

    barrier.wait();
    if round % 2 == 0 {
      scope.dispose_scope().await.unwrap();
    } else {
      scope.dispose_scope_sync().unwrap();
    }
    handle.join().unwrap();
    assert!(scope.is_scope_disposed());
    assert_eq!(dropped_instances.load(Ordering::SeqCst), created_instances.load(Ordering::SeqCst), "round {round}: scoped instance leaked in ScopeStore after concurrent dispose");
    // Every effect whose setup ran must have been disposed (on_dispose above may also have incremented ran_disposables).
    assert!(ran_disposables.load(Ordering::SeqCst) >= created_disposables.load(Ordering::SeqCst), "round {round}: scoped disposable leaked after concurrent dispose");
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scope_store_dispose_sync_racing_with_async_disposable_reverts_and_cleans_up() {
  struct AsyncRaceSvc;
  impl Service for AsyncRaceSvc {
    const NAME: &'static str = "ci/async-race-svc";
    type Metadata = ();
  }

  let root = Context::new();
  let created = Arc::new(AtomicUsize::new(0));
  let disposed = Arc::new(AtomicUsize::new(0));
  let (c_prov, d_prov) = (Arc::clone(&created), Arc::clone(&disposed));

  let _prov = root
    .provide_scoped::<AsyncRaceSvc, _>(move |exec_ctx| {
      let c = Arc::clone(&c_prov);
      let d = Arc::clone(&d_prov);
      let _ = exec_ctx.effect(
        move || {
          c.fetch_add(1, Ordering::SeqCst);
          Ok(EffectOutput::async_fn(move || async move {
            tokio::task::yield_now().await;
            d.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        None,
      );
      Ok(Arc::new(AsyncRaceSvc))
    })
    .unwrap();

  let rt_handle = tokio::runtime::Handle::current();
  for round in 0..64 {
    created.store(0, Ordering::SeqCst);
    disposed.store(0, Ordering::SeqCst);

    let scope = root.with_child_scope();
    let barrier = Arc::new(Barrier::new(2));
    let scope_worker = scope.clone();
    let barrier_worker = Arc::clone(&barrier);
    let rt = rt_handle.clone();

    let worker = thread::spawn(move || {
      let _enter = rt.enter();
      barrier_worker.wait();
      let _ = scope_worker.service::<AsyncRaceSvc>();
    });

    barrier.wait();
    let sync_res = scope.dispose_scope_sync();
    worker.join().unwrap();

    match sync_res {
      Ok(()) => {
        assert!(scope.is_scope_disposed(), "round {round}: successful dispose_scope_sync must mark scope disposed");
      }
      Err(CoreError::AsyncDisposalRequired) => {
        assert!(!scope.is_scope_disposed(), "round {round}: dispose_scope_sync must revert disposed flag on AsyncDisposalRequired");
        scope.dispose_scope().await.unwrap();
        assert!(scope.is_scope_disposed());
      }
      Err(other) => panic!("round {round}: unexpected error from dispose_scope_sync: {other:?}"),
    }
    root.flush().await;
    assert_eq!(disposed.load(Ordering::SeqCst), created.load(Ordering::SeqCst), "round {round}: async disposable leaked after dispose_sync race");
  }
}

#[tokio::test]
async fn scope_store_attach_disposable_rolls_back_when_owner_fiber_disposed() {
  struct OwnerDisposedSvc;
  impl Service for OwnerDisposedSvc {
    const NAME: &'static str = "ci/owner-disposed-svc";
    type Metadata = ();
  }

  let root = Context::new();
  let child_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));
  let slot_clone = Arc::clone(&child_ctx_slot);
  let child_fiber = root
    .use_component(Component::new(move |ctx| {
      *slot_clone.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    }))
    .unwrap();
  child_fiber.await_active().await.unwrap();

  let child_ctx = child_ctx_slot.lock().unwrap().take().unwrap();
  let scope = child_ctx.with_child_scope();

  let effect_cleanups = Arc::new(AtomicUsize::new(0));
  let ev_hits = Arc::new(AtomicUsize::new(0));
  let on_dispose_err = Arc::new(std::sync::Mutex::new(None::<CoreError>));
  let on_event_err = Arc::new(std::sync::Mutex::new(None::<CoreError>));

  let (ec, eh, ode, oee) = (Arc::clone(&effect_cleanups), Arc::clone(&ev_hits), Arc::clone(&on_dispose_err), Arc::clone(&on_event_err));
  let child_for_factory = child_fiber.clone();
  let _prov = root
    .provide_scoped_async::<OwnerDisposedSvc, _, _>(move |exec_ctx| {
      let ec_c = Arc::clone(&ec);
      let eh_c = Arc::clone(&eh);
      let ode_c = Arc::clone(&ode);
      let oee_c = Arc::clone(&oee);
      let owner = child_for_factory.clone();
      async move {
        // Dispose the scope's owner fiber while the async scoped factory is in flight
        // and before the ScopeStore has attached its owner_hook.
        owner.dispose().await.unwrap();

        let res1 = exec_ctx.on_dispose(move || {
          ec_c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        });
        *ode_c.lock().unwrap() = res1.err();

        let res2 = exec_ctx.on_default::<SyncEv, _>(move |v| {
          eh_c.fetch_add(*v as usize, Ordering::SeqCst);
          Ok(*v)
        });
        *oee_c.lock().unwrap() = res2.err();

        Ok(Arc::new(OwnerDisposedSvc))
      }
    })
    .unwrap();

  let _ = scope.service_async::<OwnerDisposedSvc>().await.unwrap();

  assert!(matches!(*on_dispose_err.lock().unwrap(), Some(CoreError::Disposed)), "effect_with_entry must return Err(Disposed) when owner fiber is disposed");
  assert!(matches!(*on_event_err.lock().unwrap(), Some(CoreError::Disposed)), "attach_running_disposable must return Err(Disposed) when owner fiber is disposed");
  assert_eq!(effect_cleanups.load(Ordering::SeqCst), 1, "rolled-back disposable must be cleaned up immediately");

  root.emit::<SyncEv>(&7).unwrap();
  assert_eq!(ev_hits.load(Ordering::SeqCst), 0, "rolled-back event hook must be detached immediately");

  // Disposing the scope afterwards must not re-run the rolled-back disposable.
  scope.dispose_scope_sync().unwrap();
  assert_eq!(effect_cleanups.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn fiber_try_dispose_sync_into_defers_upgraded_scope_store_without_leaks() {
  struct InitialSyncSvc;
  impl Service for InitialSyncSvc {
    const NAME: &'static str = "ci/initial-sync-svc";
    type Metadata = ();
  }
  struct UpgradeAsyncSvc;
  impl Service for UpgradeAsyncSvc {
    const NAME: &'static str = "ci/upgrade-async-svc";
    type Metadata = ();
  }

  let root = Context::new();
  let errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let err_c = Arc::clone(&errors);
  let _err_sub = root
    .on_error(move |ev| {
      err_c.lock().unwrap().push(ev.error.to_string());
      Ok(())
    })
    .unwrap();

  let order = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
  let o1 = Arc::clone(&order);
  let _p1 = root
    .provide_scoped::<InitialSyncSvc, _>(move |exec_ctx| {
      let o = Arc::clone(&o1);
      exec_ctx
        .on_dispose(move || {
          o.lock().unwrap().push("sync-in-scope");
          Ok(())
        })
        .unwrap();
      Ok(Arc::new(InitialSyncSvc))
    })
    .unwrap();

  let o2 = Arc::clone(&order);
  let _p2 = root
    .provide_scoped::<UpgradeAsyncSvc, _>(move |exec_ctx| {
      let o = Arc::clone(&o2);
      exec_ctx
        .effect(
          move || {
            Ok(EffectOutput::async_fn(move || async move {
              tokio::task::yield_now().await;
              o.lock().unwrap().push("async-upgraded-in-scope");
              Ok(())
            }))
          },
          None,
        )
        .unwrap();
      Ok(Arc::new(UpgradeAsyncSvc))
    })
    .unwrap();

  let child_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));
  let slot_c = Arc::clone(&child_ctx_slot);
  let fiber = root
    .use_component(Component::new(move |ctx| {
      *slot_c.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    }))
    .unwrap();
  fiber.await_active().await.unwrap();
  let child_ctx = child_ctx_slot.lock().unwrap().take().unwrap();

  // 1. Attach a sync-only ScopeStore to `fiber`.
  let scope = child_ctx.with_child_scope();
  let _ = scope.service::<InitialSyncSvc>().unwrap();

  // 2. Register a LIFO sync disposer on `fiber` AFTER the ScopeStore so that during
  //    `try_dispose_sync_into` (after `can_dispose_sync_locked` passes), this disposer
  //    upgrades `scope`'s ScopeStore with an async disposable before `drain_disposables_sync`
  //    reaches the ScopeStore.
  let scope_for_upgrade = scope.clone();
  child_ctx
    .on_dispose(move || {
      let _ = scope_for_upgrade.service::<UpgradeAsyncSvc>().unwrap();
      Ok(())
    })
    .unwrap();

  fiber.dispose().await.unwrap();
  assert!(scope.is_scope_disposed(), "deferred upgraded ScopeStore must be disposed asynchronously");
  assert_eq!(*order.lock().unwrap(), vec!["async-upgraded-in-scope", "sync-in-scope"]);
  assert!(errors.lock().unwrap().is_empty(), "expected no errors, got: {:?}", *errors.lock().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_dispose_sync_on_upgraded_scope_store_preserves_for_async_dispose() {
  struct BaseSyncSvc;
  impl Service for BaseSyncSvc {
    const NAME: &'static str = "ci/strict-base-sync-svc";
    type Metadata = ();
  }
  struct LateAsyncSvc;
  impl Service for LateAsyncSvc {
    const NAME: &'static str = "ci/strict-late-async-svc";
    type Metadata = ();
  }

  let root = Context::new();
  let sync_disposed = Arc::new(AtomicUsize::new(0));
  let async_created = Arc::new(AtomicUsize::new(0));
  let async_disposed = Arc::new(AtomicUsize::new(0));
  let errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

  let err_c = Arc::clone(&errors);
  let _err_sub = root
    .on_error(move |ev| {
      err_c.lock().unwrap().push(ev.error.to_string());
      Ok(())
    })
    .unwrap();

  let sd = Arc::clone(&sync_disposed);
  let _p1 = root
    .provide_scoped::<BaseSyncSvc, _>(move |exec_ctx| {
      let sd_c = Arc::clone(&sd);
      exec_ctx
        .on_dispose(move || {
          sd_c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        })
        .unwrap();
      Ok(Arc::new(BaseSyncSvc))
    })
    .unwrap();

  let (ac, ad) = (Arc::clone(&async_created), Arc::clone(&async_disposed));
  let _p2 = root
    .provide_scoped::<LateAsyncSvc, _>(move |exec_ctx| {
      let ac_c = Arc::clone(&ac);
      let ad_c = Arc::clone(&ad);
      let _ = exec_ctx.effect(
        move || {
          ac_c.fetch_add(1, Ordering::SeqCst);
          Ok(EffectOutput::async_fn(move || async move {
            tokio::task::yield_now().await;
            ad_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        None,
      );
      Ok(Arc::new(LateAsyncSvc))
    })
    .unwrap();

  let rt_handle = tokio::runtime::Handle::current();
  for round in 0..48 {
    sync_disposed.store(0, Ordering::SeqCst);
    async_created.store(0, Ordering::SeqCst);
    async_disposed.store(0, Ordering::SeqCst);

    let child_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));
    let slot_c = Arc::clone(&child_ctx_slot);
    let fiber = root
      .use_component(Component::new(move |ctx| {
        *slot_c.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      }))
      .unwrap();
    fiber.await_active().await.unwrap();
    let child_ctx = child_ctx_slot.lock().unwrap().take().unwrap();

    // Attach sync-only ScopeStore to `fiber`.
    let scope = child_ctx.with_child_scope();
    let _ = scope.service::<BaseSyncSvc>().unwrap();

    // Race `fiber.restart()` (which runs `dispose_effect_entry` using `SyncMode::Strict`)
    // against upgrading `scope` with an async disposable.
    let barrier = Arc::new(Barrier::new(2));
    let scope_worker = scope.clone();
    let barrier_worker = Arc::clone(&barrier);
    let rt = rt_handle.clone();
    let worker = thread::spawn(move || {
      let _enter = rt.enter();
      barrier_worker.wait();
      let _ = scope_worker.service::<LateAsyncSvc>();
    });

    barrier.wait();
    fiber.restart().unwrap();
    fiber.await_active().await.unwrap();
    worker.join().unwrap();
    root.flush().await;

    assert!(scope.is_scope_disposed(), "round {round}: upgraded ScopeStore must be disposed");
    assert_eq!(sync_disposed.load(Ordering::SeqCst), 1, "round {round}: base sync disposable must run");
    assert_eq!(async_disposed.load(Ordering::SeqCst), async_created.load(Ordering::SeqCst), "round {round}: upgraded async disposable must not be dropped or leaked");
    fiber.dispose().await.unwrap();
  }
  assert!(errors.lock().unwrap().is_empty(), "expected no errors, got: {:?}", *errors.lock().unwrap());
}

#[test]
fn fiber_try_dispose_sync_into_without_tokio_reports_upgraded_scope_store_error() {
  struct NoRtSyncSvc;
  impl Service for NoRtSyncSvc {
    const NAME: &'static str = "ci/no-rt-sync-svc";
    type Metadata = ();
  }
  struct NoRtAsyncSvc;
  impl Service for NoRtAsyncSvc {
    const NAME: &'static str = "ci/no-rt-async-svc";
    type Metadata = ();
  }

  let root = Context::new();
  let reported = Arc::new(std::sync::Mutex::new(Vec::<CoreError>::new()));
  let rep_c = Arc::clone(&reported);
  let _err_sub = root
    .on_error(move |ev| {
      rep_c.lock().unwrap().push(ev.error.clone());
      Ok(())
    })
    .unwrap();

  let _p1 = root
    .provide_scoped::<NoRtSyncSvc, _>(|exec_ctx| {
      exec_ctx.on_dispose(|| Ok(())).unwrap();
      Ok(Arc::new(NoRtSyncSvc))
    })
    .unwrap();
  let _p2 = root
    .provide_scoped::<NoRtAsyncSvc, _>(|exec_ctx| {
      exec_ctx.effect(|| Ok(EffectOutput::async_fn(|| async { Ok(()) })), None).unwrap();
      Ok(Arc::new(NoRtAsyncSvc))
    })
    .unwrap();

  let child_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));
  let slot_c = Arc::clone(&child_ctx_slot);
  let fiber = root
    .use_component(Component::new(move |ctx| {
      *slot_c.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    }))
    .unwrap();
  let child_ctx = child_ctx_slot.lock().unwrap().take().unwrap();
  let scope = child_ctx.with_child_scope();
  let _ = scope.service::<NoRtSyncSvc>().unwrap();

  let scope_upgrade = scope.clone();
  child_ctx
    .on_dispose(move || {
      let _ = scope_upgrade.service::<NoRtAsyncSvc>().unwrap();
      Ok(())
    })
    .unwrap();

  // Poll `fiber.dispose()` once outside any Tokio runtime to exercise the non-runtime fallback.
  let mut fut = std::pin::pin!(fiber.dispose());
  let waker = std::task::Waker::noop();
  let mut cx = std::task::Context::from_waker(waker);
  let poll = Future::poll(fut.as_mut(), &mut cx);
  assert!(poll.is_ready());
  assert!(reported.lock().unwrap().iter().any(|e| matches!(e, CoreError::AsyncDisposalRequired)), "expected AsyncDisposalRequired error report without Tokio runtime");
  assert!(!scope.is_scope_disposed(), "upgraded ScopeStore must remain undisposed for later async cleanup");
}

#[tokio::test]
async fn effect_rollback_preserves_restored_children_lifo_order() {
  struct LifoSyncSvc(&'static str);
  impl Service for LifoSyncSvc {
    const NAME: &'static str = "ci/lifo-sync-svc";
    type Metadata = ();
  }
  struct LifoAsyncUpgradeSvc;
  impl Service for LifoAsyncUpgradeSvc {
    const NAME: &'static str = "ci/lifo-async-upgrade-svc";
    type Metadata = ();
  }

  let root = Context::new();
  let ord = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
  let next_label = Arc::new(std::sync::Mutex::new(vec!["C", "B", "A"]));

  let (ord_p, nl_p) = (Arc::clone(&ord), Arc::clone(&next_label));
  let _p1 = root
    .provide_scoped::<LifoSyncSvc, _>(move |exec_ctx| {
      let label = nl_p.lock().unwrap().pop().unwrap();
      let o = Arc::clone(&ord_p);
      exec_ctx.on_dispose(move || {
        o.lock().unwrap().push(label);
        Ok(())
      })?;
      Ok(Arc::new(LifoSyncSvc(label)))
    })
    .unwrap();
  let _p2 = root
    .provide_scoped::<LifoAsyncUpgradeSvc, _>(|exec_ctx| {
      exec_ctx.effect(|| Ok(EffectOutput::async_fn(|| async { Ok(()) })), None)?;
      Ok(Arc::new(LifoAsyncUpgradeSvc))
    })
    .unwrap();

  let ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));
  let cs = Arc::clone(&ctx_slot);
  let fiber = root
    .use_component(Component::new(move |ctx| {
      *cs.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    }))
    .unwrap();
  fiber.await_active().await.unwrap();
  let fctx = ctx_slot.lock().unwrap().take().unwrap();

  // Attach 3 sync-disposable child scopes A, B, C to `fiber` in order A, B, C.
  let s_a = fctx.with_child_scope();
  let s_b = fctx.with_child_scope();
  let s_c = fctx.with_child_scope();
  assert_eq!(s_a.service::<LifoSyncSvc>().unwrap().0, "A");
  assert_eq!(s_b.service::<LifoSyncSvc>().unwrap().0, "B");
  assert_eq!(s_c.service::<LifoSyncSvc>().unwrap().0, "C");

  // Register a trailing sync disposer that upgrades all 3 scopes to async during sync disposal.
  let (up_a, up_b, up_c) = (s_a.clone(), s_b.clone(), s_c.clone());
  fctx
    .on_dispose(move || {
      for s in [&up_a, &up_b, &up_c] {
        let _ = s.service::<LifoAsyncUpgradeSvc>().unwrap();
      }
      Ok(())
    })
    .unwrap();

  // Restart runs strict sync disposal with rollback -> async fallback; teardown order must remain LIFO (C, B, A).
  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert!(s_a.is_scope_disposed());
  assert!(s_b.is_scope_disposed());
  assert!(s_c.is_scope_disposed());
  assert_eq!(*ord.lock().unwrap(), vec!["C", "B", "A"]);
  fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nested_scope_store_sync_upgrade_retains_child_and_cleans_up_async() {
  struct ParentSyncSvc;
  impl Service for ParentSyncSvc {
    const NAME: &'static str = "ci/nested-parent-sync-svc";
    type Metadata = ();
  }

  let root = Context::new();
  let sync_sibling_runs = Arc::new(AtomicUsize::new(0));
  let async_runs = Arc::new(AtomicUsize::new(0));
  let started = Arc::new(Barrier::new(2));
  let release = Arc::new(Barrier::new(2));

  let (ssr, st_p, rel_p) = (Arc::clone(&sync_sibling_runs), Arc::clone(&started), Arc::clone(&release));
  let _prov = root
    .provide_scoped::<ParentSyncSvc, _>(move |exec_ctx| {
      let ssr_c = Arc::clone(&ssr);
      let st_c = Arc::clone(&st_p);
      let rel_c = Arc::clone(&rel_p);
      exec_ctx.on_dispose(move || {
        ssr_c.fetch_add(1, Ordering::SeqCst);
        // Pause inside `finish_dispose_sync` while `SCOPE_CHECKING` is active so concurrent `dispose_scope().await`
        // must wait on `checking_done` instead of returning Ok(()) early!
        st_c.wait();
        rel_c.wait();
        Ok(())
      })?;
      Ok(Arc::new(ParentSyncSvc))
    })
    .unwrap();

  let scope = root.with_child_scope();
  let _ = scope.service::<ParentSyncSvc>().unwrap();

  let s_sync = scope.clone();
  let t_sync = thread::spawn(move || s_sync.dispose_scope_sync());

  // Wait until `dispose_scope_sync` is inside `finish_dispose_sync` (state == SCOPE_CHECKING).
  started.wait();

  // Spawn concurrent `dispose_scope().await` — it must wait until `SCOPE_CHECKING` finishes!
  let s_async = scope.clone();
  let ar_c = Arc::clone(&async_runs);
  let async_task = tokio::spawn(async move {
    s_async.dispose_scope().await.unwrap();
    // By the time `dispose_scope().await` returns Ok(()), the sync disposer must have completed
    // and the scope must be disposed.
    assert!(s_async.is_scope_disposed());
    ar_c.fetch_add(1, Ordering::SeqCst);
  });

  // Yield once to let `async_task` hit the `SCOPE_CHECKING` wait path before releasing `t_sync`.
  tokio::task::yield_now().await;
  assert_eq!(async_runs.load(Ordering::SeqCst), 0, "dispose_scope().await must not return early while SCOPE_CHECKING is active");

  release.wait();
  t_sync.join().unwrap().unwrap();
  async_task.await.unwrap();

  assert!(scope.is_scope_disposed());
  assert_eq!(sync_sibling_runs.load(Ordering::SeqCst), 1, "sync disposer must run exactly once");
  assert_eq!(async_runs.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scope_store_concurrent_dispose_sync_async_and_attach_never_leaks() {
  struct TrackedScoped(Arc<AtomicUsize>);
  impl Drop for TrackedScoped {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }
  impl Service for TrackedScoped {
    const NAME: &'static str = "ci/concurrent-tracked-scoped";
    type Metadata = ();
  }

  let root = Context::new();
  let created_inst = Arc::new(AtomicUsize::new(0));
  let dropped_inst = Arc::new(AtomicUsize::new(0));
  let created_disp = Arc::new(AtomicUsize::new(0));
  let ran_disp = Arc::new(AtomicUsize::new(0));

  let (ci, di, cd, rd) = (Arc::clone(&created_inst), Arc::clone(&dropped_inst), Arc::clone(&created_disp), Arc::clone(&ran_disp));
  let _prov = root
    .provide_scoped::<TrackedScoped, _>(move |exec_ctx| {
      let d_run = Arc::clone(&rd);
      let d_cre = Arc::clone(&cd);
      let _ = exec_ctx.effect(
        move || {
          d_cre.fetch_add(1, Ordering::SeqCst);
          Ok(EffectOutput::async_fn(move || async move {
            tokio::task::yield_now().await;
            d_run.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        None,
      );
      ci.fetch_add(1, Ordering::SeqCst);
      Ok(Arc::new(TrackedScoped(Arc::clone(&di))))
    })
    .unwrap();

  let rt = tokio::runtime::Handle::current();
  for round in 0..48 {
    created_inst.store(0, Ordering::SeqCst);
    dropped_inst.store(0, Ordering::SeqCst);
    created_disp.store(0, Ordering::SeqCst);
    ran_disp.store(0, Ordering::SeqCst);

    let scope = root.with_child_scope();
    let barrier = Arc::new(Barrier::new(3));

    let s1 = scope.clone();
    let b1 = Arc::clone(&barrier);
    let rt1 = rt.clone();
    let t_attach = thread::spawn(move || {
      let _e = rt1.enter();
      b1.wait();
      let _ = s1.service::<TrackedScoped>();
    });

    let s2 = scope.clone();
    let b2 = Arc::clone(&barrier);
    let rt2 = rt.clone();
    let t_sync = thread::spawn(move || {
      let _e = rt2.enter();
      b2.wait();
      let _ = s2.dispose_scope_sync();
    });

    barrier.wait();
    scope.dispose_scope().await.unwrap();
    t_attach.join().unwrap();
    t_sync.join().unwrap();
    root.flush().await;

    assert!(scope.is_scope_disposed(), "round {round}: scope must be disposed");
    assert_eq!(dropped_inst.load(Ordering::SeqCst), created_inst.load(Ordering::SeqCst), "round {round}: scoped instance leaked");
    assert_eq!(ran_disp.load(Ordering::SeqCst), created_disp.load(Ordering::SeqCst), "round {round}: async disposable leaked");
  }
}

#[tokio::test]
async fn sync_rollback_restores_intermediate_nodes_and_preserves_sibling_errors() {
  struct BaseScopedSvc;
  impl Service for BaseScopedSvc {
    const NAME: &'static str = "ci/rollback-base-scoped";
    type Metadata = ();
  }
  struct AsyncUpgradeScopedSvc;
  impl Service for AsyncUpgradeScopedSvc {
    const NAME: &'static str = "ci/rollback-async-upgrade-scoped";
    type Metadata = ();
  }

  let root = Context::new();
  let err_log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let el = Arc::clone(&err_log);
  let _err_sub = root
    .on_error(move |ev| {
      el.lock().unwrap().push(ev.error.to_string());
      Ok(())
    })
    .unwrap();

  let async_ran = Arc::new(AtomicUsize::new(0));
  let ar = Arc::clone(&async_ran);
  let _p1 = root
    .provide_scoped::<BaseScopedSvc, _>(|exec_ctx| {
      exec_ctx.on_dispose(|| Ok(()))?;
      Ok(Arc::new(BaseScopedSvc))
    })
    .unwrap();
  let _p2 = root
    .provide_scoped::<AsyncUpgradeScopedSvc, _>(move |exec_ctx| {
      let ar_c = Arc::clone(&ar);
      exec_ctx.effect(
        move || {
          Ok(EffectOutput::async_fn(move || async move {
            tokio::task::yield_now().await;
            ar_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        None,
      )?;
      Ok(Arc::new(AsyncUpgradeScopedSvc))
    })
    .unwrap();

  // Mixed sibling sync error + async-upgraded ScopeStore rollback on a fiber preserves the sibling sync error
  // and still disposes the ScopeStore asynchronously.
  let fiber = root
    .use_component(Component::new(move |ctx| {
      let scope = ctx.with_child_scope();
      let _ = scope.service::<BaseScopedSvc>()?;
      let scope_u = scope.clone();
      // Runs BEFORE `scope` in LIFO order: upgrades `scope` to async AND returns a sync error!
      ctx.on_dispose(move || {
        let _ = scope_u.service::<AsyncUpgradeScopedSvc>().unwrap();
        Err(CoreError::custom("preserved-sibling-sync-err"))
      })?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  fiber.await_active().await.unwrap();
  fiber.dispose().await.unwrap();
  assert_eq!(async_ran.load(Ordering::SeqCst), 1, "upgraded ScopeStore must run asynchronously");
  assert!(
    err_log.lock().unwrap().iter().any(|e| e.contains("preserved-sibling-sync-err")),
    "sibling sync error must be preserved alongside AsyncDisposalRequired, got: {:?}",
    *err_log.lock().unwrap()
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn composite_async_dispose_awaits_rolling_back_child_and_handles_duplicates() {
  let root = Context::new();

  // Part A: Duplicate cloned Disposable handles in EffectOutput::Children must not deadlock or double-dispose.
  let sync_runs = Arc::new(AtomicUsize::new(0));
  let sr = Arc::clone(&sync_runs);
  let d_sync = root
    .on_dispose(move || {
      sr.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let comp_sync = root.effect(move || Ok(EffectOutput::children(vec![d_sync.clone(), d_sync])), None).unwrap();
  comp_sync.dispose_sync().unwrap();
  assert_eq!(sync_runs.load(Ordering::SeqCst), 1, "duplicate sync child must run exactly once");

  let async_runs = Arc::new(AtomicUsize::new(0));
  let ar = Arc::clone(&async_runs);
  let d_async = root
    .effect(
      move || {
        let ar_c = Arc::clone(&ar);
        Ok(EffectOutput::async_fn(move || async move {
          tokio::task::yield_now().await;
          ar_c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      },
      None,
    )
    .unwrap();
  let comp_async = root.effect(move || Ok(EffectOutput::children(vec![d_async.clone(), d_async])), None).unwrap();
  comp_async.dispose().await.unwrap();
  assert_eq!(async_runs.load(Ordering::SeqCst), 1, "duplicate async child must run exactly once without deadlock");

  // Part B: Composite dispose().await racing with concurrent child dispose().await completion ordering.
  for round in 0..32 {
    let finished = Arc::new(AtomicBool::new(false));
    let f_c = Arc::clone(&finished);
    let child = root
      .effect(
        move || {
          let f2 = Arc::clone(&f_c);
          Ok(EffectOutput::async_fn(move || async move {
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
            f2.store(true, Ordering::SeqCst);
            Ok(())
          }))
        },
        None,
      )
      .unwrap();
    let child_clone = child.clone();
    let parent = root.effect(move || Ok(EffectOutput::children(vec![child])), None).unwrap();

    let (r1, r2) = tokio::join!(child_clone.dispose(), parent.dispose());
    r1.unwrap();
    r2.unwrap();
    assert!(finished.load(Ordering::SeqCst), "round {round}: parent dispose must wait for in-flight child completion");
  }
}

#[tokio::test]
async fn multi_service_factories_all_lifetimes_sync_and_async() {
  #[derive(Debug)]
  struct Handler {
    tag: String,
    instance_id: usize,
  }
  impl Service for Handler {
    const NAME: &'static str = "ci/multi-handler";
    type Metadata = ();
  }

  let root = Context::new();
  let lazy_calls = Arc::new(AtomicUsize::new(0));
  let transient_calls = Arc::new(AtomicUsize::new(0));
  let scoped_calls = Arc::new(AtomicUsize::new(0));
  let scoped_disposals = Arc::new(AtomicUsize::new(0));
  let async_lazy_calls = Arc::new(AtomicUsize::new(0));
  let async_transient_calls = Arc::new(AtomicUsize::new(0));
  let async_scoped_calls = Arc::new(AtomicUsize::new(0));
  let async_scoped_disposals = Arc::new(AtomicUsize::new(0));

  let _d_eager = root.provide_multi_priority(Arc::new(Handler { tag: "eager".into(), instance_id: 0 }), 10).unwrap();

  let lc = Arc::clone(&lazy_calls);
  let _d_lazy = root
    .provide_multi_factory::<Handler, _>(MultiLifetime::Lazy, 20, move |_| {
      let id = lc.fetch_add(1, Ordering::SeqCst) + 1;
      Ok(Arc::new(Handler { tag: "lazy".into(), instance_id: id }))
    })
    .unwrap();

  let tc = Arc::clone(&transient_calls);
  let _d_transient = root
    .provide_multi_factory::<Handler, _>(MultiLifetime::Transient, 30, move |_| {
      let id = tc.fetch_add(1, Ordering::SeqCst) + 1;
      Ok(Arc::new(Handler { tag: "transient".into(), instance_id: id }))
    })
    .unwrap();

  let sc = Arc::clone(&scoped_calls);
  let sd = Arc::clone(&scoped_disposals);
  let _d_scoped = root
    .provide_multi_factory::<Handler, _>(MultiLifetime::Scoped, 40, move |ctx| {
      let id = sc.fetch_add(1, Ordering::SeqCst) + 1;
      let sd_c = Arc::clone(&sd);
      ctx.on_dispose(move || {
        sd_c.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })?;
      Ok(Arc::new(Handler { tag: "scoped".into(), instance_id: id }))
    })
    .unwrap();

  // `multi_service_count` must not invoke any deferred factories when HAS_CHECK is false.
  assert_eq!(root.multi_service_count::<Handler>().unwrap(), 4);
  assert_eq!(lazy_calls.load(Ordering::SeqCst), 0);
  assert_eq!(transient_calls.load(Ordering::SeqCst), 0);
  assert_eq!(scoped_calls.load(Ordering::SeqCst), 0);

  // Resolving scoped multi-service outside a child scope must return an error.
  let root_err = root.multi_services::<Handler>().unwrap_err();
  assert!(root_err.to_string().contains("child scope"), "expected child scope error, got: {root_err}");

  // Resolve inside two distinct child scopes.
  let scope1 = root.with_child_scope();
  let scope2 = root.with_child_scope();

  let s1_a = scope1.multi_services::<Handler>().unwrap();
  let s1_b = scope1.multi_services::<Handler>().unwrap();
  assert_eq!(s1_a.iter().map(|h| h.tag.as_str()).collect::<Vec<_>>(), vec!["eager", "lazy", "transient", "scoped"]);
  // Lazy cached globally, scoped cached within scope1, transient fresh each time.
  assert_eq!(s1_a[3].instance_id, s1_b[3].instance_id, "scoped must be cached within same scope");
  assert_ne!(s1_a[2].instance_id, s1_b[2].instance_id, "transient must create fresh instance");
  assert_eq!(s1_a[1].instance_id, s1_b[1].instance_id, "lazy must be cached");
  assert_eq!(lazy_calls.load(Ordering::SeqCst), 1);
  assert_eq!(scoped_calls.load(Ordering::SeqCst), 1);

  let s2_a = scope2.multi_services::<Handler>().unwrap();
  assert_ne!(s1_a[3].instance_id, s2_a[3].instance_id, "distinct child scopes must get isolated scoped instances");
  assert_eq!(s1_a[1].instance_id, s2_a[1].instance_id, "lazy must be shared across scopes");
  assert_eq!(scoped_calls.load(Ordering::SeqCst), 2);

  // Disposing scope1 runs only scope1's disposable.
  scope1.dispose_scope().await.unwrap();
  assert_eq!(scoped_disposals.load(Ordering::SeqCst), 1);
  scope2.dispose_scope().await.unwrap();
  assert_eq!(scoped_disposals.load(Ordering::SeqCst), 2);

  // Now register async factories alongside sync ones.
  let alc = Arc::clone(&async_lazy_calls);
  let d_alazy = root
    .provide_multi_factory_async::<Handler, _, _>(MultiLifetime::Lazy, 25, move |_| {
      let alc_c = Arc::clone(&alc);
      async move {
        tokio::task::yield_now().await;
        let id = alc_c.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(Arc::new(Handler { tag: "async-lazy".into(), instance_id: id }))
      }
    })
    .unwrap();

  let atc = Arc::clone(&async_transient_calls);
  let _d_atrans = root
    .provide_multi_factory_async::<Handler, _, _>(MultiLifetime::Transient, 35, move |_| {
      let atc_c = Arc::clone(&atc);
      async move {
        tokio::task::yield_now().await;
        let id = atc_c.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(Arc::new(Handler { tag: "async-transient".into(), instance_id: id }))
      }
    })
    .unwrap();

  let asc = Arc::clone(&async_scoped_calls);
  let asd = Arc::clone(&async_scoped_disposals);
  let _d_ascoped = root
    .provide_multi_factory_async::<Handler, _, _>(MultiLifetime::Scoped, 45, move |ctx| {
      let asc_c = Arc::clone(&asc);
      let asd_c = Arc::clone(&asd);
      async move {
        tokio::task::yield_now().await;
        let id = asc_c.fetch_add(1, Ordering::SeqCst) + 1;
        ctx.on_dispose(move || {
          asd_c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        })?;
        Ok(Arc::new(Handler { tag: "async-scoped".into(), instance_id: id }))
      }
    })
    .unwrap();

  assert_eq!(root.multi_service_count::<Handler>().unwrap(), 7);
  assert_eq!(async_lazy_calls.load(Ordering::SeqCst), 0);

  let scope3 = root.with_child_scope();
  // Sync lookup must return AsyncResolutionRequired when visible async entry exists.
  assert!(matches!(scope3.multi_services::<Handler>(), Err(CoreError::AsyncResolutionRequired(_))));
  assert!(matches!(scope3.with_multi_services::<Handler, _>(|v| v.len()), Err(CoreError::AsyncResolutionRequired(_))));

  // Async lookup resolves all 7 entries in ascending (priority, id) order.
  let all_a = scope3.multi_services_async::<Handler>().await.unwrap();
  let all_b = scope3.multi_services_async::<Handler>().await.unwrap();
  assert_eq!(all_a.iter().map(|h| h.tag.as_str()).collect::<Vec<_>>(), vec!["eager", "lazy", "async-lazy", "transient", "async-transient", "scoped", "async-scoped"]);
  assert_eq!(all_a[6].instance_id, all_b[6].instance_id, "async-scoped cached in scope3");
  assert_ne!(all_a[4].instance_id, all_b[4].instance_id, "async-transient fresh each call");
  assert_eq!(all_a[2].instance_id, all_b[2].instance_id, "async-lazy cached globally");

  // Disposing a registration handle removes it and prevents future invocations.
  d_alazy.dispose().await.unwrap();
  let after_remove = scope3.multi_services_async::<Handler>().await.unwrap();
  assert_eq!(after_remove.len(), 6);
  assert!(!after_remove.iter().any(|h| h.tag == "async-lazy"));

  scope3.dispose_scope().await.unwrap();
  assert_eq!(async_scoped_disposals.load(Ordering::SeqCst), 1);

  // Named multi-service factories (sync & async) + count without invoking factories.
  let named_calls = Arc::new(AtomicUsize::new(0));
  let nc1 = Arc::clone(&named_calls);
  let _n1 = root
    .provide_multi_named_factory::<String, _>("ci/named-multi", MultiLifetime::Scoped, 10, move |_| {
      let n = nc1.fetch_add(1, Ordering::SeqCst) + 1;
      Ok(Arc::new(format!("sync-{n}")))
    })
    .unwrap();
  let nc2 = Arc::clone(&named_calls);
  let _n2 = root
    .provide_multi_named_factory_async::<String, _, _>("ci/named-multi", MultiLifetime::Lazy, 20, move |_| {
      let nc = Arc::clone(&nc2);
      async move {
        let n = nc.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(Arc::new(format!("async-{n}")))
      }
    })
    .unwrap();

  assert_eq!(root.multi_service_count_named("ci/named-multi").unwrap(), 2);
  assert_eq!(named_calls.load(Ordering::SeqCst), 0);

  let scope4 = root.with_child_scope();
  assert!(matches!(scope4.multi_services_named::<String>("ci/named-multi"), Err(CoreError::AsyncResolutionRequired(_))));
  let named_vals = scope4.multi_services_named_async::<String>("ci/named-multi").await.unwrap();
  assert_eq!(named_vals.iter().map(|s| s.as_str()).collect::<Vec<_>>(), vec!["sync-1", "async-2"]);
  scope4.dispose_scope().await.unwrap();
}

#[tokio::test]
async fn multi_service_factory_deferred_check_and_cycle_detection() {
  struct CheckedMulti {
    allow: bool,
    tag: &'static str,
  }
  impl Service for CheckedMulti {
    const NAME: &'static str = "ci/checked-multi";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _dependent_ctx: &Context) -> bool {
      self.allow
    }
  }

  let root = Context::new();
  let _c1 = root.provide_multi_factory::<CheckedMulti, _>(MultiLifetime::Lazy, 20, |_| Ok(Arc::new(CheckedMulti { allow: true, tag: "yes" }))).unwrap();
  let _c2 = root.provide_multi_factory::<CheckedMulti, _>(MultiLifetime::Transient, 10, |_| Ok(Arc::new(CheckedMulti { allow: false, tag: "no" }))).unwrap();

  let visible = root.multi_services::<CheckedMulti>().unwrap();
  assert_eq!(visible.iter().map(|s| s.tag).collect::<Vec<_>>(), vec!["yes"]);
  assert_eq!(root.multi_service_count::<CheckedMulti>().unwrap(), 1);

  // Cycle detection across lazy, transient, scoped, and async multi-service factories.
  struct CycleSync;
  impl Service for CycleSync {
    const NAME: &'static str = "ci/cycle-multi-sync";
    type Metadata = ();
  }
  let _cyc_lazy = root
    .provide_multi_factory::<CycleSync, _>(MultiLifetime::Lazy, 0, |ctx| {
      let _ = ctx.multi_services::<CycleSync>()?;
      Ok(Arc::new(CycleSync))
    })
    .unwrap();
  assert!(matches!(root.multi_services::<CycleSync>(), Err(CoreError::CircularDependency { .. })));

  struct CycleTransient;
  impl Service for CycleTransient {
    const NAME: &'static str = "ci/cycle-multi-transient";
    type Metadata = ();
  }
  let _cyc_trans = root
    .provide_multi_factory::<CycleTransient, _>(MultiLifetime::Transient, 0, |ctx| {
      let _ = ctx.multi_services::<CycleTransient>()?;
      Ok(Arc::new(CycleTransient))
    })
    .unwrap();
  assert!(matches!(root.multi_services::<CycleTransient>(), Err(CoreError::CircularDependency { .. })));

  struct CycleScoped;
  impl Service for CycleScoped {
    const NAME: &'static str = "ci/cycle-multi-scoped";
    type Metadata = ();
  }
  let _cyc_scoped = root
    .provide_multi_factory::<CycleScoped, _>(MultiLifetime::Scoped, 0, |ctx| {
      let _ = ctx.multi_services::<CycleScoped>()?;
      Ok(Arc::new(CycleScoped))
    })
    .unwrap();
  let scope = root.with_child_scope();
  assert!(matches!(scope.multi_services::<CycleScoped>(), Err(CoreError::CircularDependency { .. })));
  scope.dispose_scope().await.unwrap();

  struct CycleAsync;
  impl Service for CycleAsync {
    const NAME: &'static str = "ci/cycle-multi-async";
    type Metadata = ();
  }
  let _cyc_async = root
    .provide_multi_factory_async::<CycleAsync, _, _>(MultiLifetime::Lazy, 0, |ctx| async move {
      let _ = ctx.multi_services_async::<CycleAsync>().await?;
      Ok(Arc::new(CycleAsync))
    })
    .unwrap();
  assert!(matches!(root.multi_services_async::<CycleAsync>().await, Err(CoreError::CircularDependency { .. })));
}

#[tokio::test]
async fn unboxed_scoped_derived_contexts_lookup_admission_invalidation_and_zero_pinning() {
  #[derive(Clone, Default, Debug, PartialEq, Eq)]
  struct Tag(u32);
  struct UnboxedSvc(u32);
  impl Service for UnboxedSvc {
    const NAME: &'static str = "ci/unboxed-scoped-svc";
    type Metadata = Tag;
  }

  let root = Context::new();
  let prov_disp = root.provide(Arc::new(UnboxedSvc(10))).unwrap();

  // Verify Scoped API parity across Combined (provider), Leased (derived), and Direct (extend).
  let combined = root.service::<UnboxedSvc>().unwrap();
  assert_eq!(combined.0, 10);
  assert_eq!(combined.inner().0, 10);
  assert_eq!(combined.clone().into_inner().0, 10);
  assert_eq!(combined.caller().runtime_id(), root.runtime_id());
  let direct = combined.extend(Arc::new(UnboxedSvc(99)));
  assert_eq!(direct.0, 99);
  assert_eq!(direct.inner().0, 99);
  assert_eq!(direct.clone().into_inner().0, 99);

  // Derived-root contexts (isolate, intercept, extend_with, with_child_scope):
  // verify repeated TLS fast-path lookups, intercept resolution, and immediate drop (zero pinning).
  let root_drops = Arc::new(AtomicUsize::new(0));
  {
    let iso_other = root.isolate_named("ci/unrelated-iso", Some(cordis_core::RealmId::new())).extend_with("probe", LeaseDropProbe(Arc::clone(&root_drops)));
    let intercepted = root.intercept::<UnboxedSvc>(Tag(42)).extend_with("probe", LeaseDropProbe(Arc::clone(&root_drops)));
    let extended = root.extend_with("probe", LeaseDropProbe(Arc::clone(&root_drops)));
    let scoped = root.with_child_scope().extend_with("probe", LeaseDropProbe(Arc::clone(&root_drops)));

    for _ in 0..8 {
      let s_iso = iso_other.service::<UnboxedSvc>().unwrap();
      assert_eq!(s_iso.0, 10);
      assert_eq!(s_iso.clone().into_inner().0, 10);

      let s_int = intercepted.service::<UnboxedSvc>().unwrap();
      assert_eq!(s_int.0, 10);
      assert_eq!(s_int.resolve_intercept(), Tag(42));
      assert_eq!(s_int.clone().resolve_intercept(), Tag(42));

      let s_ext = extended.service::<UnboxedSvc>().unwrap();
      assert_eq!(s_ext.0, 10);
      assert_eq!(s_ext.caller().fiber().id(), extended.fiber().id());

      let s_scp = scoped.service::<UnboxedSvc>().unwrap();
      assert_eq!(s_scp.0, 10);
      assert_eq!(s_scp.inner().0, 10);
    }
  }
  assert_eq!(root_drops.load(Ordering::SeqCst), 4, "derived-root contexts must drop immediately without pinning");

  // Derived child-fiber contexts: verify lookup, zero pinning, and admission invalidation on fiber disposal.
  let child_fiber = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("UnboxedChild").with_inject([UnboxedSvc::NAME])).unwrap();
  child_fiber.await_active().await.unwrap();
  let child_ctx = root.fiber_context(&child_fiber).unwrap();

  let child_drops = Arc::new(AtomicUsize::new(0));
  {
    let c_iso = child_ctx.isolate_named("ci/child-unrelated-iso", Some(cordis_core::RealmId::new())).extend_with("probe", LeaseDropProbe(Arc::clone(&child_drops)));
    let c_int = child_ctx.intercept::<UnboxedSvc>(Tag(77)).extend_with("probe", LeaseDropProbe(Arc::clone(&child_drops)));
    let c_ext = child_ctx.extend_with("probe", LeaseDropProbe(Arc::clone(&child_drops)));
    let c_scp = child_ctx.with_child_scope().extend_with("probe", LeaseDropProbe(Arc::clone(&child_drops)));

    for _ in 0..8 {
      assert_eq!(c_iso.service::<UnboxedSvc>().unwrap().0, 10);
      let s_int = c_int.service::<UnboxedSvc>().unwrap();
      assert_eq!(s_int.0, 10);
      assert_eq!(s_int.resolve_intercept(), Tag(77));
      assert_eq!(c_ext.service::<UnboxedSvc>().unwrap().0, 10);
      assert_eq!(c_scp.service::<UnboxedSvc>().unwrap().0, 10);
    }
  }
  assert_eq!(child_drops.load(Ordering::SeqCst), 4, "derived child contexts must drop immediately without pinning");

  // Warm TLS cache on derived child contexts, then dispose child fiber and verify admission invalidation.
  let c_iso_inv = child_ctx.isolate_named("ci/inv-iso", Some(cordis_core::RealmId::new()));
  let c_int_inv = child_ctx.intercept::<UnboxedSvc>(Tag(5));
  assert_eq!(c_iso_inv.service::<UnboxedSvc>().unwrap().0, 10);
  assert_eq!(c_int_inv.service::<UnboxedSvc>().unwrap().0, 10);
  child_fiber.dispose().await.unwrap();
  assert!(matches!(c_iso_inv.service::<UnboxedSvc>(), Err(CoreError::InactiveContext(_))));
  assert!(matches!(c_int_inv.service::<UnboxedSvc>(), Err(CoreError::InactiveContext(_))));

  // Shard-version invalidation on derived-root context when service is replaced or unregistered.
  let iso_watch = root.isolate_named("ci/watch-iso", Some(cordis_core::RealmId::new()));
  assert_eq!(iso_watch.service::<UnboxedSvc>().unwrap().0, 10);
  root.set_service(Arc::new(UnboxedSvc(20))).unwrap();
  assert_eq!(iso_watch.service::<UnboxedSvc>().unwrap().0, 20);
  prov_disp.dispose().await.unwrap();
  assert!(matches!(iso_watch.service::<UnboxedSvc>(), Err(CoreError::NotProvided(_))));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scope_store_sync_rollback_persists_first_error_across_async_fallback() {
  struct AsyncUpgrader;
  impl Service for AsyncUpgrader {
    const NAME: &'static str = "ci/ss-err-async-upgrader";
    type Metadata = ();
  }

  let root = Context::new();
  let async_runs = Arc::new(AtomicUsize::new(0));
  let ar = Arc::clone(&async_runs);
  let _p_up = root
    .provide_scoped::<AsyncUpgrader, _>(move |exec_ctx| {
      let ar_c = Arc::clone(&ar);
      exec_ctx.effect(
        move || {
          Ok(EffectOutput::async_fn(move || async move {
            tokio::task::yield_now().await;
            ar_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        None,
      )?;
      Ok(Arc::new(AsyncUpgrader))
    })
    .unwrap();

  // Case 1: Sync rollback with a failing sync disposer preserves the error on async fallback.
  {
    struct TriggerErr;
    impl Service for TriggerErr {
      const NAME: &'static str = "ci/ss-err-trigger-err";
      type Metadata = ();
    }
    let _p_trig = root
      .provide_scoped::<TriggerErr, _>(|exec_ctx| {
        // Registered first -> runs SECOND in LIFO order: triggers rollback.
        exec_ctx.on_dispose(|| Err(CoreError::AsyncDisposalRequired))?;
        // Registered second -> runs FIRST in LIFO order: records sync error.
        exec_ctx.on_dispose(|| Err(CoreError::custom("scope-sync-rollback-err")))?;
        Ok(Arc::new(TriggerErr))
      })
      .unwrap();

    let outer = root.with_child_scope();
    let _ = outer.service::<TriggerErr>().unwrap();
    assert!(matches!(outer.dispose_scope_sync(), Err(CoreError::AsyncDisposalRequired)));
    // Scope rolled back to SCOPE_OPEN; attach a real async disposable and verify async fallback runs it and returns the persisted sync error.
    let _ = outer.service::<AsyncUpgrader>().unwrap();
    let err = outer.dispose_scope().await.expect_err("async fallback must return persisted sync error");
    assert!(err.to_string().contains("scope-sync-rollback-err"), "unexpected error: {err}");
    assert_eq!(async_runs.load(Ordering::SeqCst), 1);
  }

  // Case 2: Sync rollback with a panicking sync disposer preserves the panic error on async fallback.
  {
    struct TriggerPanic;
    impl Service for TriggerPanic {
      const NAME: &'static str = "ci/ss-err-trigger-panic";
      type Metadata = ();
    }
    let _p_trig = root
      .provide_scoped::<TriggerPanic, _>(|exec_ctx| {
        exec_ctx.on_dispose(|| Err(CoreError::AsyncDisposalRequired))?;
        exec_ctx.on_dispose(|| panic!("scope-sync-rollback-panic"))?;
        Ok(Arc::new(TriggerPanic))
      })
      .unwrap();

    let outer = root.with_child_scope();
    let _ = outer.service::<TriggerPanic>().unwrap();
    assert!(matches!(outer.dispose_scope_sync(), Err(CoreError::AsyncDisposalRequired)));
    let _ = outer.service::<AsyncUpgrader>().unwrap();
    let err = outer.dispose_scope().await.expect_err("async fallback must return persisted panic error");
    assert!(matches!(err, CoreError::Panic { .. }), "expected Panic error, got: {err:?}");
    assert!(err.to_string().contains("scope-sync-rollback-panic"), "unexpected error: {err}");
    assert_eq!(async_runs.load(Ordering::SeqCst), 2);
  }

  // Case 3: Repeated sync rollbacks preserve the earliest sync error ahead of later sync/async errors.
  {
    struct TriggerFirst;
    impl Service for TriggerFirst {
      const NAME: &'static str = "ci/ss-err-trigger-first";
      type Metadata = ();
    }
    struct TriggerSecond;
    impl Service for TriggerSecond {
      const NAME: &'static str = "ci/ss-err-trigger-second";
      type Metadata = ();
    }
    let _p1 = root
      .provide_scoped::<TriggerFirst, _>(|exec_ctx| {
        exec_ctx.on_dispose(|| Err(CoreError::AsyncDisposalRequired))?;
        exec_ctx.on_dispose(|| Err(CoreError::custom("earliest-rollback-err")))?;
        Ok(Arc::new(TriggerFirst))
      })
      .unwrap();
    let _p2 = root
      .provide_scoped::<TriggerSecond, _>(|exec_ctx| {
        exec_ctx.on_dispose(|| Err(CoreError::AsyncDisposalRequired))?;
        exec_ctx.on_dispose(|| Err(CoreError::custom("second-rollback-err")))?;
        Ok(Arc::new(TriggerSecond))
      })
      .unwrap();

    let outer = root.with_child_scope();
    let _ = outer.service::<TriggerFirst>().unwrap();
    // First sync attempt rolls back with "earliest-rollback-err" persisted.
    assert!(matches!(outer.dispose_scope_sync(), Err(CoreError::AsyncDisposalRequired)));
    // Attach a second failing + rolling-back service and trigger a second rollback.
    let _ = outer.service::<TriggerSecond>().unwrap();
    assert!(matches!(outer.dispose_scope_sync(), Err(CoreError::AsyncDisposalRequired)));
    let _ = outer.service::<AsyncUpgrader>().unwrap();
    let err = outer.dispose_scope().await.expect_err("async fallback must return earliest error");
    assert!(err.to_string().contains("earliest-rollback-err"), "expected earliest error, got: {err}");
    assert_eq!(async_runs.load(Ordering::SeqCst), 3);
  }

  // Case 4: Concurrent dispose_scope() waiting on a rolling-back dispose_scope_sync() observes
  // both restored pending disposables and the persisted sync error.
  {
    struct TriggerConcurrent;
    impl Service for TriggerConcurrent {
      const NAME: &'static str = "ci/ss-err-trigger-concurrent";
      type Metadata = ();
    }
    let entered = Arc::new(Barrier::new(2));
    let entered_c = Arc::clone(&entered);

    let _p_trig = root
      .provide_scoped::<TriggerConcurrent, _>(move |exec_ctx| {
        exec_ctx.on_dispose(|| Err(CoreError::AsyncDisposalRequired))?;
        let bar = Arc::clone(&entered_c);
        exec_ctx.on_dispose(move || {
          bar.wait();
          Err(CoreError::custom("concurrent-sync-rollback-err"))
        })?;
        Ok(Arc::new(TriggerConcurrent))
      })
      .unwrap();

    let outer = root.with_child_scope();
    let _ = outer.service::<TriggerConcurrent>().unwrap();
    let outer_sync = outer.clone();
    let t = thread::spawn(move || outer_sync.dispose_scope_sync());
    entered.wait();
    let async_res = outer.dispose_scope().await;
    let sync_res = t.join().unwrap();
    assert!(matches!(sync_res, Err(CoreError::AsyncDisposalRequired)));
    let err = async_res.expect_err("concurrent async dispose must see persisted sync error");
    assert!(err.to_string().contains("concurrent-sync-rollback-err"), "unexpected error: {err}");
  }
}

#[tokio::test]
async fn tracked_next_fut_outer_panic_after_pending_attributes_to_outer_layer() {
  struct OuterPanicCasc;
  impl EventKey for OuterPanicCasc {
    const NAME: &'static str = "ci/outer-panic-after-pending";
    type Mode = AsyncCascadeMode;
    type Payload = ();
    type Output = usize;
  }

  let root = Context::new();
  let _outer = root
    .on_cascade_async::<OuterPanicCasc, _>(
      |_, next| {
        Box::pin(async move {
          let mut fut = next();
          // Poll inner future once (it yields Pending), then outer panics while holding `fut`.
          let waker = futures_util::task::noop_waker();
          let mut cx = std::task::Context::from_waker(&waker);
          let poll = fut.as_mut().poll(&mut cx);
          assert!(poll.is_pending());
          panic!("outer-boom-while-holding-next");
        })
      },
      cordis_core::EventOptions::label("outer"),
    )
    .unwrap();
  let _inner = root
    .on_cascade_async::<OuterPanicCasc, _>(
      |_, next| {
        Box::pin(async move {
          tokio::task::yield_now().await;
          next().await
        })
      },
      cordis_core::EventOptions::label("inner"),
    )
    .unwrap();

  let (res, rep) = root.cascade_async_traced::<OuterPanicCasc, _>(Arc::new(()), || Box::pin(async { Ok(1) })).await;
  assert!(res.is_err());
  let outer_tr = rep.called.iter().find(|t| t.label.as_deref() == Some("outer")).expect("outer trace missing");
  assert!(outer_tr.error.as_deref().is_some_and(|e| e.contains("outer-boom-while-holding-next")), "expected outer panic attribution, got {:?}", outer_tr.error);
}

#[test]
fn wildcard_cache_concurrent_clear_and_duplicate_refresh_stay_consistent() {
  struct WildEvA;
  impl EventKey for WildEvA {
    const NAME: &'static str = "ci-wild/a";
    type Mode = SyncMode;
    type Payload = usize;
    type Output = ();
  }

  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let h = Arc::clone(&hits);
  let _exact = root.on_default::<WildEvA, _>(move |v| Ok(h.fetch_add(*v, Ordering::SeqCst)).map(|_| ())).unwrap();

  // Repeatedly churn wildcard registrations while emitting on the same topic to exercise
  // wild_mask ordering and WildCacheEntries duplicate-key FIFO replacement.
  let root_bg = root.clone();
  let done = Arc::new(AtomicBool::new(false));
  let done_bg = Arc::clone(&done);
  let t = thread::spawn(move || {
    while !done_bg.load(Ordering::Relaxed) {
      let _ = root_bg.emit::<WildEvA>(&1);
    }
  });
  for _ in 0..64 {
    let w = root.on_pattern_default("ci-wild/*", |_| Ok(())).unwrap();
    root.emit::<WildEvA>(&1).unwrap();
    w.dispose_sync().unwrap();
  }
  done.store(true, Ordering::Relaxed);
  t.join().unwrap();

  // After all wildcards are disposed, emitting must only hit the exact listener (1 per emit).
  let before = hits.load(Ordering::SeqCst);
  root.emit::<WildEvA>(&7).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst) - before, 7);
}

#[test]
fn service_locator_contains_and_keys_do_not_materialize_deferred_checked_factories() {
  struct CheckedKeyed(u32);
  impl Service for CheckedKeyed {
    const NAME: &'static str = "ci-checked-keyed";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _ctx: &Context) -> bool {
      self.0 > 0
    }
  }

  let root = Context::new();
  let lazy_calls = Arc::new(AtomicUsize::new(0));
  let trans_calls = Arc::new(AtomicUsize::new(0));
  let scoped_calls = Arc::new(AtomicUsize::new(0));

  let _e_ok = root.provide_keyed::<CheckedKeyed>("eager-ok", Arc::new(CheckedKeyed(1))).unwrap();
  let _e_no = root.provide_keyed::<CheckedKeyed>("eager-no", Arc::new(CheckedKeyed(0))).unwrap();

  let lc = Arc::clone(&lazy_calls);
  let _l = root
    .provide_keyed_factory::<CheckedKeyed, _>("lazy-err", MultiLifetime::Lazy, move |_| {
      lc.fetch_add(1, Ordering::SeqCst);
      Err(CoreError::custom("lazy-boom"))
    })
    .unwrap();

  let tc = Arc::clone(&trans_calls);
  let _t = root
    .provide_keyed_factory::<CheckedKeyed, _>("transient", MultiLifetime::Transient, move |_| {
      tc.fetch_add(1, Ordering::SeqCst);
      Ok(Arc::new(CheckedKeyed(2)))
    })
    .unwrap();

  let sc = Arc::clone(&scoped_calls);
  let _s = root
    .provide_keyed_factory::<CheckedKeyed, _>("scoped", MultiLifetime::Scoped, move |_| {
      sc.fetch_add(1, Ordering::SeqCst);
      Ok(Arc::new(CheckedKeyed(3)))
    })
    .unwrap();

  let loc = root.service_locator::<CheckedKeyed>();
  assert!(loc.contains("eager-ok").unwrap());
  assert!(!loc.contains("eager-no").unwrap());
  assert!(loc.contains("lazy-err").unwrap());
  assert!(loc.contains("transient").unwrap());
  assert!(loc.contains("scoped").unwrap());
  assert_eq!(loc.keys().unwrap(), vec!["eager-ok", "lazy-err", "scoped", "transient"]);

  assert_eq!(lazy_calls.load(Ordering::SeqCst), 0, "contains/keys must not invoke Lazy factory");
  assert_eq!(trans_calls.load(Ordering::SeqCst), 0, "contains/keys must not invoke Transient factory");
  assert_eq!(scoped_calls.load(Ordering::SeqCst), 0, "contains/keys must not invoke Scoped factory");

  // Direct get() still invokes the factory and surfaces its error.
  assert!(loc.get("lazy-err").is_err());
  assert_eq!(lazy_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn derived_combined_lease_eviction_prunes_entry_bound_backrefs_without_corrupting_reuse() {
  struct ChurnSvc(u32);
  cordis_core::impl_service!(ChurnSvc => "ci-lease-churn");

  let root = Context::new();
  let _p = root.provide(Arc::new(ChurnSvc(99))).unwrap();

  // Exercise > MAX_DERIVED_COMBINED_LEASES (64) derived contexts on the same root fiber so
  // evicted leases drop their entry-bound Arc and are pruned by amortized attach_child_lease.
  let drops = Arc::new(AtomicUsize::new(0));
  for i in 0..200u32 {
    let derived = root.extend_with("probe", LeaseDropProbe(Arc::clone(&drops)));
    assert_eq!(derived.service::<ChurnSvc>().unwrap().0, 99);
    if i % 10 == 0 {
      assert_eq!(derived.service::<ChurnSvc>().unwrap().0, 99);
    }
  }
  assert_eq!(drops.load(Ordering::SeqCst), 200, "all derived contexts must drop cleanly without retention");
}

#[tokio::test]
async fn scoped_service_provider_overrides_precedence_isolation_and_cleanup() {
  struct BaseSvc(&'static str);
  cordis_core::impl_service!(BaseSvc => "ci-override-base");

  struct CheckedOv(u32);
  impl Service for CheckedOv {
    const NAME: &'static str = "ci-override-checked";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _ctx: &Context) -> bool {
      self.0 > 0
    }
  }

  let root = Context::new();
  let _base = root.provide(Arc::new(BaseSvc("root"))).unwrap();
  let _named_base = root.provide_named("ci-named-ov", Arc::new(10u32)).unwrap();

  async fn mount_child(parent: &Context) -> Context {
    let slot = Arc::new(std::sync::Mutex::new(None));
    let s = Arc::clone(&slot);
    let comp = Component::new(move |ctx: Context| {
      *s.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .with_inject([BaseSvc::NAME, "ci-named-ov"]);
    let f = parent.use_component(comp).unwrap();
    f.await_active().await.unwrap();
    slot.lock().unwrap().take().expect("child context captured")
  }
  let child_a = mount_child(&root).await;
  let child_b = mount_child(&root).await;
  let grand_a = mount_child(&child_a).await;

  // 1. Override on child_a affects child_a and grand_a, NOT root or child_b.
  let ov_a = child_a.override_service(Arc::new(BaseSvc("child_a"))).unwrap();
  assert_eq!(root.service::<BaseSvc>().unwrap().0, "root");
  assert_eq!(child_b.service::<BaseSvc>().unwrap().0, "root");
  assert_eq!(child_a.service::<BaseSvc>().unwrap().0, "child_a");
  assert_eq!(child_a.with_service::<BaseSvc, _>(|s| s.0).unwrap(), "child_a");
  assert_eq!(grand_a.service::<BaseSvc>().unwrap().0, "child_a");
  assert_eq!(grand_a.service_async::<BaseSvc>().await.unwrap().0, "child_a");

  // 2. Deeper descendant override on grand_a shadows child_a, and restores on dispose.
  let ov_ga = grand_a.override_service(Arc::new(BaseSvc("grand_a"))).unwrap();
  assert_eq!(grand_a.service::<BaseSvc>().unwrap().0, "grand_a");
  assert_eq!(child_a.service::<BaseSvc>().unwrap().0, "child_a");
  ov_ga.dispose_sync().unwrap();
  assert_eq!(grand_a.service::<BaseSvc>().unwrap().0, "child_a");

  // 3. Disposing child_a override restores root base service.
  ov_a.dispose_sync().unwrap();
  assert_eq!(child_a.service::<BaseSvc>().unwrap().0, "root");
  assert_eq!(grand_a.service::<BaseSvc>().unwrap().0, "root");

  // 4. Named override works for sync/async/with_service_named and enforces type safety.
  let ov_n = child_a.override_service_named("ci-named-ov", Arc::new(42u32)).unwrap();
  assert_eq!(*child_a.service_named::<u32>("ci-named-ov").unwrap(), 42);
  assert_eq!(*grand_a.service_named_async::<u32>("ci-named-ov").await.unwrap(), 42);
  assert_eq!(child_a.with_service_named::<u32, _>("ci-named-ov", |v| *v).unwrap(), 42);
  assert!(matches!(child_a.service_named::<String>("ci-named-ov"), Err(CoreError::TypeMismatch { .. })));
  assert_eq!(*root.service_named::<u32>("ci-named-ov").unwrap(), 10);
  ov_n.dispose_sync().unwrap();
  assert_eq!(*child_a.service_named::<u32>("ci-named-ov").unwrap(), 10);

  // 5. Checked typed override enforces Service::check.
  let _ov_chk = root.override_service(Arc::new(CheckedOv(0))).unwrap();
  assert!(matches!(root.service::<CheckedOv>(), Err(CoreError::NotProvided(_))));
}

#[tokio::test]
async fn service_override_admission_control_blocks_undeclared_and_inactive_contexts() {
  struct AdmSvc(&'static str);
  cordis_core::impl_service!(AdmSvc => "ci-ov-adm-svc");
  struct MissingDep;
  cordis_core::impl_service!(MissingDep => "ci-ov-adm-missing");

  let root = Context::new();
  let _ov = root.override_service(Arc::new(AdmSvc("ov-root"))).unwrap();
  let _ov_named = root.override_service_named("ci-ov-adm-named", Arc::new(77u32)).unwrap();

  // Undeclared child fiber must be denied override access across all lookup entrypoints.
  let undeclared_ctx = Arc::new(std::sync::Mutex::new(None));
  let uc = Arc::clone(&undeclared_ctx);
  let f_undeclared = root
    .use_component(Component::new(move |ctx: Context| {
      *uc.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    }))
    .unwrap();
  f_undeclared.await_active().await.unwrap();
  let uctx = undeclared_ctx.lock().unwrap().take().unwrap();
  assert!(matches!(uctx.service::<AdmSvc>(), Err(CoreError::NotInjected { .. })));
  assert!(matches!(uctx.service_async::<AdmSvc>().await, Err(CoreError::NotInjected { .. })));
  assert!(matches!(uctx.with_service::<AdmSvc, _>(|s| s.0), Err(CoreError::NotInjected { .. })));
  assert!(matches!(uctx.service_named::<u32>("ci-ov-adm-named"), Err(CoreError::NotInjected { .. })));
  assert!(matches!(uctx.service_named_async::<u32>("ci-ov-adm-named").await, Err(CoreError::NotInjected { .. })));
  assert!(matches!(uctx.with_service_named::<u32, _>("ci-ov-adm-named", |v| *v), Err(CoreError::NotInjected { .. })));
  assert!(uctx.get_service::<AdmSvc>().is_none());
  assert!(uctx.get_named::<u32>("ci-ov-adm-named").is_none());

  // Declared active fiber CAN read override during Active and Unloading, and is denied after Pending/Disposed.
  let unloading_read = Arc::new(std::sync::Mutex::new(None));
  let ur = Arc::clone(&unloading_read);
  let declared_ctx = Arc::new(std::sync::Mutex::new(None));
  let dc = Arc::clone(&declared_ctx);
  let f_declared = root
    .use_component(
      Component::new(move |ctx: Context| {
        *dc.lock().unwrap() = Some(ctx.clone());
        let ur2 = Arc::clone(&ur);
        Ok(EffectOutput::sync(move || {
          *ur2.lock().unwrap() = ctx.service::<AdmSvc>().ok().map(|s| s.0);
          Ok(())
        }))
      })
      .with_inject([AdmSvc::NAME, "ci-ov-adm-named"]),
    )
    .unwrap();
  f_declared.await_active().await.unwrap();
  let dctx = declared_ctx.lock().unwrap().take().unwrap();
  assert_eq!(dctx.service::<AdmSvc>().unwrap().0, "ov-root");
  assert_eq!(*dctx.service_named::<u32>("ci-ov-adm-named").unwrap(), 77);
  f_declared.dispose().await.unwrap();
  assert_eq!(*unloading_read.lock().unwrap(), Some("ov-root"));
  assert!(matches!(dctx.service::<AdmSvc>(), Err(CoreError::InactiveContext(_))));
  assert!(dctx.get_service::<AdmSvc>().is_none());

  // Fiber that transitions to Pending (when a required dependency is removed) is denied override access.
  let dep_disp = root.provide(Arc::new(MissingDep)).unwrap();
  let pend_ctx = Arc::new(std::sync::Mutex::new(None));
  let pc = Arc::clone(&pend_ctx);
  let f_pending = root
    .use_component(
      Component::new(move |ctx: Context| {
        *pc.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_inject([AdmSvc::NAME, MissingDep::NAME]),
    )
    .unwrap();
  f_pending.await_active().await.unwrap();
  let pctx = pend_ctx.lock().unwrap().take().unwrap();
  dep_disp.dispose().await.unwrap();
  assert_eq!(f_pending.settle().await.state(), cordis_core::FiberState::Pending);
  assert!(matches!(pctx.service::<AdmSvc>(), Err(CoreError::InactiveContext(_))));
  assert!(pctx.get_service::<AdmSvc>().is_none());
}

#[tokio::test]
async fn service_override_readiness_and_dependent_unloading() {
  struct OvOnlySvc(&'static str);
  cordis_core::impl_service!(OvOnlySvc => "ci-ov-only-svc");

  struct CheckedOvSvc(u32);
  impl Service for CheckedOvSvc {
    const NAME: &'static str = "ci-ov-checked-ready";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _ctx: &Context) -> bool {
      self.0 > 0
    }
  }

  let root = Context::new();
  let unloading_entered = Arc::new(tokio::sync::Notify::new());
  let allow_unload = Arc::new(tokio::sync::Notify::new());
  let seen = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));

  let (ue, au, sn) = (Arc::clone(&unloading_entered), Arc::clone(&allow_unload), Arc::clone(&seen));
  let child = root
    .use_component(
      Component::new(move |ctx: Context| {
        sn.lock().unwrap().push(ctx.service::<OvOnlySvc>()?.0);
        let (ue2, au2) = (Arc::clone(&ue), Arc::clone(&au));
        Ok(EffectOutput::async_fn(move || async move {
          ue2.notify_one();
          au2.notified().await;
          Ok(())
        }))
      })
      .with_inject([OvOnlySvc::NAME]),
    )
    .unwrap();

  // Child starts Pending until override satisfies required injection.
  assert!(matches!(child.settle().await, cordis_core::FiberSnapshot::Pending { missing, .. } if missing == vec![OvOnlySvc::NAME.to_owned()]));

  // Registering override wakes and activates the waiting child fiber.
  let ov = root.override_service(Arc::new(OvOnlySvc("ov-v1"))).unwrap();
  child.await_active().await.unwrap();
  assert_eq!(*seen.lock().unwrap(), vec!["ov-v1"]);

  // Sync disposal of override with active dependent must require async disposal.
  assert!(matches!(ov.dispose_sync(), Err(CoreError::AsyncDisposalRequired)));

  // Async disposal of override unloads dependent and waits for its async disposer.
  let dispose_task = tokio::spawn(async move { ov.dispose().await });
  unloading_entered.notified().await;
  assert!(!dispose_task.is_finished(), "override disposal must wait for dependent async teardown");
  allow_unload.notify_one();
  dispose_task.await.unwrap().unwrap();
  assert_eq!(child.settle().await.state(), cordis_core::FiberState::Pending);

  // Checked override failing check keeps child Pending when no passing provider exists,
  // and falls back to a passing base provider when one is available.
  let bad_ov = root.override_service(Arc::new(CheckedOvSvc(0))).unwrap();
  let chk_child = root.use_component(Component::new(|_: Context| Ok(EffectOutput::None)).with_inject([CheckedOvSvc::NAME])).unwrap();
  assert_eq!(chk_child.settle().await.state(), cordis_core::FiberState::Pending);
  let _base_chk = root.provide(Arc::new(CheckedOvSvc(1))).unwrap();
  chk_child.await_active().await.unwrap();
  bad_ov.dispose().await.unwrap();
  assert_eq!(chk_child.settle().await.state(), cordis_core::FiberState::Active);
}

#[test]
fn stale_runtime_handle_disposal_does_not_leak_child_fibers_or_scope_stores() {
  let child_disposed = Arc::new(AtomicUsize::new(0));
  let scope_disposed = Arc::new(AtomicUsize::new(0));

  let rt1 = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
  let (parent_fiber, child_fiber) = rt1.block_on({
    let (cd, sd) = (Arc::clone(&child_disposed), Arc::clone(&scope_disposed));
    async move {
      let root = Context::new();
      let child_slot = Arc::new(std::sync::Mutex::new(None));
      let cs = Arc::clone(&child_slot);
      let parent = root
        .use_component(Component::new(move |ctx: Context| {
          let scoped = ctx.with_child_scope();
          let sd2 = Arc::clone(&sd);
          let _ = scoped.on_dispose(move || {
            sd2.fetch_add(1, Ordering::SeqCst);
            Ok(())
          })?;
          let cd2 = Arc::clone(&cd);
          let cf = ctx.use_component(Component::new(move |_| {
            let cd3 = Arc::clone(&cd2);
            Ok(EffectOutput::sync(move || {
              cd3.fetch_add(1, Ordering::SeqCst);
              Ok(())
            }))
          }))?;
          *cs.lock().unwrap() = Some(cf);
          Ok(EffectOutput::None)
        }))
        .unwrap();
      parent.await_active().await.unwrap();
      let child = child_slot.lock().unwrap().take().unwrap();
      child.await_active().await.unwrap();
      (parent, child)
    }
  });

  // Drop the original Tokio runtime so RuntimeTracker holds a stale dead handle.
  drop(rt1);

  // Disposing off-runtime must detect the dead handle and synchronously dispose child & ScopeStore.
  let mut fut = std::pin::pin!(parent_fiber.dispose());
  let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
  let res = Future::poll(fut.as_mut(), &mut cx);
  assert!(matches!(res, std::task::Poll::Ready(Ok(()))), "off-runtime dispose with dead handle should complete synchronously");
  assert!(parent_fiber.is_disposed());
  assert!(child_fiber.is_disposed());
  assert_eq!(child_disposed.load(Ordering::SeqCst), 1, "child fiber must not leak when cached runtime handle is dead");
  assert_eq!(scope_disposed.load(Ordering::SeqCst), 1, "scope store must not leak when cached runtime handle is dead");
}

#[tokio::test]
async fn async_cascade_laziness_sync_panic_recovery_and_inherited_name_updates() {
  cordis_core::event_key!(LazyCascEv => "ci.cascade.lazy", AsyncCascadeMode, u32, u32);
  let root = Context::new();

  // 1. Unpolled cascade_async future must NOT eagerly execute middleware.
  let hits = Arc::new(AtomicUsize::new(0));
  let h = Arc::clone(&hits);
  let d1 = root
    .on_cascade_async_default::<LazyCascEv, _>(move |p, next| {
      h.fetch_add(1, Ordering::SeqCst);
      let v = *p;
      Box::pin(async move { Ok(next().await? + v) })
    })
    .unwrap();
  let unpolled = root.cascade_async::<LazyCascEv, _>(Arc::new(5), || Box::pin(async { Ok(10) }));
  assert_eq!(hits.load(Ordering::SeqCst), 0, "cascade_async must remain lazy until first poll");
  drop(unpolled);
  assert_eq!(hits.load(Ordering::SeqCst), 0);

  // Polling works normally.
  assert_eq!(root.cascade_async::<LazyCascEv, _>(Arc::new(5), || Box::pin(async { Ok(10) })).await.unwrap(), 15);
  assert_eq!(hits.load(Ordering::SeqCst), 1);
  d1.dispose_sync().unwrap();

  // 2. Sync panic before returning future in single-layer fast path is caught as CoreError::Panic.
  let d_single = root
    .on_cascade_async_default::<LazyCascEv, _>(|_p, _next| -> futures_util::future::BoxFuture<'static, Result<u32, CoreError>> {
      panic!("sync-panic-single-layer");
    })
    .unwrap();
  let err = root.cascade_async::<LazyCascEv, _>(Arc::new(1), || Box::pin(async { Ok(0) })).await.unwrap_err();
  assert!(matches!(err, CoreError::Panic(ref message) if message.contains("sync-panic-single-layer")), "unexpected error: {err:?}");
  d_single.dispose_sync().unwrap();

  // 3. Sync panic in multi-layer fast path (second layer) is caught as CoreError::Panic.
  let d_l1 = root.on_cascade_async_default::<LazyCascEv, _>(|_p, next| next()).unwrap();
  let d_l2 = root
    .on_cascade_async_default::<LazyCascEv, _>(|_p, _next| -> futures_util::future::BoxFuture<'static, Result<u32, CoreError>> {
      panic!("sync-panic-second-layer");
    })
    .unwrap();
  let err2 = root.cascade_async::<LazyCascEv, _>(Arc::new(1), || Box::pin(async { Ok(0) })).await.unwrap_err();
  assert!(matches!(err2, CoreError::Panic(ref message) if message.contains("sync-panic-second-layer")), "unexpected error: {err2:?}");

  // 4. Sync panic in traced/slow path is caught as CoreError::Panic.
  let (res_traced, _trace) = root.cascade_async_traced::<LazyCascEv, _>(Arc::new(1), || Box::pin(async { Ok(0) })).await;
  let err3 = res_traced.unwrap_err();
  assert!(matches!(err3, CoreError::Panic(ref message) if message.contains("sync-panic-second-layer")), "unexpected error: {err3:?}");
  d_l2.dispose_sync().unwrap();
  d_l1.dispose_sync().unwrap();

  // 5. Inherited fiber name reflects named ancestor cleanly.
  let pctx_slot = Arc::new(std::sync::Mutex::new(None));
  let ps = Arc::clone(&pctx_slot);
  let parent = root
    .use_component(
      Component::new(move |ctx: Context| {
        *ps.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("named-parent"),
    )
    .unwrap();
  parent.await_active().await.unwrap();
  let pctx = pctx_slot.lock().unwrap().take().unwrap();
  let anon_child = pctx.use_component(Component::new(|_: Context| Ok(EffectOutput::None))).unwrap();
  anon_child.await_active().await.unwrap();
  assert_eq!(parent.name(), "named-parent");
  assert_eq!(anon_child.name(), "named-parent");
}

#[tokio::test]
async fn two_phase_graceful_shutdown_drains_before_dispose_and_handles_timeouts_and_panics() {
  struct SharedDb(&'static str);
  cordis_core::impl_service!(SharedDb => "ci-shutdown-db");

  let root = Context::new();
  let _db = root.provide(Arc::new(SharedDb("live-db"))).unwrap();
  let log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

  // Removable drain hook should never execute once disposed.
  let l_rem = Arc::clone(&log);
  let d_rem = root
    .on_drain_sync(move || {
      l_rem.lock().unwrap().push("removed".to_owned());
      Ok(())
    })
    .unwrap();
  d_rem.dispose_sync().unwrap();

  let l_root_drain = Arc::clone(&log);
  let _ = root
    .on_drain_sync(move || {
      l_root_drain.lock().unwrap().push("root_drain".to_owned());
      Ok(())
    })
    .unwrap();
  let l_root_disp = Arc::clone(&log);
  let _ = root
    .on_dispose(move || {
      l_root_disp.lock().unwrap().push("root_dispose".to_owned());
      Ok(())
    })
    .unwrap();

  let l_child = Arc::clone(&log);
  let root_fiber = root.fiber().clone();
  let child = root
    .use_component(
      Component::new(move |ctx: Context| {
        let l1 = Arc::clone(&l_child);
        let c1 = ctx.clone();
        let rf1 = root_fiber.clone();
        let _ = ctx.on_drain(move || async move {
          assert!(c1.fiber().is_draining());
          assert!(rf1.is_draining());
          assert_eq!(c1.service::<SharedDb>()?.0, "live-db");
          l1.lock().unwrap().push("child_drain_1".to_owned());
          Ok(())
        })?;
        let l2 = Arc::clone(&l_child);
        let c2 = ctx.clone();
        let _ = ctx.on_drain(move || async move {
          assert_eq!(c2.service::<SharedDb>()?.0, "live-db");
          l2.lock().unwrap().push("child_drain_2".to_owned());
          Ok(())
        })?;
        let l3 = Arc::clone(&l_child);
        Ok(EffectOutput::sync(move || {
          l3.lock().unwrap().push("child_dispose".to_owned());
          Ok(())
        }))
      })
      .with_inject([SharedDb::NAME]),
    )
    .unwrap();
  child.await_active().await.unwrap();

  assert!(!root.fiber().is_draining());
  assert!(!child.is_draining());
  root.shutdown().await.unwrap();
  assert!(!root.fiber().is_draining(), "root draining flag resets after root shutdown");
  assert!(child.is_disposed());
  assert_eq!(*log.lock().unwrap(), vec!["child_drain_2", "child_drain_1", "root_drain", "child_dispose", "root_dispose"]);

  // Panic in a drain hook is caught and still proceeds to Phase 2 disposal.
  let root_panic = Context::new();
  let disposed_after_panic = Arc::new(AtomicBool::new(false));
  let dap = Arc::clone(&disposed_after_panic);
  let child_panic = root_panic
    .use_component(Component::new(move |ctx: Context| {
      let _ = ctx.on_drain_sync(|| panic!("drain-boom"))?;
      let dap2 = Arc::clone(&dap);
      Ok(EffectOutput::sync(move || {
        dap2.store(true, Ordering::SeqCst);
        Ok(())
      }))
    }))
    .unwrap();
  child_panic.await_active().await.unwrap();
  let err = root_panic.shutdown().await.unwrap_err();
  assert!(matches!(err, CoreError::Panic(ref message) if message.contains("drain-boom")), "unexpected error: {err:?}");
  assert!(disposed_after_panic.load(Ordering::SeqCst), "Phase 2 dispose must still run after drain panic");
  assert!(child_panic.is_disposed());

  // Timeout in Phase 1 drain still proceeds to Phase 2 disposal (deterministic paused virtual clock).
  tokio::time::pause();
  let root_to = Context::new();
  let disposed_after_timeout = Arc::new(AtomicBool::new(false));
  let dat = Arc::clone(&disposed_after_timeout);
  let child_to = root_to
    .use_component(Component::new(move |ctx: Context| {
      let _ = ctx.on_drain(|| async { std::future::pending::<Result<(), CoreError>>().await })?;
      let dat2 = Arc::clone(&dat);
      Ok(EffectOutput::sync(move || {
        dat2.store(true, Ordering::SeqCst);
        Ok(())
      }))
    }))
    .unwrap();
  child_to.await_active().await.unwrap();
  let to_err = root_to.shutdown_with_timeout(Some(std::time::Duration::from_millis(50))).await.unwrap_err();
  assert!(matches!(to_err, CoreError::Timeout { ref phase, .. } if phase == "drain"), "unexpected error: {to_err:?}");
  assert!(disposed_after_timeout.load(Ordering::SeqCst), "Phase 2 dispose must still run after drain timeout");
  assert!(child_to.is_disposed());
}

#[tokio::test]
async fn shutdown_cancellation_clears_draining_and_aggregates_errors() {
  use tokio::sync::Notify;

  // 1. Mid-drain cancellation resets is_draining() on root and undisposed children.
  let root = Context::new();
  let entered = Arc::new(Notify::new());
  let en = Arc::clone(&entered);
  let child = root
    .use_component(Component::new(move |ctx: Context| {
      let en2 = Arc::clone(&en);
      let _ = ctx.on_drain(move || async move {
        en2.notify_one();
        std::future::pending::<Result<(), CoreError>>().await
      })?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  child.await_active().await.unwrap();

  {
    let mut fut = Box::pin(root.shutdown_with_timeout(None));
    tokio::select! {
      biased;
      _ = &mut fut => panic!("shutdown completed unexpectedly while drain was pending"),
      _ = entered.notified() => {
        assert!(root.fiber().is_draining(), "root must be draining while mid-drain");
        assert!(child.is_draining(), "child must be draining while mid-drain");
      }
    }
    // Dropping fut cancels shutdown mid-drain; DrainGuard must reset draining flags.
  }
  assert!(!root.fiber().is_draining(), "cancelled shutdown must clear root draining flag");
  assert!(!child.is_draining(), "cancelled shutdown must clear undisposed child draining flag");
  assert!(!child.is_disposed());
  root.shutdown().await.unwrap();
  assert!(!root.fiber().is_draining());
  assert!(child.is_disposed());

  // 2. Multiple drain failures return CoreError::Aggregate with all messages (flattening nested Aggregate).
  let root_agg = Context::new();
  let _ = root_agg.on_drain_sync(|| Err(CoreError::Aggregate(cordis_core::AggregateError::new("drain", vec!["root-drain-a".into(), "root-drain-b".into()])))).unwrap();
  let child_agg = root_agg
    .use_component(Component::new(|ctx: Context| {
      let _ = ctx.on_drain_sync(|| Err(CoreError::custom("child-drain-fail")))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  child_agg.await_active().await.unwrap();

  let err = root_agg.shutdown().await.unwrap_err();
  match err {
    CoreError::Aggregate(agg) => {
      assert_eq!(agg.event, "shutdown");
      assert!(agg.errors.iter().any(|m| m.contains("child-drain-fail")), "missing child drain error: {:?}", agg.errors);
      assert!(agg.errors.iter().any(|m| m.contains("root-drain-a")), "missing flattened root-drain-a: {:?}", agg.errors);
      assert!(agg.errors.iter().any(|m| m.contains("root-drain-b")), "missing flattened root-drain-b: {:?}", agg.errors);
    }
    other => panic!("expected CoreError::Aggregate, got {other:?}"),
  }
  assert!(!root_agg.fiber().is_draining());

  // 3. Single drain failure preserves its exact CoreError variant.
  let root_single_drain = Context::new();
  let _ = root_single_drain.on_drain_sync(|| Err(CoreError::NotProvided("single-drain".into()))).unwrap();
  let single_drain_err = root_single_drain.shutdown().await.unwrap_err();
  assert_eq!(single_drain_err, CoreError::NotProvided("single-drain".into()));
}

#[tokio::test]
async fn scope_store_dispose_sync_rollback_stale_child_drop_does_not_unlink_live_child() {
  struct RollbackTrigger;
  impl Service for RollbackTrigger {
    const NAME: &'static str = "ci/ss-stale-key-rollback-trigger";
    type Metadata = ();
  }
  struct TrackedChild;
  impl Service for TrackedChild {
    const NAME: &'static str = "ci/ss-stale-key-tracked-child";
    type Metadata = ();
  }

  let root = Context::new();
  let tracked_disposed = Arc::new(AtomicUsize::new(0));

  let _p_rb = root
    .provide_scoped::<RollbackTrigger, _>(|exec_ctx| {
      exec_ctx.on_dispose(|| Err(CoreError::AsyncDisposalRequired))?;
      Ok(Arc::new(RollbackTrigger))
    })
    .unwrap();

  let tr_cnt = Arc::clone(&tracked_disposed);
  let _p_tr = root
    .provide_scoped::<TrackedChild, _>(move |exec_ctx| {
      let c = Arc::clone(&tr_cnt);
      exec_ctx.on_dispose(move || {
        c.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })?;
      Ok(Arc::new(TrackedChild))
    })
    .unwrap();

  // Case 1: Child-level rollback after disposing a sibling synchronously, then attaching a new
  // child and dropping the previously disposed child. Both the restored child and the newly
  // attached child must remain linked to `parent` and be disposed when `parent` disposes.
  {
    let parent = root.with_child_scope();
    let child_a = parent.with_child_scope();
    let child_b = parent.with_child_scope();
    let _ = child_a.service::<RollbackTrigger>().unwrap();
    let _ = child_b.service::<TrackedChild>().unwrap();

    // LIFO child disposal: `child_b` disposes synchronously, then `child_a` triggers rollback.
    assert!(matches!(parent.dispose_scope_sync(), Err(CoreError::AsyncDisposalRequired)));
    assert!(child_b.is_scope_disposed(), "child_b must be disposed synchronously");
    assert!(!child_a.is_scope_disposed(), "child_a must remain live after rollback");
    assert!(!parent.is_scope_disposed(), "parent must roll back to open");
    assert_eq!(tracked_disposed.load(Ordering::SeqCst), 1);

    // Attach a live disposer on restored `child_a` and attach a new live child `child_c`
    // (which would reuse slot 1 gen 0 if drain reset Chain generations).
    let _ = child_a.service::<TrackedChild>().unwrap();
    let child_c = parent.with_child_scope();
    let _ = child_c.service::<TrackedChild>().unwrap();

    // Dropping the previously disposed `child_b` must NOT unlink `child_a` or `child_c`.
    drop(child_b);

    parent.dispose_scope().await.unwrap();
    assert!(parent.is_scope_disposed());
    assert!(child_a.is_scope_disposed(), "restored child_a must be disposed with parent");
    assert!(child_c.is_scope_disposed(), "newly attached child_c must be disposed with parent");
    assert_eq!(tracked_disposed.load(Ordering::SeqCst), 3);
  }

  // Case 2: Parent-item rollback in `finish_dispose_sync` after all children were disposed
  // synchronously. Attaching a new child reuses index 0; dropping the old disposed child
  // (previously at index 0) must NOT unlink the new live child.
  {
    let parent = root.with_child_scope();
    let _ = parent.service::<RollbackTrigger>().unwrap();
    let child_0 = parent.with_child_scope();
    let _ = child_0.service::<TrackedChild>().unwrap();

    assert!(matches!(parent.dispose_scope_sync(), Err(CoreError::AsyncDisposalRequired)));
    assert!(child_0.is_scope_disposed(), "child_0 must be disposed synchronously");
    assert!(!parent.is_scope_disposed(), "parent must roll back to open");
    assert_eq!(tracked_disposed.load(Ordering::SeqCst), 4);

    let child_new = parent.with_child_scope();
    let _ = child_new.service::<TrackedChild>().unwrap();

    // Dropping `child_0` must NOT unlink `child_new` from slot 0.
    drop(child_0);

    parent.dispose_scope().await.unwrap();
    assert!(parent.is_scope_disposed());
    assert!(child_new.is_scope_disposed(), "child_new must remain attached and dispose with parent");
    assert_eq!(tracked_disposed.load(Ordering::SeqCst), 5);
  }

  // Case 3: Repeated rollbacks with multiple disposed children dropped after new children attach.
  {
    let parent = root.with_child_scope();
    let mut disposed_children = Vec::new();
    let anchor = parent.with_child_scope();
    let _ = anchor.service::<RollbackTrigger>().unwrap();

    let first_sync = parent.with_child_scope();
    let _ = first_sync.service::<TrackedChild>().unwrap();
    assert!(matches!(parent.dispose_scope_sync(), Err(CoreError::AsyncDisposalRequired)));
    assert!(first_sync.is_scope_disposed());
    disposed_children.push(first_sync);

    let _ = anchor.service::<TrackedChild>().unwrap();
    let second_live = parent.with_child_scope();
    let _ = second_live.service::<TrackedChild>().unwrap();
    let third_live = parent.with_child_scope();
    let _ = third_live.service::<TrackedChild>().unwrap();

    // Drop previously disposed child after multiple new children are attached.
    drop(disposed_children);

    parent.dispose_scope().await.unwrap();
    assert!(anchor.is_scope_disposed());
    assert!(second_live.is_scope_disposed(), "second_live must be disposed with parent");
    assert!(third_live.is_scope_disposed(), "third_live must be disposed with parent");
    assert_eq!(tracked_disposed.load(Ordering::SeqCst), 9);
  }
}
