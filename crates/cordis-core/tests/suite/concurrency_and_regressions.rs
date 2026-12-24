use crate::common::noop_component;
use crate::{define_event, define_service};
use cordis_core::{Component, Context, CoreError, Disposable, EffectOutput, EventKey, EventOptions, Fiber, FiberOptions, FiberSnapshot, FiberState, Inject, RealmId, Service, SyncMode};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

define_event!(OrderEvent, "regression/order", SyncMode, usize);
define_event!(BailOrderEvent, "regression/bail_order", SyncMode, usize, Option<usize>);

define_event!(SharedTopicVoid, "regression/shared-typed-topic", SyncMode, u32);
define_event!(SharedTopicOpt, "regression/shared-typed-topic", SyncMode, u32, Option<u32>);
define_event!(SharedTopicStr, "regression/shared-typed-topic", SyncMode, String);
define_event!(TopicAlpha, "regression/multi-topic/alpha", SyncMode, u32);
define_event!(TopicBeta, "regression/multi-topic/beta", SyncMode, u32);
define_event!(TopicGamma, "regression/multi-topic/gamma", SyncMode, u32);

define_service!(SharedSvc(usize), "shared_svc");
define_service!(AlphaService(u32), "perf_alpha");
define_service!(BetaService(u32), "perf_beta");
define_service!(MismatchService, "perf_mismatch");
define_service!(AuxThresholdSvc(u32), "aux-threshold-svc");
define_service!(LateParentSvc(&'static str), "late-parent-svc");
define_service!(RootKeepAliveSvc(u32), "root-keep-alive-svc");

struct GuardedService(u32);
impl Service for GuardedService {
  const NAME: &'static str = "perf_guarded";
  type Metadata = ();
  fn check(&self, dependent_ctx: &Context) -> bool {
    dependent_ctx.meta::<bool>("allow").is_some_and(|flag| *flag)
  }
}

struct CheckReadsFiberSvc {
  checks: AtomicUsize,
}
impl Service for CheckReadsFiberSvc {
  const NAME: &'static str = "check-reads-fiber-svc";
  type Metadata = ();
  fn check(&self, dependent_ctx: &Context) -> bool {
    self.checks.fetch_add(1, Ordering::SeqCst);
    let fiber = dependent_ctx.fiber();
    let level = fiber.config().downcast::<u32>().map(|v| *v).unwrap_or(0);
    let has_inject = fiber.inject().contains(Self::NAME);
    let min_level = dependent_ctx.get_service::<AuxThresholdSvc>().map_or(u32::MAX, |s| s.0);
    has_inject && level >= min_level
  }
}

struct GateSvc {
  allow: bool,
  tag: &'static str,
}
impl Service for GateSvc {
  const NAME: &'static str = "gate-replace-svc";
  type Metadata = ();
  fn check(&self, _dependent_ctx: &Context) -> bool {
    self.allow
  }
}

struct AltGateSvc {
  allow: bool,
  code: u32,
}
impl Service for AltGateSvc {
  const NAME: &'static str = GateSvc::NAME;
  type Metadata = ();
  fn check(&self, _dependent_ctx: &Context) -> bool {
    self.allow
  }
}

// ============================================================================
// Concurrency, event ordering, and admission indexing
// ============================================================================

#[test]
fn strict_prepend_and_append_order_across_interleaved_updates() {
  let root = Context::new();
  let log = Arc::new(Mutex::new(Vec::<String>::new()));

  let register = |label: &str, prepend: bool| {
    let (log, label) = (Arc::clone(&log), label.to_owned());
    root
      .on::<OrderEvent, _>(
        move |_| {
          log.lock().unwrap().push(label.clone());
          Ok(())
        },
        EventOptions { prepend, global: false },
      )
      .unwrap()
  };

  let mut disposables: Vec<(&str, Disposable)> =
    vec![("a1", register("a1", false)), ("p1", register("p1", true)), ("a2", register("a2", false)), ("p2", register("p2", true)), ("a3", register("a3", false)), ("p3", register("p3", true))];

  root.emit::<OrderEvent>(&1).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["p3", "p2", "p1", "a1", "a2", "a3"]);

  log.lock().unwrap().clear();
  disposables.retain(|(name, d)| {
    if *name == "p2" || *name == "a2" {
      d.dispose_sync().unwrap();
      false
    } else {
      true
    }
  });
  disposables.push(("p4", register("p4", true)));
  disposables.push(("a4", register("a4", false)));

  root.emit::<OrderEvent>(&2).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["p4", "p3", "p1", "a1", "a3", "a4"]);

  let bail_hits = Arc::new(Mutex::new(Vec::new()));
  let (bh1, bh2) = (Arc::clone(&bail_hits), Arc::clone(&bail_hits));
  let _b1 = root
    .events()
    .on::<BailOrderEvent, _>(
      move |_| {
        bh1.lock().unwrap().push("append");
        Ok(Some(1))
      },
      EventOptions::default(),
    )
    .unwrap();
  let _b2 = root
    .events()
    .on::<BailOrderEvent, _>(
      move |_| {
        bh2.lock().unwrap().push("prepend");
        Ok(Some(2))
      },
      EventOptions::prepend(),
    )
    .unwrap();
  assert_eq!(root.events().bail::<BailOrderEvent, _>(&0).unwrap(), Some(2));
  assert_eq!(*bail_hits.lock().unwrap(), vec!["prepend"]);

  for (_, d) in disposables {
    d.dispose_sync().unwrap();
  }
  assert_eq!(root.events().listener_count(OrderEvent::NAME), 0);
  assert!(!root.events().has_hooks(OrderEvent::NAME));
}

#[test]
fn reentrant_unregister_and_register_during_emit() {
  let root = Context::new();
  let called = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let self_handle: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let next_handle: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let late_handle: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));

  let (root_for_a, called_a, self_a, next_a, late_a) = (root.clone(), Arc::clone(&called), Arc::clone(&self_handle), Arc::clone(&next_handle), Arc::clone(&late_handle));
  let d_a = root
    .on::<OrderEvent, _>(
      move |_| {
        called_a.lock().unwrap().push("a");
        if let Some(d) = self_a.lock().unwrap().take() {
          d.dispose_sync()?;
        }
        if let Some(d) = next_a.lock().unwrap().take() {
          d.dispose_sync()?;
        }
        let called_c = Arc::clone(&called_a);
        let d_c = root_for_a.on::<OrderEvent, _>(
          move |_| {
            called_c.lock().unwrap().push("c");
            Ok(())
          },
          EventOptions::default(),
        )?;
        *late_a.lock().unwrap() = Some(d_c);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  *self_handle.lock().unwrap() = Some(d_a);

  let (called_b, called_d) = (Arc::clone(&called), Arc::clone(&called));
  let d_b = root
    .on::<OrderEvent, _>(
      move |_| {
        called_b.lock().unwrap().push("b");
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  *next_handle.lock().unwrap() = Some(d_b);

  let _d_d = root
    .on::<OrderEvent, _>(
      move |_| {
        called_d.lock().unwrap().push("d");
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  root.emit::<OrderEvent>(&1).unwrap();
  assert_eq!(*called.lock().unwrap(), vec!["a", "d"]);

  called.lock().unwrap().clear();
  root.emit::<OrderEvent>(&2).unwrap();
  assert_eq!(*called.lock().unwrap(), vec!["d", "c"]);

  if let Some(d) = late_handle.lock().unwrap().take() {
    d.dispose_sync().unwrap();
  }
}

#[tokio::test]
async fn duplicate_dependent_fiber_suppression_and_multi_service_notify() {
  let root = Context::new();
  let svc_a = root.provide_named("svc_a", Arc::new(1usize)).unwrap();
  let svc_b = root.provide_named("svc_b", Arc::new(2usize)).unwrap();

  let exec_count = Arc::new(AtomicUsize::new(0));
  let ec = Arc::clone(&exec_count);
  let comp = Component::new(move |ctx| {
    assert_eq!(*ctx.service_named::<usize>("svc_a")? + *ctx.service_named::<usize>("svc_b")?, 3);
    ec.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("multi_dep")
  .with_inject(Inject::from(["svc_a", "svc_b"]));

  let fibers: Vec<_> = (0..8).map(|_| root.use_component(comp.clone()).unwrap()).collect();
  root.flush().await;
  assert_eq!(exec_count.load(Ordering::SeqCst), 8);
  assert_eq!(root.components().get(&comp).unwrap().fibers().len(), 8);

  root.services().notify(&["svc_a", "svc_b"]);
  root.flush().await;
  assert_eq!(exec_count.load(Ordering::SeqCst), 8);

  svc_a.dispose().await.unwrap();
  svc_b.dispose().await.unwrap();
  root.flush().await;

  for fiber in fibers {
    fiber.dispose().await.unwrap();
  }
  assert!(root.components().get(&comp).is_none());
}

#[test]
fn concurrent_read_emit_and_service_resolution_safety() {
  let root = Context::new();
  let _svc_disp = root.provide(Arc::new(SharedSvc(1))).unwrap();
  let comp = noop_component("reader_comp");
  let _fiber = root.use_component(comp.clone()).unwrap();

  let total_hits = Arc::new(AtomicUsize::new(0));
  let base_disposables: Vec<_> = (0..8)
    .map(|_| {
      let hits = Arc::clone(&total_hits);
      root
        .on::<OrderEvent, _>(
          move |_| {
            hits.fetch_add(1, Ordering::Relaxed);
            Ok(())
          },
          EventOptions::default(),
        )
        .unwrap()
    })
    .collect();

  let barrier = Arc::new(Barrier::new(5));
  let mut handles = Vec::new();
  for t in 0..4usize {
    let (ctx, comp, barrier) = (root.clone(), comp.clone(), Arc::clone(&barrier));
    handles.push(thread::spawn(move || {
      barrier.wait();
      for i in 0..500 {
        assert!(ctx.service::<SharedSvc>().unwrap().0 >= 1);
        assert!(ctx.components().has(&comp));
        assert!(!ctx.components().is_empty());
        ctx.emit::<OrderEvent>(&(t * 1000 + i)).unwrap();
      }
    }));
  }

  {
    let (ctx, barrier) = (root.clone(), Arc::clone(&barrier));
    handles.push(thread::spawn(move || {
      barrier.wait();
      for i in 0..100 {
        ctx.set_service(Arc::new(SharedSvc(i + 2))).unwrap();
        let d = ctx.on::<OrderEvent, _>(|_| Ok::<(), CoreError>(()), EventOptions::prepend()).unwrap();
        d.dispose_sync().unwrap();
      }
    }));
  }

  for h in handles {
    h.join().unwrap();
  }
  assert!(total_hits.load(Ordering::Relaxed) >= 4 * 500 * 8);
  for d in base_disposables {
    d.dispose_sync().unwrap();
  }
}

#[tokio::test]
async fn admission_snapshot_invalidates_across_provide_dispose_isolate_replace_and_update() {
  define_service!(Alpha(&'static str), "alpha");
  define_service!(Beta(&'static str), "beta");

  let root = Context::new();
  let alpha_provider = root
    .use_component(Component::new(|c| {
      let _ = c.provide(Arc::new(Alpha("a1")))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  let beta_provider = root
    .use_component(Component::new(|c| {
      let _ = c.provide(Arc::new(Beta("b1")))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  alpha_provider.await_active().await.unwrap();
  beta_provider.await_active().await.unwrap();

  let child_ctx_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let child_ctx_slot_cb = Arc::clone(&child_ctx_slot);
  let comp_v1 = Component::with_config::<usize, _>(move |ctx, _cfg| {
    let slot = Arc::clone(&child_ctx_slot_cb);
    let _child = ctx.use_component(Component::new(move |c| {
      *slot.lock().unwrap() = Some(c);
      Ok(EffectOutput::None)
    }))?;
    let _u = ctx.fiber().on_update(|_next, _restart| Box::pin(async { Ok(()) }))?;
    Ok(EffectOutput::None)
  })
  .with_name("parent_holder")
  .with_inject(["alpha"]);

  let parent_fiber = root.use_component_with(comp_v1.clone(), Arc::new(1usize), FiberOptions::default()).unwrap();
  parent_fiber.await_active().await.unwrap();
  root.flush().await;

  let child_ctx = child_ctx_slot.lock().unwrap().clone().unwrap();
  assert_eq!(child_ctx.service::<Alpha>().unwrap().0, "a1");
  assert!(matches!(child_ctx.service::<Beta>().unwrap_err(), CoreError::NotInjected(_)));

  parent_fiber.update(Arc::new(2usize)).await.unwrap();
  parent_fiber.await_active().await.unwrap();
  assert_eq!(child_ctx.service::<Alpha>().unwrap().0, "a1");

  let isolated_child = child_ctx.isolate::<Alpha>(None);
  assert!(matches!(isolated_child.service::<Alpha>().unwrap_err(), CoreError::NotInjected(_)));

  let iso_disp = isolated_child.provide(Arc::new(Alpha("iso"))).unwrap();
  assert_eq!(isolated_child.service::<Alpha>().unwrap().0, "iso");
  assert_eq!(child_ctx.service::<Alpha>().unwrap().0, "a1");
  iso_disp.dispose().await.unwrap();
  assert!(matches!(isolated_child.service::<Alpha>().unwrap_err(), CoreError::NotInjected(_)));

  let child_ctx_slot_v2: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let child_ctx_slot_v2_cb = Arc::clone(&child_ctx_slot_v2);
  let comp_v2 = Component::with_config::<usize, _>(move |ctx, _cfg| {
    let slot = Arc::clone(&child_ctx_slot_v2_cb);
    let _child = ctx.use_component(Component::new(move |c| {
      *slot.lock().unwrap() = Some(c);
      Ok(EffectOutput::None)
    }))?;
    Ok(EffectOutput::None)
  })
  .with_name("parent_holder")
  .with_inject(["beta"]);

  assert_eq!(root.components().replace(&comp_v1, comp_v2).len(), 1);
  parent_fiber.await_active().await.unwrap();
  root.flush().await;

  let child_ctx_v2 = child_ctx_slot_v2.lock().unwrap().clone().unwrap();
  assert_eq!(child_ctx_v2.service::<Beta>().unwrap().0, "b1");
  assert!(matches!(child_ctx_v2.service::<Alpha>().unwrap_err(), CoreError::NotInjected(_)));

  beta_provider.dispose().await.unwrap();
  root.flush().await;
  assert!(matches!(parent_fiber.ctx().service::<Beta>().unwrap_err(), CoreError::InactiveContext(_)));

  let beta_provider_2 = root
    .use_component(Component::new(|c| {
      let _ = c.provide(Arc::new(Beta("b2")))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  beta_provider_2.await_active().await.unwrap();
  parent_fiber.await_active().await.unwrap();
  root.flush().await;
  assert_eq!(parent_fiber.ctx().service::<Beta>().unwrap().0, "b2");

  let wrong_disp = root.provide_named("wrong_type", Arc::new(42u32)).unwrap();
  let mismatch_fiber = root
    .inject(["wrong_type"], |ctx| {
      assert!(matches!(ctx.service_named::<String>("wrong_type").unwrap_err(), CoreError::TypeMismatch { .. }));
      Ok(EffectOutput::None)
    })
    .unwrap();
  mismatch_fiber.await_active().await.unwrap();

  wrong_disp.dispose().await.unwrap();
  beta_provider_2.dispose().await.unwrap();
  alpha_provider.dispose().await.unwrap();
  parent_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn deep_fiber_tree_context_tables_and_multithreaded_reads() {
  let root = Context::new();
  let _svc = root.provide(Arc::new(SharedSvc(77))).unwrap();

  let mut current_ctx = root.clone();
  for i in 0..128usize {
    current_ctx = current_ctx.extend_with(format!("k{i}"), i).isolate_named(format!("other_svc_{i}"), None);
  }
  assert_eq!(*current_ctx.meta::<usize>("k0").unwrap(), 0);
  assert_eq!(*current_ctx.meta::<usize>("k127").unwrap(), 127);

  let top_fiber = current_ctx.inject([SharedSvc::NAME], |_| Ok(EffectOutput::None)).unwrap();
  top_fiber.await_active().await.unwrap();

  let mut leaf_ctx = top_fiber.ctx();
  for _ in 0..64 {
    let next = leaf_ctx.use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
    next.await_active().await.unwrap();
    leaf_ctx = next.ctx();
  }

  let barrier = Arc::new(Barrier::new(8));
  let handles: Vec<_> = (0..8)
    .map(|_| {
      let (ctx, b) = (leaf_ctx.clone(), Arc::clone(&barrier));
      thread::spawn(move || {
        b.wait();
        for _ in 0..2_000 {
          assert_eq!(ctx.service::<SharedSvc>().unwrap().0, 77);
          assert_eq!(*ctx.meta::<usize>("k0").unwrap(), 0);
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }

  root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn context_spawn_drives_background_tasks_while_fiber_dispose_stays_lazy() {
  let root = Context::new();
  let ran = Arc::new(AtomicBool::new(false));
  let ran_cb = Arc::clone(&ran);
  root.spawn(Box::pin(async move {
    ran_cb.store(true, Ordering::SeqCst);
  }));
  assert!(!ran.load(Ordering::SeqCst));
  root.tick().await;
  assert!(ran.load(Ordering::SeqCst));

  let disposed = Arc::new(AtomicBool::new(false));
  let disposed_cb = Arc::clone(&disposed);
  let fiber = root
    .use_component(Component::new(move |_| {
      let d = Arc::clone(&disposed_cb);
      Ok(EffectOutput::sync(move || {
        d.store(true, Ordering::SeqCst);
        Ok(())
      }))
    }))
    .unwrap();
  fiber.await_active().await.unwrap();

  let dispose_fut = fiber.dispose();
  root.flush().await;
  assert!(!disposed.load(Ordering::SeqCst), "Fiber::dispose must stay lazy until polled");
  dispose_fut.await.unwrap();
  assert!(disposed.load(Ordering::SeqCst));
}

#[tokio::test]
async fn lazy_admission_scales_with_hundreds_of_child_fibers_and_preserves_isolation() {
  let root = Context::new();
  let non_isolated_contexts: Vec<_> = (0..200).map(|i| root.extend().use_component(noop_component(&format!("child-{i}"))).unwrap().ctx()).collect();

  let iso_with_provider = root.isolate_named(SharedSvc::NAME, None);
  let iso_with_provider_children: Vec<_> = (0..25).map(|i| iso_with_provider.use_component(noop_component(&format!("iso-a-{i}"))).unwrap().ctx()).collect();

  let iso_empty = root.isolate_named(SharedSvc::NAME, None);
  let iso_empty_children: Vec<_> = (0..25).map(|i| iso_empty.use_component(noop_component(&format!("iso-b-{i}"))).unwrap().ctx()).collect();

  root.flush().await;
  assert!(matches!(root.service::<SharedSvc>().unwrap_err(), CoreError::NotProvided(_)));
  assert!(non_isolated_contexts[0].service::<SharedSvc>().is_err());
  assert!(iso_with_provider_children[0].service::<SharedSvc>().is_err());

  let root_disp = root.provide(Arc::new(SharedSvc(1))).unwrap();
  let _iso_disp = iso_with_provider.provide(Arc::new(SharedSvc(99))).unwrap();

  for ctx in &non_isolated_contexts {
    assert_eq!(ctx.service::<SharedSvc>().unwrap().0, 1);
    assert_eq!(ctx.service_named::<SharedSvc>(SharedSvc::NAME).unwrap().0, 1);
  }
  for ctx in &iso_with_provider_children {
    assert_eq!(ctx.service::<SharedSvc>().unwrap().0, 99);
    assert_eq!(ctx.service_named::<SharedSvc>(SharedSvc::NAME).unwrap().0, 99);
  }
  for ctx in &iso_empty_children {
    assert!(matches!(ctx.service::<SharedSvc>().unwrap_err(), CoreError::NotInjected(_)));
    assert!(matches!(ctx.service_named::<SharedSvc>(SharedSvc::NAME).unwrap_err(), CoreError::NotInjected(_)));
  }

  root_disp.dispose().await.unwrap();
  assert!(matches!(root.service::<SharedSvc>().unwrap_err(), CoreError::NotProvided(_)));
  for ctx in &non_isolated_contexts {
    assert!(ctx.service::<SharedSvc>().is_err());
    assert!(ctx.service_named::<SharedSvc>(SharedSvc::NAME).is_err());
  }
  assert_eq!(iso_with_provider_children[0].service::<SharedSvc>().unwrap().0, 99);

  let _root_disp2 = root.provide(Arc::new(SharedSvc(2))).unwrap();
  for ctx in &non_isolated_contexts {
    assert_eq!(ctx.service::<SharedSvc>().unwrap().0, 2);
  }
}

// ============================================================================
// Incremental provider/subscriber indexes and isolated root fast paths
// ============================================================================

#[tokio::test]
async fn deep_linear_chain_mount_cycle_detection_replace_and_live_provide() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();

  let chain_len = 200usize;
  let mut active_fibers = Vec::with_capacity(chain_len);
  for i in 0..chain_len {
    let prov = format!("chain_{i}");
    let mut comp = Component::new({
      let prov = prov.clone();
      move |ctx| {
        ctx.provide_named(prov.clone(), Arc::new(i))?;
        Ok(EffectOutput::None)
      }
    })
    .with_name(format!("Chain{i}"))
    .with_provide([prov]);
    if i > 0 {
      comp = comp.with_inject(vec![format!("chain_{}", i - 1)]);
    }
    active_fibers.push(root.use_component(comp).unwrap());
  }
  root.flush().await;
  for (i, f) in active_fibers.iter().enumerate() {
    assert_eq!(f.state(), FiberState::Active, "Chain{i} should be Active");
  }

  let depth = 80usize;
  let mut pending_comps = Vec::with_capacity(depth);
  let mut pending_fibers = Vec::with_capacity(depth);
  for i in 0..depth {
    let dep = if i == 0 { "loop_end".to_owned() } else { format!("p_{}", i - 1) };
    let comp = noop_component(&format!("P{i}")).with_inject(vec![dep]).with_provide([format!("p_{i}")]);
    let fiber = root.use_component(comp.clone()).unwrap();
    pending_comps.push(comp);
    pending_fibers.push(fiber);
  }

  let closer = noop_component("PClose").with_inject(vec![format!("p_{}", depth - 1)]).with_provide(["loop_end"]);
  let err = root.use_component(closer).expect_err("expected deep cycle rejection");
  let mut expected = vec!["PClose".to_owned()];
  for i in (0..depth).rev() {
    expected.push(format!("P{i}"));
  }
  expected.push("PClose".to_owned());
  assert!(matches!(err, CoreError::CircularDependency { ref cycle, .. } if *cycle == expected), "got: {err:?}");

  let bad_last = noop_component("P79Bad").with_inject(vec![format!("p_{}", depth - 2)]).with_provide(["loop_end"]);
  let rep_err = root.components().try_replace(&pending_comps[depth - 1], bad_last).expect_err("expected try_replace cycle rejection");
  match rep_err {
    CoreError::CircularDependency { ref cycle, .. } => {
      assert_eq!(cycle.first().map(String::as_str), Some("P79Bad"));
      assert_eq!(cycle.last().map(String::as_str), Some("P79Bad"));
      assert_eq!(cycle.len(), depth + 1);
    }
    other => panic!("expected CircularDependency, got {other:?}"),
  }

  let fb = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("live_b", Arc::new(1u32))?;
        Ok(EffectOutput::None)
      })
      .with_name("LiveB"),
    )
    .unwrap();
  fb.await_active().await.unwrap();

  let f_live_self = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("live_b", Arc::new(2u32))?;
        Ok(EffectOutput::None)
      })
      .with_name("LiveSelf")
      .with_inject(["live_b"]),
    )
    .unwrap();
  let live_err = f_live_self.await_active().await.unwrap_err();
  assert!(matches!(live_err, CoreError::CircularDependency { ref cycle, .. } if *cycle == vec!["LiveSelf".to_owned(), "LiveSelf".to_owned()]), "got: {live_err:?}");

  f_live_self.dispose().await.unwrap();
  fb.dispose().await.unwrap();
  for f in pending_fibers.into_iter().rev() {
    f.dispose().await.unwrap();
  }
  for f in active_fibers.into_iter().rev() {
    f.dispose().await.unwrap();
  }
  root.flush().await;
  assert_eq!(root.components().provider_bucket_count(), 0);
  assert_eq!(root.components().subscriber_bucket_count(), 0);
}

#[tokio::test]
async fn independent_mounts_and_lifo_teardown_after_mid_removals() {
  let root = Context::new();
  let fibers: Vec<_> = (0..500).map(|i| root.use_component(noop_component(&format!("Indep{i}"))).unwrap()).collect();
  root.flush().await;
  assert!(fibers.iter().all(|f| f.state() == FiberState::Active));
  assert_eq!(root.components().provider_bucket_count(), 0);
  assert_eq!(root.components().subscriber_bucket_count(), 0);

  let order = Arc::new(Mutex::new(Vec::<usize>::new()));
  let order_c = Arc::clone(&order);
  let f = root
    .use_component(
      Component::new(move |ctx| {
        let mut disps = Vec::new();
        for i in 0..6 {
          let log = Arc::clone(&order_c);
          disps.push(ctx.effect(
            move || {
              Ok(EffectOutput::sync(move || {
                log.lock().unwrap().push(i);
                Ok(())
              }))
            },
            None,
          )?);
        }
        disps[1].dispose_sync().unwrap();
        disps[4].dispose_sync().unwrap();
        Ok(EffectOutput::None)
      })
      .with_name("LifoCheck"),
    )
    .unwrap();
  f.await_active().await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec![1, 4]);

  order.lock().unwrap().clear();
  f.dispose().await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec![5, 3, 2, 0]);
}

#[tokio::test]
async fn isolated_root_service_get_and_optional_fast_paths() {
  let root = Context::new();
  let _d_alpha = root.provide(Arc::new(AlphaService(1))).unwrap();
  let _d_beta_root = root.provide(Arc::new(BetaService(10))).unwrap();
  let iso = root.isolate::<BetaService>(None);

  assert_eq!(iso.service::<AlphaService>().unwrap().0, 1);
  assert_eq!(iso.get_service::<AlphaService>().unwrap().0, 1);

  assert!(matches!(iso.service::<BetaService>().unwrap_err(), CoreError::NotProvided(_)));
  assert!(iso.get_service::<BetaService>().is_none());

  let _d_beta_iso = iso.provide(Arc::new(BetaService(20))).unwrap();
  assert_eq!(iso.service::<BetaService>().unwrap().0, 20);
  assert_eq!(iso.get_service::<BetaService>().unwrap().0, 20);
  assert_eq!(root.service::<BetaService>().unwrap().0, 10);

  let _d_guarded_root = root.provide(Arc::new(GuardedService(100))).unwrap();
  let iso_g = root.isolate::<BetaService>(None);
  assert!(matches!(iso_g.service::<GuardedService>().unwrap_err(), CoreError::NotProvided(_)));
  assert!(iso_g.get_service::<GuardedService>().is_none());

  let iso_g_allowed = iso_g.extend_with("allow", true);
  assert_eq!(iso_g_allowed.service::<GuardedService>().unwrap().0, 100);
  assert_eq!(iso_g_allowed.get_service::<GuardedService>().unwrap().0, 100);

  let iso_self_g = root.isolate::<GuardedService>(None);
  let _d_guarded_iso = iso_self_g.provide(Arc::new(GuardedService(200))).unwrap();
  assert!(matches!(iso_self_g.service::<GuardedService>().unwrap_err(), CoreError::NotProvided(_)));
  assert!(iso_self_g.get_service::<GuardedService>().is_none());
  let iso_self_g_allowed = iso_self_g.extend_with("allow", true);
  assert_eq!(iso_self_g_allowed.service::<GuardedService>().unwrap().0, 200);
  assert_eq!(iso_self_g_allowed.get_service::<GuardedService>().unwrap().0, 200);

  let _d_mm_root = root.provide_named(MismatchService::NAME, Arc::new(42u32)).unwrap();
  assert!(matches!(iso.service::<MismatchService>().unwrap_err(), CoreError::TypeMismatch { .. }));
  assert!(iso.get_service::<MismatchService>().is_none());

  let iso_mm = root.isolate::<MismatchService>(None);
  let _d_mm_iso = iso_mm.provide_named(MismatchService::NAME, Arc::new(99u32)).unwrap();
  assert!(matches!(iso_mm.service::<MismatchService>().unwrap_err(), CoreError::TypeMismatch { .. }));
  assert!(iso_mm.get_service::<MismatchService>().is_none());

  let handles: Vec<_> = (0..4)
    .map(|_| {
      let iso = iso.clone();
      thread::spawn(move || {
        for _ in 0..500 {
          assert_eq!(iso.service::<AlphaService>().unwrap().0, 1);
          assert_eq!(iso.service::<BetaService>().unwrap().0, 20);
          assert_eq!(iso.get_service::<AlphaService>().unwrap().0, 1);
          assert_eq!(iso.get_service::<BetaService>().unwrap().0, 20);
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
}

#[tokio::test]
async fn deferred_provision_realm_filtering_replace_and_cleanup() {
  let root = Context::new();
  let (f1_runs, f2_runs) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));

  let r1 = Arc::clone(&f1_runs);
  let comp1 = Component::new(move |_| {
    r1.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("DeferredF1")
  .with_inject(["deferred_svc"]);
  let f1 = root.use_component(comp1.clone()).unwrap();
  root.flush().await;

  assert_eq!(root.realm_of("deferred_svc"), Some(RealmId::SHARED));
  assert_eq!(f1.state(), FiberState::Pending);
  assert_eq!(root.components().subscriber_bucket_count(), 1);

  let iso = root.isolate_named("deferred_svc", None);
  let r2 = Arc::clone(&f2_runs);
  let f2 = iso
    .use_component(
      Component::new(move |_| {
        r2.fetch_add(1, Ordering::SeqCst);
        Ok(EffectOutput::None)
      })
      .with_name("DeferredF2")
      .with_inject(["deferred_svc"]),
    )
    .unwrap();
  root.flush().await;
  assert_eq!(f2.state(), FiberState::Pending);

  let _d_root = root.provide_named("deferred_svc", Arc::new(1u32)).unwrap();
  root.flush().await;
  assert_eq!(f1.state(), FiberState::Active);
  assert_eq!(f1_runs.load(Ordering::SeqCst), 1);
  assert_eq!(f2.state(), FiberState::Pending);
  assert_eq!(f2_runs.load(Ordering::SeqCst), 0);

  let _d_iso = iso.provide_named("deferred_svc", Arc::new(2u32)).unwrap();
  root.flush().await;
  assert_eq!(f2.state(), FiberState::Active);
  assert_eq!(f2_runs.load(Ordering::SeqCst), 1);
  assert_eq!(f1_runs.load(Ordering::SeqCst), 1);

  let f1_new_runs = Arc::new(AtomicUsize::new(0));
  let rn = Arc::clone(&f1_new_runs);
  let comp1_v2 = Component::new(move |_| {
    rn.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("DeferredF1V2")
  .with_inject(["new_dep"]);
  root.components().try_replace(&comp1, comp1_v2).unwrap();
  root.flush().await;
  assert_eq!(f1.state(), FiberState::Pending);
  assert_eq!(root.components().subscriber_bucket_count(), 2);

  root.services().notify(&["deferred_svc"]);
  root.flush().await;
  assert_eq!(f1.state(), FiberState::Pending);
  assert_eq!(f1_new_runs.load(Ordering::SeqCst), 0);

  let _d_new = root.provide_named("new_dep", Arc::new(3u32)).unwrap();
  root.flush().await;
  assert_eq!(f1.state(), FiberState::Active);
  assert_eq!(f1_new_runs.load(Ordering::SeqCst), 1);

  f1.dispose().await.unwrap();
  f2.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(root.components().subscriber_bucket_count(), 0);
}

#[tokio::test]
async fn unrelated_notify_and_set_service_with_1000_mounted_fibers() {
  let root = Context::new();
  let wake_count = Arc::new(AtomicUsize::new(0));
  let fibers: Vec<_> = (0..1000)
    .map(|i| {
      let wc = Arc::clone(&wake_count);
      root
        .use_component(
          Component::new(move |_| {
            wc.fetch_add(1, Ordering::Relaxed);
            Ok(EffectOutput::None)
          })
          .with_name(format!("Sub{i}"))
          .with_inject(["s0", "s1", "s2", "s3"]),
        )
        .unwrap()
    })
    .collect();
  root.flush().await;
  assert_eq!(root.components().subscriber_bucket_count(), 4);

  let _d_unrel = root.provide(Arc::new(AlphaService(0))).unwrap();
  for i in 1..=1000u32 {
    root.services().notify(&[AlphaService::NAME]);
    root.set_service(Arc::new(AlphaService(i))).unwrap();
  }
  root.flush().await;
  assert_eq!(wake_count.load(Ordering::Relaxed), 0);

  for f in fibers {
    f.dispose().await.unwrap();
  }
  root.flush().await;
  assert_eq!(root.components().subscriber_bucket_count(), 0);
}

// ============================================================================
// Core bug regressions (check deadlock, late parent services, set_service, root update, mixed topics)
// ============================================================================

#[tokio::test]
async fn service_check_reading_fiber_state_does_not_deadlock_on_startup() {
  let root = Context::new();
  let _aux = root.provide(Arc::new(AuxThresholdSvc(5))).unwrap();
  let guarded = Arc::new(CheckReadsFiberSvc { checks: AtomicUsize::new(0) });
  let _guarded = root.provide(Arc::clone(&guarded)).unwrap();

  let observed = Arc::new(AtomicUsize::new(0));
  let observed_c = Arc::clone(&observed);
  let passing_comp = Component::with_config::<u32, _>(move |ctx, cfg| {
    assert!(ctx.service::<CheckReadsFiberSvc>()?.checks.load(Ordering::SeqCst) > 0);
    observed_c.store(*cfg as usize, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("PassingConsumer")
  .with_inject([CheckReadsFiberSvc::NAME]);

  let passing = root.use_component_with(passing_comp, Arc::new(10u32), Default::default()).unwrap();
  tokio::time::timeout(Duration::from_secs(2), passing.await_active()).await.expect("fiber startup must not deadlock when Service::check reads fiber state").unwrap();
  assert_eq!(observed.load(Ordering::SeqCst), 10);

  let gated_observed = Arc::new(AtomicUsize::new(0));
  let gated_c = Arc::clone(&gated_observed);
  let gated_comp = Component::with_config::<u32, _>(move |ctx, cfg| {
    let _svc = ctx.service::<CheckReadsFiberSvc>()?;
    gated_c.store(*cfg as usize, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("GatedConsumer")
  .with_inject([CheckReadsFiberSvc::NAME]);

  let gated = root.use_component_with(gated_comp, Arc::new(2u32), Default::default()).unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(2), gated.settle()).await.expect("pending settle must not deadlock when Service::check reads fiber state");
  assert_eq!(snap, FiberSnapshot::Pending { missing: vec![CheckReadsFiberSvc::NAME.to_owned()] });
  assert_eq!(gated_observed.load(Ordering::SeqCst), 0);

  tokio::time::timeout(Duration::from_secs(2), gated.update(Arc::new(7u32))).await.expect("update must not deadlock when Service::check reads fiber state").unwrap();
  root.services().notify(&[CheckReadsFiberSvc::NAME]);
  tokio::time::timeout(Duration::from_secs(2), gated.await_active()).await.expect("re-evaluation after notify must not deadlock").unwrap();
  assert_eq!(gated.state(), FiberState::Active);
  assert_eq!(gated_observed.load(Ordering::SeqCst), 7);
}

#[tokio::test]
async fn child_and_grandchild_fibers_see_non_root_parent_services_added_after_mounting() {
  let root = Context::new();
  let (child_slot, grandchild_slot, isolated_child_slot) = (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)));
  let (child_slot_c, grandchild_slot_c, isolated_slot_c) = (Arc::clone(&child_slot), Arc::clone(&grandchild_slot), Arc::clone(&isolated_child_slot));

  let parent = root
    .use_component(
      Component::new(move |parent_ctx| {
        let gc_slot = Arc::clone(&grandchild_slot_c);
        let child = parent_ctx.use_component(
          Component::new(move |child_ctx| {
            *gc_slot.lock().unwrap() = Some(child_ctx.use_component(noop_component("Grandchild"))?);
            Ok(EffectOutput::None)
          })
          .with_name("Child"),
        )?;
        *child_slot_c.lock().unwrap() = Some(child);
        *isolated_slot_c.lock().unwrap() = Some(parent_ctx.isolate::<LateParentSvc>(Some(RealmId::new())).use_component(noop_component("IsolatedChild"))?);
        Ok(EffectOutput::None)
      })
      .with_name("NonRootParent"),
    )
    .unwrap();

  parent.await_active().await.unwrap();
  let child = child_slot.lock().unwrap().clone().expect("child mounted");
  child.await_active().await.unwrap();
  let grandchild = grandchild_slot.lock().unwrap().clone().expect("grandchild mounted");
  grandchild.await_active().await.unwrap();
  let iso_child = isolated_child_slot.lock().unwrap().clone().expect("isolated child mounted");
  iso_child.await_active().await.unwrap();

  assert!(matches!(child.ctx().service::<LateParentSvc>().unwrap_err(), CoreError::NotInjected(_)));
  assert!(matches!(grandchild.ctx().service::<LateParentSvc>().unwrap_err(), CoreError::NotInjected(_)));

  let typed_disp = parent.ctx().provide(Arc::new(LateParentSvc("late-v1"))).unwrap();
  let named_disp = parent.ctx().provide_named("late-named-svc", Arc::new(42u32)).unwrap();

  assert_eq!(child.ctx().service::<LateParentSvc>().unwrap().0, "late-v1");
  assert_eq!(grandchild.ctx().service::<LateParentSvc>().unwrap().0, "late-v1");
  assert_eq!(*child.ctx().service_named::<u32>("late-named-svc").unwrap(), 42);
  assert_eq!(*grandchild.ctx().service_named::<u32>("late-named-svc").unwrap(), 42);
  assert!(matches!(iso_child.ctx().service::<LateParentSvc>().unwrap_err(), CoreError::NotInjected(_)));

  typed_disp.dispose().await.unwrap();
  named_disp.dispose().await.unwrap();
  assert!(matches!(child.ctx().service::<LateParentSvc>().unwrap_err(), CoreError::NotInjected(_)));
  assert!(matches!(grandchild.ctx().service::<LateParentSvc>().unwrap_err(), CoreError::NotInjected(_)));
}

#[tokio::test]
async fn service_set_updates_check_upgrades_named_slot_and_drops_replaced_arc() {
  let root = Context::new();

  let v1 = Arc::new(GateSvc { allow: false, tag: "v1" });
  let v1_weak = Arc::downgrade(&v1);
  let disp = root.provide(v1).unwrap();
  assert!(v1_weak.strong_count() > 0);
  assert!(root.get_service::<GateSvc>().is_none());

  let observed = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let observed_c = Arc::clone(&observed);
  let consumer = root
    .use_component(
      Component::new(move |ctx| {
        observed_c.lock().unwrap().push(ctx.service::<GateSvc>()?.tag);
        Ok(EffectOutput::None)
      })
      .with_name("GateConsumer")
      .with_inject([GateSvc::NAME]),
    )
    .unwrap();

  let snap = tokio::time::timeout(Duration::from_secs(2), consumer.settle()).await.unwrap();
  assert_eq!(snap, FiberSnapshot::Pending { missing: vec![GateSvc::NAME.to_owned()] });

  let v2 = Arc::new(GateSvc { allow: true, tag: "v2" });
  let v2_weak = Arc::downgrade(&v2);
  root.set_service(v2).unwrap();
  assert_eq!(v1_weak.strong_count(), 0, "replaced Arc<S> must be dropped immediately");
  assert_eq!(root.get_service::<GateSvc>().unwrap().tag, "v2");

  tokio::time::timeout(Duration::from_secs(2), consumer.await_active()).await.unwrap().unwrap();
  assert_eq!(*observed.lock().unwrap(), vec!["v2"]);

  root.set_service(Arc::new(GateSvc { allow: false, tag: "v3" })).unwrap();
  assert_eq!(v2_weak.strong_count(), 0, "v2 Arc<S> must be dropped immediately after second set");
  assert!(root.get_service::<GateSvc>().is_none());
  assert_eq!(tokio::time::timeout(Duration::from_secs(2), consumer.settle()).await.unwrap(), FiberSnapshot::Pending { missing: vec![GateSvc::NAME.to_owned()] });

  consumer.dispose().await.unwrap();
  disp.dispose().await.unwrap();

  let raw_initial = Arc::new(123u32);
  let raw_weak = Arc::downgrade(&raw_initial);
  let named_disp = root.provide_named(GateSvc::NAME, raw_initial).unwrap();
  assert_eq!(*root.get_named::<u32>(GateSvc::NAME).unwrap(), 123);

  let upgraded = Arc::new(GateSvc { allow: true, tag: "upgraded" });
  let upgraded_weak = Arc::downgrade(&upgraded);
  root.set_service(upgraded).unwrap();
  assert_eq!(raw_weak.strong_count(), 0, "replaced named Arc must drop immediately");
  assert_eq!(root.get_service::<GateSvc>().unwrap().tag, "upgraded");

  let alt = Arc::new(AltGateSvc { allow: true, code: 777 });
  let alt_weak = Arc::downgrade(&alt);
  root.set_service(alt).unwrap();
  assert_eq!(upgraded_weak.strong_count(), 0, "superseded typed Arc must drop immediately");
  assert!(root.get_service::<GateSvc>().is_none(), "superseded SlotId::Typed must be removed");
  assert_eq!(root.get_service::<AltGateSvc>().unwrap().code, 777);

  named_disp.dispose().await.unwrap();
  assert_eq!(alt_weak.strong_count(), 0);
  assert!(root.get_service::<AltGateSvc>().is_none());
  assert!(root.get_named::<AltGateSvc>(GateSvc::NAME).is_none());
}

#[tokio::test]
async fn root_fiber_update_completes_with_and_without_hooks_and_preserves_state() {
  let root = Context::new();
  let _svc_disp = root.provide(Arc::new(RootKeepAliveSvc(9))).unwrap();
  let effect_disposed = Arc::new(AtomicUsize::new(0));
  let effect_disposed_c = Arc::clone(&effect_disposed);
  let _eff = root
    .effect(
      move || {
        Ok(EffectOutput::sync(move || {
          effect_disposed_c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      },
      Some("root-keep-alive"),
    )
    .unwrap();

  let gen_before = root.fiber().generation();
  let scope_before = root.fiber().ctx().scope();

  tokio::time::timeout(Duration::from_secs(2), root.fiber().update(Arc::new(42u32))).await.expect("root update without hooks must not hang").unwrap();
  assert_eq!(root.fiber().state(), FiberState::Active);
  assert_eq!(*root.fiber().config().downcast::<u32>().unwrap(), 42);
  assert_eq!(root.fiber().generation(), gen_before);
  assert_eq!(root.fiber().ctx().scope(), scope_before);
  assert_eq!(root.fiber().ctx().fiber(), root.fiber());
  assert_eq!(root.get_service::<RootKeepAliveSvc>().unwrap().0, 9);
  assert_eq!(effect_disposed.load(Ordering::SeqCst), 0);

  let hook_seen = Arc::new(Mutex::new(Vec::<u32>::new()));
  let hook_seen_c = Arc::clone(&hook_seen);
  let _hook = root
    .fiber()
    .on_update(move |cfg, next| {
      let seen = Arc::clone(&hook_seen_c);
      Box::pin(async move {
        let val = *cfg.downcast::<u32>().expect("u32 config");
        seen.lock().unwrap().push(val);
        if val < 100 {
          Ok(())
        } else if val == 100 {
          next().await
        } else {
          Err(CoreError::custom("root update rejected"))
        }
      })
    })
    .unwrap();

  for expected in [50u32, 100u32] {
    tokio::time::timeout(Duration::from_secs(2), root.fiber().update(Arc::new(expected))).await.expect("root update must not hang").unwrap();
    assert_eq!(root.fiber().state(), FiberState::Active);
    assert_eq!(*root.fiber().config().downcast::<u32>().unwrap(), expected);
    assert_eq!(root.fiber().generation(), gen_before);
    assert_eq!(root.fiber().ctx().scope(), scope_before);
    assert_eq!(root.get_service::<RootKeepAliveSvc>().unwrap().0, 9);
    assert_eq!(effect_disposed.load(Ordering::SeqCst), 0);
  }

  let err = tokio::time::timeout(Duration::from_secs(2), root.fiber().update(Arc::new(200u32))).await.expect("rejected root update must not hang").unwrap_err();
  assert!(err.to_string().contains("root update rejected"), "got: {err}");
  assert_eq!(root.fiber().state(), FiberState::Active);
  assert_eq!(*root.fiber().config().downcast::<u32>().unwrap(), 100);
  assert_eq!(root.fiber().generation(), gen_before);
  assert_eq!(root.fiber().ctx().scope(), scope_before);
  assert_eq!(effect_disposed.load(Ordering::SeqCst), 0);
  assert_eq!(*hook_seen.lock().unwrap(), vec![50, 100, 200]);
}

#[test]
fn shared_name_distinct_typed_keys_cache_mixed_fallback_and_recover() {
  let root = Context::new();
  let (void_hits, opt_hits) = (Arc::new(Mutex::new(Vec::<u32>::new())), Arc::new(Mutex::new(Vec::<u32>::new())));

  let vh = Arc::clone(&void_hits);
  let d_void = root
    .on::<SharedTopicVoid, _>(
      move |v| {
        vh.lock().unwrap().push(*v);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let oh = Arc::clone(&opt_hits);
  let d_opt = root
    .on::<SharedTopicOpt, _>(
      move |v| {
        oh.lock().unwrap().push(*v);
        Ok(Some(*v * 2))
      },
      EventOptions::default(),
    )
    .unwrap();

  assert_eq!(root.listener_count_of::<SharedTopicVoid>(), 2);
  assert_eq!(root.listener_count_of::<SharedTopicOpt>(), 2);

  for i in 1..=20u32 {
    root.emit::<SharedTopicVoid>(&i).unwrap();
  }
  assert_eq!(void_hits.lock().unwrap().len(), 20);
  assert_eq!(opt_hits.lock().unwrap().len(), 20);

  let str_hits = Arc::new(AtomicUsize::new(0));
  let sh = Arc::clone(&str_hits);
  let d_str = root
    .on::<SharedTopicStr, _>(
      move |_| {
        sh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let agg = root.emit::<SharedTopicVoid>(&99).unwrap_err();
  assert_eq!(agg.errors.len(), 1);
  assert!(agg.errors[0].contains("type mismatch"), "got: {}", agg.errors[0]);
  assert_eq!(*void_hits.lock().unwrap().last().unwrap(), 99);
  assert_eq!(*opt_hits.lock().unwrap().last().unwrap(), 99);
  assert_eq!(str_hits.load(Ordering::SeqCst), 0);

  let agg_str = root.emit::<SharedTopicStr>(&"hello".to_owned()).unwrap_err();
  assert_eq!(agg_str.errors.len(), 2);
  assert_eq!(str_hits.load(Ordering::SeqCst), 1);

  d_str.dispose_sync().unwrap();
  d_opt.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<SharedTopicVoid>(), 1);
  root.emit::<SharedTopicVoid>(&123).unwrap();
  assert_eq!(*void_hits.lock().unwrap().last().unwrap(), 123);

  d_void.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<SharedTopicVoid>(), 0);
  assert_eq!(root.listener_count_of::<SharedTopicOpt>(), 0);
  assert_eq!(root.listener_count_of::<SharedTopicStr>(), 0);
}

#[test]
fn multi_topic_insert_remove_once_and_concurrent_mutations() {
  let root = Context::new();
  let (alpha_hits, beta_hits, gamma_once_hits) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));

  let ah = Arc::clone(&alpha_hits);
  let d_alpha = root
    .on::<TopicAlpha, _>(
      move |_| {
        ah.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let bh = Arc::clone(&beta_hits);
  let d_beta = root
    .on::<TopicBeta, _>(
      move |_| {
        bh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let threads: Vec<_> = (0..4)
    .map(|tid| {
      let (root, gh) = (root.clone(), Arc::clone(&gamma_once_hits));
      thread::spawn(move || {
        for i in 0..200u32 {
          let d1 = root.on::<TopicAlpha, _>(|_| Ok(()), EventOptions::default()).unwrap();
          let gh_c = Arc::clone(&gh);
          let _d_once = root
            .once::<TopicGamma, _>(
              move |_| {
                gh_c.fetch_add(1, Ordering::Relaxed);
                Ok(())
              },
              EventOptions::default(),
            )
            .unwrap();
          root.emit::<TopicAlpha>(&i).unwrap();
          root.emit::<TopicBeta>(&i).unwrap();
          root.emit::<TopicGamma>(&((tid as u32) * 1000 + i)).unwrap();
          d1.dispose_sync().unwrap();
        }
      })
    })
    .collect();
  for t in threads {
    t.join().unwrap();
  }

  assert_eq!(alpha_hits.load(Ordering::Relaxed), 4 * 200);
  assert_eq!(beta_hits.load(Ordering::Relaxed), 4 * 200);
  assert_eq!(gamma_once_hits.load(Ordering::Relaxed), 4 * 200);
  assert_eq!(root.listener_count_of::<TopicAlpha>(), 1);
  assert_eq!(root.listener_count_of::<TopicBeta>(), 1);
  assert_eq!(root.listener_count_of::<TopicGamma>(), 0);

  d_alpha.dispose_sync().unwrap();
  d_beta.dispose_sync().unwrap();
  assert!(!root.has_hooks_of::<TopicAlpha>());
  assert!(!root.has_hooks_of::<TopicBeta>());
  assert!(!root.has_hooks_of::<TopicGamma>());

  let re_hit = Arc::new(AtomicUsize::new(0));
  let rh = Arc::clone(&re_hit);
  let d_re = root
    .once::<TopicGamma, _>(
      move |v| {
        rh.fetch_add(*v as usize, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  root.emit::<TopicGamma>(&7).unwrap();
  root.emit::<TopicGamma>(&7).unwrap();
  assert_eq!(re_hit.load(Ordering::SeqCst), 7);
  assert!(!root.has_hooks_of::<TopicGamma>());
  d_re.dispose_sync().unwrap();
}

// ============================================================================
// Sharded maps, admission cache preservation, and thread-local ActiveApplyTracker
// ============================================================================

#[tokio::test]
async fn unrelated_set_and_notify_preserve_cached_admission_and_semantics() {
  let root = Context::new();
  let d_alpha = root.provide(Arc::new(AlphaService(1))).unwrap();
  let _d_beta = root.provide(Arc::new(BetaService(10))).unwrap();
  let _d_gate = root.provide(Arc::new(GateSvc { allow: true, tag: "open" })).unwrap();

  let iso_root = root.isolate::<AlphaService>(Some(RealmId::new()));
  let _d_iso_alpha = iso_root.provide(Arc::new(AlphaService(100))).unwrap();

  let f_alpha = root.use_component(noop_component("cached-alpha").with_inject([AlphaService::NAME, GateSvc::NAME])).unwrap();
  let f_iso = iso_root.use_component(noop_component("cached-iso-alpha").with_inject([AlphaService::NAME])).unwrap();
  f_alpha.await_active().await.unwrap();
  f_iso.await_active().await.unwrap();

  // Warm per-fiber admission caches.
  let alpha_ctx = f_alpha.ctx();
  let iso_ctx = f_iso.ctx();
  assert_eq!(alpha_ctx.service::<AlphaService>().unwrap().0, 1);
  assert_eq!(alpha_ctx.service::<GateSvc>().unwrap().tag, "open");
  assert_eq!(iso_ctx.service::<AlphaService>().unwrap().0, 100);

  // Concurrent reads of cached AlphaService while unrelated BetaService is repeatedly set() and notify()d.
  let stop = Arc::new(AtomicBool::new(false));
  let stop_r = Arc::clone(&stop);
  let reader_ctx = alpha_ctx.clone();
  let reader_iso = iso_ctx.clone();
  let reader = thread::spawn(move || {
    let mut reads = 0usize;
    while !stop_r.load(Ordering::Relaxed) || reads < 500 {
      assert_eq!(reader_ctx.service::<AlphaService>().unwrap().0, 1);
      assert_eq!(reader_iso.service::<AlphaService>().unwrap().0, 100);
      reads += 1;
    }
    reads
  });

  for i in 11..111u32 {
    root.set_service(Arc::new(BetaService(i))).unwrap();
    root.services().notify(&[BetaService::NAME]);
  }
  stop.store(true, Ordering::Relaxed);
  assert!(reader.join().unwrap() >= 500);

  // Live slot reload on cache hit: set() on AlphaService updates visible value without breaking isolation.
  root.set_service(Arc::new(AlphaService(2))).unwrap();
  assert_eq!(alpha_ctx.service::<AlphaService>().unwrap().0, 2);
  assert_eq!(iso_ctx.service::<AlphaService>().unwrap().0, 100);

  // Live check() predicate runs on cache hit: flipping GateSvc.allow to false rejects root lookup
  // immediately and transitions dependent fiber to Pending after settle.
  root.set_service(Arc::new(GateSvc { allow: false, tag: "closed" })).unwrap();
  assert!(matches!(root.service::<GateSvc>().unwrap_err(), CoreError::NotProvided(_)));
  assert_eq!(f_alpha.settle().await, FiberSnapshot::Pending { missing: vec![GateSvc::NAME.to_owned()] });
  assert!(matches!(alpha_ctx.service::<GateSvc>().unwrap_err(), CoreError::InactiveContext(_)));
  root.set_service(Arc::new(GateSvc { allow: true, tag: "reopened" })).unwrap();
  f_alpha.await_active().await.unwrap();
  assert_eq!(f_alpha.ctx().service::<GateSvc>().unwrap().tag, "reopened");

  // Unregistering AlphaService reflects immediately and re-providing restores access.
  d_alpha.dispose().await.unwrap();
  assert!(matches!(root.service::<AlphaService>().unwrap_err(), CoreError::NotProvided(_)));
  let _d_alpha2 = root.provide(Arc::new(AlphaService(3))).unwrap();
  f_alpha.await_active().await.unwrap();
  assert_eq!(f_alpha.ctx().service::<AlphaService>().unwrap().0, 3);
  assert_eq!(iso_ctx.service::<AlphaService>().unwrap().0, 100);

  // Many named services can be provided, looked up, and disposed cleanly.
  let mut disps = Vec::with_capacity(256);
  for i in 0..256u32 {
    disps.push(root.provide_named(format!("sharded-svc-{i}"), Arc::new(i)).unwrap());
  }
  for (i, d) in disps.into_iter().enumerate() {
    assert_eq!(*root.get_named::<u32>(&format!("sharded-svc-{i}")).unwrap(), i as u32);
    d.dispose().await.unwrap();
  }
}

#[test]
fn active_apply_self_and_ancestor_disposal_across_threads_and_migration() {
  // 1. Explicit cross-thread migration of the same async apply future between polls:
  //    poll 1 runs on thread 1 (pushes/pops thread 1's LOCAL_APPLY_STACK),
  //    poll 2 runs on thread 2 (pushes/pops thread 2's LOCAL_APPLY_STACK and self-disposes).
  {
    let root = Context::new();
    let (tx_polled, rx_polled) = std::sync::mpsc::channel();
    let allow_resume = Arc::new(AtomicBool::new(false));
    let allow_resume_c = Arc::clone(&allow_resume);
    let parent_comp = Component::from_executor(Arc::new(move |ctx, _| {
      let parent_fiber = ctx.fiber().clone();
      let tx_polled = tx_polled.clone();
      let allow_resume_c = Arc::clone(&allow_resume_c);
      Box::pin(async move {
        futures_util::future::poll_fn(|_cx| {
          let _ = tx_polled.send(thread::current().id());
          if allow_resume_c.load(Ordering::Acquire) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
        })
        .await;
        parent_fiber.dispose().await?;
        Ok(EffectOutput::None)
      })
    }))
    .with_name("migrated-self-dispose");

    fn block_on_noop<F: std::future::Future>(fut: F) -> F::Output {
      let mut fut = std::pin::pin!(fut);
      let waker = std::task::Waker::noop();
      let mut cx = std::task::Context::from_waker(waker);
      loop {
        if let std::task::Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
          return out;
        }
        thread::yield_now();
      }
    }

    let fiber = root.use_component(parent_comp).unwrap();
    let root_t1 = root.clone();
    let t1 = thread::spawn(move || {
      block_on_noop(root_t1.tick());
      thread::current().id()
    });
    let t1_id = t1.join().unwrap();
    let poll1_tid = rx_polled.recv().unwrap();
    assert_eq!(poll1_tid, t1_id);
    while rx_polled.try_recv().is_ok() {}

    allow_resume.store(true, Ordering::Release);
    let fiber_t2 = fiber.clone();
    let t2 = thread::spawn(move || {
      let snap = block_on_noop(fiber_t2.settle());
      (thread::current().id(), snap)
    });
    let (t2_id, snap) = t2.join().unwrap();
    let poll2_tid = rx_polled.recv().unwrap();
    assert_ne!(t1_id, t2_id);
    assert_eq!(poll2_tid, t2_id);
    assert_eq!(snap, FiberSnapshot::Disposed);
  }

  // 2. Concurrent multi-threaded Tokio runtimes sharing one root doing self- and ancestor-disposal.
  let root = Context::new();
  let barrier = Arc::new(Barrier::new(4));
  let handles: Vec<_> = (0..4)
    .map(|worker| {
      let root = root.clone();
      let barrier = Arc::clone(&barrier);
      thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        barrier.wait();
        rt.block_on(async move {
          let mut self_fibers = Vec::new();
          let mut ancestor_pairs = Vec::new();
          for i in 0..8 {
            let comp = Component::from_executor(Arc::new(|ctx, _| {
              Box::pin(async move {
                for _ in 0..4 {
                  tokio::task::yield_now().await;
                }
                ctx.fiber().dispose().await?;
                Ok(EffectOutput::None)
              })
            }))
            .with_name(format!("self-dispose-w{worker}-{i}"));
            self_fibers.push(root.use_component(comp).unwrap());

            let parent_comp = Component::from_executor(Arc::new(move |ctx, _| {
              Box::pin(async move {
                let parent_fiber = ctx.fiber().clone();
                let child_comp = Component::from_executor(Arc::new(move |_child_ctx, _| {
                  let pf = parent_fiber.clone();
                  Box::pin(async move {
                    for _ in 0..4 {
                      tokio::task::yield_now().await;
                    }
                    pf.dispose().await?;
                    Ok(EffectOutput::None)
                  })
                }))
                .with_name(format!("child-disposes-parent-w{worker}-{i}"));
                let _child = ctx.use_component(child_comp)?;
                Ok(EffectOutput::None)
              })
            }))
            .with_name(format!("parent-disposed-by-child-w{worker}-{i}"));
            ancestor_pairs.push(root.use_component(parent_comp).unwrap());
          }
          for f in self_fibers {
            assert_eq!(f.settle().await, FiberSnapshot::Disposed);
          }
          for pf in ancestor_pairs {
            assert_eq!(pf.settle().await, FiberSnapshot::Disposed);
          }
        });
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
}

#[tokio::test(flavor = "current_thread")]
async fn active_apply_nested_polling_and_panic_unwind_cleanup() {
  let root = Context::new();

  // 1. Nested apply polling via futures_util::future::select on a single thread.
  let nested_done = Arc::new(AtomicBool::new(false));
  let nested_done_c = Arc::clone(&nested_done);
  let outer = Component::from_executor(Arc::new(move |ctx, _| {
    let nested_done_c = Arc::clone(&nested_done_c);
    Box::pin(async move {
      let outer_fiber = ctx.fiber().clone();
      let inner = Component::from_executor(Arc::new(move |_inner_ctx, _| {
        let outer_fiber = outer_fiber.clone();
        Box::pin(async move {
          tokio::task::yield_now().await;
          outer_fiber.dispose().await?;
          Ok(EffectOutput::None)
        })
      }))
      .with_name("nested-inner-dispose");
      let child = ctx.use_component(inner)?;
      let wait_child = std::pin::pin!(child.settle());
      let never = std::pin::pin!(futures_util::future::pending::<()>());
      let _ = tokio::time::timeout(Duration::from_secs(2), futures_util::future::select(wait_child, never)).await.expect("nested child settle must complete without deadlock");
      nested_done_c.store(true, Ordering::SeqCst);
      Ok(EffectOutput::None)
    })
  }))
  .with_name("nested-outer");
  let outer_fiber = root.use_component(outer).unwrap();
  assert_eq!(outer_fiber.settle().await, FiberSnapshot::Disposed);
  assert!(nested_done.load(Ordering::SeqCst));

  // 2. Panic inside async apply must pop LOCAL_APPLY_STACK via DropGuard on unwind.
  let disposer_finished = Arc::new(AtomicBool::new(false));
  let disposer_finished_c = Arc::clone(&disposer_finished);
  let disposer_entered = Arc::new(tokio::sync::Notify::new());
  let disposer_entered_c = Arc::clone(&disposer_entered);
  let release_disposer = Arc::new(tokio::sync::Notify::new());
  let release_disposer_c = Arc::clone(&release_disposer);
  let parent_comp = Component::from_executor(Arc::new(move |ctx, _| {
    let disposer_finished_c = Arc::clone(&disposer_finished_c);
    let disposer_entered_c = Arc::clone(&disposer_entered_c);
    let release_disposer_c = Arc::clone(&release_disposer_c);
    Box::pin(async move {
      let panicker = Component::from_executor(Arc::new(|_c, _| {
        Box::pin(async move {
          tokio::task::yield_now().await;
          panic!("boom during apply poll");
        })
      }))
      .with_name("panicking-child");
      let child = ctx.use_component(panicker)?;
      let snap = child.settle().await;
      assert_eq!(snap.state(), FiberState::Failed);
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          disposer_entered_c.notify_one();
          release_disposer_c.notified().await;
          disposer_finished_c.store(true, Ordering::SeqCst);
          Ok(())
        })
      }))
    })
  }))
  .with_name("parent-of-panicker");

  let parent_fiber = root.use_component(parent_comp).unwrap();
  parent_fiber.await_active().await.unwrap();

  let releaser = tokio::spawn(async move {
    disposer_entered.notified().await;
    tokio::task::yield_now().await;
    release_disposer.notify_one();
  });

  // If LOCAL_APPLY_STACK leaked the panicked child fiber, parent_fiber.dispose() on the same
  // thread would mistakenly skip wait_disposed() and return before disposer_finished becomes true.
  tokio::time::timeout(Duration::from_secs(2), parent_fiber.dispose()).await.expect("parent dispose must complete").unwrap();
  releaser.await.unwrap();
  assert!(disposer_finished.load(Ordering::SeqCst));
  assert_eq!(parent_fiber.state(), FiberState::Disposed);
}

#[tokio::test(flavor = "current_thread")]
async fn active_apply_multi_root_isolation_for_root_fibers() {
  let root_a = Context::new();
  let root_b = Context::new();
  assert_eq!(root_a.fiber().id(), 0);
  assert_eq!(root_b.fiber().id(), 0);

  let root_b_disposer_done = Arc::new(AtomicBool::new(false));
  let done_b = Arc::clone(&root_b_disposer_done);
  let entered_b = Arc::new(tokio::sync::Notify::new());
  let entered_b_c = Arc::clone(&entered_b);
  let release_b = Arc::new(tokio::sync::Notify::new());
  let release_b_c = Arc::clone(&release_b);
  let _eff_b = root_b
    .effect(
      move || {
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            entered_b_c.notify_one();
            release_b_c.notified().await;
            done_b.store(true, Ordering::SeqCst);
            Ok(())
          })
        }))
      },
      Some("root-b-async-effect"),
    )
    .unwrap();

  let releaser_b = tokio::spawn(async move {
    entered_b.notified().await;
    tokio::task::yield_now().await;
    release_b.notify_one();
  });

  let root_b_for_apply = root_b.clone();
  let comp_a = Component::from_executor(Arc::new(move |_ctx_a, _| {
    let root_b_for_apply = root_b_for_apply.clone();
    Box::pin(async move {
      // Polled on the same thread while root_a's child fiber is on LOCAL_APPLY_STACK.
      // root_b's root fiber also has id == 0, but must not match root_a's active apply stack.
      root_b_for_apply.fiber().dispose().await?;
      Ok(EffectOutput::None)
    })
  }))
  .with_name("root-a-disposes-root-b");

  let fiber_a = root_a.use_component(comp_a).unwrap();
  tokio::time::timeout(Duration::from_secs(2), fiber_a.await_active()).await.expect("fiber_a must become active").unwrap();
  releaser_b.await.unwrap();
  assert!(root_b_disposer_done.load(Ordering::SeqCst));
  assert_eq!(fiber_a.state(), FiberState::Active);
  assert_eq!(root_b.fiber().state(), FiberState::Active);
}

#[tokio::test]
async fn optional_service_lookup_never_returns_ok_after_concurrent_fiber_disposal() {
  let root = Context::new();
  root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(AlphaService(7)))?;
        Ok(EffectOutput::None)
      })
      .with_name("alpha-provider"),
    )
    .unwrap()
    .await_active()
    .await
    .unwrap();

  for iter in 0..40usize {
    let with_provision = iter % 2 == 1;
    let comp = Component::new(move |ctx| {
      if with_provision {
        ctx.provide(Arc::new(BetaService(iter as u32)))?;
      }
      Ok(EffectOutput::None)
    })
    .with_name("optional-reader")
    .with_inject(Inject::empty().optional::<AlphaService>());

    let fiber = root.use_component(comp).unwrap();
    fiber.await_active().await.unwrap();
    let ctx = fiber.ctx();
    assert_eq!(ctx.service::<AlphaService>().unwrap().0, 7);

    let barrier = Arc::new(Barrier::new(3));
    let done = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..2 {
      let (ctx_r, barrier_r, done_r) = (ctx.clone(), Arc::clone(&barrier), Arc::clone(&done));
      readers.push(thread::spawn(move || {
        barrier_r.wait();
        while !done_r.load(Ordering::Acquire) {
          let _ = ctx_r.service::<AlphaService>();
        }
      }));
    }

    barrier.wait();
    fiber.dispose().await.unwrap();
    done.store(true, Ordering::Release);
    for h in readers {
      h.join().unwrap();
    }

    for _ in 0..8 {
      let err = ctx.service::<AlphaService>().unwrap_err();
      assert!(matches!(err, CoreError::NotInjected(_)), "disposed fiber must never serve cached optional service (iter {iter})");
    }
  }
}

#[tokio::test]
async fn fiber_task_dropped_unpolled_does_not_hang_disposal() {
  let root = Context::new();
  let fiber = root.use_component(noop_component("unpolled-task-fiber")).unwrap();
  fiber.await_active().await.unwrap();

  let unpolled = fiber.task(async { 42usize }).unwrap();
  drop(unpolled);

  tokio::time::timeout(Duration::from_secs(2), fiber.dispose()).await.expect("fiber disposal should not hang after dropping an unpolled task").unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);

  let err = fiber.task(async { 1usize }).err().expect("expected Disposed error");
  assert_eq!(err, CoreError::Disposed);
}

#[tokio::test]
async fn fiber_task_rejects_work_during_active_disposal() {
  let root = Context::new();
  let entered = Arc::new(tokio::sync::Notify::new());
  let release = Arc::new(tokio::sync::Notify::new());
  let (entered_c, release_c) = (Arc::clone(&entered), Arc::clone(&release));

  let comp = Component::new(move |_ctx| {
    let (entered_d, release_d) = (Arc::clone(&entered_c), Arc::clone(&release_c));
    Ok(EffectOutput::async_disposer(move || {
      Box::pin(async move {
        entered_d.notify_one();
        release_d.notified().await;
        Ok(())
      })
    }))
  })
  .with_name("disposing-task-fiber");

  let fiber = root.use_component(comp).unwrap();
  fiber.await_active().await.unwrap();

  let dispose_handle = tokio::spawn({
    let f = fiber.clone();
    async move { f.dispose().await }
  });
  entered.notified().await;

  let err = fiber.task(async { 99usize }).err().expect("expected Disposed error");
  assert_eq!(err, CoreError::Disposed);

  release.notify_one();
  dispose_handle.await.unwrap().unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);
}

#[test]
fn nested_context_and_fiber_wrappers_are_send_sync_and_once_disposes_cleanly() {
  struct InnerHolder {
    ctx: Context,
    fiber: Fiber,
  }
  struct PoolLayer {
    holder: Arc<InnerHolder>,
  }
  struct HandleLayer {
    pool: Arc<Mutex<Option<PoolLayer>>>,
    history: Vec<Arc<InnerHolder>>,
  }
  struct ObserverWrapper {
    handle: Arc<HandleLayer>,
  }

  fn assert_send_sync<T: Send + Sync>() {}
  fn accept_send_sync_closure<F: Fn() + Send + Sync + 'static>(_f: F) {}

  assert_send_sync::<Context>();
  assert_send_sync::<Fiber>();
  assert_send_sync::<Disposable>();
  assert_send_sync::<ObserverWrapper>();

  let root = Context::new();
  let fiber = root.use_component(noop_component("nested-send-sync")).unwrap();
  let holder = Arc::new(InnerHolder { ctx: fiber.ctx(), fiber: fiber.clone() });
  let observer = ObserverWrapper { handle: Arc::new(HandleLayer { pool: Arc::new(Mutex::new(Some(PoolLayer { holder: Arc::clone(&holder) }))), history: vec![holder] }) };
  accept_send_sync_closure(move || {
    let guard = observer.handle.pool.lock().unwrap();
    let _ = guard.as_ref().map(|p| (&p.holder.ctx, &p.holder.fiber));
    let _ = observer.handle.history.len();
  });

  // Verify `once` listener disposal still detaches cleanly via WeakDisposable::dispose_sync.
  let calls = Arc::new(AtomicUsize::new(0));
  let calls_cb = Arc::clone(&calls);
  let disp = root
    .once::<OrderEvent, _>(
      move |_| {
        calls_cb.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  assert_eq!(root.events().listener_count(OrderEvent::NAME), 1);
  assert!(root.events().has_hooks(OrderEvent::NAME));

  root.emit::<OrderEvent>(&1).unwrap();
  assert_eq!(calls.load(Ordering::SeqCst), 1);
  assert_eq!(root.events().listener_count(OrderEvent::NAME), 0);
  assert!(!root.events().has_hooks(OrderEvent::NAME));

  // Subsequent emits do not re-invoke the `once` listener, and explicit dispose is an idempotent no-op.
  root.emit::<OrderEvent>(&2).unwrap();
  assert_eq!(calls.load(Ordering::SeqCst), 1);
  disp.dispose_sync().unwrap();

  // Verify dropping the Disposable before firing still allows `once` cleanup to detach cleanly.
  let calls2 = Arc::new(AtomicUsize::new(0));
  let calls2_cb = Arc::clone(&calls2);
  let disp2 = root
    .once::<OrderEvent, _>(
      move |_| {
        calls2_cb.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  drop(disp2);
  assert_eq!(root.events().listener_count(OrderEvent::NAME), 1);
  root.emit::<OrderEvent>(&3).unwrap();
  assert_eq!(calls2.load(Ordering::SeqCst), 1);
  assert_eq!(root.events().listener_count(OrderEvent::NAME), 0);
  assert!(!root.events().has_hooks(OrderEvent::NAME));
}

#[tokio::test]
async fn bucket_map_dynamic_service_and_fiber_cache_scaling_stays_linear() {
  async fn run_service_cycle(ctx: &Context, count: usize, prefix: &str) -> std::time::Duration {
    let names: Vec<String> = (0..count).map(|i| format!("{prefix}-{i}")).collect();
    let start = std::time::Instant::now();
    let mut disposables = Vec::with_capacity(count);
    for (i, name) in names.iter().enumerate() {
      disposables.push(ctx.provide_named(name.clone(), Arc::new(i)).unwrap());
    }
    for (i, name) in names.iter().enumerate() {
      assert_eq!(*ctx.get_named::<usize>(name).unwrap(), i);
    }
    for d in disposables {
      d.dispose().await.unwrap();
    }
    let elapsed = start.elapsed();
    for name in &names {
      assert!(ctx.get_named::<usize>(name).is_none());
    }
    elapsed
  }

  async fn run_fiber_cache_cycle(count: usize) -> std::time::Duration {
    let root = Context::new();
    let _typed = root.provide(Arc::new(SharedSvc(42))).unwrap();
    let names: Vec<String> = (0..count).map(|i| format!("cached-svc-{i}")).collect();
    let mut disposables = Vec::with_capacity(count);
    for (i, name) in names.iter().enumerate() {
      disposables.push(root.provide_named(name.clone(), Arc::new(i)).unwrap());
    }

    let fiber = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("cache-scale-child").with_inject([SharedSvc::NAME])).unwrap();
    fiber.await_active().await.unwrap();
    let base = fiber.ctx();
    let mut iso_ctxs = Vec::with_capacity(count);
    let mut cur = base.clone();
    for i in 0..count {
      cur = cur.isolate_named(format!("unrelated-iso-{i}"), None);
      iso_ctxs.push(cur.clone());
    }

    let start = std::time::Instant::now();
    for (i, name) in names.iter().enumerate() {
      assert_eq!(*base.service_named::<usize>(name).unwrap(), i);
    }
    for ctx in &iso_ctxs {
      assert_eq!(ctx.service::<SharedSvc>().unwrap().0, 42);
    }
    let elapsed = start.elapsed();

    // Verify warm hits return the exact same values and disposal invalidates the cache.
    for (i, name) in names.iter().enumerate() {
      assert_eq!(*base.service_named::<usize>(name).unwrap(), i);
    }
    assert_eq!(iso_ctxs[count - 1].service::<SharedSvc>().unwrap().0, 42);

    _typed.dispose().await.unwrap();
    assert!(base.service::<SharedSvc>().is_err());
    assert!(iso_ctxs[count - 1].service::<SharedSvc>().is_err());
    fiber.dispose().await.unwrap();
    assert_eq!(root.components().subscriber_bucket_count(), 0);
    assert_eq!(root.components().provider_bucket_count(), 0);
    for d in disposables {
      d.dispose().await.unwrap();
    }
    elapsed
  }

  fn median_ns(mut samples: Vec<f64>) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
  }

  const SMALL: usize = 100;
  const LARGE: usize = 2_000;
  const SAMPLES: usize = if cfg!(debug_assertions) { 3 } else { 5 };
  const RATIO_LIMIT: f64 = if cfg!(debug_assertions) { 10.0 } else { 6.0 };
  const FLOOR_NS: f64 = if cfg!(debug_assertions) { 25_000.0 } else { 2_000.0 };

  // Warm up allocator and runtime paths before sampling.
  let _ = run_service_cycle(&Context::new(), SMALL, "warmup").await;

  // Cold registration + lookup + disposal scaling (fresh context per sample).
  let mut cold_small_samples = Vec::with_capacity(SAMPLES);
  let mut cold_large_samples = Vec::with_capacity(SAMPLES);
  for _ in 0..SAMPLES {
    let s_ctx = Context::new();
    cold_small_samples.push(run_service_cycle(&s_ctx, SMALL, "cold-s").await.as_nanos() as f64 / SMALL as f64);
    let l_ctx = Context::new();
    cold_large_samples.push(run_service_cycle(&l_ctx, LARGE, "cold-l").await.as_nanos() as f64 / LARGE as f64);
  }
  let cold_small_ns = median_ns(cold_small_samples);
  let cold_large_ns = median_ns(cold_large_samples);
  assert!(cold_large_ns <= cold_small_ns * RATIO_LIMIT + FLOOR_NS, "cold service register+dispose per-op regressed quadratically: small={cold_small_ns:.1}ns/op, large={cold_large_ns:.1}ns/op");

  // Warm re-registration + disposal on already-interned names (also checks no resize thrash on remove/insert).
  let warm_small_ctx = Context::new();
  let _ = run_service_cycle(&warm_small_ctx, SMALL, "warm-s").await;
  let warm_large_ctx = Context::new();
  let _ = run_service_cycle(&warm_large_ctx, LARGE, "warm-l").await;
  let mut warm_small_samples = Vec::with_capacity(SAMPLES);
  let mut warm_large_samples = Vec::with_capacity(SAMPLES);
  for _ in 0..SAMPLES {
    warm_small_samples.push(run_service_cycle(&warm_small_ctx, SMALL, "warm-s").await.as_nanos() as f64 / SMALL as f64);
    warm_large_samples.push(run_service_cycle(&warm_large_ctx, LARGE, "warm-l").await.as_nanos() as f64 / LARGE as f64);
  }
  let warm_small_ns = median_ns(warm_small_samples);
  let warm_large_ns = median_ns(warm_large_samples);
  assert!(warm_large_ns <= warm_small_ns * RATIO_LIMIT + FLOOR_NS, "warm service register+dispose per-op regressed quadratically: small={warm_small_ns:.1}ns/op, large={warm_large_ns:.1}ns/op");

  // Fiber service cache (both typed `entries` and `named` maps) scaling across cardinalities.
  let _ = run_fiber_cache_cycle(SMALL).await;
  let mut cache_small_samples = Vec::with_capacity(SAMPLES);
  let mut cache_large_samples = Vec::with_capacity(SAMPLES);
  for _ in 0..SAMPLES {
    cache_small_samples.push(run_fiber_cache_cycle(SMALL).await.as_nanos() as f64 / SMALL as f64);
    cache_large_samples.push(run_fiber_cache_cycle(LARGE).await.as_nanos() as f64 / LARGE as f64);
  }
  let cache_small_ns = median_ns(cache_small_samples);
  let cache_large_ns = median_ns(cache_large_samples);
  assert!(cache_large_ns <= cache_small_ns * RATIO_LIMIT + FLOOR_NS, "fiber service cache population per-op regressed quadratically: small={cache_small_ns:.1}ns/op, large={cache_large_ns:.1}ns/op");
}

#[tokio::test]
async fn eight_thread_non_root_depth32_lookup_and_mutation_concurrency() {
  let root = Context::new();
  let _base = root.provide(Arc::new(AlphaService(1))).unwrap();
  let _named = root.provide_named("mt-named-svc", Arc::new(100u64)).unwrap();

  let mut leaf = root.clone();
  for depth in 0..32 {
    let mut comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("MtDepth{depth}"));
    if depth == 31 {
      comp = comp.with_inject([AlphaService::NAME, "mt-named-svc"]);
    }
    let f = leaf.use_component(comp).unwrap();
    f.await_active().await.unwrap();
    leaf = f.ctx();
  }

  let iso_realm = RealmId::new();
  let iso_root = root.isolate::<AlphaService>(Some(iso_realm));
  let _iso_base = iso_root.provide(Arc::new(AlphaService(500))).unwrap();
  let mut iso_leaf = iso_root.clone();
  for depth in 0..16 {
    let mut comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("MtIsoDepth{depth}"));
    if depth == 15 {
      comp = comp.with_inject([AlphaService::NAME]);
    }
    let f = iso_leaf.use_component(comp).unwrap();
    f.await_active().await.unwrap();
    iso_leaf = f.ctx();
  }

  const READERS: usize = 8;
  const ITERS: usize = 4_000;
  let bar = Arc::new(Barrier::new(READERS + 1));
  let stop = Arc::new(AtomicBool::new(false));
  let mut handles = Vec::with_capacity(READERS);
  for tid in 0..READERS {
    let (l, il, b, st) = (leaf.clone(), iso_leaf.clone(), Arc::clone(&bar), Arc::clone(&stop));
    handles.push(thread::spawn(move || {
      b.wait();
      for i in 0..ITERS {
        let a = l.service::<AlphaService>().unwrap();
        assert!(a.0 >= 1 && a.0 <= 200);
        let n = l.service_named::<u64>("mt-named-svc").unwrap();
        assert_eq!(*n, 100);
        let ia = il.service::<AlphaService>().unwrap();
        assert!(ia.0 >= 500 && ia.0 <= 700);
        if tid == 0 && i % 64 == 0 {
          assert!(l.service::<BetaService>().is_err());
        }
      }
      while !st.load(Ordering::Acquire) {
        let _ = l.service::<AlphaService>();
      }
    }));
  }

  bar.wait();
  for v in 2..=80u32 {
    root.set_service(Arc::new(AlphaService(v))).unwrap();
    iso_root.set_service(Arc::new(AlphaService(500 + v))).unwrap();
  }
  stop.store(true, Ordering::Release);
  for h in handles {
    h.join().unwrap();
  }
  assert_eq!(leaf.service::<AlphaService>().unwrap().0, 80);
  assert_eq!(iso_leaf.service::<AlphaService>().unwrap().0, 580);
}

#[test]
fn eight_thread_event_emit_and_listener_churn_concurrency() {
  let root = Context::new();
  let child = root.with_child_scope();
  let sibling = root.with_child_scope();

  let root_hits = Arc::new(AtomicUsize::new(0));
  let child_hits = Arc::new(AtomicUsize::new(0));
  let sib_hits = Arc::new(AtomicUsize::new(0));
  let (rh, ch, sh) = (Arc::clone(&root_hits), Arc::clone(&child_hits), Arc::clone(&sib_hits));

  let _d1 = root
    .on::<TopicAlpha, _>(
      move |_| {
        rh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let _d2 = child
    .on::<TopicAlpha, _>(
      move |_| {
        ch.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let _d3 = sibling
    .on::<TopicAlpha, _>(
      move |_| {
        sh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  const THREADS: usize = 8;
  const ITERS: u32 = 5_000;
  let bar = Arc::new(Barrier::new(THREADS + 1));
  let done = Arc::new(AtomicBool::new(false));
  let mut handles = Vec::with_capacity(THREADS);
  for _ in 0..THREADS {
    let (c, b) = (child.clone(), Arc::clone(&bar));
    handles.push(thread::spawn(move || {
      b.wait();
      for i in 0..ITERS {
        c.emit::<TopicAlpha>(&i).unwrap();
      }
    }));
  }

  let (r_mut, b_mut, d_mut) = (root.clone(), Arc::clone(&bar), Arc::clone(&done));
  let mutator = thread::spawn(move || {
    b_mut.wait();
    let mut seq = 0u32;
    while !d_mut.load(Ordering::Acquire) && seq < 400 {
      let d = r_mut.on::<TopicAlpha, _>(|_| Ok(()), EventOptions { prepend: seq.is_multiple_of(2), global: false }).unwrap();
      let _o = r_mut.once::<TopicAlpha, _>(|_| Ok(()), EventOptions::default()).unwrap();
      d.dispose_sync().unwrap();
      seq += 1;
    }
  });

  for h in handles {
    h.join().unwrap();
  }
  done.store(true, Ordering::Release);
  mutator.join().unwrap();

  let expected = THREADS * ITERS as usize;
  assert_eq!(root_hits.load(Ordering::Relaxed), expected);
  assert_eq!(child_hits.load(Ordering::Relaxed), expected);
  assert_eq!(sib_hits.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn deferred_task_draining_under_concurrent_spawn_never_strands_work() {
  const PRODUCERS: usize = 4;
  const PER_PRODUCER: usize = 150;
  const TOTAL: usize = PRODUCERS * PER_PRODUCER;

  let root = Context::new();
  let applied = Arc::new(AtomicUsize::new(0));
  let finished_producers = Arc::new(AtomicUsize::new(0));
  let start = Arc::new(Barrier::new(PRODUCERS + 1));

  // Spawn non-Tokio OS threads so `spawn_driver` takes the deferred-queue path
  // concurrently with the Tokio runtime draining deferred work via `tick()`.
  let mut producers = Vec::with_capacity(PRODUCERS);
  for _ in 0..PRODUCERS {
    let (r, applied, finished, start) = (root.clone(), Arc::clone(&applied), Arc::clone(&finished_producers), Arc::clone(&start));
    producers.push(thread::spawn(move || {
      start.wait();
      let mut fibers = Vec::with_capacity(PER_PRODUCER);
      for _ in 0..PER_PRODUCER {
        let applied = Arc::clone(&applied);
        let fiber = r
          .use_component(Component::new(move |_| {
            applied.fetch_add(1, Ordering::Relaxed);
            Ok(EffectOutput::None)
          }))
          .unwrap();
        fibers.push(fiber);
      }
      finished.fetch_add(1, Ordering::Release);
      fibers
    }));
  }

  start.wait();
  while finished_producers.load(Ordering::Acquire) < PRODUCERS {
    root.tick().await;
  }

  let mut all_fibers = Vec::with_capacity(TOTAL);
  for handle in producers {
    all_fibers.extend(handle.join().unwrap());
  }

  // If any deferred push lost its `has_deferred` wakeup flag, `flush()` would hang
  // because `active > 0` while `has_deferred == false`.
  tokio::time::timeout(Duration::from_secs(5), root.flush()).await.expect("deferred tasks must not be stranded after concurrent drain_deferred");
  assert_eq!(applied.load(Ordering::Acquire), TOTAL);
  for fiber in &all_fibers {
    assert_eq!(fiber.state(), FiberState::Active);
  }
}

#[tokio::test]
async fn fiber_signal_read_fast_path_is_consistent_under_concurrency() {
  let root = Context::new();
  let fiber = root.use_component(noop_component("signal-fast-path")).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let bar = Arc::new(Barrier::new(4));
  let mut handles = Vec::new();
  for _ in 0..4 {
    let (f, b) = (fiber.clone(), Arc::clone(&bar));
    handles.push(thread::spawn(move || {
      b.wait();
      let first = f.signal();
      assert!(!first.is_aborted());
      for _ in 0..100 {
        assert!(f.signal().ptr_eq(&first));
      }
      first
    }));
  }

  let signals: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
  for sig in &signals[1..] {
    assert!(sig.ptr_eq(&signals[0]));
  }

  fiber.dispose().await.unwrap();
  assert!(signals[0].is_aborted());
  assert!(fiber.signal().is_aborted());
}

#[tokio::test]
async fn set_named_contention_does_not_register_contender_or_swallow_unrelated_failures() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();

  let owner = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("contend_key", Arc::new(1u32))?;
        Ok(EffectOutput::None)
      })
      .with_name("OwnerFiber"),
    )
    .unwrap();
  owner.await_active().await.unwrap();

  // Fiber catching CannotSetInMultipleFibers from set_named and failing with an unrelated error.
  let set_named_runs = Arc::new(AtomicUsize::new(0));
  let sn_runs = Arc::clone(&set_named_runs);
  let set_named_fiber = root
    .use_component(
      Component::new(move |ctx| {
        sn_runs.fetch_add(1, Ordering::SeqCst);
        let err = ctx.set_named("contend_key", Arc::new(2u32)).unwrap_err();
        assert_eq!(err, CoreError::CannotSetInMultipleFibers("contend_key".to_owned()));
        Err(CoreError::custom("unrelated set_named failure"))
      })
      .with_name("SetNamedCatcher"),
    )
    .unwrap();
  assert!(matches!(set_named_fiber.await_active().await.unwrap_err(), CoreError::Custom(ref msg) if msg.contains("unrelated set_named failure")));

  // Fiber catching AlreadyRegistered from provide_named and failing with an unrelated error.
  let caught_provide_runs = Arc::new(AtomicUsize::new(0));
  let cp_runs = Arc::clone(&caught_provide_runs);
  let caught_provide_fiber = root
    .use_component(
      Component::new(move |ctx| {
        cp_runs.fetch_add(1, Ordering::SeqCst);
        let err = ctx.provide_named("contend_key", Arc::new(3u32)).unwrap_err();
        assert!(matches!(err, CoreError::AlreadyRegistered { .. }));
        Err(CoreError::custom("unrelated provide failure"))
      })
      .with_name("ProvideCatcher"),
    )
    .unwrap();
  assert!(matches!(caught_provide_fiber.await_active().await.unwrap_err(), CoreError::Custom(ref msg) if msg.contains("unrelated provide failure")));

  // Genuine contender that fails with AlreadyRegistered must still retry when owner disposes.
  let genuine_contender = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("contend_key", Arc::new(4u32))?;
        Ok(EffectOutput::None)
      })
      .with_name("GenuineContender"),
    )
    .unwrap();
  assert!(matches!(genuine_contender.await_active().await.unwrap_err(), CoreError::AlreadyRegistered { .. }));

  owner.dispose().await.unwrap();
  root.flush().await;

  assert_eq!(set_named_fiber.state(), FiberState::Failed, "set_named catcher must remain Failed after key release");
  assert_eq!(set_named_runs.load(Ordering::SeqCst), 1, "set_named catcher must not be retried");
  assert_eq!(caught_provide_fiber.state(), FiberState::Failed, "provide catcher with unrelated error must remain Failed");
  assert_eq!(caught_provide_runs.load(Ordering::SeqCst), 1, "provide catcher with unrelated error must not be retried");

  genuine_contender.await_active().await.unwrap();
  assert_eq!(*root.service_named::<u32>("contend_key").unwrap(), 4);
}

#[tokio::test]
async fn same_id_try_replace_swaps_runtime_updates_providers_and_cleans_drained_runtimes() {
  let root = Context::new();
  let _dep_a = root.provide_named("rep_dep_a", Arc::new(1u32)).unwrap();
  let _dep_b = root.provide_named("rep_dep_b", Arc::new(2u32)).unwrap();

  let comp_v1 = Component::new(|ctx| {
    if ctx.fiber().name() == "RepV2" {
      ctx.provide_named("rep_out_b", Arc::new(20u32))?;
    } else {
      ctx.provide_named("rep_out_a", Arc::new(10u32))?;
    }
    Ok(EffectOutput::None)
  })
  .with_name("RepV1")
  .with_inject(["rep_dep_a"])
  .with_provide(["rep_out_a"]);

  let fiber = root.use_component(comp_v1.clone()).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.name(), "RepV1");
  assert_eq!(*root.service_named::<u32>("rep_out_a").unwrap(), 10);
  assert_eq!(root.components().len(), 1);
  assert_eq!(root.components().provider_bucket_count(), 1);

  // Same-ID replacement with cloned variant: must swap runtime in place without self-alias.
  let comp_v1_same_id = comp_v1.clone().with_name("RepV2").with_inject(["rep_dep_b"]).with_provide(["rep_out_b"]);
  assert_eq!(comp_v1.id(), comp_v1_same_id.id());
  let replaced = root.components().try_replace(&comp_v1, comp_v1_same_id.clone()).unwrap();
  assert_eq!(replaced.len(), 1);
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.name(), "RepV2");
  assert!(root.get_named::<u32>("rep_out_a").is_none());
  assert_eq!(*root.service_named::<u32>("rep_out_b").unwrap(), 20);
  assert_eq!(root.components().len(), 1);
  assert_eq!(root.components().provider_bucket_count(), 1);

  // Different-ID replacement must remove the drained old runtime from the registry map.
  let comp_v3 = Component::new(|ctx| {
    ctx.provide_named("rep_out_c", Arc::new(30u32))?;
    Ok(EffectOutput::None)
  })
  .with_name("RepV3")
  .with_provide(["rep_out_c"]);
  let replaced2 = root.components().try_replace(&comp_v1_same_id, comp_v3.clone()).unwrap();
  assert_eq!(replaced2.len(), 1);
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.name(), "RepV3");
  assert_eq!(*root.service_named::<u32>("rep_out_c").unwrap(), 30);
  assert!(root.components().has(&comp_v1_same_id), "old component must resolve through alias to active runtime");
  assert!(root.components().has(&comp_v3));
  assert!(Arc::ptr_eq(&root.components().get(&comp_v1_same_id).unwrap(), &root.components().get(&comp_v3).unwrap()));
  assert_eq!(root.components().len(), 1);

  // Rollback (A -> B followed by B -> A) must break alias cycle cleanly.
  let comp_rollback = comp_v1.clone().with_name("RepV1").with_inject(["rep_dep_a"]).with_provide(["rep_out_a"]);
  root.components().try_replace(&comp_v3, comp_rollback.clone()).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.name(), "RepV1");
  assert!(root.components().has(&comp_v3));
  assert!(root.components().has(&comp_rollback));
  assert!(Arc::ptr_eq(&root.components().get(&comp_v3).unwrap(), &root.components().get(&comp_rollback).unwrap()));
  assert_eq!(root.components().len(), 1);

  fiber.dispose().await.unwrap();
  assert_eq!(root.components().len(), 0);
}

#[tokio::test]
async fn try_replace_round_trip_swap_breaks_cycles_and_migrates_fibers() {
  let root = Context::new();
  let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  let log_a = Arc::clone(&log);
  let comp_a = Component::new(move |_| {
    log_a.lock().unwrap().push("A");
    Ok(EffectOutput::None)
  })
  .with_name("CompA");

  let log_b = Arc::clone(&log);
  let comp_b = Component::new(move |_| {
    log_b.lock().unwrap().push("B");
    Ok(EffectOutput::None)
  })
  .with_name("CompB");

  let f1 = root.use_component(comp_a.clone()).unwrap();
  f1.await_active().await.unwrap();
  assert_eq!(f1.name(), "CompA");
  assert_eq!(root.components().len(), 1);

  // Round-trip via try_replace(A, B) then try_replace(B, A).
  let migrated_ab = root.components().try_replace(&comp_a, comp_b.clone()).unwrap();
  assert_eq!(migrated_ab.len(), 1);
  f1.await_active().await.unwrap();
  assert_eq!(f1.name(), "CompB");
  assert_eq!(root.components().len(), 1);
  assert!(Arc::ptr_eq(&root.components().get(&comp_a).unwrap(), &root.components().get(&comp_b).unwrap()));

  let migrated_ba = root.components().try_replace(&comp_b, comp_a.clone()).unwrap();
  assert_eq!(migrated_ba.len(), 1);
  f1.await_active().await.unwrap();
  assert_eq!(f1.name(), "CompA");
  assert_eq!(root.components().len(), 1);
  assert!(root.components().has(&comp_a));
  assert!(root.components().has(&comp_b));
  assert!(Arc::ptr_eq(&root.components().get(&comp_a).unwrap(), &root.components().get(&comp_b).unwrap()));

  // Subsequent use_component on both A and B must resolve to A without looping.
  let f2 = root.use_component(comp_a.clone()).unwrap();
  let f3 = root.use_component(comp_b.clone()).unwrap();
  f2.await_active().await.unwrap();
  f3.await_active().await.unwrap();
  assert_eq!(f2.name(), "CompA");
  assert_eq!(f3.name(), "CompA");
  assert_eq!(root.components().len(), 1);
  assert_eq!(root.components().get(&comp_a).unwrap().fibers().len(), 3);

  // Round-trip via try_replace(A, B) then try_replace(A, A) (resolving old A -> B).
  let migrated_ab2 = root.components().try_replace(&comp_a, comp_b.clone()).unwrap();
  assert_eq!(migrated_ab2.len(), 3);
  for f in [&f1, &f2, &f3] {
    f.await_active().await.unwrap();
    assert_eq!(f.name(), "CompB");
  }
  let migrated_aa = root.components().try_replace(&comp_a, comp_a.clone()).unwrap();
  assert_eq!(migrated_aa.len(), 3);
  for f in [&f1, &f2, &f3] {
    f.await_active().await.unwrap();
    assert_eq!(f.name(), "CompA");
  }
  assert_eq!(root.components().len(), 1);
  assert_eq!(*log.lock().unwrap(), vec!["A", "B", "A", "A", "A", "B", "B", "B", "A", "A", "A"]);

  for f in [f1, f2, f3] {
    f.dispose().await.unwrap();
  }
  assert_eq!(root.components().len(), 0);
}

#[tokio::test]
async fn try_replace_chained_replacements_migrate_all_fibers_without_zombie_runtimes() {
  // Case 1: try_replace(A, B) then try_replace(A, C) (re-replacing via original handle A).
  {
    let root = Context::new();
    let comp_a = Component::new(|_| Ok(EffectOutput::None)).with_name("ChainA");
    let comp_b = Component::new(|_| Ok(EffectOutput::None)).with_name("ChainB");
    let comp_c = Component::new(|_| Ok(EffectOutput::None)).with_name("ChainC");

    let f1 = root.use_component(comp_a.clone()).unwrap();
    f1.await_active().await.unwrap();

    assert_eq!(root.components().try_replace(&comp_a, comp_b.clone()).unwrap().len(), 1);
    f1.await_active().await.unwrap();
    assert_eq!(f1.name(), "ChainB");
    assert_eq!(root.components().len(), 1);

    let f2 = root.use_component(comp_a.clone()).unwrap();
    f2.await_active().await.unwrap();
    assert_eq!(f2.name(), "ChainB");

    let migrated = root.components().try_replace(&comp_a, comp_c.clone()).unwrap();
    assert_eq!(migrated.len(), 2, "chained try_replace(A, C) must migrate all live fibers from B to C");
    f1.await_active().await.unwrap();
    f2.await_active().await.unwrap();
    assert_eq!(f1.name(), "ChainC");
    assert_eq!(f2.name(), "ChainC");
    assert_eq!(root.components().len(), 1, "no zombie runtimes should remain");
    assert!(root.components().has(&comp_a));
    assert!(root.components().has(&comp_b));
    assert!(root.components().has(&comp_c));
    let rt_c = root.components().get(&comp_c).unwrap();
    assert!(Arc::ptr_eq(&root.components().get(&comp_a).unwrap(), &rt_c));
    assert!(Arc::ptr_eq(&root.components().get(&comp_b).unwrap(), &rt_c));
    assert_eq!(rt_c.fibers().len(), 2);

    let f3 = root.use_component(comp_a.clone()).unwrap();
    f3.await_active().await.unwrap();
    assert_eq!(f3.name(), "ChainC");

    for f in [f1, f2, f3] {
      f.dispose().await.unwrap();
    }
    assert_eq!(root.components().len(), 0);
  }

  // Case 2: try_replace(A, B) then try_replace(B, C) (re-replacing via intermediate handle B).
  {
    let root = Context::new();
    let comp_a = Component::new(|_| Ok(EffectOutput::None)).with_name("StepA");
    let comp_b = Component::new(|_| Ok(EffectOutput::None)).with_name("StepB");
    let comp_c = Component::new(|_| Ok(EffectOutput::None)).with_name("StepC");

    let f1 = root.use_component(comp_a.clone()).unwrap();
    f1.await_active().await.unwrap();

    assert_eq!(root.components().try_replace(&comp_a, comp_b.clone()).unwrap().len(), 1);
    f1.await_active().await.unwrap();
    assert_eq!(root.components().try_replace(&comp_b, comp_c.clone()).unwrap().len(), 1);
    f1.await_active().await.unwrap();
    assert_eq!(f1.name(), "StepC");
    assert_eq!(root.components().len(), 1);

    let rt_c = root.components().get(&comp_c).unwrap();
    assert!(Arc::ptr_eq(&root.components().get(&comp_a).unwrap(), &rt_c));
    assert!(Arc::ptr_eq(&root.components().get(&comp_b).unwrap(), &rt_c));

    let f2 = root.use_component(comp_a.clone()).unwrap();
    f2.await_active().await.unwrap();
    assert_eq!(f2.name(), "StepC");
    assert_eq!(root.components().len(), 1);

    f1.dispose().await.unwrap();
    f2.dispose().await.unwrap();
    assert_eq!(root.components().len(), 0);
  }
}

#[tokio::test]
async fn repeated_component_replacements_do_not_leak_drained_runtimes() {
  let root = Context::new();
  let initial = Component::new(|_| Ok(EffectOutput::None)).with_name("Gen0");
  let fiber = root.use_component(initial.clone()).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(root.components().len(), 1);

  let mut prev = initial.clone();
  for i in 1..=40usize {
    let next = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("Gen{i}"));
    let migrated = root.components().try_replace(&prev, next.clone()).unwrap();
    assert_eq!(migrated.len(), 1);
    fiber.await_active().await.unwrap();
    assert_eq!(fiber.name(), format!("Gen{i}"));
    assert_eq!(root.components().len(), 1, "runtimes.len() must not grow monotonically at generation {i}");
    prev = next;
  }

  // Even after >32 chained replacements, the original handle still resolves to Gen40.
  assert!(Arc::ptr_eq(&root.components().get(&initial).unwrap(), &root.components().get(&prev).unwrap()));
  let f2 = root.use_component(initial.clone()).unwrap();
  f2.await_active().await.unwrap();
  assert_eq!(f2.name(), "Gen40");
  assert_eq!(root.components().len(), 1);

  fiber.dispose().await.unwrap();
  f2.dispose().await.unwrap();
  assert_eq!(root.components().len(), 0);
}

#[test]
fn event_bus_negative_cache_and_concurrent_epoch_mutations_never_serve_stale_hooks() {
  let root = Context::new();
  let alpha_hits = Arc::new(AtomicUsize::new(0));
  let ah = Arc::clone(&alpha_hits);
  let _keep_nonzero = root
    .on::<TopicAlpha, _>(
      move |_| {
        ah.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  // Warm negative cache for TopicBeta and TopicGamma while total_hooks > 0.
  for i in 0..32u32 {
    root.emit::<TopicBeta>(&i).unwrap();
    root.emit::<TopicGamma>(&i).unwrap();
  }
  assert!(!root.has_hooks_of::<TopicBeta>());

  // Registering a listener on TopicBeta must immediately invalidate the negative cache.
  let beta_hits = Arc::new(AtomicUsize::new(0));
  let bh = Arc::clone(&beta_hits);
  let d_beta = root
    .on::<TopicBeta, _>(
      move |_| {
        bh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  root.emit::<TopicBeta>(&1).unwrap();
  assert_eq!(beta_hits.load(Ordering::SeqCst), 1);
  d_beta.dispose_sync().unwrap();

  // Multi-threaded stress: concurrent emit of missing & live topics vs register/dispose.
  let stop = Arc::new(AtomicBool::new(false));
  let barrier = Arc::new(Barrier::new(4));
  let mut threads = Vec::new();
  for _ in 0..2 {
    let (r, b, st) = (root.clone(), Arc::clone(&barrier), Arc::clone(&stop));
    threads.push(thread::spawn(move || {
      b.wait();
      let mut i = 0u32;
      while !st.load(Ordering::Relaxed) {
        r.emit::<TopicBeta>(&i).unwrap();
        r.emit::<TopicGamma>(&i).unwrap();
        r.emit::<TopicAlpha>(&i).unwrap();
        i = i.wrapping_add(1);
      }
    }));
  }
  {
    let (r, b, st) = (root.clone(), Arc::clone(&barrier), Arc::clone(&stop));
    threads.push(thread::spawn(move || {
      b.wait();
      for _ in 0..400 {
        let live = Arc::new(AtomicBool::new(true));
        let live_c = Arc::clone(&live);
        let d = r
          .on::<TopicBeta, _>(
            move |_| {
              let _ = live_c.load(Ordering::Acquire);
              Ok(())
            },
            EventOptions::default(),
          )
          .unwrap();
        r.emit::<TopicBeta>(&0).unwrap();
        d.dispose_sync().unwrap();
        live.store(false, Ordering::Release);
      }
      st.store(true, Ordering::Relaxed);
    }));
  }
  barrier.wait();
  for t in threads {
    t.join().unwrap();
  }
  assert!(!root.has_hooks_of::<TopicBeta>());
  assert!(!root.has_hooks_of::<TopicGamma>());
  assert!(alpha_hits.load(Ordering::Relaxed) > 0);
}

#[test]
fn once_listener_concurrent_register_and_emit_always_disposes_disposable() {
  let root = Context::new();
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  let child = rt.block_on(async {
    let f = root.use_component(noop_component("OnceOwner")).unwrap();
    f.await_active().await.unwrap();
    f
  });
  let child_ctx = child.ctx();
  let stop = Arc::new(AtomicBool::new(false));
  let fired = Arc::new(AtomicUsize::new(0));
  let barrier = Arc::new(Barrier::new(2));

  let emitter = {
    let (r, b, st) = (root.clone(), Arc::clone(&barrier), Arc::clone(&stop));
    thread::spawn(move || {
      b.wait();
      while !st.load(Ordering::Relaxed) {
        r.emit::<TopicAlpha>(&1).unwrap();
      }
    })
  };

  barrier.wait();
  let mut registered = 0usize;
  for _ in 0..500 {
    let f_cnt = Arc::clone(&fired);
    let _disp = child_ctx
      .once::<TopicAlpha, _>(
        move |_| {
          f_cnt.fetch_add(1, Ordering::Relaxed);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();
    registered += 1;
  }
  stop.store(true, Ordering::Relaxed);
  emitter.join().unwrap();

  // Final emit drains any once listeners that were registered after the emitter thread stopped.
  root.emit::<TopicAlpha>(&1).unwrap();
  assert_eq!(fired.load(Ordering::SeqCst), registered);
  assert_eq!(root.listener_count_of::<TopicAlpha>(), 0);

  rt.block_on(async {
    child.dispose().await.unwrap();
  });
}

#[test]
fn repeated_named_isolations_and_concurrent_adm_invalidation_stay_consistent() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  let (root, child) = rt.block_on(async {
    let root = Context::new();
    let _d = root.provide_named("adm_shared", Arc::new(77u32)).unwrap();
    let f = root.use_component(noop_component("AdmChild").with_inject(["adm_shared"])).unwrap();
    f.await_active().await.unwrap();
    (root, f)
  });

  // Exercise > 256 distinct named isolation versions to verify outer adm_named stays bounded.
  let base = child.ctx();
  let stop = Arc::new(AtomicBool::new(false));
  let barrier = Arc::new(Barrier::new(2));
  let mutator = {
    let (r, b, st) = (root.clone(), Arc::clone(&barrier), Arc::clone(&stop));
    thread::spawn(move || {
      let rt2 = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
      b.wait();
      for i in 0..100u32 {
        let d = r.provide_named("adm_churn", Arc::new(i)).unwrap();
        rt2.block_on(async {
          d.dispose().await.unwrap();
        });
      }
      st.store(true, Ordering::Relaxed);
    })
  };

  barrier.wait();
  for i in 0..400u32 {
    let iso = base.isolate_named(format!("iso_other_{i}"), Some(RealmId::new()));
    let val = iso.with_service_named::<u32, _>("adm_shared", |v| *v).unwrap();
    assert_eq!(val, 77);
  }
  while !stop.load(Ordering::Relaxed) {
    let val = base.with_service_named::<u32, _>("adm_shared", |v| *v).unwrap();
    assert_eq!(val, 77);
  }
  mutator.join().unwrap();

  rt.block_on(async {
    child.dispose().await.unwrap();
  });
}

#[tokio::test]
async fn component_startup_vs_concurrent_service_disposal_never_leaves_active_against_dead_service() {
  for iter in 0..40usize {
    let root = Context::new();
    let provider_alive = Arc::new(AtomicBool::new(false));
    let pa1 = Arc::clone(&provider_alive);
    let provider = root
      .use_component(
        Component::new(move |ctx| {
          pa1.store(true, Ordering::SeqCst);
          let pa2 = Arc::clone(&pa1);
          let disp = ctx.provide(Arc::new(SharedSvc(iter)))?;
          Ok(EffectOutput::children(vec![
            disp,
            ctx.effect(
              move || {
                Ok(EffectOutput::sync(move || {
                  pa2.store(false, Ordering::SeqCst);
                  Ok(())
                }))
              },
              Some("provider-alive-flag"),
            )?,
          ]))
        })
        .with_name("RaceProvider")
        .provide_service::<SharedSvc>(),
      )
      .unwrap();
    provider.await_active().await.unwrap();

    let consumer = root
      .use_component(
        Component::new(|ctx| {
          let _ = ctx.service::<SharedSvc>()?;
          Ok(EffectOutput::None)
        })
        .with_name("RaceConsumer")
        .with_inject([SharedSvc::NAME]),
      )
      .unwrap();

    // Race provider disposal against consumer startup.
    let dispose_fut = provider.dispose();
    let settle_fut = consumer.settle();
    let (disp_res, _) = tokio::join!(dispose_fut, settle_fut);
    disp_res.unwrap();
    root.flush().await;

    assert_eq!(provider.state(), FiberState::Disposed);
    assert!(!provider_alive.load(Ordering::SeqCst));
    assert_eq!(consumer.state(), FiberState::Pending, "consumer must not stay Active against a disposed provider on iter {iter}");
    consumer.dispose().await.unwrap();
  }
}

#[tokio::test]
async fn typed_provide_service_and_unboxed_async_ergonomics() {
  let root = Context::new();
  let disposed_flag = Arc::new(AtomicBool::new(false));
  let df = Arc::clone(&disposed_flag);

  // Component::new_async + provide_service::<AlphaService>() + EffectOutput::async_fn
  let prov = root
    .use_component(
      Component::new_async(move |ctx| {
        let df = Arc::clone(&df);
        async move {
          tokio::task::yield_now().await;
          let d = ctx.provide(Arc::new(AlphaService(99)))?;
          let async_d = ctx.effect(
            move || {
              Ok(EffectOutput::async_fn(move || async move {
                tokio::task::yield_now().await;
                df.store(true, Ordering::SeqCst);
                Ok(())
              }))
            },
            Some("async-fn-disposer"),
          )?;
          Ok(EffectOutput::children(vec![d, async_d]))
        }
      })
      .with_name("AsyncTypedProvider")
      .provide_service::<AlphaService>(),
    )
    .unwrap();
  prov.await_active().await.unwrap();
  assert_eq!(root.with_service::<AlphaService, _>(|s| s.0).unwrap(), 99);

  // Context::inject_async + Context::spawn_async
  let spawned_done = Arc::new(AtomicBool::new(false));
  let sd = Arc::clone(&spawned_done);
  let consumer = root
    .inject_async(Inject::empty().require::<AlphaService>(), move |ctx| {
      let sd = Arc::clone(&sd);
      async move {
        let v = ctx.with_service::<AlphaService, _>(|s| s.0)?;
        assert_eq!(v, 99);
        ctx.spawn_async(async move {
          tokio::task::yield_now().await;
          sd.store(true, Ordering::SeqCst);
        });
        Ok(EffectOutput::None)
      }
    })
    .unwrap();
  consumer.await_active().await.unwrap();
  root.flush().await;
  assert!(spawned_done.load(Ordering::SeqCst));

  consumer.dispose().await.unwrap();
  prov.dispose().await.unwrap();
  assert!(disposed_flag.load(Ordering::SeqCst));
}

#[tokio::test]
async fn synchronous_fiber_disposal_fast_path_completes_inline_and_scales() {
  use std::task::{Context as TaskContext, Poll, Waker};

  let root = Context::new();
  let sync_disposed = Arc::new(AtomicUsize::new(0));

  // 1. Structural check: an idle fiber with a synchronous disposer completes on the very first poll
  //    without parking or spawning a driver task.
  let sd = Arc::clone(&sync_disposed);
  let single = root
    .use_component(Component::new(move |_| {
      let sd = Arc::clone(&sd);
      Ok(EffectOutput::sync(move || {
        sd.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }))
    }))
    .unwrap();
  single.await_active().await.unwrap();
  let mut fut = single.dispose();
  let waker = Waker::noop();
  let mut cx = TaskContext::from_waker(waker);
  assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(()))), "idle fiber with only sync disposer must complete inline on first poll");
  assert_eq!(single.state(), FiberState::Disposed);
  assert_eq!(sync_disposed.load(Ordering::SeqCst), 1);

  // 2. 500 synchronous fiber lifecycles complete cleanly with zero leaked watchers/providers/runtimes.
  let t0 = std::time::Instant::now();
  for i in 0..500usize {
    let sd = Arc::clone(&sync_disposed);
    let comp = Component::new(move |_| {
      let sd = Arc::clone(&sd);
      Ok(EffectOutput::sync(move || {
        sd.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }))
    })
    .with_name(format!("SyncFastFiber{i}"));
    let f = root.use_component(comp).unwrap();
    f.await_active().await.unwrap();
    f.dispose().await.unwrap();
    assert_eq!(f.state(), FiberState::Disposed);
  }
  let elapsed_ms = t0.elapsed().as_secs_f64() * 1e3;
  eprintln!("500 sync fiber lifecycles: {elapsed_ms:.3} ms");
  assert_eq!(sync_disposed.load(Ordering::SeqCst), 501);
  assert_eq!(root.components().len(), 0);
  assert_eq!(root.components().subscriber_bucket_count(), 0);
  assert_eq!(root.components().provider_bucket_count(), 0);
}

#[test]
fn event_bus_concurrent_emit_and_remove_reclaims_idle_listeners() {
  struct HotTopic;
  impl EventKey for HotTopic {
    const NAME: &'static str = "perf/hot-topic";
    type Mode = SyncMode;
    type Payload = usize;
    type Output = ();
  }
  struct ChurnTopic;
  impl EventKey for ChurnTopic {
    const NAME: &'static str = "perf/churn-topic";
    type Mode = SyncMode;
    type Payload = usize;
    type Output = ();
  }

  let root = Context::new();
  let hot_hits = Arc::new(AtomicUsize::new(0));
  let hh = Arc::clone(&hot_hits);
  let hot_disp = root
    .on::<HotTopic, _>(
      move |v| {
        hh.fetch_add(*v, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let barrier = Arc::new(Barrier::new(4));
  let mut handles = Vec::new();
  for _ in 0..3 {
    let r = root.clone();
    let b = Arc::clone(&barrier);
    let s = Arc::clone(&stop);
    handles.push(std::thread::spawn(move || {
      b.wait();
      let mut n = 0usize;
      while !s.load(Ordering::Acquire) {
        r.emit::<HotTopic>(&1).unwrap();
        n += 1;
      }
      n
    }));
  }

  let churn_ctx = root.clone();
  let b_churn = Arc::clone(&barrier);
  let s_churn = Arc::clone(&stop);
  let churn_handle = std::thread::spawn(move || {
    b_churn.wait();
    for i in 0..500usize {
      let d = churn_ctx.on::<ChurnTopic, _>(move |_| Ok(()), EventOptions::default()).unwrap();
      if i % 5 == 0 {
        churn_ctx.emit::<ChurnTopic>(&i).unwrap();
      }
      d.dispose_sync().unwrap();
    }
    s_churn.store(true, Ordering::Release);
  });

  churn_handle.join().unwrap();
  let total_emits: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
  assert!(total_emits > 0);
  assert_eq!(hot_hits.load(Ordering::Relaxed), total_emits);

  // Verify removing the last listener reclaims cached snapshots when idle.
  let captured = Arc::new(vec![0u8; 64]);
  let weak_captured = Arc::downgrade(&captured);
  let d_cap = root
    .on::<ChurnTopic, _>(
      move |_| {
        let _ = captured.len();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  root.emit::<ChurnTopic>(&1).unwrap();
  hot_disp.dispose_sync().unwrap();
  d_cap.dispose_sync().unwrap();
  assert_eq!(weak_captured.strong_count(), 0, "idle EventBus must reclaim cached listener snapshots when last listener is removed");
}

#[test]
fn event_bus_stripe_cache_stays_bounded_above_512_distinct_active_topics() {
  struct MissingTopic;
  impl EventKey for MissingTopic {
    const NAME: &'static str = "bound/missing";
    type Mode = SyncMode;
    type Payload = ();
    type Output = ();
  }

  macro_rules! for_600_topics {
    ($cb:ident $(, $arg:expr)*) => {{
      macro_rules! ten {
        ($p1:literal, $p2:literal) => {
          $cb!($($arg,)* concat!($p1, $p2, "0"));
          $cb!($($arg,)* concat!($p1, $p2, "1"));
          $cb!($($arg,)* concat!($p1, $p2, "2"));
          $cb!($($arg,)* concat!($p1, $p2, "3"));
          $cb!($($arg,)* concat!($p1, $p2, "4"));
          $cb!($($arg,)* concat!($p1, $p2, "5"));
          $cb!($($arg,)* concat!($p1, $p2, "6"));
          $cb!($($arg,)* concat!($p1, $p2, "7"));
          $cb!($($arg,)* concat!($p1, $p2, "8"));
          $cb!($($arg,)* concat!($p1, $p2, "9"));
        };
      }
      macro_rules! hundred {
        ($p1:literal) => {
          ten!($p1, "0");
          ten!($p1, "1");
          ten!($p1, "2");
          ten!($p1, "3");
          ten!($p1, "4");
          ten!($p1, "5");
          ten!($p1, "6");
          ten!($p1, "7");
          ten!($p1, "8");
          ten!($p1, "9");
        };
      }
      hundred!("bound/0");
      hundred!("bound/1");
      hundred!("bound/2");
      hundred!("bound/3");
      hundred!("bound/4");
      hundred!("bound/5");
    }};
  }
  macro_rules! register_and_emit_1 {
    ($root:expr, $hits:expr, $disps:expr, $name:expr) => {{
      struct T;
      impl EventKey for T {
        const NAME: &'static str = $name;
        type Mode = SyncMode;
        type Payload = ();
        type Output = ();
      }
      let h = Arc::clone(&$hits);
      $disps.push(
        $root
          .on::<T, _>(
            move |_| {
              h.fetch_add(1, Ordering::Relaxed);
              Ok(())
            },
            EventOptions::default(),
          )
          .unwrap(),
      );
      $root.emit::<T>(&()).unwrap();
    }};
  }
  macro_rules! emit_only_1 {
    ($root:expr, $name:expr) => {{
      struct T;
      impl EventKey for T {
        const NAME: &'static str = $name;
        type Mode = SyncMode;
        type Payload = ();
        type Output = ();
      }
      $root.emit::<T>(&()).unwrap();
    }};
  }

  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let mut disps = Vec::with_capacity(600);

  for_600_topics!(register_and_emit_1, root, hits, disps);
  assert_eq!(hits.load(Ordering::SeqCst), 600);

  // Emit all 600 distinct topics at a single stable epoch so every snapshot attempts to cache.
  for_600_topics!(emit_only_1, root);
  root.emit::<MissingTopic>(&()).unwrap();

  assert_eq!(hits.load(Ordering::SeqCst), 1200);
  let max_entries = root.events().max_stripe_cache_len();
  assert!(max_entries <= 512, "EventStripe cache must stay bounded at <= 512 entries, got {max_entries}");
  assert!(max_entries > 0, "EventStripe cache should remain active after bounded rollover");

  for d in disps {
    d.dispose_sync().unwrap();
  }
  assert_eq!(root.events().max_stripe_cache_len(), 0);
}
