use crate::common::{Counter, EventLog, Flag, Gate, Slot, async_disposer, mount, noop_component, provide_named_component, silence_errors, sync_component};
use crate::{define_event, define_service};
use cordis_core::{Component, Context, CoreError, Disposable, EffectOutput, EventKey, EventOptions, Fiber, FiberOptions, FiberSnapshot, FiberState, Inject, RealmId, Service, SyncMode};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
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

async fn timed<F: Future>(fut: F, msg: &str) -> F::Output {
  tokio::time::timeout(Duration::from_secs(2), fut).await.expect(msg)
}

fn on_count<E>(ctx: &Context, counter: &Counter) -> Disposable
where
  E: EventKey<Mode = SyncMode, Output = ()>,
  E::Payload: 'static,
{
  let c = counter.clone();
  ctx
    .on::<E, _>(
      move |_| {
        c.inc();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap()
}

fn once_count<E>(ctx: &Context, counter: &Counter) -> Disposable
where
  E: EventKey<Mode = SyncMode, Output = ()>,
  E::Payload: 'static,
{
  let c = counter.clone();
  ctx
    .once::<E, _>(
      move |_| {
        c.inc();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap()
}

// ============================================================================
// Concurrency, event ordering, and admission indexing
// ============================================================================

#[test]
fn strict_prepend_and_append_order_across_interleaved_updates() {
  let root = Context::new();
  let log = EventLog::<String>::new();

  let register = |label: &str, prepend: bool| {
    let (log, label) = (log.clone(), label.to_owned());
    root
      .on::<OrderEvent, _>(
        move |_| {
          log.push(label.clone());
          Ok(())
        },
        EventOptions { prepend, global: false },
      )
      .unwrap()
  };

  let mut disposables: Vec<(&str, Disposable)> =
    vec![("a1", register("a1", false)), ("p1", register("p1", true)), ("a2", register("a2", false)), ("p2", register("p2", true)), ("a3", register("a3", false)), ("p3", register("p3", true))];

  root.emit::<OrderEvent>(&1).unwrap();
  assert_eq!(log.take(), vec!["p3", "p2", "p1", "a1", "a2", "a3"]);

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
  assert_eq!(log.snapshot(), vec!["p4", "p3", "p1", "a1", "a3", "a4"]);

  let bail_hits = EventLog::<&'static str>::new();
  let (bh1, bh2) = (bail_hits.clone(), bail_hits.clone());
  let _b1 = root
    .on::<BailOrderEvent, _>(
      move |_| {
        bh1.push("append");
        Ok(Some(1))
      },
      EventOptions::default(),
    )
    .unwrap();
  let _b2 = root
    .on::<BailOrderEvent, _>(
      move |_| {
        bh2.push("prepend");
        Ok(Some(2))
      },
      EventOptions::prepend(),
    )
    .unwrap();
  assert_eq!(root.bail::<BailOrderEvent, _>(&0).unwrap(), Some(2));
  assert_eq!(bail_hits.snapshot(), vec!["prepend"]);

  for (_, d) in disposables {
    d.dispose_sync().unwrap();
  }
  assert_eq!(root.listener_count(OrderEvent::NAME), 0);
  assert!(!root.has_hooks(OrderEvent::NAME));
}

#[test]
fn reentrant_unregister_and_register_during_emit() {
  let root = Context::new();
  let called = EventLog::<&'static str>::new();
  let (self_handle, next_handle, late_handle) = (Slot::<Disposable>::new(), Slot::<Disposable>::new(), Slot::<Disposable>::new());

  let (root_a, called_a, self_a, next_a, late_a) = (root.clone(), called.clone(), self_handle.clone(), next_handle.clone(), late_handle.clone());
  self_handle.set(
    root
      .on::<OrderEvent, _>(
        move |_| {
          called_a.push("a");
          if let Some(d) = self_a.take() {
            d.dispose_sync()?;
          }
          if let Some(d) = next_a.take() {
            d.dispose_sync()?;
          }
          let called_c = called_a.clone();
          let d_c = root_a.on::<OrderEvent, _>(
            move |_| {
              called_c.push("c");
              Ok(())
            },
            EventOptions::default(),
          )?;
          late_a.set(d_c);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap(),
  );

  let (called_b, called_d) = (called.clone(), called.clone());
  next_handle.set(
    root
      .on::<OrderEvent, _>(
        move |_| {
          called_b.push("b");
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap(),
  );
  let _d_d = root
    .on::<OrderEvent, _>(
      move |_| {
        called_d.push("d");
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  root.emit::<OrderEvent>(&1).unwrap();
  assert_eq!(called.take(), vec!["a", "d"]);

  root.emit::<OrderEvent>(&2).unwrap();
  assert_eq!(called.snapshot(), vec!["d", "c"]);

  if let Some(d) = late_handle.take() {
    d.dispose_sync().unwrap();
  }
}

#[tokio::test]
async fn duplicate_dependent_fiber_suppression_and_multi_service_notify() {
  let root = Context::new();
  let svc_a = root.provide_named("svc_a", Arc::new(1usize)).unwrap();
  let svc_b = root.provide_named("svc_b", Arc::new(2usize)).unwrap();

  let exec_count = Counter::new();
  let ec = exec_count.clone();
  let comp = sync_component("multi_dep", move |ctx| {
    assert_eq!(*ctx.service_named::<usize>("svc_a")? + *ctx.service_named::<usize>("svc_b")?, 3);
    ec.inc();
    Ok(())
  })
  .with_inject(Inject::from(["svc_a", "svc_b"]));

  let fibers: Vec<_> = (0..8).map(|_| root.use_component(comp.clone()).unwrap()).collect();
  root.flush().await;
  assert_eq!(exec_count.get(), 8);
  assert_eq!(root.get(&comp).unwrap().fibers().len(), 8);

  root.notify(&["svc_a", "svc_b"]);
  root.flush().await;
  assert_eq!(exec_count.get(), 8);

  svc_a.dispose().await.unwrap();
  svc_b.dispose().await.unwrap();
  root.flush().await;

  for fiber in fibers {
    fiber.dispose().await.unwrap();
  }
  assert!(root.get(&comp).is_none());
}

#[test]
fn concurrent_read_emit_and_service_resolution_safety() {
  let root = Context::new();
  let _svc_disp = root.provide(Arc::new(SharedSvc(1))).unwrap();
  let comp = noop_component("reader_comp");
  let _fiber = root.use_component(comp.clone()).unwrap();

  let total_hits = Counter::new();
  let base_disposables: Vec<_> = (0..8).map(|_| on_count::<OrderEvent>(&root, &total_hits)).collect();

  let barrier = Arc::new(Barrier::new(5));
  let mut handles = Vec::new();
  for t in 0..4usize {
    let (ctx, comp, barrier) = (root.clone(), comp.clone(), Arc::clone(&barrier));
    handles.push(thread::spawn(move || {
      barrier.wait();
      for i in 0..500 {
        assert!(ctx.service::<SharedSvc>().unwrap().0 >= 1);
        assert!(ctx.has_component(&comp));
        assert!(ctx.component_count() > 0);
        ctx.emit::<OrderEvent>(&(t * 1000 + i)).unwrap();
      }
    }));
  }

  let (ctx, bar) = (root.clone(), Arc::clone(&barrier));
  handles.push(thread::spawn(move || {
    bar.wait();
    for i in 0..100 {
      ctx.set_service(Arc::new(SharedSvc(i + 2))).unwrap();
      let d = ctx.on::<OrderEvent, _>(|_| Ok::<(), CoreError>(()), EventOptions::prepend()).unwrap();
      d.dispose_sync().unwrap();
    }
  }));

  for h in handles {
    h.join().unwrap();
  }
  assert!(total_hits.get() >= 4 * 500 * 8);
  for d in base_disposables {
    d.dispose_sync().unwrap();
  }
}

#[tokio::test]
async fn admission_snapshot_invalidates_across_provide_dispose_isolate_replace_and_update() {
  define_service!(Alpha(&'static str), "alpha");
  define_service!(Beta(&'static str), "beta");

  let root = Context::new();
  let alpha_provider = mount(&root, sync_component("alpha", |c| c.provide(Arc::new(Alpha("a1"))).map(|_| ()))).await;
  let beta_provider = mount(&root, sync_component("beta", |c| c.provide(Arc::new(Beta("b1"))).map(|_| ()))).await;

  let child_ctx_slot = Slot::new();
  let slot_cb = child_ctx_slot.clone();
  let comp_v1 = Component::with_config::<usize, _>(move |ctx, _cfg| {
    let slot = slot_cb.clone();
    let _child = ctx.use_component(sync_component("child", move |c| {
      slot.set(c);
      Ok(())
    }))?;
    let _u = ctx.fiber().on_update(|_next, _restart| Box::pin(async { Ok(()) }))?;
    Ok(EffectOutput::None)
  })
  .with_name("parent_holder")
  .with_inject(["alpha"]);

  let parent_fiber = root.use_component_with(comp_v1.clone(), Arc::new(1usize), FiberOptions::default()).unwrap();
  parent_fiber.await_active().await.unwrap();
  root.flush().await;

  let child_ctx = child_ctx_slot.take().unwrap();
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

  let child_ctx_slot_v2 = Slot::new();
  let slot_v2_cb = child_ctx_slot_v2.clone();
  let comp_v2 = Component::with_config::<usize, _>(move |ctx, _cfg| {
    let slot = slot_v2_cb.clone();
    let _child = ctx.use_component(sync_component("child_v2", move |c| {
      slot.set(c);
      Ok(())
    }))?;
    Ok(EffectOutput::None)
  })
  .with_name("parent_holder")
  .with_inject(["beta"]);

  assert_eq!(root.replace(&comp_v1, comp_v2).len(), 1);
  parent_fiber.await_active().await.unwrap();
  root.flush().await;

  let child_ctx_v2 = child_ctx_slot_v2.take().unwrap();
  assert_eq!(child_ctx_v2.service::<Beta>().unwrap().0, "b1");
  assert!(matches!(child_ctx_v2.service::<Alpha>().unwrap_err(), CoreError::NotInjected(_)));

  beta_provider.dispose().await.unwrap();
  root.flush().await;
  assert!(matches!(parent_fiber.ctx().service::<Beta>().unwrap_err(), CoreError::InactiveContext(_)));

  let beta_provider_2 = mount(&root, sync_component("beta2", |c| c.provide(Arc::new(Beta("b2"))).map(|_| ()))).await;
  parent_fiber.await_active().await.unwrap();
  root.flush().await;
  assert_eq!(parent_fiber.ctx().service::<Beta>().unwrap().0, "b2");

  let wrong_disp = root.provide_named("wrong_type", Arc::new(42u32)).unwrap();
  root
    .inject(["wrong_type"], |ctx| {
      assert!(matches!(ctx.service_named::<String>("wrong_type").unwrap_err(), CoreError::TypeMismatch { .. }));
      Ok(EffectOutput::None)
    })
    .unwrap()
    .await_active()
    .await
    .unwrap();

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
    leaf_ctx = mount(&leaf_ctx, noop_component("deep")).await.ctx();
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
  let ran = Flag::new();
  let ran_cb = ran.clone();
  root.spawn(Box::pin(async move {
    ran_cb.set();
  }));
  assert!(!ran.get());
  root.tick().await;
  assert!(ran.get());

  let disposed = Flag::new();
  let disposed_cb = disposed.clone();
  let fiber = mount(
    &root,
    Component::new(move |_| {
      let d = disposed_cb.clone();
      Ok(EffectOutput::sync(move || {
        d.set();
        Ok(())
      }))
    }),
  )
  .await;

  let dispose_fut = fiber.dispose();
  root.flush().await;
  assert!(!disposed.get(), "Fiber::dispose must stay lazy until polled");
  dispose_fut.await.unwrap();
  assert!(disposed.get());
}

#[tokio::test]
async fn lazy_admission_scales_with_hundreds_of_child_fibers_and_preserves_isolation() {
  let root = Context::new();
  let non_isolated: Vec<_> = (0..200).map(|i| root.extend().use_component(noop_component(&format!("child-{i}"))).unwrap().ctx()).collect();

  let iso_with_provider = root.isolate_named(SharedSvc::NAME, None);
  let iso_with_provider_children: Vec<_> = (0..25).map(|i| iso_with_provider.use_component(noop_component(&format!("iso-a-{i}"))).unwrap().ctx()).collect();

  let iso_empty = root.isolate_named(SharedSvc::NAME, None);
  let iso_empty_children: Vec<_> = (0..25).map(|i| iso_empty.use_component(noop_component(&format!("iso-b-{i}"))).unwrap().ctx()).collect();

  root.flush().await;
  assert!(matches!(root.service::<SharedSvc>().unwrap_err(), CoreError::NotProvided(_)));
  assert!(non_isolated[0].service::<SharedSvc>().is_err());
  assert!(iso_with_provider_children[0].service::<SharedSvc>().is_err());

  let root_disp = root.provide(Arc::new(SharedSvc(1))).unwrap();
  let _iso_disp = iso_with_provider.provide(Arc::new(SharedSvc(99))).unwrap();

  for ctx in &non_isolated {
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
  for ctx in &non_isolated {
    assert!(ctx.service::<SharedSvc>().is_err());
    assert!(ctx.service_named::<SharedSvc>(SharedSvc::NAME).is_err());
  }
  assert_eq!(iso_with_provider_children[0].service::<SharedSvc>().unwrap().0, 99);

  let _root_disp2 = root.provide(Arc::new(SharedSvc(2))).unwrap();
  for ctx in &non_isolated {
    assert_eq!(ctx.service::<SharedSvc>().unwrap().0, 2);
  }
}

// ============================================================================
// Incremental provider/subscriber indexes and isolated root fast paths
// ============================================================================

#[tokio::test]
async fn deep_linear_chain_mount_cycle_detection_replace_and_live_provide() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);

  let chain_len = 200usize;
  let mut active_fibers = Vec::with_capacity(chain_len);
  for i in 0..chain_len {
    let prov = format!("chain_{i}");
    let p_c = prov.clone();
    let mut comp = sync_component(&format!("Chain{i}"), move |ctx| ctx.provide_named(p_c.clone(), Arc::new(i)).map(|_| ())).with_provide([prov]);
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
    pending_fibers.push(root.use_component(comp.clone()).unwrap());
    pending_comps.push(comp);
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
  match root.try_replace(&pending_comps[depth - 1], bad_last).expect_err("expected try_replace cycle rejection") {
    CoreError::CircularDependency { ref cycle, .. } => {
      assert_eq!(cycle.first().map(String::as_str), Some("P79Bad"));
      assert_eq!(cycle.last().map(String::as_str), Some("P79Bad"));
      assert_eq!(cycle.len(), depth + 1);
    }
    other => panic!("expected CircularDependency, got {other:?}"),
  }

  let fb = mount(&root, provide_named_component("LiveB", "live_b", 1u32)).await;
  let f_live_self = root.use_component(provide_named_component("LiveSelf", "live_b", 2u32).with_inject(["live_b"])).unwrap();
  let live_err = f_live_self.await_active().await.unwrap_err();
  assert!(matches!(live_err, CoreError::CircularDependency { ref cycle, .. } if *cycle == vec!["LiveSelf".to_owned(), "LiveSelf".to_owned()]), "got: {live_err:?}");

  f_live_self.dispose().await.unwrap();
  fb.dispose().await.unwrap();
  for f in pending_fibers.into_iter().rev().chain(active_fibers.into_iter().rev()) {
    f.dispose().await.unwrap();
  }
  root.flush().await;
  assert_eq!((root.provider_bucket_count(), root.subscriber_bucket_count()), (0, 0));
}

#[tokio::test]
async fn independent_mounts_and_lifo_teardown_after_mid_removals() {
  let root = Context::new();
  let fibers: Vec<_> = (0..500).map(|i| root.use_component(noop_component(&format!("Indep{i}"))).unwrap()).collect();
  root.flush().await;
  assert!(fibers.iter().all(|f| f.state() == FiberState::Active));
  assert_eq!((root.provider_bucket_count(), root.subscriber_bucket_count()), (0, 0));

  let order = EventLog::<usize>::new();
  let order_c = order.clone();
  let f = mount(
    &root,
    sync_component("LifoCheck", move |ctx| {
      let mut disps = Vec::new();
      for i in 0..6 {
        let log = order_c.clone();
        disps.push(ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              log.push(i);
              Ok(())
            }))
          },
          None,
        )?);
      }
      disps[1].dispose_sync().unwrap();
      disps[4].dispose_sync().unwrap();
      Ok(())
    }),
  )
  .await;
  assert_eq!(order.take(), vec![1, 4]);

  f.dispose().await.unwrap();
  assert_eq!(order.snapshot(), vec![5, 3, 2, 0]);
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
  let (f1_runs, f2_runs) = (Counter::new(), Counter::new());

  let counting = |name: &'static str, c: &Counter, dep: &'static str| {
    let c = c.clone();
    sync_component(name, move |_| {
      c.inc();
      Ok(())
    })
    .with_inject([dep])
  };

  let comp1 = counting("DeferredF1", &f1_runs, "deferred_svc");
  let f1 = root.use_component(comp1.clone()).unwrap();
  root.flush().await;
  assert_eq!(root.realm_of("deferred_svc"), Some(RealmId::SHARED));
  assert_eq!(f1.state(), FiberState::Pending);
  assert_eq!(root.subscriber_bucket_count(), 1);

  let iso = root.isolate_named("deferred_svc", None);
  let f2 = iso.use_component(counting("DeferredF2", &f2_runs, "deferred_svc")).unwrap();
  root.flush().await;
  assert_eq!(f2.state(), FiberState::Pending);

  let _d_root = root.provide_named("deferred_svc", Arc::new(1u32)).unwrap();
  root.flush().await;
  assert_eq!((f1.state(), f1_runs.get(), f2.state(), f2_runs.get()), (FiberState::Active, 1, FiberState::Pending, 0));

  let _d_iso = iso.provide_named("deferred_svc", Arc::new(2u32)).unwrap();
  root.flush().await;
  assert_eq!((f2.state(), f2_runs.get(), f1_runs.get()), (FiberState::Active, 1, 1));

  let f1_new_runs = Counter::new();
  root.try_replace(&comp1, counting("DeferredF1V2", &f1_new_runs, "new_dep")).unwrap();
  root.flush().await;
  assert_eq!((f1.state(), root.subscriber_bucket_count()), (FiberState::Pending, 2));

  root.notify(&["deferred_svc"]);
  root.flush().await;
  assert_eq!((f1.state(), f1_new_runs.get()), (FiberState::Pending, 0));

  let _d_new = root.provide_named("new_dep", Arc::new(3u32)).unwrap();
  root.flush().await;
  assert_eq!((f1.state(), f1_new_runs.get()), (FiberState::Active, 1));

  f1.dispose().await.unwrap();
  f2.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(root.subscriber_bucket_count(), 0);
}

#[tokio::test]
async fn unrelated_notify_and_set_service_with_1000_mounted_fibers() {
  let root = Context::new();
  let wake_count = Counter::new();
  let fibers: Vec<_> = (0..1000)
    .map(|i| {
      let wc = wake_count.clone();
      root
        .use_component(
          sync_component(&format!("Sub{i}"), move |_| {
            wc.inc();
            Ok(())
          })
          .with_inject(["s0", "s1", "s2", "s3"]),
        )
        .unwrap()
    })
    .collect();
  root.flush().await;
  assert_eq!(root.subscriber_bucket_count(), 4);

  let _d_unrel = root.provide(Arc::new(AlphaService(0))).unwrap();
  for i in 1..=1000u32 {
    root.notify(&[AlphaService::NAME]);
    root.set_service(Arc::new(AlphaService(i))).unwrap();
  }
  root.flush().await;
  assert_eq!(wake_count.get(), 0);

  for f in fibers {
    f.dispose().await.unwrap();
  }
  root.flush().await;
  assert_eq!(root.subscriber_bucket_count(), 0);
}

// ============================================================================
// Core bug regressions (check deadlock, late parent services, set_service, root update, mixed topics)
// ============================================================================

#[tokio::test]
async fn service_check_reading_fiber_state_does_not_deadlock_on_startup() {
  let root = Context::new();
  let _aux = root.provide(Arc::new(AuxThresholdSvc(5))).unwrap();
  let _guarded = root.provide(Arc::new(CheckReadsFiberSvc { checks: AtomicUsize::new(0) })).unwrap();

  let observed = Counter::new();
  let observed_c = observed.clone();
  let passing_comp = Component::with_config::<u32, _>(move |ctx, cfg| {
    assert!(ctx.service::<CheckReadsFiberSvc>()?.checks.load(Ordering::SeqCst) > 0);
    observed_c.set(*cfg as usize);
    Ok(EffectOutput::None)
  })
  .with_name("PassingConsumer")
  .with_inject([CheckReadsFiberSvc::NAME]);

  let passing = root.use_component_with(passing_comp, Arc::new(10u32), Default::default()).unwrap();
  timed(passing.await_active(), "fiber startup must not deadlock when Service::check reads fiber state").await.unwrap();
  assert_eq!(observed.get(), 10);

  let gated_observed = Counter::new();
  let gated_c = gated_observed.clone();
  let gated_comp = Component::with_config::<u32, _>(move |ctx, cfg| {
    let _svc = ctx.service::<CheckReadsFiberSvc>()?;
    gated_c.set(*cfg as usize);
    Ok(EffectOutput::None)
  })
  .with_name("GatedConsumer")
  .with_inject([CheckReadsFiberSvc::NAME]);

  let gated = root.use_component_with(gated_comp, Arc::new(2u32), Default::default()).unwrap();
  assert_eq!(timed(gated.settle(), "pending settle must not deadlock when Service::check reads fiber state").await, FiberSnapshot::Pending { missing: vec![CheckReadsFiberSvc::NAME.to_owned()] });
  assert_eq!(gated_observed.get(), 0);

  timed(gated.update(Arc::new(7u32)), "update must not deadlock when Service::check reads fiber state").await.unwrap();
  root.notify(&[CheckReadsFiberSvc::NAME]);
  timed(gated.await_active(), "re-evaluation after notify must not deadlock").await.unwrap();
  assert_eq!((gated.state(), gated_observed.get()), (FiberState::Active, 7));
}

#[tokio::test]
async fn child_and_grandchild_fibers_see_non_root_parent_services_added_after_mounting() {
  let root = Context::new();
  let (child_slot, grandchild_slot, isolated_slot) = (Slot::new(), Slot::new(), Slot::new());
  let (cs, gs, is) = (child_slot.clone(), grandchild_slot.clone(), isolated_slot.clone());

  let parent = mount(
    &root,
    sync_component("NonRootParent", move |parent_ctx| {
      let gc_slot = gs.clone();
      let child = parent_ctx.use_component(sync_component("Child", move |child_ctx| {
        gc_slot.set(child_ctx.use_component(noop_component("Grandchild"))?);
        Ok(())
      }))?;
      cs.set(child);
      is.set(parent_ctx.isolate::<LateParentSvc>(Some(RealmId::new())).use_component(noop_component("IsolatedChild"))?);
      Ok(())
    }),
  )
  .await;

  let child = child_slot.take().expect("child mounted");
  child.await_active().await.unwrap();
  let grandchild = grandchild_slot.take().expect("grandchild mounted");
  grandchild.await_active().await.unwrap();
  let iso_child = isolated_slot.take().expect("isolated child mounted");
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
  assert!(v1_weak.strong_count() > 0 && root.get_service::<GateSvc>().is_none());

  let observed = EventLog::<&'static str>::new();
  let observed_c = observed.clone();
  let consumer = root
    .use_component(
      sync_component("GateConsumer", move |ctx| {
        observed_c.push(ctx.service::<GateSvc>()?.tag);
        Ok(())
      })
      .with_inject([GateSvc::NAME]),
    )
    .unwrap();
  assert_eq!(timed(consumer.settle(), "settle pending").await, FiberSnapshot::Pending { missing: vec![GateSvc::NAME.to_owned()] });

  let v2 = Arc::new(GateSvc { allow: true, tag: "v2" });
  let v2_weak = Arc::downgrade(&v2);
  root.set_service(v2).unwrap();
  assert_eq!(v1_weak.strong_count(), 0, "replaced Arc<S> must be dropped immediately");
  assert_eq!(root.get_service::<GateSvc>().unwrap().tag, "v2");

  timed(consumer.await_active(), "consumer active").await.unwrap();
  assert_eq!(observed.snapshot(), vec!["v2"]);

  root.set_service(Arc::new(GateSvc { allow: false, tag: "v3" })).unwrap();
  assert_eq!(v2_weak.strong_count(), 0, "v2 Arc<S> must be dropped immediately after second set");
  assert!(root.get_service::<GateSvc>().is_none());
  assert_eq!(timed(consumer.settle(), "consumer back to pending").await, FiberSnapshot::Pending { missing: vec![GateSvc::NAME.to_owned()] });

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
  let effect_disposed = Counter::new();
  let ed = effect_disposed.clone();
  let _eff = root
    .effect(
      move || {
        Ok(EffectOutput::sync(move || {
          ed.inc();
          Ok(())
        }))
      },
      Some("root-keep-alive"),
    )
    .unwrap();

  let gen_before = root.fiber().generation();

  let assert_root_preserved = |expected: u32| {
    assert_eq!(root.fiber().state(), FiberState::Active);
    assert_eq!(*root.fiber().config().downcast::<u32>().unwrap(), expected);
    assert_eq!(root.fiber().generation(), gen_before);
    assert_eq!(root.get_service::<RootKeepAliveSvc>().unwrap().0, 9);
    assert_eq!(effect_disposed.get(), 0);
  };

  timed(root.fiber().update(Arc::new(42u32)), "root update without hooks must not hang").await.unwrap();
  assert_eq!(root.fiber().ctx().fiber(), root.fiber());
  assert_root_preserved(42);

  let hook_seen = EventLog::<u32>::new();
  let hook_seen_c = hook_seen.clone();
  let _hook = root
    .fiber()
    .on_update(move |cfg, next| {
      let seen = hook_seen_c.clone();
      Box::pin(async move {
        let val = *cfg.downcast::<u32>().expect("u32 config");
        seen.push(val);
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
    timed(root.fiber().update(Arc::new(expected)), "root update must not hang").await.unwrap();
    assert_root_preserved(expected);
  }

  let err = timed(root.fiber().update(Arc::new(200u32)), "rejected root update must not hang").await.unwrap_err();
  assert!(err.to_string().contains("root update rejected"), "got: {err}");
  assert_root_preserved(100);
  assert_eq!(hook_seen.snapshot(), vec![50, 100, 200]);
}

#[test]
fn shared_name_distinct_typed_keys_cache_mixed_fallback_and_recover() {
  let root = Context::new();
  let (void_hits, opt_hits) = (EventLog::<u32>::new(), EventLog::<u32>::new());

  let vh = void_hits.clone();
  let d_void = root
    .on::<SharedTopicVoid, _>(
      move |v| {
        vh.push(*v);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let oh = opt_hits.clone();
  let d_opt = root
    .on::<SharedTopicOpt, _>(
      move |v| {
        oh.push(*v);
        Ok(Some(*v * 2))
      },
      EventOptions::default(),
    )
    .unwrap();

  assert_eq!((root.listener_count_of::<SharedTopicVoid>(), root.listener_count_of::<SharedTopicOpt>()), (2, 2));
  for i in 1..=20u32 {
    root.emit::<SharedTopicVoid>(&i).unwrap();
  }
  assert_eq!((void_hits.len(), opt_hits.len()), (20, 20));

  let str_hits = Counter::new();
  let d_str = on_count::<SharedTopicStr>(&root, &str_hits);

  let agg = root.emit::<SharedTopicVoid>(&99).unwrap_err();
  assert_eq!(agg.errors.len(), 1);
  assert!(agg.errors[0].contains("type mismatch"), "got: {}", agg.errors[0]);
  assert_eq!(void_hits.snapshot().last().copied(), Some(99));
  assert_eq!(opt_hits.snapshot().last().copied(), Some(99));
  assert_eq!(str_hits.get(), 0);

  let agg_str = root.emit::<SharedTopicStr>(&"hello".to_owned()).unwrap_err();
  assert_eq!(agg_str.errors.len(), 2);
  assert_eq!(str_hits.get(), 1);

  d_str.dispose_sync().unwrap();
  d_opt.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<SharedTopicVoid>(), 1);
  root.emit::<SharedTopicVoid>(&123).unwrap();
  assert_eq!(void_hits.snapshot().last().copied(), Some(123));

  d_void.dispose_sync().unwrap();
  assert_eq!((root.listener_count_of::<SharedTopicVoid>(), root.listener_count_of::<SharedTopicOpt>(), root.listener_count_of::<SharedTopicStr>()), (0, 0, 0));
}

#[test]
fn multi_topic_insert_remove_once_and_concurrent_mutations() {
  let root = Context::new();
  let (alpha_hits, beta_hits, gamma_once_hits) = (Counter::new(), Counter::new(), Counter::new());
  let d_alpha = on_count::<TopicAlpha>(&root, &alpha_hits);
  let d_beta = on_count::<TopicBeta>(&root, &beta_hits);

  let threads: Vec<_> = (0..4)
    .map(|tid| {
      let (root, gh) = (root.clone(), gamma_once_hits.clone());
      thread::spawn(move || {
        for i in 0..200u32 {
          let d1 = root.on::<TopicAlpha, _>(|_| Ok(()), EventOptions::default()).unwrap();
          let _d_once = once_count::<TopicGamma>(&root, &gh);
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

  assert_eq!((alpha_hits.get(), beta_hits.get(), gamma_once_hits.get()), (800, 800, 800));
  assert_eq!((root.listener_count_of::<TopicAlpha>(), root.listener_count_of::<TopicBeta>(), root.listener_count_of::<TopicGamma>()), (1, 1, 0));

  d_alpha.dispose_sync().unwrap();
  d_beta.dispose_sync().unwrap();
  assert!(!root.has_hooks_of::<TopicAlpha>() && !root.has_hooks_of::<TopicBeta>() && !root.has_hooks_of::<TopicGamma>());

  let re_hit = Counter::new();
  let rh = re_hit.clone();
  let d_re = root
    .once::<TopicGamma, _>(
      move |v| {
        rh.add(*v as usize);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  root.emit::<TopicGamma>(&7).unwrap();
  root.emit::<TopicGamma>(&7).unwrap();
  assert_eq!(re_hit.get(), 7);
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

  let f_alpha = mount(&root, noop_component("cached-alpha").with_inject([AlphaService::NAME, GateSvc::NAME])).await;
  let f_iso = mount(&iso_root, noop_component("cached-iso-alpha").with_inject([AlphaService::NAME])).await;

  let (alpha_ctx, iso_ctx) = (f_alpha.ctx(), f_iso.ctx());
  assert_eq!(alpha_ctx.service::<AlphaService>().unwrap().0, 1);
  assert_eq!(alpha_ctx.service::<GateSvc>().unwrap().tag, "open");
  assert_eq!(iso_ctx.service::<AlphaService>().unwrap().0, 100);

  let stop = Flag::new();
  let (stop_r, reader_ctx, reader_iso) = (stop.clone(), alpha_ctx.clone(), iso_ctx.clone());
  let reader = thread::spawn(move || {
    let mut reads = 0usize;
    while !stop_r.get() || reads < 500 {
      assert_eq!(reader_ctx.service::<AlphaService>().unwrap().0, 1);
      assert_eq!(reader_iso.service::<AlphaService>().unwrap().0, 100);
      reads += 1;
    }
    reads
  });

  for i in 11..111u32 {
    root.set_service(Arc::new(BetaService(i))).unwrap();
    root.notify(&[BetaService::NAME]);
  }
  stop.set();
  assert!(reader.join().unwrap() >= 500);

  root.set_service(Arc::new(AlphaService(2))).unwrap();
  assert_eq!(alpha_ctx.service::<AlphaService>().unwrap().0, 2);
  assert_eq!(iso_ctx.service::<AlphaService>().unwrap().0, 100);

  root.set_service(Arc::new(GateSvc { allow: false, tag: "closed" })).unwrap();
  assert!(matches!(root.service::<GateSvc>().unwrap_err(), CoreError::NotProvided(_)));
  assert_eq!(f_alpha.settle().await, FiberSnapshot::Pending { missing: vec![GateSvc::NAME.to_owned()] });
  assert!(matches!(alpha_ctx.service::<GateSvc>().unwrap_err(), CoreError::InactiveContext(_)));
  root.set_service(Arc::new(GateSvc { allow: true, tag: "reopened" })).unwrap();
  f_alpha.await_active().await.unwrap();
  assert_eq!(f_alpha.ctx().service::<GateSvc>().unwrap().tag, "reopened");

  d_alpha.dispose().await.unwrap();
  assert!(matches!(root.service::<AlphaService>().unwrap_err(), CoreError::NotProvided(_)));
  let _d_alpha2 = root.provide(Arc::new(AlphaService(3))).unwrap();
  f_alpha.await_active().await.unwrap();
  assert_eq!(f_alpha.ctx().service::<AlphaService>().unwrap().0, 3);
  assert_eq!(iso_ctx.service::<AlphaService>().unwrap().0, 100);

  let disps: Vec<_> = (0..256u32).map(|i| root.provide_named(format!("sharded-svc-{i}"), Arc::new(i)).unwrap()).collect();
  for (i, d) in disps.into_iter().enumerate() {
    assert_eq!(*root.get_named::<u32>(&format!("sharded-svc-{i}")).unwrap(), i as u32);
    d.dispose().await.unwrap();
  }
}

#[test]
fn active_apply_self_and_ancestor_disposal_across_threads_and_migration() {
  // 1. Explicit cross-thread migration of the same async apply future between polls.
  {
    let root = Context::new();
    let (tx_polled, rx_polled) = std::sync::mpsc::channel();
    let allow_resume = Flag::new();
    let allow_c = allow_resume.clone();
    let parent_comp = Component::new_async(move |ctx| {
      let (tx_polled, allow_c) = (tx_polled.clone(), allow_c.clone());
      async move {
        futures_util::future::poll_fn(|_cx| {
          let _ = tx_polled.send(thread::current().id());
          if allow_c.get() { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
        })
        .await;
        ctx.fiber().dispose().await?;
        Ok(EffectOutput::None)
      }
    })
    .with_name("migrated-self-dispose");

    fn block_on_noop<F: Future>(fut: F) -> F::Output {
      let mut fut = std::pin::pin!(fut);
      let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
      loop {
        if let std::task::Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
          return out;
        }
        thread::yield_now();
      }
    }

    let fiber = root.use_component(parent_comp).unwrap();
    let root_t1 = root.clone();
    let t1_id = thread::spawn(move || {
      block_on_noop(root_t1.tick());
      thread::current().id()
    })
    .join()
    .unwrap();
    assert_eq!(rx_polled.recv().unwrap(), t1_id);
    while rx_polled.try_recv().is_ok() {}

    allow_resume.set();
    let fiber_t2 = fiber.clone();
    let (t2_id, snap) = thread::spawn(move || (thread::current().id(), block_on_noop(fiber_t2.settle()))).join().unwrap();
    assert_ne!(t1_id, t2_id);
    assert_eq!(rx_polled.recv().unwrap(), t2_id);
    assert_eq!(snap, FiberSnapshot::Disposed);
  }

  // 2. Concurrent multi-threaded Tokio runtimes sharing one root doing self- and ancestor-disposal.
  let root = Context::new();
  let barrier = Arc::new(Barrier::new(4));
  let handles: Vec<_> = (0..4)
    .map(|worker| {
      let (root, barrier) = (root.clone(), Arc::clone(&barrier));
      thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        barrier.wait();
        rt.block_on(async move {
          let mut fibers = Vec::new();
          for i in 0..8 {
            let self_comp = Component::new_async(|ctx| async move {
              for _ in 0..4 {
                tokio::task::yield_now().await;
              }
              ctx.fiber().dispose().await?;
              Ok(EffectOutput::None)
            })
            .with_name(format!("self-dispose-w{worker}-{i}"));
            fibers.push(root.use_component(self_comp).unwrap());

            let parent_comp = Component::new_async(move |ctx| async move {
              let pf = ctx.fiber().clone();
              let child_comp = Component::new_async(move |_| {
                let pf = pf.clone();
                async move {
                  for _ in 0..4 {
                    tokio::task::yield_now().await;
                  }
                  pf.dispose().await?;
                  Ok(EffectOutput::None)
                }
              })
              .with_name(format!("child-disposes-parent-w{worker}-{i}"));
              let _child = ctx.use_component(child_comp)?;
              Ok(EffectOutput::None)
            })
            .with_name(format!("parent-disposed-by-child-w{worker}-{i}"));
            fibers.push(root.use_component(parent_comp).unwrap());
          }
          for f in fibers {
            assert_eq!(f.settle().await, FiberSnapshot::Disposed);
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
  let nested_done = Flag::new();
  let nd = nested_done.clone();
  let outer = Component::new_async(move |ctx| {
    let nd = nd.clone();
    async move {
      let outer_fiber = ctx.fiber().clone();
      let inner = Component::new_async(move |_| {
        let outer_fiber = outer_fiber.clone();
        async move {
          tokio::task::yield_now().await;
          outer_fiber.dispose().await?;
          Ok(EffectOutput::None)
        }
      })
      .with_name("nested-inner-dispose");
      let child = ctx.use_component(inner)?;
      let _ = timed(futures_util::future::select(std::pin::pin!(child.settle()), std::pin::pin!(futures_util::future::pending::<()>())), "nested child settle must complete without deadlock").await;
      nd.set();
      Ok(EffectOutput::None)
    }
  })
  .with_name("nested-outer");
  assert_eq!(root.use_component(outer).unwrap().settle().await, FiberSnapshot::Disposed);
  assert!(nested_done.get());

  // 2. Panic inside async apply must pop LOCAL_APPLY_STACK via DropGuard on unwind.
  let disposer_finished = Flag::new();
  let gate = Gate::new();
  let (df, g) = (disposer_finished.clone(), gate.clone());
  let parent_fiber = mount(
    &root,
    Component::new_async(move |ctx| {
      let (df, g) = (df.clone(), g.clone());
      async move {
        let panicker = Component::new_async(|_| async move {
          tokio::task::yield_now().await;
          panic!("boom during apply poll");
        })
        .with_name("panicking-child");
        assert_eq!(ctx.use_component(panicker)?.settle().await.state(), FiberState::Failed);
        Ok(async_disposer(move || async move {
          g.notify_entered();
          g.wait_release().await;
          df.set();
          Ok(())
        }))
      }
    })
    .with_name("parent-of-panicker"),
  )
  .await;

  let releaser = tokio::spawn(async move {
    gate.wait_entered().await;
    tokio::task::yield_now().await;
    gate.release_one();
  });

  timed(parent_fiber.dispose(), "parent dispose must complete").await.unwrap();
  releaser.await.unwrap();
  assert!(disposer_finished.get());
  assert_eq!(parent_fiber.state(), FiberState::Disposed);
}

#[tokio::test(flavor = "current_thread")]
async fn active_apply_multi_root_isolation_for_root_fibers() {
  let (root_a, root_b) = (Context::new(), Context::new());
  assert_eq!((root_a.fiber().id(), root_b.fiber().id()), (0, 0));

  let done = Flag::new();
  let gate = Gate::new();
  let (done_b, gate_b) = (done.clone(), gate.clone());
  let _eff_b = root_b
    .effect(
      move || {
        let (done_b, gate_b) = (done_b.clone(), gate_b.clone());
        Ok(async_disposer(move || async move {
          gate_b.notify_entered();
          gate_b.wait_release().await;
          done_b.set();
          Ok(())
        }))
      },
      Some("root-b-async-effect"),
    )
    .unwrap();

  let releaser_b = tokio::spawn(async move {
    gate.wait_entered().await;
    tokio::task::yield_now().await;
    gate.release_one();
  });

  let rb = root_b.clone();
  let comp_a = Component::new_async(move |_| {
    let rb = rb.clone();
    async move {
      rb.fiber().dispose().await?;
      Ok(EffectOutput::None)
    }
  })
  .with_name("root-a-disposes-root-b");

  let fiber_a = root_a.use_component(comp_a).unwrap();
  timed(fiber_a.await_active(), "fiber_a must become active").await.unwrap();
  releaser_b.await.unwrap();
  assert!(done.get());
  assert_eq!((fiber_a.state(), root_b.fiber().state()), (FiberState::Active, FiberState::Active));
}

#[tokio::test]
async fn optional_service_lookup_never_returns_ok_after_concurrent_fiber_disposal() {
  let root = Context::new();
  mount(&root, sync_component("alpha-provider", |ctx| ctx.provide(Arc::new(AlphaService(7))).map(|_| ()))).await;

  for iter in 0..40usize {
    let with_provision = iter % 2 == 1;
    let fiber = mount(
      &root,
      sync_component("optional-reader", move |ctx| {
        if with_provision {
          ctx.provide(Arc::new(BetaService(iter as u32)))?;
        }
        Ok(())
      })
      .with_inject(Inject::empty().optional::<AlphaService>()),
    )
    .await;
    let ctx = fiber.ctx();
    assert_eq!(ctx.service::<AlphaService>().unwrap().0, 7);

    let barrier = Arc::new(Barrier::new(3));
    let done = Flag::new();
    let readers: Vec<_> = (0..2)
      .map(|_| {
        let (ctx_r, barrier_r, done_r) = (ctx.clone(), Arc::clone(&barrier), done.clone());
        thread::spawn(move || {
          barrier_r.wait();
          while !done_r.get() {
            let _ = ctx_r.service::<AlphaService>();
          }
        })
      })
      .collect();

    barrier.wait();
    fiber.dispose().await.unwrap();
    done.set();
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
  let fiber = mount(&root, noop_component("unpolled-task-fiber")).await;

  drop(fiber.task(async { 42usize }).unwrap());
  timed(fiber.dispose(), "fiber disposal should not hang after dropping an unpolled task").await.unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert_eq!(fiber.task(async { 1usize }).err(), Some(CoreError::Disposed));
}

#[tokio::test]
async fn fiber_task_rejects_work_during_active_disposal() {
  let root = Context::new();
  let gate = Gate::new();
  let g = gate.clone();
  let fiber = mount(
    &root,
    Component::new(move |_| {
      let g = g.clone();
      Ok(async_disposer(move || async move {
        g.notify_entered();
        g.wait_release().await;
        Ok(())
      }))
    })
    .with_name("disposing-task-fiber"),
  )
  .await;

  let dispose_handle = tokio::spawn({
    let f = fiber.clone();
    async move { f.dispose().await }
  });
  gate.wait_entered().await;
  assert_eq!(fiber.task(async { 99usize }).err(), Some(CoreError::Disposed));

  gate.release_one();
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
  let calls = Counter::new();
  let disp = once_count::<OrderEvent>(&root, &calls);
  assert_eq!(root.listener_count(OrderEvent::NAME), 1);
  assert!(root.has_hooks(OrderEvent::NAME));

  root.emit::<OrderEvent>(&1).unwrap();
  assert_eq!((calls.get(), root.listener_count(OrderEvent::NAME)), (1, 0));
  assert!(!root.has_hooks(OrderEvent::NAME));

  root.emit::<OrderEvent>(&2).unwrap();
  assert_eq!(calls.get(), 1);
  disp.dispose_sync().unwrap();

  // Verify dropping the Disposable before firing still allows `once` cleanup to detach cleanly.
  let calls2 = Counter::new();
  drop(once_count::<OrderEvent>(&root, &calls2));
  assert_eq!(root.listener_count(OrderEvent::NAME), 1);
  root.emit::<OrderEvent>(&3).unwrap();
  assert_eq!((calls2.get(), root.listener_count(OrderEvent::NAME)), (1, 0));
  assert!(!root.has_hooks(OrderEvent::NAME));
}

#[tokio::test]
async fn bucket_map_dynamic_service_and_fiber_cache_scaling_stays_linear() {
  async fn run_service_cycle(ctx: &Context, count: usize, prefix: &str) -> Duration {
    let names: Vec<String> = (0..count).map(|i| format!("{prefix}-{i}")).collect();
    let start = std::time::Instant::now();
    let disposables: Vec<_> = names.iter().enumerate().map(|(i, n)| ctx.provide_named(n.clone(), Arc::new(i)).unwrap()).collect();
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

  async fn run_fiber_cache_cycle(count: usize) -> Duration {
    let root = Context::new();
    let typed = root.provide(Arc::new(SharedSvc(42))).unwrap();
    let names: Vec<String> = (0..count).map(|i| format!("cached-svc-{i}")).collect();
    let disposables: Vec<_> = names.iter().enumerate().map(|(i, n)| root.provide_named(n.clone(), Arc::new(i)).unwrap()).collect();

    let fiber = mount(&root, noop_component("cache-scale-child").with_inject([SharedSvc::NAME])).await;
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

    for (i, name) in names.iter().enumerate() {
      assert_eq!(*base.service_named::<usize>(name).unwrap(), i);
    }
    assert_eq!(iso_ctxs[count - 1].service::<SharedSvc>().unwrap().0, 42);

    typed.dispose().await.unwrap();
    assert!(base.service::<SharedSvc>().is_err());
    assert!(iso_ctxs[count - 1].service::<SharedSvc>().is_err());
    fiber.dispose().await.unwrap();
    assert_eq!((root.subscriber_bucket_count(), root.provider_bucket_count()), (0, 0));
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

  let _ = run_service_cycle(&Context::new(), SMALL, "warmup").await;

  let (mut cold_s, mut cold_l) = (Vec::with_capacity(SAMPLES), Vec::with_capacity(SAMPLES));
  for _ in 0..SAMPLES {
    cold_s.push(run_service_cycle(&Context::new(), SMALL, "cold-s").await.as_nanos() as f64 / SMALL as f64);
    cold_l.push(run_service_cycle(&Context::new(), LARGE, "cold-l").await.as_nanos() as f64 / LARGE as f64);
  }
  let (cold_small_ns, cold_large_ns) = (median_ns(cold_s), median_ns(cold_l));
  assert!(cold_large_ns <= cold_small_ns * RATIO_LIMIT + FLOOR_NS, "cold service register+dispose per-op regressed quadratically: small={cold_small_ns:.1}ns/op, large={cold_large_ns:.1}ns/op");

  let (warm_small_ctx, warm_large_ctx) = (Context::new(), Context::new());
  let _ = run_service_cycle(&warm_small_ctx, SMALL, "warm-s").await;
  let _ = run_service_cycle(&warm_large_ctx, LARGE, "warm-l").await;
  let (mut warm_s, mut warm_l) = (Vec::with_capacity(SAMPLES), Vec::with_capacity(SAMPLES));
  for _ in 0..SAMPLES {
    warm_s.push(run_service_cycle(&warm_small_ctx, SMALL, "warm-s").await.as_nanos() as f64 / SMALL as f64);
    warm_l.push(run_service_cycle(&warm_large_ctx, LARGE, "warm-l").await.as_nanos() as f64 / LARGE as f64);
  }
  let (warm_small_ns, warm_large_ns) = (median_ns(warm_s), median_ns(warm_l));
  assert!(warm_large_ns <= warm_small_ns * RATIO_LIMIT + FLOOR_NS, "warm service register+dispose per-op regressed quadratically: small={warm_small_ns:.1}ns/op, large={warm_large_ns:.1}ns/op");

  let _ = run_fiber_cache_cycle(SMALL).await;
  let (mut cache_s, mut cache_l) = (Vec::with_capacity(SAMPLES), Vec::with_capacity(SAMPLES));
  for _ in 0..SAMPLES {
    cache_s.push(run_fiber_cache_cycle(SMALL).await.as_nanos() as f64 / SMALL as f64);
    cache_l.push(run_fiber_cache_cycle(LARGE).await.as_nanos() as f64 / LARGE as f64);
  }
  let (cache_small_ns, cache_large_ns) = (median_ns(cache_s), median_ns(cache_l));
  assert!(cache_large_ns <= cache_small_ns * RATIO_LIMIT + FLOOR_NS, "fiber service cache population per-op regressed quadratically: small={cache_small_ns:.1}ns/op, large={cache_large_ns:.1}ns/op");
}

#[tokio::test]
async fn eight_thread_non_root_depth32_lookup_and_mutation_concurrency() {
  let root = Context::new();
  let _base = root.provide(Arc::new(AlphaService(1))).unwrap();
  let _named = root.provide_named("mt-named-svc", Arc::new(100u64)).unwrap();

  let mut leaf = root.clone();
  for depth in 0..32 {
    let mut comp = noop_component(&format!("MtDepth{depth}"));
    if depth == 31 {
      comp = comp.with_inject([AlphaService::NAME, "mt-named-svc"]);
    }
    leaf = mount(&leaf, comp).await.ctx();
  }

  let iso_root = root.isolate::<AlphaService>(Some(RealmId::new()));
  let _iso_base = iso_root.provide(Arc::new(AlphaService(500))).unwrap();
  let mut iso_leaf = iso_root.clone();
  for depth in 0..16 {
    let mut comp = noop_component(&format!("MtIsoDepth{depth}"));
    if depth == 15 {
      comp = comp.with_inject([AlphaService::NAME]);
    }
    iso_leaf = mount(&iso_leaf, comp).await.ctx();
  }

  const READERS: usize = 8;
  const ITERS: usize = 4_000;
  let bar = Arc::new(Barrier::new(READERS + 1));
  let stop = Flag::new();
  let handles: Vec<_> = (0..READERS)
    .map(|tid| {
      let (l, il, b, st) = (leaf.clone(), iso_leaf.clone(), Arc::clone(&bar), stop.clone());
      thread::spawn(move || {
        b.wait();
        for i in 0..ITERS {
          let a = l.service::<AlphaService>().unwrap();
          assert!(a.0 >= 1 && a.0 <= 200);
          assert_eq!(*l.service_named::<u64>("mt-named-svc").unwrap(), 100);
          let ia = il.service::<AlphaService>().unwrap();
          assert!(ia.0 >= 500 && ia.0 <= 700);
          if tid == 0 && i % 64 == 0 {
            assert!(l.service::<BetaService>().is_err());
          }
        }
        while !st.get() {
          let _ = l.service::<AlphaService>();
        }
      })
    })
    .collect();

  bar.wait();
  for v in 2..=80u32 {
    root.set_service(Arc::new(AlphaService(v))).unwrap();
    iso_root.set_service(Arc::new(AlphaService(500 + v))).unwrap();
  }
  stop.set();
  for h in handles {
    h.join().unwrap();
  }
  assert_eq!(leaf.service::<AlphaService>().unwrap().0, 80);
  assert_eq!(iso_leaf.service::<AlphaService>().unwrap().0, 580);
}

#[test]
fn eight_thread_event_emit_and_listener_churn_concurrency() {
  let root = Context::new();
  let (child, sibling) = (root.with_child_scope(), root.with_child_scope());
  let (root_hits, child_hits, sib_hits) = (Counter::new(), Counter::new(), Counter::new());

  let _d1 = on_count::<TopicAlpha>(&root, &root_hits);
  let _d2 = on_count::<TopicAlpha>(&child, &child_hits);
  let _d3 = on_count::<TopicAlpha>(&sibling, &sib_hits);

  const THREADS: usize = 8;
  const ITERS: u32 = 5_000;
  let bar = Arc::new(Barrier::new(THREADS + 1));
  let done = Flag::new();
  let handles: Vec<_> = (0..THREADS)
    .map(|_| {
      let (c, b) = (child.clone(), Arc::clone(&bar));
      thread::spawn(move || {
        b.wait();
        for i in 0..ITERS {
          c.emit::<TopicAlpha>(&i).unwrap();
        }
      })
    })
    .collect();

  let (r_mut, b_mut, d_mut) = (root.clone(), Arc::clone(&bar), done.clone());
  let mutator = thread::spawn(move || {
    b_mut.wait();
    let mut seq = 0u32;
    while !d_mut.get() && seq < 400 {
      let d = r_mut.on::<TopicAlpha, _>(|_| Ok(()), EventOptions { prepend: seq.is_multiple_of(2), global: false }).unwrap();
      let _o = r_mut.once::<TopicAlpha, _>(|_| Ok(()), EventOptions::default()).unwrap();
      d.dispose_sync().unwrap();
      seq += 1;
    }
  });

  for h in handles {
    h.join().unwrap();
  }
  done.set();
  mutator.join().unwrap();

  let expected = THREADS * ITERS as usize;
  assert_eq!((root_hits.get(), child_hits.get(), sib_hits.get()), (expected, expected, 0));
}

#[tokio::test]
async fn deferred_task_draining_under_concurrent_spawn_never_strands_work() {
  const PRODUCERS: usize = 4;
  const PER_PRODUCER: usize = 150;
  const TOTAL: usize = PRODUCERS * PER_PRODUCER;

  let root = Context::new();
  let applied = Counter::new();
  let finished_producers = Counter::new();
  let start = Arc::new(Barrier::new(PRODUCERS + 1));

  let producers: Vec<_> = (0..PRODUCERS)
    .map(|_| {
      let (r, applied, finished, start) = (root.clone(), applied.clone(), finished_producers.clone(), Arc::clone(&start));
      thread::spawn(move || {
        start.wait();
        let fibers: Vec<_> = (0..PER_PRODUCER)
          .map(|_| {
            let applied = applied.clone();
            r.use_component(sync_component("deferred", move |_| {
              applied.inc();
              Ok(())
            }))
            .unwrap()
          })
          .collect();
        finished.inc();
        fibers
      })
    })
    .collect();

  start.wait();
  while finished_producers.get() < PRODUCERS {
    root.tick().await;
  }

  let mut all_fibers = Vec::with_capacity(TOTAL);
  for handle in producers {
    all_fibers.extend(handle.join().unwrap());
  }

  tokio::time::timeout(Duration::from_secs(5), root.flush()).await.expect("deferred tasks must not be stranded after concurrent drain_deferred");
  assert_eq!(applied.get(), TOTAL);
  assert!(all_fibers.iter().all(|f| f.state() == FiberState::Active));
}

#[tokio::test]
async fn fiber_signal_read_fast_path_is_consistent_under_concurrency() {
  let root = Context::new();
  let fiber = root.use_component(noop_component("signal-fast-path")).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let bar = Arc::new(Barrier::new(4));
  let handles: Vec<_> = (0..4)
    .map(|_| {
      let (f, b) = (fiber.clone(), Arc::clone(&bar));
      thread::spawn(move || {
        b.wait();
        let first = f.signal();
        assert!(!first.is_aborted());
        for _ in 0..100 {
          assert!(f.signal().ptr_eq(&first));
        }
        first
      })
    })
    .collect();

  let signals: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
  for sig in &signals[1..] {
    assert!(sig.ptr_eq(&signals[0]));
  }

  fiber.dispose().await.unwrap();
  assert!(signals[0].is_aborted() && fiber.signal().is_aborted());
}

#[tokio::test]
async fn set_named_contention_does_not_register_contender_or_swallow_unrelated_failures() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);

  let owner = mount(&root, provide_named_component("OwnerFiber", "contend_key", 1u32)).await;

  let set_named_runs = Counter::new();
  let sn_runs = set_named_runs.clone();
  let set_named_fiber = root
    .use_component(sync_component("SetNamedCatcher", move |ctx| {
      sn_runs.inc();
      let err = ctx.set_named("contend_key", Arc::new(2u32)).unwrap_err();
      assert_eq!(err, CoreError::CannotSetInMultipleFibers("contend_key".to_owned()));
      Err(CoreError::custom("unrelated set_named failure"))
    }))
    .unwrap();
  assert!(matches!(set_named_fiber.await_active().await.unwrap_err(), CoreError::Custom(ref msg) if msg.contains("unrelated set_named failure")));

  let caught_provide_runs = Counter::new();
  let cp_runs = caught_provide_runs.clone();
  let caught_provide_fiber = root
    .use_component(sync_component("ProvideCatcher", move |ctx| {
      cp_runs.inc();
      let err = ctx.provide_named("contend_key", Arc::new(3u32)).unwrap_err();
      assert!(matches!(err, CoreError::AlreadyRegistered { .. }));
      Err(CoreError::custom("unrelated provide failure"))
    }))
    .unwrap();
  assert!(matches!(caught_provide_fiber.await_active().await.unwrap_err(), CoreError::Custom(ref msg) if msg.contains("unrelated provide failure")));

  let genuine_contender = root.use_component(provide_named_component("GenuineContender", "contend_key", 4u32)).unwrap();
  assert!(matches!(genuine_contender.await_active().await.unwrap_err(), CoreError::AlreadyRegistered { .. }));

  owner.dispose().await.unwrap();
  root.flush().await;

  assert_eq!(set_named_fiber.state(), FiberState::Failed, "set_named catcher must remain Failed after key release");
  assert_eq!(set_named_runs.get(), 1, "set_named catcher must not be retried");
  assert_eq!(caught_provide_fiber.state(), FiberState::Failed, "provide catcher with unrelated error must remain Failed");
  assert_eq!(caught_provide_runs.get(), 1, "provide catcher with unrelated error must not be retried");

  genuine_contender.await_active().await.unwrap();
  assert_eq!(*root.service_named::<u32>("contend_key").unwrap(), 4);
}

#[tokio::test]
async fn same_id_try_replace_swaps_runtime_updates_providers_and_cleans_drained_runtimes() {
  let root = Context::new();
  let _dep_a = root.provide_named("rep_dep_a", Arc::new(1u32)).unwrap();
  let _dep_b = root.provide_named("rep_dep_b", Arc::new(2u32)).unwrap();

  let comp_v1 = sync_component("RepV1", |ctx| {
    if ctx.fiber().name() == "RepV2" {
      ctx.provide_named("rep_out_b", Arc::new(20u32))?;
    } else {
      ctx.provide_named("rep_out_a", Arc::new(10u32))?;
    }
    Ok(())
  })
  .with_inject(["rep_dep_a"])
  .with_provide(["rep_out_a"]);

  let fiber = mount(&root, comp_v1.clone()).await;
  assert_eq!(fiber.name(), "RepV1");
  assert_eq!(*root.service_named::<u32>("rep_out_a").unwrap(), 10);
  assert_eq!((root.component_count(), root.provider_bucket_count()), (1, 1));

  // Same-ID replacement with cloned variant: must swap runtime in place without self-alias.
  let comp_v1_same_id = comp_v1.clone().with_name("RepV2").with_inject(["rep_dep_b"]).with_provide(["rep_out_b"]);
  assert_eq!(comp_v1.id(), comp_v1_same_id.id());
  assert_eq!(root.try_replace(&comp_v1, comp_v1_same_id.clone()).unwrap().len(), 1);
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.name(), "RepV2");
  assert!(root.get_named::<u32>("rep_out_a").is_none());
  assert_eq!(*root.service_named::<u32>("rep_out_b").unwrap(), 20);
  assert_eq!((root.component_count(), root.provider_bucket_count()), (1, 1));

  // Different-ID replacement must remove the drained old runtime from the registry map.
  let comp_v3 = provide_named_component("RepV3", "rep_out_c", 30u32).with_provide(["rep_out_c"]);
  assert_eq!(root.try_replace(&comp_v1_same_id, comp_v3.clone()).unwrap().len(), 1);
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.name(), "RepV3");
  assert_eq!(*root.service_named::<u32>("rep_out_c").unwrap(), 30);
  assert!(root.has_component(&comp_v1_same_id), "old component must resolve through alias to active runtime");
  assert!(root.has_component(&comp_v3));
  assert!(Arc::ptr_eq(&root.get(&comp_v1_same_id).unwrap(), &root.get(&comp_v3).unwrap()));
  assert_eq!(root.component_count(), 1);

  // Rollback (A -> B followed by B -> A) must break alias cycle cleanly.
  let comp_rollback = comp_v1.clone().with_name("RepV1").with_inject(["rep_dep_a"]).with_provide(["rep_out_a"]);
  root.try_replace(&comp_v3, comp_rollback.clone()).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.name(), "RepV1");
  assert!(root.has_component(&comp_v3) && root.has_component(&comp_rollback));
  assert!(Arc::ptr_eq(&root.get(&comp_v3).unwrap(), &root.get(&comp_rollback).unwrap()));
  assert_eq!(root.component_count(), 1);

  fiber.dispose().await.unwrap();
  assert_eq!(root.component_count(), 0);
}

#[tokio::test]
async fn try_replace_round_trip_swap_breaks_cycles_and_migrates_fibers() {
  let root = Context::new();
  let log = EventLog::<&'static str>::new();
  let make = |name: &'static str, tag: &'static str| {
    let l = log.clone();
    sync_component(name, move |_| {
      l.push(tag);
      Ok(())
    })
  };
  let (comp_a, comp_b) = (make("CompA", "A"), make("CompB", "B"));

  let f1 = mount(&root, comp_a.clone()).await;
  assert_eq!((f1.name(), root.component_count()), ("CompA".to_owned(), 1));

  // Round-trip via try_replace(A, B) then try_replace(B, A).
  assert_eq!(root.try_replace(&comp_a, comp_b.clone()).unwrap().len(), 1);
  f1.await_active().await.unwrap();
  assert_eq!((f1.name(), root.component_count()), ("CompB".to_owned(), 1));
  assert!(Arc::ptr_eq(&root.get(&comp_a).unwrap(), &root.get(&comp_b).unwrap()));

  assert_eq!(root.try_replace(&comp_b, comp_a.clone()).unwrap().len(), 1);
  f1.await_active().await.unwrap();
  assert_eq!((f1.name(), root.component_count()), ("CompA".to_owned(), 1));
  assert!(root.has_component(&comp_a) && root.has_component(&comp_b));
  assert!(Arc::ptr_eq(&root.get(&comp_a).unwrap(), &root.get(&comp_b).unwrap()));

  // Subsequent use_component on both A and B must resolve to A without looping.
  let f2 = mount(&root, comp_a.clone()).await;
  let f3 = mount(&root, comp_b.clone()).await;
  assert_eq!((f2.name(), f3.name(), root.component_count(), root.get(&comp_a).unwrap().fibers().len()), ("CompA".to_owned(), "CompA".to_owned(), 1, 3));

  // Round-trip via try_replace(A, B) then try_replace(A, A) (resolving old A -> B).
  assert_eq!(root.try_replace(&comp_a, comp_b.clone()).unwrap().len(), 3);
  for f in [&f1, &f2, &f3] {
    f.await_active().await.unwrap();
    assert_eq!(f.name(), "CompB");
  }
  assert_eq!(root.try_replace(&comp_a, comp_a.clone()).unwrap().len(), 3);
  for f in [&f1, &f2, &f3] {
    f.await_active().await.unwrap();
    assert_eq!(f.name(), "CompA");
  }
  assert_eq!(root.component_count(), 1);
  assert_eq!(log.snapshot(), vec!["A", "B", "A", "A", "A", "B", "B", "B", "A", "A", "A"]);

  for f in [f1, f2, f3] {
    f.dispose().await.unwrap();
  }
  assert_eq!(root.component_count(), 0);
}

#[tokio::test]
async fn try_replace_chained_replacements_migrate_all_fibers_without_zombie_runtimes() {
  // Case 1: try_replace(A, B) then try_replace(A, C) (re-replacing via original handle A).
  {
    let root = Context::new();
    let (comp_a, comp_b, comp_c) = (noop_component("ChainA"), noop_component("ChainB"), noop_component("ChainC"));

    let f1 = mount(&root, comp_a.clone()).await;
    assert_eq!(root.try_replace(&comp_a, comp_b.clone()).unwrap().len(), 1);
    f1.await_active().await.unwrap();
    assert_eq!((f1.name(), root.component_count()), ("ChainB".to_owned(), 1));

    let f2 = mount(&root, comp_a.clone()).await;
    assert_eq!(f2.name(), "ChainB");

    assert_eq!(root.try_replace(&comp_a, comp_c.clone()).unwrap().len(), 2, "chained try_replace(A, C) must migrate all live fibers from B to C");
    f1.await_active().await.unwrap();
    f2.await_active().await.unwrap();
    assert_eq!((f1.name(), f2.name()), ("ChainC".to_owned(), "ChainC".to_owned()));
    assert_eq!(root.component_count(), 1, "no zombie runtimes should remain");
    assert!(root.has_component(&comp_a) && root.has_component(&comp_b) && root.has_component(&comp_c));
    let rt_c = root.get(&comp_c).unwrap();
    assert!(Arc::ptr_eq(&root.get(&comp_a).unwrap(), &rt_c) && Arc::ptr_eq(&root.get(&comp_b).unwrap(), &rt_c));
    assert_eq!(rt_c.fibers().len(), 2);

    let f3 = mount(&root, comp_a.clone()).await;
    assert_eq!(f3.name(), "ChainC");

    for f in [f1, f2, f3] {
      f.dispose().await.unwrap();
    }
    assert_eq!(root.component_count(), 0);
  }

  // Case 2: try_replace(A, B) then try_replace(B, C) (re-replacing via intermediate handle B).
  {
    let root = Context::new();
    let (comp_a, comp_b, comp_c) = (noop_component("StepA"), noop_component("StepB"), noop_component("StepC"));

    let f1 = mount(&root, comp_a.clone()).await;
    assert_eq!(root.try_replace(&comp_a, comp_b.clone()).unwrap().len(), 1);
    f1.await_active().await.unwrap();
    assert_eq!(root.try_replace(&comp_b, comp_c.clone()).unwrap().len(), 1);
    f1.await_active().await.unwrap();
    assert_eq!((f1.name(), root.component_count()), ("StepC".to_owned(), 1));

    let rt_c = root.get(&comp_c).unwrap();
    assert!(Arc::ptr_eq(&root.get(&comp_a).unwrap(), &rt_c) && Arc::ptr_eq(&root.get(&comp_b).unwrap(), &rt_c));

    let f2 = mount(&root, comp_a.clone()).await;
    assert_eq!((f2.name(), root.component_count()), ("StepC".to_owned(), 1));

    f1.dispose().await.unwrap();
    f2.dispose().await.unwrap();
    assert_eq!(root.component_count(), 0);
  }
}

#[tokio::test]
async fn repeated_component_replacements_do_not_leak_drained_runtimes() {
  let root = Context::new();
  let initial = noop_component("Gen0");
  let fiber = mount(&root, initial.clone()).await;
  assert_eq!(root.component_count(), 1);

  let mut prev = initial.clone();
  for i in 1..=40usize {
    let next = noop_component(&format!("Gen{i}"));
    assert_eq!(root.try_replace(&prev, next.clone()).unwrap().len(), 1);
    fiber.await_active().await.unwrap();
    assert_eq!(fiber.name(), format!("Gen{i}"));
    assert_eq!(root.component_count(), 1, "runtimes.len() must not grow monotonically at generation {i}");
    prev = next;
  }

  assert!(Arc::ptr_eq(&root.get(&initial).unwrap(), &root.get(&prev).unwrap()));
  let f2 = mount(&root, initial.clone()).await;
  assert_eq!((f2.name(), root.component_count()), ("Gen40".to_owned(), 1));

  fiber.dispose().await.unwrap();
  f2.dispose().await.unwrap();
  assert_eq!(root.component_count(), 0);
}

#[test]
fn event_bus_negative_cache_and_concurrent_epoch_mutations_never_serve_stale_hooks() {
  let root = Context::new();
  let alpha_hits = Counter::new();
  let _keep_nonzero = on_count::<TopicAlpha>(&root, &alpha_hits);

  for i in 0..32u32 {
    root.emit::<TopicBeta>(&i).unwrap();
    root.emit::<TopicGamma>(&i).unwrap();
  }
  assert!(!root.has_hooks_of::<TopicBeta>());

  let beta_hits = Counter::new();
  let d_beta = on_count::<TopicBeta>(&root, &beta_hits);
  root.emit::<TopicBeta>(&1).unwrap();
  assert_eq!(beta_hits.get(), 1);
  d_beta.dispose_sync().unwrap();

  let stop = Flag::new();
  let barrier = Arc::new(Barrier::new(4));
  let mut threads = Vec::new();
  for _ in 0..2 {
    let (r, b, st) = (root.clone(), Arc::clone(&barrier), stop.clone());
    threads.push(thread::spawn(move || {
      b.wait();
      let mut i = 0u32;
      while !st.get() {
        r.emit::<TopicBeta>(&i).unwrap();
        r.emit::<TopicGamma>(&i).unwrap();
        r.emit::<TopicAlpha>(&i).unwrap();
        i = i.wrapping_add(1);
      }
    }));
  }
  {
    let (r, b, st) = (root.clone(), Arc::clone(&barrier), stop.clone());
    threads.push(thread::spawn(move || {
      b.wait();
      for _ in 0..400 {
        let live = Flag::with(true);
        let live_c = live.clone();
        let d = r
          .on::<TopicBeta, _>(
            move |_| {
              let _ = live_c.get();
              Ok(())
            },
            EventOptions::default(),
          )
          .unwrap();
        r.emit::<TopicBeta>(&0).unwrap();
        d.dispose_sync().unwrap();
        live.clear();
      }
      st.set();
    }));
  }
  barrier.wait();
  for t in threads {
    t.join().unwrap();
  }
  assert!(!root.has_hooks_of::<TopicBeta>() && !root.has_hooks_of::<TopicGamma>() && alpha_hits.get() > 0);
}

#[test]
fn once_listener_concurrent_register_and_emit_always_disposes_disposable() {
  let root = Context::new();
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  let child = rt.block_on(mount(&root, noop_component("OnceOwner")));
  let child_ctx = child.ctx();
  let stop = Flag::new();
  let fired = Counter::new();
  let barrier = Arc::new(Barrier::new(2));

  let emitter = {
    let (r, b, st) = (root.clone(), Arc::clone(&barrier), stop.clone());
    thread::spawn(move || {
      b.wait();
      while !st.get() {
        r.emit::<TopicAlpha>(&1).unwrap();
      }
    })
  };

  barrier.wait();
  let mut registered = 0usize;
  for _ in 0..500 {
    let _disp = once_count::<TopicAlpha>(&child_ctx, &fired);
    registered += 1;
  }
  stop.set();
  emitter.join().unwrap();

  root.emit::<TopicAlpha>(&1).unwrap();
  assert_eq!((fired.get(), root.listener_count_of::<TopicAlpha>()), (registered, 0));

  rt.block_on(async { child.dispose().await.unwrap() });
}

#[test]
fn repeated_named_isolations_and_concurrent_adm_invalidation_stay_consistent() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  let (root, child) = rt.block_on(async {
    let root = Context::new();
    let _d = root.provide_named("adm_shared", Arc::new(77u32)).unwrap();
    let f = mount(&root, noop_component("AdmChild").with_inject(["adm_shared"])).await;
    (root, f)
  });

  let base = child.ctx();
  let stop = Flag::new();
  let barrier = Arc::new(Barrier::new(2));
  let mutator = {
    let (r, b, st) = (root.clone(), Arc::clone(&barrier), stop.clone());
    thread::spawn(move || {
      let rt2 = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
      b.wait();
      for i in 0..100u32 {
        let d = r.provide_named("adm_churn", Arc::new(i)).unwrap();
        rt2.block_on(async { d.dispose().await.unwrap() });
      }
      st.set();
    })
  };

  barrier.wait();
  for i in 0..400u32 {
    let iso = base.isolate_named(format!("iso_other_{i}"), Some(RealmId::new()));
    assert_eq!(iso.with_service_named::<u32, _>("adm_shared", |v| *v).unwrap(), 77);
  }
  while !stop.get() {
    assert_eq!(base.with_service_named::<u32, _>("adm_shared", |v| *v).unwrap(), 77);
  }
  mutator.join().unwrap();
  rt.block_on(async { child.dispose().await.unwrap() });
}

#[tokio::test]
async fn component_startup_vs_concurrent_service_disposal_never_leaves_active_against_dead_service() {
  for iter in 0..40usize {
    let root = Context::new();
    let provider_alive = Flag::new();
    let pa1 = provider_alive.clone();
    let provider = mount(
      &root,
      Component::new(move |ctx| {
        pa1.set();
        let pa2 = pa1.clone();
        let disp = ctx.provide(Arc::new(SharedSvc(iter)))?;
        Ok(EffectOutput::children(vec![
          disp,
          ctx.effect(
            move || {
              Ok(EffectOutput::sync(move || {
                pa2.clear();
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
    .await;

    let consumer = root.use_component(sync_component("RaceConsumer", |ctx| ctx.service::<SharedSvc>().map(|_| ())).with_inject([SharedSvc::NAME])).unwrap();

    let (disp_res, _) = tokio::join!(provider.dispose(), consumer.settle());
    disp_res.unwrap();
    root.flush().await;

    assert_eq!(provider.state(), FiberState::Disposed);
    assert!(!provider_alive.get());
    assert_eq!(consumer.state(), FiberState::Pending, "consumer must not stay Active against a disposed provider on iter {iter}");
    consumer.dispose().await.unwrap();
  }
}

#[tokio::test]
async fn typed_provide_service_and_unboxed_async_ergonomics() {
  let root = Context::new();
  let disposed_flag = Flag::new();
  let df = disposed_flag.clone();

  let prov = mount(
    &root,
    Component::new_async(move |ctx| {
      let df = df.clone();
      async move {
        tokio::task::yield_now().await;
        let d = ctx.provide(Arc::new(AlphaService(99)))?;
        let async_d = ctx.effect(
          move || {
            Ok(EffectOutput::async_fn(move || async move {
              tokio::task::yield_now().await;
              df.set();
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
  .await;
  assert_eq!(root.with_service::<AlphaService, _>(|s| s.0).unwrap(), 99);

  let spawned_done = Flag::new();
  let sd = spawned_done.clone();
  let consumer = root
    .use_component(
      Component::new_async(move |ctx| {
        let sd = sd.clone();
        async move {
          assert_eq!(ctx.with_service::<AlphaService, _>(|s| s.0)?, 99);
          ctx.spawn(Box::pin(async move {
            tokio::task::yield_now().await;
            sd.set();
          }));
          Ok(EffectOutput::None)
        }
      })
      .with_inject(Inject::empty().require::<AlphaService>()),
    )
    .unwrap();
  consumer.await_active().await.unwrap();
  root.flush().await;
  assert!(spawned_done.get());

  consumer.dispose().await.unwrap();
  prov.dispose().await.unwrap();
  assert!(disposed_flag.get());
}

#[tokio::test]
async fn synchronous_fiber_disposal_fast_path_completes_inline_and_scales() {
  use std::task::{Context as TaskContext, Poll, Waker};

  let root = Context::new();
  let sync_disposed = Counter::new();
  let make_sync_disposer = |name: String, c: Counter| {
    Component::new(move |_| {
      let c = c.clone();
      Ok(EffectOutput::sync(move || {
        c.inc();
        Ok(())
      }))
    })
    .with_name(name)
  };

  let single = mount(&root, make_sync_disposer("SyncSingle".to_owned(), sync_disposed.clone())).await;
  let mut fut = single.dispose();
  let mut cx = TaskContext::from_waker(Waker::noop());
  assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(()))), "idle fiber with only sync disposer must complete inline on first poll");
  assert_eq!((single.state(), sync_disposed.get()), (FiberState::Disposed, 1));

  let t0 = std::time::Instant::now();
  for i in 0..500usize {
    let f = mount(&root, make_sync_disposer(format!("SyncFastFiber{i}"), sync_disposed.clone())).await;
    f.dispose().await.unwrap();
    assert_eq!(f.state(), FiberState::Disposed);
  }
  eprintln!("500 sync fiber lifecycles: {:.3} ms", t0.elapsed().as_secs_f64() * 1e3);
  assert_eq!(sync_disposed.get(), 501);
  assert_eq!((root.component_count(), root.subscriber_bucket_count(), root.provider_bucket_count()), (0, 0, 0));
}

#[test]
fn event_bus_concurrent_emit_and_remove_reclaims_idle_listeners() {
  define_event!(HotTopic, "perf/hot-topic", SyncMode, usize);
  define_event!(ChurnTopic, "perf/churn-topic", SyncMode, usize);

  let root = Context::new();
  let hot_hits = Counter::new();
  let hh = hot_hits.clone();
  let hot_disp = root
    .on::<HotTopic, _>(
      move |v| {
        hh.add(*v);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let stop = Flag::new();
  let barrier = Arc::new(Barrier::new(4));
  let handles: Vec<_> = (0..3)
    .map(|_| {
      let (r, b, s) = (root.clone(), Arc::clone(&barrier), stop.clone());
      thread::spawn(move || {
        b.wait();
        let mut n = 0usize;
        while !s.get() {
          r.emit::<HotTopic>(&1).unwrap();
          n += 1;
        }
        n
      })
    })
    .collect();

  let (churn_ctx, b_churn, s_churn) = (root.clone(), Arc::clone(&barrier), stop.clone());
  let churn_handle = thread::spawn(move || {
    b_churn.wait();
    for i in 0..500usize {
      let d = churn_ctx.on::<ChurnTopic, _>(|_| Ok(()), EventOptions::default()).unwrap();
      if i % 5 == 0 {
        churn_ctx.emit::<ChurnTopic>(&i).unwrap();
      }
      d.dispose_sync().unwrap();
    }
    s_churn.set();
  });

  churn_handle.join().unwrap();
  let total_emits: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
  assert!(total_emits > 0);
  assert_eq!(hot_hits.get(), total_emits);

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
  define_event!(MissingTopic, "bound/missing", SyncMode, ());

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
      $disps.push(on_count::<T>(&$root, &$hits));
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
  let hits = Counter::new();
  let mut disps = Vec::with_capacity(600);

  for_600_topics!(register_and_emit_1, root, hits, disps);
  assert_eq!(hits.get(), 600);

  for_600_topics!(emit_only_1, root);
  root.emit::<MissingTopic>(&()).unwrap();

  assert_eq!(hits.get(), 1200);
  for i in [0usize, 1, 299, 511, 512, 599] {
    let name = format!("bound/{i:03}");
    assert!(root.has_hooks(&name), "expected active hook for {name}");
    assert_eq!(root.listener_count(&name), 1);
  }
  assert!(!root.has_hooks_of::<MissingTopic>());

  for d in disps {
    d.dispose_sync().unwrap();
  }
  for i in 0..600usize {
    let name = format!("bound/{i:03}");
    assert!(!root.has_hooks(&name), "expected {name} to be cleared after disposal");
    assert_eq!(root.listener_count(&name), 0);
  }
  for_600_topics!(emit_only_1, root);
  assert_eq!(hits.get(), 1200);
}

#[tokio::test]
async fn reentrant_provide_set_get_inside_service_check_and_lookup_callbacks_never_deadlock() {
  struct ReentrantCheckSvc {
    version: u32,
    mutate: bool,
  }
  impl Service for ReentrantCheckSvc {
    const NAME: &'static str = "reentrant-check-svc";
    type Metadata = ();
    fn check(&self, ctx: &Context) -> bool {
      if self.mutate {
        let root = ctx.root();
        let _ = root.set_service(Arc::new(ReentrantCheckSvc { version: self.version + 1, mutate: false }));
        let _ = root.set_named("reentrant-side-svc", Arc::new(self.version + 10));
        let side = root.get_named::<u32>("reentrant-side-svc").map(|s| *s);
        assert_eq!(side, Some(self.version + 10));
      }
      true
    }
  }

  timed(
    async {
      let root = Context::new();
      let _d = root.provide(Arc::new(ReentrantCheckSvc { version: 1, mutate: true })).unwrap();

      // Re-entrant set + provide + get from inside Service::check via try_get_typed.
      let got = root.get_service::<ReentrantCheckSvc>().unwrap();
      assert_eq!(got.version, 1);
      assert_eq!(root.service::<ReentrantCheckSvc>().unwrap().version, 2);
      assert_eq!(*root.get_named::<u32>("reentrant-side-svc").unwrap(), 11);

      // Re-entrant set + get from inside Service::check via try_get (named).
      root.set_service(Arc::new(ReentrantCheckSvc { version: 5, mutate: true })).unwrap();
      let got_named = root.get_named::<ReentrantCheckSvc>(ReentrantCheckSvc::NAME).unwrap();
      assert_eq!(got_named.version, 5);
      assert_eq!(root.service::<ReentrantCheckSvc>().unwrap().version, 6);

      // Re-entrant set + provide + get from inside with_service / with_service_named callbacks.
      let v = root
        .with_service::<ReentrantCheckSvc, _>(|s| {
          root.set_service(Arc::new(ReentrantCheckSvc { version: s.version + 100, mutate: false })).unwrap();
          let _d2 = root.provide_named("reentrant-cb-svc", Arc::new(42u32)).unwrap();
          assert_eq!(*root.get_named::<u32>("reentrant-cb-svc").unwrap(), 42);
          s.version
        })
        .unwrap();
      assert_eq!(v, 6);
      assert_eq!(root.service::<ReentrantCheckSvc>().unwrap().version, 106);

      let v_named = root
        .with_service_named::<ReentrantCheckSvc, _>(ReentrantCheckSvc::NAME, |s| {
          root.set_service(Arc::new(ReentrantCheckSvc { version: s.version + 1, mutate: false })).unwrap();
          s.version
        })
        .unwrap();
      assert_eq!(v_named, 106);
      assert_eq!(root.service::<ReentrantCheckSvc>().unwrap().version, 107);

      // Non-root fiber with injected ReentrantCheckSvc (exercises admission + unloading fallback path).
      let fiber = mount(
        &root,
        sync_component("ReentrantConsumer", |ctx| {
          let seen = ctx.with_service::<ReentrantCheckSvc, _>(|s| {
            let r = ctx.root();
            r.set_service(Arc::new(ReentrantCheckSvc { version: s.version + 1, mutate: false })).unwrap();
            s.version
          })?;
          assert_eq!(seen, 107);
          Ok(())
        })
        .with_inject([ReentrantCheckSvc::NAME]),
      )
      .await;
      assert_eq!(root.service::<ReentrantCheckSvc>().unwrap().version, 108);
      fiber.dispose().await.unwrap();
    },
    "re-entrant provide/set/get inside Service::check or lookup callback deadlocked",
  )
  .await;
}

#[tokio::test]
async fn try_replace_drops_old_executor_closures_on_chain_and_disposal() {
  let root = Context::new();

  let cap1 = Arc::new(vec![1u8; 64]);
  let weak1 = Arc::downgrade(&cap1);
  let comp1 = sync_component("LeakCompV1", move |_| {
    let _ = cap1.len();
    Ok(())
  });

  let cap2 = Arc::new(vec![2u8; 64]);
  let weak2 = Arc::downgrade(&cap2);
  let comp2 = sync_component("LeakCompV2", move |_| {
    let _ = cap2.len();
    Ok(())
  });

  let cap3 = Arc::new(vec![3u8; 64]);
  let weak3 = Arc::downgrade(&cap3);
  let comp3 = sync_component("LeakCompV3", move |_| {
    let _ = cap3.len();
    Ok(())
  });

  let fiber = mount(&root, comp1.clone()).await;
  assert_eq!(weak1.strong_count(), 1);

  assert_eq!(root.try_replace(&comp1, comp2.clone()).unwrap().len(), 1);
  drop(comp1);
  fiber.await_active().await.unwrap();
  assert!(weak1.upgrade().is_none(), "replaced v1 ExecutorFn closure must be dropped after runtime drains");

  assert_eq!(root.try_replace(&comp2, comp3.clone()).unwrap().len(), 1);
  drop(comp2);
  fiber.await_active().await.unwrap();
  assert!(weak2.upgrade().is_none(), "intermediate v2 ExecutorFn closure must not be retained in aliases after chained replace");

  drop(comp3);
  fiber.dispose().await.unwrap();
  assert_eq!(root.component_count(), 0);
  assert!(weak3.upgrade().is_none(), "final v3 ExecutorFn closure must be dropped once runtime drains");
}

#[test]
fn event_bus_remove_drops_listener_closure_while_other_listeners_stay_active() {
  let root = Context::new();
  let alpha_hits = Counter::new();
  let beta_hits = Counter::new();
  let _keep_alpha = on_count::<TopicAlpha>(&root, &alpha_hits);
  let _keep_beta = on_count::<TopicBeta>(&root, &beta_hits);

  let captured_same_topic = Arc::new(vec![7u8; 64]);
  let weak_same = Arc::downgrade(&captured_same_topic);
  let d_same = root
    .on::<TopicBeta, _>(
      move |_| {
        let _ = captured_same_topic.len();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let captured_other_topic = Arc::new(vec![9u8; 64]);
  let weak_other = Arc::downgrade(&captured_other_topic);
  let d_other = root
    .on::<TopicGamma, _>(
      move |_| {
        let _ = captured_other_topic.len();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  // Emit from multiple threads to ensure no thread-local stripe retains stale snapshots.
  let handles: Vec<_> = (0..4)
    .map(|i| {
      let r = root.clone();
      thread::spawn(move || {
        r.emit::<TopicAlpha>(&i).unwrap();
        r.emit::<TopicBeta>(&i).unwrap();
        r.emit::<TopicGamma>(&i).unwrap();
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  root.emit::<TopicBeta>(&99).unwrap();
  root.emit::<TopicGamma>(&99).unwrap();

  d_same.dispose_sync().unwrap();
  assert!(weak_same.upgrade().is_none(), "EventBus::remove must drop removed closure immediately even while another listener stays registered on the same topic");

  d_other.dispose_sync().unwrap();
  assert!(weak_other.upgrade().is_none(), "EventBus::remove must drop removed closure immediately even while listeners on other topics stay registered");
}

#[tokio::test]
async fn failed_contenders_against_long_lived_provider_do_not_leak_contender_buckets() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);

  const NAMES: [&str; 8] = ["long-lived-svc-0", "long-lived-svc-1", "long-lived-svc-2", "long-lived-svc-3", "long-lived-svc-4", "long-lived-svc-5", "long-lived-svc-6", "long-lived-svc-7"];
  let mut providers = Vec::new();
  let mut realms = Vec::new();
  for (i, &svc_name) in NAMES.iter().enumerate() {
    let iso = root.isolate_named(svc_name, Some(RealmId::new()));
    let provider = mount(&iso, provide_named_component(&format!("LongProvider{i}"), svc_name, i)).await;
    providers.push(provider);
    realms.push((iso, svc_name));
  }

  let mut contenders = Vec::new();
  for (i, (iso, svc_name)) in realms.iter().enumerate() {
    for j in 0..4usize {
      let contender = iso.use_component(provide_named_component(&format!("Contender-{i}-{j}"), svc_name, 1000 + j)).unwrap();
      contenders.push(contender);
    }
  }
  root.flush().await;
  for c in &contenders {
    assert_eq!(c.state(), FiberState::Failed);
  }
  assert_eq!(root.contender_bucket_count(), 8);

  for c in contenders {
    c.dispose().await.unwrap();
  }
  root.flush().await;
  assert_eq!(root.contender_bucket_count(), 0, "disposed contenders must not leave dead buckets while long-lived providers stay active");

  for p in providers {
    p.dispose().await.unwrap();
  }
}

#[test]
fn concurrent_replace_runtime_and_dispose_rolls_back_registrations() {
  for iter in 0..160usize {
    let root = Context::new();
    let _err_sub = silence_errors(&root);

    let old_comp = noop_component("RaceOld").with_inject(["dep_old"]).with_provide(["prov_old"]);
    let new_comp = noop_component("RaceNew").with_inject(["dep_new"]).with_provide(["prov_new"]);
    let fiber = root.use_component(old_comp.clone()).unwrap();

    let bar = Arc::new(Barrier::new(2));
    let (r_rep, old_c, new_c, b_rep) = (root.clone(), old_comp.clone(), new_comp.clone(), Arc::clone(&bar));
    let rep_handle = thread::spawn(move || {
      b_rep.wait();
      let _ = r_rep.try_replace(&old_c, new_c);
    });

    let (f_disp, b_disp) = (fiber.clone(), Arc::clone(&bar));
    let disp_handle = thread::spawn(move || {
      let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
      b_disp.wait();
      rt.block_on(async move {
        f_disp.dispose().await.unwrap();
      });
    });

    rep_handle.join().unwrap();
    disp_handle.join().unwrap();

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
      root.flush().await;
    });

    assert_eq!(fiber.state(), FiberState::Disposed, "iter {iter}: fiber must be disposed");
    assert!(root.get(&old_comp).is_none_or(|rt| !rt.fibers().iter().any(|f| f.id() == fiber.id())), "iter {iter}: disposed fiber leaked into old runtime.fibers");
    assert!(root.get(&new_comp).is_none_or(|rt| !rt.fibers().iter().any(|f| f.id() == fiber.id())), "iter {iter}: disposed fiber leaked into new runtime.fibers");
    assert_eq!(root.component_count(), 0, "iter {iter}: empty component runtimes must be pruned");
    assert_eq!(root.provider_bucket_count(), 0, "iter {iter}: disposed fiber leaked into components.providers");
    assert_eq!(root.subscriber_bucket_count(), 0, "iter {iter}: disposed fiber leaked into services.watchers");
  }
}
