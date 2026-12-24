use crate::common::{
  Counter, EventLog, Flag, Gate, async_disposer, gated_dependent, mount, mount_with, noop_component, provide_named_component, provide_typed_component, record_errors, silence_errors, sync_component,
};
use crate::{define_event, define_service};
use cordis_core::{Component, Context, CoreError, Disposable, EffectOutput, EventKey, EventOptions, FiberOptions, FiberSnapshot, FiberState, Inject, Service, ServiceEvent, SyncMode};
use std::any::Any;
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::Notify;

define_service!(SvcA(u32), "reload_typed");
define_service!(SvcB(&'static str), "reload_typed");
define_service!(FooService(usize), "foo");
define_service!(EchoService(u32), "echo");
define_service!(ReadyGateSvc(u32), "ready_gate_svc");

struct TrackedProvider {
  closed: Flag,
  timeline: EventLog<String>,
}

impl Service for TrackedProvider {
  const NAME: &'static str = "foo";
  type Metadata = ();
}

impl TrackedProvider {
  fn read(&self) {
    let state = if self.closed.get() { "closed" } else { "open" };
    self.timeline.push(format!("consumer read: {state}"));
  }
}

struct PayloadConfig {
  _bytes: Vec<u8>,
}

struct DropProbe;

fn tracked_provider_component(closed: &Flag, timeline: &EventLog<String>) -> Component {
  let (c_p, t_p) = (closed.clone(), timeline.clone());
  Component::new(move |ctx| {
    ctx.provide(Arc::new(TrackedProvider { closed: c_p.clone(), timeline: t_p.clone() }))?;
    let (c_d, t_d) = (c_p.clone(), t_p.clone());
    Ok(EffectOutput::sync(move || {
      c_d.set();
      t_d.push("provider closed".to_owned());
      Ok(())
    }))
  })
}

fn count_service_events(root: &Context) -> (Counter, Disposable) {
  let count = Counter::new();
  let c = count.clone();
  let sub = root
    .on::<ServiceEvent, _>(
      move |_| {
        c.inc();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  (count, sub)
}

// ============================================================================
// Provider hot reload and contenders
// ============================================================================

#[tokio::test]
async fn replacement_provider_admitted_while_retiring_holder_is_unloading() {
  let root = Context::new();
  let gate = Gate::new();

  let primary_fiber = mount(&root, provide_named_component("PrimaryCache", "cache", 100u32)).await;
  let _dep_fiber = mount(&root, gated_dependent("cache", &gate)).await;

  let dispose_fut = primary_fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    res = &mut dispose_fut => panic!("primary should still be waiting for slow dependent: {res:?}"),
    () = gate.wait_entered() => {}
  }
  assert_eq!(primary_fiber.state(), FiberState::Unloading, "expected primary fiber to be Unloading while dependent tears down");

  let replacement_fiber = mount(&root, provide_named_component("ReplacementCache", "cache", 200u32)).await;
  assert_eq!((replacement_fiber.state(), *root.service_named::<u32>("cache").unwrap()), (FiberState::Active, 200));

  gate.release_one();
  dispose_fut.await.unwrap();
  assert_eq!((primary_fiber.state(), *root.service_named::<u32>("cache").unwrap()), (FiberState::Disposed, 200));
}

#[tokio::test]
async fn replacement_with_different_type_clears_stale_typed_store_entry() {
  let root = Context::new();
  let gate = Gate::new();

  let primary_fiber = mount(&root, sync_component("PrimaryTyped", |ctx| ctx.provide(Arc::new(SvcA(1))).map(|_| ()))).await;
  assert_eq!(root.service::<SvcA>().unwrap().0, 1);

  let _dep_fiber = mount(&root, gated_dependent("reload_typed", &gate)).await;

  let dispose_fut = primary_fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    res = &mut dispose_fut => panic!("primary disposed prematurely: {res:?}"),
    () = gate.wait_entered() => {}
  }
  assert_eq!(primary_fiber.state(), FiberState::Unloading);

  let _rep_fiber = mount(&root, sync_component("ReplacementTyped", |ctx| ctx.provide(Arc::new(SvcB("v2"))).map(|_| ()))).await;
  assert!(root.get_service::<SvcA>().is_none());
  assert_eq!(root.service::<SvcB>().unwrap().0, "v2");

  gate.release_one();
  dispose_fut.await.unwrap();
  assert_eq!(root.service::<SvcB>().unwrap().0, "v2");
}

#[tokio::test]
async fn failed_contender_restarts_automatically_when_active_holder_disposes() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);

  let primary_fiber = mount(&root, provide_named_component("PrimaryDb", "db", "primary")).await;

  let backup_fiber = root.use_component(provide_named_component("BackupDb", "db", "backup")).unwrap();
  assert!(matches!(backup_fiber.await_active().await.unwrap_err(), CoreError::AlreadyRegistered { .. }));
  assert_eq!(backup_fiber.state(), FiberState::Failed);

  primary_fiber.dispose().await.unwrap();
  backup_fiber.await_active().await.unwrap();
  assert_eq!((backup_fiber.state(), *root.service_named::<&'static str>("db").unwrap()), (FiberState::Active, "backup"));
}

#[tokio::test]
async fn disposed_contender_is_skipped_cleanly_on_holder_disposal() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);
  let attempts = Counter::new();

  let primary_fiber = mount(&root, provide_named_component("PrimaryQueue", "queue", 1u32)).await;

  let attempts_cb = attempts.clone();
  let contender_fiber = root
    .use_component(sync_component("DisposedContender", move |ctx| {
      attempts_cb.inc();
      ctx.provide_named("queue", Arc::new(2u32))?;
      Ok(())
    }))
    .unwrap();
  assert!(contender_fiber.await_active().await.is_err());
  assert_eq!((contender_fiber.state(), attempts.get()), (FiberState::Failed, 1));

  contender_fiber.dispose().await.unwrap();
  assert_eq!(contender_fiber.state(), FiberState::Disposed);

  primary_fiber.dispose().await.unwrap();
  root.flush().await;
  assert_eq!((contender_fiber.state(), attempts.get()), (FiberState::Disposed, 1));
}

#[tokio::test]
async fn duplicate_provide_by_same_fiber_does_not_register_self_as_contender() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);
  let runs = Counter::new();
  let runs_cb = runs.clone();

  let fiber = root
    .use_component(sync_component("DuplicateProvider", move |ctx| {
      runs_cb.inc();
      ctx.provide_named("singleton", Arc::new(1u32))?;
      ctx.provide_named("singleton", Arc::new(2u32))?;
      Ok(())
    }))
    .unwrap();
  assert!(matches!(fiber.await_active().await.unwrap_err(), CoreError::AlreadyRegistered { .. }));
  assert_eq!(fiber.state(), FiberState::Failed);

  root.flush().await;
  assert_eq!((fiber.state(), runs.get()), (FiberState::Failed, 1));
}

#[tokio::test]
async fn contenders_transfer_across_hot_reload_and_retry_when_replacement_disposes() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);
  let gate = Gate::new();

  let primary_fiber = mount(&root, provide_named_component("PrimaryBroker", "broker", "v1")).await;

  let contender_fiber = root.use_component(provide_named_component("BackupBroker", "broker", "backup")).unwrap();
  assert!(contender_fiber.await_active().await.is_err());
  assert_eq!(contender_fiber.state(), FiberState::Failed);

  let g = gate.clone();
  let block_first_dispose = Flag::with(true);
  let _dep_fiber = mount(
    &root,
    Component::new(move |_ctx| {
      if !block_first_dispose.swap(false) {
        return Ok(EffectOutput::None);
      }
      let g = g.clone();
      Ok(async_disposer(move || async move {
        g.notify_entered();
        g.wait_release().await;
        Ok(())
      }))
    })
    .with_inject(["broker"]),
  )
  .await;

  let dispose_primary = primary_fiber.dispose();
  tokio::pin!(dispose_primary);
  tokio::select! {
    res = &mut dispose_primary => panic!("primary should wait on slow dependent: {res:?}"),
    () = gate.wait_entered() => {}
  }
  assert_eq!(primary_fiber.state(), FiberState::Unloading);

  let replacement_fiber = mount(&root, provide_named_component("ReplacementBroker", "broker", "v2")).await;

  gate.release_one();
  dispose_primary.await.unwrap();
  root.flush().await;
  assert_eq!((contender_fiber.state(), *root.service_named::<&'static str>("broker").unwrap()), (FiberState::Failed, "v2"));

  replacement_fiber.dispose().await.unwrap();
  contender_fiber.await_active().await.unwrap();
  assert_eq!((contender_fiber.state(), *root.service_named::<&'static str>("broker").unwrap()), (FiberState::Active, "backup"));
}

#[tokio::test]
async fn contender_paused_in_async_cleanup_retries_automatically_when_incumbent_disposes() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);
  let gate = Gate::new();
  let attempts = Counter::new();

  let primary_fiber = mount(&root, provide_named_component("PrimaryAsyncRace", "async_race_svc", "primary")).await;

  let (g, attempts_cb) = (gate.clone(), attempts.clone());
  let contender_fiber = root
    .use_component(sync_component("ContenderAsyncRace", move |ctx| {
      if attempts_cb.inc() == 1 {
        let g = g.clone();
        ctx.effect(
          move || {
            Ok(async_disposer(move || async move {
              g.notify_entered();
              g.wait_release().await;
              Ok(())
            }))
          },
          Some("slow_cleanup"),
        )?;
      }
      ctx.provide_named("async_race_svc", Arc::new("contender"))?;
      Ok(())
    }))
    .unwrap();

  gate.wait_entered().await;
  assert_eq!(contender_fiber.state(), FiberState::Loading);

  primary_fiber.dispose().await.unwrap();
  assert_eq!(primary_fiber.state(), FiberState::Disposed);

  gate.release_one();
  contender_fiber.await_active().await.unwrap();
  assert_eq!((contender_fiber.state(), attempts.get(), *root.service_named::<&'static str>("async_race_svc").unwrap()), (FiberState::Active, 2, "contender"));
}

#[tokio::test]
async fn loading_contender_catching_already_registered_clears_retry_flag_without_spurious_restart() {
  let root = Context::new();
  let gate = Gate::new();
  let attempts = Counter::new();

  let primary_fiber = mount(&root, provide_named_component("PrimaryCatchRace", "catch_race_svc", "primary")).await;

  let (g, attempts_cb) = (gate.clone(), attempts.clone());
  let contender_fiber = root
    .use_component(
      Component::new_async(move |ctx| {
        let (g, attempts) = (g.clone(), attempts_cb.clone());
        async move {
          attempts.inc();
          assert!(ctx.provide_named("catch_race_svc", Arc::new("contender")).is_err());
          g.notify_entered();
          g.wait_release().await;
          Ok(EffectOutput::None)
        }
      })
      .with_name("ContenderCatchRace"),
    )
    .unwrap();

  gate.wait_entered().await;
  assert_eq!(contender_fiber.state(), FiberState::Loading);

  primary_fiber.dispose().await.unwrap();
  gate.release_one();
  contender_fiber.await_active().await.unwrap();
  root.flush().await;
  assert_eq!((contender_fiber.state(), attempts.get()), (FiberState::Active, 1));
}

#[tokio::test]
async fn contender_disposed_before_async_cleanup_finishes_stays_disposed_without_restart() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);
  let gate = Gate::new();
  let attempts = Counter::new();

  let primary_fiber = mount(&root, provide_named_component("PrimaryDisposeRace", "dispose_race_svc", "primary")).await;

  let (g, attempts_cb) = (gate.clone(), attempts.clone());
  let contender_fiber = root
    .use_component(sync_component("ContenderDisposeRace", move |ctx| {
      attempts_cb.inc();
      let g = g.clone();
      ctx.effect(
        move || {
          Ok(async_disposer(move || async move {
            g.notify_entered();
            g.wait_release().await;
            Ok(())
          }))
        },
        Some("slow_cleanup"),
      )?;
      ctx.provide_named("dispose_race_svc", Arc::new("contender"))?;
      Ok(())
    }))
    .unwrap();

  gate.wait_entered().await;
  assert_eq!(contender_fiber.state(), FiberState::Loading);

  primary_fiber.dispose().await.unwrap();

  let dispose_fut = contender_fiber.dispose();
  tokio::pin!(dispose_fut);
  assert!(futures_util::poll!(&mut dispose_fut).is_pending(), "dispose must wait for in-flight cleanup");
  gate.release_one();
  dispose_fut.await.unwrap();
  root.flush().await;

  assert_eq!((contender_fiber.state(), attempts.get()), (FiberState::Disposed, 1));
}

// ============================================================================
// Service disposal ordering and resource retention
// ============================================================================

#[tokio::test]
async fn retains_provider_resources_during_consumer_cleanup() {
  let root = Context::new();
  let (timeline, closed, gate) = (EventLog::new(), Flag::new(), Arc::new(Notify::new()));

  let provider = mount(&root, tracked_provider_component(&closed, &timeline)).await;

  let gate_c = Arc::clone(&gate);
  let consumer = root
    .inject(["foo"], move |ctx| {
      let (g, c) = (Arc::clone(&gate_c), ctx.clone());
      Ok(async_disposer(move || async move {
        g.notified().await;
        c.service::<TrackedProvider>().unwrap().read();
        Ok(())
      }))
    })
    .unwrap();
  consumer.await_active().await.unwrap();

  let dispose_task = provider.dispose();
  tokio::pin!(dispose_task);
  tokio::select! {
    _ = &mut dispose_task => panic!("provider should not finish before consumer gate opens"),
    _ = root.tick() => {}
  }
  assert!(!closed.get());

  gate.notify_one();
  dispose_task.await.unwrap();
  assert!(closed.get());
  assert_eq!(timeline.snapshot(), vec!["consumer read: open", "provider closed"]);
}

#[tokio::test]
async fn retains_transitive_dependencies_while_middle_consumer_drains() {
  let root = Context::new();
  let (timeline, closed, gate) = (EventLog::new(), Flag::new(), Arc::new(Notify::new()));
  let (c_p, t_p, g_leaf) = (closed.clone(), timeline.clone(), Arc::clone(&gate));

  let owner = mount(
    &root,
    sync_component("transitive-owner", move |ctx| {
      ctx.use_component(tracked_provider_component(&c_p, &t_p))?;
      ctx.inject(["foo"], |c| {
        c.provide_named("bar", Arc::new(()))?;
        let c_disp = c.clone();
        Ok(EffectOutput::sync(move || {
          c_disp.service::<TrackedProvider>().unwrap().read();
          Ok(())
        }))
      })?;
      let (t3, g3) = (t_p.clone(), Arc::clone(&g_leaf));
      ctx.inject(["bar"], move |_c| {
        let (t4, g4) = (t3.clone(), Arc::clone(&g3));
        Ok(async_disposer(move || async move {
          t4.push("consumer draining".to_owned());
          g4.notified().await;
          t4.push("consumer finished".to_owned());
          Ok(())
        }))
      })?;
      Ok(())
    }),
  )
  .await;
  root.flush().await;

  let dispose_task = owner.dispose();
  tokio::pin!(dispose_task);
  tokio::select! {
    _ = &mut dispose_task => panic!("owner should wait for transitive drain"),
    _ = root.tick() => {}
  }
  assert!(!closed.get());

  gate.notify_one();
  dispose_task.await.unwrap();
  assert_eq!(timeline.snapshot(), vec!["consumer draining", "consumer finished", "consumer read: open", "provider closed"]);
}

#[tokio::test]
async fn releases_dependencies_after_cleanup_error_and_keeps_provider_listeners_alive() {
  define_event!(CustomEvent, "custom-event", SyncMode, ());

  let root = Context::new();
  let (timeline, closed, received) = (EventLog::new(), Flag::new(), Flag::new());
  let reported = record_errors(&root);

  let (c_p, t_p, r_p) = (closed.clone(), timeline.clone(), received.clone());
  let provider = mount(
    &root,
    Component::new(move |ctx| {
      ctx.provide(Arc::new(TrackedProvider { closed: c_p.clone(), timeline: t_p.clone() }))?;
      let r = r_p.clone();
      ctx.on::<CustomEvent, _>(
        move |_| {
          r.set();
          Ok(())
        },
        EventOptions::default(),
      )?;
      let (c_d, t_d) = (c_p.clone(), t_p.clone());
      Ok(EffectOutput::sync(move || {
        c_d.set();
        t_d.push("provider closed".to_owned());
        Ok(())
      }))
    }),
  )
  .await;

  let consumer = root
    .inject(["foo"], |ctx| {
      let c = ctx.clone();
      Ok(EffectOutput::sync(move || {
        c.service::<TrackedProvider>().unwrap().read();
        c.emit::<CustomEvent>(&()).unwrap();
        Err(CoreError::custom("cleanup failed"))
      }))
    })
    .unwrap();
  consumer.await_active().await.unwrap();

  provider.dispose().await.unwrap();
  assert!(received.get());
  assert_eq!(timeline.snapshot(), vec!["consumer read: open", "provider closed"]);
  let items = reported.snapshot();
  assert_eq!(items.len(), 1);
  assert!(items[0].starts_with("cleanup failed (at "), "unexpected reported error: {}", items[0]);
}

// ============================================================================
// Core fiber lifecycle states and recovery
// ============================================================================

#[tokio::test]
async fn fiber_lifecycle_states_and_transitions() {
  let root = Context::new();
  let (started, disposed) = (Counter::new(), Counter::new());
  let (started_cb, disposed_cb) = (started.clone(), disposed.clone());

  let comp = Component::new(move |_ctx| {
    started_cb.inc();
    let d = disposed_cb.clone();
    Ok(EffectOutput::sync(move || {
      d.inc();
      Ok(())
    }))
  })
  .with_name("demo")
  .with_inject(Inject::empty().require::<FooService>());

  let fiber = root.use_component(comp).unwrap();
  assert_eq!(fiber.name(), "demo");
  assert_eq!(fiber.settle().await, FiberSnapshot::Pending { missing: vec!["foo".to_owned()] });
  assert_eq!((fiber.state(), fiber.is_ready()), (FiberState::Pending, false));
  assert_eq!(fiber.await_active().await.unwrap_err(), CoreError::Pending(vec!["foo".to_owned()]));
  assert!(matches!(fiber.ctx().service::<FooService>().unwrap_err(), CoreError::InactiveContext(_)));

  let _provide_dispose = root.provide(Arc::new(FooService(42))).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!((fiber.state(), fiber.is_ready(), started.get(), disposed.get()), (FiberState::Active, true, 1, 0));

  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!((started.get(), disposed.get()), (2, 1));

  fiber.dispose().await.unwrap();
  assert_eq!((fiber.state(), disposed.get()), (FiberState::Disposed, 2));
  assert_eq!(fiber.restart().unwrap_err(), CoreError::Disposed);
  assert_eq!(fiber.await_active().await.unwrap_err(), CoreError::Disposed);
}

#[tokio::test]
async fn fiber_failure_and_recovery_via_restart() {
  let root = Context::new();
  let errors = record_errors(&root);

  let attempt = Counter::new();
  let attempt_cb = attempt.clone();
  let comp = Component::new(move |_ctx| if attempt_cb.fetch_inc() == 0 { Err(CoreError::custom("boom")) } else { Ok(EffectOutput::None) });

  let fiber = root.use_component(comp).unwrap();
  match fiber.settle().await {
    FiberSnapshot::Failed { reason } => assert!(reason.starts_with("boom (at "), "unexpected failure reason: {reason}"),
    other => panic!("expected FiberSnapshot::Failed, got {other:?}"),
  }
  assert_eq!(fiber.state(), FiberState::Failed);
  let recorded = errors.snapshot();
  assert_eq!(recorded.len(), 1);
  assert!(recorded[0].starts_with("boom (at "), "unexpected error: {}", recorded[0]);

  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
}

#[tokio::test]
async fn root_fiber_dispose_restarts_and_clears_effects() {
  let root = Context::new();
  let cleaned = Counter::new();
  let c = cleaned.clone();
  root
    .effect(
      move || {
        Ok(EffectOutput::sync(move || {
          c.inc();
          Ok(())
        }))
      },
      Some("root-effect"),
    )
    .unwrap();

  root.fiber().dispose().await.unwrap();
  assert_eq!((cleaned.get(), root.fiber().state()), (1, FiberState::Active));
}

// ============================================================================
// Fiber disposal memory reclamation and effect ownership
// ============================================================================

#[tokio::test]
async fn disposing_100_child_components_drops_all_64kib_configs() {
  let root = Context::new();
  let mut weak_configs: Vec<Weak<PayloadConfig>> = Vec::with_capacity(100);

  for i in 0..100 {
    let cfg = Arc::new(PayloadConfig { _bytes: vec![i as u8; 64 * 1024] });
    weak_configs.push(Arc::downgrade(&cfg));
    let comp = Component::with_config::<PayloadConfig, _>(|_ctx, _cfg| Ok(EffectOutput::None)).with_name(format!("child-{i}"));
    let fiber = root.use_component_with(comp, cfg as Arc<dyn Any + Send + Sync>, FiberOptions::default()).unwrap();
    fiber.await_active().await.unwrap();
    fiber.dispose().await.unwrap();
    drop(fiber);
  }

  assert_eq!(weak_configs.iter().filter(|weak| weak.upgrade().is_some()).count(), 0, "all 100 disposed child 64 KiB configs must be dropped");
}

#[tokio::test]
async fn disposing_child_with_inject_services_drops_config_and_runtime() {
  let root = Context::new();
  let _provider_fiber = mount(&root, sync_component("echo-provider", |ctx| ctx.provide(Arc::new(EchoService(42))).map(|_| ()))).await;

  let cfg = Arc::new(PayloadConfig { _bytes: vec![7u8; 64 * 1024] });
  let weak_cfg = Arc::downgrade(&cfg);
  let comp = Component::with_config::<PayloadConfig, _>(|ctx, _cfg| {
    assert_eq!(ctx.service::<EchoService>().unwrap().0, 42);
    assert!(ctx.service_named::<EchoService>(EchoService::NAME).is_ok());
    Ok(EffectOutput::None)
  })
  .with_name("echo-consumer")
  .with_inject([EchoService::NAME]);

  let fiber = root.use_component_with(comp.clone(), cfg as Arc<dyn Any + Send + Sync>, FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();

  let runtime = root.get(&comp).expect("active child fiber should have a ComponentRuntime");
  let weak_runtime = Arc::downgrade(&runtime);
  drop(runtime);

  fiber.dispose().await.unwrap();
  drop(fiber);

  assert!(weak_cfg.upgrade().is_none(), "child config must drop after dispose when inject populated local_admission and admission_cache");
  assert!(weak_runtime.upgrade().is_none(), "child ComponentRuntime must drop after dispose");
}

#[tokio::test]
async fn leaked_disposable_does_not_pin_disposed_child_fiber_or_config() {
  let root = Context::new();
  let cfg = Arc::new(PayloadConfig { _bytes: vec![1u8; 64 * 1024] });
  let weak_cfg = Arc::downgrade(&cfg);

  let probe = Arc::new(DropProbe);
  let weak_probe = Arc::downgrade(&probe);
  let scoped_parent = root.extend_with("probe", Arc::clone(&probe));
  drop(probe);

  let leaked_slot: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let disposer_ran = Flag::new();
  let (leaked_slot_clone, disposer_ran_clone) = (Arc::clone(&leaked_slot), disposer_ran.clone());

  let comp = Component::with_config::<PayloadConfig, _>(move |ctx, _cfg| {
    let ran = disposer_ran_clone.clone();
    let disposable = ctx.fiber().effect(
      move || {
        Ok(EffectOutput::sync(move || {
          ran.set();
          Ok(())
        }))
      },
      Some("leaked-effect"),
    )?;
    ctx.fiber().leak(&disposable);
    *leaked_slot_clone.lock().unwrap() = Some(disposable);
    Ok(EffectOutput::None)
  })
  .with_name("leaking-child");

  let fiber = scoped_parent.use_component_with(comp, cfg as Arc<dyn Any + Send + Sync>, FiberOptions::default()).unwrap();
  drop(scoped_parent);

  fiber.await_active().await.unwrap();
  fiber.dispose().await.unwrap();
  drop(fiber);

  let leaked_disposable = leaked_slot.lock().unwrap().take().expect("component should have stored leaked disposable");
  assert!(!disposer_ran.get(), "leaked disposable must not have been disposed automatically on fiber teardown");
  assert!(weak_cfg.upgrade().is_none(), "disposed child config must drop while leaked disposable stays alive");
  assert!(weak_probe.upgrade().is_none(), "disposed child fiber must drop while leaked disposable stays alive");

  leaked_disposable.dispose().await.unwrap();
  assert!(disposer_ran.get(), "disposing leaked disposable afterward must execute its disposer");
}

#[tokio::test]
async fn inspecting_ctx_and_config_after_dispose_does_not_panic_or_reintroduce_cycle() {
  let root = Context::new();
  let cfg = Arc::new(PayloadConfig { _bytes: vec![9u8; 64 * 1024] });
  let weak_cfg = Arc::downgrade(&cfg);

  let probe = Arc::new(DropProbe);
  let weak_probe = Arc::downgrade(&probe);
  let scoped_parent = root.extend_with("probe", Arc::clone(&probe));
  drop(probe);

  let comp = Component::with_config::<PayloadConfig, _>(|_ctx, _cfg| Ok(EffectOutput::None)).with_name("inspect-after-dispose");
  let fiber = scoped_parent.use_component_with(comp, cfg as Arc<dyn Any + Send + Sync>, FiberOptions::default()).unwrap();
  drop(scoped_parent);

  fiber.await_active().await.unwrap();
  let fiber_id = fiber.id();

  fiber.dispose().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert!(weak_cfg.upgrade().is_none(), "config payload should already be released after dispose");

  let disposed_ctx = fiber.ctx();
  let disposed_cfg = fiber.config();
  assert_eq!((disposed_ctx.fiber().id(), disposed_ctx.fiber().state()), (fiber_id, FiberState::Disposed));
  assert!(disposed_ctx.meta::<Arc<DropProbe>>("probe").is_some());
  assert!(disposed_cfg.downcast_ref::<()>().is_some());
  let _ = disposed_ctx.root();

  drop((disposed_ctx, disposed_cfg, fiber));
  assert!(weak_probe.upgrade().is_none(), "fiber must drop once transient Context and Fiber handles are dropped");
}

#[tokio::test]
async fn teardown_hooks_see_active_context_and_root_restart_reuses_root_fiber() {
  let root = Context::new();
  let saw_ctx = Flag::new();
  let flag = saw_ctx.clone();

  let fiber = mount(
    &root,
    Component::new(move |ctx| {
      let (fiber, flag) = (ctx.fiber().clone(), flag.clone());
      Ok(async_disposer(move || async move {
        if fiber.ctx().fiber().id() == fiber.id() {
          flag.set();
        }
        Ok(())
      }))
    })
    .with_name("teardown-visibility"),
  )
  .await;
  fiber.dispose().await.unwrap();
  assert!(saw_ctx.get());

  let gen_before = root.fiber().generation();
  root.fiber().dispose().await.unwrap();
  assert_eq!((root.fiber().state(), root.fiber().ctx().fiber().id()), (FiberState::Active, 0));
  assert!(root.fiber().generation() > gen_before);
}

#[tokio::test]
async fn leaking_parent_effect_preserves_adopted_children_on_fiber_dispose() {
  let root = Context::new();
  let disposed_log = EventLog::new();
  let leaked_parent: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let (log_comp, leaked_slot) = (disposed_log.clone(), Arc::clone(&leaked_parent));

  let fiber = mount(
    &root,
    sync_component("leak-parent-with-children", move |ctx| {
      let make_child = |tag: &'static str| {
        let log = log_comp.clone();
        ctx.fiber().effect(
          move || {
            Ok(EffectOutput::sync(move || {
              log.push(tag);
              Ok(())
            }))
          },
          Some(tag),
        )
      };
      let (child1, child2) = (make_child("child1")?, make_child("child2")?);
      let parent = ctx.fiber().effect(move || Ok(EffectOutput::Children(vec![child1, child2])), Some("parent"))?;
      ctx.fiber().leak(&parent);
      *leaked_slot.lock().unwrap() = Some(parent);
      Ok(())
    }),
  )
  .await;
  fiber.dispose().await.unwrap();
  drop(fiber);

  assert!(disposed_log.is_empty(), "adopted children of a leaked parent effect must not be disposed when the fiber disposes");
  let leaked = leaked_parent.lock().unwrap().take().expect("leaked parent disposable must be stored");
  leaked.dispose().await.unwrap();
  assert_eq!(disposed_log.snapshot(), vec!["child2", "child1"]);
}

#[tokio::test]
async fn early_parent_disposal_removes_adopted_child_slots_from_fiber_disposables() {
  let root = Context::new();
  let (probe_same, probe_other) = (Arc::new(DropProbe), Arc::new(DropProbe));
  let (weak_same, weak_other) = (Arc::downgrade(&probe_same), Arc::downgrade(&probe_other));

  let other_fiber = mount(&root, noop_component("other-owner")).await;

  let (child_same_ran, child_other_ran) = (Flag::new(), Flag::new());
  let child_other = other_fiber
    .effect(
      {
        let (ran, probe) = (child_other_ran.clone(), Arc::clone(&probe_other));
        move || {
          Ok(EffectOutput::sync(move || {
            let _keep = probe;
            ran.set();
            Ok(())
          }))
        }
      },
      Some("child-from-other-fiber"),
    )
    .unwrap();
  drop(probe_other);

  let parent_slot: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let (parent_slot_cb, child_same_ran_cb) = (Arc::clone(&parent_slot), child_same_ran.clone());
  let child_other_slot = Arc::new(Mutex::new(Some(child_other)));
  let probe_same_slot = Arc::new(Mutex::new(Some(probe_same)));

  let fiber_a = mount(
    &root,
    sync_component("adopting-owner", move |ctx| {
      let probe = probe_same_slot.lock().unwrap().take().unwrap();
      let ran = child_same_ran_cb.clone();
      let child_same = ctx.fiber().effect(
        move || {
          Ok(EffectOutput::sync(move || {
            let _keep = probe;
            ran.set();
            Ok(())
          }))
        },
        Some("child-from-same-fiber"),
      )?;
      let child_other = child_other_slot.lock().unwrap().take().unwrap();
      let parent = ctx.fiber().effect(move || Ok(EffectOutput::Children(vec![child_same, child_other])), Some("parent-effect"))?;
      *parent_slot_cb.lock().unwrap() = Some(parent);
      Ok(())
    }),
  )
  .await;

  let parent = parent_slot.lock().unwrap().take().unwrap();
  parent.dispose().await.unwrap();
  drop(parent);

  assert!(child_same_ran.get() && child_other_ran.get());
  assert!(weak_same.upgrade().is_none(), "disposing parent early must detach adopted child from same fiber's disposables");
  assert!(weak_other.upgrade().is_none(), "disposing parent early must detach adopted child from previous owner fiber's disposables");

  fiber_a.dispose().await.unwrap();
  other_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn fired_once_listeners_detach_from_fiber_disposables_and_drop_payloads() {
  define_event!(OnceEvent, "test/once-detach", SyncMode, ());

  let root = Context::new();
  let (mut weak_probes, mut disposables) = (Vec::new(), Vec::new());

  for _ in 0..16 {
    let probe = Arc::new(DropProbe);
    weak_probes.push(Arc::downgrade(&probe));
    disposables.push(
      root
        .once::<OnceEvent, _>(
          move |_| {
            let _keep = &probe;
            Ok(())
          },
          EventOptions::default(),
        )
        .unwrap(),
    );
  }

  assert_eq!(root.listener_count(OnceEvent::NAME), 16);
  root.emit::<OnceEvent>(&()).unwrap();
  assert_eq!(root.listener_count(OnceEvent::NAME), 0);
  assert_eq!(weak_probes.iter().filter(|w| w.upgrade().is_some()).count(), 0, "fired once listeners must detach EffectEntry and drop captured payloads immediately");

  for d in disposables {
    d.dispose_sync().unwrap();
  }
}

#[tokio::test]
async fn disposed_contenders_drop_handles_and_prune_buckets_while_incumbent_stays_active() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);

  let incumbent = mount(&root, provide_named_component("IncumbentSvc", "contended_svc", 1u32)).await;

  let (mut weak_cfgs, mut weak_parent_probes): (Vec<Weak<PayloadConfig>>, Vec<Weak<DropProbe>>) = (Vec::new(), Vec::new());

  for i in 0..16u32 {
    let cfg = Arc::new(PayloadConfig { _bytes: vec![i as u8; 64 * 1024] });
    weak_cfgs.push(Arc::downgrade(&cfg));
    let probe = Arc::new(DropProbe);
    weak_parent_probes.push(Arc::downgrade(&probe));
    let scoped_parent = root.extend_with("parent_probe", Arc::clone(&probe));
    drop(probe);

    let comp = Component::with_config::<PayloadConfig, _>(move |ctx, _cfg| {
      ctx.provide_named("contended_svc", Arc::new(i + 10))?;
      Ok(EffectOutput::None)
    })
    .with_name(format!("ChurnContender-{i}"));

    let contender = scoped_parent.use_component_with(comp, cfg as Arc<dyn Any + Send + Sync>, FiberOptions::default()).unwrap();
    drop(scoped_parent);

    assert!(contender.await_active().await.is_err());
    assert_eq!(contender.state(), FiberState::Failed);

    contender.dispose().await.unwrap();
    assert_eq!(contender.state(), FiberState::Disposed);
    assert!(weak_cfgs.last().unwrap().upgrade().is_none(), "disposed contender config must drop immediately");

    drop(contender);
    assert!(weak_parent_probes.last().unwrap().upgrade().is_none(), "disposed contender FiberInner and parent context chain must drop once handle is dropped");
  }

  assert_eq!(incumbent.state(), FiberState::Active);
  assert_eq!(weak_cfgs.iter().filter(|w| w.upgrade().is_some()).count(), 0);
  assert_eq!(weak_parent_probes.iter().filter(|w| w.upgrade().is_some()).count(), 0);

  let backup = root.use_component(provide_named_component("LiveBackupSvc", "contended_svc", 99u32)).unwrap();
  assert!(backup.await_active().await.is_err());
  assert_eq!(backup.state(), FiberState::Failed);

  incumbent.dispose().await.unwrap();
  backup.await_active().await.unwrap();
  assert_eq!((backup.state(), *root.service_named::<u32>("contended_svc").unwrap()), (FiberState::Active, 99));
}

// ============================================================================
// Fiber readiness gating for service visibility
// ============================================================================

#[tokio::test]
async fn service_hidden_while_provider_loading_and_activates_dependents_on_ready() {
  let root = Context::new();
  let gate = Gate::new();
  let events = EventLog::new();
  let events_cb = events.clone();
  let _sub = root
    .on::<ServiceEvent, _>(
      move |p| {
        events_cb.push(p.name.clone());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let g = gate.clone();
  let provider = root
    .use_component(
      Component::new_async(move |ctx| {
        let g = g.clone();
        async move {
          ctx.provide(Arc::new(ReadyGateSvc(7)))?;
          ctx.provide_named("ready_gate_named", Arc::new(70u32))?;
          g.notify_entered();
          g.wait_release().await;
          Ok(EffectOutput::None)
        }
      })
      .with_name("AsyncLoadingProvider")
      .with_provide([ReadyGateSvc::NAME, "ready_gate_named"]),
    )
    .unwrap();

  gate.wait_entered().await;
  assert_eq!((provider.state(), provider.is_ready()), (FiberState::Loading, false));

  assert!(root.get_service::<ReadyGateSvc>().is_none());
  assert!(matches!(root.service::<ReadyGateSvc>(), Err(CoreError::NotProvided(_))));
  assert!(root.get_named::<u32>("ready_gate_named").is_none());
  assert!(matches!(root.service_named::<u32>("ready_gate_named"), Err(CoreError::NotProvided(_))));
  assert!(events.is_empty(), "provide during Loading must not emit ServiceEvent");

  let (dep_runs, observed) = (Counter::new(), Counter::new());
  let (dep_runs_cb, observed_cb) = (dep_runs.clone(), observed.clone());
  let dep = root
    .use_component(
      sync_component("WaitingDependent", move |ctx| {
        dep_runs_cb.inc();
        observed_cb.set(ctx.service::<ReadyGateSvc>()?.0 as usize);
        Ok(())
      })
      .with_inject([ReadyGateSvc::NAME]),
    )
    .unwrap();

  assert_eq!(dep.settle().await, FiberSnapshot::Pending { missing: vec![ReadyGateSvc::NAME.to_owned()] });
  assert_eq!(dep_runs.get(), 0);

  gate.release_one();
  provider.await_active().await.unwrap();
  assert!(provider.is_ready());
  dep.await_active().await.unwrap();

  assert_eq!((dep_runs.get(), observed.get()), (1, 7));
  assert_eq!((root.get_service::<ReadyGateSvc>().unwrap().0, root.service::<ReadyGateSvc>().unwrap().0, *root.get_named::<u32>("ready_gate_named").unwrap()), (7, 7, 70));
  let emitted = events.snapshot();
  assert!(emitted.contains(&ReadyGateSvc::NAME.to_owned()) && emitted.contains(&"ready_gate_named".to_owned()));
}

#[tokio::test]
async fn loading_provider_and_descendants_retain_self_access_and_set_during_apply() {
  let root = Context::new();
  let (events, _sub) = count_service_events(&root);
  let (gate, child_saw) = (Gate::new(), Counter::new());
  let (g, child_saw_cb) = (gate.clone(), child_saw.clone());

  let provider = root
    .use_component(
      Component::new_async(move |ctx| {
        let (g, child_saw) = (g.clone(), child_saw_cb.clone());
        async move {
          ctx.provide(Arc::new(ReadyGateSvc(1)))?;
          ctx.provide_named("self_named", Arc::new(10u32))?;

          assert_eq!((ctx.get_service::<ReadyGateSvc>().unwrap().0, ctx.service::<ReadyGateSvc>().unwrap().0), (1, 1));
          assert_eq!((*ctx.get_named::<u32>("self_named").unwrap(), *ctx.service_named::<u32>("self_named").unwrap()), (10, 10));

          ctx.set_service(Arc::new(ReadyGateSvc(2)))?;
          ctx.set_named("self_named", Arc::new(20u32))?;
          assert_eq!((ctx.get_service::<ReadyGateSvc>().unwrap().0, *ctx.get_named::<u32>("self_named").unwrap()), (2, 20));

          let derived = ctx.extend();
          assert_eq!((derived.get_service::<ReadyGateSvc>().unwrap().0, derived.service::<ReadyGateSvc>().unwrap().0), (2, 2));
          assert!(ctx.isolate::<ReadyGateSvc>(None).get_service::<ReadyGateSvc>().is_none());

          let child_saw_inner = child_saw.clone();
          let _child = mount(
            &ctx,
            sync_component("DescendantReader", move |cctx| {
              let t = cctx.get_service::<ReadyGateSvc>().expect("descendant must see loading ancestor provision").0;
              let s = cctx.service::<ReadyGateSvc>()?.0;
              let n = *cctx.get_named::<u32>("self_named").expect("descendant must see loading ancestor named provision");
              assert_eq!((t, s, n), (2, 2, 20));
              child_saw_inner.set((t + n) as usize);
              Ok(())
            }),
          )
          .await;

          g.notify_entered();
          g.wait_release().await;
          Ok(EffectOutput::None)
        }
      })
      .with_name("SelfAccessProvider"),
    )
    .unwrap();

  gate.wait_entered().await;
  assert_eq!(child_saw.get(), 22);
  assert!(root.get_service::<ReadyGateSvc>().is_none() && root.get_named::<u32>("self_named").is_none());
  assert_eq!(events.get(), 0, "provide and set during Loading must not emit ServiceEvent");

  gate.release_one();
  provider.await_active().await.unwrap();
  assert_eq!((root.service::<ReadyGateSvc>().unwrap().0, *root.service_named::<u32>("self_named").unwrap()), (2, 20));
  assert_eq!(events.get(), 2, "becoming Active should emit one ServiceEvent per live provision");
}

#[tokio::test]
async fn failed_or_incomplete_loading_provider_cleans_up_without_waking_dependents() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);
  let (events, _svc_sub) = count_service_events(&root);

  let (dep_runs, dep_val) = (Counter::new(), Counter::new());
  let (dep_runs_cb, dep_val_cb) = (dep_runs.clone(), dep_val.clone());
  let dep = root
    .use_component(
      sync_component("GuardedDependent", move |ctx| {
        dep_runs_cb.inc();
        dep_val_cb.set(ctx.service::<ReadyGateSvc>()?.0 as usize);
        Ok(())
      })
      .with_inject([ReadyGateSvc::NAME]),
    )
    .unwrap();
  assert_eq!(dep.settle().await, FiberSnapshot::Pending { missing: vec![ReadyGateSvc::NAME.to_owned()] });

  let incomplete =
    root.use_component(sync_component("IncompleteProvider", |ctx| ctx.provide(Arc::new(ReadyGateSvc(11))).map(|_| ())).with_provide([ReadyGateSvc::NAME, "missing_declared_svc"])).unwrap();
  assert!(incomplete.await_active().await.is_err());
  assert_eq!(incomplete.state(), FiberState::Failed);
  root.flush().await;
  assert_eq!((dep_runs.get(), events.get(), dep.state()), (0, 0, FiberState::Pending));

  let gate = Gate::new();
  let g = gate.clone();
  let failing = root
    .use_component(
      Component::new_async(move |ctx| {
        let g = g.clone();
        async move {
          ctx.provide(Arc::new(ReadyGateSvc(12)))?;
          g.notify_entered();
          g.wait_release().await;
          Err(CoreError::custom("startup boom"))
        }
      })
      .with_name("FailingAsyncProvider"),
    )
    .unwrap();

  gate.wait_entered().await;
  assert_eq!(failing.state(), FiberState::Loading);

  let contender = root.use_component(sync_component("ContendingBackupProvider", |ctx| ctx.provide(Arc::new(ReadyGateSvc(99))).map(|_| ()))).unwrap();
  assert!(matches!(contender.await_active().await.unwrap_err(), CoreError::AlreadyRegistered { .. }));
  assert_eq!((dep_runs.get(), events.get()), (0, 0));

  gate.release_one();
  assert!(failing.await_active().await.is_err());
  assert_eq!(failing.state(), FiberState::Failed);
  contender.await_active().await.unwrap();
  dep.await_active().await.unwrap();
  assert_eq!((dep_runs.get(), dep_val.get()), (1, 99));
}

#[tokio::test]
async fn updating_provider_keeps_service_visible_without_spurious_restarts() {
  let root = Context::new();
  let gate = Gate::new();
  let g = gate.clone();

  let provider = mount_with(
    &root,
    Component::with_config::<u32, _>(move |ctx, _cfg| {
      ctx.provide(Arc::new(ReadyGateSvc(55)))?;
      let g = g.clone();
      ctx.fiber().on_update(move |_new_cfg, _next| {
        let g = g.clone();
        Box::pin(async move {
          g.notify_entered();
          g.wait_release().await;
          Ok(())
        })
      })?;
      Ok(EffectOutput::None)
    })
    .with_name("InPlaceUpdatingProvider"),
    1u32,
    FiberOptions::default(),
  )
  .await;

  let dep_runs = Counter::new();
  let dep_runs_cb = dep_runs.clone();
  let dep = mount(
    &root,
    sync_component("SteadyDependent", move |ctx| {
      dep_runs_cb.inc();
      assert_eq!(ctx.service::<ReadyGateSvc>()?.0, 55);
      Ok(())
    })
    .with_inject([ReadyGateSvc::NAME]),
  )
  .await;
  assert_eq!(dep_runs.get(), 1);

  let (service_events, _sub) = count_service_events(&root);

  let update_fut = provider.update(Arc::new(2u32));
  tokio::pin!(update_fut);
  tokio::select! {
    res = &mut update_fut => panic!("update finished before release: {res:?}"),
    () = gate.wait_entered() => {}
  }

  assert_eq!((provider.state(), provider.is_ready()), (FiberState::Updating, true));
  assert_eq!((root.get_service::<ReadyGateSvc>().unwrap().0, root.service::<ReadyGateSvc>().unwrap().0), (55, 55));
  assert_eq!((dep.state(), dep_runs.get(), service_events.get()), (FiberState::Active, 1, 0));

  gate.release_one();
  update_fut.await.unwrap();
  root.flush().await;

  assert_eq!((provider.state(), provider.is_ready(), dep.state()), (FiberState::Active, true, FiberState::Active));
  assert_eq!(dep_runs.get(), 1, "Active <-> Updating transitions must not restart dependents");
  assert_eq!(service_events.get(), 0, "Active <-> Updating transitions must not emit spurious ServiceEvents");
}

#[tokio::test]
async fn sync_provider_disposal_dependent_fallback_recursive_children_and_alias_pruning() {
  #[derive(Clone)]
  struct SyncProvSvc(u32);
  impl Service for SyncProvSvc {
    const NAME: &'static str = "sync-prov-svc";
    type Metadata = ();
  }

  // 1. Provider with zero dependents disposes cleanly and removes service & provider buckets.
  let root = Context::new();
  let prov_fiber = mount(&root, provide_typed_component("ZeroDepProv", SyncProvSvc(10)).with_provide([SyncProvSvc::NAME])).await;
  assert_eq!(root.service::<SyncProvSvc>().unwrap().0, 10);
  prov_fiber.dispose().await.unwrap();
  assert_eq!(prov_fiber.state(), FiberState::Disposed);
  assert!(root.get_service::<SyncProvSvc>().is_none());
  assert_eq!(root.provider_bucket_count(), 0);

  // 2. Provider with an active slow dependent falls back to async disposal and waits for release.
  let gate = Gate::new();
  let prov_fiber2 = mount(&root, provide_typed_component("WithDepProv", SyncProvSvc(20)).with_provide([SyncProvSvc::NAME])).await;
  let dep_fiber = mount(&root, gated_dependent(SyncProvSvc::NAME, &gate)).await;
  assert_eq!(dep_fiber.state(), FiberState::Active);

  let dispose_fut = prov_fiber2.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    _ = &mut dispose_fut => panic!("provider with active dependent must wait for dependent teardown"),
    () = gate.wait_entered() => {}
  }
  assert_eq!(prov_fiber2.state(), FiberState::Unloading);
  gate.release_all();
  dispose_fut.await.unwrap();
  root.flush().await;
  assert_eq!(prov_fiber2.state(), FiberState::Disposed);
  assert!(root.get_service::<SyncProvSvc>().is_none());
  dep_fiber.dispose().await.unwrap();

  // 3. Recursive sync parent-child disposal preserves LIFO order and falls back when a child is async.
  let order = EventLog::<&'static str>::new();
  let ord_p = order.clone();
  let parent = mount(
    &root,
    Component::new(move |ctx| {
      let ord_c1 = ord_p.clone();
      let c1 = ctx.use_component(
        Component::new(move |_| {
          let ord = ord_c1.clone();
          Ok(EffectOutput::sync(move || {
            ord.push("child1");
            Ok(())
          }))
        })
        .with_name("SyncChild1"),
      )?;
      let ord_c2 = ord_p.clone();
      let c2 = ctx.use_component(
        Component::new(move |_| {
          let ord = ord_c2.clone();
          Ok(EffectOutput::sync(move || {
            ord.push("child2");
            Ok(())
          }))
        })
        .with_name("SyncChild2"),
      )?;
      let _ = (c1, c2);
      Ok(EffectOutput::None)
    })
    .with_name("SyncParent"),
  )
  .await;
  root.flush().await;
  parent.dispose().await.unwrap();
  assert_eq!(parent.state(), FiberState::Disposed);
  assert_eq!(order.take(), vec!["child2", "child1"]);

  // 4. Reverse alias pruning cleans up chains of replaced aliases without leaking unrelated components.
  let mut comp = noop_component("AliasChain0");
  let first = comp.clone();
  let alias_fiber = mount(&root, comp.clone()).await;
  for i in 1..=64usize {
    let next = noop_component(&format!("AliasChain{i}"));
    let updated = root.try_replace(&comp, next.clone()).unwrap();
    assert_eq!(updated.len(), 1);
    comp = next;
  }
  root.flush().await;
  assert!(root.has_component(&first));
  let unrelated = mount(&root, noop_component("Unrelated")).await;
  unrelated.dispose().await.unwrap();
  assert!(root.has_component(&first), "pruning unrelated component must not affect active aliases");
  alias_fiber.dispose().await.unwrap();
  assert!(!root.has_component(&first), "pruning target runtime must clear all reverse aliases");
  assert_eq!(root.component_count(), 0);
}
