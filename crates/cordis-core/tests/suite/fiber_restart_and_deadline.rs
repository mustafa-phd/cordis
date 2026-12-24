use crate::common::{Counter, EventLog, Flag, Gate, async_disposer, dispose_timeout_opts, mount, mount_with, no_timeouts, noop_component, provide_named_component, record_errors, sync_component};
use crate::define_service;
use cordis_core::{Component, Context, CoreError, Disposable, EffectOutput, EventOptions, FiberOptions, FiberState, Inject, ServiceChangePayload, ServiceEvent};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

fn count_timeout_errors(root: &Context) -> Counter {
  let count = Counter::new();
  let c = count.clone();
  root
    .components()
    .on_error(move |report| {
      if matches!(report.error, CoreError::Timeout { .. }) {
        c.inc();
      }
      Ok(())
    })
    .unwrap();
  count
}

// ============================================================================
// Restart serialization, dispose deadlines, and mid-lifecycle disposal
// ============================================================================

#[tokio::test(start_paused = true)]
async fn overlapping_restart_update_and_replace_runtime_never_overlap_lifecycle() {
  let root = Context::new();
  let (in_flight, max_in_flight, applied_version, applied_cfg) = (Counter::new(), Counter::new(), Counter::new(), Counter::new());

  let make_comp = |version: usize| {
    let (in_flight, max_in_flight, applied_version, applied_cfg) = (in_flight.clone(), max_in_flight.clone(), applied_version.clone(), applied_cfg.clone());
    Component::with_config_async::<usize, _>(move |_ctx, cfg| {
      let (in_flight, max_in_flight, applied_version, applied_cfg) = (in_flight.clone(), max_in_flight.clone(), applied_version.clone(), applied_cfg.clone());
      let cfg_val = *cfg;
      Box::pin(async move {
        let cur = in_flight.inc();
        max_in_flight.max(cur);
        tokio::task::yield_now().await;
        applied_version.set(version);
        applied_cfg.set(cfg_val);
        in_flight.dec();

        let (in_flight_d, max_in_flight_d) = (in_flight.clone(), max_in_flight.clone());
        Ok(async_disposer(move || async move {
          let cur = in_flight_d.inc();
          max_in_flight_d.max(cur);
          tokio::task::yield_now().await;
          in_flight_d.dec();
          Ok(())
        }))
      })
    })
    .with_name(format!("HotReloadV{version}"))
  };

  let (comp_v1, comp_v2) = (make_comp(1), make_comp(2));
  let fiber = mount_with(&root, comp_v1.clone(), 10usize, FiberOptions::default()).await;
  let gen_after_v1 = fiber.generation();
  assert_eq!((applied_version.get(), applied_cfg.get()), (1, 10));

  fiber.restart().unwrap();
  let upd_fut = fiber.update(Arc::new(42usize));
  assert_eq!(root.components().replace(&comp_v1, comp_v2).len(), 1);
  fiber.restart().unwrap();

  let _ = upd_fut.await;
  fiber.await_active().await.unwrap();
  root.flush().await;

  assert_eq!(max_in_flight.get(), 1, "lifecycle apply/dispose tasks must never overlap");
  assert_eq!(fiber.state(), FiberState::Active);
  assert!(fiber.generation() > gen_after_v1);
  assert_eq!((applied_version.get(), applied_cfg.get()), (2, 42));
}

#[tokio::test(start_paused = true)]
async fn dispose_during_active_restart_serializes_without_overlapping_cleanup() {
  let root = Context::new();
  let (active_cleanups, max_cleanups) = (Counter::new(), Counter::new());
  let gate = Gate::new();
  let (ac, mc, g) = (active_cleanups.clone(), max_cleanups.clone(), gate.clone());

  let comp = Component::new(move |_| {
    let (ac, mc, g) = (ac.clone(), mc.clone(), g.clone());
    Ok(async_disposer(move || async move {
      let cur = ac.inc();
      mc.max(cur);
      g.notify_entered();
      g.wait_release().await;
      ac.dec();
      Ok(())
    }))
  })
  .with_name("SlowCleanup");

  let fiber = mount(&root, comp).await;

  fiber.restart().unwrap();
  let settle_fut = fiber.settle();
  tokio::pin!(settle_fut);
  tokio::select! {
    _ = gate.wait_entered() => {}
    _ = &mut settle_fut => panic!("restart settled before cleanup ran"),
  }

  let dispose_fut = fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should wait for active lifecycle task"),
    _ = tokio::task::yield_now() => {}
  }

  gate.release_all();
  dispose_fut.await.unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert_eq!(max_cleanups.get(), 1, "cleanup must never run concurrently during restart + dispose");
}

#[tokio::test(start_paused = true)]
async fn hung_fiber_task_times_out_within_dispose_timeout_on_restart_and_dispose() {
  let root = Context::new();
  let timeout_reports = count_timeout_errors(&root);

  let make_hung_task_comp = |name: &'static str| {
    sync_component(name, |ctx| {
      tokio::spawn(ctx.fiber().task(std::future::pending::<()>())?);
      Ok(())
    })
  };

  let opts = dispose_timeout_opts(40);

  let f1 = mount_with(&root, make_hung_task_comp("HungTaskRestart"), (), opts.clone()).await;
  let start = Instant::now();
  f1.restart().unwrap();
  assert_eq!(f1.settle().await.state(), FiberState::Failed);
  assert!(start.elapsed() < Duration::from_millis(500), "restart hung for {:?}", start.elapsed());
  assert!(matches!(f1.await_active().await.unwrap_err(), CoreError::Timeout { .. }));
  assert!(timeout_reports.get() >= 1);

  let before_dispose_reports = timeout_reports.get();
  let f2 = mount_with(&root, make_hung_task_comp("HungTaskDispose"), (), opts).await;
  let start2 = Instant::now();
  f2.dispose().await.unwrap();
  assert!(start2.elapsed() < Duration::from_millis(500), "dispose hung for {:?}", start2.elapsed());
  assert_eq!(f2.state(), FiberState::Disposed);
  assert!(timeout_reports.get() > before_dispose_reports);
}

#[tokio::test(start_paused = true)]
async fn blocked_dependent_times_out_provider_disposal_detaches_upstream_and_wakes_contender() {
  let root = Context::new();
  let timeout_seen = count_timeout_errors(&root);

  let upstream_fiber = mount(&root, provide_named_component("Upstream", "upstream", "up")).await;
  let mid_fiber = mount_with(&root, provide_named_component("MidProvider", "mid", "primary").with_inject(["upstream"]), (), dispose_timeout_opts(40)).await;

  let contender_fiber = root.use_component(provide_named_component("MidContender", "mid", "backup")).unwrap();
  assert!(matches!(contender_fiber.await_active().await.unwrap_err(), CoreError::AlreadyRegistered { .. }));
  assert_eq!(contender_fiber.state(), FiberState::Failed);

  let _dep_fiber = mount_with(
    &root,
    Component::new(|_| {
      Ok(async_disposer(|| async {
        std::future::pending::<()>().await;
        Ok(())
      }))
    })
    .with_name("BlockedDependent")
    .with_inject(["mid"]),
    (),
    dispose_timeout_opts(5_000),
  )
  .await;

  let start = Instant::now();
  mid_fiber.dispose().await.unwrap();
  assert!(start.elapsed() < Duration::from_millis(500), "mid disposal hung for {:?}", start.elapsed());
  assert_eq!(mid_fiber.state(), FiberState::Disposed);
  assert!(timeout_seen.get() >= 1);

  contender_fiber.await_active().await.unwrap();
  assert_eq!(contender_fiber.state(), FiberState::Active);
  assert_eq!(*root.service_named::<&'static str>("mid").unwrap(), "backup");

  let up_start = Instant::now();
  upstream_fiber.dispose().await.unwrap();
  assert!(up_start.elapsed() < Duration::from_millis(200), "upstream disposal was still blocked by detached mid_fiber");
  assert_eq!(upstream_fiber.state(), FiberState::Disposed);
}

#[tokio::test(start_paused = true)]
async fn shared_dispose_deadline_bounds_multiple_slow_disposables() {
  let root = Context::new();
  let timeout_seen = count_timeout_errors(&root);
  let gate = Gate::new();
  let completed = Counter::new();
  let (g, comp_done) = (gate.clone(), completed.clone());

  let comp = sync_component("MultiSlowDisposables", move |ctx| {
    for i in 0..4 {
      let (g, comp_done) = (g.clone(), comp_done.clone());
      ctx.effect(
        move || {
          Ok(async_disposer(move || async move {
            if i == 3 {
              g.notify_entered();
              g.wait_release().await;
              comp_done.inc();
            } else {
              std::future::pending::<()>().await;
            }
            Ok(())
          }))
        },
        Some("slow"),
      )?;
    }
    Ok(())
  });

  let fiber = mount_with(&root, comp, (), dispose_timeout_opts(60)).await;

  let start = Instant::now();
  let dispose_fut = fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    _ = gate.wait_entered() => {}
    _ = &mut dispose_fut => panic!("dispose finished before first disposer ran"),
  }
  tokio::time::advance(Duration::from_millis(45)).await;
  gate.release_one();
  dispose_fut.await.unwrap();
  let elapsed = start.elapsed();

  assert_eq!(completed.get(), 1, "only the first disposer should complete before the shared deadline");
  assert!(elapsed >= Duration::from_millis(60) && elapsed < Duration::from_millis(150), "expected shared deadline (~60ms), took {elapsed:?}");
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert!(timeout_seen.get() >= 1);
}

#[tokio::test]
async fn restart_with_failing_disposer_reports_error_and_reaches_active() {
  let root = Context::new();
  let reported = record_errors(&root);
  let apply_count = Counter::new();
  let ac = apply_count.clone();

  let comp = sync_component("FailingDisposerRestart", move |ctx| {
    let run = ac.inc();
    ctx.effect(move || Ok(EffectOutput::sync(move || Err(CoreError::custom(format!("disposer-a-run-{run}"))))), Some("disposer-a"))?;
    ctx.effect(move || Ok(async_disposer(move || async move { Err(CoreError::custom(format!("disposer-b-run-{run}"))) })), Some("disposer-b"))?;
    Ok(())
  });

  let fiber = mount(&root, comp).await;
  assert_eq!(apply_count.get(), 1);

  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!((fiber.state(), apply_count.get()), (FiberState::Active, 2));

  let errors = reported.snapshot();
  assert!(errors.iter().any(|e| e.contains("disposer-a-run-1")), "expected disposer-a error to be reported, got: {errors:?}");
  assert!(errors.iter().any(|e| e.contains("disposer-b-run-1")), "expected disposer-b error to be reported, got: {errors:?}");
}

#[tokio::test]
async fn dependency_reload_with_failing_disposer_reports_error_and_reaches_active() {
  let root = Context::new();
  let reported = record_errors(&root);

  let prov_v1 = provide_named_component("DepProvider", "dep_svc", 1u32);
  let prov_fiber = mount(&root, prov_v1.clone()).await;

  let seen_dep = Counter::new();
  let seen_dep_cb = seen_dep.clone();
  let consumer_fiber = mount(
    &root,
    Component::new(move |ctx| {
      let val = *ctx.service_named::<u32>("dep_svc")?;
      seen_dep_cb.set(val as usize);
      Ok(async_disposer(move || async move { Err(CoreError::custom(format!("consumer-dispose-v{val}"))) }))
    })
    .with_name("DepConsumer")
    .with_inject(["dep_svc"]),
  )
  .await;
  assert_eq!(seen_dep.get(), 1);

  root.components().replace(&prov_v1, provide_named_component("DepProvider", "dep_svc", 2u32));
  prov_fiber.await_active().await.unwrap();
  consumer_fiber.await_active().await.unwrap();
  assert_eq!((consumer_fiber.state(), seen_dep.get()), (FiberState::Active, 2));
  let errors = reported.snapshot();
  assert!(errors.iter().any(|e| e.contains("consumer-dispose-v1")), "expected consumer dispose error to be reported, got: {errors:?}");
}

#[tokio::test(start_paused = true)]
async fn mixed_disposer_error_and_timeout_reports_error_and_fails_with_timeout() {
  let root = Context::new();
  let reported = record_errors(&root);

  let comp = sync_component("MixedDisposeErrAndTimeout", |ctx| {
    ctx.effect(
      || {
        Ok(async_disposer(|| async {
          std::future::pending::<()>().await;
          Ok(())
        }))
      },
      Some("hung-disposer"),
    )?;
    ctx.effect(|| Ok(EffectOutput::sync(|| Err(CoreError::custom("early-non-timeout-dispose-err")))), Some("failing-disposer"))?;
    Ok(())
  });

  let fiber = mount_with(&root, comp, (), dispose_timeout_opts(30)).await;
  fiber.restart().unwrap();
  assert_eq!(fiber.settle().await.state(), FiberState::Failed);
  assert!(matches!(fiber.await_active().await.unwrap_err(), CoreError::Timeout { .. }));

  let errors = reported.snapshot();
  assert!(errors.iter().any(|e| e.contains("early-non-timeout-dispose-err")), "expected non-timeout disposer error to be reported, got: {errors:?}");
  assert!(errors.iter().any(|e| e.contains("dispose timed out")), "expected timeout error to be reported, got: {errors:?}");
}

#[tokio::test(start_paused = true)]
async fn self_disposing_fiber_during_async_apply_without_timeout_does_not_deadlock() {
  let root = Context::new();
  let errors = record_errors(&root);
  let disposer_ran = Counter::new();
  let dr = disposer_ran.clone();

  let comp = Component::new_async(move |ctx| {
    let dr = dr.clone();
    async move {
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            dr.inc();
            Ok(())
          }))
        },
        Some("self-dispose-effect"),
      )?;
      tokio::task::yield_now().await;
      ctx.fiber().dispose().await?;
      Ok(EffectOutput::None)
    }
  })
  .with_name("SelfDisposeNoTimeout");

  let fiber = root.use_component_with(comp, Arc::new(()), no_timeouts()).unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(2), fiber.settle()).await.expect("self-disposing fiber must not deadlock");
  assert_eq!((snap.state(), fiber.state(), disposer_ran.get()), (FiberState::Disposed, FiberState::Disposed, 1));
  assert!(errors.is_empty(), "unexpected errors: {:?}", errors.snapshot());
}

#[tokio::test(start_paused = true)]
async fn self_disposing_fiber_during_async_apply_with_short_timeout_disposes_cleanly() {
  let root = Context::new();
  let errors = record_errors(&root);

  let comp = Component::new_async(|ctx| async move {
    tokio::task::yield_now().await;
    ctx.fiber().dispose().await?;
    Ok(EffectOutput::None)
  })
  .with_name("SelfDisposeShortTimeout");

  let fiber = root.use_component_with(comp, Arc::new(()), FiberOptions { apply_timeout: Some(Duration::from_millis(80)), dispose_timeout: Some(Duration::from_millis(200)) }).unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(2), fiber.settle()).await.expect("self-disposing fiber with short timeout must settle promptly");
  assert_eq!((snap.state(), fiber.state()), (FiberState::Disposed, FiberState::Disposed));
  assert!(errors.is_empty(), "self-disposal must not emit apply timeout errors, got: {:?}", errors.snapshot());
}

#[tokio::test(start_paused = true)]
async fn nested_child_disposal_during_parent_async_activation_preserves_lifo_stack() {
  let root = Context::new();

  let child_self_dispose = Component::new_async(|ctx| async move {
    ctx.fiber().dispose().await?;
    Ok(EffectOutput::None)
  })
  .with_name("NestedChildSelfDispose");

  let parent_keeps_running = Component::new_async(move |ctx| {
    let child_comp = child_self_dispose.clone();
    async move {
      let child = ctx.use_component(child_comp)?;
      assert_eq!(child.settle().await.state(), FiberState::Disposed);
      Ok(EffectOutput::None)
    }
  })
  .with_name("ParentWithSelfDisposingChild");

  let parent1 = root.use_component_with(parent_keeps_running, Arc::new(()), no_timeouts()).unwrap();
  tokio::time::timeout(Duration::from_secs(2), parent1.await_active()).await.expect("parent with self-disposing child must not deadlock").unwrap();
  assert_eq!(parent1.state(), FiberState::Active);
  parent1.dispose().await.unwrap();

  let parent_disposed_by_child = Component::new_async(|ctx| async move {
    let parent_fiber = ctx.fiber().clone();
    let child_comp = Component::new_async(move |_child_ctx| {
      let parent_fiber = parent_fiber.clone();
      async move {
        parent_fiber.dispose().await?;
        Ok(EffectOutput::None)
      }
    })
    .with_name("ChildDisposesParent");
    let _ = ctx.use_component(child_comp)?.settle().await;
    Ok(EffectOutput::None)
  })
  .with_name("ParentDisposedByChild");

  let parent2 = root.use_component_with(parent_disposed_by_child, Arc::new(()), no_timeouts()).unwrap();
  let snap2 = tokio::time::timeout(Duration::from_secs(2), parent2.settle()).await.expect("parent disposed by child during apply must not deadlock");
  assert_eq!((snap2.state(), parent2.state()), (FiberState::Disposed, FiberState::Disposed));
}

#[tokio::test(start_paused = true)]
async fn external_concurrent_dispose_during_async_apply_still_awaits_settlement() {
  let root = Context::new();
  let gate = Gate::new();
  let apply_finished = Flag::new();
  let (g, finished_cb) = (gate.clone(), apply_finished.clone());

  let comp = Component::new_async(move |_ctx| {
    let (g, finished) = (g.clone(), finished_cb.clone());
    async move {
      g.notify_entered();
      g.wait_release().await;
      finished.set();
      Ok(EffectOutput::None)
    }
  })
  .with_name("ExternalDisposeDuringApply");

  let fiber = root.use_component_with(comp, Arc::new(()), no_timeouts()).unwrap();

  let settle_fut = fiber.settle();
  tokio::pin!(settle_fut);
  tokio::select! {
    _ = gate.wait_entered() => {}
    _ = &mut settle_fut => panic!("fiber settled before entering apply"),
  }

  let dispose_fut = fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    res = &mut dispose_fut => panic!("external dispose returned before apply finished: {res:?}"),
    _ = tokio::task::yield_now() => {}
  }
  assert!(!apply_finished.get());

  gate.release_one();
  tokio::time::timeout(Duration::from_secs(2), dispose_fut).await.expect("external dispose must complete after apply finishes").unwrap();
  assert!(apply_finished.get());
  assert_eq!(fiber.state(), FiberState::Disposed);
}

#[tokio::test(start_paused = true)]
async fn dependency_reeval_during_async_apply_never_wedges_in_loading() {
  let root = Context::new();
  let gate = Gate::new();
  let apply_count = Counter::new();
  let (g, count_cb) = (gate.clone(), apply_count.clone());

  let comp = Component::new_async(move |_ctx| {
    let (g, count) = (g.clone(), count_cb.clone());
    async move {
      if count.inc() == 1 {
        g.notify_entered();
        g.wait_release().await;
      }
      Ok(EffectOutput::None)
    }
  })
  .with_name("ReevalDuringApply")
  .with_inject(Inject::empty().optional_name("opt_svc"));

  let fiber = root.use_component(comp).unwrap();
  gate.wait_entered().await;
  assert_eq!(fiber.state(), FiberState::Loading);

  let _opt_disp = root.provide_named("opt_svc", Arc::new(1u32)).unwrap();
  gate.release_one();

  fiber.await_active().await.unwrap();
  assert_eq!((fiber.state(), apply_count.get()), (FiberState::Active, 2));
}

#[tokio::test(start_paused = true)]
async fn rejected_update_hook_keeps_previous_config_and_returns_error() {
  let root = Context::new();
  let fiber = mount_with(
    &root,
    Component::with_config::<u32, _>(|ctx, _| {
      ctx.fiber().on_update(|cfg, _next| {
        Box::pin(async move {
          if cfg.downcast_ref::<u32>().copied().unwrap_or_default() == 0 {
            return Err(CoreError::custom("invalid zero config"));
          }
          Ok(())
        })
      })?;
      Ok(EffectOutput::None)
    })
    .with_name("ValidatingConfig"),
    10u32,
    FiberOptions::default(),
  )
  .await;

  let err = fiber.update(Arc::new(0u32)).await.expect_err("rejected hook must return error");
  assert!(err.to_string().contains("invalid zero config"), "unexpected error: {err}");
  assert_eq!((*fiber.config().downcast_ref::<u32>().unwrap(), fiber.state()), (10, FiberState::Active));

  fiber.update(Arc::new(25u32)).await.unwrap();
  assert_eq!((*fiber.config().downcast_ref::<u32>().unwrap(), fiber.state()), (25, FiberState::Active));
}

#[tokio::test(start_paused = true)]
async fn losing_required_dependency_during_update_hook_transitions_to_pending() {
  let root = Context::new();
  let dep_disp = root.provide_named("req_dep", Arc::new(1u32)).unwrap();
  let gate = Gate::new();
  let g = gate.clone();

  let fiber = mount_with(
    &root,
    Component::with_config::<u32, _>(move |ctx, _| {
      let g = g.clone();
      ctx.fiber().on_update(move |_cfg, _next| {
        let g = g.clone();
        Box::pin(async move {
          g.notify_entered();
          g.wait_release().await;
          Ok(())
        })
      })?;
      Ok(EffectOutput::None)
    })
    .with_name("UpdateLosesDep")
    .with_inject(["req_dep"]),
    1u32,
    FiberOptions::default(),
  )
  .await;

  let upd_fut = fiber.update(Arc::new(2u32));
  tokio::pin!(upd_fut);
  tokio::select! {
    _ = gate.wait_entered() => {}
    res = &mut upd_fut => panic!("update finished before hook entered: {res:?}"),
  }
  assert_eq!(fiber.state(), FiberState::Updating);

  let disp_task = tokio::spawn(async move { dep_disp.dispose().await.unwrap() });
  tokio::task::yield_now().await;

  gate.release_one();
  upd_fut.await.unwrap();
  disp_task.await.unwrap();

  assert_eq!(fiber.state(), FiberState::Pending, "fiber must transition to Pending rather than forcing Active after losing required dep");
  assert_eq!(*fiber.config().downcast_ref::<u32>().unwrap(), 2);
}

#[tokio::test]
async fn stale_context_effect_with_async_disposer_schedules_async_cleanup() {
  let root = Context::new();
  let fiber = mount(&root, noop_component("StaleEffectFiber")).await;
  let stale_ctx = fiber.ctx();

  let async_disposer_ran = Flag::new();
  let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
  let (proceed_tx, proceed_rx) = std::sync::mpsc::channel::<()>();

  let ran_cb = async_disposer_ran.clone();
  let effect_handle = tokio::task::spawn_blocking(move || {
    stale_ctx.effect(
      move || {
        entered_tx.send(()).unwrap();
        proceed_rx.recv().unwrap();
        Ok(async_disposer(move || async move {
          ran_cb.set();
          Ok(())
        }))
      },
      Some("stale-async-effect"),
    )
  });

  tokio::task::spawn_blocking(move || entered_rx.recv().unwrap()).await.unwrap();
  fiber.dispose().await.unwrap();
  proceed_tx.send(()).unwrap();

  assert!(matches!(effect_handle.await.unwrap().expect_err("stale context must reject effect"), CoreError::StaleContext { .. }));

  root.flush().await;
  assert!(async_disposer_ran.get(), "async disposer from stale-context effect must execute on scheduler flush");
}

#[tokio::test]
async fn failed_use_component_with_rolls_back_runtime_fiber() {
  let root = Context::new();
  let child_comp = noop_component("ChildRollbackTarget");

  for _ in 0..32 {
    let owner = mount(&root, noop_component("RacingOwner")).await;
    let owner_ctx = owner.ctx();
    let comp_clone = child_comp.clone();

    let mount_task = tokio::task::spawn_blocking(move || owner_ctx.use_component(comp_clone));
    let dispose_task = tokio::spawn({
      let owner = owner.clone();
      async move { owner.dispose().await.unwrap() }
    });

    if let Ok(child) = mount_task.await.unwrap() {
      let _ = child.settle().await;
    }
    dispose_task.await.unwrap();
    root.flush().await;

    if let Some(rt) = root.components().get(&child_comp) {
      assert!(rt.fibers().is_empty(), "failed or disposed use_component_with must leave zero orphaned fibers in ComponentRuntime");
    }
  }
}

#[tokio::test(start_paused = true)]
async fn child_context_spawn_drains_cleanly_before_dispose_returns() {
  let root = Context::new();
  let (started, abort_seen, allow_finish) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()));
  let cleaned_up = Flag::new();
  let (started_c, abort_seen_c, allow_finish_c, cleaned_c) = (Arc::clone(&started), Arc::clone(&abort_seen), Arc::clone(&allow_finish), cleaned_up.clone());

  let fiber = mount(
    &root,
    sync_component("GracefulSpawnedTask", move |ctx| {
      let sig = ctx.fiber().signal();
      let (started_c, abort_seen_c, allow_finish_c, cleaned_c) = (Arc::clone(&started_c), Arc::clone(&abort_seen_c), Arc::clone(&allow_finish_c), cleaned_c.clone());
      ctx.spawn(Box::pin(async move {
        started_c.notify_one();
        sig.aborted().await;
        abort_seen_c.notify_one();
        allow_finish_c.notified().await;
        cleaned_c.set();
      }));
      Ok(())
    }),
  )
  .await;

  started.notified().await;
  let disposed_ctx = fiber.ctx();

  let dispose_fut = fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    _ = abort_seen.notified() => {}
    _ = &mut dispose_fut => panic!("fiber.dispose() must wait for spawned task cleanup before returning"),
  }
  assert!(!cleaned_up.get());
  allow_finish.notify_one();
  dispose_fut.await.unwrap();
  assert!(cleaned_up.get(), "fiber.dispose().await must drain child ctx.spawn tasks before returning");

  let late_ran = Flag::new();
  let late_c = late_ran.clone();
  disposed_ctx.spawn(Box::pin(async move {
    late_c.set();
  }));
  root.flush().await;
  assert!(!late_ran.get(), "ctx.spawn on a disposed child fiber must not run");
}

#[tokio::test(start_paused = true)]
async fn child_context_spawn_hung_task_bounded_by_dispose_timeout_and_force_cancelled() {
  let root = Context::new();
  let timeout_reports = count_timeout_errors(&root);
  let dropped = Flag::new();
  let dropped_c = dropped.clone();

  let fiber = mount_with(
    &root,
    sync_component("HungSpawnedTask", move |ctx| {
      let dropped_c = dropped_c.clone();
      ctx.spawn(Box::pin(async move {
        struct DropFlag(Flag);
        impl Drop for DropFlag {
          fn drop(&mut self) {
            self.0.set();
          }
        }
        let _flag = DropFlag(dropped_c);
        std::future::pending::<()>().await;
      }));
      Ok(())
    }),
    (),
    dispose_timeout_opts(40),
  )
  .await;

  let start = Instant::now();
  fiber.dispose().await.unwrap();
  assert!(start.elapsed() < Duration::from_millis(500), "dispose hung for {:?}", start.elapsed());
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert!(timeout_reports.get() >= 1, "timed-out spawned task must report Timeout");

  root.flush().await;
  assert!(dropped.get(), "timed-out child ctx.spawn future must be force-cancelled");
}

#[tokio::test(start_paused = true)]
async fn disposing_fiber_mid_apply_immediately_aborts_active_signal() {
  let root = Context::new();
  let errors = record_errors(&root);
  let entered = Arc::new(Notify::new());
  let aborted_observed = Flag::new();
  let (entered_cb, aborted_cb) = (Arc::clone(&entered), aborted_observed.clone());

  let comp = Component::new_async(move |ctx| {
    let (entered, aborted_observed) = (Arc::clone(&entered_cb), aborted_cb.clone());
    async move {
      let sig = ctx.fiber().signal();
      assert!(!sig.is_aborted(), "ctx.fiber().signal() must start non-aborted during apply");
      entered.notify_one();
      sig.aborted().await;
      aborted_observed.set();
      Ok(EffectOutput::None)
    }
  })
  .with_name("MidApplyAbortSignal");

  let fiber = root.use_component_with(comp, Arc::new(()), no_timeouts()).unwrap();
  entered.notified().await;
  assert!(!aborted_observed.get());

  let active_signal = fiber.signal();
  assert!(!active_signal.is_aborted());

  tokio::time::timeout(Duration::from_secs(1), fiber.dispose()).await.expect("disposing fiber mid-apply must immediately abort ctx.signal()").unwrap();

  assert!(active_signal.is_aborted(), "signal obtained before disposal must be aborted");
  assert!(aborted_observed.get(), "mid-apply task awaiting ctx.signal() must observe abort");
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert!(errors.is_empty(), "unexpected errors: {:?}", errors.snapshot());
}

// ============================================================================
// Tokio fiber driver, deep effect trees, high fanout, and mount races
// ============================================================================

#[tokio::test]
async fn background_fiber_activates_on_dependency_registration_without_caller_polling() {
  let root = Context::new();
  let activated = Arc::new(Notify::new());
  let activated_cb = Arc::clone(&activated);

  let comp = sync_component("BgConsumer", move |ctx| {
    assert_eq!(*ctx.service_named::<u32>("bg_dep")?, 77);
    activated_cb.notify_one();
    Ok(())
  })
  .with_inject(["bg_dep"]);

  let fiber = root.use_component(comp).unwrap();
  let _prov = root.provide_named("bg_dep", Arc::new(77u32)).unwrap();

  tokio::time::timeout(Duration::from_secs(2), activated.notified()).await.expect("background fiber must transition Pending -> Active without caller polling");
  assert_eq!((fiber.settle().await.state(), fiber.state()), (FiberState::Active, FiberState::Active));
}

#[tokio::test]
async fn deep_effect_tree_disposes_iteratively_in_lifo_order_without_stack_overflow() {
  let root = Context::new();
  let count = Counter::new();
  let leaf_count = count.clone();
  let mut current: Disposable = root
    .effect(
      move || {
        Ok(async_disposer(move || async move {
          leaf_count.inc();
          Ok(())
        }))
      },
      Some("leaf"),
    )
    .unwrap();

  for _ in 0..5_000usize {
    let child = current;
    current = root.effect(move || Ok(EffectOutput::children(vec![child])), Some("node")).unwrap();
  }

  current.dispose().await.unwrap();
  assert_eq!(count.get(), 1);
}

#[tokio::test]
async fn high_fanout_dependencies_and_provisions_activate_and_validate_cleanly() {
  let root = Context::new();
  let dep_names: Vec<String> = (0..128usize).map(|i| format!("fanout_dep_{i}")).collect();
  let prov_names: Vec<String> = (0..128usize).map(|i| format!("fanout_prov_{i}")).collect();

  let prov_names_cb = prov_names.clone();
  let comp = sync_component("HighFanout", move |ctx| {
    for name in &prov_names_cb {
      ctx.provide_named(name.clone(), Arc::new(1u8))?;
    }
    Ok(())
  })
  .with_inject(Inject::from_names(dep_names.clone()))
  .with_provide(prov_names.clone());

  let fiber = root.use_component(comp).unwrap();
  assert_eq!(fiber.settle().await.state(), FiberState::Pending);

  let mut guards: Vec<_> = dep_names[..127].iter().map(|name| root.provide_named(name.clone(), Arc::new(1u8)).unwrap()).collect();
  assert_eq!(fiber.state(), FiberState::Pending);

  guards.push(root.provide_named(dep_names[127].clone(), Arc::new(1u8)).unwrap());
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);

  for name in &prov_names {
    assert_eq!(*root.service_named::<u8>(name).unwrap(), 1);
  }

  guards.pop().unwrap().dispose().await.unwrap();
  assert_eq!(fiber.settle().await.state(), FiberState::Pending);
}

#[tokio::test]
async fn notify_waiters_loops_drain_tasks_flush_and_release_dependents_without_hanging() {
  let root = Context::new();

  for iter in 0..32u32 {
    let svc_name = format!("notify_svc_{iter}");
    let prov = root.provide_named(svc_name.clone(), Arc::new(iter)).unwrap();

    let task_done = Counter::new();
    let done = task_done.clone();
    let svc_for_cb = svc_name.clone();
    let comp = sync_component("NotifyWaitersConsumer", move |ctx| {
      let _ = ctx.service_named::<u32>(&svc_for_cb)?;
      let done = done.clone();
      tokio::spawn(ctx.fiber().task(async move {
        tokio::task::yield_now().await;
        done.inc();
      })?);
      Ok(())
    })
    .with_inject(vec![svc_name]);

    let fiber = root.use_component(comp).unwrap();
    tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("RuntimeTracker::flush must not hang");
    assert_eq!(fiber.state(), FiberState::Active);

    tokio::time::timeout(Duration::from_secs(2), prov.dispose()).await.expect("ServiceImpl::wait_until_released must not hang").unwrap();
    assert_eq!(task_done.get(), 1);

    tokio::time::timeout(Duration::from_secs(2), fiber.dispose()).await.expect("fiber.dispose() must not hang").unwrap();
    tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("post-dispose RuntimeTracker::flush must not hang");
  }
}

#[tokio::test]
async fn concurrent_fiber_mount_and_service_registration_never_hangs_await_active() {
  let handle = tokio::runtime::Handle::current();
  for iter in 0..64u32 {
    let root = Context::new();
    let (dep_a, dep_b, dep_c) = (format!("race_dep_a_{iter}"), format!("race_dep_b_{iter}"), format!("race_dep_c_{iter}"));
    let barrier = Arc::new(std::sync::Barrier::new(2));

    let (root_mount, barrier_mount, h_mount, deps_mount) = (root.clone(), Arc::clone(&barrier), handle.clone(), vec![dep_a.clone(), dep_b.clone(), dep_c.clone()]);
    let mount_thread = std::thread::spawn(move || {
      let _guard = h_mount.enter();
      barrier_mount.wait();
      (0..8usize).map(|idx| root_mount.use_component(noop_component(&format!("RaceMount_{iter}_{idx}")).with_inject(Inject::from_names(deps_mount.clone()))).unwrap()).collect::<Vec<_>>()
    });

    let (root_prov, barrier_prov, h_prov) = (root.clone(), Arc::clone(&barrier), handle.clone());
    let prov_thread = std::thread::spawn(move || {
      let _guard = h_prov.enter();
      barrier_prov.wait();
      (root_prov.provide_named(dep_a, Arc::new(1u32)).unwrap(), root_prov.provide_named(dep_b, Arc::new(2u32)).unwrap(), root_prov.provide_named(dep_c, Arc::new(3u32)).unwrap())
    });

    let fibers = mount_thread.join().unwrap();
    let _guards = prov_thread.join().unwrap();
    for fiber in &fibers {
      tokio::time::timeout(Duration::from_secs(2), fiber.await_active()).await.expect("fiber.await_active() must not hang on concurrent mount + service registration").unwrap();
      assert_eq!(fiber.state(), FiberState::Active);
    }
  }
}

#[tokio::test]
async fn concurrent_replace_runtime_and_service_registration_never_strands_fiber() {
  let handle = tokio::runtime::Handle::current();
  for iter in 0..48u32 {
    let root = Context::new();
    let (new_dep_a, new_dep_b) = (format!("rep_dep_a_{iter}"), format!("rep_dep_b_{iter}"));

    let comp_v1 = noop_component(&format!("RepTarget_{iter}"));
    let fiber = mount(&root, comp_v1.clone()).await;

    let barrier = Arc::new(std::sync::Barrier::new(2));
    let (root_rep, barrier_rep, h_rep) = (root.clone(), Arc::clone(&barrier), handle.clone());
    let comp_v2 = noop_component(&format!("RepTarget_{iter}_v2")).with_inject(Inject::from_names(vec![new_dep_a.clone(), new_dep_b.clone()]));
    let rep_thread = std::thread::spawn(move || {
      let _guard = h_rep.enter();
      barrier_rep.wait();
      root_rep.components().replace(&comp_v1, comp_v2);
    });

    let (root_prov, barrier_prov, h_prov) = (root.clone(), Arc::clone(&barrier), handle.clone());
    let prov_thread = std::thread::spawn(move || {
      let _guard = h_prov.enter();
      barrier_prov.wait();
      (root_prov.provide_named(new_dep_a, Arc::new(10u32)).unwrap(), root_prov.provide_named(new_dep_b, Arc::new(20u32)).unwrap())
    });

    rep_thread.join().unwrap();
    let _guards = prov_thread.join().unwrap();

    tokio::time::timeout(Duration::from_secs(2), fiber.await_active()).await.expect("fiber.await_active() must not hang on concurrent replace_runtime + service registration").unwrap();
    assert_eq!(fiber.state(), FiberState::Active);
  }
}

#[tokio::test]
async fn stale_context_set_and_set_named_after_restart_return_inactive_context() {
  define_service!(RestartedTypedService(u32), "restarted_typed");

  let root = Context::new();
  let apply_count = Counter::new();
  let stale_ctx_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));

  let (ac, sc) = (apply_count.clone(), Arc::clone(&stale_ctx_slot));
  let comp = sync_component("RestartedServiceOwner", move |ctx| {
    let n = ac.inc() as u32;
    if n == 1 {
      *sc.lock().unwrap() = Some(ctx.clone());
    }
    ctx.provide(Arc::new(RestartedTypedService(n)))?;
    ctx.provide_named("restarted_named", Arc::new(n))?;
    Ok(())
  })
  .with_provide(["restarted_typed", "restarted_named"]);

  let fiber = mount(&root, comp).await;
  let stale_ctx = stale_ctx_slot.lock().unwrap().clone().expect("first apply must capture context");
  assert_eq!((root.services().get::<RestartedTypedService>().unwrap().0, *root.service_named::<u32>("restarted_named").unwrap()), (1, 1));

  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert!(fiber.generation() > stale_ctx.generation());
  assert_eq!((root.services().get::<RestartedTypedService>().unwrap().0, *root.service_named::<u32>("restarted_named").unwrap()), (2, 2));

  let events = EventLog::<ServiceChangePayload>::new();
  let events_c = events.clone();
  let _sub = root
    .on::<ServiceEvent, _>(
      move |payload| {
        events_c.push(payload.clone());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  assert!(matches!(stale_ctx.services().set(Arc::new(RestartedTypedService(999))).expect_err("stale context set() must fail"), CoreError::InactiveContext(_)));
  assert_eq!(root.services().get::<RestartedTypedService>().unwrap().0, 2, "restarted typed service must remain intact");
  assert!(events.is_empty(), "stale context set() must not emit service_change");

  assert!(matches!(stale_ctx.services().set_named("restarted_named", Arc::new(999u32)).expect_err("stale context set_named() must fail"), CoreError::InactiveContext(_)));
  assert_eq!(*root.service_named::<u32>("restarted_named").unwrap(), 2, "restarted named service must remain intact");
  assert!(events.is_empty(), "stale context set_named() must not emit service_change");

  assert!(matches!(stale_ctx.services().set_named("stale_never_provided", Arc::new(999u32)).expect_err("stale context set_named() on absent service must fail"), CoreError::InactiveContext(_)));
  assert!(root.service_named::<u32>("stale_never_provided").is_err(), "stale context set_named() must not fall through to provide_inner");
  assert!(events.is_empty(), "stale context set_named() on absent service must not emit service_change");

  root.services().set_named("root_restarted_svc", Arc::new(10u32)).unwrap();
  root.fiber().dispose().await.unwrap();
  root.services().set_named("root_restarted_svc", Arc::new(20u32)).unwrap();
  assert_eq!(*root.service_named::<u32>("root_restarted_svc").unwrap(), 20);
}
