use crate::common::{assert_fiber_error, noop_component};
use cordis_core::{AccessErrorKind, Component, Context, CoreError, CoreErrorKind, Disposable, EffectOutput, FiberErrorCode, FiberOptions, FiberState, Inject};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

fn count_timeout_errors(root: &Context) -> Arc<AtomicUsize> {
  let count = Arc::new(AtomicUsize::new(0));
  let c = Arc::clone(&count);
  root
    .components()
    .on_error(move |report| {
      if let CoreErrorKind::Fiber(fe) = report.error.kind()
        && fe.code == FiberErrorCode::Timeout
      {
        c.fetch_add(1, Ordering::SeqCst);
      }
      Ok(())
    })
    .unwrap();
  count
}

fn record_errors(root: &Context) -> Arc<Mutex<Vec<String>>> {
  let errors = Arc::new(Mutex::new(Vec::new()));
  let e = Arc::clone(&errors);
  root
    .components()
    .on_error(move |report| {
      e.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();
  errors
}

// ============================================================================
// Restart serialization, dispose deadlines, and mid-lifecycle disposal
// ============================================================================

#[tokio::test(start_paused = true)]
async fn overlapping_restart_update_and_replace_runtime_never_overlap_lifecycle() {
  let root = Context::new();
  let (in_flight, max_in_flight) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (applied_version, applied_cfg) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));

  let make_comp = |version: usize| {
    let (in_flight, max_in_flight, applied_version, applied_cfg) = (Arc::clone(&in_flight), Arc::clone(&max_in_flight), Arc::clone(&applied_version), Arc::clone(&applied_cfg));
    Component::with_config_async::<usize, _>(move |_ctx, cfg| {
      let (in_flight, max_in_flight, applied_version, applied_cfg) = (Arc::clone(&in_flight), Arc::clone(&max_in_flight), Arc::clone(&applied_version), Arc::clone(&applied_cfg));
      let cfg_val = *cfg;
      Box::pin(async move {
        let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        max_in_flight.fetch_max(cur, Ordering::SeqCst);
        tokio::task::yield_now().await;
        applied_version.store(version, Ordering::SeqCst);
        applied_cfg.store(cfg_val, Ordering::SeqCst);
        in_flight.fetch_sub(1, Ordering::SeqCst);

        let (in_flight_d, max_in_flight_d) = (Arc::clone(&in_flight), Arc::clone(&max_in_flight));
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            let cur = in_flight_d.fetch_add(1, Ordering::SeqCst) + 1;
            max_in_flight_d.fetch_max(cur, Ordering::SeqCst);
            tokio::task::yield_now().await;
            in_flight_d.fetch_sub(1, Ordering::SeqCst);
            Ok(())
          })
        }))
      })
    })
    .with_name(format!("HotReloadV{version}"))
  };

  let (comp_v1, comp_v2) = (make_comp(1), make_comp(2));
  let fiber = root.use_component_with(comp_v1.clone(), Arc::new(10usize), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();
  let gen_after_v1 = fiber.generation();
  assert_eq!(applied_version.load(Ordering::SeqCst), 1);
  assert_eq!(applied_cfg.load(Ordering::SeqCst), 10);

  fiber.restart().unwrap();
  let upd_fut = fiber.update(Arc::new(42usize));
  assert_eq!(root.components().replace(&comp_v1, comp_v2).len(), 1);
  fiber.restart().unwrap();

  let _ = upd_fut.await;
  fiber.await_active().await.unwrap();
  root.flush().await;

  assert_eq!(max_in_flight.load(Ordering::SeqCst), 1, "lifecycle apply/dispose tasks must never overlap");
  assert_eq!(fiber.state(), FiberState::Active);
  assert!(fiber.generation() > gen_after_v1);
  assert_eq!(applied_version.load(Ordering::SeqCst), 2);
  assert_eq!(applied_cfg.load(Ordering::SeqCst), 42);
}

#[tokio::test(start_paused = true)]
async fn dispose_during_active_restart_serializes_without_overlapping_cleanup() {
  let root = Context::new();
  let (active_cleanups, max_cleanups) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (entered_cleanup, release_cleanup) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (ac, mc, entered, release) = (Arc::clone(&active_cleanups), Arc::clone(&max_cleanups), Arc::clone(&entered_cleanup), Arc::clone(&release_cleanup));

  let comp = Component::new(move |_| {
    let (ac, mc, entered, release) = (Arc::clone(&ac), Arc::clone(&mc), Arc::clone(&entered), Arc::clone(&release));
    Ok(EffectOutput::async_disposer(move || {
      Box::pin(async move {
        let cur = ac.fetch_add(1, Ordering::SeqCst) + 1;
        mc.fetch_max(cur, Ordering::SeqCst);
        entered.notify_one();
        release.notified().await;
        ac.fetch_sub(1, Ordering::SeqCst);
        Ok(())
      })
    }))
  })
  .with_name("SlowCleanup");

  let fiber = root.use_component(comp).unwrap();
  fiber.await_active().await.unwrap();

  fiber.restart().unwrap();
  let settle_fut = fiber.settle();
  tokio::pin!(settle_fut);
  tokio::select! {
    _ = entered_cleanup.notified() => {}
    _ = &mut settle_fut => panic!("restart settled before cleanup ran"),
  }

  let dispose_fut = fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should wait for active lifecycle task"),
    _ = tokio::task::yield_now() => {}
  }

  release_cleanup.notify_waiters();
  dispose_fut.await.unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert_eq!(max_cleanups.load(Ordering::SeqCst), 1, "cleanup must never run concurrently during restart + dispose");
}

#[tokio::test(start_paused = true)]
async fn hung_fiber_task_times_out_within_dispose_timeout_on_restart_and_dispose() {
  let root = Context::new();
  let timeout_reports = count_timeout_errors(&root);

  let make_hung_task_comp = |name: &'static str| {
    Component::new(|ctx| {
      let hung = ctx.fiber().task(std::future::pending::<()>())?;
      tokio::spawn(hung);
      Ok(EffectOutput::None)
    })
    .with_name(name)
  };

  let opts = FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(40)) };

  let f1 = root.use_component_with(make_hung_task_comp("HungTaskRestart"), Arc::new(()), opts.clone()).unwrap();
  f1.await_active().await.unwrap();
  let start = Instant::now();
  f1.restart().unwrap();
  assert_eq!(f1.settle().await.state(), FiberState::Failed);
  assert!(start.elapsed() < Duration::from_millis(500), "restart hung for {:?}", start.elapsed());
  assert_fiber_error(&f1.await_active().await.unwrap_err(), FiberErrorCode::Timeout);
  assert!(timeout_reports.load(Ordering::SeqCst) >= 1);

  let before_dispose_reports = timeout_reports.load(Ordering::SeqCst);
  let f2 = root.use_component_with(make_hung_task_comp("HungTaskDispose"), Arc::new(()), opts).unwrap();
  f2.await_active().await.unwrap();
  let start2 = Instant::now();
  f2.dispose().await.unwrap();
  assert!(start2.elapsed() < Duration::from_millis(500), "dispose hung for {:?}", start2.elapsed());
  assert_eq!(f2.state(), FiberState::Disposed);
  assert!(timeout_reports.load(Ordering::SeqCst) > before_dispose_reports);
}

#[tokio::test(start_paused = true)]
async fn blocked_dependent_times_out_provider_disposal_detaches_upstream_and_wakes_contender() {
  let root = Context::new();
  let timeout_seen = count_timeout_errors(&root);

  let upstream_fiber = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("upstream", Arc::new("up"))?;
        Ok(EffectOutput::None)
      })
      .with_name("Upstream"),
    )
    .unwrap();
  upstream_fiber.await_active().await.unwrap();

  let mid_fiber = root
    .use_component_with(
      Component::new(|ctx| {
        ctx.provide_named("mid", Arc::new("primary"))?;
        Ok(EffectOutput::None)
      })
      .with_name("MidProvider")
      .with_inject(["upstream"]),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(40)) },
    )
    .unwrap();
  mid_fiber.await_active().await.unwrap();

  let contender_fiber = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("mid", Arc::new("backup"))?;
        Ok(EffectOutput::None)
      })
      .with_name("MidContender"),
    )
    .unwrap();
  match contender_fiber.await_active().await.unwrap_err().kind() {
    CoreErrorKind::Access(ae) => assert_eq!(ae.kind, AccessErrorKind::AlreadyRegistered),
    other => panic!("expected AlreadyRegistered, got {other:?}"),
  }
  assert_eq!(contender_fiber.state(), FiberState::Failed);

  let dep_fiber = root
    .use_component_with(
      Component::new(|_| {
        Ok(EffectOutput::async_disposer(|| {
          Box::pin(async {
            std::future::pending::<()>().await;
            Ok(())
          })
        }))
      })
      .with_name("BlockedDependent")
      .with_inject(["mid"]),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_secs(5)) },
    )
    .unwrap();
  dep_fiber.await_active().await.unwrap();

  let start = Instant::now();
  mid_fiber.dispose().await.unwrap();
  assert!(start.elapsed() < Duration::from_millis(500), "mid disposal hung for {:?}", start.elapsed());
  assert_eq!(mid_fiber.state(), FiberState::Disposed);
  assert!(timeout_seen.load(Ordering::SeqCst) >= 1);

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
  let (entered_first, release_first) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let completed = Arc::new(AtomicUsize::new(0));
  let (ef, rf, comp_done) = (Arc::clone(&entered_first), Arc::clone(&release_first), Arc::clone(&completed));

  let comp = Component::new(move |ctx| {
    for i in 0..4 {
      let (ef, rf, comp_done) = (Arc::clone(&ef), Arc::clone(&rf), Arc::clone(&comp_done));
      ctx.effect(
        move || {
          Ok(EffectOutput::async_disposer(move || {
            Box::pin(async move {
              if i == 3 {
                ef.notify_one();
                rf.notified().await;
                comp_done.fetch_add(1, Ordering::SeqCst);
              } else {
                std::future::pending::<()>().await;
              }
              Ok::<(), CoreError>(())
            })
          }))
        },
        Some("slow"),
      )?;
    }
    Ok(EffectOutput::None)
  })
  .with_name("MultiSlowDisposables");

  let fiber = root.use_component_with(comp, Arc::new(()), FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(60)) }).unwrap();
  fiber.await_active().await.unwrap();

  let start = Instant::now();
  let dispose_fut = fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    _ = entered_first.notified() => {}
    _ = &mut dispose_fut => panic!("dispose finished before first disposer ran"),
  }
  tokio::time::advance(Duration::from_millis(45)).await;
  release_first.notify_one();
  dispose_fut.await.unwrap();
  let elapsed = start.elapsed();

  assert_eq!(completed.load(Ordering::SeqCst), 1, "only the first disposer should complete before the shared deadline");
  assert!(elapsed >= Duration::from_millis(60) && elapsed < Duration::from_millis(150), "expected shared deadline (~60ms), took {elapsed:?}");
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert!(timeout_seen.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn restart_with_failing_disposer_reports_error_and_reaches_active() {
  let root = Context::new();
  let reported = record_errors(&root);
  let apply_count = Arc::new(AtomicUsize::new(0));
  let ac = Arc::clone(&apply_count);

  let comp = Component::new(move |ctx| {
    let run = ac.fetch_add(1, Ordering::SeqCst) + 1;
    ctx.effect(move || Ok(EffectOutput::sync(move || Err(CoreError::custom(format!("disposer-a-run-{run}"))))), Some("disposer-a"))?;
    ctx.effect(move || Ok(EffectOutput::async_disposer(move || Box::pin(async move { Err(CoreError::custom(format!("disposer-b-run-{run}"))) }))), Some("disposer-b"))?;
    Ok(EffectOutput::None)
  })
  .with_name("FailingDisposerRestart");

  let fiber = root.use_component(comp).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(apply_count.load(Ordering::SeqCst), 1);

  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
  assert_eq!(apply_count.load(Ordering::SeqCst), 2);

  let errors = reported.lock().unwrap();
  assert!(errors.iter().any(|e| e.contains("disposer-a-run-1")), "expected disposer-a error to be reported, got: {errors:?}");
  assert!(errors.iter().any(|e| e.contains("disposer-b-run-1")), "expected disposer-b error to be reported, got: {errors:?}");
}

#[tokio::test]
async fn dependency_reload_with_failing_disposer_reports_error_and_reaches_active() {
  let root = Context::new();
  let reported = record_errors(&root);

  let prov_v1 = Component::new(|ctx| {
    ctx.provide_named("dep_svc", Arc::new(1u32))?;
    Ok(EffectOutput::None)
  })
  .with_name("DepProvider");
  let prov_fiber = root.use_component(prov_v1.clone()).unwrap();
  prov_fiber.await_active().await.unwrap();

  let seen_dep = Arc::new(AtomicUsize::new(0));
  let seen_dep_cb = Arc::clone(&seen_dep);
  let consumer_fiber = root
    .use_component(
      Component::new(move |ctx| {
        let val = *ctx.service_named::<u32>("dep_svc")?;
        seen_dep_cb.store(val as usize, Ordering::SeqCst);
        Ok(EffectOutput::async_disposer(move || Box::pin(async move { Err(CoreError::custom(format!("consumer-dispose-v{val}"))) })))
      })
      .with_name("DepConsumer")
      .with_inject(["dep_svc"]),
    )
    .unwrap();
  consumer_fiber.await_active().await.unwrap();
  assert_eq!(seen_dep.load(Ordering::SeqCst), 1);

  let prov_v2 = Component::new(|ctx| {
    ctx.provide_named("dep_svc", Arc::new(2u32))?;
    Ok(EffectOutput::None)
  })
  .with_name("DepProvider");
  root.components().replace(&prov_v1, prov_v2);

  prov_fiber.await_active().await.unwrap();
  consumer_fiber.await_active().await.unwrap();
  assert_eq!(consumer_fiber.state(), FiberState::Active);
  assert_eq!(seen_dep.load(Ordering::SeqCst), 2);
  let errors = reported.lock().unwrap();
  assert!(errors.iter().any(|e| e.contains("consumer-dispose-v1")), "expected consumer dispose error to be reported, got: {errors:?}");
}

#[tokio::test(start_paused = true)]
async fn mixed_disposer_error_and_timeout_reports_error_and_fails_with_timeout() {
  let root = Context::new();
  let reported = record_errors(&root);

  let comp = Component::new(|ctx| {
    ctx.effect(
      || {
        Ok(EffectOutput::async_disposer(|| {
          Box::pin(async {
            std::future::pending::<()>().await;
            Ok(())
          })
        }))
      },
      Some("hung-disposer"),
    )?;
    ctx.effect(|| Ok(EffectOutput::sync(|| Err(CoreError::custom("early-non-timeout-dispose-err")))), Some("failing-disposer"))?;
    Ok(EffectOutput::None)
  })
  .with_name("MixedDisposeErrAndTimeout");

  let fiber = root.use_component_with(comp, Arc::new(()), FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(30)) }).unwrap();
  fiber.await_active().await.unwrap();

  fiber.restart().unwrap();
  assert_eq!(fiber.settle().await.state(), FiberState::Failed);
  assert_fiber_error(&fiber.await_active().await.unwrap_err(), FiberErrorCode::Timeout);

  let errors = reported.lock().unwrap();
  assert!(errors.iter().any(|e| e.contains("early-non-timeout-dispose-err")), "expected non-timeout disposer error to be reported, got: {errors:?}");
  assert!(errors.iter().any(|e| e.contains("dispose timed out")), "expected timeout error to be reported, got: {errors:?}");
}

#[tokio::test(start_paused = true)]
async fn self_disposing_fiber_during_async_apply_without_timeout_does_not_deadlock() {
  let root = Context::new();
  let errors = record_errors(&root);
  let disposer_ran = Arc::new(AtomicUsize::new(0));
  let disposer_ran_cb = Arc::clone(&disposer_ran);

  let comp = Component::with_config_async::<(), _>(move |ctx, _| {
    let disposer_ran = Arc::clone(&disposer_ran_cb);
    Box::pin(async move {
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            disposer_ran.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        Some("self-dispose-effect"),
      )?;
      tokio::task::yield_now().await;
      ctx.fiber().dispose().await?;
      Ok(EffectOutput::None)
    })
  })
  .with_name("SelfDisposeNoTimeout");

  let fiber = root.use_component_with(comp, Arc::new(()), FiberOptions { apply_timeout: None, dispose_timeout: None }).unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(2), fiber.settle()).await.expect("self-disposing fiber must not deadlock");
  assert_eq!(snap.state(), FiberState::Disposed);
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert_eq!(disposer_ran.load(Ordering::SeqCst), 1);
  assert!(errors.lock().unwrap().is_empty(), "unexpected errors: {:?}", errors.lock().unwrap());
}

#[tokio::test(start_paused = true)]
async fn self_disposing_fiber_during_async_apply_with_short_timeout_disposes_cleanly() {
  let root = Context::new();
  let errors = record_errors(&root);

  let comp = Component::with_config_async::<(), _>(|ctx, _| {
    Box::pin(async move {
      tokio::task::yield_now().await;
      ctx.fiber().dispose().await?;
      Ok(EffectOutput::None)
    })
  })
  .with_name("SelfDisposeShortTimeout");

  let fiber = root.use_component_with(comp, Arc::new(()), FiberOptions { apply_timeout: Some(Duration::from_millis(80)), dispose_timeout: Some(Duration::from_millis(200)) }).unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(2), fiber.settle()).await.expect("self-disposing fiber with short timeout must settle promptly");
  assert_eq!(snap.state(), FiberState::Disposed);
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert!(errors.lock().unwrap().is_empty(), "self-disposal must not emit apply timeout errors, got: {:?}", errors.lock().unwrap());
}

#[tokio::test(start_paused = true)]
async fn nested_child_disposal_during_parent_async_activation_preserves_lifo_stack() {
  let root = Context::new();

  let child_self_dispose = Component::with_config_async::<(), _>(|ctx, _| {
    Box::pin(async move {
      ctx.fiber().dispose().await?;
      Ok(EffectOutput::None)
    })
  })
  .with_name("NestedChildSelfDispose");

  let parent_keeps_running = Component::with_config_async::<(), _>(move |ctx, _| {
    let child_comp = child_self_dispose.clone();
    Box::pin(async move {
      let child = ctx.use_component(child_comp)?;
      assert_eq!(child.settle().await.state(), FiberState::Disposed);
      Ok(EffectOutput::None)
    })
  })
  .with_name("ParentWithSelfDisposingChild");

  let parent1 = root.use_component_with(parent_keeps_running, Arc::new(()), FiberOptions { apply_timeout: None, dispose_timeout: None }).unwrap();
  tokio::time::timeout(Duration::from_secs(2), parent1.await_active()).await.expect("parent with self-disposing child must not deadlock").unwrap();
  assert_eq!(parent1.state(), FiberState::Active);
  parent1.dispose().await.unwrap();

  let parent_disposed_by_child = Component::with_config_async::<(), _>(|ctx, _| {
    Box::pin(async move {
      let parent_fiber = ctx.fiber().clone();
      let child_comp = Component::with_config_async::<(), _>(move |_child_ctx, _| {
        let parent_fiber = parent_fiber.clone();
        Box::pin(async move {
          parent_fiber.dispose().await?;
          Ok(EffectOutput::None)
        })
      })
      .with_name("ChildDisposesParent");
      let child = ctx.use_component(child_comp)?;
      let _ = child.settle().await;
      Ok(EffectOutput::None)
    })
  })
  .with_name("ParentDisposedByChild");

  let parent2 = root.use_component_with(parent_disposed_by_child, Arc::new(()), FiberOptions { apply_timeout: None, dispose_timeout: None }).unwrap();
  let snap2 = tokio::time::timeout(Duration::from_secs(2), parent2.settle()).await.expect("parent disposed by child during apply must not deadlock");
  assert_eq!(snap2.state(), FiberState::Disposed);
  assert_eq!(parent2.state(), FiberState::Disposed);
}

#[tokio::test(start_paused = true)]
async fn external_concurrent_dispose_during_async_apply_still_awaits_settlement() {
  let root = Context::new();
  let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let apply_finished = Arc::new(AtomicBool::new(false));
  let (entered_cb, release_cb, finished_cb) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&apply_finished));

  let comp = Component::with_config_async::<(), _>(move |_ctx, _| {
    let (entered, release, finished) = (Arc::clone(&entered_cb), Arc::clone(&release_cb), Arc::clone(&finished_cb));
    Box::pin(async move {
      entered.notify_one();
      release.notified().await;
      finished.store(true, Ordering::SeqCst);
      Ok(EffectOutput::None)
    })
  })
  .with_name("ExternalDisposeDuringApply");

  let fiber = root.use_component_with(comp, Arc::new(()), FiberOptions { apply_timeout: None, dispose_timeout: None }).unwrap();

  let settle_fut = fiber.settle();
  tokio::pin!(settle_fut);
  tokio::select! {
    _ = entered.notified() => {}
    _ = &mut settle_fut => panic!("fiber settled before entering apply"),
  }

  let dispose_fut = fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    res = &mut dispose_fut => panic!("external dispose returned before apply finished: {res:?}"),
    _ = tokio::task::yield_now() => {}
  }
  assert!(!apply_finished.load(Ordering::SeqCst));

  release.notify_one();
  tokio::time::timeout(Duration::from_secs(2), dispose_fut).await.expect("external dispose must complete after apply finishes").unwrap();
  assert!(apply_finished.load(Ordering::SeqCst));
  assert_eq!(fiber.state(), FiberState::Disposed);
}

#[tokio::test(start_paused = true)]
async fn dependency_reeval_during_async_apply_never_wedges_in_loading() {
  let root = Context::new();
  let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let apply_count = Arc::new(AtomicUsize::new(0));
  let (entered_cb, release_cb, apply_cb) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&apply_count));

  let comp = Component::with_config_async::<(), _>(move |_ctx, _| {
    let (entered, release, count) = (Arc::clone(&entered_cb), Arc::clone(&release_cb), Arc::clone(&apply_cb));
    Box::pin(async move {
      if count.fetch_add(1, Ordering::SeqCst) + 1 == 1 {
        entered.notify_one();
        release.notified().await;
      }
      Ok(EffectOutput::None)
    })
  })
  .with_name("ReevalDuringApply")
  .with_inject(Inject::empty().optional_name("opt_svc"));

  let fiber = root.use_component(comp).unwrap();
  entered.notified().await;
  assert_eq!(fiber.state(), FiberState::Loading);

  let _opt_disp = root.provide_named("opt_svc", Arc::new(1u32)).unwrap();
  release.notify_one();

  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
  assert_eq!(apply_count.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn rejected_update_hook_keeps_previous_config_and_returns_error() {
  let root = Context::new();
  let fiber = root
    .use_component_with(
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
      Arc::new(10u32),
      FiberOptions::default(),
    )
    .unwrap();
  fiber.await_active().await.unwrap();

  let err = fiber.update(Arc::new(0u32)).await.expect_err("rejected hook must return error");
  assert!(err.to_string().contains("invalid zero config"), "unexpected error: {err}");
  assert_eq!(*fiber.config().downcast_ref::<u32>().unwrap(), 10, "rejected update must not overwrite config");
  assert_eq!(fiber.state(), FiberState::Active);

  fiber.update(Arc::new(25u32)).await.unwrap();
  assert_eq!(*fiber.config().downcast_ref::<u32>().unwrap(), 25);
  assert_eq!(fiber.state(), FiberState::Active);
}

#[tokio::test(start_paused = true)]
async fn losing_required_dependency_during_update_hook_transitions_to_pending() {
  let root = Context::new();
  let dep_disp = root.provide_named("req_dep", Arc::new(1u32)).unwrap();
  let (hook_entered, hook_release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (he, hr) = (Arc::clone(&hook_entered), Arc::clone(&hook_release));

  let fiber = root
    .use_component_with(
      Component::with_config::<u32, _>(move |ctx, _| {
        let (he, hr) = (Arc::clone(&he), Arc::clone(&hr));
        ctx.fiber().on_update(move |_cfg, _next| {
          let (he, hr) = (Arc::clone(&he), Arc::clone(&hr));
          Box::pin(async move {
            he.notify_one();
            hr.notified().await;
            Ok(())
          })
        })?;
        Ok(EffectOutput::None)
      })
      .with_name("UpdateLosesDep")
      .with_inject(["req_dep"]),
      Arc::new(1u32),
      FiberOptions::default(),
    )
    .unwrap();
  fiber.await_active().await.unwrap();

  let upd_fut = fiber.update(Arc::new(2u32));
  tokio::pin!(upd_fut);
  tokio::select! {
    _ = hook_entered.notified() => {}
    res = &mut upd_fut => panic!("update finished before hook entered: {res:?}"),
  }
  assert_eq!(fiber.state(), FiberState::Updating);

  let disp_task = tokio::spawn(async move { dep_disp.dispose().await.unwrap() });
  tokio::task::yield_now().await;

  hook_release.notify_one();
  upd_fut.await.unwrap();
  disp_task.await.unwrap();

  assert_eq!(fiber.state(), FiberState::Pending, "fiber must transition to Pending rather than forcing Active after losing required dep");
  assert_eq!(*fiber.config().downcast_ref::<u32>().unwrap(), 2);
}

#[tokio::test]
async fn stale_context_effect_with_async_disposer_schedules_async_cleanup() {
  let root = Context::new();
  let fiber = root.use_component(noop_component("StaleEffectFiber")).unwrap();
  fiber.await_active().await.unwrap();
  let stale_ctx = fiber.ctx();

  let async_disposer_ran = Arc::new(AtomicBool::new(false));
  let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
  let (proceed_tx, proceed_rx) = std::sync::mpsc::channel::<()>();

  let ran_cb = Arc::clone(&async_disposer_ran);
  let effect_handle = tokio::task::spawn_blocking(move || {
    stale_ctx.effect(
      move || {
        entered_tx.send(()).unwrap();
        proceed_rx.recv().unwrap();
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            ran_cb.store(true, Ordering::SeqCst);
            Ok(())
          })
        }))
      },
      Some("stale-async-effect"),
    )
  });

  tokio::task::spawn_blocking(move || entered_rx.recv().unwrap()).await.unwrap();
  fiber.dispose().await.unwrap();
  proceed_tx.send(()).unwrap();

  let err = effect_handle.await.unwrap().expect_err("stale context must reject effect");
  assert_fiber_error(&err, FiberErrorCode::StaleContext);

  root.flush().await;
  assert!(async_disposer_ran.load(Ordering::SeqCst), "async disposer from stale-context effect must execute on scheduler flush");
}

#[tokio::test]
async fn failed_use_component_with_rolls_back_runtime_fiber() {
  let root = Context::new();
  let child_comp = noop_component("ChildRollbackTarget");

  for _ in 0..32 {
    let owner = root.use_component(noop_component("RacingOwner")).unwrap();
    owner.await_active().await.unwrap();
    let owner_ctx = owner.ctx();

    let comp_clone = child_comp.clone();
    let mount_task = tokio::task::spawn_blocking(move || owner_ctx.use_component(comp_clone));
    let dispose_task = tokio::spawn({
      let owner = owner.clone();
      async move { owner.dispose().await.unwrap() }
    });

    let mount_res = mount_task.await.unwrap();
    dispose_task.await.unwrap();
    if let Ok(child) = mount_res {
      let _ = child.settle().await;
    }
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
  let cleaned_up = Arc::new(AtomicBool::new(false));
  let (started_c, abort_seen_c, allow_finish_c, cleaned_c) = (Arc::clone(&started), Arc::clone(&abort_seen), Arc::clone(&allow_finish), Arc::clone(&cleaned_up));

  let fiber = root
    .use_component(
      Component::new(move |ctx| {
        let sig = ctx.fiber().signal();
        let (started_c, abort_seen_c, allow_finish_c, cleaned_c) = (Arc::clone(&started_c), Arc::clone(&abort_seen_c), Arc::clone(&allow_finish_c), Arc::clone(&cleaned_c));
        ctx.spawn(Box::pin(async move {
          started_c.notify_one();
          sig.aborted().await;
          abort_seen_c.notify_one();
          allow_finish_c.notified().await;
          cleaned_c.store(true, Ordering::SeqCst);
        }));
        Ok(EffectOutput::None)
      })
      .with_name("GracefulSpawnedTask"),
    )
    .unwrap();

  fiber.await_active().await.unwrap();
  started.notified().await;
  let disposed_ctx = fiber.ctx();

  let dispose_fut = fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    _ = abort_seen.notified() => {}
    _ = &mut dispose_fut => panic!("fiber.dispose() must wait for spawned task cleanup before returning"),
  }
  assert!(!cleaned_up.load(Ordering::SeqCst));
  allow_finish.notify_one();
  dispose_fut.await.unwrap();
  assert!(cleaned_up.load(Ordering::SeqCst), "fiber.dispose().await must drain child ctx.spawn tasks before returning");

  let late_ran = Arc::new(AtomicBool::new(false));
  let late_c = Arc::clone(&late_ran);
  disposed_ctx.spawn(Box::pin(async move {
    late_c.store(true, Ordering::SeqCst);
  }));
  root.flush().await;
  assert!(!late_ran.load(Ordering::SeqCst), "ctx.spawn on a disposed child fiber must not run");
}

#[tokio::test(start_paused = true)]
async fn child_context_spawn_hung_task_bounded_by_dispose_timeout_and_force_cancelled() {
  let root = Context::new();
  let timeout_reports = count_timeout_errors(&root);
  let dropped = Arc::new(AtomicBool::new(false));
  let dropped_c = Arc::clone(&dropped);

  let fiber = root
    .use_component_with(
      Component::new(move |ctx| {
        let dropped_c = Arc::clone(&dropped_c);
        ctx.spawn(Box::pin(async move {
          struct DropFlag(Arc<AtomicBool>);
          impl Drop for DropFlag {
            fn drop(&mut self) {
              self.0.store(true, Ordering::SeqCst);
            }
          }
          let _flag = DropFlag(dropped_c);
          std::future::pending::<()>().await;
        }));
        Ok(EffectOutput::None)
      })
      .with_name("HungSpawnedTask"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(40)) },
    )
    .unwrap();
  fiber.await_active().await.unwrap();

  let start = Instant::now();
  fiber.dispose().await.unwrap();
  assert!(start.elapsed() < Duration::from_millis(500), "dispose hung for {:?}", start.elapsed());
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert!(timeout_reports.load(Ordering::SeqCst) >= 1, "timed-out spawned task must report Timeout");

  root.flush().await;
  assert!(dropped.load(Ordering::SeqCst), "timed-out child ctx.spawn future must be force-cancelled");
}

#[tokio::test(start_paused = true)]
async fn disposing_fiber_mid_apply_immediately_aborts_active_signal() {
  let root = Context::new();
  let errors = record_errors(&root);
  let entered = Arc::new(Notify::new());
  let aborted_observed = Arc::new(AtomicBool::new(false));
  let (entered_cb, aborted_cb) = (Arc::clone(&entered), Arc::clone(&aborted_observed));

  let comp = Component::with_config_async::<(), _>(move |ctx, _| {
    let (entered, aborted_observed) = (Arc::clone(&entered_cb), Arc::clone(&aborted_cb));
    Box::pin(async move {
      let sig = ctx.fiber().signal();
      assert!(!sig.is_aborted(), "ctx.fiber().signal() must start non-aborted during apply");
      entered.notify_one();
      sig.aborted().await;
      aborted_observed.store(true, Ordering::SeqCst);
      Ok(EffectOutput::None)
    })
  })
  .with_name("MidApplyAbortSignal");

  let fiber = root.use_component_with(comp, Arc::new(()), FiberOptions { apply_timeout: None, dispose_timeout: None }).unwrap();
  entered.notified().await;
  assert!(!aborted_observed.load(Ordering::SeqCst));

  let active_signal = fiber.signal();
  assert!(!active_signal.is_aborted());

  tokio::time::timeout(Duration::from_secs(1), fiber.dispose()).await.expect("disposing fiber mid-apply must immediately abort ctx.signal()").unwrap();

  assert!(active_signal.is_aborted(), "signal obtained before disposal must be aborted");
  assert!(aborted_observed.load(Ordering::SeqCst), "mid-apply task awaiting ctx.signal() must observe abort");
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert!(errors.lock().unwrap().is_empty(), "unexpected errors: {:?}", errors.lock().unwrap());
}

// ============================================================================
// Tokio fiber driver, deep effect trees, high fanout, and mount races
// ============================================================================

#[tokio::test]
async fn background_fiber_activates_on_dependency_registration_without_caller_polling() {
  let root = Context::new();
  let activated = Arc::new(Notify::new());
  let activated_cb = Arc::clone(&activated);

  let comp = Component::new(move |ctx| {
    assert_eq!(*ctx.service_named::<u32>("bg_dep")?, 77);
    activated_cb.notify_one();
    Ok(EffectOutput::None)
  })
  .with_name("BgConsumer")
  .with_inject(["bg_dep"]);

  let fiber = root.use_component(comp).unwrap();
  let _prov = root.provide_named("bg_dep", Arc::new(77u32)).unwrap();

  tokio::time::timeout(Duration::from_secs(2), activated.notified()).await.expect("background fiber must transition Pending -> Active without caller polling");
  assert_eq!(fiber.settle().await.state(), FiberState::Active);
  assert_eq!(fiber.state(), FiberState::Active);
}

#[tokio::test]
async fn deep_effect_tree_disposes_iteratively_in_lifo_order_without_stack_overflow() {
  let root = Context::new();
  let count = Arc::new(AtomicUsize::new(0));
  let leaf_count = Arc::clone(&count);
  let mut current: Disposable = root
    .effect(
      move || {
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            leaf_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
          })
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
  assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn high_fanout_dependencies_and_provisions_activate_and_validate_cleanly() {
  let root = Context::new();
  let (dep_count, prov_count) = (128usize, 128usize);
  let dep_names: Vec<String> = (0..dep_count).map(|i| format!("fanout_dep_{i}")).collect();
  let prov_names: Vec<String> = (0..prov_count).map(|i| format!("fanout_prov_{i}")).collect();

  let prov_names_cb = prov_names.clone();
  let comp = Component::new(move |ctx| {
    for name in &prov_names_cb {
      ctx.provide_named(name.clone(), Arc::new(1u8))?;
    }
    Ok(EffectOutput::None)
  })
  .with_name("HighFanout")
  .with_inject(Inject::from_names(dep_names.clone()))
  .with_provide(prov_names.clone());

  let fiber = root.use_component(comp).unwrap();
  assert_eq!(fiber.settle().await.state(), FiberState::Pending);

  let mut guards = Vec::with_capacity(dep_count);
  for name in &dep_names[..dep_count - 1] {
    guards.push(root.provide_named(name.clone(), Arc::new(1u8)).unwrap());
  }
  assert_eq!(fiber.state(), FiberState::Pending);

  guards.push(root.provide_named(dep_names[dep_count - 1].clone(), Arc::new(1u8)).unwrap());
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

    let task_done = Arc::new(AtomicUsize::new(0));
    let task_done_cb = Arc::clone(&task_done);
    let comp = Component::new(move |ctx| {
      let _ = ctx.service_named::<u32>(&svc_name)?;
      let done = Arc::clone(&task_done_cb);
      let fut = ctx.fiber().task(async move {
        tokio::task::yield_now().await;
        done.fetch_add(1, Ordering::SeqCst);
      })?;
      tokio::spawn(fut);
      Ok(EffectOutput::None)
    })
    .with_name("NotifyWaitersConsumer")
    .with_inject(vec![format!("notify_svc_{iter}")]);

    let fiber = root.use_component(comp).unwrap();
    tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("RuntimeTracker::flush must not hang");
    assert_eq!(fiber.state(), FiberState::Active);

    tokio::time::timeout(Duration::from_secs(2), prov.dispose()).await.expect("ServiceImpl::wait_until_released must not hang").unwrap();
    assert_eq!(task_done.load(Ordering::SeqCst), 1);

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

    let (root_mount, barrier_mount, h_mount) = (root.clone(), Arc::clone(&barrier), handle.clone());
    let deps_mount = vec![dep_a.clone(), dep_b.clone(), dep_c.clone()];
    let mount_thread = std::thread::spawn(move || {
      let _guard = h_mount.enter();
      barrier_mount.wait();
      (0..8usize)
        .map(|idx| {
          let comp = noop_component(&format!("RaceMount_{iter}_{idx}")).with_inject(Inject::from_names(deps_mount.clone()));
          root_mount.use_component(comp).unwrap()
        })
        .collect::<Vec<_>>()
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
    let fiber = root.use_component(comp_v1.clone()).unwrap();
    fiber.await_active().await.unwrap();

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
  use cordis_core::{EventOptions, Service, ServiceChangePayload, ServiceEvent};

  struct RestartedTypedService(u32);
  impl Service for RestartedTypedService {
    const NAME: &'static str = "restarted_typed";
    type Metadata = ();
  }

  let root = Context::new();
  let apply_count = Arc::new(AtomicUsize::new(0));
  let stale_ctx_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));

  let (ac, sc) = (Arc::clone(&apply_count), Arc::clone(&stale_ctx_slot));
  let comp = Component::new(move |ctx| {
    let n = ac.fetch_add(1, Ordering::SeqCst) as u32 + 1;
    if n == 1 {
      *sc.lock().unwrap() = Some(ctx.clone());
    }
    ctx.provide(Arc::new(RestartedTypedService(n)))?;
    ctx.provide_named("restarted_named", Arc::new(n))?;
    Ok(EffectOutput::None)
  })
  .with_name("RestartedServiceOwner")
  .with_provide(["restarted_typed", "restarted_named"]);

  let fiber = root.use_component(comp).unwrap();
  fiber.await_active().await.unwrap();
  let stale_ctx = stale_ctx_slot.lock().unwrap().clone().expect("first apply must capture context");
  assert_eq!(root.services().get::<RestartedTypedService>().unwrap().0, 1);
  assert_eq!(*root.service_named::<u32>("restarted_named").unwrap(), 1);

  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert!(fiber.generation() > stale_ctx.generation());
  assert_eq!(root.services().get::<RestartedTypedService>().unwrap().0, 2);
  assert_eq!(*root.service_named::<u32>("restarted_named").unwrap(), 2);

  let events = Arc::new(Mutex::new(Vec::<ServiceChangePayload>::new()));
  let events_c = Arc::clone(&events);
  let _sub = root
    .on::<ServiceEvent, _>(
      move |payload| {
        events_c.lock().unwrap().push(payload.clone());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let typed_err = stale_ctx.services().set(Arc::new(RestartedTypedService(999))).expect_err("stale context set() must fail");
  assert_eq!(typed_err.kind, AccessErrorKind::InactiveContext);
  assert_eq!(root.services().get::<RestartedTypedService>().unwrap().0, 2, "restarted typed service must remain intact");
  assert!(events.lock().unwrap().is_empty(), "stale context set() must not emit service_change");

  let named_err = stale_ctx.services().set_named("restarted_named", Arc::new(999u32)).expect_err("stale context set_named() must fail");
  match named_err.kind() {
    CoreErrorKind::Access(ae) => assert_eq!(ae.kind, AccessErrorKind::InactiveContext),
    other => panic!("expected InactiveContext, got {other:?}"),
  }
  assert_eq!(*root.service_named::<u32>("restarted_named").unwrap(), 2, "restarted named service must remain intact");
  assert!(events.lock().unwrap().is_empty(), "stale context set_named() must not emit service_change");

  // Absent service must also return InactiveContext and never fall through to provide_inner.
  let absent_err = stale_ctx.services().set_named("stale_never_provided", Arc::new(999u32)).expect_err("stale context set_named() on absent service must fail");
  match absent_err.kind() {
    CoreErrorKind::Access(ae) => assert_eq!(ae.kind, AccessErrorKind::InactiveContext),
    other => panic!("expected InactiveContext, got {other:?}"),
  }
  assert!(root.service_named::<u32>("stale_never_provided").is_err(), "stale context set_named() must not fall through to provide_inner");
  assert!(events.lock().unwrap().is_empty(), "stale context set_named() on absent service must not emit service_change");

  // Root context remains exempt from generation checks across root restarts.
  root.services().set_named("root_restarted_svc", Arc::new(10u32)).unwrap();
  root.fiber().dispose().await.unwrap();
  root.services().set_named("root_restarted_svc", Arc::new(20u32)).unwrap();
  assert_eq!(*root.service_named::<u32>("root_restarted_svc").unwrap(), 20);
}
