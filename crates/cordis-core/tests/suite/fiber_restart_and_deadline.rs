use cordis_core::{AccessErrorKind, Component, Context, CoreError, CoreErrorKind, EffectOutput, FiberErrorCode, FiberOptions, FiberState, Inject};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

#[tokio::test(start_paused = true)]
async fn overlapping_restart_update_and_replace_runtime_never_overlap_lifecycle() {
  let root = Context::new();
  let in_flight = Arc::new(AtomicUsize::new(0));
  let max_in_flight = Arc::new(AtomicUsize::new(0));
  let applied_version = Arc::new(AtomicUsize::new(0));
  let applied_cfg = Arc::new(AtomicUsize::new(0));

  let make_comp = |version: usize| {
    let in_flight = Arc::clone(&in_flight);
    let max_in_flight = Arc::clone(&max_in_flight);
    let applied_version = Arc::clone(&applied_version);
    let applied_cfg = Arc::clone(&applied_cfg);
    Component::with_config_async::<usize, _>(move |_ctx, cfg| {
      let in_flight = Arc::clone(&in_flight);
      let max_in_flight = Arc::clone(&max_in_flight);
      let applied_version = Arc::clone(&applied_version);
      let applied_cfg = Arc::clone(&applied_cfg);
      let cfg_val = *cfg;
      Box::pin(async move {
        let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        max_in_flight.fetch_max(cur, Ordering::SeqCst);
        tokio::task::yield_now().await;
        applied_version.store(version, Ordering::SeqCst);
        applied_cfg.store(cfg_val, Ordering::SeqCst);
        in_flight.fetch_sub(1, Ordering::SeqCst);

        let in_flight_d = Arc::clone(&in_flight);
        let max_in_flight_d = Arc::clone(&max_in_flight);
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

  let comp_v1 = make_comp(1);
  let comp_v2 = make_comp(2);
  let fiber = root.use_component_with(comp_v1.clone(), Arc::new(10usize), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();
  let gen_after_v1 = fiber.generation();
  assert_eq!(applied_version.load(Ordering::SeqCst), 1);
  assert_eq!(applied_cfg.load(Ordering::SeqCst), 10);

  // Trigger overlapping restart, update, replace_runtime, and another restart concurrently.
  fiber.restart().unwrap();
  let upd_fut = fiber.update(Arc::new(42usize));
  let replaced = root.components().replace(&comp_v1, comp_v2);
  assert_eq!(replaced.len(), 1);
  fiber.restart().unwrap();

  // Drive update and fiber to settlement.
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
  let active_cleanups = Arc::new(AtomicUsize::new(0));
  let max_cleanups = Arc::new(AtomicUsize::new(0));
  let entered_cleanup = Arc::new(Notify::new());
  let release_cleanup = Arc::new(Notify::new());

  let ac = Arc::clone(&active_cleanups);
  let mc = Arc::clone(&max_cleanups);
  let entered = Arc::clone(&entered_cleanup);
  let release = Arc::clone(&release_cleanup);

  let comp = Component::new(move |_| {
    let ac = Arc::clone(&ac);
    let mc = Arc::clone(&mc);
    let entered = Arc::clone(&entered);
    let release = Arc::clone(&release);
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

  // Start restart, let it enter cleanup, then concurrently call dispose().
  fiber.restart().unwrap();
  let settle_fut = fiber.settle();
  tokio::pin!(settle_fut);
  tokio::select! {
      _ = entered_cleanup.notified() => {}
      _ = &mut settle_fut => panic!("restart settled before cleanup ran"),
  }

  let dispose_fut = fiber.dispose();
  tokio::pin!(dispose_fut);
  // Poll dispose once while cleanup is still blocked so mark_disposed_and_cleanup observes the active driver.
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
  let timeout_reports = Arc::new(AtomicUsize::new(0));
  let tr = Arc::clone(&timeout_reports);
  let _err_sub = root
    .components()
    .on_error(move |report| {
      if let CoreErrorKind::Fiber(fe) = report.error.kind()
        && fe.code == FiberErrorCode::Timeout
      {
        tr.fetch_add(1, Ordering::SeqCst);
      }
      Ok(())
    })
    .unwrap();

  let make_hung_task_comp = |name: &'static str| {
    Component::new(|ctx| {
      let hung = ctx.fiber().task(std::future::pending::<()>())?;
      tokio::spawn(hung);
      Ok(EffectOutput::None)
    })
    .with_name(name)
  };

  let opts = FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(40)) };

  // 1. Test Fiber::restart() with a hung Fiber::task.
  let f1 = root.use_component_with(make_hung_task_comp("HungTaskRestart"), Arc::new(()), opts.clone()).unwrap();
  f1.await_active().await.unwrap();

  let start = Instant::now();
  f1.restart().unwrap();
  let snap = f1.settle().await;
  let elapsed = start.elapsed();
  assert!(elapsed < Duration::from_millis(500), "restart hung for {elapsed:?}");
  assert_eq!(snap.state(), FiberState::Failed);
  let err = f1.await_active().await.unwrap_err();
  match err.kind() {
    CoreErrorKind::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::Timeout),
    other => panic!("expected FiberErrorCode::Timeout, got {other:?}"),
  }
  assert!(timeout_reports.load(Ordering::SeqCst) >= 1);

  // 2. Test Fiber::dispose() with a hung Fiber::task.
  let before_dispose_reports = timeout_reports.load(Ordering::SeqCst);
  let f2 = root.use_component_with(make_hung_task_comp("HungTaskDispose"), Arc::new(()), opts).unwrap();
  f2.await_active().await.unwrap();

  let start2 = Instant::now();
  f2.dispose().await.unwrap();
  let elapsed2 = start2.elapsed();
  assert!(elapsed2 < Duration::from_millis(500), "dispose hung for {elapsed2:?}");
  assert_eq!(f2.state(), FiberState::Disposed);
  assert!(timeout_reports.load(Ordering::SeqCst) > before_dispose_reports);
}

#[tokio::test(start_paused = true)]
async fn blocked_dependent_times_out_provider_disposal_detaches_upstream_and_wakes_contender() {
  let root = Context::new();
  let timeout_seen = Arc::new(AtomicUsize::new(0));
  let ts = Arc::clone(&timeout_seen);
  let _err_sub = root
    .components()
    .on_error(move |report| {
      if let CoreErrorKind::Fiber(fe) = report.error.kind()
        && fe.code == FiberErrorCode::Timeout
      {
        ts.fetch_add(1, Ordering::SeqCst);
      }
      Ok(())
    })
    .unwrap();

  // Upstream service.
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

  // Mid provider: depends on `upstream`, provides `mid`, short dispose_timeout.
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

  // Contender for `mid` fails initially with AlreadyRegistered.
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

  // Dependent on `mid` whose disposer hangs forever (with a long dispose_timeout).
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

  // Disposing `mid_fiber` must time out waiting on `dep_fiber`, still unregister `mid`,
  // detach from `upstream`, and wake `contender_fiber`.
  let start = Instant::now();
  mid_fiber.dispose().await.unwrap();
  let elapsed = start.elapsed();
  assert!(elapsed < Duration::from_millis(500), "mid disposal hung for {elapsed:?}");
  assert_eq!(mid_fiber.state(), FiberState::Disposed);
  assert!(timeout_seen.load(Ordering::SeqCst) >= 1);

  // Contender must wake and claim `mid`.
  contender_fiber.await_active().await.unwrap();
  assert_eq!(contender_fiber.state(), FiberState::Active);
  assert_eq!(*root.service_named::<&'static str>("mid").unwrap(), "backup");

  // Upstream must have no remaining dependents from `mid_fiber` and dispose immediately.
  let up_start = Instant::now();
  upstream_fiber.dispose().await.unwrap();
  assert!(up_start.elapsed() < Duration::from_millis(200), "upstream disposal was still blocked by detached mid_fiber");
  assert_eq!(upstream_fiber.state(), FiberState::Disposed);
}

#[tokio::test(start_paused = true)]
async fn shared_dispose_deadline_bounds_multiple_slow_disposables() {
  let root = Context::new();
  let timeout_seen = Arc::new(AtomicUsize::new(0));
  let ts = Arc::clone(&timeout_seen);
  let _err_sub = root
    .components()
    .on_error(move |report| {
      if let CoreErrorKind::Fiber(fe) = report.error.kind()
        && fe.code == FiberErrorCode::Timeout
      {
        ts.fetch_add(1, Ordering::SeqCst);
      }
      Ok(())
    })
    .unwrap();

  let entered_first = Arc::new(Notify::new());
  let release_first = Arc::new(Notify::new());
  let completed = Arc::new(AtomicUsize::new(0));
  let ef = Arc::clone(&entered_first);
  let rf = Arc::clone(&release_first);
  let comp_done = Arc::clone(&completed);

  // Disposables run in LIFO order: index 3 runs first and takes 45ms of virtual time;
  // indices 2, 1, 0 hang and must share the remaining 15ms of the 60ms dispose_timeout.
  let comp = Component::new(move |ctx| {
    for i in 0..4 {
      let ef = Arc::clone(&ef);
      let rf = Arc::clone(&rf);
      let comp_done = Arc::clone(&comp_done);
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
  let reported = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let reported_cb = Arc::clone(&reported);
  let _err_sub = root
    .components()
    .on_error(move |report| {
      reported_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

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
  let reported = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let reported_cb = Arc::clone(&reported);
  let _err_sub = root
    .components()
    .on_error(move |report| {
      reported_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

  let prov_v1 = Component::new(|ctx| {
    ctx.provide_named("dep_svc", Arc::new(1u32))?;
    Ok(EffectOutput::None)
  })
  .with_name("DepProvider");

  let prov_fiber = root.use_component(prov_v1.clone()).unwrap();
  prov_fiber.await_active().await.unwrap();

  let seen_dep = Arc::new(AtomicUsize::new(0));
  let seen_dep_cb = Arc::clone(&seen_dep);
  let consumer = Component::new(move |ctx| {
    let val = *ctx.service_named::<u32>("dep_svc")?;
    seen_dep_cb.store(val as usize, Ordering::SeqCst);
    Ok(EffectOutput::async_disposer(move || Box::pin(async move { Err(CoreError::custom(format!("consumer-dispose-v{val}"))) })))
  })
  .with_name("DepConsumer")
  .with_inject(["dep_svc"]);

  let consumer_fiber = root.use_component(consumer).unwrap();
  consumer_fiber.await_active().await.unwrap();
  assert_eq!(seen_dep.load(Ordering::SeqCst), 1);

  // Replace provider with v2 so consumer reloads due to dependency change.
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
  let reported = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let reported_cb = Arc::clone(&reported);
  let _err_sub = root
    .components()
    .on_error(move |report| {
      reported_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

  // Disposables run in LIFO order: register hung disposer first, failing disposer second,
  // so the non-timeout error runs BEFORE the timeout and must not mask the timeout failure.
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
  let snap = fiber.settle().await;
  assert_eq!(snap.state(), FiberState::Failed);
  let err = fiber.await_active().await.unwrap_err();
  match err.kind() {
    CoreErrorKind::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::Timeout),
    other => panic!("expected FiberErrorCode::Timeout, got {other:?}"),
  }

  let errors = reported.lock().unwrap();
  assert!(errors.iter().any(|e| e.contains("early-non-timeout-dispose-err")), "expected non-timeout disposer error to be reported, got: {errors:?}");
  assert!(errors.iter().any(|e| e.contains("dispose timed out")), "expected timeout error to be reported, got: {errors:?}");
}

#[tokio::test(start_paused = true)]
async fn self_disposing_fiber_during_async_apply_without_timeout_does_not_deadlock() {
  let root = Context::new();
  let errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let errors_cb = Arc::clone(&errors);
  let _err_sub = root
    .components()
    .on_error(move |report| {
      errors_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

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
  let errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let errors_cb = Arc::clone(&errors);
  let _err_sub = root
    .components()
    .on_error(move |report| {
      errors_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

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

  // Case 1: Child self-disposes while parent awaits child settlement; parent activates cleanly.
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
      let snap = child.settle().await;
      assert_eq!(snap.state(), FiberState::Disposed);
      Ok(EffectOutput::None)
    })
  })
  .with_name("ParentWithSelfDisposingChild");

  let parent1 = root.use_component_with(parent_keeps_running, Arc::new(()), FiberOptions { apply_timeout: None, dispose_timeout: None }).unwrap();
  tokio::time::timeout(Duration::from_secs(2), parent1.await_active()).await.expect("parent with self-disposing child must not deadlock").unwrap();
  assert_eq!(parent1.state(), FiberState::Active);
  parent1.dispose().await.unwrap();

  // Case 2: Child disposes its parent while parent is awaiting child settlement.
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
  let entered = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let apply_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));

  let entered_cb = Arc::clone(&entered);
  let release_cb = Arc::clone(&release);
  let finished_cb = Arc::clone(&apply_finished);
  let comp = Component::with_config_async::<(), _>(move |_ctx, _| {
    let entered = Arc::clone(&entered_cb);
    let release = Arc::clone(&release_cb);
    let finished = Arc::clone(&finished_cb);
    Box::pin(async move {
      entered.notify_one();
      release.notified().await;
      finished.store(true, Ordering::SeqCst);
      Ok(EffectOutput::None)
    })
  })
  .with_name("ExternalDisposeDuringApply");

  let fiber = root.use_component_with(comp, Arc::new(()), FiberOptions { apply_timeout: None, dispose_timeout: None }).unwrap();

  // Drive scheduler until component enters run_apply.
  let settle_fut = fiber.settle();
  tokio::pin!(settle_fut);
  tokio::select! {
      _ = entered.notified() => {}
      _ = &mut settle_fut => panic!("fiber settled before entering apply"),
  }

  // External dispose() must wait for settlement rather than returning immediately.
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
  let entered = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let apply_count = Arc::new(AtomicUsize::new(0));

  let entered_cb = Arc::clone(&entered);
  let release_cb = Arc::clone(&release);
  let apply_cb = Arc::clone(&apply_count);

  let comp = Component::with_config_async::<(), _>(move |_ctx, _| {
    let entered = Arc::clone(&entered_cb);
    let release = Arc::clone(&release_cb);
    let count = Arc::clone(&apply_cb);
    Box::pin(async move {
      let run = count.fetch_add(1, Ordering::SeqCst) + 1;
      if run == 1 {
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

  // Trigger a dependency change notification while run_apply is awaiting (sets needs_reeval = true).
  let _opt_disp = root.provide_named("opt_svc", Arc::new(1u32)).unwrap();
  release.notify_one();

  // Fiber must not wedge in Loading; it should re-apply with the new optional service and reach Active.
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
            let val = cfg.downcast_ref::<u32>().copied().unwrap_or_default();
            if val == 0 {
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

  // Valid in-place update commits the new config.
  fiber.update(Arc::new(25u32)).await.unwrap();
  assert_eq!(*fiber.config().downcast_ref::<u32>().unwrap(), 25);
  assert_eq!(fiber.state(), FiberState::Active);
}

#[tokio::test(start_paused = true)]
async fn losing_required_dependency_during_update_hook_transitions_to_pending() {
  let root = Context::new();
  let dep_disp = root.provide_named("req_dep", Arc::new(1u32)).unwrap();

  let hook_entered = Arc::new(Notify::new());
  let hook_release = Arc::new(Notify::new());
  let he = Arc::clone(&hook_entered);
  let hr = Arc::clone(&hook_release);

  let fiber = root
    .use_component_with(
      Component::with_config::<u32, _>(move |ctx, _| {
        let he = Arc::clone(&he);
        let hr = Arc::clone(&hr);
        ctx.fiber().on_update(move |_cfg, _next| {
          let he = Arc::clone(&he);
          let hr = Arc::clone(&hr);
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

  // Drop the required dependency while the async update hook is in flight.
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
  let fiber = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("StaleEffectFiber")).unwrap();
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

  // Wait until setup closure is executing (past assert_running_generation), then dispose fiber.
  tokio::task::spawn_blocking(move || entered_rx.recv().unwrap()).await.unwrap();
  fiber.dispose().await.unwrap();
  proceed_tx.send(()).unwrap();

  let err = effect_handle.await.unwrap().expect_err("stale context must reject effect");
  match err.kind() {
    CoreErrorKind::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::StaleContext),
    other => panic!("expected FiberErrorCode::StaleContext, got {other:?}"),
  }

  root.flush().await;
  assert!(async_disposer_ran.load(Ordering::SeqCst), "async disposer from stale-context effect must execute on scheduler flush");
}

#[tokio::test]
async fn failed_use_component_with_rolls_back_runtime_fiber() {
  let root = Context::new();
  let child_comp = Component::new(|_| Ok(EffectOutput::None)).with_name("ChildRollbackTarget");

  for _ in 0..32 {
    let owner = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("RacingOwner")).unwrap();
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
  let started = Arc::new(Notify::new());
  let abort_seen = Arc::new(Notify::new());
  let allow_finish = Arc::new(Notify::new());
  let cleaned_up = Arc::new(AtomicBool::new(false));
  let started_c = Arc::clone(&started);
  let abort_seen_c = Arc::clone(&abort_seen);
  let allow_finish_c = Arc::clone(&allow_finish);
  let cleaned_c = Arc::clone(&cleaned_up);

  let fiber = root
    .use_component(
      Component::new(move |ctx| {
        let sig = ctx.fiber().signal();
        let started_c = Arc::clone(&started_c);
        let abort_seen_c = Arc::clone(&abort_seen_c);
        let allow_finish_c = Arc::clone(&allow_finish_c);
        let cleaned_c = Arc::clone(&cleaned_c);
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

  // Spawning on an already-disposed child fiber must be ignored.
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
  let timeout_reports = Arc::new(AtomicUsize::new(0));
  let tr = Arc::clone(&timeout_reports);
  let _err_sub = root
    .components()
    .on_error(move |report| {
      if let CoreErrorKind::Fiber(fe) = report.error.kind()
        && fe.code == FiberErrorCode::Timeout
      {
        tr.fetch_add(1, Ordering::SeqCst);
      }
      Ok(())
    })
    .unwrap();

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
  let elapsed = start.elapsed();
  assert!(elapsed < Duration::from_millis(500), "dispose hung for {elapsed:?}");
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert!(timeout_reports.load(Ordering::SeqCst) >= 1, "timed-out spawned task must report Timeout");

  // Force-cancellation must drop the hung future so root.flush() completes immediately.
  root.flush().await;
  assert!(dropped.load(Ordering::SeqCst), "timed-out child ctx.spawn future must be force-cancelled");
}

#[tokio::test(start_paused = true)]
async fn disposing_fiber_mid_apply_immediately_aborts_active_signal() {
  let root = Context::new();
  let errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let errors_cb = Arc::clone(&errors);
  let _err_sub = root
    .components()
    .on_error(move |report| {
      errors_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

  let entered = Arc::new(Notify::new());
  let aborted_observed = Arc::new(AtomicBool::new(false));
  let entered_cb = Arc::clone(&entered);
  let aborted_cb = Arc::clone(&aborted_observed);

  let comp = Component::with_config_async::<(), _>(move |ctx, _| {
    let entered = Arc::clone(&entered_cb);
    let aborted_observed = Arc::clone(&aborted_cb);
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
