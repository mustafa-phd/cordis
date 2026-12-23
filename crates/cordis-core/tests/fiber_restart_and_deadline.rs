use cordis_core::{
    AccessErrorKind, Component, Context, CoreError, CoreErrorKind, EffectOutput, FiberErrorCode,
    FiberOptions, FiberState,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

#[tokio::test]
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
                tokio::time::sleep(Duration::from_millis(10)).await;
                applied_version.store(version, Ordering::SeqCst);
                applied_cfg.store(cfg_val, Ordering::SeqCst);
                in_flight.fetch_sub(1, Ordering::SeqCst);

                let in_flight_d = Arc::clone(&in_flight);
                let max_in_flight_d = Arc::clone(&max_in_flight);
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        let cur = in_flight_d.fetch_add(1, Ordering::SeqCst) + 1;
                        max_in_flight_d.fetch_max(cur, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(10)).await;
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
    let fiber = root
        .use_component_with(comp_v1.clone(), Arc::new(10usize), FiberOptions::default())
        .unwrap();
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

    assert_eq!(
        max_in_flight.load(Ordering::SeqCst),
        1,
        "lifecycle apply/dispose tasks must never overlap"
    );
    assert_eq!(fiber.state(), FiberState::Active);
    assert!(fiber.generation() > gen_after_v1);
    assert_eq!(applied_version.load(Ordering::SeqCst), 2);
    assert_eq!(applied_cfg.load(Ordering::SeqCst), 42);
}

#[tokio::test]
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
    // Poll dispose once while cleanup is still blocked so mark_disposed_and_cleanup observes inertia=true.
    tokio::select! {
        _ = &mut dispose_fut => panic!("dispose should wait for active lifecycle task"),
        _ = tokio::time::sleep(Duration::from_millis(10)) => {}
    }

    release_cleanup.notify_waiters();
    dispose_fut.await.unwrap();
    assert_eq!(fiber.state(), FiberState::Disposed);
    assert_eq!(
        max_cleanups.load(Ordering::SeqCst),
        1,
        "cleanup must never run concurrently during restart + dispose"
    );
}

#[tokio::test]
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

    let opts = FiberOptions {
        apply_timeout: None,
        dispose_timeout: Some(Duration::from_millis(40)),
    };

    // 1. Test Fiber::restart() with a hung Fiber::task.
    let f1 = root
        .use_component_with(
            make_hung_task_comp("HungTaskRestart"),
            Arc::new(()),
            opts.clone(),
        )
        .unwrap();
    f1.await_active().await.unwrap();

    let start = Instant::now();
    f1.restart().unwrap();
    let snap = f1.settle().await;
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "restart hung for {elapsed:?}"
    );
    assert_eq!(snap.state(), FiberState::Failed);
    let err = f1.await_active().await.unwrap_err();
    match err.kind() {
        CoreErrorKind::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::Timeout),
        other => panic!("expected FiberErrorCode::Timeout, got {other:?}"),
    }
    assert!(timeout_reports.load(Ordering::SeqCst) >= 1);

    // 2. Test Fiber::dispose() with a hung Fiber::task.
    let before_dispose_reports = timeout_reports.load(Ordering::SeqCst);
    let f2 = root
        .use_component_with(make_hung_task_comp("HungTaskDispose"), Arc::new(()), opts)
        .unwrap();
    f2.await_active().await.unwrap();

    let start2 = Instant::now();
    f2.dispose().await.unwrap();
    let elapsed2 = start2.elapsed();
    assert!(
        elapsed2 < Duration::from_millis(500),
        "dispose hung for {elapsed2:?}"
    );
    assert_eq!(f2.state(), FiberState::Disposed);
    assert!(timeout_reports.load(Ordering::SeqCst) > before_dispose_reports);
}

#[tokio::test]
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
            FiberOptions {
                apply_timeout: None,
                dispose_timeout: Some(Duration::from_millis(40)),
            },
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
            FiberOptions {
                apply_timeout: None,
                dispose_timeout: Some(Duration::from_secs(5)),
            },
        )
        .unwrap();
    dep_fiber.await_active().await.unwrap();

    // Disposing `mid_fiber` must time out waiting on `dep_fiber`, still unregister `mid`,
    // detach from `upstream`, and wake `contender_fiber`.
    let start = Instant::now();
    mid_fiber.dispose().await.unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "mid disposal hung for {elapsed:?}"
    );
    assert_eq!(mid_fiber.state(), FiberState::Disposed);
    assert!(timeout_seen.load(Ordering::SeqCst) >= 1);

    // Contender must wake and claim `mid`.
    contender_fiber.await_active().await.unwrap();
    assert_eq!(contender_fiber.state(), FiberState::Active);
    assert_eq!(
        *root.service_named::<&'static str>("mid").unwrap(),
        "backup"
    );

    // Upstream must have no remaining dependents from `mid_fiber` and dispose immediately.
    let up_start = Instant::now();
    upstream_fiber.dispose().await.unwrap();
    assert!(
        up_start.elapsed() < Duration::from_millis(200),
        "upstream disposal was still blocked by detached mid_fiber"
    );
    assert_eq!(upstream_fiber.state(), FiberState::Disposed);
}

#[tokio::test]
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

    let comp = Component::new(|ctx| {
        for _ in 0..4 {
            ctx.effect(
                || {
                    Ok(EffectOutput::async_disposer(|| {
                        Box::pin(async {
                            tokio::time::sleep(Duration::from_millis(45)).await;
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

    let fiber = root
        .use_component_with(
            comp,
            Arc::new(()),
            FiberOptions {
                apply_timeout: None,
                dispose_timeout: Some(Duration::from_millis(60)),
            },
        )
        .unwrap();
    fiber.await_active().await.unwrap();

    let start = Instant::now();
    fiber.dispose().await.unwrap();
    let elapsed = start.elapsed();

    // 4 * 45ms = 180ms without a shared deadline; with a shared 60ms deadline it must finish well under 150ms.
    assert!(
        elapsed < Duration::from_millis(150),
        "expected shared deadline (~60ms), took {elapsed:?}"
    );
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
        ctx.effect(
            move || {
                Ok(EffectOutput::sync(move || {
                    Err(CoreError::custom(format!("disposer-a-run-{run}")))
                }))
            },
            Some("disposer-a"),
        )?;
        ctx.effect(
            move || {
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move { Err(CoreError::custom(format!("disposer-b-run-{run}"))) })
                }))
            },
            Some("disposer-b"),
        )?;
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
    assert!(
        errors.iter().any(|e| e.contains("disposer-a-run-1")),
        "expected disposer-a error to be reported, got: {errors:?}"
    );
    assert!(
        errors.iter().any(|e| e.contains("disposer-b-run-1")),
        "expected disposer-b error to be reported, got: {errors:?}"
    );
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
        Ok(EffectOutput::async_disposer(move || {
            Box::pin(async move { Err(CoreError::custom(format!("consumer-dispose-v{val}"))) })
        }))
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
    assert!(
        errors.iter().any(|e| e.contains("consumer-dispose-v1")),
        "expected consumer dispose error to be reported, got: {errors:?}"
    );
}

#[tokio::test]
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
        ctx.effect(
            || {
                Ok(EffectOutput::sync(|| {
                    Err(CoreError::custom("early-non-timeout-dispose-err"))
                }))
            },
            Some("failing-disposer"),
        )?;
        Ok(EffectOutput::None)
    })
    .with_name("MixedDisposeErrAndTimeout");

    let fiber = root
        .use_component_with(
            comp,
            Arc::new(()),
            FiberOptions {
                apply_timeout: None,
                dispose_timeout: Some(Duration::from_millis(30)),
            },
        )
        .unwrap();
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
    assert!(
        errors
            .iter()
            .any(|e| e.contains("early-non-timeout-dispose-err")),
        "expected non-timeout disposer error to be reported, got: {errors:?}"
    );
    assert!(
        errors.iter().any(|e| e.contains("dispose timed out")),
        "expected timeout error to be reported, got: {errors:?}"
    );
}
