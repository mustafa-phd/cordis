use super::common::*;
use cordis_core::{
    Component, Context, CoreError, CoreErrorKind, EffectOutput, EventKey, EventOptions,
    FiberErrorCode, FiberSnapshot, FiberState,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[tokio::test]
async fn panicking_sync_plugin_rolls_back_partial_effects_and_transitions_to_failed() {
    let root = Context::new();
    let rolled_back = Arc::new(Mutex::new(Vec::<usize>::new()));
    let reported = Arc::new(Mutex::new(Vec::<CoreError>::new()));

    let reported_cb = Arc::clone(&reported);
    root.components()
        .on_error(move |report| {
            reported_cb.lock().unwrap().push(report.error.clone());
            Ok(())
        })
        .unwrap();

    let rb = Arc::clone(&rolled_back);
    let fiber = root
        .use_component(
            Component::new(move |ctx| {
                let rb1 = Arc::clone(&rb);
                ctx.effect(
                    move || {
                        Ok(EffectOutput::sync(move || {
                            rb1.lock().unwrap().push(1);
                            Ok(())
                        }))
                    },
                    Some("partial-1"),
                )?;
                let rb2 = Arc::clone(&rb);
                ctx.effect(
                    move || {
                        Ok(EffectOutput::sync(move || {
                            rb2.lock().unwrap().push(2);
                            Ok(())
                        }))
                    },
                    Some("partial-2"),
                )?;
                panic!("sync plugin explosion");
            })
            .with_name("sync-panicker"),
        )
        .unwrap();

    let snap = fiber.settle().await;
    assert_eq!(fiber.state(), FiberState::Failed);
    match snap {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.contains("sync plugin explosion"),
                "unexpected failure reason: {reason}"
            );
        }
        other => panic!("expected Failed snapshot, got {other:?}"),
    }

    // Partial effects must have been rolled back in LIFO order.
    assert_eq!(*rolled_back.lock().unwrap(), vec![2, 1]);

    // Reported error must be a structured CoreError::Panic.
    {
        let errs = reported.lock().unwrap();
        assert!(
            errs.iter().any(
                |e| matches!(e.kind(), CoreErrorKind::Panic(msg) if msg.contains("sync plugin explosion"))
            )
        );
    }

    // Runtime remains healthy and unpoisoned for sibling plugins.
    let healthy = root
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)))
        .unwrap();
    healthy.await_active().await.unwrap();
    assert_eq!(healthy.state(), FiberState::Active);
}

#[tokio::test]
async fn panicking_async_plugin_rolls_back_partial_effects_and_transitions_to_failed() {
    let root = Context::new();
    let rolled_back = Arc::new(AtomicBool::new(false));
    let rb = Arc::clone(&rolled_back);

    let fiber = root
        .use_component(
            Component::with_config_async::<(), _>(move |ctx, _| {
                let rb_inner = Arc::clone(&rb);
                Box::pin(async move {
                    ctx.effect(
                        move || {
                            Ok(EffectOutput::sync(move || {
                                rb_inner.store(true, Ordering::SeqCst);
                                Ok(())
                            }))
                        },
                        Some("async-partial"),
                    )?;
                    tokio::task::yield_now().await;
                    panic!("async plugin explosion");
                })
            })
            .with_name("async-panicker"),
        )
        .unwrap();

    let snap = fiber.settle().await;
    assert_eq!(fiber.state(), FiberState::Failed);
    match snap {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.contains("async plugin explosion"),
                "unexpected failure reason: {reason}"
            );
        }
        other => panic!("expected Failed snapshot, got {other:?}"),
    }
    assert!(rolled_back.load(Ordering::SeqCst));
}

#[test]
fn panicking_sync_disposer_returns_panic_error_and_runs_siblings_in_lifo() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::<usize>::new()));

    let o1 = Arc::clone(&order);
    let d1 = root
        .effect(
            move || {
                Ok(EffectOutput::sync(move || {
                    o1.lock().unwrap().push(1);
                    Ok(())
                }))
            },
            Some("d1"),
        )
        .unwrap();

    let o2 = Arc::clone(&order);
    let d2 = root
        .effect(
            move || {
                Ok(EffectOutput::sync(move || {
                    o2.lock().unwrap().push(2);
                    panic!("sync disposer boom");
                }))
            },
            Some("d2"),
        )
        .unwrap();

    let o3 = Arc::clone(&order);
    let d3 = root
        .effect(
            move || {
                Ok(EffectOutput::sync(move || {
                    o3.lock().unwrap().push(3);
                    Ok(())
                }))
            },
            Some("d3"),
        )
        .unwrap();

    let group = root
        .effect(
            move || Ok(EffectOutput::children(vec![d1, d2, d3])),
            Some("group"),
        )
        .unwrap();

    let err = group.dispose_sync().unwrap_err();
    assert!(
        matches!(err.kind(), CoreErrorKind::Panic(msg) if msg.contains("sync disposer boom")),
        "expected CoreError::Panic, got {err:?}"
    );
    // Siblings 3, 2 (panicked), and 1 all executed in strict LIFO order.
    assert_eq!(*order.lock().unwrap(), vec![3, 2, 1]);
}

#[tokio::test]
async fn panicking_async_disposer_returns_panic_error_and_runs_siblings_in_lifo() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::<usize>::new()));

    let o1 = Arc::clone(&order);
    let d1 = root
        .effect(
            move || {
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        o1.lock().unwrap().push(1);
                        Ok(())
                    })
                }))
            },
            Some("a1"),
        )
        .unwrap();

    let o2 = Arc::clone(&order);
    let d2 = root
        .effect(
            move || {
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        o2.lock().unwrap().push(2);
                        tokio::task::yield_now().await;
                        panic!("async disposer boom");
                    })
                }))
            },
            Some("a2"),
        )
        .unwrap();

    let o3 = Arc::clone(&order);
    let d3 = root
        .effect(
            move || {
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        o3.lock().unwrap().push(3);
                        Ok(())
                    })
                }))
            },
            Some("a3"),
        )
        .unwrap();

    let group = root
        .effect(
            move || Ok(EffectOutput::children(vec![d1, d2, d3])),
            Some("async-group"),
        )
        .unwrap();

    let err = group.dispose().await.unwrap_err();
    assert!(
        matches!(err.kind(), CoreErrorKind::Panic(msg) if msg.contains("async disposer boom")),
        "expected CoreError::Panic, got {err:?}"
    );
    assert_eq!(*order.lock().unwrap(), vec![3, 2, 1]);
}

#[test]
fn panicking_sync_event_listener_reports_aggregate_error_and_runs_siblings() {
    let root = Context::new();
    let ran = Arc::new(Mutex::new(Vec::<usize>::new()));

    let r1 = Arc::clone(&ran);
    root.on::<SyncPing, _>(
        move |_| {
            r1.lock().unwrap().push(1);
            Ok(())
        },
        EventOptions::default(),
    )
    .unwrap();

    let r2 = Arc::clone(&ran);
    root.on::<SyncPing, _>(
        move |_| {
            r2.lock().unwrap().push(2);
            panic!("sync listener boom");
        },
        EventOptions::default(),
    )
    .unwrap();

    let r3 = Arc::clone(&ran);
    root.on::<SyncPing, _>(
        move |_| {
            r3.lock().unwrap().push(3);
            Ok(())
        },
        EventOptions::default(),
    )
    .unwrap();

    let agg = root.emit::<SyncPing>(&7).unwrap_err();
    assert_eq!(*ran.lock().unwrap(), vec![1, 2, 3]);
    assert_eq!(agg.event, SyncPing::NAME);
    assert_eq!(agg.errors.len(), 1);
    assert!(agg.errors[0].contains("sync listener boom"));
}

#[tokio::test]
async fn panicking_async_event_listener_reports_aggregate_error_and_runs_siblings() {
    let root = Context::new();
    let ran = Arc::new(Mutex::new(Vec::<usize>::new()));

    let r1 = Arc::clone(&ran);
    root.events()
        .on_async::<AsyncPing, _>(
            move |_| {
                let r = Arc::clone(&r1);
                Box::pin(async move {
                    r.lock().unwrap().push(1);
                    Ok(())
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let r2 = Arc::clone(&ran);
    root.events()
        .on_async::<AsyncPing, _>(
            move |_| {
                let r = Arc::clone(&r2);
                Box::pin(async move {
                    r.lock().unwrap().push(2);
                    tokio::task::yield_now().await;
                    panic!("async listener boom");
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let r3 = Arc::clone(&ran);
    root.on::<AsyncPing, _>(
        move |_| {
            r3.lock().unwrap().push(3);
            Ok(())
        },
        EventOptions::default(),
    )
    .unwrap();

    let agg = root
        .events()
        .emit_async::<AsyncPing>(Arc::new(9))
        .await
        .unwrap_err();
    assert_eq!(*ran.lock().unwrap(), vec![1, 2, 3]);
    assert_eq!(agg.event, AsyncPing::NAME);
    assert_eq!(agg.errors.len(), 1);
    assert!(agg.errors[0].contains("async listener boom"));

    // Bail & cascade panic isolation sanity checks.
    root.on::<SyncBail, _>(|_| panic!("bail boom"), EventOptions::default())
        .unwrap();
    let bail_err = root.events().bail::<SyncBail, _>(&1).unwrap_err();
    assert!(matches!(bail_err.kind(), CoreErrorKind::Panic(m) if m.contains("bail boom")));

    root.events()
        .on_cascade::<SyncCascade, _>(|_, _| panic!("cascade boom"), EventOptions::default())
        .unwrap();
    let cascade_err = root
        .events()
        .cascade::<SyncCascade, _>(&1, || Ok(1))
        .unwrap_err();
    assert!(matches!(cascade_err.kind(), CoreErrorKind::Panic(m) if m.contains("cascade boom")));

    root.events()
        .on_cascade_async::<AsyncCascade, _>(
            |_, _| Box::pin(async { panic!("async cascade boom") }),
            EventOptions::default(),
        )
        .unwrap();
    let async_cascade_err = root
        .events()
        .cascade_async::<AsyncCascade, _>(Arc::new(1), || Box::pin(async { Ok(1) }))
        .await
        .unwrap_err();
    assert!(
        matches!(async_cascade_err.kind(), CoreErrorKind::Panic(m) if m.contains("async cascade boom"))
    );
}

#[tokio::test]
async fn stale_context_from_epoch_1_is_rejected_after_fiber_reloads_into_epoch_2() {
    let root = Context::new();
    let captured_ctxs: Arc<Mutex<Vec<Context>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_cb = Arc::clone(&captured_ctxs);

    let fiber = root
        .use_component(
            Component::new(move |ctx| {
                captured_cb.lock().unwrap().push(ctx);
                Ok(EffectOutput::None)
            })
            .with_name("reloadable"),
        )
        .unwrap();

    fiber.await_active().await.unwrap();
    assert_eq!(fiber.generation(), 1);

    let epoch1_ctx = captured_ctxs.lock().unwrap()[0].clone();
    let epoch1_derived = epoch1_ctx.extend().isolate_named("custom", None);
    assert_eq!(epoch1_ctx.generation(), 1);
    assert_eq!(epoch1_derived.generation(), 1);

    // Reload fiber into epoch 2.
    fiber.restart().unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(fiber.generation(), 2);

    let epoch2_ctx = captured_ctxs.lock().unwrap()[1].clone();
    assert_eq!(epoch2_ctx.generation(), 2);

    // Cloned context from epoch 1 must fail to register effects before setup runs.
    let setup_ran = Arc::new(AtomicBool::new(false));
    let setup_ran_cb = Arc::clone(&setup_ran);
    let err = epoch1_ctx
        .effect(
            move || {
                setup_ran_cb.store(true, Ordering::SeqCst);
                Ok(EffectOutput::None)
            },
            Some("stale-effect"),
        )
        .unwrap_err();
    assert!(!setup_ran.load(Ordering::SeqCst));
    match err.kind() {
        CoreErrorKind::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::StaleContext),
        other => panic!("expected StaleContext, got {other:?}"),
    }

    // Derived context from epoch 1 also fails to register event listeners.
    let err = epoch1_derived
        .on::<SyncPing, _>(|_| Ok(()), EventOptions::default())
        .unwrap_err();
    match err.kind() {
        CoreErrorKind::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::StaleContext),
        other => panic!("expected StaleContext, got {other:?}"),
    }

    // Stale context also fails to register services or child components.
    let err = epoch1_ctx
        .provide_named("stale_svc", Arc::new(1u32))
        .unwrap_err();
    match err.kind() {
        CoreErrorKind::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::StaleContext),
        other => panic!("expected StaleContext, got {other:?}"),
    }

    let err = match epoch1_ctx.use_component(Component::new(|_| Ok(EffectOutput::None))) {
        Err(err) => err,
        Ok(_) => panic!("stale context should not register child component"),
    };
    match err.kind() {
        CoreErrorKind::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::StaleContext),
        other => panic!("expected StaleContext, got {other:?}"),
    }

    // Fresh epoch 2 context succeeds normally.
    epoch2_ctx
        .effect(|| Ok(EffectOutput::None), Some("fresh-effect"))
        .unwrap();
    epoch2_ctx
        .on::<SyncPing, _>(|_| Ok(()), EventOptions::default())
        .unwrap();
}
