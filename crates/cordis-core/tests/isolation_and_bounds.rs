use cordis_core::{
    AsyncCascadeMode, AsyncMode, CascadeMode, Component, Context, CoreError, DEFAULT_APPLY_TIMEOUT,
    DEFAULT_DISPOSE_TIMEOUT, EffectOutput, EventKey, EventOptions, FiberError, FiberErrorCode,
    FiberOptions, FiberSnapshot, FiberState, SleepFn, SyncMode, TimeoutPolicy,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct SyncPing;
impl EventKey for SyncPing {
    const NAME: &'static str = "test/sync-ping";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
}

struct AsyncPing;
impl EventKey for AsyncPing {
    const NAME: &'static str = "test/async-ping";
    type Mode = AsyncMode;
    type Payload = u32;
    type Output = ();
}

struct SyncBail;
impl EventKey for SyncBail {
    const NAME: &'static str = "test/sync-bail";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = Option<u32>;
}

struct SyncCascade;
impl EventKey for SyncCascade {
    const NAME: &'static str = "test/sync-cascade";
    type Mode = CascadeMode;
    type Payload = u32;
    type Output = u32;
}

struct AsyncCascade;
impl EventKey for AsyncCascade {
    const NAME: &'static str = "test/async-cascade";
    type Mode = AsyncCascadeMode;
    type Payload = u32;
    type Output = u32;
}

fn tokio_sleep() -> SleepFn {
    Arc::new(|d| Box::pin(tokio::time::sleep(d)))
}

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
                |e| matches!(e, CoreError::Panic(msg) if msg.contains("sync plugin explosion"))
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
            Component::new_async(move |ctx| {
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
        matches!(err, CoreError::Panic(ref msg) if msg.contains("sync disposer boom")),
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
        matches!(err, CoreError::Panic(ref msg) if msg.contains("async disposer boom")),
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
    assert!(matches!(bail_err, CoreError::Panic(ref m) if m.contains("bail boom")));

    root.events()
        .on_cascade::<SyncCascade, _>(|_, _| panic!("cascade boom"), EventOptions::default())
        .unwrap();
    let cascade_err = root
        .events()
        .cascade::<SyncCascade, _>(&1, || Ok(1))
        .unwrap_err();
    assert!(matches!(cascade_err, CoreError::Panic(ref m) if m.contains("cascade boom")));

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
        matches!(async_cascade_err, CoreError::Panic(ref m) if m.contains("async cascade boom"))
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
    match err {
        CoreError::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::StaleContext),
        other => panic!("expected StaleContext, got {other:?}"),
    }

    // Derived context from epoch 1 also fails to register event listeners.
    let err = epoch1_derived
        .on::<SyncPing, _>(|_| Ok(()), EventOptions::default())
        .unwrap_err();
    match err {
        CoreError::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::StaleContext),
        other => panic!("expected StaleContext, got {other:?}"),
    }

    // Stale context also fails to register services or child components.
    let err = epoch1_ctx
        .provide_named("stale_svc", Arc::new(1u32))
        .unwrap_err();
    match err {
        CoreError::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::StaleContext),
        other => panic!("expected StaleContext, got {other:?}"),
    }

    let err = match epoch1_ctx.use_component(Component::new(|_| Ok(EffectOutput::None))) {
        Err(err) => err,
        Ok(_) => panic!("stale context should not register child component"),
    };
    match err {
        CoreError::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::StaleContext),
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

#[tokio::test]
async fn apply_timeout_aborts_hung_executor_rolls_back_partial_effects_and_fails() {
    let root = Context::new();
    let partial_cleaned = Arc::new(AtomicBool::new(false));
    let pc = Arc::clone(&partial_cleaned);

    let comp = Component::new_async(move |ctx| {
        let pc_inner = Arc::clone(&pc);
        Box::pin(async move {
            ctx.effect(
                move || {
                    Ok(EffectOutput::sync(move || {
                        pc_inner.store(true, Ordering::SeqCst);
                        Ok(())
                    }))
                },
                Some("partial-before-hang"),
            )?;
            futures_util::future::pending::<()>().await;
            Ok(EffectOutput::None)
        })
    })
    .with_name("hung-apply");

    let options =
        FiberOptions::default().with_apply_timeout(Duration::from_millis(25), tokio_sleep());
    let fiber = root
        .use_component_with(comp, Arc::new(()), options)
        .unwrap();

    let snap = fiber.settle().await;
    assert_eq!(fiber.state(), FiberState::Failed);
    match snap {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.contains("apply timed out"),
                "unexpected failure reason: {reason}"
            );
        }
        other => panic!("expected Failed snapshot, got {other:?}"),
    }
    assert!(
        partial_cleaned.load(Ordering::SeqCst),
        "partial effects registered before timeout must be rolled back"
    );
}

#[tokio::test]
async fn dispose_timeout_aborts_hung_disposer_cleans_siblings_and_fails_on_reload() {
    let root = Context::new();
    let sibling_cleaned = Arc::new(AtomicUsize::new(0));
    let sc = Arc::clone(&sibling_cleaned);

    let comp = Component::new(move |ctx| {
        let sc_inner = Arc::clone(&sc);
        ctx.effect(
            move || {
                Ok(EffectOutput::sync(move || {
                    sc_inner.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }))
            },
            Some("healthy-sibling"),
        )?;
        ctx.effect(
            || {
                Ok(EffectOutput::async_disposer(|| {
                    Box::pin(async {
                        futures_util::future::pending::<()>().await;
                        Ok(())
                    })
                }))
            },
            Some("hung-disposer"),
        )?;
        Ok(EffectOutput::None)
    })
    .with_name("hung-dispose");

    let options =
        FiberOptions::default().with_dispose_timeout(Duration::from_millis(25), tokio_sleep());
    let fiber = root
        .use_component_with(comp, Arc::new(()), options)
        .unwrap();
    fiber.await_active().await.unwrap();

    // Restarting triggers unload, which hits dispose_timeout and settles in Failed.
    fiber.restart().unwrap();
    let snap = fiber.settle().await;
    assert_eq!(fiber.state(), FiberState::Failed);
    match snap {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.contains("dispose timed out"),
                "unexpected failure reason: {reason}"
            );
        }
        other => panic!("expected Failed snapshot, got {other:?}"),
    }
    assert_eq!(sibling_cleaned.load(Ordering::SeqCst), 1);
}

#[test]
fn root_context_defaults_are_10000ms_and_scoped_per_root() {
    let root_a = Context::new();
    let root_b = Context::new();

    assert_eq!(DEFAULT_APPLY_TIMEOUT, Duration::from_millis(10_000));
    assert_eq!(DEFAULT_DISPOSE_TIMEOUT, Duration::from_millis(10_000));
    assert_eq!(root_a.apply_timeout(), Some(DEFAULT_APPLY_TIMEOUT));
    assert_eq!(root_a.dispose_timeout(), Some(DEFAULT_DISPOSE_TIMEOUT));
    assert!(root_a.sleep().is_some());

    // Mutating root_a must not affect root_b (no global static mutable state).
    root_a.set_apply_timeout(Some(Duration::from_millis(250)));
    root_a.set_dispose_timeout(None);
    assert_eq!(root_a.apply_timeout(), Some(Duration::from_millis(250)));
    assert_eq!(root_a.dispose_timeout(), None);

    assert_eq!(root_b.apply_timeout(), Some(DEFAULT_APPLY_TIMEOUT));
    assert_eq!(root_b.dispose_timeout(), Some(DEFAULT_DISPOSE_TIMEOUT));

    // Duration::ZERO disables timeout at the root level as well.
    root_b.set_apply_timeout(Some(Duration::ZERO));
    assert_eq!(root_b.apply_timeout(), None);

    root_b.disable_timeouts();
    assert_eq!(root_b.apply_timeout(), None);
    assert_eq!(root_b.dispose_timeout(), None);
}

#[tokio::test]
async fn use_component_inherits_root_apply_timeout_and_reports_rich_diagnostics() {
    let root = Context::new();
    root.set_apply_timeout(Some(Duration::from_millis(30)));

    let partial_cleaned = Arc::new(AtomicBool::new(false));
    let pc = Arc::clone(&partial_cleaned);

    let comp = Component::new_async(move |ctx| {
        let pc_inner = Arc::clone(&pc);
        Box::pin(async move {
            ctx.effect(
                move || {
                    Ok(EffectOutput::sync(move || {
                        pc_inner.store(true, Ordering::SeqCst);
                        Ok(())
                    }))
                },
                Some("partial-effect"),
            )?;
            futures_util::future::pending::<()>().await;
            Ok(EffectOutput::None)
        })
    })
    .with_name("stalled-socket-plugin");

    // Registered via standard use_component (FiberOptions::default()) without manual SleepFn.
    let fiber = root.use_component(comp).unwrap();
    let err = fiber.await_active().await.unwrap_err();
    assert_eq!(fiber.state(), FiberState::Failed);
    assert!(
        partial_cleaned.load(Ordering::SeqCst),
        "partial effects must be rolled back on default apply timeout"
    );

    match err {
        CoreError::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::Timeout);
            assert_eq!(fe.component.as_deref(), Some("stalled-socket-plugin"));
            assert_eq!(fe.phase(), Some("apply"));
            assert_eq!(fe.timeout_ms(), Some(30));
            assert!(
                fe.message.contains("stalled-socket-plugin"),
                "message missing component name: {}",
                fe.message
            );
            assert!(
                fe.message.contains("apply timed out"),
                "message missing phase: {}",
                fe.message
            );
            assert!(
                fe.message.contains("30ms"),
                "message missing duration: {}",
                fe.message
            );
        }
        other => panic!("expected CoreError::Fiber(Timeout), got {other:?}"),
    }
}

#[tokio::test]
async fn use_component_inherits_root_dispose_timeout_cleans_siblings_and_reports_diagnostics() {
    let root = Context::new();
    root.set_dispose_timeout(Some(Duration::from_millis(30)));

    let reported: Arc<Mutex<Vec<CoreError>>> = Arc::new(Mutex::new(Vec::new()));
    let reported_cb = Arc::clone(&reported);
    root.components()
        .on_error(move |report| {
            reported_cb.lock().unwrap().push(report.error.clone());
            Ok(())
        })
        .unwrap();

    let sibling_cleaned = Arc::new(AtomicUsize::new(0));
    let sc = Arc::clone(&sibling_cleaned);

    let comp = Component::new(move |ctx| {
        let sc_inner = Arc::clone(&sc);
        ctx.effect(
            move || {
                Ok(EffectOutput::sync(move || {
                    sc_inner.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }))
            },
            Some("healthy-sibling"),
        )?;
        ctx.effect(
            || {
                Ok(EffectOutput::async_disposer(|| {
                    Box::pin(async {
                        futures_util::future::pending::<()>().await;
                        Ok(())
                    })
                }))
            },
            Some("hung-disposer"),
        )?;
        Ok(EffectOutput::None)
    })
    .with_name("stalled-disposer-plugin");

    // Registered via standard use_component (FiberOptions::default()).
    let fiber = root.use_component(comp).unwrap();
    fiber.await_active().await.unwrap();

    fiber.restart().unwrap();
    let err = fiber.await_active().await.unwrap_err();
    assert_eq!(fiber.state(), FiberState::Failed);
    assert_eq!(sibling_cleaned.load(Ordering::SeqCst), 1);

    match err {
        CoreError::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::Timeout);
            assert_eq!(fe.component.as_deref(), Some("stalled-disposer-plugin"));
            assert_eq!(fe.phase(), Some("dispose"));
            assert_eq!(fe.timeout_ms(), Some(30));
            assert!(fe.message.contains("stalled-disposer-plugin"));
            assert!(fe.message.contains("dispose timed out"));
            assert!(fe.message.contains("30ms"));
        }
        other => panic!("expected CoreError::Fiber(Timeout), got {other:?}"),
    }

    let errors = reported.lock().unwrap();
    assert!(
        errors.iter().any(|e| matches!(
            e,
            CoreError::Fiber(fe)
                if fe.code == FiberErrorCode::Timeout
                    && fe.component.as_deref() == Some("stalled-disposer-plugin")
                    && fe.phase() == Some("dispose")
                    && fe.timeout_ms() == Some(30)
        )),
        "expected enriched dispose timeout error event, got: {errors:?}"
    );
}

#[tokio::test]
async fn per_fiber_override_and_opt_out_do_not_affect_siblings() {
    let root = Context::new();
    root.set_apply_timeout(Some(Duration::from_millis(25)));

    // Fiber 1: explicitly opts out of apply timeout via TimeoutPolicy::Disabled,
    // so sleeping 60ms (> root 25ms) still succeeds.
    let slow_ok = Component::new_async(|_ctx| {
        Box::pin(async {
            tokio::time::sleep(Duration::from_millis(60)).await;
            Ok(EffectOutput::None)
        })
    })
    .with_name("slow-opt-out");
    let opt_out_fiber = root
        .use_component_with(
            slow_ok,
            Arc::new(()),
            FiberOptions::default().with_apply_timeout_policy(TimeoutPolicy::Disabled),
        )
        .unwrap();

    // Fiber 2: overrides apply timeout to 150ms while inheriting root SleepFn.
    let slow_override = Component::new_async(|_ctx| {
        Box::pin(async {
            tokio::time::sleep(Duration::from_millis(60)).await;
            Ok(EffectOutput::None)
        })
    })
    .with_name("slow-override");
    let override_fiber = root
        .use_component_with(
            slow_override,
            Arc::new(()),
            FiberOptions::default().with_apply_timeout_duration(Duration::from_millis(150)),
        )
        .unwrap();

    // Fiber 3: sibling using default FiberOptions still enforces the root 25ms deadline.
    let hung_sibling = Component::new_async(|_ctx| {
        Box::pin(async {
            futures_util::future::pending::<()>().await;
            Ok(EffectOutput::None)
        })
    })
    .with_name("hung-sibling");
    let sibling_fiber = root.use_component(hung_sibling).unwrap();

    opt_out_fiber.await_active().await.unwrap();
    override_fiber.await_active().await.unwrap();
    match sibling_fiber.await_active().await.unwrap_err() {
        CoreError::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::Timeout);
            assert_eq!(fe.component.as_deref(), Some("hung-sibling"));
            assert_eq!(fe.timeout_ms(), Some(25));
        }
        other => panic!("expected Timeout for hung-sibling, got {other:?}"),
    }
}

#[tokio::test]
async fn timeout_diagnostics_include_missing_dependencies_and_preserve_postcard_roundtrip() {
    let root = Context::new();
    root.set_apply_timeout(Some(Duration::from_millis(25)));

    let comp = Component::new_async(|ctx| {
        Box::pin(async move {
            // Dynamically declare an unsatisfied dependency mid-apply before stalling.
            ctx.fiber().set_inject(["missing-db", "missing-cache"])?;
            futures_util::future::pending::<()>().await;
            Ok(EffectOutput::None)
        })
    })
    .with_name("dep-stalled-plugin");

    let fiber = root.use_component(comp).unwrap();
    let err = fiber.await_active().await.unwrap_err();
    let fe = match err {
        CoreError::Fiber(fe) => fe,
        other => panic!("expected CoreError::Fiber(Timeout), got {other:?}"),
    };

    assert_eq!(fe.code, FiberErrorCode::Timeout);
    assert_eq!(fe.component.as_deref(), Some("dep-stalled-plugin"));
    assert_eq!(fe.phase(), Some("apply"));
    assert_eq!(fe.timeout_ms(), Some(25));
    assert_eq!(
        fe.missing,
        Some(vec!["missing-cache".to_owned(), "missing-db".to_owned()])
    );
    assert!(
        fe.message.contains("missing missing-cache, missing-db"),
        "expected missing dependencies in message: {}",
        fe.message
    );

    // Postcard round-trip preserves all structured fields.
    let bytes = postcard::to_allocvec(&fe).expect("serialize FiberError");
    let decoded: FiberError = postcard::from_bytes(&bytes).expect("deserialize FiberError");
    assert_eq!(decoded, fe);
}

#[test]
fn default_native_sleep_falls_back_cleanly_without_tokio_runtime() {
    use std::future::Future;
    use std::task::{Context as TaskContext, Poll, Waker};

    let mut fut = Box::pin(async {
        let root = Context::new();
        let comp = Component::new_async(|_ctx| Box::pin(async { Ok(EffectOutput::None) }))
            .with_name("non-tokio-plugin");
        let fiber = root.use_component(comp).unwrap();
        fiber.await_active().await.unwrap();
        assert_eq!(fiber.state(), FiberState::Active);
        fiber.dispose().await.unwrap();
        assert_eq!(fiber.state(), FiberState::Disposed);
    });

    let waker = Waker::noop();
    let mut cx = TaskContext::from_waker(waker);
    for _ in 0..100 {
        if matches!(fut.as_mut().poll(&mut cx), Poll::Ready(())) {
            return;
        }
    }
    panic!("non-tokio future did not complete within 100 polls");
}

#[tokio::test]
async fn scheduler_isolates_spawned_task_panic_and_reports_via_on_error() {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context as TaskContext, Poll};

    struct YieldOnce {
        yielded: bool,
        done: Arc<AtomicBool>,
    }

    impl Future for YieldOnce {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
            if !self.yielded {
                self.yielded = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                self.done.store(true, Ordering::SeqCst);
                Poll::Ready(())
            }
        }
    }

    let root = Context::new();
    let reported = Arc::new(Mutex::new(Vec::<CoreError>::new()));
    let reported_cb = Arc::clone(&reported);
    root.components()
        .on_error(move |report| {
            reported_cb.lock().unwrap().push(report.error.clone());
            Ok(())
        })
        .unwrap();

    let immediate_done = Arc::new(AtomicBool::new(false));
    let pending_done = Arc::new(AtomicBool::new(false));

    // 1. Panicking task
    root.spawn(Box::pin(async {
        panic!("spawned scheduler boom");
    }));

    // 2. Healthy immediate task
    let imm = Arc::clone(&immediate_done);
    root.spawn(Box::pin(async move {
        imm.store(true, Ordering::SeqCst);
    }));

    // 3. Healthy multi-poll pending task
    let pend = Arc::clone(&pending_done);
    root.spawn(Box::pin(YieldOnce {
        yielded: false,
        done: pend,
    }));

    root.flush().await;

    assert!(immediate_done.load(Ordering::SeqCst));
    assert!(pending_done.load(Ordering::SeqCst));

    {
        let errs = reported.lock().unwrap();
        assert_eq!(errs.len(), 1, "expected exactly 1 reported panic: {errs:?}");
        assert!(
            matches!(&errs[0], CoreError::Panic(msg) if msg.contains("spawned scheduler boom")),
            "unexpected reported error: {:?}",
            errs[0]
        );
    }

    // Subsequent tasks continue to execute cleanly after a panic.
    let followup_done = Arc::new(AtomicBool::new(false));
    let f = Arc::clone(&followup_done);
    root.spawn(Box::pin(async move {
        f.store(true, Ordering::SeqCst);
    }));
    root.flush().await;
    assert!(followup_done.load(Ordering::SeqCst));
}
