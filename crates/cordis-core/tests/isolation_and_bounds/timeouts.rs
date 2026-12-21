use super::common::*;
use cordis_core::{
    Component, Context, CoreError, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT, EffectOutput,
    FiberError, FiberErrorCode, FiberOptions, FiberSnapshot, FiberState, TimeoutPolicy,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
