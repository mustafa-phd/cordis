use cordis_core::{
    Component, Context, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT, EffectOutput, FiberOptions,
    FiberSnapshot, FiberState,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

#[tokio::test]
async fn apply_timeout_aborts_hung_executor_rolls_back_partial_effects_and_fails() {
    let root = Context::new();
    let partial_cleaned = Arc::new(AtomicBool::new(false));
    let pc = Arc::clone(&partial_cleaned);

    let comp = Component::with_config_async::<(), _>(move |ctx, _| {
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

    let options = FiberOptions {
        apply_timeout: Some(Duration::from_millis(25)),
        ..Default::default()
    };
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

    let options = FiberOptions {
        dispose_timeout: Some(Duration::from_millis(25)),
        ..Default::default()
    };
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
    assert_eq!(DEFAULT_APPLY_TIMEOUT, Duration::from_millis(10_000));
    assert_eq!(DEFAULT_DISPOSE_TIMEOUT, Duration::from_millis(10_000));
}
