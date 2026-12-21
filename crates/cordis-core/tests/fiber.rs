use cordis_core::{
    AccessErrorKind, Component, Context, CoreError, EffectOutput, FiberErrorCode, FiberSnapshot,
    FiberState, Inject, Service,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct FooService(#[allow(dead_code)] usize);
impl Service for FooService {
    const NAME: &'static str = "foo";
    type Metadata = ();
}

#[tokio::test]
async fn fiber_lifecycle_states_and_transitions() {
    let root = Context::new();
    let transitions: Arc<Mutex<Vec<(FiberState, FiberState)>>> = Arc::new(Mutex::new(Vec::new()));
    let transitions_cb = Arc::clone(&transitions);
    root.components()
        .on_status(move |change| {
            transitions_cb
                .lock()
                .unwrap()
                .push((change.old_state, change.fiber.state()));
            Ok(())
        })
        .unwrap();

    let started = Arc::new(AtomicUsize::new(0));
    let disposed = Arc::new(AtomicUsize::new(0));
    let started_cb = Arc::clone(&started);
    let disposed_cb = Arc::clone(&disposed);

    let comp = Component::new(move |_ctx| {
        started_cb.fetch_add(1, Ordering::SeqCst);
        let disposed_inner = Arc::clone(&disposed_cb);
        Ok(EffectOutput::sync(move || {
            disposed_inner.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }))
    })
    .with_name("demo")
    .with_inject(Inject::empty().require::<FooService>());

    let fiber = root.use_component(comp).unwrap();
    assert_eq!(fiber.name(), "demo");
    assert_eq!(
        fiber.settle().await,
        FiberSnapshot::Pending {
            missing: vec!["foo".to_owned()]
        }
    );
    assert_eq!(fiber.state(), FiberState::Pending);
    assert!(!fiber.is_running());
    assert!(!fiber.is_ready());

    // Awaiting a pending fiber returns FiberError(Pending) with missing services.
    let err = fiber.await_active().await.unwrap_err();
    match err {
        CoreError::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::Pending);
            assert_eq!(fe.missing, Some(vec!["foo".to_owned()]));
        }
        other => panic!("expected Pending FiberError, got {other:?}"),
    }

    // Accessing declared service in an inactive fiber returns InactiveContext error.
    let access_err = fiber.ctx().service::<FooService>().unwrap_err();
    assert_eq!(access_err.kind, AccessErrorKind::InactiveContext);

    // Providing `foo` activates the fiber.
    let _provide_dispose = root.provide(Arc::new(FooService(42))).unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(fiber.state(), FiberState::Active);
    assert!(fiber.is_running());
    assert!(fiber.is_ready());
    assert_eq!(started.load(Ordering::SeqCst), 1);
    assert_eq!(disposed.load(Ordering::SeqCst), 0);

    // Restarting unloads then reloads the fiber.
    fiber.restart().unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(started.load(Ordering::SeqCst), 2);
    assert_eq!(disposed.load(Ordering::SeqCst), 1);

    // Disposing transitions permanently to Disposed.
    fiber.dispose().await.unwrap();
    assert_eq!(fiber.state(), FiberState::Disposed);
    assert_eq!(disposed.load(Ordering::SeqCst), 2);

    // Restarting or awaiting a disposed fiber returns FiberError(Disposed).
    assert_eq!(fiber.restart().unwrap_err().code, FiberErrorCode::Disposed);
    match fiber.await_active().await.unwrap_err() {
        CoreError::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::Disposed),
        other => panic!("expected Disposed FiberError, got {other:?}"),
    }
    assert_eq!(
        fiber.assert_running().unwrap_err().code,
        FiberErrorCode::NotRunning
    );

    let recorded = transitions.lock().unwrap().clone();
    assert!(recorded.contains(&(FiberState::Pending, FiberState::Loading)));
    assert!(recorded.contains(&(FiberState::Loading, FiberState::Active)));
    assert!(recorded.contains(&(FiberState::Active, FiberState::Unloading)));
    assert!(recorded.contains(&(FiberState::Unloading, FiberState::Disposed)));
}

#[tokio::test]
async fn fiber_failure_and_recovery_via_restart() {
    let root = Context::new();
    let errors = Arc::new(Mutex::new(Vec::new()));
    let errors_cb = Arc::clone(&errors);
    root.components()
        .on_error(move |report| {
            errors_cb.lock().unwrap().push(report.error.to_string());
            Ok(())
        })
        .unwrap();

    let attempt = Arc::new(AtomicUsize::new(0));
    let attempt_cb = Arc::clone(&attempt);
    let comp = Component::new(move |_ctx| {
        if attempt_cb.fetch_add(1, Ordering::SeqCst) == 0 {
            Err(CoreError::custom("boom"))
        } else {
            Ok(EffectOutput::None)
        }
    });

    let fiber = root.use_component(comp).unwrap();
    match fiber.settle().await {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.starts_with("boom (at "),
                "unexpected failure reason: {reason}"
            );
        }
        other => panic!("expected FiberSnapshot::Failed, got {other:?}"),
    }
    assert_eq!(fiber.state(), FiberState::Failed);
    {
        let recorded = errors.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert!(
            recorded[0].starts_with("boom (at "),
            "unexpected error: {}",
            recorded[0]
        );
    }

    fiber.restart().unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(fiber.state(), FiberState::Active);
}

#[tokio::test]
async fn fiber_set_inject_keeps_execution_when_subset_matches() {
    let root = Context::new();
    root.provide_named("a", Arc::new(1usize)).unwrap();
    root.provide_named("b", Arc::new(2usize)).unwrap();

    let runs = Arc::new(AtomicUsize::new(0));
    let runs_cb = Arc::clone(&runs);
    let fiber = root
        .inject(["a", "b"], move |_ctx| {
            runs_cb.fetch_add(1, Ordering::SeqCst);
            Ok(EffectOutput::None)
        })
        .unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    // Dropping `b` keeps the current execution alive without restarting.
    fiber.set_inject(["a"]).unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    // Adding a missing dependency `c` unloads the fiber to Pending.
    fiber.set_inject(["a", "c"]).unwrap();
    assert_eq!(
        fiber.settle().await,
        FiberSnapshot::Pending {
            missing: vec!["c".to_owned()]
        }
    );

    // Providing `c` reloads the fiber.
    root.provide_named("c", Arc::new(3usize)).unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(runs.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn root_fiber_dispose_restarts_and_clears_effects() {
    let root = Context::new();
    let cleaned = Arc::new(AtomicUsize::new(0));
    let cleaned_cb = Arc::clone(&cleaned);
    root.effect(
        move || {
            Ok(EffectOutput::sync(move || {
                cleaned_cb.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
        },
        Some("root-effect"),
    )
    .unwrap();

    root.fiber().dispose().await.unwrap();
    assert_eq!(cleaned.load(Ordering::SeqCst), 1);
    assert_eq!(root.fiber().state(), FiberState::Active);
    assert!(root.fiber().is_running());
}
