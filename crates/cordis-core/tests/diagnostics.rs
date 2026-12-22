use cordis_core::diagnostics::find_closest_services;
use cordis_core::{
    Component, Context, CoreErrorKind, EffectOutput, FiberError, FiberErrorCode, FiberState,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn finds_closest_services_sorted_by_distance_then_lexicographically() {
    // Excludes exact self-matches, deduplicates, and sorts by distance then lexicographically.
    let candidates = [
        "cat", "car", "bat", "bar", "cart", "cats", "carts", "cat", "zzzzzz",
    ];
    assert_eq!(
        find_closest_services("cat", candidates, 2),
        vec!["bat", "car", "cart", "cats", "bar", "carts"]
    );
}

#[test]
fn fiber_error_pending_remains_backward_compatible() {
    let err = FiberError::pending(vec!["alpha".to_owned(), "beta".to_owned()]);
    assert_eq!(err.code, FiberErrorCode::Pending);
    assert_eq!(err.message, "fiber is pending: missing alpha, beta");
    assert_eq!(
        err.missing,
        Some(vec!["alpha".to_owned(), "beta".to_owned()])
    );
    assert_eq!(err.component, None);
    assert_eq!(err.cycle, None);

    let empty = FiberError::pending(Vec::new());
    assert_eq!(empty.message, "fiber is pending");
    assert_eq!(empty.missing, Some(Vec::new()));
}

#[tokio::test]
async fn await_active_reports_pending_fiber_error_with_missing_deps() {
    let root = Context::new();
    root.provide_named("database", Arc::new(1usize)).unwrap();
    root.provide_named("logger", Arc::new(2usize)).unwrap();

    let consumer = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("UserService")
        .with_inject(["databse", "loggr", "unrelated"]);

    let fiber = root.use_component(consumer).unwrap();
    let err = fiber.await_active().await.unwrap_err();
    match err.into_kind() {
        CoreErrorKind::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::Pending);
            assert_eq!(
                fe.missing,
                Some(vec![
                    "databse".to_owned(),
                    "loggr".to_owned(),
                    "unrelated".to_owned(),
                ])
            );
            assert_eq!(fe.cycle, None);
            assert!(fe.message.contains("databse"));
            assert!(fe.message.contains("loggr"));
            assert!(fe.message.contains("unrelated"));
        }
        other => panic!("expected CoreError::Fiber, got {other:?}"),
    }
}

#[tokio::test]
async fn detects_three_node_cycle_with_explicit_provide_metadata() {
    let root = Context::new();

    let alpha = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("AlphaPlugin")
        .with_provide(["svc:alpha"])
        .with_inject(["svc:beta"]);
    let beta = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("BetaPlugin")
        .with_provide(["svc:beta"])
        .with_inject(["svc:gamma"]);
    let gamma = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("GammaPlugin")
        .with_provide(["svc:gamma"])
        .with_inject(["svc:alpha"]);

    let fiber_alpha = root.use_component(alpha.clone()).unwrap();
    let _fiber_beta = root.use_component(beta).unwrap();
    let err = root
        .use_component(gamma)
        .expect_err("expected circular dependency error");

    assert_eq!(fiber_alpha.state(), FiberState::Pending);

    match err.kind() {
        CoreErrorKind::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::CircularDependency);
            assert_eq!(
                fe.cycle,
                Some(vec![
                    "GammaPlugin".to_owned(),
                    "AlphaPlugin".to_owned(),
                    "BetaPlugin".to_owned(),
                    "GammaPlugin".to_owned(),
                ])
            );
            assert!(
                fe.message
                    .contains("GammaPlugin -> AlphaPlugin -> BetaPlugin -> GammaPlugin")
            );
        }
        other => panic!("expected CircularDependency FiberError, got {other:?}"),
    }
}

#[tokio::test]
async fn avoids_false_positive_cycles_across_isolated_realms() {
    let root = Context::new();
    let realm1 = root
        .isolate_named("serviceA", None)
        .isolate_named("serviceB", None);
    let realm2 = root
        .isolate_named("serviceA", None)
        .isolate_named("serviceB", None);

    let service_a = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("ServiceA")
        .with_provide(["serviceA"])
        .with_inject(["serviceB"]);
    let service_b = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("ServiceB")
        .with_provide(["serviceB"])
        .with_inject(["serviceA"]);

    let fiber_a = realm1.use_component(service_a).unwrap();
    let fiber_b = realm2.use_component(service_b.clone()).unwrap();

    match fiber_a.await_active().await.unwrap_err().into_kind() {
        CoreErrorKind::Fiber(fe) => assert_eq!(fe.cycle, None),
        other => panic!("expected Pending FiberError, got {other:?}"),
    }

    match fiber_b.await_active().await.unwrap_err().into_kind() {
        CoreErrorKind::Fiber(fe) => assert_eq!(fe.cycle, None),
        other => panic!("expected Pending FiberError, got {other:?}"),
    }

    // Two components with explicit `with_provide` inside the SAME isolated realm
    // are eagerly rejected with CircularDependency.
    let err = realm1
        .use_component(service_b)
        .expect_err("expected circular dependency error");
    match err.kind() {
        CoreErrorKind::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::CircularDependency);
            assert_eq!(
                fe.cycle,
                Some(vec![
                    "ServiceB".to_owned(),
                    "ServiceA".to_owned(),
                    "ServiceB".to_owned(),
                ])
            );
        }
        other => panic!("expected CircularDependency FiberError, got {other:?}"),
    }
    assert_eq!(fiber_a.state(), FiberState::Pending);
}

#[tokio::test]
async fn preserves_late_loading_activation() {
    let root = Context::new();
    let activated = Arc::new(AtomicBool::new(false));
    let activated_cb = Arc::clone(&activated);

    let comp = Component::new(move |_ctx| {
        activated_cb.store(true, Ordering::SeqCst);
        Ok(EffectOutput::None)
    })
    .with_name("LateConsumer")
    .with_inject(["lateService"]);

    let fiber = root.use_component(comp).unwrap();
    root.flush().await;
    assert_eq!(fiber.state(), FiberState::Pending);
    assert!(!activated.load(Ordering::SeqCst));

    root.provide_named("lateService", Arc::new(true)).unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(fiber.state(), FiberState::Active);
    assert!(activated.load(Ordering::SeqCst));
}

#[test]
fn fiber_error_round_trips_through_postcard() {
    let fiber_err = FiberError::pending(vec!["databse".to_owned()]);
    let err_bytes = postcard::to_allocvec(&fiber_err).expect("serialize FiberError");
    let decoded_err: FiberError = postcard::from_bytes(&err_bytes).expect("deserialize FiberError");
    assert_eq!(decoded_err, fiber_err);
}
