use cordis_core::{
    AccessErrorKind, Component, Context, CoreError, EffectOutput, FiberErrorCode, FiberState,
    Inject, Service, TestContext,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct DatabaseService {
    label: String,
}

impl Service for DatabaseService {
    const NAME: &'static str = "database";
    type Metadata = ();
}

struct CacheService {
    hits: AtomicUsize,
    label: String,
}

impl Service for CacheService {
    const NAME: &'static str = "cache";
    type Metadata = ();
}

struct AuditService {
    entries: Mutex<Vec<String>>,
}

impl Service for AuditService {
    const NAME: &'static str = "audit";
    type Metadata = ();
}

#[tokio::test]
async fn typed_and_named_overrides_before_component_activation() {
    let seen_db = Arc::new(Mutex::new(None::<String>));
    let seen_named = Arc::new(Mutex::new(None::<u64>));
    let seen_db_cb = Arc::clone(&seen_db);
    let seen_named_cb = Arc::clone(&seen_named);

    let consumer = Component::new(move |ctx| {
        let db = ctx.service::<DatabaseService>()?;
        let port = ctx.service_named::<u64>("port")?;
        *seen_db_cb.lock().unwrap() = Some(db.label.clone());
        *seen_named_cb.lock().unwrap() = Some(*port);
        Ok(EffectOutput::None)
    })
    .with_name("consumer")
    .with_inject(
        Inject::empty()
            .require::<DatabaseService>()
            .with_name("port"),
    );

    let test_ctx = TestContext::builder()
        .override_service(Arc::new(DatabaseService {
            label: "mock-sqlite".to_owned(),
        }))
        .override_named("port", Arc::new(9090u64))
        .with_component(consumer)
        .compile()
        .await
        .expect("test context should compile cleanly");

    assert_eq!(
        *seen_db.lock().unwrap(),
        Some("mock-sqlite".to_owned()),
        "consumer should resolve typed mock service"
    );
    assert_eq!(
        *seen_named.lock().unwrap(),
        Some(9090u64),
        "consumer should resolve named mock service"
    );
    assert_eq!(
        test_ctx.get_service::<DatabaseService>().unwrap().label,
        "mock-sqlite"
    );
    assert_eq!(*test_ctx.get_named::<u64>("port").unwrap(), 9090u64);
    assert_eq!(test_ctx.fibers().len(), 1);
    assert_eq!(test_ctx.fibers()[0].state(), FiberState::Active);

    test_ctx.close().await.expect("close should succeed");
}

#[tokio::test]
async fn pre_compile_override_shadows_real_child_provider_without_conflict() {
    let real_provider_ran = Arc::new(AtomicBool::new(false));
    let real_provider_ran_cb = Arc::clone(&real_provider_ran);

    let real_db_provider = Component::new(move |ctx| {
        real_provider_ran_cb.store(true, Ordering::SeqCst);
        ctx.provide(Arc::new(DatabaseService {
            label: "real-postgres".to_owned(),
        }))?;
        ctx.provide_named("config:env", Arc::new("production".to_owned()))?;
        Ok(EffectOutput::None)
    })
    .with_name("real-db-provider")
    .with_provide(["database", "config:env"]);

    let observed = Arc::new(Mutex::new(Vec::<String>::new()));
    let observed_cb = Arc::clone(&observed);

    let consumer = Component::new(move |ctx| {
        let db = ctx.service::<DatabaseService>()?;
        let env = ctx.service_named::<String>("config:env")?;
        observed_cb
            .lock()
            .unwrap()
            .push(format!("{}:{}", db.label, env.as_str()));
        Ok(EffectOutput::None)
    })
    .with_name("consumer")
    .with_inject(
        Inject::empty()
            .require::<DatabaseService>()
            .with_name("config:env"),
    );

    let test_ctx = TestContext::builder()
        .override_service_value(DatabaseService {
            label: "mock-in-memory".to_owned(),
        })
        .override_named_value("config:env", "test".to_owned())
        .with_component(real_db_provider)
        .with_component(consumer)
        .compile()
        .await
        .expect("real provider + override should compile without AlreadyRegistered");

    assert!(
        real_provider_ran.load(Ordering::SeqCst),
        "real provider component should still activate cleanly"
    );
    assert_eq!(
        *observed.lock().unwrap(),
        vec!["mock-in-memory:test".to_owned()],
        "consumer must receive overridden services rather than real ones"
    );
    assert_eq!(
        test_ctx.get_service::<DatabaseService>().unwrap().label,
        "mock-in-memory"
    );
    assert_eq!(
        test_ctx.get_named::<String>("config:env").unwrap().as_str(),
        "test"
    );

    // Clearing overrides restores visibility of the underlying real child provider.
    assert!(test_ctx.clear_override::<DatabaseService>());
    assert!(test_ctx.clear_override_named("config:env"));
    assert_eq!(
        test_ctx.get_service::<DatabaseService>().unwrap().label,
        "real-postgres"
    );
    assert_eq!(
        test_ctx.get_named::<String>("config:env").unwrap().as_str(),
        "production"
    );

    test_ctx.close().await.unwrap();
}

#[tokio::test]
async fn cross_fiber_replacement_works_in_test_context_via_override_and_set() {
    let child_provider = Component::new(|ctx| {
        ctx.provide(Arc::new(DatabaseService {
            label: "child-db-v1".to_owned(),
        }))?;
        ctx.provide_named("feature_flag", Arc::new(false))?;
        Ok(EffectOutput::None)
    })
    .with_name("child-provider");

    let consumer_ctx_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
    let consumer_ctx_cb = Arc::clone(&consumer_ctx_slot);

    let consumer = Component::new(move |ctx| {
        *consumer_ctx_cb.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
    })
    .with_name("consumer")
    .with_inject(
        Inject::empty()
            .require::<DatabaseService>()
            .with_name("feature_flag"),
    );

    let test_ctx = TestContext::builder()
        .with_components([child_provider, consumer])
        .compile()
        .await
        .unwrap();

    let consumer_ctx = consumer_ctx_slot
        .lock()
        .unwrap()
        .clone()
        .expect("consumer should have activated");

    // Initial values come from child_provider fiber.
    assert_eq!(
        consumer_ctx.service::<DatabaseService>().unwrap().label,
        "child-db-v1"
    );
    assert!(!*consumer_ctx.service_named::<bool>("feature_flag").unwrap());

    // Cross-fiber replacement via set_service / set_named succeeds in TestContext
    // without triggering AccessError::cannot_set_in_multiple_fibers.
    test_ctx
        .set_service(Arc::new(DatabaseService {
            label: "replaced-via-set".to_owned(),
        }))
        .expect("cross-fiber set_service must succeed in TestContext");
    test_ctx
        .set_named("feature_flag", Arc::new(true))
        .expect("cross-fiber set_named must succeed in TestContext");

    assert_eq!(
        consumer_ctx.service::<DatabaseService>().unwrap().label,
        "replaced-via-set"
    );
    assert!(*consumer_ctx.service_named::<bool>("feature_flag").unwrap());
    assert_eq!(
        test_ctx.get_service::<DatabaseService>().unwrap().label,
        "replaced-via-set"
    );

    // Further cross-fiber replacement via override_service / override_named also works in O(1).
    test_ctx.override_service(Arc::new(DatabaseService {
        label: "replaced-via-override".to_owned(),
    }));
    test_ctx.override_named("feature_flag", Arc::new(false));

    assert_eq!(
        consumer_ctx.service::<DatabaseService>().unwrap().label,
        "replaced-via-override"
    );
    assert!(!*consumer_ctx.service_named::<bool>("feature_flag").unwrap());
    assert_eq!(
        test_ctx.fibers()[1].state(),
        FiberState::Active,
        "in-place runtime override must not tear down active consumer"
    );

    test_ctx.close().await.unwrap();
}

#[tokio::test]
async fn production_context_still_rejects_cross_fiber_set_service_and_set_named() {
    let root = Context::new();

    let provider = Component::new(|ctx| {
        ctx.provide(Arc::new(DatabaseService {
            label: "prod-db".to_owned(),
        }))?;
        ctx.provide_named("api_key", Arc::new("secret".to_owned()))?;
        Ok(EffectOutput::None)
    })
    .with_name("prod-provider");

    let fiber = root.use_component(provider).unwrap();
    fiber.await_active().await.unwrap();

    // Production Context must preserve strict single-fiber ownership enforcement.
    let err_typed = root
        .set_service(Arc::new(DatabaseService {
            label: "hijack".to_owned(),
        }))
        .unwrap_err();
    assert_eq!(err_typed.kind, AccessErrorKind::CannotSetInMultipleFibers);
    assert_eq!(err_typed.service, "database");

    let err_named = root
        .set_named("api_key", Arc::new("hijack".to_owned()))
        .unwrap_err();
    assert_eq!(err_named.kind, AccessErrorKind::CannotSetInMultipleFibers);
    assert_eq!(err_named.service, "api_key");

    // Original values remain untouched.
    assert_eq!(
        root.get_service::<DatabaseService>().unwrap().label,
        "prod-db"
    );
    assert_eq!(
        root.get_named::<String>("api_key").unwrap().as_str(),
        "secret"
    );

    // Setting an unprovided service still returns CannotSetWithoutProvide.
    let err_missing = root.set_named("nonexistent", Arc::new(1u32)).unwrap_err();
    assert_eq!(err_missing.kind, AccessErrorKind::CannotSetWithoutProvide);

    fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn inject_permissions_remain_enforced_in_test_context() {
    let err_slot: Arc<Mutex<Option<AccessErrorKind>>> = Arc::new(Mutex::new(None));
    let err_cb = Arc::clone(&err_slot);

    let unauthorized = Component::new(move |ctx| {
        let err = ctx.service::<DatabaseService>().unwrap_err();
        *err_cb.lock().unwrap() = Some(err.kind);
        Ok(EffectOutput::None)
    })
    .with_name("unauthorized-consumer");

    let test_ctx = TestContext::builder()
        .override_service_value(DatabaseService {
            label: "mock-db".to_owned(),
        })
        .with_component(unauthorized)
        .compile()
        .await
        .unwrap();

    assert_eq!(
        *err_slot.lock().unwrap(),
        Some(AccessErrorKind::NotInjected)
    );

    test_ctx.close().await.unwrap();
}

#[tokio::test]
async fn multiple_interdependent_components_in_any_order_with_config_and_mocks() {
    let audit = Arc::new(AuditService {
        entries: Mutex::new(Vec::new()),
    });

    // Registered FIRST even though it depends on `cache` (provided by component registered SECOND).
    let app = Component::with_config::<String, _>(|ctx, prefix| {
        let db = ctx.service::<DatabaseService>()?;
        let cache = ctx.service::<CacheService>()?;
        let audit = ctx.service::<AuditService>()?;
        cache.hits.fetch_add(1, Ordering::SeqCst);
        audit.entries.lock().unwrap().push(format!(
            "{}:{}:{}",
            prefix.as_str(),
            db.label,
            cache.label
        ));
        Ok(EffectOutput::None)
    })
    .with_name("app")
    .with_inject(
        Inject::empty()
            .require::<DatabaseService>()
            .require::<CacheService>()
            .require::<AuditService>(),
    );

    let cache_provider = Component::new(|ctx| {
        let db = ctx.service::<DatabaseService>()?;
        ctx.provide(Arc::new(CacheService {
            hits: AtomicUsize::new(0),
            label: format!("cache-for-{}", db.label),
        }))?;
        Ok(EffectOutput::None)
    })
    .with_name("cache-provider")
    .with_inject(Inject::empty().require::<DatabaseService>())
    .with_provide(["cache"]);

    let test_ctx = TestContext::builder()
        .override_service_value(DatabaseService {
            label: "mock-db".to_owned(),
        })
        .override_service(Arc::clone(&audit))
        .with_component_config(app, "v1".to_owned())
        .with_component(cache_provider)
        .compile()
        .await
        .expect("interdependent components should activate regardless of registration order");

    assert_eq!(
        *audit.entries.lock().unwrap(),
        vec!["v1:mock-db:cache-for-mock-db".to_owned()]
    );
    assert_eq!(
        test_ctx
            .get_service::<CacheService>()
            .unwrap()
            .hits
            .load(Ordering::SeqCst),
        1
    );

    test_ctx.close().await.unwrap();
}

#[tokio::test]
async fn close_runs_async_and_sync_disposers_and_disposes_fibers() {
    let sync_disposed = Arc::new(AtomicBool::new(false));
    let async_disposed = Arc::new(AtomicBool::new(false));
    let sync_cb = Arc::clone(&sync_disposed);
    let async_cb = Arc::clone(&async_disposed);

    let comp = Component::new(move |ctx| {
        let sync_flag = Arc::clone(&sync_cb);
        ctx.effect(
            move || {
                Ok(EffectOutput::sync(move || {
                    sync_flag.store(true, Ordering::SeqCst);
                    Ok(())
                }))
            },
            Some("sync-cleanup"),
        )?;

        let async_flag = Arc::clone(&async_cb);
        Ok(EffectOutput::async_disposer(move || {
            Box::pin(async move {
                cordis_core::sleep_ms(5).await;
                async_flag.store(true, Ordering::SeqCst);
                Ok(())
            })
        }))
    })
    .with_name("disposable-component");

    let test_ctx = TestContext::builder()
        .with_component(comp)
        .compile()
        .await
        .unwrap();

    let fiber = test_ctx.fibers()[0].clone();
    assert_eq!(fiber.state(), FiberState::Active);

    test_ctx.close().await.unwrap();

    assert!(sync_disposed.load(Ordering::SeqCst));
    assert!(async_disposed.load(Ordering::SeqCst));
    assert_eq!(fiber.state(), FiberState::Disposed);
}

#[tokio::test]
async fn drop_fallback_cleans_up_fibers_and_sync_disposers_without_close() {
    let disposed = Arc::new(AtomicBool::new(false));
    let disposed_cb = Arc::clone(&disposed);

    let comp = Component::new(move |_| {
        let flag = Arc::clone(&disposed_cb);
        Ok(EffectOutput::sync(move || {
            flag.store(true, Ordering::SeqCst);
            Ok(())
        }))
    })
    .with_name("drop-cleanup-component");

    let fiber;
    {
        let test_ctx = TestContext::builder()
            .override_service_value(DatabaseService {
                label: "ephemeral".to_owned(),
            })
            .with_component(comp)
            .compile()
            .await
            .unwrap();
        fiber = test_ctx.fibers()[0].clone();
        assert_eq!(fiber.state(), FiberState::Active);
        // Intentionally drop `test_ctx` without calling `close().await`.
    }

    assert!(
        disposed.load(Ordering::SeqCst),
        "Drop fallback must run synchronous disposers"
    );
    assert_eq!(
        fiber.state(),
        FiberState::Disposed,
        "Drop fallback must dispose child fibers"
    );
}

#[tokio::test]
async fn compile_failure_cleans_up_previously_attached_components() {
    let first_disposed = Arc::new(AtomicBool::new(false));
    let first_disposed_cb = Arc::clone(&first_disposed);

    let healthy = Component::new(move |_| {
        let flag = Arc::clone(&first_disposed_cb);
        Ok(EffectOutput::sync(move || {
            flag.store(true, Ordering::SeqCst);
            Ok(())
        }))
    })
    .with_name("healthy-first");

    let missing_dep = Component::new(|_| Ok(EffectOutput::None))
        .with_name("missing-dep-second")
        .with_inject(["does_not_exist"]);

    let err = TestContext::builder()
        .with_component(healthy)
        .with_component(missing_dep)
        .compile()
        .await
        .unwrap_err();

    assert!(
        matches!(err, CoreError::Fiber(ref fe) if fe.code == FiberErrorCode::Pending),
        "expected Pending FiberError, got: {err:?}"
    );
    assert!(
        first_disposed.load(Ordering::SeqCst),
        "compile failure must dispose previously attached components"
    );
}

#[tokio::test]
async fn parallel_test_contexts_are_completely_isolated() {
    let handles: Vec<_> = (0..8usize)
        .map(|i| {
            tokio::spawn(async move {
                let expected = format!("db-{i}");
                let expected_cb = expected.clone();
                let verified = Arc::new(AtomicBool::new(false));
                let verified_cb = Arc::clone(&verified);

                let comp = Component::new(move |ctx| {
                    let db = ctx.service::<DatabaseService>()?;
                    assert_eq!(db.label, expected_cb);
                    verified_cb.store(true, Ordering::SeqCst);
                    Ok(EffectOutput::None)
                })
                .with_inject(Inject::empty().require::<DatabaseService>());

                let test_ctx = TestContext::builder()
                    .override_service_value(DatabaseService {
                        label: expected.clone(),
                    })
                    .with_component(comp)
                    .compile()
                    .await
                    .unwrap();

                assert!(verified.load(Ordering::SeqCst));
                assert_eq!(
                    test_ctx.get_service::<DatabaseService>().unwrap().label,
                    expected
                );
                test_ctx.close().await.unwrap();
            })
        })
        .collect();

    for handle in handles {
        handle.await.unwrap();
    }
}
