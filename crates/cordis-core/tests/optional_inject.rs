use cordis_core::{
    AccessErrorKind, Component, Context, DependencyGraphEdge, DependencyGraphSnapshot,
    EffectOutput, FiberSnapshot, FiberState, Inject, Service, decode_postcard, encode_postcard,
    locate,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TelemetryMeta {
    tag: String,
    priority: u8,
}

struct CoreSvc {
    id: &'static str,
}

impl Service for CoreSvc {
    const NAME: &'static str = "core";
    type Metadata = ();
}

struct TelemetrySvc {
    label: String,
}

impl Service for TelemetrySvc {
    const NAME: &'static str = "telemetry";
    type Metadata = TelemetryMeta;

    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        let mut merged = TelemetryMeta::default();
        for v in values {
            if !v.tag.is_empty() {
                if !merged.tag.is_empty() {
                    merged.tag.push(':');
                }
                merged.tag.push_str(&v.tag);
            }
            if v.priority > 0 {
                merged.priority = v.priority;
            }
        }
        merged
    }
}

struct UndeclaredSvc;

impl Service for UndeclaredSvc {
    const NAME: &'static str = "undeclared";
    type Metadata = ();
}

#[test]
fn inject_builders_and_query_helpers() {
    let inject = Inject::empty()
        .require::<CoreSvc>()
        .with_name("req_named")
        .with_named_meta("req_meta", 42u32)
        .optional::<TelemetrySvc>()
        .optional_name("opt_named")
        .optional_named_meta("opt_meta", "hello".to_owned());

    assert!(inject.contains("core"));
    assert!(inject.is_required("core"));
    assert!(!inject.is_optional("core"));

    assert!(inject.contains("req_named"));
    assert!(inject.is_required("req_named"));
    assert!(!inject.is_optional("req_named"));

    assert!(inject.contains("req_meta"));
    assert!(inject.is_required("req_meta"));
    assert_eq!(inject.get_metadata::<u32>("req_meta"), Some(42));

    assert!(inject.contains("telemetry"));
    assert!(!inject.is_required("telemetry"));
    assert!(inject.is_optional("telemetry"));

    assert!(inject.contains("opt_named"));
    assert!(!inject.is_required("opt_named"));
    assert!(inject.is_optional("opt_named"));

    assert!(inject.contains("opt_meta"));
    assert!(!inject.is_required("opt_meta"));
    assert!(inject.is_optional("opt_meta"));
    assert_eq!(
        inject.get_metadata::<String>("opt_meta").as_deref(),
        Some("hello")
    );

    assert!(!inject.contains("missing"));
    assert!(!inject.is_required("missing"));
    assert!(!inject.is_optional("missing"));

    assert_eq!(
        inject.required_names(),
        vec!["core", "req_meta", "req_named"]
    );
    assert_eq!(
        inject.optional_names(),
        vec!["opt_meta", "opt_named", "telemetry"]
    );
    assert_eq!(
        inject.names(),
        vec![
            "core",
            "opt_meta",
            "opt_named",
            "req_meta",
            "req_named",
            "telemetry"
        ]
    );

    let with_opt_meta = Inject::empty().optional_with::<TelemetrySvc>(TelemetryMeta {
        tag: "plugin".to_owned(),
        priority: 7,
    });
    assert!(with_opt_meta.is_optional("telemetry"));
    assert!(!with_opt_meta.is_required("telemetry"));
    assert_eq!(
        with_opt_meta.get_metadata::<TelemetryMeta>("telemetry"),
        Some(TelemetryMeta {
            tag: "plugin".to_owned(),
            priority: 7,
        })
    );
}

#[tokio::test]
async fn optional_dependency_activates_immediately_when_absent() {
    let root = Context::new();
    let seen = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let seen_clone = Arc::clone(&seen);

    let comp = Component::new(move |ctx| {
        let opt = ctx.optional_service::<TelemetrySvc>()?;
        let named = ctx.optional_service_named::<TelemetrySvc>(TelemetrySvc::NAME)?;
        assert_eq!(opt.is_some(), named.is_some());

        // Calling strict `service()` on an absent optional dependency returns NotProvided.
        let strict_err = ctx
            .service::<TelemetrySvc>()
            .expect_err("strict service() must fail when optional service is absent");
        assert_eq!(strict_err.kind, AccessErrorKind::NotProvided);

        // `locate` still carries the declaring fiber with `impl_: None`.
        let located = locate(&ctx, TelemetrySvc::NAME).expect("optional inject must be located");
        assert!(located.fiber.is_some());
        assert!(located.impl_.is_none());

        seen_clone
            .lock()
            .unwrap()
            .push(opt.map(|s| s.label.clone()));
        Ok(EffectOutput::None)
    })
    .with_name("consumer")
    .with_inject(Inject::empty().optional::<TelemetrySvc>());

    let fiber = root.use_component(comp).unwrap();
    fiber.await_active().await.unwrap();

    assert_eq!(fiber.state(), FiberState::Active);
    assert_eq!(*seen.lock().unwrap(), vec![None]);
}

#[tokio::test]
async fn optional_provider_register_swap_and_unload_trigger_reactive_reload_with_intercept_metadata()
 {
    let root = Context::new();
    let intercepted = root.intercept::<TelemetrySvc>(TelemetryMeta {
        tag: "outer".to_owned(),
        priority: 2,
    });

    let runs = Arc::new(AtomicUsize::new(0));
    let observed = Arc::new(Mutex::new(Vec::<Option<(String, TelemetryMeta)>>::new()));
    let runs_clone = Arc::clone(&runs);
    let observed_clone = Arc::clone(&observed);

    let consumer = Component::new(move |ctx| {
        runs_clone.fetch_add(1, Ordering::SeqCst);
        let entry = match ctx.optional_service::<TelemetrySvc>()? {
            Some(scoped) => {
                let meta = scoped.resolve_intercept_with_caller(&ctx, Some(&ctx));
                Some((scoped.label.clone(), meta))
            }
            None => None,
        };
        observed_clone.lock().unwrap().push(entry);
        Ok(EffectOutput::None)
    })
    .with_name("consumer")
    .with_inject(
        Inject::empty().optional_with::<TelemetrySvc>(TelemetryMeta {
            tag: "inject".to_owned(),
            priority: 1,
        }),
    );

    let consumer_fiber = intercepted.use_component(consumer).unwrap();
    consumer_fiber.await_active().await.unwrap();
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    assert_eq!(*observed.lock().unwrap(), vec![None]);

    // 1. Register optional provider v1 -> automatic reactive reload.
    let provider_v1 = Component::new(|ctx| {
        ctx.provide(Arc::new(TelemetrySvc {
            label: "v1".to_owned(),
        }))?;
        Ok(EffectOutput::None)
    })
    .with_name("telemetry-v1")
    .with_provide(["telemetry"]);

    let p1_fiber = root.use_component(provider_v1.clone()).unwrap();
    p1_fiber.await_active().await.unwrap();
    consumer_fiber.await_active().await.unwrap();

    assert_eq!(runs.load(Ordering::SeqCst), 2);
    assert_eq!(
        observed.lock().unwrap().last().cloned().unwrap(),
        Some((
            "v1".to_owned(),
            TelemetryMeta {
                tag: "inject:outer".to_owned(),
                priority: 2,
            }
        ))
    );

    // 2. Swap provider (replace provider component with v2 -> new ServiceImpl id) -> reactive reload.
    let provider_v2 = Component::new(|ctx| {
        ctx.provide(Arc::new(TelemetrySvc {
            label: "v2".to_owned(),
        }))?;
        Ok(EffectOutput::None)
    })
    .with_name("telemetry-v2")
    .with_provide(["telemetry"]);

    root.components().replace(&provider_v1, provider_v2);
    root.flush().await;
    p1_fiber.await_active().await.unwrap();
    consumer_fiber.await_active().await.unwrap();

    assert_eq!(
        observed.lock().unwrap().last().cloned().unwrap(),
        Some((
            "v2".to_owned(),
            TelemetryMeta {
                tag: "inject:outer".to_owned(),
                priority: 2,
            }
        ))
    );
    assert!(runs.load(Ordering::SeqCst) >= 3);

    // 3. Unload optional provider -> automatic reactive reload -> Ok(None).
    p1_fiber.dispose().await.unwrap();
    root.flush().await;
    consumer_fiber.await_active().await.unwrap();

    assert_eq!(consumer_fiber.state(), FiberState::Active);
    assert_eq!(observed.lock().unwrap().last().cloned().unwrap(), None);
}

#[tokio::test]
async fn optional_service_enforces_undeclared_and_type_mismatch_errors() {
    let root = Context::new();
    let provider = Component::new(|ctx| {
        ctx.provide(Arc::new(TelemetrySvc {
            label: "live".to_owned(),
        }))?;
        ctx.provide(Arc::new(UndeclaredSvc))?;
        Ok(EffectOutput::None)
    })
    .with_name("sibling-provider")
    .with_provide(["telemetry", "undeclared"]);
    let provider_fiber = root.use_component(provider).unwrap();
    provider_fiber.await_active().await.unwrap();

    let comp = Component::new(|ctx| {
        // Undeclared typed optional service (even though provided by a sibling) -> Err(NotInjected)
        let err_typed = ctx
            .optional_service::<UndeclaredSvc>()
            .expect_err("undeclared optional_service must fail");
        assert_eq!(err_typed.kind, AccessErrorKind::NotInjected);

        // Undeclared named optional service -> Err(NotInjected)
        let err_named = ctx
            .optional_service_named::<UndeclaredSvc>(UndeclaredSvc::NAME)
            .expect_err("undeclared optional_service_named must fail");
        assert_eq!(err_named.kind, AccessErrorKind::NotInjected);

        // Undeclared & unprovided service -> Err(NotInjected)
        let err_absent = ctx
            .optional_service_named::<u32>("never_declared")
            .expect_err("undeclared absent optional_service_named must fail");
        assert_eq!(err_absent.kind, AccessErrorKind::NotInjected);

        // Declared optional service with wrong Rust type -> Err(TypeMismatch)
        let err_mismatch = ctx
            .optional_service_named::<u64>(TelemetrySvc::NAME)
            .expect_err("mismatched type must fail");
        assert_eq!(err_mismatch.kind, AccessErrorKind::TypeMismatch);

        // Declared optional service with matching type -> Ok(Some(...))
        let ok_svc = ctx
            .optional_service::<TelemetrySvc>()?
            .expect("present optional service must resolve");
        assert_eq!(ok_svc.label, "live");

        Ok(EffectOutput::None)
    })
    .with_name("checked-consumer")
    .with_inject(Inject::empty().optional::<TelemetrySvc>());

    let fiber = root.use_component(comp).unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(fiber.state(), FiberState::Active);
}

#[tokio::test]
async fn root_context_optional_service_returns_none_then_some() {
    let root = Context::new();
    assert!(root.optional_service::<TelemetrySvc>().unwrap().is_none());
    assert!(
        root.optional_service_named::<TelemetrySvc>(TelemetrySvc::NAME)
            .unwrap()
            .is_none()
    );

    root.provide(Arc::new(TelemetrySvc {
        label: "root-svc".to_owned(),
    }))
    .unwrap();

    let svc = root
        .optional_service::<TelemetrySvc>()
        .unwrap()
        .expect("root should resolve present service");
    assert_eq!(svc.label, "root-svc");

    let mismatch = root
        .optional_service_named::<String>(TelemetrySvc::NAME)
        .expect_err("root should reject mismatched type");
    assert_eq!(mismatch.kind, AccessErrorKind::TypeMismatch);
}

#[tokio::test]
async fn dependency_graph_records_optional_edges_postcard_roundtrip_and_excludes_from_pending_blockers()
 {
    let root = Context::new();

    // Consumer with 1 required (`core`) and 1 optional (`telemetry`), both initially absent.
    let comp = Component::new(|ctx| {
        let core = ctx.service::<CoreSvc>()?;
        assert_eq!(core.id, "c1");
        let _opt = ctx.optional_service::<TelemetrySvc>()?;
        Ok(EffectOutput::None)
    })
    .with_name("mixed-consumer")
    .with_inject(
        Inject::empty()
            .require::<CoreSvc>()
            .optional::<TelemetrySvc>(),
    );

    let fiber = root.use_component(comp).unwrap();
    root.flush().await;
    assert_eq!(fiber.state(), FiberState::Pending);

    // Pending diagnostics MUST report only `core`, excluding optional `telemetry`.
    let diag = root
        .components()
        .get_pending_diagnostic(&fiber)
        .expect("fiber should have pending diagnostic");
    assert_eq!(diag.missing, vec!["core"]);

    let all_diags = root.components().get_pending_diagnostics();
    assert_eq!(all_diags.len(), 1);
    assert_eq!(all_diags[0].missing, vec!["core"]);

    assert_eq!(
        fiber.snapshot(),
        FiberSnapshot::Pending {
            missing: vec!["core".to_owned()]
        }
    );

    // DependencyGraphSnapshot must include both edges, with `optional: true` on `telemetry`
    // and `optional: false` on `core`.
    let snap_before = root.dependency_graph();
    let fiber_edges: Vec<&DependencyGraphEdge> = snap_before
        .edges
        .iter()
        .filter(|e| e.from_fiber_id == fiber.id())
        .collect();
    assert_eq!(fiber_edges.len(), 2);

    let core_edge = fiber_edges
        .iter()
        .find(|e| e.service == "core")
        .expect("core edge present");
    assert!(!core_edge.optional);
    assert!(!core_edge.resolved);

    let telemetry_edge = fiber_edges
        .iter()
        .find(|e| e.service == "telemetry")
        .expect("telemetry edge present");
    assert!(telemetry_edge.optional);
    assert!(!telemetry_edge.resolved);

    // Postcard round-trip preserves `optional: true` and `optional: false`.
    let bytes = encode_postcard(&snap_before).expect("encode_postcard should succeed");
    let decoded: DependencyGraphSnapshot =
        decode_postcard(&bytes).expect("decode_postcard should succeed");
    assert_eq!(decoded, snap_before);

    // Register required `core` -> fiber activates even though optional `telemetry` is absent.
    root.provide(Arc::new(CoreSvc { id: "c1" })).unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(fiber.state(), FiberState::Active);
    assert!(root.components().get_pending_diagnostic(&fiber).is_none());
    assert!(root.components().get_pending_diagnostics().is_empty());

    // Register optional `telemetry` -> optional edge becomes `resolved: true` while keeping `optional: true`.
    root.provide(Arc::new(TelemetrySvc {
        label: "t1".to_owned(),
    }))
    .unwrap();
    root.flush().await;
    fiber.await_active().await.unwrap();

    let snap_after = root.dependency_graph();
    let resolved_opt_edge = snap_after
        .edges
        .iter()
        .find(|e| e.from_fiber_id == fiber.id() && e.service == "telemetry")
        .expect("telemetry edge present");
    assert!(resolved_opt_edge.optional);
    assert!(resolved_opt_edge.resolved);
    assert_eq!(resolved_opt_edge.to_fiber_id, Some(root.fiber().id()));

    let bytes_after = encode_postcard(&snap_after).expect("encode_postcard should succeed");
    let decoded_after: DependencyGraphSnapshot =
        decode_postcard(&bytes_after).expect("decode_postcard should succeed");
    assert_eq!(decoded_after, snap_after);
}
