use cordis_core::diagnostics::{
    damerau_levenshtein, find_closest_match, find_closest_services, levenshtein,
};
use cordis_core::{
    Component, Context, CoreError, EffectOutput, FiberError, FiberErrorCode, FiberState,
    PendingDiagnostic, format_pending_details,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn computes_bounded_levenshtein_distance_and_sorted_suggestions() {
    assert_eq!(levenshtein("database", "database", 2), 0);
    assert_eq!(levenshtein("databse", "database", 2), 1);
    assert_eq!(levenshtein("datbse", "database", 2), 2);
    assert!(levenshtein("db", "database", 2) > 2);
    assert_eq!(levenshtein("cache", "cach", 2), 1);
    assert_eq!(levenshtein("loggr", "logger", 2), 1);
    assert_eq!(levenshtein("", "ab", 2), 2);
    assert!(levenshtein("", "abc", 2) > 2);
    assert_eq!(levenshtein("café", "cafe", 2), 1);
    assert_eq!(levenshtein("日本語", "日本", 2), 1);
    assert_eq!(levenshtein("abc", "abd", 0), 1);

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
fn computes_bounded_damerau_levenshtein_and_closest_match() {
    // Transposition distance 1 (ASCII and non-ASCII).
    assert_eq!(damerau_levenshtein("rnu", "run", 1), 1);
    assert_eq!(damerau_levenshtein("froce", "force", 1), 1);
    assert_eq!(damerau_levenshtein("ab", "ba", 1), 1);
    assert_eq!(damerau_levenshtein("caéf", "café", 1), 1);
    assert_eq!(damerau_levenshtein("日語本", "日本語", 1), 1);

    // Early-exit boundaries and length-difference pruning.
    assert_eq!(damerau_levenshtein("abcdef", "abcxyz", 2), 3);
    assert_eq!(damerau_levenshtein("abcdef", "abcxyz", 3), 3);
    assert_eq!(damerau_levenshtein("abc", "abcdef", 2), 3);
    assert_eq!(damerau_levenshtein("abc", "abd", 0), 1);
    assert_eq!(damerau_levenshtein("abc", "abc", 0), 0);
    assert_eq!(damerau_levenshtein("", "abc", 2), 3);
    assert_eq!(damerau_levenshtein("run", "", usize::MAX), 3);
    assert_eq!(damerau_levenshtein("rnu", "run", usize::MAX), 1);
    assert_eq!(damerau_levenshtein("日", "日本語英語", 1), 2);

    // Case-insensitive closest match with adaptive threshold and first-best tie-breaking.
    assert_eq!(
        find_closest_match("rnu", ["run", "build", "test"]),
        Some("run".to_string())
    );
    assert_eq!(
        find_closest_match("RUN", ["run", "build"]),
        Some("run".to_string())
    );
    assert_eq!(
        find_closest_match("cat", ["bat", "car"]),
        Some("bat".to_string())
    );
    assert_eq!(
        find_closest_match("cat", ["car", "bat"]),
        Some("car".to_string())
    );
    // Threshold boundary: max_len = 5 => ((5 * 2) / 5).clamp(1, 3) = 2.
    assert_eq!(
        find_closest_match("abcxy", ["abcde"]),
        Some("abcde".to_string())
    );
    assert_eq!(find_closest_match("abxyz", ["abcde"]), None);

    // Non-ASCII inputs.
    assert_eq!(
        find_closest_match("CAFÉ", ["café", "tea"]),
        Some("café".to_string())
    );
    assert_eq!(
        find_closest_match("caéf", ["café", "tea"]),
        Some("café".to_string())
    );
    assert_eq!(
        find_closest_match("日語本", ["日本語", "英語"]),
        Some("日本語".to_string())
    );

    // Single-character case-only fallback.
    assert_eq!(find_closest_match("a", ["b", "c"]), None);
    assert_eq!(find_closest_match("a", ["a", "b"]), None);
    assert_eq!(find_closest_match("a", ["a", "A"]), Some("A".to_string()));
    assert_eq!(find_closest_match("ä", ["ä", "Ä"]), Some("Ä".to_string()));
    assert_eq!(find_closest_match("", ["run"]), None);
}

#[test]
fn format_pending_details_includes_suggestions_and_cycle() {
    let missing = vec![
        "databse".to_owned(),
        "loggr".to_owned(),
        "unrelated".to_owned(),
    ];
    let mut suggestions = BTreeMap::new();
    suggestions.insert("databse".to_owned(), vec!["database".to_owned()]);
    suggestions.insert(
        "loggr".to_owned(),
        vec!["logger".to_owned(), "loggs".to_owned()],
    );
    let cycle = vec!["Alpha".to_owned(), "Beta".to_owned(), "Alpha".to_owned()];

    let formatted = format_pending_details(&missing, Some(&suggestions), Some(&cycle));
    assert_eq!(
        formatted,
        "missing databse (did you mean \"database\"?), loggr (did you mean \"logger\" or \"loggs\"?), unrelated; dependency cycle: Alpha -> Beta -> Alpha"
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
    assert_eq!(err.suggestions, None);
    assert_eq!(err.cycle, None);

    let empty = FiberError::pending(Vec::new());
    assert_eq!(empty.message, "fiber is pending");
    assert_eq!(empty.missing, Some(Vec::new()));
}

#[tokio::test]
async fn await_active_enriches_pending_fiber_error_with_component_and_typo_suggestions() {
    let root = Context::new();
    root.provide_named("database", Arc::new(1usize)).unwrap();
    root.provide_named("logger", Arc::new(2usize)).unwrap();

    let consumer = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("UserService")
        .with_inject(["databse", "loggr", "unrelated"]);

    let fiber = root.use_component(consumer).unwrap();
    let err = fiber.await_active().await.unwrap_err();
    match err {
        CoreError::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::Pending);
            assert_eq!(fe.component.as_deref(), Some("UserService"));
            assert_eq!(
                fe.missing,
                Some(vec![
                    "databse".to_owned(),
                    "loggr".to_owned(),
                    "unrelated".to_owned(),
                ])
            );
            let suggestions = fe.suggestions.expect("expected suggestions map");
            assert_eq!(
                suggestions.get("databse"),
                Some(&vec!["database".to_owned()])
            );
            assert_eq!(suggestions.get("loggr"), Some(&vec!["logger".to_owned()]));
            assert!(!suggestions.contains_key("unrelated"));
            assert_eq!(fe.cycle, None);
            assert!(fe.message.contains("fiber <UserService> is pending"));
            assert!(fe.message.contains("databse (did you mean \"database\"?)"));
            assert!(fe.message.contains("loggr (did you mean \"logger\"?)"));
            assert!(fe.message.contains("unrelated"));
        }
        other => panic!("expected CoreError::Fiber, got {other:?}"),
    }
}

#[tokio::test]
async fn detects_two_component_circular_dependency_via_case_insensitive_names() {
    let root = Context::new();

    let service_a = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("ServiceA")
        .with_inject(["serviceB"]);
    let service_b = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("ServiceB")
        .with_inject(["serviceA"]);

    let fiber_a = root.use_component(service_a).unwrap();
    let fiber_b = root.use_component(service_b).unwrap();

    match fiber_a.await_active().await.unwrap_err() {
        CoreError::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::Pending);
            assert_eq!(fe.component.as_deref(), Some("ServiceA"));
            assert_eq!(fe.missing, Some(vec!["serviceB".to_owned()]));
            assert_eq!(
                fe.cycle,
                Some(vec![
                    "ServiceA".to_owned(),
                    "ServiceB".to_owned(),
                    "ServiceA".to_owned(),
                ])
            );
            assert!(fe.message.contains("ServiceA -> ServiceB -> ServiceA"));
        }
        other => panic!("expected Pending FiberError, got {other:?}"),
    }

    let diagnostics = root.components().get_pending_diagnostics();
    assert_eq!(diagnostics.len(), 2);

    let diag_a = diagnostics
        .iter()
        .find(|d| d.fiber_id == fiber_a.id())
        .expect("missing diagnostic for fiber_a");
    assert_eq!(diag_a.name, "ServiceA");
    assert_eq!(diag_a.missing, vec!["serviceB".to_owned()]);
    assert_eq!(
        diag_a.cycle,
        Some(vec![
            "ServiceA".to_owned(),
            "ServiceB".to_owned(),
            "ServiceA".to_owned(),
        ])
    );

    let diag_b = diagnostics
        .iter()
        .find(|d| d.fiber_id == fiber_b.id())
        .expect("missing diagnostic for fiber_b");
    assert_eq!(diag_b.name, "ServiceB");
    assert_eq!(diag_b.missing, vec!["serviceA".to_owned()]);
    assert_eq!(
        diag_b.cycle,
        Some(vec![
            "ServiceB".to_owned(),
            "ServiceA".to_owned(),
            "ServiceB".to_owned(),
        ])
    );

    // Querying diagnostics must be read-only and leave fiber states unchanged.
    assert_eq!(fiber_a.state(), FiberState::Pending);
    assert_eq!(fiber_b.state(), FiberState::Pending);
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

    assert_eq!(alpha.provide_deps(), &["svc:alpha".to_owned()]);

    let fiber_alpha = root.use_component(alpha.clone()).unwrap();
    let _fiber_beta = root.use_component(beta).unwrap();
    let err = root
        .use_component(gamma)
        .err()
        .expect("expected circular dependency error");

    let runtime_alpha = root.components().get(&alpha).expect("alpha runtime");
    assert_eq!(runtime_alpha.provide(), &["svc:alpha".to_owned()]);
    assert_eq!(fiber_alpha.state(), FiberState::Pending);

    match err {
        CoreError::Fiber(fe) => {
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
async fn avoids_false_positive_cycles_and_suggestions_across_isolated_realms() {
    let root = Context::new();
    let realm1 = root
        .isolate_named("serviceA", None)
        .isolate_named("serviceB", None)
        .isolate_named("database", None);
    let realm2 = root
        .isolate_named("serviceA", None)
        .isolate_named("serviceB", None)
        .isolate_named("database", None);

    // Provide `database` only in realm1.
    realm1.provide_named("database", Arc::new(1usize)).unwrap();

    let service_a = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("ServiceA")
        .with_provide(["serviceA"])
        .with_inject(["serviceB"]);
    let service_b = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("ServiceB")
        .with_provide(["serviceB"])
        .with_inject(["serviceA"]);
    let consumer_realm2 = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("Realm2Consumer")
        .with_inject(["databse"]);

    let fiber_a = realm1.use_component(service_a).unwrap();
    let fiber_b = realm2.use_component(service_b.clone()).unwrap();
    let fiber_consumer = realm2.use_component(consumer_realm2).unwrap();

    match fiber_a.await_active().await.unwrap_err() {
        CoreError::Fiber(fe) => assert_eq!(fe.cycle, None),
        other => panic!("expected Pending FiberError, got {other:?}"),
    }

    match fiber_b.await_active().await.unwrap_err() {
        CoreError::Fiber(fe) => assert_eq!(fe.cycle, None),
        other => panic!("expected Pending FiberError, got {other:?}"),
    }

    // Typo suggestion must not leak `database` from realm1 into realm2.
    match fiber_consumer.await_active().await.unwrap_err() {
        CoreError::Fiber(fe) => {
            assert_eq!(fe.suggestions.as_deref(), Some(&BTreeMap::new()));
            assert!(!fe.message.contains("did you mean"));
        }
        other => panic!("expected Pending FiberError, got {other:?}"),
    }

    // Two components with explicit `with_provide` inside the SAME isolated realm
    // are eagerly rejected with CircularDependency.
    let err = realm1
        .use_component(service_b)
        .err()
        .expect("expected circular dependency error");
    match err {
        CoreError::Fiber(fe) => {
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
async fn preserves_late_loading_activation_after_querying_diagnostics() {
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

    let diagnostics = root.components().get_pending_diagnostics();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].fiber_id, fiber.id());
    assert_eq!(diagnostics[0].name, "LateConsumer");
    assert_eq!(diagnostics[0].missing, vec!["lateService".to_owned()]);
    assert!(!activated.load(Ordering::SeqCst));

    root.provide_named("lateService", Arc::new(true)).unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(fiber.state(), FiberState::Active);
    assert!(activated.load(Ordering::SeqCst));
    assert!(root.components().get_pending_diagnostics().is_empty());
    assert!(root.components().get_pending_diagnostic(&fiber).is_none());
}

#[test]
fn pending_diagnostic_and_enriched_fiber_error_round_trip_through_postcard() {
    let mut suggestions = BTreeMap::new();
    suggestions.insert("databse".to_owned(), vec!["database".to_owned()]);

    let diag = PendingDiagnostic {
        fiber_id: 42,
        name: "UserService".to_owned(),
        missing: vec!["databse".to_owned()],
        suggestions: suggestions.clone(),
        cycle: Some(vec![
            "UserService".to_owned(),
            "AuthService".to_owned(),
            "UserService".to_owned(),
        ]),
    };

    let diag_bytes = postcard::to_allocvec(&diag).expect("serialize PendingDiagnostic");
    let decoded_diag: PendingDiagnostic =
        postcard::from_bytes(&diag_bytes).expect("deserialize PendingDiagnostic");
    assert_eq!(decoded_diag, diag);

    let fiber_err = FiberError::pending_with_details(
        Some("UserService".to_owned()),
        vec!["databse".to_owned()],
        suggestions,
        Some(vec![
            "UserService".to_owned(),
            "AuthService".to_owned(),
            "UserService".to_owned(),
        ]),
    );

    let err_bytes = postcard::to_allocvec(&fiber_err).expect("serialize FiberError");
    let decoded_err: FiberError = postcard::from_bytes(&err_bytes).expect("deserialize FiberError");
    assert_eq!(decoded_err, fiber_err);
}

#[tokio::test]
async fn pending_diagnostics_scales_across_large_pending_chain() {
    let root = Context::new();
    const CHAIN_LEN: usize = 150;

    let mut fibers = Vec::with_capacity(CHAIN_LEN);
    for i in 0..CHAIN_LEN {
        let name = format!("ChainNode{i}");
        let missing_dep = if i + 1 < CHAIN_LEN {
            format!("chainnode{}", i + 1)
        } else {
            "missing_terminal_service".to_owned()
        };
        let comp = Component::new(|_ctx| Ok(EffectOutput::None))
            .with_name(name)
            .with_inject(vec![missing_dep]);
        fibers.push(root.use_component(comp).unwrap());
    }
    root.flush().await;

    let diagnostics = root.components().get_pending_diagnostics();
    assert_eq!(diagnostics.len(), CHAIN_LEN);
    for (idx, diag) in diagnostics.iter().enumerate() {
        assert_eq!(diag.cycle, None, "unexpected cycle at node {idx}");
    }
    assert_eq!(diagnostics[0].missing, vec!["chainnode1".to_owned()]);
    assert_eq!(
        diagnostics[CHAIN_LEN - 1].missing,
        vec!["missing_terminal_service".to_owned()]
    );
}

#[tokio::test]
async fn pending_diagnostics_handles_lollipop_cycle_and_deterministic_provider_order() {
    let root = Context::new();

    // Two pending components forming a cycle via case-insensitive component name matching.
    let cycle_a = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("CycleA")
        .with_inject(["cycleb"]);
    let cycle_b = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("CycleB")
        .with_inject(["cyclea"]);

    // Lead-in chain pointing into the cycle: Lead2 -> Lead1 -> CycleA -> CycleB -> CycleA.
    let lead_1 = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("Lead1")
        .with_inject(["cyclea"]);
    let lead_2 = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("Lead2")
        .with_inject(["lead1"]);

    // Duplicate case-insensitive component names: deterministic ascending Fiber::id wins.
    let first_dup = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("alphaSvc")
        .with_inject(["cyclea"]);
    let second_dup = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("AlphaSvc")
        .with_inject(["never_exists"]);
    let dup_consumer = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("DupConsumer")
        .with_inject(["ALPHASVC"]);

    let f_a = root.use_component(cycle_a).unwrap();
    let f_b = root.use_component(cycle_b).unwrap();
    let f_l1 = root.use_component(lead_1).unwrap();
    let f_l2 = root.use_component(lead_2).unwrap();
    let _f_dup1 = root.use_component(first_dup).unwrap();
    let _f_dup2 = root.use_component(second_dup).unwrap();
    let f_dup_consumer = root.use_component(dup_consumer).unwrap();
    root.flush().await;

    let diags = root.components().get_pending_diagnostics();
    let by_id = |id: u64| {
        diags
            .iter()
            .find(|d| d.fiber_id == id)
            .expect("missing diagnostic")
    };

    // CycleA and CycleB must each report their own rotated cycle chain.
    assert_eq!(
        by_id(f_a.id()).cycle,
        Some(vec![
            "CycleA".to_owned(),
            "CycleB".to_owned(),
            "CycleA".to_owned(),
        ])
    );
    assert_eq!(
        by_id(f_b.id()).cycle,
        Some(vec![
            "CycleB".to_owned(),
            "CycleA".to_owned(),
            "CycleB".to_owned(),
        ])
    );

    // Lead nodes share the discovered external cycle.
    let expected_external = Some(vec![
        "CycleA".to_owned(),
        "CycleB".to_owned(),
        "CycleA".to_owned(),
    ]);
    assert_eq!(by_id(f_l1.id()).cycle, expected_external);
    assert_eq!(by_id(f_l2.id()).cycle, expected_external);

    // DupConsumer resolves to first_dup (lower Fiber::id) which leads into CycleA -> CycleB.
    assert_eq!(by_id(f_dup_consumer.id()).cycle, expected_external);
}

#[test]
fn place_timestamp_and_provenance_on_errors_effects_and_duplicate_services() {
    use cordis_core::{AccessError, Place, Timestamp, format_utc};

    // 1. Place captures caller file, line, column.
    let here = Place::caller();
    assert!(here.file().ends_with("diagnostics.rs"));
    assert!(here.line() > 0);
    assert!(here.column() > 0);
    assert_eq!(
        here.to_string(),
        format!("{}:{}:{}", here.file(), here.line(), here.column())
    );

    // 2. format_utc handles epoch, leap year 2000-02-29, and modern dates.
    assert_eq!(format_utc(0), "1970-01-01T00:00:00.000Z");
    // 2000-02-29T00:00:00.000Z = 11016 days * 86400s * 1000ms
    assert_eq!(format_utc(951_782_400_000), "2000-02-29T00:00:00.000Z");
    // 2026-06-15T12:34:56.789Z
    assert_eq!(format_utc(1_781_526_896_789), "2026-06-15T12:34:56.789Z");

    let ts1 = Timestamp::now();
    let ts2 = Timestamp::now();
    assert!(ts2.seq > ts1.seq);
    assert!(ts1.to_string().ends_with('Z'));

    // 3. EffectMetadata records caller provenance and round-trips through postcard.
    let root = Context::new();
    let effect_start = line!();
    let _disp = root
        .effect(|| Ok(EffectOutput::None), Some("provenance-effect"))
        .unwrap();
    let effect_end = line!();
    let metas = root.fiber().get_effects();
    let meta = metas
        .iter()
        .find(|m| m.label.as_deref() == Some("provenance-effect"))
        .expect("effect metadata");
    let place_str = meta.place.as_deref().expect("effect place");
    assert!(
        place_str.contains("diagnostics.rs:"),
        "unexpected effect place: {place_str}"
    );
    let recorded_line: u32 = place_str
        .rsplit(':')
        .nth(1)
        .expect("line component")
        .parse()
        .expect("numeric line");
    assert!(
        (effect_start..=effect_end).contains(&recorded_line),
        "effect place line {recorded_line} outside {effect_start}..={effect_end}"
    );
    assert!(meta.registered_at.is_some());
    let meta_bytes = postcard::to_allocvec(meta).expect("serialize EffectMetadata");
    let decoded_meta: cordis_core::EffectMetadata =
        postcard::from_bytes(&meta_bytes).expect("deserialize EffectMetadata");
    assert_eq!(&decoded_meta, meta);

    // 4. Duplicate service provision identifies prior registration site and timestamp.
    let first_start = line!();
    let _svc1 = root.provide_named("dup_svc", Arc::new(1usize)).unwrap();
    let first_end = line!();
    let second_start = line!();
    let dup_err = root
        .provide_named("dup_svc", Arc::new(2usize))
        .expect_err("expected duplicate registration error");
    let second_end = line!();
    match &dup_err {
        CoreError::Access(ae) => {
            assert!(ae.timestamp().is_some());
            let err_place = ae.place().expect("access error place");
            let err_line: u32 = err_place
                .rsplit(':')
                .nth(1)
                .expect("line component")
                .parse()
                .expect("numeric line");
            assert!(
                err_place.contains("diagnostics.rs:")
                    && (second_start..=second_end).contains(&err_line),
                "unexpected duplicate error place: {err_place}"
            );
            assert!(
                (first_start..=first_end)
                    .any(|ln| ae.message.contains(&format!("diagnostics.rs:{ln}:"))),
                "expected prior registration site ({first_start}..={first_end}) in message: {}",
                ae.message
            );
            assert!(
                ae.message.contains('Z'),
                "expected UTC timestamp in message: {}",
                ae.message
            );
            let rendered = ae.to_string();
            assert!(
                rendered.contains(&format!("(at {err_place})")),
                "Display missing location: {rendered}"
            );
            let bytes = postcard::to_allocvec(ae).expect("serialize AccessError");
            let decoded: AccessError = postcard::from_bytes(&bytes).expect("deserialize");
            assert_eq!(&decoded, ae);
        }
        other => panic!("expected CoreError::Access, got {other:?}"),
    }

    // 5. CoreError::custom and FiberError include caller location in Display.
    let custom_start = line!();
    let custom_err = CoreError::custom("boom");
    let custom_end = line!();
    let custom_str = custom_err.to_string();
    assert!(
        custom_str.contains("(at ")
            && (custom_start..=custom_end)
                .any(|ln| custom_str.contains(&format!("diagnostics.rs:{ln}:"))),
        "unexpected CoreError::custom display: {custom_str}"
    );

    let fe_start = line!();
    let fe = FiberError::new(FiberErrorCode::Disposed);
    let fe_end = line!();
    assert!(fe.timestamp().is_some());
    let fe_place = fe.place().expect("fiber error place");
    assert!(
        (fe_start..=fe_end).any(|ln| fe_place.contains(&format!("diagnostics.rs:{ln}:"))),
        "unexpected fiber error place: {fe_place}"
    );
    assert!(fe.to_string().contains(&format!("(at {fe_place})")));
}
