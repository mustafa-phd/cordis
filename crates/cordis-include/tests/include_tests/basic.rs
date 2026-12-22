use super::*;

#[tokio::test]
async fn initial_load_and_hot_reload_via_watcher() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
    let yaml_v2 = "- id: a\n  name: demo\n  config:\n    value: 2\n";
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

    let seen = Arc::new(Mutex::new(Vec::new()));
    let components = ComponentMap::new();
    components.register("demo", recorder_component("demo", Arc::clone(&seen)));

    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: true,
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();

    include.settle().await.unwrap();
    assert_eq!(*lock(&seen), vec![1]);

    // External write triggers the MemoryFs watcher -> dirty_read -> settle() hot-reloads.
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v2, WriteOptions::default())
        .await
        .unwrap();
    assert!(include.has_pending_read());

    include.settle().await.unwrap();
    assert_eq!(*lock(&seen), vec![1, 2]);
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn patch_overlay_and_conflict_resolution_file_wins() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
    let yaml_v2 = "- id: a\n  name: demo\n  config:\n    value: 99\n";
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

    let seen = Arc::new(Mutex::new(Vec::new()));
    let components = ComponentMap::new();
    components.register("demo", recorder_component("demo", Arc::clone(&seen)));

    let patch = PatchOptions {
        id: Some("a".to_owned()),
        insert: None,
        name: None,
        overrides: vec![(
            "config".to_owned(),
            ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(10))]),
        )]
        .into(),
    };

    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            patches: vec![patch],
            watch: false,
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();

    include.settle().await.unwrap();
    // Patch overlay replaced value 1 with 10.
    assert_eq!(*lock(&seen), vec![10]);

    // Clear patch so `config` is file-owned, then create a runtime mutation and a conflicting external edit.
    include.set_patches(Vec::new()).unwrap();
    include.settle().await.unwrap();

    include
        .update(
            "a",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(50),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();

    // External edit changes the same field on disk before flush().
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v2, WriteOptions::default())
        .await
        .unwrap();

    include.settle().await.unwrap();

    // Stale-write detection triggered a reconcile, conflict was recorded, and file won (99).
    assert!(include.stale_write_retries() >= 1);
    let conflicts = include.conflicts();
    assert!(!conflicts.is_empty());
    assert_eq!(conflicts[0].id, "a");
    let text = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(text.contains("99"));
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn stale_write_retry_preserves_non_conflicting_pending_edit() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n- id: b\n  name: demo\n  config:\n    value: 2\n";
    let yaml_v2 = "- id: a\n  name: demo\n  config:\n    value: 100\n- id: b\n  name: demo\n  config:\n    value: 2\n";
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

    let seen = Arc::new(Mutex::new(Vec::new()));
    let components = ComponentMap::new();
    components.register("demo", recorder_component("demo", Arc::clone(&seen)));

    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    // Runtime mutates `b`, while external writer mutates `a`.
    include
        .update(
            "b",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(200),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();

    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v2, WriteOptions::default())
        .await
        .unwrap();

    include.settle().await.unwrap();

    assert!(include.stale_write_retries() >= 1);
    assert!(include.conflicts().is_empty());
    let text = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(
        text.contains("100"),
        "external edit to `a` preserved: {text}"
    );
    assert!(
        text.contains("200"),
        "pending edit to `b` preserved: {text}"
    );
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn pending_spec_diagnostics_reports_missing_and_suggestions() {
    let yaml = "- id: consumer\n  name: needs-db\n";
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);

    let ctx = Context::new();
    ctx.provide_named("database", Arc::new(42u32)).unwrap();

    let components = ComponentMap::new();
    let consumer = Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
        .with_name("needs-db")
        .with_inject(Inject::from_names(["databse"]));
    components.register("needs-db", consumer);

    let include = Include::start(
        ctx,
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();

    include.settle().await.unwrap();
    let pending = include.pending_specs();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, "consumer");
    assert_eq!(pending[0].name, "needs-db");
    assert_eq!(pending[0].missing, vec!["databse".to_owned()]);
    assert_eq!(
        pending[0].suggestions.get("databse"),
        Some(&vec!["database".to_owned()])
    );
    assert!(pending[0].details.contains("did you mean \"database\""));
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn enforces_wasm_only_plugins_and_structured_js_expr_error() {
    let yaml = "- id: a\n  name: demo\n  config:\n    expr: !!js \"1 + 2\"\n";
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);

    let components = ComponentMap::new();
    let comp = Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
        .with_name("demo");
    components.register("demo", comp);

    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();

    // Native dynamic libraries must be rejected.
    for bad in ["addon.node", "libplugin.so", "plugin.dylib", "plugin.dll"] {
        let err = include.import_module(bad, None).unwrap_err();
        match err {
            IncludeError::Host(host_err) => assert_eq!(host_err.code, "NATIVE_MODULE_REJECTED"),
            other => panic!("expected HostError, got {other:?}"),
        }
    }

    // Registered components are allowed; unregistered `.wasm` specifiers require `wasm-host`.
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    {
        let wasm_handle = include
            .import_module("./plugin.wasm", Some("memory:///"))
            .unwrap();
        assert_eq!(wasm_handle.id, "./plugin.wasm");
    }
    #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
    {
        let err = include
            .import_module("./plugin.wasm", Some("memory:///"))
            .unwrap_err();
        match err {
            IncludeError::Host(host_err) => assert_eq!(host_err.code, "WASM_HOST_DISABLED"),
            other => panic!("expected HostError(WASM_HOST_DISABLED), got {other:?}"),
        }
    }
    assert!(include.import_module("demo", None).is_ok());

    // !!js without a WASM evaluator returns structured HostError.
    let tree = include.effective_tree();
    let err = include.interpolate_value(&tree[0]).unwrap_err();
    match err {
        IncludeError::Host(host_err) => {
            assert_eq!(host_err.code, "UNSUPPORTED_JS_EXPR");
            assert!(host_err.message.contains("1 + 2"));
        }
        other => panic!("expected HostError, got {other:?}"),
    }

    include.dispose().await.unwrap();
}

/// Wrapper provider that injects a concurrent modification right before the first `rename`
/// to test the pre-rename stale-write detection inside `write_atomic`.

#[tokio::test]
async fn json_format_preserves_object_key_order_on_save() {
    let initial = r#"[
  {
    "id": "ordered",
    "name": "demo",
    "config": {
      "zebra": 1,
      "alpha": 2,
      "value": 10
    }
  }
]
"#;
    let (fs, _mem) = setup_memory_fs(vec![("cordis.json", initial)]);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let components = ComponentMap::new();
    components.register("demo", recorder_component("demo", Arc::clone(&seen)));

    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.json".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    include
        .update(
            "ordered",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![
                    ("zebra".to_owned(), ConfigValue::Int(1)),
                    ("alpha".to_owned(), ConfigValue::Int(2)),
                    ("value".to_owned(), ConfigValue::Int(20)),
                ])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    include.settle().await.unwrap();

    let saved = fs
        .file(PathInput::from("memory:///cordis.json"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    let zebra_pos = saved.find("\"zebra\"").expect("zebra key present");
    let alpha_pos = saved.find("\"alpha\"").expect("alpha key present");
    let value_pos = saved.find("\"value\"").expect("value key present");
    assert!(
        zebra_pos < alpha_pos && alpha_pos < value_pos,
        "expected key order zebra < alpha < value, got:\n{saved}"
    );
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn invalid_yaml_propagates_file_location_and_code_frame() {
    let broken = "- id: a\n  name: [unclosed\n  extra: true\n";
    let (fs, _mem) = setup_memory_fs(vec![("broken.yml", broken)]);
    let components = ComponentMap::new();
    let ctx = Context::new();

    let err = match Include::start(
        ctx,
        fs,
        IncludeConfig {
            path: "memory:///broken.yml".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    {
        Ok(_) => panic!("expected invalid YAML to fail Include::start"),
        Err(err) => err,
    };

    let rendered = err.to_string();
    assert!(
        rendered.starts_with("config load/reconcile error: memory:///broken.yml:"),
        "expected IncludeError prefix with filename, got:\n{rendered}"
    );
    assert!(
        rendered.contains("2 |   name: [unclosed"),
        "expected code frame line, got:\n{rendered}"
    );
    assert!(
        rendered.contains('^'),
        "expected caret pointer in code frame, got:\n{rendered}"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn watched_config_file_reconciles_automatically_without_manual_flush() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 10\n";
    let yaml_v2 = "- id: a\n  name: demo\n  config:\n    value: 20\n";
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

    let seen = Arc::new(Mutex::new(Vec::new()));
    let components = ComponentMap::new();
    components.register("demo", recorder_component("demo", Arc::clone(&seen)));

    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: true,
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();

    include.settle().await.unwrap();
    assert_eq!(*lock(&seen), vec![10]);

    // Modify the watched file externally without calling flush() or settle().
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v2, WriteOptions::default())
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while *lock(&seen) != vec![10, 20] {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for automatic watch reconciliation; seen={:?}",
            *lock(&seen)
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(!include.has_pending_read());

    // Dropping Include without calling dispose() should still release its watcher cleanly.
    let watcher = include.watcher_handle().expect("watcher attached");
    assert!(!watcher.is_closed());
    drop(include);
    assert!(
        watcher.is_closed(),
        "dropping Include must dispose its watcher"
    );
}

#[tokio::test]
async fn pending_specs_resolves_many_entries_via_hashmap_index() {
    let mut yaml = String::new();
    for i in 0..25 {
        yaml.push_str(&format!("- id: active-{i:02}\n  name: ready-comp\n"));
    }
    for i in 0..10 {
        yaml.push_str(&format!("- id: pending-{i:02}\n  name: needs-db\n"));
    }
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", &yaml)]);

    let ctx = Context::new();
    ctx.provide_named("database", Arc::new(1u32)).unwrap();

    let components = ComponentMap::new();
    components.register(
        "ready-comp",
        Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("ready-comp"),
    );
    components.register(
        "needs-db",
        Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("needs-db")
            .with_inject(Inject::from_names(["databse"])),
    );

    let include = Include::start(
        ctx,
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    let pending = include.pending_specs();
    assert_eq!(pending.len(), 10);
    for (idx, diag) in pending.iter().enumerate() {
        assert_eq!(diag.id, format!("pending-{idx:02}"));
        assert_eq!(diag.name, "needs-db");
        assert_eq!(diag.missing, vec!["databse".to_owned()]);
    }

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn refresh_and_flush_dispose_removed_or_replaced_plugins_eagerly_without_settle() {
    let yaml_v1 = "- id: a\n  name: comp-v1\n- id: b\n  name: comp-v1\n";
    // Replace `a` (comp-v1) with `a2` (comp-v2) and keep `b`.
    let yaml_v2 = "- id: a2\n  name: comp-v2\n- id: b\n  name: comp-v1\n";
    // Remove `a2` from the config file.
    let yaml_v3 = "- id: b\n  name: comp-v1\n";
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

    let v1_disposed = Arc::new(AtomicUsize::new(0));
    let v2_disposed = Arc::new(AtomicUsize::new(0));
    let v1_d = Arc::clone(&v1_disposed);
    let v2_d = Arc::clone(&v2_disposed);

    let components = ComponentMap::new();
    components.register(
        "comp-v1",
        Component::with_config::<ConfigValue, _>(move |_ctx, _cfg| {
            let d = Arc::clone(&v1_d);
            Ok(EffectOutput::sync(move || {
                d.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
        })
        .with_name("comp-v1"),
    );
    components.register(
        "comp-v2",
        Component::with_config::<ConfigValue, _>(move |_ctx, _cfg| {
            let d = Arc::clone(&v2_d);
            Ok(EffectOutput::sync(move || {
                d.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
        })
        .with_name("comp-v2"),
    );

    // Cooperative mode: `Context::new()` has no external `Spawner`.
    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();
    assert_eq!(v1_disposed.load(Ordering::SeqCst), 0);
    assert_eq!(v2_disposed.load(Ordering::SeqCst), 0);

    // 1. Replace `a` (comp-v1) with `a2` (comp-v2) via `refresh()` without calling `settle()`.
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v2, WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    assert_eq!(
        v1_disposed.load(Ordering::SeqCst),
        1,
        "replaced plugin's disposer must run eagerly during refresh() without settle()"
    );
    assert_eq!(v2_disposed.load(Ordering::SeqCst), 0);

    // 2. Remove `a2` (comp-v2) via `refresh()` without calling `settle()`.
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v3, WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    assert_eq!(
        v2_disposed.load(Ordering::SeqCst),
        1,
        "removed plugin's disposer must run eagerly during refresh() without settle()"
    );

    // 3. Remove `b` (comp-v1) via `remove()` + `flush()` without calling `settle()`.
    include.remove("b").unwrap();
    include.flush().await.unwrap();
    assert_eq!(
        v1_disposed.load(Ordering::SeqCst),
        2,
        "journal-removed plugin's disposer must run eagerly during flush() without settle()"
    );

    // Calling `settle()` afterwards must not double-dispose any already-disposed plugin.
    include.settle().await.unwrap();
    assert_eq!(v1_disposed.load(Ordering::SeqCst), 2);
    assert_eq!(v2_disposed.load(Ordering::SeqCst), 1);

    include.dispose().await.unwrap();
}

#[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
#[tokio::test]
async fn wasm_host_disabled_rejects_unregistered_wasm_across_import_apply_and_spawn() {
    use cordis_include::{GroupAction, SpecHostBoundary as _};
    use cordis_spec::GROUP_NAME;

    let spawned_sentinel = Arc::new(AtomicUsize::new(0));
    let spawned_sentinel_cb = Arc::clone(&spawned_sentinel);
    let components = ComponentMap::new();
    components.register(
        "sentinel",
        Component::with_config::<ConfigValue, _>(move |_ctx, _cfg| {
            spawned_sentinel_cb.fetch_add(1, Ordering::SeqCst);
            Ok(EffectOutput::None)
        })
        .with_name("sentinel"),
    );
    components.register(
        "registered.wasm",
        Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("registered.wasm"),
    );

    let ctx = Context::new();
    let spawner = build_spec_spawner(components.clone());
    let group = Group::new(ctx.clone(), Arc::clone(&spawner));
    let mut host = NativeSpecHost::new(group.clone(), components.clone());

    // 1. import_module rejects unregistered `.wasm` (including escaping paths) with WASM_HOST_DISABLED,
    //    while preserving registered components (even `.wasm`-named), `@cordisjs/group`, and NATIVE_MODULE_REJECTED.
    for spec in ["./plugin.wasm", "../escape.wasm", "/abs/plugin.wasm"] {
        let err = host
            .import_module(spec, Some("file:///workspace/"))
            .expect_err("unregistered .wasm specifier must fail when wasm-host is disabled");
        assert_eq!(err.code, "WASM_HOST_DISABLED");
    }
    assert!(host.import_module("registered.wasm", None).is_ok());
    assert!(host.import_module(GROUP_NAME, None).is_ok());
    let native_err = host
        .import_module("addon.so", None)
        .expect_err("native library must still be rejected");
    assert_eq!(native_err.code, "NATIVE_MODULE_REJECTED");

    // 2. apply_group_actions rejects top-level and nested `@cordisjs/group` `.wasm` entries
    //    with WASM_HOST_DISABLED BEFORE mutating any sibling/group fibers.
    let top_level_actions = vec![
        GroupAction::Create {
            id: "s1".to_owned(),
            config: ConfigValue::object(vec![
                ("id".to_owned(), ConfigValue::String("s1".to_owned())),
                (
                    "name".to_owned(),
                    ConfigValue::String("sentinel".to_owned()),
                ),
            ]),
        },
        GroupAction::Create {
            id: "w1".to_owned(),
            config: ConfigValue::object(vec![
                ("id".to_owned(), ConfigValue::String("w1".to_owned())),
                (
                    "name".to_owned(),
                    ConfigValue::String("../escape.wasm".to_owned()),
                ),
            ]),
        },
    ];
    let err = host
        .apply_group_actions(&top_level_actions)
        .expect_err("top-level unregistered .wasm must fail with WASM_HOST_DISABLED");
    assert_eq!(err.code, "WASM_HOST_DISABLED");
    assert_eq!(
        spawned_sentinel.load(Ordering::SeqCst),
        0,
        "sibling component must not spawn when apply_group_actions rejects .wasm"
    );
    assert!(group.children().is_empty());

    let nested_group_actions = vec![
        GroupAction::Create {
            id: "s2".to_owned(),
            config: ConfigValue::object(vec![
                ("id".to_owned(), ConfigValue::String("s2".to_owned())),
                (
                    "name".to_owned(),
                    ConfigValue::String("sentinel".to_owned()),
                ),
            ]),
        },
        GroupAction::Create {
            id: "g1".to_owned(),
            config: ConfigValue::object(vec![
                ("id".to_owned(), ConfigValue::String("g1".to_owned())),
                (
                    "name".to_owned(),
                    ConfigValue::String(GROUP_NAME.to_owned()),
                ),
                (
                    "config".to_owned(),
                    ConfigValue::Array(vec![ConfigValue::object(vec![
                        ("id".to_owned(), ConfigValue::String("nested-w".to_owned())),
                        (
                            "name".to_owned(),
                            ConfigValue::String("./nested.wasm".to_owned()),
                        ),
                    ])]),
                ),
            ]),
        },
    ];
    let err = host
        .apply_group_actions(&nested_group_actions)
        .expect_err("nested @cordisjs/group .wasm must fail with WASM_HOST_DISABLED");
    assert_eq!(err.code, "WASM_HOST_DISABLED");
    assert_eq!(
        spawned_sentinel.load(Ordering::SeqCst),
        0,
        "sibling component must not spawn when nested group contains .wasm"
    );
    assert!(group.children().is_empty());

    // Disabled `.wasm` declarations and registered `.wasm`-named components remain allowed.
    let disabled_and_registered_actions = vec![
        GroupAction::Create {
            id: "w-disabled".to_owned(),
            config: ConfigValue::object(vec![
                (
                    "id".to_owned(),
                    ConfigValue::String("w-disabled".to_owned()),
                ),
                (
                    "name".to_owned(),
                    ConfigValue::String("./disabled.wasm".to_owned()),
                ),
                ("disabled".to_owned(), ConfigValue::Bool(true)),
            ]),
        },
        GroupAction::Create {
            id: "w-reg".to_owned(),
            config: ConfigValue::object(vec![
                ("id".to_owned(), ConfigValue::String("w-reg".to_owned())),
                (
                    "name".to_owned(),
                    ConfigValue::String("registered.wasm".to_owned()),
                ),
            ]),
        },
    ];
    host.apply_group_actions(&disabled_and_registered_actions)
        .expect("disabled .wasm and registered native component must succeed");

    // 3. Direct spawn_decl_fiber (via SpecSpawner) rejects enabled unregistered `.wasm` with WASM_HOST_DISABLED.
    let noop_commit: CommitHook = Arc::new(|_fiber, _next| {});
    let enabled_wasm_decl = ConfigValue::object(vec![
        ("id".to_owned(), ConfigValue::String("direct-w".to_owned())),
        (
            "name".to_owned(),
            ConfigValue::String("./direct.wasm".to_owned()),
        ),
    ]);
    let spawn_err = match spawner(&ctx, enabled_wasm_decl, Arc::clone(&noop_commit)) {
        Ok(_) => panic!("direct spawner must reject unregistered .wasm with WASM_HOST_DISABLED"),
        Err(err) => err,
    };
    assert!(
        spawn_err.to_string().contains("WASM_HOST_DISABLED"),
        "expected WASM_HOST_DISABLED, got: {spawn_err}"
    );

    // 4. End-to-end Include::start rejects `.wasm` config with WASM_HOST_DISABLED.
    let yaml = "- id: s\n  name: sentinel\n- id: w\n  name: ./plugin.wasm\n";
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);
    let err = match Include::start(
        Context::new(),
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    {
        Ok(_) => panic!("Include::start must reject .wasm when wasm-host is disabled"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("WASM_HOST_DISABLED"),
        "expected WASM_HOST_DISABLED from Include::start, got: {err}"
    );
    assert_eq!(spawned_sentinel.load(Ordering::SeqCst), 0);

    group.dispose().await;
}
