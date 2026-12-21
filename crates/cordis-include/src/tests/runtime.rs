use super::*;

#[tokio::test]
async fn pending_specs_batches_multiple_pending_children_and_returns_empty_when_ready() {
    let yaml = r#"- id: active-1
  name: ready-comp
- id: grp
  name: "@cordisjs/group"
  config: !!raw []
- id: p-zeta
  name: needs-db
- id: p-alpha
  name: needs-cache
"#;
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);

    let ctx = Context::new();
    ctx.provide_named("database", Arc::new(1u32)).unwrap();
    ctx.provide_named("cache", Arc::new(2u32)).unwrap();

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
    components.register(
        "needs-cache",
        Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("needs-cache")
            .with_inject(Inject::from_names(["cahce"])),
    );

    let include = Include::start(
        ctx.clone(),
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
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].id, "p-alpha");
    assert_eq!(pending[0].name, "needs-cache");
    assert_eq!(pending[0].missing, vec!["cahce".to_owned()]);
    assert_eq!(
        pending[0].suggestions.get("cahce"),
        Some(&vec!["cache".to_owned()])
    );
    assert_eq!(pending[1].id, "p-zeta");
    assert_eq!(pending[1].name, "needs-db");
    assert_eq!(pending[1].missing, vec!["databse".to_owned()]);
    assert_eq!(
        pending[1].suggestions.get("databse"),
        Some(&vec!["database".to_owned()])
    );

    // Verify exact parity with per-fiber `get_pending_diagnostic`.
    for (id, fiber) in include.children() {
        if let Some(single) = ctx.components().get_pending_diagnostic(&fiber) {
            let batched = pending
                .iter()
                .find(|d| d.id == id)
                .expect("pending child present in batched pending_specs");
            assert_eq!(batched.component, single.name);
            assert_eq!(batched.missing, single.missing);
            assert_eq!(batched.suggestions, single.suggestions);
            assert_eq!(batched.cycle, single.cycle);
        }
    }

    // Satisfy both missing services -> pending_specs() takes early-return empty path.
    ctx.provide_named("databse", Arc::new(3u32)).unwrap();
    ctx.provide_named("cahce", Arc::new(4u32)).unwrap();
    include.settle().await.unwrap();
    assert!(include.pending_specs().is_empty());

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn per_spec_isolate_local_global_and_live_updates() {
    let yaml_v1 = r#"- id: isolated-local-a
  name: realm-probe
  isolate:
    db: true
- id: isolated-local-b
  name: realm-probe
  isolate:
    db: true
- id: shared-a
  name: realm-probe
  isolate:
    db: sandbox
- id: shared-group
  name: "@cordisjs/group"
  config:
    - id: shared-b
      name: realm-probe
      isolate:
        db: sandbox
- id: unisolated
  name: realm-probe
"#;
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

    let root_ctx = Context::new();
    root_ctx
        .provide_named("db", Arc::new("root-db".to_owned()))
        .unwrap();
    let root_realm = root_ctx.realm_of("db").unwrap();

    let observed: Arc<Mutex<HashMap<String, Vec<Option<cordis_core::RealmId>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let observed_ref = Arc::clone(&observed);

    let components = ComponentMap::new();
    components.register(
        "realm-probe",
        Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
            let id = cfg
                .get("id")
                .and_then(ConfigValue::as_str)
                .unwrap_or_default()
                .to_owned();
            let realm = ctx.realm_of("db");
            lock(&observed_ref).entry(id).or_default().push(realm);
            Ok(EffectOutput::None)
        })
        .with_name("realm-probe"),
    );

    let include = Include::start(
        root_ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    let (local_a, local_b, shared_a, shared_b, unisolated) = {
        let map = lock(&observed);
        (
            map["isolated-local-a"][0].unwrap(),
            map["isolated-local-b"][0].unwrap(),
            map["shared-a"][0].unwrap(),
            map["shared-b"][0].unwrap(),
            map["unisolated"][0].unwrap(),
        )
    };

    assert_eq!(unisolated, root_realm);
    assert_ne!(local_a, root_realm);
    assert_ne!(local_b, root_realm);
    assert_ne!(local_a, local_b, "local isolates must be distinct per spec");
    assert_ne!(shared_a, root_realm);
    assert_eq!(
        shared_a, shared_b,
        "named global isolate labels must share the same RealmId across siblings and nested groups"
    );

    // Live update: move `shared-a` to a different label, then remove isolation.
    let yaml_v2 = r#"- id: shared-a
  name: realm-probe
  isolate:
    db: other-sandbox
"#;
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v2, WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();

    let shared_a_v2 = lock(&observed)["shared-a"][1].unwrap();
    assert_ne!(shared_a_v2, shared_a);
    assert_ne!(shared_a_v2, root_realm);

    // Remove `isolate` from `shared-a` -> returns to root realm.
    let yaml_v3 = r#"- id: shared-a
  name: realm-probe
"#;
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v3, WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();

    let shared_a_v3 = lock(&observed)["shared-a"][2].unwrap();
    assert_eq!(shared_a_v3, root_realm);

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn per_spec_intercept_attaches_typed_fs_intercept_and_generic_metadata_with_live_updates() {
    #[derive(Clone)]
    struct CustomSvc;
    impl cordis_core::Service for CustomSvc {
        const NAME: &'static str = "custom:svc";
        type Metadata = Option<ConfigValue>;
    }

    let yaml_v1 = r#"- id: fs-sandboxed
  name: fs-probe
  intercept:
    std:fs:
      root: memory:///sandbox-a
      readonly: true
    custom:svc:
      prefix: /v1
- id: fs-sibling
  name: fs-probe
"#;
    let (fs, _mem) = setup_memory_fs(vec![
        ("cordis.yml", yaml_v1),
        ("sandbox-a/hello.txt", "from-a"),
        ("sandbox-b/hello.txt", "from-b"),
        ("secret.txt", "top-secret"),
    ]);

    let ctx = Context::new();
    ctx.provide(Arc::new(fs.clone())).unwrap();
    ctx.provide(Arc::new(CustomSvc)).unwrap();

    struct ProbeResult {
        id: String,
        read_a: String,
        secret_allowed: bool,
        write_allowed: bool,
        custom_prefix: Option<String>,
    }
    let results: Arc<Mutex<Vec<ProbeResult>>> = Arc::new(Mutex::new(Vec::new()));
    let results_ref = Arc::clone(&results);

    let components = ComponentMap::new();
    components.register(
        "fs-probe",
        Component::with_config_async::<ConfigValue, _>(move |child_ctx, cfg| {
            let results_ref = Arc::clone(&results_ref);
            Box::pin(async move {
                let id = cfg
                    .get("id")
                    .and_then(ConfigValue::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let scoped_fs = child_ctx.get_service::<Fs>().expect("std:fs provided");
                let derived_fs = Fs::from_scoped(&scoped_fs).unwrap();

                let read_a = derived_fs
                    .file(PathInput::from("memory:///sandbox-a/hello.txt"))
                    .unwrap()
                    .text(None)
                    .await
                    .ok()
                    .unwrap_or_default();
                let secret_allowed = derived_fs
                    .file(PathInput::from("memory:///secret.txt"))
                    .unwrap()
                    .text(None)
                    .await
                    .is_ok();
                let write_allowed = derived_fs
                    .file(PathInput::from("memory:///sandbox-a/out.txt"))
                    .unwrap()
                    .write("nope", WriteOptions::default())
                    .await
                    .is_ok();

                let scoped_custom = child_ctx
                    .get_service::<CustomSvc>()
                    .expect("custom:svc provided");
                let custom_meta = scoped_custom.resolve_intercept();
                let custom_prefix = custom_meta
                    .as_ref()
                    .and_then(|v| v.get("prefix"))
                    .and_then(ConfigValue::as_str)
                    .map(str::to_owned);

                lock(&results_ref).push(ProbeResult {
                    id,
                    read_a,
                    secret_allowed,
                    write_allowed,
                    custom_prefix,
                });
                Ok(EffectOutput::None)
            })
        })
        .with_name("fs-probe"),
    );

    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    {
        let res = lock(&results);
        let sandboxed = res.iter().find(|r| r.id == "fs-sandboxed").unwrap();
        assert_eq!(sandboxed.read_a, "from-a");
        assert!(
            !sandboxed.secret_allowed,
            "sandboxed spec must not read outside root"
        );
        assert!(
            !sandboxed.write_allowed,
            "readonly FsIntercept must deny writes"
        );
        assert_eq!(sandboxed.custom_prefix.as_deref(), Some("/v1"));

        let sibling = res.iter().find(|r| r.id == "fs-sibling").unwrap();
        assert_eq!(sibling.read_a, "from-a");
        assert!(
            sibling.secret_allowed,
            "unintercepted sibling must remain unaffected"
        );
        assert!(sibling.custom_prefix.is_none());
    }

    // Live update: change intercept root to sandbox-b and custom prefix to /v2.
    lock(&results).clear();
    let yaml_v2 = r#"- id: fs-sandboxed
  name: fs-probe
  intercept:
    std:fs:
      root: memory:///sandbox-b
    custom:svc:
      prefix: /v2
"#;
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v2, WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();

    {
        let res = lock(&results);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].id, "fs-sandboxed");
        assert!(res[0].read_a.is_empty(), "sandbox-a must now be denied");
        assert!(!res[0].secret_allowed, "secret.txt must still be denied");
        assert_eq!(res[0].custom_prefix.as_deref(), Some("/v2"));
    }

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn universal_inject_gates_native_and_nested_group_and_reloads_on_dependency_loss() {
    let yaml = r#"- id: native-gated
  name: plain-comp
  inject:
    - gate-svc
- id: group-gated
  name: "@cordisjs/group"
  inject:
    - gate-svc
  config:
    - id: child-in-group
      name: plain-comp
"#;
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);

    let ctx = Context::new();
    let starts = Arc::new(AtomicUsize::new(0));
    let disposals = Arc::new(AtomicUsize::new(0));
    let s = Arc::clone(&starts);
    let d = Arc::clone(&disposals);

    let components = ComponentMap::new();
    components.register(
        "plain-comp",
        Component::with_config::<ConfigValue, _>(move |_ctx, _cfg| {
            s.fetch_add(1, Ordering::SeqCst);
            let d = Arc::clone(&d);
            Ok(EffectOutput::sync(move || {
                d.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
        })
        .with_name("plain-comp"),
    );

    let include = Include::start(
        ctx.clone(),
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

    assert_eq!(starts.load(Ordering::SeqCst), 0);
    let pending = include.pending_specs();
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].id, "group-gated");
    assert_eq!(pending[0].missing, vec!["gate-svc".to_owned()]);
    assert_eq!(pending[1].id, "native-gated");
    assert_eq!(pending[1].missing, vec!["gate-svc".to_owned()]);

    // Provide `gate-svc` from a removable provider fiber.
    let provider_comp = Component::new(|p_ctx| {
        let disp = p_ctx.provide_named("gate-svc", Arc::new(1u32))?;
        Ok(EffectOutput::from(disp))
    })
    .with_name("gate-provider");

    let provider_fiber = ctx.use_component(provider_comp.clone()).unwrap();
    provider_fiber.await_active().await.unwrap();
    include.settle().await.unwrap();

    assert!(include.pending_specs().is_empty());
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    assert_eq!(disposals.load(Ordering::SeqCst), 0);

    // Dispose provider -> both native and nested group unload.
    provider_fiber.dispose().await.unwrap();
    include.settle().await.unwrap();
    assert_eq!(disposals.load(Ordering::SeqCst), 2);
    assert_eq!(include.pending_specs().len(), 2);

    // Re-provide -> both reload.
    let provider_fiber_2 = ctx.use_component(provider_comp).unwrap();
    provider_fiber_2.await_active().await.unwrap();
    include.settle().await.unwrap();
    assert!(include.pending_specs().is_empty());
    assert_eq!(starts.load(Ordering::SeqCst), 4);

    include.dispose().await.unwrap();
    provider_fiber_2.dispose().await.unwrap();
}

#[tokio::test]
async fn live_disabled_toggles_spawn_and_dispose_native_and_group_without_writeback() {
    let yaml_disabled = r#"- id: a
  name: toggleable
  disabled: true
- id: grp
  name: "@cordisjs/group"
  disabled: true
  config:
    - id: child
      name: toggleable
"#;
    let yaml_enabled = r#"- id: a
  name: toggleable
  disabled: false
- id: grp
  name: "@cordisjs/group"
  disabled: false
  config:
    - id: child
      name: toggleable
"#;
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_disabled)]);

    let starts = Arc::new(AtomicUsize::new(0));
    let disposals = Arc::new(AtomicUsize::new(0));
    let s = Arc::clone(&starts);
    let d = Arc::clone(&disposals);

    let components = ComponentMap::new();
    components.register(
        "toggleable",
        Component::with_config::<ConfigValue, _>(move |_ctx, _cfg| {
            s.fetch_add(1, Ordering::SeqCst);
            let d = Arc::clone(&d);
            Ok(EffectOutput::sync(move || {
                d.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
        })
        .with_name("toggleable"),
    );

    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();
    assert_eq!(starts.load(Ordering::SeqCst), 0);
    assert!(!include.has_pending_write());

    // Toggle disabled: true -> false
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_enabled, WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    assert_eq!(disposals.load(Ordering::SeqCst), 0);
    assert!(!include.has_pending_write());

    // Toggle disabled: false -> true (must dispose both without triggering self-disposal write-back!)
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_disabled, WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();
    assert_eq!(disposals.load(Ordering::SeqCst), 2);
    assert!(
        !include.has_pending_write(),
        "declarative disabled teardown must not trigger CommitHook write-back"
    );

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn commit_hook_persists_self_update_and_self_disposal_without_duplicate_reloads() {
    let yaml = r#"- id: self-updater
  name: mutator
  config:
    value: 1
- id: grp
  name: "@cordisjs/group"
  config: !!raw
    - id: nested-self-updater
      name: mutator
      config:
        value: 10
"#;
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);

    let fibers: Arc<Mutex<HashMap<String, cordis_core::Fiber>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let update_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let fibers_ref = Arc::clone(&fibers);
    let counts_ref = Arc::clone(&update_counts);

    let components = ComponentMap::new();
    components.register(
        "mutator",
        Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
            let id = cfg
                .get("id")
                .and_then(ConfigValue::as_str)
                .unwrap_or_default()
                .to_owned();
            lock(&fibers_ref).insert(id.clone(), ctx.fiber().clone());
            let counts_update = Arc::clone(&counts_ref);
            ctx.fiber().on_update(move |_next, _restart| {
                *lock(&counts_update).entry(id.clone()).or_insert(0) += 1;
                Box::pin(async { Ok(()) })
            })?;
            Ok(EffectOutput::None)
        })
        .with_name("mutator"),
    );

    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();
    assert!(!include.has_pending_write());

    // 1. Top-level inner fiber self-updates its config -> CommitHook marks Include dirty.
    let top_fiber = lock(&fibers)["self-updater"].clone();
    let next_top_cfg = ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(42))]);
    top_fiber.update(Arc::new(next_top_cfg)).await.unwrap();
    assert!(
        include.has_pending_write(),
        "self-update must mark Include dirty for journal write-back"
    );
    assert_eq!(lock(&update_counts).get("self-updater").copied(), Some(1));

    // 2. Nested group child self-updates its config.
    let nested_fiber = lock(&fibers)["nested-self-updater"].clone();
    let next_nested_cfg = ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(99))]);
    nested_fiber
        .update(Arc::new(next_nested_cfg))
        .await
        .unwrap();
    assert_eq!(
        lock(&update_counts).get("nested-self-updater").copied(),
        Some(1)
    );

    // Flushing writes both self-updates to disk WITHOUT triggering duplicate reloads.
    include.settle().await.unwrap();
    assert!(!include.has_pending_write());
    assert_eq!(
        lock(&update_counts).get("self-updater").copied(),
        Some(1),
        "journal write-back must not trigger duplicate reload on top-level fiber"
    );
    assert_eq!(
        lock(&update_counts).get("nested-self-updater").copied(),
        Some(1),
        "journal write-back must not trigger duplicate reload on nested fiber"
    );

    let persisted = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(persisted.contains("value: 42"), "persisted:\n{persisted}");
    assert!(persisted.contains("value: 99"), "persisted:\n{persisted}");

    // 3. Inner fiber self-disposes -> CommitHook persists `disabled: true`.
    top_fiber.dispose().await.unwrap();
    assert!(
        include.has_pending_write(),
        "self-disposal must mark Include dirty to persist disabled: true"
    );
    include.settle().await.unwrap();
    assert!(!include.has_pending_write());

    let persisted_after_dispose = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(
        persisted_after_dispose.contains("disabled: true"),
        "self-disposal must persist disabled: true:\n{persisted_after_dispose}"
    );

    include.dispose().await.unwrap();
}
