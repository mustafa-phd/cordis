use std::collections::BTreeMap;
use std::sync::Arc;

use cordis_config_core::ConfigValue;
use cordis_core::{Context, FiberState};
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{Fs, FsProvider};
use cordis_include::{ComponentMap, Include, IncludeConfig};
use cordis_wasm_host::{WasmPluginLoader, WasmTrustPolicy};

use crate::helpers::{TempDir, build_config_echo_plugin_wasm};

#[tokio::test]
async fn include_compiles_declarative_wasm_plugin_passes_postcard_config_and_reaches_active() {
    let temp = TempDir::new("wasm-decl");
    let wasm_path = temp.path.join("echo-config.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    let yaml = format!(
        "- id: wasm-echo\n  name: {}\n  config:\n    greeting: hello-wasm\n    retries: 3\n",
        wasm_path.display()
    );

    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let include = Include::start_with_wasm_loader(
        ctx,
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        ComponentMap::new(),
        loader,
        None,
    )
    .await
    .unwrap();

    include.settle().await.unwrap();

    // Verify child fiber reached FiberState::Active.
    let children = include.children();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].0, "wasm-echo");
    assert_eq!(children[0].1.state(), FiberState::Active);

    // Verify canonical path was recorded in WasmPluginTable and lifecycle.init received postcard config.
    let table = include.wasm_plugins();
    assert_eq!(table.len(), 1);
    assert_eq!(table.paths(), vec![canonical_path.clone()]);

    let active = table
        .get(&canonical_path)
        .expect("active wasm plugin recorded");
    let handle = active
        .observer
        .latest_handle()
        .expect("plugin initialized with handle");
    let echoed_cfg: ConfigValue = handle
        .decode_init_output()
        .expect("init output must decode as postcard ConfigValue");
    assert_eq!(
        echoed_cfg.get("greeting").and_then(ConfigValue::as_str),
        Some("hello-wasm")
    );
    assert_eq!(echoed_cfg.get("retries"), Some(&ConfigValue::Int(3)));

    include.dispose().await.unwrap();
    assert!(
        active.observer.drop_tracker().all_dropped(),
        "Wasmtime store should drop cleanly on Include::dispose"
    );
}

#[tokio::test]
async fn disabling_or_removing_declarative_wasm_plugin_evicts_table_entry_with_refcount() {
    let temp = TempDir::new("wasm-evict");
    let wasm_path = temp.path.join("evictable.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    // Two declarations sharing the same `.wasm` binary verify reference-counted O(1) removal.
    let yaml_both = format!(
        "- id: wasm-a\n  name: {p}\n- id: wasm-b\n  name: {p}\n",
        p = wasm_path.display()
    );
    let yaml_a_disabled = format!(
        "- id: wasm-a\n  name: {p}\n  disabled: true\n- id: wasm-b\n  name: {p}\n",
        p = wasm_path.display()
    );
    let yaml_empty = "[]\n";

    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml_both));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let include = Include::start_with_wasm_loader(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        ComponentMap::new(),
        loader,
        None,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    let table = include.wasm_plugins();
    assert_eq!(table.len(), 1);
    assert!(table.get(&canonical_path).is_some());

    // Disable wasm-a: wasm-b still references the path, so the table entry stays present.
    fs.file(cordis_fs::PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_a_disabled, cordis_fs::WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();
    assert_eq!(
        table.len(),
        1,
        "shared .wasm path must stay recorded while another fiber still references it"
    );

    // Remove both declarations: refcount reaches 0 and entry is evicted automatically in O(1).
    fs.file(cordis_fs::PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_empty, cordis_fs::WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();
    assert!(
        table.is_empty(),
        "WasmPluginTable must evict entry once all referencing fibers are disposed"
    );
    assert!(table.get(&canonical_path).is_none());

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn declarative_wasm_plugin_receives_declared_inject_capabilities() {
    let temp = TempDir::new("wasm-inject");
    let wasm_path = temp.path.join("injected.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    let yaml = format!(
        "- id: wasm-needs-db\n  name: {}\n  inject:\n    - database\n",
        wasm_path.display()
    );

    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let include = Include::start_with_wasm_loader(
        ctx.clone(),
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        ComponentMap::new(),
        loader,
        None,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    // Without `database` provided, the declarative .wasm plugin must remain Pending.
    let pending = include.pending_specs();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, "wasm-needs-db");
    assert_eq!(pending[0].missing, vec!["database".to_owned()]);
    assert!(include.wasm_plugins().is_empty());

    // Provide `database` and settle: plugin activates with `database` in its Inject set.
    ctx.provide_named("database", Arc::new(42u32)).unwrap();
    include.settle().await.unwrap();

    assert!(include.pending_specs().is_empty());
    let children = include.children();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].1.state(), FiberState::Active);

    let active = include
        .wasm_plugins()
        .get(&canonical_path)
        .expect("plugin recorded once active");
    assert!(
        active.component.inject_deps().contains("database"),
        "declared inject capability must reach the compiled WASM component"
    );

    include.dispose().await.unwrap();
    assert!(include.wasm_plugins().is_empty());
}

#[tokio::test]
async fn apply_isolate_plan_enforces_context_isolation_realms() {
    use cordis_config_core::{GroupAction, IsolatePlan, NewLocalRealm, SpecHostBoundary as _};
    use cordis_core::{Component, EffectOutput, Inject};
    use cordis_include::{ActiveIsolateMap, NativeSpecHost};
    use std::sync::Mutex;

    let root_ctx = Context::new();
    root_ctx.provide_named("db", Arc::new(1u32)).unwrap();

    let components = ComponentMap::new();
    components.register(
        "db-consumer",
        Component::new(|_ctx| Ok(EffectOutput::None))
            .with_name("db-consumer")
            .with_inject(Inject::from_names(["db"])),
    );

    let isolates: ActiveIsolateMap = Arc::new(Mutex::new(BTreeMap::new()));
    let spawner = cordis_include::build_spec_spawner(components.clone());
    // Use NativeSpecHost with a group whose spawner shares `isolates` via Include's wiring,
    // and also verify direct NativeSpecHost::apply_isolate_plan realm enforcement.
    let group = cordis_include::Group::new(root_ctx.clone(), spawner);
    let mut host = NativeSpecHost::new(group, components.clone()).with_active_isolates(isolates);

    let mut own_entries = BTreeMap::new();
    own_entries.insert("db".to_owned(), 100);
    let plan = IsolatePlan {
        new_local_realms: vec![NewLocalRealm {
            name: "db".to_owned(),
            realm_id: 100,
        }],
        new_global_realms: Vec::new(),
        new_own_entries: own_entries,
        transfers: Vec::new(),
        notifications: Vec::new(),
        warnings: Vec::new(),
    };

    host.apply_isolate_plan(&plan).unwrap();

    let isolated_realm = host
        .isolated_realm("db")
        .expect("isolated realm must be recorded for `db`");
    assert_eq!(host.effective_ctx().realm_of("db"), Some(isolated_realm));
    assert_ne!(
        host.effective_ctx().realm_of("db"),
        root_ctx.realm_of("db"),
        "isolated context must have a distinct RealmId from root_ctx"
    );

    // A fiber spawned in `host.effective_ctx()` cannot see root_ctx's `db` until provided in the isolated realm.
    let fiber = host
        .effective_ctx()
        .use_component(components.get("db-consumer").unwrap())
        .unwrap();
    assert_eq!(fiber.state(), FiberState::Pending);

    host.effective_ctx()
        .provide_named("db", Arc::new(2u32))
        .unwrap();
    assert_eq!(fiber.settle().await, cordis_core::FiberSnapshot::Active);

    // Verify GroupAction still works through NativeSpecHost.
    host.apply_group_actions(&[GroupAction::Remove {
        id: "nonexistent".to_owned(),
    }])
    .unwrap();
    assert_eq!(host.applied_isolates().len(), 1);
}

#[tokio::test]
async fn live_disabled_toggle_spawns_and_evicts_declarative_wasm_plugin() {
    let temp = TempDir::new("wasm-live-disabled");
    let wasm_path = temp.path.join("toggle.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    let yaml_disabled = format!(
        "- id: wasm-toggle\n  name: {}\n  disabled: true\n",
        wasm_path.display()
    );
    let yaml_enabled = format!(
        "- id: wasm-toggle\n  name: {}\n  disabled: false\n",
        wasm_path.display()
    );

    let mut tree = BTreeMap::new();
    tree.insert(
        "cordis.yml".to_owned(),
        MemoryTree::text(yaml_disabled.clone()),
    );
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let include = Include::start_with_wasm_loader(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        ComponentMap::new(),
        loader,
        None,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    let table = include.wasm_plugins();
    assert!(
        table.is_empty(),
        "initially disabled .wasm plugin must not be compiled or recorded"
    );

    // Enable: disabled true -> false
    fs.file(cordis_fs::PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_enabled, cordis_fs::WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();
    assert!(
        table.get(&canonical_path).is_some(),
        "enabling disabled .wasm plugin must compile and record it"
    );

    // Disable again: disabled false -> true
    fs.file(cordis_fs::PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_disabled, cordis_fs::WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();
    assert!(
        table.is_empty(),
        "disabling active .wasm plugin must dispose and evict it"
    );

    include.dispose().await.unwrap();
}
