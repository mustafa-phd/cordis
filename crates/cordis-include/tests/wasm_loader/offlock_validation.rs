use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::{Component, Context, EffectOutput, FiberState};
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{Fs, FsProvider, LocalFs};
use cordis_include::{
    ChangeValue, ComponentMap, Group, Include, IncludeConfig, NativeSpecHost, ParentTarget,
    WasmPluginTable, build_spec_spawner_with_wasm,
};
use cordis_include::{GroupAction, SpecHostBoundary as _};
use cordis_package_wasm::{WasmPluginLoader, WasmTrustPolicy};
use cordis_spec::ConfigValue;
use url::Url;

use crate::helpers::{TempDir, build_config_echo_plugin_wasm};

fn local_fs() -> Fs {
    let fs = Fs::new();
    let guard = fs.mount("file:", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>);
    std::mem::forget(guard);
    fs
}

#[tokio::test]
async fn offlock_prevalidation_handles_nested_groups_and_fails_fast_before_spawning_siblings() {
    let parent = TempDir::new("wasm-offlock-nested");
    let workspace = parent.path.join("workspace");
    let outside = parent.path.join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let wasm_bytes = build_config_echo_plugin_wasm();
    let good_wasm = workspace.join("nested_good.wasm");
    let outside_wasm = outside.join("escape.wasm");
    std::fs::write(&good_wasm, &wasm_bytes).unwrap();
    std::fs::write(&outside_wasm, &wasm_bytes).unwrap();
    let canonical_good = std::fs::canonicalize(&good_wasm).unwrap();

    // 1. Valid nested @cordisjs/group plugin loads cleanly via off-lock pre-validation.
    let ok_config = workspace.join("cordis.yml");
    let ok_yaml = r#"- id: grp
  name: "@cordisjs/group"
  config:
    - id: inner-wasm
      name: ./nested_good.wasm
"#;
    std::fs::write(&ok_config, ok_yaml).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let include = Include::start_with_wasm_loader(
        Context::new(),
        local_fs(),
        IncludeConfig {
            path: Url::from_file_path(&ok_config).unwrap().to_string(),
            watch: false,
            ..IncludeConfig::default()
        },
        ComponentMap::new(),
        loader,
        None,
    )
    .await
    .expect("valid nested group .wasm plugin must load");
    include.settle().await.unwrap();
    include.ctx().flush().await;

    assert!(include.wasm_plugins().get(&canonical_good).is_some());
    include.dispose().await.unwrap();

    // 2. Escaping specifier inside a nested @cordisjs/group fails off-lock before any sibling spawns.
    let spawn_count = Arc::new(AtomicUsize::new(0));
    let spawn_count_comp = Arc::clone(&spawn_count);
    let components = ComponentMap::new();
    components.register(
        "sentinel",
        Component::new(move |_ctx| {
            spawn_count_comp.fetch_add(1, Ordering::SeqCst);
            Ok(EffectOutput::None)
        })
        .with_name("sentinel"),
    );

    let bad_config = workspace.join("cordis-bad.yml");
    let bad_yaml = r#"- id: first-sentinel
  name: sentinel
- id: grp
  name: "@cordisjs/group"
  config:
    - id: nested-escape
      name: ../outside/escape.wasm
"#;
    std::fs::write(&bad_config, bad_yaml).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let err = match Include::start_with_wasm_loader(
        Context::new(),
        local_fs(),
        IncludeConfig {
            path: Url::from_file_path(&bad_config).unwrap().to_string(),
            watch: false,
            ..IncludeConfig::default()
        },
        components,
        loader,
        None,
    )
    .await
    {
        Ok(_) => panic!("escaping nested group .wasm specifier must be rejected"),
        Err(err) => err,
    };

    assert!(
        err.to_string().contains("WASM_PATH_OUTSIDE_BASE_DIR"),
        "expected WASM_PATH_OUTSIDE_BASE_DIR, got: {err}"
    );
    assert_eq!(
        spawn_count.load(Ordering::SeqCst),
        0,
        "escaping nested group .wasm plugin must fail before spawning sibling components"
    );
}

#[tokio::test]
async fn live_in_place_update_revalidates_wasm_config_schema_and_direct_host_fallback_works() {
    let temp = TempDir::new("wasm-live-update-and-fallback");
    let wasm_path = temp.path.join("echo.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    // Part A: Live in-place update via Include::update must still reject config_schema violations.
    let yaml = format!(
        r#"- id: echo
  name: {wasm}
  config_schema:
    strict: true
    fields:
      count:
        type: int
        required: true
  config:
    count: 1
"#,
        wasm = wasm_path.display()
    );
    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let include = Include::start_with_wasm_loader(
        Context::new(),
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
    assert_eq!(include.children()[0].1.state(), FiberState::Active);

    // Attempt an invalid in-place update (string instead of int) -> rejected by validation.
    let update_err = include
        .update(
            "echo",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "count".to_owned(),
                    ConfigValue::String("not-an-int".to_owned()),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .expect_err("invalid config_schema update must be rejected");
    assert!(
        update_err.to_string().contains("INVALID_WASM_CONFIG"),
        "expected INVALID_WASM_CONFIG, got: {update_err}"
    );
    include.dispose().await.unwrap();

    // Part B: Direct caller invoking NativeSpecHost::apply_group_actions (bypassing Include).
    let components = ComponentMap::new();
    let table = WasmPluginTable::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_module_root(temp.path.clone());
    let spawner = build_spec_spawner_with_wasm(
        components.clone(),
        Some(loader.clone()),
        table.clone(),
        Some(temp.path.clone()),
    );
    let group = Group::new(Context::new(), spawner);
    let mut host = NativeSpecHost::new(group, components)
        .with_wasm_loader(loader)
        .with_wasm_plugins(table.clone())
        .with_base_dir(temp.path.clone());

    let bad_action = GroupAction::Create {
        id: "escape".to_owned(),
        config: ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String("escape".to_owned())),
            (
                "name".to_owned(),
                ConfigValue::String("../escape.wasm".to_owned()),
            ),
        ]),
    };
    let err = host
        .apply_group_actions(&[bad_action])
        .expect_err("direct apply_group_actions must reject escaping specifier");
    assert_eq!(err.code, "WASM_PATH_OUTSIDE_BASE_DIR");

    let ok_action = GroupAction::Create {
        id: "direct-ok".to_owned(),
        config: ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String("direct-ok".to_owned())),
            (
                "name".to_owned(),
                ConfigValue::String("./echo.wasm".to_owned()),
            ),
        ]),
    };
    host.apply_group_actions(&[ok_action])
        .expect("direct apply_group_actions must succeed for valid relative .wasm");
    host.group().settle().await.unwrap();
    assert!(table.get(&canonical_path).is_some());
    host.group().dispose().await;
}

#[tokio::test]
async fn wasm_plugin_table_direct_canonical_hit_and_non_canonical_fallback() {
    let temp = TempDir::new("wasm-table-lookup");
    let wasm_path = temp.path.join("table_echo.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    // Empty table miss must return None immediately without touching the filesystem.
    let empty_table = WasmPluginTable::new();
    assert!(empty_table.get(&canonical_path).is_none());
    assert!(empty_table.remove(&canonical_path).is_none());

    let yaml = format!("- id: echo\n  name: {}\n", wasm_path.display());
    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let include = Include::start_with_wasm_loader(
        Context::new(),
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

    let table = include.wasm_plugins();
    // 1. Canonical path direct O(1) hit.
    let direct = table
        .get(&canonical_path)
        .expect("canonical lookup must hit");
    assert_eq!(direct.path, canonical_path);

    // 2. Non-canonical symlink alias fallback (on Unix).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let alias_path = temp.path.join("alias_echo.wasm");
        symlink(&wasm_path, &alias_path).unwrap();
        let via_alias = table
            .get(&alias_path)
            .expect("non-canonical symlink alias must resolve via miss fallback");
        assert_eq!(via_alias.path, canonical_path);
    }

    // 3. Delete the underlying file on disk: direct canonical lookup & remove still hit O(1)
    //    without requiring std::fs::canonicalize to succeed.
    std::fs::remove_file(&wasm_path).unwrap();
    assert!(
        table.get(&canonical_path).is_some(),
        "canonical path lookup must succeed directly from by_path without filesystem access"
    );

    // Test standalone table remove() via both non-canonical symlink and canonical path.
    let standalone = WasmPluginTable::new();
    standalone.record(direct.clone());
    assert!(
        standalone.remove(&canonical_path).is_some(),
        "canonical remove must hit directly without filesystem access"
    );
    assert!(standalone.is_empty());

    #[cfg(unix)]
    {
        // Recreate file + symlink to verify remove() fallback on non-canonical path.
        std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
        let remove_alias = temp.path.join("remove_alias.wasm");
        std::os::unix::fs::symlink(&wasm_path, &remove_alias).unwrap();
        standalone.record(direct);
        let removed = standalone
            .remove(&remove_alias)
            .expect("remove via non-canonical symlink alias must succeed via fallback");
        assert_eq!(removed.path, canonical_path);
        assert!(standalone.is_empty());
    }

    include.dispose().await.unwrap();
}
