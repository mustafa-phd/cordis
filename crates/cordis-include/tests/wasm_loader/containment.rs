use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_config_core::SpecHostBoundary as _;
use cordis_core::{Component, Context, EffectOutput, FiberState};
use cordis_fs::{Fs, FsProvider, LocalFs};
use cordis_group::Group;
use cordis_include::{ComponentMap, Include, IncludeConfig, NativeSpecHost, build_spec_spawner};
use cordis_wasm_host::{WasmPluginLoader, WasmTrustPolicy};
use url::Url;

use crate::helpers::{TempDir, build_config_echo_plugin_wasm};

fn local_fs() -> Fs {
    let fs = Fs::new();
    let guard = fs.mount("file:", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>);
    std::mem::forget(guard);
    fs
}

#[tokio::test]
async fn local_file_config_loads_valid_relative_and_nested_wasm_plugins() {
    let workspace = TempDir::new("wasm-confined-ok");
    let nested_dir = workspace.path.join("plugins").join("nested");
    std::fs::create_dir_all(&nested_dir).unwrap();

    let root_wasm = workspace.path.join("root-echo.wasm");
    let nested_wasm = nested_dir.join("nested-echo.wasm");
    let wasm_bytes = build_config_echo_plugin_wasm();
    std::fs::write(&root_wasm, &wasm_bytes).unwrap();
    std::fs::write(&nested_wasm, &wasm_bytes).unwrap();

    let canonical_root = std::fs::canonicalize(&root_wasm).unwrap();
    let canonical_nested = std::fs::canonicalize(&nested_wasm).unwrap();

    let config_path = workspace.path.join("cordis.yml");
    let yaml = r#"- id: root-plugin
  name: ./root-echo.wasm
- id: nested-plugin
  name: plugins/nested/nested-echo.wasm
"#;
    std::fs::write(&config_path, yaml).unwrap();

    let config_url = Url::from_file_path(&config_path).unwrap();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let include = Include::start_with_wasm_loader(
        Context::new(),
        local_fs(),
        IncludeConfig {
            path: config_url.to_string(),
            watch: false,
            ..IncludeConfig::default()
        },
        ComponentMap::new(),
        loader,
        None,
    )
    .await
    .expect("valid relative and nested .wasm plugins under local file:// config must load");

    include.settle().await.unwrap();

    let children = include.children();
    assert_eq!(children.len(), 2);
    for (id, fiber) in &children {
        assert_eq!(
            fiber.state(),
            FiberState::Active,
            "plugin `{id}` should reach FiberState::Active"
        );
    }

    let table = include.wasm_plugins();
    assert_eq!(table.len(), 2);
    assert!(table.get(&canonical_root).is_some());
    assert!(table.get(&canonical_nested).is_some());

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn local_file_config_rejects_escaping_wasm_specifiers_before_spawning_siblings() {
    let parent = TempDir::new("wasm-confined-escape");
    let workspace = parent.path.join("workspace");
    let outside = parent.path.join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let wasm_bytes = build_config_echo_plugin_wasm();
    let good_wasm = workspace.join("good.wasm");
    let outside_wasm = outside.join("escape.wasm");
    std::fs::write(&good_wasm, &wasm_bytes).unwrap();
    std::fs::write(&outside_wasm, &wasm_bytes).unwrap();

    let outside_url = Url::from_file_path(&outside_wasm).unwrap();
    let mut cases: Vec<(&str, String)> = vec![
        ("parent traversal", "../outside/escape.wasm".to_owned()),
        ("absolute path", outside_wasm.display().to_string()),
        ("file URL", outside_url.to_string()),
    ];

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let escape_link = workspace.join("escape-link.wasm");
        symlink(&outside_wasm, &escape_link).unwrap();
        cases.push(("symlink escape", "./escape-link.wasm".to_owned()));

        let broken_link = workspace.join("broken-link.wasm");
        symlink(outside.join("does-not-exist.wasm"), &broken_link).unwrap();
        cases.push(("broken symlink", "./broken-link.wasm".to_owned()));
    }

    for (label, bad_specifier) in cases {
        let spawn_count = Arc::new(AtomicUsize::new(0));
        let spawn_count_for_comp = Arc::clone(&spawn_count);
        let components = ComponentMap::new();
        components.register(
            "sentinel",
            Component::new(move |_ctx| {
                spawn_count_for_comp.fetch_add(1, Ordering::SeqCst);
                Ok(EffectOutput::None)
            })
            .with_name("sentinel"),
        );

        let config_path = workspace.join("cordis.yml");
        let yaml = format!(
            "- id: first-sentinel\n  name: sentinel\n- id: first-good\n  name: ./good.wasm\n- id: escaping-wasm\n  name: \"{bad}\"\n",
            bad = bad_specifier.replace('\\', "\\\\").replace('"', "\\\"")
        );
        std::fs::write(&config_path, yaml).unwrap();

        let config_url = Url::from_file_path(&config_path).unwrap();
        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

        let err = match Include::start_with_wasm_loader(
            Context::new(),
            local_fs(),
            IncludeConfig {
                path: config_url.to_string(),
                watch: false,
                ..IncludeConfig::default()
            },
            components,
            loader,
            None,
        )
        .await
        {
            Ok(_) => panic!("expected fail-fast rejection for case: {label}"),
            Err(err) => err,
        };

        assert!(
            err.to_string().contains("WASM_PATH_OUTSIDE_BASE_DIR"),
            "case `{label}` should fail with WASM_PATH_OUTSIDE_BASE_DIR, got: {err}"
        );
        assert_eq!(
            spawn_count.load(Ordering::SeqCst),
            0,
            "case `{label}` must fail during validate_decl_tree before spawning any sibling plugin"
        );
    }
}

#[test]
fn native_spec_host_import_module_enforces_base_dir_containment() {
    let parent = TempDir::new("wasm-import-module");
    let workspace = parent.path.join("workspace");
    let nested = workspace.join("nested");
    let outside = parent.path.join("outside");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let wasm_bytes = build_config_echo_plugin_wasm();
    let valid_wasm = nested.join("ok.wasm");
    let outside_wasm = outside.join("escape.wasm");
    std::fs::write(&valid_wasm, &wasm_bytes).unwrap();
    std::fs::write(&outside_wasm, &wasm_bytes).unwrap();
    let canonical_valid = std::fs::canonicalize(&valid_wasm).unwrap();

    let components = ComponentMap::new();
    let spawner = build_spec_spawner(components.clone());
    let group = Group::new(Context::new(), spawner);
    let mut host = NativeSpecHost::new(group, components).with_base_dir(&workspace);

    let ok_handle = host
        .import_module("./nested/ok.wasm", Some("file:///workspace/"))
        .expect("confined relative .wasm specifier must succeed");
    assert_eq!(
        ok_handle.resolved_specifier,
        canonical_valid.to_string_lossy()
    );

    let outside_url = Url::from_file_path(&outside_wasm).unwrap();
    let mut escaping = vec![
        "../outside/escape.wasm".to_owned(),
        outside_wasm.display().to_string(),
        outside_url.to_string(),
    ];

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let escape_link = workspace.join("link-escape.wasm");
        symlink(&outside_wasm, &escape_link).unwrap();
        escaping.push("./link-escape.wasm".to_owned());
    }

    for spec in escaping {
        let err = host
            .import_module(&spec, Some("file:///workspace/"))
            .expect_err(&format!("import_module must reject escaping `{spec}`"));
        assert_eq!(err.code, "WASM_PATH_OUTSIDE_BASE_DIR");
    }
}
