#![cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::Context;
use cordis_fs::{Fs, LocalFs};
use cordis_include::host::{
    ComponentMap, NativeSpecHost, build_spec_spawner_with_wasm_profile, decl_validation_key,
    prevalidate_wasm_actions_async_with_profile, validate_wasm_actions_sync_with_profile,
};
use cordis_include::plan::group::GroupAction;
use cordis_include::{Group, Include, IncludeConfig, WasmPluginTable, parse_decl_wasm_manifest};
use cordis_package_wasm::WasmResourceProfile;
use cordis_spec::value::ConfigValue;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-include-profiles-{prefix}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn parse_decl_wasm_manifest_parses_profile_and_init_fuel() {
    let decl = ConfigValue::object(vec![
        ("id".to_owned(), ConfigValue::String("py-plugin".to_owned())),
        (
            "name".to_owned(),
            ConfigValue::String("./py-plugin.wasm".to_owned()),
        ),
        (
            "profile".to_owned(),
            ConfigValue::String("polyglot".to_owned()),
        ),
        (
            "limits".to_owned(),
            ConfigValue::object(vec![
                ("init_fuel".to_owned(), ConfigValue::Int(250_000_000)),
                ("initial_fuel".to_owned(), ConfigValue::Int(20_000_000)),
            ]),
        ),
    ]);

    let manifest = parse_decl_wasm_manifest(&decl).expect("valid declarative profile + init_fuel");
    assert_eq!(manifest.profile, Some(WasmResourceProfile::Polyglot));
    let limits = manifest.limits.expect("limits must be present");
    assert_eq!(limits.init_fuel, Some(250_000_000));
    assert_eq!(limits.initial_fuel, Some(20_000_000));

    // Unknown profile must be rejected.
    let bad_profile = ConfigValue::object(vec![
        (
            "name".to_owned(),
            ConfigValue::String("./bad.wasm".to_owned()),
        ),
        (
            "profile".to_owned(),
            ConfigValue::String("turbo".to_owned()),
        ),
    ]);
    assert!(parse_decl_wasm_manifest(&bad_profile).is_err());

    // Non-string profile must be rejected.
    let non_string_profile = ConfigValue::object(vec![
        (
            "name".to_owned(),
            ConfigValue::String("./bad.wasm".to_owned()),
        ),
        ("profile".to_owned(), ConfigValue::Int(42)),
    ]);
    assert!(parse_decl_wasm_manifest(&non_string_profile).is_err());

    // Zero init_fuel must be rejected.
    let zero_init_fuel = ConfigValue::object(vec![
        (
            "name".to_owned(),
            ConfigValue::String("./bad.wasm".to_owned()),
        ),
        (
            "limits".to_owned(),
            ConfigValue::object(vec![("init_fuel".to_owned(), ConfigValue::Int(0))]),
        ),
    ]);
    assert!(parse_decl_wasm_manifest(&zero_init_fuel).is_err());
}

#[tokio::test]
async fn host_validation_and_include_start_share_configured_wasm_profile() {
    let dir = make_temp_dir("shared-profile");
    let plugin_path = dir.join("demo.wasm");
    std::fs::write(&plugin_path, b"\0asm\x0d\0\x01\0").unwrap();

    let decl = ConfigValue::object(vec![
        ("id".to_owned(), ConfigValue::String("demo".to_owned())),
        (
            "name".to_owned(),
            ConfigValue::String("./demo.wasm".to_owned()),
        ),
        (
            "profile".to_owned(),
            ConfigValue::String("standard".to_owned()),
        ),
        (
            "limits".to_owned(),
            ConfigValue::object(vec![("init_fuel".to_owned(), ConfigValue::Int(80_000_000))]),
        ),
    ]);
    let actions = vec![GroupAction::Create {
        id: "demo".to_owned(),
        config: decl.clone(),
    }];

    let components = ComponentMap::new();
    let batch = prevalidate_wasm_actions_async_with_profile(
        &actions,
        Some(&dir),
        None,
        WasmResourceProfile::Standard,
        &components,
    )
    .await
    .expect("prevalidation with Standard profile must succeed");
    assert!(batch.get(&decl_validation_key(&decl)).is_some());

    let sync_batch = validate_wasm_actions_sync_with_profile(
        &actions,
        Some(&dir),
        None,
        WasmResourceProfile::Standard,
        &components,
        None,
    )
    .expect("sync validation with Standard profile must succeed");
    assert!(sync_batch.get(&decl_validation_key(&decl)).is_some());

    // NativeSpecHost retains the configured wasm_profile and spawner accepts it.
    let ctx = Context::new();
    let spawner = build_spec_spawner_with_wasm_profile(
        components.clone(),
        None,
        WasmResourceProfile::Polyglot,
        WasmPluginTable::new(),
        Some(dir.clone()),
    );
    let group = Group::new(ctx.clone(), spawner);
    let host = NativeSpecHost::new(group, components.clone())
        .with_wasm_profile(WasmResourceProfile::Polyglot)
        .with_base_dir(&dir);
    assert_eq!(host.wasm_profile(), WasmResourceProfile::Polyglot);

    // Include::start_with_wasm_profile boots cleanly with an empty config file.
    let cfg_path = dir.join("cordis.yml");
    std::fs::write(&cfg_path, "[]\n").unwrap();
    let fs = Fs::new();
    let _mount = fs
        .mount("file:///", std::sync::Arc::new(LocalFs::new()))
        .unwrap();
    let file_url = format!("file://{}", cfg_path.display());
    let include = Include::start_with_wasm_profile(
        ctx,
        fs,
        IncludeConfig {
            path: file_url,
            mode: None,
            initial: None,
            patches: Vec::new(),
            watch: false,
            env: None,
        },
        components,
        WasmResourceProfile::Polyglot,
        None,
    )
    .await
    .expect("Include::start_with_wasm_profile must succeed");
    include.dispose().await.unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}
