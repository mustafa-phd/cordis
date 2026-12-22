use std::collections::BTreeMap;
use std::sync::Arc;

use cordis_core::Context;
use cordis_core::integrity::MlDsa65Keypair;
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{Fs, FsProvider};
use cordis_include::{
    ComponentMap, Group, Include, IncludeConfig, NativeSpecHost, WasmPluginTable,
    build_spec_spawner_with_wasm, parse_decl_wasm_manifest,
};
use cordis_include::{GroupAction, SpecHostBoundary as _};
use cordis_package_wasm::{
    WasmManifestLimits, WasmPluginLoader, WasmPluginManifest, WasmResourceLimits, WasmTrustPolicy,
    WasmTrustStore, WasmWasiPolicy, WasmWasiStdioMode, sign_manifest_ml_dsa_65_signature,
};
use cordis_spec::ConfigValue;

use crate::helpers::{TempDir, build_config_echo_plugin_wasm};

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn memory_fs_with_yaml(yaml: &str) -> Fs {
    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);
    fs
}

#[test]
fn parse_decl_wasm_manifest_parses_wasi_policy_and_stdio_limits() {
    let decl = ConfigValue::object(vec![
        ("id".to_owned(), ConfigValue::String("wasi-full".to_owned())),
        (
            "name".to_owned(),
            ConfigValue::String("./plugin.wasm".to_owned()),
        ),
        (
            "limits".to_owned(),
            ConfigValue::object(vec![
                ("max_stdio_line_bytes".to_owned(), ConfigValue::Int(1024)),
                ("max_stdio_buffer_bytes".to_owned(), ConfigValue::Int(8192)),
            ]),
        ),
        (
            "wasi".to_owned(),
            ConfigValue::object(vec![
                (
                    "stdio_mode".to_owned(),
                    ConfigValue::String("bounded_logger".to_owned()),
                ),
                ("allow_stdout".to_owned(), ConfigValue::Bool(true)),
                ("allow_stderr".to_owned(), ConfigValue::Bool(true)),
                (
                    "env".to_owned(),
                    ConfigValue::object(vec![
                        ("APP_ENV".to_owned(), ConfigValue::String("prod".to_owned())),
                        ("LOG_FMT".to_owned(), ConfigValue::String("json".to_owned())),
                    ]),
                ),
                (
                    "args".to_owned(),
                    ConfigValue::Array(vec![
                        ConfigValue::String("--serve".to_owned()),
                        ConfigValue::String("--port=8080".to_owned()),
                    ]),
                ),
                ("allow_wall_clock".to_owned(), ConfigValue::Bool(true)),
                ("allow_monotonic_clock".to_owned(), ConfigValue::Bool(true)),
                ("max_stdio_line_bytes".to_owned(), ConfigValue::Int(512)),
                ("max_stdio_buffer_bytes".to_owned(), ConfigValue::Int(4096)),
            ]),
        ),
    ]);

    let manifest = parse_decl_wasm_manifest(&decl).expect("full wasi + stdio limits manifest");
    let limits = manifest.limits.as_ref().expect("limits must be present");
    assert_eq!(limits.max_stdio_line_bytes, Some(1024));
    assert_eq!(limits.max_stdio_buffer_bytes, Some(8192));

    let wasi = manifest.wasi.as_ref().expect("wasi policy must be present");
    assert_eq!(wasi.stdio_mode, WasmWasiStdioMode::BoundedLogger);
    assert!(wasi.allow_stdout);
    assert!(wasi.allow_stderr);
    assert_eq!(wasi.env.get("APP_ENV").map(String::as_str), Some("prod"));
    assert_eq!(wasi.env.get("LOG_FMT").map(String::as_str), Some("json"));
    assert_eq!(
        wasi.args,
        vec!["--serve".to_owned(), "--port=8080".to_owned()]
    );
    assert!(wasi.allow_wall_clock);
    assert!(wasi.allow_monotonic_clock);
    assert_eq!(wasi.max_stdio_line_bytes, Some(512));
    assert_eq!(wasi.max_stdio_buffer_bytes, Some(4096));

    // Explicit `drop` mode and null fields are treated as unset/defaults.
    let null_and_drop = ConfigValue::object(vec![
        (
            "name".to_owned(),
            ConfigValue::String("./plugin.wasm".to_owned()),
        ),
        (
            "limits".to_owned(),
            ConfigValue::object(vec![
                ("max_stdio_line_bytes".to_owned(), ConfigValue::Null),
                ("max_stdio_buffer_bytes".to_owned(), ConfigValue::Null),
            ]),
        ),
        (
            "wasi".to_owned(),
            ConfigValue::object(vec![
                (
                    "stdio_mode".to_owned(),
                    ConfigValue::String("drop".to_owned()),
                ),
                ("allow_stdout".to_owned(), ConfigValue::Null),
                ("allow_stderr".to_owned(), ConfigValue::Null),
                ("env".to_owned(), ConfigValue::Null),
                ("args".to_owned(), ConfigValue::Null),
                ("allow_wall_clock".to_owned(), ConfigValue::Null),
                ("allow_monotonic_clock".to_owned(), ConfigValue::Null),
                ("max_stdio_line_bytes".to_owned(), ConfigValue::Null),
                ("max_stdio_buffer_bytes".to_owned(), ConfigValue::Null),
            ]),
        ),
    ]);
    let manifest_drop =
        parse_decl_wasm_manifest(&null_and_drop).expect("drop mode with null fields");
    let drop_limits = manifest_drop.limits.as_ref().expect("limits object");
    assert_eq!(drop_limits.max_stdio_line_bytes, None);
    assert_eq!(drop_limits.max_stdio_buffer_bytes, None);
    assert_eq!(manifest_drop.wasi, Some(WasmWasiPolicy::default()));

    // `wasi: null` is treated as unset (`None`).
    let wasi_null = ConfigValue::object(vec![
        (
            "name".to_owned(),
            ConfigValue::String("./plugin.wasm".to_owned()),
        ),
        ("wasi".to_owned(), ConfigValue::Null),
    ]);
    let manifest_null = parse_decl_wasm_manifest(&wasi_null).expect("wasi: null");
    assert!(manifest_null.wasi.is_none());
}

#[test]
fn parse_decl_wasm_manifest_rejects_invalid_wasi_policy_and_stdio_limits() {
    let cases: Vec<(&str, ConfigValue)> = vec![
        (
            "limits.max_stdio_line_bytes = 0",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "limits".to_owned(),
                    ConfigValue::object(vec![(
                        "max_stdio_line_bytes".to_owned(),
                        ConfigValue::Int(0),
                    )]),
                ),
            ]),
        ),
        (
            "limits.max_stdio_buffer_bytes = 0",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "limits".to_owned(),
                    ConfigValue::object(vec![(
                        "max_stdio_buffer_bytes".to_owned(),
                        ConfigValue::Int(0),
                    )]),
                ),
            ]),
        ),
        (
            "limits.max_stdio_line_bytes negative",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "limits".to_owned(),
                    ConfigValue::object(vec![(
                        "max_stdio_line_bytes".to_owned(),
                        ConfigValue::Int(-1),
                    )]),
                ),
            ]),
        ),
        (
            "limits.max_stdio_buffer_bytes non-integer",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "limits".to_owned(),
                    ConfigValue::object(vec![(
                        "max_stdio_buffer_bytes".to_owned(),
                        ConfigValue::String("4096".to_owned()),
                    )]),
                ),
            ]),
        ),
        (
            "limits.max_stdio_line_bytes > limits.max_stdio_buffer_bytes",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "limits".to_owned(),
                    ConfigValue::object(vec![
                        ("max_stdio_line_bytes".to_owned(), ConfigValue::Int(4096)),
                        ("max_stdio_buffer_bytes".to_owned(), ConfigValue::Int(1024)),
                    ]),
                ),
            ]),
        ),
        (
            "wasi non-object",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                ("wasi".to_owned(), ConfigValue::Bool(true)),
            ]),
        ),
        (
            "unknown wasi key",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![("inherit_env".to_owned(), ConfigValue::Bool(true))]),
                ),
            ]),
        ),
        (
            "unknown wasi key with null value",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![("unknown_field".to_owned(), ConfigValue::Null)]),
                ),
            ]),
        ),
        (
            "invalid wasi.stdio_mode string",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![(
                        "stdio_mode".to_owned(),
                        ConfigValue::String("inherit".to_owned()),
                    )]),
                ),
            ]),
        ),
        (
            "non-string wasi.stdio_mode",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![("stdio_mode".to_owned(), ConfigValue::Int(1))]),
                ),
            ]),
        ),
        (
            "non-bool wasi.allow_stdout",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![(
                        "allow_stdout".to_owned(),
                        ConfigValue::String("true".to_owned()),
                    )]),
                ),
            ]),
        ),
        (
            "non-bool wasi.allow_wall_clock",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![("allow_wall_clock".to_owned(), ConfigValue::Int(1))]),
                ),
            ]),
        ),
        (
            "non-object wasi.env",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![(
                        "env".to_owned(),
                        ConfigValue::Array(vec![ConfigValue::String("K=V".to_owned())]),
                    )]),
                ),
            ]),
        ),
        (
            "non-string wasi.env value",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![(
                        "env".to_owned(),
                        ConfigValue::object(vec![("PORT".to_owned(), ConfigValue::Int(8080))]),
                    )]),
                ),
            ]),
        ),
        (
            "equals sign in wasi.env key",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![(
                        "env".to_owned(),
                        ConfigValue::object(vec![(
                            "BAD=KEY".to_owned(),
                            ConfigValue::String("v".to_owned()),
                        )]),
                    )]),
                ),
            ]),
        ),
        (
            "NUL byte in wasi.env key",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![(
                        "env".to_owned(),
                        ConfigValue::object(vec![(
                            "BAD\0KEY".to_owned(),
                            ConfigValue::String("v".to_owned()),
                        )]),
                    )]),
                ),
            ]),
        ),
        (
            "NUL byte in wasi.env value",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![(
                        "env".to_owned(),
                        ConfigValue::object(vec![(
                            "OK_KEY".to_owned(),
                            ConfigValue::String("bad\0val".to_owned()),
                        )]),
                    )]),
                ),
            ]),
        ),
        (
            "non-array wasi.args",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![(
                        "args".to_owned(),
                        ConfigValue::String("--flag".to_owned()),
                    )]),
                ),
            ]),
        ),
        (
            "non-string wasi.args entry",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![(
                        "args".to_owned(),
                        ConfigValue::Array(vec![ConfigValue::Int(42)]),
                    )]),
                ),
            ]),
        ),
        (
            "NUL byte in wasi.args entry",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![(
                        "args".to_owned(),
                        ConfigValue::Array(vec![ConfigValue::String("bad\0arg".to_owned())]),
                    )]),
                ),
            ]),
        ),
        (
            "wasi.max_stdio_line_bytes = 0",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![(
                        "max_stdio_line_bytes".to_owned(),
                        ConfigValue::Int(0),
                    )]),
                ),
            ]),
        ),
        (
            "wasi.max_stdio_line_bytes negative",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![(
                        "max_stdio_line_bytes".to_owned(),
                        ConfigValue::Int(-5),
                    )]),
                ),
            ]),
        ),
        (
            "wasi.max_stdio_line_bytes > wasi.max_stdio_buffer_bytes",
            ConfigValue::object(vec![
                (
                    "name".to_owned(),
                    ConfigValue::String("./p.wasm".to_owned()),
                ),
                (
                    "wasi".to_owned(),
                    ConfigValue::object(vec![
                        ("max_stdio_line_bytes".to_owned(), ConfigValue::Int(2048)),
                        ("max_stdio_buffer_bytes".to_owned(), ConfigValue::Int(512)),
                    ]),
                ),
            ]),
        ),
    ];

    for (label, decl) in cases {
        let err = parse_decl_wasm_manifest(&decl)
            .expect_err(&format!("expected validation failure for case: {label}"));
        assert!(
            !err.to_string().is_empty(),
            "error message must be non-empty for case: {label}"
        );
    }
}

#[tokio::test]
async fn declarative_wasm_manifest_with_wasi_and_stdio_limits_passes_ml_dsa_65_verification() {
    let temp = TempDir::new("wasm-wasi-inline-sig");
    let wasm_bytes = build_config_echo_plugin_wasm();
    let wasm_path = temp.path.join("signed_wasi.wasm");
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let mut trust_store = WasmTrustStore::new();
    let expected_key_id = trust_store.insert(kp.public_key().clone());

    let expected_wasi = WasmWasiPolicy::bounded_logger()
        .with_env("SERVICE_NAME", "cordis-test")
        .with_arg("--mode=strict")
        .with_wall_clock(true)
        .with_monotonic_clock(true)
        .with_max_stdio_line_bytes(512)
        .with_max_stdio_buffer_bytes(2048);

    let mut expected_manifest = WasmPluginManifest::new("signed-wasi");
    expected_manifest.limits = Some(WasmManifestLimits {
        max_stdio_line_bytes: Some(1024),
        max_stdio_buffer_bytes: Some(4096),
        ..WasmManifestLimits::default()
    });
    expected_manifest.wasi = Some(expected_wasi.clone());

    let inline_sig =
        sign_manifest_ml_dsa_65_signature(kp.secret_key(), &wasm_bytes, &expected_manifest)
            .unwrap();

    let yaml = format!(
        r#"- id: signed-wasi
  name: {wasm}
  limits:
    max_stdio_line_bytes: 1024
    max_stdio_buffer_bytes: 4096
  wasi:
    stdio_mode: "bounded_logger"
    allow_stdout: true
    allow_stderr: true
    env:
      SERVICE_NAME: "cordis-test"
    args:
      - "--mode=strict"
    allow_wall_clock: true
    allow_monotonic_clock: true
    max_stdio_line_bytes: 512
    max_stdio_buffer_bytes: 2048
  signature:
    algorithm: "{alg}"
    public_key: "{pk}"
    signature: "{sig}"
"#,
        wasm = wasm_path.display(),
        alg = inline_sig.algorithm,
        pk = hex_encode(&inline_sig.public_key),
        sig = hex_encode(&inline_sig.signature),
    );

    let strict_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(trust_store);

    let include = Include::start_with_wasm_loader(
        Context::new(),
        memory_fs_with_yaml(&yaml),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        ComponentMap::new(),
        strict_loader,
        None,
    )
    .await
    .expect(
        "signed declarative manifest with wasi + stdio limits must pass ML-DSA-65 verification",
    );
    include.settle().await.unwrap();

    let active = include
        .wasm_plugins()
        .get(&wasm_path)
        .expect("signed wasi plugin must be active");
    assert_eq!(active.signer_key_id, Some(expected_key_id));
    assert_eq!(active.manifest.wasi.as_ref(), Some(&expected_wasi));
    let limits = active.manifest.limits.as_ref().expect("limits recorded");
    assert_eq!(limits.max_stdio_line_bytes, Some(1024));
    assert_eq!(limits.max_stdio_buffer_bytes, Some(4096));

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn loader_wasi_policy_validation_and_clamping_enforced_in_validation_and_spawner() {
    let temp = TempDir::new("wasm-wasi-validation-spawner");
    let wasm_path = temp.path.join("wasi_echo.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    // 1. Off-lock validation in Include::start_with_wasm_loader rejects invalid WASI policy
    //    with INVALID_WASM_MANIFEST before spawning.
    let bad_yaml = format!(
        r#"- id: bad-wasi
  name: {wasm}
  wasi:
    stdio_mode: "bounded_logger"
    max_stdio_line_bytes: 4096
    max_stdio_buffer_bytes: 1024
"#,
        wasm = wasm_path.display()
    );
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let err = match Include::start_with_wasm_loader(
        Context::new(),
        memory_fs_with_yaml(&bad_yaml),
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
    {
        Ok(_) => panic!("invalid wasi stdio limits must be rejected with INVALID_WASM_MANIFEST"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("INVALID_WASM_MANIFEST"),
        "expected INVALID_WASM_MANIFEST, got: {err}"
    );

    // 2. Direct NativeSpecHost::apply_group_actions rejects invalid WASI env key with INVALID_WASM_MANIFEST.
    let components = ComponentMap::new();
    let table = WasmPluginTable::new();
    let host_limits = WasmResourceLimits {
        max_stdio_line_bytes: 256,
        max_stdio_buffer_bytes: 512,
        wasi_allow_wall_clock: false,
        ..WasmResourceLimits::default()
    };
    let host_wasi = WasmWasiPolicy::bounded_logger().with_stdout(true);
    let clamped_loader = WasmPluginLoader::new(host_limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_wasi_policy(host_wasi)
        .with_module_root(temp.path.clone());

    let spawner = build_spec_spawner_with_wasm(
        components.clone(),
        Some(clamped_loader.clone()),
        table.clone(),
        Some(temp.path.clone()),
    );
    let group = Group::new(Context::new(), spawner);
    let mut host = NativeSpecHost::new(group, components)
        .with_wasm_loader(clamped_loader.clone())
        .with_wasm_plugins(table.clone())
        .with_base_dir(temp.path.clone());

    let bad_action = GroupAction::Create {
        id: "bad-wasi-env".to_owned(),
        config: ConfigValue::object(vec![
            (
                "id".to_owned(),
                ConfigValue::String("bad-wasi-env".to_owned()),
            ),
            (
                "name".to_owned(),
                ConfigValue::String("./wasi_echo.wasm".to_owned()),
            ),
            (
                "wasi".to_owned(),
                ConfigValue::object(vec![(
                    "env".to_owned(),
                    ConfigValue::object(vec![(
                        "INVALID=KEY".to_owned(),
                        ConfigValue::String("val".to_owned()),
                    )]),
                )]),
            ),
        ]),
    };
    let host_err = host
        .apply_group_actions(&[bad_action])
        .expect_err("invalid wasi.env key must be rejected");
    assert_eq!(host_err.code, "INVALID_WASM_MANIFEST");

    // 3. Valid declarative WASI policy passes validation & spawning, and loader clamps it
    //    against the host WASI policy & resource limits ceilings.
    let ok_action = GroupAction::Create {
        id: "wasi-clamped".to_owned(),
        config: ConfigValue::object(vec![
            (
                "id".to_owned(),
                ConfigValue::String("wasi-clamped".to_owned()),
            ),
            (
                "name".to_owned(),
                ConfigValue::String("./wasi_echo.wasm".to_owned()),
            ),
            (
                "limits".to_owned(),
                ConfigValue::object(vec![
                    ("max_stdio_line_bytes".to_owned(), ConfigValue::Int(1024)),
                    ("max_stdio_buffer_bytes".to_owned(), ConfigValue::Int(4096)),
                ]),
            ),
            (
                "wasi".to_owned(),
                ConfigValue::object(vec![
                    (
                        "stdio_mode".to_owned(),
                        ConfigValue::String("bounded_logger".to_owned()),
                    ),
                    ("allow_stdout".to_owned(), ConfigValue::Bool(true)),
                    ("allow_wall_clock".to_owned(), ConfigValue::Bool(true)),
                    ("max_stdio_line_bytes".to_owned(), ConfigValue::Int(1024)),
                    ("max_stdio_buffer_bytes".to_owned(), ConfigValue::Int(4096)),
                ]),
            ),
        ]),
    };
    host.apply_group_actions(&[ok_action])
        .expect("valid wasi declarative plugin must pass validation and spawn");
    host.group().settle().await.unwrap();

    let active = table
        .get(&canonical_path)
        .expect("wasi plugin must be recorded as active");
    let resolved = clamped_loader
        .resolve_manifest_wasi_policy(&active.manifest)
        .expect("resolve_manifest_wasi_policy must succeed");
    assert_eq!(resolved.stdio_mode, WasmWasiStdioMode::BoundedLogger);
    assert!(resolved.allow_stdout);
    assert!(
        !resolved.allow_wall_clock,
        "host ceiling must clamp allow_wall_clock to false"
    );
    assert_eq!(
        resolved.max_stdio_line_bytes,
        Some(256),
        "host ceiling must clamp max_stdio_line_bytes to 256"
    );
    assert_eq!(
        resolved.max_stdio_buffer_bytes,
        Some(512),
        "host ceiling must clamp max_stdio_buffer_bytes to 512"
    );

    host.group().dispose().await;
}
