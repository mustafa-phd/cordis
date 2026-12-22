use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;

use cordis_cli::{
    BuildError, BuildOptions, BuildRunOptions, CORDIS_PLUGIN_WIT, CORDIS_PLUGIN_WIT_V0_1_0,
    CORDIS_PLUGIN_WIT_V0_2_0, CliAction, CliError, DEFAULT_IGNORED_WATCH_DIRS, DevBuildEvent,
    DevWatchCoordinator, EnvLoadOptions, KeygenOptions, ManifestAction, ManifestCompileOptions,
    ManifestInspectOptions, ManifestValidateOptions, NativeRuntime, PluginBuildConfig,
    PluginToolchain, Shell, SourceWatchIndex, VerifyWasmOptions, WitOptions, WorkerConfig,
    build_all_plugins, build_single_plugin, detect_plugin_toolchain, extract_plugin_builds,
    find_wasm_sidecar_manifest, format_manifest_compile_output, format_manifest_inspect_output,
    format_manifest_validate_output, load_wasm_manifest_file, matches_source_watch_path,
    matches_source_watch_path_for_toolchain, parse_args, render_completions, resolve_plugin_builds,
    run_build, run_keygen, run_manifest_compile, run_manifest_inspect, run_manifest_validate,
    run_verify_wasm, run_wit,
};
use cordis_include::parse_yaml;
use cordis_logger::LoggerService;
use cordis_package_wasm::encode_postcard;

use crate::cli_and_config::args;
use crate::native_build::{RevPayload, TempDir, build_static_component_wasm};

#[test]
fn yaml_parses_polyglot_toolchain_sign_key_ignore_dirs_and_stays_backward_compatible() {
    let yaml = r#"
- id: legacy-rust
  source: ./crates/legacy
  output: ./dist/legacy.wasm
- id: go-plugin
  source: ./plugins/go-plugin
  output: ./dist/go-plugin.wasm
  toolchain: go
  sign_key: ./keys/dev.sk
  ignore_dirs:
    - vendor
    - .cache
  watch_extensions:
    - .tmpl
- id: ts-camel
  source: ./plugins/ts-plugin
  output: ./dist/ts-plugin.wasm
  toolchain: ts
  signKey: ./keys/ts.sk
  ignoreDirs:
    - .turbo
"#;
    let doc = parse_yaml(yaml);
    assert!(doc.errors.is_empty());
    let builds = extract_plugin_builds(&doc.value).expect("valid polyglot plugin builds");
    assert_eq!(builds.len(), 3);

    // Backward-compatible legacy config
    assert_eq!(builds[0].toolchain, None);
    assert_eq!(builds[0].sign_key, None);
    assert!(builds[0].ignore_dirs.is_empty());

    // Snake-case polyglot config
    assert_eq!(builds[1].toolchain, Some(PluginToolchain::Go));
    assert_eq!(builds[1].sign_key.as_deref(), Some("./keys/dev.sk"));
    assert_eq!(
        builds[1].ignore_dirs,
        vec!["vendor".to_string(), ".cache".to_string()]
    );
    assert_eq!(builds[1].watch_extensions, vec![".tmpl".to_string()]);

    // Camel-case polyglot config
    assert_eq!(builds[2].toolchain, Some(PluginToolchain::Ts));
    assert_eq!(builds[2].sign_key.as_deref(), Some("./keys/ts.sk"));
    assert_eq!(builds[2].ignore_dirs, vec![".turbo".to_string()]);

    // Invalid toolchain preset is rejected
    let bad_yaml = r#"
- id: invalid-tc
  source: ./plugins/x
  output: ./dist/x.wasm
  toolchain: cobol
"#;
    let bad_doc = parse_yaml(bad_yaml);
    assert!(extract_plugin_builds(&bad_doc.value).is_err());
}

#[test]
fn auto_detects_polyglot_toolchains_and_synthesizes_direct_argv_without_shell() {
    let tmp = TempDir::new("polyglot-detect");

    let rust_dir = tmp.path().join("rust-plug");
    std::fs::create_dir_all(&rust_dir).unwrap();
    std::fs::write(rust_dir.join("Cargo.toml"), "[package]\nname = \"r\"\n").unwrap();

    let go_dir = tmp.path().join("go-plug");
    std::fs::create_dir_all(&go_dir).unwrap();
    std::fs::write(go_dir.join("go.mod"), "module example.com/plug\n").unwrap();

    let py_dir = tmp.path().join("py-plug");
    std::fs::create_dir_all(&py_dir).unwrap();
    std::fs::write(py_dir.join("pyproject.toml"), "[project]\nname = \"p\"\n").unwrap();
    std::fs::write(py_dir.join("plugin.py"), "pass\n").unwrap();

    let py_req_dir = tmp.path().join("py-req-plug");
    std::fs::create_dir_all(&py_req_dir).unwrap();
    std::fs::write(py_req_dir.join("requirements.txt"), "componentize-py\n").unwrap();

    let js_dir = tmp.path().join("js-plug");
    std::fs::create_dir_all(&js_dir).unwrap();
    std::fs::write(js_dir.join("package.json"), "{}").unwrap();
    std::fs::write(js_dir.join("index.js"), "export {}").unwrap();

    let ts_dir = tmp.path().join("ts-plug");
    std::fs::create_dir_all(ts_dir.join("src")).unwrap();
    std::fs::write(ts_dir.join("package.json"), "{}").unwrap();
    std::fs::write(ts_dir.join("tsconfig.json"), "{}").unwrap();
    std::fs::write(ts_dir.join("src/index.ts"), "export {}").unwrap();

    let c_dir = tmp.path().join("c-plug");
    std::fs::create_dir_all(&c_dir).unwrap();
    std::fs::write(c_dir.join("plugin.c"), "int main(void) { return 0; }\n").unwrap();

    let cpp_dir = tmp.path().join("cpp-plug");
    std::fs::create_dir_all(&cpp_dir).unwrap();
    std::fs::write(cpp_dir.join("CMakeLists.txt"), "project(plug)\n").unwrap();
    std::fs::write(cpp_dir.join("plugin.cpp"), "int main() { return 0; }\n").unwrap();

    assert_eq!(
        detect_plugin_toolchain(&rust_dir),
        Some(PluginToolchain::Rust)
    );
    assert_eq!(detect_plugin_toolchain(&go_dir), Some(PluginToolchain::Go));
    assert_eq!(
        detect_plugin_toolchain(&py_dir),
        Some(PluginToolchain::Python)
    );
    assert_eq!(
        detect_plugin_toolchain(&py_req_dir),
        Some(PluginToolchain::Python)
    );
    assert_eq!(detect_plugin_toolchain(&js_dir), Some(PluginToolchain::Js));
    assert_eq!(detect_plugin_toolchain(&ts_dir), Some(PluginToolchain::Ts));
    assert_eq!(detect_plugin_toolchain(&c_dir), Some(PluginToolchain::C));
    assert_eq!(
        detect_plugin_toolchain(&cpp_dir),
        Some(PluginToolchain::Cpp)
    );

    let make_cfg =
        |id: &str, src: &str, out: &str, tc: Option<PluginToolchain>| PluginBuildConfig {
            id: Some(id.to_string()),
            source: src.to_string(),
            toolchain: tc,
            world: None,
            sign_key: None,
            watch: Vec::new(),
            watch_ignore: Vec::new(),
            ignore_dirs: Vec::new(),
            watch_extensions: Vec::new(),
            build: Vec::new(),
            output: out.to_string(),
            artifact: None,
        };

    let configs = vec![
        make_cfg("rust", "./rust-plug", "./dist/rust.wasm", None),
        make_cfg(
            "go",
            "./go-plug",
            "./dist/go.wasm",
            Some(PluginToolchain::Auto),
        ),
        make_cfg("py", "./py-plug", "./dist/py.wasm", None),
        make_cfg("js", "./js-plug", "./dist/js.wasm", None),
        make_cfg("ts", "./ts-plug", "./dist/ts.wasm", None),
        make_cfg("c", "./c-plug", "./dist/c.wasm", None),
        make_cfg("cpp", "./cpp-plug", "./dist/cpp.wasm", None),
    ];

    let specs = resolve_plugin_builds(
        &configs,
        tmp.path(),
        &BuildRunOptions {
            release: true,
            ..BuildRunOptions::default()
        },
    )
    .expect("resolve polyglot specs");

    assert_eq!(specs[0].toolchain, PluginToolchain::Rust);
    assert_eq!(specs[0].command_argv[0], "cargo");
    assert!(specs[0].uses_default_cargo);
    assert!(specs[0].command_argv.contains(&"--release".to_string()));

    assert_eq!(specs[1].toolchain, PluginToolchain::Go);
    assert_eq!(specs[1].command_steps().len(), 2);
    assert_eq!(specs[1].command_steps()[0][0], "wit-bindgen-go");
    assert_eq!(specs[1].command_argv[0], "tinygo");
    assert!(!specs[1].uses_default_cargo);
    assert!(
        specs[1]
            .command_argv
            .contains(&"-target=wasip2".to_string())
    );
    assert!(specs[1].command_argv.contains(&"--wit-package".to_string()));
    assert!(specs[1].command_argv.contains(&"--wit-world".to_string()));
    assert!(specs[1].command_argv.contains(&"-no-debug".to_string()));

    assert_eq!(specs[2].toolchain, PluginToolchain::Python);
    assert_eq!(specs[2].command_argv[0], "componentize-py");
    assert!(specs[2].command_argv.contains(&"plugin".to_string()));

    assert_eq!(specs[3].toolchain, PluginToolchain::Js);
    assert_eq!(specs[3].command_argv[0], "jco");
    assert!(specs[3].command_argv.contains(&"index.js".to_string()));

    assert_eq!(specs[4].toolchain, PluginToolchain::Ts);
    assert_eq!(specs[4].command_steps().len(), 2);
    assert_eq!(specs[4].command_steps()[0][0], "tsc");
    assert_eq!(specs[4].command_argv[0], "jco");
    assert!(specs[4].command_argv.contains(&"dist/index.js".to_string()));

    assert_eq!(specs[5].toolchain, PluginToolchain::C);
    assert_eq!(specs[5].command_steps().len(), 2);
    assert_eq!(specs[5].command_steps()[0][0], "wit-bindgen");
    assert_eq!(specs[5].command_argv[0], "clang");
    assert!(specs[5].command_argv.contains(&"-O2".to_string()));
    assert!(
        specs[5]
            .command_argv
            .contains(&"-mexec-model=reactor".to_string())
    );
    assert!(specs[5].command_argv.contains(&"./plugin.c".to_string()));

    // `cpp_dir` has `CMakeLists.txt` alongside `plugin.cpp` -> must synthesize 3-step direct `wit-bindgen` + `clang -c` + `clang++ -std=c++20` (never `cmake`)
    assert_eq!(specs[6].toolchain, PluginToolchain::Cpp);
    assert_eq!(specs[6].command_steps().len(), 3);
    assert_eq!(specs[6].command_steps()[0][0], "wit-bindgen");
    assert_eq!(
        specs[6].command_steps()[1],
        &[
            "clang",
            "--target=wasm32-wasip2",
            "-O2",
            "-c",
            "gen/plugin.c",
            "-o",
            "gen/plugin.o"
        ]
    );
    assert_eq!(specs[6].command_argv[0], "clang++");
    assert!(specs[6].command_argv.contains(&"-std=c++20".to_string()));
    assert!(specs[6].command_argv.contains(&"-O2".to_string()));
    assert!(specs[6].command_argv.contains(&"./plugin.cpp".to_string()));
    assert!(specs[6].command_argv.contains(&"gen/plugin.o".to_string()));
    assert!(!specs[6].command_argv.contains(&"gen/plugin.c".to_string()));
    assert_eq!(specs[6].artifact_path, None);

    // Verify no shell wrapper is ever synthesized in any step
    for spec in &specs {
        for step in spec.command_steps() {
            assert_ne!(step[0], "sh");
            assert_ne!(step[0], "/bin/sh");
            assert_ne!(step[0], "cmd");
        }
    }

    // Non-.wasm outputs are strictly rejected even for polyglot presets
    let bad_go = vec![make_cfg("bad-go", "./go-plug", "./dist/go.so", None)];
    assert!(matches!(
        resolve_plugin_builds(&bad_go, tmp.path(), &BuildRunOptions::default()),
        Err(BuildError::Policy(_))
    ));
}

#[tokio::test]
async fn missing_external_toolchain_binary_returns_actionable_spawn_error() {
    let tmp = TempDir::new("missing-bin");
    let go_dir = tmp.path().join("go-plug");
    std::fs::create_dir_all(&go_dir).unwrap();
    std::fs::write(go_dir.join("go.mod"), "module example.com/missing\n").unwrap();

    let cfg = vec![PluginBuildConfig {
        id: Some("missing-go".to_string()),
        source: "./go-plug".to_string(),
        toolchain: Some(PluginToolchain::Go),
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: vec!["__cordis_definitely_missing_tinygo_bin__".to_string()],
        output: "./dist/missing.wasm".to_string(),
        artifact: None,
    }];

    let specs = resolve_plugin_builds(&cfg, tmp.path(), &BuildRunOptions::default()).unwrap();
    let err = build_single_plugin(&specs[0])
        .await
        .expect_err("missing binary must fail with actionable spawn error");
    match err {
        BuildError::Spawn {
            plugin_id,
            program,
            message,
        } => {
            assert_eq!(plugin_id, "missing-go");
            assert_eq!(program, "__cordis_definitely_missing_tinygo_bin__");
            assert!(
                message.contains("toolchain `go`") && message.contains("TinyGo"),
                "expected actionable toolchain hint, got: {message}"
            );
        }
        other => panic!("expected BuildError::Spawn, got: {other:?}"),
    }
}

#[test]
fn o1_watch_filter_matches_each_preset_plus_wit_and_ignores_caches_and_wasm_outputs() {
    let empty = HashSet::new();
    let custom_ignore: HashSet<String> = ["vendor".to_string()].into_iter().collect();

    // Every default cache directory must be ignored across all presets
    for dir in DEFAULT_IGNORED_WATCH_DIRS {
        assert!(
            !matches_source_watch_path(&format!("{dir}/src/lib.rs"), false, &empty),
            "default ignored dir `{dir}` must be excluded"
        );
        assert!(
            !matches_source_watch_path_for_toolchain(
                &format!("nested/{dir}/main.go"),
                false,
                PluginToolchain::Go,
                &empty,
                None,
                &empty,
                &empty,
            ),
            "nested ignored dir `{dir}` must be excluded"
        );
    }

    // Always exclude `.wasm` and `.wasm.sig` even if `sig` is in watch_extensions
    let sig_ext: HashSet<String> = ["sig".to_string()].into_iter().collect();
    assert!(!matches_source_watch_path_for_toolchain(
        "out/plugin.wasm",
        false,
        PluginToolchain::Rust,
        &empty,
        None,
        &empty,
        &sig_ext,
    ));
    assert!(!matches_source_watch_path_for_toolchain(
        "out/plugin.wasm.sig",
        false,
        PluginToolchain::Rust,
        &empty,
        None,
        &empty,
        &sig_ext,
    ));
    assert!(!matches_source_watch_path_for_toolchain(
        "out/plugin.WASM.SIG",
        false,
        PluginToolchain::Go,
        &empty,
        None,
        &empty,
        &sig_ext,
    ));

    // Custom `ignore_dirs` excluded in O(1)
    assert!(!matches_source_watch_path_for_toolchain(
        "vendor/pkg/mod.go",
        false,
        PluginToolchain::Go,
        &empty,
        None,
        &custom_ignore,
        &empty,
    ));

    // Per-toolchain source extensions + marker files + `.wit`
    let cases: &[(PluginToolchain, &[&str], &[&str])] = &[
        (
            PluginToolchain::Rust,
            &["src/lib.rs", "Cargo.toml", "Cargo.lock", "wit/plugin.wit"],
            &["main.go", "app.py", "index.ts", "README.md"],
        ),
        (
            PluginToolchain::Go,
            &["main.go", "pkg/handler.go", "go.mod", "go.sum", "wit/a.wit"],
            &["src/lib.rs", "app.py", "index.js"],
        ),
        (
            PluginToolchain::Python,
            &[
                "app.py",
                "types.pyi",
                "pyproject.toml",
                "requirements.txt",
                "cordis-plugin.wit",
            ],
            &["src/lib.rs", "main.go", "plugin.c"],
        ),
        (
            PluginToolchain::Js,
            &["index.js", "lib.mjs", "util.cjs", "package.json", "api.wit"],
            &["src/lib.rs", "index.ts", "app.py"],
        ),
        (
            PluginToolchain::Ts,
            &[
                "src/index.ts",
                "mod.mts",
                "cjs.cts",
                "helper.js",
                "package.json",
                "tsconfig.json",
                "wit/world.wit",
            ],
            &["src/lib.rs", "main.go", "app.py"],
        ),
        (
            PluginToolchain::C,
            &[
                "plugin.c",
                "include/api.h",
                "CMakeLists.txt",
                "Makefile",
                "a.wit",
            ],
            &["plugin.cpp", "src/lib.rs", "main.go"],
        ),
        (
            PluginToolchain::Cpp,
            &[
                "plugin.cpp",
                "impl.cc",
                "core.cxx",
                "api.hpp",
                "CMakeLists.txt",
                "Makefile",
                "a.wit",
            ],
            &["src/lib.rs", "main.go", "app.py"],
        ),
    ];

    for (toolchain, should_match, should_ignore) in cases {
        for path in *should_match {
            assert!(
                matches_source_watch_path_for_toolchain(
                    path, false, *toolchain, &empty, None, &empty, &empty,
                ),
                "expected `{path}` to match preset `{toolchain}`"
            );
        }
        for path in *should_ignore {
            assert!(
                !matches_source_watch_path_for_toolchain(
                    path, false, *toolchain, &empty, None, &empty, &empty,
                ),
                "expected `{path}` to NOT match preset `{toolchain}`"
            );
        }
    }

    // SourceWatchIndex records preset extensions, filenames, and ignore_dirs per root
    let tmp = TempDir::new("watch-index-presets");
    let go_dir = tmp.path().join("go-plug");
    std::fs::create_dir_all(&go_dir).unwrap();
    std::fs::write(go_dir.join("go.mod"), "module example.com/g\n").unwrap();
    let specs = resolve_plugin_builds(
        &[PluginBuildConfig {
            id: Some("go-plug".to_string()),
            source: "./go-plug".to_string(),
            toolchain: None,
            world: None,
            sign_key: None,
            watch: Vec::new(),
            watch_ignore: Vec::new(),
            ignore_dirs: vec!["vendor".to_string()],
            watch_extensions: Vec::new(),
            build: Vec::new(),
            output: "./dist/go.wasm".to_string(),
            artifact: None,
        }],
        tmp.path(),
        &BuildRunOptions::default(),
    )
    .unwrap();
    let idx = SourceWatchIndex::from_specs(&specs);
    let preset_exts = idx
        .preset_extensions_for(&specs[0].source_dir)
        .expect("preset extensions present");
    assert!(preset_exts.contains("go"));
    assert!(preset_exts.contains("wit"));
    let ignore_dirs = idx
        .ignore_dirs_for(&specs[0].source_dir)
        .expect("ignore dirs present");
    assert!(ignore_dirs.contains("vendor"));
}

#[tokio::test]
async fn build_with_sign_key_and_plugin_sign_key_passes_verify_wasm_and_strict_boot() {
    let tmp = TempDir::new("polyglot-signing");
    let sk_path = tmp.path().join("dev.sk");
    let pk_path = tmp.path().join("dev.pk");
    run_keygen(&KeygenOptions {
        out_secret: sk_path.to_string_lossy().into_owned(),
        out_public: pk_path.to_string_lossy().into_owned(),
        force: true,
    })
    .expect("keygen succeeds");

    let plug_dir = tmp.path().join("plug");
    std::fs::create_dir_all(&plug_dir).unwrap();
    let wasm_bytes =
        build_static_component_wasm(&encode_postcard(&RevPayload { rev: 42 }).unwrap());
    std::fs::write(plug_dir.join("prebuilt.wasm"), &wasm_bytes).unwrap();

    // 1. Per-plugin `sign_key` via `build_all_plugins` (no CLI override needed)
    let per_plugin_cfg = vec![PluginBuildConfig {
        id: Some("signed-per-plugin".to_string()),
        source: "./plug".to_string(),
        toolchain: Some(PluginToolchain::Go),
        world: None,
        sign_key: Some("./dev.sk".to_string()),
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: vec![
            "cp".to_string(),
            "prebuilt.wasm".to_string(),
            "staged.wasm".to_string(),
        ],
        output: "./dist/per-plugin.wasm".to_string(),
        artifact: Some("./staged.wasm".to_string()),
    }];
    let specs = resolve_plugin_builds(&per_plugin_cfg, tmp.path(), &BuildRunOptions::default())
        .expect("resolve signed build");
    let summary = build_all_plugins(&specs, Some(1)).await;
    assert!(summary.is_ok(), "build failed: {:?}", summary.results);

    let out_wasm = tmp.path().join("dist/per-plugin.wasm");
    let out_sig = tmp.path().join("dist/per-plugin.wasm.sig");
    assert!(out_wasm.is_file());
    assert!(out_sig.is_file());

    // Passes `cordis verify-wasm`
    let verified = run_verify_wasm(&VerifyWasmOptions {
        wasm_path: out_wasm.to_string_lossy().into_owned(),
        sig_path: None,
        trust_keys: vec![pk_path.to_string_lossy().into_owned()],
        plugin_name: Some("signed-per-plugin".to_string()),
    })
    .expect("signature must verify");
    assert_eq!(verified.plugin_name.as_deref(), Some("signed-per-plugin"));

    // 2. `cordis build --sign-key` via `run_build` + strict `NativeRuntime::boot`
    let config_path = tmp.path().join("cordis.yml");
    std::fs::write(
        &config_path,
        r#"
- id: cli-signed
  source: ./plug
  build:
    - cp
    - prebuilt.wasm
    - staged.wasm
  artifact: ./staged.wasm
  output: ./dist/cli-signed.wasm
"#,
    )
    .unwrap();

    let exit_code = run_build(
        &BuildOptions {
            path: config_path.to_string_lossy().into_owned(),
            release: false,
            target: "wasm32-wasip2".to_string(),
            world: None,
            jobs: Some(1),
            sign_key: Some(sk_path.to_string_lossy().into_owned()),
            env: EnvLoadOptions::default(),
        },
        &BTreeMap::new(),
    )
    .await
    .expect("run_build with --sign-key succeeds");
    assert_eq!(exit_code, 0);

    let cli_wasm = tmp.path().join("dist/cli-signed.wasm");
    assert!(tmp.path().join("dist/cli-signed.wasm.sig").is_file());

    // Boot under strict trust policy (allow_unsigned_wasm = false)
    let runtime_cfg_path = tmp.path().join("runtime.yml");
    std::fs::write(&runtime_cfg_path, "[]\n").unwrap();
    let worker_cfg = WorkerConfig {
        path: runtime_cfg_path.to_string_lossy().into_owned(),
        wasm_plugins: vec![cli_wasm.to_string_lossy().into_owned()],
        trust_keys: vec![pk_path.to_string_lossy().into_owned()],
        allow_unsigned_wasm: false,
        ..WorkerConfig::default()
    };
    let logger_service = LoggerService::new();
    let logger = logger_service.logger("strict-boot-test");
    let runtime =
        NativeRuntime::boot_with_options(&worker_cfg, &logger, Some(&BTreeMap::new()), &[])
            .await
            .expect("signed plugin must boot under WasmTrustPolicy::Strict");
    runtime.shutdown(None).await;
}

#[test]
fn wit_command_exports_exact_embedded_contract() {
    // Parse `cordis wit` (defaults to 0.2.0), `cordis wit --out`, and `cordis wit export --version 0.1.0 --out`
    assert_eq!(
        parse_args(&args(&["wit"]), WorkerConfig::default(), false).unwrap(),
        CliAction::Wit(WitOptions {
            out_path: None,
            version: "0.2.0".to_string(),
        })
    );
    assert_eq!(
        parse_args(
            &args(&["wit", "--out", "./wit/cordis-plugin.wit"]),
            WorkerConfig::default(),
            false,
        )
        .unwrap(),
        CliAction::Wit(WitOptions {
            out_path: Some("./wit/cordis-plugin.wit".to_string()),
            version: "0.2.0".to_string(),
        })
    );
    assert_eq!(
        parse_args(
            &args(&["wit", "export", "--version", "0.1.0", "-o", "./out.wit"]),
            WorkerConfig::default(),
            false,
        )
        .unwrap(),
        CliAction::Wit(WitOptions {
            out_path: Some("./out.wit".to_string()),
            version: "0.1.0".to_string(),
        })
    );

    // Reject unknown version with a clear error listing valid versions (`0.2.0`, `0.1.0`)
    let err = parse_args(
        &args(&["wit", "--version", "9.9.9"]),
        WorkerConfig::default(),
        false,
    )
    .expect_err("unknown WIT version must fail");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("0.2.0") && err_msg.contains("0.1.0"),
        "expected valid versions listed in error, got: {err_msg}"
    );

    // Exact match against embedded `v0_2_0/cordis-plugin.wit` and `cordis-plugin.wit` (0.1.0)
    let host_wit_v2_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit");
    let expected_v2 = std::fs::read_to_string(&host_wit_v2_path).expect("read host v0.2.0 WIT");
    assert_eq!(CORDIS_PLUGIN_WIT, expected_v2);
    assert_eq!(CORDIS_PLUGIN_WIT_V0_2_0, expected_v2);
    assert!(CORDIS_PLUGIN_WIT_V0_2_0.starts_with("package cordis:plugin@0.2.0;"));

    let host_wit_v1_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../cordis-package-wasm/wit/cordis-plugin.wit");
    let expected_v1 = std::fs::read_to_string(&host_wit_v1_path).expect("read host v0.1.0 WIT");
    assert_eq!(CORDIS_PLUGIN_WIT_V0_1_0, expected_v1);
    assert!(CORDIS_PLUGIN_WIT_V0_1_0.starts_with("package cordis:plugin@0.1.0;"));

    let tmp = TempDir::new("wit-export");
    let exported_v2 = tmp.path().join("nested/v2/cordis-plugin.wit");
    let out_v2 = run_wit(&WitOptions {
        out_path: Some(exported_v2.to_string_lossy().into_owned()),
        version: "0.2.0".to_string(),
    })
    .expect("run_wit 0.2.0 to file");
    assert_eq!(out_v2.version, "0.2.0");
    assert_eq!(out_v2.out_path.as_deref(), Some(exported_v2.as_path()));
    assert_eq!(out_v2.bytes_written, expected_v2.len());
    assert_eq!(std::fs::read_to_string(&exported_v2).unwrap(), expected_v2);

    let exported_v1 = tmp.path().join("nested/v1/cordis-plugin.wit");
    let out_v1 = run_wit(&WitOptions {
        out_path: Some(exported_v1.to_string_lossy().into_owned()),
        version: "0.1.0".to_string(),
    })
    .expect("run_wit 0.1.0 to file");
    assert_eq!(out_v1.version, "0.1.0");
    assert_eq!(out_v1.bytes_written, expected_v1.len());
    assert_eq!(std::fs::read_to_string(&exported_v1).unwrap(), expected_v1);

    // End-to-end binary checks for `cordis wit`, `cordis wit --version 0.1.0`, and `cordis wit --version 9.9.9`
    let bin = env!("CARGO_BIN_EXE_cordis");
    let default_cmd = std::process::Command::new(bin)
        .arg("wit")
        .output()
        .expect("run cordis wit");
    assert!(default_cmd.status.success());
    let default_stdout = String::from_utf8(default_cmd.stdout).unwrap();
    assert!(default_stdout.starts_with("package cordis:plugin@0.2.0;"));

    let v1_cmd = std::process::Command::new(bin)
        .args(["wit", "--version", "0.1.0"])
        .output()
        .expect("run cordis wit --version 0.1.0");
    assert!(v1_cmd.status.success());
    let v1_stdout = String::from_utf8(v1_cmd.stdout).unwrap();
    assert!(v1_stdout.starts_with("package cordis:plugin@0.1.0;"));

    let bad_cmd = std::process::Command::new(bin)
        .args(["wit", "--version", "9.9.9"])
        .output()
        .expect("run cordis wit --version 9.9.9");
    assert!(!bad_cmd.status.success());
    let bad_stderr = String::from_utf8(bad_cmd.stderr).unwrap();
    assert!(
        bad_stderr.contains("0.2.0") && bad_stderr.contains("0.1.0"),
        "expected valid versions in stderr, got: {bad_stderr}"
    );
}

#[test]
fn manifest_compile_inspect_validate_roundtrip_with_sidecar_discovery() {
    // CLI parsing
    assert_eq!(
        parse_args(
            &args(&["manifest", "compile", "./m.json", "-o", "./p.wasm.postcard"]),
            WorkerConfig::default(),
            false,
        )
        .unwrap(),
        CliAction::Manifest(ManifestAction::Compile(ManifestCompileOptions {
            input_path: "./m.json".to_string(),
            out_path: Some("./p.wasm.postcard".to_string()),
        }))
    );
    assert_eq!(
        parse_args(
            &args(&["manifest", "build", "./m.json"]),
            WorkerConfig::default(),
            false,
        )
        .unwrap(),
        CliAction::Manifest(ManifestAction::Compile(ManifestCompileOptions {
            input_path: "./m.json".to_string(),
            out_path: None,
        }))
    );
    assert_eq!(
        parse_args(
            &args(&["manifest", "inspect", "./p.wasm.postcard", "--json"]),
            WorkerConfig::default(),
            false,
        )
        .unwrap(),
        CliAction::Manifest(ManifestAction::Inspect(ManifestInspectOptions {
            path: "./p.wasm.postcard".to_string(),
            json: true,
        }))
    );
    assert_eq!(
        parse_args(
            &args(&["manifest", "validate", "./p.wasm.postcard"]),
            WorkerConfig::default(),
            false,
        )
        .unwrap(),
        CliAction::Manifest(ManifestAction::Validate(ManifestValidateOptions {
            path: "./p.wasm.postcard".to_string(),
            json: false,
        }))
    );
    assert!(matches!(
        parse_args(&args(&["manifest"]), WorkerConfig::default(), false),
        Err(CliError::Runtime(_))
    ));

    // End-to-end compile -> sidecar discovery -> load -> inspect -> validate
    let tmp = TempDir::new("manifest-cli");
    let wasm_path = tmp.path().join("demo.wasm");
    std::fs::write(&wasm_path, b"\0asm\x01\x00\x00\x00").unwrap();

    let json_path = tmp.path().join("demo.manifest.json");
    std::fs::write(
        &json_path,
        r#"{
  "name": "demo-polyglot",
  "inject": ["logger", "http"],
  "allowed_events": ["app:ready"],
  "allowed_outbound_hosts": ["https://api.example.com"],
  "fs_root": "data"
}"#,
    )
    .unwrap();

    let postcard_path = tmp.path().join("demo.wasm.postcard");
    let compiled = run_manifest_compile(&ManifestCompileOptions {
        input_path: json_path.to_string_lossy().into_owned(),
        out_path: Some(postcard_path.to_string_lossy().into_owned()),
    })
    .expect("compile JSON manifest into binary postcard");
    assert_eq!(compiled.plugin_name, "demo-polyglot");
    assert!(compiled.bytes_written > 0);
    assert!(format_manifest_compile_output(&compiled).contains("demo-polyglot"));

    // Sidecar discovery and binary loader work seamlessly
    let discovered = find_wasm_sidecar_manifest(&wasm_path).expect("sidecar discovered");
    assert_eq!(discovered, postcard_path);
    let loaded = load_wasm_manifest_file(&discovered).expect("load compiled postcard manifest");
    assert_eq!(loaded.name, "demo-polyglot");
    assert!(loaded.inject.contains("logger"));
    assert!(loaded.inject.contains("http"));
    assert!(loaded.allowed_events.contains("app:ready"));
    assert_eq!(loaded.fs_root.as_deref(), Some("data"));

    // Inspect human text & JSON
    let inspected = run_manifest_inspect(&ManifestInspectOptions {
        path: postcard_path.to_string_lossy().into_owned(),
        json: false,
    })
    .expect("inspect postcard manifest");
    let text = format_manifest_inspect_output(&inspected, false).unwrap();
    assert!(text.contains("demo-polyglot"));
    assert!(text.contains("http, logger"));
    assert!(text.contains("app:ready"));
    let json_text = format_manifest_inspect_output(&inspected, true).unwrap();
    assert!(json_text.contains("\"demo-polyglot\""));

    // Validate succeeds on valid manifest and fails on invalid manifest
    let validated = run_manifest_validate(&ManifestValidateOptions {
        path: postcard_path.to_string_lossy().into_owned(),
        json: false,
    })
    .expect("validate postcard manifest");
    assert!(validated.valid);
    assert_eq!(validated.inject_count, 2);
    assert!(format_manifest_validate_output(&validated).contains("Manifest valid"));

    let bad_json = tmp.path().join("bad.json");
    std::fs::write(&bad_json, r#"{"name": "bad", "inject": [""]}"#).unwrap();
    assert!(
        run_manifest_compile(&ManifestCompileOptions {
            input_path: bad_json.to_string_lossy().into_owned(),
            out_path: None,
        })
        .is_err()
    );
}

#[test]
fn build_and_dev_help_text_and_completions_reflect_polyglot_and_tooling() {
    let build_help = parse_args(&args(&["help", "build"]), WorkerConfig::default(), false).unwrap();
    match build_help {
        CliAction::Output(text) => {
            assert!(
                text.contains("polyglot") && text.contains("Go/TinyGo"),
                "expected polyglot help text for `build`, got:\n{text}"
            );
            assert!(
                text.contains("presets that accept a target"),
                "expected scoped `--target` help text, got:\n{text}"
            );
        }
        other => panic!("expected help output, got {other:?}"),
    }

    let dev_help = parse_args(&args(&["help", "dev"]), WorkerConfig::default(), false).unwrap();
    match dev_help {
        CliAction::Output(text) => {
            assert!(
                text.contains("polyglot"),
                "expected polyglot help text for `dev`, got:\n{text}"
            );
        }
        other => panic!("expected help output, got {other:?}"),
    }

    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
        let script = render_completions(shell);
        assert!(script.contains("wit"), "{shell} completions missing `wit`");
        assert!(
            script.contains("manifest"),
            "{shell} completions missing `manifest`"
        );
    }
}

#[tokio::test]
async fn c_and_cpp_presets_prefer_build_systems_over_raw_sources_and_discover_build_dir_artifacts()
{
    let tmp = TempDir::new("c-cpp-presets");

    // 1. C project with Makefile alongside src/plugin.c -> must select `make` and build/<name>.wasm
    let c_make_dir = tmp.path().join("c-make");
    std::fs::create_dir_all(c_make_dir.join("src")).unwrap();
    std::fs::write(c_make_dir.join("Makefile"), "all:\n\t@true\n").unwrap();
    std::fs::write(c_make_dir.join("src/plugin.c"), "int x = 1;\n").unwrap();

    // 2. C++ project with Makefile alongside src/plugin.cpp -> must select `make`
    let cpp_make_dir = tmp.path().join("cpp-make");
    std::fs::create_dir_all(cpp_make_dir.join("src")).unwrap();
    std::fs::write(cpp_make_dir.join("Makefile"), "all:\n\t@true\n").unwrap();
    std::fs::write(cpp_make_dir.join("src/plugin.cpp"), "int x = 1;\n").unwrap();

    // 3. C project with CMakeLists.txt + Makefile + src/plugin.c -> prefers `cmake`
    let c_cmake_dir = tmp.path().join("c-cmake");
    std::fs::create_dir_all(c_cmake_dir.join("src")).unwrap();
    std::fs::write(c_cmake_dir.join("CMakeLists.txt"), "project(demo)\n").unwrap();
    std::fs::write(c_cmake_dir.join("Makefile"), "all:\n\t@true\n").unwrap();
    std::fs::write(c_cmake_dir.join("src/plugin.c"), "int x = 1;\n").unwrap();

    // 4. Raw C project without Makefile/CMakeLists.txt -> 2-step wit-bindgen c + clang reactor
    let c_raw_dir = tmp.path().join("c-raw");
    std::fs::create_dir_all(c_raw_dir.join("src")).unwrap();
    std::fs::write(c_raw_dir.join("src/plugin.c"), "int x = 1;\n").unwrap();

    // 5. Raw C++ project without Makefile/CMakeLists.txt -> 2-step wit-bindgen c + clang++ reactor
    let cpp_raw_dir = tmp.path().join("cpp-raw");
    std::fs::create_dir_all(cpp_raw_dir.join("src")).unwrap();
    std::fs::write(cpp_raw_dir.join("src/plugin.cpp"), "int x = 1;\n").unwrap();

    let mk = |id: &str, src: &str, out: &str, tc: PluginToolchain| PluginBuildConfig {
        id: Some(id.to_string()),
        source: src.to_string(),
        toolchain: Some(tc),
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: Vec::new(),
        output: out.to_string(),
        artifact: None,
    };

    let specs = resolve_plugin_builds(
        &[
            mk(
                "c-make",
                "./c-make",
                "./dist/c-make.wasm",
                PluginToolchain::C,
            ),
            mk(
                "cpp-make",
                "./cpp-make",
                "./dist/cpp-make.wasm",
                PluginToolchain::Cpp,
            ),
            mk(
                "c-cmake",
                "./c-cmake",
                "./dist/c-cmake.wasm",
                PluginToolchain::C,
            ),
            mk("c-raw", "./c-raw", "./dist/c-raw.wasm", PluginToolchain::C),
            mk(
                "cpp-raw",
                "./cpp-raw",
                "./dist/cpp-raw.wasm",
                PluginToolchain::Cpp,
            ),
        ],
        tmp.path(),
        &BuildRunOptions {
            release: true,
            ..BuildRunOptions::default()
        },
    )
    .expect("resolve c/cpp specs");

    // C with Makefile + src/plugin.c -> direct wit-bindgen c + clang (never `make`)
    assert_eq!(specs[0].command_steps().len(), 2);
    assert_eq!(specs[0].command_steps()[0][0], "wit-bindgen");
    assert_eq!(specs[0].command_argv[0], "clang");
    assert!(
        specs[0]
            .command_argv
            .contains(&"./src/plugin.c".to_string())
    );
    assert_eq!(specs[0].artifact_path, None);

    // C++ with Makefile + src/plugin.cpp -> 3-step direct wit-bindgen c + clang -c + clang++ -std=c++20 (never `make`)
    assert_eq!(specs[1].command_steps().len(), 3);
    assert_eq!(specs[1].command_steps()[0][0], "wit-bindgen");
    assert_eq!(
        specs[1].command_steps()[1],
        &[
            "clang",
            "--target=wasm32-wasip2",
            "-O2",
            "-c",
            "gen/plugin.c",
            "-o",
            "gen/plugin.o"
        ]
    );
    assert_eq!(specs[1].command_argv[0], "clang++");
    assert!(specs[1].command_argv.contains(&"-std=c++20".to_string()));
    assert!(
        specs[1]
            .command_argv
            .contains(&"./src/plugin.cpp".to_string())
    );
    assert!(specs[1].command_argv.contains(&"gen/plugin.o".to_string()));
    assert!(!specs[1].command_argv.contains(&"gen/plugin.c".to_string()));
    assert_eq!(specs[1].artifact_path, None);

    // C with CMakeLists.txt + Makefile + src/plugin.c -> direct wit-bindgen c + clang (never `cmake`/`make`)
    assert_eq!(specs[2].command_steps().len(), 2);
    assert_eq!(specs[2].command_steps()[0][0], "wit-bindgen");
    assert_eq!(specs[2].command_argv[0], "clang");
    assert_eq!(specs[2].artifact_path, None);

    // Raw C -> wit-bindgen c + clang -mexec-model=reactor
    assert_eq!(specs[3].command_steps().len(), 2);
    assert_eq!(specs[3].command_steps()[0][0], "wit-bindgen");
    assert_eq!(specs[3].command_steps()[0][1], "c");
    assert!(
        specs[3].command_steps()[0]
            .windows(2)
            .any(|w| w == ["--world", "plugin"])
    );
    assert!(
        specs[3].command_steps()[0]
            .windows(2)
            .any(|w| w == ["--out-dir", "gen"])
    );
    assert_eq!(specs[3].command_argv[0], "clang");
    assert!(
        specs[3]
            .command_argv
            .contains(&"-mexec-model=reactor".to_string())
    );
    assert!(specs[3].command_argv.contains(&"-Igen".to_string()));
    assert!(
        specs[3]
            .command_argv
            .contains(&"./src/plugin.c".to_string())
    );
    assert!(specs[3].command_argv.contains(&"gen/plugin.c".to_string()));
    assert!(
        specs[3]
            .command_argv
            .contains(&"gen/plugin_component_type.o".to_string())
    );

    // Raw C++ -> 3-step wit-bindgen c + clang -c gen/plugin.c + clang++ -std=c++20 -mexec-model=reactor
    assert_eq!(specs[4].command_steps().len(), 3);
    assert_eq!(specs[4].command_steps()[0][0], "wit-bindgen");
    assert_eq!(
        specs[4].command_steps()[1],
        &[
            "clang",
            "--target=wasm32-wasip2",
            "-O2",
            "-c",
            "gen/plugin.c",
            "-o",
            "gen/plugin.o"
        ]
    );
    assert_eq!(specs[4].command_argv[0], "clang++");
    assert!(specs[4].command_argv.contains(&"-std=c++20".to_string()));
    assert!(
        specs[4]
            .command_argv
            .contains(&"-mexec-model=reactor".to_string())
    );
    assert!(
        specs[4]
            .command_argv
            .contains(&"./src/plugin.cpp".to_string())
    );
    assert!(specs[4].command_argv.contains(&"gen/plugin.o".to_string()));
    assert!(!specs[4].command_argv.contains(&"gen/plugin.c".to_string()));
    assert!(
        specs[4]
            .command_argv
            .contains(&"gen/plugin_component_type.o".to_string())
    );

    // End-to-end build_single_plugin verifying fallback discovery in `build/*.wasm`
    let wasm_bytes = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 7 }).unwrap());
    std::fs::create_dir_all(specs[0].source_dir.join("build")).unwrap();
    std::fs::write(
        specs[0].source_dir.join("build/alternate-output.wasm"),
        &wasm_bytes,
    )
    .unwrap();
    let mut fallback_spec = specs[0].clone();
    fallback_spec.uses_preset_build = false;
    fallback_spec.pre_command_steps.clear();
    fallback_spec.command_argv = vec!["true".to_string()];
    let built = build_single_plugin(&fallback_spec)
        .await
        .expect("build_single_plugin discovers build/*.wasm fallback");
    assert_eq!(std::fs::read(&built.output_path).unwrap(), wasm_bytes);
}

#[test]
fn go_preset_runs_wit_bindgen_go_only_when_missing_or_stale_and_passes_wit_flags() {
    let tmp = TempDir::new("go-wit-bindgen");
    let go_dir = tmp.path().join("go-plug");
    std::fs::create_dir_all(go_dir.join("wit")).unwrap();
    std::fs::write(go_dir.join("go.mod"), "module example.com/plug\n").unwrap();
    let wit_file = go_dir.join("wit/cordis-plugin.wit");
    std::fs::write(&wit_file, CORDIS_PLUGIN_WIT).unwrap();

    let cfg = vec![PluginBuildConfig {
        id: Some("go-plug".to_string()),
        source: "./go-plug".to_string(),
        toolchain: Some(PluginToolchain::Go),
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: Vec::new(),
        output: "./dist/go-plug.wasm".to_string(),
        artifact: None,
    }];

    // 1. Missing `internal/gen` -> 2 steps: wit-bindgen-go + tinygo build
    let specs_missing =
        resolve_plugin_builds(&cfg, tmp.path(), &BuildRunOptions::default()).unwrap();
    assert_eq!(specs_missing[0].command_steps().len(), 2);
    assert_eq!(
        specs_missing[0].command_steps()[0],
        &[
            "wit-bindgen-go",
            "generate",
            "--world",
            "plugin",
            "--out",
            "internal/gen",
            "wit"
        ]
    );
    assert_eq!(specs_missing[0].command_argv[0], "tinygo");
    assert!(
        specs_missing[0]
            .command_argv
            .windows(2)
            .any(|w| w == ["--wit-package", "wit"])
    );
    assert!(
        specs_missing[0]
            .command_argv
            .windows(2)
            .any(|w| w == ["--wit-world", "plugin"])
    );
    assert!(
        specs_missing[0]
            .command_argv
            .contains(&"-target=wasip2".to_string())
    );

    // 2. Fresh `internal/gen/bindings.go` newer than `wit/cordis-plugin.wit` -> skips wit-bindgen-go
    std::thread::sleep(Duration::from_millis(20));
    std::fs::create_dir_all(go_dir.join("internal/gen")).unwrap();
    let gen_file = go_dir.join("internal/gen/bindings.go");
    std::fs::write(&gen_file, "package gen\n").unwrap();

    let specs_fresh = resolve_plugin_builds(&cfg, tmp.path(), &BuildRunOptions::default()).unwrap();
    assert_eq!(
        specs_fresh[0].command_steps().len(),
        1,
        "fresh bindings should skip wit-bindgen-go"
    );
    assert_eq!(specs_fresh[0].command_argv[0], "tinygo");

    // 3. Updating `.wit` makes `internal/gen` stale -> wit-bindgen-go is scheduled again
    std::thread::sleep(Duration::from_millis(20));
    std::fs::write(&wit_file, format!("{CORDIS_PLUGIN_WIT}\n// updated\n")).unwrap();

    let specs_stale = resolve_plugin_builds(&cfg, tmp.path(), &BuildRunOptions::default()).unwrap();
    assert_eq!(
        specs_stale[0].command_steps().len(),
        2,
        "stale bindings must re-run wit-bindgen-go"
    );
    assert_eq!(specs_stale[0].command_steps()[0][0], "wit-bindgen-go");
}

#[test]
fn world_selection_parsed_from_cli_and_yaml_and_applied_across_all_polyglot_presets() {
    // CLI `build --world` and `dev --world`
    match parse_args(
        &args(&["build", "--world", "plugin-with-schema"]),
        WorkerConfig::default(),
        false,
    )
    .unwrap()
    {
        CliAction::Build(opts) => assert_eq!(opts.world.as_deref(), Some("plugin-with-schema")),
        other => panic!("expected Build, got {other:?}"),
    }
    match parse_args(
        &args(&["dev", "--world", "plugin-with-schema"]),
        WorkerConfig::default(),
        false,
    )
    .unwrap()
    {
        CliAction::Dev(opts) => assert_eq!(opts.world.as_deref(), Some("plugin-with-schema")),
        other => panic!("expected Dev, got {other:?}"),
    }

    // Invalid `--world` is rejected on both `build` and `dev`
    assert!(
        parse_args(
            &args(&["build", "--world", "unknown-world"]),
            WorkerConfig::default(),
            false,
        )
        .is_err()
    );
    assert!(
        parse_args(
            &args(&["dev", "--world", "unknown-world"]),
            WorkerConfig::default(),
            false,
        )
        .is_err()
    );

    // YAML `world` parsing & validation
    let yaml = r#"
- id: schema-py
  source: ./py
  output: ./dist/py.wasm
  toolchain: python
  world: plugin-with-schema
"#;
    let doc = parse_yaml(yaml);
    let parsed = extract_plugin_builds(&doc.value).expect("valid world in YAML");
    assert_eq!(parsed[0].world.as_deref(), Some("plugin-with-schema"));

    let bad_yaml = r#"
- id: bad-world
  source: ./py
  output: ./dist/py.wasm
  world: invalid-world
"#;
    let bad_doc = parse_yaml(bad_yaml);
    assert!(extract_plugin_builds(&bad_doc.value).is_err());

    // Apply `plugin-with-schema` across Python, JS, TS, Go, C, C++
    let tmp = TempDir::new("world-selection");
    for (dir, file, content) in [
        ("py", "plugin.py", "pass\n"),
        ("js", "index.js", "export {}\n"),
        ("ts", "tsconfig.json", "{}"),
        ("ts", "src/index.ts", "export {}\n"),
        ("go", "go.mod", "module example.com/g\n"),
        ("c", "plugin.c", "int x = 1;\n"),
        ("cpp", "plugin.cpp", "int x = 1;\n"),
    ] {
        let p = tmp.path().join(dir).join(file);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }

    let mk =
        |id: &str, src: &str, tc: PluginToolchain, yaml_world: Option<&str>| PluginBuildConfig {
            id: Some(id.to_string()),
            source: src.to_string(),
            toolchain: Some(tc),
            world: yaml_world.map(ToString::to_string),
            sign_key: None,
            watch: Vec::new(),
            watch_ignore: Vec::new(),
            ignore_dirs: Vec::new(),
            watch_extensions: Vec::new(),
            build: Vec::new(),
            output: format!("./dist/{id}.wasm"),
            artifact: None,
        };

    let configs = vec![
        mk("py", "./py", PluginToolchain::Python, None),
        mk("js", "./js", PluginToolchain::Js, None),
        mk("ts", "./ts", PluginToolchain::Ts, None),
        mk("go", "./go", PluginToolchain::Go, None),
        mk("c", "./c", PluginToolchain::C, None),
        mk("cpp", "./cpp", PluginToolchain::Cpp, None),
    ];

    let specs = resolve_plugin_builds(
        &configs,
        tmp.path(),
        &BuildRunOptions {
            world: Some("plugin-with-schema".to_string()),
            ..BuildRunOptions::default()
        },
    )
    .expect("resolve with plugin-with-schema");

    assert!(
        specs[0]
            .command_argv
            .windows(2)
            .any(|w| w == ["-w", "plugin-with-schema"])
    );
    assert!(
        specs[1]
            .command_argv
            .windows(2)
            .any(|w| w == ["--world-name", "plugin-with-schema"])
    );
    assert!(
        specs[2]
            .command_argv
            .windows(2)
            .any(|w| w == ["--world-name", "plugin-with-schema"])
    );
    assert!(
        specs[3].command_steps()[0]
            .windows(2)
            .any(|w| w == ["--world", "plugin-with-schema"])
    );
    assert!(
        specs[3]
            .command_argv
            .windows(2)
            .any(|w| w == ["--wit-world", "plugin-with-schema"])
    );
    assert!(
        specs[4].command_steps()[0]
            .windows(2)
            .any(|w| w == ["--world", "plugin-with-schema"])
    );
    assert!(
        specs[4]
            .command_argv
            .contains(&"gen/plugin_with_schema.c".to_string())
    );
    assert!(
        specs[4]
            .command_argv
            .contains(&"gen/plugin_with_schema_component_type.o".to_string())
    );
    assert_eq!(specs[5].command_steps().len(), 3);
    assert!(
        specs[5].command_steps()[0]
            .windows(2)
            .any(|w| w == ["--world", "plugin-with-schema"])
    );
    assert_eq!(
        specs[5].command_steps()[1],
        &[
            "clang",
            "--target=wasm32-wasip2",
            "-O0",
            "-c",
            "gen/plugin_with_schema.c",
            "-o",
            "gen/plugin_with_schema.o"
        ]
    );
    assert!(specs[5].command_argv.contains(&"-std=c++20".to_string()));
    assert!(
        specs[5]
            .command_argv
            .contains(&"gen/plugin_with_schema.o".to_string())
    );
    assert!(
        !specs[5]
            .command_argv
            .contains(&"gen/plugin_with_schema.c".to_string())
    );

    // CLI `--world plugin` overrides per-plugin YAML `world: plugin-with-schema`
    let yaml_cfg = vec![mk(
        "py",
        "./py",
        PluginToolchain::Python,
        Some("plugin-with-schema"),
    )];
    let yaml_only = resolve_plugin_builds(&yaml_cfg, tmp.path(), &BuildRunOptions::default())
        .expect("yaml world");
    assert_eq!(yaml_only[0].world, "plugin-with-schema");

    let cli_override = resolve_plugin_builds(
        &yaml_cfg,
        tmp.path(),
        &BuildRunOptions {
            world: Some("plugin".to_string()),
            ..BuildRunOptions::default()
        },
    )
    .expect("cli overrides yaml world");
    assert_eq!(cli_override[0].world, "plugin");
    assert!(
        cli_override[0]
            .command_argv
            .windows(2)
            .any(|w| w == ["-w", "plugin"])
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn typescript_preset_transpiles_before_jco_componentize_and_multistep_stops_on_first_failure_and_dev_watches_ts()
 {
    let tmp = TempDir::new("ts-multistep");

    // 1. TS project with custom tsconfig.json outDir/rootDir and local node_modules/.bin/tsc
    let ts_custom = tmp.path().join("ts-custom");
    std::fs::create_dir_all(ts_custom.join("src")).unwrap();
    std::fs::create_dir_all(ts_custom.join("node_modules/.bin")).unwrap();
    std::fs::write(ts_custom.join("node_modules/.bin/tsc"), "#!/bin/sh\n").unwrap();
    std::fs::write(
        ts_custom.join("tsconfig.json"),
        r#"{ "compilerOptions": { "outDir": "build/js", "rootDir": "src" } }"#,
    )
    .unwrap();
    std::fs::write(ts_custom.join("src/plugin.ts"), "export const x = 1;\n").unwrap();

    // 2. TS project without tsconfig.json, using package.json `build:ts` script
    let ts_npm = tmp.path().join("ts-npm");
    std::fs::create_dir_all(ts_npm.join("src")).unwrap();
    std::fs::write(
        ts_npm.join("package.json"),
        r#"{ "scripts": { "build:ts": "esbuild src/index.ts --outfile=dist/index.js" } }"#,
    )
    .unwrap();
    std::fs::write(ts_npm.join("src/index.ts"), "export const y = 2;\n").unwrap();

    let mk = |id: &str, src: &str| PluginBuildConfig {
        id: Some(id.to_string()),
        source: src.to_string(),
        toolchain: Some(PluginToolchain::Ts),
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: Vec::new(),
        output: format!("./dist/{id}.wasm"),
        artifact: None,
    };

    let specs = resolve_plugin_builds(
        &[mk("ts-custom", "./ts-custom"), mk("ts-npm", "./ts-npm")],
        tmp.path(),
        &BuildRunOptions::default(),
    )
    .expect("resolve TS specs");

    // Host `tsc` from PATH is always used (never untrusted local `node_modules/.bin/tsc`),
    // and compiled JS path `build/js/plugin.js` is passed to jco
    assert_eq!(specs[0].command_steps().len(), 2);
    assert_eq!(specs[0].command_steps()[0], &["tsc", "-p", "tsconfig.json"]);
    assert_eq!(specs[0].command_argv[0], "jco");
    assert!(
        specs[0]
            .command_argv
            .contains(&"build/js/plugin.js".to_string()),
        "expected compiled JS entry from tsconfig outDir, got: {:?}",
        specs[0].command_argv
    );
    assert!(
        !specs[0].command_argv.iter().any(|a| a.ends_with(".ts")),
        "jco must never receive raw .ts file: {:?}",
        specs[0].command_argv
    );

    // Host `tsc --outDir dist ./src/index.ts` used even when package.json declares `build:ts` (never `npm run`)
    assert_eq!(specs[1].command_steps().len(), 2);
    assert_eq!(
        specs[1].command_steps()[0],
        &["tsc", "--outDir", "dist", "./src/index.ts"]
    );
    assert_eq!(specs[1].command_argv[0], "jco");
    assert!(specs[1].command_argv.contains(&"dist/index.js".to_string()));

    // 3. Multi-step execution stops on first non-zero exit code without running step 2
    let sentinel = ts_custom.join("step2-ran.txt");
    let mut failing_spec = specs[0].clone();
    failing_spec.uses_preset_build = false;
    failing_spec.pre_command_steps = vec![vec!["false".to_string()]];
    failing_spec.command_argv = vec!["touch".to_string(), sentinel.to_string_lossy().into_owned()];
    let err = build_single_plugin(&failing_spec)
        .await
        .expect_err("step 1 failure must fail the build");
    assert!(matches!(err, BuildError::CompileFailed { .. }));
    assert!(
        !sentinel.exists(),
        "step 2 must not execute after step 1 returns non-zero"
    );

    // 4. DevWatchCoordinator re-runs multi-step TS build on `.ts`, `.mts`, and `.cts` edits
    let wasm_bytes =
        build_static_component_wasm(&encode_postcard(&RevPayload { rev: 99 }).unwrap());
    let prebuilt = ts_custom.join("prebuilt.wasm");
    std::fs::write(&prebuilt, &wasm_bytes).unwrap();
    let step1_marker = ts_custom.join("transpiled.marker");
    let staged = ts_custom.join("staged.wasm");
    let mut watch_spec = specs[0].clone();
    watch_spec.uses_preset_build = false;
    watch_spec.pre_command_steps = vec![vec![
        "touch".to_string(),
        step1_marker.to_string_lossy().into_owned(),
    ]];
    watch_spec.command_argv = vec![
        "cp".to_string(),
        prebuilt.to_string_lossy().into_owned(),
        staged.to_string_lossy().into_owned(),
    ];
    watch_spec.artifact_path = Some(staged);

    let fs =
        cordis_fs::Fs::with_base_url(url::Url::from_directory_path(tmp.path()).unwrap()).unwrap();
    let _mount = fs
        .mount(
            "file:///",
            std::sync::Arc::new(cordis_fs::local::LocalFs::new()),
        )
        .unwrap();
    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test-ts-dev");

    let mut coordinator =
        DevWatchCoordinator::start(&fs, vec![watch_spec], Duration::from_millis(20)).unwrap();

    for rel in ["src/plugin.ts", "src/extra.mts", "src/common.cts"] {
        let p = ts_custom.join(rel);
        std::fs::write(&p, "export const v = 1;\n").unwrap();
        let _ = std::fs::remove_file(&step1_marker);
        let canonical = std::fs::canonicalize(&p).unwrap();
        coordinator.notify_path(canonical);

        let mut saw_succeeded = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline && !saw_succeeded {
            let ev = tokio::time::timeout(Duration::from_secs(2), coordinator.next_event(&logger))
                .await
                .expect("coordinator event");
            if let DevBuildEvent::Succeeded(ok) = ev
                && ok.plugin_id == "ts-custom"
            {
                saw_succeeded = true;
            }
        }
        assert!(saw_succeeded, "expected rebuild for `{rel}` edit");
        assert!(
            step1_marker.is_file(),
            "expected multi-step pre-command to run for `{rel}` edit"
        );
    }

    coordinator.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn build_single_plugin_creates_missing_nested_output_dir_before_spawning_command() {
    let tmp = TempDir::new("missing-nested-output-dir");
    let src_dir = tmp.path().join("plug");
    std::fs::create_dir_all(&src_dir).unwrap();

    let wasm_bytes =
        build_static_component_wasm(&encode_postcard(&RevPayload { rev: 42 }).unwrap());
    let prebuilt = src_dir.join("prebuilt.wasm");
    std::fs::write(&prebuilt, &wasm_bytes).unwrap();

    // Output lives inside a nested directory that does not exist yet; `cp` itself fails with
    // ENOENT if `build_single_plugin` did not create the parent directory first.
    let nested_output = tmp.path().join("build/nested/deep/out.wasm");
    assert!(!nested_output.parent().unwrap().exists());

    let cfg = vec![PluginBuildConfig {
        id: Some("nested-out".to_string()),
        source: "./plug".to_string(),
        toolchain: None,
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: vec![
            "cp".to_string(),
            prebuilt.to_string_lossy().into_owned(),
            nested_output.to_string_lossy().into_owned(),
        ],
        output: "./build/nested/deep/out.wasm".to_string(),
        artifact: None,
    }];
    let specs = resolve_plugin_builds(&cfg, tmp.path(), &BuildRunOptions::default())
        .expect("resolve nested output spec");

    let built = build_single_plugin(&specs[0])
        .await
        .expect("build_single_plugin must create missing nested output parent directory");
    assert!(nested_output.parent().unwrap().is_dir());
    assert_eq!(std::fs::read(&built.output_path).unwrap(), wasm_bytes);

    // When the parent path is an existing regular file, `create_dir_all` fails with `BuildError::Io`
    // before spawning the build command.
    let file_blocker = tmp.path().join("not-a-dir");
    std::fs::write(&file_blocker, "blocker").unwrap();
    let sentinel = src_dir.join("should-not-run.txt");
    let mut blocked_spec = specs[0].clone();
    blocked_spec.output_path = file_blocker.join("out.wasm");
    blocked_spec.command_argv = vec!["touch".to_string(), sentinel.to_string_lossy().into_owned()];
    let err = build_single_plugin(&blocked_spec)
        .await
        .expect_err("file blocking output parent dir must fail with BuildError::Io");
    match err {
        BuildError::Io(msg) => assert!(
            msg.contains(&file_blocker.display().to_string()),
            "expected error message to include directory path, got: {msg}"
        ),
        other => panic!("expected BuildError::Io, got: {other:?}"),
    }
    assert!(
        !sentinel.exists(),
        "build command must not spawn when output parent directory creation fails"
    );

    // Bare filename output_path (empty parent) must skip `create_dir_all` cleanly.
    let mut bare_spec = specs[0].clone();
    bare_spec.output_path = PathBuf::from("bare-output.wasm");
    bare_spec.command_argv = vec!["false".to_string()];
    let bare_err = build_single_plugin(&bare_spec)
        .await
        .expect_err("`false` command should fail with CompileFailed, not Io");
    assert!(
        matches!(bare_err, BuildError::CompileFailed { .. }),
        "expected CompileFailed after skipping empty parent create_dir_all, got: {bare_err:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn js_and_ts_presets_prefer_local_jco_with_confinement_and_fallback_to_global_jco() {
    use std::os::unix::fs::symlink;

    use crate::native_build::write_executable_script;

    let tmp = TempDir::new("local-vs-global-jco");

    let js_local = tmp.path().join("js-local");
    std::fs::create_dir_all(js_local.join("node_modules/.bin")).unwrap();
    std::fs::create_dir_all(js_local.join("src")).unwrap();
    std::fs::write(js_local.join("package.json"), "{}").unwrap();
    std::fs::write(js_local.join("src/index.js"), "export {}\n").unwrap();

    let wasm_bytes =
        build_static_component_wasm(&encode_postcard(&RevPayload { rev: 77 }).unwrap());
    let prebuilt = js_local.join("prebuilt.wasm");
    std::fs::write(&prebuilt, &wasm_bytes).unwrap();
    write_executable_script(
        &js_local.join("node_modules/.bin/jco"),
        &format!(
            "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"-o\" ]; then\n    cp {:?} \"$2\"\n    exit 0\n  fi\n  shift\ndone\nexit 1\n",
            prebuilt
        ),
    );

    let js_global = tmp.path().join("js-global");
    std::fs::create_dir_all(&js_global).unwrap();
    std::fs::write(js_global.join("package.json"), "{}").unwrap();
    std::fs::write(js_global.join("index.js"), "export {}\n").unwrap();

    let ts_local = tmp.path().join("ts-local");
    std::fs::create_dir_all(ts_local.join("node_modules/.bin")).unwrap();
    std::fs::create_dir_all(ts_local.join("src")).unwrap();
    std::fs::write(ts_local.join("tsconfig.json"), "{}").unwrap();
    std::fs::write(ts_local.join("src/index.ts"), "export const x = 1;\n").unwrap();
    std::fs::write(ts_local.join("node_modules/.bin/jco"), "#!/bin/sh\n").unwrap();

    let ts_global = tmp.path().join("ts-global");
    std::fs::create_dir_all(ts_global.join("src")).unwrap();
    std::fs::write(ts_global.join("tsconfig.json"), "{}").unwrap();
    std::fs::write(ts_global.join("src/index.ts"), "export const y = 2;\n").unwrap();

    let mk = |id: &str, src: &str, out: &str, tc: PluginToolchain| PluginBuildConfig {
        id: Some(id.to_string()),
        source: src.to_string(),
        toolchain: Some(tc),
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: Vec::new(),
        output: out.to_string(),
        artifact: None,
    };

    let specs = resolve_plugin_builds(
        &[
            mk(
                "js-local",
                "./js-local",
                "./build/js-local.wasm",
                PluginToolchain::Js,
            ),
            mk(
                "js-global",
                "./js-global",
                "./build/js-global.wasm",
                PluginToolchain::Js,
            ),
            mk(
                "ts-local",
                "./ts-local",
                "./build/ts-local.wasm",
                PluginToolchain::Ts,
            ),
            mk(
                "ts-global",
                "./ts-global",
                "./build/ts-global.wasm",
                PluginToolchain::Ts,
            ),
        ],
        tmp.path(),
        &BuildRunOptions::default(),
    )
    .expect("resolve JS/TS jco specs");

    assert_eq!(specs[0].command_argv[0], "node_modules/.bin/jco");
    assert_eq!(specs[1].command_argv[0], "jco");
    assert_eq!(specs[2].command_steps()[0][0], "tsc");
    assert_eq!(specs[2].command_argv[0], "node_modules/.bin/jco");
    assert_eq!(specs[3].command_steps()[0][0], "tsc");
    assert_eq!(specs[3].command_argv[0], "jco");

    // End-to-end preset build executes contained local `node_modules/.bin/jco` and creates missing `./build/`
    let built = build_single_plugin(&specs[0])
        .await
        .expect("contained local node_modules/.bin/jco must pass preset gate and build");
    assert_eq!(std::fs::read(&built.output_path).unwrap(), wasm_bytes);

    // Symlinked `node_modules/.bin/jco` escaping `source_dir` must fail closed with `BuildError::Policy`
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let outside_jco = outside.join("evil-jco");
    write_executable_script(&outside_jco, "#!/bin/sh\nexit 0\n");

    let js_escape = tmp.path().join("js-escape");
    std::fs::create_dir_all(js_escape.join("node_modules/.bin")).unwrap();
    std::fs::write(js_escape.join("package.json"), "{}").unwrap();
    std::fs::write(js_escape.join("index.js"), "export {}\n").unwrap();
    symlink(&outside_jco, js_escape.join("node_modules/.bin/jco")).unwrap();

    let escape_specs = resolve_plugin_builds(
        &[mk(
            "js-escape",
            "./js-escape",
            "./build/js-escape.wasm",
            PluginToolchain::Js,
        )],
        tmp.path(),
        &BuildRunOptions::default(),
    )
    .expect("resolve js-escape");
    assert_eq!(escape_specs[0].command_argv[0], "node_modules/.bin/jco");
    let escape_err = build_single_plugin(&escape_specs[0])
        .await
        .expect_err("symlink-escaped node_modules/.bin/jco must fail closed");
    assert!(
        matches!(escape_err, BuildError::Policy(_)),
        "expected BuildError::Policy for escaped local jco, got: {escape_err:?}"
    );
}

#[test]
fn direct_cpp_preset_synthesizes_three_step_clang_and_cpp20_pipeline_while_c_stays_two_step() {
    let tmp = TempDir::new("cpp-3step-vs-c-2step");

    let cpp_dir = tmp.path().join("cpp-plug");
    std::fs::create_dir_all(cpp_dir.join("src")).unwrap();
    std::fs::write(cpp_dir.join("src/plugin.cpp"), "int x = 1;\n").unwrap();

    let c_dir = tmp.path().join("c-plug");
    std::fs::create_dir_all(c_dir.join("src")).unwrap();
    std::fs::write(c_dir.join("src/plugin.c"), "int x = 1;\n").unwrap();

    let mk = |id: &str, src: &str, tc: PluginToolchain| PluginBuildConfig {
        id: Some(id.to_string()),
        source: src.to_string(),
        toolchain: Some(tc),
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: Vec::new(),
        output: format!("./build/{id}.wasm"),
        artifact: None,
    };

    for (release, expected_opt) in [(false, "-O0"), (true, "-O2")] {
        let specs = resolve_plugin_builds(
            &[
                mk("cpp-plug", "./cpp-plug", PluginToolchain::Cpp),
                mk("c-plug", "./c-plug", PluginToolchain::C),
            ],
            tmp.path(),
            &BuildRunOptions {
                release,
                ..BuildRunOptions::default()
            },
        )
        .expect("resolve C/C++ specs");

        let cpp_steps = specs[0].command_steps();
        assert_eq!(cpp_steps.len(), 3);
        assert_eq!(
            cpp_steps[0],
            &[
                "wit-bindgen",
                "c",
                "wit",
                "--world",
                "plugin",
                "--out-dir",
                "gen"
            ]
        );
        assert_eq!(
            cpp_steps[1],
            &[
                "clang",
                "--target=wasm32-wasip2",
                expected_opt,
                "-c",
                "gen/plugin.c",
                "-o",
                "gen/plugin.o"
            ]
        );
        assert_eq!(cpp_steps[2][0], "clang++");
        assert_eq!(cpp_steps[2][1], "--target=wasm32-wasip2");
        assert_eq!(cpp_steps[2][2], "-std=c++20");
        assert_eq!(cpp_steps[2][3], expected_opt);
        assert_eq!(cpp_steps[2][4], "-mexec-model=reactor");
        assert_eq!(cpp_steps[2][5], "-Igen");
        assert_eq!(cpp_steps[2][6], "./src/plugin.cpp");
        assert_eq!(cpp_steps[2][7], "gen/plugin.o");
        assert_eq!(cpp_steps[2][8], "gen/plugin_component_type.o");
        assert_eq!(cpp_steps[2][9], "-o");

        let c_steps = specs[1].command_steps();
        assert_eq!(c_steps.len(), 2);
        assert_eq!(c_steps[0][0], "wit-bindgen");
        assert_eq!(c_steps[1][0], "clang");
        assert!(c_steps[1].contains(&"gen/plugin.c".to_string()));
    }
}
