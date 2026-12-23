#![cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cordis_cli::builder::preset_build_steps;
use cordis_cli::cli::{CliAction, GraphFormat, InfoOptions, ManifestAction, parse_args};
use cordis_cli::config::{EnvLoadOptions, PluginToolchain, WorkerConfig};
use cordis_cli::diagnostics::{
    ConfigOutput, DependencyGraphSnapshot, collect_info, export_config_json_schema,
    format_dependency_graph, run_check_with_env_and_overrides,
};
use cordis_cli::integrity::run_manifest;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let mut rnd = [0u8; 8];
        let _ = getrandom::fill(&mut rnd);
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!(
            "cordis-bugfix-{prefix}-{}-{hex}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Bug 1: `cordis check` must resolve overlays & env interpolation even when `--config`
/// overrides are omitted, and must report an error instead of falling back to raw YAML.
#[test]
fn check_resolves_overlays_and_env_without_config_overrides_and_errors_on_failure() {
    let dir = TempDir::new("check-overlay");
    let cfg = dir.path().join("cordis.yml");
    let overlay = dir.path().join("cordis.development.yml");
    let env_opts = EnvLoadOptions {
        no_env: true,
        ..EnvLoadOptions::default()
    };

    // 1a. Missing required env var in a mode overlay must fail check even with empty overrides.
    std::fs::write(
        &cfg,
        "plugins:\n  - id: srv\n    name: \"@cordisjs/server\"\n    config:\n      port: 3000\n",
    )
    .unwrap();
    std::fs::write(
        &overlay,
        "plugins:\n  - id: srv\n    config:\n      host: \"${REQUIRED_HOST:?missing host}\"\n",
    )
    .unwrap();

    let report_missing =
        run_check_with_env_and_overrides(&cfg, &[], &env_opts, &BTreeMap::new(), &[]);
    assert!(
        !report_missing.is_ok(),
        "check must fail when required env var in overlay is missing: {report_missing:?}"
    );
    assert!(
        report_missing
            .diagnostics
            .iter()
            .any(|d| d.message.contains("missing host") || d.message.contains("REQUIRED_HOST")),
        "expected diagnostic mentioning missing host, got: {:?}",
        report_missing.diagnostics
    );

    // 1b. Providing the env var makes resolution succeed and validates the merged plugins.
    let mut env = BTreeMap::new();
    env.insert("REQUIRED_HOST".into(), "127.0.0.1".into());
    let report_ok = run_check_with_env_and_overrides(&cfg, &[], &env_opts, &env, &[]);
    assert!(
        report_ok.is_ok(),
        "check should succeed once overlay env var is set: {:?}",
        report_ok.diagnostics
    );

    // 1c. Invalid YAML in an overlay must report a diagnostic error (no raw fallback).
    std::fs::write(&overlay, "plugins: [unterminated\n").unwrap();
    let report_bad_overlay = run_check_with_env_and_overrides(&cfg, &[], &env_opts, &env, &[]);
    assert!(
        !report_bad_overlay.is_ok(),
        "check must fail on broken overlay YAML instead of falling back to raw config"
    );
    assert!(
        report_bad_overlay
            .diagnostics
            .iter()
            .any(|d| d.kind == "config_error"),
        "expected config_error diagnostic, got: {:?}",
        report_bad_overlay.diagnostics
    );
}

/// Bug 2: `cordis check` CLI spec must accept `--env-prefix` and `--no-env-prefix`.
#[test]
fn cli_check_accepts_env_prefix_and_no_env_prefix_flags() {
    let args_prefix: Vec<String> = ["check", "--env-prefix", "MYAPP_", "--no-env", "cordis.yml"]
        .into_iter()
        .map(String::from)
        .collect();
    let parsed_prefix =
        parse_args(&args_prefix, WorkerConfig::default()).expect("parse check --env-prefix");
    match parsed_prefix {
        CliAction::Check(opts) => {
            assert_eq!(opts.env.env_prefix.as_deref(), Some("MYAPP_"));
        }
        other => panic!("expected CliAction::Check, got {other:?}"),
    }

    let args_no_prefix: Vec<String> = ["check", "--no-env-prefix", "cordis.yml"]
        .into_iter()
        .map(String::from)
        .collect();
    let parsed_no_prefix =
        parse_args(&args_no_prefix, WorkerConfig::default()).expect("parse check --no-env-prefix");
    match parsed_no_prefix {
        CliAction::Check(opts) => {
            assert_eq!(opts.env.env_prefix, None);
        }
        other => panic!("expected CliAction::Check, got {other:?}"),
    }
}

/// Bug 3: `collect_info` (and `cordis info --config ... --json`) must apply `--config` overrides.
#[test]
fn collect_info_and_cli_info_apply_config_overrides() {
    let dir = TempDir::new("info-overrides");
    let cfg = dir.path().join("cordis.yml");
    std::fs::write(&cfg, "log_level: info\nmode: development\nplugins: []\n").unwrap();

    let info_opts = InfoOptions {
        config_path: cfg.to_string_lossy().into_owned(),
        log_level: None,
        env: EnvLoadOptions {
            no_env: true,
            ..EnvLoadOptions::default()
        },
        config_overrides: vec![
            ("log_level".into(), "debug".into()),
            ("mode".into(), "staging".into()),
        ],
        json: false,
        graph: None,
    };
    let info = collect_info(&info_opts);
    assert_eq!(info.log_level, "debug");
    assert_eq!(info.mode, "staging");

    // Also verify end-to-end via the compiled `cordis` binary.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_cordis"))
        .args([
            "info",
            "--no-env",
            "--json",
            "--config",
            "log_level=warn",
            "--config",
            "mode=production",
            cfg.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cordis info");
    assert!(
        output.status.success(),
        "cordis info failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse cordis info --json output");
    assert_eq!(json["log_level"], "warn");
    assert_eq!(json["mode"], "production");
}

/// Bug 4: `GraphFormat::Mermaid` must emit isolated nodes from `s.nodes` and quote IDs
/// containing special characters.
#[test]
fn mermaid_graph_emits_isolated_nodes_and_quotes_special_character_ids() {
    let snapshot = DependencyGraphSnapshot {
        nodes: vec![
            "@cordisjs/server".into(),
            "./plugins/auth.wasm".into(),
            "solo\"node".into(),
        ],
        edges: vec![("./plugins/auth.wasm".into(), "@cordisjs/server".into())],
    };

    let mermaid = match format_dependency_graph(&snapshot, GraphFormat::Mermaid)
        .expect("format mermaid graph")
    {
        ConfigOutput::Text(s) => s,
        ConfigOutput::Binary(_) => panic!("expected text mermaid output"),
    };
    assert!(
        mermaid.contains("graph TD"),
        "expected Mermaid header: {mermaid}"
    );
    assert!(
        mermaid.contains("\"@cordisjs/server\""),
        "expected quoted scoped ID: {mermaid}"
    );
    assert!(
        mermaid.contains("\"./plugins/auth.wasm\" --> \"@cordisjs/server\""),
        "expected quoted edge endpoints: {mermaid}"
    );
    assert!(
        mermaid.contains("\"solo\\\"node\""),
        "expected isolated node with escaped quote to be emitted: {mermaid}"
    );
}

/// Bug 5: `cordis build` must propagate loaded `.env` variables into spawned build child processes.
#[cfg(unix)]
#[test]
fn build_propagates_dotenv_variables_into_spawned_child_processes() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("build-dotenv");
    let plugin_dir = dir.path().join("my-plugin");
    std::fs::create_dir_all(&plugin_dir).unwrap();

    // `.env` in workspace root sets a custom variable that the build script asserts & records.
    std::fs::write(
        dir.path().join(".env"),
        "BUILD_MARKER_FROM_DOTENV=hello-from-dotenv\n",
    )
    .unwrap();

    let script_path = plugin_dir.join("build.sh");
    let captured_path = dir.path().join("captured-env.txt");
    let out_wasm = dir.path().join("dist/my-plugin.wasm");
    std::fs::write(
        &script_path,
        format!(
            "#!/bin/sh\nset -e\nprintf '%s' \"$BUILD_MARKER_FROM_DOTENV\" > '{}'\nmkdir -p '{}'\nprintf '\\000asm\\015\\000\\001\\000' > '{}'\n",
            captured_path.display(),
            out_wasm.parent().unwrap().display(),
            out_wasm.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let cfg = dir.path().join("cordis.yml");
    std::fs::write(
        &cfg,
        "plugins:\n  - id: my-plugin\n    name: ./dist/my-plugin.wasm\n    source: ./my-plugin\n    build:\n      - sh\n      - ./build.sh\n",
    )
    .unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_cordis"))
        .current_dir(dir.path())
        .args(["build", cfg.to_str().unwrap()])
        .output()
        .expect("spawn cordis build");

    assert!(
        output.status.success(),
        "cordis build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let captured = std::fs::read_to_string(&captured_path)
        .expect("build script should have written captured-env.txt");
    assert_eq!(captured, "hello-from-dotenv");
}

/// Bug 6: `PluginToolchain::C` preset must replace `-` with `_` in the WIT world name
/// for generated C source and component type object paths.
#[test]
fn c_plugin_preset_normalizes_hyphenated_wit_world_stem() {
    let dir = TempDir::new("c-world-stem");
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::create_dir_all(dir.path().join("wit")).unwrap();
    std::fs::write(dir.path().join("src/plugin.c"), "int x = 0;\n").unwrap();

    let steps = preset_build_steps(
        PluginToolchain::C,
        dir.path(),
        "wasm32-wasip2",
        "plugin-with-schema",
        false,
        Path::new("build/plugin.wasm"),
    );

    assert_eq!(
        steps.len(),
        2,
        "expected wit-bindgen + clang steps: {steps:?}"
    );
    assert!(
        steps[0].contains(&"plugin-with-schema".to_string()),
        "wit-bindgen step should keep original world name: {:?}",
        steps[0]
    );
    assert!(
        steps[1].contains(&"gen/plugin_with_schema.c".to_string()),
        "clang step should compile gen/plugin_with_schema.c: {:?}",
        steps[1]
    );
    assert!(
        steps[1].contains(&"gen/plugin_with_schema_component_type.o".to_string()),
        "clang step should link gen/plugin_with_schema_component_type.o: {:?}",
        steps[1]
    );
}

/// Bug 7: `ManifestAction::Validate` with `json: true` must emit valid `serde_json`-escaped JSON
/// even when the path contains quotes/backslashes/special characters.
#[test]
fn manifest_validate_json_escapes_special_characters_via_serde_json() {
    let dir = TempDir::new("manifest-json");
    let weird_path = dir.path().join("quoted\"name\\manifest.json");
    std::fs::write(
        &weird_path,
        r#"{"schema_version":1,"plugin_name":"demo","version":"0.1.0","artifact":"./demo.wasm","sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
    )
    .unwrap();

    // Test direct API as well as CLI stdout.
    let _ = run_manifest(&ManifestAction::Validate {
        path: weird_path.to_string_lossy().into_owned(),
        json: true,
    });

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_cordis"))
        .args([
            "manifest",
            "validate",
            "--json",
            weird_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cordis manifest validate");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("manifest validate --json emitted invalid JSON ({e}): {stdout}")
    });
    assert!(
        parsed.get("valid").is_some(),
        "missing valid field: {parsed}"
    );
    assert_eq!(parsed["path"], weird_path.to_string_lossy().as_ref());
}

/// Bug 8: Exported config JSON schema must omit stale `js`, `ts`, and `populate` fields.
#[test]
fn exported_config_json_schema_omits_js_ts_and_populate() {
    let schema_str = export_config_json_schema(None).expect("export config JSON schema");
    let schema: serde_json::Value =
        serde_json::from_str(&schema_str).expect("valid config JSON schema");

    let toolchain_enum = schema["$defs"]["PluginBuildConfig"]["properties"]["toolchain"]["enum"]
        .as_array()
        .expect("PluginBuildConfig.properties.toolchain.enum array");
    let toolchains: Vec<&str> = toolchain_enum.iter().filter_map(|v| v.as_str()).collect();
    assert!(
        !toolchains.contains(&"js"),
        "schema must omit js: {toolchains:?}"
    );
    assert!(
        !toolchains.contains(&"ts"),
        "schema must omit ts: {toolchains:?}"
    );
    for kept in ["rust", "c", "cpp", "go", "python"] {
        assert!(
            toolchains.contains(&kept),
            "schema must retain {kept}: {toolchains:?}"
        );
    }

    let env_schema_str =
        export_config_json_schema(Some("@cordisjs/env")).expect("export @cordisjs/env JSON schema");
    let env_schema: serde_json::Value =
        serde_json::from_str(&env_schema_str).expect("valid @cordisjs/env JSON schema");
    let env_props = env_schema["properties"]
        .as_object()
        .expect("@cordisjs/env properties object");
    assert!(
        !env_props.contains_key("populate"),
        "schema must omit stale populate property: {env_props:?}"
    );
}
