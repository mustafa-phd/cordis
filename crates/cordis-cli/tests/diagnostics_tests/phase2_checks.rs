use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::cli_and_yaml::args;
use cordis_cli::*;
use std::collections::BTreeMap;

static P2_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_workspace(prefix: &str) -> PathBuf {
    let seq = P2_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-cli-p2-{prefix}-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn check_file_verifies_on_disk_wasm_8byte_header_and_extra_wasm_flag() {
    let dir = temp_workspace("check-wasm-disk");
    let cfg = dir.join("cordis.yml");
    std::fs::write(&cfg, "[]\n").unwrap();

    // Missing --wasm plugin fails on-disk check
    let missing =
        cordis_cli::run_check_file(&cfg, &BTreeMap::new(), &["./missing.wasm".to_string()]);
    assert!(!missing.is_ok());
    assert!(missing.files_verified);
    assert!(missing.wasm_plugins.is_empty());
    assert!(missing.diagnostics.iter().any(|d| {
        d.kind == CheckDiagnosticKind::PluginPolicy && d.message.contains("missing.wasm")
    }));

    // Short (<8 bytes) .wasm file fails
    let short_wasm = dir.join("short.wasm");
    std::fs::write(&short_wasm, [0x00, 0x61, 0x73, 0x6d]).unwrap();
    let short_res =
        cordis_cli::run_check_file(&cfg, &BTreeMap::new(), &["./short.wasm".to_string()]);
    assert!(!short_res.is_ok());
    assert!(
        short_res
            .diagnostics
            .iter()
            .any(|d| d.message.contains("too short"))
    );

    // Valid 8-byte header .wasm file passes on-disk check
    let ok_wasm = dir.join("ok.wasm");
    std::fs::write(&ok_wasm, [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]).unwrap();
    let ok_res = cordis_cli::run_check_file(&cfg, &BTreeMap::new(), &["./ok.wasm".to_string()]);
    assert!(
        ok_res.is_ok(),
        "unexpected errors: {:?}",
        ok_res.diagnostics
    );
    assert!(ok_res.files_verified);
    assert_eq!(ok_res.wasm_plugins, vec!["./ok.wasm".to_string()]);
    let formatted = format_check_report(&ok_res);
    assert!(formatted.contains("verified on disk"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_rejects_core_wasm_non_component_and_suggests_wasm32_wasip2() {
    let dir = temp_workspace("doctor-non-component");
    let cfg = dir.join("cordis.yml");
    std::fs::write(&cfg, "[]\n").unwrap();

    // A bare 8-byte core Wasm v1 module is NOT a valid Wasmtime Component
    let core_wasm = dir.join("core.wasm");
    std::fs::write(&core_wasm, [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]).unwrap();

    let report =
        cordis_cli::run_doctor_with_env(&cfg, &BTreeMap::new(), &["./core.wasm".to_string()], &dir);
    assert!(report.has_failures());
    let formatted = format_doctor_report(&report);
    assert!(
        formatted.contains("wasm32-wasip2"),
        "expected wasm32-wasip2 fix hint, got:\n{formatted}"
    );
    assert!(
        !formatted.contains("wasm32-unknown-unknown"),
        "doctor must never suggest wasm32-unknown-unknown, got:\n{formatted}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn binary_json_output_and_missing_explicit_env_file_across_info_check_doctor() {
    let bin = env!("CARGO_BIN_EXE_cordis");
    let dir = temp_workspace("json-e2e");
    let cfg = dir.join("cordis.yml");
    std::fs::write(&cfg, "[]\n").unwrap();
    std::fs::write(dir.join(".env.staging"), "CORDIS_LOG_LEVEL=debug\n").unwrap();

    // 1. `cordis info <path> --mode staging --json` applies path & .env and emits valid JSON
    let info_out = Command::new(bin)
        .args(["info", cfg.to_str().unwrap(), "--mode", "staging", "--json"])
        .env_remove("CORDIS_LOG_LEVEL")
        .env_remove("LOG_LEVEL")
        .output()
        .unwrap();
    assert!(info_out.status.success());
    let info_stdout = String::from_utf8(info_out.stdout).unwrap();
    assert!(!info_stdout.contains('\x1b'));
    use sonic_rs::{JsonContainerTrait, JsonValueTrait};
    let info_json: sonic_rs::Value =
        sonic_rs::from_str(info_stdout.trim()).expect("valid info JSON");
    assert_eq!(info_json["version"], CORDIS_VERSION);
    assert_eq!(info_json["log_level"], "debug");
    assert!(
        info_json["config_path"]
            .as_str()
            .unwrap()
            .ends_with("cordis.yml")
    );

    // 2. `cordis check <path> --json` passing
    let check_ok = Command::new(bin)
        .args(["check", cfg.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(check_ok.status.success());
    let check_ok_stdout = String::from_utf8(check_ok.stdout).unwrap();
    assert!(!check_ok_stdout.contains('\x1b'));
    let check_ok_json: sonic_rs::Value =
        sonic_rs::from_str(check_ok_stdout.trim()).expect("valid check JSON");
    assert_eq!(check_ok_json["files_verified"], true);
    assert_eq!(check_ok_json["diagnostics"].as_array().unwrap().len(), 0);

    // 3. `cordis check <path> --env-file missing.env --json` exits 1 with clean JSON on stdout
    let check_missing_env = Command::new(bin)
        .args([
            "check",
            cfg.to_str().unwrap(),
            "--env-file",
            "missing.env",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(check_missing_env.status.code(), Some(1));
    let check_fail_stdout = String::from_utf8(check_missing_env.stdout).unwrap();
    assert!(!check_fail_stdout.contains('\x1b'));
    let check_fail_json: sonic_rs::Value =
        sonic_rs::from_str(check_fail_stdout.trim()).expect("valid failing check JSON");
    assert!(
        !check_fail_json["diagnostics"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 4. `cordis doctor <path> --env-file missing.env --json` exits 1 with clean JSON on stdout
    let doctor_missing_env = Command::new(bin)
        .args([
            "doctor",
            cfg.to_str().unwrap(),
            "--env-file",
            "missing.env",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(doctor_missing_env.status.code(), Some(1));
    let doctor_stdout = String::from_utf8(doctor_missing_env.stdout).unwrap();
    assert!(!doctor_stdout.contains('\x1b'));
    let doctor_json: sonic_rs::Value =
        sonic_rs::from_str(doctor_stdout.trim()).expect("valid doctor JSON");
    let checks = doctor_json["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "Environment (.env)" && c["status"] == "fail")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_mode_overlays_validates_merged_config_and_reports_exact_overlay_filename() {
    let dir = temp_workspace("check-mode-overlays");
    let cfg = dir.join("cordis.yml");
    let local_cfg = dir.join("cordis.local.yml");
    let staging_cfg = dir.join("cordis.staging.yml");
    let staging_local_cfg = dir.join("cordis.staging.local.yml");

    // Base declares a server with an invalid port that is overridden to a valid port by staging overlay.
    std::fs::write(
        &cfg,
        "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: 0.0.0.0\n    port: 70000\n",
    )
    .unwrap();
    std::fs::write(&local_cfg, "- id: srv\n  config:\n    port: 70001\n").unwrap();
    std::fs::write(&staging_cfg, "- id: srv\n  config:\n    port: 8080\n").unwrap();
    std::fs::write(&staging_local_cfg, "- id: srv\n  config:\n    port: 8081\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_cordis");

    // 1. Valid merged cascade passes `cordis check --mode staging`.
    let ok_out = Command::new(bin)
        .args(["check", cfg.to_str().unwrap(), "--mode", "staging"])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "expected valid merged staging config to pass, stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    // 2. Syntax error in `cordis.staging.local.yml` names that exact overlay file.
    std::fs::write(&staging_local_cfg, "- id: srv\n  config: [unclosed\n").unwrap();
    let bad_out = Command::new(bin)
        .args(["check", cfg.to_str().unwrap(), "--mode", "staging"])
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        stderr.contains("cordis.staging.local.yml"),
        "expected exact offending overlay filename in stderr:\n{stderr}"
    );

    // 3. Invalid mode name is rejected cleanly.
    let bad_mode =
        cordis_cli::run_check_file_with_mode(&cfg, Some("../evil"), &BTreeMap::new(), &[]);
    assert!(!bad_mode.is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_parses_graph_flag_and_rejects_unknown_formats() {
    for (raw, expected) in [
        ("dot", GraphFormat::Dot),
        ("mermaid", GraphFormat::Mermaid),
        ("json", GraphFormat::Json),
        ("postcard", GraphFormat::Postcard),
        ("DOT", GraphFormat::Dot),
    ] {
        let info_act = parse_args(
            &args(&["info", "--graph", raw]),
            WorkerConfig::default(),
            false,
        )
        .unwrap();
        assert_eq!(
            info_act,
            CliAction::Info(InfoOptions {
                config_path: "./cordis.yml".to_string(),
                log_level: None,
                env: EnvLoadOptions::default(),
                json: false,
                graph: Some(expected),
            })
        );

        let check_act = parse_args(
            &args(&["check", "./cordis.yml", "--graph", raw]),
            WorkerConfig::default(),
            false,
        )
        .unwrap();
        assert_eq!(
            check_act,
            CliAction::Check(CheckOptions {
                path: "./cordis.yml".to_string(),
                extra_plugins: Vec::new(),
                env: EnvLoadOptions::default(),
                json: false,
                graph: Some(expected),
            })
        );
    }

    // Unknown format rejected with clear error on both `info` and `check`.
    for cmd in ["info", "check"] {
        let err = parse_args(
            &args(&[cmd, "--graph", "xml"]),
            WorkerConfig::default(),
            false,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("unsupported --graph format") && msg.contains("xml"),
            "expected clear unknown-format error for `{cmd}`, got: {msg}"
        );

        let missing_err =
            parse_args(&args(&[cmd, "--graph"]), WorkerConfig::default(), false).unwrap_err();
        assert!(
            missing_err
                .to_string()
                .contains("--graph requires a format"),
            "expected missing-format error for `{cmd}`, got: {missing_err}"
        );
    }
}

#[test]
fn cli_graph_export_formats_dot_mermaid_json_and_postcard() {
    let dir = std::env::temp_dir().join(format!(
        "cordis-graph-cli-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("cordis.yml");
    std::fs::write(
        &cfg,
        "- id: srv\n  name: '@cordisjs/server'\n  config:\n    port: 8080\n- id: ssr\n  name: '@cordisjs/ssr'\n",
    )
    .unwrap();

    let snap = build_dependency_graph_for_config(
        cfg.to_str().unwrap(),
        &EnvLoadOptions::default(),
        &[],
        true,
    )
    .unwrap();
    assert!(snap.nodes.iter().any(|n| n.name == "@cordisjs/server"));
    assert!(snap.nodes.iter().any(|n| n.name == "@cordisjs/ssr"));
    assert!(
        snap.edges
            .iter()
            .any(|e| e.service == "server" && e.resolved)
    );

    // DOT
    let dot = match format_dependency_graph(&snap, GraphFormat::Dot).unwrap() {
        GraphOutput::Text(t) => t,
        other => panic!("expected Text, got {other:?}"),
    };
    assert!(dot.starts_with("digraph cordis_dependencies {"));
    assert!(dot.contains("@cordisjs/server"));
    assert!(dot.contains("@cordisjs/ssr"));

    // Mermaid
    let mermaid = match format_dependency_graph(&snap, GraphFormat::Mermaid).unwrap() {
        GraphOutput::Text(t) => t,
        other => panic!("expected Text, got {other:?}"),
    };
    assert!(mermaid.starts_with("graph LR\n"));
    assert!(mermaid.contains("@cordisjs/server"));

    // JSON (serialized and round-tripped via sonic-rs)
    let json = match format_dependency_graph(&snap, GraphFormat::Json).unwrap() {
        GraphOutput::Text(t) => t,
        other => panic!("expected Text, got {other:?}"),
    };
    let parsed_json: cordis_core::DependencyGraphSnapshot =
        sonic_rs::from_str(&json).expect("JSON output must deserialize to snapshot");
    assert_eq!(parsed_json, snap);

    // Postcard binary round-trip
    let postcard_bytes = match format_dependency_graph(&snap, GraphFormat::Postcard).unwrap() {
        GraphOutput::Binary(b) => b,
        other => panic!("expected Binary, got {other:?}"),
    };
    let decoded: cordis_core::DependencyGraphSnapshot =
        cordis_core::decode_postcard(&postcard_bytes)
            .expect("postcard output must decode to snapshot");
    assert_eq!(decoded, snap);

    // End-to-end binary verification for `cordis check --graph` and `cordis info --graph`.
    let bin = env!("CARGO_BIN_EXE_cordis");

    let check_dot = Command::new(bin)
        .args(["check", cfg.to_str().unwrap(), "--graph", "dot"])
        .output()
        .unwrap();
    assert!(check_dot.status.success());
    assert!(String::from_utf8_lossy(&check_dot.stdout).contains("digraph cordis_dependencies"));

    let check_postcard = Command::new(bin)
        .args(["check", cfg.to_str().unwrap(), "--graph", "postcard"])
        .output()
        .unwrap();
    assert!(check_postcard.status.success());
    let bin_decoded: cordis_core::DependencyGraphSnapshot =
        cordis_core::decode_postcard(&check_postcard.stdout)
            .expect("CLI stdout postcard bytes must decode cleanly");
    assert!(
        bin_decoded
            .nodes
            .iter()
            .any(|n| n.name == "@cordisjs/server")
    );

    let info_json = Command::new(bin)
        .args(["info", cfg.to_str().unwrap(), "--graph", "json"])
        .output()
        .unwrap();
    assert!(info_json.status.success());
    let info_decoded: cordis_core::DependencyGraphSnapshot =
        sonic_rs::from_slice(&info_json.stdout)
            .expect("CLI info --graph json must be valid JSON snapshot");
    assert!(info_decoded.nodes.iter().any(|n| n.name == "@cordisjs/ssr"));

    let bad_fmt = Command::new(bin)
        .args(["check", cfg.to_str().unwrap(), "--graph", "yaml"])
        .output()
        .unwrap();
    assert!(!bad_fmt.status.success());
    assert!(
        String::from_utf8_lossy(&bad_fmt.stderr).contains("unsupported --graph format"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_fmt.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dot_and_mermaid_formatter_escaping_work_deterministically() {
    use cordis_cli::{to_dot, to_mermaid, write_dot, write_mermaid};
    use cordis_core::{
        DependencyGraphEdge, DependencyGraphNode, DependencyGraphSnapshot, FiberState, RealmId,
    };

    let realm = RealmId::new();
    let snapshot = DependencyGraphSnapshot {
        nodes: vec![
            DependencyGraphNode {
                fiber_id: 0,
                name: "root".to_string(),
                state: FiberState::Active,
                realms: vec![realm],
                declared_provides: Vec::new(),
                live_provides: vec!["svc[\"a\"]\nline2".to_string()],
            },
            DependencyGraphNode {
                fiber_id: 1,
                name: "plugin \"alpha\" [v1]\nnext".to_string(),
                state: FiberState::Pending,
                realms: vec![realm],
                declared_provides: vec!["out".to_string()],
                live_provides: Vec::new(),
            },
        ],
        edges: vec![
            DependencyGraphEdge {
                from_fiber_id: 1,
                to_fiber_id: Some(0),
                service: "svc[\"a\"]\nline2".to_string(),
                realm_id: realm,
                resolved: true,
                optional: false,
            },
            DependencyGraphEdge {
                from_fiber_id: 1,
                to_fiber_id: None,
                service: "missing [\"x\"]\nend".to_string(),
                realm_id: realm,
                resolved: false,
                optional: false,
            },
        ],
    };

    // DOT formatting & escaping (no raw unescaped quotes/brackets/newlines inside labels).
    let dot = to_dot(&snapshot);
    let mut dot_buf = String::new();
    write_dot(&snapshot, &mut dot_buf).unwrap();
    assert_eq!(dot, dot_buf);
    assert_eq!(
        format_dependency_graph(&snapshot, GraphFormat::Dot).unwrap(),
        GraphOutput::Text(dot.clone())
    );
    assert!(dot.starts_with("digraph cordis_dependencies {"));
    assert!(dot.contains("plugin \\\"alpha\\\" \\[v1\\]\\nnext (Pending)"));
    assert!(dot.contains("svc\\[\\\"a\\\"\\]\\nline2"));
    assert!(dot.contains("missing \\[\\\"x\\\"\\]\\nend"));
    assert!(dot.contains("style=dashed"));

    // Mermaid formatting & escaping.
    let mermaid = to_mermaid(&snapshot);
    let mut mermaid_buf = String::new();
    write_mermaid(&snapshot, &mut mermaid_buf).unwrap();
    assert_eq!(mermaid, mermaid_buf);
    assert_eq!(
        format_dependency_graph(&snapshot, GraphFormat::Mermaid).unwrap(),
        GraphOutput::Text(mermaid.clone())
    );
    assert!(mermaid.starts_with("graph LR\n"));
    assert!(mermaid.contains("plugin &quot;alpha&quot; &#91;v1&#93;<br/>next (Pending)"));
    assert!(mermaid.contains("svc&#91;&quot;a&quot;&#93;<br/>line2"));
    assert!(mermaid.contains("missing &#91;&quot;x&quot;&#93;<br/>end"));
    assert!(mermaid.contains("-.->"));

    // Ensure no raw newline leaked inside any node or edge line.
    for line in mermaid.lines().skip(1) {
        assert!(!line.is_empty());
    }
}
