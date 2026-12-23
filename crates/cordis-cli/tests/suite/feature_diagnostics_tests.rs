use std::collections::BTreeMap;

use cordis_cli::EnvLoadOptions;
use cordis_cli::cli::InfoOptions;
use cordis_cli::runtime::config::{BUILTIN_SERVICE_FEATURES, builtin_service_feature, compiled_features};
use cordis_cli::runtime::diagnostics::{CheckStatus, check_yaml_content, collect_info, run_doctor_with_env};
use cordis_cli::{format_info, format_report_json};

use crate::common::TempDir;

#[test]
fn builtin_service_feature_table_is_complete_and_matches_compile_time_cfg() {
  assert_eq!(BUILTIN_SERVICE_FEATURES.len(), 6);
  for &(svc, feat, enabled) in &[
    ("@cordisjs/server", "server", cfg!(feature = "server")),
    ("@cordisjs/http", "http", cfg!(feature = "http")),
    ("@cordisjs/timer", "timer", cfg!(feature = "timer")),
    ("@cordisjs/ssr", "ssr", cfg!(feature = "ssr")),
    ("@cordisjs/template", "template", cfg!(feature = "template")),
    ("@cordisjs/hmr", "hmr", cfg!(feature = "hmr")),
  ] {
    let entry = builtin_service_feature(svc).unwrap_or_else(|| panic!("missing table entry for {svc}"));
    assert_eq!(entry.service, svc);
    assert_eq!(entry.feature, feat);
    assert_eq!(entry.enabled, enabled);
  }
  assert!(builtin_service_feature("@cordisjs/env").is_none());
  assert!(builtin_service_feature("unknown-plugin").is_none());
}

#[test]
fn info_and_doctor_report_compiled_features_in_text_and_json() {
  let dir = TempDir::new("feat-info-doctor");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();

  let info = collect_info(&InfoOptions {
    config_path: cfg_path.to_string_lossy().into_owned(),
    log_level: None,
    env: EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() },
    config_overrides: Vec::new(),
    json: false,
    graph: None,
  });
  let expected_feats = compiled_features();
  assert_eq!(info.features, expected_feats);
  assert!(info.features.iter().any(|f| f == "runtime"));

  let text = format_info(&info);
  assert!(text.contains("Features    :"), "format_info must render Features line, got:\n{text}");
  assert!(text.contains("runtime"), "format_info must list runtime feature, got:\n{text}");

  let json_str = format_report_json(&info).expect("serialize info json");
  let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("valid json");
  let json_feats: Vec<String> = parsed["features"].as_array().expect("features array").iter().map(|v| v.as_str().unwrap().to_owned()).collect();
  assert_eq!(json_feats, expected_feats);

  let doctor = run_doctor_with_env(&cfg_path, &EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() }, &BTreeMap::new(), &[], &[], true, dir.path());
  let feat_check = doctor.checks.iter().find(|c| c.name == "features").expect("doctor must include features check");

  #[cfg(all(feature = "server", feature = "http", feature = "timer", feature = "ssr", feature = "template", feature = "hmr"))]
  {
    assert_eq!(feat_check.status, CheckStatus::Pass, "full-services build should pass features check: {feat_check:?}");
    for f in ["server", "http", "timer", "ssr", "template", "hmr"] {
      assert!(info.features.iter().any(|x| x == f), "default/full-services build must include `{f}` in info.features: {:?}", info.features);
    }
  }

  #[cfg(not(all(feature = "server", feature = "http", feature = "timer", feature = "ssr", feature = "template", feature = "hmr")))]
  {
    assert_eq!(feat_check.status, CheckStatus::Warn, "slim build should warn on disabled optional features: {feat_check:?}");
    assert!(feat_check.message.contains("--features full-services"), "expected rebuild hint in doctor features check: {}", feat_check.message);
  }
}

#[cfg(feature = "server")]
#[test]
fn full_services_check_accepts_valid_builtin_server_config() {
  let rep = check_yaml_content("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 8080\n", "cordis.yml", "development");
  assert!(rep.is_ok(), "valid @cordisjs/server config should pass check when server feature is enabled: {:?}", rep.diagnostics);
}

#[cfg(not(feature = "server"))]
#[tokio::test]
async fn slim_build_reports_feature_disabled_for_uncompiled_builtin_services() {
  #[cfg(feature = "builder")]
  use std::process::Command;

  use cordis_cli::WorkerConfig;
  use cordis_cli::runtime::worker::builtin_registry::validate_builtin_service_config;
  use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
  use cordis_spec::ConfigValue;

  // 1. Direct validate_builtin_service_config reports feature_disabled with Cargo feature hint.
  let err = validate_builtin_service_config("@cordisjs/server", &ConfigValue::Null).unwrap_err();
  assert!(err.contains("feature_disabled") && err.contains("--features server") && err.contains("--features full-services"), "unexpected error: {err}");

  // 2. check_yaml_content reports diagnostic kind `feature_disabled`.
  let rep = check_yaml_content("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 8080\n", "cordis.yml", "development");
  assert!(!rep.is_ok(), "check must fail for uncompiled @cordisjs/server");
  assert!(
    rep.diagnostics.iter().any(|d| d.kind == "feature_disabled" && d.message.contains("--features server")),
    "expected feature_disabled diagnostic naming --features server, got: {:?}",
    rep.diagnostics
  );

  // 3. Real `cordis check` CLI exits non-zero and names `--features server`.
  let dir = TempDir::new("slim-check");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 8080\n").unwrap();
  #[cfg(feature = "builder")]
  {
    let out = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["check", "--no-env", cfg_path.to_str().unwrap()]).output().expect("spawn cordis check");
    assert!(!out.status.success(), "cordis check must fail in slim build for @cordisjs/server");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--features server"), "expected --features server in stderr, got:\n{stderr}");
  }

  // 4. Runtime boot (`validate_decl_target`) fails with FEATURE_DISABLED instead of MODULE_NOT_FOUND.
  let wcfg = WorkerConfig { path: cfg_path.to_string_lossy().into_owned(), ..WorkerConfig::default() };
  let logger = build_logger(&wcfg).unwrap();
  let boot_err = NativeRuntime::boot_with_env(&wcfg, &logger.logger("cordis"), Some(&BTreeMap::new())).await.err().expect("boot must fail for uncompiled @cordisjs/server");
  let boot_msg = boot_err.to_string();
  assert!(boot_msg.contains("FEATURE_DISABLED") && boot_msg.contains("--features server"), "expected FEATURE_DISABLED with --features server, got: {boot_msg}");
  assert!(!boot_msg.contains("MODULE_NOT_FOUND"), "must not report opaque MODULE_NOT_FOUND: {boot_msg}");
}

#[cfg(all(feature = "builder", not(feature = "hmr")))]
#[tokio::test]
async fn slim_build_dev_rejects_explicit_hmr_port_and_warns_without_hmr() {
  use std::process::Command;

  use cordis_cli::WorkerConfig;
  use cordis_cli::builder::run_dev_with_shutdown;
  use cordis_cli::{CliAction, parse_args};

  let dir = TempDir::new("slim-dev-hmr");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();

  let action = parse_args(&["dev".into(), cfg_path.to_string_lossy().into_owned(), "--no-env".into(), "--hmr-port".into(), "9000".into()], WorkerConfig::default()).expect("parse dev --hmr-port");
  let CliAction::Dev(dev_opts) = action else {
    panic!("expected CliAction::Dev");
  };
  assert!(dev_opts.hmr_port_explicit);
  assert_eq!(dev_opts.hmr_port, 9000);

  let err = run_dev_with_shutdown(*dev_opts, &BTreeMap::new(), std::future::pending::<()>()).await.expect_err("dev --hmr-port must fail fast without hmr feature");
  let msg = err.to_string();
  assert!(msg.contains("--hmr-port 9000") && msg.contains("--features hmr") && msg.contains("--features full-services"), "unexpected error: {msg}");

  // Real CLI `cordis dev --hmr-port 9000` exits non-zero with actionable message.
  let out = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["dev", "--no-env", "--hmr-port", "9000", cfg_path.to_str().unwrap()]).output().expect("spawn cordis dev");
  assert!(!out.status.success(), "cordis dev --hmr-port 9000 must fail in slim build");
  let stderr = String::from_utf8_lossy(&out.stderr);
  assert!(stderr.contains("--features hmr"), "expected --features hmr in stderr, got:\n{stderr}");
}
