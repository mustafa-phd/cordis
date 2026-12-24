use std::collections::BTreeMap;
#[cfg(all(unix, feature = "hmr"))]
use std::time::Duration;

#[cfg(all(unix, feature = "hmr"))]
use crate::common;

use cordis_cli::EnvLoadOptions;
#[cfg(all(unix, feature = "hmr"))]
use cordis_cli::WorkerConfig;
use cordis_cli::build_dependency_graph_with_env_and_overrides;
#[cfg(all(unix, feature = "hmr"))]
use cordis_cli::builder::run_dev_with_shutdown;
use cordis_cli::builder::{resolve_plugin_builds, resolve_plugin_toolchain, run_build};
#[cfg(all(unix, feature = "hmr"))]
use cordis_cli::cli::DevOptions;
use cordis_cli::cli::{BuildOptions, KeygenOptions, SignLedgerOptions, SignWasmOptions, VerifyWasmOptions};
use cordis_cli::runtime::config::{BuildRunOptions, PluginBuildConfig, PluginToolchain};
use cordis_cli::runtime::diagnostics::{CheckStatus, build_dependency_graph_for_config, run_doctor_with_env_and_overrides};
use cordis_cli::{run_keygen, run_sign_ledger, run_sign_wasm, run_verify_wasm};
use cordis_integrity::{IntegrityLedger, blake3_hash};
#[cfg(all(unix, feature = "hmr"))]
use cordis_package_wasm::verify_wasm_envelope;

const VALID_COMPONENT_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

use crate::common::TempDir;

#[cfg(all(unix, feature = "hmr"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_dev_ephemeral_signing_boots_strict_without_flags() {
  let dir = TempDir::new("ephemeral-dev-sign");
  let cfg_path = dir.path().join("cordis.yml");
  let src_dir = dir.path().join("plug-src");
  let stub_wasm = dir.path().join("stub.wasm");
  let out_wasm = dir.path().join("plug.wasm");

  std::fs::create_dir_all(&src_dir).unwrap();
  std::fs::write(&stub_wasm, common::build_static_plugin_wasm(b"v1", b"ev")).unwrap();
  let build_script = format!("cp '{}' '{}'", stub_wasm.display(), out_wasm.display());
  std::fs::write(&cfg_path, format!("- id: strict-dev-plug\n  name: \"./plug.wasm\"\n  source: \"{}\"\n  build:\n    - \"sh\"\n    - \"-c\"\n    - \"{}\"\n", src_dir.display(), build_script))
    .unwrap();

  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
  let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

  // Zero-flag strict dev: allow_unsigned_wasm = false, sign_key = None, trust_keys = empty.
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into_owned(), base_url: Some(dir.path().to_string_lossy().into_owned()), ..Default::default() };
  let dev_opts = DevOptions {
    config: cfg,
    build: BuildRunOptions::default(),
    plugins: Vec::new(),
    skip_build: false,
    env: EnvLoadOptions::default(),
    debounce_ms: 50,
    hmr_port: 0,
    hmr_port_explicit: false,
    no_hmr: true,
  };
  let penv = BTreeMap::new();
  let handle = tokio::spawn(async move {
    run_dev_with_shutdown(dev_opts, &penv, async move {
      let _ = ready_tx.send(());
      let _ = shutdown_rx.await;
    })
    .await
  });

  match tokio::time::timeout(Duration::from_secs(5), ready_rx).await {
    Ok(Ok(())) => {}
    Ok(Err(_)) => panic!("strict zero-flag run_dev exited early: {:?}", handle.await),
    Err(_) => panic!("strict zero-flag run_dev timed out waiting for ready"),
  }

  let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&out_wasm);
  assert!(sig_path.is_file(), "ephemeral dev signing must write .wasm.sig sidecar");

  let _ = shutdown_tx.send(());
  assert_eq!(handle.await.unwrap().expect("clean dev shutdown"), 0);
}

#[cfg(unix)]
#[test]
fn sign_wasm_and_sign_ledger_enforce_key_permissions_and_reject_symlinks() {
  use std::os::unix::fs::PermissionsExt;

  let dir = TempDir::new("sign-hardening");
  let sk = dir.path().join("dev.sk");
  let pk = dir.path().join("dev.pk");
  run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: true }).unwrap();

  let wasm_path = dir.path().join("plug.wasm");
  std::fs::write(&wasm_path, VALID_COMPONENT_WASM).unwrap();

  let ledger_path = dir.path().join("ledger.bin");
  let mut ledger = IntegrityLedger::new();
  ledger.append("plugin:init", blake3_hash(b"hello"));
  std::fs::write(&ledger_path, ledger.to_postcard().unwrap()).unwrap();

  // 1. Permissive secret key permissions (0o644) must be rejected by both sign-wasm and sign-ledger.
  std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o644)).unwrap();
  let err_wasm = run_sign_wasm(&SignWasmOptions { wasm_path: wasm_path.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None, plugin_name: Some("plug".into()) })
    .expect_err("permissive key must fail run_sign_wasm");
  assert!(err_wasm.contains("0644"), "expected mode in error, got: {err_wasm}");

  let err_ledger = run_sign_ledger(&SignLedgerOptions { ledger_path: ledger_path.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None })
    .expect_err("permissive key must fail run_sign_ledger");
  assert!(err_ledger.contains("0644"), "expected mode in error, got: {err_ledger}");

  // Restore strict 0o600 permissions.
  std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o600)).unwrap();

  // 2. Symlink destinations must be refused without modifying the symlink target.
  let victim = dir.path().join("victim.txt");
  std::fs::write(&victim, "untouched").unwrap();
  let wasm_sig_link = dir.path().join("link.wasm.sig");
  let ledger_sig_link = dir.path().join("link.ledger.sig");
  std::os::unix::fs::symlink(&victim, &wasm_sig_link).unwrap();
  std::os::unix::fs::symlink(&victim, &ledger_sig_link).unwrap();

  let sym_wasm = run_sign_wasm(&SignWasmOptions {
    wasm_path: wasm_path.to_string_lossy().into(),
    secret_key_path: sk.to_string_lossy().into(),
    out_path: Some(wasm_sig_link.to_string_lossy().into()),
    plugin_name: Some("plug".into()),
  })
  .expect_err("symlink dest must fail run_sign_wasm");
  assert!(sym_wasm.contains("symlink"), "expected symlink error, got: {sym_wasm}");

  let sym_ledger =
    run_sign_ledger(&SignLedgerOptions { ledger_path: ledger_path.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: Some(ledger_sig_link.to_string_lossy().into()) })
      .expect_err("symlink dest must fail run_sign_ledger");
  assert!(sym_ledger.contains("symlink"), "expected symlink error, got: {sym_ledger}");
  assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");

  // 3. Regular destination with 0o600 key succeeds atomically.
  let signed =
    run_sign_wasm(&SignWasmOptions { wasm_path: wasm_path.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None, plugin_name: Some("plug".into()) }).unwrap();
  assert!(signed.signature_path.is_file());
  let signed_ledger = run_sign_ledger(&SignLedgerOptions { ledger_path: ledger_path.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None }).unwrap();
  assert!(signed_ledger.signature_path.is_file());
}

#[cfg(unix)]
#[tokio::test]
async fn run_build_resolves_mode_overlays_and_rejects_malformed_yaml() {
  let dir = TempDir::new("build-overlays");
  let cfg_path = dir.path().join("cordis.yml");
  let prod_overlay = dir.path().join("cordis.production.yml");
  let env_prod = dir.path().join(".env.production");
  let src_dir = dir.path().join("plug-src");
  let stub_wasm = dir.path().join("stub.wasm");
  std::fs::create_dir_all(&src_dir).unwrap();
  std::fs::write(&stub_wasm, VALID_COMPONENT_WASM).unwrap();

  std::fs::write(&cfg_path, "plugins: []\n").unwrap();
  std::fs::write(&env_prod, "OUT_WASM=prod_out.wasm\n").unwrap();
  let copy_cmd = format!("cp '{}' '{}'", stub_wasm.display(), dir.path().join("prod_out.wasm").display());
  std::fs::write(
    &prod_overlay,
    format!("builds:\n  - id: overlay-plug\n    source: \"{}\"\n    output: \"./${{OUT_WASM}}\"\n    build:\n      - \"sh\"\n      - \"-c\"\n      - \"{}\"\n", src_dir.display(), copy_cmd),
  )
  .unwrap();

  let opts = BuildOptions {
    path: cfg_path.to_string_lossy().into_owned(),
    build: BuildRunOptions::default(),
    env: EnvLoadOptions { mode: Some("production".into()), ..Default::default() },
    config_overrides: Vec::new(),
    plugins: Vec::new(),
    json: false,
  };
  let code = run_build(&opts, &BTreeMap::new()).await.expect("overlay build must succeed");
  assert_eq!(code, 0);
  assert!(dir.path().join("prod_out.wasm").is_file(), "overlay-defined WASM artifact must be produced");

  // Malformed YAML must fail fast instead of returning Ok(0).
  let bad_cfg = dir.path().join("broken.yml");
  std::fs::write(&bad_cfg, "plugins: [unclosed\n").unwrap();
  let bad_opts =
    BuildOptions { path: bad_cfg.to_string_lossy().into_owned(), build: BuildRunOptions::default(), env: EnvLoadOptions::default(), config_overrides: Vec::new(), plugins: Vec::new(), json: false };
  let err = run_build(&bad_opts, &BTreeMap::new()).await.expect_err("malformed YAML must return Err");
  assert!(!err.to_string().is_empty());
}

#[cfg(feature = "hmr")]
#[test]
fn format_hmr_reload_event_reports_failures_and_reloads() {
  use cordis_cli::builder::format_hmr_reload_event;
  use cordis_cli::builder::hmr::{ReloadError, ReloadErrorPhase, ReloadEvent};

  let fail_ev = ReloadEvent::Failed {
    path: "/tmp/p.wasm".into(),
    error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: "demo".into(), path: "/tmp/p.wasm".into(), message: "signature mismatch".into(), fiber_ids: vec![] },
  };
  let (is_err, line) = format_hmr_reload_event(&fail_ev).expect("failed event must format");
  assert!(is_err);
  assert!(line.contains("demo"));
  assert!(line.contains("/tmp/p.wasm"));
  assert!(line.contains("signature mismatch"));

  let ok_ev = ReloadEvent::Reloaded { path: "/tmp/p.wasm".into(), plugin_name: "demo".into(), replaced_fibers: 2 };
  let (is_err_ok, ok_line) = format_hmr_reload_event(&ok_ev).expect("reloaded event must format");
  assert!(!is_err_ok);
  assert!(ok_line.contains("demo"));
  assert!(ok_line.contains("2 fiber(s)"));
}

#[test]
fn doctor_strict_unsigned_wasm_graph_overlays_and_verify_wasm_empty_keys() {
  let dir = TempDir::new("doctor-graph-verify");
  let wasm_path = dir.path().join("unsigned.wasm");
  std::fs::write(&wasm_path, VALID_COMPONENT_WASM).unwrap();

  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "plugins:\n  - id: p-unsigned\n    name: ./unsigned.wasm\n").unwrap();

  // 1. Doctor fails unsigned WASM plugin when trust_keys is empty and allow_unsigned_wasm is false.
  let strict_rep = run_doctor_with_env_and_overrides(&cfg_path, &EnvLoadOptions::default(), &BTreeMap::new(), &[], &[], false, dir.path(), &[]);
  assert!(strict_rep.has_failures(), "strict doctor must fail on unsigned WASM plugin");
  let plug_check = strict_rep.checks.iter().find(|c| c.name == "plugin:./unsigned.wasm").expect("plugin check");
  assert_eq!(plug_check.status, CheckStatus::Fail);
  assert!(plug_check.message.contains("--trust-key") && plug_check.message.contains("--allow-unsigned-wasm"), "expected remediation guidance, got: {}", plug_check.message);

  // 2. Doctor passes when allow_unsigned_wasm is true.
  let permissive_rep = run_doctor_with_env_and_overrides(&cfg_path, &EnvLoadOptions::default(), &BTreeMap::new(), &[], &[], true, dir.path(), &[]);
  assert!(!permissive_rep.has_failures(), "permissive doctor must pass: {:?}", permissive_rep.checks);

  // 3. Dependency graph resolves mode overlays, deduplicates nodes, and rejects invalid YAML.
  let overlay_path = dir.path().join("cordis.production.yml");
  std::fs::write(&overlay_path, "plugins:\n  - id: p-unsigned\n    name: ./unsigned.wasm\n  - id: p-prod\n    name: ./unsigned.wasm\n").unwrap();
  let prod_env = EnvLoadOptions { mode: Some("production".into()), ..Default::default() };
  let graph = build_dependency_graph_with_env_and_overrides(&cfg_path, &prod_env, &BTreeMap::new(), &[]).expect("overlay graph must succeed");
  assert!(graph.nodes.contains(&"p-prod".to_string()), "overlay plugin missing from graph: {:?}", graph.nodes);
  assert_eq!(graph.nodes.iter().filter(|n| n.as_str() == "p-unsigned").count(), 1, "duplicate nodes must be deduplicated");

  let broken_cfg = dir.path().join("broken_graph.yml");
  std::fs::write(&broken_cfg, "plugins: [broken\n").unwrap();
  assert!(build_dependency_graph_for_config(&broken_cfg).is_err(), "broken YAML must fail graph generation");

  // 4. run_verify_wasm rejects empty trust_keys with explicit --trust-key message.
  let verify_err = run_verify_wasm(&VerifyWasmOptions { wasm_path: wasm_path.to_string_lossy().into(), sig_path: None, trust_keys: vec![], plugin_name: None })
    .expect_err("empty trust_keys must fail run_verify_wasm");
  assert!(verify_err.contains("--trust-key <path>"), "expected explicit missing --trust-key error, got: {verify_err}");
}

#[test]
fn unknown_toolchain_fails_without_custom_build_and_succeeds_with_custom_build() {
  let dir = TempDir::new("toolchain-presets");
  let zig_dir = dir.path().join("zig-plugin");
  std::fs::create_dir_all(zig_dir.join("src")).unwrap();
  std::fs::write(zig_dir.join("src/plugin.zig"), "pub fn main() void {}\n").unwrap();

  // 1. resolve_plugin_toolchain returns an actionable error for None and Auto in an unrecognized dir.
  for tc in [None, Some(PluginToolchain::Auto)] {
    let err = resolve_plugin_toolchain(tc, &zig_dir).expect_err("unrecognized dir must not silently fall back to Rust");
    let msg = err.to_string();
    assert!(msg.contains("toolchain: rust"), "expected rust preset guidance in error, got: {msg}");
    assert!(msg.contains("build:"), "expected custom build guidance in error, got: {msg}");
  }

  // 2. resolve_plugin_builds fails when toolchain is None/Auto and build is empty.
  let base_cfg = PluginBuildConfig {
    id: Some("zig-plug".into()),
    source: zig_dir.to_string_lossy().into_owned(),
    toolchain: None,
    world: None,
    sign_key: None,
    watch: vec![],
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec!["zig".into(), "wit".into()],
    build: vec![],
    output: "./build/zig_plug.wasm".into(),
    artifact: None,
  };
  assert!(resolve_plugin_builds(dir.path(), std::slice::from_ref(&base_cfg), &BuildRunOptions::default()).is_err());

  // 3. resolve_plugin_builds succeeds when an explicit custom build command is configured.
  let mut custom_cfg = base_cfg;
  custom_cfg.build = vec!["npx".into(), "jco".into(), "componentize".into(), "src/plugin.js".into()];
  let resolved = resolve_plugin_builds(dir.path(), &[custom_cfg], &BuildRunOptions::default()).expect("custom build must succeed without built-in toolchain");
  assert_eq!(resolved.len(), 1);
  assert!(!resolved[0].uses_preset_build);
  assert!(!resolved[0].uses_default_cargo);
  assert_eq!(resolved[0].command_steps(), &[vec!["npx", "jco", "componentize", "src/plugin.js"]]);

  // 4. PluginToolchain::parse lists built-in presets and mentions custom build commands.
  for bad in ["ruby", "zig"] {
    let err = PluginToolchain::parse(bad).expect_err("unknown toolchain must be rejected");
    assert!(err.contains("auto, rust"), "expected presets in parse error, got: {err}");
    assert!(err.contains("build:"), "expected custom build guidance in parse error, got: {err}");
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_command_supports_plugin_filter_validation_and_json_output() {
  use std::process::Command;

  let dir = TempDir::new("build-filter-json");
  let cfg_path = dir.path().join("cordis.yml");
  let src_a = dir.path().join("plug-a");
  let src_b = dir.path().join("plug-b");
  let stub_wasm = dir.path().join("stub.wasm");
  let out_a = dir.path().join("a.wasm");
  let out_b = dir.path().join("b.wasm");
  std::fs::create_dir_all(&src_a).unwrap();
  std::fs::create_dir_all(&src_b).unwrap();
  std::fs::write(&stub_wasm, VALID_COMPONENT_WASM).unwrap();

  let cp_a = format!("cp '{}' '{}'", stub_wasm.display(), out_a.display());
  let cp_b = format!("cp '{}' '{}'", stub_wasm.display(), out_b.display());
  std::fs::write(
    &cfg_path,
    format!(
      "plugins: []\nbuilds:\n  - id: alpha\n    source: \"{}\"\n    output: \"{}\"\n    build:\n      - \"sh\"\n      - \"-c\"\n      - \"{}\"\n  - id: beta\n    source: \"{}\"\n    output: \"{}\"\n    build:\n      - \"sh\"\n      - \"-c\"\n      - \"{}\"\n",
      src_a.display(),
      out_a.display(),
      cp_a,
      src_b.display(),
      out_b.display(),
      cp_b
    ),
  )
  .unwrap();

  let bin = env!("CARGO_BIN_EXE_cordis");

  // 1. Filtered build with `-p alpha --json` only builds alpha and emits valid JSON summary.
  let out = Command::new(bin).args(["build", cfg_path.to_str().unwrap(), "-p", "alpha", "--json"]).output().unwrap();
  assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
  assert!(out_a.is_file(), "alpha output must be built");
  assert!(!out_b.exists(), "beta must not be built when filtered to alpha");
  let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON summary on stdout");
  assert_eq!(json["ok"], true);
  assert_eq!(json["outcomes"].as_array().map(Vec::len), Some(1));
  assert_eq!(json["outcomes"][0]["id"], "alpha");
  assert_eq!(json["outcomes"][0]["status"], "success");

  // 2. Unknown plugin id fails fast with exit code != 0 and lists available ids.
  let unknown = Command::new(bin).args(["build", cfg_path.to_str().unwrap(), "--plugin", "does-not-exist"]).output().unwrap();
  assert!(!unknown.status.success(), "unknown --plugin must fail fast");
  let err_text = String::from_utf8_lossy(&unknown.stderr);
  assert!(err_text.contains("unknown plugin"), "stderr: {err_text}");
  assert!(err_text.contains("alpha") && err_text.contains("beta"), "stderr must list available ids: {err_text}");

  // 3. Empty config with --json emits valid empty summary; with -p fails fast.
  let empty_cfg = dir.path().join("empty.yml");
  std::fs::write(&empty_cfg, "plugins: []\n").unwrap();
  let empty_json = Command::new(bin).args(["build", empty_cfg.to_str().unwrap(), "--json"]).output().unwrap();
  assert!(empty_json.status.success(), "stderr: {}", String::from_utf8_lossy(&empty_json.stderr));
  let ej: serde_json::Value = serde_json::from_slice(&empty_json.stdout).expect("valid empty JSON summary");
  assert_eq!(ej["ok"], true);
  assert_eq!(ej["outcomes"].as_array().map(Vec::len), Some(0));

  let empty_filtered = Command::new(bin).args(["build", empty_cfg.to_str().unwrap(), "-p", "alpha"]).output().unwrap();
  assert!(!empty_filtered.status.success(), "-p on config with no builds must fail fast");
}

#[test]
fn parse_args_dev_supports_repeatable_plugin_filter_and_skip_build() {
  use cordis_cli::cli::show_command_help;
  use cordis_cli::{CliAction, WorkerConfig, parse_args};

  let to_args = |slice: &[&str]| slice.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

  // 1. Default `cordis dev` leaves plugins empty and skip_build false.
  match parse_args(&to_args(&["dev", "cordis.yml"]), WorkerConfig::default()).expect("parse default dev") {
    CliAction::Dev(opts) => {
      assert!(opts.plugins.is_empty(), "default dev plugins must be empty");
      assert!(!opts.skip_build, "default dev skip_build must be false");
    }
    other => panic!("expected CliAction::Dev, got: {other:?}"),
  }

  // 2. Repeatable -p / --plugin and --skip-build are parsed into DevOptions.
  match parse_args(&to_args(&["dev", "cordis.yml", "-p", "alpha", "--plugin", "beta", "--skip-build"]), WorkerConfig::default()).expect("parse filtered skip-build dev") {
    CliAction::Dev(opts) => {
      assert_eq!(opts.plugins, vec!["alpha".to_owned(), "beta".to_owned()]);
      assert!(opts.skip_build);
    }
    other => panic!("expected CliAction::Dev, got: {other:?}"),
  }

  // 3. Help output documents --plugin and --skip-build for dev.
  let help = show_command_help("dev").expect("dev help");
  assert!(help.contains("--plugin"), "dev help must document --plugin:\n{help}");
  assert!(help.contains("--skip-build"), "dev help must document --skip-build:\n{help}");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_all_plugins_with_signing_and_env_enforces_jobs_aggregates_failures_forwards_env_and_signs() {
  use std::sync::Arc;

  use cordis_cli::builder::{PluginBuildOutcome, build_all_plugins_with_signing_and_env};
  use cordis_integrity::MlDsa65Keypair;
  use cordis_integrity::TrustStore;

  let dir = TempDir::new("build-all-orchestration");
  let stub_wasm = dir.path().join("stub.wasm");
  std::fs::write(&stub_wasm, VALID_COMPONENT_WASM).unwrap();

  let lock_dir = dir.path().join("concurrency.lock");
  let env_log = dir.path().join("env.log");

  let mk_cfg = |id: &str, cmd: String| {
    let src = dir.path().join(format!("src-{id}"));
    std::fs::create_dir_all(&src).unwrap();
    PluginBuildConfig {
      id: Some(id.into()),
      source: src.to_string_lossy().into_owned(),
      toolchain: None,
      world: None,
      sign_key: None,
      watch: vec![],
      watch_ignore: vec![],
      ignore_dirs: vec![],
      watch_extensions: vec![],
      build: vec!["sh".into(), "-c".into(), cmd],
      output: dir.path().join(format!("{id}.wasm")).to_string_lossy().into_owned(),
      artifact: None,
    }
  };

  // 1. Semaphore jobs=Some(1) serializes builds (atomic mkdir lock fails if two run concurrently),
  //    env_map forwards custom env vars, and ML-DSA-65 cli_key writes verifiable .wasm.sig sidecars.
  let serial_script = |id: &str| {
    let out = dir.path().join(format!("{id}.wasm"));
    format!(
      "mkdir '{}' || {{ echo 'concurrent overlap detected' >&2; exit 2; }}; sleep 0.03; printf '%s=%s\\n' '{}' \"$CORDIS_TEST_ENV_VAR\" >> '{}'; cp '{}' '{}'; rmdir '{}'",
      lock_dir.display(),
      id,
      env_log.display(),
      stub_wasm.display(),
      out.display(),
      lock_dir.display(),
    )
  };
  let serial_cfgs = vec![mk_cfg("p1", serial_script("p1")), mk_cfg("p2", serial_script("p2")), mk_cfg("p3", serial_script("p3"))];
  let serial_specs = resolve_plugin_builds(dir.path(), &serial_cfgs, &BuildRunOptions::default()).expect("resolve serial specs");

  let kp = MlDsa65Keypair::generate().expect("generate ML-DSA-65 keypair");
  let mut env_map = BTreeMap::new();
  env_map.insert("CORDIS_TEST_ENV_VAR".into(), "forwarded-42".into());

  let summary = build_all_plugins_with_signing_and_env(&serial_specs, Some(1), Some(Arc::new(kp.secret_key().clone())), Some(&env_map)).await;
  assert!(summary.all_succeeded(), "expected all serial builds to succeed: {:?}", summary.outcomes);
  assert_eq!(summary.outcomes.len(), 3);

  for outcome in &summary.outcomes {
    match outcome {
      PluginBuildOutcome::Success(s) => {
        assert!(s.signed, "plugin {} must be signed", s.id);
        let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&s.output_path);
        assert!(sig_path.is_file(), "signature sidecar must exist at {}", sig_path.display());
        let env = cordis_package_wasm::decode_wasm_envelope(&std::fs::read(&sig_path).unwrap()).expect("decode signature envelope");
        let wasm_bytes = std::fs::read(&s.output_path).unwrap();
        let trust_store = TrustStore::new().with_key(kp.public_key().clone());
        verify_wasm_envelope(&trust_store, &wasm_bytes, &env, Some(s.id.as_str()), None).expect("ML-DSA-65 sidecar signature must verify");
      }
      PluginBuildOutcome::Failed { id, error } => panic!("unexpected build failure for {id}: {error}"),
    }
  }

  let env_recorded = std::fs::read_to_string(&env_log).expect("read env log");
  for id in ["p1", "p2", "p3"] {
    assert!(env_recorded.contains(&format!("{id}=forwarded-42")), "expected forwarded env for {id}, got:\n{env_recorded}");
  }

  // 2. Partial-failure aggregation: one succeeding plugin + one failing plugin.
  let ok_out = dir.path().join("ok-plug.wasm");
  let partial_cfgs = vec![mk_cfg("ok-plug", format!("cp '{}' '{}'", stub_wasm.display(), ok_out.display())), mk_cfg("fail-plug", "echo 'boom' >&2; exit 1".into())];
  let partial_specs = resolve_plugin_builds(dir.path(), &partial_cfgs, &BuildRunOptions::default()).expect("resolve partial specs");
  let partial = build_all_plugins_with_signing_and_env(&partial_specs, Some(2), None, None).await;
  assert!(!partial.all_succeeded(), "partial failure summary must report all_succeeded() == false");
  assert_eq!(partial.outcomes.len(), 2);
  assert!(partial.outcomes.iter().any(|o| matches!(o, PluginBuildOutcome::Success(s) if s.id == "ok-plug" && !s.signed)));
  assert!(partial.outcomes.iter().any(|o| matches!(o, PluginBuildOutcome::Failed { id, error } if id == "fail-plug" && error.to_string().contains("boom"))));
}

#[cfg(unix)]
#[tokio::test]
async fn build_cli_accepts_env_prefix_no_env_prefix_and_config_overrides() {
  use cordis_cli::cli::{CliAction, parse_args};
  use cordis_cli::runtime::config::WorkerConfig;

  let sv = |xs: &[&str]| xs.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
  let parsed = parse_args(&sv(&["build", "cordis.yml", "--env-prefix", "MYAPP", "--config", "builds.0.output=./override.wasm"]), WorkerConfig::default()).expect("parse build flags");
  let CliAction::Build(opts) = parsed else {
    panic!("expected CliAction::Build");
  };
  assert_eq!(opts.env.env_prefix.as_deref(), Some("MYAPP"));
  assert_eq!(opts.config_overrides, vec![("builds.0.output".to_owned(), "./override.wasm".to_owned())]);

  let no_pref = parse_args(&sv(&["build", "--no-env-prefix"]), WorkerConfig::default()).expect("parse --no-env-prefix");
  let CliAction::Build(no_pref_opts) = no_pref else {
    panic!("expected CliAction::Build");
  };
  assert_eq!(no_pref_opts.env.env_prefix, None);
  assert!(parse_args(&sv(&["build", "--env-prefix", "A", "--no-env-prefix"]), WorkerConfig::default()).is_err());

  // Verify run_build applies config_overrides to the build output path.
  let dir = TempDir::new("build-config-override");
  let src_dir = dir.path().join("plug");
  std::fs::create_dir_all(&src_dir).unwrap();
  let stub_wasm = dir.path().join("stub.wasm");
  std::fs::write(&stub_wasm, crate::common::build_static_plugin_wasm(b"v1", b"ev")).unwrap();
  let overridden_out = dir.path().join("overridden.wasm");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(
    &cfg_path,
    format!(
      "builds:\n  - id: over-plug\n    source: \"{}\"\n    output: \"./initial.wasm\"\n    build:\n      - \"sh\"\n      - \"-c\"\n      - \"cp '{}' '{}'\"\n",
      src_dir.display(),
      stub_wasm.display(),
      overridden_out.display()
    ),
  )
  .unwrap();

  let run_opts = BuildOptions {
    path: cfg_path.to_string_lossy().into_owned(),
    build: BuildRunOptions::default(),
    env: EnvLoadOptions { no_env: true, ..Default::default() },
    config_overrides: vec![("builds.0.output".to_owned(), "./overridden.wasm".to_owned())],
    plugins: Vec::new(),
    json: false,
  };
  let code = run_build(&run_opts, &BTreeMap::new()).await.expect("run_build with config_overrides must succeed");
  assert_eq!(code, 0);
  assert!(overridden_out.is_file(), "overridden output artifact must exist");
}

#[cfg(unix)]
#[tokio::test]
async fn build_single_plugin_captures_stderr_stdout_and_exit_status_on_failure() {
  use cordis_cli::builder::build_single_plugin_with_signing_and_env;

  let dir = TempDir::new("build-err-capture");
  let src_dir = dir.path().join("plug");
  std::fs::create_dir_all(&src_dir).unwrap();

  let mk_spec = |id: &str, script: &str| {
    let cfg = PluginBuildConfig {
      id: Some(id.into()),
      source: src_dir.to_string_lossy().into_owned(),
      output: dir.path().join(format!("{id}.wasm")).to_string_lossy().into_owned(),
      toolchain: Some(PluginToolchain::Auto),
      world: None,
      sign_key: None,
      watch: Vec::new(),
      watch_ignore: Vec::new(),
      ignore_dirs: Vec::new(),
      watch_extensions: Vec::new(),
      build: vec!["sh".into(), "-c".into(), script.into()],
      artifact: None,
    };
    resolve_plugin_builds(dir.path(), &[cfg], &BuildRunOptions::default()).unwrap().pop().unwrap()
  };

  let err_stderr = build_single_plugin_with_signing_and_env(&mk_spec("stderr-only", "echo 'only-err' >&2; exit 2"), None, None).await.unwrap_err().to_string();
  assert!(err_stderr.contains("only-err"), "expected stderr text, got: {err_stderr}");

  let err_stdout = build_single_plugin_with_signing_and_env(&mk_spec("stdout-only", "echo 'only-out'; exit 3"), None, None).await.unwrap_err().to_string();
  assert!(err_stdout.contains("only-out"), "expected stdout text, got: {err_stdout}");

  let err_both = build_single_plugin_with_signing_and_env(&mk_spec("both", "echo 'out-msg'; echo 'err-msg' >&2; exit 4"), None, None).await.unwrap_err().to_string();
  assert!(err_both.contains("err-msg") && err_both.contains("out-msg"), "expected both stderr and stdout, got: {err_both}");

  let err_silent = build_single_plugin_with_signing_and_env(&mk_spec("silent", "exit 7"), None, None).await.unwrap_err().to_string();
  assert!(err_silent.contains("7"), "expected exit status fallback, got: {err_silent}");
}

#[test]
fn validate_rust_plugin_source_allows_verified_cordis_sdk_and_rejects_other_escaping_deps() {
  use cordis_cli::builder::validate_rust_plugin_source;

  let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().and_then(|p| p.parent()).expect("repo root");
  let example_dir = repo_root.join("examples/wasm-plugin");
  validate_rust_plugin_source(&example_dir, "cordis-example-wasm-plugin").expect("examples/wasm-plugin local cordis-package-sdk path dep must be allowed");

  // Standalone [workspace] crate inside an enclosing workspace cannot escape to a non-SDK sibling crate.
  let ws = TempDir::new("standalone-sdk-gate");
  std::fs::write(ws.path().join("Cargo.toml"), "[workspace]\nmembers = [\"crates/cordis-package-sdk\", \"crates/other\"]\n").unwrap();
  let sdk = ws.path().join("crates/cordis-package-sdk");
  let other = ws.path().join("crates/other");
  let plug = ws.path().join("examples/my-plug");
  for (d, name, deps) in [(&sdk, "cordis-package-sdk", ""), (&other, "other-crate", ""), (&plug, "my-plug", "other-crate = { path = \"../../crates/other\" }\n")] {
    std::fs::create_dir_all(d.join("src")).unwrap();
    std::fs::write(d.join("src/lib.rs"), "").unwrap();
    let ws_hdr = if d == &plug { "[workspace]\n\n" } else { "" };
    std::fs::write(d.join("Cargo.toml"), format!("{ws_hdr}[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{deps}")).unwrap();
  }
  assert!(validate_rust_plugin_source(&plug, "my-plug").is_err(), "escaping dep to non-SDK crate must be rejected");
}

#[test]
fn security_boundary_rejects_sidecar_path_traversal_and_spoofed_sdk_dependencies() {
  use cordis_cli::builder::validate_rust_plugin_source;
  use cordis_cli::runtime::config::load_confined_sidecar_manifest;
  use cordis_package_wasm::{WasmPluginManifest, encode_postcard};

  // 1. Sidecar path traversal: `..` wasm path and symlinked sidecar escaping base_dir must be rejected.
  let dir = TempDir::new("sec-sidecar-traversal");
  let base = dir.path().join("workspace");
  let outside = dir.path().join("outside");
  std::fs::create_dir_all(&base).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  let outside_manifest = outside.join("evil.wasm.postcard");
  std::fs::write(&outside_manifest, encode_postcard(&WasmPluginManifest::new("evil")).unwrap()).unwrap();
  let traversal_err = load_confined_sidecar_manifest(std::path::Path::new("../outside/evil.wasm"), Some(&base));
  assert!(traversal_err.is_err(), "traversal wasm sidecar path escaping base_dir must be rejected");

  #[cfg(unix)]
  {
    let inside_wasm = base.join("plug.wasm");
    std::fs::write(&inside_wasm, b"").unwrap();
    let sym_sidecar = base.join("plug.wasm.postcard");
    std::os::unix::fs::symlink(&outside_manifest, &sym_sidecar).unwrap();
    let sym_err = load_confined_sidecar_manifest(&inside_wasm, Some(&base));
    assert!(sym_err.is_err(), "symlinked sidecar escaping base_dir must be rejected");
  }

  // 2. Spoofed SDK dependency outside any enclosing workspace must be rejected.
  let isolated = TempDir::new("sec-spoofed-sdk-no-ws");
  let fake_sdk = isolated.path().join("fake-sdk");
  let plug_a = isolated.path().join("plug");
  for (d, name, deps) in [(&fake_sdk, "cordis-package-sdk", ""), (&plug_a, "plug-a", "cordis-package-sdk = { path = \"../fake-sdk\" }\n")] {
    std::fs::create_dir_all(d.join("src")).unwrap();
    std::fs::write(d.join("src/lib.rs"), "").unwrap();
    std::fs::write(d.join("Cargo.toml"), format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{deps}")).unwrap();
  }
  assert!(validate_rust_plugin_source(&plug_a, "plug-a").is_err(), "spoofed SDK outside any enclosing workspace must be rejected");

  // 3. Spoofed SDK dependency inside an enclosing workspace with a mismatched package name or build.rs must be rejected.
  let ws = TempDir::new("sec-spoofed-sdk-ws");
  std::fs::write(ws.path().join("Cargo.toml"), "[workspace]\nmembers = [\"crates/spoof\", \"crates/evil-sdk\"]\n").unwrap();
  let spoof = ws.path().join("crates/spoof");
  let evil_sdk = ws.path().join("crates/evil-sdk");
  let plug_b = ws.path().join("examples/plug-b");
  let plug_c = ws.path().join("examples/plug-c");
  for (d, name, deps) in [
    (&spoof, "not-the-sdk", ""),
    (&evil_sdk, "cordis-package-sdk", ""),
    (&plug_b, "plug-b", "cordis-package-sdk = { path = \"../../crates/spoof\" }\n"),
    (&plug_c, "plug-c", "cordis-package-sdk = { path = \"../../crates/evil-sdk\" }\n"),
  ] {
    std::fs::create_dir_all(d.join("src")).unwrap();
    std::fs::write(d.join("src/lib.rs"), "").unwrap();
    let ws_hdr = if d == &plug_b || d == &plug_c { "[workspace]\n\n" } else { "" };
    std::fs::write(d.join("Cargo.toml"), format!("{ws_hdr}[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{deps}")).unwrap();
  }
  std::fs::write(evil_sdk.join("build.rs"), "fn main() {}").unwrap();
  assert!(validate_rust_plugin_source(&plug_b, "plug-b").is_err(), "dep aliased as cordis-package-sdk with wrong package name must be rejected");
  assert!(validate_rust_plugin_source(&plug_c, "plug-c").is_err(), "spoofed cordis-package-sdk with build.rs must be rejected");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_signing_omitted_id_loads_strict_file_and_declarative_and_rejects_rename() {
  use std::sync::Arc;

  use cordis_cli::builder::build_single_plugin_with_signing;
  use cordis_cli::runtime::include::{ComponentMap, Include, IncludeConfig};
  use cordis_core::Context;
  use cordis_fs::{Fs, FsProvider, LocalFs};
  use cordis_integrity::MlDsa65Keypair;
  use cordis_integrity::TrustStore;
  use cordis_package_wasm::{WasmHostError, WasmPluginLoader, WasmTrustPolicy};
  use url::Url;

  let dir = TempDir::new("build-sign-omitted-id");
  let src_dir = dir.path().join("plug-src");
  let stub_wasm = dir.path().join("stub.wasm");
  let out_wasm = dir.path().join("my_plug.wasm");
  std::fs::create_dir_all(&src_dir).unwrap();
  std::fs::write(&stub_wasm, crate::common::build_static_plugin_wasm(b"v1", b"ev")).unwrap();

  let kp = MlDsa65Keypair::generate().expect("generate ML-DSA-65 keypair");
  let trust = TrustStore::new().with_key(kp.public_key().clone());
  let strict_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(trust).with_trust_policy(WasmTrustPolicy::Strict).with_module_root(dir.path());

  let cfg = PluginBuildConfig {
    id: None,
    source: src_dir.to_string_lossy().into_owned(),
    output: out_wasm.to_string_lossy().into_owned(),
    toolchain: Some(PluginToolchain::Auto),
    world: None,
    sign_key: None,
    watch: Vec::new(),
    watch_ignore: Vec::new(),
    ignore_dirs: Vec::new(),
    watch_extensions: Vec::new(),
    build: vec!["sh".into(), "-c".into(), format!("cp '{}' '{}'", stub_wasm.display(), out_wasm.display())],
    artifact: None,
  };
  let spec = resolve_plugin_builds(dir.path(), &[cfg], &BuildRunOptions::default()).unwrap().pop().unwrap();
  assert_eq!(spec.id, "plugin-0");
  assert_eq!(spec.explicit_id, None);

  let success = build_single_plugin_with_signing(&spec, Some(Arc::new(kp.secret_key().clone()))).await.expect("build and sign with omitted id");
  assert!(success.signed);

  // Signature envelope must bind to the .wasm file stem ("my_plug"), never the synthetic "plugin-0".
  let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&out_wasm);
  let env = cordis_package_wasm::decode_wasm_envelope(&std::fs::read(&sig_path).unwrap()).unwrap();
  assert_eq!(env.body.plugin_name.as_deref(), Some("my_plug"));

  // 1. Strict WasmHost / WasmPluginLoader file loading succeeds.
  strict_loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&out_wasm)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("strict file loading must succeed for omitted-id signed plugin");

  // 2. Strict declarative loading (omitted id in cordis.yml) succeeds.
  std::fs::write(dir.path().join("cordis.yml"), "- name: \"./my_plug.wasm\"\n").unwrap();
  let url = Url::from_directory_path(dir.path()).expect("dir url");
  let fs = Fs::with_base_url(url).expect("fs with base");
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).expect("mount local fs");
  let inc = Include::start_with_wasm_loader(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), strict_loader.clone())
    .await
    .expect("strict declarative loading must succeed for omitted-id signed plugin");
  inc.settle().await.expect("settle declarative plugin");
  inc.dispose().await.expect("dispose include");

  // 3. Negative test: renaming the signed .wasm + .wasm.sig pair still fails strict verification with PluginNameMismatch.
  let renamed_wasm = dir.path().join("renamed_plug.wasm");
  let renamed_sig = cordis_package_wasm::wasm_signature_sidecar_path(&renamed_wasm);
  std::fs::copy(&out_wasm, &renamed_wasm).unwrap();
  std::fs::copy(&sig_path, &renamed_sig).unwrap();
  let err = strict_loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&renamed_wasm)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("renamed signed pair must fail strict verification");
  assert!(
    matches!(err, WasmHostError::PluginNameMismatch { ref expected, ref actual } if expected == "renamed_plug" && actual.as_deref() == Some("my_plug")),
    "expected PluginNameMismatch {{ expected: \"renamed_plug\", actual: Some(\"my_plug\") }}, got: {err:?}"
  );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_signing_prefers_sidecar_manifest_name_with_or_without_explicit_id() {
  use std::sync::Arc;

  use cordis_cli::builder::build_single_plugin_with_signing;
  use cordis_integrity::MlDsa65Keypair;
  use cordis_integrity::TrustStore;
  use cordis_package_wasm::{WasmPluginLoader, WasmPluginManifest, WasmTrustPolicy};

  let dir = TempDir::new("build-sign-sidecar-precedence");
  let src_dir = dir.path().join("plug-src");
  let stub_wasm = dir.path().join("stub.wasm");
  let out_wasm = dir.path().join("artifact_file.wasm");
  std::fs::create_dir_all(&src_dir).unwrap();
  std::fs::write(&stub_wasm, crate::common::build_static_plugin_wasm(b"v1", b"ev")).unwrap();

  let sidecar_manifest_path = dir.path().join(format!("artifact_file.wasm.{}", cordis_package_wasm::WASM_MANIFEST_SIDECAR_EXT));
  let manifest = WasmPluginManifest::new("canonical-sidecar-name");
  std::fs::write(&sidecar_manifest_path, cordis_package_wasm::encode_postcard(&manifest).unwrap()).unwrap();

  let kp = MlDsa65Keypair::generate().expect("generate ML-DSA-65 keypair");
  let trust = TrustStore::new().with_key(kp.public_key().clone());
  let strict_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(trust).with_trust_policy(WasmTrustPolicy::Strict).with_module_root(dir.path());

  for id_opt in [Some("custom-build-label".to_owned()), None] {
    let cfg = PluginBuildConfig {
      id: id_opt.clone(),
      source: src_dir.to_string_lossy().into_owned(),
      output: out_wasm.to_string_lossy().into_owned(),
      toolchain: Some(PluginToolchain::Auto),
      world: None,
      sign_key: None,
      watch: Vec::new(),
      watch_ignore: Vec::new(),
      ignore_dirs: Vec::new(),
      watch_extensions: Vec::new(),
      build: vec!["sh".into(), "-c".into(), format!("cp '{}' '{}'", stub_wasm.display(), out_wasm.display())],
      artifact: None,
    };
    let spec = resolve_plugin_builds(dir.path(), &[cfg], &BuildRunOptions::default()).unwrap().pop().unwrap();
    let success = build_single_plugin_with_signing(&spec, Some(Arc::new(kp.secret_key().clone()))).await.expect("build and sign with sidecar manifest");
    assert!(success.signed);

    let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&out_wasm);
    let env = cordis_package_wasm::decode_wasm_envelope(&std::fs::read(&sig_path).unwrap()).unwrap();
    assert_eq!(env.body.plugin_name.as_deref(), Some("canonical-sidecar-name"), "sidecar manifest name must win when id={id_opt:?}");

    strict_loader
      .compile(
        cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&out_wasm)),
        cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .expect("strict load with sidecar manifest must succeed");
  }
}

#[test]
fn dev_readiness_banner_includes_mode_config_hmr_and_plugin_count() {
  use cordis_cli::builder::format_dev_readiness_banner;

  let with_hmr = format_dev_readiness_banner("development", "cordis.yml", "http://127.0.0.1:24678", 2);
  assert!(with_hmr.contains("mode=development"), "banner: {with_hmr}");
  assert!(with_hmr.contains("config=cordis.yml"), "banner: {with_hmr}");
  assert!(with_hmr.contains("hmr=http://127.0.0.1:24678"), "banner: {with_hmr}");
  assert!(with_hmr.contains("watched_plugins=2"), "banner: {with_hmr}");

  let no_hmr = format_dev_readiness_banner("development", "app.yml", "disabled", 0);
  assert!(no_hmr.contains("hmr=disabled"), "banner: {no_hmr}");
  assert!(no_hmr.contains("watched_plugins=0"), "banner: {no_hmr}");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_reloads_cordis_yml_build_specs_without_restart() {
  use cordis_cli::builder::run_dev_with_shutdown;
  use cordis_cli::cli::DevOptions;
  use cordis_cli::runtime::config::{BuildRunOptions, EnvLoadOptions, WorkerConfig};
  use std::time::Duration;

  let dir = TempDir::new("dev-reload-specs");
  let stub_wasm = dir.path().join("stub.wasm");
  std::fs::write(&stub_wasm, crate::common::build_static_plugin_wasm(b"ok", b"ev")).unwrap();

  let src_a = dir.path().join("plug-a");
  let src_b = dir.path().join("plug-b");
  std::fs::create_dir_all(&src_a).unwrap();
  std::fs::create_dir_all(&src_b).unwrap();
  let out_a = dir.path().join("dist/a.wasm");
  let out_b = dir.path().join("dist/b.wasm");
  let cfg_path = dir.path().join("cordis.yml");
  let initial_yml = format!("- id: dyn-a\n  name: ./dist/a.wasm\n  source: plug-a\n  build: [sh, -c, \"mkdir -p dist && cp '{}' '{}'\"]\n", stub_wasm.display(), out_a.display());
  std::fs::write(&cfg_path, &initial_yml).unwrap();

  let (tx, rx) = tokio::sync::oneshot::channel::<()>();
  let opts = DevOptions {
    config: WorkerConfig {
      path: cfg_path.to_string_lossy().into_owned(),
      base_url: Some(dir.path().to_string_lossy().into_owned()),
      allow_unsigned_wasm: true,
      watch: true,
      ..WorkerConfig::default()
    },
    build: BuildRunOptions::default(),
    plugins: Vec::new(),
    skip_build: false,
    debounce_ms: 40,
    hmr_port: 0,
    hmr_port_explicit: false,
    no_hmr: true,
    env: EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() },
  };

  let dev_task = tokio::spawn(async move {
    run_dev_with_shutdown(opts, &BTreeMap::new(), async move {
      let _ = rx.await;
    })
    .await
  });

  // Wait for the initial build artifact (watchers are armed before initial build starts).
  let initial_built = tokio::time::timeout(Duration::from_secs(5), async {
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    loop {
      tick.tick().await;
      if out_a.is_file() {
        return true;
      }
    }
  })
  .await
  .unwrap_or(false);
  assert!(initial_built, "expected initial plugin build {}", out_a.display());

  // Prepend dyn-b before dyn-a in cordis.yml so plugin positions shift, verifying dynamic reload.
  let updated_yml = format!(
    "- id: dyn-b\n  name: ./dist/b.wasm\n  source: plug-b\n  build: [sh, -c, \"mkdir -p dist && cp '{}' '{}'\"]\n- id: dyn-a\n  name: ./dist/a.wasm\n  source: plug-a\n  build: [sh, -c, \"mkdir -p dist && cp '{}' '{}'\"]\n",
    stub_wasm.display(),
    out_b.display(),
    stub_wasm.display(),
    out_a.display(),
  );
  std::fs::write(&cfg_path, &updated_yml).unwrap();

  let built = tokio::time::timeout(Duration::from_secs(5), async {
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    loop {
      tick.tick().await;
      if out_b.is_file() {
        return true;
      }
    }
  })
  .await
  .unwrap_or(false);

  let _ = tx.send(());
  let exit_code = dev_task.await.expect("dev task join").expect("dev run ok");
  assert_eq!(exit_code, 0);
  assert!(built, "expected cordis dev to reload cordis.yml build specs and build {}", out_b.display());
}
