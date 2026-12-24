mod build_dev_doctor_presets {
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
}

mod preset_and_guest_decoder {
  use std::path::{Path, PathBuf};
  use std::process::Command;

  use crate::common::TempDir;

  const VALID_COMPONENT_WASM_A: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00];
  const VALID_COMPONENT_WASM_B: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x02, 0x00];

  fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().and_then(Path::parent).expect("workspace root").to_path_buf()
  }

  #[cfg(unix)]
  fn write_exec(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(p) = path.parent() {
      std::fs::create_dir_all(p).unwrap();
    }
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
  }

  #[cfg(unix)]
  #[test]
  fn default_cargo_lookup_resolves_exact_crate_wasm_under_custom_cargo_target_dir() {
    let cordis_bin = env!("CARGO_BIN_EXE_cordis");

    for (label, cargo_toml, expected_wasm_name, decoy_wasm_name) in [
      ("package-name", "[package]\nname = \"my-cool-plugin\"\nversion = \"0.1.0\"\nedition = \"2024\"\n", "my_cool_plugin.wasm", "aaa_decoy.wasm"),
      ("lib-name-override", "[package]\nname = \"pkg-name\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\nname = \"custom_lib_name\"\n", "custom_lib_name.wasm", "pkg_name.wasm"),
    ] {
      let dir = TempDir::new(label);
      let src_dir = dir.path().join("rust-plug");
      std::fs::create_dir_all(src_dir.join("src")).unwrap();
      std::fs::write(src_dir.join("Cargo.toml"), cargo_toml).unwrap();
      std::fs::write(src_dir.join("src/lib.rs"), "").unwrap();

      let custom_target = dir.path().join("custom-target");
      let artifact_dir = custom_target.join("wasm32-wasip2/release");
      std::fs::create_dir_all(&artifact_dir).unwrap();
      std::fs::write(artifact_dir.join(decoy_wasm_name), VALID_COMPONENT_WASM_A).unwrap();
      std::fs::write(artifact_dir.join(expected_wasm_name), VALID_COMPONENT_WASM_B).unwrap();

      let fake_bin = dir.path().join("fake-bin");
      write_exec(&fake_bin.join("cargo"), "#!/bin/sh\nexit 0\n");

      let out_wasm = dir.path().join("out/plugin.wasm");
      let cfg_path = dir.path().join("cordis.yml");
      std::fs::write(&cfg_path, format!("plugins: []\nbuilds:\n  - id: {label}\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n")).unwrap();

      let host_path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
      let out = Command::new(cordis_bin)
        .args(["build", "--no-env", "--release", cfg_path.to_str().unwrap()])
        .env("PATH", &host_path)
        .env("CARGO_TARGET_DIR", &custom_target)
        .output()
        .expect("spawn cordis build");
      assert!(out.status.success(), "{label}: cordis build failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
      let written = std::fs::read(&out_wasm).unwrap();
      assert_eq!(written, VALID_COMPONENT_WASM_B, "{label}: must select exact `{expected_wasm_name}` rather than `{decoy_wasm_name}`");
    }
  }

  #[test]
  fn python_guest_decoders_return_wit_err_and_reject_overflow_and_invalid_utf8() {
    let root = repo_root();
    let tmp = TempDir::new("py-guest-verify");

    {
      let (label, rel_path, service_name) = ("example", "examples/wasm-plugin-python/app.py", "example");
      let raw = std::fs::read_to_string(root.join(rel_path)).unwrap().replace("{{project_name}}", service_name);
      let mod_path = tmp.path().join(format!("{label}_app.py"));
      std::fs::write(&mod_path, raw).unwrap();

      let harness = format!(
        r#"
import importlib.util, sys, types

class WitErr(Exception):
    def __init__(self, value):
        super().__init__(value)
        self.value = value

plugin_mod = types.ModuleType("plugin")
types_mod = types.ModuleType("plugin.types")
types_mod.Err = WitErr
exports_mod = types.ModuleType("plugin.exports")
exports_mod.Guest = object
imports_mod = types.ModuleType("plugin.imports")
host_mod = types.ModuleType("plugin.imports.host")
host_mod.provide = lambda s: None
host_mod.emit = lambda t, p: 0
host_mod.call = lambda s, m, p: p
plugin_mod.types = types_mod
plugin_mod.exports = exports_mod
plugin_mod.imports = imports_mod
imports_mod.host = host_mod

sys.modules["plugin"] = plugin_mod
sys.modules["plugin.types"] = types_mod
sys.modules["plugin.exports"] = exports_mod
sys.modules["plugin.imports"] = imports_mod
sys.modules["plugin.imports.host"] = host_mod

spec = importlib.util.spec_from_file_location("guest_mod", {mod_path:?})
mod = importlib.util.module_from_spec(spec)
sys.modules["guest_mod"] = mod
spec.loader.exec_module(mod)

g = mod.Guest()
svc = {service_name:?}

def expect_wit_err(fn, label):
    try:
        fn()
    except WitErr:
        return
    except Exception as exc:
        raise AssertionError(f"{{label}}: expected WitErr, got {{type(exc).__name__}}: {{exc}}")
    raise AssertionError(f"{{label}}: expected WitErr, but succeeded")

# 1. Valid apply + embedded NUL preservation + request
g.apply(mod.encode_postcard_str("Hi\x00There"))
req_bytes = mod.encode_postcard_str("Al\x00ice") + mod.encode_varint(41)
resp_bytes = g.on_call(svc, "request", req_bytes)
greeting, off = mod.decode_postcard_str(resp_bytes, 0)
count, off = mod.decode_varint(resp_bytes, off)
assert greeting == "Hi\x00There, Al\x00ice!", repr(greeting)
assert count == 42

# 2. Max u32 varint accepted
val, off = mod.decode_varint(bytes([0xFF, 0xFF, 0xFF, 0xFF, 0x0F]), 0)
assert val == 0xFFFF_FFFF and off == 5

# 3. 5th-byte u32 varint overflow rejected as WitErr
overflow_varint = bytes([0x80, 0x80, 0x80, 0x80, 0x10])
expect_wit_err(lambda: g.apply(overflow_varint), "apply overflow")
expect_wit_err(lambda: g.on_call(svc, "request", mod.encode_postcard_str("ok") + overflow_varint), "request count overflow")

# 4. Invalid UTF-8 rejected as WitErr (not UnicodeDecodeError)
bad_utf8 = bytes([0x02, 0xFF, 0xFE])
expect_wit_err(lambda: g.apply(bad_utf8), "apply bad utf8")
expect_wit_err(lambda: g.on_call(svc, "request", bad_utf8 + bytes([0x01])), "request bad utf8")

# 5. Trailing bytes, unknown service, unknown method -> WitErr
expect_wit_err(lambda: g.apply(mod.encode_postcard_str("ok") + bytes([0x00])), "apply trailing")
expect_wit_err(lambda: g.on_call("wrong-svc", "request", req_bytes), "unknown service")
expect_wit_err(lambda: g.on_call(svc, "wrong-method", req_bytes), "unknown method")
print("OK")
"#,
        mod_path = mod_path.to_string_lossy(),
        service_name = service_name,
      );

      let out = Command::new("python3").args(["-c", &harness]).output().expect("spawn python3");
      assert!(out.status.success(), "python {label} decoder test failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }
  }

  #[test]
  fn c_and_cpp_guest_decoders_preserve_nul_and_reject_overflow_and_invalid_utf8() {
    let root = repo_root();
    let tmp = TempDir::new("c-cpp-guest-verify");

    let stub_h = r#"
  #ifndef STUB_PLUGIN_H
  #define STUB_PLUGIN_H
  #include <stdbool.h>
  #include <stdint.h>
  #include <stdlib.h>
  #include <string.h>

  typedef struct { uint8_t *ptr; size_t len; } plugin_string_t;
  typedef struct { uint8_t *ptr; size_t len; } plugin_list_u8_t;

  static inline void plugin_string_set(plugin_string_t *ret, const char *s) {
    ret->ptr = (uint8_t *)s;
    ret->len = strlen(s);
  }
  static inline void plugin_string_dup(plugin_string_t *ret, const char *s) {
    size_t n = strlen(s);
    ret->ptr = (uint8_t *)malloc(n + 1);
    memcpy(ret->ptr, s, n + 1);
    ret->len = n;
  }
  static inline void plugin_string_free(plugin_string_t *ret) {
    free(ret->ptr);
    ret->ptr = NULL;
    ret->len = 0;
  }
  static inline bool cordis_plugin_host_provide(plugin_string_t *svc, plugin_string_t *err) {
    (void)svc; (void)err; return true;
  }
  static inline bool cordis_plugin_host_call(plugin_string_t *s, plugin_string_t *m, plugin_list_u8_t *p, plugin_list_u8_t *r, plugin_string_t *e) {
    (void)s; (void)m; (void)p; (void)r; (void)e; return true;
  }
  static inline bool cordis_plugin_host_emit(plugin_string_t *t, plugin_list_u8_t *d, uint32_t *deliv, plugin_string_t *e) {
    (void)t; (void)d; *deliv = 0; (void)e; return true;
  }
  #ifdef __cplusplus
  extern "C" {
  #endif
  bool exports_cordis_plugin_guest_apply(plugin_list_u8_t *config, plugin_string_t *err);
  bool exports_cordis_plugin_guest_on_call(plugin_string_t *service, plugin_string_t *method, plugin_list_u8_t *payload, plugin_list_u8_t *ret, plugin_string_t *err);
  #ifdef __cplusplus
  }
  #endif
  #endif
  "#;
    std::fs::write(tmp.path().join("plugin.h"), stub_h).unwrap();

    let make_driver = |svc: &str| {
      format!(
        r#"
  #include <assert.h>
  #include <stdio.h>
  #include "plugin.h"

  int main(void) {{
    plugin_string_t err = {{NULL, 0}};
    plugin_string_t svc; plugin_string_set(&svc, "{svc}");
    plugin_string_t req_m; plugin_string_set(&req_m, "request");

    // 1. Embedded NUL in config and request name must be preserved end-to-end
    uint8_t cfg_nul[] = {{ 8, 'H', 'i', 0, 'T', 'h', 'e', 'r', 'e' }};
    plugin_list_u8_t cfg = {{ cfg_nul, sizeof(cfg_nul) }};
    assert(exports_cordis_plugin_guest_apply(&cfg, &err));

    uint8_t req_nul[] = {{ 6, 'A', 'l', 0, 'i', 'c', 'e', 41 }};
    plugin_list_u8_t payload = {{ req_nul, sizeof(req_nul) }};
    plugin_list_u8_t ret = {{NULL, 0}};
    assert(exports_cordis_plugin_guest_on_call(&svc, &req_m, &payload, &ret, &err));
    const uint8_t expected_prefix[] = {{ 17, 'H', 'i', 0, 'T', 'h', 'e', 'r', 'e', ',', ' ', 'A', 'l', 0, 'i', 'c', 'e', '!', 42 }};
    assert(ret.len >= sizeof(expected_prefix));
    assert(memcmp(ret.ptr, expected_prefix, sizeof(expected_prefix)) == 0);
    free(ret.ptr);

    // 2. Valid multibyte UTF-8 (2-byte, 3-byte, 4-byte) accepted
    uint8_t valid_utf8[] = {{ 9, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x9A, 0x80 }};
    plugin_list_u8_t ok_cfg = {{ valid_utf8, sizeof(valid_utf8) }};
    assert(exports_cordis_plugin_guest_apply(&ok_cfg, &err));

    // 3. Max u32 count (0xFFFFFFFF) accepted
    uint8_t max_u32_req[] = {{ 1, 'x', 0xFF, 0xFF, 0xFF, 0xFF, 0x0F }};
    plugin_list_u8_t max_payload = {{ max_u32_req, sizeof(max_u32_req) }};
    ret.ptr = NULL; ret.len = 0;
    assert(exports_cordis_plugin_guest_on_call(&svc, &req_m, &max_payload, &ret, &err));
    free(ret.ptr);

    // 4. 5th-byte u32 varint overflow rejected
    uint8_t overflow_req[] = {{ 1, 'x', 0x80, 0x80, 0x80, 0x80, 0x10 }};
    plugin_list_u8_t ov_payload = {{ overflow_req, sizeof(overflow_req) }};
    assert(!exports_cordis_plugin_guest_on_call(&svc, &req_m, &ov_payload, &ret, &err));
    plugin_string_free(&err);

    // 5. Invalid UTF-8 sequences rejected (lone continuation, overlong, surrogate, >U+10FFFF, truncated, 0xFF)
    const uint8_t bad1[] = {{ 1, 0x80 }};
    const uint8_t bad2[] = {{ 2, 0xC0, 0xAF }};
    const uint8_t bad3[] = {{ 3, 0xE0, 0x80, 0xAF }};
    const uint8_t bad4[] = {{ 3, 0xED, 0xA0, 0x80 }};
    const uint8_t bad5[] = {{ 4, 0xF4, 0x90, 0x80, 0x80 }};
    const uint8_t bad6[] = {{ 2, 0xE2, 0x82 }};
    const uint8_t bad7[] = {{ 1, 0xFF }};
    const uint8_t *bads[] = {{ bad1, bad2, bad3, bad4, bad5, bad6, bad7 }};
    const size_t bad_lens[] = {{ sizeof(bad1), sizeof(bad2), sizeof(bad3), sizeof(bad4), sizeof(bad5), sizeof(bad6), sizeof(bad7) }};
    for (size_t i = 0; i < 7; ++i) {{
      plugin_list_u8_t bad_cfg = {{ (uint8_t *)bads[i], bad_lens[i] }};
      assert(!exports_cordis_plugin_guest_apply(&bad_cfg, &err));
      plugin_string_free(&err);
    }}
    puts("OK");
    return 0;
  }}
  "#
      )
    };

    // Test C example
    {
      let (label, rel_path, svc) = ("c-example", "examples/wasm-plugin-c/src/plugin.c", "example");
      let src = std::fs::read_to_string(root.join(rel_path)).unwrap().replace("{{project_name}}", svc);
      let src_file = tmp.path().join(format!("{label}.c"));
      let drv_file = tmp.path().join(format!("{label}_driver.c"));
      let bin_file = tmp.path().join(label);
      std::fs::write(&src_file, src).unwrap();
      std::fs::write(&drv_file, make_driver(svc)).unwrap();

      let comp = Command::new("cc").args(["-Wall", "-Wextra", "-Werror", "-I"]).arg(tmp.path()).arg(&src_file).arg(&drv_file).arg("-o").arg(&bin_file).output().expect("compile C guest");
      assert!(comp.status.success(), "{label} compile failed:\n{}", String::from_utf8_lossy(&comp.stderr));

      let run = Command::new(&bin_file).output().expect("run C guest");
      assert!(run.status.success(), "{label} run failed:\n{}", String::from_utf8_lossy(&run.stderr));
    }

    // Test C++ example (compiled with -std=c++20 -fno-exceptions)
    {
      let (label, rel_path, svc) = ("cpp-example", "examples/wasm-plugin-cpp/src/plugin.cpp", "example");
      let src = std::fs::read_to_string(root.join(rel_path)).unwrap().replace("{{project_name}}", svc);
      let src_file = tmp.path().join(format!("{label}.cpp"));
      let drv_file = tmp.path().join(format!("{label}_driver.c"));
      let bin_file = tmp.path().join(label);
      std::fs::write(&src_file, src).unwrap();
      std::fs::write(&drv_file, make_driver(svc)).unwrap();

      let comp = Command::new("c++")
        .args(["-std=c++20", "-fno-exceptions", "-Wall", "-Wextra", "-Werror", "-I"])
        .arg(tmp.path())
        .arg(&src_file)
        .arg(&drv_file)
        .arg("-o")
        .arg(&bin_file)
        .output()
        .expect("compile C++ guest");
      assert!(comp.status.success(), "{label} compile failed:\n{}", String::from_utf8_lossy(&comp.stderr));

      let run = Command::new(&bin_file).output().expect("run C++ guest");
      assert!(run.status.success(), "{label} run failed:\n{}", String::from_utf8_lossy(&run.stderr));
    }
  }

  #[test]
  fn js_ts_and_go_guest_decoders_reject_overflow_and_invalid_utf8() {
    let root = repo_root();
    let tmp = TempDir::new("js-ts-go-verify");

    // 1. JS and TS via Node.js (v22 native --experimental-strip-types for TS)
    let host_stub = tmp.path().join("host_stub.mjs");
    std::fs::write(&host_stub, "export function provide() {}\nexport function emit() {}\nexport function call(_s, _m, p) { return p; }\n").unwrap();

    for (label, rel_path, svc, is_ts) in [("js-example", "examples/wasm-plugin-js/src/plugin.js", "example", false), ("ts-example", "examples/wasm-plugin-ts/src/plugin.ts", "example", true)] {
      let raw = std::fs::read_to_string(root.join(rel_path)).unwrap().replace("{{project_name}}", svc).replace("'cordis:plugin/host@1.0.0'", "'./host_stub.mjs'");
      let ext = if is_ts { "mts" } else { "mjs" };
      let guest_file = tmp.path().join(format!("{label}.{ext}"));
      std::fs::write(&guest_file, raw).unwrap();

      let runner = tmp.path().join(format!("run_{label}.mjs"));
      std::fs::write(
        &runner,
        format!(
          r#"
  import assert from 'node:assert/strict'
  import {{ guest }} from './{label}.{ext}'

  const svc = {svc:?}
  // Valid apply + request
  guest.apply(Uint8Array.from([5, 72, 101, 108, 108, 111]))
  const maxU32Req = Uint8Array.from([1, 120, 0xff, 0xff, 0xff, 0xff, 0x0f])
  assert.ok(guest.onCall(svc, 'request', maxU32Req).length > 0)

  // 5th-byte u32 varint overflow rejected
  const overflowReq = Uint8Array.from([1, 120, 0x80, 0x80, 0x80, 0x80, 0x10])
  assert.throws(() => guest.onCall(svc, 'request', overflowReq))

  // Invalid UTF-8 rejected (fatal TextDecoder)
  for (const bad of [
    Uint8Array.from([2, 0xff, 0xfe]),
    Uint8Array.from([2, 0xc0, 0xaf]),
    Uint8Array.from([3, 0xed, 0xa0, 0x80]),
  ]) {{
    assert.throws(() => guest.apply(bad))
  }}
  console.log('OK')
  "#
        ),
      )
      .unwrap();

      let mut cmd = Command::new("node");
      if is_ts {
        cmd.arg("--experimental-strip-types");
      }
      let out = cmd.arg(&runner).current_dir(tmp.path()).output().expect("spawn node");
      assert!(out.status.success(), "{label} node test failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }

    // 2. Go example via `go test` with tiny local stubs
    {
      let (label, rel_path, pkg_name) = ("go-example", "examples/wasm-plugin-go/main.go", "cordis-example-wasm-plugin-go");
      let mod_dir = tmp.path().join(label);
      std::fs::create_dir_all(mod_dir.join("internal/gen/cordis/plugin/guest")).unwrap();
      std::fs::create_dir_all(mod_dir.join("internal/gen/cordis/plugin/host")).unwrap();
      std::fs::create_dir_all(mod_dir.join("stubcm")).unwrap();

      std::fs::write(mod_dir.join("go.mod"), format!("module {pkg_name}\n\ngo 1.22\n\nrequire go.bytecodealliance.org/cm v0.0.0\n\nreplace go.bytecodealliance.org/cm => ./stubcm\n")).unwrap();
      std::fs::write(mod_dir.join("stubcm/go.mod"), "module go.bytecodealliance.org/cm\n\ngo 1.22\n").unwrap();
      std::fs::write(
        mod_dir.join("stubcm/cm.go"),
        r#"package cm
  type List[T any] struct { s []T }
  func (l List[T]) Slice() []T { return l.s }
  func ToList[T any](s []T) List[T] { return List[T]{s: s} }
  type Result[Shape any, OK any, Err any] struct { ok OK; err Err; isErr bool }
  func OK[R any, T any](v T) R { var r R; return r }
  func Err[R any, T any](v T) R { var r R; return r }
  "#,
      )
      .unwrap();
      std::fs::write(
        mod_dir.join("internal/gen/cordis/plugin/guest/guest.go"),
        r#"package guest
  import "go.bytecodealliance.org/cm"
  var Exports struct {
  	Apply   func(cm.List[uint8]) cm.Result[string, struct{}, string]
  	OnEvent func(string, cm.List[uint8]) cm.Result[string, struct{}, string]
  	OnCall  func(string, string, cm.List[uint8]) cm.Result[string, cm.List[uint8], string]
  	Dispose func()
  }
  "#,
      )
      .unwrap();
      std::fs::write(
        mod_dir.join("internal/gen/cordis/plugin/host/host.go"),
        r#"package host
  import "go.bytecodealliance.org/cm"
  func Provide(string) cm.Result[string, struct{}, string] { return cm.OK[cm.Result[string, struct{}, string]](struct{}{}) }
  func Call(string, string, cm.List[uint8]) cm.Result[string, cm.List[uint8], string] { return cm.OK[cm.Result[string, cm.List[uint8], string]](cm.ToList([]byte(nil))) }
  func Emit(string, cm.List[uint8]) cm.Result[string, uint32, string] { return cm.OK[cm.Result[string, uint32, string]](uint32(0)) }
  "#,
      )
      .unwrap();

      let raw_go = std::fs::read_to_string(root.join(rel_path)).unwrap().replace("{{project_name}}", pkg_name);
      std::fs::write(mod_dir.join("main.go"), raw_go).unwrap();
      std::fs::write(
        mod_dir.join("main_test.go"),
        r#"package main

  import "testing"

  func TestPostcardHardening(t *testing.T) {
  	// Valid string with embedded NUL + max u32 count
  	valid := []byte{4, 'a', 0, 'b', 'c', 0xFF, 0xFF, 0xFF, 0xFF, 0x0F}
  	req, err := decodePluginRequest(valid)
  	if err != nil || req.Name != "a\x00bc" || req.Count != 0xFFFFFFFF {
  		t.Fatalf("expected valid decode, got req=%+v err=%v", req, err)
  	}
  	// 5th-byte u32 overflow in count
  	overflowCount := []byte{1, 'x', 0x80, 0x80, 0x80, 0x80, 0x10}
  	if _, err := decodePluginRequest(overflowCount); err == nil {
  		t.Fatal("expected error for 5th-byte u32 overflow")
  	}
  	// 5th-byte u32 overflow in string length
  	overflowLen := []byte{0x80, 0x80, 0x80, 0x80, 0x10}
  	if _, _, err := readPostcardString(overflowLen); err == nil {
  		t.Fatal("expected error for u32 string length overflow")
  	}
  	// Invalid UTF-8 rejected
  	for _, bad := range [][]byte{
  		{2, 0xFF, 0xFE},
  		{2, 0xC0, 0xAF},
  		{3, 0xED, 0xA0, 0x80},
  	} {
  		if _, _, err := readPostcardString(bad); err == nil {
  			t.Fatalf("expected error for invalid UTF-8 %x", bad)
  		}
  	}
  }
  "#,
      )
      .unwrap();

      let out = Command::new("go").args(["test", "-v", "."]).current_dir(&mod_dir).output().expect("spawn go test");
      assert!(out.status.success(), "{label} go test failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }
  }

  #[cfg(unix)]
  #[test]
  fn preset_cargo_target_dir_aligns_host_env_and_ignores_dotenv() {
    let cordis_bin = env!("CARGO_BIN_EXE_cordis");

    let make_fake_cargo = |dir: &Path, fake_bin: &Path, wasm_bytes: &[u8], expected_name: &str| {
      let stub = dir.join("fresh_stub.wasm");
      std::fs::write(&stub, wasm_bytes).unwrap();
      write_exec(
        &fake_bin.join("cargo"),
        &format!(
          "#!/bin/sh\n\
           set -eu\n\
           target_root=\"${{CARGO_TARGET_DIR:-target}}\"\n\
           out_dir=\"$target_root/wasm32-wasip2/release\"\n\
           mkdir -p \"$out_dir\"\n\
           cp '{}' \"$out_dir/{expected_name}\"\n",
          stub.display()
        ),
      );
    };

    // 1. Host absolute CARGO_TARGET_DIR: fake cargo writes fresh B to host CARGO_TARGET_DIR while
    // <source_dir>/target holds stale A; cordis build must copy fresh B.
    {
      let dir = TempDir::new("preset-host-abs-target");
      let src_dir = dir.path().join("rust-plug");
      std::fs::create_dir_all(src_dir.join("src")).unwrap();
      std::fs::write(src_dir.join("Cargo.toml"), "[package]\nname = \"my-plug\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
      std::fs::write(src_dir.join("src/lib.rs"), "").unwrap();

      let stale_dir = src_dir.join("target/wasm32-wasip2/release");
      std::fs::create_dir_all(&stale_dir).unwrap();
      std::fs::write(stale_dir.join("my_plug.wasm"), VALID_COMPONENT_WASM_A).unwrap();

      let host_target = dir.path().join("host-target");
      let fake_bin = dir.path().join("fake-bin");
      make_fake_cargo(dir.path(), &fake_bin, VALID_COMPONENT_WASM_B, "my_plug.wasm");

      let cfg_path = dir.path().join("cordis.yml");
      std::fs::write(&cfg_path, "plugins: []\nbuilds:\n  - id: abs\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n").unwrap();

      let host_path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
      let out = Command::new(cordis_bin)
        .args(["build", "--no-env", "--release", cfg_path.to_str().unwrap()])
        .env("PATH", &host_path)
        .env("CARGO_TARGET_DIR", &host_target)
        .output()
        .expect("spawn cordis build");
      assert!(out.status.success(), "abs host CARGO_TARGET_DIR failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
      assert_eq!(std::fs::read(dir.path().join("out/plugin.wasm")).unwrap(), VALID_COMPONENT_WASM_B);
    }

    // 2. Host relative CARGO_TARGET_DIR: resolved consistently against spec.source_dir.
    {
      let dir = TempDir::new("preset-host-rel-target");
      let src_dir = dir.path().join("rust-plug");
      std::fs::create_dir_all(src_dir.join("src")).unwrap();
      std::fs::write(src_dir.join("Cargo.toml"), "[package]\nname = \"rel-plug\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
      std::fs::write(src_dir.join("src/lib.rs"), "").unwrap();

      let fake_bin = dir.path().join("fake-bin");
      make_fake_cargo(dir.path(), &fake_bin, VALID_COMPONENT_WASM_B, "rel_plug.wasm");

      let cfg_path = dir.path().join("cordis.yml");
      std::fs::write(&cfg_path, "plugins: []\nbuilds:\n  - id: rel\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n").unwrap();

      let host_path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
      let out = Command::new(cordis_bin)
        .args(["build", "--no-env", "--release", cfg_path.to_str().unwrap()])
        .env("PATH", &host_path)
        .env("CARGO_TARGET_DIR", "../shared-rel-target")
        .output()
        .expect("spawn cordis build");
      assert!(out.status.success(), "rel host CARGO_TARGET_DIR failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
      assert_eq!(std::fs::read(dir.path().join("out/plugin.wasm")).unwrap(), VALID_COMPONENT_WASM_B);
      assert!(dir.path().join("shared-rel-target/wasm32-wasip2/release/rel_plug.wasm").is_file());
    }

    // 3. .env CARGO_TARGET_DIR must not desynchronize preset builds when host CARGO_TARGET_DIR is unset.
    {
      let dir = TempDir::new("preset-dotenv-ignored");
      let src_dir = dir.path().join("rust-plug");
      std::fs::create_dir_all(src_dir.join("src")).unwrap();
      std::fs::write(src_dir.join("Cargo.toml"), "[package]\nname = \"env-plug\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
      std::fs::write(src_dir.join("src/lib.rs"), "").unwrap();

      let dotenv_target = dir.path().join("dotenv-target");
      let stale_dotenv_dir = dotenv_target.join("wasm32-wasip2/release");
      std::fs::create_dir_all(&stale_dotenv_dir).unwrap();
      std::fs::write(stale_dotenv_dir.join("env_plug.wasm"), VALID_COMPONENT_WASM_A).unwrap();
      std::fs::write(dir.path().join(".env"), format!("CARGO_TARGET_DIR={}\n", dotenv_target.display())).unwrap();

      let fake_bin = dir.path().join("fake-bin");
      make_fake_cargo(dir.path(), &fake_bin, VALID_COMPONENT_WASM_B, "env_plug.wasm");

      let cfg_path = dir.path().join("cordis.yml");
      std::fs::write(&cfg_path, "plugins: []\nbuilds:\n  - id: dotenv\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n").unwrap();

      let host_path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
      let out = Command::new(cordis_bin).args(["build", "--release", cfg_path.to_str().unwrap()]).env("PATH", &host_path).env_remove("CARGO_TARGET_DIR").output().expect("spawn cordis build");
      assert!(out.status.success(), ".env CARGO_TARGET_DIR broke preset build:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
      assert_eq!(std::fs::read(dir.path().join("out/plugin.wasm")).unwrap(), VALID_COMPONENT_WASM_B, "preset build must ignore .env CARGO_TARGET_DIR and read freshly built binary");
    }

    // 4. Empty host CARGO_TARGET_DIR="" falls back to <source_dir>/target in both cargo and lookup.
    {
      let dir = TempDir::new("preset-empty-target");
      let src_dir = dir.path().join("rust-plug");
      std::fs::create_dir_all(src_dir.join("src")).unwrap();
      std::fs::write(src_dir.join("Cargo.toml"), "[package]\nname = \"empty-plug\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
      std::fs::write(src_dir.join("src/lib.rs"), "").unwrap();

      let fake_bin = dir.path().join("fake-bin");
      make_fake_cargo(dir.path(), &fake_bin, VALID_COMPONENT_WASM_B, "empty_plug.wasm");

      let cfg_path = dir.path().join("cordis.yml");
      std::fs::write(&cfg_path, "plugins: []\nbuilds:\n  - id: empty\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n").unwrap();

      let host_path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
      let out = Command::new(cordis_bin).args(["build", "--no-env", "--release", cfg_path.to_str().unwrap()]).env("PATH", &host_path).env("CARGO_TARGET_DIR", "").output().expect("spawn cordis build");
      assert!(out.status.success(), "empty host CARGO_TARGET_DIR failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
      assert_eq!(std::fs::read(dir.path().join("out/plugin.wasm")).unwrap(), VALID_COMPONENT_WASM_B);
    }
  }

  mod wit_templates {
    use std::path::{Path, PathBuf};

    use cordis_cli::builder::{detect_plugin_toolchain, matches_source_watch_path_with_filters, preset_build_steps};
    use cordis_cli::cli::scaffold::{BUILTIN_TEMPLATES, BuiltinTemplate, CANONICAL_CORDIS_PLUGIN_WIT};
    use cordis_cli::runtime::config::{PluginToolchain, SUPPORTED_WIT_WORLDS, validate_wit_world};

    use crate::common::TempDir;

    const FORBIDDEN_0_2_0_SYMBOLS: &[&str] = &["0.2.0", "plugin-with-schema", "config-entry", "lifecycle.init", "lifecycle.on-event", "exports_cordis_plugin_lifecycle_init", "CordisPluginV2"];

    fn workspace_root() -> PathBuf {
      Path::new(env!("CARGO_MANIFEST_DIR")).parent().and_then(Path::parent).expect("workspace root").to_path_buf()
    }

    fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
      for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display())).flatten() {
        let p = entry.path();
        if p.is_dir() {
          collect_files(&p, out);
        } else if p.is_file() {
          out.push(p);
        }
      }
    }

    #[test]
    fn cli_templates_and_examples_match_canonical_wit_1_0_0_with_no_0_2_0_symbols() {
      let root = workspace_root();
      let canonical_wit = std::fs::read_to_string(root.join("crates/cordis-package-wasm/wit/plugin.wit")).expect("read canonical plugin.wit");
      assert_eq!(CANONICAL_CORDIS_PLUGIN_WIT, canonical_wit, "embedded CANONICAL_CORDIS_PLUGIN_WIT must match crates/cordis-package-wasm/wit/plugin.wit");
      assert!(canonical_wit.contains("package cordis:plugin@1.0.0;"));

      // 1. Every embedded CLI WASM template has exact WIT parity and zero 0.2.0 symbols.
      for &tpl in BUILTIN_TEMPLATES {
        if tpl.name().starts_with("wasm-plugin") {
          let wit = tpl.files().iter().find(|f| f.path == "wit/cordis-plugin.wit").unwrap_or_else(|| panic!("{} missing wit/cordis-plugin.wit", tpl.name()));
          assert_eq!(wit.contents, canonical_wit, "{} WIT file drifted from canonical plugin.wit", tpl.name());
        }
        for file in tpl.files() {
          for forbidden in FORBIDDEN_0_2_0_SYMBOLS {
            assert!(!file.contents.contains(forbidden), "CLI template {} file {} contains forbidden legacy symbol {forbidden:?}", tpl.name(), file.path);
          }
        }
      }

      // 2. Scan all files on disk under crates/cordis-cli/templates/.
      let mut tpl_files = Vec::new();
      collect_files(&root.join("crates/cordis-cli/templates"), &mut tpl_files);
      assert!(!tpl_files.is_empty());
      for path in tpl_files {
        let body = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        for forbidden in FORBIDDEN_0_2_0_SYMBOLS {
          assert!(!body.contains(forbidden), "template file {} contains forbidden legacy symbol {forbidden:?}", path.display());
        }
      }

      // 3. Verify examples/wit/cordis-plugin.wit parity and absence of 0.2.0 symbols in examples/wasm-plugin-*.
      let examples_dir = root.join("examples");
      let examples_wit_path = examples_dir.join("wit/cordis-plugin.wit");
      let examples_wit = std::fs::read_to_string(&examples_wit_path).unwrap_or_else(|e| panic!("read {}: {e}", examples_wit_path.display()));
      assert_eq!(examples_wit, canonical_wit, "examples/wit/cordis-plugin.wit drifted from canonical plugin.wit");
      for forbidden in FORBIDDEN_0_2_0_SYMBOLS {
        assert!(!examples_wit.contains(forbidden), "example file {} contains forbidden legacy symbol {forbidden:?}", examples_wit_path.display());
      }
      for name in ["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-js", "wasm-plugin-python", "wasm-plugin-ts"] {
        let ex_dir = examples_dir.join(name);
        if !ex_dir.is_dir() {
          continue;
        }
        let mut ex_files = Vec::new();
        collect_files(&ex_dir, &mut ex_files);
        for path in ex_files {
          if path.extension().and_then(|e| e.to_str()).is_some_and(|e| matches!(e, "c" | "cpp" | "go" | "py" | "js" | "ts" | "wit")) {
            let body = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            for forbidden in FORBIDDEN_0_2_0_SYMBOLS {
              assert!(!body.contains(forbidden), "example file {} contains forbidden legacy symbol {forbidden:?}", path.display());
            }
          }
        }
      }
    }

    #[test]
    fn wit_world_validation_removes_plugin_with_schema_and_rust_preset_works() {
      assert_eq!(SUPPORTED_WIT_WORLDS, &["plugin"]);
      assert_eq!(validate_wit_world("plugin"), Ok("plugin"));
      assert!(validate_wit_world("plugin-with-schema").is_err());

      let dir = TempDir::new("rust-preset");
      let rust_dir = dir.path().join("rust-plug");
      std::fs::create_dir_all(rust_dir.join("src")).unwrap();
      std::fs::write(rust_dir.join("Cargo.toml"), "[package]\nname=\"p\"\nversion=\"0.1.0\"\n").unwrap();
      assert_eq!(detect_plugin_toolchain(&rust_dir), Some(PluginToolchain::Rust));
      let rust_steps = preset_build_steps(PluginToolchain::Rust, "wasm32-wasip2", true);
      assert_eq!(rust_steps, vec![vec!["cargo", "build", "--target", "wasm32-wasip2", "--release"]]);

      let empty_ignore = std::collections::HashSet::new();
      assert!(matches_source_watch_path_with_filters("src/lib.rs", PluginToolchain::Rust, &[], &empty_ignore, None));
      assert!(!matches_source_watch_path_with_filters("target/wasm32-wasip2/release/p.wasm", PluginToolchain::Rust, &[], &empty_ignore, None));

      assert_eq!(BuiltinTemplate::from_name("wasm-plugin"), Some(BuiltinTemplate::WasmPlugin));
      assert_eq!(BuiltinTemplate::from_name("wasm-plugin-js"), None);
      assert_eq!(BuiltinTemplate::from_name("wasm-plugin-ts"), None);
    }

    fn extract_call_args(source: &str, callee: &str) -> Vec<Vec<String>> {
      let mut calls = Vec::new();
      let mut search_from = 0;
      while let Some(rel) = source[search_from..].find(callee) {
        let start = search_from + rel;
        let after_name = start + callee.len();
        let prev_ok = start == 0 || !source[..start].chars().next_back().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        search_from = after_name;
        if !prev_ok {
          continue;
        }
        let rest = &source[after_name..];
        let ws_len = rest.len() - rest.trim_start().len();
        let open_idx = after_name + ws_len;
        if !source[open_idx..].starts_with('(') {
          continue;
        }
        let mut depth = 0usize;
        let mut arg_start = open_idx + 1;
        let mut args = Vec::new();
        for (offset, ch) in source[open_idx..].char_indices() {
          match ch {
            '(' => depth += 1,
            ')' => {
              depth -= 1;
              if depth == 0 {
                let tail = source[arg_start..open_idx + offset].trim();
                if !tail.is_empty() || !args.is_empty() {
                  args.push(tail.to_string());
                }
                calls.push(args);
                search_from = open_idx + offset + 1;
                break;
              }
            }
            ',' if depth == 1 => {
              args.push(source[arg_start..open_idx + offset].trim().to_string());
              arg_start = open_idx + offset + 1;
            }
            _ => {}
          }
        }
      }
      calls
    }

    fn assert_c_emit_contract(label: &str, source: &str) {
      let calls = extract_call_args(source, "cordis_plugin_host_emit");
      assert!(!calls.is_empty(), "{label} must call cordis_plugin_host_emit");
      for args in calls {
        assert_eq!(args.len(), 4, "{label} must call cordis_plugin_host_emit with 4 arguments (&topic, &data, &delivered, &err), got {args:?}");
        assert!(args.iter().all(|arg| !arg.is_empty()), "{label} has empty argument in cordis_plugin_host_emit call: {args:?}");
        let err_arg = &args[3];
        let free_call = format!("plugin_string_free({err_arg})");
        assert!(source.contains(&free_call), "{label} must free emit error string with `{free_call}`");
      }
    }

    fn extract_js_dispose_body(source: &str) -> Option<&str> {
      let start = source.find("dispose(")?;
      let brace_rel = source[start..].find('{')?;
      let body_start = start + brace_rel + 1;
      let mut depth = 1usize;
      for (offset, ch) in source[body_start..].char_indices() {
        match ch {
          '{' => depth += 1,
          '}' => {
            depth -= 1;
            if depth == 0 {
              return Some(&source[body_start..body_start + offset]);
            }
          }
          _ => {}
        }
      }
      None
    }

    fn assert_js_dispose_guards_emit(label: &str, source: &str) {
      let body = extract_js_dispose_body(source).unwrap_or_else(|| panic!("{label} missing dispose() block"));
      let try_idx = body.find("try").unwrap_or_else(|| panic!("{label} dispose() must guard emit with try/catch"));
      let emit_idx = body.find("emit(").unwrap_or_else(|| panic!("{label} dispose() must call emit(...)"));
      let catch_idx = body.find("catch").unwrap_or_else(|| panic!("{label} dispose() must guard emit with try/catch"));
      assert!(try_idx < emit_idx && emit_idx < catch_idx, "{label} dispose() must wrap emit(...) inside try {{ ... }} catch");
    }

    fn extract_py_dispose_body(source: &str) -> Option<String> {
      let mut lines = source.lines();
      let def_line = lines.find(|line| line.trim_start().starts_with("def dispose("))?;
      let def_indent = def_line.len() - def_line.trim_start().len();
      let mut body = Vec::new();
      for line in lines {
        if line.trim().is_empty() {
          body.push(line);
          continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent <= def_indent {
          break;
        }
        body.push(line);
      }
      Some(body.join("\n"))
    }

    fn assert_py_dispose_guards_emit(label: &str, source: &str) {
      let body = extract_py_dispose_body(source).unwrap_or_else(|| panic!("{label} missing def dispose(...)"));
      let try_idx = body.find("try:").unwrap_or_else(|| panic!("{label} dispose() must guard host.emit with try/except"));
      let emit_idx = body.find("host.emit(").unwrap_or_else(|| panic!("{label} dispose() must call host.emit(...)"));
      let except_idx = body.find("except").unwrap_or_else(|| panic!("{label} dispose() must guard host.emit with try/except"));
      assert!(try_idx < emit_idx && emit_idx < except_idx, "{label} dispose() must wrap host.emit(...) inside try/except");
    }

    #[test]
    fn polyglot_examples_and_templates_enforce_emit_arity_and_dispose_guards() {
      assert_eq!(extract_call_args("(void)cordis_plugin_host_emit(&topic, &data);", "cordis_plugin_host_emit"), vec![vec!["&topic".to_string(), "&data".to_string()]]);

      let root = workspace_root();

      for rel in ["examples/wasm-plugin-c/src/plugin.c", "examples/wasm-plugin-cpp/src/plugin.cpp"] {
        let body = std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert_c_emit_contract(rel, &body);
      }

      for rel in ["examples/wasm-plugin-js/src/plugin.js", "examples/wasm-plugin-ts/src/plugin.ts"] {
        let body = std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert_js_dispose_guards_emit(rel, &body);
      }

      let py_body = std::fs::read_to_string(root.join("examples/wasm-plugin-python/app.py")).unwrap_or_else(|e| panic!("read examples/wasm-plugin-python/app.py: {e}"));
      assert_py_dispose_guards_emit("examples/wasm-plugin-python/app.py", &py_body);
    }
  }
}
