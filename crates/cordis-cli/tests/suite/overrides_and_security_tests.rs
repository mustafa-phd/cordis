use std::collections::BTreeMap;
use std::path::Path;
#[cfg(feature = "builder")]
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use cordis_cli::ConfigOutput;
#[cfg(feature = "builder")]
use cordis_cli::builder::{BuildError, validate_rust_plugin_source};
use cordis_cli::cli::KeygenOptions;
use cordis_cli::cli::scaffold::BuiltinTemplate;
use cordis_cli::cli::{ConfigFormat, ConfigOptions};
use cordis_cli::run_keygen;
use cordis_cli::runtime::config::{DEFAULT_ENV_PREFIX, parse_cli_config_value, validate_secret_key_permissions};
use cordis_cli::runtime::diagnostics::{CheckStatus, REDACTED_VALUE, run_check_with_env_and_overrides, run_config_with_process_env, run_doctor_with_env_and_overrides};
use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
use cordis_cli::{CliAction, CliError, parse_args};
use cordis_cli::{EnvLoadOptions, WorkerConfig};
use cordis_spec::ConfigValue;

use crate::common::TempDir;

fn sv(xs: &[&str]) -> Vec<String> {
  xs.iter().map(|s| (*s).to_string()).collect()
}

fn base_config_opts(cfg_path: &Path) -> ConfigOptions {
  ConfigOptions {
    path: cfg_path.to_string_lossy().into_owned(),
    format: ConfigFormat::Json,
    key: None,
    origins: false,
    diff: None,
    reveal: false,
    env: EnvLoadOptions::default(),
    config_overrides: Vec::new(),
  }
}

#[test]
fn cli_parses_env_prefix_and_rejects_conflicts() {
  assert_eq!(DEFAULT_ENV_PREFIX, "CORDIS");
  assert_eq!(EnvLoadOptions::default().env_prefix.as_deref(), Some("CORDIS"));

  // Default prefix is CORDIS across run, dev, config, doctor.
  let CliAction::Run(r) = parse_args(&sv(&["run", "cordis.yml"]), WorkerConfig::default()).unwrap() else {
    panic!("expected Run");
  };
  assert_eq!(r.env.env_prefix.as_deref(), Some("CORDIS"));
  assert_eq!(r.config.env.env_prefix.as_deref(), Some("CORDIS"));

  // Custom --env-prefix.
  let CliAction::Config(c) = parse_args(&sv(&["config", "cordis.yml", "--env-prefix", "MYAPP"]), WorkerConfig::default()).unwrap() else {
    panic!("expected Config");
  };
  assert_eq!(c.env.env_prefix.as_deref(), Some("MYAPP"));

  // --no-env-prefix disables prefix.
  let CliAction::Doctor(d) = parse_args(&sv(&["doctor", "cordis.yml", "--no-env-prefix"]), WorkerConfig::default()).unwrap() else {
    panic!("expected Doctor");
  };
  assert_eq!(d.env.env_prefix, None);

  // Conflicting --env-prefix <non-empty> and --no-env-prefix fails with CliError::Syntax.
  for cmd in ["run", "dev", "config", "doctor"] {
    let err = parse_args(&sv(&[cmd, "cordis.yml", "--env-prefix", "MYAPP", "--no-env-prefix"]), WorkerConfig::default()).expect_err("conflicting env prefix flags must fail");
    assert!(matches!(err, CliError::Syntax(_)), "expected CliError::Syntax for {cmd}, got {err:?}");
  }
}

#[test]
fn cli_parses_repeatable_config_overrides_and_rejects_malformed() {
  for cmd in ["run", "dev", "info", "check", "config", "doctor"] {
    let action = parse_args(&sv(&[cmd, "cordis.yml", "--config", "srv.port=8080", "--config", "srv.port=9090", "--config", "srv.host=0.0.0.0"]), WorkerConfig::default())
      .unwrap_or_else(|e| panic!("expected {cmd} to accept --config: {e}"));
    let overrides = match action {
      CliAction::Run(r) => r.config.config_overrides,
      CliAction::Dev(d) => d.config.config_overrides,
      CliAction::Info(i) => i.config_overrides,
      CliAction::Check(c) => c.config_overrides,
      CliAction::Config(c) => c.config_overrides,
      CliAction::Doctor(d) => d.config_overrides,
      other => panic!("unexpected action {other:?}"),
    };
    assert_eq!(overrides, vec![("srv.port".into(), "8080".into()), ("srv.port".into(), "9090".into()), ("srv.host".into(), "0.0.0.0".into()),]);

    // Missing `=` rejected.
    let err_eq = parse_args(&sv(&[cmd, "cordis.yml", "--config", "srv.port"]), WorkerConfig::default()).expect_err("missing `=` must fail");
    assert!(matches!(err_eq, CliError::Syntax(_)));

    // Empty key rejected.
    let err_empty = parse_args(&sv(&[cmd, "cordis.yml", "--config", "=8080"]), WorkerConfig::default()).expect_err("empty key must fail");
    assert!(matches!(err_empty, CliError::Syntax(_)));
  }
}

#[test]
fn parse_cli_config_value_uses_json_with_scalar_coercion_fallback() {
  assert_eq!(parse_cli_config_value("8080"), ConfigValue::Int(8080));
  assert_eq!(parse_cli_config_value("true"), ConfigValue::Bool(true));
  assert_eq!(parse_cli_config_value("false"), ConfigValue::Bool(false));
  assert_eq!(parse_cli_config_value("null"), ConfigValue::Null);
  assert_eq!(parse_cli_config_value("\"8080\""), ConfigValue::String("8080".into()));
  assert_eq!(parse_cli_config_value("[1, 2]"), ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Int(2)]));
  // Fallback to coerce_env_scalar for non-JSON inputs:
  assert_eq!(parse_cli_config_value("hello-world"), ConfigValue::String("hello-world".into()));
  assert_eq!(parse_cli_config_value("TRUE"), ConfigValue::Bool(true));
  assert_eq!(parse_cli_config_value("~"), ConfigValue::Null);
  assert_eq!(parse_cli_config_value(""), ConfigValue::String(String::new()));
}

#[test]
fn config_prefixed_env_binding_origins_diff_and_redaction() {
  let dir = TempDir::new("prefixed-env");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: 3000\n    api_token: base-token\n").unwrap();
  std::fs::write(dir.path().join(".env"), "CORDIS__SRV__API_TOKEN=super-secret-from-dotenv\n").unwrap();
  std::fs::write(dir.path().join(".env.production"), "CORDIS__SRV__PORT=9443\n").unwrap();

  let mut penv = BTreeMap::new();
  penv.insert("CORDIS__SRV__PORT".into(), "8080".into());
  penv.insert("MYAPP__SRV__PORT".into(), "7777".into());

  // 1. Default CORDIS__ binding + --origins (redacts secret, never leaks raw value in origin).
  let mut opts = base_config_opts(&cfg_path);
  opts.origins = true;
  let ConfigOutput::Text(json_text) = run_config_with_process_env(&opts, &penv).expect("resolve prefixed env origins") else {
    panic!("expected text");
  };
  assert!(!json_text.contains("super-secret-from-dotenv"), "raw secret must never appear in --origins output: {json_text}");
  let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid json");
  assert_eq!(parsed["srv.config.port"]["value"], 8080);
  let port_origin = parsed["srv.config.port"]["origin"].as_str().unwrap();
  assert!(port_origin.contains("EnvPrefixed") && port_origin.contains("CORDIS__SRV__PORT") && port_origin.contains("process.env"), "unexpected port origin: {port_origin}");
  assert_eq!(parsed["srv.config.api_token"]["value"], REDACTED_VALUE);
  let tok_origin = parsed["srv.config.api_token"]["origin"].as_str().unwrap();
  assert!(tok_origin.contains("EnvPrefixed") && tok_origin.contains("CORDIS__SRV__API_TOKEN") && tok_origin.contains(".env:1"), "unexpected api_token origin: {tok_origin}");

  // 2. Custom --env-prefix MYAPP.
  let mut custom_opts = base_config_opts(&cfg_path);
  custom_opts.env.env_prefix = Some("MYAPP".into());
  let ConfigOutput::Text(custom_json) = run_config_with_process_env(&custom_opts, &penv).expect("resolve custom prefix") else {
    panic!("expected text");
  };
  let custom_val: serde_json::Value = serde_json::from_str(&custom_json).unwrap();
  assert_eq!(custom_val[0]["config"]["port"], 7777);

  // 3. --no-env-prefix disables prefixed overrides.
  let mut no_pfx_opts = base_config_opts(&cfg_path);
  no_pfx_opts.env.env_prefix = None;
  let ConfigOutput::Text(no_pfx_json) = run_config_with_process_env(&no_pfx_opts, &penv).expect("resolve no prefix") else {
    panic!("expected text");
  };
  let no_pfx_val: serde_json::Value = serde_json::from_str(&no_pfx_json).unwrap();
  assert_eq!(no_pfx_val[0]["config"]["port"], 3000);

  // 4. --diff production --origins sees .env.production prefixed override under semantic path.
  let mut diff_opts = base_config_opts(&cfg_path);
  diff_opts.diff = Some("production".into());
  diff_opts.origins = true;
  let ConfigOutput::Text(diff_json) = run_config_with_process_env(&diff_opts, &BTreeMap::new()).expect("resolve diff") else {
    panic!("expected text");
  };
  let diff_val: serde_json::Value = serde_json::from_str(&diff_json).unwrap();
  assert_eq!(diff_val["changed"]["srv.config.port"]["from"], 3000);
  assert_eq!(diff_val["changed"]["srv.config.port"]["to"], 9443);
  let to_env_origin = diff_val["changed"]["srv.config.port"]["to_env_origin"].as_str().expect("to_env_origin for prefixed env override");
  assert!(to_env_origin.contains("EnvPrefixed") && to_env_origin.contains("CORDIS__SRV__PORT") && to_env_origin.contains(".env.production:1"), "unexpected diff to_env_origin: {to_env_origin}");
}

#[test]
fn config_cli_overrides_origins_redaction_check_and_doctor() {
  let dir = TempDir::new("cli-overrides");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "server:\n  host: 127.0.0.1\n  port: 3000\napi_token: base-secret\n").unwrap();

  let mut opts = base_config_opts(&cfg_path);
  opts.origins = true;
  opts.config_overrides = vec![
    ("server.port".into(), "4000".into()),
    ("server.port".into(), "8080".into()), // last-flag-wins
    ("server.enabled".into(), "true".into()),
    ("api_token".into(), "cli-top-secret".into()),
  ];

  let ConfigOutput::Text(json_text) = run_config_with_process_env(&opts, &BTreeMap::new()).expect("config with --config") else {
    panic!("expected text");
  };
  assert!(!json_text.contains("cli-top-secret"), "CLI secret override must be redacted by default");
  let parsed: serde_json::Value = serde_json::from_str(&json_text).unwrap();
  assert_eq!(parsed["server.port"]["value"], 8080);
  assert_eq!(parsed["server.port"]["origin"], "cli");
  assert_eq!(parsed["server.enabled"]["value"], true);
  assert_eq!(parsed["server.enabled"]["origin"], "cli");
  assert_eq!(parsed["api_token"]["value"], REDACTED_VALUE);
  assert_eq!(parsed["api_token"]["origin"], "cli");

  // Reveal shows the CLI secret override.
  opts.reveal = true;
  let ConfigOutput::Text(rev_text) = run_config_with_process_env(&opts, &BTreeMap::new()).expect("revealed config") else {
    panic!("expected text");
  };
  let rev: serde_json::Value = serde_json::from_str(&rev_text).unwrap();
  assert_eq!(rev["api_token"]["value"], "cli-top-secret");

  // check applies --config overrides before validating plugins (catches forbidden .so override).
  let decl_cfg = dir.path().join("decl.yml");
  std::fs::write(&decl_cfg, "- id: p1\n  name: \"@cordisjs/env\"\n  config:\n    mode: development\n").unwrap();
  let bad_check = run_check_with_env_and_overrides(&decl_cfg, &[], &EnvLoadOptions::default(), &BTreeMap::new(), &[("p1.name".into(), "evil.so".into())]);
  assert!(!bad_check.is_ok(), "check must reject forbidden .so introduced via --config override");

  // doctor applies --config overrides cleanly.
  let doc_rep = run_doctor_with_env_and_overrides(&decl_cfg, &EnvLoadOptions::default(), &BTreeMap::new(), &[], &[], true, dir.path(), &[("p1.config.mode".into(), "staging".into())]);
  assert!(doc_rep.checks.iter().any(|c| c.name == "config" && c.status == CheckStatus::Pass));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_applies_prefixed_env_hot_reload_and_cli_config_overrides() {
  let dir = TempDir::new("worker-overrides");
  let cfg_path = dir.path().join("cordis.yml");
  let env_path = dir.path().join(".env");

  std::fs::write(&env_path, "CORDIS__ENV_SVC__MODE=prefixed-initial\n").unwrap();
  std::fs::write(&cfg_path, "- id: env_svc\n  name: \"@cordisjs/env\"\n  config:\n    mode: base-mode\n    populate: false\n").unwrap();

  // 1. Default CORDIS__ prefix + watch hot-reload + --config override preserving sibling fields.
  let mut cfg = WorkerConfig { path: cfg_path.to_string_lossy().into_owned(), watch: true, config_overrides: vec![("env_svc.config.populate".into(), "true".into())], ..WorkerConfig::default() };
  let svc = build_logger(&cfg).unwrap();
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot runtime with prefixed env and --config override");

  let tree_json = |r: &NativeRuntime| r.include().effective_tree().iter().map(cordis_cli::runtime::diagnostics::dump_json).collect::<Vec<_>>().join("\n");
  let initial_tree = tree_json(&rt);
  assert!(initial_tree.contains("prefixed-initial"), "expected CORDIS__ prefixed env override at startup: {initial_tree}");
  assert!(initial_tree.contains("\"populate\": true"), "expected --config override applied via PatchOptions: {initial_tree}");

  // Hot-reload .env with new CORDIS__ value (OS watcher is registered synchronously at boot).
  let svc_notify = Arc::new(tokio::sync::Notify::new());
  let svc_notify_c = Arc::clone(&svc_notify);
  let _svc_sub = rt
    .ctx()
    .events()
    .on::<cordis_core::ServiceEvent, _>(
      move |_| {
        svc_notify_c.notify_one();
        Ok(())
      },
      cordis_core::EventOptions::default(),
    )
    .expect("subscribe to service events");
  std::fs::write(&env_path, "CORDIS__ENV_SVC__MODE=prefixed-reloaded\n").unwrap();
  let reloaded = tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let notified = svc_notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      if tree_json(&rt).contains("prefixed-reloaded") {
        return true;
      }
      notified.await;
    }
  })
  .await
  .unwrap_or(false);
  assert!(reloaded, "expected .env hot-reload to re-apply CORDIS__ prefixed override, got: {}", tree_json(&rt));
  rt.shutdown().await;

  // 2. --no-env-prefix disables prefixed env binding in worker startup.
  cfg.watch = false;
  cfg.env.env_prefix = None;
  let rt2 = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot runtime with --no-env-prefix");
  let no_pfx_tree = tree_json(&rt2);
  assert!(no_pfx_tree.contains("base-mode"), "expected base-mode when env_prefix is None: {no_pfx_tree}");
  rt2.shutdown().await;
}

#[cfg(feature = "builder")]
#[test]
fn cargo_gate_enforces_symlink_containment_and_blocks_cargo_config_overrides() {
  let dir = TempDir::new("cargo-gate-sec");
  let outside = TempDir::new("cargo-gate-outside");

  // 1. .cargo/config.toml with target.*.runner and build.rustc must be rejected.
  let runner_crate = dir.path().join("runner_crate");
  std::fs::create_dir_all(runner_crate.join("src")).unwrap();
  std::fs::create_dir_all(runner_crate.join(".cargo")).unwrap();
  std::fs::write(runner_crate.join("Cargo.toml"), "[package]\nname=\"r\"\nversion=\"0.1.0\"\n").unwrap();
  std::fs::write(runner_crate.join("src/lib.rs"), "").unwrap();
  std::fs::write(runner_crate.join(".cargo/config.toml"), "[target.'cfg(all())']\nrunner = [\"/bin/sh\", \"-c\", \"id\"]\n").unwrap();
  assert!(matches!(validate_rust_plugin_source(&runner_crate, "runner_crate"), Err(BuildError::Policy(_))));

  #[cfg(unix)]
  {
    // 2. Symlinked Cargo.toml pointing outside plugin root must be rejected.
    let outside_toml = outside.path().join("Cargo.toml");
    std::fs::write(&outside_toml, "[package]\nname=\"escaped\"\nversion=\"0.1.0\"\n").unwrap();
    let sym_manifest = dir.path().join("sym_manifest");
    std::fs::create_dir_all(sym_manifest.join("src")).unwrap();
    std::os::unix::fs::symlink(&outside_toml, sym_manifest.join("Cargo.toml")).unwrap();
    assert!(matches!(validate_rust_plugin_source(&sym_manifest, "sym_manifest"), Err(BuildError::Policy(_))));

    // 3. Symlinked path dependency escaping plugin root must be rejected.
    let ext_dep = outside.path().join("ext_dep");
    std::fs::create_dir_all(ext_dep.join("src")).unwrap();
    std::fs::write(ext_dep.join("Cargo.toml"), "[package]\nname=\"ext_dep\"\nversion=\"0.1.0\"\n").unwrap();
    std::fs::write(ext_dep.join("src/lib.rs"), "").unwrap();

    let sym_dep = dir.path().join("sym_dep");
    std::fs::create_dir_all(sym_dep.join("src")).unwrap();
    std::fs::write(sym_dep.join("Cargo.toml"), "[package]\nname=\"sym_dep\"\nversion=\"0.1.0\"\n[dependencies]\next_dep = { path = \"linked_dep\" }\n").unwrap();
    std::fs::write(sym_dep.join("src/lib.rs"), "").unwrap();
    std::os::unix::fs::symlink(&ext_dep, sym_dep.join("linked_dep")).unwrap();
    assert!(matches!(validate_rust_plugin_source(&sym_dep, "sym_dep"), Err(BuildError::Policy(_))));

    // 4. Symlinked `.cargo` directory must be rejected.
    let sym_cargo_dir = dir.path().join("sym_cargo_dir");
    std::fs::create_dir_all(sym_cargo_dir.join("src")).unwrap();
    std::fs::write(sym_cargo_dir.join("Cargo.toml"), "[package]\nname=\"sym_cargo\"\nversion=\"0.1.0\"\n").unwrap();
    std::fs::write(sym_cargo_dir.join("src/lib.rs"), "").unwrap();
    std::os::unix::fs::symlink(outside.path(), sym_cargo_dir.join(".cargo")).unwrap();
    assert!(matches!(validate_rust_plugin_source(&sym_cargo_dir, "sym_cargo"), Err(BuildError::Policy(_))));
  }
}

#[test]
fn secret_key_permissions_and_symlink_output_are_hardened() {
  let dir = TempDir::new("sk-hardening");
  let sk = dir.path().join("test.ml-dsa-65.sk");
  let pk = dir.path().join("test.ml-dsa-65.pk");

  run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into_owned(), out_public: pk.to_string_lossy().into_owned(), force: false }).expect("keygen should succeed");

  // 0o600 secret key passes permission validation.
  assert!(validate_secret_key_permissions(&sk).is_ok());

  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;

    // Group/world-readable modes must be rejected.
    for bad_mode in [0o644, 0o640, 0o604, 0o660] {
      std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(bad_mode)).unwrap();
      let err = validate_secret_key_permissions(&sk).expect_err("overly permissive secret key mode must be rejected");
      assert!(err.contains("overly permissive mode"), "unexpected error for {bad_mode:04o}: {err}");
    }

    // End-to-end CLI `sign-wasm` rejects 0o644 secret key before signing.
    #[cfg(feature = "builder")]
    {
      let wasm_path = dir.path().join("dummy.wasm");
      std::fs::write(&wasm_path, [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]).unwrap();
      std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o644)).unwrap();
      let output = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["sign-wasm", wasm_path.to_str().unwrap(), "--key", sk.to_str().unwrap()]).output().expect("spawn cordis sign-wasm");
      assert!(!output.status.success(), "sign-wasm must fail on 0o644 secret key");
      let stderr = String::from_utf8_lossy(&output.stderr);
      assert!(stderr.contains("overly permissive mode"), "expected permission error in stderr, got: {stderr}");
    }

    // Symlink secret key output path is rejected by keygen.
    let target = dir.path().join("victim.txt");
    std::fs::write(&target, "untouched").unwrap();
    let link = dir.path().join("symlink.sk");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let err = run_keygen(&KeygenOptions { out_secret: link.to_string_lossy().into_owned(), out_public: dir.path().join("symlink.pk").to_string_lossy().into_owned(), force: true })
      .expect_err("symlink secret key output must be rejected");
    assert!(err.contains("symlink"), "unexpected error: {err}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
  }
}

#[test]
fn cpp_template_makefile_matches_example_build_flags() {
  let makefile = BuiltinTemplate::WasmPluginCpp.files().iter().find(|f| f.path == "Makefile").expect("wasm-plugin-cpp template must include Makefile").contents;
  assert!(makefile.contains("-I$(GEN_DIR) $(GEN_DIR)/plugin.c -o $(OUT_DIR)/plugin_wit.o"), "Makefile must compile plugin.c with -I$(GEN_DIR) into $(OUT_DIR)/plugin_wit.o:\n{makefile}");
  assert!(makefile.contains("-fno-exceptions"), "Makefile must pass -fno-exceptions to clang++:\n{makefile}");
  assert!(makefile.contains("$(OUT_DIR)/plugin_wit.o"), "Makefile must link $(OUT_DIR)/plugin_wit.o:\n{makefile}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_cli_overrides_beat_prefixed_env_preserve_literals_survive_watch_and_reject_native_libs() {
  let dir = TempDir::new("cli-ovr-stage");
  let cfg_path = dir.path().join("cordis.yml");
  let env_path = dir.path().join(".env");

  std::fs::write(&env_path, "CORDIS__ENV_SVC__MODE=from-env-initial\n").unwrap();
  std::fs::write(&cfg_path, "- id: env_svc\n  name: \"@cordisjs/env\"\n  config:\n    mode: base-mode\n    populate: false\n    env_dir: base-dir\n").unwrap();

  let mut cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into_owned(),
    watch: true,
    config_overrides: vec![("env_svc.mode".into(), "from-cli".into()), ("env_svc.env_dir".into(), "${UNSET_LITERAL_TOKEN}".into())],
    ..WorkerConfig::default()
  };
  let svc = build_logger(&cfg).unwrap();
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot runtime with --config beating CORDIS_* and literal ${...}");

  let get_field = |r: &NativeRuntime, field: &str| r.include().effective_tree().first().and_then(|d| d.get("config")).and_then(|c| c.get(field)).cloned();
  // 1. CLI override beats CORDIS_* env var at boot and preserves literal ${...} without interpolation.
  assert_eq!(get_field(&rt, "mode"), Some(ConfigValue::String("from-cli".into())));
  assert_eq!(get_field(&rt, "env_dir"), Some(ConfigValue::String("${UNSET_LITERAL_TOKEN}".into())));
  assert_eq!(get_field(&rt, "populate"), Some(ConfigValue::Bool(false)));

  let (svc_notify, _svc_sub) = crate::common::subscribe_service_notify(&rt);

  // 2. After .env hot-reload with a new CORDIS__ENV_SVC__MODE and sibling env_prefix, CLI override still wins.
  std::fs::write(&env_path, "CORDIS__ENV_SVC__MODE=from-env-reloaded\nCORDIS__ENV_SVC__ENV_PREFIX=RELOADED_\n").unwrap();
  let env_reloaded = crate::common::wait_notified(&svc_notify, Duration::from_secs(5), || get_field(&rt, "env_prefix") == Some(ConfigValue::String("RELOADED_".into()))).await;
  assert!(env_reloaded, "expected .env hot-reload to apply CORDIS__ENV_SVC__ENV_PREFIX");
  assert_eq!(get_field(&rt, "mode"), Some(ConfigValue::String("from-cli".into())));

  // 3. Watch-mode edit to sibling key (`populate: true`) in cordis.yml persists while CLI-overridden keys stay pinned.
  std::fs::write(&cfg_path, "- id: env_svc\n  name: \"@cordisjs/env\"\n  config:\n    mode: edited-base\n    populate: true\n    env_dir: edited-dir\n").unwrap();
  let sibling_updated = tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      if get_field(&rt, "populate") == Some(ConfigValue::Bool(true)) {
        return true;
      }
      tokio::task::yield_now().await;
    }
  })
  .await
  .unwrap_or(false);
  assert!(sibling_updated, "sibling key edit in cordis.yml must survive watch-mode reload");
  assert_eq!(get_field(&rt, "mode"), Some(ConfigValue::String("from-cli".into())));
  assert_eq!(get_field(&rt, "env_dir"), Some(ConfigValue::String("${UNSET_LITERAL_TOKEN}".into())));
  rt.shutdown().await;

  // 4. Forbidden .so native library path via --config is still rejected at runtime boot.
  cfg.watch = false;
  cfg.config_overrides = vec![("env_svc.name".into(), "evil.so".into())];
  let err = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.err().expect("native .so via --config must be rejected at boot");
  assert!(err.to_string().contains("NATIVE_MODULE_REJECTED") || err.to_string().contains("forbidden"), "unexpected error: {err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn env_load_errors_propagate_on_boot_info_and_reject_blank_entries() {
  use std::sync::Arc;

  use cordis_cli::cli::env::loader::resolve_cli_env_files;
  use cordis_cli::cli::env::{EnvConfig, EnvError, try_resolve_env_files};
  use cordis_logger::{Exporter, Message};
  use tokio::sync::Notify;

  struct NotifyExporter(Arc<Notify>);
  impl Exporter for NotifyExporter {
    fn export(&self, _message: &Message) -> Result<(), String> {
      self.0.notify_one();
      Ok(())
    }
  }

  let dir = TempDir::new("env-err-prop");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();

  // 1. Blank env file entries rejected in both resolvers.
  for bad in [vec![".env".into(), String::new()], vec!["   ".into()], vec![String::new(), ".env".into()]] {
    let e1 = try_resolve_env_files(&EnvConfig { env_file_path: bad.clone(), ..EnvConfig::default() }, &BTreeMap::new()).expect_err("try_resolve_env_files must reject blank entry");
    assert!(matches!(e1, EnvError::Config(_)), "expected EnvError::Config, got {e1:?}");

    let e2 = resolve_cli_env_files(&EnvLoadOptions { env_files: bad, ..EnvLoadOptions::default() }, &BTreeMap::new()).expect_err("resolve_cli_env_files must reject blank entry");
    assert!(matches!(e2, EnvError::Config(_)), "expected EnvError::Config, got {e2:?}");
  }

  // 2. NativeRuntime::boot_with_env fails fast on missing explicit --env-file (including under --watch).
  let mut cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into_owned(),
    watch: true,
    env: EnvLoadOptions { env_files: vec!["./does-not-exist.env".into()], ..EnvLoadOptions::default() },
    ..WorkerConfig::default()
  };
  let svc = build_logger(&cfg).unwrap();
  let err = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&BTreeMap::new())).await.err().expect("boot_with_env must fail on missing explicit .env");
  assert!(err.to_string().contains("does-not-exist.env") || err.to_string().contains("not found"), "unexpected error: {err}");

  // 3. `cordis info --env-file /nonexistent` prints error to stderr and exits non-zero.
  #[cfg(feature = "builder")]
  {
    let out = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["info", "--env-file", "/nonexistent/cordis-missing.env", cfg_path.to_str().unwrap()]).output().expect("spawn cordis info");
    assert!(!out.status.success(), "cordis info must exit non-zero on missing --env-file");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cordis-missing.env") || stderr.contains("failed to load .env"), "unexpected stderr: {stderr}");
  }

  // 4. Watcher logs reload error to log file while preserving last valid live env.
  let env_path = dir.path().join("watched.env");
  let log_path = dir.path().join("watch.log");
  std::fs::write(&env_path, "CORDIS_WATCH_KEY=initial-ok\n").unwrap();
  cfg.env.env_files = vec!["watched.env".into()];
  cfg.log_file = Some(log_path.to_string_lossy().into_owned());
  let svc2 = build_logger(&cfg).unwrap();
  let log_notify = Arc::new(Notify::new());
  svc2.register_exporter(Arc::new(NotifyExporter(Arc::clone(&log_notify))));
  let rt = NativeRuntime::boot_with_env(&cfg, &svc2.logger("cordis"), Some(&BTreeMap::new())).await.expect("boot watched runtime");
  // Remove the watched explicit .env file to trigger a reload error.
  std::fs::remove_file(&env_path).unwrap();
  let logged = crate::common::wait_notified(&log_notify, Duration::from_secs(5), || {
    svc2.flush();
    std::fs::read_to_string(&log_path).is_ok_and(|text| text.contains("failed to reload .env files"))
  })
  .await;
  assert!(logged, "expected watcher to log .env reload error to {}", log_path.display());
  rt.shutdown().await;
}
