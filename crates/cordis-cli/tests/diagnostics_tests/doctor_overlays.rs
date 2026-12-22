use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_cli::diagnostics::run_doctor_with_options_and_mode;
use cordis_cli::{
    CheckStatus, KeygenOptions, SignWasmOptions, format_doctor_report, run_doctor_with_env,
    run_doctor_with_options, run_keygen, run_sign_wasm,
};

static OVERLAY_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn create_temp_workspace(prefix: &str) -> PathBuf {
    let seq = OVERLAY_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-cli-doctor-overlay-{prefix}-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn minimal_valid_component_wasm() -> Vec<u8> {
    let wat = r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $heap (mut i32) (i32.const 1024))

    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local.set $ptr (global.get $heap))
      (global.set $heap (i32.add (global.get $heap) (local.get $new_size)))
      (local.get $ptr)
    )

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $payload_ptr))
      (i32.store (i32.const 264) (local.get $payload_len))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#;
    wat::parse_str(wat).expect("valid minimal component WAT")
}

#[test]
fn doctor_mode_overlays_valid_cascade_reports_loaded_layers_and_preserves_json_schema() {
    let dir = create_temp_workspace("valid-cascade");
    let cfg = dir.join("cordis.yml");
    let local_cfg = dir.join("cordis.local.yml");
    let prod_cfg = dir.join("cordis.production.yml");
    let prod_local_cfg = dir.join("cordis.production.local.yml");

    // Base declares an invalid port (70000) that is overridden to valid port 8081 by the production cascade.
    std::fs::write(
        &cfg,
        "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: 0.0.0.0\n    port: 70000\n",
    )
    .unwrap();
    std::fs::write(&local_cfg, "- id: srv\n  config:\n    port: 70001\n").unwrap();
    std::fs::write(&prod_cfg, "- id: srv\n  config:\n    port: 8080\n").unwrap();
    std::fs::write(&prod_local_cfg, "- id: srv\n  config:\n    port: 8081\n").unwrap();

    // 1. Helper API with mode="production" passes and reports all 3 loaded overlay paths.
    let report = run_doctor_with_options_and_mode(
        &cfg,
        Some("production"),
        &BTreeMap::new(),
        &[],
        &dir,
        false,
        &[],
        &[],
    );
    assert!(
        !report.has_failures(),
        "expected doctor to pass with valid production cascade, got:\n{}",
        format_doctor_report(&report)
    );
    let validation = report
        .checks
        .iter()
        .find(|c| c.name == "Config validation")
        .expect("Config validation check present");
    assert_eq!(validation.status, CheckStatus::Pass);
    assert!(
        validation.detail.contains("3 overlay(s)"),
        "expected overlay count in detail, got: {}",
        validation.detail
    );
    assert!(validation.detail.contains("cordis.local.yml"));
    assert!(validation.detail.contains("cordis.production.yml"));
    assert!(validation.detail.contains("cordis.production.local.yml"));

    // 2. Backward-compatible helpers (`run_doctor_with_env` / `run_doctor_with_options`) pass `None`
    //    for mode, so they only see `cordis.yml` + `cordis.local.yml` (port 70001 -> fails schema).
    let compat_env_report = run_doctor_with_env(&cfg, &BTreeMap::new(), &[], &dir);
    assert!(compat_env_report.has_failures());
    let compat_opts_report =
        run_doctor_with_options(&cfg, &BTreeMap::new(), &[], &dir, false, &[], &[]);
    assert!(compat_opts_report.has_failures());

    // 3. CLI binary `cordis doctor <cfg> --mode production --json` passes and preserves DoctorReport schema.
    let bin = env!("CARGO_BIN_EXE_cordis");
    let out = Command::new(bin)
        .args([
            "doctor",
            cfg.to_str().unwrap(),
            "--mode",
            "production",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected CLI doctor --mode production --json to succeed, stdout: {}, stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    use sonic_rs::{JsonContainerTrait, JsonValueTrait};
    let stdout = String::from_utf8(out.stdout).unwrap();
    let json: sonic_rs::Value = sonic_rs::from_str(stdout.trim()).expect("valid doctor JSON");
    let checks = json["checks"].as_array().expect("checks array");
    let cfg_check = checks
        .iter()
        .find(|c| c["name"] == "Config validation")
        .expect("Config validation item in JSON");
    assert_eq!(cfg_check["status"], "pass");
    let detail = cfg_check["detail"].as_str().unwrap();
    assert!(detail.contains("cordis.production.yml"));
    assert!(detail.contains("cordis.production.local.yml"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_mode_overlays_fails_on_invalid_yaml_schema_and_missing_env_var() {
    let dir = create_temp_workspace("invalid-overlays");
    let cfg = dir.join("cordis.yml");
    let prod_cfg = dir.join("cordis.production.yml");
    std::fs::write(
        &cfg,
        "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: 3000\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_cordis");

    // 1. Invalid YAML syntax in `cordis.production.yml`.
    std::fs::write(&prod_cfg, "- id: srv\n  config: [unclosed\n").unwrap();
    let syntax_out = Command::new(bin)
        .args(["doctor", cfg.to_str().unwrap(), "--mode", "production"])
        .output()
        .unwrap();
    assert_eq!(syntax_out.status.code(), Some(1));
    let syntax_stdout = String::from_utf8_lossy(&syntax_out.stdout);
    assert!(
        syntax_stdout.contains("[FAIL] Config validation"),
        "expected Config validation failure:\n{syntax_stdout}"
    );
    assert!(
        syntax_stdout.contains("cordis.production.yml"),
        "expected offending overlay filename in detail:\n{syntax_stdout}"
    );
    assert!(
        syntax_stdout.contains("--mode production"),
        "expected `--mode production` in fix suggestion:\n{syntax_stdout}"
    );

    // 2. Schema error in `cordis.production.yml` (invalid port 70000).
    std::fs::write(&prod_cfg, "- id: srv\n  config:\n    port: 70000\n").unwrap();
    let schema_report = run_doctor_with_options_and_mode(
        &cfg,
        Some("production"),
        &BTreeMap::new(),
        &[],
        &dir,
        false,
        &[],
        &[],
    );
    assert!(schema_report.has_failures());
    let schema_check = schema_report
        .checks
        .iter()
        .find(|c| c.name == "Config validation")
        .unwrap();
    assert_eq!(schema_check.status, CheckStatus::Fail);
    assert!(
        schema_check.detail.contains("cordis.production.yml"),
        "expected overlay path in schema failure detail, got: {}",
        schema_check.detail
    );
    assert!(
        schema_check
            .fix
            .as_deref()
            .unwrap_or("")
            .contains("--mode production"),
        "expected `--mode production` in fix hint, got: {:?}",
        schema_check.fix
    );

    // 3. Missing environment variable referenced only in `cordis.production.yml`.
    std::fs::write(
        &prod_cfg,
        "- id: app\n  name: echo\n  config:\n    token: ${MISSING_PROD_OVERLAY_SECRET}\n",
    )
    .unwrap();
    let env_report = run_doctor_with_options_and_mode(
        &cfg,
        Some("production"),
        &BTreeMap::new(),
        &[],
        &dir,
        false,
        &[],
        &[],
    );
    assert!(env_report.has_failures());
    let env_check = env_report
        .checks
        .iter()
        .find(|c| c.name == "Config validation")
        .unwrap();
    assert_eq!(env_check.status, CheckStatus::Fail);
    assert!(env_check.detail.contains("MISSING_PROD_OVERLAY_SECRET"));
    assert!(env_check.detail.contains("cordis.production.yml"));
    assert!(
        env_check
            .fix
            .as_deref()
            .unwrap_or("")
            .contains("--mode production")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_mode_overlays_verifies_overlay_declared_wasm_plugins_and_overrides() {
    let dir = create_temp_workspace("overlay-wasm");
    let cfg = dir.join("cordis.yml");
    let local_cfg = dir.join("cordis.local.yml");
    let prod_cfg = dir.join("cordis.production.yml");

    // Base config declares a plugin that will be overridden in production mode.
    std::fs::write(&cfg, "- id: worker\n  name: ./base-unused.wasm\n").unwrap();
    // Local overlay adds a local WASM plugin.
    std::fs::write(&local_cfg, "- id: local_mod\n  name: ./local-mod.wasm\n").unwrap();
    // Production overlay overrides `worker` to `./prod-mod.wasm`.
    std::fs::write(&prod_cfg, "- id: worker\n  name: ./prod-mod.wasm\n").unwrap();

    // 1. Missing overlay WASM plugins fail doctor in production mode, and base-unused.wasm is NOT checked.
    let missing_report = run_doctor_with_options_and_mode(
        &cfg,
        Some("production"),
        &BTreeMap::new(),
        &[],
        &dir,
        false,
        &[],
        &[],
    );
    assert!(missing_report.has_failures());
    assert!(
        missing_report
            .checks
            .iter()
            .any(|c| c.name == "WASM plugin (./prod-mod.wasm)" && c.status == CheckStatus::Fail)
    );
    assert!(
        missing_report
            .checks
            .iter()
            .any(|c| c.name == "WASM plugin (./local-mod.wasm)" && c.status == CheckStatus::Fail)
    );
    assert!(
        !missing_report
            .checks
            .iter()
            .any(|c| c.name == "WASM plugin (./base-unused.wasm)"),
        "overridden base plugin should not be checked when production overlay replaces it"
    );

    // 2. Write valid component WASM files for both overlay plugins.
    let prod_wasm = dir.join("prod-mod.wasm");
    let local_wasm = dir.join("local-mod.wasm");
    let wasm_bytes = minimal_valid_component_wasm();
    std::fs::write(&prod_wasm, &wasm_bytes).unwrap();
    std::fs::write(&local_wasm, &wasm_bytes).unwrap();

    // Unsigned overlay WASM plugins fail under strict default policy.
    let unsigned_report = run_doctor_with_options_and_mode(
        &cfg,
        Some("production"),
        &BTreeMap::new(),
        &[],
        &dir,
        false,
        &[],
        &[],
    );
    assert!(unsigned_report.has_failures());
    assert!(unsigned_report.checks.iter().any(|c| {
        c.name == "WASM plugin (./prod-mod.wasm)"
            && c.status == CheckStatus::Fail
            && c.detail.contains("ML-DSA-65")
    }));

    // 3. Sign both overlay WASM plugins with ML-DSA-65 and verify with `--trust-key`.
    let sk_path = dir.join("prod.sk");
    let pk_path = dir.join("prod.pk");
    run_keygen(&KeygenOptions {
        out_secret: sk_path.to_string_lossy().into_owned(),
        out_public: pk_path.to_string_lossy().into_owned(),
        force: true,
    })
    .unwrap();
    for (wasm_path, name) in [(&prod_wasm, "prod-mod"), (&local_wasm, "local-mod")] {
        run_sign_wasm(&SignWasmOptions {
            wasm_path: wasm_path.to_string_lossy().into_owned(),
            secret_key_path: sk_path.to_string_lossy().into_owned(),
            out_path: None,
            plugin_name: Some(name.to_string()),
        })
        .unwrap();
    }

    let trust_keys = vec![pk_path.to_string_lossy().into_owned()];
    let signed_report = run_doctor_with_options_and_mode(
        &cfg,
        Some("production"),
        &BTreeMap::new(),
        &[],
        &dir,
        false,
        &trust_keys,
        &[],
    );
    assert!(
        !signed_report.has_failures(),
        "expected signed overlay WASM plugins to pass, got:\n{}",
        format_doctor_report(&signed_report)
    );
    assert!(signed_report.checks.iter().any(|c| {
        c.name == "WASM plugin (./prod-mod.wasm)"
            && c.status == CheckStatus::Pass
            && c.detail.contains("blake3=")
            && c.detail.contains("ML-DSA-65")
    }));
    assert!(signed_report.checks.iter().any(|c| {
        c.name == "WASM plugin (./local-mod.wasm)"
            && c.status == CheckStatus::Pass
            && c.detail.contains("blake3=")
            && c.detail.contains("ML-DSA-65")
    }));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_rejects_invalid_mode_name_and_supports_no_env_and_env_failure_fallback() {
    let dir = create_temp_workspace("mode-edge-cases");
    let cfg = dir.join("cordis.yml");
    let prod_cfg = dir.join("cordis.production.yml");
    std::fs::write(&cfg, "[]\n").unwrap();
    std::fs::write(&prod_cfg, "- id: broken\n  config: [unclosed\n").unwrap();

    // 1. Invalid mode name is rejected cleanly via helper API and CLI.
    let bad_mode = run_doctor_with_options_and_mode(
        &cfg,
        Some("../evil"),
        &BTreeMap::new(),
        &[],
        &dir,
        false,
        &[],
        &[],
    );
    assert!(bad_mode.has_failures());
    let bad_mode_check = bad_mode
        .checks
        .iter()
        .find(|c| c.name == "Config validation")
        .unwrap();
    assert_eq!(bad_mode_check.status, CheckStatus::Fail);

    let bin = env!("CARGO_BIN_EXE_cordis");
    let cli_bad_mode = Command::new(bin)
        .args(["doctor", cfg.to_str().unwrap(), "--mode", "../evil"])
        .output()
        .unwrap();
    assert_eq!(cli_bad_mode.status.code(), Some(1));

    // 2. `--no-env --mode production` skips `.env` loading but STILL validates `cordis.production.yml`.
    let no_env_fail = Command::new(bin)
        .args([
            "doctor",
            cfg.to_str().unwrap(),
            "--no-env",
            "--mode",
            "production",
        ])
        .output()
        .unwrap();
    assert_eq!(no_env_fail.status.code(), Some(1));
    let no_env_stdout = String::from_utf8_lossy(&no_env_fail.stdout);
    assert!(no_env_stdout.contains("skipped (--no-env; mode=production)"));
    assert!(no_env_stdout.contains("[FAIL] Config validation"));
    assert!(no_env_stdout.contains("cordis.production.yml"));

    // 3. When `.env` loading fails (missing explicit `--env-file`), doctor falls back to `options.env.mode`
    //    and STILL validates `cordis.production.yml`.
    let env_err_fallback = Command::new(bin)
        .args([
            "doctor",
            cfg.to_str().unwrap(),
            "--env-file",
            "missing.env",
            "--mode",
            "production",
        ])
        .output()
        .unwrap();
    assert_eq!(env_err_fallback.status.code(), Some(1));
    let fallback_stdout = String::from_utf8_lossy(&env_err_fallback.stdout);
    assert!(fallback_stdout.contains("[FAIL] Environment (.env)"));
    assert!(fallback_stdout.contains("[FAIL] Config validation"));
    assert!(fallback_stdout.contains("cordis.production.yml"));
    assert!(fallback_stdout.contains("--mode production"));

    // 4. Fixing `cordis.production.yml` makes `--no-env --mode production` pass.
    std::fs::write(
        &prod_cfg,
        "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: 8080\n",
    )
    .unwrap();
    let no_env_ok = Command::new(bin)
        .args([
            "doctor",
            cfg.to_str().unwrap(),
            "--no-env",
            "--mode",
            "production",
        ])
        .output()
        .unwrap();
    assert!(
        no_env_ok.status.success(),
        "expected --no-env --mode production to pass after fixing overlay:\n{}",
        String::from_utf8_lossy(&no_env_ok.stdout)
    );
    let no_env_ok_stdout = String::from_utf8_lossy(&no_env_ok.stdout);
    assert!(no_env_ok_stdout.contains("[PASS] Config validation"));
    assert!(no_env_ok_stdout.contains("cordis.production.yml"));

    let _ = std::fs::remove_dir_all(&dir);
}
