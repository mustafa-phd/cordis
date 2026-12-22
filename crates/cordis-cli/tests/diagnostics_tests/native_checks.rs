use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_cli::run_doctor_with_env;

use cordis_cli::*;
use std::collections::BTreeMap;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn create_temp_workspace(prefix: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-cli-test-{prefix}-{}-{seq}",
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
fn doctor_passes_for_valid_config_and_valid_wasm_header() {
    let dir = create_temp_workspace("doctor-pass");
    let plugin_path = dir.join("echo.wasm");
    let wasm_bytes = minimal_valid_component_wasm();
    assert_eq!(&wasm_bytes[..4], &WASM_MAGIC_HEADER);
    std::fs::write(&plugin_path, &wasm_bytes).unwrap();

    let cfg_path = dir.join("cordis.yml");
    std::fs::write(&cfg_path, "- id: echo\n  name: ./echo.wasm\n").unwrap();

    // Strict mode rejects unsigned plugin by default.
    let strict_unsigned = run_doctor_with_env(&cfg_path, &BTreeMap::new(), &[], &dir);
    assert!(strict_unsigned.has_failures());

    // Sign the plugin with ML-DSA-65 and verify with `--trust-key`.
    let sk_path = dir.join("publisher.sk");
    let pk_path = dir.join("publisher.pk");
    cordis_cli::run_keygen(&cordis_cli::KeygenOptions {
        out_secret: sk_path.to_string_lossy().into_owned(),
        out_public: pk_path.to_string_lossy().into_owned(),
        force: true,
    })
    .unwrap();
    cordis_cli::run_sign_wasm(&cordis_cli::SignWasmOptions {
        wasm_path: plugin_path.to_string_lossy().into_owned(),
        secret_key_path: sk_path.to_string_lossy().into_owned(),
        out_path: None,
        plugin_name: Some("echo".to_string()),
    })
    .unwrap();

    let trust_keys = vec![pk_path.to_string_lossy().into_owned()];
    let report = cordis_cli::run_doctor_with_options(
        &cfg_path,
        &BTreeMap::new(),
        &[],
        &dir,
        false,
        &trust_keys,
        &[],
    );
    assert!(
        !report.has_failures(),
        "expected doctor to pass for signed plugin, got:\n{}",
        format_doctor_report(&report)
    );
    let formatted = format_doctor_report(&report);
    assert!(formatted.contains("[PASS] Config file"));
    assert!(formatted.contains("[PASS] Config validation"));
    assert!(formatted.contains("[PASS] WASM plugin (./echo.wasm)"));
    assert!(formatted.contains("ML-DSA-65"));
    assert!(formatted.contains("[PASS] IPC temp directory"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_fails_for_corrupted_wasm_magic_header_and_missing_plugin() {
    let dir = create_temp_workspace("doctor-bad-wasm");
    let bad_wasm = dir.join("corrupt.wasm");
    std::fs::write(&bad_wasm, b"NOT_WASM_BYTES").unwrap();

    let cfg_path = dir.join("cordis.yml");
    std::fs::write(
        &cfg_path,
        "- id: corrupt\n  name: ./corrupt.wasm\n- id: missing\n  name: ./missing.wasm\n",
    )
    .unwrap();

    let report = run_doctor_with_env(&cfg_path, &BTreeMap::new(), &[], &dir);
    assert!(report.has_failures());
    let failed: Vec<_> = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .collect();
    assert_eq!(failed.len(), 2);
    let formatted = format_doctor_report(&report);
    assert!(formatted.contains("invalid WASM magic header"));
    assert!(formatted.contains("cannot open"));
    assert!(formatted.contains("Fix:"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_fails_for_missing_config_file() {
    let dir = create_temp_workspace("doctor-missing-cfg");
    let missing = dir.join("does-not-exist.yml");

    let report = run_doctor_with_env(&missing, &BTreeMap::new(), &[], &dir);
    assert!(report.has_failures());
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "Config file" && c.status == CheckStatus::Fail)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cordis_binary_end_to_end_info_check_doctor_completions() {
    let bin = env!("CARGO_BIN_EXE_cordis");
    let dir = create_temp_workspace("e2e-bin");

    // 1. `cordis --help`
    let help_out = Command::new(bin).arg("--help").output().unwrap();
    assert!(help_out.status.success());
    let help_stdout = String::from_utf8_lossy(&help_out.stdout);
    for cmd in ["run", "info", "check", "doctor", "completions", "help"] {
        assert!(help_stdout.contains(cmd), "missing `{cmd}` in --help");
    }

    // 2. `cordis info`
    let info_out = Command::new(bin)
        .arg("info")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(info_out.status.success());
    let info_stdout = String::from_utf8_lossy(&info_out.stdout);
    assert!(info_stdout.contains(CORDIS_VERSION));
    assert!(info_stdout.contains(std::env::consts::OS));
    assert!(info_stdout.contains(std::env::consts::ARCH));

    // 3. `cordis check` on valid config with .wasm plugin
    let wasm_file = dir.join("mod.wasm");
    std::fs::write(&wasm_file, minimal_valid_component_wasm()).unwrap();
    let valid_cfg = dir.join("cordis.yml");
    std::fs::write(&valid_cfg, "- id: mod\n  name: ./mod.wasm\n").unwrap();

    let check_ok = Command::new(bin)
        .args(["check", valid_cfg.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(check_ok.status.success());

    // 4. `cordis check` on invalid native plugin exits 1 with stderr diagnostics
    let bad_cfg = dir.join("bad.yml");
    std::fs::write(&bad_cfg, "- id: bad\n  name: ./native.node\n").unwrap();
    let check_fail = Command::new(bin)
        .args(["check", bad_cfg.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(check_fail.status.code(), Some(1));
    let check_stderr = String::from_utf8_lossy(&check_fail.stderr);
    assert!(check_stderr.contains(".node"));

    // 5. `cordis keygen` + `cordis sign-wasm` + `cordis doctor --trust-key` passes on signed wasm
    let sk_file = dir.join("e2e.sk");
    let pk_file = dir.join("e2e.pk");
    let keygen_ok = Command::new(bin)
        .args([
            "keygen",
            "--out-secret",
            sk_file.to_str().unwrap(),
            "--out-public",
            pk_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(keygen_ok.status.success());

    let sign_ok = Command::new(bin)
        .args([
            "sign-wasm",
            wasm_file.to_str().unwrap(),
            "--key",
            sk_file.to_str().unwrap(),
            "--plugin-name",
            "mod",
        ])
        .output()
        .unwrap();
    assert!(sign_ok.status.success());

    let doctor_ok = Command::new(bin)
        .args([
            "doctor",
            valid_cfg.to_str().unwrap(),
            "--trust-key",
            pk_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(doctor_ok.status.success());

    // 6. `cordis completions bash|zsh|fish|powershell|pwsh` exit 0; unknown shell exits 1
    for shell in ["bash", "zsh", "fish", "powershell", "pwsh"] {
        let comp_out = Command::new(bin)
            .args(["completions", shell])
            .output()
            .unwrap();
        assert!(comp_out.status.success());
        let stdout = String::from_utf8_lossy(&comp_out.stdout);
        assert!(stdout.contains("cordis"));
        assert!(stdout.contains("doctor"));
    }

    let comp_bad = Command::new(bin)
        .args(["completions", "tcsh"])
        .output()
        .unwrap();
    assert_eq!(comp_bad.status.code(), Some(1));
    let comp_err = String::from_utf8_lossy(&comp_bad.stderr);
    assert!(comp_err.contains("unsupported shell"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_and_doctor_autoload_env_cascade_with_precedence_and_redaction() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_cordis");
    let dir = create_temp_workspace("env-cascade");

    // Write four-file cascade for `staging` mode + malformed line + sensitive secrets.
    std::fs::write(
        dir.join(".env"),
        "APP_NAME=from-base\nAPI_KEY=super-secret-api-key\nTOKEN=super-secret-token\nSECRET=super-secret-val\nSHELL_OVERRIDE=from-base\n",
    )
    .unwrap();
    std::fs::write(dir.join(".env.local"), "APP_NAME=from-local\n").unwrap();
    std::fs::write(
        dir.join(".env.staging"),
        "STAGE_VAR=from-staging\nMALFORMED_LINE_WITHOUT_EQUALS\n",
    )
    .unwrap();
    std::fs::write(
        dir.join(".env.staging.local"),
        "STAGE_VAR=from-staging-local\n",
    )
    .unwrap();

    let cfg = dir.join("cordis.yml");
    std::fs::write(
        &cfg,
        "- id: app\n  name: 'echo'\n  config:\n    name: ${APP_NAME}\n    stage: ${STAGE_VAR}\n    key: ${API_KEY}\n    shell: ${SHELL_OVERRIDE}\n",
    )
    .unwrap();

    // 1. `cordis check --mode staging` reports the malformed line in `.env.staging` and exits non-zero.
    let check_out = Command::new(bin)
        .args(["check", cfg.to_str().unwrap(), "--mode", "staging"])
        .env("SHELL_OVERRIDE", "from-shell")
        .output()
        .unwrap();
    assert_eq!(
        check_out.status.code(),
        Some(1),
        "expected check to fail on malformed .env line, got stdout: {}",
        String::from_utf8_lossy(&check_out.stdout)
    );
    let check_stderr = String::from_utf8_lossy(&check_out.stderr);
    assert!(
        check_stderr.contains(".env.staging") && check_stderr.contains("line 2"),
        "expected malformed .env diagnostic in stderr, got: {check_stderr}"
    );
    assert!(!check_stderr.contains("super-secret-api-key"));

    // 2. `cordis check --no-env` fails because required env vars from `.env` are not loaded.
    let check_no_env = Command::new(bin)
        .args(["check", cfg.to_str().unwrap(), "--no-env"])
        .env_remove("APP_NAME")
        .env_remove("STAGE_VAR")
        .env_remove("API_KEY")
        .env_remove("SHELL_OVERRIDE")
        .output()
        .unwrap();
    assert_eq!(check_no_env.status.code(), Some(1));

    // 3. `cordis doctor --mode staging` reports loaded files, parse warnings, winning sources,
    //    and NEVER leaks raw values for API_KEY, TOKEN, or SECRET.
    let doctor_out = Command::new(bin)
        .args(["doctor", cfg.to_str().unwrap(), "--mode", "staging"])
        .env("SHELL_OVERRIDE", "from-shell")
        .output()
        .unwrap();
    assert!(
        doctor_out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doctor_out.stdout)
    );
    let doctor_stdout = String::from_utf8_lossy(&doctor_out.stdout);
    assert!(doctor_stdout.contains("Environment (.env)"));
    assert!(doctor_stdout.contains("WARN"));
    assert!(doctor_stdout.contains(".env.staging"));
    assert!(doctor_stdout.contains("STAGE_VAR=from-staging-local"));
    assert!(doctor_stdout.contains("SHELL_OVERRIDE=from-shell (process_env)"));
    assert!(doctor_stdout.contains("API_KEY=[REDACTED]"));
    assert!(doctor_stdout.contains("TOKEN=[REDACTED]"));
    assert!(doctor_stdout.contains("SECRET=[REDACTED]"));
    assert!(!doctor_stdout.contains("super-secret-api-key"));
    assert!(!doctor_stdout.contains("super-secret-token"));
    assert!(!doctor_stdout.contains("super-secret-val"));

    // 4. Repeatable `--env-file` overrides the default cascade in order.
    let custom_a = dir.join("custom-a.env");
    let custom_b = dir.join("custom-b.env");
    std::fs::write(
        &custom_a,
        "APP_NAME=custom-a\nSTAGE_VAR=custom-a\nAPI_KEY=k\nSHELL_OVERRIDE=a\n",
    )
    .unwrap();
    std::fs::write(&custom_b, "STAGE_VAR=custom-b\n").unwrap();

    let check_custom = Command::new(bin)
        .args([
            "check",
            cfg.to_str().unwrap(),
            "--env-file",
            custom_a.to_str().unwrap(),
            "--env-file",
            custom_b.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        check_custom.status.success(),
        "check with --env-file failed: {}",
        String::from_utf8_lossy(&check_custom.stderr)
    );

    let doctor_custom = Command::new(bin)
        .args([
            "doctor",
            cfg.to_str().unwrap(),
            "--env-file",
            custom_a.to_str().unwrap(),
            "--env-file",
            custom_b.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(doctor_custom.status.success());
    let doctor_custom_stdout = String::from_utf8_lossy(&doctor_custom.stdout);
    assert!(doctor_custom_stdout.contains("STAGE_VAR=custom-b"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explicit_env_map_and_extra_env_pairs_propagate_without_mutating_process_env() {
    let dir = create_temp_workspace("in-process-env");
    let cfg = dir.join("cordis.yml");
    std::fs::write(&cfg, "[]\n").unwrap();
    let key = "CORDIS_CLI_IN_PROCESS_TEST_VAR";
    std::fs::write(dir.join(".env"), format!("{key}=loaded-from-dotenv\n")).unwrap();

    assert!(std::env::var(key).is_err());
    let env_res =
        cordis_cli::load_cli_env_for_config(cfg.to_str().unwrap(), &EnvLoadOptions::default())
            .unwrap();
    assert_eq!(
        env_res.loaded.env.as_map().get(key).map(String::as_str),
        Some("loaded-from-dotenv")
    );
    let pairs = cordis_cli::extra_env_pairs(&env_res.loaded);
    assert!(
        pairs
            .iter()
            .any(|(k, v)| k == key && v == "loaded-from-dotenv"),
        "expected extra_env_pairs to include {key} for supervised workers"
    );
    // Process-global std::env must remain untouched.
    assert!(std::env::var(key).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn format_startup_error_classifies_ml_dsa_65_signature_failures_before_config_fallback() {
    use cordis_cli::{IpcError, StartupError, StartupErrorKind, format_startup_error};

    let cases = [
        "failed to load config \"cordis.yml\": missing detached ML-DSA-65 signature sidecar: ./plugin.wasm.sig",
        "failed to settle config \"cordis.yml\": untrusted ML-DSA-65 signing key: abcdef1234",
        "failed to load config \"cordis.yml\": BLAKE3 artifact digest mismatch: expected aaa, got bbb",
        "failed to load config \"cordis.yml\": invalid ML-DSA-65 signature for key abcdef1234",
        "failed to load config \"cordis.yml\": invalid ML-DSA-65 signature envelope: corrupt postcard",
        "unsigned WASM plugin \"demo\" rejected under strict trust policy",
    ];

    for msg in cases {
        let err = IpcError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg));
        let rendered = format_startup_error("cordis error", &err, Some("cordis.yml"));
        assert!(
            rendered.contains("cordis sign-wasm"),
            "expected `cordis sign-wasm` hint for `{msg}`, got:\n{rendered}"
        );
        assert!(
            rendered.contains("--trust-key"),
            "expected `--trust-key` hint for `{msg}`, got:\n{rendered}"
        );
        assert!(
            rendered.contains("--allow-unsigned-wasm"),
            "expected `--allow-unsigned-wasm` hint for `{msg}`, got:\n{rendered}"
        );
        assert!(
            !rendered.contains("cordis check"),
            "signature failure must NOT route to `cordis check` for `{msg}`, got:\n{rendered}"
        );
    }

    // Structured StartupErrorKind::WasmSignature must also emit signature hints.
    let structured = StartupError {
        kind: StartupErrorKind::WasmSignature {
            detail: "missing detached ML-DSA-65 signature sidecar: demo.wasm.sig".to_string(),
        },
        message:
            "failed to load config \"cordis.yml\": missing detached ML-DSA-65 signature sidecar"
                .to_string(),
    }
    .into_ipc_error(std::io::ErrorKind::InvalidInput);
    let rendered = format_startup_error("cordis error", &structured, Some("cordis.yml"));
    assert!(rendered.contains("cordis sign-wasm"));
    assert!(rendered.contains("--trust-key"));
    assert!(rendered.contains("--allow-unsigned-wasm"));
    assert!(!rendered.contains("cordis check"));
}

#[test]
fn doctor_ipc_temp_dir_probe_passes_repeatedly_and_fails_cleanly_when_unwritable() {
    let workspace = create_temp_workspace("doctor-ipc-probe");
    let cfg_path = workspace.join("cordis.yml");
    std::fs::write(&cfg_path, "[]\n").unwrap();

    let ipc_dir = workspace.join("ipc-tmp");
    std::fs::create_dir_all(&ipc_dir).unwrap();

    let mut handles = Vec::with_capacity(4);
    for _ in 0..4 {
        let cfg = cfg_path.clone();
        let tmp = ipc_dir.clone();
        handles.push(std::thread::spawn(move || {
            for _ in 0..8 {
                let report = run_doctor_with_env(&cfg, &BTreeMap::new(), &[], &tmp);
                let check = report
                    .checks
                    .iter()
                    .find(|c| c.name == "IPC temp directory")
                    .expect("doctor report must include IPC temp directory check");
                assert_eq!(check.status, CheckStatus::Pass);
                assert!(
                    check
                        .detail
                        .contains("is writable for supervisor IPC sockets"),
                    "unexpected IPC temp directory detail: {}",
                    check.detail
                );
                assert!(check.fix.is_none());
            }
        }));
    }
    for handle in handles {
        handle.join().expect("doctor probe thread should not panic");
    }

    let leftovers: Vec<_> = std::fs::read_dir(&ipc_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert!(
        leftovers.is_empty(),
        "expected doctor IPC probe files to be cleaned up, found: {leftovers:?}"
    );

    // Passing a regular file path instead of a directory must fail cleanly with remediation guidance.
    let not_a_dir = workspace.join("not-a-dir");
    std::fs::write(&not_a_dir, b"occupied").unwrap();
    let fail_report = run_doctor_with_env(&cfg_path, &BTreeMap::new(), &[], &not_a_dir);
    let fail_check = fail_report
        .checks
        .iter()
        .find(|c| c.name == "IPC temp directory")
        .expect("doctor report must include IPC temp directory check");
    assert_eq!(fail_check.status, CheckStatus::Fail);
    assert!(fail_check.detail.contains("cannot write to"));
    assert!(fail_check.fix.is_some());

    let _ = std::fs::remove_dir_all(&workspace);
}
