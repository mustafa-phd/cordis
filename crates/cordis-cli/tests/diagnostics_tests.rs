use std::collections::BTreeMap;

use cordis_cli::{
    CORDIS_VERSION, CheckDiagnosticKind, CheckOptions, CheckStatus, CliAction, DoctorOptions,
    EnvLoadOptions, GraphFormat, GraphOutput, InfoOptions, WASM_MAGIC_HEADER, WASM_POLICY_STATUS,
    WorkerConfig, build_dependency_graph_for_config, check_yaml_content, collect_info,
    format_check_report, format_dependency_graph, format_doctor_report, format_info, parse_args,
    render_completions, validate_wasm_plugin_path,
};
use cordis_cli::{CliError, Shell};

fn args(slice: &[&str]) -> Vec<String> {
    slice.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn help_lists_all_registered_commands() {
    let help = parse_args(&args(&["--help"]), WorkerConfig::default(), false).unwrap();
    match help {
        CliAction::Output(text) => {
            for cmd in ["run", "info", "check", "doctor", "completions", "help"] {
                assert!(
                    text.contains(cmd),
                    "expected --help output to list `{cmd}`, got:\n{text}"
                );
            }
        }
        other => panic!("expected Output, got {other:?}"),
    }
}

#[test]
fn cli_parses_info_check_doctor_and_completions() {
    assert_eq!(
        parse_args(&args(&["info"]), WorkerConfig::default(), false).unwrap(),
        CliAction::Info(InfoOptions {
            config_path: "./cordis.yml".to_string(),
            log_level: None,
            env: EnvLoadOptions::default(),
            json: false,
            graph: None,
        })
    );

    assert_eq!(
        parse_args(&args(&["check"]), WorkerConfig::default(), false).unwrap(),
        CliAction::Check(CheckOptions {
            path: "./cordis.yml".to_string(),
            extra_plugins: Vec::new(),
            env: EnvLoadOptions::default(),
            json: false,
            graph: None,
        })
    );

    assert_eq!(
        parse_args(
            &args(&["check", "./custom.yml"]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Check(CheckOptions {
            path: "./custom.yml".to_string(),
            extra_plugins: Vec::new(),
            env: EnvLoadOptions::default(),
            json: false,
            graph: None,
        })
    );

    assert_eq!(
        parse_args(
            &args(&["doctor", "./custom.yml"]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Doctor(DoctorOptions {
            path: "./custom.yml".to_string(),
            extra_plugins: Vec::new(),
            env: EnvLoadOptions::default(),
            allow_unsigned_wasm: false,
            trust_keys: Vec::new(),
            ledgers: Vec::new(),
            json: false,
        })
    );

    assert_eq!(
        parse_args(
            &args(&["completions", "bash"]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Completions(Shell::Bash)
    );
    assert_eq!(
        parse_args(
            &args(&["completions", "zsh"]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Completions(Shell::Zsh)
    );
    assert_eq!(
        parse_args(
            &args(&["completions", "fish"]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Completions(Shell::Fish)
    );

    let err = parse_args(
        &args(&["completions", "powershell"]),
        WorkerConfig::default(),
        false,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::Syntax(_)));
    assert!(err.to_string().contains("unsupported shell"));
}

#[test]
fn info_report_contains_required_fields() {
    let report = collect_info(&InfoOptions {
        config_path: "./cordis.yml".to_string(),
        log_level: Some("debug".to_string()),
        env: EnvLoadOptions::default(),
        json: false,
        graph: None,
    });
    assert_eq!(report.version, CORDIS_VERSION);
    assert_eq!(report.os, std::env::consts::OS);
    assert_eq!(report.arch, std::env::consts::ARCH);
    assert_eq!(report.plugin_policy, WASM_POLICY_STATUS);
    assert_eq!(report.log_level, "debug");

    let rendered = format_info(&report);
    assert!(rendered.contains(CORDIS_VERSION));
    assert!(rendered.contains(std::env::consts::OS));
    assert!(rendered.contains(std::env::consts::ARCH));
    assert!(rendered.contains("wasm-only"));
    assert!(rendered.contains("debug"));
    assert!(rendered.contains("cordis.yml"));

    // Multi-target filter formatting
    let filtered = collect_info(&InfoOptions {
        config_path: "./cordis.yml".to_string(),
        log_level: Some("info,http=debug,http:client=warn".to_string()),
        env: EnvLoadOptions::default(),
        json: false,
        graph: None,
    });
    assert_eq!(filtered.log_level, "info,http=debug,http:client=warn");
}

#[test]
fn validate_wasm_plugin_path_rejects_all_forbidden_native_extensions() {
    for ext in [".node", ".so", ".dylib", ".dll", ".pyd", ".sl"] {
        let path = format!("./plugins/native{ext}");
        let err = validate_wasm_plugin_path(&path).unwrap_err();
        assert!(
            err.reason.contains(ext),
            "expected error for {path} to mention {ext}, got: {}",
            err.reason
        );
    }
}

#[test]
fn check_yaml_validates_valid_config_with_wasm_plugins_and_env() {
    let yaml = r#"
- id: server
  name: '@cordisjs/server'
  config:
    public_url: https://example.com/${API_TOKEN}
    port: ${PORT:-3000}
- id: echo
  name: ./plugins/echo.wasm
"#;
    let mut env = BTreeMap::new();
    env.insert(
        "API_TOKEN".to_string(),
        "super-secret-value-123".to_string(),
    );

    let report = check_yaml_content("cordis.yml", yaml, &env, &[]);
    assert!(
        report.is_ok(),
        "unexpected errors: {:?}",
        report.diagnostics
    );
    assert_eq!(report.wasm_plugins, vec!["./plugins/echo.wasm".to_string()]);
    let formatted = format_check_report(&report);
    assert!(formatted.contains("OK:"));
    assert!(!formatted.contains("super-secret-value-123"));
}

#[test]
fn check_yaml_reports_syntax_errors_with_line_positions() {
    let yaml = "a: [1, 2\nb: 3\n";
    let report = check_yaml_content("bad.yml", yaml, &BTreeMap::new(), &[]);
    assert!(!report.is_ok());
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.kind == CheckDiagnosticKind::YamlSyntax && d.line.is_some())
    );
    let formatted = format_check_report(&report);
    assert!(formatted.contains("line "));
}

#[test]
fn check_yaml_reports_unresolved_aliases() {
    let yaml = "items:\n  - *missing_anchor\n";
    let report = check_yaml_content("alias.yml", yaml, &BTreeMap::new(), &[]);
    assert!(!report.is_ok());
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.kind == CheckDiagnosticKind::UnresolvedAlias && d.line == Some(2))
    );
}

#[test]
fn check_yaml_reports_missing_env_vars_without_leaking_secrets() {
    let yaml = r#"
secret_present: ${PRESENT_SECRET}
secret_missing: ${MISSING_API_KEY}
required_missing: ${REQUIRED_TOKEN:?must be configured}
"#;
    let mut env = BTreeMap::new();
    env.insert(
        "PRESENT_SECRET".to_string(),
        "TOP_SECRET_DO_NOT_PRINT_999".to_string(),
    );

    let report = check_yaml_content("env.yml", yaml, &env, &[]);
    assert!(!report.is_ok());
    let formatted = format_check_report(&report);
    assert!(formatted.contains("MISSING_API_KEY"));
    assert!(formatted.contains("REQUIRED_TOKEN"));
    assert!(
        !formatted.contains("TOP_SECRET_DO_NOT_PRINT_999"),
        "env secret value must never appear in check output"
    );
}

#[test]
fn check_yaml_rejects_native_plugins_in_config() {
    let yaml = r#"
wasm_plugins:
  - ./plugins/ok.wasm
  - ./plugins/bad.node
  - /usr/lib/bad.so
  - ./bad.dylib
  - ./bad.dll
  - ./bad.pyd
  - ./bad.sl
"#;
    let report = check_yaml_content("plugins.yml", yaml, &BTreeMap::new(), &[]);
    assert!(!report.is_ok());
    let plugin_errors: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|d| d.kind == CheckDiagnosticKind::PluginPolicy)
        .collect();
    assert_eq!(plugin_errors.len(), 6);
    assert_eq!(report.wasm_plugins, vec!["./plugins/ok.wasm".to_string()]);
}

#[test]
fn completions_emit_all_cordis_commands_and_flags_for_all_shells() {
    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
        let script = render_completions(shell);
        assert!(!script.is_empty());
        for expected in ["run", "info", "check", "doctor", "completions", "help"] {
            assert!(
                script.contains(expected),
                "expected {shell} completion script to contain command `{expected}`"
            );
        }
        let expected_flags: &[&str] = match shell {
            Shell::Bash | Shell::Zsh => &[
                "--version",
                "--daemon",
                "--watch",
                "--log-level",
                "--in-process",
            ],
            Shell::Fish => &[
                "-l 'version'",
                "-l 'daemon'",
                "-l 'watch'",
                "-l 'log-level'",
                "-l 'in-process'",
            ],
        };
        for flag in expected_flags {
            assert!(
                script.contains(flag),
                "expected {shell} completion script to contain flag `{flag}`"
            );
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_tests {
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use cordis_cli::run_doctor_with_env;

    use super::*;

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

        // 6. `cordis completions bash|zsh|fish` exit 0; unknown shell exits 1
        for shell in ["bash", "zsh", "fish"] {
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
}

#[test]
fn check_yaml_flags_unknown_keys_invalid_types_and_partial_tls_without_leaking_secrets() {
    let secret_key_marker = "PRIVATE-KEY-SUPER-SECRET-MATERIAL-XYZ";
    let yaml = format!(
        r#"
- id: srv-unknown
  name: '@cordisjs/server'
  config:
    host: 127.0.0.1
    bogus_option: true
- id: srv-bad-type
  name: '@cordisjs/server'
  config:
    port: not-a-port
- id: srv-partial-tls
  name: '@cordisjs/server'
  config:
    tls:
      private_key_pem: "{secret_key_marker}"
      require_pq_kex: true
- id: http-unknown
  name: '@cordisjs/http'
  config:
    redirect: invalid-mode
"#
    );

    let report = check_yaml_content("cordis.yml", &yaml, &BTreeMap::new(), &[]);
    assert!(!report.is_ok(), "expected ServiceConfig diagnostics");
    let service_diags: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|d| d.kind == CheckDiagnosticKind::ServiceConfig)
        .collect();
    assert!(
        service_diags.len() >= 4,
        "expected at least 4 ServiceConfig diagnostics, got: {service_diags:?}"
    );
    let rendered = format_check_report(&report);
    assert!(
        rendered.contains("bogus_option"),
        "expected unknown server key diagnostic, got: {rendered}"
    );
    assert!(
        rendered.contains("port"),
        "expected invalid port diagnostic, got: {rendered}"
    );
    assert!(
        rendered.contains("certificate chain and a private key"),
        "expected partial TLS diagnostic, got: {rendered}"
    );
    assert!(
        rendered.contains("redirect"),
        "expected invalid http redirect diagnostic, got: {rendered}"
    );
    assert!(
        !rendered.contains(secret_key_marker),
        "private key material must never be exposed in diagnostics: {rendered}"
    );
}

#[test]
fn cli_parses_wasm_on_check_and_doctor_info_flags_and_json_flag() {
    assert_eq!(
        parse_args(
            &args(&[
                "info",
                "./custom.yml",
                "--log-level",
                "debug",
                "--mode",
                "staging",
                "--env-file",
                ".env.custom",
                "--no-env",
                "--json",
            ]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Info(InfoOptions {
            config_path: "./custom.yml".to_string(),
            log_level: Some("debug".to_string()),
            env: EnvLoadOptions {
                mode: Some("staging".to_string()),
                env_files: vec![".env.custom".to_string()],
                no_env: true,
            },
            json: true,
            graph: None,
        })
    );

    assert_eq!(
        parse_args(
            &args(&[
                "check",
                "./app.yml",
                "--wasm",
                "./a.wasm",
                "--wasm",
                "./b.wasm",
                "--json",
            ]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Check(CheckOptions {
            path: "./app.yml".to_string(),
            extra_plugins: vec!["./a.wasm".to_string(), "./b.wasm".to_string()],
            env: EnvLoadOptions::default(),
            json: true,
            graph: None,
        })
    );

    assert_eq!(
        parse_args(
            &args(&[
                "doctor",
                "./app.yml",
                "--wasm",
                "./a.wasm",
                "--wasm",
                "./b.wasm",
                "--json",
            ]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Doctor(DoctorOptions {
            path: "./app.yml".to_string(),
            extra_plugins: vec!["./a.wasm".to_string(), "./b.wasm".to_string()],
            env: EnvLoadOptions::default(),
            allow_unsigned_wasm: false,
            trust_keys: Vec::new(),
            ledgers: Vec::new(),
            json: true,
        })
    );
}

#[test]
fn check_yaml_rejects_non_array_root_and_validates_builtin_and_inline_wasm_schemas() {
    // 1. Mapping root rejected with Schema diagnostic
    let map_report =
        check_yaml_content("map.yml", "server:\n  port: 8080\n", &BTreeMap::new(), &[]);
    assert!(!map_report.is_ok());
    assert!(map_report.diagnostics.iter().any(|d| {
        d.kind == CheckDiagnosticKind::Schema
            && d.message.contains("top-level array")
            && d.line.is_some()
    }));

    // 2. Scalar root rejected with Schema diagnostic
    let scalar_report =
        check_yaml_content("scalar.yml", "\"just a string\"\n", &BTreeMap::new(), &[]);
    assert!(!scalar_report.is_ok());
    assert!(scalar_report.diagnostics.iter().any(|d| {
        d.kind == CheckDiagnosticKind::Schema && d.message.contains("top-level array")
    }));

    // 3. All 9 built-in plugins registered in O(1) schema registry
    for name in [
        "@cordisjs/server",
        "@cordisjs/http",
        "@cordisjs/env",
        "@cordisjs/logger",
        "@cordisjs/timer",
        "@cordisjs/fs",
        "@cordisjs/ssr",
        "@cordisjs/hmr",
        "@cordisjs/package-manager",
    ] {
        assert!(
            cordis_cli::builtin_plugin_schema(name).is_some(),
            "expected static schema for built-in plugin `{name}`"
        );
    }

    // 4. Built-in plugin schema validation with JSON path + Levenshtein typo hint
    let typo_yaml = r#"
- id: env
  name: '@cordisjs/env'
  config:
    populat: true
    mode: 123
- id: hmr
  name: '@cordisjs/hmr'
  config:
    debounc: 50
"#;
    let typo_report = check_yaml_content("typo.yml", typo_yaml, &BTreeMap::new(), &[]);
    assert!(!typo_report.is_ok());
    let rendered = format_check_report(&typo_report);
    assert!(
        rendered.contains("[schema]"),
        "expected [schema] diagnostics, got:\n{rendered}"
    );
    assert!(
        rendered.contains("did you mean \"populate\""),
        "expected Levenshtein suggestion for `populat`, got:\n{rendered}"
    );
    assert!(
        rendered.contains("$[0].config.mode"),
        "expected JSON path for wrong type, got:\n{rendered}"
    );
    assert!(
        rendered.contains("did you mean \"debounce\""),
        "expected Levenshtein suggestion for `debounc`, got:\n{rendered}"
    );

    // 5. Inline `config_schema` validation on `.wasm` entry (without compiling binary)
    let wasm_schema_yaml = r#"
- id: auth
  name: ./plugins/auth.wasm
  config_schema:
    fields:
      issuer:
        type: string
        required: true
      timeout_ms: integer
  config:
    timeout_ms: not-an-int
"#;
    let wasm_schema_report =
        check_yaml_content("wasm-schema.yml", wasm_schema_yaml, &BTreeMap::new(), &[]);
    assert!(!wasm_schema_report.is_ok());
    assert!(
        wasm_schema_report
            .diagnostics
            .iter()
            .any(|d| d.kind == CheckDiagnosticKind::Schema && d.message.contains("issuer")),
        "expected missing required field `issuer` schema error, got: {:?}",
        wasm_schema_report.diagnostics
    );

    // 6. Syntax-only in-memory check report does NOT claim files are verified on disk
    let valid_in_mem = check_yaml_content(
        "mem.yml",
        "- id: echo\n  name: ./plugins/echo.wasm\n",
        &BTreeMap::new(),
        &[],
    );
    assert!(valid_in_mem.is_ok());
    assert!(!valid_in_mem.files_verified);
    let mem_formatted = format_check_report(&valid_in_mem);
    assert!(
        mem_formatted.contains("on-disk files not checked"),
        "expected syntax-only wording, got: {mem_formatted}"
    );
}

#[test]
fn env_parse_warning_helper_formats_without_leaking_secrets() {
    let diag = cordis_env::EnvParseDiagnostic {
        file: Some(".env.staging".to_string()),
        line: 4,
        kind: cordis_env::EnvParseDiagnosticKind::UnclosedQuote,
        message: "unclosed double quote for key API_SECRET".to_string(),
    };
    let formatted = cordis_cli::format_env_parse_warning(&diag);
    assert!(formatted.contains(".env.staging:4"));
    assert!(formatted.contains("unclosed quote"));
    assert!(formatted.contains("API_SECRET"));

    let mut buf = Vec::new();
    cordis_cli::report_env_parse_warnings_to(&[diag], &mut buf);
    let output = String::from_utf8(buf).unwrap();
    assert!(output.contains(".env.staging:4"));

    // Missing explicit --env-file produces CheckStatus::Fail in build_env_doctor_check
    let missing_err = cordis_env::EnvError::NotFound(".env.missing".to_string());
    let doctor_check = cordis_cli::build_env_doctor_check(Err(&missing_err));
    assert_eq!(doctor_check.status, CheckStatus::Fail);
    assert!(doctor_check.detail.contains(".env.missing"));
    assert!(
        doctor_check
            .fix
            .as_deref()
            .is_some_and(|f| f.contains("--env-file"))
    );
}

#[cfg(not(target_arch = "wasm32"))]
mod phase2_native_tests {
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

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

        let report = cordis_cli::run_doctor_with_env(
            &cfg,
            &BTreeMap::new(),
            &["./core.wasm".to_string()],
            &dir,
        );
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
        let info_json: serde_json::Value =
            serde_json::from_str(info_stdout.trim()).expect("valid info JSON");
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
        let check_ok_json: serde_json::Value =
            serde_json::from_str(check_ok_stdout.trim()).expect("valid check JSON");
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
        let check_fail_json: serde_json::Value =
            serde_json::from_str(check_fail_stdout.trim()).expect("valid failing check JSON");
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
        let doctor_json: serde_json::Value =
            serde_json::from_str(doctor_stdout.trim()).expect("valid doctor JSON");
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

        // JSON (serialized via sonic-rs, round-tripped via serde_json)
        let json = match format_dependency_graph(&snap, GraphFormat::Json).unwrap() {
            GraphOutput::Text(t) => t,
            other => panic!("expected Text, got {other:?}"),
        };
        let parsed_json: cordis_core::DependencyGraphSnapshot =
            serde_json::from_str(&json).expect("JSON output must deserialize to snapshot");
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
            serde_json::from_slice(&info_json.stdout)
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
}
