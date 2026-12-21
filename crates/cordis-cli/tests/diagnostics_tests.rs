use std::collections::BTreeMap;

use cordis_cli::{
    CORDIS_VERSION, CheckDiagnosticKind, CheckOptions, CheckStatus, CliAction, DoctorOptions,
    EnvLoadOptions, InfoOptions, WASM_MAGIC_HEADER, WASM_POLICY_STATUS, WorkerConfig,
    check_yaml_content, collect_info, format_check_report, format_doctor_report, format_info,
    parse_args, render_completions, validate_wasm_plugin_path,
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
        })
    );

    assert_eq!(
        parse_args(&args(&["check"]), WorkerConfig::default(), false).unwrap(),
        CliAction::Check(CheckOptions {
            path: "./cordis.yml".to_string(),
            extra_plugins: Vec::new(),
            env: EnvLoadOptions::default(),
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

    #[test]
    fn doctor_passes_for_valid_config_and_valid_wasm_header() {
        let dir = create_temp_workspace("doctor-pass");
        let plugin_path = dir.join("echo.wasm");
        let mut wasm_bytes = WASM_MAGIC_HEADER.to_vec();
        wasm_bytes.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]); // version 1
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
            "wasm_plugins:\n  - ./corrupt.wasm\n  - ./missing.wasm\n",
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
        std::fs::write(&wasm_file, [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]).unwrap();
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

        // 1. `cordis check --mode staging` succeeds using the `.env` cascade without shell exports.
        let check_out = Command::new(bin)
            .args(["check", cfg.to_str().unwrap(), "--mode", "staging"])
            .env("SHELL_OVERRIDE", "from-shell")
            .output()
            .unwrap();
        assert!(
            check_out.status.success(),
            "check failed: {}",
            String::from_utf8_lossy(&check_out.stderr)
        );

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
    fn populate_guard_applies_and_restores_in_process_env() {
        let dir = create_temp_workspace("in-process-env");
        let cfg = dir.join("cordis.yml");
        std::fs::write(&cfg, "[]\n").unwrap();
        let key = "CORDIS_CLI_IN_PROCESS_TEST_VAR";
        std::fs::write(dir.join(".env"), format!("{key}=loaded-from-dotenv\n")).unwrap();

        assert!(std::env::var(key).is_err());
        let env_res =
            cordis_cli::load_cli_env_for_config(cfg.to_str().unwrap(), &EnvLoadOptions::default())
                .unwrap();
        {
            let _guard = cordis_env::PopulateGuard::apply(&env_res.loaded);
            assert_eq!(std::env::var(key).as_deref(), Ok("loaded-from-dotenv"));
        }
        assert!(std::env::var(key).is_err());

        let _ = std::fs::remove_dir_all(&dir);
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
