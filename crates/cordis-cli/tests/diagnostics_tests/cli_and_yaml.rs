use std::collections::BTreeMap;

use cordis_cli::{
    CORDIS_VERSION, CheckDiagnosticKind, CheckOptions, CheckStatus, CliAction, DoctorOptions,
    EnvLoadOptions, InfoOptions, WASM_POLICY_STATUS, WorkerConfig, check_yaml_content,
    collect_info, format_check_report, format_info, parse_args, render_completions,
    validate_wasm_plugin_path,
};
use cordis_cli::{CliError, Shell};

pub(crate) fn args(slice: &[&str]) -> Vec<String> {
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
            allow_unsigned_ledger: false,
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

    assert_eq!(
        parse_args(
            &args(&["completions", "powershell"]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Completions(Shell::PowerShell)
    );
    assert_eq!(
        parse_args(
            &args(&["completions", "pwsh"]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Completions(Shell::PowerShell)
    );

    let err = parse_args(
        &args(&["completions", "tcsh"]),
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

    // Off level formatting (scalar and per-target)
    let off_report = collect_info(&InfoOptions {
        config_path: "./cordis.yml".to_string(),
        log_level: Some("off".to_string()),
        env: EnvLoadOptions::default(),
        json: false,
        graph: None,
    });
    assert_eq!(off_report.log_level, "off");

    let mixed_off = collect_info(&InfoOptions {
        config_path: "./cordis.yml".to_string(),
        log_level: Some("info,noisy=off".to_string()),
        env: EnvLoadOptions::default(),
        json: false,
        graph: None,
    });
    assert_eq!(mixed_off.log_level, "info,noisy=off");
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
    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
        let script = render_completions(shell);
        assert!(!script.is_empty());
        for expected in ["run", "info", "check", "doctor", "completions", "help"] {
            assert!(
                script.contains(expected),
                "expected {shell} completion script to contain command `{expected}`"
            );
        }
        let expected_flags: &[&str] = match shell {
            Shell::Bash | Shell::Zsh | Shell::PowerShell => &[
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
            allow_unsigned_ledger: false,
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
