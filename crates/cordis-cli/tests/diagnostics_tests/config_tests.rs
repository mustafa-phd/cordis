use cordis_cli::{
    CliAction, ConfigFormat, ConfigOptions, EnvLoadOptions, REDACTED_VALUE, WorkerConfig,
    extract_referenced_env_vars, lookup_config_key, parse_args, redact_config_value,
};
use cordis_include::parse_yaml;
use cordis_spec::{ConfigValue, PathSegment};

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn cli_parses_config_subcommand_defaults_and_flags() {
    // 1. Default `cordis config`
    let default_action =
        parse_args(&args(&["config"]), WorkerConfig::default(), false).expect("parse config");
    assert_eq!(
        default_action,
        CliAction::Config(ConfigOptions {
            path: cordis_cli::DEFAULT_CONFIG_PATH.to_string(),
            env: EnvLoadOptions::default(),
            format: ConfigFormat::Yaml,
            key: None,
            diff: None,
            show_origin: false,
            show_secrets: false,
        })
    );

    // 2. Full flag set
    let full_action = parse_args(
        &args(&[
            "config",
            "./app.yml",
            "--mode",
            "staging",
            "--env-file",
            ".env.custom",
            "--no-env",
            "--format",
            "json",
            "--key",
            "server.port",
            "--diff",
            "production",
            "--show-origin",
            "--show-secrets",
        ]),
        WorkerConfig::default(),
        false,
    )
    .expect("parse config with all flags");

    assert_eq!(
        full_action,
        CliAction::Config(ConfigOptions {
            path: "./app.yml".to_string(),
            env: EnvLoadOptions {
                mode: Some("staging".to_string()),
                env_files: vec![".env.custom".to_string()],
                no_env: true,
            },
            format: ConfigFormat::Json,
            key: Some("server.port".to_string()),
            diff: Some("production".to_string()),
            show_origin: true,
            show_secrets: true,
        })
    );

    // 3. Postcard format
    let postcard_action = parse_args(
        &args(&["config", "--format", "postcard"]),
        WorkerConfig::default(),
        false,
    )
    .expect("parse config --format postcard");
    match postcard_action {
        CliAction::Config(opts) => assert_eq!(opts.format, ConfigFormat::Postcard),
        other => panic!("expected CliAction::Config, got {other:?}"),
    }

    // 4. Invalid format rejected
    let bad_format = parse_args(
        &args(&["config", "--format", "toml"]),
        WorkerConfig::default(),
        false,
    );
    assert!(bad_format.is_err(), "expected invalid --format to fail");

    // 5. Empty or missing --diff value rejected
    for bad_args in [
        vec!["config", "--diff", ""],
        vec!["config", "--diff", "   "],
        vec!["config", "--diff"],
    ] {
        let res = parse_args(&args(&bad_args), WorkerConfig::default(), false);
        assert!(res.is_err(), "expected {bad_args:?} to fail");
    }
}

#[test]
fn extract_env_vars_and_redact_sensitive_keys_and_templates() {
    assert_eq!(
        extract_referenced_env_vars(
            "https://${API_TOKEN}@${HOST:-localhost}:$${LITERAL}/${PORT:?req}"
        ),
        vec!["API_TOKEN", "HOST", "PORT"]
    );

    let before = parse_yaml(
        r#"
- id: server
  name: "@cordisjs/server"
  config:
    port: "${PORT:-8080}"
    api_token: "hardcoded-secret"
    dsn: "postgres://user:${DB_PASSWORD}@localhost/app"
    host: "127.0.0.1"
"#,
    )
    .value;

    let after = parse_yaml(
        r#"
- id: server
  name: "@cordisjs/server"
  config:
    port: "9090"
    api_token: "hardcoded-secret"
    dsn: "postgres://user:s3cr3t@localhost/app"
    host: "127.0.0.1"
"#,
    )
    .value;

    // Default redaction masks both sensitive YAML keys and strings interpolated from sensitive env vars.
    let redacted = redact_config_value(&after, Some(&before), false);
    let (token_val, _) = lookup_config_key(&redacted, "server.api_token").unwrap();
    assert_eq!(token_val, &ConfigValue::String(REDACTED_VALUE.to_string()));
    let (dsn_val, _) = lookup_config_key(&redacted, "server.dsn").unwrap();
    assert_eq!(dsn_val, &ConfigValue::String(REDACTED_VALUE.to_string()));
    let (port_val, _) = lookup_config_key(&redacted, "server.port").unwrap();
    assert_eq!(port_val, &ConfigValue::String("9090".to_string()));
    let (host_val, _) = lookup_config_key(&redacted, "server.host").unwrap();
    assert_eq!(host_val, &ConfigValue::String("127.0.0.1".to_string()));

    // With show_secrets = true, raw values are preserved.
    let unredacted = redact_config_value(&after, Some(&before), true);
    let (raw_token, _) = lookup_config_key(&unredacted, "server.api_token").unwrap();
    assert_eq!(
        raw_token,
        &ConfigValue::String("hardcoded-secret".to_string())
    );
    let (raw_dsn, _) = lookup_config_key(&unredacted, "server.dsn").unwrap();
    assert_eq!(
        raw_dsn,
        &ConfigValue::String("postgres://user:s3cr3t@localhost/app".to_string())
    );
}

#[test]
fn lookup_config_key_supports_index_spec_id_and_config_shorthand() {
    let val = parse_yaml(
        r#"
- id: server
  name: "@cordisjs/server"
  config:
    port: 8080
    nested:
      enabled: true
"#,
    )
    .value;

    // Numeric index + explicit config path
    let (v1, p1) = lookup_config_key(&val, "0.config.port").unwrap();
    assert_eq!(v1, &ConfigValue::Int(8080));
    assert_eq!(
        p1,
        vec![
            PathSegment::Index(0),
            PathSegment::Key("config".to_string()),
            PathSegment::Key("port".to_string()),
        ]
    );

    // Spec ID + shorthand into `config`
    let (v2, p2) = lookup_config_key(&val, "server.port").unwrap();
    assert_eq!(v2, &ConfigValue::Int(8080));
    assert_eq!(p2, p1);

    // Nested key through spec ID shorthand
    let (v3, _) = lookup_config_key(&val, "server.nested.enabled").unwrap();
    assert_eq!(v3, &ConfigValue::Bool(true));

    // Missing key returns error
    assert!(lookup_config_key(&val, "server.nonexistent").is_err());
    assert!(lookup_config_key(&val, "missing.port").is_err());
    assert!(lookup_config_key(&val, "server..port").is_err());
}

#[cfg(not(target_arch = "wasm32"))]
mod native_config_tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use cordis_cli::{
        ConfigDiffKind, ConfigDiffReport, ConfigFormat, ConfigOptions, ConfigOriginReport,
        ConfigOutput, EnvLoadOptions, REDACTED_VALUE, run_config_with_process_env,
    };
    use cordis_spec::{ConfigValue, decode_wire};
    use sonic_rs::{JsonContainerTrait, JsonValueTrait};

    fn temp_workspace(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-cli-config-test-{}-{}-{id}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp workspace");
        dir
    }

    #[test]
    fn config_merges_overlays_interpolates_env_tracks_origins_and_redacts_secrets() {
        let dir = temp_workspace("overlays-origins");
        let base_cfg = dir.join("cordis.yml");
        let local_cfg = dir.join("cordis.local.yml");
        let staging_cfg = dir.join("cordis.staging.yml");
        let env_base = dir.join(".env");
        let env_staging = dir.join(".env.staging");

        std::fs::write(
            &base_cfg,
            r#"
- id: server
  name: "@cordisjs/server"
  config:
    host: "127.0.0.1"
    port: "${PORT:-3000}"
    api_key: "${API_KEY}"
    mode_tag: "base"
"#,
        )
        .unwrap();

        std::fs::write(
            &local_cfg,
            r#"
- id: server
  name: "@cordisjs/server"
  config:
    host: "0.0.0.0"
"#,
        )
        .unwrap();

        std::fs::write(
            &staging_cfg,
            r#"
- id: server
  name: "@cordisjs/server"
  config:
    mode_tag: "staging-overlay"
"#,
        )
        .unwrap();

        std::fs::write(&env_base, "PORT=4000\nAPI_KEY=super-secret-base\n").unwrap();
        std::fs::write(&env_staging, "PORT=8443\n").unwrap();

        let process_env = BTreeMap::new();

        // 1. Default YAML output with --mode staging (secrets redacted)
        let yaml_opts = ConfigOptions {
            path: base_cfg.display().to_string(),
            env: EnvLoadOptions {
                mode: Some("staging".to_string()),
                env_files: Vec::new(),
                no_env: false,
            },
            format: ConfigFormat::Yaml,
            key: None,
            diff: None,
            show_origin: false,
            show_secrets: false,
        };
        let yaml_out = run_config_with_process_env(&yaml_opts, &process_env).unwrap();
        let ConfigOutput::Text(yaml_text) = yaml_out else {
            panic!("expected text YAML output");
        };
        assert!(yaml_text.contains("0.0.0.0"), "got:\n{yaml_text}");
        assert!(yaml_text.contains("8443"), "got:\n{yaml_text}");
        assert!(yaml_text.contains("staging-overlay"), "got:\n{yaml_text}");
        assert!(yaml_text.contains(REDACTED_VALUE), "got:\n{yaml_text}");
        assert!(
            !yaml_text.contains("super-secret-base"),
            "secret leaked in default YAML output:\n{yaml_text}"
        );

        // 2. --show-secrets reveals raw value
        let secret_opts = ConfigOptions {
            show_secrets: true,
            ..yaml_opts.clone()
        };
        let secret_out = run_config_with_process_env(&secret_opts, &process_env).unwrap();
        let ConfigOutput::Text(secret_text) = secret_out else {
            panic!("expected text YAML output");
        };
        assert!(
            secret_text.contains("super-secret-base"),
            "expected secret with --show-secrets:\n{secret_text}"
        );

        // 3. --format json outputs valid JSON
        let json_opts = ConfigOptions {
            format: ConfigFormat::Json,
            ..yaml_opts.clone()
        };
        let json_out = run_config_with_process_env(&json_opts, &process_env).unwrap();
        let ConfigOutput::Text(json_text) = json_out else {
            panic!("expected text JSON output");
        };
        let parsed_json: sonic_rs::Value =
            sonic_rs::from_str(&json_text).expect("valid sonic-rs JSON");
        assert_eq!(parsed_json[0]["config"]["host"], "0.0.0.0");
        assert_eq!(parsed_json[0]["config"]["port"], "8443");
        assert_eq!(parsed_json[0]["config"]["mode_tag"], "staging-overlay");
        assert_eq!(parsed_json[0]["config"]["api_key"], REDACTED_VALUE);

        // 4. --format postcard outputs binary bytes decodable via cordis_spec::decode_wire
        let postcard_opts = ConfigOptions {
            format: ConfigFormat::Postcard,
            ..yaml_opts.clone()
        };
        let postcard_out = run_config_with_process_env(&postcard_opts, &process_env).unwrap();
        let ConfigOutput::Binary(bytes) = postcard_out else {
            panic!("expected binary postcard output");
        };
        let decoded: ConfigValue = decode_wire(&bytes).expect("decode postcard ConfigValue");
        let (decoded_tag, _) = cordis_cli::lookup_config_key(&decoded, "server.mode_tag").unwrap();
        assert_eq!(
            decoded_tag,
            &ConfigValue::String("staging-overlay".to_string())
        );

        // 5. --show-origin --key server.port reports winning overlay file and .env.staging provenance
        let origin_opts = ConfigOptions {
            format: ConfigFormat::Json,
            key: Some("server.port".to_string()),
            show_origin: true,
            ..yaml_opts.clone()
        };
        let origin_out = run_config_with_process_env(&origin_opts, &process_env).unwrap();
        let ConfigOutput::Text(origin_json_text) = origin_out else {
            panic!("expected JSON origin output");
        };
        let origin_json: sonic_rs::Value =
            sonic_rs::from_str(&origin_json_text).expect("valid origin JSON");
        let entries = origin_json["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["value"], "8443");
        assert!(
            entries[0]["origin"]
                .as_str()
                .unwrap()
                .ends_with("cordis.yml")
        );
        assert_eq!(entries[0]["env_sources"][0]["var"], "PORT");
        assert!(
            entries[0]["env_sources"][0]["source"]
                .as_str()
                .unwrap()
                .contains(".env.staging")
        );

        // 6. --show-origin --key server.mode_tag reports cordis.staging.yml as winning layer
        let tag_origin_opts = ConfigOptions {
            format: ConfigFormat::Postcard,
            key: Some("server.mode_tag".to_string()),
            show_origin: true,
            ..yaml_opts.clone()
        };
        let tag_origin_out = run_config_with_process_env(&tag_origin_opts, &process_env).unwrap();
        let ConfigOutput::Binary(origin_bytes) = tag_origin_out else {
            panic!("expected postcard origin bytes");
        };
        let origin_report: ConfigOriginReport =
            decode_wire(&origin_bytes).expect("decode ConfigOriginReport");
        assert_eq!(origin_report.entries.len(), 1);
        assert!(
            origin_report.entries[0]
                .origin
                .ends_with("cordis.staging.yml")
        );

        // 7. --show-origin in YAML format includes `# origin:` annotations
        let yaml_origin_opts = ConfigOptions {
            format: ConfigFormat::Yaml,
            key: Some("server.host".to_string()),
            show_origin: true,
            ..yaml_opts.clone()
        };
        let yaml_origin_out = run_config_with_process_env(&yaml_origin_opts, &process_env).unwrap();
        let ConfigOutput::Text(yaml_origin_text) = yaml_origin_out else {
            panic!("expected YAML origin text");
        };
        assert!(
            yaml_origin_text.contains("# origin:") && yaml_origin_text.contains("cordis.local.yml"),
            "got:\n{yaml_origin_text}"
        );

        // 8. --no-env skips .env files and falls back to default PORT (and fails on missing API_KEY)
        let no_env_opts = ConfigOptions {
            env: EnvLoadOptions {
                mode: Some("staging".to_string()),
                env_files: Vec::new(),
                no_env: true,
            },
            ..yaml_opts.clone()
        };
        let no_env_err = run_config_with_process_env(&no_env_opts, &process_env)
            .expect_err("missing API_KEY with --no-env should fail");
        assert!(
            no_env_err.contains("API_KEY") && !no_env_err.contains("super-secret-base"),
            "unexpected error: {no_env_err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn binary_cordis_config_handles_formats_keys_and_errors() {
        let dir = temp_workspace("binary-cli");
        let cfg = dir.join("cordis.yml");
        std::fs::write(
            &cfg,
            r#"
- id: app
  name: "@cordisjs/server"
  config:
    port: 7070
    secret_key: "top-secret-token"
"#,
        )
        .unwrap();

        let bin = env!("CARGO_BIN_EXE_cordis");

        // 1. Default YAML output exits 0 and redacts secret_key
        let ok_out = Command::new(bin)
            .args(["config", cfg.to_str().unwrap()])
            .output()
            .expect("run cordis config");
        assert!(
            ok_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&ok_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&ok_out.stdout);
        assert!(stdout.contains("7070"));
        assert!(stdout.contains(REDACTED_VALUE));
        assert!(!stdout.contains("top-secret-token"));

        // 2. `--key app.port --format json` returns `7070`
        let key_out = Command::new(bin)
            .args([
                "config",
                cfg.to_str().unwrap(),
                "--key",
                "app.port",
                "--format",
                "json",
            ])
            .output()
            .expect("run cordis config --key");
        assert!(key_out.status.success());
        assert_eq!(String::from_utf8_lossy(&key_out.stdout).trim(), "7070");

        // 3. Missing key exits non-zero
        let missing_key = Command::new(bin)
            .args([
                "config",
                cfg.to_str().unwrap(),
                "--key",
                "app.does_not_exist",
            ])
            .output()
            .expect("run cordis config missing key");
        assert!(!missing_key.status.success());

        // 4. Missing file exits non-zero
        let missing_file = Command::new(bin)
            .args(["config", dir.join("missing.yml").to_str().unwrap()])
            .output()
            .expect("run cordis config missing file");
        assert!(!missing_file.status.success());

        // 5. Invalid mode exits non-zero
        let bad_mode = Command::new(bin)
            .args(["config", cfg.to_str().unwrap(), "--mode", "../escape"])
            .output()
            .expect("run cordis config invalid mode");
        assert!(!bad_mode.status.success());

        // 6. Empty --diff exits non-zero
        let empty_diff = Command::new(bin)
            .args(["config", cfg.to_str().unwrap(), "--diff", ""])
            .output()
            .expect("run cordis config empty diff");
        assert!(!empty_diff.status.success());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_diff_compares_modes_across_env_cascades_secrets_keys_origins_and_formats() {
        let dir = temp_workspace("diff-modes");
        let base_cfg = dir.join("cordis.yml");
        let staging_cfg = dir.join("cordis.staging.yml");
        let prod_cfg = dir.join("cordis.production.yml");
        let env_base = dir.join(".env");
        let env_staging = dir.join(".env.staging");
        let env_prod = dir.join(".env.production");

        std::fs::write(
            &base_cfg,
            r#"
- id: server
  name: "@cordisjs/server"
  config:
    host: "127.0.0.1"
    port: "${PORT:-3000}"
    api_key: "${API_KEY}"
    dsn: "postgres://user:${DB_PASSWORD}@localhost/app"
    mode_tag: "base"
"#,
        )
        .unwrap();

        std::fs::write(
            &staging_cfg,
            r#"
- id: server
  name: "@cordisjs/server"
  config:
    mode_tag: "staging-overlay"
    debug_panel: true
"#,
        )
        .unwrap();

        std::fs::write(
            &prod_cfg,
            r#"
- id: server
  name: "@cordisjs/server"
  config:
    mode_tag: "production-overlay"
    tls_enabled: true
    prod_token: "prod-only-secret"
"#,
        )
        .unwrap();

        std::fs::write(
            &env_base,
            "PORT=4000\nAPI_KEY=base-secret\nDB_PASSWORD=base-db-pass\n",
        )
        .unwrap();
        std::fs::write(
            &env_staging,
            "PORT=8443\nAPI_KEY=staging-secret\nDB_PASSWORD=staging-db-pass\n",
        )
        .unwrap();
        std::fs::write(
            &env_prod,
            "PORT=443\nAPI_KEY=prod-secret\nDB_PASSWORD=prod-db-pass\n",
        )
        .unwrap();

        let process_env = BTreeMap::new();

        let base_diff_opts = ConfigOptions {
            path: base_cfg.display().to_string(),
            env: EnvLoadOptions {
                mode: Some("staging".to_string()),
                env_files: Vec::new(),
                no_env: false,
            },
            format: ConfigFormat::Json,
            key: None,
            diff: Some("production".to_string()),
            show_origin: false,
            show_secrets: false,
        };

        // 1. Default JSON diff: secrets are redacted BEFORE equality so api_key & dsn do NOT appear
        //    as changed, and added prod_token is redacted as [REDACTED].
        let json_out = run_config_with_process_env(&base_diff_opts, &process_env).unwrap();
        let ConfigOutput::Text(json_text) = json_out else {
            panic!("expected JSON diff text");
        };
        assert!(
            !json_text.contains("staging-secret")
                && !json_text.contains("prod-secret")
                && !json_text.contains("staging-db-pass")
                && !json_text.contains("prod-db-pass")
                && !json_text.contains("prod-only-secret"),
            "secret leaked in default JSON diff:\n{json_text}"
        );
        let parsed: sonic_rs::Value = sonic_rs::from_str(&json_text).expect("valid diff JSON");
        assert_eq!(parsed["base_mode"], "staging");
        assert_eq!(parsed["target_mode"], "production");
        let entries = parsed["entries"].as_array().unwrap();
        // Expected entries: port (changed), mode_tag (changed), debug_panel (removed),
        // tls_enabled (added), prod_token (added as [REDACTED]).
        assert_eq!(entries.len(), 5, "entries:\n{json_text}");
        assert_eq!(entries[0]["path"], "[0].config.port");
        assert_eq!(entries[0]["kind"], "changed");
        assert_eq!(entries[0]["base_value"], "8443");
        assert_eq!(entries[0]["target_value"], "443");
        assert_eq!(entries[1]["path"], "[0].config.mode_tag");
        assert_eq!(entries[1]["kind"], "changed");
        assert_eq!(entries[1]["base_value"], "staging-overlay");
        assert_eq!(entries[1]["target_value"], "production-overlay");
        assert_eq!(entries[2]["path"], "[0].config.debug_panel");
        assert_eq!(entries[2]["kind"], "removed");
        assert_eq!(entries[2]["base_value"], true);
        assert!(entries[2]["target_value"].is_null());
        assert_eq!(entries[3]["path"], "[0].config.tls_enabled");
        assert_eq!(entries[3]["kind"], "added");
        assert!(entries[3]["base_value"].is_null());
        assert_eq!(entries[3]["target_value"], true);
        assert_eq!(entries[4]["path"], "[0].config.prod_token");
        assert_eq!(entries[4]["kind"], "added");
        assert_eq!(entries[4]["target_value"], REDACTED_VALUE);

        // 2. --show-secrets reveals secret differences in both api_key, dsn, and prod_token
        let secret_diff_opts = ConfigOptions {
            show_secrets: true,
            ..base_diff_opts.clone()
        };
        let secret_out = run_config_with_process_env(&secret_diff_opts, &process_env).unwrap();
        let ConfigOutput::Text(secret_json) = secret_out else {
            panic!("expected JSON diff text");
        };
        assert!(secret_json.contains("staging-secret"));
        assert!(secret_json.contains("prod-secret"));
        assert!(secret_json.contains("staging-db-pass"));
        assert!(secret_json.contains("prod-db-pass"));
        assert!(secret_json.contains("prod-only-secret"));
        let secret_parsed: sonic_rs::Value =
            sonic_rs::from_str(&secret_json).expect("valid secret diff JSON");
        assert_eq!(secret_parsed["entries"].as_array().unwrap().len(), 7);

        // 3. YAML output format with --show-origin includes diff markers and origins
        let yaml_origin_opts = ConfigOptions {
            format: ConfigFormat::Yaml,
            show_origin: true,
            ..base_diff_opts.clone()
        };
        let yaml_out = run_config_with_process_env(&yaml_origin_opts, &process_env).unwrap();
        let ConfigOutput::Text(yaml_text) = yaml_out else {
            panic!("expected YAML diff text");
        };
        assert!(
            yaml_text.contains("# diff: staging -> production"),
            "got:\n{yaml_text}"
        );
        assert!(
            yaml_text.contains("- [0].config.port:") && yaml_text.contains(".env.staging"),
            "got:\n{yaml_text}"
        );
        assert!(
            yaml_text.contains("+ [0].config.port:") && yaml_text.contains(".env.production"),
            "got:\n{yaml_text}"
        );
        assert!(
            yaml_text.contains("cordis.staging.yml") && yaml_text.contains("cordis.production.yml"),
            "got:\n{yaml_text}"
        );
        assert!(!yaml_text.contains("prod-only-secret"));

        // 4. Postcard output format with --show-origin decodes cleanly into ConfigDiffReport
        let postcard_opts = ConfigOptions {
            format: ConfigFormat::Postcard,
            show_origin: true,
            ..base_diff_opts.clone()
        };
        let postcard_out = run_config_with_process_env(&postcard_opts, &process_env).unwrap();
        let ConfigOutput::Binary(bytes) = postcard_out else {
            panic!("expected binary postcard diff");
        };
        let report: ConfigDiffReport =
            decode_wire(&bytes).expect("decode postcard ConfigDiffReport");
        assert_eq!(report.base_mode, "staging");
        assert_eq!(report.target_mode, "production");
        assert_eq!(report.entries.len(), 5);
        assert_eq!(report.entries[0].kind, ConfigDiffKind::Changed);
        assert_eq!(
            report.entries[0].base_value,
            Some(ConfigValue::String("8443".to_string()))
        );
        assert_eq!(
            report.entries[0].target_value,
            Some(ConfigValue::String("443".to_string()))
        );
        let base_port_origin = report.entries[0]
            .base_origin
            .as_ref()
            .expect("base_origin present");
        assert!(base_port_origin.origin.ends_with("cordis.yml"));
        assert_eq!(base_port_origin.env_sources[0].var, "PORT");
        assert!(
            base_port_origin.env_sources[0]
                .source
                .contains(".env.staging")
        );
        let target_port_origin = report.entries[0]
            .target_origin
            .as_ref()
            .expect("target_origin present");
        assert!(target_port_origin.origin.ends_with("cordis.yml"));
        assert_eq!(target_port_origin.env_sources[0].var, "PORT");
        assert!(
            target_port_origin.env_sources[0]
                .source
                .contains(".env.production")
        );
        let tag_target_origin = report.entries[1]
            .target_origin
            .as_ref()
            .expect("tag target_origin present");
        assert!(tag_target_origin.origin.ends_with("cordis.production.yml"));

        // 5. --key present only in base mode -> reported as Removed instead of failing
        let removed_key_opts = ConfigOptions {
            format: ConfigFormat::Postcard,
            key: Some("server.debug_panel".to_string()),
            show_origin: true,
            ..base_diff_opts.clone()
        };
        let ConfigOutput::Binary(removed_bytes) =
            run_config_with_process_env(&removed_key_opts, &process_env).unwrap()
        else {
            panic!("expected postcard");
        };
        let removed_report: ConfigDiffReport = decode_wire(&removed_bytes).unwrap();
        assert_eq!(removed_report.entries.len(), 1);
        assert_eq!(removed_report.entries[0].kind, ConfigDiffKind::Removed);
        assert_eq!(
            removed_report.entries[0].base_value,
            Some(ConfigValue::Bool(true))
        );
        assert_eq!(removed_report.entries[0].target_value, None);
        assert!(
            removed_report.entries[0]
                .base_origin
                .as_ref()
                .unwrap()
                .origin
                .ends_with("cordis.staging.yml")
        );
        assert!(removed_report.entries[0].target_origin.is_none());

        // 6. --key present only in target mode -> reported as Added instead of failing
        let added_key_opts = ConfigOptions {
            format: ConfigFormat::Postcard,
            key: Some("server.tls_enabled".to_string()),
            show_origin: true,
            ..base_diff_opts.clone()
        };
        let ConfigOutput::Binary(added_bytes) =
            run_config_with_process_env(&added_key_opts, &process_env).unwrap()
        else {
            panic!("expected postcard");
        };
        let added_report: ConfigDiffReport = decode_wire(&added_bytes).unwrap();
        assert_eq!(added_report.entries.len(), 1);
        assert_eq!(added_report.entries[0].kind, ConfigDiffKind::Added);
        assert_eq!(added_report.entries[0].base_value, None);
        assert_eq!(
            added_report.entries[0].target_value,
            Some(ConfigValue::Bool(true))
        );
        assert!(added_report.entries[0].base_origin.is_none());
        assert!(
            added_report.entries[0]
                .target_origin
                .as_ref()
                .unwrap()
                .origin
                .ends_with("cordis.production.yml")
        );

        // 7. --key missing in both modes -> error
        let missing_key_opts = ConfigOptions {
            key: Some("server.nonexistent".to_string()),
            ..base_diff_opts.clone()
        };
        assert!(run_config_with_process_env(&missing_key_opts, &process_env).is_err());

        // 8. Identical resolved configs -> empty diff list (JSON + YAML)
        let identical_json_opts = ConfigOptions {
            diff: Some("staging".to_string()),
            ..base_diff_opts.clone()
        };
        let ConfigOutput::Text(identical_json) =
            run_config_with_process_env(&identical_json_opts, &process_env).unwrap()
        else {
            panic!("expected JSON text");
        };
        let identical_parsed: sonic_rs::Value = sonic_rs::from_str(&identical_json).unwrap();
        assert!(identical_parsed["entries"].as_array().unwrap().is_empty());

        let identical_yaml_opts = ConfigOptions {
            format: ConfigFormat::Yaml,
            ..identical_json_opts
        };
        let ConfigOutput::Text(identical_yaml) =
            run_config_with_process_env(&identical_yaml_opts, &process_env).unwrap()
        else {
            panic!("expected YAML text");
        };
        assert!(identical_yaml.contains("# no differences"));

        // 9. Empty diff mode passed programmatically -> error
        let empty_diff_opts = ConfigOptions {
            diff: Some("   ".to_string()),
            ..base_diff_opts.clone()
        };
        assert!(run_config_with_process_env(&empty_diff_opts, &process_env).is_err());

        // 10. Binary CLI end-to-end invocation with --mode and --diff
        let bin = env!("CARGO_BIN_EXE_cordis");
        let cli_out = Command::new(bin)
            .args([
                "config",
                base_cfg.to_str().unwrap(),
                "--mode",
                "staging",
                "--diff",
                "production",
                "--format",
                "json",
            ])
            .output()
            .expect("run cordis config --diff");
        assert!(
            cli_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&cli_out.stderr)
        );
        let cli_json: sonic_rs::Value =
            sonic_rs::from_slice(&cli_out.stdout).expect("valid CLI diff JSON");
        assert_eq!(cli_json["base_mode"], "staging");
        assert_eq!(cli_json["target_mode"], "production");
        assert_eq!(cli_json["entries"].as_array().unwrap().len(), 5);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
