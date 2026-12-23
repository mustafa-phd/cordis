#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_cli::cli::{ConfigFormat, ConfigOptions};
use cordis_cli::config::EnvLoadOptions;
use cordis_cli::diagnostics::{
    CheckStatus, ConfigOutput, REDACTED_VALUE, export_config_json_schema,
    run_config_with_process_env, run_doctor_with_env,
};
use cordis_spec::ConfigValue;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-cli-diag-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn base_config_opts(cfg_path: &std::path::Path) -> ConfigOptions {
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
fn config_resolves_mode_overlays_and_env_interpolation_with_redaction() {
    let dir = TempDir::new("overlays-env");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(
        &cfg_path,
        "host: 127.0.0.1\nport: 3000\napi_token: ${API_TOKEN}\nmode_label: ${APP_LABEL}\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("cordis.production.yml"),
        "host: 0.0.0.0\nport: 8080\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("cordis.production.local.yml"),
        "port: 9090\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join(".env"),
        "API_TOKEN=super-secret-value\nAPP_LABEL=from-base-env\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join(".env.production"),
        "APP_LABEL=from-prod-env\n",
    )
    .unwrap();

    let mut opts = base_config_opts(&cfg_path);
    opts.env.mode = Some("production".into());
    let penv = BTreeMap::new();

    // Redacted by default.
    let ConfigOutput::Text(json_text) =
        run_config_with_process_env(&opts, &penv).expect("resolve config")
    else {
        panic!("expected text output");
    };
    let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid json");
    assert_eq!(parsed["host"], "0.0.0.0");
    assert_eq!(parsed["port"], 9090);
    assert_eq!(parsed["mode_label"], "from-prod-env");
    assert_eq!(parsed["api_token"], REDACTED_VALUE);

    // Revealed when --reveal is set.
    opts.reveal = true;
    let ConfigOutput::Text(revealed_text) =
        run_config_with_process_env(&opts, &penv).expect("resolve revealed config")
    else {
        panic!("expected text output");
    };
    let revealed: serde_json::Value = serde_json::from_str(&revealed_text).expect("valid json");
    assert_eq!(revealed["api_token"], "super-secret-value");
}

#[test]
fn config_fails_on_invalid_yaml_overlay_and_missing_env_interpolation() {
    let penv = BTreeMap::new();

    // 1. Invalid base YAML.
    let dir1 = TempDir::new("bad-base");
    let cfg1 = dir1.path().join("cordis.yml");
    std::fs::write(&cfg1, "host: [unterminated\n").unwrap();
    let err1 = run_config_with_process_env(&base_config_opts(&cfg1), &penv)
        .expect_err("invalid base yaml must fail");
    assert!(
        err1.contains("cordis.yml"),
        "expected filename in error: {err1}"
    );

    // 2. Invalid overlay YAML.
    let dir2 = TempDir::new("bad-overlay");
    let cfg2 = dir2.path().join("cordis.yml");
    std::fs::write(&cfg2, "host: 127.0.0.1\n").unwrap();
    std::fs::write(dir2.path().join("cordis.production.yml"), "port: [broken\n").unwrap();
    let mut opts2 = base_config_opts(&cfg2);
    opts2.env.mode = Some("production".into());
    let err2 =
        run_config_with_process_env(&opts2, &penv).expect_err("invalid overlay yaml must fail");
    assert!(
        err2.contains("cordis.production.yml"),
        "expected overlay filename in error: {err2}"
    );

    // 3. Missing required env interpolation.
    let dir3 = TempDir::new("missing-env");
    let cfg3 = dir3.path().join("cordis.yml");
    std::fs::write(&cfg3, "secret: ${MISSING_REQUIRED_VAR:?must be provided}\n").unwrap();
    let err3 = run_config_with_process_env(&base_config_opts(&cfg3), &penv)
        .expect_err("missing required env must fail");
    assert!(
        err3.contains("must be provided"),
        "expected interpolation message in error: {err3}"
    );
}

#[test]
fn config_origins_tracks_base_overlay_and_env_with_redaction() {
    let dir = TempDir::new("origins");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(
        &cfg_path,
        "base_only: hello\noverridden: base-val\ndb_password: ${DB_PASS}\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("cordis.production.yml"),
        "overridden: prod-val\n",
    )
    .unwrap();
    std::fs::write(dir.path().join(".env"), "# comment\nDB_PASS=top-secret\n").unwrap();

    let mut opts = base_config_opts(&cfg_path);
    opts.env.mode = Some("production".into());
    opts.origins = true;
    let penv = BTreeMap::new();

    let ConfigOutput::Text(json_text) =
        run_config_with_process_env(&opts, &penv).expect("origins output")
    else {
        panic!("expected text");
    };
    let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid json");
    assert_eq!(parsed["base_only"]["value"], "hello");
    assert_eq!(parsed["base_only"]["origin"], "base");

    assert_eq!(parsed["overridden"]["value"], "prod-val");
    assert!(
        parsed["overridden"]["origin"]
            .as_str()
            .unwrap()
            .ends_with("cordis.production.yml"),
        "unexpected origin: {:?}",
        parsed["overridden"]["origin"]
    );

    assert_eq!(parsed["db_password"]["value"], REDACTED_VALUE);
    let env_origin = parsed["db_password"]["origin"].as_str().unwrap();
    assert!(
        env_origin.contains(".env:2"),
        "expected .env:2 origin, got: {env_origin}"
    );

    // Reveal shows real secret while preserving origin.
    opts.reveal = true;
    let ConfigOutput::Text(rev_text) =
        run_config_with_process_env(&opts, &penv).expect("origins revealed")
    else {
        panic!("expected text");
    };
    let rev: serde_json::Value = serde_json::from_str(&rev_text).expect("valid json");
    assert_eq!(rev["db_password"]["value"], "top-secret");
}

#[test]
fn config_diff_compares_modes_across_formats_and_redacts_secrets() {
    let dir = TempDir::new("diff");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "port: 3000\napi_secret: ${API_SECRET}\n").unwrap();
    std::fs::write(
        dir.path().join("cordis.development.yml"),
        "dev_only: true\nport: 3001\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("cordis.production.yml"),
        "prod_only: true\nport: 8080\n",
    )
    .unwrap();
    std::fs::write(dir.path().join(".env.development"), "API_SECRET=dev-sec\n").unwrap();
    std::fs::write(dir.path().join(".env.production"), "API_SECRET=prod-sec\n").unwrap();

    let penv = BTreeMap::new();
    let mut opts = base_config_opts(&cfg_path);
    opts.env.mode = Some("development".into());
    opts.diff = Some("production".into());

    // JSON redacted: api_secret is [REDACTED] in both modes so it doesn't leak.
    let ConfigOutput::Text(json_text) =
        run_config_with_process_env(&opts, &penv).expect("diff json")
    else {
        panic!("expected text");
    };
    let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid json");
    assert_eq!(parsed["from_mode"], "development");
    assert_eq!(parsed["to_mode"], "production");
    assert_eq!(parsed["added"]["prod_only"], true);
    assert_eq!(parsed["removed"]["dev_only"], true);
    assert_eq!(parsed["changed"]["port"]["from"], 3001);
    assert_eq!(parsed["changed"]["port"]["to"], 8080);
    assert!(parsed["changed"].get("api_secret").is_none());

    // Revealed JSON includes the secret diff.
    opts.reveal = true;
    let ConfigOutput::Text(rev_json) =
        run_config_with_process_env(&opts, &penv).expect("diff json revealed")
    else {
        panic!("expected text");
    };
    let rev: serde_json::Value = serde_json::from_str(&rev_json).expect("valid json");
    assert_eq!(rev["changed"]["api_secret"]["from"], "dev-sec");
    assert_eq!(rev["changed"]["api_secret"]["to"], "prod-sec");

    // YAML format.
    opts.format = ConfigFormat::Yaml;
    let ConfigOutput::Text(yaml_text) =
        run_config_with_process_env(&opts, &penv).expect("diff yaml")
    else {
        panic!("expected yaml text");
    };
    assert!(yaml_text.contains("from_mode: development"));
    assert!(yaml_text.contains("to_mode: production"));

    // Postcard binary format.
    opts.format = ConfigFormat::Postcard;
    let ConfigOutput::Binary(bytes) =
        run_config_with_process_env(&opts, &penv).expect("diff postcard")
    else {
        panic!("expected postcard binary");
    };
    let decoded: ConfigValue = postcard::from_bytes(&bytes).expect("decode postcard ConfigValue");
    let ConfigValue::Object(entries) = decoded else {
        panic!("expected ConfigValue::Object");
    };
    assert!(
        entries
            .iter()
            .any(|(k, v)| k == "from_mode" && v.as_str() == Some("development"))
    );
    assert!(
        entries
            .iter()
            .any(|(k, v)| k == "to_mode" && v.as_str() == Some("production"))
    );
}

#[test]
fn doctor_fails_on_broken_yaml_overlay_and_missing_env_interpolation() {
    let penv = BTreeMap::new();
    let env_opts = EnvLoadOptions::default();

    // 1. Broken base YAML.
    let dir1 = TempDir::new("doc-bad-base");
    let cfg1 = dir1.path().join("cordis.yml");
    std::fs::write(&cfg1, "plugins: [broken\n").unwrap();
    let rep1 = run_doctor_with_env(&cfg1, &env_opts, &penv, &[], &[], true, dir1.path());
    assert!(rep1.has_failures());
    assert!(
        rep1.checks
            .iter()
            .any(|c| c.name == "config" && c.status == CheckStatus::Fail),
        "expected failing config check: {:?}",
        rep1.checks
    );

    // 2. Broken overlay YAML.
    let dir2 = TempDir::new("doc-bad-overlay");
    let cfg2 = dir2.path().join("cordis.yml");
    std::fs::write(&cfg2, "host: 127.0.0.1\n").unwrap();
    std::fs::write(
        dir2.path().join("cordis.production.yml"),
        "port: [unclosed\n",
    )
    .unwrap();
    let prod_env = EnvLoadOptions {
        mode: Some("production".into()),
        ..Default::default()
    };
    let rep2 = run_doctor_with_env(&cfg2, &prod_env, &penv, &[], &[], true, dir2.path());
    assert!(rep2.has_failures());
    assert!(
        rep2.checks
            .iter()
            .any(|c| c.name == "config" && c.status == CheckStatus::Fail)
    );

    // 3. Missing required env interpolation.
    let dir3 = TempDir::new("doc-missing-env");
    let cfg3 = dir3.path().join("cordis.yml");
    std::fs::write(&cfg3, "token: ${MISSING_TOKEN:?token required}\n").unwrap();
    let rep3 = run_doctor_with_env(&cfg3, &env_opts, &penv, &[], &[], true, dir3.path());
    assert!(rep3.has_failures());
    assert!(rep3.checks.iter().any(|c| {
        c.name == "config" && c.status == CheckStatus::Fail && c.message.contains("token required")
    }));

    // 4. Valid config passes config check.
    let dir4 = TempDir::new("doc-ok");
    let cfg4 = dir4.path().join("cordis.yml");
    std::fs::write(&cfg4, "host: ${APP_HOST:-127.0.0.1}\n").unwrap();
    let rep4 = run_doctor_with_env(&cfg4, &env_opts, &penv, &[], &[], true, dir4.path());
    assert!(
        rep4.checks
            .iter()
            .any(|c| c.name == "config" && c.status == CheckStatus::Pass)
    );
}

#[test]
fn export_config_json_schema_emits_complete_draft_2020_12_schemas() {
    let cases: &[(Option<&str>, &[&str])] = &[
        (None, &["plugins", "wasm_plugins", "builds"]),
        (Some("@cordisjs/server"), &["host", "port", "body_limit"]),
        (
            Some("@cordisjs/http"),
            &["timeout", "allow_loopback", "max_redirects"],
        ),
        (
            Some("@cordisjs/env"),
            &["mode", "env_dir", "env_file_path", "env_prefix"],
        ),
        (
            Some("@cordisjs/template"),
            &["max_fuel", "max_depth", "max_loop_iterations"],
        ),
    ];

    for &(svc, expected_props) in cases {
        let raw = export_config_json_schema(svc).expect("export schema");
        let val: serde_json::Value = serde_json::from_str(&raw).expect("valid schema json");
        assert_eq!(
            val["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_eq!(val["type"], "object");
        let props = val["properties"]
            .as_object()
            .expect("schema must define properties");
        for prop in expected_props {
            assert!(
                props.contains_key(*prop),
                "schema {:?} missing expected property `{prop}`",
                svc
            );
        }
    }

    assert!(export_config_json_schema(Some("@cordisjs/nonexistent")).is_err());
}

fn run_diff_json(opts: &ConfigOptions, penv: &BTreeMap<String, String>) -> serde_json::Value {
    let ConfigOutput::Text(json_text) =
        run_config_with_process_env(opts, penv).expect("diff json output")
    else {
        panic!("expected json text output");
    };
    serde_json::from_str(&json_text).expect("valid diff json")
}

#[test]
fn config_diff_shifted_root_plugin_arrays_use_semantic_spec_id_paths() {
    let dir = TempDir::new("diff-shifted-root");
    let cfg_path = dir.path().join("cordis.yml");
    // Base is an empty root array; staging and production define plugins in different orders
    // with staging prepending a debug plugin before `server` and `cache`.
    std::fs::write(&cfg_path, "[]\n").unwrap();
    std::fs::write(
        dir.path().join("cordis.staging.yml"),
        r#"- id: debug
  name: ./debug.wasm
  config:
    verbose: true
- id: server
  name: "@cordisjs/server"
  config:
    host: 0.0.0.0
    port: 3000
    api_secret: ${API_SECRET}
- id: cache
  name: ./cache.wasm
  config:
    ttl: 60
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("cordis.production.yml"),
        r#"- id: cache
  name: ./cache.wasm
  config:
    ttl: 60
- id: server
  name: "@cordisjs/server"
  config:
    host: 0.0.0.0
    port: 8080
    api_secret: ${API_SECRET}
"#,
    )
    .unwrap();
    std::fs::write(dir.path().join(".env.staging"), "API_SECRET=stage-sec\n").unwrap();
    std::fs::write(dir.path().join(".env.production"), "API_SECRET=prod-sec\n").unwrap();

    let penv = BTreeMap::new();
    let mut opts = base_config_opts(&cfg_path);
    opts.env.mode = Some("staging".into());
    opts.diff = Some("production".into());

    // JSON redacted: `cache` is unchanged despite moving from index 2 -> 0; `server` moves
    // from index 1 -> 1 (or 0 -> 1 in reverse) with only `server.config.port` changed;
    // `api_secret` is redacted before equality comparison so it produces no diff entry.
    let parsed = run_diff_json(&opts, &penv);
    assert_eq!(parsed["from_mode"], "staging");
    assert_eq!(parsed["to_mode"], "production");
    assert_eq!(parsed["added"].as_object().unwrap().len(), 0);
    let removed = parsed["removed"].as_object().unwrap();
    assert!(removed.contains_key("debug.id"));
    assert!(removed.contains_key("debug.name"));
    assert!(removed.contains_key("debug.config.verbose"));
    assert!(
        !removed.keys().any(|k| k.starts_with("cache.")),
        "shifted unchanged plugin `cache` must not appear in removed: {removed:?}"
    );
    assert!(
        !removed.keys().any(|k| k.starts_with("server.")),
        "shifted plugin `server` must not appear in removed: {removed:?}"
    );

    let changed = parsed["changed"].as_object().unwrap();
    assert_eq!(changed.len(), 1, "expected only port change: {changed:?}");
    assert_eq!(changed["server.config.port"]["from"], 3000);
    assert_eq!(changed["server.config.port"]["to"], 8080);

    // YAML format (redacted).
    opts.format = ConfigFormat::Yaml;
    let ConfigOutput::Text(yaml_text) =
        run_config_with_process_env(&opts, &penv).expect("diff yaml")
    else {
        panic!("expected yaml text");
    };
    assert!(yaml_text.contains("server.config.port"));
    assert!(!yaml_text.contains("stage-sec"));
    assert!(!yaml_text.contains("prod-sec"));

    // Postcard binary format (redacted).
    opts.format = ConfigFormat::Postcard;
    let ConfigOutput::Binary(bytes) =
        run_config_with_process_env(&opts, &penv).expect("diff postcard")
    else {
        panic!("expected postcard binary");
    };
    let decoded: ConfigValue = postcard::from_bytes(&bytes).expect("decode postcard diff");
    let ConfigValue::Object(root_fields) = decoded else {
        panic!("expected ConfigValue::Object");
    };
    let changed_val = root_fields
        .iter()
        .find(|(k, _)| k == "changed")
        .map(|(_, v)| v)
        .expect("changed field");
    let ConfigValue::Object(changed_entries) = changed_val else {
        panic!("expected changed object");
    };
    assert_eq!(changed_entries.len(), 1);
    assert_eq!(changed_entries[0].0, "server.config.port");

    // Revealed JSON includes the secret diff under semantic path.
    opts.format = ConfigFormat::Json;
    opts.reveal = true;
    let revealed = run_diff_json(&opts, &penv);
    assert_eq!(
        revealed["changed"]["server.config.api_secret"]["from"],
        "stage-sec"
    );
    assert_eq!(
        revealed["changed"]["server.config.api_secret"]["to"],
        "prod-sec"
    );
}

#[test]
fn config_diff_key_and_origins_on_shifted_plugins() {
    let dir = TempDir::new("diff-key-origins");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "[]\n").unwrap();
    std::fs::write(
        dir.path().join("cordis.staging.yml"),
        r#"- id: server
  name: "@cordisjs/server"
  config:
    host: 127.0.0.1
    port: ${APP_PORT}
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("cordis.production.yml"),
        r#"- id: debug
  name: ./debug.wasm
- id: server
  name: "@cordisjs/server"
  config:
    host: 127.0.0.1
    port: ${APP_PORT}
"#,
    )
    .unwrap();
    std::fs::write(dir.path().join(".env.staging"), "APP_PORT=3001\n").unwrap();
    std::fs::write(
        dir.path().join(".env.production"),
        "# prod port\nAPP_PORT=8080\n",
    )
    .unwrap();

    let penv = BTreeMap::new();

    // 1. `--key server --origins` matches `server` at index 0 (staging) vs index 1 (production).
    let mut opts = base_config_opts(&cfg_path);
    opts.env.mode = Some("staging".into());
    opts.diff = Some("production".into());
    opts.key = Some("server".into());
    opts.origins = true;

    let parsed = run_diff_json(&opts, &penv);
    assert_eq!(parsed["added"].as_object().unwrap().len(), 0);
    assert_eq!(parsed["removed"].as_object().unwrap().len(), 0);
    let changed = parsed["changed"].as_object().unwrap();
    assert_eq!(changed.len(), 1, "unexpected changed entries: {changed:?}");
    let port = &changed["server.config.port"];
    assert_eq!(port["from"], "3001");
    assert_eq!(port["to"], "8080");
    assert!(
        port["from_origin"]
            .as_str()
            .unwrap()
            .ends_with("cordis.staging.yml")
    );
    assert!(
        port["to_origin"]
            .as_str()
            .unwrap()
            .ends_with("cordis.production.yml")
    );
    assert!(
        port["from_env_origin"]
            .as_str()
            .unwrap()
            .contains(".env.staging:1")
    );
    assert!(
        port["to_env_origin"]
            .as_str()
            .unwrap()
            .contains(".env.production:2")
    );

    // 2. `--key server.port --origins` resolves shorthand into `server.config.port`.
    opts.key = Some("server.port".into());
    let shorthand = run_diff_json(&opts, &penv);
    assert_eq!(shorthand["changed"].as_object().unwrap().len(), 1);
    assert_eq!(shorthand["changed"]["server.config.port"]["from"], "3001");
    assert_eq!(shorthand["changed"]["server.config.port"]["to"], "8080");

    // 3. `--key debug --origins` when `debug` only exists in target emits pure `added` with origin.
    opts.key = Some("debug".into());
    let debug_only = run_diff_json(&opts, &penv);
    assert_eq!(debug_only["removed"].as_object().unwrap().len(), 0);
    assert_eq!(debug_only["changed"].as_object().unwrap().len(), 0);
    let added = debug_only["added"].as_object().unwrap();
    assert_eq!(added["debug.id"]["value"], "debug");
    assert!(
        added["debug.id"]["origin"]
            .as_str()
            .unwrap()
            .ends_with("cordis.production.yml")
    );
}

#[test]
fn config_diff_nested_group_members_shifted_by_spec_id() {
    let dir = TempDir::new("diff-nested-group");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "[]\n").unwrap();
    std::fs::write(
        dir.path().join("cordis.staging.yml"),
        r#"- id: web
  name: "@cordisjs/group"
  config:
    - id: api
      name: ./api.wasm
      config:
        port: 3000
    - id: metrics
      name: ./metrics.wasm
      config:
        enabled: true
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("cordis.production.yml"),
        r#"- id: web
  name: "@cordisjs/group"
  config:
    - id: auth
      name: ./auth.wasm
      config:
        strict: true
    - id: metrics
      name: ./metrics.wasm
      config:
        enabled: true
    - id: api
      name: ./api.wasm
      config:
        port: 9000
"#,
    )
    .unwrap();

    let penv = BTreeMap::new();
    let mut opts = base_config_opts(&cfg_path);
    opts.env.mode = Some("staging".into());
    opts.diff = Some("production".into());

    let parsed = run_diff_json(&opts, &penv);
    let added = parsed["added"].as_object().unwrap();
    assert!(added.contains_key("web.config.auth.id"));
    assert!(added.contains_key("web.config.auth.config.strict"));
    assert!(
        !added.keys().any(|k| k.contains("metrics")),
        "unchanged nested group member `metrics` must not be added: {added:?}"
    );
    assert_eq!(parsed["removed"].as_object().unwrap().len(), 0);
    let changed = parsed["changed"].as_object().unwrap();
    assert_eq!(
        changed.len(),
        1,
        "expected only nested api port change: {changed:?}"
    );
    assert_eq!(changed["web.config.api.config.port"]["from"], 3000);
    assert_eq!(changed["web.config.api.config.port"]["to"], 9000);
}

#[test]
fn config_diff_anonymous_duplicate_and_numeric_id_fallback_without_collisions() {
    let dir = TempDir::new("diff-fallback");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "plugins: []\n").unwrap();
    // Includes:
    // - duplicate `id: dup` at indices 0 and 1 (must fall back to positional 0 and 1)
    // - numeric `id: "3"` at index 2 colliding with anonymous item at index 3 (must fall back to 2 and 3)
    // - plain anonymous scalar list items under `tags`
    std::fs::write(
        dir.path().join("cordis.staging.yml"),
        r#"plugins:
  - id: dup
    name: ./first.wasm
    config:
      v: 1
  - id: dup
    name: ./second.wasm
    config:
      v: 2
  - id: "3"
    name: ./numeric-id.wasm
    config:
      v: 10
  - name: ./anon.wasm
    config:
      v: 20
tags:
  - alpha
  - beta
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("cordis.production.yml"),
        r#"plugins:
  - id: dup
    name: ./first.wasm
    config:
      v: 1
  - id: dup
    name: ./second.wasm
    config:
      v: 22
  - id: "3"
    name: ./numeric-id.wasm
    config:
      v: 10
  - name: ./anon.wasm
    config:
      v: 200
tags:
  - alpha
  - gamma
"#,
    )
    .unwrap();

    let penv = BTreeMap::new();
    let mut opts = base_config_opts(&cfg_path);
    opts.env.mode = Some("staging".into());
    opts.diff = Some("production".into());

    let parsed = run_diff_json(&opts, &penv);
    assert_eq!(parsed["added"].as_object().unwrap().len(), 0);
    assert_eq!(parsed["removed"].as_object().unwrap().len(), 0);
    let changed = parsed["changed"].as_object().unwrap();
    assert_eq!(
        changed.len(),
        3,
        "expected 3 positional changes: {changed:?}"
    );
    assert_eq!(changed["plugins.1.config.v"]["from"], 2);
    assert_eq!(changed["plugins.1.config.v"]["to"], 22);
    assert_eq!(changed["plugins.3.config.v"]["from"], 20);
    assert_eq!(changed["plugins.3.config.v"]["to"], 200);
    assert_eq!(changed["tags.1"]["from"], "beta");
    assert_eq!(changed["tags.1"]["to"], "gamma");
}
