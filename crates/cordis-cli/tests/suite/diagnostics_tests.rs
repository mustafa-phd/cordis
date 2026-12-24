use std::collections::BTreeMap;

use cordis_cli::cli::{ConfigFormat, ConfigOptions};
use cordis_cli::runtime::diagnostics::integrity::{run_schema, run_schema_file, run_schema_for_type};
use cordis_cli::runtime::diagnostics::{
  CheckStatus, REDACTED_VALUE, builtin_config_schema, export_config_json_schema, export_schema_type_json_schema, run_config_with_process_env, run_doctor_with_env,
};
use cordis_cli::runtime::include::decl_wasm_manifest_schema;
use cordis_cli::{CliAction, ConfigOutput, EnvLoadOptions, WorkerConfig, parse_args};
use cordis_spec::schema::MAX_SCHEMA_DEPTH;
use cordis_spec::{ConfigValue, SchemaType};

use crate::common::{TempDir, base_config_opts};

#[test]
fn config_resolves_mode_overlays_and_env_interpolation_with_redaction() {
  let dir = TempDir::new("overlays-env");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "host: 127.0.0.1\nport: 3000\napi_token: ${API_TOKEN}\nmode_label: ${APP_LABEL}\n").unwrap();
  std::fs::write(dir.path().join("cordis.production.yml"), "host: 0.0.0.0\nport: 8080\n").unwrap();
  std::fs::write(dir.path().join("cordis.production.local.yml"), "port: 9090\n").unwrap();
  std::fs::write(dir.path().join(".env"), "API_TOKEN=super-secret-value\nAPP_LABEL=from-base-env\n").unwrap();
  std::fs::write(dir.path().join(".env.production"), "APP_LABEL=from-prod-env\n").unwrap();

  let mut opts = base_config_opts(&cfg_path);
  opts.env.mode = Some("production".into());
  let penv = BTreeMap::new();

  // Redacted by default.
  let ConfigOutput::Text(json_text) = run_config_with_process_env(&opts, &penv).expect("resolve config") else {
    panic!("expected text output");
  };
  let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid json");
  assert_eq!(parsed["host"], "0.0.0.0");
  assert_eq!(parsed["port"], 9090);
  assert_eq!(parsed["mode_label"], "from-prod-env");
  assert_eq!(parsed["api_token"], REDACTED_VALUE);

  // Revealed when --reveal is set.
  opts.reveal = true;
  let ConfigOutput::Text(revealed_text) = run_config_with_process_env(&opts, &penv).expect("resolve revealed config") else {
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
  let err1 = run_config_with_process_env(&base_config_opts(&cfg1), &penv).expect_err("invalid base yaml must fail");
  assert!(err1.contains("cordis.yml"), "expected filename in error: {err1}");

  // 2. Invalid overlay YAML.
  let dir2 = TempDir::new("bad-overlay");
  let cfg2 = dir2.path().join("cordis.yml");
  std::fs::write(&cfg2, "host: 127.0.0.1\n").unwrap();
  std::fs::write(dir2.path().join("cordis.production.yml"), "port: [broken\n").unwrap();
  let mut opts2 = base_config_opts(&cfg2);
  opts2.env.mode = Some("production".into());
  let err2 = run_config_with_process_env(&opts2, &penv).expect_err("invalid overlay yaml must fail");
  assert!(err2.contains("cordis.production.yml"), "expected overlay filename in error: {err2}");

  // 3. Missing required env interpolation.
  let dir3 = TempDir::new("missing-env");
  let cfg3 = dir3.path().join("cordis.yml");
  std::fs::write(&cfg3, "secret: ${MISSING_REQUIRED_VAR:?must be provided}\n").unwrap();
  let err3 = run_config_with_process_env(&base_config_opts(&cfg3), &penv).expect_err("missing required env must fail");
  assert!(err3.contains("must be provided"), "expected interpolation message in error: {err3}");
}

#[test]
fn config_origins_tracks_base_overlay_and_env_with_redaction() {
  let dir = TempDir::new("origins");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "base_only: hello\noverridden: base-val\ndb_password: ${DB_PASS}\n").unwrap();
  std::fs::write(dir.path().join("cordis.production.yml"), "overridden: prod-val\n").unwrap();
  std::fs::write(dir.path().join(".env"), "# comment\nDB_PASS=top-secret\n").unwrap();

  let mut opts = base_config_opts(&cfg_path);
  opts.env.mode = Some("production".into());
  opts.origins = true;
  let penv = BTreeMap::new();

  let ConfigOutput::Text(json_text) = run_config_with_process_env(&opts, &penv).expect("origins output") else {
    panic!("expected text");
  };
  let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid json");
  assert_eq!(parsed["base_only"]["value"], "hello");
  assert_eq!(parsed["base_only"]["origin"], "base");

  assert_eq!(parsed["overridden"]["value"], "prod-val");
  assert!(parsed["overridden"]["origin"].as_str().unwrap().ends_with("cordis.production.yml"), "unexpected origin: {:?}", parsed["overridden"]["origin"]);

  assert_eq!(parsed["db_password"]["value"], REDACTED_VALUE);
  let env_origin = parsed["db_password"]["origin"].as_str().unwrap();
  assert!(env_origin.contains(".env:2"), "expected .env:2 origin, got: {env_origin}");

  // Reveal shows real secret while preserving origin.
  opts.reveal = true;
  let ConfigOutput::Text(rev_text) = run_config_with_process_env(&opts, &penv).expect("origins revealed") else {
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
  std::fs::write(dir.path().join("cordis.development.yml"), "dev_only: true\nport: 3001\n").unwrap();
  std::fs::write(dir.path().join("cordis.production.yml"), "prod_only: true\nport: 8080\n").unwrap();
  std::fs::write(dir.path().join(".env.development"), "API_SECRET=dev-sec\n").unwrap();
  std::fs::write(dir.path().join(".env.production"), "API_SECRET=prod-sec\n").unwrap();

  let penv = BTreeMap::new();
  let mut opts = base_config_opts(&cfg_path);
  opts.env.mode = Some("development".into());
  opts.diff = Some("production".into());

  // JSON redacted: api_secret is [REDACTED] in both modes so it doesn't leak.
  let ConfigOutput::Text(json_text) = run_config_with_process_env(&opts, &penv).expect("diff json") else {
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
  let ConfigOutput::Text(rev_json) = run_config_with_process_env(&opts, &penv).expect("diff json revealed") else {
    panic!("expected text");
  };
  let rev: serde_json::Value = serde_json::from_str(&rev_json).expect("valid json");
  assert_eq!(rev["changed"]["api_secret"]["from"], "dev-sec");
  assert_eq!(rev["changed"]["api_secret"]["to"], "prod-sec");

  // YAML 1.2 format.
  opts.format = ConfigFormat::Yaml;
  let ConfigOutput::Text(yaml_text) = run_config_with_process_env(&opts, &penv).expect("diff yaml") else {
    panic!("expected yaml text");
  };
  let parsed_yaml = cordis_cli::runtime::include::parse_yaml(&yaml_text);
  assert!(parsed_yaml.errors.is_empty(), "yaml errors: {:?}", parsed_yaml.errors);
  assert_eq!(parsed_yaml.value.get("from_mode").and_then(ConfigValue::as_str), Some("development"));
  assert_eq!(parsed_yaml.value.get("to_mode").and_then(ConfigValue::as_str), Some("production"));

  // Postcard binary format.
  opts.format = ConfigFormat::Postcard;
  let ConfigOutput::Binary(bytes) = run_config_with_process_env(&opts, &penv).expect("diff postcard") else {
    panic!("expected postcard binary");
  };
  let decoded: ConfigValue = postcard::from_bytes(&bytes).expect("decode postcard ConfigValue");
  let ConfigValue::Object(entries) = decoded else {
    panic!("expected ConfigValue::Object");
  };
  assert!(entries.iter().any(|(k, v)| k == "from_mode" && v.as_str() == Some("development")));
  assert!(entries.iter().any(|(k, v)| k == "to_mode" && v.as_str() == Some("production")));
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
  assert!(rep1.checks.iter().any(|c| c.name == "config" && c.status == CheckStatus::Fail), "expected failing config check: {:?}", rep1.checks);

  // 2. Broken overlay YAML.
  let dir2 = TempDir::new("doc-bad-overlay");
  let cfg2 = dir2.path().join("cordis.yml");
  std::fs::write(&cfg2, "host: 127.0.0.1\n").unwrap();
  std::fs::write(dir2.path().join("cordis.production.yml"), "port: [unclosed\n").unwrap();
  let prod_env = EnvLoadOptions { mode: Some("production".into()), ..Default::default() };
  let rep2 = run_doctor_with_env(&cfg2, &prod_env, &penv, &[], &[], true, dir2.path());
  assert!(rep2.has_failures());
  assert!(rep2.checks.iter().any(|c| c.name == "config" && c.status == CheckStatus::Fail));

  // 3. Missing required env interpolation.
  let dir3 = TempDir::new("doc-missing-env");
  let cfg3 = dir3.path().join("cordis.yml");
  std::fs::write(&cfg3, "token: ${MISSING_TOKEN:?token required}\n").unwrap();
  let rep3 = run_doctor_with_env(&cfg3, &env_opts, &penv, &[], &[], true, dir3.path());
  assert!(rep3.has_failures());
  assert!(rep3.checks.iter().any(|c| { c.name == "config" && c.status == CheckStatus::Fail && c.message.contains("token required") }));

  // 4. Valid config passes config check.
  let dir4 = TempDir::new("doc-ok");
  let cfg4 = dir4.path().join("cordis.yml");
  std::fs::write(&cfg4, "host: ${APP_HOST:-127.0.0.1}\n").unwrap();
  let rep4 = run_doctor_with_env(&cfg4, &env_opts, &penv, &[], &[], true, dir4.path());
  assert!(rep4.checks.iter().any(|c| c.name == "config" && c.status == CheckStatus::Pass));
}

#[test]
fn export_config_json_schema_emits_complete_draft_2020_12_schemas() {
  let cases: &[(Option<&str>, &str, &[&str])] = &[
    (None, "cordis.yml", &["plugins", "wasm_plugins", "builds", "plugin_builds"]),
    (Some("@cordisjs/server"), "@cordisjs/server", &["host", "port", "body_limit", "workers", "error_format"]),
    (Some("server"), "@cordisjs/server", &["host", "port"]),
    (Some("@cordisjs/http"), "@cordisjs/http", &["timeout", "headers", "redirect", "allow_loopback", "max_redirects"]),
    (Some("@cordisjs/env"), "@cordisjs/env", &["mode", "env_dir", "env_file_path", "env_prefix"]),
    (Some("@cordisjs/template"), "@cordisjs/template", &["max_fuel", "max_depth", "max_loop_iterations", "max_allocations", "max_artifacts"]),
    (Some("wasm-manifest"), "wasm-manifest", &["inject", "limits", "wasi", "signature", "config_schema"]),
    (Some("manifest"), "wasm-manifest", &["inject", "limits", "wasi", "signature"]),
  ];

  for &(svc, expected_title, expected_props) in cases {
    let raw = export_config_json_schema(svc).expect("export schema");
    let val: serde_json::Value = serde_json::from_str(&raw).expect("valid schema json");
    assert_eq!(val["$schema"], "https://json-schema.org/draft/2020-12/schema");
    assert_eq!(val["title"], expected_title);
    assert!(val["description"].as_str().is_some_and(|d| !d.is_empty()));
    assert_eq!(val["type"], "object");
    let props = val["properties"].as_object().expect("schema must define properties");
    for prop in expected_props {
      assert!(props.contains_key(*prop), "schema {:?} missing expected property `{prop}`", svc);
    }
  }

  // Verify constraints derived from SchemaType for cordis.yml, services, and wasm-manifest.
  let root: serde_json::Value = serde_json::from_str(&export_config_json_schema(None).unwrap()).unwrap();
  assert_eq!(root["properties"]["plugins"]["items"]["required"], serde_json::json!(["name"]));
  assert_eq!(root["properties"]["builds"]["items"]["required"], serde_json::json!(["output", "source"]));
  assert_eq!(root["properties"]["plugins"]["items"]["properties"]["profile"]["enum"], serde_json::json!(["minimal", "standard", "polyglot"]));
  assert!(root["properties"]["plugins"]["items"]["properties"]["inject"]["anyOf"].is_array());

  let server: serde_json::Value = serde_json::from_str(&export_config_json_schema(Some("@cordisjs/server")).unwrap()).unwrap();
  assert_eq!(server["properties"]["host"]["default"], "127.0.0.1");
  assert_eq!(server["properties"]["port"]["minimum"], 0);
  assert_eq!(server["properties"]["port"]["maximum"], 65535);
  assert_eq!(server["properties"]["workers"]["minimum"], 1);
  assert_eq!(server["properties"]["error_format"]["enum"], serde_json::json!(["json", "text", "html"]));

  let http: serde_json::Value = serde_json::from_str(&export_config_json_schema(Some("@cordisjs/http")).unwrap()).unwrap();
  assert_eq!(http["properties"]["headers"]["additionalProperties"]["type"], "string");
  assert_eq!(http["properties"]["redirect"]["enum"], serde_json::json!(["follow", "error", "manual"]));
  assert_eq!(http["properties"]["max_decompression_ratio"]["minimum"], 1);

  let manifest: serde_json::Value = serde_json::from_str(&export_config_json_schema(Some("wasm-manifest")).unwrap()).unwrap();
  assert_eq!(manifest["additionalProperties"], false);
  assert_eq!(manifest["properties"]["limits"]["anyOf"][0]["additionalProperties"], false);
  assert_eq!(manifest["properties"]["limits"]["anyOf"][0]["properties"]["max_event_hops"]["anyOf"][0]["minimum"], 0.0);
  assert_eq!(manifest["properties"]["limits"]["anyOf"][0]["properties"]["max_event_hops"]["anyOf"][0]["maximum"], 255.0);
  assert_eq!(manifest["properties"]["wasi"]["anyOf"][0]["properties"]["stdio_mode"]["anyOf"][0]["enum"], serde_json::json!(["drop", "bounded_logger"]));
  assert_eq!(manifest["properties"]["wasi"]["anyOf"][0]["properties"]["env"]["anyOf"][0]["additionalProperties"]["type"], "string");
  assert_eq!(manifest["properties"]["signature"]["anyOf"][0]["required"], serde_json::json!(["algorithm", "signature"]));

  assert!(export_config_json_schema(Some("@cordisjs/nonexistent")).is_err());
}

#[test]
fn export_custom_plugin_schema_and_enforces_depth_bounds() {
  let plugin_schema = SchemaType::object()
    .field("api_key", SchemaType::String { min_len: Some(8), max_len: Some(64), one_of: None }, true)
    .with_description("API authentication token")
    .field_with_default("mode", SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["fast".into(), "safe".into()]) }, ConfigValue::String("safe".into()))
    .with_description("Execution mode")
    .field("concurrency", SchemaType::Integer { min: Some(1), max: Some(32) }, false)
    .field("tags", SchemaType::Array { items: Box::new(SchemaType::String { min_len: None, max_len: None, one_of: None }), max_items: Some(10) }, false)
    .field("labels", SchemaType::Map { values: Box::new(SchemaType::String { min_len: None, max_len: None, one_of: None }) }, false)
    .build();

  let raw = export_schema_type_json_schema(&plugin_schema, Some("my-plugin"), Some("Custom WASM plugin config")).expect("export custom plugin schema");
  let val: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
  assert_eq!(val["$schema"], "https://json-schema.org/draft/2020-12/schema");
  assert_eq!(val["title"], "my-plugin");
  assert_eq!(val["description"], "Custom WASM plugin config");
  assert_eq!(val["type"], "object");
  assert_eq!(val["additionalProperties"], false);
  assert_eq!(val["required"], serde_json::json!(["api_key"]));
  assert_eq!(val["properties"]["api_key"]["minLength"], 8);
  assert_eq!(val["properties"]["api_key"]["maxLength"], 64);
  assert_eq!(val["properties"]["api_key"]["description"], "API authentication token");
  assert_eq!(val["properties"]["mode"]["enum"], serde_json::json!(["fast", "safe"]));
  assert_eq!(val["properties"]["mode"]["default"], "safe");
  assert_eq!(val["properties"]["concurrency"]["minimum"], 1);
  assert_eq!(val["properties"]["concurrency"]["maximum"], 32);
  assert_eq!(val["properties"]["tags"]["maxItems"], 10);
  assert_eq!(val["properties"]["labels"]["additionalProperties"]["type"], "string");

  // Depth cutoff: schemas nested beyond MAX_SCHEMA_DEPTH terminate cleanly with `{}`.
  let mut deep = SchemaType::Boolean;
  for _ in 0..(MAX_SCHEMA_DEPTH + 16) {
    deep = SchemaType::Array { items: Box::new(deep), max_items: None };
  }
  let deep_raw = export_schema_type_json_schema(&deep, Some("deep-plugin"), None).expect("export deep schema");
  assert!(deep_raw.contains("\"$schema\": \"https://json-schema.org/draft/2020-12/schema\""));
  assert_eq!(deep_raw.matches("\"items\":").count(), MAX_SCHEMA_DEPTH);
  assert!(deep_raw.contains("\"items\": {}"));
  assert!(!deep_raw.contains("\"boolean\""));
  let deep_doc = deep.to_json_schema(Some("deep-plugin"), None);
  let mut cursor = &deep_doc;
  for _ in 0..MAX_SCHEMA_DEPTH {
    assert_eq!(cursor.get("type"), Some(&ConfigValue::String("array".into())));
    cursor = cursor.get("items").expect("items before depth cutoff");
  }
  assert_eq!(cursor, &ConfigValue::object(vec![]));
}

#[test]
fn schema_cli_parsing_and_custom_schema_file_export() {
  let sv = |xs: &[&str]| xs.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
  assert!(matches!(
    parse_args(&sv(&["schema", "--service", "wasm-manifest"]), WorkerConfig::default()),
    Ok(CliAction::Schema { service: Some(s), schema_path: None, out_path: None }) if s == "wasm-manifest"
  ));
  assert!(matches!(
    parse_args(&sv(&["schema", "--schema", "plugin.schema.json", "--out", "out.json"]), WorkerConfig::default()),
    Ok(CliAction::Schema { service: None, schema_path: Some(p), out_path: Some(o) }) if p == "plugin.schema.json" && o == "out.json"
  ));
  assert!(parse_args(&sv(&["schema", "--service", "server", "--schema", "plugin.schema.json"]), WorkerConfig::default()).is_err());

  let dir = TempDir::new("schema-export-cli");
  let manifest_out = dir.path().join("wasm-manifest.schema.json");
  let msg = run_schema(Some("wasm-manifest"), Some(manifest_out.to_str().unwrap())).expect("run_schema wasm-manifest");
  assert!(msg.contains("Wrote JSON Schema"));
  let manifest_json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&manifest_out).unwrap()).unwrap();
  assert_eq!(manifest_json["$schema"], "https://json-schema.org/draft/2020-12/schema");
  assert_eq!(manifest_json["title"], "wasm-manifest");
  assert_eq!(manifest_json["additionalProperties"], false);

  // Export a custom plugin SchemaType via run_schema_for_type and run_schema_file.
  let custom = SchemaType::object()
    .field("endpoint", SchemaType::String { min_len: Some(1), max_len: None, one_of: None }, true)
    .field("retries", SchemaType::Integer { min: Some(0), max: Some(5) }, false)
    .build();
  let direct_out = dir.path().join("direct.schema.json");
  run_schema_for_type(&custom, Some("custom-direct"), Some("Direct export"), Some(direct_out.to_str().unwrap())).expect("run_schema_for_type");
  let direct_val: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&direct_out).unwrap()).unwrap();
  assert_eq!(direct_val["title"], "custom-direct");
  assert_eq!(direct_val["required"], serde_json::json!(["endpoint"]));

  let schema_in = dir.path().join("my-custom-plugin.json");
  std::fs::write(&schema_in, serde_json::to_string_pretty(&custom).unwrap()).unwrap();
  let file_out = dir.path().join("file.schema.json");
  run_schema_file(schema_in.to_str().unwrap(), Some(file_out.to_str().unwrap())).expect("run_schema_file");
  let file_val: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&file_out).unwrap()).unwrap();
  assert_eq!(file_val["$schema"], "https://json-schema.org/draft/2020-12/schema");
  assert_eq!(file_val["title"], "my-custom-plugin");
  assert_eq!(file_val["additionalProperties"], false);
  assert_eq!(file_val["required"], serde_json::json!(["endpoint"]));
  assert_eq!(file_val["properties"]["retries"]["maximum"], 5);
}

#[test]
fn exported_schemas_match_runtime_schema_type_validate_parity() {
  let obj = |pairs: Vec<(&str, ConfigValue)>| ConfigValue::object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>());

  // 1. Built-in @cordisjs/server: numeric bounds & enum parity.
  let (server_schema, _, _) = builtin_config_schema(Some("@cordisjs/server")).unwrap();
  let server_json: serde_json::Value = serde_json::from_str(&export_config_json_schema(Some("@cordisjs/server")).unwrap()).unwrap();
  assert_eq!(server_json["properties"]["port"]["minimum"], 0);
  assert_eq!(server_json["properties"]["port"]["maximum"], 65535);
  assert_eq!(server_json["properties"]["error_format"]["enum"], serde_json::json!(["json", "text", "html"]));
  assert!(server_schema.validate(&obj(vec![("port", ConfigValue::Int(8080)), ("error_format", ConfigValue::String("json".into()))])).is_ok());
  assert!(server_schema.validate(&obj(vec![("port", ConfigValue::Int(70000))])).is_err());
  assert!(server_schema.validate(&obj(vec![("port", ConfigValue::Int(-1))])).is_err());
  assert!(server_schema.validate(&obj(vec![("error_format", ConfigValue::String("xml".into()))])).is_err());

  // 2. Built-in @cordisjs/template: minimum >= 1 parity.
  let (tmpl_schema, _, _) = builtin_config_schema(Some("@cordisjs/template")).unwrap();
  assert!(tmpl_schema.validate(&obj(vec![("max_fuel", ConfigValue::Int(1))])).is_ok());
  assert!(tmpl_schema.validate(&obj(vec![("max_fuel", ConfigValue::Int(0))])).is_err());

  // 3. Built-in cordis.yml: required fields on nested PluginSpec and PluginBuildConfig.
  let (root_schema, _, _) = builtin_config_schema(None).unwrap();
  let valid_root = obj(vec![
    ("plugins", ConfigValue::Array(vec![obj(vec![("name", ConfigValue::String("@cordisjs/server".into()))])])),
    ("builds", ConfigValue::Array(vec![obj(vec![("source", ConfigValue::String("./src".into())), ("output", ConfigValue::String("./out.wasm".into()))])])),
  ]);
  assert!(root_schema.validate(&valid_root).is_ok());
  let missing_name = obj(vec![("plugins", ConfigValue::Array(vec![obj(vec![("id", ConfigValue::String("p1".into()))])]))]);
  assert!(root_schema.validate(&missing_name).is_err());

  // 4. Declarative WASM manifest: exact same SchemaType pointer, strict object, required nested fields, enum & numeric bounds.
  let (manifest_schema, _, _) = builtin_config_schema(Some("wasm-manifest")).unwrap();
  assert!(std::ptr::eq(manifest_schema, decl_wasm_manifest_schema()));
  let valid_manifest = obj(vec![
    ("limits", obj(vec![("max_event_hops", ConfigValue::Int(255))])),
    ("wasi", obj(vec![("stdio_mode", ConfigValue::String("drop".into()))])),
    ("signature", obj(vec![("algorithm", ConfigValue::String("ml-dsa-65".into())), ("signature", ConfigValue::String("deadbeef".into()))])),
  ]);
  assert!(manifest_schema.validate(&valid_manifest).is_ok());
  assert!(manifest_schema.validate(&obj(vec![("unknown_field", ConfigValue::Bool(true))])).is_err());
  assert!(manifest_schema.validate(&obj(vec![("limits", obj(vec![("max_event_hops", ConfigValue::Int(256))]))])).is_err());
  assert!(manifest_schema.validate(&obj(vec![("wasi", obj(vec![("stdio_mode", ConfigValue::String("invalid".into()))]))])).is_err());
  assert!(manifest_schema.validate(&obj(vec![("signature", obj(vec![("algorithm", ConfigValue::String("ml-dsa-65".into()))]))])).is_err());
}

fn run_diff_json(opts: &ConfigOptions, penv: &BTreeMap<String, String>) -> serde_json::Value {
  let ConfigOutput::Text(json_text) = run_config_with_process_env(opts, penv).expect("diff json output") else {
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
  assert!(!removed.keys().any(|k| k.starts_with("cache.")), "shifted unchanged plugin `cache` must not appear in removed: {removed:?}");
  assert!(!removed.keys().any(|k| k.starts_with("server.")), "shifted plugin `server` must not appear in removed: {removed:?}");

  let changed = parsed["changed"].as_object().unwrap();
  assert_eq!(changed.len(), 1, "expected only port change: {changed:?}");
  assert_eq!(changed["server.config.port"]["from"], 3000);
  assert_eq!(changed["server.config.port"]["to"], 8080);

  // YAML format (redacted).
  opts.format = ConfigFormat::Yaml;
  let ConfigOutput::Text(yaml_text) = run_config_with_process_env(&opts, &penv).expect("diff yaml") else {
    panic!("expected yaml text");
  };
  assert!(yaml_text.contains("server.config.port"));
  assert!(!yaml_text.contains("stage-sec"));
  assert!(!yaml_text.contains("prod-sec"));

  // Postcard binary format (redacted).
  opts.format = ConfigFormat::Postcard;
  let ConfigOutput::Binary(bytes) = run_config_with_process_env(&opts, &penv).expect("diff postcard") else {
    panic!("expected postcard binary");
  };
  let decoded: ConfigValue = postcard::from_bytes(&bytes).expect("decode postcard diff");
  let ConfigValue::Object(root_fields) = decoded else {
    panic!("expected ConfigValue::Object");
  };
  let changed_val = root_fields.iter().find(|(k, _)| k == "changed").map(|(_, v)| v).expect("changed field");
  let ConfigValue::Object(changed_entries) = changed_val else {
    panic!("expected changed object");
  };
  assert_eq!(changed_entries.len(), 1);
  assert_eq!(changed_entries[0].0, "server.config.port");

  // Revealed JSON includes the secret diff under semantic path.
  opts.format = ConfigFormat::Json;
  opts.reveal = true;
  let revealed = run_diff_json(&opts, &penv);
  assert_eq!(revealed["changed"]["server.config.api_secret"]["from"], "stage-sec");
  assert_eq!(revealed["changed"]["server.config.api_secret"]["to"], "prod-sec");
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
  std::fs::write(dir.path().join(".env.production"), "# prod port\nAPP_PORT=8080\n").unwrap();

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
  assert!(port["from_origin"].as_str().unwrap().ends_with("cordis.staging.yml"));
  assert!(port["to_origin"].as_str().unwrap().ends_with("cordis.production.yml"));
  assert!(port["from_env_origin"].as_str().unwrap().contains(".env.staging:1"));
  assert!(port["to_env_origin"].as_str().unwrap().contains(".env.production:2"));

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
  assert!(added["debug.id"]["origin"].as_str().unwrap().ends_with("cordis.production.yml"));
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
  assert!(!added.keys().any(|k| k.contains("metrics")), "unchanged nested group member `metrics` must not be added: {added:?}");
  assert_eq!(parsed["removed"].as_object().unwrap().len(), 0);
  let changed = parsed["changed"].as_object().unwrap();
  assert_eq!(changed.len(), 1, "expected only nested api port change: {changed:?}");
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
  assert_eq!(changed.len(), 3, "expected 3 positional changes: {changed:?}");
  assert_eq!(changed["plugins.1.config.v"]["from"], 2);
  assert_eq!(changed["plugins.1.config.v"]["to"], 22);
  assert_eq!(changed["plugins.3.config.v"]["from"], 20);
  assert_eq!(changed["plugins.3.config.v"]["to"], 200);
  assert_eq!(changed["tags.1"]["from"], "beta");
  assert_eq!(changed["tags.1"]["to"], "gamma");
}

#[test]
fn config_yaml_format_emits_real_yaml_and_round_trips() {
  use cordis_cli::runtime::diagnostics::dump_yaml;
  use cordis_cli::runtime::include::parse_yaml;

  let val = ConfigValue::Array(vec![ConfigValue::object(vec![
    ("id".into(), ConfigValue::String("server".into())),
    ("name".into(), ConfigValue::String("@cordisjs/server".into())),
    (
      "config".into(),
      ConfigValue::object(vec![
        ("port".into(), ConfigValue::Int(3000)),
        ("ratio".into(), ConfigValue::Float(1.0)),
        ("enabled".into(), ConfigValue::Bool(true)),
        ("empty_list".into(), ConfigValue::Array(Vec::new())),
        ("empty_map".into(), ConfigValue::object(Vec::new())),
        ("secret".into(), ConfigValue::String("[REDACTED]".into())),
        ("literal_bool".into(), ConfigValue::String("true".into())),
        ("tags".into(), ConfigValue::Array(vec![ConfigValue::String("alpha".into()), ConfigValue::String("beta: gamma".into())])),
      ]),
    ),
  ])]);

  let yaml = dump_yaml(&val);
  assert!(!yaml.trim_start().starts_with('[') && !yaml.trim_start().starts_with('{'), "YAML output must not be JSON:\n{yaml}");
  assert!(yaml.contains("- id: server"), "expected YAML block sequence:\n{yaml}");

  let parsed = parse_yaml(&yaml);
  assert!(parsed.errors.is_empty(), "YAML output must parse cleanly: {:?}\n{yaml}", parsed.errors);
  assert_eq!(parsed.value, val, "YAML output must round-trip identically:\n{yaml}");
}

#[test]
fn mermaid_graph_renders_isolated_and_connected_nodes() {
  use cordis_cli::cli::GraphFormat;
  use cordis_cli::runtime::diagnostics::{DependencyGraphSnapshot, format_dependency_graph};

  let snap = DependencyGraphSnapshot {
    nodes: vec!["root".into(), "alpha".into(), "isolated_node".into(), "@cordisjs/server".into()],
    edges: vec![("root".into(), "alpha".into()), ("root".into(), "@cordisjs/server".into())],
  };
  let ConfigOutput::Text(mmd) = format_dependency_graph(&snap, GraphFormat::Mermaid).expect("mermaid output") else {
    panic!("expected text output");
  };
  assert!(mmd.starts_with("graph TD\n"));
  assert!(mmd.contains("  isolated_node\n"), "isolated node must appear standalone:\n{mmd}");
  assert!(!mmd.contains("  alpha\n"), "connected node must not be duplicated standalone:\n{mmd}");
  assert!(mmd.contains("  root --> alpha\n"));
  assert!(mmd.contains("  root --> \"@cordisjs/server\"\n"));
}

mod feature_diagnostics {
  use std::collections::BTreeMap;

  use cordis_cli::EnvLoadOptions;
  use cordis_cli::cli::InfoOptions;
  use cordis_cli::runtime::config::{BUILTIN_SERVICE_FEATURES, builtin_service_feature, compiled_features};
  use cordis_cli::runtime::diagnostics::{CheckStatus, check_yaml_content, collect_info, run_doctor_with_env};
  use cordis_cli::{format_info, format_report_json};

  use crate::common::TempDir;

  #[test]
  fn builtin_service_feature_table_is_complete_and_matches_compile_time_cfg() {
    assert_eq!(BUILTIN_SERVICE_FEATURES.len(), 6);
    for &(svc, feat, enabled) in &[
      ("@cordisjs/server", "server", cfg!(feature = "server")),
      ("@cordisjs/http", "http", cfg!(feature = "http")),
      ("@cordisjs/timer", "timer", cfg!(feature = "timer")),
      ("@cordisjs/ssr", "ssr", cfg!(feature = "ssr")),
      ("@cordisjs/template", "template", cfg!(feature = "template")),
      ("@cordisjs/hmr", "hmr", cfg!(feature = "hmr")),
    ] {
      let entry = builtin_service_feature(svc).unwrap_or_else(|| panic!("missing table entry for {svc}"));
      assert_eq!(entry.service, svc);
      assert_eq!(entry.feature, feat);
      assert_eq!(entry.enabled, enabled);
    }
    assert!(builtin_service_feature("@cordisjs/env").is_none());
    assert!(builtin_service_feature("unknown-plugin").is_none());
  }

  #[test]
  fn info_and_doctor_report_compiled_features_in_text_and_json() {
    let dir = TempDir::new("feat-info-doctor");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "[]\n").unwrap();

    let info = collect_info(&InfoOptions {
      config_path: cfg_path.to_string_lossy().into_owned(),
      log_level: None,
      env: EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() },
      config_overrides: Vec::new(),
      json: false,
      graph: None,
    });
    let expected_feats = compiled_features();
    assert_eq!(info.features, expected_feats);
    assert!(info.features.iter().any(|f| f == "runtime"));

    let text = format_info(&info);
    assert!(text.contains("Features    :"), "format_info must render Features line, got:\n{text}");
    assert!(text.contains("runtime"), "format_info must list runtime feature, got:\n{text}");

    let json_str = format_report_json(&info).expect("serialize info json");
    let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("valid json");
    let json_feats: Vec<String> = parsed["features"].as_array().expect("features array").iter().map(|v| v.as_str().unwrap().to_owned()).collect();
    assert_eq!(json_feats, expected_feats);

    let doctor = run_doctor_with_env(&cfg_path, &EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() }, &BTreeMap::new(), &[], &[], true, dir.path());
    let feat_check = doctor.checks.iter().find(|c| c.name == "features").expect("doctor must include features check");

    #[cfg(all(feature = "server", feature = "http", feature = "timer", feature = "ssr", feature = "template", feature = "hmr"))]
    {
      assert_eq!(feat_check.status, CheckStatus::Pass, "full-services build should pass features check: {feat_check:?}");
      for f in ["server", "http", "timer", "ssr", "template", "hmr"] {
        assert!(info.features.iter().any(|x| x == f), "default/full-services build must include `{f}` in info.features: {:?}", info.features);
      }
    }

    #[cfg(not(all(feature = "server", feature = "http", feature = "timer", feature = "ssr", feature = "template", feature = "hmr")))]
    {
      assert_eq!(feat_check.status, CheckStatus::Warn, "slim build should warn on disabled optional features: {feat_check:?}");
      assert!(feat_check.message.contains("--features full-services"), "expected rebuild hint in doctor features check: {}", feat_check.message);
    }
  }

  #[cfg(feature = "server")]
  #[test]
  fn full_services_check_accepts_valid_builtin_server_config() {
    let rep = check_yaml_content("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 8080\n", "cordis.yml", "development");
    assert!(rep.is_ok(), "valid @cordisjs/server config should pass check when server feature is enabled: {:?}", rep.diagnostics);
  }

  #[cfg(not(feature = "server"))]
  #[tokio::test]
  async fn slim_build_reports_feature_disabled_for_uncompiled_builtin_services() {
    #[cfg(feature = "builder")]
    use std::process::Command;

    use cordis_cli::runtime::worker::builtin_registry::validate_builtin_service_config;
    use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
    use cordis_spec::ConfigValue;

    // 1. Direct validate_builtin_service_config reports feature_disabled with Cargo feature hint.
    let err = validate_builtin_service_config("@cordisjs/server", &ConfigValue::Null).unwrap_err();
    assert!(err.contains("feature_disabled") && err.contains("--features server") && err.contains("--features full-services"), "unexpected error: {err}");

    // 2. check_yaml_content reports diagnostic kind `feature_disabled`.
    let rep = check_yaml_content("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 8080\n", "cordis.yml", "development");
    assert!(!rep.is_ok(), "check must fail for uncompiled @cordisjs/server");
    assert!(
      rep.diagnostics.iter().any(|d| d.kind == "feature_disabled" && d.message.contains("--features server")),
      "expected feature_disabled diagnostic naming --features server, got: {:?}",
      rep.diagnostics
    );

    // 3. Real `cordis check` CLI exits non-zero and names `--features server`.
    let dir = TempDir::new("slim-check");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 8080\n").unwrap();
    #[cfg(feature = "builder")]
    {
      let out = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["check", "--no-env", cfg_path.to_str().unwrap()]).output().expect("spawn cordis check");
      assert!(!out.status.success(), "cordis check must fail in slim build for @cordisjs/server");
      let stderr = String::from_utf8_lossy(&out.stderr);
      assert!(stderr.contains("--features server"), "expected --features server in stderr, got:\n{stderr}");
    }

    // 4. Runtime boot (`validate_decl_target`) fails with FEATURE_DISABLED instead of MODULE_NOT_FOUND.
    let wcfg = crate::common::base_worker_config(&cfg_path);
    let logger = build_logger(&wcfg).unwrap();
    let boot_err = NativeRuntime::boot_with_env(&wcfg, &logger.logger("cordis"), Some(&BTreeMap::new())).await.err().expect("boot must fail for uncompiled @cordisjs/server");
    let boot_msg = boot_err.to_string();
    assert!(boot_msg.contains("FEATURE_DISABLED") && boot_msg.contains("--features server"), "expected FEATURE_DISABLED with --features server, got: {boot_msg}");
    assert!(!boot_msg.contains("MODULE_NOT_FOUND"), "must not report opaque MODULE_NOT_FOUND: {boot_msg}");
  }

  #[cfg(all(feature = "builder", not(feature = "hmr")))]
  #[tokio::test]
  async fn slim_build_dev_rejects_explicit_hmr_port_and_warns_without_hmr() {
    use std::process::Command;

    use cordis_cli::WorkerConfig;
    use cordis_cli::builder::run_dev_with_shutdown;
    use cordis_cli::{CliAction, parse_args};

    let dir = TempDir::new("slim-dev-hmr");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "[]\n").unwrap();

    let action = parse_args(&["dev".into(), cfg_path.to_string_lossy().into_owned(), "--no-env".into(), "--hmr-port".into(), "9000".into()], WorkerConfig::default()).expect("parse dev --hmr-port");
    let CliAction::Dev(dev_opts) = action else {
      panic!("expected CliAction::Dev");
    };
    assert!(dev_opts.hmr_port_explicit);
    assert_eq!(dev_opts.hmr_port, 9000);

    let err = run_dev_with_shutdown(*dev_opts, &BTreeMap::new(), std::future::pending::<()>()).await.expect_err("dev --hmr-port must fail fast without hmr feature");
    let msg = err.to_string();
    assert!(msg.contains("--hmr-port 9000") && msg.contains("--features hmr") && msg.contains("--features full-services"), "unexpected error: {msg}");

    // Real CLI `cordis dev --hmr-port 9000` exits non-zero with actionable message.
    let out = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["dev", "--no-env", "--hmr-port", "9000", cfg_path.to_str().unwrap()]).output().expect("spawn cordis dev");
    assert!(!out.status.success(), "cordis dev --hmr-port 9000 must fail in slim build");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--features hmr"), "expected --features hmr in stderr, got:\n{stderr}");
  }
}

mod ledger_cli_tests {
  use crate::common;

  use std::collections::BTreeMap;

  use cordis_cli::WorkerConfig;
  use cordis_cli::cli::{KeygenOptions, SignLedgerOptions, VerifyLedgerOptions};
  use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
  use cordis_cli::{CliAction, parse_args};
  use cordis_cli::{run_keygen, run_sign_ledger, run_verify_ledger};
  use cordis_integrity::IntegrityLedger;

  use common::{TempDir, build_static_plugin_wasm};

  fn args(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|s| (*s).to_owned()).collect()
  }

  #[test]
  fn cli_parses_ledger_out_and_verify_ledger_flags() {
    let run_act = parse_args(&args(&["run", "cordis.yml", "--ledger-out", "out/run.ledger.postcard"]), WorkerConfig::default()).expect("parse run --ledger-out");
    match run_act {
      CliAction::Run(opts) => {
        assert_eq!(opts.config.ledger_out.as_deref(), Some("out/run.ledger.postcard"));
      }
      other => panic!("expected Run action, got: {other:?}"),
    }

    let dev_act = parse_args(&args(&["dev", "cordis.yml", "--ledger-out", "dev.ledger.postcard"]), WorkerConfig::default()).expect("parse dev --ledger-out");
    match dev_act {
      CliAction::Dev(opts) => {
        assert_eq!(opts.config.ledger_out.as_deref(), Some("dev.ledger.postcard"));
      }
      other => panic!("expected Dev action, got: {other:?}"),
    }

    // Empty --ledger-out must be rejected.
    assert!(parse_args(&args(&["run", "--ledger-out", "  "]), WorkerConfig::default()).is_err(), "empty --ledger-out must fail parsing");

    // verify-ledger with optional --sig and repeatable --trust-key.
    let verify_act =
      parse_args(&args(&["verify-ledger", "runtime.ledger.postcard", "--sig", "custom.sig", "--trust-key", "k1.pk", "--trust-key", "k2.pk"]), WorkerConfig::default()).expect("parse verify-ledger");
    assert_eq!(
      verify_act,
      CliAction::VerifyLedger(VerifyLedgerOptions { ledger_path: "runtime.ledger.postcard".into(), sig_path: Some("custom.sig".into()), trust_keys: vec!["k1.pk".into(), "k2.pk".into()] })
    );

    // verify-ledger without positional <ledger> must fail.
    assert!(parse_args(&args(&["verify-ledger"]), WorkerConfig::default()).is_err(), "verify-ledger without ledger path must fail");
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn native_runtime_persists_unified_ledger_on_shutdown_and_verify_ledger_validates_and_rejects_tampering() {
    let dir = TempDir::new("ledger-e2e");
    let cfg_path = dir.path().join("cordis.yml");
    let wasm_path = dir.path().join("hello.wasm");
    let ledger_path = dir.path().join("nested").join("runtime.ledger.postcard");

    std::fs::write(&wasm_path, build_static_plugin_wasm(b"ok", b"ev")).unwrap();
    std::fs::write(&cfg_path, "- id: hello\n  name: ./hello.wasm\n").unwrap();

    let mut cfg = WorkerConfig {
      base_url: Some(dir.path().to_string_lossy().into_owned()),
      path: cfg_path.to_string_lossy().into_owned(),
      allow_unsigned_wasm: true,
      ledger_out: Some(ledger_path.to_string_lossy().into_owned()),
      ..WorkerConfig::default()
    };
    cfg.env.no_env = true;

    let svc = build_logger(&cfg).expect("build_logger");
    let penv = BTreeMap::new();
    let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot runtime");

    assert_eq!(rt.ledger_out(), Some(ledger_path.as_path()));
    assert!(!ledger_path.exists(), "ledger should not be written before shutdown");

    // Clean shutdown persists the unified ledger atomically.
    rt.shutdown().await;
    assert!(ledger_path.is_file(), "shutdown must persist ledger to {}", ledger_path.display());

    // 1. Persisted ledger decodes and contains include + wasm lifecycle events.
    let raw = std::fs::read(&ledger_path).expect("read persisted ledger");
    let decoded = IntegrityLedger::from_postcard_verified(&raw).expect("valid postcard ledger");
    let kinds: Vec<&str> = decoded.iter().map(|e| e.kind.as_str()).collect();
    assert!(kinds.contains(&"include.read"), "unified ledger must include include.read, got: {kinds:?}");
    assert!(kinds.contains(&"include.wasm.load"), "unified ledger must include include.wasm.load, got: {kinds:?}");
    assert!(kinds.contains(&"include.wasm.unload"), "unified ledger must include include.wasm.unload on shutdown, got: {kinds:?}");

    // 2. Unsigned `verify-ledger` succeeds and reports entry count + head hash.
    let unsigned_out =
      run_verify_ledger(&VerifyLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), sig_path: None, trust_keys: Vec::new() }).expect("unsigned verify-ledger must succeed");
    assert_eq!(unsigned_out.entry_count, decoded.total_count());
    assert_eq!(unsigned_out.head_hash, decoded.head());
    assert!(unsigned_out.signature_path.is_none());
    assert!(unsigned_out.signer_key_id.is_none());
    assert!(unsigned_out.to_string().contains("Verified integrity ledger"));

    // 3. Generate keypair and sign the persisted ledger with `run_sign_ledger`.
    let sk_path = dir.path().join("audit.sk");
    let pk_path = dir.path().join("audit.pk");
    let kg = run_keygen(&KeygenOptions { out_secret: sk_path.to_string_lossy().into_owned(), out_public: pk_path.to_string_lossy().into_owned(), force: true }).expect("keygen");

    // Fail closed when --trust-key is provided before any .sig exists.
    let missing_sig_err = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), sig_path: None, trust_keys: vec![pk_path.to_string_lossy().into_owned()] })
      .expect_err("missing .sig with --trust-key must fail closed");
    assert!(missing_sig_err.contains("read checkpoint"), "got: {missing_sig_err}");

    let signed = run_sign_ledger(&SignLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), secret_key_path: sk_path.to_string_lossy().into_owned(), out_path: None })
      .expect("sign persisted ledger");
    assert!(signed.signature_path.is_file());

    // 4. Signed `verify-ledger` with trusted public key succeeds.
    let verified = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), sig_path: None, trust_keys: vec![pk_path.to_string_lossy().into_owned()] })
      .expect("signed verify-ledger must succeed");
    assert_eq!(verified.entry_count, signed.entry_count);
    assert_eq!(verified.head_hash, signed.head_hash);
    assert_eq!(verified.signer_key_id, Some(kg.key_id));
    assert_eq!(verified.signature_path.as_deref(), Some(signed.signature_path.as_path()));
    assert!(verified.to_string().contains("Verified integrity ledger and checkpoint"));

    // 5. Passing --sig without --trust-key fails closed.
    let no_key_err =
      run_verify_ledger(&VerifyLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), sig_path: Some(signed.signature_path.to_string_lossy().into_owned()), trust_keys: Vec::new() })
        .expect_err("--sig without --trust-key must fail closed");
    assert!(no_key_err.contains("--trust-key"), "got: {no_key_err}");

    // 6. Untrusted public key fails closed.
    let other_sk = dir.path().join("other.sk");
    let other_pk = dir.path().join("other.pk");
    run_keygen(&KeygenOptions { out_secret: other_sk.to_string_lossy().into_owned(), out_public: other_pk.to_string_lossy().into_owned(), force: true }).expect("other keygen");
    let untrusted_err = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), sig_path: None, trust_keys: vec![other_pk.to_string_lossy().into_owned()] })
      .expect_err("untrusted key must fail verification");
    assert!(untrusted_err.contains("untrusted"), "got: {untrusted_err}");

    // 7. Tampering with a byte in the checkpoint .sig fails verification.
    let bad_sig_path = dir.path().join("tampered.sig");
    let mut bad_sig = std::fs::read(&signed.signature_path).unwrap();
    let last_idx = bad_sig.len() - 1;
    bad_sig[last_idx] ^= 0x01;
    std::fs::write(&bad_sig_path, &bad_sig).unwrap();
    assert!(
      run_verify_ledger(&VerifyLedgerOptions {
        ledger_path: ledger_path.to_string_lossy().into_owned(),
        sig_path: Some(bad_sig_path.to_string_lossy().into_owned()),
        trust_keys: vec![pk_path.to_string_lossy().into_owned()],
      })
      .is_err(),
      "tampered checkpoint signature must be rejected"
    );

    // 8. Tampering with a byte in the ledger fails both unsigned and signed verification.
    let bad_ledger_path = dir.path().join("tampered.ledger.postcard");
    let mut bad_ledger = raw.clone();
    let mid = bad_ledger.len() / 2;
    bad_ledger[mid] ^= 0x01;
    std::fs::write(&bad_ledger_path, &bad_ledger).unwrap();
    assert!(
      run_verify_ledger(&VerifyLedgerOptions { ledger_path: bad_ledger_path.to_string_lossy().into_owned(), sig_path: None, trust_keys: Vec::new() }).is_err(),
      "tampered ledger must be rejected in unsigned mode"
    );
    assert!(
      run_verify_ledger(&VerifyLedgerOptions {
        ledger_path: bad_ledger_path.to_string_lossy().into_owned(),
        sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
        trust_keys: vec![pk_path.to_string_lossy().into_owned()],
      })
      .is_err(),
      "tampered ledger must be rejected in signed mode"
    );

    // 9. Multi-key --trust-key succeeds when any provided trusted key matches the signer.
    let multi_verified = run_verify_ledger(&VerifyLedgerOptions {
      ledger_path: ledger_path.to_string_lossy().into_owned(),
      sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
      trust_keys: vec![other_pk.to_string_lossy().into_owned(), pk_path.to_string_lossy().into_owned()],
    })
    .expect("multi-key --trust-key verification must succeed when signer is in trust set");
    assert_eq!(multi_verified.signer_key_id, Some(kg.key_id));
  }

  #[tokio::test]
  async fn keygen_rollback_raw_secret_key_loading_and_unsupported_version_rejection() {
    use cordis_cli::runtime::diagnostics::integrity::{load_secret_key, load_secret_key_async};
    use cordis_integrity::{ML_DSA_65_SECRET_KEY_LEN, MlDsa65Keypair};

    let dir = TempDir::new("keygen-boundary");

    // 1. Rollback: if public-key write fails with force=false (e.g. out_public already exists),
    //    the newly created secret key must be removed.
    let sk_rollback = dir.path().join("rollback.sk");
    let pk_existing = dir.path().join("existing.pk");
    std::fs::write(&pk_existing, b"already-here").unwrap();
    let rollback_err = run_keygen(&KeygenOptions { out_secret: sk_rollback.to_string_lossy().into_owned(), out_public: pk_existing.to_string_lossy().into_owned(), force: false })
      .expect_err("keygen with force=false must fail when public key path already exists");
    assert!(rollback_err.contains("refusing to overwrite existing public key"), "unexpected error: {rollback_err}");
    assert!(!sk_rollback.exists(), "secret key must be rolled back when public key write fails");

    // 2. Raw ML_DSA_65_SECRET_KEY_LEN (4032-byte) secret key loads via both sync and async loaders.
    let kp = MlDsa65Keypair::generate().expect("generate keypair");
    let raw_bytes = kp.secret_key().try_to_bytes().expect("secret key bytes");
    assert_eq!(raw_bytes.len(), ML_DSA_65_SECRET_KEY_LEN);
    let raw_sk_path = dir.path().join("raw.sk");
    std::fs::write(&raw_sk_path, &raw_bytes).unwrap();

    let loaded_sync = load_secret_key(&raw_sk_path).expect("sync load of raw 4032-byte secret key");
    let loaded_async = load_secret_key_async(&raw_sk_path).await.expect("async load of raw 4032-byte secret key");
    assert_eq!(loaded_sync.try_to_bytes().expect("sync bytes"), raw_bytes);
    assert_eq!(loaded_async.try_to_bytes().expect("async bytes"), raw_bytes);

    // 3. Unsupported secret-key envelope version must be rejected cleanly by both loaders.
    #[derive(serde::Serialize)]
    struct BadVersionEnvelope {
      version: u16,
      secret_key_bytes: Vec<u8>,
    }
    let bad_env_bytes = postcard::to_allocvec(&BadVersionEnvelope { version: 99, secret_key_bytes: raw_bytes.to_vec() }).unwrap();
    assert_ne!(bad_env_bytes.len(), ML_DSA_65_SECRET_KEY_LEN);
    let bad_env_path = dir.path().join("bad-version.sk");
    std::fs::write(&bad_env_path, &bad_env_bytes).unwrap();

    let sync_err = load_secret_key(&bad_env_path).expect_err("sync loader must reject unsupported version");
    assert!(sync_err.contains("unsupported secret key version 99"), "got: {sync_err}");
    let async_err = load_secret_key_async(&bad_env_path).await.expect_err("async loader must reject unsupported version");
    assert!(async_err.contains("unsupported secret key version 99"), "got: {async_err}");
  }

  #[test]
  fn verify_ledger_enforces_trust_store_validity_windows_and_revocation() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use cordis_integrity::{MlDsa65Keypair, TrustStore};

    let dir = TempDir::new("ledger-trust-windows");
    let ledger_path = dir.path().join("run.ledger.postcard");
    let sk_path = dir.path().join("signer.sk");
    let pk_path = dir.path().join("signer.pk");

    // Create and persist a minimal valid ledger, then sign it.
    let mut ledger = IntegrityLedger::new();
    ledger.append_postcard("test.event", &"payload").expect("append ledger entry");
    let ledger_bytes = ledger.to_postcard().expect("serialize ledger");
    std::fs::write(&ledger_path, &ledger_bytes).unwrap();

    let kp = MlDsa65Keypair::generate().expect("generate keypair");
    std::fs::write(&sk_path, kp.secret_key().try_to_bytes().expect("sk bytes")).unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&sk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(&pk_path, kp.public_key().to_bytes()).unwrap();

    let signed =
      run_sign_ledger(&SignLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), secret_key_path: sk_path.to_string_lossy().into_owned(), out_path: None }).expect("sign ledger");

    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("system clock after epoch").as_secs();

    // 1. Expired key (`expires_at` in the past) must fail closed.
    let mut expired_store = TrustStore::new();
    expired_store.insert_with_window(kp.public_key().clone(), Some(1), Some(now.saturating_sub(60))).expect("insert expired key");
    let expired_path = dir.path().join("expired.truststore");
    std::fs::write(&expired_path, postcard::to_allocvec(&expired_store).expect("encode expired store")).unwrap();
    let expired_err = run_verify_ledger(&VerifyLedgerOptions {
      ledger_path: ledger_path.to_string_lossy().into_owned(),
      sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
      trust_keys: vec![expired_path.to_string_lossy().into_owned()],
    })
    .expect_err("expired trust store key must fail verification");
    assert!(expired_err.to_ascii_lowercase().contains("expired"), "expected expired error, got: {expired_err}");

    // 2. Not-yet-valid key (`not_before` in the future) must fail closed.
    let mut future_store = TrustStore::new();
    future_store.insert_with_window(kp.public_key().clone(), Some(now + 3600), Some(now + 7200)).expect("insert future key");
    let future_path = dir.path().join("future.truststore");
    std::fs::write(&future_path, postcard::to_allocvec(&future_store).expect("encode future store")).unwrap();
    let future_err = run_verify_ledger(&VerifyLedgerOptions {
      ledger_path: ledger_path.to_string_lossy().into_owned(),
      sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
      trust_keys: vec![future_path.to_string_lossy().into_owned()],
    })
    .expect_err("not-yet-valid trust store key must fail verification");
    assert!(future_err.to_ascii_lowercase().contains("not yet valid"), "expected not-yet-valid error, got: {future_err}");

    // 3. Revoked key must fail closed.
    let mut revoked_store = TrustStore::new();
    let key_id = revoked_store.insert_with_window(kp.public_key().clone(), Some(now.saturating_sub(60)), Some(now + 3600)).expect("insert key");
    revoked_store.revoke(key_id);
    let revoked_path = dir.path().join("revoked.truststore");
    std::fs::write(&revoked_path, postcard::to_allocvec(&revoked_store).expect("encode revoked store")).unwrap();
    let revoked_err = run_verify_ledger(&VerifyLedgerOptions {
      ledger_path: ledger_path.to_string_lossy().into_owned(),
      sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
      trust_keys: vec![revoked_path.to_string_lossy().into_owned()],
    })
    .expect_err("revoked trust store key must fail verification");
    assert!(revoked_err.to_ascii_lowercase().contains("revoked"), "expected revoked error, got: {revoked_err}");

    // 4. Active key within `[not_before, expires_at]` must succeed.
    let mut valid_store = TrustStore::new();
    valid_store.insert_with_window(kp.public_key().clone(), Some(now.saturating_sub(60)), Some(now + 3600)).expect("insert valid key");
    let valid_path = dir.path().join("valid.truststore");
    std::fs::write(&valid_path, postcard::to_allocvec(&valid_store).expect("encode valid store")).unwrap();
    let verified = run_verify_ledger(&VerifyLedgerOptions {
      ledger_path: ledger_path.to_string_lossy().into_owned(),
      sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
      trust_keys: vec![valid_path.to_string_lossy().into_owned()],
    })
    .expect("key within valid window must succeed");
    assert_eq!(verified.signer_key_id, Some(key_id));
  }
}
