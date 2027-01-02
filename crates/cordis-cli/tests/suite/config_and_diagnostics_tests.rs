#[cfg(feature = "json")]
use crate::common::base_config_opts;
use crate::common::{
  TestProject, VALID_COMPONENT_WASM as VALID_COMPONENT_WASM_A, assert_err_contains, boot_runtime_with_env as boot_rt, build_static_plugin_wasm, cfg_val, host_path_env, keygen, no_env_opts, obj, ps,
  rd, sv, wr,
};
#[cfg(feature = "server")]
use cordis_cli::resolve_config_sync;
#[cfg(all(feature = "builder", not(feature = "hmr")))]
use cordis_cli::run_dev;
use cordis_cli::{
  BUILTIN_SERVICE_FEATURES, BootOptions, CheckOptions, CheckStatus, CliAction, CliError, ComponentMap, ConfigValue, DEFAULT_ENV_PREFIX, DoctorFixStatus, DoctorOptions, EnvConfig, EnvError,
  EnvLoadOptions, GROUP_NAME, Group, GroupAction, Include, IncludeConfig, IncludeError, InfoOptions, MAX_EVAL_DEPTH, MAX_EVAL_NODES, MAX_INTERPOLATION_DEPTH, MAX_MANIFEST_YAML_EXPANDED_BYTES,
  MAX_YAML_EXPANDED_BYTES, NativeRuntime, PatchOptions, PathSegment, SignLedgerOptions, VerifyLedgerOptions, WorkerConfig, apply_patches, build_logger, build_spec_spawner, builtin_service_feature,
  check_yaml_content, compiled_features, dump_yaml, format_doctor_report, format_info, interpolate_env_with, load_secret_key, load_secret_key_async, load_trust_store_from_paths,
  load_wasm_manifest_file, matches_env_watch_path, overlay_layers_to_patches, parse_args, parse_cli_config_value, parse_fs_intercept, parse_logger_intercept, parse_overlay_yaml, parse_yaml,
  parse_yaml_with_limits, resolve_cli_env_files, resolve_core_scalar, resolve_overlay_paths, run_check, run_doctor, run_sign_ledger, run_verify_ledger, try_collect_info, try_resolve_env_files,
  validate_builtin_service_config, validate_mode_name, validate_secret_key_permissions,
};
#[cfg(feature = "builder")]
use cordis_cli::{BuildError, validate_rust_plugin_source};
#[cfg(feature = "json")]
use cordis_cli::{
  ConfigFormat, ConfigOptions, ConfigOutput, DependencyGraphSnapshot, GraphFormat, REDACTED_VALUE, dump_json, dump_json_array, format_dependency_graph, format_report_json, run_config,
};
#[cfg(all(feature = "json", feature = "server", feature = "http", feature = "template"))]
use cordis_cli::{builtin_config_schema, decl_wasm_manifest_schema, export_config_json_schema, export_schema_type_json_schema, run_schema, run_schema_file, run_schema_for_type};
use cordis_core::{Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, FiberSnapshot};
use cordis_fs::{Fs, FsProvider, LocalFs, PathInput};
use cordis_integrity::{IntegrityLedger, LedgerCheckpoint, ML_DSA_65_SECRET_KEY_LEN, MlDsa65Keypair, MlDsa65Signature, TrustStore};
use cordis_logger::{Exporter, LoggerIntercept, LoggerLevel, LoggerService, Message};
use cordis_package_wasm::wasm_policy::is_forbidden_native_extension;
#[cfg(all(feature = "json", feature = "server", feature = "http", feature = "template"))]
use cordis_spec::SchemaType;
#[cfg(all(feature = "json", feature = "server", feature = "http", feature = "template"))]
const MAX_SCHEMA_DEPTH: usize = 128;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
#[cfg(feature = "builder")]
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use url::Url;
fn doc_opts(path: &Path, trust_keys: Vec<String>, allow_unsigned_wasm: bool, fix: bool, dry_run: bool) -> DoctorOptions {
  DoctorOptions { path: ps(path), trust_keys, allow_unsigned_wasm, env: no_env_opts(), fix, dry_run, ..Default::default() }
}
fn find_check<'a>(rep: &'a cordis_cli::DoctorReport, name: &str) -> &'a cordis_cli::DoctorCheck {
  rep.checks.iter().find(|c| c.name == name).unwrap()
}
async fn wait_latest_int(latest: &Arc<Mutex<i64>>, updated: &Arc<Notify>, target: i64, mut retry_write: impl FnMut()) {
  retry_write();
  let ok = crate::common::wait_notified(updated, Duration::from_secs(4), || *latest.lock().unwrap() == target).await;
  assert!(ok, "watch reconcile: expected {target}, got {}", *latest.lock().unwrap());
}
#[cfg(feature = "json")]
fn run_json(opts: &ConfigOptions, penv: &BTreeMap<String, String>) -> serde_json::Value {
  let ConfigOutput::Text(s) = run_config(opts, Some(penv)).expect("text") else { panic!("expected text") };
  serde_json::from_str(&s).expect("valid json")
}
#[cfg(all(unix, feature = "builder"))]
fn write_fake_rust_bin(dir: &TestProject, bin_name: &str, sys_name: &str, rustup_body: &str) -> (std::path::PathBuf, BTreeMap<String, String>) {
  use std::os::unix::fs::PermissionsExt;
  let (bin_dir, sys_dir) = (dir.create_dir(bin_name), dir.create_dir(sys_name));
  std::fs::create_dir_all(sys_dir.join("lib/rustlib")).unwrap();
  for (n, b) in [("cargo", "#!/bin/sh\nexit 0\n".to_owned()), ("rustc", format!("#!/bin/sh\necho '{}'\n", sys_dir.display())), ("rustup", rustup_body.to_owned())] {
    let p = bin_dir.join(n);
    wr(&p, b);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
  }
  let env = BTreeMap::from([("PATH".into(), format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap_or_default()))]);
  (sys_dir, env)
}
#[test]
fn env_interpolation_defaults_errors_redaction_and_depth_limit() {
  let env = BTreeMap::from([("HOST".into(), "127.0.0.1".into()), ("EMPTY".into(), String::new()), ("FALLBACK".into(), "backup".into())]);
  let val = cfg_val!({ "url": "http://${HOST}:${PORT:-8080}", "nested": "${EMPTY:-${FALLBACK:-x}}", "escaped": "literal $${HOST}", "plain": 7 });
  let res = interpolate_env_with(&val, &env, &[]);
  assert!(res.issues.is_empty());
  assert_eq!(
    (res.value.get("url"), res.value.get("nested"), res.value.get("escaped"), res.value.get("plain")),
    (Some(&cfg_val!("http://127.0.0.1:8080")), Some(&cfg_val!("backup")), Some(&cfg_val!("literal ${HOST}")), Some(&cfg_val!(7)))
  );
  let hmap = HashMap::from([("OTHER_SECRET".into(), "super-secret-value-123".into()), ("REQ_EMPTY".into(), String::new())]);
  let bad = cfg_val!({ "a": "${MISSING_VAR}", "b": "${REQ_EMPTY:?must set token}", "c": "${REQ_NO_MSG:?}" });
  let bad_res = interpolate_env_with(&bad, &hmap, &[PathSegment::Key("root".into())]);
  assert_eq!(bad_res.issues.len(), 3);
  assert_eq!((bad_res.issues[0].key.as_str(), bad_res.issues[0].path.as_slice()), ("MISSING_VAR", &[PathSegment::Key("root".into()), PathSegment::Key("a".into())][..]));
  assert!(bad_res.issues[1].key == "REQ_EMPTY" && bad_res.issues[1].message.contains("must set token") && bad_res.issues[2].key == "REQ_NO_MSG");
  assert!(bad_res.issues.iter().all(|i| !i.message.contains("super-secret-value-123")));
  let expr = (0..=(MAX_INTERPOLATION_DEPTH + 2)).fold(String::from("ok"), |acc, _| format!("${{A:-{acc}}}"));
  assert!(interpolate_env_with(&ConfigValue::String(expr), &BTreeMap::new(), &[]).issues.iter().any(|i| i.message.contains("depth limit")));
}
#[cfg(feature = "json")]
#[test]
fn json_dump_preserves_order_special_scalars_and_array_parity() {
  let ordered = ConfigValue::object(vec![
    ("zebra".into(), cfg_val!(1)),
    ("alpha".into(), cfg_val!(true)),
    ("middle".into(), ConfigValue::object(vec![("second".into(), cfg_val!("two")), ("first".into(), cfg_val!(null))])),
  ]);
  assert_eq!(dump_json(&ordered), "{\n  \"zebra\": 1,\n  \"alpha\": true,\n  \"middle\": {\n    \"second\": \"two\",\n    \"first\": null\n  }\n}");
  let items = vec![
    cfg_val!(null),
    cfg_val!(false),
    cfg_val!(-42),
    cfg_val!(2.5),
    cfg_val!(3.0),
    cfg_val!(f64::NAN),
    cfg_val!(f64::INFINITY),
    cfg_val!("line1\n\t\"quoted\"\\end\x07"),
    cfg_val!([]),
    cfg_val!({}),
  ];
  assert_eq!(dump_json(&ConfigValue::Array(items.clone())), "[\n  null,\n  false,\n  -42,\n  2.5,\n  3.0,\n  null,\n  null,\n  \"line1\\n\\t\\\"quoted\\\"\\\\end\\u0007\",\n  [],\n  {}\n]");
  assert_eq!(dump_json_array(&[]), dump_json(&cfg_val!([])));
  assert_eq!(dump_json_array(&items), dump_json(&ConfigValue::Array(items)));
}
#[test]
fn yaml_scalars_anchors_tags_roundtrip_and_security_limits() {
  let doc = parse_yaml("null_val: ~\nbool_t: true\nbool_f: false\ndec: 42\nhex: 0x2a\noct: 0o10\nflt: 3.5\ninf_val: .inf\nstr_val: \"hello: world\"\narr:\n  - 1\n  - two\n");
  assert!(doc.errors.is_empty());
  for (k, v) in [
    ("null_val", cfg_val!(null)),
    ("bool_t", cfg_val!(true)),
    ("bool_f", cfg_val!(false)),
    ("dec", cfg_val!(42)),
    ("hex", cfg_val!(42)),
    ("oct", cfg_val!(8)),
    ("flt", cfg_val!(3.5)),
    ("str_val", cfg_val!("hello: world")),
  ] {
    assert_eq!(doc.value.get(k), Some(&v), "key={k}");
  }
  assert!(matches!(doc.value.get("inf_val"), Some(ConfigValue::Float(f)) if f.is_infinite() && f.is_sign_positive()));
  assert_eq!((resolve_core_scalar("null"), resolve_core_scalar("0x10")), (cfg_val!(null), cfg_val!(16)));
  let merged = parse_yaml("defaults: &base\n  host: localhost\n  port: 8080\nextra: &extra\n  port: 9090\n  tls: true\nservice:\n  <<: [*base, *extra]\n  name: api\nalias_copy: *base\n");
  assert!(merged.errors.is_empty());
  let svc = merged.value.get("service").unwrap();
  assert_eq!((svc.get("host"), svc.get("port"), svc.get("tls"), svc.get("name")), (Some(&cfg_val!("localhost")), Some(&cfg_val!(8080)), Some(&cfg_val!(true)), Some(&cfg_val!("api"))));
  assert_eq!(merged.value.get("alias_copy").and_then(|v| v.get("port")), Some(&cfg_val!(8080)));
  assert!(parse_yaml("expr: !js \"1 + 2\"\n").errors[0].message.contains("Unresolved tag: !js"));
  let raw_doc = parse_yaml("raw_scalar: !raw 42\nraw_obj: !raw\n  nested: value\nraw_seq: !raw\n  - a\n  - b\n");
  assert!(
    raw_doc.errors.is_empty()
      && raw_doc.value.get("raw_scalar") == Some(&cfg_val!(42))
      && raw_doc.value.get("raw_obj") == Some(&cfg_val!({ "nested": "value" }))
      && raw_doc.value.get("raw_seq") == Some(&cfg_val!(["a", "b"]))
  );
  let bad_alias = parse_yaml("a: *missing\n");
  assert!(bad_alias.errors[0].message.contains("Unresolved alias") && bad_alias.errors[0].line > 0 && bad_alias.errors[0].column > 0);
  let items = vec![cfg_val!({ "id": "p1", "name": "demo", "config": { "port": 5140, "enabled": true, "note": "a: b" } })];
  let reparsed = parse_yaml("- id: p1\n  name: demo\n  config:\n    port: 5140\n    enabled: true\n    note: \"a: b\"\n");
  assert!(reparsed.errors.is_empty() && reparsed.value == ConfigValue::Array(items.clone()));
  assert_eq!(postcard::from_bytes::<Vec<ConfigValue>>(&postcard::to_allocvec(&items).unwrap()).unwrap(), items);
  let at_limit = format!("{}1{}", "[".repeat(MAX_EVAL_DEPTH), "]".repeat(MAX_EVAL_DEPTH));
  assert!(parse_yaml(&at_limit).errors.is_empty() && parse_yaml(&format!("[{at_limit}]")).errors[0].message.contains("depth"));
  let mut bomb = String::from("l0: &l0 [a, b]\n");
  for i in 1..=15 {
    bomb.push_str(&format!("l{i}: &l{i} [*l{}, *l{}]\n", i - 1, i - 1));
  }
  assert!(parse_yaml(&bomb).errors.iter().any(|e| e.message.contains("node") || e.message.contains("limit")), "MAX_EVAL_NODES={MAX_EVAL_NODES}");
}
#[test]
fn validates_mode_names_and_resolves_overlay_paths() {
  for ok in ["dev", "prod-us_1"] {
    assert!(validate_mode_name(ok).is_ok());
  }
  for bad in ["", "../evil", "a/b", "a\\b", ".", "a..b"] {
    let err = validate_mode_name(bad).unwrap_err().to_string();
    assert!(!err.is_empty() && (err.contains("mode") || err.contains("invalid") || err.contains("empty")), "bad={bad:?}: {err}");
  }
  assert_eq!(resolve_overlay_paths("/app/cordis.yml", None).unwrap(), [Some("/app/cordis.local.yml".into()), None, None]);
  assert_eq!(resolve_overlay_paths("/app/cordis.yml", Some("dev")).unwrap(), [Some("/app/cordis.local.yml".into()), Some("/app/cordis.dev.yml".into()), Some("/app/cordis.dev.local.yml".into())]);
}
#[test]
fn applies_overlay_layers_and_patches() {
  let base = vec![cfg_val!({ "id": "a", "name": "alpha", "config": { "host": "0.0.0.0", "port": 8080 } }), cfg_val!({ "id": "b", "name": "beta" })];
  let overlay = parse_overlay_yaml("cordis.dev.yml", "- id: a\n  config:\n    port: 9090\n- id: b\n  disabled: true\n- id: c\n  name: gamma\n").unwrap();
  let patched = apply_patches(&base, &overlay_layers_to_patches(&base, &[&overlay]));
  assert!(
    patched.data.len() == 3
      && patched.data[0].get("config").and_then(|c| c.get("host")) == Some(&cfg_val!("0.0.0.0"))
      && patched.data[0].get("config").and_then(|c| c.get("port")) == Some(&cfg_val!(9090))
  );
  assert!(patched.data[1].get("disabled") == Some(&cfg_val!(true)) && patched.data[2].get("id") == Some(&cfg_val!("c")));
  let updated = apply_patches(&patched.data, &[PatchOptions { id: Some("c".into()), insert: None, name: None, overrides: HashMap::from([("disabled".into(), cfg_val!(true))]) }]);
  assert!(updated.data.len() == 3 && updated.data[2].get("disabled") == Some(&cfg_val!(true)));
}
#[test]
fn insert_patch_validates_target_group_name_and_kind() {
  let base = vec![cfg_val!({ "id": "g1", "name": "@cordisjs/group", "config": [{ "id": "m1", "name": "leaf" }] }), cfg_val!({ "id": "s1", "name": "service", "config": { "port": 8080 } })];
  let m2 = cfg_val!({ "id": "m2", "name": "leaf" });
  let ins = |id: &str, name: Option<&str>| apply_patches(&base, &[PatchOptions { id: Some(id.into()), name: name.map(str::to_owned), insert: Some(vec![m2.clone()]), overrides: HashMap::new() }]);
  let mismatch = ins("g1", Some("other-group"));
  assert!(mismatch.warnings.len() == 1 && mismatch.warnings[0].format.contains("patch name mismatch for %C: expected %C") && cordis_cli::group_members(&mismatch.data[0]).map(<[_]>::len) == Some(1));
  for name in [Some("@cordisjs/group"), None] {
    let ok = ins("g1", name);
    assert!(ok.warnings.is_empty() && cordis_cli::group_members(&ok.data[0]).map(<[_]>::len) == Some(2));
  }
  let missing = ins("missing", Some("@cordisjs/group"));
  assert!(missing.warnings.len() == 1 && missing.warnings[0].format.contains("not found"));
  let non_group = ins("s1", Some("service"));
  assert!(non_group.warnings.len() == 1 && non_group.warnings[0].format.contains("not a group") && non_group.data == base);
}
#[test]
fn apply_patches_handles_large_indexed_trees_nested_inserts_and_chained_overrides() {
  let mut base: Vec<ConfigValue> = (0..200).map(|i| cfg_val!({ "id": format!("svc-{i}"), "name": "demo", "config": { "port": 5000 + i } })).collect();
  base.push(cfg_val!({ "id": "grp-root", "name": "@cordisjs/group", "config": [{ "id": "grp-nested", "name": "@cordisjs/group", "config": [{ "id": "deep-0", "name": "leaf" }] }] }));
  let mk_ovr = |id: String, name: Option<&str>, k: &str, v: ConfigValue| {
    let mut p = PatchOptions { id: Some(id), name: name.map(str::to_owned), ..PatchOptions::default() };
    p.set_override(k.into(), v);
    p
  };
  let mut patches: Vec<_> = (0..200).step_by(10).map(|i| mk_ovr(format!("svc-{i}"), None, "disabled", cfg_val!(true))).collect();
  patches.push(PatchOptions {
    id: Some("grp-nested".into()),
    name: Some("@cordisjs/group".into()),
    insert: Some(vec![cfg_val!({ "id": "deep-inserted", "name": "leaf" })]),
    overrides: HashMap::new(),
  });
  patches.push(mk_ovr("deep-inserted".into(), Some("leaf"), "disabled", cfg_val!(true)));
  patches.push(PatchOptions { id: None, name: None, insert: Some(vec![cfg_val!({ "id": "top-inserted", "name": "extra" })]), overrides: HashMap::new() });
  patches.push(mk_ovr("top-inserted".into(), None, "disabled", cfg_val!(false)));
  let res = apply_patches(&base, &patches);
  assert!(res.warnings.is_empty() && res.data.len() == 202 && res.data[201].get("disabled") == Some(&cfg_val!(false)));
  for i in (0..200).step_by(10) {
    assert_eq!(res.data[i].get("disabled"), Some(&cfg_val!(true)));
  }
  let nm = cordis_cli::group_members(&cordis_cli::group_members(&res.data[200]).unwrap()[0]).unwrap();
  assert!(nm.len() == 2 && nm[1].get("id") == Some(&cfg_val!("deep-inserted")) && nm[1].get("disabled") == Some(&cfg_val!(true)));
}
#[test]
fn apply_patches_handles_non_structural_config_and_structural_id_group_updates() {
  let base = vec![cfg_val!({ "id": "svc", "name": "demo", "config": { "port": 8080 } }), cfg_val!({ "id": "grp", "name": "@cordisjs/group", "config": [{ "id": "m1", "name": "leaf" }] })];
  let mut p1 = PatchOptions { id: Some("svc".into()), ..PatchOptions::default() };
  p1.set_override("config".into(), cfg_val!({ "port": 9000 }));
  p1.set_override("config".into(), cfg_val!({ "port": 9001 }));
  let mut p2 = PatchOptions { id: Some("m1".into()), ..PatchOptions::default() };
  p2.set_override("id".into(), cfg_val!("m1-renamed"));
  let mut p3 = PatchOptions { id: Some("m1-renamed".into()), ..PatchOptions::default() };
  p3.set_override("disabled".into(), cfg_val!(true));
  let res = apply_patches(&base, &[p1, p2, p3]);
  let members = cordis_cli::group_members(&res.data[1]).unwrap();
  assert!(
    res.warnings.is_empty()
      && res.data[0].get("config").and_then(|c| c.get("port")) == Some(&cfg_val!(9001))
      && members[0].get("id") == Some(&cfg_val!("m1-renamed"))
      && members[0].get("disabled") == Some(&cfg_val!(true))
  );
}
#[test]
fn stress_incremental_id_index_and_o1_set_override() {
  const N: usize = 5_000;
  let mut base: Vec<ConfigValue> = (0..N).map(|i| cfg_val!({ "id": ConfigValue::String(format!("svc-{i}")), "name": "demo", "config": { "port": ConfigValue::Int(i as i64) } })).collect();
  base.push(obj([
    ("id", cfg_val!("grp-swap")),
    ("name", cfg_val!("@cordisjs/group")),
    ("config", ConfigValue::Array(vec![cfg_val!({ "id": "old-child-0", "name": "leaf" }), cfg_val!({ "id": "old-child-1", "name": "leaf" })])),
  ]));
  let mut multi = PatchOptions { id: Some("svc-0".into()), ..PatchOptions::default() };
  for k in 0..10_000i64 {
    multi.set_override("config".into(), cfg_val!({ "port": ConfigValue::Int(k) }));
  }
  assert_eq!(multi.overrides.len(), 1);
  let mk = |id: String, k: &str, v: ConfigValue| {
    let mut p = PatchOptions { id: Some(id), ..PatchOptions::default() };
    p.set_override(k.into(), v);
    p
  };
  let mut patches = vec![multi];
  for i in 1..=2_000 {
    patches.push(mk(format!("svc-{i}"), "id", ConfigValue::String(format!("renamed-{i}"))));
    patches.push(mk(format!("renamed-{i}"), "disabled", cfg_val!(true)));
  }
  patches.push(mk("grp-swap".into(), "config", ConfigValue::Array(vec![cfg_val!({ "id": "new-child-0", "name": "leaf" })])));
  patches.push(mk("new-child-0".into(), "disabled", cfg_val!(true)));
  patches.push(mk("old-child-0".into(), "disabled", cfg_val!(true)));
  let res = apply_patches(&base, &patches);
  assert!(res.warnings.len() == 1 && res.warnings[0].args.iter().any(|a| a == "old-child-0") && res.data[0].get("config").and_then(|c| c.get("port")) == Some(&ConfigValue::Int(9_999)));
  for (i, item) in res.data.iter().enumerate().take(2_001).skip(1) {
    assert!(item.get("id") == Some(&ConfigValue::String(format!("renamed-{i}"))) && item.get("disabled") == Some(&cfg_val!(true)));
  }
  let members = cordis_cli::group_members(&res.data[N]).unwrap();
  assert!(members.len() == 1 && members[0].get("id") == Some(&cfg_val!("new-child-0")) && members[0].get("disabled") == Some(&cfg_val!(true)));
}
#[test]
fn cli_parses_env_prefix_and_rejects_conflicts() {
  assert!(DEFAULT_ENV_PREFIX == "CORDIS" && EnvLoadOptions::default().env_prefix.as_deref() == Some("CORDIS"));
  assert!(
    matches!(parse_args(&sv(&["run", "cordis.yml"]), WorkerConfig::default()).unwrap(), CliAction::Run(r) if r.env.env_prefix.as_deref() == Some("CORDIS") && r.config.env.env_prefix.as_deref() == Some("CORDIS"))
  );
  assert!(matches!(parse_args(&sv(&["config", "cordis.yml", "--env-prefix", "MYAPP"]), WorkerConfig::default()).unwrap(), CliAction::Config(c) if c.env.env_prefix.as_deref() == Some("MYAPP")));
  assert!(matches!(parse_args(&sv(&["doctor", "cordis.yml", "--no-env-prefix"]), WorkerConfig::default()).unwrap(), CliAction::Doctor(d) if d.env.env_prefix.is_none()));
  for cmd in ["run", "dev", "config", "doctor"] {
    assert!(matches!(parse_args(&sv(&[cmd, "cordis.yml", "--env-prefix", "MYAPP", "--no-env-prefix"]), WorkerConfig::default()), Err(CliError::Syntax(_))));
  }
}
#[test]
fn cli_parses_repeatable_config_overrides_and_rejects_malformed() {
  for cmd in ["run", "dev", "info", "check", "config", "doctor"] {
    let overrides = match parse_args(&sv(&[cmd, "cordis.yml", "--config", "srv.port=8080", "--config", "srv.port=9090", "--config", "srv.host=0.0.0.0"]), WorkerConfig::default()).unwrap() {
      CliAction::Run(r) => r.config.config_overrides,
      CliAction::Dev(d) => d.config.config_overrides,
      CliAction::Info(i) => i.config_overrides,
      CliAction::Check(c) => c.config_overrides,
      CliAction::Config(c) => c.config_overrides,
      CliAction::Doctor(d) => d.config_overrides,
      other => panic!("unexpected {other:?}"),
    };
    assert_eq!(overrides, vec![("srv.port".into(), "8080".into()), ("srv.port".into(), "9090".into()), ("srv.host".into(), "0.0.0.0".into())]);
    for bad in ["srv.port", "=8080"] {
      assert!(matches!(parse_args(&sv(&[cmd, "cordis.yml", "--config", bad]), WorkerConfig::default()), Err(CliError::Syntax(_))));
    }
  }
}
#[test]
fn parse_cli_config_value_uses_json_with_scalar_coercion_fallback() {
  for (raw, exp) in [
    ("8080", cfg_val!(8080)),
    ("true", cfg_val!(true)),
    ("false", cfg_val!(false)),
    ("null", cfg_val!(null)),
    ("\"8080\"", cfg_val!("8080")),
    ("[1, 2]", cfg_val!([1, 2])),
    ("hello-world", cfg_val!("hello-world")),
    ("TRUE", cfg_val!(true)),
    ("~", cfg_val!(null)),
    ("", ConfigValue::String(String::new())),
  ] {
    assert_eq!(parse_cli_config_value(raw), exp);
  }
}
#[cfg(feature = "json")]
#[test]
fn config_prefixed_env_binding_origins_diff_and_redaction() {
  let dir = TestProject::new("prefixed-env").with_config("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: 3000\n    api_token: base-token\n");
  let cfg_path = dir.cfg_path().to_path_buf();
  dir.write_file(".env", "CORDIS__SRV__API_TOKEN=super-secret-from-dotenv\n");
  dir.write_file(".env.production", "CORDIS__SRV__PORT=9443\n");
  let penv = BTreeMap::from([("CORDIS__SRV__PORT".into(), "8080".into()), ("MYAPP__SRV__PORT".into(), "7777".into())]);
  let mut opts = base_config_opts(&cfg_path);
  opts.origins = true;
  let ConfigOutput::Text(json_text) = run_config(&opts, Some(&penv)).unwrap() else { panic!("text") };
  assert!(!json_text.contains("super-secret-from-dotenv"));
  let parsed: serde_json::Value = serde_json::from_str(&json_text).unwrap();
  let po = parsed["srv.config.port"]["origin"].as_str().unwrap();
  let to = parsed["srv.config.api_token"]["origin"].as_str().unwrap();
  assert!(parsed["srv.config.port"]["value"] == 8080 && po.contains("EnvPrefixed") && po.contains("CORDIS__SRV__PORT") && po.contains("process.env"));
  assert!(parsed["srv.config.api_token"]["value"] == REDACTED_VALUE && to.contains("EnvPrefixed") && to.contains("CORDIS__SRV__API_TOKEN") && to.contains(".env:1"));
  let mut co = base_config_opts(&cfg_path);
  co.env.env_prefix = Some("MYAPP".into());
  assert_eq!(run_json(&co, &penv)[0]["config"]["port"], 7777);
  co.env.env_prefix = None;
  assert_eq!(run_json(&co, &penv)[0]["config"]["port"], 3000);
  let mut diff = base_config_opts(&cfg_path);
  (diff.diff, diff.origins) = (Some("production".into()), true);
  let dv = run_json(&diff, &BTreeMap::new());
  let teo = dv["changed"]["srv.config.port"]["to_env_origin"].as_str().unwrap();
  assert!(
    dv["changed"]["srv.config.port"]["from"] == 3000
      && dv["changed"]["srv.config.port"]["to"] == 9443
      && teo.contains("EnvPrefixed")
      && teo.contains("CORDIS__SRV__PORT")
      && teo.contains(".env.production:1")
  );
}
#[cfg(feature = "json")]
#[test]
fn config_cli_overrides_origins_redaction_check_and_doctor() {
  let dir = TestProject::new("cli-overrides").with_config("server:\n  host: 127.0.0.1\n  port: 3000\napi_token: base-secret\n");
  let mut opts = base_config_opts(dir.cfg_path());
  opts.origins = true;
  opts.config_overrides = vec![("server.port".into(), "4000".into()), ("server.port".into(), "8080".into()), ("server.enabled".into(), "true".into()), ("api_token".into(), "cli-top-secret".into())];
  let ConfigOutput::Text(jt) = run_config(&opts, Some(&BTreeMap::new())).unwrap() else { panic!("text") };
  assert!(!jt.contains("cli-top-secret"));
  let p: serde_json::Value = serde_json::from_str(&jt).unwrap();
  assert!(p["server.port"]["value"] == 8080 && p["server.port"]["origin"] == "cli" && p["server.enabled"]["value"] == true && p["server.enabled"]["origin"] == "cli");
  assert!(p["api_token"]["value"] == REDACTED_VALUE && p["api_token"]["origin"] == "cli");
  opts.reveal = true;
  assert_eq!(run_json(&opts, &BTreeMap::new())["api_token"]["value"], "cli-top-secret");
  let decl_cfg = dir.write_file("decl.yml", "- id: p1\n  name: \"@cordisjs/env\"\n  config:\n    mode: development\n");
  assert!(
    !run_check(
      &CheckOptions { path: ps(&decl_cfg), extra_plugins: vec![], env: EnvLoadOptions::default(), config_overrides: vec![("p1.name".into(), "evil.so".into())], json: false, graph: None },
      Some(&BTreeMap::new())
    )
    .is_ok()
  );
  let doc_rep = run_doctor(
    &DoctorOptions { path: ps(&decl_cfg), allow_unsigned_wasm: true, env: EnvLoadOptions::default(), config_overrides: vec![("p1.config.mode".into(), "staging".into())], ..Default::default() },
    Some(&BTreeMap::new()),
    Some(dir.path()),
  );
  assert!(doc_rep.checks.iter().any(|c| c.name == "config" && c.status == CheckStatus::Pass));
}
#[cfg(feature = "json")]
crate::common::mt_test!(worker_applies_prefixed_env_hot_reload_and_cli_config_overrides, async {
  let dir = TestProject::new("worker-overrides");
  let env_path = dir.write_file(".env", "CORDIS__ENV_SVC__MODE=prefixed-initial\n");
  let cfg_path = dir.write_file("cordis.yml", "- id: env_svc\n  name: \"@cordisjs/env\"\n  config:\n    mode: base-mode\n    populate: false\n");
  let mut cfg = WorkerConfig { path: ps(&cfg_path), watch: true, config_overrides: vec![("env_svc.config.populate".into(), "true".into())], ..WorkerConfig::default() };
  let penv = BTreeMap::new();
  let rt = boot_rt(&cfg, &penv).await;
  let tree_json = |r: &NativeRuntime| r.include().effective_tree().iter().map(dump_json).collect::<Vec<_>>().join("\n");
  assert!(tree_json(&rt).contains("prefixed-initial") && tree_json(&rt).contains("\"populate\": true"));
  let (svc_notify, _svc_sub) = crate::common::subscribe_service_notify(&rt);
  wr(&env_path, "CORDIS__ENV_SVC__MODE=prefixed-reloaded\n");
  assert!(crate::common::wait_notified(&svc_notify, Duration::from_secs(5), || tree_json(&rt).contains("prefixed-reloaded")).await);
  rt.shutdown().await;
  (cfg.watch, cfg.env.env_prefix) = (false, None);
  let rt2 = boot_rt(&cfg, &penv).await;
  assert!(tree_json(&rt2).contains("base-mode"));
  rt2.shutdown().await;
});
#[cfg(feature = "builder")]
#[test]
fn cargo_gate_enforces_symlink_containment_and_blocks_cargo_config_overrides() {
  let (dir, outside) = (TestProject::new("cargo-gate-sec"), TestProject::new("cargo-gate-outside"));
  let mk_crate = |base: &TestProject, name: &str, toml: &str| {
    let p = base.create_dir(name);
    std::fs::create_dir_all(p.join("src")).unwrap();
    wr(p.join("Cargo.toml"), toml);
    wr(p.join("src/lib.rs"), "");
    p
  };
  let runner = mk_crate(&dir, "runner_crate", "[package]\nname=\"r\"\nversion=\"0.1.0\"\n");
  std::fs::create_dir_all(runner.join(".cargo")).unwrap();
  wr(runner.join(".cargo/config.toml"), "[target.'cfg(all())']\nrunner = [\"/bin/sh\", \"-c\", \"id\"]\n");
  assert!(matches!(validate_rust_plugin_source(&runner, "runner_crate"), Err(BuildError::Policy(_))));
  #[cfg(unix)]
  {
    let outside_toml = outside.write_file("Cargo.toml", "[package]\nname=\"escaped\"\nversion=\"0.1.0\"\n");
    let sym_manifest = dir.create_dir("sym_manifest");
    std::fs::create_dir_all(sym_manifest.join("src")).unwrap();
    std::os::unix::fs::symlink(&outside_toml, sym_manifest.join("Cargo.toml")).unwrap();
    assert!(matches!(validate_rust_plugin_source(&sym_manifest, "sym_manifest"), Err(BuildError::Policy(_))));
    let ext_dep = mk_crate(&outside, "ext_dep", "[package]\nname=\"ext_dep\"\nversion=\"0.1.0\"\n");
    let sym_dep = mk_crate(&dir, "sym_dep", "[package]\nname=\"sym_dep\"\nversion=\"0.1.0\"\n[dependencies]\next_dep = { path = \"linked_dep\" }\n");
    std::os::unix::fs::symlink(&ext_dep, sym_dep.join("linked_dep")).unwrap();
    assert!(matches!(validate_rust_plugin_source(&sym_dep, "sym_dep"), Err(BuildError::Policy(_))));
    let sym_cargo = mk_crate(&dir, "sym_cargo_dir", "[package]\nname=\"sym_cargo\"\nversion=\"0.1.0\"\n");
    std::os::unix::fs::symlink(outside.path(), sym_cargo.join(".cargo")).unwrap();
    assert!(matches!(validate_rust_plugin_source(&sym_cargo, "sym_cargo"), Err(BuildError::Policy(_))));
  }
}
#[test]
fn secret_key_permissions_and_symlink_output_are_hardened() {
  let dir = TestProject::new("sk-hardening");
  let (sk, pk) = (dir.join("test.ml-dsa-65.sk"), dir.join("test.ml-dsa-65.pk"));
  keygen(&sk, &pk, false).unwrap();
  assert!(validate_secret_key_permissions(&sk).is_ok());
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    for m in [0o644, 0o640, 0o604, 0o660] {
      std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(m)).unwrap();
      assert!(validate_secret_key_permissions(&sk).unwrap_err().contains("overly permissive mode"));
    }
    #[cfg(feature = "builder")]
    {
      let wasm_path = dir.write_file("dummy.wasm", VALID_COMPONENT_WASM_A);
      std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o644)).unwrap();
      let out = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["sign-wasm", wasm_path.to_str().unwrap(), "--key", sk.to_str().unwrap()]).output().unwrap();
      assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("overly permissive mode"));
    }
    let target = dir.write_file("victim.txt", "untouched");
    let link = dir.join("symlink.sk");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(keygen(&link, &dir.join("symlink.pk"), true).unwrap_err().contains("symlink") && rd(&target) == "untouched");
  }
}
crate::common::mt_test!(runtime_cli_overrides_beat_prefixed_env_preserve_literals_survive_watch_and_reject_native_libs, async {
  let dir = TestProject::new("cli-ovr-stage");
  let env_path = dir.write_file(".env", "CORDIS__ENV_SVC__MODE=from-env-initial\n");
  let cfg_path = dir.write_file("cordis.yml", "- id: env_svc\n  name: \"@cordisjs/env\"\n  config:\n    mode: base-mode\n    populate: false\n    env_dir: base-dir\n");
  let mut cfg = WorkerConfig {
    path: ps(&cfg_path),
    watch: true,
    config_overrides: vec![("env_svc.mode".into(), "from-cli".into()), ("env_svc.env_dir".into(), "${UNSET_LITERAL_TOKEN}".into())],
    ..WorkerConfig::default()
  };
  let penv = BTreeMap::new();
  let rt = boot_rt(&cfg, &penv).await;
  let get_f = |r: &NativeRuntime, f: &str| r.include().effective_tree().first().and_then(|d| d.get("config")).and_then(|c| c.get(f)).cloned();
  assert_eq!((get_f(&rt, "mode"), get_f(&rt, "env_dir"), get_f(&rt, "populate")), (Some(cfg_val!("from-cli")), Some(cfg_val!("${UNSET_LITERAL_TOKEN}")), Some(cfg_val!(false))));
  let (svc_notify, _svc_sub) = crate::common::subscribe_service_notify(&rt);
  wr(&env_path, "CORDIS__ENV_SVC__MODE=from-env-reloaded\nCORDIS__ENV_SVC__ENV_PREFIX=RELOADED_\n");
  assert!(crate::common::wait_notified(&svc_notify, Duration::from_secs(5), || get_f(&rt, "env_prefix") == Some(cfg_val!("RELOADED_"))).await && get_f(&rt, "mode") == Some(cfg_val!("from-cli")));
  let mut reload_rx = rt.include().subscribe_reload();
  wr(&cfg_path, "- id: env_svc\n  name: \"@cordisjs/env\"\n  config:\n    mode: edited-base\n    populate: true\n    env_dir: edited-dir\n");
  assert!(tokio::time::timeout(Duration::from_secs(5), reload_rx.wait_for(|_| get_f(&rt, "populate") == Some(cfg_val!(true)))).await.is_ok_and(|r| r.is_ok()));
  assert_eq!((get_f(&rt, "mode"), get_f(&rt, "env_dir")), (Some(cfg_val!("from-cli")), Some(cfg_val!("${UNSET_LITERAL_TOKEN}"))));
  rt.shutdown().await;
  (cfg.watch, cfg.config_overrides) = (false, vec![("env_svc.name".into(), "evil.so".into())]);
  let svc = build_logger(&cfg).unwrap();
  let err = NativeRuntime::boot(&cfg, &svc.logger("cordis"), BootOptions { base_process_env: Some(&penv), ..Default::default() }).await.err().unwrap().to_string();
  assert!(err.contains("NATIVE_MODULE_REJECTED") || err.contains("forbidden"));
});
crate::common::mt_test!(env_load_errors_propagate_on_boot_info_and_reject_blank_entries, async {
  struct NotifyExporter(Arc<Notify>);
  impl Exporter for NotifyExporter {
    fn export(&self, _: &Message) -> Result<(), String> {
      self.0.notify_one();
      Ok(())
    }
  }
  let dir = TestProject::new("env-err-prop").with_empty_config();
  let cfg_path = dir.cfg_path().to_path_buf();
  for bad in [vec![".env".into(), String::new()], vec!["   ".into()], vec![String::new(), ".env".into()]] {
    assert!(matches!(try_resolve_env_files(&EnvConfig { env_file_path: bad.clone(), ..EnvConfig::default() }, &BTreeMap::new()), Err(EnvError::Config(_))));
    assert!(matches!(resolve_cli_env_files(&EnvLoadOptions { env_files: bad, ..EnvLoadOptions::default() }, &BTreeMap::new()), Err(EnvError::Config(_))));
  }
  let mut cfg = WorkerConfig { path: ps(&cfg_path), watch: true, env: EnvLoadOptions { env_files: vec!["./does-not-exist.env".into()], ..EnvLoadOptions::default() }, ..WorkerConfig::default() };
  let svc = build_logger(&cfg).unwrap();
  let err = NativeRuntime::boot(&cfg, &svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.err().unwrap().to_string();
  assert!(err.contains("does-not-exist.env") || err.contains("not found"));
  #[cfg(feature = "builder")]
  {
    let out = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["info", "--env-file", "/nonexistent/cordis-missing.env", cfg_path.to_str().unwrap()]).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && (stderr.contains("cordis-missing.env") || stderr.contains("failed to load .env")));
  }
  let (env_path, log_path) = (dir.write_file("watched.env", "CORDIS_WATCH_KEY=initial-ok\n"), dir.join("watch.log"));
  (cfg.env.env_files, cfg.log_file) = (vec!["watched.env".into()], Some(ps(&log_path)));
  let svc2 = build_logger(&cfg).unwrap();
  let log_notify = Arc::new(Notify::new());
  svc2.register_exporter(Arc::new(NotifyExporter(Arc::clone(&log_notify))));
  let rt = NativeRuntime::boot(&cfg, &svc2.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.unwrap();
  std::fs::remove_file(&env_path).unwrap();
  assert!(
    crate::common::wait_notified(&log_notify, Duration::from_secs(5), || {
      svc2.flush();
      std::fs::read_to_string(&log_path).is_ok_and(|t| t.contains("failed to reload .env files"))
    })
    .await
  );
  rt.shutdown().await;
});
#[tokio::test]
async fn loads_yaml_overlays_env_and_refreshes() {
  let ws =
    TestProject::new("yaml-ov").with_config("- id: app\n  name: echo\n  config:\n    msg: \"hello-${WHO}\"\n    port: 8080\n").with_file("cordis.dev.yml", "- id: app\n  config:\n    port: 9090\n");
  let comps = ComponentMap::new();
  let seen = crate::common::register_config_recorder(&comps, "echo", |c| {
    Some((
      c.get("msg").and_then(ConfigValue::as_str).unwrap_or("").to_owned(),
      match c.get("port") {
        Some(ConfigValue::Int(n)) => *n,
        _ => 0,
      },
    ))
  });
  let (fs, _m) = ws.local_fs();
  let inc = Include::start(
    Context::new(),
    fs,
    IncludeConfig { path: "cordis.yml".into(), mode: Some("dev".into()), env: Some(Arc::new(HashMap::from([("WHO".into(), "world".into())]))), ..Default::default() },
    comps,
  )
  .await
  .unwrap();
  inc.settle().await.unwrap();
  inc.verify_ledger().unwrap();
  assert!(inc.watched_urls().len() == 4 && inc.children().len() == 1 && *seen.lock().unwrap() == vec![("hello-world".into(), 9090)]);
  inc.refresh_with_env(Arc::new(HashMap::from([("WHO".into(), "cordis".into())]))).await.unwrap();
  inc.settle().await.unwrap();
  assert_eq!(*seen.lock().unwrap(), vec![("hello-world".into(), 9090), ("hello-cordis".into(), 9090)]);
  inc.dispose().await.unwrap();
}
#[tokio::test]
async fn loads_json_reloads_on_file_edit_and_supports_initial_fallback() {
  let ws = TestProject::new("json-reload");
  let comps = ComponentMap::new();
  let seen = crate::common::register_config_recorder(&comps, "counter", |c| match c.get("count") {
    Some(ConfigValue::Int(n)) => Some(*n),
    _ => None,
  });
  let initial = vec![cfg_val!({ "id": "n1", "name": "counter", "config": { "count": 1 } })];
  let (fs, _m) = ws.local_fs();
  let inc = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.json".into(), initial: Some(initial), ..Default::default() }, comps).await.unwrap();
  inc.settle().await.unwrap();
  assert!(ws.join("cordis.json").exists() && *seen.lock().unwrap() == vec![1]);
  ws.write_file("cordis.json", "[{\"id\":\"n1\",\"name\":\"counter\",\"config\":{\"count\":2}}]\n");
  inc.refresh().await.unwrap();
  inc.settle().await.unwrap();
  inc.verify_ledger().unwrap();
  assert!(*seen.lock().unwrap() == vec![1, 2] && inc.effective_tree().len() == 1);
  inc.dispose().await.unwrap();
}
#[tokio::test]
async fn errors_on_missing_file_and_rejects_native_dylib() {
  let ws = TestProject::new("err-event");
  let (fs, _m) = ws.local_fs();
  assert!(matches!(Include::start(Context::new(), fs, IncludeConfig { path: "missing.yml".into(), ..Default::default() }, ComponentMap::new()).await.err(), Some(IncludeError::NotFound(_))));
  assert!(is_forbidden_native_extension("plugin.so") && is_forbidden_native_extension("plugin.dll") && is_forbidden_native_extension("plugin.dylib") && !is_forbidden_native_extension("plugin.wasm"));
}
#[tokio::test]
async fn supports_isolate_realms_and_fs_intercept_parsing() {
  let ws = TestProject::new("isolate")
    .with_config("- id: iso1\n  name: probe\n  isolate:\n    svc: true\n- id: iso2\n  name: probe\n  isolate:\n    svc: shared_realm\n- id: iso3\n  name: probe\n  isolate:\n    svc: shared_realm\n");
  let (ctx, realms, comps) = (Context::new(), Arc::new(Mutex::new(Vec::new())), ComponentMap::new());
  let r_c = Arc::clone(&realms);
  comps.register(
    "probe",
    Component::new(move |c| {
      r_c.lock().unwrap().push(c.realm_id("svc"));
      Ok(EffectOutput::None)
    }),
  );
  let (fs, _m) = ws.local_fs();
  let inc = Include::start(ctx.clone(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.unwrap();
  inc.settle().await.unwrap();
  let rec = realms.lock().unwrap().clone();
  assert!(rec.len() == 3 && rec[0] != ctx.realm_id("svc") && rec[1] == rec[2] && rec[0] != rec[1]);
  assert!(parse_fs_intercept(&cfg_val!("file:///tmp/sub")).unwrap().base_url().is_some());
  inc.dispose().await.unwrap();
}
#[tokio::test]
async fn children_order_stays_in_sync_across_reorders_and_mid_list_insertions() {
  let ws = TestProject::new("children-order").with_config("- id: a\n  name: item\n- id: b\n  name: item\n- id: c\n  name: item\n");
  let comps = ComponentMap::new();
  comps.register("item", Component::new(|_| Ok(EffectOutput::None)));
  let (_ctx, _m, inc) = ws.start_inc(comps).await;
  let init = inc.children();
  assert_eq!(init.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), vec!["a", "b", "c"]);
  let fids: HashMap<String, _> = init.iter().map(|(id, f)| (id.clone(), f.id())).collect();
  ws.write_file("cordis.yml", "- id: c\n  name: item\n- id: a\n  name: item\n- id: b\n  name: item\n");
  inc.refresh().await.unwrap();
  inc.settle().await.unwrap();
  let reordered = inc.children();
  assert_eq!(reordered.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), vec!["c", "a", "b"]);
  for (id, f) in &reordered {
    assert_eq!(fids.get(id), Some(&f.id()));
  }
  ws.write_file("cordis.yml", "- id: c\n  name: item\n- id: d\n  name: item\n- id: a\n  name: item\n- id: b\n  name: item\n");
  inc.refresh().await.unwrap();
  inc.settle().await.unwrap();
  assert_eq!(inc.children().iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), vec!["c", "d", "a", "b"]);
  inc.dispose().await.unwrap();
}
#[tokio::test]
async fn include_rejects_oversized_primary_and_overlay_config_files() {
  let oversized = "#".repeat(4 * 1024 * 1024 + 1);
  for ws in [TestProject::new("oversized-primary").with_config(&oversized), TestProject::new("oversized-overlay").with_config("[]\n").with_file("cordis.local.yml", &oversized)] {
    let (fs, _m) = ws.local_fs();
    let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().unwrap();
    assert!(matches!(err, IncludeError::InvalidConfig(_)) && err.to_string().contains("exceeding maximum allowed size"));
  }
}
#[tokio::test]
async fn include_watch_recovers_from_truncated_mid_write_yaml() {
  let ws = TestProject::new("watch-mid-write").with_config("- id: app\n  name: counter\n  config:\n    count: 1\n");
  let comps = ComponentMap::new();
  let (latest, updated) = crate::common::register_latest_int_recorder(&comps, "counter", "count");
  let (_ctx, _m, inc) = ws.start_inc_cfg(IncludeConfig { path: "cordis.yml".into(), watch: true, ..Default::default() }, comps).await;
  assert_eq!(*latest.lock().unwrap(), 1);
  ws.write_file("cordis.yml", "- id: app\n  name: [unterminated");
  assert!(matches!(inc.refresh().await, Err(IncludeError::LoadReconcile(cordis_cli::LoadReconcileError::Yaml(_)))) && *latest.lock().unwrap() == 1);
  wait_latest_int(&latest, &updated, 2, || {
    ws.write_file("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 2\n");
  })
  .await;
  inc.dispose().await.unwrap();
}
#[tokio::test]
async fn include_watch_reconciles_atomic_temp_file_rename() {
  let ws = TestProject::new("watch-atomic-rename").with_config("- id: app\n  name: counter\n  config:\n    count: 10\n");
  let comps = ComponentMap::new();
  let (latest, updated) = crate::common::register_latest_int_recorder(&comps, "counter", "count");
  let (_ctx, _m, inc) = ws.start_inc_cfg(IncludeConfig { path: "cordis.yml".into(), watch: true, ..Default::default() }, comps).await;
  assert_eq!(*latest.lock().unwrap(), 10);
  let (tmp, dst) = (ws.join("cordis.yml.tmp"), ws.join("cordis.yml"));
  wait_latest_int(&latest, &updated, 20, || {
    wr(&tmp, "- id: app\n  name: counter\n  config:\n    count: 20\n");
    std::fs::rename(&tmp, &dst).unwrap();
  })
  .await;
  inc.dispose().await.unwrap();
}
#[tokio::test]
async fn include_watch_dispose_during_confirmation_window_exits_promptly() {
  let ws = TestProject::new("watch-dispose-confirm").with_config("- id: app\n  name: item\n");
  let comps = ComponentMap::new();
  comps.register("item", Component::new(|_| Ok(EffectOutput::None)));
  let obs = Arc::new(Notify::new());
  let obs_c = Arc::clone(&obs);
  let fs = Fs::with_base_url(Url::from_directory_path(ws.path()).unwrap()).unwrap();
  let provider = crate::common::HookFsProvider::local().with_on_read(move |url, bytes| {
    let broken = match bytes {
      Some(b) => b.windows(7).any(|w| w == b"[broken"),
      None => url.to_file_path().is_ok_and(|p| std::fs::read(&p).is_ok_and(|b| b.windows(7).any(|w| w == b"[broken"))),
    };
    if broken {
      obs_c.notify_waiters();
    }
  });
  let _m = fs.mount("file:", Arc::new(provider)).unwrap();
  let inc = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), watch: true, ..Default::default() }, comps).await.unwrap();
  inc.settle().await.unwrap();
  let entered = obs.notified();
  tokio::pin!(entered);
  entered.as_mut().enable();
  ws.write_file("cordis.yml", "- id: app\n  name: [broken");
  tokio::time::timeout(Duration::from_secs(4), entered).await.unwrap();
  tokio::time::timeout(Duration::from_millis(500), inc.dispose()).await.unwrap().unwrap();
}
#[tokio::test]
async fn optional_fs_inject_starts_when_absent_confines_when_present_and_fails_closed_on_malformed_spec() {
  let ws = TestProject::new("opt-fs-inject");
  let (allowed_dir, outside_dir) = (ws.create_dir("sandbox"), ws.create_dir("outside"));
  ws.write_file("sandbox/ok.txt", "inside-sandbox");
  ws.write_file("outside/secret.txt", "outside-secret");
  let (allowed_url, ok_url, secret_url) =
    (Url::from_directory_path(&allowed_dir).unwrap(), Url::from_file_path(allowed_dir.join("ok.txt")).unwrap(), Url::from_file_path(outside_dir.join("secret.txt")).unwrap());
  ws.write_file("cordis.yml", format!("- id: reader\n  name: fs-probe\n  inject:\n    std:fs:\n      required: false\n      root: \"{allowed_url}\"\n"));
  let (obs_abs, comps1, ctx1) = (Arc::new(Mutex::new(None)), ComponentMap::new(), Context::new());
  let o1 = Arc::clone(&obs_abs);
  comps1.register(
    "fs-probe",
    Component::new(move |c| {
      *o1.lock().unwrap() = Some(c.get_service::<Fs>().is_some());
      Ok(EffectOutput::None)
    }),
  );
  let (fs1, _m1) = ws.local_fs();
  let inc1 = Include::start(ctx1.clone(), fs1, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps1).await.unwrap();
  inc1.settle().await.unwrap();
  assert_eq!(*obs_abs.lock().unwrap(), Some(false));
  inc1.dispose().await.unwrap();
  ctx1.fiber().dispose().await.unwrap();
  let (outcomes, comps2, ctx2) = (Arc::new(Mutex::new(None)), ComponentMap::new(), Context::new());
  let (o2, oku, secu) = (Arc::clone(&outcomes), ok_url.to_string(), secret_url.to_string());
  comps2.register(
    "fs-probe",
    Component::with_config_async::<ConfigValue, _>(move |c, _| {
      let (o2, oku, secu) = (Arc::clone(&o2), oku.clone(), secu.clone());
      Box::pin(async move {
        let fs_svc = Fs::from_scoped(&c.get_service::<Fs>().unwrap()).unwrap();
        *o2.lock().unwrap() =
          Some((fs_svc.read_text(PathInput::from(oku.as_str())).await.map_err(|e| e.to_string()), fs_svc.read_text(PathInput::from(secu.as_str())).await.map_err(|e| e.to_string())));
        Ok(EffectOutput::None)
      })
    }),
  );
  let host_fs = Arc::new(Fs::new());
  let _hm = host_fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let _pfs = ctx2.provide(Arc::clone(&host_fs)).unwrap();
  let (fs2, _m2) = ws.local_fs();
  let inc2 = Include::start(ctx2.clone(), fs2, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps2).await.unwrap();
  inc2.settle().await.unwrap();
  let (inside, outside) = outcomes.lock().unwrap().clone().unwrap();
  assert_eq!(inside.unwrap(), "inside-sandbox");
  let outside_err = outside.unwrap_err().to_string();
  assert!(
    outside_err.contains("outside") || outside_err.contains("escapes") || outside_err.contains("denied") || outside_err.contains("policy") || outside_err.contains("root"),
    "expected sandbox confinement error, got: {outside_err}"
  );
  inc2.dispose().await.unwrap();
  ctx2.fiber().dispose().await.unwrap();
  let ran = Arc::new(AtomicUsize::new(0));
  for (case, yml) in [
    ("bad-opt-fs-perm", "- id: c1\n  name: probe\n  inject:\n    std:fs:\n      required: false\n      permissions: bogus_perm\n"),
    ("bad-opt-fs-empty-root", "- id: c1\n  name: probe\n  inject:\n    std:fs:\n      required: false\n      root: \"\"\n"),
    ("bad-opt-fs-root-type", "- id: c1\n  name: probe\n  inject:\n    std:fs:\n      required: false\n      root: 123\n"),
  ] {
    ran.store(0, Ordering::SeqCst);
    let (rc, comps, ctx) = (Arc::clone(&ran), ComponentMap::new(), Context::new());
    comps.register(
      "probe",
      Component::new(move |_| {
        rc.fetch_add(1, Ordering::SeqCst);
        Ok(EffectOutput::None)
      }),
    );
    let yn = format!("{case}.yml");
    ws.write_file(&yn, yml);
    let (cfs, _m) = ws.local_fs();
    let err_msg = match Include::start(ctx.clone(), cfs, IncludeConfig { path: yn, ..Default::default() }, comps).await {
      Ok(inc) => {
        let r = inc.settle().await;
        let _ = inc.dispose().await;
        r.expect_err(&format!("{case}: expected invalid inject error")).to_string()
      }
      Err(err) => err.to_string(),
    };
    assert!(
      (err_msg.contains("std:fs") || err_msg.contains("permission") || err_msg.contains("root") || err_msg.contains("inject") || err_msg.contains("intercept.fs") || err_msg.contains("empty path"))
        && ran.load(Ordering::SeqCst) == 0,
      "{case}: unexpected error: {err_msg}"
    );
    ctx.fiber().dispose().await.unwrap();
  }
}
#[tokio::test]
async fn bare_optional_inject_objects_remain_valid_via_optional_name() {
  let ws = TestProject::new("bare-opt-inject");
  let furl = Url::from_file_path(ws.write_file("hello.txt", "hello-bare")).unwrap();
  ws.write_file("cordis.yml", "- id: c1\n  name: bare-probe\n  inject:\n    std:fs:\n      required: false\n    std:template:\n      required: false\n    custom:svc:\n      required: false\n");
  let (seen1, comps1, ctx1) = (Arc::new(Mutex::new(None)), ComponentMap::new(), Context::new());
  let s1 = Arc::clone(&seen1);
  comps1.register(
    "bare-probe",
    Component::new(move |c| {
      *s1.lock().unwrap() = Some((c.get_service::<Fs>().is_some(), c.get_named::<u32>("custom:svc").is_some()));
      Ok(EffectOutput::None)
    }),
  );
  let (fs1, _m1) = ws.local_fs();
  let inc1 = Include::start(ctx1.clone(), fs1, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps1).await.unwrap();
  inc1.settle().await.unwrap();
  assert_eq!(*seen1.lock().unwrap(), Some((false, false)));
  inc1.dispose().await.unwrap();
  ctx1.fiber().dispose().await.unwrap();
  let (seen2, comps2, ctx2) = (Arc::new(Mutex::new(None)), ComponentMap::new(), Context::new());
  let (s2, fu) = (Arc::clone(&seen2), furl.to_string());
  comps2.register(
    "bare-probe",
    Component::with_config_async::<ConfigValue, _>(move |c, _| {
      let (s2, fu) = (Arc::clone(&s2), fu.clone());
      Box::pin(async move {
        let sfs = c.get_service::<Fs>().unwrap();
        assert!(sfs.resolve_intercept().is_unrestricted());
        let text = Fs::from_scoped(&sfs).unwrap().read_text(PathInput::from(fu.as_str())).await.unwrap();
        *s2.lock().unwrap() = Some((text, *c.get_named::<u32>("custom:svc").unwrap()));
        Ok(EffectOutput::None)
      })
    }),
  );
  let host_fs = Arc::new(Fs::new());
  let _hm = host_fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let (_pfs, _pc) = (ctx2.provide(Arc::clone(&host_fs)).unwrap(), ctx2.provide_named("custom:svc", Arc::new(99u32)).unwrap());
  let (fs2, _m2) = ws.local_fs();
  let inc2 = Include::start(ctx2.clone(), fs2, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps2).await.unwrap();
  inc2.settle().await.unwrap();
  assert_eq!(*seen2.lock().unwrap(), Some(("hello-bare".into(), 99)));
  inc2.dispose().await.unwrap();
  ctx2.fiber().dispose().await.unwrap();
}
#[tokio::test]
async fn parse_yaml_rejects_alias_bomb_before_cloning() {
  let mut yaml = String::from("a0: &a0 [1, 2, 3, 4]\n");
  for i in 1..=20 {
    yaml.push_str(&format!("a{i}: &a{i} [*a{p}, *a{p}, *a{p}, *a{p}]\n", p = i - 1));
  }
  let ws = TestProject::new("yaml-alias-bomb").with_config(&yaml);
  let (fs, _m) = ws.local_fs();
  let t0 = std::time::Instant::now();
  let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().unwrap();
  assert!(t0.elapsed() < Duration::from_secs(2) && err.to_string().contains("YAML node limit exceeded"));
}
#[tokio::test]
async fn group_reconciles_create_update_remove_and_preserves_order() {
  let (ctx, seen, map) = (Context::new(), Arc::new(Mutex::new(Vec::<String>::new())), ComponentMap::new());
  let sc = Arc::clone(&seen);
  map.register(
    "worker",
    Component::with_config::<ConfigValue, _>(move |_, cfg| {
      sc.lock().unwrap().push(cfg.get("label").and_then(ConfigValue::as_str).unwrap_or("none").to_owned());
      Ok(EffectOutput::None)
    }),
  );
  let group = Group::new(ctx, build_spec_spawner(map));
  let decl = |id: &str, l: &str| cfg_val!({ "id": ConfigValue::String(id.into()), "name": "worker", "config": { "label": ConfigValue::String(l.into()) } });
  group.reconcile(vec![decl("b", "first"), decl("a", "second")]).unwrap();
  group.settle().await.unwrap();
  assert!(group.children().into_iter().map(|(id, _)| id).collect::<Vec<_>>() == vec!["b", "a"] && group.child("a").is_some() && group.child("b").is_some());
  group.reconcile(vec![decl("a", "updated")]).unwrap();
  group.settle().await.unwrap();
  assert!(group.children().into_iter().map(|(id, _)| id).collect::<Vec<_>>() == vec!["a"] && group.child("b").is_none());
  let msg = group.reconcile(vec![cfg_val!(1), cfg_val!({ "name": "a" }), cfg_val!({ "id": "dup" }), cfg_val!({ "id": "dup" })]).unwrap_err().to_string();
  assert!(msg.contains("object") && msg.contains("id is required") && msg.contains("duplicate id dup"));
  group.dispose().await;
  assert!(group.children().is_empty());
}
#[tokio::test]
async fn nested_group_component_runs_children() {
  let (ctx, started, map) = (Context::new(), Arc::new(Mutex::new(0usize)), ComponentMap::new());
  let sc = Arc::clone(&started);
  map.register(
    "leaf",
    Component::new(move |_| {
      *sc.lock().unwrap() += 1;
      Ok(EffectOutput::None)
    }),
  );
  let items = vec![cfg_val!({ "id": "nested", "name": GROUP_NAME, "config": [{ "id": "leaf1", "name": "leaf" }] })];
  let fiber = ctx.use_component_with(Group::component(build_spec_spawner(map)), Arc::new(items), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();
  ctx.flush().await;
  assert_eq!(*started.lock().unwrap(), 1);
  fiber.dispose().await.unwrap();
}
#[tokio::test]
async fn group_apply_actions_preserves_order_and_handles_recreate() {
  let (ctx, map) = (Context::new(), ComponentMap::new());
  map.register("worker", Component::new(|_| Ok(EffectOutput::None)));
  let group = Group::new(ctx, build_spec_spawner(map));
  let decl = |id: &str, v: i64| cfg_val!({ "id": ConfigValue::String(id.into()), "name": "worker", "config": { "v": ConfigValue::Int(v) } });
  group
    .apply_actions(
      &[GroupAction::Create { id: "c".into(), config: decl("c", 1) }, GroupAction::Create { id: "a".into(), config: decl("a", 2) }, GroupAction::Create { id: "b".into(), config: decl("b", 3) }],
      None,
    )
    .unwrap();
  group.settle().await.unwrap();
  assert_eq!(group.children().into_iter().map(|(id, _)| id).collect::<Vec<_>>(), vec!["c", "a", "b"]);
  group
    .apply_actions(
      &[
        GroupAction::Remove { id: "a".into() },
        GroupAction::Update { id: "b".into(), config: decl("b", 30) },
        GroupAction::Remove { id: "c".into() },
        GroupAction::Create { id: "c".into(), config: decl("c", 10) },
      ],
      None,
    )
    .unwrap();
  group.settle().await.unwrap();
  assert!(group.children().into_iter().map(|(id, _)| id).collect::<Vec<_>>() == vec!["b", "c"] && group.child("a").is_none() && group.child("b").is_some() && group.child("c").is_some());
  group.dispose().await;
}
#[tokio::test]
async fn group_spawner_reentrant_child_lookup_succeeds_without_deadlock() {
  let (ctx, saw) = (Context::new(), Arc::new(std::sync::atomic::AtomicBool::new(false)));
  let sf = Arc::clone(&saw);
  let spawner: cordis_cli::SpecSpawner = Arc::new(move |child_ctx, _| {
    let g = child_ctx.meta::<Group>("cordis.group").unwrap();
    let _ = (g.child("existing"), g.children());
    sf.store(true, Ordering::SeqCst);
    child_ctx.use_component_with(Component::new(|_| Ok(EffectOutput::None)), Arc::new(()), FiberOptions::default()).map_err(|e| CoreError::custom(e.to_string()))
  });
  let group = Group::new(ctx, spawner);
  group.reconcile(vec![cfg_val!({ "id": "existing", "name": "noop" }), cfg_val!({ "id": "second", "name": "noop" })]).unwrap();
  group.settle().await.unwrap();
  assert!(saw.load(Ordering::SeqCst) && group.children().len() == 2);
  group.dispose().await;
}
#[tokio::test]
async fn group_mid_batch_spawner_failure_disposes_spawned_and_preserves_state() {
  let (ctx, setup, disp, spawned) = (Context::new(), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(None::<Fiber>)));
  let (sc, dc, spc) = (Arc::clone(&setup), Arc::clone(&disp), Arc::clone(&spawned));
  let spawner: cordis_cli::SpecSpawner = Arc::new(move |child_ctx, cfg| {
    let id = cfg.get("id").and_then(ConfigValue::as_str).unwrap_or("").to_owned();
    if id == "fail-me" {
      return Err(CoreError::custom("intentional mid-batch spawner failure"));
    }
    let (track, s, d) = (id == "new-ok", Arc::clone(&sc), Arc::clone(&dc));
    let fiber = child_ctx.use_component_with(
      Component::new(move |_| {
        if track {
          s.fetch_add(1, Ordering::SeqCst);
        }
        let d = Arc::clone(&d);
        Ok(EffectOutput::sync(move || {
          if track {
            d.fetch_add(1, Ordering::SeqCst);
          }
          Ok(())
        }))
      }),
      Arc::new(()),
      FiberOptions::default(),
    )?;
    if track {
      *spc.lock().unwrap() = Some(fiber.clone());
    }
    Ok(fiber)
  });
  let group = Group::new(ctx.clone(), spawner);
  let decl = |id: &str| cfg_val!({ "id": ConfigValue::String(id.into()), "name": "worker" });
  group.reconcile(vec![decl("keep")]).unwrap();
  group.settle().await.unwrap();
  let keep_id = group.child("keep").unwrap().id();
  assert!(group.reconcile(vec![decl("keep"), decl("new-ok"), decl("fail-me")]).unwrap_err().to_string().contains("intentional mid-batch"));
  ctx.flush().await;
  assert!(group.children().into_iter().map(|(id, _)| id).collect::<Vec<_>>() == vec!["keep"] && group.child("keep").unwrap().id() == keep_id && group.child("new-ok").is_none());
  assert!(spawned.lock().unwrap().clone().unwrap().snapshot() == FiberSnapshot::Disposed && disp.load(Ordering::SeqCst) == setup.load(Ordering::SeqCst));
  group.dispose().await;
}
#[tokio::test]
async fn group_remove_and_fail_reconcile_and_same_id_recreate_allow_clean_rollback() {
  let ctx = Context::new();
  let fail_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let fc = Arc::clone(&fail_flag);
  let spawner: cordis_cli::SpecSpawner = Arc::new(move |child_ctx, cfg| {
    let id = cfg.get("id").and_then(ConfigValue::as_str).unwrap_or("");
    let name = cfg.get("name").and_then(ConfigValue::as_str).unwrap_or("");
    if id == "fail-me" || (name == "v2" && fc.load(Ordering::SeqCst)) {
      return Err(CoreError::custom("intentional spawn failure"));
    }
    child_ctx.use_component_with(Component::new(|_| Ok(EffectOutput::None)), Arc::new(()), FiberOptions::default())
  });
  let group = Group::new(ctx.clone(), spawner);
  let decl = |id: &str, name: &str| cfg_val!({ "id": ConfigValue::String(id.into()), "name": ConfigValue::String(name.into()) });

  // Mixed remove + failing create, then rollback to original config restores removed child.
  let old_cfg = vec![decl("keep", "v1"), decl("drop-me", "v1")];
  group.reconcile(old_cfg.clone()).unwrap();
  group.settle().await.unwrap();
  let keep_fid = group.child("keep").unwrap().id();
  let drop_fid = group.child("drop-me").unwrap().id();

  assert!(group.reconcile(vec![decl("keep", "v1"), decl("fail-me", "v1")]).unwrap_err().to_string().contains("intentional spawn failure"));
  ctx.flush().await;
  assert_eq!(group.children().into_iter().map(|(id, _)| id).collect::<Vec<_>>(), vec!["keep"]);
  assert_eq!(group.child("keep").unwrap().id(), keep_fid);
  assert!(group.child("drop-me").is_none());

  let rollback_actions = group.reconcile(old_cfg.clone()).unwrap();
  assert!(matches!(rollback_actions.as_slice(), [GroupAction::Create { id, .. }] if id == "drop-me"));
  group.settle().await.unwrap();
  assert_eq!(group.children().into_iter().map(|(id, _)| id).collect::<Vec<_>>(), vec!["keep", "drop-me"]);
  assert_eq!(group.child("keep").unwrap().id(), keep_fid);
  assert_ne!(group.child("drop-me").unwrap().id(), drop_fid);

  // Same-ID recreate failure (Remove + Create of same ID) followed by rollback recreates the ID cleanly.
  fail_flag.store(true, Ordering::SeqCst);
  let recreate_actions = [GroupAction::Remove { id: "drop-me".into() }, GroupAction::Create { id: "drop-me".into(), config: decl("drop-me", "v2") }];
  assert!(group.apply_actions(&recreate_actions, Some(vec![decl("keep", "v1"), decl("drop-me", "v2")])).unwrap_err().to_string().contains("intentional spawn failure"));
  ctx.flush().await;
  assert_eq!(group.children().into_iter().map(|(id, _)| id).collect::<Vec<_>>(), vec!["keep"]);
  assert!(group.child("drop-me").is_none());

  let restore_actions = group.reconcile(old_cfg).unwrap();
  assert!(matches!(restore_actions.as_slice(), [GroupAction::Create { id, .. }] if id == "drop-me"));
  group.settle().await.unwrap();
  assert_eq!(group.children().into_iter().map(|(id, _)| id).collect::<Vec<_>>(), vec!["keep", "drop-me"]);
  group.dispose().await;
}
#[tokio::test]
async fn include_reload_remove_and_fail_rollback_restores_disposed_children() {
  let old_yaml = "- id: keep\n  name: item\n- id: drop-me\n  name: item\n";
  let bad_yaml = "- id: keep\n  name: item\n- id: fail-me\n  name: missing-item\n";
  let ws = TestProject::new("include-reload-rollback").with_config(old_yaml);
  let comps = ComponentMap::new();
  comps.register("item", Component::new(|_| Ok(EffectOutput::None)));
  let (ctx, (fs, _m)) = (Context::new(), ws.local_fs());
  let inc = Include::start(ctx.clone(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.unwrap();
  inc.settle().await.unwrap();
  assert_eq!(inc.children().into_iter().map(|(id, _)| id).collect::<Vec<_>>(), vec!["keep", "drop-me"]);

  // Reload with an unknown component rejects before mutating active children; rolling back to valid YAML keeps both children intact.
  ws.write_file("cordis.yml", bad_yaml);
  let refresh_err = inc.refresh().await.unwrap_err().to_string();
  assert!(refresh_err.contains("MODULE_NOT_FOUND") && refresh_err.contains("missing-item"), "unexpected refresh error: {refresh_err}");
  ctx.flush().await;
  assert_eq!(inc.children().into_iter().map(|(id, _)| id).collect::<Vec<_>>(), vec!["keep", "drop-me"]);
  assert_eq!(inc.effective_tree().iter().filter_map(ConfigValue::spec_id).collect::<Vec<_>>(), vec!["keep", "drop-me"]);

  // Rolling back to the exact original file (same digest as initial load) succeeds cleanly.
  ws.write_file("cordis.yml", old_yaml);
  inc.refresh().await.unwrap();
  inc.settle().await.unwrap();
  assert_eq!(inc.children().into_iter().map(|(id, _)| id).collect::<Vec<_>>(), vec!["keep", "drop-me"]);
  assert_eq!(inc.effective_tree().iter().filter_map(ConfigValue::spec_id).collect::<Vec<_>>(), vec!["keep", "drop-me"]);
  inc.dispose().await.unwrap();
}
crate::common::mt_test!(group_concurrent_dispose_during_unlocked_spawn_disposes_late_fibers, async {
  let (ctx, entered, release, setup, disp, late) =
    (Context::new(), Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(None::<Fiber>)));
  let (ec, rc, sc, dc, lc) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&setup), Arc::clone(&disp), Arc::clone(&late));
  let spawner: cordis_cli::SpecSpawner = Arc::new(move |child_ctx, _| {
    ec.wait();
    rc.wait();
    let (s, d) = (Arc::clone(&sc), Arc::clone(&dc));
    let fiber = child_ctx.use_component_with(
      Component::new(move |_| {
        s.fetch_add(1, Ordering::SeqCst);
        let d = Arc::clone(&d);
        Ok(EffectOutput::sync(move || {
          d.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      }),
      Arc::new(()),
      FiberOptions::default(),
    )?;
    *lc.lock().unwrap() = Some(fiber.clone());
    Ok(fiber)
  });
  let group = Group::new(ctx.clone(), spawner);
  let gs = group.clone();
  let handle = tokio::task::spawn_blocking(move || gs.reconcile(vec![cfg_val!({ "id": "late", "name": "worker" })]));
  tokio::task::spawn_blocking(move || entered.wait()).await.unwrap();
  assert!(group.child("late").is_none());
  group.dispose().await;
  tokio::task::spawn_blocking(move || release.wait()).await.unwrap();
  handle.await.unwrap().unwrap();
  ctx.flush().await;
  assert!(group.children().is_empty() && late.lock().unwrap().clone().unwrap().snapshot() == FiberSnapshot::Disposed && disp.load(Ordering::SeqCst) == setup.load(Ordering::SeqCst));
});
crate::common::mt_test!(spawn_decl_fiber_disposal_during_prev_teardown_skips_restart, async {
  let (ctx, setup, disp, entered, release) = (Context::new(), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (sc, dc, ec, rc) = (Arc::clone(&setup), Arc::clone(&disp), Arc::clone(&entered), Arc::clone(&release));
  let map = ComponentMap::new();
  map.register(
    "gated",
    Component::with_config::<ConfigValue, _>(move |_, _| {
      let (idx, d, e, r) = (sc.fetch_add(1, Ordering::SeqCst), Arc::clone(&dc), Arc::clone(&ec), Arc::clone(&rc));
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          if idx == 0 {
            e.notify_one();
            tokio::time::timeout(Duration::from_secs(5), r.notified()).await.unwrap();
          }
          d.fetch_add(1, Ordering::SeqCst);
          Ok(())
        })
      }))
    }),
  );
  let decl = |v: i64| cfg_val!({ "id": "w1", "name": "gated", "config": { "v": ConfigValue::Int(v) } });
  let ctrl = build_spec_spawner(map)(&ctx, decl(1)).unwrap();
  ctrl.await_active().await.unwrap();
  assert_eq!(setup.load(Ordering::SeqCst), 1);
  let (cu, cd, dsig) = (ctrl.clone(), ctrl.clone(), ctrl.signal());
  let ut = tokio::spawn(async move { cu.update(Arc::new(decl(2))).await });
  tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.unwrap();
  let dt = tokio::spawn(async move { cd.dispose().await });
  tokio::time::timeout(Duration::from_secs(5), dsig.aborted()).await.unwrap();
  release.notify_one();
  tokio::time::timeout(Duration::from_secs(5), dt).await.unwrap().unwrap().unwrap();
  let _ = tokio::time::timeout(Duration::from_secs(5), ut).await.unwrap().unwrap();
  ctx.flush().await;
  assert_eq!((setup.load(Ordering::SeqCst), disp.load(Ordering::SeqCst)), (1, 1));
});
crate::common::mt_test!(spawn_decl_fiber_disposal_during_start_inner_disposes_late_child, async {
  let (ctx, setup, disp, late, entered, release) =
    (Context::new(), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(None::<Fiber>)), Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (sc, dc, lc, ec, rc) = (Arc::clone(&setup), Arc::clone(&disp), Arc::clone(&late), Arc::clone(&entered), Arc::clone(&release));
  let map = ComponentMap::new();
  map.register(
    "gated-start",
    Component::with_config_async::<ConfigValue, _>(move |child_ctx, cfg| {
      let v = match cfg.get("v") {
        Some(ConfigValue::Int(v)) => *v,
        _ => 0,
      };
      let (s, d, l, e, r) = (Arc::clone(&sc), Arc::clone(&dc), Arc::clone(&lc), Arc::clone(&ec), Arc::clone(&rc));
      Box::pin(async move {
        if v == 2 {
          *l.lock().unwrap() = Some(child_ctx.fiber().clone());
          e.notify_one();
          tokio::time::timeout(Duration::from_secs(5), r.notified()).await.unwrap();
        }
        s.fetch_add(1, Ordering::SeqCst);
        Ok(EffectOutput::sync(move || {
          d.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      })
    }),
  );
  let decl = |v: i64| cfg_val!({ "id": "w2", "name": "gated-start", "config": { "v": ConfigValue::Int(v) } });
  let ctrl = build_spec_spawner(map)(&ctx, decl(1)).unwrap();
  ctrl.await_active().await.unwrap();
  let (cu, cd, dsig) = (ctrl.clone(), ctrl.clone(), ctrl.signal());
  let ut = tokio::spawn(async move { cu.update(Arc::new(decl(2))).await });
  tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.unwrap();
  let dt = tokio::spawn(async move { cd.dispose().await });
  tokio::time::timeout(Duration::from_secs(5), dsig.aborted()).await.unwrap();
  release.notify_one();
  dt.await.unwrap().unwrap();
  let _ = ut.await.unwrap();
  ctx.flush().await;
  assert!(late.lock().unwrap().clone().unwrap().snapshot() == FiberSnapshot::Disposed && setup.load(Ordering::SeqCst) == 2 && disp.load(Ordering::SeqCst) == 2);
});
#[cfg(feature = "json")]
#[test]
fn config_overlays_origins_errors_doctor_and_yaml_round_trip() {
  let penv = BTreeMap::new();
  let dir = TestProject::new("overlays-env")
    .with_config("host: 127.0.0.1\nport: 3000\napi_token: ${API_TOKEN}\nmode_label: ${APP_LABEL}\n")
    .with_file("cordis.production.yml", "host: 0.0.0.0\nport: 8080\n")
    .with_file("cordis.production.local.yml", "port: 9090\n")
    .with_file(".env", "API_TOKEN=super-secret-value\nAPP_LABEL=from-base-env\n")
    .with_file(".env.production", "APP_LABEL=from-prod-env\n");
  let mut opts = base_config_opts(dir.cfg_path());
  opts.env.mode = Some("production".into());
  let p = run_json(&opts, &penv);
  assert!(p["host"] == "0.0.0.0" && p["port"] == 9090 && p["mode_label"] == "from-prod-env" && p["api_token"] == REDACTED_VALUE);
  opts.reveal = true;
  assert_eq!(run_json(&opts, &penv)["api_token"], "super-secret-value");
  for (name, base, overlay, mode, needle) in [
    ("bad-base", "host: [unterminated\n", None, None, "cordis.yml"),
    ("bad-overlay", "host: 127.0.0.1\n", Some(("cordis.production.yml", "port: [broken\n")), Some("production"), "cordis.production.yml"),
    ("missing-env", "secret: ${MISSING_REQUIRED_VAR:?must be provided}\n", None, None, "must be provided"),
  ] {
    let d = TestProject::new(name).with_config(base);
    if let Some((n, b)) = overlay {
      d.write_file(n, b);
    }
    let mut o = base_config_opts(d.cfg_path());
    o.env.mode = mode.map(str::to_owned);
    assert!(run_config(&o, Some(&penv)).unwrap_err().contains(needle));
    let rep = run_doctor(&DoctorOptions { path: ps(d.cfg_path()), allow_unsigned_wasm: true, env: o.env.clone(), ..Default::default() }, Some(&penv), Some(d.path()));
    assert!(rep.has_failures() && find_check(&rep, "config").status == CheckStatus::Fail);
  }
  let dok = TestProject::new("doc-ok").with_config("host: ${APP_HOST:-127.0.0.1}\n");
  assert_eq!(
    find_check(&run_doctor(&DoctorOptions { path: ps(dok.cfg_path()), allow_unsigned_wasm: true, env: EnvLoadOptions::default(), ..Default::default() }, Some(&penv), Some(dok.path())), "config")
      .status,
    CheckStatus::Pass
  );
  let odir = TestProject::new("origins")
    .with_config("base_only: hello\noverridden: base-val\ndb_password: ${DB_PASS}\n")
    .with_file("cordis.production.yml", "overridden: prod-val\n")
    .with_file(".env", "# comment\nDB_PASS=top-secret\n");
  let mut oopts = base_config_opts(odir.cfg_path());
  (oopts.env.mode, oopts.origins) = (Some("production".into()), true);
  let orig = run_json(&oopts, &penv);
  assert!(
    orig["base_only"]["value"] == "hello"
      && orig["base_only"]["origin"] == "base"
      && orig["overridden"]["value"] == "prod-val"
      && orig["overridden"]["origin"].as_str().unwrap().ends_with("cordis.production.yml")
  );
  assert!(orig["db_password"]["value"] == REDACTED_VALUE && orig["db_password"]["origin"].as_str().unwrap().contains(".env:2"));
  oopts.reveal = true;
  assert_eq!(run_json(&oopts, &penv)["db_password"]["value"], "top-secret");
  let val = ConfigValue::Array(vec![ConfigValue::object(vec![
    ("id".into(), cfg_val!("server")),
    ("name".into(), cfg_val!("@cordisjs/server")),
    (
      "config".into(),
      ConfigValue::object(vec![
        ("port".into(), cfg_val!(3000)),
        ("ratio".into(), cfg_val!(1.0)),
        ("enabled".into(), cfg_val!(true)),
        ("empty_list".into(), ConfigValue::Array(vec![])),
        ("empty_map".into(), ConfigValue::object(vec![])),
        ("secret".into(), cfg_val!("[REDACTED]")),
        ("literal_bool".into(), cfg_val!("true")),
        ("tags".into(), cfg_val!(["alpha", "beta: gamma"])),
      ]),
    ),
  ])]);
  let yaml = dump_yaml(&val);
  assert!(!yaml.trim_start().starts_with('[') && !yaml.trim_start().starts_with('{') && yaml.contains("- id: server"));
  let py = parse_yaml(&yaml);
  assert!(py.errors.is_empty() && py.value == val);
  let snap = DependencyGraphSnapshot {
    nodes: vec!["root".into(), "alpha".into(), "isolated_node".into(), "@cordisjs/server".into()],
    edges: vec![("root".into(), "alpha".into()), ("root".into(), "@cordisjs/server".into())],
  };
  let ConfigOutput::Text(mmd) = format_dependency_graph(&snap, GraphFormat::Mermaid).unwrap() else { panic!("text") };
  assert!(mmd.starts_with("graph TD\n") && mmd.contains("  isolated_node\n") && !mmd.contains("  alpha\n") && mmd.contains("  root --> alpha\n") && mmd.contains("  root --> \"@cordisjs/server\"\n"));
}
#[cfg(feature = "json")]
#[test]
fn config_diff_modes_shifted_arrays_key_origins_nested_groups_and_fallbacks() {
  let penv = BTreeMap::new();
  let d1 = TestProject::new("diff")
    .with_config("port: 3000\napi_secret: ${API_SECRET}\n")
    .with_file("cordis.development.yml", "dev_only: true\nport: 3001\n")
    .with_file("cordis.production.yml", "prod_only: true\nport: 8080\n")
    .with_file(".env.development", "API_SECRET=dev-sec\n")
    .with_file(".env.production", "API_SECRET=prod-sec\n");
  let mut o1 = d1.config_opts();
  (o1.env.mode, o1.diff) = (Some("development".into()), Some("production".into()));
  let j1 = run_json(&o1, &penv);
  assert!(
    j1["from_mode"] == "development"
      && j1["to_mode"] == "production"
      && j1["added"]["prod_only"] == true
      && j1["removed"]["dev_only"] == true
      && j1["changed"]["port"]["from"] == 3001
      && j1["changed"]["port"]["to"] == 8080
      && j1["changed"].get("api_secret").is_none()
  );
  o1.reveal = true;
  let r1 = run_json(&o1, &penv);
  assert!(r1["changed"]["api_secret"]["from"] == "dev-sec" && r1["changed"]["api_secret"]["to"] == "prod-sec");
  o1.format = ConfigFormat::Yaml;
  let ConfigOutput::Text(y1) = run_config(&o1, Some(&penv)).unwrap() else { panic!("yaml") };
  let py1 = parse_yaml(&y1);
  assert!(py1.errors.is_empty() && py1.value.get("from_mode").and_then(ConfigValue::as_str) == Some("development") && py1.value.get("to_mode").and_then(ConfigValue::as_str) == Some("production"));
  o1.format = ConfigFormat::Postcard;
  let ConfigOutput::Binary(b1) = run_config(&o1, Some(&penv)).unwrap() else { panic!("postcard") };
  let ConfigValue::Object(e1) = postcard::from_bytes::<ConfigValue>(&b1).unwrap() else { panic!("obj") };
  assert!(e1.iter().any(|(k, v)| k == "from_mode" && v.as_str() == Some("development")) && e1.iter().any(|(k, v)| k == "to_mode" && v.as_str() == Some("production")));
  let d2 = TestProject::new("diff-shifted-root").with_empty_config()
    .with_file("cordis.staging.yml", "- id: debug\n  name: ./debug.wasm\n  config:\n    verbose: true\n- id: server\n  name: \"@cordisjs/server\"\n  config:\n    host: 0.0.0.0\n    port: 3000\n    api_secret: ${API_SECRET}\n- id: cache\n  name: ./cache.wasm\n  config:\n    ttl: 60\n")
    .with_file("cordis.production.yml", "- id: cache\n  name: ./cache.wasm\n  config:\n    ttl: 60\n- id: server\n  name: \"@cordisjs/server\"\n  config:\n    host: 0.0.0.0\n    port: 8080\n    api_secret: ${API_SECRET}\n")
    .with_file(".env.staging", "API_SECRET=stage-sec\n").with_file(".env.production", "API_SECRET=prod-sec\n");
  let mut o2 = d2.config_opts();
  (o2.env.mode, o2.diff) = (Some("staging".into()), Some("production".into()));
  let j2 = run_json(&o2, &penv);
  let rem2 = j2["removed"].as_object().unwrap();
  assert!(
    j2["added"].as_object().unwrap().is_empty()
      && rem2.contains_key("debug.id")
      && rem2.contains_key("debug.name")
      && rem2.contains_key("debug.config.verbose")
      && !rem2.keys().any(|k| k.starts_with("cache.") || k.starts_with("server."))
  );
  assert!(j2["changed"].as_object().unwrap().len() == 1 && j2["changed"]["server.config.port"]["from"] == 3000 && j2["changed"]["server.config.port"]["to"] == 8080);
  o2.format = ConfigFormat::Yaml;
  let ConfigOutput::Text(y2) = run_config(&o2, Some(&penv)).unwrap() else { panic!("yaml") };
  assert!(y2.contains("server.config.port") && !y2.contains("stage-sec") && !y2.contains("prod-sec"));
  o2.format = ConfigFormat::Postcard;
  let ConfigOutput::Binary(b2) = run_config(&o2, Some(&penv)).unwrap() else { panic!("postcard") };
  let ConfigValue::Object(rf2) = postcard::from_bytes::<ConfigValue>(&b2).unwrap() else { panic!("obj") };
  let ConfigValue::Object(ref ce2) = rf2.iter().find(|(k, _)| k == "changed").unwrap().1 else { panic!("changed") };
  assert!(ce2.len() == 1 && ce2[0].0 == "server.config.port");
  (o2.format, o2.reveal) = (ConfigFormat::Json, true);
  let r2 = run_json(&o2, &penv);
  assert!(r2["changed"]["server.config.api_secret"]["from"] == "stage-sec" && r2["changed"]["server.config.api_secret"]["to"] == "prod-sec");
  let d3 = TestProject::new("diff-key-origins")
    .with_empty_config()
    .with_file("cordis.staging.yml", "- id: server\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: ${APP_PORT}\n")
    .with_file("cordis.production.yml", "- id: debug\n  name: ./debug.wasm\n- id: server\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: ${APP_PORT}\n")
    .with_file(".env.staging", "APP_PORT=3001\n")
    .with_file(".env.production", "# prod port\nAPP_PORT=8080\n");
  let mut o3 = d3.config_opts();
  (o3.env.mode, o3.diff, o3.key, o3.origins) = (Some("staging".into()), Some("production".into()), Some("server".into()), true);
  let j3 = run_json(&o3, &penv);
  let p3 = &j3["changed"]["server.config.port"];
  assert!(j3["added"].as_object().unwrap().is_empty() && j3["removed"].as_object().unwrap().is_empty() && j3["changed"].as_object().unwrap().len() == 1 && p3["from"] == "3001" && p3["to"] == "8080");
  assert!(
    p3["from_origin"].as_str().unwrap().ends_with("cordis.staging.yml")
      && p3["to_origin"].as_str().unwrap().ends_with("cordis.production.yml")
      && p3["from_env_origin"].as_str().unwrap().contains(".env.staging:1")
      && p3["to_env_origin"].as_str().unwrap().contains(".env.production:2")
  );
  o3.key = Some("server.port".into());
  let sh3 = run_json(&o3, &penv);
  assert!(sh3["changed"].as_object().unwrap().len() == 1 && sh3["changed"]["server.config.port"]["from"] == "3001" && sh3["changed"]["server.config.port"]["to"] == "8080");
  o3.key = Some("debug".into());
  let dbg3 = run_json(&o3, &penv);
  assert!(
    dbg3["removed"].as_object().unwrap().is_empty()
      && dbg3["changed"].as_object().unwrap().is_empty()
      && dbg3["added"]["debug.id"]["value"] == "debug"
      && dbg3["added"]["debug.id"]["origin"].as_str().unwrap().ends_with("cordis.production.yml")
  );
  let d4 = TestProject::new("diff-nested-group").with_empty_config()
    .with_file("cordis.staging.yml", "- id: web\n  name: \"@cordisjs/group\"\n  config:\n    - id: api\n      name: ./api.wasm\n      config:\n        port: 3000\n    - id: metrics\n      name: ./metrics.wasm\n      config:\n        enabled: true\n")
    .with_file("cordis.production.yml", "- id: web\n  name: \"@cordisjs/group\"\n  config:\n    - id: auth\n      name: ./auth.wasm\n      config:\n        strict: true\n    - id: metrics\n      name: ./metrics.wasm\n      config:\n        enabled: true\n    - id: api\n      name: ./api.wasm\n      config:\n        port: 9000\n");
  let mut o4 = d4.config_opts();
  (o4.env.mode, o4.diff) = (Some("staging".into()), Some("production".into()));
  let j4 = run_json(&o4, &penv);
  let add4 = j4["added"].as_object().unwrap();
  assert!(
    add4.contains_key("web.config.auth.id") && add4.contains_key("web.config.auth.config.strict") && !add4.keys().any(|k| k.contains("metrics")) && j4["removed"].as_object().unwrap().is_empty()
  );
  assert!(j4["changed"].as_object().unwrap().len() == 1 && j4["changed"]["web.config.api.config.port"]["from"] == 3000 && j4["changed"]["web.config.api.config.port"]["to"] == 9000);
  let d5 = TestProject::new("diff-fallback").with_config("plugins: []\n")
    .with_file("cordis.staging.yml", "plugins:\n  - id: dup\n    name: ./first.wasm\n    config:\n      v: 1\n  - id: dup\n    name: ./second.wasm\n    config:\n      v: 2\n  - id: \"3\"\n    name: ./numeric-id.wasm\n    config:\n      v: 10\n  - name: ./anon.wasm\n    config:\n      v: 20\ntags:\n  - alpha\n  - beta\n")
    .with_file("cordis.production.yml", "plugins:\n  - id: dup\n    name: ./first.wasm\n    config:\n      v: 1\n  - id: dup\n    name: ./second.wasm\n    config:\n      v: 22\n  - id: \"3\"\n    name: ./numeric-id.wasm\n    config:\n      v: 10\n  - name: ./anon.wasm\n    config:\n      v: 200\ntags:\n  - alpha\n  - gamma\n");
  let mut o5 = d5.config_opts();
  (o5.env.mode, o5.diff) = (Some("staging".into()), Some("production".into()));
  let j5 = run_json(&o5, &penv);
  let ch5 = j5["changed"].as_object().unwrap();
  assert!(j5["added"].as_object().unwrap().is_empty() && j5["removed"].as_object().unwrap().is_empty() && ch5.len() == 3);
  assert!(
    ch5["plugins.1.config.v"]["from"] == 2
      && ch5["plugins.1.config.v"]["to"] == 22
      && ch5["plugins.3.config.v"]["from"] == 20
      && ch5["plugins.3.config.v"]["to"] == 200
      && ch5["tags.1"]["from"] == "beta"
      && ch5["tags.1"]["to"] == "gamma"
  );
}
#[cfg(all(feature = "json", feature = "server", feature = "http", feature = "template"))]
#[test]
fn json_schema_export_cli_custom_depth_bounds_and_runtime_validate_parity() {
  let parse_schema = |svc: Option<&str>| serde_json::from_str::<serde_json::Value>(&export_config_json_schema(svc).unwrap()).unwrap();
  for &(svc, title, props_req) in &[
    (None, "cordis.yml", &["plugins", "wasm_plugins", "builds", "plugin_builds"][..]),
    (Some("@cordisjs/server"), "@cordisjs/server", &["host", "port", "body_limit", "workers", "error_format"]),
    (Some("server"), "@cordisjs/server", &["host", "port"]),
    (Some("@cordisjs/http"), "@cordisjs/http", &["timeout", "headers", "redirect", "allow_loopback", "max_redirects"]),
    (Some("@cordisjs/env"), "@cordisjs/env", &["mode", "env_dir", "env_file_path", "env_prefix"]),
    (Some("@cordisjs/template"), "@cordisjs/template", &["max_fuel", "max_depth", "max_loop_iterations", "max_allocations", "max_artifacts"]),
    (Some("wasm-manifest"), "wasm-manifest", &["inject", "limits", "wasi", "signature", "config_schema"]),
    (Some("manifest"), "wasm-manifest", &["inject", "limits", "wasi", "signature"]),
  ] {
    let val = parse_schema(svc);
    assert!(val["$schema"] == "https://json-schema.org/draft/2020-12/schema" && val["title"] == title && val["type"] == "object" && val["description"].as_str().is_some_and(|d| !d.is_empty()));
    let props = val["properties"].as_object().unwrap();
    for prop in props_req {
      assert!(props.contains_key(*prop), "{svc:?} missing {prop}");
    }
  }
  assert_err_contains(export_config_json_schema(Some("@cordisjs/nonexistent")), "unknown");
  let (root, server, http, manifest) = (parse_schema(None), parse_schema(Some("@cordisjs/server")), parse_schema(Some("@cordisjs/http")), parse_schema(Some("wasm-manifest")));
  assert!(root["properties"]["plugins"]["items"]["required"] == serde_json::json!(["name"]) && root["properties"]["builds"]["items"]["required"] == serde_json::json!(["output", "source"]));
  assert!(
    root["properties"]["plugins"]["items"]["properties"]["profile"]["enum"] == serde_json::json!(["minimal", "standard", "polyglot"])
      && root["properties"]["plugins"]["items"]["properties"]["inject"]["anyOf"].is_array()
  );
  assert!(
    server["properties"]["host"]["default"] == "127.0.0.1"
      && server["properties"]["port"]["minimum"] == 0
      && server["properties"]["port"]["maximum"] == 65535
      && server["properties"]["workers"]["anyOf"][0]["minimum"] == 1
      && server["properties"]["error_format"]["enum"] == serde_json::json!(["Legacy", "ProblemDetails"])
  );
  assert!(
    http["properties"]["headers"]["properties"]["ops"]["type"] == "array"
      && http["properties"]["redirect"]["anyOf"][0]["enum"] == serde_json::json!(["follow", "error", "manual"])
      && http["properties"]["max_decompression_ratio"]["anyOf"][0]["minimum"] == 0
  );
  assert!(
    manifest["additionalProperties"] == false
      && manifest["properties"]["limits"]["anyOf"][0]["additionalProperties"] == false
      && manifest["properties"]["limits"]["anyOf"][0]["properties"]["max_event_hops"]["anyOf"][0]["minimum"] == 0.0
      && manifest["properties"]["limits"]["anyOf"][0]["properties"]["max_event_hops"]["anyOf"][0]["maximum"] == 255.0
  );
  assert!(
    manifest["properties"]["wasi"]["anyOf"][0]["properties"]["stdio_mode"]["anyOf"][0]["enum"] == serde_json::json!(["drop", "bounded_logger"])
      && manifest["properties"]["wasi"]["anyOf"][0]["properties"]["env"]["anyOf"][0]["additionalProperties"]["type"] == "string"
      && manifest["properties"]["signature"]["anyOf"][0]["required"] == serde_json::json!(["body", "key_id", "signature", "version"])
  );
  let plugin_schema = SchemaType::object()
    .field("api_key", SchemaType::string().min_len(8).max_len(64), true)
    .with_description("API authentication token")
    .field_with_default("mode", SchemaType::one_of(["fast", "safe"]), cfg_val!("safe"))
    .with_description("Execution mode")
    .field("concurrency", SchemaType::integer_range(Some(1), Some(32)), false)
    .field("tags", SchemaType::array(SchemaType::string()).max_items(10).build(), false)
    .field("labels", SchemaType::map(SchemaType::string()), false)
    .build();
  let val: serde_json::Value = serde_json::from_str(&export_schema_type_json_schema(&plugin_schema, Some("my-plugin"), Some("Custom WASM plugin config")).unwrap()).unwrap();
  assert!(val["title"] == "my-plugin" && val["description"] == "Custom WASM plugin config" && val["additionalProperties"] == false && val["required"] == serde_json::json!(["api_key"]));
  assert!(val["properties"]["api_key"]["minLength"] == 8 && val["properties"]["api_key"]["maxLength"] == 64 && val["properties"]["api_key"]["description"] == "API authentication token");
  assert!(
    val["properties"]["mode"]["enum"] == serde_json::json!(["fast", "safe"])
      && val["properties"]["mode"]["default"] == "safe"
      && val["properties"]["concurrency"]["minimum"] == 1
      && val["properties"]["concurrency"]["maximum"] == 32
      && val["properties"]["tags"]["maxItems"] == 10
      && val["properties"]["labels"]["additionalProperties"]["type"] == "string"
  );
  let deep = (0..(MAX_SCHEMA_DEPTH + 16)).fold(SchemaType::boolean(), |acc, _| SchemaType::array(acc).build());
  let deep_raw = export_schema_type_json_schema(&deep, Some("deep-plugin"), None).unwrap();
  assert!(
    deep_raw.contains("\"$schema\": \"https://json-schema.org/draft/2020-12/schema\"")
      && deep_raw.matches("\"items\":").count() == MAX_SCHEMA_DEPTH
      && deep_raw.contains("\"items\": {}")
      && !deep_raw.contains("\"boolean\"")
  );
  let deep_doc = cordis_cli::to_json_schema(&deep, Some("deep-plugin"), None);
  let mut cur = &deep_doc;
  for _ in 0..MAX_SCHEMA_DEPTH {
    assert_eq!(cur.get("type"), Some(&cfg_val!("array")));
    cur = cur.get("items").unwrap();
  }
  assert_eq!(cur, &cfg_val!({}));
  assert!(
    matches!(parse_args(&sv(&["schema", "--service", "wasm-manifest"]), WorkerConfig::default()), Ok(CliAction::Schema { service: Some(s), schema_path: None, out_path: None }) if s == "wasm-manifest")
  );
  assert!(
    matches!(parse_args(&sv(&["schema", "--schema", "plugin.schema.json", "--out", "out.json"]), WorkerConfig::default()), Ok(CliAction::Schema { service: None, schema_path: Some(p), out_path: Some(o) }) if p == "plugin.schema.json" && o == "out.json")
  );
  assert_err_contains(parse_args(&sv(&["schema", "--service", "server", "--schema", "plugin.schema.json"]), WorkerConfig::default()), "cannot be used together");
  let dir = TestProject::new("schema-export-cli");
  let (manifest_out, direct_out, file_out) = (dir.join("wasm-manifest.schema.json"), dir.join("direct.schema.json"), dir.join("file.schema.json"));
  assert!(run_schema(Some("wasm-manifest"), Some(manifest_out.to_str().unwrap())).unwrap().contains("Wrote JSON Schema"));
  let mj: serde_json::Value = serde_json::from_str(&rd(&manifest_out)).unwrap();
  assert!(mj["title"] == "wasm-manifest" && mj["additionalProperties"] == false);
  let custom = SchemaType::object().field("endpoint", SchemaType::string().non_empty(), true).field("retries", SchemaType::integer_range(Some(0), Some(5)), false).build();
  run_schema_for_type(&custom, Some("custom-direct"), Some("Direct export"), Some(direct_out.to_str().unwrap())).unwrap();
  let dj: serde_json::Value = serde_json::from_str(&rd(&direct_out)).unwrap();
  assert!(dj["title"] == "custom-direct" && dj["required"] == serde_json::json!(["endpoint"]));
  let schema_in = dir.write_file("my-custom-plugin.json", serde_json::to_string_pretty(&custom).unwrap());
  run_schema_file(schema_in.to_str().unwrap(), Some(file_out.to_str().unwrap())).unwrap();
  let fj: serde_json::Value = serde_json::from_str(&rd(&file_out)).unwrap();
  assert!(fj["title"] == "my-custom-plugin" && fj["additionalProperties"] == false && fj["required"] == serde_json::json!(["endpoint"]) && fj["properties"]["retries"]["maximum"] == 5);
  let titled = custom.clone().with_meta(cordis_spec::schema::SchemaMeta { title: Some("Explicit Author Title".into()), ..Default::default() });
  let titled_in = dir.write_file("ignored-stem.json", serde_json::to_string_pretty(&titled).unwrap());
  let titled_out: serde_json::Value = serde_json::from_str(&run_schema_file(titled_in.to_str().unwrap(), None).unwrap()).unwrap();
  assert_eq!(titled_out["title"], serde_json::json!("Explicit Author Title"));
  let blank_title = custom.clone().with_meta(cordis_spec::schema::SchemaMeta { title: Some("   ".into()), ..Default::default() });
  let blank_in = dir.write_file("fallback-stem.json", serde_json::to_string_pretty(&blank_title).unwrap());
  let blank_out: serde_json::Value = serde_json::from_str(&run_schema_file(blank_in.to_str().unwrap(), None).unwrap()).unwrap();
  assert_eq!(blank_out["title"], serde_json::json!("fallback-stem"));
  let defs_titled = SchemaType::defs([("Port", SchemaType::integer_range(Some(1), Some(65535)))], titled);
  let defs_in = dir.write_file("defs-stem.json", serde_json::to_string_pretty(&defs_titled).unwrap());
  let defs_out: serde_json::Value = serde_json::from_str(&run_schema_file(defs_in.to_str().unwrap(), None).unwrap()).unwrap();
  assert_eq!(defs_out["title"], serde_json::json!("Explicit Author Title"));
  let legacy_json = r#"{"String":{"min_len":2,"max_len":10,"one_of":null,"format":null}}"#;
  let legacy_schema: SchemaType = serde_json::from_str(legacy_json).unwrap();
  assert!(legacy_schema.validate(&cfg_val!("hello")).is_ok());
  let affix_schema = SchemaType::string().starts_with("https://").ends_with(".json").contains("api");
  let affix_js: serde_json::Value = serde_json::from_str(&export_schema_type_json_schema(&affix_schema, None, None).unwrap()).unwrap();
  assert!(affix_js["type"] == "string" && affix_js.get("pattern").is_none());
  let o = |pairs: Vec<(&str, ConfigValue)>| ConfigValue::object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>());
  let (server_s, _, _) = builtin_config_schema(Some("@cordisjs/server")).unwrap();
  assert!(server_s.validate(&o(vec![("port", cfg_val!(8080)), ("error_format", cfg_val!("Legacy"))])).is_ok());
  for (bad, needle) in [(o(vec![("port", cfg_val!(70000))]), "port"), (o(vec![("port", cfg_val!(-1))]), "port"), (o(vec![("error_format", cfg_val!("xml"))]), "error_format")] {
    let err = server_s.validate(&bad).unwrap_err().to_string();
    assert!(err.contains(needle), "expected {needle} in: {err}");
  }
  let (tmpl_s, _, _) = builtin_config_schema(Some("@cordisjs/template")).unwrap();
  assert!(tmpl_s.validate(&o(vec![("max_fuel", cfg_val!(1))])).is_ok());
  assert!(tmpl_s.validate(&o(vec![("max_fuel", cfg_val!(0))])).unwrap_err().to_string().contains("max_fuel"));
  assert!(
    tmpl_s.validate(&o(vec![("max_concurrent_renders", cfg_val!(1)), ("render_permit_timeout_ms", cfg_val!(0))])).is_ok()
      && tmpl_s.validate(&o(vec![("max_concurrent_renders", cfg_val!(0))])).is_err()
      && tmpl_s.validate(&o(vec![("render_permit_timeout_ms", cfg_val!(-1))])).is_err()
  );
  let tj: serde_json::Value = serde_json::from_str(&export_schema_type_json_schema(tmpl_s, Some("@cordisjs/template"), Some("template")).unwrap()).unwrap();
  assert!(tj["properties"]["max_concurrent_renders"].is_object() && tj["properties"]["render_permit_timeout_ms"].is_object());
  let (root_s, _, _) = builtin_config_schema(None).unwrap();
  assert!(
    root_s
      .validate(&o(vec![
        ("plugins", ConfigValue::Array(vec![o(vec![("name", cfg_val!("@cordisjs/server"))])])),
        ("builds", ConfigValue::Array(vec![o(vec![("source", cfg_val!("./src")), ("output", cfg_val!("./out.wasm"))])]))
      ]))
      .is_ok()
  );
  assert!(root_s.validate(&o(vec![("plugins", ConfigValue::Array(vec![o(vec![("id", cfg_val!("p1"))])]))])).unwrap_err().to_string().contains("name"));
  let (man_s, _, _) = builtin_config_schema(Some("wasm-manifest")).unwrap();
  assert!(std::ptr::eq(man_s, decl_wasm_manifest_schema()));
  let bv = |n: usize| ConfigValue::Array(vec![cfg_val!(0); n]);
  assert!(
    man_s
      .validate(&o(vec![
        ("limits", o(vec![("max_event_hops", cfg_val!(255))])),
        ("wasi", o(vec![("stdio_mode", cfg_val!("drop"))])),
        (
          "signature",
          o(vec![
            ("version", cfg_val!(1)),
            ("key_id", bv(cordis_integrity::BLAKE3_HASH_LEN)),
            ("body", o(vec![("artifact_digest", bv(cordis_integrity::BLAKE3_HASH_LEN))])),
            ("signature", bv(cordis_integrity::ML_DSA_65_SIGNATURE_LEN))
          ])
        )
      ]))
      .is_ok()
  );
  for (bad, needle) in [
    (o(vec![("unknown_field", cfg_val!(true))]), "unknown_field"),
    (o(vec![("limits", o(vec![("max_event_hops", cfg_val!(256))]))]), "max_event_hops"),
    (o(vec![("wasi", o(vec![("stdio_mode", cfg_val!("invalid"))]))]), "stdio_mode"),
    (o(vec![("signature", o(vec![("algorithm", cfg_val!("ml-dsa-65"))]))]), "signature"),
  ] {
    let err = man_s.validate(&bad).unwrap_err().to_string();
    assert!(err.contains(needle), "expected {needle} in: {err}");
  }
}
#[test]
fn feature_table_info_doctor_and_check_diagnostics() {
  assert_eq!(BUILTIN_SERVICE_FEATURES.len(), 8);
  for &(svc, feat, enabled) in &[
    ("@cordisjs/server", "server", cfg!(feature = "server")),
    ("@cordisjs/server-static", "server", cfg!(feature = "server")),
    ("@cordisjs/server-acl", "server", cfg!(feature = "server")),
    ("@cordisjs/http", "http", cfg!(feature = "http")),
    ("@cordisjs/timer", "timer", cfg!(feature = "timer")),
    ("@cordisjs/ssr", "ssr", cfg!(feature = "ssr")),
    ("@cordisjs/template", "template", cfg!(feature = "template")),
    ("@cordisjs/hmr", "hmr", cfg!(feature = "hmr")),
  ] {
    let e = builtin_service_feature(svc).unwrap();
    assert_eq!((e.service, e.feature, e.enabled), (svc, feat, enabled));
  }
  assert!(builtin_service_feature("@cordisjs/env").is_none() && builtin_service_feature("unknown-plugin").is_none());
  let dir = TestProject::new("feat-info-doctor").with_empty_config();
  let info = try_collect_info(&InfoOptions { config_path: ps(dir.cfg_path()), log_level: None, env: no_env_opts(), config_overrides: vec![], json: false, graph: None }).unwrap();
  let expected = compiled_features();
  assert!(info.features == expected && info.features.iter().any(|f| f == "runtime") && format_info(&info).contains("Features    :") && format_info(&info).contains("runtime"));
  #[cfg(feature = "json")]
  {
    let parsed: serde_json::Value = serde_json::from_str(&format_report_json(&info).unwrap()).unwrap();
    assert_eq!(parsed["features"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect::<Vec<_>>(), expected);
  }
  let doctor = run_doctor(&doc_opts(dir.cfg_path(), vec![], true, false, false), Some(&BTreeMap::new()), Some(dir.path()));
  let fc = find_check(&doctor, "features");
  #[cfg(all(feature = "server", feature = "http", feature = "timer", feature = "ssr", feature = "template", feature = "hmr"))]
  {
    assert_eq!(fc.status, CheckStatus::Pass);
    for f in ["server", "http", "timer", "ssr", "template", "hmr"] {
      assert!(info.features.iter().any(|x| x == f));
    }
  }
  #[cfg(not(all(feature = "server", feature = "http", feature = "timer", feature = "ssr", feature = "template", feature = "hmr")))]
  assert!(fc.status == CheckStatus::Warn && fc.message.contains("--features full-services"));
  #[cfg(feature = "server")]
  assert!(check_yaml_content("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 8080\n", "cordis.yml", "development").is_ok());
}
#[cfg(not(feature = "server"))]
#[tokio::test]
async fn slim_build_reports_feature_disabled_for_uncompiled_builtin_services() {
  let err = validate_builtin_service_config("@cordisjs/server", &cfg_val!(null)).unwrap_err();
  assert!(err.contains("feature_disabled") && err.contains("--features server") && err.contains("--features full-services"));
  let rep = check_yaml_content("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 8080\n", "cordis.yml", "development");
  assert!(!rep.is_ok() && rep.diagnostics.iter().any(|d| d.kind == "feature_disabled" && d.message.contains("--features server")));
  let dir = TestProject::new("slim-check").with_config("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 8080\n");
  #[cfg(feature = "builder")]
  {
    let out = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["check", "--no-env", dir.cfg_path().to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("--features server"));
  }
  let wcfg = crate::common::base_worker_config(dir.cfg_path());
  let msg = NativeRuntime::boot(&wcfg, &build_logger(&wcfg).unwrap().logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.err().unwrap().to_string();
  assert!(msg.contains("FEATURE_DISABLED") && msg.contains("--features server") && !msg.contains("MODULE_NOT_FOUND"));
}
#[cfg(all(feature = "builder", not(feature = "hmr")))]
#[tokio::test]
async fn slim_build_dev_rejects_explicit_hmr_port_and_warns_without_hmr() {
  let dir = TestProject::new("slim-dev-hmr").with_empty_config();
  let CliAction::Dev(dev_opts) = parse_args(&["dev".into(), ps(dir.cfg_path()), "--no-env".into(), "--hmr-port".into(), "9000".into()], WorkerConfig::default()).unwrap() else { panic!("Dev") };
  assert!(dev_opts.hmr_port_explicit && dev_opts.hmr_port == 9000);
  let msg = run_dev(*dev_opts, cordis_cli::DevExec { process_env: Some(&BTreeMap::new()), ..Default::default() }, std::future::pending::<()>()).await.unwrap_err().to_string();
  assert!(msg.contains("--hmr-port 9000") && msg.contains("--features hmr") && msg.contains("--features full-services"));
  let out = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["dev", "--no-env", "--hmr-port", "9000", dir.cfg_path().to_str().unwrap()]).output().unwrap();
  assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("--features hmr"));
}
#[test]
fn cli_parses_ledger_flags_and_enforces_trust_store_windows_and_revocation() {
  assert!(
    matches!(parse_args(&sv(&["run", "cordis.yml", "--ledger-out", "out/run.ledger.postcard"]), WorkerConfig::default()).unwrap(), CliAction::Run(o) if o.config.ledger_out.as_deref() == Some("out/run.ledger.postcard"))
  );
  assert!(
    matches!(parse_args(&sv(&["dev", "cordis.yml", "--ledger-out", "dev.ledger.postcard"]), WorkerConfig::default()).unwrap(), CliAction::Dev(o) if o.config.ledger_out.as_deref() == Some("dev.ledger.postcard"))
  );
  assert_err_contains(parse_args(&sv(&["run", "--ledger-out", "  "]), WorkerConfig::default()), "empty");
  assert_eq!(
    parse_args(&sv(&["verify-ledger", "runtime.ledger.postcard", "--sig", "custom.sig", "--trust-key", "k1.pk", "--trust-key", "k2.pk"]), WorkerConfig::default()).unwrap(),
    CliAction::VerifyLedger(VerifyLedgerOptions {
      ledger_path: "runtime.ledger.postcard".into(),
      sig_path: Some("custom.sig".into()),
      trust_keys: vec!["k1.pk".into(), "k2.pk".into()],
      ..Default::default()
    })
  );
  assert_err_contains(parse_args(&sv(&["verify-ledger"]), WorkerConfig::default()), "ledger");
  let dir = TestProject::new("ledger-trust-windows");
  let mut ledger = IntegrityLedger::new();
  ledger.append_postcard("test.event", &"payload").unwrap();
  let ledger_path = dir.write_file("run.ledger.postcard", ledger.to_postcard().unwrap());
  let kp = MlDsa65Keypair::generate().unwrap();
  let sk_path = dir.write_file("signer.sk", kp.secret_key().try_to_bytes().unwrap());
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&sk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  dir.write_file("signer.pk", kp.public_key().to_bytes());
  let signed = run_sign_ledger(&SignLedgerOptions { ledger_path: ps(&ledger_path), secret_key_path: ps(&sk_path), ..Default::default() }).unwrap();
  let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
  let verify_store = |name: &str, store: &TrustStore| {
    let p = dir.write_file(name, postcard::to_allocvec(store).unwrap());
    run_verify_ledger(&VerifyLedgerOptions { ledger_path: ps(&ledger_path), sig_path: Some(ps(&signed.signature_path)), trust_keys: vec![ps(&p)], ..Default::default() })
  };
  let (mut expired, mut future, mut revoked, mut valid) = (TrustStore::new(), TrustStore::new(), TrustStore::new(), TrustStore::new());
  expired.insert_with_window(kp.public_key().clone(), Some(1), Some(now.saturating_sub(60))).unwrap();
  future.insert_with_window(kp.public_key().clone(), Some(now + 3600), Some(now + 7200)).unwrap();
  let key_id = revoked.insert_with_window(kp.public_key().clone(), Some(now.saturating_sub(60)), Some(now + 3600)).unwrap();
  revoked.revoke(key_id);
  valid.insert_with_window(kp.public_key().clone(), Some(now.saturating_sub(60)), Some(now + 3600)).unwrap();
  assert!(verify_store("expired.ts", &expired).unwrap_err().to_ascii_lowercase().contains("expired"));
  assert!(verify_store("future.ts", &future).unwrap_err().to_ascii_lowercase().contains("not yet valid"));
  assert!(verify_store("revoked.ts", &revoked).unwrap_err().to_ascii_lowercase().contains("revoked"));
  assert_eq!(verify_store("valid.ts", &valid).unwrap().signer_key_id, Some(key_id));
}
crate::common::mt_test!(native_runtime_persists_unified_ledger_verify_tampering_and_keygen_boundaries, async {
  let dir = TestProject::new("ledger-e2e");
  dir.write_file("hello.wasm", build_static_plugin_wasm(b"ok", b"ev"));
  let (cfg_path, ledger_path) = (dir.write_file("cordis.yml", "- id: hello\n  name: ./hello.wasm\n"), dir.join("nested/runtime.ledger.postcard"));
  let mut cfg = WorkerConfig { base_url: Some(ps(dir.path())), path: ps(&cfg_path), allow_unsigned_wasm: true, ledger_out: Some(ps(&ledger_path)), ..Default::default() };
  cfg.env.no_env = true;
  let rt = boot_rt(&cfg, &BTreeMap::new()).await;
  assert!(rt.ledger_out() == Some(ledger_path.as_path()) && !ledger_path.exists());
  rt.shutdown().await;
  assert!(ledger_path.is_file());
  let raw = std::fs::read(&ledger_path).unwrap();
  let decoded = IntegrityLedger::from_postcard_verified(&raw).unwrap();
  let kinds: Vec<&str> = decoded.iter().map(|e| e.kind.as_str()).collect();
  for k in ["include.read", "include.wasm.load", "include.wasm.unload"] {
    assert!(kinds.contains(&k));
  }
  let ls = ps(&ledger_path);
  let u = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls.clone(), ..Default::default() }).unwrap();
  assert!(u.entry_count == decoded.total_count() && u.head_hash == decoded.head() && u.signature_path.is_none() && u.signer_key_id.is_none() && u.to_string().contains("Verified integrity ledger"));
  let (sk_path, pk_path) = (dir.join("audit.sk"), dir.join("audit.pk"));
  let kg = keygen(&sk_path, &pk_path, true).unwrap();
  assert!(run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls.clone(), trust_keys: vec![ps(&pk_path)], ..Default::default() }).unwrap_err().contains("read checkpoint"));
  let signed = run_sign_ledger(&SignLedgerOptions { ledger_path: ls.clone(), secret_key_path: ps(&sk_path), ..Default::default() }).unwrap();
  let v = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls.clone(), trust_keys: vec![ps(&pk_path)], ..Default::default() }).unwrap();
  assert!(
    signed.signature_path.is_file()
      && v.entry_count == signed.entry_count
      && v.head_hash == signed.head_hash
      && v.signer_key_id == Some(kg.key_id)
      && v.signature_path.as_deref() == Some(signed.signature_path.as_path())
      && v.to_string().contains("Verified integrity ledger and checkpoint")
  );
  let sig_s = ps(&signed.signature_path);
  assert!(run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls.clone(), sig_path: Some(sig_s.clone()), ..Default::default() }).unwrap_err().contains("--trust-key"));
  let (other_sk, other_pk) = (dir.join("other.sk"), dir.join("other.pk"));
  keygen(&other_sk, &other_pk, true).unwrap();
  assert!(run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls.clone(), trust_keys: vec![ps(&other_pk)], ..Default::default() }).unwrap_err().contains("untrusted"));
  let mut bad_cp = LedgerCheckpoint::from_postcard(&std::fs::read(&signed.signature_path).unwrap()).unwrap();
  let mut sig_bytes = *bad_cp.signature.as_bytes();
  sig_bytes[0] ^= 0x01;
  bad_cp.signature = MlDsa65Signature::from_bytes(sig_bytes);
  let bad_sig_p = dir.write_file("tampered.sig", bad_cp.to_postcard().unwrap());
  let bad_sig_err = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls.clone(), sig_path: Some(ps(&bad_sig_p)), trust_keys: vec![ps(&pk_path)], ..Default::default() }).unwrap_err();
  assert!(bad_sig_err.contains("verify checkpoint failed") && bad_sig_err.contains("signature"), "unexpected checkpoint tamper error: {bad_sig_err}");
  let mut bad_ledger = raw.clone();
  let mid = bad_ledger.len() / 2;
  bad_ledger[mid] ^= 0x01;
  let bad_lp = dir.write_file("tampered.ledger.postcard", &bad_ledger);
  assert_err_contains(run_verify_ledger(&VerifyLedgerOptions { ledger_path: ps(&bad_lp), ..Default::default() }), "ledger");
  assert_err_contains(run_verify_ledger(&VerifyLedgerOptions { ledger_path: ps(&bad_lp), sig_path: Some(sig_s.clone()), trust_keys: vec![ps(&pk_path)], ..Default::default() }), "ledger");
  assert_eq!(
    run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls, sig_path: Some(sig_s), trust_keys: vec![ps(&other_pk), ps(&pk_path)], ..Default::default() }).unwrap().signer_key_id,
    Some(kg.key_id)
  );
  let (sk_rb, pk_ex) = (dir.join("rollback.sk"), dir.write_file("existing.pk", b"already-here"));
  assert!(keygen(&sk_rb, &pk_ex, false).unwrap_err().contains("refusing to overwrite existing public key") && !sk_rb.exists());
  let raw_bytes = MlDsa65Keypair::generate().unwrap().secret_key().try_to_bytes().unwrap();
  assert_eq!(raw_bytes.len(), ML_DSA_65_SECRET_KEY_LEN);
  let raw_sk = dir.write_file("raw.sk", &raw_bytes);
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&raw_sk, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  assert!(load_secret_key(&raw_sk).unwrap().try_to_bytes().unwrap() == raw_bytes && load_secret_key_async(&raw_sk).await.unwrap().try_to_bytes().unwrap() == raw_bytes);
  #[derive(serde::Serialize)]
  struct BadVer {
    version: u16,
    secret_key_bytes: Vec<u8>,
  }
  let bad_env = postcard::to_allocvec(&BadVer { version: 99, secret_key_bytes: raw_bytes.to_vec() }).unwrap();
  assert_ne!(bad_env.len(), ML_DSA_65_SECRET_KEY_LEN);
  let bad_env_p = dir.write_file("bad-version.sk", &bad_env);
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&bad_env_p, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  assert!(load_secret_key(&bad_env_p).unwrap_err().contains("unsupported secret key version 99") && load_secret_key_async(&bad_env_p).await.unwrap_err().contains("unsupported secret key version 99"));
});
#[cfg(feature = "json")]
crate::common::mt_test!(env_watcher_ignores_nested_env_files_and_directory_events, async {
  let watched: HashSet<String> = [".env".into(), ".env.local".into()].into_iter().collect();
  assert!(matches_env_watch_path(&watched, ".env", false) && matches_env_watch_path(&watched, ".env.local", false));
  for (p, is_dir) in [(".env", true), ("sub/.env", false), ("a/b/.env.local", false), ("sub\\.env", false), (".env.other", false)] {
    assert!(!matches_env_watch_path(&watched, p, is_dir));
  }
  let dir = TestProject::new("env-watch-nested-regression");
  let (root_env, nested_env, cfg_path) = (
    dir.write_file(".env", "CORDIS__ENV_SVC__MODE=initial-mode\n"),
    dir.write_file("sub/.env", "CORDIS__ENV_SVC__MODE=nested-initial\n"),
    dir.write_file("cordis.yml", "- id: env_svc\n  name: \"@cordisjs/env\"\n  config:\n    mode: fallback-mode\n"),
  );
  let rt = boot_rt(&WorkerConfig { path: ps(&cfg_path), watch: true, ..WorkerConfig::default() }, &BTreeMap::new()).await;
  let tree_json = |r: &NativeRuntime| r.include().effective_tree().iter().map(dump_json).collect::<Vec<_>>().join("\n");
  assert!(tree_json(&rt).contains("initial-mode"));
  let (reload_notify, reload_hits) = (Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)));
  let (nc, hc) = (Arc::clone(&reload_notify), Arc::clone(&reload_hits));
  let _sub = rt
    .ctx()
    .on::<cordis_core::ServiceEvent, _>(
      move |_| {
        hc.fetch_add(1, Ordering::SeqCst);
        nc.notify_one();
        Ok(())
      },
      cordis_core::EventOptions::default(),
    )
    .unwrap();
  wr(&nested_env, "CORDIS__ENV_SVC__MODE=nested-updated\n");
  assert!(tree_json(&rt).contains("initial-mode"));
  wr(&root_env, "CORDIS__ENV_SVC__MODE=direct-reloaded\n");
  assert!(crate::common::wait_notified(&reload_notify, Duration::from_secs(5), || tree_json(&rt).contains("direct-reloaded")).await && reload_hits.load(Ordering::SeqCst) >= 1);
  rt.shutdown().await;
});
#[cfg(feature = "server")]
#[test]
fn config_de_decodes_pascal_case_enum_variants_and_deduplicates_mixed_case_overlays() {
  let dir = TestProject::new("config-de-enum-and-mixed-case")
    .with_config("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    maxConnections: 64\n    bodyLimit:\n      Bytes: 4096\n    trustProxy:\n      Hops: 2\n    errorFormat: ProblemDetails\n    cors:\n      origin:\n        Exact: https://example.com\n")
    .with_file("cordis.local.yml", "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    max_connections: 128\n    body_limit:\n      Bytes: 8192\n");
  let env_res = cordis_cli::load_cli_env_for_config(&ps(dir.cfg_path()), &no_env_opts(), Some(&BTreeMap::new())).unwrap();
  let resolved = resolve_config_sync(dir.cfg_path(), &env_res, None, &[]).unwrap();
  validate_builtin_service_config("@cordisjs/server", resolved.value.as_array().unwrap()[0].get("config").unwrap()).unwrap();
}
#[test]
fn load_trust_store_from_paths_fails_closed_on_capacity_cap_and_disjoint_windows() {
  let dir = TestProject::new("trust-store-fail-closed");
  let kp = MlDsa65Keypair::generate().unwrap();
  let (mut s1, mut s2) = (TrustStore::new(), TrustStore::new());
  s1.insert_with_window(kp.public_key().clone(), Some(100), Some(200)).unwrap();
  s2.insert_with_window(kp.public_key().clone(), Some(300), Some(400)).unwrap();
  let (p1, p2) = (dir.write_file("window-a.trust.postcard", s1.to_postcard().unwrap()), dir.write_file("window-b.trust.postcard", s2.to_postcard().unwrap()));
  assert!(load_trust_store_from_paths(&[ps(&p1), ps(&p2)], None).unwrap_err().contains("merge trust store"));
  let base_bytes = kp.public_key().to_bytes();
  let make_pk = |n: u32| {
    let mut b = base_bytes;
    b[..4].copy_from_slice(&n.to_le_bytes());
    cordis_integrity::MlDsa65PublicKey::try_from_slice(&b).unwrap()
  };
  let (mut full, mut extra) = (TrustStore::new(), TrustStore::new());
  for i in 0..TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS {
    full.insert(make_pk(u32::try_from(i).unwrap())).unwrap();
  }
  extra.insert(make_pk(u32::try_from(TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS).unwrap())).unwrap();
  let (fp, ep) = (dir.write_file("full-store.trust.postcard", full.to_postcard().unwrap()), dir.write_file("extra-store.trust.postcard", extra.to_postcard().unwrap()));
  let err = load_trust_store_from_paths(&[ps(&fp), ps(&ep)], None).unwrap_err();
  assert!(err.contains("merge trust store") || err.contains("limit"));
}
#[cfg(feature = "http")]
#[test]
fn config_de_rejects_non_finite_floats_instead_of_coercing_to_null() {
  for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
    assert!(validate_builtin_service_config("@cordisjs/http", &ConfigValue::object(vec![("timeout".into(), ConfigValue::Float(bad))])).unwrap_err().contains("non-finite float"));
  }
}
#[test]
fn doctor_structured_fix_hints_dry_run_and_real_auto_fix() {
  let err = parse_args(&sv(&["doctor", "--dry-run"]), WorkerConfig::default()).unwrap_err();
  assert!(matches!(err, CliError::Syntax(_)) && err.to_string().contains("--fix"));
  assert!(matches!(parse_args(&sv(&["doctor", "--fix", "--dry-run"]), WorkerConfig::default()).unwrap(), CliAction::Doctor(o) if o.fix && o.dry_run));
  assert!(matches!(parse_args(&sv(&["doctor", "--fix"]), WorkerConfig::default()).unwrap(), CliAction::Doctor(o) if o.fix && !o.dry_run));
  let dir = TestProject::new("doctor-autofix");
  let keys = dir.create_dir("keys");
  keygen(&keys.join("dev.ml-dsa-65.sk"), &keys.join("dev.ml-dsa-65.pk"), true).unwrap();
  dir.create_dir("sign_src");
  dir.write_file("signed_plug.wasm", VALID_COMPONENT_WASM_A);
  let (sig_path, sign_cfg, host_path) = (
    dir.join("signed_plug.wasm.sig"),
    dir.write_file("sign.yml", "- id: signed-plug\n  name: ./signed_plug.wasm\n  source: ./sign_src\n  build: [sh, -c, \"true\"]\n  sign_key: ./keys/dev.ml-dsa-65.sk\n"),
    host_path_env(),
  );
  let before = run_doctor(&doc_opts(&sign_cfg, vec!["./keys/dev.ml-dsa-65.pk".into()], false, false, false), Some(&host_path), Some(dir.path()));
  assert!(before.has_failures() && before.fixes.is_empty());
  #[cfg(feature = "json")]
  {
    let jb: serde_json::Value = serde_json::from_str(&format_report_json(&before).unwrap()).unwrap();
    let arr = jb["checks"].as_array().unwrap();
    let (ej, pj) = (arr.iter().find(|c| c["name"] == "env").unwrap(), arr.iter().find(|c| c["name"] == "plugin:./signed_plug.wasm").unwrap());
    assert!(jb.get("fixes").is_none() && ej.get("fix_hint").is_none() && ej.get("fix_command").is_none() && ej.get("fixable").is_none() && pj["fixable"] == true);
    assert!(
      (pj["fix_hint"].as_str().unwrap().contains("sign") || pj["fix_hint"].as_str().unwrap().contains("Sign"))
        && pj["fix_command"].as_str().unwrap().contains("cordis sign-wasm ./signed_plug.wasm --key ./keys/dev.ml-dsa-65.sk")
    );
  }
  let dry = run_doctor(&doc_opts(&sign_cfg, vec!["./keys/dev.ml-dsa-65.pk".into()], false, true, true), Some(&host_path), Some(dir.path()));
  assert!(dry.has_failures() && !sig_path.exists() && dry.fixes.len() == 1 && dry.fixes[0].status == DoctorFixStatus::Planned && format_doctor_report(&dry).contains("Planned fixes (dry-run):"));
  let fixed = run_doctor(&doc_opts(&sign_cfg, vec!["./keys/dev.ml-dsa-65.pk".into()], false, true, false), Some(&host_path), Some(dir.path()));
  assert!(
    !fixed.has_failures()
      && sig_path.is_file()
      && fixed.fixes.len() == 1
      && fixed.fixes[0].status == DoctorFixStatus::Applied
      && find_check(&fixed, "plugin:./signed_plug.wasm").status == CheckStatus::Pass
  );
  #[cfg(all(unix, feature = "builder"))]
  {
    dir.create_dir("build_src");
    let (stub, out_wasm) = (dir.write_file("stub_component.wasm", VALID_COMPONENT_WASM_A), dir.join("dist/auto_built.wasm"));
    let bcfg = dir.write_file(
      "build.yml",
      format!(
        "- id: auto-plug\n  name: ./dist/auto_built.wasm\n  source: ./build_src\n  build: [sh, -c, \"mkdir -p '{}' && cp '{}' '{}'\"]\n",
        dir.join("dist").display(),
        stub.display(),
        out_wasm.display()
      ),
    );
    let db = run_doctor(&doc_opts(&bcfg, vec![], true, true, true), Some(&host_path), Some(dir.path()));
    assert!(db.has_failures() && !out_wasm.exists() && db.fixes.len() == 1 && db.fixes[0].status == DoctorFixStatus::Planned && db.fixes[0].command.contains("cordis build"));
    let fb = run_doctor(&doc_opts(&bcfg, vec![], true, true, false), Some(&host_path), Some(dir.path()));
    assert!(!fb.has_failures() && out_wasm.is_file() && fb.fixes[0].status == DoctorFixStatus::Applied);
    let (sys_dir, fake_env) = write_fake_rust_bin(
      &dir,
      "fake_bin",
      "fake_sysroot",
      &format!("#!/bin/sh\nif [ \"$1\" = \"target\" ] && [ \"$2\" = \"add\" ]; then mkdir -p '{}/lib/rustlib/'\"$3\"; exit 0; fi\nexit 1\n", dir.join("fake_sysroot").display()),
    );
    dir.write_file("rust_target_plug/Cargo.toml", "[package]\nname = \"tp\"\nversion = \"0.1.0\"\n");
    let tcfg = dir.write_file("target.yml", "builds:\n  - id: tp\n    source: ./rust_target_plug\n    output: ./dist/tp.wasm\n");
    let dt = run_doctor(&doc_opts(&tcfg, vec![], true, true, true), Some(&fake_env), Some(dir.path()));
    assert!(dt.has_failures() && !sys_dir.join("lib/rustlib/wasm32-wasip2").exists() && dt.fixes.len() == 1 && dt.fixes[0].command == "rustup target add wasm32-wasip2");
    let ft = run_doctor(&doc_opts(&tcfg, vec![], true, true, false), Some(&fake_env), Some(dir.path()));
    assert!(!ft.has_failures() && sys_dir.join("lib/rustlib/wasm32-wasip2").is_dir() && ft.fixes[0].status == DoctorFixStatus::Applied);
  }
}
#[test]
fn doctor_auto_fix_failure_branches_and_mixed_report() {
  let dir = TestProject::new("doctor-autofix-failures");
  let keys = dir.create_dir("keys");
  keygen(&keys.join("dev.ml-dsa-65.sk"), &keys.join("dev.ml-dsa-65.pk"), true).unwrap();
  let host_path = host_path_env();
  for d in ["good_src", "bad_src"] {
    dir.create_dir(d);
  }
  for f in ["good_sign.wasm", "bad_sign.wasm"] {
    dir.write_file(f, VALID_COMPONENT_WASM_A);
  }
  let mixed_cfg = dir.write_file("mixed.yml", "- id: good-plug\n  name: ./good_sign.wasm\n  source: ./good_src\n  build: [sh, -c, \"true\"]\n  sign_key: ./keys/dev.ml-dsa-65.sk\n- id: bad-sign-plug\n  name: ./bad_sign.wasm\n  source: ./bad_src\n  build: [sh, -c, \"true\"]\n  sign_key: ./keys/missing.sk\n");
  let mixed = run_doctor(&doc_opts(&mixed_cfg, vec!["./keys/dev.ml-dsa-65.pk".into()], false, true, false), Some(&host_path), Some(dir.path()));
  let (gf, bf) = (mixed.fixes.iter().find(|f| f.check == "plugin:./good_sign.wasm").unwrap(), mixed.fixes.iter().find(|f| f.check == "plugin:./bad_sign.wasm").unwrap());
  assert!(mixed.has_failures() && mixed.fixes.len() == 2 && gf.status == DoctorFixStatus::Applied && bf.status == DoctorFixStatus::Failed && !bf.message.is_empty());
  assert!(
    find_check(&mixed, "plugin:./good_sign.wasm").status == CheckStatus::Pass
      && find_check(&mixed, "plugin:./bad_sign.wasm").status == CheckStatus::Fail
      && dir.join("good_sign.wasm.sig").is_file()
      && !dir.join("bad_sign.wasm.sig").exists()
  );
  let text = format_doctor_report(&mixed);
  assert!(text.contains("Fixes:\n") && !text.contains("Planned fixes (dry-run):") && text.contains("[FIXED] plugin:./good_sign.wasm:") && text.contains("[FAILED] plugin:./bad_sign.wasm:"));
  #[cfg(feature = "json")]
  {
    let arr = serde_json::from_str::<serde_json::Value>(&format_report_json(&mixed).unwrap()).unwrap()["fixes"].as_array().unwrap().clone();
    assert!(
      arr.len() == 2
        && arr.iter().any(|f| f["check"] == "plugin:./good_sign.wasm" && f["status"] == "applied")
        && arr.iter().any(|f| f["check"] == "plugin:./bad_sign.wasm" && f["status"] == "failed")
    );
  }
  #[cfg(all(unix, feature = "builder"))]
  {
    dir.create_dir("fail_build_src");
    let fcfg = dir.write_file("fail_build.yml", "- id: fail-plug\n  name: ./dist/fail_built.wasm\n  source: ./fail_build_src\n  build: [sh, -c, \"echo build-fix-boom >&2; exit 1\"]\n");
    let br = run_doctor(&doc_opts(&fcfg, vec![], true, true, false), Some(&host_path), Some(dir.path()));
    assert!(
      br.has_failures()
        && br.fixes.len() == 1
        && br.fixes[0].status == DoctorFixStatus::Failed
        && !br.fixes[0].message.is_empty()
        && find_check(&br, "plugin:./dist/fail_built.wasm").status == CheckStatus::Fail
        && format_doctor_report(&br).contains("[FAILED] plugin:./dist/fail_built.wasm:")
    );
    let (_, fake_env) = write_fake_rust_bin(&dir, "fake_fail_bin", "fake_fail_sysroot", "#!/bin/sh\necho 'rustup-fix-boom' >&2\nexit 1\n");
    dir.write_file("rust_fail_plug/Cargo.toml", "[package]\nname = \"tp\"\nversion = \"0.1.0\"\n");
    let tcfg = dir.write_file("fail_target.yml", "builds:\n  - id: tp\n    source: ./rust_fail_plug\n    output: ./dist/tp.wasm\n");
    let tr = run_doctor(&doc_opts(&tcfg, vec![], true, true, false), Some(&fake_env), Some(dir.path()));
    assert!(
      tr.has_failures()
        && tr.fixes.len() == 1
        && tr.fixes[0].status == DoctorFixStatus::Failed
        && tr.fixes[0].message.contains("rustup-fix-boom")
        && find_check(&tr, "toolchain:tp").status == CheckStatus::Fail
        && format_doctor_report(&tr).contains("[FAILED] toolchain:tp:")
    );
  }
}
#[test]
fn doctor_synthetic_plugin_ids_corrupt_sidecar_resign_and_dotenv_propagation() {
  const VALID_COMPONENT_WASM_B: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x00];
  let (dir, host_path) = (TestProject::new("doctor-ids-resign-dotenv"), host_path_env());
  let keys = dir.create_dir("keys");
  let sk_path = keys.join("dev.ml-dsa-65.sk");
  keygen(&sk_path, &keys.join("dev.ml-dsa-65.pk"), true).unwrap();
  for d in ["src_a", "src_b", "sig_src"] {
    dir.create_dir(d);
  }
  let unnamed_cfg =
    dir.write_file("unnamed.yml", "- name: ./dist/first.wasm\n  source: ./src_a\n  build: [sh, -c, \"true\"]\n- name: ./dist/second.wasm\n  source: ./src_b\n  build: [sh, -c, \"true\"]\n");
  let dry_u = run_doctor(&doc_opts(&unnamed_cfg, vec![], true, true, true), Some(&host_path), Some(dir.path()));
  assert!(
    find_check(&dry_u, "plugin:./dist/first.wasm").fix_command.as_deref().unwrap_or_default().ends_with(" --plugin plugin-0")
      && find_check(&dry_u, "plugin:./dist/second.wasm").fix_command.as_deref().unwrap_or_default().ends_with(" --plugin plugin-1")
  );
  #[cfg(feature = "builder")]
  assert!(dry_u.fixes.len() == 2 && dry_u.fixes[0].message.contains("`plugin-0`") && dry_u.fixes[1].message.contains("`plugin-1`"));
  dir.write_file("corrupt.wasm", VALID_COMPONENT_WASM_A);
  dir.write_file("corrupt.wasm.sig", b"not-a-valid-postcard-envelope");
  let stale_wasm = dir.write_file("stale.wasm", VALID_COMPONENT_WASM_A);
  cordis_cli::run_sign_wasm(&cordis_cli::SignWasmOptions { wasm_path: ps(&stale_wasm), secret_key_path: ps(&sk_path), plugin_name: Some("stale-plug".into()), ..Default::default() }).unwrap();
  wr(&stale_wasm, VALID_COMPONENT_WASM_B);
  dir.write_file("manual_corrupt.wasm", VALID_COMPONENT_WASM_A);
  dir.write_file("manual_corrupt.wasm.sig", b"corrupt-no-key");
  let sig_cfg = dir.write_file("sig.yml", "- id: corrupt-plug\n  name: ./corrupt.wasm\n  source: ./sig_src\n  build: [sh, -c, \"true\"]\n  sign_key: ./keys/dev.ml-dsa-65.sk\n- id: stale-plug\n  name: ./stale.wasm\n  source: ./sig_src\n  build: [sh, -c, \"true\"]\n  sign_key: ./keys/dev.ml-dsa-65.sk\n- id: manual-plug\n  name: ./manual_corrupt.wasm\n");
  let dry_sig = run_doctor(&doc_opts(&sig_cfg, vec!["./keys/dev.ml-dsa-65.pk".into()], false, true, true), Some(&host_path), Some(dir.path()));
  let fixed_sig = run_doctor(&doc_opts(&sig_cfg, vec!["./keys/dev.ml-dsa-65.pk".into()], false, true, false), Some(&host_path), Some(dir.path()));
  for name in ["plugin:./corrupt.wasm", "plugin:./stale.wasm", "plugin:./manual_corrupt.wasm"] {
    let ch = find_check(&dry_sig, name);
    assert!(!ch.fixable && ch.fix_command.is_none() && find_check(&fixed_sig, name).status == CheckStatus::Fail);
  }
  assert!(fixed_sig.fixes.is_empty());
  #[cfg(all(unix, feature = "builder"))]
  {
    let env_dir = TestProject::new("doctor-dotenv-build");
    env_dir.create_dir("plug_src");
    env_dir.write_file(".env", "DOCTOR_BUILD_TOKEN=from-dotenv-42\n");
    let (marker, out_wasm) = (env_dir.join("seen_env.txt"), env_dir.join("dist/env_plug.wasm"));
    let build_sh = env_dir.write_file(
      "plug_src/build.sh",
      format!(
        "#!/bin/sh\nset -e\nmkdir -p '{}'\nprintf '%s' \"$DOCTOR_BUILD_TOKEN\" > '{}'\nprintf '\\000asm\\015\\000\\001\\000' > '{}'\n",
        out_wasm.parent().unwrap().display(),
        marker.display(),
        out_wasm.display()
      ),
    );
    let env_cfg = env_dir.write_file("cordis.yml", format!("- id: env-plug\n  name: ./dist/env_plug.wasm\n  source: ./plug_src\n  build: [sh, '{}']\n", build_sh.display()));
    assert!(
      !run_doctor(&DoctorOptions { path: ps(&env_cfg), allow_unsigned_wasm: true, fix: true, ..Default::default() }, Some(&host_path), Some(env_dir.path())).has_failures()
        && rd(&marker) == "from-dotenv-42"
    );
    std::fs::remove_file(&out_wasm).unwrap();
    let mut fb = host_path.clone();
    fb.insert("DOCTOR_BUILD_TOKEN".into(), "from-raw-penv".into());
    let rep_fb = run_doctor(
      &DoctorOptions { path: ps(&env_cfg), allow_unsigned_wasm: true, env: EnvLoadOptions { env_files: vec!["nonexistent.env".into()], ..EnvLoadOptions::default() }, fix: true, ..Default::default() },
      Some(&fb),
      Some(env_dir.path()),
    );
    assert!(rep_fb.fixes.len() == 1 && rep_fb.fixes[0].status == DoctorFixStatus::Applied && rd(&marker) == "from-raw-penv");
  }
}
#[test]
fn doctor_sign_fix_resolves_manifest_name_priority_and_plugin_name_flag() {
  use cordis_package_wasm::{WasmPluginManifest, decode_wasm_envelope, encode_postcard, verify_wasm_envelope};
  let (dir, host_path, wasm_bytes) = (TestProject::new("doctor-sign-manifest-priority"), host_path_env(), build_static_plugin_wasm(b"v1", b"ev1"));
  let keys = dir.create_dir("keys");
  keygen(&keys.join("dev.ml-dsa-65.sk"), &keys.join("dev.ml-dsa-65.pk"), true).unwrap();
  dir.create_dir("src");
  for f in ["manifest_plug.wasm", "blank_manifest.wasm", "stem_only.wasm", "same_stem.wasm", "manual_stem.wasm", "corrupt_man.wasm"] {
    dir.write_file(f, &wasm_bytes);
  }
  let (sidecar_man, blank_man) = (WasmPluginManifest::new("manifest-canonical"), WasmPluginManifest::new("   "));
  dir.write_file("manifest_plug.manifest.postcard", encode_postcard(&sidecar_man).unwrap());
  dir.write_file("blank_manifest.manifest.postcard", encode_postcard(&blank_man).unwrap());
  dir.write_file("corrupt_man.manifest.postcard", b"not-a-valid-manifest");
  let cfg = dir.write_file(
    "cordis.yml",
    "- id: cfg-alias\n  name: ./manifest_plug.wasm\n  source: ./src\n  build: [sh, -c, \"true\"]\n  sign_key: ./keys/dev.ml-dsa-65.sk\n- id: blank-manifest-id\n  name: ./blank_manifest.wasm\n  source: ./src\n  build: [sh, -c, \"true\"]\n  sign_key: ./keys/dev.ml-dsa-65.sk\n- id: cfg-custom-id\n  name: ./stem_only.wasm\n  source: ./src\n  build: [sh, -c, \"true\"]\n  sign_key: ./keys/dev.ml-dsa-65.sk\n- id: same_stem\n  name: ./same_stem.wasm\n  source: ./src\n  build: [sh, -c, \"true\"]\n  sign_key: ./keys/dev.ml-dsa-65.sk\n- id: manual-custom-id\n  name: ./manual_stem.wasm\n- id: corrupt-man-id\n  name: ./corrupt_man.wasm\n  source: ./src\n  build: [sh, -c, \"true\"]\n  sign_key: ./keys/dev.ml-dsa-65.sk\n",
  );
  let before = run_doctor(&doc_opts(&cfg, vec!["./keys/dev.ml-dsa-65.pk".into()], false, false, false), Some(&host_path), Some(dir.path()));
  for (n, cmd) in [
    ("plugin:./manifest_plug.wasm", "cordis sign-wasm ./manifest_plug.wasm --key ./keys/dev.ml-dsa-65.sk"),
    ("plugin:./blank_manifest.wasm", "cordis sign-wasm ./blank_manifest.wasm --key ./keys/dev.ml-dsa-65.sk --plugin-name blank-manifest-id"),
    ("plugin:./stem_only.wasm", "cordis sign-wasm ./stem_only.wasm --key ./keys/dev.ml-dsa-65.sk --plugin-name cfg-custom-id"),
    ("plugin:./same_stem.wasm", "cordis sign-wasm ./same_stem.wasm --key ./keys/dev.ml-dsa-65.sk"),
    ("plugin:./manual_stem.wasm", "cordis sign-wasm ./manual_stem.wasm --key ./cordis.ml-dsa-65.sk --plugin-name manual-custom-id"),
  ] {
    assert_eq!(find_check(&before, n).fix_command.as_deref(), Some(cmd));
  }
  assert!(find_check(&before, "plugin:./corrupt_man.wasm").status == CheckStatus::Fail && !find_check(&before, "plugin:./corrupt_man.wasm").fixable);
  let fixed = run_doctor(&doc_opts(&cfg, vec!["./keys/dev.ml-dsa-65.pk".into()], false, true, false), Some(&host_path), Some(dir.path()));
  for n in ["plugin:./manifest_plug.wasm", "plugin:./blank_manifest.wasm", "plugin:./stem_only.wasm", "plugin:./same_stem.wasm"] {
    assert_eq!(find_check(&fixed, n).status, CheckStatus::Pass);
  }
  assert!(fixed.fixes.len() == 4 && fixed.fixes.iter().all(|f| f.status == DoctorFixStatus::Applied) && !dir.join("corrupt_man.wasm.sig").exists());
  let store = load_trust_store_from_paths(&["./keys/dev.ml-dsa-65.pk".into()], Some(dir.path())).unwrap();
  for (sig_f, pname, man) in
    [("manifest_plug.wasm.sig", "manifest-canonical", Some(&sidecar_man)), ("stem_only.wasm.sig", "cfg-custom-id", None), ("blank_manifest.wasm.sig", "blank-manifest-id", Some(&blank_man))]
  {
    let env = decode_wasm_envelope(&std::fs::read(dir.join(sig_f)).unwrap()).unwrap();
    assert_eq!(env.body.plugin_name.as_deref(), Some(pname));
    verify_wasm_envelope(&store, &wasm_bytes, &env, Some(pname), man).unwrap();
  }
}
#[test]
fn doctor_fix_fails_closed_on_tampered_wasm_corrupted_sig_and_manifest_mismatch() {
  use cordis_package_wasm::{WasmPluginManifest, encode_postcard, encode_wasm_envelope, sign_wasm_artifact};
  let dir = TestProject::new("doctor-fix-fail-closed");
  let keys = dir.create_dir("keys");
  let sk_path = keys.join("dev.ml-dsa-65.sk");
  keygen(&sk_path, &keys.join("dev.ml-dsa-65.pk"), true).unwrap();
  let kp = load_secret_key(&sk_path).unwrap();
  let (orig, tampered) = (build_static_plugin_wasm(b"orig", b""), build_static_plugin_wasm(b"evil", b""));
  dir.write_file("tampered.wasm", &tampered);
  let tampered_sig = encode_wasm_envelope(&sign_wasm_artifact(&kp, &orig, Some("tampered".into()), None).unwrap()).unwrap();
  dir.write_file("tampered.wasm.sig", &tampered_sig);
  dir.write_file("corrupt_sig.wasm", &orig);
  let corrupt_sig = b"not-a-valid-wasm-sig-envelope".to_vec();
  dir.write_file("corrupt_sig.wasm.sig", &corrupt_sig);
  dir.write_file("mismatch.wasm", &orig);
  let man_a = WasmPluginManifest { name: "mismatch".into(), ..Default::default() };
  let man_b = WasmPluginManifest { name: "mismatch".into(), allowed_events: HashSet::from(["evil.event".into()]), ..Default::default() };
  let mismatch_sig = encode_wasm_envelope(&sign_wasm_artifact(&kp, &orig, Some("mismatch".into()), Some(&man_a)).unwrap()).unwrap();
  dir.write_file("mismatch.wasm.sig", &mismatch_sig);
  dir.write_file("mismatch.wasm.postcard", encode_postcard(&man_b).unwrap());
  dir.write_file("cordis.yml", "- id: tampered\n  name: \"./tampered.wasm\"\n  sign_key: \"./keys/dev.ml-dsa-65.sk\"\n- id: corrupt_sig\n  name: \"./corrupt_sig.wasm\"\n  sign_key: \"./keys/dev.ml-dsa-65.sk\"\n- id: mismatch\n  name: \"./mismatch.wasm\"\n  sign_key: \"./keys/dev.ml-dsa-65.sk\"\n");
  let report = run_doctor(&doc_opts(dir.cfg_path(), vec!["./keys/dev.ml-dsa-65.pk".into()], false, true, false), Some(&host_path_env()), Some(dir.path()));
  for (n, sig_f, orig_b) in [
    ("plugin:./tampered.wasm", "tampered.wasm.sig", &tampered_sig),
    ("plugin:./corrupt_sig.wasm", "corrupt_sig.wasm.sig", &corrupt_sig),
    ("plugin:./mismatch.wasm", "mismatch.wasm.sig", &mismatch_sig),
  ] {
    let ch = find_check(&report, n);
    assert!(ch.status == CheckStatus::Fail && !ch.fixable && ch.fix_command.is_none() && std::fs::read(dir.join(sig_f)).unwrap() == *orig_b);
  }
  assert!(report.fixes.is_empty());
}
#[cfg(feature = "json")]
#[test]
fn decl_pos_index_preserves_earliest_mixed_case_declaration_order() {
  let ws = TestProject::new("decl-pos-ci-order").with_config("- id: MyPlugin\n  name: custom\n  config:\n    port: 1000\n- id: myplugin\n  name: custom\n  config:\n    port: 2000\n");
  let env = BTreeMap::from([("CORDIS__MYPLUGIN__PORT".into(), "9090".into())]);
  let ConfigOutput::Text(rendered) =
    run_config(&ConfigOptions { env: EnvLoadOptions { env_prefix: Some(DEFAULT_ENV_PREFIX.into()), ..no_env_opts() }, ..base_config_opts(ws.cfg_path()) }, Some(&env)).unwrap()
  else {
    panic!("text")
  };
  let parsed = parse_yaml(&rendered).value;
  let list = parsed.as_array().unwrap();
  assert!(
    list[0].get("id") == Some(&cfg_val!("MyPlugin"))
      && list[0].get("config").and_then(|c| c.get("port")) == Some(&cfg_val!(9090))
      && list[1].get("id") == Some(&cfg_val!("myplugin"))
      && list[1].get("config").and_then(|c| c.get("port")) == Some(&cfg_val!(2000))
  );
}
#[test]
fn run_check_validates_declarative_wasi_http_routes() {
  let (dir, wasm_bytes) = (TestProject::new("check-wasi-http-routes"), build_static_plugin_wasm(b"ok", b"ev"));
  for name in ["bad_routes.wasm", "bad_camel.wasm", "disabled_bad.wasm", "good_routes.wasm"] {
    dir.write_file(name, &wasm_bytes);
  }
  let cfg_path = dir.write_file("cordis.yml", "- id: bad-routes\n  name: ./bad_routes.wasm\n  routes:\n    - method: BOGUS\n      path: /api/test\n- id: bad-camel\n  name: ./bad_camel.wasm\n  httpRoutes:\n    - method: GET\n      path: missing-leading-slash\n- id: disabled-bad\n  name: ./disabled_bad.wasm\n  disabled: true\n  routes:\n    - method: BOGUS\n      path: nope\n- id: good-routes\n  name: ./good_routes.wasm\n  routes:\n    - method: GET\n      path: /health\n");
  let rep = run_check(&CheckOptions { path: ps(&cfg_path), extra_plugins: vec![], env: no_env_opts(), config_overrides: vec![], json: false, graph: None }, Some(&BTreeMap::new()));
  assert!(
    !rep.is_ok()
      && rep.diagnostics.iter().any(|d| d.kind == "invalid_config" && d.path.as_deref() == Some("./bad_routes.wasm"))
      && rep.diagnostics.iter().any(|d| d.kind == "invalid_config" && d.path.as_deref() == Some("./bad_camel.wasm"))
  );
  assert!(!rep.diagnostics.iter().any(|d| d.path.as_deref() == Some("./disabled_bad.wasm") || d.path.as_deref() == Some("./good_routes.wasm")));
}

#[test]
fn check_and_doctor_validate_declarative_wasm_manifests_and_intercepts() {
  let dir = TestProject::new("check-doctor-wasm-manifest-validation");
  for name in ["bad_profile.wasm", "bad_limits.wasm", "bad_wasi.wasm", "bad_intercept.wasm", "good_manifest.wasm"] {
    dir.write_file(name, b"\x00asm\x0d\x00\x01\x00");
  }
  let cfg_path = dir.write_file(
    "cordis.yml",
    r#"
- id: bad-profile
  name: ./bad_profile.wasm
  profile: nonexistent_profile
- id: bad-limits
  name: ./bad_limits.wasm
  limits:
    max_memory_bytes: -1
- id: bad-wasi
  name: ./bad_wasi.wasm
  wasi:
    stdio_mode: invalid_mode
- id: bad-intercept
  name: ./bad_intercept.wasm
  intercept:
    "std:fs":
      permissions: bogus_perm
- id: good-manifest
  name: ./good_manifest.wasm
  profile: minimal
  limits:
    max_memory_bytes: 1048576
  wasi:
    stdio_mode: drop
"#,
  );

  let check_rep =
    run_check(&CheckOptions { path: cfg_path.to_string_lossy().into_owned(), extra_plugins: vec![], env: no_env_opts(), config_overrides: vec![], json: false, graph: None }, Some(&BTreeMap::new()));
  assert!(!check_rep.is_ok(), "invalid declarative WASM manifests must fail check");
  for bad in ["./bad_profile.wasm", "./bad_limits.wasm", "./bad_wasi.wasm", "./bad_intercept.wasm"] {
    assert!(check_rep.diagnostics.iter().any(|d| d.kind == "invalid_config" && d.path.as_deref() == Some(bad)), "expected invalid_config diagnostic for {bad}, got: {:?}", check_rep.diagnostics);
  }
  assert!(!check_rep.diagnostics.iter().any(|d| d.path.as_deref() == Some("./good_manifest.wasm")), "valid manifest must pass check, got: {:?}", check_rep.diagnostics);

  let doc_rep =
    run_doctor(&DoctorOptions { path: cfg_path.to_string_lossy().into_owned(), allow_unsigned_wasm: true, env: no_env_opts(), ..Default::default() }, Some(&BTreeMap::new()), Some(dir.path()));
  assert!(doc_rep.has_failures(), "invalid declarative WASM manifests must fail doctor");
  for bad in ["./bad_profile.wasm", "./bad_limits.wasm", "./bad_wasi.wasm", "./bad_intercept.wasm"] {
    let expected = format!("manifest:{bad}");
    assert!(doc_rep.checks.iter().any(|c| c.name == expected && c.status == CheckStatus::Fail), "expected failing doctor check `{expected}`, got: {:?}", doc_rep.checks);
  }
  assert!(!doc_rep.checks.iter().any(|c| c.name == "manifest:./good_manifest.wasm"), "valid manifest must not emit failing manifest check, got: {:?}", doc_rep.checks);
}
#[test]
fn check_and_doctor_unify_wasm_specifiers_matched_build_abs_sidecars_and_traversal_rejection() {
  let dir = TestProject::new("wasm-spec-unify");
  let outside = TestProject::new("wasm-spec-outside");
  let (sk, pk) = (dir.path().join("keys/dev.key"), dir.path().join("keys/dev.pub"));
  keygen(&sk, &pk, true).unwrap();
  dir.write_file("plugins/a.wasm", VALID_COMPONENT_WASM_A);
  let cfg_path = dir.write_file("cordis.yml", "- id: alpha\n  name: plugins/a.wasm?v=1\n  source: ./plugin-src\n  sign_key: keys/dev.key\n- id: beta\n  name: plugins/a.wasm#main\n");
  let check_rep = run_check(
    &CheckOptions { path: ps(&cfg_path), extra_plugins: vec!["plugins/a.wasm?extra=1".into()], env: no_env_opts(), config_overrides: vec![], json: false, graph: None },
    Some(&BTreeMap::new()),
  );
  assert!(check_rep.is_ok(), "query/fragment WASM specifiers must pass check: {:?}", check_rep.diagnostics);

  let doc_unsigned = run_doctor(&doc_opts(&cfg_path, vec![ps(&pk)], false, false, false), Some(&BTreeMap::new()), Some(dir.path()));
  let alpha = find_check(&doc_unsigned, "plugin:plugins/a.wasm?v=1");
  assert_eq!(alpha.status, CheckStatus::Fail);
  assert!(alpha.fix_command.as_deref().is_some_and(|c| c.contains("cordis sign-wasm plugins/a.wasm --key keys/dev.key")), "expected normalized sign-wasm fix for matched_build, got: {alpha:?}");
  assert!(alpha.fixable, "matched_build with sign_key must mark fixable: {alpha:?}");

  let beta = find_check(&doc_unsigned, "plugin:plugins/a.wasm#main");
  assert_eq!(beta.status, CheckStatus::Fail);
  assert!(beta.fix_command.as_deref().is_some_and(|c| c.contains("cordis sign-wasm plugins/a.wasm --key ")), "expected normalized sign-wasm fix without #main, got: {beta:?}");

  let doc_allow = run_doctor(&doc_opts(&cfg_path, vec![], true, false, false), Some(&BTreeMap::new()), Some(dir.path()));
  assert_eq!(find_check(&doc_allow, "plugin:plugins/a.wasm?v=1").status, CheckStatus::Pass);
  assert_eq!(find_check(&doc_allow, "plugin:plugins/a.wasm#main").status, CheckStatus::Pass);

  // `./plugins/a.wasm` must match `plugins/a.wasm` build entry via normalized confined relative path.
  let cfg_dot = dir.write_file("cordis_dot.yml", "- id: alpha\n  name: ./plugins/a.wasm?v=1\n  source: ./plugin-src\n  sign_key: keys/dev.key\n");
  let doc_dot = run_doctor(&doc_opts(&cfg_dot, vec![ps(&pk)], false, false, false), Some(&BTreeMap::new()), Some(dir.path()));
  let alpha_dot = find_check(&doc_dot, "plugin:./plugins/a.wasm?v=1");
  assert_eq!(alpha_dot.status, CheckStatus::Fail);
  assert!(alpha_dot.fixable, "./plugins/a.wasm must match plugins/a.wasm build entry with sign_key: {alpha_dot:?}");

  // Absolute --wasm outside project root must fail both check and doctor confinement (strict and --allow-unsigned-wasm).
  let ext_wasm = outside.write_file("ext.wasm", VALID_COMPONENT_WASM_A);
  let ext_manifest = cordis_package_wasm::WasmPluginManifest::new("ext-plugin");
  outside.write_file("ext.wasm.postcard", postcard::to_allocvec(&ext_manifest).unwrap());
  cordis_cli::run_sign_wasm(&cordis_cli::SignWasmOptions { wasm_path: ps(&ext_wasm), secret_key_path: ps(&sk), plugin_name: Some("ext-plugin".into()), ..Default::default() }).unwrap();
  let check_abs = run_check(&CheckOptions { path: ps(&cfg_path), extra_plugins: vec![ps(&ext_wasm)], env: no_env_opts(), config_overrides: vec![], json: false, graph: None }, Some(&BTreeMap::new()));
  assert!(!check_abs.is_ok(), "unconfined absolute --wasm outside project root must fail check: {:?}", check_abs.diagnostics);
  let mut abs_opts = doc_opts(&cfg_path, vec![ps(&pk)], false, false, false);
  abs_opts.extra_plugins = vec![ps(&ext_wasm)];
  let doc_abs = run_doctor(&abs_opts, Some(&BTreeMap::new()), Some(dir.path()));
  let abs_check = find_check(&doc_abs, &format!("plugin:{}", ext_wasm.display()));
  assert_eq!(abs_check.status, CheckStatus::Fail, "absolute --wasm outside project root must fail doctor confinement: {abs_check:?}");
  let mut abs_allow_opts = doc_opts(&cfg_path, vec![], true, false, false);
  abs_allow_opts.extra_plugins = vec![ps(&ext_wasm)];
  let doc_abs_allow = run_doctor(&abs_allow_opts, Some(&BTreeMap::new()), Some(dir.path()));
  let abs_allow_check = find_check(&doc_abs_allow, &format!("plugin:{}", ext_wasm.display()));
  assert_eq!(abs_allow_check.status, CheckStatus::Fail, "absolute --wasm outside project root must fail doctor even with --allow-unsigned-wasm: {abs_allow_check:?}");

  // Relative traversal path must still be rejected by confinement under base.
  let rel_esc = format!("../{}/ext.wasm", outside.path().file_name().unwrap().to_string_lossy());
  let mut rel_opts = doc_opts(&cfg_path, vec![ps(&pk)], false, false, false);
  rel_opts.extra_plugins = vec![rel_esc.clone()];
  let doc_rel = run_doctor(&rel_opts, Some(&BTreeMap::new()), Some(dir.path()));
  let rel_check = find_check(&doc_rel, &format!("plugin:{rel_esc}"));
  assert_eq!(rel_check.status, CheckStatus::Fail, "relative traversal must fail doctor confinement: {rel_check:?}");
}

#[tokio::test]
async fn logger_intercept_parsing_and_native_runtime_error_event_attachment() {
  // 1. Validate parse_logger_intercept for string, object (numeric & named levels), optional required, and error cases.
  assert_eq!(parse_logger_intercept(&cfg_val!("custom:svc")).unwrap(), LoggerIntercept { name: Some("custom:svc".into()), level: None });
  assert_eq!(parse_logger_intercept(&obj([("name", cfg_val!("auth")), ("level", cfg_val!("debug"))])).unwrap(), LoggerIntercept { name: Some("auth".into()), level: Some(LoggerLevel::Debug.as_u8()) });
  assert_eq!(parse_logger_intercept(&obj([("level", ConfigValue::Int(1)), ("required", ConfigValue::Bool(false))])).unwrap(), LoggerIntercept { name: None, level: Some(LoggerLevel::Warn.as_u8()) });
  assert_err_contains(parse_logger_intercept(&cfg_val!("   ")), "empty");
  assert_err_contains(parse_logger_intercept(&obj([("level", cfg_val!("bogus"))])), "unknown log level");
  assert_err_contains(parse_logger_intercept(&obj([("unknown", ConfigValue::Bool(true))])), "invalid intercept.logger");

  // 2. NativeRuntime::boot provides LoggerService on `std:logger` and attaches realm-filtered ErrorEvent logging.
  let dir = TestProject::new("logger-rt-attach");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let svc = LoggerService::with_buffer_capacity(64);
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.set_level_filter(None);
  let rt =
    NativeRuntime::boot(&WorkerConfig { path: ps(&cfg_path), base_url: Some(ps(dir.path())), env: no_env_opts(), ..Default::default() }, &svc.logger("cli"), BootOptions::default()).await.unwrap();
  let scoped = rt.ctx().get_service::<LoggerService>().expect("NativeRuntime must provide LoggerService on std:logger");
  let root_log = scoped.call(None);
  assert_eq!(root_log.name, "root");

  // Spawn a child fiber that fails synchronously inside the same realm -> ErrorEvent logged to LoggerService history.
  let failing = Component::new(|_ctx| Err(CoreError::custom("boom-in-runtime"))).with_name("FailingPlugin");
  let child = rt.ctx().use_component(failing).unwrap();
  let child_err = child.await_active().await.unwrap_err().to_string();
  assert!(!child_err.is_empty(), "expected disposed/failed child error");
  let history = svc.history();
  assert!(
    history.iter().any(|m| m.name.as_ref() == "failing-plugin" && m.args.iter().any(|a| matches!(a, cordis_logger::LogValue::String(s) if s.contains("boom-in-runtime")))),
    "expected failing-plugin error in history, got: {history:?}"
  );

  // 3. Declarative `intercept` for `std:logger` via Include passes LoggerIntercept to plugins.
  let observed = Arc::new(Mutex::new(None::<(String, Option<u8>)>));
  let obs_c = Arc::clone(&observed);
  let comps = ComponentMap::new();
  comps.register(
    "probe",
    Component::new(move |ctx| {
      let log = ctx.service::<LoggerService>()?.call(None);
      *obs_c.lock().unwrap() = Some((log.name, log.level));
      Ok(EffectOutput::None)
    }),
  );
  let spawner = build_spec_spawner(comps);
  let decl_ctx = Context::new();
  decl_ctx.provide(Arc::new(svc.clone())).unwrap();
  let decl = obj([("id", cfg_val!("p1")), ("name", cfg_val!("probe")), ("intercept", obj([("std:logger", obj([("name", cfg_val!("intercepted:probe")), ("level", cfg_val!("trace"))]))]))]);
  let f = spawner(&decl_ctx, decl).unwrap();
  f.await_active().await.unwrap();
  assert_eq!(observed.lock().unwrap().as_ref(), Some(&("intercepted:probe".to_owned(), Some(LoggerLevel::Trace.as_u8()))));
  rt.shutdown().await;
}

#[test]
fn builtin_service_validation_rejects_unknown_names_in_check_and_doctor() {
  let err = validate_builtin_service_config("@cordisjs/servr", &ConfigValue::Null).unwrap_err();
  assert!(err.contains("unknown built-in service `@cordisjs/servr`") && err.contains("@cordisjs/server"), "unexpected error: {err}");
  let err_unknown = validate_builtin_service_config("@cordisjs/nonexistent-xyz", &ConfigValue::Null).unwrap_err();
  assert!(err_unknown.contains("unknown built-in service `@cordisjs/nonexistent-xyz`"), "unexpected error: {err_unknown}");
  for valid in ["@cordisjs/env", "@cordisjs/fs", "@cordisjs/logger", "@cordisjs/timer", "@cordisjs/ssr", "@cordisjs/hmr"] {
    assert!(validate_builtin_service_config(valid, &ConfigValue::Null).is_ok(), "{valid} should validate");
  }
  let dir = TestProject::new("doctor-builtin-validation").with_config("- id: typo\n  name: \"@cordisjs/servr\"\n- id: bad-srv\n  name: \"@cordisjs/server\"\n  config:\n    port: \"not-a-port\"\n");
  let report = run_doctor(&DoctorOptions { path: ps(dir.cfg_path()), allow_unsigned_wasm: true, env: no_env_opts(), ..Default::default() }, Some(&BTreeMap::new()), Some(dir.path()));
  assert!(report.has_failures());
  let typo_chk = report.checks.iter().find(|c| c.name == "service:@cordisjs/servr").expect("missing typo service check");
  assert!(typo_chk.status == CheckStatus::Fail && typo_chk.message.contains("unknown built-in service"));
  #[cfg(feature = "server")]
  {
    let srv_chk = report.checks.iter().find(|c| c.name == "service:@cordisjs/server").expect("missing server config check");
    assert_eq!(srv_chk.status, CheckStatus::Fail);
  }
}

#[cfg(all(unix, feature = "builder"))]
#[test]
fn doctor_tool_execution_is_bounded_for_noisy_output() {
  let dir = TestProject::new("doctor-bounded-tool")
    .with_file("plug/Cargo.toml", "[package]\nname = \"bounded-plug\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n")
    .with_file("plug/src/lib.rs", "pub fn noop() {}\n")
    .with_config("builds:\n  - id: bounded\n    source: ./plug\n    output: ./dist/bounded.wasm\n");
  let bin_dir = dir.join("bin");
  std::fs::create_dir_all(&bin_dir).unwrap();
  for (name, body) in [("cargo", "#!/bin/sh\nexit 0\n"), ("rustc", "#!/bin/sh\nhead -c 2097152 /dev/zero | tr '\\0' 'x' >&2\nexit 1\n")] {
    let p = bin_dir.join(name);
    std::fs::write(&p, body).unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
  }
  let penv = BTreeMap::from([("PATH".to_owned(), bin_dir.to_string_lossy().into_owned())]);
  let report = run_doctor(&DoctorOptions { path: ps(dir.cfg_path()), allow_unsigned_wasm: true, env: no_env_opts(), ..Default::default() }, Some(&penv), Some(dir.path()));
  let build_chk = report.checks.iter().find(|c| c.name == "toolchain:bounded").expect("missing toolchain:bounded check");
  assert!(build_chk.status == CheckStatus::Fail && build_chk.message.contains("rustc --print sysroot"));
  assert!(build_chk.message.len() <= cordis_cli::MAX_CMD_OUTPUT_BYTES + 256);
}

#[test]
fn apply_patches_key_order_is_deterministic_and_env_separator_works_with_origins() {
  let base = vec![cfg_val!({ "id": "p1", "name": "demo" })];
  let mut patch = PatchOptions { id: Some("p1".into()), ..Default::default() };
  for (k, v) in [("zebra", 1), ("alpha", 2), ("middle", 3), ("beta", 4), ("omega", 5)] {
    patch.set_override(k.into(), cfg_val!(v));
  }
  let first = apply_patches(&base, std::slice::from_ref(&patch));
  let first_keys: Vec<&str> = first.data[0].as_object_ref().unwrap().iter().map(|(k, _)| k.as_str()).collect();
  assert_eq!(first_keys, vec!["id", "name", "alpha", "beta", "middle", "omega", "zebra"]);
  for _ in 0..8 {
    let next = apply_patches(&base, std::slice::from_ref(&patch));
    let keys: Vec<&str> = next.data[0].as_object_ref().unwrap().iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, first_keys);
  }

  let dir = TestProject::new("custom-env-sep-origins").with_config("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 3000\n    host: 127.0.0.1\n");
  let env_map = BTreeMap::from([("CORDIS___SRV___PORT".to_owned(), "4321".to_owned())]);
  let cli_env = cordis_cli::load_cli_env_for_config(dir.cfg_path().to_str().unwrap(), &no_env_opts(), Some(&env_map)).unwrap();
  let resolved = cordis_cli::resolve_config_sync_with_separator(dir.cfg_path(), &cli_env, Some("CORDIS"), "___", &[]).unwrap();
  assert_eq!(resolved.value.as_array().unwrap()[0].get("config").unwrap().get("port"), Some(&cfg_val!(4321)));
  assert!(resolved.env_origins.iter().any(|(path, origin)| path.contains(&PathSegment::Key("port".into())) && origin.contains("CORDIS___SRV___PORT")));
}

#[test]
fn parse_yaml_and_manifest_reject_scalar_alias_byte_bomb() {
  let blob = "a".repeat(990 * 1024);
  let mut manifest_yaml = format!("name: evil-plugin\nanchor: &blob {blob}\npayload:\n");
  for _ in 0..100 {
    manifest_yaml.push_str("  - *blob\n");
  }
  assert!(manifest_yaml.len() < cordis_cli::MAX_MANIFEST_FILE_BYTES);

  let dir = TestProject::new("yaml-manifest-byte-bomb").with_file("plugin.yaml", &manifest_yaml);
  let err = load_wasm_manifest_file(&dir.join("plugin.yaml")).unwrap_err();
  assert!(err.contains("YAML expanded byte limit exceeded") && err.contains(&MAX_MANIFEST_YAML_EXPANDED_BYTES.to_string()), "unexpected manifest error: {err}");

  let doc = parse_yaml(&manifest_yaml);
  assert!(
    doc.errors.iter().any(|e| e.message.contains("YAML expanded byte limit exceeded") && e.message.contains(&MAX_YAML_EXPANDED_BYTES.to_string())),
    "unexpected parse_yaml errors: {:?}",
    doc.errors
  );
}

#[test]
fn parse_yaml_rejects_merge_key_byte_and_node_bombs() {
  let chunk = "m".repeat(128 * 1024);
  let mut yaml = String::from("base: &base\n");
  for i in 0..8 {
    yaml.push_str(&format!("  k{i}: {chunk}\n"));
  }
  for i in 0..24 {
    yaml.push_str(&format!("m{i}: &m{i}\n  <<: *base\n  extra{i}: ok\n"));
  }
  let doc = parse_yaml(&yaml);
  assert!(doc.errors.iter().any(|e| e.message.contains("YAML expanded byte limit exceeded")), "expected byte limit error, got: {:?}", doc.errors);

  let merge_nodes_yaml = "base: &base\n  a: 1\n  b: 2\n  c: 3\n  d: 4\nmerged:\n  <<: *base\n";
  let node_doc = parse_yaml_with_limits(merge_nodes_yaml, 14, MAX_YAML_EXPANDED_BYTES);
  assert!(node_doc.errors.iter().any(|e| e.message.contains("YAML node limit exceeded")), "expected node limit error, got: {:?}", node_doc.errors);
}

#[test]
fn parse_yaml_with_limits_rejects_container_overhead_bomb() {
  let mut yaml = String::from("c0: &c0 [[], [], [], []]\n");
  for i in 1..=8 {
    yaml.push_str(&format!("c{i}: &c{i} [*c{p}, *c{p}, *c{p}, *c{p}]\n", p = i - 1));
  }
  let doc = parse_yaml_with_limits(&yaml, MAX_EVAL_NODES, 2_048);
  assert!(doc.errors.iter().any(|e| e.message.contains("YAML expanded byte limit exceeded")), "expected byte limit error, got: {:?}", doc.errors);
}

#[test]
fn parse_yaml_with_limits_budget_boundaries_zero_budget_and_merge_existing_key_preservation() {
  // Single scalar "hello" costs 1 node and YAML_NODE_OVERHEAD_BYTES (64) + 5 = 69 bytes.
  let exact_scalar = parse_yaml_with_limits("hello", 1, 69);
  assert!(exact_scalar.errors.is_empty(), "exact scalar budget should pass: {:?}", exact_scalar.errors);
  assert_eq!(exact_scalar.value, cfg_val!("hello"));

  // Exact fail at limit + 1 (i.e. budget = exact - 1 = 68 bytes).
  let fail_bytes = parse_yaml_with_limits("hello", 1, 68);
  assert!(fail_bytes.errors.iter().any(|e| e.message.contains("YAML expanded byte limit exceeded (max 68)")), "expected exact byte boundary failure, got: {:?}", fail_bytes.errors);

  // Zero node budget and zero byte budget both fail closed.
  let zero_nodes = parse_yaml_with_limits("hello", 0, 69);
  assert!(zero_nodes.errors.iter().any(|e| e.message.contains("YAML node limit exceeded (max 0)")), "expected zero node budget failure, got: {:?}", zero_nodes.errors);
  let zero_bytes = parse_yaml_with_limits("hello", 1, 0);
  assert!(zero_bytes.errors.iter().any(|e| e.message.contains("YAML expanded byte limit exceeded (max 0)")), "expected zero byte budget failure, got: {:?}", zero_bytes.errors);

  // Sequence of 2 scalars costs 3 nodes (seq + 2 scalars): passes at 3, fails at 2.
  let exact_nodes = parse_yaml_with_limits("[1, 2]", 3, 1_024);
  assert!(exact_nodes.errors.is_empty(), "exact node budget should pass: {:?}", exact_nodes.errors);
  let fail_nodes = parse_yaml_with_limits("[1, 2]", 2, 1_024);
  assert!(fail_nodes.errors.iter().any(|e| e.message.contains("YAML node limit exceeded (max 2)")), "expected exact node boundary failure, got: {:?}", fail_nodes.errors);

  // apply_merge preserves existing target keys (does not overwrite and skips charging merge budget for them).
  let merge_yaml = "base: &base\n  keep: from_base\n  add: from_base_add\ntarget:\n  keep: explicit_override\n  <<: *base\n";
  let merged_doc = parse_yaml_with_limits(merge_yaml, MAX_EVAL_NODES, MAX_YAML_EXPANDED_BYTES);
  assert!(merged_doc.errors.is_empty(), "valid merge should succeed: {:?}", merged_doc.errors);
  let target = merged_doc.value.get("target").expect("target object");
  assert_eq!(target.get("keep"), Some(&cfg_val!("explicit_override")));
  assert_eq!(target.get("add"), Some(&cfg_val!("from_base_add")));

  // Existing large key in target is skipped during apply_merge without charging merge byte budget.
  // Anchor definition (~4.3 KiB) + alias expansion (~4.3 KiB) fits within 10_000 bytes, whereas
  // merging `big` into `target` would add another ~4.2 KiB (~12.8 KiB) and exceed 10_000 bytes.
  let big_val = "z".repeat(4_096);
  let skip_budget_yaml = format!("base: &base\n  big: {big_val}\n  tiny: ok\ntarget:\n  big: local\n  <<: *base\n");
  let skip_doc = parse_yaml_with_limits(&skip_budget_yaml, MAX_EVAL_NODES, 10_000);
  assert!(skip_doc.errors.is_empty(), "skipped existing merge key must not charge duplicate byte budget: {:?}", skip_doc.errors);
  let skip_target = skip_doc.value.get("target").expect("skip target object");
  assert_eq!(skip_target.get("big"), Some(&cfg_val!("local")));
  assert_eq!(skip_target.get("tiny"), Some(&cfg_val!("ok")));

  let no_override_yaml = format!("base: &base\n  big: {big_val}\n  tiny: ok\ntarget:\n  <<: *base\n");
  let over_doc = parse_yaml_with_limits(&no_override_yaml, MAX_EVAL_NODES, 10_000);
  assert!(over_doc.errors.iter().any(|e| e.message.contains("YAML expanded byte limit exceeded (max 10000)")), "merging unoverridden large key must exceed 10_000 budget, got: {:?}", over_doc.errors);
}

#[test]
fn parse_yaml_and_manifest_preserve_valid_anchors_and_merges() {
  let yaml = "\
defaults: &defaults
  host: 127.0.0.1
  port: 8080
  retries: 3
secondary: &secondary
  port: 9090
  region: us-east-1
service:
  <<: [*defaults, *secondary]
  host: 0.0.0.0
alias_ref: *defaults
";
  let doc = parse_yaml(yaml);
  assert!(doc.errors.is_empty(), "unexpected errors: {:?}", doc.errors);
  let svc = doc.value.get("service").unwrap();
  assert_eq!(svc.get("host"), Some(&cfg_val!("0.0.0.0")));
  assert_eq!(svc.get("port"), Some(&cfg_val!(8080)));
  assert_eq!(svc.get("retries"), Some(&cfg_val!(3)));
  assert_eq!(svc.get("region"), Some(&cfg_val!("us-east-1")));
  assert_eq!(doc.value.get("alias_ref").unwrap().get("host"), Some(&cfg_val!("127.0.0.1")));

  let manifest_yaml = "\
name: anchor-plugin
inject: &shared_inject
  - my-custom-svc
allowed_provides: *shared_inject
";
  let dir = TestProject::new("yaml-manifest-valid-anchor").with_file("plugin.yml", manifest_yaml);
  let manifest = load_wasm_manifest_file(&dir.join("plugin.yml")).unwrap();
  assert_eq!(manifest.name, "anchor-plugin");
  assert!(manifest.inject.len() == 1 && manifest.inject.contains("my-custom-svc"));
  assert!(manifest.allowed_provides.len() == 1 && manifest.allowed_provides.contains("my-custom-svc"));
}

#[test]
fn parse_yaml_registers_anchored_quoted_merge_keys_and_enforces_alias_budgets() {
  let yaml = "\
double_quoted:
  &dq \"<<\": 1
  ref_val: *dq
single_quoted:
  &sq '<<': 2
  ref_val: *sq
tagged_quoted:
  !!str &tq \"<<\": 3
  ref_val: *tq
base: &base
  merged_key: ok
plain_merge:
  <<: *base
  local: true
";
  let doc = parse_yaml(yaml);
  assert!(doc.errors.is_empty(), "unexpected errors: {:?}", doc.errors);
  let dq = doc.value.get("double_quoted").unwrap();
  assert_eq!(dq.get("<<"), Some(&cfg_val!(1)));
  assert_eq!(dq.get("ref_val"), Some(&cfg_val!("<<")));
  let sq = doc.value.get("single_quoted").unwrap();
  assert_eq!(sq.get("<<"), Some(&cfg_val!(2)));
  assert_eq!(sq.get("ref_val"), Some(&cfg_val!("<<")));
  let tq = doc.value.get("tagged_quoted").unwrap();
  assert_eq!(tq.get("<<"), Some(&cfg_val!(3)));
  assert_eq!(tq.get("ref_val"), Some(&cfg_val!("<<")));
  let pm = doc.value.get("plain_merge").unwrap();
  assert_eq!(pm.get("merged_key"), Some(&cfg_val!("ok")));
  assert_eq!(pm.get("local"), Some(&cfg_val!(true)));
  assert!(pm.get("<<").is_none());

  let alias_bomb = format!("&k \"<<\": 1\nrefs: [{}]\n", vec!["*k"; 20].join(", "));
  let node_limited = parse_yaml_with_limits(&alias_bomb, 10, 1024 * 1024);
  assert!(node_limited.errors.iter().any(|e| e.message.contains("YAML node limit exceeded (max 10)")), "expected node limit error, got: {:?}", node_limited.errors);
  let byte_limited = parse_yaml_with_limits(&alias_bomb, MAX_EVAL_NODES, 512);
  assert!(byte_limited.errors.iter().any(|e| e.message.contains("YAML expanded byte limit exceeded (max 512)")), "expected byte limit error, got: {:?}", byte_limited.errors);
}

#[test]
fn parse_yaml_rejects_alias_and_merge_key_depth_bypass_and_allows_exact_boundary() {
  // Chained anchored arrays exceeding MAX_EVAL_DEPTH while staying well within node and byte budgets.
  let mut chained = format!("a0: &a0 {}1{}\n", "[".repeat(50), "]".repeat(50));
  for i in 1..=3 {
    chained.push_str(&format!("a{i}: &a{i} {}*a{}{}\n", "[".repeat(50), i - 1, "]".repeat(50)));
  }
  let chained_doc = parse_yaml(&chained);
  assert!(
    chained_doc.errors.iter().any(|e| e.message.contains("YAML nesting depth limit exceeded") && e.message.contains(&MAX_EVAL_DEPTH.to_string())),
    "expected depth limit error for chained anchors, got: {:?}",
    chained_doc.errors
  );

  // Merge-key alias exceeding MAX_EVAL_DEPTH within node and byte budgets.
  let merge_depth_yaml = format!("base: &base\n  deep: {}1{}\nwrapper: {}{{<<: *base}}{}\n", "[".repeat(40), "]".repeat(40), "[".repeat(24), "]".repeat(24));
  let merge_doc = parse_yaml(&merge_depth_yaml);
  assert!(
    merge_doc.errors.iter().any(|e| e.message.contains("YAML nesting depth limit exceeded") && e.message.contains(&MAX_EVAL_DEPTH.to_string())),
    "expected depth limit error for merge-key alias, got: {:?}",
    merge_doc.errors
  );

  // Exact MAX_EVAL_DEPTH (64) boundary: root map (1) + 33 outer arrays + anchored 30-level array = 64.
  let exact_container = format!("base: &base {}1{}\nexact: {}*base{}\n", "[".repeat(30), "]".repeat(30), "[".repeat(MAX_EVAL_DEPTH - 31), "]".repeat(MAX_EVAL_DEPTH - 31));
  let exact_doc = parse_yaml(&exact_container);
  assert!(exact_doc.errors.is_empty(), "exact 64-level container alias should pass: {:?}", exact_doc.errors);

  // One level deeper (65) must fail with a depth-limit error.
  let over_container = format!("base: &base {}1{}\nover: {}*base{}\n", "[".repeat(30), "]".repeat(30), "[".repeat(MAX_EVAL_DEPTH - 30), "]".repeat(MAX_EVAL_DEPTH - 30));
  let over_doc = parse_yaml(&over_container);
  assert!(
    over_doc.errors.iter().any(|e| e.message.contains("YAML nesting depth limit exceeded") && e.message.contains(&MAX_EVAL_DEPTH.to_string())),
    "65-level container alias must fail: {:?}",
    over_doc.errors
  );

  // Scalar alias (depth 0) at exact depth 64 (root map (1) + 63 arrays = 64) must succeed.
  let scalar_at_64 = format!("s: &s 42\nleaf: {}*s{}\n", "[".repeat(MAX_EVAL_DEPTH - 1), "]".repeat(MAX_EVAL_DEPTH - 1));
  let scalar_doc = parse_yaml(&scalar_at_64);
  assert!(scalar_doc.errors.is_empty(), "scalar alias at depth 64 should pass: {:?}", scalar_doc.errors);
  let mut cur = scalar_doc.value.get("leaf").unwrap();
  for _ in 0..(MAX_EVAL_DEPTH - 1) {
    cur = &cur.as_array().unwrap()[0];
  }
  assert_eq!(cur, &cfg_val!(42));
}

#[test]
fn yaml_dump_quotes_literal_merge_key_and_parser_restricts_merge_keys() {
  // 1. dump_yaml must quote literal "<<" keys (both scalar and object values) and round-trip losslessly.
  let obj_val = cfg_val!({ "<<": "literal-scalar", "nested": { "<<": { "a": 1, "b": 2 } }, "tag": "<tag>" });
  let dumped = dump_yaml(&obj_val);
  assert!(dumped.contains("\"<<\":"), "dump_yaml must quote literal << key:\n{dumped}");
  assert!(dumped.contains("tag: <tag>"), "<tag> should stay unquoted:\n{dumped}");
  let reparsed = parse_yaml(&dumped);
  assert!(reparsed.errors.is_empty(), "round-trip parse errors: {:?}", reparsed.errors);
  assert_eq!(reparsed.value, obj_val);

  // 2. Explicit !!str << tag must be treated as a literal "<<" key, not a merge key.
  let tagged = parse_yaml("base: &base\n  a: 1\nchild:\n  !!str <<: *base\n  b: 2\n");
  assert!(tagged.errors.is_empty(), "tagged parse errors: {:?}", tagged.errors);
  let child = tagged.value.get("child").unwrap();
  assert!(child.get("a").is_none(), "!!str << must not merge into parent");
  assert_eq!(child.get("<<").unwrap().get("a"), Some(&cfg_val!(1)));
  assert_eq!(child.get("b"), Some(&cfg_val!(2)));

  // 3. Anchored untagged plain &m <<: *base still merges, while *m in key position is a literal "<<" key.
  let anchored = parse_yaml("base: &base\n  a: 1\nmerged:\n  &m <<: *base\n  b: 2\nliteral:\n  ? *m\n  : hello\n");
  assert!(anchored.errors.is_empty(), "anchored parse errors: {:?}", anchored.errors);
  let merged = anchored.value.get("merged").unwrap();
  assert_eq!(merged.get("a"), Some(&cfg_val!(1)));
  assert_eq!(merged.get("b"), Some(&cfg_val!(2)));
  assert!(merged.get("<<").is_none());
  let literal = anchored.value.get("literal").unwrap();
  assert_eq!(literal.get("<<"), Some(&cfg_val!("hello")));
}

#[test]
fn yaml_dump_emits_explicit_block_keys_above_1024_bytes_and_round_trips() {
  // 1. 1024-byte plain key stays implicit (byte-for-byte unchanged) and round-trips.
  let key_1024 = "a".repeat(1024);
  let mut obj_1024 = cordis_spec::ConfigObject::new();
  obj_1024.insert(key_1024.clone(), cfg_val!("ok"));
  let doc_1024 = ConfigValue::Object(obj_1024);
  let dumped_1024 = dump_yaml(&doc_1024);
  assert_eq!(dumped_1024, format!("{key_1024}: ok"));
  let parsed_1024 = parse_yaml(&dumped_1024);
  assert!(parsed_1024.errors.is_empty(), "1024-byte key parse errors: {:?}", parsed_1024.errors);
  assert_eq!(parsed_1024.value, doc_1024);

  // 2. 1025-byte plain key uses explicit `? <key>` syntax and round-trips.
  let key_1025 = "b".repeat(1025);
  let mut obj_1025 = cordis_spec::ConfigObject::new();
  obj_1025.insert(key_1025.clone(), cfg_val!(42));
  let doc_1025 = ConfigValue::Object(obj_1025);
  let dumped_1025 = dump_yaml(&doc_1025);
  assert_eq!(dumped_1025, format!("? {key_1025}\n: 42"));
  let parsed_1025 = parse_yaml(&dumped_1025);
  assert!(parsed_1025.errors.is_empty(), "1025-byte key parse errors: {:?}", parsed_1025.errors);
  assert_eq!(parsed_1025.value, doc_1025);

  // 3. 600-quote escaped key (1202 rendered bytes) triggers explicit syntax and round-trips.
  let key_quotes = "\"".repeat(600);
  let mut obj_quotes = cordis_spec::ConfigObject::new();
  obj_quotes.insert(key_quotes, cfg_val!(true));
  let doc_quotes = ConfigValue::Object(obj_quotes);
  let dumped_quotes = dump_yaml(&doc_quotes);
  assert!(dumped_quotes.starts_with("? \""), "expected explicit quoted key:\n{dumped_quotes}");
  let parsed_quotes = parse_yaml(&dumped_quotes);
  assert!(parsed_quotes.errors.is_empty(), "600-quote key parse errors: {:?}", parsed_quotes.errors);
  assert_eq!(parsed_quotes.value, doc_quotes);

  // 4. 1025-byte key in a sequence-item object aligns `:` under `?` and preserves sibling keys.
  let mut seq_item = cordis_spec::ConfigObject::new();
  seq_item.insert(key_1025.clone(), cfg_val!("first"));
  seq_item.insert("short".to_owned(), cfg_val!(2));
  let mut seq_item_second = cordis_spec::ConfigObject::new();
  seq_item_second.insert("head".to_owned(), cfg_val!(1));
  seq_item_second.insert(key_1025.clone(), cfg_val!({ "nested_in_seq": [1, 2] }));
  let doc_seq = ConfigValue::Array(vec![ConfigValue::Object(seq_item), ConfigValue::Object(seq_item_second)]);
  let dumped_seq = dump_yaml(&doc_seq);
  assert!(dumped_seq.starts_with(&format!("- ? {key_1025}\n  : first\n  short: 2")), "unexpected sequence-item layout:\n{dumped_seq}");
  let parsed_seq = parse_yaml(&dumped_seq);
  assert!(parsed_seq.errors.is_empty(), "sequence-item long key parse errors: {:?}", parsed_seq.errors);
  assert_eq!(parsed_seq.value, doc_seq);

  // 5. 1025-byte key with nested container values (object and array) round-trips losslessly.
  let mut obj_nested = cordis_spec::ConfigObject::new();
  obj_nested.insert(key_1025.clone(), cfg_val!({ "inner": "val", "nums": [10, 20] }));
  obj_nested.insert("c".repeat(1025), cfg_val!([{"k": "v"}, 3]));
  let doc_nested = ConfigValue::Object(obj_nested);
  let dumped_nested = dump_yaml(&doc_nested);
  assert!(dumped_nested.contains(&format!("? {key_1025}\n:\n  inner: val")), "unexpected nested container layout:\n{dumped_nested}");
  let parsed_nested = parse_yaml(&dumped_nested);
  assert!(parsed_nested.errors.is_empty(), "nested container long key parse errors: {:?}", parsed_nested.errors);
  assert_eq!(parsed_nested.value, doc_nested);
}

#[cfg(feature = "json")]
#[test]
fn run_config_diff_key_reports_not_found_when_missing_in_both_modes() {
  let dir = TestProject::new("config-diff-missing-key");
  let base_path = dir.write_file("cordis.yml", "- id: app\n  name: app\n  config:\n    shared: 1\n    empty_box: {}\n");
  dir.write_file("cordis.development.yml", "- id: app\n  name: app\n  config:\n    only_dev: true\n");
  dir.write_file("cordis.production.yml", "- id: app\n  name: app\n  config:\n    only_prod: true\n");
  let mk_opts = |key: &str| ConfigOptions {
    path: ps(&base_path),
    diff: Some("production".into()),
    key: Some(key.into()),
    format: ConfigFormat::Json,
    env: EnvLoadOptions { mode: Some("development".into()), no_env: true, ..Default::default() },
    config_overrides: Vec::new(),
    origins: false,
    reveal: false,
  };

  // Missing in both modes -> Err("config key `...` not found").
  assert_err_contains(run_config(&mk_opts("app.config.nonexistent"), Some(&BTreeMap::new())), "config key `app.config.nonexistent` not found");

  // Present only in active mode (development) -> appears under removed.
  let ConfigOutput::Text(removed_json) = run_config(&mk_opts("app.config.only_dev"), Some(&BTreeMap::new())).unwrap() else { panic!("expected text") };
  assert!(removed_json.contains("\"removed\"") && removed_json.contains("only_dev"), "expected removed diff: {removed_json}");

  // Present only in target mode (production) -> appears under added.
  let ConfigOutput::Text(added_json) = run_config(&mk_opts("app.config.only_prod"), Some(&BTreeMap::new())).unwrap() else { panic!("expected text") };
  assert!(added_json.contains("\"added\"") && added_json.contains("only_prod"), "expected added diff: {added_json}");

  // Present in both modes as an empty object -> succeeds with empty diff.
  let ConfigOutput::Text(empty_json) = run_config(&mk_opts("app.config.empty_box"), Some(&BTreeMap::new())).unwrap() else { panic!("expected text") };
  assert!(empty_json.contains("\"added\": {}") && empty_json.contains("\"removed\": {}") && empty_json.contains("\"changed\": {}"), "expected empty diff: {empty_json}");
}

#[cfg(all(feature = "json", feature = "builder"))]
#[test]
fn cli_verbose_emits_stderr_diagnostics_and_preserves_stdout_for_config_check_doctor_info() {
  let dir = TestProject::new("cli-verbose-config-diag");
  let cfg_path = dir.write_file("cordis.yml", "- id: env\n  name: \"@cordisjs/env\"\n  config:\n    mode: development\n");
  let bin = env!("CARGO_BIN_EXE_cordis");
  let run_bin = |args: &[&str]| Command::new(bin).args(args).output().expect("spawn cordis");

  for (cmd, base_args) in [
    ("check", vec!["--color", "never", "check", "--no-env", cfg_path.to_str().unwrap()]),
    ("config", vec!["--color", "never", "config", "--no-env", "--format", "json", cfg_path.to_str().unwrap()]),
    ("info", vec!["--color", "never", "info", "--no-env", "--json", cfg_path.to_str().unwrap()]),
    ("doctor", vec!["--color", "never", "doctor", "--no-env", "--json", cfg_path.to_str().unwrap()]),
  ] {
    let normal = run_bin(&base_args);
    let mut v_args = vec!["--verbose"];
    v_args.extend_from_slice(&base_args);
    let verbose = run_bin(&v_args);
    assert_eq!(normal.status.code(), verbose.status.code(), "{cmd}: exit code changed with --verbose");
    assert_eq!(normal.stdout, verbose.stdout, "{cmd}: stdout must stay byte-for-byte identical with --verbose");
    let v_err = String::from_utf8_lossy(&verbose.stderr);
    assert!(v_err.contains(&format!("[cordis {cmd}]")), "{cmd}: expected verbose stderr diagnostic, got: {v_err:?}");

    let mut qv_args = vec!["--quiet", "--verbose"];
    qv_args.extend_from_slice(&base_args);
    let qv = run_bin(&qv_args);
    let qv_err = String::from_utf8_lossy(&qv.stderr);
    assert!(!qv_err.contains(&format!("[cordis {cmd}]")), "{cmd}: --quiet must suppress --verbose diagnostics, got: {qv_err:?}");
  }
}

#[tokio::test]
async fn include_config_watcher_is_non_recursive_and_ignores_nested_config_and_overlay_files() {
  let ws = TestProject::new("watch-nonrecursive-include").with_config("- id: app\n  name: counter\n  config:\n    count: 1\n");
  ws.create_dir("nested");
  let comps = ComponentMap::new();
  let (latest, updated) = crate::common::register_latest_int_recorder(&comps, "counter", "count");
  let recursive_flags = Arc::new(Mutex::new(Vec::new()));
  let flags = Arc::clone(&recursive_flags);
  let fs = Fs::with_base_url(Url::from_directory_path(ws.path()).unwrap()).unwrap();
  let provider = crate::common::HookFsProvider::local().with_on_watch(move |watcher, inner| {
    flags.lock().unwrap().push(watcher.options().recursive);
    inner.watch(Arc::clone(watcher))
  });
  let _m = fs.mount("file:", Arc::new(provider)).unwrap();
  let inc = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), mode: Some("dev".into()), watch: true, ..Default::default() }, comps).await.unwrap();
  inc.settle().await.unwrap();

  assert_eq!(*recursive_flags.lock().unwrap(), vec![false], "Include config watcher must register with recursive: false");
  assert_eq!(*latest.lock().unwrap(), 1);
  let rev_initial = inc.revision();

  // Identically named files inside a subdirectory must be ignored by the non-recursive watcher.
  ws.write_file("nested/cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 777\n");
  ws.write_file("nested/cordis.local.yml", "- id: app\n  config:\n    count: 778\n");
  ws.write_file("nested/cordis.dev.yml", "- id: app\n  config:\n    count: 779\n");

  // Top-level overlay write must still be detected and reconciled.
  wait_latest_int(&latest, &updated, 42, || {
    ws.write_file("cordis.local.yml", "- id: app\n  config:\n    count: 42\n");
  })
  .await;
  assert_eq!(inc.revision(), rev_initial + 1);

  // Top-level config write (after removing overlay) must still be detected and reconciled.
  std::fs::remove_file(ws.join("cordis.local.yml")).unwrap();
  wait_latest_int(&latest, &updated, 99, || {
    ws.write_file("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 99\n");
  })
  .await;
  assert_eq!(*latest.lock().unwrap(), 99);
  inc.dispose().await.unwrap();
}

crate::common::mt_test!(runtime_env_watcher_is_non_recursive_and_ignores_nested_dotenv_files, async {
  let names: HashSet<String> = [String::from(".env"), String::from(".env.local")].into_iter().collect();
  assert!(matches_env_watch_path(&names, ".env", false));
  assert!(matches_env_watch_path(&names, ".env.local", false));
  assert!(!matches_env_watch_path(&names, "nested/.env", false));
  assert!(!matches_env_watch_path(&names, ".env", true));

  let dir = TestProject::new("watch-nonrecursive-env");
  dir.create_dir("nested");
  let env_path = dir.write_file(".env", "CORDIS__ENV_SVC__MODE=top-initial\n");
  let nested_env = dir.write_file("nested/.env", "CORDIS__ENV_SVC__MODE=nested-initial\n");
  let cfg_path = dir.write_file("cordis.yml", "- id: env_svc\n  name: \"@cordisjs/env\"\n  config:\n    mode: base-mode\n");
  let cfg = WorkerConfig { path: ps(&cfg_path), watch: true, ..WorkerConfig::default() };
  let penv = BTreeMap::new();
  let rt = boot_rt(&cfg, &penv).await;
  let get_mode = |r: &NativeRuntime| r.include().effective_tree().first().and_then(|d| d.get("config")).and_then(|c| c.get("mode")).and_then(ConfigValue::as_str).map(str::to_owned);

  assert_eq!(get_mode(&rt).as_deref(), Some("top-initial"));
  assert!(rt.env_watch_count() > 0);
  assert!(rt.env_watchers_are_non_recursive(), "env watchers must be configured with recursive: false");
  let rev_initial = rt.include().revision();

  // Mutating an identically named .env in a nested directory must not trigger a reload.
  let (svc_notify, _svc_sub) = crate::common::subscribe_service_notify(&rt);
  wr(&nested_env, "CORDIS__ENV_SVC__MODE=nested-reloaded\n");
  assert!(
    !crate::common::wait_notified(&svc_notify, Duration::from_millis(80), || rt.include().revision() != rev_initial).await,
    "mutating nested/.env must not trigger an env reload within the debounce window"
  );
  assert_eq!(rt.include().revision(), rev_initial);

  // Mutating the top-level .env must trigger a reload deterministically.
  wr(&env_path, "CORDIS__ENV_SVC__MODE=top-reloaded\n");
  assert!(crate::common::wait_notified(&svc_notify, Duration::from_secs(5), || get_mode(&rt).as_deref() == Some("top-reloaded")).await);
  // A single `refresh_with_env` bumps revision twice (bump_revision_with + finish_reconcile).
  assert_eq!(rt.include().revision(), rev_initial + 2);
  rt.shutdown().await;
});

#[cfg(feature = "json")]
#[test]
fn to_json_schema_exports_dependent_schemas() {
  use cordis_spec::schema::SchemaType;
  let dep = SchemaType::object().required_field("billing_address", SchemaType::string()).build();
  let schema = SchemaType::object().optional_field("credit_card", SchemaType::string()).dependent_schema("credit_card", dep).build();
  let js = cordis_cli::to_json_schema(&schema, Some("Payment"), None);
  let dep_schemas = js.get("dependentSchemas").expect("dependentSchemas must be emitted");
  let cc_dep = dep_schemas.get("credit_card").expect("credit_card dependent schema missing");
  assert_eq!(cc_dep.get("type").and_then(ConfigValue::as_str), Some("object"));
  assert_eq!(cc_dep.get("properties").and_then(|p| p.get("billing_address")).and_then(|b| b.get("type")).and_then(ConfigValue::as_str), Some("string"));
  assert_eq!(cc_dep.get("required").and_then(ConfigValue::as_array).and_then(|a| a.first()).and_then(ConfigValue::as_str), Some("billing_address"));
}

#[cfg(feature = "server")]
#[tokio::test]
async fn declarative_server_middlewares_validate_schema_and_runtime_wiring() {
  // 1. Validation rejects invalid CORS credentials + wildcard origin and empty static_files.root
  let bad_cors = parse_yaml("cors:\n  origin: any\n  credentials: true\n").value;
  assert!(validate_builtin_service_config("@cordisjs/server", &bad_cors).unwrap_err().contains("credentials"));

  let bad_static = parse_yaml("static_files:\n  root: \"\"\n").value;
  assert!(validate_builtin_service_config("@cordisjs/server", &bad_static).unwrap_err().contains("root"));

  // 2. Schema export exposes all built-in server middleware sections
  #[cfg(feature = "json")]
  {
    let (schema, _, _) = builtin_config_schema(Some("server")).unwrap();
    let js = cordis_cli::to_json_schema(schema, Some("@cordisjs/server"), None);
    let props = js.get("properties").expect("server schema properties");
    for field in ["acl", "cors", "rate_limit", "static_files", "tracing"] {
      assert!(props.get(field).is_some(), "missing middleware `{field}` in server JSON schema");
    }
  }

  // 3. End-to-end runtime boot wires acl, cors, rate_limit, static_files, and tracing
  let dir = TestProject::new("declarative-server-mw")
    .with_file("public/hello.txt", "hello-from-static")
    .with_config(
      "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 0\n    acl:\n      allowed_hosts:\n        list: [\"allowed.test\"]\n      deny_hosts: [\"blocked.test\"]\n    cors:\n      origin:\n        exact: https://app.example\n      credentials: true\n    rate_limit:\n      max: 2\n      window_ms: 60000\n    static_files:\n      root: ./public\n      fallthrough: false\n    tracing:\n      enabled: false\n      min_level: warn\n",
    );
  let rt = boot_rt(&WorkerConfig { path: ps(dir.cfg_path()), env: no_env_opts(), ..WorkerConfig::default() }, &BTreeMap::new()).await;
  let srv = rt.ctx().get_named::<cordis_server::Server>("std:server").expect("std:server registered");

  // Denied host rejected by ACL (404) before consuming rate limit
  let denied = srv.inject(cordis_server::Request::get("/hello.txt").with_header("host", "blocked.test")).await;
  assert_eq!(denied.status, 404);

  // Allowed host serves static file with CORS headers and rate-limit headers
  let r1 = srv.inject(cordis_server::Request::get("/hello.txt").with_header("host", "allowed.test").with_header("origin", "https://app.example")).await;
  assert_eq!(r1.status, 200);
  assert_eq!(r1.headers.get("access-control-allow-origin"), Some("https://app.example"));
  assert_eq!(r1.headers.get("access-control-allow-credentials"), Some("true"));
  assert_eq!(r1.headers.get("x-ratelimit-limit"), Some("2"));
  assert_eq!(r1.into_text().await.unwrap(), "hello-from-static");

  // Second request allowed; third request hits rate limit (429)
  let r2 = srv.inject(cordis_server::Request::get("/hello.txt").with_header("host", "allowed.test")).await;
  assert_eq!(r2.status, 200);
  let r3 = srv.inject(cordis_server::Request::get("/hello.txt").with_header("host", "allowed.test")).await;
  assert_eq!(r3.status, 429);

  rt.shutdown().await;
}

#[test]
fn yaml_dump_quotes_document_end_marker_and_dot_graph_escapes_backslashes() {
  // 1. YAML dumper quotes `...`, `... `, and `...\t` so round-trip parsing preserves them as strings.
  for s in ["...", "... trailing", "...\tindented", "---"] {
    let mut obj = cordis_spec::ConfigObject::new();
    obj.insert("val".to_owned(), ConfigValue::String(s.to_owned()));
    let doc = ConfigValue::Object(obj);
    let dumped = dump_yaml(&doc);
    assert!(dumped.contains('"'), "expected quoted YAML for {s:?}, got:\n{dumped}");
    let parsed = parse_yaml(&dumped);
    assert!(parsed.errors.is_empty(), "YAML round-trip parse errors for {s:?}: {:?}", parsed.errors);
    assert_eq!(parsed.value, doc, "YAML round-trip mismatch for {s:?}");
  }

  // 2. DOT dependency graph escapes backslashes, quotes, and newlines in node IDs and edges.
  #[cfg(feature = "json")]
  {
    let snap = DependencyGraphSnapshot {
      nodes: vec![r#"plugin\a"#.into(), r#"pkg\"name"#.into(), r#"trail\"#.into(), "line1\nline2\r\nend".into()],
      edges: vec![(r#"plugin\a"#.into(), r#"pkg\"name"#.into()), (r#"trail\"#.into(), "line1\nline2\r\nend".into())],
    };
    let out = format_dependency_graph(&snap, GraphFormat::Dot).unwrap();
    let ConfigOutput::Text(dot) = out else { panic!("expected Text DOT output") };
    assert!(dot.contains(r#""plugin\\a""#), "DOT node ID must escape backslash:\n{dot}");
    assert!(dot.contains(r#""pkg\\\"name""#), "DOT node ID must escape backslash and quote:\n{dot}");
    assert!(dot.contains(r#""trail\\""#), "DOT node ID must escape trailing backslash:\n{dot}");
    assert!(dot.contains(r#""line1\nline2\r\nend""#), "DOT node ID must escape CR/LF:\n{dot}");
    assert!(dot.contains(r#""trail\\" -> "line1\nline2\r\nend";"#), "DOT edge must escape backslashes and CR/LF:\n{dot}");
    // Every node/edge statement stays on a single line (no raw embedded newlines):
    // 1 header + 4 nodes + 2 edges + 1 closing brace = 8 lines.
    assert_eq!(dot.lines().count(), 8, "DOT output must not split statements on embedded newlines:\n{dot}");
    assert!(!dot.contains('\r'), "DOT output must not contain raw carriage returns:\n{dot}");

    let ConfigOutput::Text(mmd) = format_dependency_graph(&snap, GraphFormat::Mermaid).unwrap() else { panic!("expected Text Mermaid output") };
    assert!(mmd.contains(r#""trail\\" --> "line1\nline2\r\nend""#), "Mermaid edge must escape backslashes and CR/LF:\n{mmd}");
    assert!(!mmd.contains('\r'), "Mermaid output must not contain raw carriage returns:\n{mmd}");
  }
}

#[cfg(feature = "builder")]
#[test]
fn run_command_bounded_sync_handles_duration_max_without_overflow() {
  let mut cmd = std::process::Command::new(if cfg!(windows) { "cmd" } else { "sh" });
  if cfg!(windows) {
    cmd.args(["/C", "echo ok"]);
  } else {
    cmd.args(["-c", "echo ok"]);
  }
  let (status, stdout, _stderr) = cordis_cli::run_command_bounded_sync(&mut cmd, "echo", Duration::MAX, 1024).expect("Duration::MAX must not panic or overflow");
  assert!(status.success());
  assert_eq!(String::from_utf8_lossy(&stdout).trim(), "ok");
}

#[cfg(feature = "json")]
#[test]
fn schema_meta_serde_json_and_json_schema_draft_2020_12_emission() {
  use cordis_spec::schema::{SchemaMeta, SchemaType};

  // 1. Legacy bare SchemaKind JSON inputs deserialize cleanly alongside annotated SchemaType JSON.
  let legacy_bool: SchemaType = serde_json::from_str(r#""Boolean""#).expect("legacy unit variant");
  assert_eq!(legacy_bool, SchemaType::boolean());
  let legacy_ref: SchemaType = serde_json::from_str(r#"{"Ref":"my_def"}"#).expect("legacy newtype variant");
  assert_eq!(legacy_ref, SchemaType::ref_def("my_def"));
  let legacy_str: SchemaType = serde_json::from_str(r#"{"String":{"min_len":2,"max_len":10,"one_of":null}}"#).expect("legacy struct variant");
  assert_eq!(legacy_str, SchemaType::string().min_len(2).max_len(10));

  // Unannotated SchemaType serializes as bare SchemaKind for backward compatibility.
  assert_eq!(serde_json::to_string(&SchemaType::boolean()).unwrap(), r#""Boolean""#);

  // Annotated SchemaType roundtrips through serde_json with all 7 metadata fields.
  let item = SchemaType::string()
    .title("Tag")
    .describe("Single tag value")
    .with_default_annotation(ConfigValue::String("default-tag".into()))
    .with_examples(["alpha", "beta"])
    .deprecated()
    .read_only()
    .write_only();
  let json_str = serde_json::to_string(&item).unwrap();
  let decoded: SchemaType = serde_json::from_str(&json_str).unwrap();
  assert_eq!(decoded, item);

  // Empty meta wrapper normalizes to None.
  let empty_meta: SchemaType = serde_json::from_str(r#"{"kind":"Boolean","meta":{}}"#).unwrap();
  assert_eq!(empty_meta, SchemaType::boolean());
  assert!(empty_meta.meta().is_none());

  // 2. to_json_schema emits all 7 keywords on root, $defs, unions, arrays, tuples, maps, and object properties.
  let schema = SchemaType::object()
    .required_field(
      "token",
      SchemaType::string()
        .title("Auth Token")
        .describe("Schema-level token description")
        .with_default_annotation(ConfigValue::String("schema-default".into()))
        .with_example(ConfigValue::String("tok_123".into()))
        .write_only(),
    )
    .with_description("Field-level override description")
    .with_default(ConfigValue::String("field-default".into()))
    .optional_field("tags", SchemaType::array(item.clone()).build().title("Tag List"))
    .optional_field("pair", SchemaType::tuple([SchemaType::integer().title("X"), SchemaType::integer().title("Y")]).build().describe("2D point"))
    .optional_field("labels", SchemaType::map(SchemaType::string().describe("Label value")).title("Labels"))
    .optional_field("choice", SchemaType::union([SchemaType::string().title("As String"), SchemaType::integer().title("As Int")]).describe("Union field"))
    .optional_field("ref_item", SchemaType::ref_def("Shared"))
    .build()
    .title("Schema Root Title")
    .describe("Schema Root Desc")
    .with_examples([ConfigValue::object(vec![("token".into(), "tok".into())])])
    .deprecated()
    .read_only()
    .with_def("Shared", SchemaType::boolean().title("Shared Flag").describe("Reusable flag").deprecated());

  // Without explicit root overrides, root SchemaMeta title & description are emitted.
  let js = cordis_cli::to_json_schema(&schema, None, None);
  assert_eq!(js.get("title").and_then(ConfigValue::as_str), Some("Schema Root Title"));
  assert_eq!(js.get("description").and_then(ConfigValue::as_str), Some("Schema Root Desc"));
  assert_eq!(js.get("deprecated").and_then(ConfigValue::as_bool), Some(true));
  assert_eq!(js.get("readOnly").and_then(ConfigValue::as_bool), Some(true));
  assert!(js.get("examples").and_then(ConfigValue::as_array).is_some_and(|a| a.len() == 1));

  // Explicit to_json_schema root overrides take precedence without duplicate keys.
  let js_override = cordis_cli::to_json_schema(&schema, Some("Override Title"), Some("Override Desc"));
  assert_eq!(js_override.get("title").and_then(ConfigValue::as_str), Some("Override Title"));
  assert_eq!(js_override.get("description").and_then(ConfigValue::as_str), Some("Override Desc"));
  let root_entries = js_override.as_object().unwrap();
  assert_eq!(root_entries.iter().filter(|(k, _)| k == "title").count(), 1);
  assert_eq!(root_entries.iter().filter(|(k, _)| k == "description").count(), 1);

  // Field overrides take precedence over SchemaMeta on property without duplicate keys.
  let props = js.get("properties").unwrap();
  let token = props.get("token").unwrap();
  assert_eq!(token.get("title").and_then(ConfigValue::as_str), Some("Auth Token"));
  assert_eq!(token.get("description").and_then(ConfigValue::as_str), Some("Field-level override description"));
  assert_eq!(token.get("default").and_then(ConfigValue::as_str), Some("field-default"));
  assert_eq!(token.get("writeOnly").and_then(ConfigValue::as_bool), Some(true));
  assert_eq!(token.as_object().unwrap().iter().filter(|(k, _)| k == "description").count(), 1);
  assert_eq!(token.as_object().unwrap().iter().filter(|(k, _)| k == "default").count(), 1);

  // Array items, tuple elements, map values, union variants, and $defs all carry metadata.
  let tag_items = props.get("tags").unwrap().get("items").unwrap();
  assert_eq!(tag_items.get("title").and_then(ConfigValue::as_str), Some("Tag"));
  assert_eq!(tag_items.get("deprecated").and_then(ConfigValue::as_bool), Some(true));
  assert_eq!(tag_items.get("readOnly").and_then(ConfigValue::as_bool), Some(true));
  assert_eq!(tag_items.get("writeOnly").and_then(ConfigValue::as_bool), Some(true));
  assert_eq!(tag_items.get("default").and_then(ConfigValue::as_str), Some("default-tag"));
  assert_eq!(tag_items.get("examples").and_then(ConfigValue::as_array).map(<[_]>::len), Some(2));

  let prefix = props.get("pair").unwrap().get("prefixItems").and_then(ConfigValue::as_array).unwrap();
  assert_eq!(prefix[0].get("title").and_then(ConfigValue::as_str), Some("X"));
  assert_eq!(prefix[1].get("title").and_then(ConfigValue::as_str), Some("Y"));

  let map_val = props.get("labels").unwrap().get("additionalProperties").unwrap();
  assert_eq!(map_val.get("description").and_then(ConfigValue::as_str), Some("Label value"));

  let any_of = props.get("choice").unwrap().get("anyOf").and_then(ConfigValue::as_array).unwrap();
  assert_eq!(any_of[0].get("title").and_then(ConfigValue::as_str), Some("As String"));
  assert_eq!(any_of[1].get("title").and_then(ConfigValue::as_str), Some("As Int"));

  let shared_def = js.get("$defs").unwrap().get("Shared").unwrap();
  assert_eq!(shared_def.get("title").and_then(ConfigValue::as_str), Some("Shared Flag"));
  assert_eq!(shared_def.get("description").and_then(ConfigValue::as_str), Some("Reusable flag"));
  assert_eq!(shared_def.get("deprecated").and_then(ConfigValue::as_bool), Some(true));

  // Verify with_meta explicit false values also emit properly.
  let explicit_false = SchemaType::boolean().with_meta(SchemaMeta { deprecated: Some(false), read_only: Some(false), write_only: Some(false), ..Default::default() });
  let js_false = cordis_cli::to_json_schema(&explicit_false, None, None);
  assert_eq!(js_false.get("deprecated").and_then(ConfigValue::as_bool), Some(false));
  assert_eq!(js_false.get("readOnly").and_then(ConfigValue::as_bool), Some(false));
  assert_eq!(js_false.get("writeOnly").and_then(ConfigValue::as_bool), Some(false));

  // Verify ObjectBuilder::strip() omits additionalProperties (non-rejecting validation semantics).
  let strip_obj = SchemaType::object().required_field("id", SchemaType::string()).strip().build();
  let js_strip = cordis_cli::to_json_schema(&strip_obj, None, None);
  assert_eq!(js_strip.get("type").and_then(ConfigValue::as_str), Some("object"));
  assert!(js_strip.get("additionalProperties").is_none());
}

#[cfg(feature = "json")]
#[test]
fn to_json_schema_emits_null_and_nullable_types() {
  use cordis_spec::schema::SchemaType;
  use cordis_spec::value::ConfigValue;

  // 1. Standalone SchemaType::null() emits "type": "null".
  let js_null = cordis_cli::to_json_schema(&SchemaType::null(), None, None);
  assert_eq!(js_null.get("type").and_then(ConfigValue::as_str), Some("null"));

  // 2. Metadata on SchemaType::null() is emitted alongside "type": "null".
  let js_null_meta = cordis_cli::to_json_schema(&SchemaType::null().title("Empty").describe("Always null"), None, None);
  assert_eq!(js_null_meta.get("type").and_then(ConfigValue::as_str), Some("null"));
  assert_eq!(js_null_meta.get("title").and_then(ConfigValue::as_str), Some("Empty"));
  assert_eq!(js_null_meta.get("description").and_then(ConfigValue::as_str), Some("Always null"));

  // 3. SchemaType::nullable() emits anyOf with the inner schema and {"type": "null"}.
  let js_nullable = cordis_cli::to_json_schema(&SchemaType::string().nullable(), None, None);
  assert!(js_nullable.get("type").is_none());
  let any_of = js_nullable.get("anyOf").and_then(ConfigValue::as_array).expect("anyOf array");
  assert_eq!(any_of.len(), 2);
  assert_eq!(any_of[0].get("type").and_then(ConfigValue::as_str), Some("string"));
  assert_eq!(any_of[1].get("type").and_then(ConfigValue::as_str), Some("null"));

  // 4. Object properties with null() and nullable() emit native null JSON Schema.
  let obj = SchemaType::object().required_field("empty", SchemaType::null()).optional_field("label", SchemaType::string().nullable()).build();
  let js_obj = cordis_cli::to_json_schema(&obj, None, None);
  let props = js_obj.get("properties").expect("properties");
  assert_eq!(props.get("empty").and_then(|p| p.get("type")).and_then(ConfigValue::as_str), Some("null"));
  let label_any_of = props.get("label").and_then(|p| p.get("anyOf")).and_then(ConfigValue::as_array).expect("label anyOf");
  assert_eq!(label_any_of.len(), 2);
  assert_eq!(label_any_of[0].get("type").and_then(ConfigValue::as_str), Some("string"));
  assert_eq!(label_any_of[1].get("type").and_then(ConfigValue::as_str), Some("null"));

  // 5. Serde JSON roundtrips for Null, nullable(), annotated Null, and coerce:true normalization.
  #[cfg(feature = "json")]
  {
    let annotated_null = SchemaType::null().title("Empty").describe("Always null");
    for schema in [SchemaType::null(), SchemaType::string().nullable(), annotated_null] {
      let json = serde_json::to_string(&schema).expect("serialize SchemaType JSON");
      let decoded: SchemaType = serde_json::from_str(&json).expect("deserialize SchemaType JSON");
      assert_eq!(decoded, schema);
    }
    let from_json_coerce: SchemaType = serde_json::from_str(r#"{"kind":"Null","coerce":true}"#).expect("deserialize coerced null");
    assert!(!from_json_coerce.is_coercing());
    assert_eq!(from_json_coerce, SchemaType::null());
  }
}

#[test]
fn wasi_messaging_validation_in_check_doctor_include_and_root_schema() {
  use cordis_cli::{ComponentMap, Group, build_spec_spawner};
  use cordis_core::Context;

  // 1. Valid snake_case and camelCase messaging configs pass `check_yaml_content`.
  for yaml in [
    "- id: h1\n  name: ./handler.wasm\n  allowed_messaging_topics:\n    - jobs.>\n  messaging_queue_group: workers\n  messaging_topics:\n    - jobs.*\n",
    "- id: h2\n  name: ./handler.wasm\n  allowedMessagingTopics:\n    - orders.>\n  messagingQueueGroup: billing\n  messagingTopics:\n    - topic: orders.created\n      queueGroup: billing-eu\n",
    // Sidecar-backed declaration omitting inline allowlist passes check_yaml_content cleanly.
    "- id: h3\n  name: ./handler.wasm\n  messaging_topics:\n    - rpc.echo\n",
  ] {
    let rep = check_yaml_content(yaml, "cordis.yml", "development");
    assert!(rep.is_ok(), "expected valid messaging config:\n{yaml}\ndiagnostics: {:?}", rep.diagnostics);
  }

  // 2. Malformed topics, invalid queue groups, unknown topic object keys, and inline allowlist mismatches fail `check_yaml_content`.
  let invalid_cases = [
    ("- id: bad-topic\n  name: ./handler.wasm\n  messaging_topics:\n    - \"\"\n", "WASI_MESSAGING_TOPIC_INVALID"),
    ("- id: bad-qgroup\n  name: ./handler.wasm\n  messaging_queue_group: \"bad group\"\n  messaging_topics:\n    - jobs.*\n", "WASI_MESSAGING_TOPIC_INVALID"),
    ("- id: bad-key\n  name: ./handler.wasm\n  messaging_topics:\n    - topic: jobs.*\n      group: workers\n", "WASI_MESSAGING_TOPIC_INVALID"),
    ("- id: denied-inline\n  name: ./handler.wasm\n  allowed_messaging_topics:\n    - jobs.*\n  messaging_topics:\n    - jobs.>\n", "WASI_MESSAGING_TOPIC_DENIED"),
  ];
  for (yaml, expected_code) in invalid_cases {
    let rep = check_yaml_content(yaml, "cordis.yml", "development");
    assert!(!rep.is_ok(), "expected invalid messaging config to fail:\n{yaml}");
    let joined: String = rep.diagnostics.iter().map(|d| d.message.as_str()).collect::<Vec<_>>().join(" | ");
    assert!(joined.contains(expected_code), "expected {expected_code} in diagnostics for:\n{yaml}\ngot: {joined}");
  }

  // 3. `run_doctor` surfaces messaging validation failures in the config check.
  let dir = TestProject::new("doctor-wasi-messaging-validation");
  dir.write_file("handler.wasm", build_static_plugin_wasm(b"v1", b""));
  let bad_cfg = dir.write_file("cordis.yml", "- id: bad-key\n  name: ./handler.wasm\n  messaging_topics:\n    - topic: jobs.*\n      group: workers\n");
  let doc = run_doctor(&doc_opts(&bad_cfg, vec![], true, false, false), Some(&BTreeMap::new()), Some(dir.path()));
  assert!(doc.has_failures(), "doctor must fail on invalid messaging_topics key");

  // 4. `Group` / `Include` pre-validates messaging_topics on WASM entries before boot.
  let ctx = Context::new();
  let grp = Group::new(ctx, build_spec_spawner(ComponentMap::new()));
  let bad_decl = parse_yaml("id: bad-inc\nname: ./handler.wasm\nmessaging_topics:\n  - topic: jobs.*\n    group: workers\n").value;
  let err = grp.reconcile(vec![bad_decl]).expect_err("Group::reconcile must reject unknown topic key");
  assert!(err.to_string().contains("WASI_MESSAGING_TOPIC_INVALID"), "unexpected Group pre-validation error: {err}");

  // 5. Root `builtin_config_schema(None)` exports declarative WASM plugin & build properties on both `plugins` and `wasm_plugins`.
  #[cfg(feature = "json")]
  {
    let (root_schema, _, _) = builtin_config_schema(None).unwrap();
    let js = cordis_cli::to_json_schema(root_schema, None, None);
    let root_props = js.get("properties").unwrap();
    for list_key in ["plugins", "wasm_plugins"] {
      let item_props = root_props.get(list_key).unwrap().get("items").unwrap().get("properties").unwrap();
      for field in [
        "profile", "limits", "wasi", "manifest", "allowed_events", "allowed_outbound_hosts", "allowed_env", "allowed_kv_stores", "allowed_blob_containers", "allowed_variables", "allowed_provides",
        "allowed_messaging_topics", "messaging_topics", "messaging_queue_group", "routes", "config_schema", "blake3", "source", "toolchain", "world", "wit_dir", "watch_extensions", "build",
      ] {
        assert!(item_props.get(field).is_some(), "root schema {list_key} items missing property `{field}`");
      }
    }
  }
}

#[tokio::test]
async fn spawn_decl_fiber_retries_after_transient_update_and_restart_failures() {
  let update_attempts = Arc::new(AtomicUsize::new(0));
  let start_attempts = Arc::new(AtomicUsize::new(0));
  let applied_vals = Arc::new(Mutex::new(Vec::<i64>::new()));

  let (ua, av) = (Arc::clone(&update_attempts), Arc::clone(&applied_vals));
  let flaky_update = Component::with_config::<ConfigValue, _>(move |ctx, init| {
    let v = init.get("v").and_then(ConfigValue::as_i64).unwrap_or(0);
    av.lock().unwrap().push(v);
    let (ua, av) = (Arc::clone(&ua), Arc::clone(&av));
    let _sub = ctx.fiber().on_update(move |next_cfg, _| {
      let (ua, av) = (Arc::clone(&ua), Arc::clone(&av));
      Box::pin(async move {
        let next = next_cfg.downcast::<ConfigValue>().map_err(|_| CoreError::custom("mismatch"))?;
        let attempt = ua.fetch_add(1, Ordering::SeqCst);
        if attempt == 0 {
          return Err(CoreError::custom("transient update error"));
        }
        av.lock().unwrap().push(next.get("v").and_then(ConfigValue::as_i64).unwrap_or(-1));
        Ok(())
      })
    })?;
    Ok(EffectOutput::None)
  });

  let sa = Arc::clone(&start_attempts);
  let flaky_restart = Component::with_config::<ConfigValue, _>(move |_ctx, _init| {
    let attempt = sa.fetch_add(1, Ordering::SeqCst);
    if attempt == 1 {
      return Err(CoreError::custom("transient restart error"));
    }
    Ok(EffectOutput::None)
  });

  let comps = ComponentMap::new();
  comps.register("flaky-update", flaky_update);
  comps.register("flaky-restart", flaky_restart);
  let spawner = build_spec_spawner(comps);

  let ctx = Context::new();
  let d1 = parse_yaml("id: u1\nname: flaky-update\nconfig:\n  v: 1\n").value;
  let d2 = parse_yaml("id: u1\nname: flaky-update\nconfig:\n  v: 2\n").value;
  let f = spawner(&ctx, d1).unwrap();
  f.await_active().await.unwrap();
  // First update fails with transient error; st.config must NOT be committed to d2.
  assert!(f.update(Arc::new(d2.clone())).await.is_err());
  assert_eq!(*applied_vals.lock().unwrap(), vec![1]);
  // Retrying with the exact same d2 must not short-circuit and must apply v=2.
  f.update(Arc::new(d2)).await.expect("retry after transient in-place update error must succeed");
  assert_eq!(update_attempts.load(Ordering::SeqCst), 1);
  assert_eq!(*applied_vals.lock().unwrap(), vec![1, 2]);
  let _ = f.dispose().await;

  // Now test restart path (changing `isolate` forces Restart).
  let r1 = parse_yaml("id: r1\nname: flaky-restart\nconfig:\n  v: 1\n").value;
  let r2 = parse_yaml("id: r1\nname: flaky-restart\nisolate:\n  foo: realm-a\nconfig:\n  v: 2\n").value;
  let fr = spawner(&ctx, r1).unwrap();
  fr.await_active().await.unwrap();
  assert!(fr.update(Arc::new(r2.clone())).await.is_err());
  fr.update(Arc::new(r2)).await.expect("retry after transient restart error must succeed");
  assert_eq!(start_attempts.load(Ordering::SeqCst), 3);
  let _ = fr.dispose().await;
}

#[tokio::test]
async fn include_plugin_in_place_update_preserves_path_and_mode_fields() {
  use cordis_cli::{BuiltinComponentDeps, register_builtin_components_with_wasm_loader};
  use cordis_fs::MemoryFs;
  let fs = Fs::new();
  let _g = fs.mount("memory:///", Arc::new(MemoryFs::new())).unwrap();
  fs.write_file("memory:///a.yml", b"- id: c1\n  name: rec\n  config:\n    tag: from-a\n".to_vec()).await.unwrap();
  fs.write_file("memory:///b.yml", b"- id: c1\n  name: rec\n  config:\n    tag: from-b\n".to_vec()).await.unwrap();
  fs.write_file("memory:///b.prod.yml", b"- id: c1\n  name: rec\n  config:\n    tag: from-b-prod\n".to_vec()).await.unwrap();

  let seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_c = Arc::clone(&seen);
  let rec = Component::with_config::<ConfigValue, _>(move |_ctx, cfg| {
    if let Some(tag) = cfg.get("tag").and_then(ConfigValue::as_str) {
      seen_c.lock().unwrap().push(tag.to_owned());
    }
    Ok(EffectOutput::None)
  });

  let comps = ComponentMap::new();
  comps.register("rec", rec);
  register_builtin_components_with_wasm_loader(
    &comps,
    BuiltinComponentDeps {
      fs: fs.clone(),
      logger: build_logger(&WorkerConfig::default()).unwrap().logger("test"),
      base_dir: None,
      env_map: None,
      route_registry: cordis_cli::wasm_bridges::ServerRouteRegistry::new(),
      allow_loopback_http: false,
      wasm_loader: None,
      env_reload: None,
      #[cfg(feature = "template")]
      template_registry: None,
    },
  );

  let spawner = build_spec_spawner(comps);
  let ctx = Context::new();
  let inc_a = parse_yaml("id: inc\nname: '@cordisjs/include'\nconfig:\n  path: memory:///a.yml\n").value;
  let inc_b = parse_yaml("id: inc\nname: '@cordisjs/include'\nconfig:\n  path: memory:///b.yml\n  mode: prod\n").value;
  let fiber = spawner(&ctx, inc_a).unwrap();
  fiber.await_active().await.unwrap();
  ctx.flush().await;
  assert_eq!(*seen.lock().unwrap(), vec!["from-a"]);

  fiber.update(Arc::new(inc_b)).await.expect("in-place update of @cordisjs/include with new path and mode must succeed");
  ctx.flush().await;
  assert!(seen.lock().unwrap().contains(&"from-b-prod".to_owned()), "expected from-b-prod after path+mode update, got {:?}", *seen.lock().unwrap());
  let _ = fiber.dispose().await;
}

#[tokio::test]
async fn include_commit_detects_disk_conflict_and_routes_overlay_and_patch_mutations() {
  use cordis_fs::MemoryFs;
  let fs = Fs::new();
  let _g = fs.mount("memory:///", Arc::new(MemoryFs::new())).unwrap();
  fs.write_file("memory:///cordis.yml", b"- id: base1\n  name: noop\n  config:\n    v: 1\n".to_vec()).await.unwrap();
  fs.write_file("memory:///cordis.local.yml", b"- id: base1\n  config:\n    v: 99\n- id: ov1\n  name: noop\n  config:\n    v: 10\n".to_vec()).await.unwrap();

  let comps = ComponentMap::new();
  comps.register("noop", Component::with_config::<ConfigValue, _>(|_, _| Ok(EffectOutput::None)));
  let patch_decl = parse_yaml("id: p1\nname: noop\nconfig:\n  v: 5\n").value;
  let cfg = IncludeConfig { path: "memory:///cordis.yml".into(), patches: vec![PatchOptions { insert: Some(vec![patch_decl]), ..Default::default() }], ..Default::default() };
  let inc = Include::start(Context::new(), fs.clone(), cfg, comps).await.unwrap();

  // 1. Updating base1 clears the conflicting overlay override so effective_tree reflects v=2.
  let patch_v2 = parse_yaml("config:\n  v: 2\n").value;
  inc.update("base1", patch_v2, None, None).await.unwrap();
  let b1 = inc.effective_tree().into_iter().find(|d| d.spec_id() == Some("base1")).unwrap();
  assert_eq!(b1.get("config").and_then(|c| c.get("v")).and_then(ConfigValue::as_i64), Some(2));

  // 2. Updating and removing overlay-only declaration ov1 routes to cordis.local.yml.
  let patch_v20 = parse_yaml("config:\n  v: 20\n").value;
  inc.update("ov1", patch_v20, None, None).await.unwrap();
  let ov = inc.effective_tree().into_iter().find(|d| d.spec_id() == Some("ov1")).unwrap();
  assert_eq!(ov.get("config").and_then(|c| c.get("v")).and_then(ConfigValue::as_i64), Some(20));
  inc.remove("ov1").await.unwrap();
  assert!(inc.effective_tree().iter().all(|d| d.spec_id() != Some("ov1")));

  // 3. Updating and removing programmatic-patch declaration p1 works cleanly.
  let patch_v6 = parse_yaml("config:\n  v: 6\n").value;
  inc.update("p1", patch_v6, None, None).await.unwrap();
  let p1 = inc.effective_tree().into_iter().find(|d| d.spec_id() == Some("p1")).unwrap();
  assert_eq!(p1.get("config").and_then(|c| c.get("v")).and_then(ConfigValue::as_i64), Some(6));
  inc.remove("p1").await.unwrap();
  assert!(inc.effective_tree().iter().all(|d| d.spec_id() != Some("p1")));

  // 4. External disk edit triggers IncludeError::Conflict on commit/mutation without clobbering disk!
  let external = b"- id: base1\n  name: noop\n  config:\n    v: 777\n";
  fs.write_file("memory:///cordis.yml", external.to_vec()).await.unwrap();
  let err = inc.commit().await.expect_err("commit after external disk edit must return Conflict");
  assert!(matches!(err, IncludeError::Conflict(_)), "expected Conflict, got {err:?}");
  let on_disk = fs.read_bytes("memory:///cordis.yml").await.unwrap();
  assert_eq!(on_disk.as_slice(), external, "external disk edit must not be clobbered");

  // After refresh(), commit() succeeds cleanly.
  inc.refresh().await.unwrap();
  inc.commit().await.unwrap();
  inc.dispose().await.unwrap();
}

#[tokio::test]
async fn include_partial_commit_rollback_restores_base_second_overlay_and_syncs_on_rollback_failure() {
  use cordis_fs::{BoxFuture, ByteStream, Capabilities, FsError, FsErrorCode, FsProvider, FsResult, MemoryFs, OpContext, ReadOptions, ReadResult, SupportedOps, WriteOptions, WriteResult};
  use std::sync::Mutex;
  use url::Url;

  struct FailRenameFs {
    inner: MemoryFs,
    fail_targets: Mutex<Vec<(String, usize)>>,
  }
  impl FailRenameFs {
    fn new(fail_targets: Vec<(&str, usize)>) -> Self {
      Self { inner: MemoryFs::new(), fail_targets: Mutex::new(fail_targets.into_iter().map(|(s, n)| (s.to_owned(), n)).collect()) }
    }
    fn should_fail(&self, dest: &Url) -> bool {
      let mut list = self.fail_targets.lock().unwrap();
      if let Some(pos) = list.iter().position(|(suffix, rem)| *rem > 0 && dest.as_str().ends_with(suffix)) {
        list[pos].1 -= 1;
        return true;
      }
      false
    }
  }
  impl FsProvider for FailRenameFs {
    fn capabilities(&self) -> Capabilities {
      self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
      self.inner.supported_ops()
    }
    fn read(&self, url: Url, opts: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
      self.inner.read(url, opts, ctx)
    }
    fn read_bytes(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<Vec<u8>>> {
      self.inner.read_bytes(url, ctx)
    }
    fn write(&self, url: Url, body: ByteStream, opts: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      self.inner.write(url, body, opts, ctx)
    }
    fn write_bytes(&self, url: Url, data: Vec<u8>, opts: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      self.inner.write_bytes(url, data, opts, ctx)
    }
    fn mkdir(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.inner.mkdir(url, recursive, ctx)
    }
    fn rename(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      if self.should_fail(&dest) {
        return Box::pin(std::future::ready(Err(FsError::new(FsErrorCode::PermissionDenied, Some(dest.clone()), format!("injected permission denied on {dest}")))));
      }
      self.inner.rename(src, dest, ctx)
    }
    fn remove(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.inner.remove(url, recursive, ctx)
    }
  }

  let comps = || {
    let c = ComponentMap::new();
    c.register("noop", Component::with_config::<ConfigValue, _>(|_, _| Ok(EffectOutput::None)));
    c
  };

  // 1. Overlay PermissionDenied rolls back cordis.yml so subsequent edits succeed without Conflict.
  let backend1 = Arc::new(FailRenameFs::new(vec![("cordis.local.yml", 1)]));
  let fs1 = Fs::new();
  let _g1 = fs1.mount("memory:///", backend1.clone()).unwrap();
  let base_orig = b"- id: p1\n  name: noop\n  config:\n    v: 1\n- id: p2\n  name: noop\n  config:\n    v: 2\n";
  let ov_orig = b"- id: p1\n  config:\n    v: 10\n";
  fs1.write_file("memory:///cordis.yml", base_orig.to_vec()).await.unwrap();
  fs1.write_file("memory:///cordis.local.yml", ov_orig.to_vec()).await.unwrap();

  let inc1 = Include::start(Context::new(), fs1.clone(), IncludeConfig { path: "memory:///cordis.yml".into(), ..Default::default() }, comps()).await.unwrap();
  let err = inc1.remove("p1").await.expect_err("overlay PermissionDenied must fail remove");
  assert!(matches!(err, IncludeError::Fs(ref e) if e.code == FsErrorCode::PermissionDenied), "expected PermissionDenied, got {err:?}");
  assert_eq!(fs1.read_bytes("memory:///cordis.yml").await.unwrap().as_slice(), base_orig, "cordis.yml must be restored byte-for-byte on overlay failure");
  assert_eq!(fs1.read_bytes("memory:///cordis.local.yml").await.unwrap().as_slice(), ov_orig, "overlay must remain intact");
  // Subsequent remove of p2 must succeed without IncludeError::Conflict!
  inc1.remove("p2").await.expect("subsequent remove after rollback must succeed without Conflict");
  assert!(inc1.effective_tree().iter().any(|d| d.spec_id() == Some("p1")));
  assert!(inc1.effective_tree().iter().all(|d| d.spec_id() != Some("p2")));
  inc1.dispose().await.unwrap();

  // 2. Second dirty overlay write failure rolls back both the first overlay and cordis.yml.
  let backend2 = Arc::new(FailRenameFs::new(vec![("cordis.dev.local.yml", 1)]));
  let fs2 = Fs::new();
  let _g2 = fs2.mount("memory:///", backend2.clone()).unwrap();
  let ov_dev_orig = b"- id: p1\n  config:\n    v: 20\n";
  let ov_dev_local_orig = b"- id: p1\n  config:\n    v: 30\n";
  fs2.write_file("memory:///cordis.yml", base_orig.to_vec()).await.unwrap();
  fs2.write_file("memory:///cordis.dev.yml", ov_dev_orig.to_vec()).await.unwrap();
  fs2.write_file("memory:///cordis.dev.local.yml", ov_dev_local_orig.to_vec()).await.unwrap();

  let inc2 = Include::start(Context::new(), fs2.clone(), IncludeConfig { path: "memory:///cordis.yml".into(), mode: Some("dev".into()), ..Default::default() }, comps()).await.unwrap();
  let err2 = inc2.remove("p1").await.expect_err("second overlay failure must abort commit");
  assert!(matches!(err2, IncludeError::Fs(ref e) if e.code == FsErrorCode::PermissionDenied), "expected PermissionDenied, got {err2:?}");
  assert_eq!(fs2.read_bytes("memory:///cordis.yml").await.unwrap().as_slice(), base_orig, "base must be rolled back");
  assert_eq!(fs2.read_bytes("memory:///cordis.dev.yml").await.unwrap().as_slice(), ov_dev_orig, "first overlay must be rolled back");
  assert_eq!(fs2.read_bytes("memory:///cordis.dev.local.yml").await.unwrap().as_slice(), ov_dev_local_orig, "second overlay must remain untouched");
  // Now that the injected failure counter is 0, retrying remove("p1") succeeds cleanly.
  inc2.remove("p1").await.expect("retry after two-overlay rollback must succeed");
  assert!(inc2.effective_tree().iter().all(|d| d.spec_id() != Some("p1")));
  inc2.dispose().await.unwrap();

  // 3. Rollback-failure digest sync: if restoring cordis.yml itself fails, in-memory base_digest is updated to actual disk digest so subsequent operations do not fail with Conflict.
  struct FailNthRenameFs {
    inner: MemoryFs,
    counts: Mutex<std::collections::HashMap<String, usize>>,
    fail_on: Vec<(String, usize)>,
  }
  impl FailNthRenameFs {
    fn new(fail_on: Vec<(&str, usize)>) -> Self {
      Self { inner: MemoryFs::new(), counts: Mutex::new(std::collections::HashMap::new()), fail_on: fail_on.into_iter().map(|(s, n)| (s.to_owned(), n)).collect() }
    }
  }
  impl FsProvider for FailNthRenameFs {
    fn capabilities(&self) -> Capabilities {
      self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
      self.inner.supported_ops()
    }
    fn read(&self, url: Url, opts: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
      self.inner.read(url, opts, ctx)
    }
    fn read_bytes(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<Vec<u8>>> {
      self.inner.read_bytes(url, ctx)
    }
    fn write(&self, url: Url, body: ByteStream, opts: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      self.inner.write(url, body, opts, ctx)
    }
    fn write_bytes(&self, url: Url, data: Vec<u8>, opts: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      self.inner.write_bytes(url, data, opts, ctx)
    }
    fn mkdir(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.inner.mkdir(url, recursive, ctx)
    }
    fn rename(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      let name = dest.path().rsplit('/').next().unwrap_or("").to_owned();
      let mut map = self.counts.lock().unwrap();
      let n = map.entry(name.clone()).and_modify(|c| *c += 1).or_insert(1);
      let cur = *n;
      drop(map);
      if self.fail_on.iter().any(|(target, nth)| target == &name && *nth == cur) {
        return Box::pin(std::future::ready(Err(FsError::new(FsErrorCode::PermissionDenied, Some(dest.clone()), format!("injected failure #{cur} on {dest}")))));
      }
      self.inner.rename(src, dest, ctx)
    }
    fn remove(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.inner.remove(url, recursive, ctx)
    }
  }

  let backend_rb = Arc::new(FailNthRenameFs::new(vec![("cordis.local.yml", 1), ("cordis.yml", 2)]));
  let fs_rb = Fs::new();
  let _g_rb = fs_rb.mount("memory:///", backend_rb).unwrap();
  fs_rb.write_file("memory:///cordis.yml", base_orig.to_vec()).await.unwrap();
  fs_rb.write_file("memory:///cordis.local.yml", ov_orig.to_vec()).await.unwrap();

  let inc_rb = Include::start(Context::new(), fs_rb.clone(), IncludeConfig { path: "memory:///cordis.yml".into(), ..Default::default() }, comps()).await.unwrap();
  let err_rb = inc_rb.remove("p1").await.expect_err("overlay failure must return error even when rollback also fails");
  assert!(matches!(err_rb, IncludeError::Fs(ref e) if e.code == FsErrorCode::PermissionDenied), "expected PermissionDenied, got {err_rb:?}");
  // Disk has the mutated cordis.yml (p1 removed) because rollback write #2 failed,
  // AND in-memory base_digest was synced to actual disk digest so subsequent commit()/mutation does NOT return Conflict!
  inc_rb.remove("p2").await.expect("subsequent mutation must not hit IncludeError::Conflict after rollback-failure digest sync");
  assert!(inc_rb.effective_tree().iter().all(|d| d.spec_id() != Some("p2")));
  inc_rb.dispose().await.unwrap();
}

#[tokio::test]
async fn include_failed_reload_preserves_base_overlay_state_and_digests() {
  let base_v1 = "- id: keep\n  name: item\n  config:\n    val: v1\n- id: drop-me\n  name: item\n";
  let overlay_v1 = "- id: keep\n  name: item\n  config:\n    extra: from-overlay-v1\n";
  let bad_base = "- id: keep\n  name: item\n- id: broken\n  name: missing-component\n";
  let bad_overlay = "- id: keep\n  name: item\n  config:\n    extra: polluted-overlay\n";

  let ws = TestProject::new("include-failed-reload-state").with_config(base_v1);
  ws.write_file("cordis.local.yml", overlay_v1);
  let comps = ComponentMap::new();
  comps.register("item", Component::new(|_| Ok(EffectOutput::None)));
  let (ctx, (fs, _m)) = (Context::new(), ws.local_fs());
  let inc = Include::start(ctx.clone(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.unwrap();
  inc.settle().await.unwrap();
  assert_eq!(inc.effective_tree().iter().filter_map(ConfigValue::spec_id).collect::<Vec<_>>(), vec!["keep", "drop-me"]);

  // Write invalid config + overlay and trigger reload; reconciliation must fail without committing new base/overlay state or digests.
  ws.write_file("cordis.yml", bad_base);
  ws.write_file("cordis.local.yml", bad_overlay);
  let err = inc.refresh().await.expect_err("reload with missing component must fail");
  assert!(err.to_string().contains("missing-component"), "unexpected error: {err}");
  assert_eq!(inc.effective_tree().iter().filter_map(ConfigValue::spec_id).collect::<Vec<_>>(), vec!["keep", "drop-me"]);

  // While bad files remain on disk, a programmatic edit must detect Conflict because base_digest still reflects base_v1.
  let conflict_err = inc.remove("drop-me").await.expect_err("programmatic edit while unapplied bad file is on disk must detect Conflict");
  assert!(matches!(conflict_err, IncludeError::Conflict(_)), "expected Conflict, got {conflict_err:?}");

  // Restoring the last valid files on disk lets subsequent programmatic edits commit cleanly against the preserved base_items and overlay_layers.
  ws.write_file("cordis.yml", base_v1);
  ws.write_file("cordis.local.yml", overlay_v1);
  inc.remove("drop-me").await.expect("programmatic edit must succeed against last valid config after failed reload");
  assert_eq!(inc.effective_tree().iter().filter_map(ConfigValue::spec_id).collect::<Vec<_>>(), vec!["keep"]);
  let persisted_base = std::fs::read_to_string(ws.join("cordis.yml")).unwrap();
  assert!(persisted_base.contains("keep") && !persisted_base.contains("missing-component") && !persisted_base.contains("drop-me"), "unexpected persisted base: {persisted_base}");
  let persisted_overlay = std::fs::read_to_string(ws.join("cordis.local.yml")).unwrap();
  assert!(persisted_overlay.contains("from-overlay-v1") && !persisted_overlay.contains("polluted-overlay"), "unexpected persisted overlay: {persisted_overlay}");
  inc.dispose().await.unwrap();
}

#[tokio::test]
async fn patch_options_and_include_plugin_config_decode_flat_yaml_and_json() {
  use cordis_cli::{BuiltinComponentDeps, parse_yaml, register_builtin_components_with_wasm_loader, validate_builtin_service_config};

  // 1. serde_json::from_str::<PatchOptions> on flat JSON with and without override keys.
  let flat: PatchOptions = serde_json::from_str(r#"{"id":"svc-1","disabled":true,"customFlag":"keepCase","config":{"maxRetries":5}}"#).expect("flat PatchOptions JSON");
  assert_eq!(flat.id.as_deref(), Some("svc-1"));
  assert_eq!(flat.overrides.get("disabled"), Some(&ConfigValue::Bool(true)));
  assert_eq!(flat.overrides.get("customFlag"), Some(&ConfigValue::String("keepCase".into())));
  assert_eq!(flat.overrides.get("config").and_then(|c| c.get("maxRetries")), Some(&ConfigValue::Int(5)));

  let minimal: PatchOptions = serde_json::from_str(r#"{"id":"svc-2"}"#).expect("minimal PatchOptions JSON");
  assert_eq!(minimal.id.as_deref(), Some("svc-2"));
  assert!(minimal.overrides.is_empty());

  let insert_only: PatchOptions = serde_json::from_str(r#"{"insert":[{"id":"added","name":"demo"}]}"#).expect("insert-only PatchOptions JSON");
  assert_eq!(insert_only.insert.as_ref().map(Vec::len), Some(1));

  // 2. Real YAML @cordisjs/include config with flat overrides, camelCase keys, insert, and initial.
  let include_yaml = r#"
path: child.yml
watch: false
initial:
  - id: init-item
    name: demo
patches:
  - id: target
    disabled: false
    camelCaseOverride: yes
    config:
      maxRetries: 7
      nestedCamelKey: preserved
  - insert:
      - id: extra
        name: demo
        config:
          tagName: inserted
"#;
  let parsed_cfg = parse_yaml(include_yaml);
  assert!(parsed_cfg.errors.is_empty(), "yaml errors: {:?}", parsed_cfg.errors);
  validate_builtin_service_config("@cordisjs/include", &parsed_cfg.value).expect("valid @cordisjs/include config with flat patches must pass validation");

  // 3. Unknown top-level field on @cordisjs/include must fail validation.
  let bad_cfg = parse_yaml("path: child.yml\nunknownOption: true\n");
  assert!(bad_cfg.errors.is_empty());
  let err = validate_builtin_service_config("@cordisjs/include", &bad_cfg.value).expect_err("unknown field must fail");
  assert!(err.contains("unknown field"), "unexpected error: {err}");

  // 4. End-to-end runtime load of @cordisjs/include applying flat YAML patches with exact camelCase keys.
  let ws = TestProject::new("include-flat-yaml-patches");
  ws.write_file("child.yml", "- id: target\n  name: demo\n  disabled: true\n  config:\n    maxRetries: 1\n");
  ws.write_file(
    "cordis.yml",
    r#"- id: inc-root
  name: '@cordisjs/include'
  config:
    path: child.yml
    patches:
      - id: target
        disabled: false
        camelCaseOverride: active
        config:
          maxRetries: 9
          nestedCamelKey: exactCase
      - insert:
          - id: extra
            name: demo
            config:
              tagName: fromInsert
"#,
  );
  let seen = Arc::new(std::sync::Mutex::new(Vec::<ConfigValue>::new()));
  let seen_c = Arc::clone(&seen);
  let comps = ComponentMap::new();
  comps.register(
    "demo",
    Component::with_config::<ConfigValue, _>(move |_, cfg| {
      seen_c.lock().unwrap().push((*cfg).clone());
      Ok(EffectOutput::None)
    }),
  );
  let (ctx, (fs, _m)) = (Context::new(), ws.local_fs());
  register_builtin_components_with_wasm_loader(
    &comps,
    BuiltinComponentDeps {
      fs: fs.clone(),
      logger: build_logger(&WorkerConfig::default()).unwrap().logger("test"),
      base_dir: Some(ws.path().to_path_buf()),
      env_map: None,
      route_registry: cordis_cli::wasm_bridges::ServerRouteRegistry::new(),
      allow_loopback_http: false,
      wasm_loader: None,
      env_reload: None,
      #[cfg(feature = "template")]
      template_registry: None,
    },
  );
  let inc = Include::start(ctx.clone(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.expect("boot with flat YAML patches");
  inc.settle().await.unwrap();
  ctx.flush().await;

  let recorded = seen.lock().unwrap().clone();
  assert_eq!(recorded.len(), 2, "expected patched target + inserted extra, got: {recorded:?}");
  assert!(
    recorded.iter().any(|c| c.get("maxRetries") == Some(&ConfigValue::Int(9)) && c.get("nestedCamelKey") == Some(&ConfigValue::String("exactCase".into()))),
    "expected exact camelCase keys in patched config, got: {recorded:?}"
  );
  assert!(recorded.iter().any(|c| c.get("tagName") == Some(&ConfigValue::String("fromInsert".into()))), "expected inserted declaration config, got: {recorded:?}");
  inc.dispose().await.unwrap();
}

#[tokio::test]
async fn include_resolve_indexes_nested_groups_in_o1_across_lifecycle() {
  let ws = TestProject::new("include-nested-resolve").with_config(
    r#"- id: top-leaf
  name: leaf
- id: grp-1
  name: '@cordisjs/group'
  config:
    - id: d1-leaf
      name: leaf
    - id: grp-2
      name: '@cordisjs/group'
      config:
        - id: d2-leaf
          name: leaf
"#,
  );
  let comps = ComponentMap::new();
  comps.register("leaf", Component::new(|_| Ok(EffectOutput::None)));
  let (ctx, (fs, _m)) = (Context::new(), ws.local_fs());
  let inc = Include::start(ctx.clone(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.unwrap();
  inc.settle().await.unwrap();
  ctx.flush().await;

  // Depth 0, depth 1, depth 2, and groups themselves are all resolvable in O(1).
  let f_top = inc.resolve("top-leaf").expect("depth 0 leaf must resolve");
  let f_g1 = inc.resolve("grp-1").expect("depth 0 group must resolve");
  let f_d1 = inc.resolve("d1-leaf").expect("depth 1 leaf must resolve");
  let f_g2 = inc.resolve("grp-2").expect("depth 1 group must resolve");
  let f_d2 = inc.resolve("d2-leaf").expect("depth 2 leaf must resolve");
  assert_ne!(f_top.id(), f_d1.id());
  assert_ne!(f_d1.id(), f_d2.id());
  assert_ne!(f_g1.id(), f_g2.id());

  // Move d2-leaf from grp-2 to grp-1 (replacement in another group): stale fiber must not evict new fiber.
  inc.update("d2-leaf", cfg_val!({ "config": { "moved": true } }), Some(Some("grp-1")), None).await.unwrap();
  inc.settle().await.unwrap();
  ctx.flush().await;
  let f_d2_moved = inc.resolve("d2-leaf").expect("moved nested leaf must still resolve");
  assert_ne!(f_d2_moved.id(), f_d2.id(), "moved leaf should have a new fiber handle");
  assert!(!f_d2_moved.is_disposed());

  // Create a brand new depth-2 leaf inside grp-2.
  let created_id = inc.create(cfg_val!({ "id": "d2-new", "name": "leaf" }), Some("grp-2"), None).await.unwrap();
  assert_eq!(created_id, "d2-new");
  inc.settle().await.unwrap();
  ctx.flush().await;
  assert!(inc.resolve("d2-new").is_some(), "newly created depth-2 leaf must resolve");

  // Remove d1-leaf and verify it disappears from index while siblings remain.
  inc.remove("d1-leaf").await.unwrap();
  inc.settle().await.unwrap();
  ctx.flush().await;
  assert!(inc.resolve("d1-leaf").is_none(), "removed nested leaf must return None");
  assert!(inc.resolve("d2-new").is_some(), "remaining nested leaf must still resolve");

  // Dispose Include and verify all entries are cleared.
  inc.dispose().await.unwrap();
  assert!(inc.resolve("top-leaf").is_none());
  assert!(inc.resolve("d2-leaf").is_none());
  assert!(inc.resolve("d2-new").is_none());
}

#[tokio::test]
async fn spec_controller_supports_pending_consumer_before_provider() {
  use cordis_fs::MemoryFs;
  use std::sync::atomic::{AtomicBool, Ordering};

  #[derive(Debug)]
  struct SharedSvc(&'static str);

  let consumer_ran = Arc::new(AtomicBool::new(false));
  let consumer_ran_c = Arc::clone(&consumer_ran);

  let comps = ComponentMap::new();
  comps.register(
    "consumer",
    Component::new(move |ctx| {
      let svc = ctx.get_named::<SharedSvc>("shared-svc").expect("shared-svc must be available when consumer activates");
      assert_eq!(svc.0, "provided-later");
      consumer_ran_c.store(true, Ordering::SeqCst);
      Ok(EffectOutput::None)
    })
    .with_inject(cordis_core::Inject::from_names(["shared-svc"])),
  );
  comps.register(
    "provider",
    Component::new(|ctx| {
      ctx.provide_named("shared-svc", Arc::new(SharedSvc("provided-later")))?;
      Ok(EffectOutput::None)
    })
    .with_provide(["shared-svc"]),
  );

  let fs = Fs::new();
  let _g = fs.mount("memory:///", Arc::new(MemoryFs::new())).unwrap();
  // Consumer intentionally appears BEFORE provider in cordis.yml.
  fs.write_file("memory:///cordis.yml", b"- id: c1\n  name: consumer\n- id: p1\n  name: provider\n".to_vec()).await.unwrap();

  let ctx = Context::new();
  let inc = Include::start(ctx.clone(), fs, IncludeConfig { path: "memory:///cordis.yml".into(), ..Default::default() }, comps).await.unwrap();
  inc.settle().await.expect("consumer before provider must settle without failing spec controller");
  ctx.flush().await;
  assert!(consumer_ran.load(Ordering::SeqCst), "consumer must activate once later provider registers its service");
  inc.dispose().await.unwrap();
}

#[test]
fn yaml_core_schema_signed_radix_strings_remain_strings() {
  let doc = parse_yaml("hex_neg: 0x-10\nhex_pos: 0x+10\noct_neg: 0o-10\noct_pos: 0o+10\nlead_neg_hex: -0x10\nlead_pos_oct: +0o10\nvalid_hex: 0x10\nvalid_oct: 0o10\n");
  assert!(doc.errors.is_empty(), "unexpected YAML errors: {:?}", doc.errors);
  let v = &doc.value;
  for (key, expected) in [
    ("hex_neg", ConfigValue::String("0x-10".into())),
    ("hex_pos", ConfigValue::String("0x+10".into())),
    ("oct_neg", ConfigValue::String("0o-10".into())),
    ("oct_pos", ConfigValue::String("0o+10".into())),
    ("lead_neg_hex", ConfigValue::String("-0x10".into())),
    ("lead_pos_oct", ConfigValue::String("+0o10".into())),
    ("valid_hex", ConfigValue::Int(16)),
    ("valid_oct", ConfigValue::Int(8)),
  ] {
    assert_eq!(v.get(key), Some(&expected), "mismatch for key `{key}`");
  }
}
