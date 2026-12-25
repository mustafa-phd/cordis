#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
use crate::common::base_config_opts;
use crate::common::{TestProject, cfg_val, obj};
#[cfg(not(target_arch = "wasm32"))]
use crate::common::{build_static_plugin_wasm, no_env_opts, sv};
#[cfg(all(not(target_arch = "wasm32"), feature = "server"))]
use cordis_cli::resolve_config_sync;
#[cfg(all(not(target_arch = "wasm32"), feature = "builder", not(feature = "hmr")))]
use cordis_cli::run_dev;
#[cfg(not(target_arch = "wasm32"))]
use cordis_cli::validate_builtin_service_config;
#[cfg(not(target_arch = "wasm32"))]
use cordis_cli::{
  BUILTIN_SERVICE_FEATURES, CheckStatus, CliError, DEFAULT_ENV_PREFIX, DoctorFixStatus, DoctorOptions, EnvConfig, EnvError, EnvLoadOptions, InfoOptions, KeygenOptions, SignLedgerOptions,
  VerifyLedgerOptions, builtin_service_feature, check_yaml_content, compiled_features, format_doctor_report, format_info, load_secret_key, load_secret_key_async, load_trust_store_from_paths,
  parse_cli_config_value, resolve_cli_env_files, run_doctor, run_keygen, run_sign_ledger, run_verify_ledger, try_collect_info, try_resolve_env_files, validate_secret_key_permissions,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
use cordis_cli::{BuildError, validate_rust_plugin_source};
#[cfg(not(target_arch = "wasm32"))]
use cordis_cli::{CliAction, WorkerConfig, parse_args};
use cordis_cli::{
  ComponentMap, ConfigValue, GROUP_NAME, Group, GroupAction, Include, IncludeConfig, IncludeError, MAX_EVAL_DEPTH, MAX_EVAL_NODES, MAX_INTERPOLATION_DEPTH, PatchOptions, PathSegment, apply_patches,
  build_spec_spawner, interpolate_env_with, overlay_layers_to_patches, parse_fs_intercept, parse_overlay_yaml, parse_yaml, resolve_core_scalar, resolve_overlay_paths, validate_mode_name,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
use cordis_cli::{ConfigFormat, ConfigOptions, ConfigOutput, DependencyGraphSnapshot, GraphFormat, REDACTED_VALUE, dump_yaml, format_dependency_graph, run_check, run_config};
#[cfg(any(not(target_arch = "wasm32"), all(not(target_arch = "wasm32"), not(feature = "server"))))]
use cordis_cli::{NativeRuntime, build_logger};
#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
use cordis_cli::{
  builtin_config_schema, decl_wasm_manifest_schema, export_config_json_schema, export_schema_type_json_schema, format_report_json, matches_env_watch_path, run_schema, run_schema_file,
  run_schema_for_type,
};
#[cfg(feature = "json")]
use cordis_cli::{dump_json, dump_json_array};
use cordis_core::{Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, FiberSnapshot};
use cordis_fs::{Fs, FsProvider, LocalFs, PathInput};
#[cfg(not(target_arch = "wasm32"))]
use cordis_integrity::{IntegrityLedger, ML_DSA_65_SECRET_KEY_LEN, MlDsa65Keypair, TrustStore};
#[cfg(not(target_arch = "wasm32"))]
use cordis_logger::{Exporter, Message};
use cordis_package_wasm::wasm_policy::is_forbidden_native_extension;
#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
use cordis_spec::SchemaType;
#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
use cordis_spec::schema::MAX_SCHEMA_DEPTH;
#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashSet;
use std::collections::{BTreeMap, HashMap};
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use url::Url;

#[test]
fn env_interpolation_defaults_errors_redaction_and_depth_limit() {
  let env = BTreeMap::from([("HOST".into(), "127.0.0.1".into()), ("EMPTY".into(), String::new()), ("FALLBACK".into(), "backup".into())]);
  let val = cfg_val!({ "url": "http://${HOST}:${PORT:-8080}", "nested": "${EMPTY:-${FALLBACK:-x}}", "escaped": "literal $${HOST}", "plain": 7 });
  let res = interpolate_env_with(&val, &env, &[]);
  assert!(res.issues.is_empty(), "issues: {:?}", res.issues);
  assert_eq!(res.value.get("url"), Some(&cfg_val!("http://127.0.0.1:8080")));
  assert_eq!(res.value.get("nested"), Some(&cfg_val!("backup")));
  assert_eq!(res.value.get("escaped"), Some(&cfg_val!("literal ${HOST}")));
  assert_eq!(res.value.get("plain"), Some(&cfg_val!(7)));

  let hmap = HashMap::from([("OTHER_SECRET".into(), "super-secret-value-123".into()), ("REQ_EMPTY".into(), String::new())]);
  let bad = cfg_val!({ "a": "${MISSING_VAR}", "b": "${REQ_EMPTY:?must set token}", "c": "${REQ_NO_MSG:?}" });
  let bad_res = interpolate_env_with(&bad, &hmap, &[PathSegment::Key("root".into())]);
  assert_eq!(bad_res.issues.len(), 3);
  assert_eq!((bad_res.issues[0].key.as_str(), bad_res.issues[0].path.as_slice()), ("MISSING_VAR", &[PathSegment::Key("root".into()), PathSegment::Key("a".into())][..]));
  assert!(bad_res.issues[1].key == "REQ_EMPTY" && bad_res.issues[1].message.contains("must set token") && bad_res.issues[2].key == "REQ_NO_MSG");
  assert!(bad_res.issues.iter().all(|i| !i.message.contains("super-secret-value-123")));

  let expr = (0..=(MAX_INTERPOLATION_DEPTH + 2)).fold(String::from("ok"), |acc, _| format!("${{A:-{acc}}}"));
  let deep = interpolate_env_with(&ConfigValue::String(expr), &BTreeMap::new(), &[]);
  assert!(deep.issues.iter().any(|i| i.message.contains("depth limit")), "issues: {:?}", deep.issues);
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
  assert!(doc.errors.is_empty(), "errors: {:?}", doc.errors);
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

  // Anchors, aliases, merge keys (first map wins).
  let merged = parse_yaml("defaults: &base\n  host: localhost\n  port: 8080\nextra: &extra\n  port: 9090\n  tls: true\nservice:\n  <<: [*base, *extra]\n  name: api\nalias_copy: *base\n");
  assert!(merged.errors.is_empty());
  let svc = merged.value.get("service").unwrap();
  assert_eq!((svc.get("host"), svc.get("port"), svc.get("tls"), svc.get("name")), (Some(&cfg_val!("localhost")), Some(&cfg_val!(8080)), Some(&cfg_val!(true)), Some(&cfg_val!("api"))));
  assert_eq!(merged.value.get("alias_copy").and_then(|v| v.get("port")), Some(&cfg_val!(8080)));

  // !js rejected, !raw parsed directly, unresolved alias reports location.
  let js_doc = parse_yaml("expr: !js \"1 + 2\"\n");
  assert!(!js_doc.errors.is_empty() && js_doc.errors[0].message.contains("Unresolved tag: !js"));
  let raw_doc = parse_yaml("raw_scalar: !raw 42\nraw_obj: !raw\n  nested: value\nraw_seq: !raw\n  - a\n  - b\n");
  assert!(raw_doc.errors.is_empty());
  assert_eq!(raw_doc.value.get("raw_scalar"), Some(&cfg_val!(42)));
  assert_eq!(raw_doc.value.get("raw_obj"), Some(&cfg_val!({ "nested": "value" })));
  assert_eq!(raw_doc.value.get("raw_seq"), Some(&cfg_val!(["a", "b"])));
  let bad_alias = parse_yaml("a: *missing\n");
  assert!(!bad_alias.errors.is_empty() && bad_alias.errors[0].message.contains("Unresolved alias") && bad_alias.errors[0].line > 0 && bad_alias.errors[0].column > 0);

  // YAML + postcard roundtrip.
  let items = vec![cfg_val!({ "id": "p1", "name": "demo", "config": { "port": 5140, "enabled": true, "note": "a: b" } })];
  let reparsed = parse_yaml("- id: p1\n  name: demo\n  config:\n    port: 5140\n    enabled: true\n    note: \"a: b\"\n");
  assert!(reparsed.errors.is_empty() && reparsed.value == ConfigValue::Array(items.clone()));
  assert_eq!(postcard::from_bytes::<Vec<ConfigValue>>(&postcard::to_allocvec(&items).unwrap()).unwrap(), items);

  // Exact depth boundary (MAX_EVAL_DEPTH succeeds, +1 fails) & alias bomb (> MAX_EVAL_NODES fails).
  let at_limit = format!("{}1{}", "[".repeat(MAX_EVAL_DEPTH), "]".repeat(MAX_EVAL_DEPTH));
  assert!(parse_yaml(&at_limit).errors.is_empty(), "depth == MAX_EVAL_DEPTH must succeed");
  let over_limit = parse_yaml(&format!("[{at_limit}]"));
  assert!(!over_limit.errors.is_empty() && over_limit.errors[0].message.contains("depth"));

  let mut bomb = String::from("l0: &l0 [a, b]\n");
  for i in 1..=15 {
    bomb.push_str(&format!("l{i}: &l{i} [*l{}, *l{}]\n", i - 1, i - 1));
  }
  let bomb_doc = parse_yaml(&bomb);
  assert!(!bomb_doc.errors.is_empty() && bomb_doc.errors.iter().any(|e| e.message.contains("node") || e.message.contains("limit")), "MAX_EVAL_NODES={MAX_EVAL_NODES}");
}

#[test]
fn validates_mode_names_and_resolves_overlay_paths() {
  for ok in ["dev", "prod-us_1"] {
    assert!(validate_mode_name(ok).is_ok(), "mode {ok:?} should be valid");
  }
  for bad in ["", "../evil", "a/b", "a\\b", ".", "a..b"] {
    assert!(validate_mode_name(bad).is_err(), "mode {bad:?} should be invalid");
  }

  let no_mode = resolve_overlay_paths("/app/cordis.yml", None).expect("valid");
  assert_eq!(no_mode, [Some("/app/cordis.local.yml".into()), None, None]);

  let with_mode = resolve_overlay_paths("/app/cordis.yml", Some("dev")).expect("valid");
  assert_eq!(with_mode, [Some("/app/cordis.local.yml".into()), Some("/app/cordis.dev.yml".into()), Some("/app/cordis.dev.local.yml".into()),]);
}

#[test]
fn applies_overlay_layers_and_patches() {
  let base = vec![cfg_val!({ "id": "a", "name": "alpha", "config": { "host": "0.0.0.0", "port": 8080 } }), cfg_val!({ "id": "b", "name": "beta" })];

  let overlay = parse_overlay_yaml(
    "cordis.dev.yml", r#"
  - id: a
    config:
      port: 9090
  - id: b
    disabled: true
  - id: c
    name: gamma
  "#,
  )
  .expect("overlay yaml");

  let patches = overlay_layers_to_patches(&base, &[&overlay]);
  let patched = apply_patches(&base, &patches);
  assert_eq!(patched.data.len(), 3);
  assert_eq!(patched.data[0].get("config").and_then(|c| c.get("host")), Some(&cfg_val!("0.0.0.0")));
  assert_eq!(patched.data[0].get("config").and_then(|c| c.get("port")), Some(&cfg_val!(9090)));
  assert_eq!(patched.data[1].get("disabled"), Some(&cfg_val!(true)));
  assert_eq!(patched.data[2].get("id"), Some(&cfg_val!("c")));

  // Programmatic patch overrides "c"
  let updated = apply_patches(&patched.data, &[PatchOptions { id: Some("c".into()), insert: None, name: None, overrides: HashMap::from([("disabled".into(), cfg_val!(true))]) }]);
  assert_eq!(updated.data.len(), 3);
  assert_eq!(updated.data[2].get("disabled"), Some(&cfg_val!(true)));
}

#[test]
fn insert_patch_validates_target_group_name_and_kind() {
  let base = vec![cfg_val!({ "id": "g1", "name": "@cordisjs/group", "config": [{ "id": "m1", "name": "leaf" }] }), cfg_val!({ "id": "s1", "name": "service", "config": { "port": 8080 } })];

  let new_member = cfg_val!({ "id": "m2", "name": "leaf" });

  // 1. Mismatched `name` emits mismatch warning and does not mutate group members.
  let mismatch = apply_patches(&base, &[PatchOptions { id: Some("g1".into()), name: Some("other-group".into()), insert: Some(vec![new_member.clone()]), overrides: HashMap::new() }]);
  assert_eq!(mismatch.warnings.len(), 1);
  assert!(mismatch.warnings[0].format.contains("patch name mismatch for %C: expected %C"), "unexpected warning: {:?}", mismatch.warnings[0]);
  assert_eq!(cordis_cli::group_members(&mismatch.data[0]).map(<[_]>::len), Some(1), "mismatched insert patch must not mutate group members");

  // 2. Matching `name` inserts cleanly with no warnings.
  let matched = apply_patches(&base, &[PatchOptions { id: Some("g1".into()), name: Some("@cordisjs/group".into()), insert: Some(vec![new_member.clone()]), overrides: HashMap::new() }]);
  assert!(matched.warnings.is_empty(), "warnings: {:?}", matched.warnings);
  assert_eq!(cordis_cli::group_members(&matched.data[0]).map(<[_]>::len), Some(2));

  // 3. `name: None` continues to insert cleanly.
  let unnamed = apply_patches(&base, &[PatchOptions { id: Some("g1".into()), name: None, insert: Some(vec![new_member.clone()]), overrides: HashMap::new() }]);
  assert!(unnamed.warnings.is_empty(), "warnings: {:?}", unnamed.warnings);
  assert_eq!(cordis_cli::group_members(&unnamed.data[0]).map(<[_]>::len), Some(2));

  // 4. Missing target vs. non-group target emit distinct warnings without mutating.
  let missing = apply_patches(&base, &[PatchOptions { id: Some("missing".into()), name: Some("@cordisjs/group".into()), insert: Some(vec![new_member.clone()]), overrides: HashMap::new() }]);
  assert_eq!(missing.warnings.len(), 1);
  assert!(missing.warnings[0].format.contains("not found"), "unexpected warning: {:?}", missing.warnings[0]);

  let non_group = apply_patches(&base, &[PatchOptions { id: Some("s1".into()), name: Some("service".into()), insert: Some(vec![new_member]), overrides: HashMap::new() }]);
  assert_eq!(non_group.warnings.len(), 1);
  assert!(non_group.warnings[0].format.contains("not a group"), "unexpected warning: {:?}", non_group.warnings[0]);
  assert_eq!(non_group.data, base);
}

#[test]
fn apply_patches_handles_large_indexed_trees_nested_inserts_and_chained_overrides() {
  let mut base: Vec<ConfigValue> = (0..200).map(|i| cfg_val!({ "id": format!("svc-{i}"), "name": "demo", "config": { "port": 5000 + i } })).collect();
  base.push(cfg_val!({ "id": "grp-root", "name": "@cordisjs/group", "config": [{ "id": "grp-nested", "name": "@cordisjs/group", "config": [{ "id": "deep-0", "name": "leaf" }] }] }));

  let mut patches = Vec::new();
  // Patch every 10th top-level entry + insert into nested group + patch newly inserted member + insert top-level and patch it.
  for i in (0..200).step_by(10) {
    let mut p = PatchOptions { id: Some(format!("svc-{i}")), ..PatchOptions::default() };
    p.set_override("disabled".into(), cfg_val!(true));
    patches.push(p);
  }
  patches.push(PatchOptions {
    id: Some("grp-nested".into()),
    name: Some("@cordisjs/group".into()),
    insert: Some(vec![cfg_val!({ "id": "deep-inserted", "name": "leaf" })]),
    overrides: HashMap::new(),
  });
  let mut patch_inserted = PatchOptions { id: Some("deep-inserted".into()), name: Some("leaf".into()), ..PatchOptions::default() };
  patch_inserted.set_override("disabled".into(), cfg_val!(true));
  patches.push(patch_inserted);
  patches.push(PatchOptions { id: None, name: None, insert: Some(vec![cfg_val!({ "id": "top-inserted", "name": "extra" })]), overrides: HashMap::new() });
  let mut patch_top = PatchOptions { id: Some("top-inserted".into()), ..PatchOptions::default() };
  patch_top.set_override("disabled".into(), cfg_val!(false));
  patches.push(patch_top);

  let res = apply_patches(&base, &patches);
  assert!(res.warnings.is_empty(), "expected zero warnings, got: {:?}", res.warnings);
  assert_eq!(res.data.len(), 202);
  for i in (0..200).step_by(10) {
    assert_eq!(res.data[i].get("disabled"), Some(&cfg_val!(true)));
  }
  assert_eq!(res.data[201].get("disabled"), Some(&cfg_val!(false)));
  let root_members = cordis_cli::group_members(&res.data[200]).expect("grp-root members");
  let nested_members = cordis_cli::group_members(&root_members[0]).expect("grp-nested members");
  assert_eq!(nested_members.len(), 2);
  assert_eq!(nested_members[1].get("id"), Some(&cfg_val!("deep-inserted")));
  assert_eq!(nested_members[1].get("disabled"), Some(&cfg_val!(true)));
}

#[test]
fn apply_patches_handles_non_structural_config_and_structural_id_group_updates() {
  let base = vec![cfg_val!({ "id": "svc", "name": "demo", "config": { "port": 8080 } }), cfg_val!({ "id": "grp", "name": "@cordisjs/group", "config": [{ "id": "m1", "name": "leaf" }] })];

  // Duplicate set_override on the same key applies last-write-wins, and non-structural config patch preserves group index.
  let mut p1 = PatchOptions { id: Some("svc".into()), ..PatchOptions::default() };
  p1.set_override("config".into(), cfg_val!({ "port": 9000 }));
  p1.set_override("config".into(), cfg_val!({ "port": 9001 }));

  // Structural id rename followed by patching the renamed id.
  let mut p2 = PatchOptions { id: Some("m1".into()), ..PatchOptions::default() };
  p2.set_override("id".into(), cfg_val!("m1-renamed"));
  let mut p3 = PatchOptions { id: Some("m1-renamed".into()), ..PatchOptions::default() };
  p3.set_override("disabled".into(), cfg_val!(true));

  let res = apply_patches(&base, &[p1, p2, p3]);
  assert!(res.warnings.is_empty(), "warnings: {:?}", res.warnings);
  assert_eq!(res.data[0].get("config").and_then(|c| c.get("port")), Some(&cfg_val!(9001)));
  let members = cordis_cli::group_members(&res.data[1]).expect("group members");
  assert_eq!(members[0].get("id"), Some(&cfg_val!("m1-renamed")));
  assert_eq!(members[0].get("disabled"), Some(&cfg_val!(true)));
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

  // O(1) set_override stress: 10,000 repeated overwrites on a single PatchOptions stays deduplicated in HashMap.
  let mut multi = PatchOptions { id: Some("svc-0".into()), ..PatchOptions::default() };
  for k in 0..10_000i64 {
    multi.set_override("config".into(), cfg_val!({ "port": ConfigValue::Int(k) }));
  }
  assert_eq!(multi.overrides.len(), 1);

  let mut patches = vec![multi];
  // Rename 2,000 entries and immediately patch each renamed ID — would be O(N * 2,000) with full-tree reindex.
  for i in 1..=2_000 {
    let mut rename = PatchOptions { id: Some(format!("svc-{i}")), ..PatchOptions::default() };
    rename.set_override("id".into(), ConfigValue::String(format!("renamed-{i}")));
    patches.push(rename);

    let mut follow = PatchOptions { id: Some(format!("renamed-{i}")), ..PatchOptions::default() };
    follow.set_override("disabled".into(), cfg_val!(true));
    patches.push(follow);
  }

  // Replace group subtree config incrementally, verify old child IDs are evicted and new child IDs are indexed.
  let mut swap_grp = PatchOptions { id: Some("grp-swap".into()), ..PatchOptions::default() };
  swap_grp.set_override("config".into(), ConfigValue::Array(vec![cfg_val!({ "id": "new-child-0", "name": "leaf" })]));
  patches.push(swap_grp);

  let mut patch_new_child = PatchOptions { id: Some("new-child-0".into()), ..PatchOptions::default() };
  patch_new_child.set_override("disabled".into(), cfg_val!(true));
  patches.push(patch_new_child);

  let mut patch_evicted = PatchOptions { id: Some("old-child-0".into()), ..PatchOptions::default() };
  patch_evicted.set_override("disabled".into(), cfg_val!(true));
  patches.push(patch_evicted);

  let res = apply_patches(&base, &patches);
  // Only the evicted old-child-0 patch should warn.
  assert_eq!(res.warnings.len(), 1, "expected only evicted child warning, got: {:?}", res.warnings);
  assert!(res.warnings[0].args.iter().any(|a| a == "old-child-0"));
  assert_eq!(res.data[0].get("config").and_then(|c| c.get("port")), Some(&ConfigValue::Int(9_999)));
  for (i, item) in res.data.iter().enumerate().take(2_001).skip(1) {
    assert_eq!(item.get("id"), Some(&ConfigValue::String(format!("renamed-{i}"))));
    assert_eq!(item.get("disabled"), Some(&cfg_val!(true)));
  }
  let members = cordis_cli::group_members(&res.data[N]).expect("grp-swap members");
  assert_eq!(members.len(), 1);
  assert_eq!(members[0].get("id"), Some(&cfg_val!("new-child-0")));
  assert_eq!(members[0].get("disabled"), Some(&cfg_val!(true)));
}

#[cfg(not(target_arch = "wasm32"))]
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

#[cfg(not(target_arch = "wasm32"))]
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

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn parse_cli_config_value_uses_json_with_scalar_coercion_fallback() {
  assert_eq!(parse_cli_config_value("8080"), cfg_val!(8080));
  assert_eq!(parse_cli_config_value("true"), cfg_val!(true));
  assert_eq!(parse_cli_config_value("false"), cfg_val!(false));
  assert_eq!(parse_cli_config_value("null"), cfg_val!(null));
  assert_eq!(parse_cli_config_value("\"8080\""), cfg_val!("8080"));
  assert_eq!(parse_cli_config_value("[1, 2]"), cfg_val!([1, 2]));
  // Fallback to coerce_env_scalar for non-JSON inputs:
  assert_eq!(parse_cli_config_value("hello-world"), cfg_val!("hello-world"));
  assert_eq!(parse_cli_config_value("TRUE"), cfg_val!(true));
  assert_eq!(parse_cli_config_value("~"), cfg_val!(null));
  assert_eq!(parse_cli_config_value(""), ConfigValue::String(String::new()));
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[test]
fn config_prefixed_env_binding_origins_diff_and_redaction() {
  let dir = crate::common::TestProject::new("prefixed-env").with_config("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: 3000\n    api_token: base-token\n");
  let cfg_path = dir.cfg_path().to_path_buf();
  dir.write_file(".env", "CORDIS__SRV__API_TOKEN=super-secret-from-dotenv\n");
  dir.write_file(".env.production", "CORDIS__SRV__PORT=9443\n");

  let mut penv = BTreeMap::new();
  penv.insert("CORDIS__SRV__PORT".into(), "8080".into());
  penv.insert("MYAPP__SRV__PORT".into(), "7777".into());

  // 1. Default CORDIS__ binding + --origins (redacts secret, never leaks raw value in origin).
  let mut opts = base_config_opts(&cfg_path);
  opts.origins = true;
  let ConfigOutput::Text(json_text) = run_config(&opts, Some(&penv)).expect("resolve prefixed env origins") else {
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
  let ConfigOutput::Text(custom_json) = run_config(&custom_opts, Some(&penv)).expect("resolve custom prefix") else {
    panic!("expected text");
  };
  let custom_val: serde_json::Value = serde_json::from_str(&custom_json).unwrap();
  assert_eq!(custom_val[0]["config"]["port"], 7777);

  // 3. --no-env-prefix disables prefixed overrides.
  let mut no_pfx_opts = base_config_opts(&cfg_path);
  no_pfx_opts.env.env_prefix = None;
  let ConfigOutput::Text(no_pfx_json) = run_config(&no_pfx_opts, Some(&penv)).expect("resolve no prefix") else {
    panic!("expected text");
  };
  let no_pfx_val: serde_json::Value = serde_json::from_str(&no_pfx_json).unwrap();
  assert_eq!(no_pfx_val[0]["config"]["port"], 3000);

  // 4. --diff production --origins sees .env.production prefixed override under semantic path.
  let mut diff_opts = base_config_opts(&cfg_path);
  diff_opts.diff = Some("production".into());
  diff_opts.origins = true;
  let ConfigOutput::Text(diff_json) = run_config(&diff_opts, Some(&BTreeMap::new())).expect("resolve diff") else {
    panic!("expected text");
  };
  let diff_val: serde_json::Value = serde_json::from_str(&diff_json).unwrap();
  assert_eq!(diff_val["changed"]["srv.config.port"]["from"], 3000);
  assert_eq!(diff_val["changed"]["srv.config.port"]["to"], 9443);
  let to_env_origin = diff_val["changed"]["srv.config.port"]["to_env_origin"].as_str().expect("to_env_origin for prefixed env override");
  assert!(to_env_origin.contains("EnvPrefixed") && to_env_origin.contains("CORDIS__SRV__PORT") && to_env_origin.contains(".env.production:1"), "unexpected diff to_env_origin: {to_env_origin}");
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[test]
fn config_cli_overrides_origins_redaction_check_and_doctor() {
  let dir = crate::common::TestProject::new("cli-overrides").with_config("server:\n  host: 127.0.0.1\n  port: 3000\napi_token: base-secret\n");
  let cfg_path = dir.cfg_path().to_path_buf();

  let mut opts = base_config_opts(&cfg_path);
  opts.origins = true;
  opts.config_overrides = vec![
    ("server.port".into(), "4000".into()),
    ("server.port".into(), "8080".into()), // last-flag-wins
    ("server.enabled".into(), "true".into()),
    ("api_token".into(), "cli-top-secret".into()),
  ];

  let ConfigOutput::Text(json_text) = run_config(&opts, Some(&BTreeMap::new())).expect("config with --config") else {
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
  let ConfigOutput::Text(rev_text) = run_config(&opts, Some(&BTreeMap::new())).expect("revealed config") else {
    panic!("expected text");
  };
  let rev: serde_json::Value = serde_json::from_str(&rev_text).unwrap();
  assert_eq!(rev["api_token"]["value"], "cli-top-secret");

  // check applies --config overrides before validating plugins (catches forbidden .so override).
  let decl_cfg = dir.path().join("decl.yml");
  std::fs::write(&decl_cfg, "- id: p1\n  name: \"@cordisjs/env\"\n  config:\n    mode: development\n").unwrap();
  let bad_check = run_check(
    &cordis_cli::CheckOptions {
      path: decl_cfg.to_string_lossy().into_owned(),
      extra_plugins: [].to_vec(),
      env: EnvLoadOptions::default().clone(),
      config_overrides: [("p1.name".into(), "evil.so".into())].to_vec(),
      json: false,
      graph: None,
    },
    Some(&BTreeMap::new()),
  );
  assert!(!bad_check.is_ok(), "check must reject forbidden .so introduced via --config override");

  // doctor applies --config overrides cleanly.
  let doc_rep = run_doctor(
    &cordis_cli::DoctorOptions {
      path: decl_cfg.to_string_lossy().into_owned(),
      target: None,
      extra_plugins: [].to_vec(),
      trust_keys: [].to_vec(),
      allow_unsigned_wasm: true,
      env: EnvLoadOptions::default().clone(),
      config_overrides: [("p1.config.mode".into(), "staging".into())].to_vec(),
      json: false,
      fix: false,
      dry_run: false,
    },
    Some(&BTreeMap::new()),
    Some(dir.path()),
  );
  assert!(doc_rep.checks.iter().any(|c| c.name == "config" && c.status == CheckStatus::Pass));
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
crate::common::mt_test!(worker_applies_prefixed_env_hot_reload_and_cli_config_overrides, async {
  let dir = TestProject::new("worker-overrides");
  let cfg_path = dir.path().join("cordis.yml");
  let env_path = dir.path().join(".env");

  std::fs::write(&env_path, "CORDIS__ENV_SVC__MODE=prefixed-initial\n").unwrap();
  std::fs::write(&cfg_path, "- id: env_svc\n  name: \"@cordisjs/env\"\n  config:\n    mode: base-mode\n    populate: false\n").unwrap();

  // 1. Default CORDIS__ prefix + watch hot-reload + --config override preserving sibling fields.
  let mut cfg = WorkerConfig { path: cfg_path.to_string_lossy().into_owned(), watch: true, config_overrides: vec![("env_svc.config.populate".into(), "true".into())], ..WorkerConfig::default() };
  let svc = build_logger(&cfg).unwrap();
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot(&cfg, &svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&penv), ..Default::default() })
    .await
    .expect("boot runtime with prefixed env and --config override");

  let tree_json = |r: &NativeRuntime| r.include().effective_tree().iter().map(cordis_cli::dump_json).collect::<Vec<_>>().join("\n");
  let initial_tree = tree_json(&rt);
  assert!(initial_tree.contains("prefixed-initial"), "expected CORDIS__ prefixed env override at startup: {initial_tree}");
  assert!(initial_tree.contains("\"populate\": true"), "expected --config override applied via PatchOptions: {initial_tree}");

  // Hot-reload .env with new CORDIS__ value (OS watcher is registered synchronously at boot).
  let svc_notify = Arc::new(tokio::sync::Notify::new());
  let svc_notify_c = Arc::clone(&svc_notify);
  let _svc_sub = rt
    .ctx()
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
  let rt2 = NativeRuntime::boot(&cfg, &svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&penv), ..Default::default() }).await.expect("boot runtime with --no-env-prefix");
  let no_pfx_tree = tree_json(&rt2);
  assert!(no_pfx_tree.contains("base-mode"), "expected base-mode when env_prefix is None: {no_pfx_tree}");
  rt2.shutdown().await;
});

#[cfg(not(target_arch = "wasm32"))]
#[cfg(feature = "builder")]
#[test]
fn cargo_gate_enforces_symlink_containment_and_blocks_cargo_config_overrides() {
  let dir = TestProject::new("cargo-gate-sec");
  let outside = TestProject::new("cargo-gate-outside");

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

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn secret_key_permissions_and_symlink_output_are_hardened() {
  let dir = TestProject::new("sk-hardening");
  let sk = dir.path().join("test.ml-dsa-65.sk");
  let pk = dir.path().join("test.ml-dsa-65.pk");

  run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into_owned(), out_public: pk.to_string_lossy().into_owned(), role: Default::default(), out_trust_store: None, force: false })
    .expect("keygen should succeed");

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
    let err = run_keygen(&KeygenOptions {
      out_secret: link.to_string_lossy().into_owned(),
      out_public: dir.path().join("symlink.pk").to_string_lossy().into_owned(),
      role: Default::default(),
      out_trust_store: None,
      force: true,
    })
    .expect_err("symlink secret key output must be rejected");
    assert!(err.contains("symlink"), "unexpected error: {err}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
  }
}

#[cfg(not(target_arch = "wasm32"))]
crate::common::mt_test!(runtime_cli_overrides_beat_prefixed_env_preserve_literals_survive_watch_and_reject_native_libs, async {
  let dir = TestProject::new("cli-ovr-stage");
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
  let rt = NativeRuntime::boot(&cfg, &svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&penv), ..Default::default() })
    .await
    .expect("boot runtime with --config beating CORDIS_* and literal ${...}");

  let get_field = |r: &NativeRuntime, field: &str| r.include().effective_tree().first().and_then(|d| d.get("config")).and_then(|c| c.get(field)).cloned();
  // 1. CLI override beats CORDIS_* env var at boot and preserves literal ${...} without interpolation.
  assert_eq!(get_field(&rt, "mode"), Some(cfg_val!("from-cli")));
  assert_eq!(get_field(&rt, "env_dir"), Some(cfg_val!("${UNSET_LITERAL_TOKEN}")));
  assert_eq!(get_field(&rt, "populate"), Some(cfg_val!(false)));

  let (svc_notify, _svc_sub) = crate::common::subscribe_service_notify(&rt);

  // 2. After .env hot-reload with a new CORDIS__ENV_SVC__MODE and sibling env_prefix, CLI override still wins.
  std::fs::write(&env_path, "CORDIS__ENV_SVC__MODE=from-env-reloaded\nCORDIS__ENV_SVC__ENV_PREFIX=RELOADED_\n").unwrap();
  let env_reloaded = crate::common::wait_notified(&svc_notify, Duration::from_secs(5), || get_field(&rt, "env_prefix") == Some(cfg_val!("RELOADED_"))).await;
  assert!(env_reloaded, "expected .env hot-reload to apply CORDIS__ENV_SVC__ENV_PREFIX");
  assert_eq!(get_field(&rt, "mode"), Some(cfg_val!("from-cli")));

  // 3. Watch-mode edit to sibling key (`populate: true`) in cordis.yml persists while CLI-overridden keys stay pinned.
  std::fs::write(&cfg_path, "- id: env_svc\n  name: \"@cordisjs/env\"\n  config:\n    mode: edited-base\n    populate: true\n    env_dir: edited-dir\n").unwrap();
  let sibling_updated = tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      if get_field(&rt, "populate") == Some(cfg_val!(true)) {
        return true;
      }
      tokio::task::yield_now().await;
    }
  })
  .await
  .unwrap_or(false);
  assert!(sibling_updated, "sibling key edit in cordis.yml must survive watch-mode reload");
  assert_eq!(get_field(&rt, "mode"), Some(cfg_val!("from-cli")));
  assert_eq!(get_field(&rt, "env_dir"), Some(cfg_val!("${UNSET_LITERAL_TOKEN}")));
  rt.shutdown().await;

  // 4. Forbidden .so native library path via --config is still rejected at runtime boot.
  cfg.watch = false;
  cfg.config_overrides = vec![("env_svc.name".into(), "evil.so".into())];
  let err = NativeRuntime::boot(&cfg, &svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&penv), ..Default::default() })
    .await
    .err()
    .expect("native .so via --config must be rejected at boot");
  assert!(err.to_string().contains("NATIVE_MODULE_REJECTED") || err.to_string().contains("forbidden"), "unexpected error: {err}");
});

#[cfg(not(target_arch = "wasm32"))]
crate::common::mt_test!(env_load_errors_propagate_on_boot_info_and_reject_blank_entries, async {
  struct NotifyExporter(Arc<Notify>);
  impl Exporter for NotifyExporter {
    fn export(&self, _message: &Message) -> Result<(), String> {
      self.0.notify_one();
      Ok(())
    }
  }

  let dir = crate::common::TestProject::new("env-err-prop").with_empty_config();
  let cfg_path = dir.cfg_path().to_path_buf();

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
  let err = NativeRuntime::boot(&cfg, &svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
    .await
    .err()
    .expect("boot_with_env must fail on missing explicit .env");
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
  let rt = NativeRuntime::boot(&cfg, &svc2.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot watched runtime");
  // Remove the watched explicit .env file to trigger a reload error.
  std::fs::remove_file(&env_path).unwrap();
  let logged = crate::common::wait_notified(&log_notify, Duration::from_secs(5), || {
    svc2.flush();
    std::fs::read_to_string(&log_path).is_ok_and(|text| text.contains("failed to reload .env files"))
  })
  .await;
  assert!(logged, "expected watcher to log .env reload error to {}", log_path.display());
  rt.shutdown().await;
});

#[tokio::test]
async fn loads_yaml_overlays_env_and_refreshes() {
  let ws = TestProject::new("yaml-ov");
  ws.write_file(
    "cordis.yml", r#"
  - id: app
    name: echo
    config:
      msg: "hello-${WHO}"
      port: 8080
  "#,
  );
  ws.write_file(
    "cordis.dev.yml", r#"
  - id: app
    config:
      port: 9090
  "#,
  );

  let ctx = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<(String, i64)>::new()));
  let seen_c = Arc::clone(&seen);
  let comps = ComponentMap::new();
  comps.register(
    "echo",
    Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
      let record = |c: &ConfigValue, s: &Arc<Mutex<Vec<(String, i64)>>>| {
        let msg = c.get("msg").and_then(ConfigValue::as_str).unwrap_or("").to_owned();
        let port = match c.get("port") {
          Some(ConfigValue::Int(n)) => *n,
          _ => 0,
        };
        s.lock().unwrap().push((msg, port));
      };
      record(&cfg, &seen_c);
      let sc = Arc::clone(&seen_c);
      let _ = ctx.fiber().on_update(move |next, _| {
        let sc = Arc::clone(&sc);
        Box::pin(async move {
          if let Ok(c) = next.downcast::<ConfigValue>() {
            record(&c, &sc);
          }
          Ok(())
        })
      });
      Ok(EffectOutput::None)
    }),
  );

  let mut env1 = HashMap::new();
  env1.insert("WHO".into(), "world".into());
  let (fs, _mount) = ws.local_fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), mode: Some("dev".into()), env: Some(Arc::new(env1)), ..Default::default() }, comps).await.expect("start include");
  inc.settle().await.expect("settle");
  inc.verify_ledger().expect("ledger valid");
  assert_eq!(inc.watched_urls().len(), 4);
  assert_eq!(inc.children().len(), 1);
  assert_eq!(*seen.lock().unwrap(), vec![("hello-world".into(), 9090)]);

  let mut env2 = HashMap::new();
  env2.insert("WHO".into(), "cordis".into());
  inc.refresh_with_env(Arc::new(env2)).await.expect("refresh with new env");
  inc.settle().await.expect("settle after refresh");
  assert_eq!(*seen.lock().unwrap(), vec![("hello-world".into(), 9090), ("hello-cordis".into(), 9090),]);
  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn loads_json_reloads_on_file_edit_and_supports_initial_fallback() {
  let ws = TestProject::new("json-reload");
  let ctx = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<i64>::new()));
  let seen_c = Arc::clone(&seen);
  let comps = ComponentMap::new();
  comps.register(
    "counter",
    Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
      let record = |c: &ConfigValue, s: &Arc<Mutex<Vec<i64>>>| {
        if let Some(ConfigValue::Int(n)) = c.get("count") {
          s.lock().unwrap().push(*n);
        }
      };
      record(&cfg, &seen_c);
      let sc = Arc::clone(&seen_c);
      let _ = ctx.fiber().on_update(move |next, _| {
        let sc = Arc::clone(&sc);
        Box::pin(async move {
          if let Ok(c) = next.downcast::<ConfigValue>() {
            record(&c, &sc);
          }
          Ok(())
        })
      });
      Ok(EffectOutput::None)
    }),
  );

  let initial = vec![cfg_val!({ "id": "n1", "name": "counter", "config": { "count": 1 } })];

  let (fs, _mount) = ws.local_fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.json".into(), initial: Some(initial), ..Default::default() }, comps).await.expect("start with initial json fallback");
  inc.settle().await.expect("settle");
  assert!(!ws.path().join("cordis.json").exists());
  assert_eq!(*seen.lock().unwrap(), vec![1]);

  ws.write_file("cordis.json", "[{\"id\":\"n1\",\"name\":\"counter\",\"config\":{\"count\":2}}]\n");
  inc.refresh().await.expect("refresh after json created");
  inc.settle().await.expect("settle after refresh");
  inc.verify_ledger().expect("ledger after read");
  assert_eq!(*seen.lock().unwrap(), vec![1, 2]);
  assert_eq!(inc.effective_tree().len(), 1);

  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn errors_on_missing_file_and_rejects_native_dylib() {
  let ws = TestProject::new("err-event");
  let ctx = Context::new();

  let (fs, _mount) = ws.local_fs();
  let err = Include::start(ctx, fs, IncludeConfig { path: "missing.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("missing file must error");
  assert!(matches!(err, IncludeError::NotFound(_)), "got: {err:?}");

  assert!(is_forbidden_native_extension("plugin.so"));
  assert!(is_forbidden_native_extension("plugin.dll"));
  assert!(is_forbidden_native_extension("plugin.dylib"));
  assert!(!is_forbidden_native_extension("plugin.wasm"));
}

#[tokio::test]
async fn supports_isolate_realms_and_fs_intercept_parsing() {
  let ws = TestProject::new("isolate");
  ws.write_file(
    "cordis.yml",
    r#"
  - id: iso1
    name: probe
    isolate:
      svc: true
  - id: iso2
    name: probe
    isolate:
      svc: shared_realm
  - id: iso3
    name: probe
    isolate:
      svc: shared_realm
  "#,
  );

  let ctx = Context::new();
  let realms = Arc::new(Mutex::new(Vec::new()));
  let r_c = Arc::clone(&realms);
  let comps = ComponentMap::new();
  comps.register(
    "probe",
    Component::new(move |c| {
      r_c.lock().unwrap().push(c.realm_id("svc"));
      Ok(EffectOutput::None)
    }),
  );

  let (fs, _mount) = ws.local_fs();
  let inc = Include::start(ctx.clone(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.expect("start isolate");
  inc.settle().await.expect("settle");

  let recorded = realms.lock().unwrap().clone();
  assert_eq!(recorded.len(), 3);
  let root_realm = ctx.root().realm_id("svc");
  assert_ne!(recorded[0], root_realm);
  assert_eq!(recorded[1], recorded[2]);
  assert_ne!(recorded[0], recorded[1]);

  // Verify std:fs intercept parsing
  let fs_cfg = parse_fs_intercept(&cfg_val!("file:///tmp/sub")).expect("valid fs intercept");
  assert!(fs_cfg.base_url().is_some());

  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn children_order_stays_in_sync_across_reorders_and_mid_list_insertions() {
  let ws = TestProject::new("children-order");
  ws.write_file(
    "cordis.yml", r#"
  - id: a
    name: item
  - id: b
    name: item
  - id: c
    name: item
  "#,
  );

  let ctx = Context::new();
  let comps = ComponentMap::new();
  comps.register("item", Component::new(|_| Ok(EffectOutput::None)));

  let (fs, _mount) = ws.local_fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.expect("start include");
  inc.settle().await.expect("settle");

  let initial = inc.children();
  let initial_ids: Vec<&str> = initial.iter().map(|(id, _)| id.as_str()).collect();
  assert_eq!(initial_ids, vec!["a", "b", "c"]);
  let fiber_ids: HashMap<String, _> = initial.iter().map(|(id, f)| (id.clone(), f.id())).collect();

  // 1. Pure sibling reorder (zero GroupActions) updates children() order without recreating fibers.
  ws.write_file(
    "cordis.yml", r#"
  - id: c
    name: item
  - id: a
    name: item
  - id: b
    name: item
  "#,
  );
  inc.refresh().await.expect("refresh reorder");
  inc.settle().await.expect("settle reorder");

  let reordered = inc.children();
  let reordered_ids: Vec<&str> = reordered.iter().map(|(id, _)| id.as_str()).collect();
  assert_eq!(reordered_ids, vec!["c", "a", "b"]);
  for (id, f) in &reordered {
    assert_eq!(fiber_ids.get(id), Some(&f.id()), "pure reorder must preserve existing fiber for {id}");
  }

  // 2. Mid-list insertion places the new sibling at its declared position instead of appending at the end.
  ws.write_file(
    "cordis.yml", r#"
  - id: c
    name: item
  - id: d
    name: item
  - id: a
    name: item
  - id: b
    name: item
  "#,
  );
  inc.refresh().await.expect("refresh mid-list insert");
  inc.settle().await.expect("settle mid-list insert");

  let inserted = inc.children();
  let inserted_ids: Vec<&str> = inserted.iter().map(|(id, _)| id.as_str()).collect();
  assert_eq!(inserted_ids, vec!["c", "d", "a", "b"]);

  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn include_rejects_oversized_primary_and_overlay_config_files() {
  let oversized = "#".repeat(4 * 1024 * 1024 + 1);

  // 1. Oversized primary config file is rejected cleanly.
  let ws_primary = TestProject::new("oversized-primary").with_config(&oversized);
  let (fs1, _m1) = ws_primary.local_fs();
  let err1 = Include::start(Context::new(), fs1, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("oversized primary config must fail");
  assert!(matches!(err1, cordis_cli::IncludeError::InvalidConfig(_)), "expected InvalidConfig, got: {err1}");
  assert!(err1.to_string().contains("exceeding maximum allowed size"), "got: {err1}");

  // 2. Oversized overlay config file is rejected cleanly.
  let ws_overlay = TestProject::new("oversized-overlay").with_config("[]\n");
  ws_overlay.write_file("cordis.local.yml", &oversized);
  let (fs2, _m2) = ws_overlay.local_fs();
  let err2 = Include::start(Context::new(), fs2, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("oversized overlay config must fail");
  assert!(matches!(err2, cordis_cli::IncludeError::InvalidConfig(_)), "expected InvalidConfig, got: {err2}");
  assert!(err2.to_string().contains("exceeding maximum allowed size"), "got: {err2}");
}

#[tokio::test]
async fn include_watch_recovers_from_truncated_mid_write_yaml() {
  let ws = TestProject::new("watch-mid-write").with_config("- id: app\n  name: counter\n  config:\n    count: 1\n");

  let ctx = Context::new();
  let latest = Arc::new(Mutex::new(0i64));
  let updated = Arc::new(tokio::sync::Notify::new());
  let updated_c = Arc::clone(&updated);
  let latest_c = Arc::clone(&latest);
  let comps = ComponentMap::new();
  comps.register(
    "counter",
    Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
      if let Some(ConfigValue::Int(n)) = cfg.get("count") {
        *latest_c.lock().unwrap() = *n;
      }
      let lc = Arc::clone(&latest_c);
      let notify = Arc::clone(&updated_c);
      let _ = ctx.fiber().on_update(move |next, _| {
        let lc = Arc::clone(&lc);
        let notify = Arc::clone(&notify);
        Box::pin(async move {
          if let Ok(c) = next.downcast::<ConfigValue>()
            && let Some(ConfigValue::Int(n)) = c.get("count")
          {
            *lc.lock().unwrap() = *n;
            notify.notify_waiters();
          }
          Ok(())
        })
      });
      Ok(EffectOutput::None)
    }),
  );

  let (fs, _mount) = ws.local_fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), watch: true, ..Default::default() }, comps).await.expect("start watch include");
  inc.settle().await.expect("settle");
  assert_eq!(*latest.lock().unwrap(), 1);

  // Write truncated YAML and genuinely observe the YAML parse error while existing state stays intact.
  ws.write_file("cordis.yml", "- id: app\n  name: [unterminated");
  let err = inc.refresh().await.expect_err("truncated YAML must fail refresh with a parse error");
  assert!(matches!(err, cordis_cli::IncludeError::LoadReconcile(cordis_cli::LoadReconcileError::Yaml(_))), "expected YAML parse error, got: {err}");
  assert_eq!(*latest.lock().unwrap(), 1, "active component state must remain intact after YAML parse error");

  // Now arm the waiter before writing valid YAML and wait for watcher recovery.
  let notified = updated.notified();
  tokio::pin!(notified);
  notified.as_mut().enable();
  ws.write_file("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 2\n");

  tokio::time::timeout(Duration::from_secs(4), async {
    let mut retry = tokio::time::interval(Duration::from_millis(80));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    retry.tick().await;
    loop {
      if *latest.lock().unwrap() == 2 {
        return;
      }
      tokio::select! {
        _ = notified.as_mut() => {
          notified.set(updated.notified());
          notified.as_mut().enable();
        }
        _ = retry.tick() => {
          ws.write_file("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 2\n");
        }
      }
    }
  })
  .await
  .expect("Include watcher must recover from transient mid-write truncated YAML");

  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn include_watch_reconciles_atomic_temp_file_rename() {
  let ws = TestProject::new("watch-atomic-rename").with_config("- id: app\n  name: counter\n  config:\n    count: 10\n");

  let ctx = Context::new();
  let latest = Arc::new(Mutex::new(0i64));
  let updated = Arc::new(tokio::sync::Notify::new());
  let updated_c = Arc::clone(&updated);
  let latest_c = Arc::clone(&latest);
  let comps = ComponentMap::new();
  comps.register(
    "counter",
    Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
      if let Some(ConfigValue::Int(n)) = cfg.get("count") {
        *latest_c.lock().unwrap() = *n;
      }
      let lc = Arc::clone(&latest_c);
      let notify = Arc::clone(&updated_c);
      let _ = ctx.fiber().on_update(move |next, _| {
        let lc = Arc::clone(&lc);
        let notify = Arc::clone(&notify);
        Box::pin(async move {
          if let Ok(c) = next.downcast::<ConfigValue>()
            && let Some(ConfigValue::Int(n)) = c.get("count")
          {
            *lc.lock().unwrap() = *n;
            notify.notify_waiters();
          }
          Ok(())
        })
      });
      Ok(EffectOutput::None)
    }),
  );

  let (fs, _mount) = ws.local_fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), watch: true, ..Default::default() }, comps).await.expect("start watch include");
  inc.settle().await.expect("settle");
  assert_eq!(*latest.lock().unwrap(), 10);

  let notified = updated.notified();
  tokio::pin!(notified);
  notified.as_mut().enable();
  let tmp_path = ws.path().join("cordis.yml.tmp");
  let dst_path = ws.path().join("cordis.yml");
  std::fs::write(&tmp_path, "- id: app\n  name: counter\n  config:\n    count: 20\n").unwrap();
  std::fs::rename(&tmp_path, &dst_path).unwrap();

  tokio::time::timeout(Duration::from_secs(4), async {
    let mut retry = tokio::time::interval(Duration::from_millis(80));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    retry.tick().await;
    loop {
      if *latest.lock().unwrap() == 20 {
        return;
      }
      tokio::select! {
        _ = notified.as_mut() => {
          notified.set(updated.notified());
          notified.as_mut().enable();
        }
        _ = retry.tick() => {
          std::fs::write(&tmp_path, "- id: app\n  name: counter\n  config:\n    count: 20\n").unwrap();
          std::fs::rename(&tmp_path, &dst_path).unwrap();
        }
      }
    }
  })
  .await
  .expect("Include watcher must reconcile atomic temp-file rename replacement");

  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn include_watch_dispose_during_confirmation_window_exits_promptly() {
  struct NotifyOnBrokenReadFs {
    inner: LocalFs,
    observed_broken: Arc<Notify>,
  }
  impl FsProvider for NotifyOnBrokenReadFs {
    fn capabilities(&self) -> cordis_fs::Capabilities {
      self.inner.capabilities()
    }
    fn supported_ops(&self) -> cordis_fs::SupportedOps {
      self.inner.supported_ops()
    }
    fn read(&self, url: Url, opts: cordis_fs::ReadOptions, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::ReadResult>> {
      if let Ok(path) = url.to_file_path()
        && std::fs::read(&path).is_ok_and(|b| b.windows(7).any(|w| w == b"[broken"))
      {
        self.observed_broken.notify_waiters();
      }
      self.inner.read(url, opts, ctx)
    }
    fn read_bytes(&self, url: Url, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<Vec<u8>>> {
      let fut = self.inner.read_bytes(url, ctx);
      let notify = Arc::clone(&self.observed_broken);
      Box::pin(async move {
        let bytes = fut.await?;
        if bytes.windows(7).any(|w| w == b"[broken") {
          notify.notify_waiters();
        }
        Ok(bytes)
      })
    }
    fn stat(&self, url: Url, follow: bool, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::Stats>> {
      self.inner.stat(url, follow, ctx)
    }
    fn realpath(&self, url: Url, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::RealpathResult>> {
      self.inner.realpath(url, ctx)
    }
    fn watch(&self, watcher: Arc<cordis_fs::Watcher>) -> cordis_fs::FsResult<Box<dyn FnOnce() + Send + Sync + 'static>> {
      self.inner.watch(watcher)
    }
  }

  let ws = TestProject::new("watch-dispose-confirm").with_config("- id: app\n  name: item\n");

  let ctx = Context::new();
  let comps = ComponentMap::new();
  comps.register("item", Component::new(|_| Ok(EffectOutput::None)));

  let observed_broken = Arc::new(Notify::new());
  let fs = Fs::with_base_url(Url::from_directory_path(ws.path()).unwrap()).unwrap();
  let _mount = fs.mount("file:", Arc::new(NotifyOnBrokenReadFs { inner: LocalFs::new(), observed_broken: Arc::clone(&observed_broken) })).unwrap();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), watch: true, ..Default::default() }, comps).await.expect("start watch include");
  inc.settle().await.expect("settle");

  // Deterministically wait until the watcher reads the broken config and enters the retry/confirmation window.
  let entered_confirm = observed_broken.notified();
  tokio::pin!(entered_confirm);
  entered_confirm.as_mut().enable();
  ws.write_file("cordis.yml", "- id: app\n  name: [broken");
  tokio::time::timeout(Duration::from_secs(4), entered_confirm).await.expect("watcher must observe broken config and enter confirmation window");

  tokio::time::timeout(Duration::from_millis(500), inc.dispose()).await.expect("dispose must exit promptly during active retry/confirmation window").expect("dispose ok");
}

#[tokio::test]
async fn optional_fs_inject_starts_when_absent_confines_when_present_and_fails_closed_on_malformed_spec() {
  let ws = TestProject::new("opt-fs-inject");
  let allowed_dir = ws.path().join("sandbox");
  let outside_dir = ws.path().join("outside");
  std::fs::create_dir_all(&allowed_dir).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();
  std::fs::write(allowed_dir.join("ok.txt"), "inside-sandbox").unwrap();
  std::fs::write(outside_dir.join("secret.txt"), "outside-secret").unwrap();

  let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
  let ok_file_url = Url::from_file_path(allowed_dir.join("ok.txt")).unwrap();
  let secret_file_url = Url::from_file_path(outside_dir.join("secret.txt")).unwrap();

  ws.write_file("cordis.yml", format!("- id: reader\n  name: fs-probe\n  inject:\n    std:fs:\n      required: false\n      root: \"{}\"\n", allowed_url));

  // 1. When `std:fs` is NOT provided on the Context, component still starts cleanly and gets None.
  let observed_absent: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
  let obs_abs_c = Arc::clone(&observed_absent);
  let comps_absent = ComponentMap::new();
  comps_absent.register(
    "fs-probe",
    Component::new(move |c| {
      *obs_abs_c.lock().unwrap() = Some(c.get_service::<Fs>().is_some());
      Ok(EffectOutput::None)
    }),
  );

  let ctx_absent = Context::new();
  let (cfg_fs_absent, _m1) = ws.local_fs();
  let inc_absent = Include::start(ctx_absent.clone(), cfg_fs_absent, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps_absent).await.expect("start without std:fs");
  inc_absent.settle().await.expect("settle without std:fs");
  assert_eq!(*observed_absent.lock().unwrap(), Some(false), "optional std:fs component must start when std:fs is absent");
  inc_absent.dispose().await.expect("dispose absent");
  ctx_absent.fiber().dispose().await.unwrap();

  // 2. When `std:fs` IS provided, access is confined to the declared root.
  type FsProbeOutcomes = (Result<String, String>, Result<String, String>);
  let outcomes: Arc<Mutex<Option<FsProbeOutcomes>>> = Arc::new(Mutex::new(None));
  let out_c = Arc::clone(&outcomes);
  let ok_url_c = ok_file_url.to_string();
  let secret_url_c = secret_file_url.to_string();
  let comps_present = ComponentMap::new();
  comps_present.register(
    "fs-probe",
    Component::with_config_async::<ConfigValue, _>(move |c, _| {
      let out_c = Arc::clone(&out_c);
      let ok_url_c = ok_url_c.clone();
      let secret_url_c = secret_url_c.clone();
      Box::pin(async move {
        let scoped_fs = c.get_service::<Fs>().expect("std:fs should resolve when provided");
        let fs_svc = Fs::from_scoped(&scoped_fs).expect("apply resolved FsIntercept");
        let inside = fs_svc.read_text(PathInput::from(ok_url_c.as_str())).await.map_err(|e| e.to_string());
        let outside = fs_svc.read_text(PathInput::from(secret_url_c.as_str())).await.map_err(|e| e.to_string());
        *out_c.lock().unwrap() = Some((inside, outside));
        Ok(EffectOutput::None)
      })
    }),
  );

  let ctx_present = Context::new();
  let host_fs = Arc::new(Fs::new());
  let _host_mount = host_fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let _prov_fs = ctx_present.provide(Arc::clone(&host_fs)).unwrap();

  let (cfg_fs_present, _m2) = ws.local_fs();
  let inc_present = Include::start(ctx_present.clone(), cfg_fs_present, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps_present).await.expect("start with std:fs");
  inc_present.settle().await.expect("settle with std:fs");

  let (inside_res, outside_res) = outcomes.lock().unwrap().clone().expect("probe must have executed");
  assert_eq!(inside_res.expect("read inside optional std:fs root must succeed"), "inside-sandbox");
  assert!(outside_res.is_err(), "read outside optional std:fs root must be denied, got: {outside_res:?}");

  inc_present.dispose().await.expect("dispose present");
  ctx_present.fiber().dispose().await.unwrap();

  // 3. Malformed optional std:fs confinement specs must fail closed during configuration parsing.
  let ran = Arc::new(AtomicUsize::new(0));
  for (case, bad_yml) in [
    ("bad-opt-fs-perm", "- id: c1\n  name: probe\n  inject:\n    std:fs:\n      required: false\n      permissions: bogus_perm\n"),
    ("bad-opt-fs-empty-root", "- id: c1\n  name: probe\n  inject:\n    std:fs:\n      required: false\n      root: \"\"\n"),
    ("bad-opt-fs-root-type", "- id: c1\n  name: probe\n  inject:\n    std:fs:\n      required: false\n      root: 123\n"),
  ] {
    ran.store(0, Ordering::SeqCst);
    let ran_c = Arc::clone(&ran);
    let comps = ComponentMap::new();
    comps.register(
      "probe",
      Component::new(move |_| {
        ran_c.fetch_add(1, Ordering::SeqCst);
        Ok(EffectOutput::None)
      }),
    );
    let yml_name = format!("{case}.yml");
    ws.write_file(&yml_name, bad_yml);
    let (cfg_fs, _m) = ws.local_fs();
    let ctx = Context::new();
    let failed = match Include::start(ctx.clone(), cfg_fs, IncludeConfig { path: yml_name, ..Default::default() }, comps).await {
      Ok(inc) => {
        let res = inc.settle().await;
        let _ = inc.dispose().await;
        res.is_err()
      }
      Err(_) => true,
    };
    assert!(failed, "{case}: malformed optional std:fs confinement must fail closed");
    assert_eq!(ran.load(Ordering::SeqCst), 0, "{case}: component must not run when optional std:fs confinement is invalid");
    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test]
async fn bare_optional_inject_objects_remain_valid_via_optional_name() {
  let ws = TestProject::new("bare-opt-inject");
  let fpath = ws.path().join("hello.txt");
  std::fs::write(&fpath, "hello-bare").unwrap();
  let furl = Url::from_file_path(&fpath).unwrap();

  ws.write_file(
    "cordis.yml", r#"
  - id: c1
    name: bare-probe
    inject:
      std:fs:
        required: false
      std:template:
        required: false
      custom:svc:
        required: false
  "#,
  );

  // 1. Starts cleanly when all optional services are absent.
  let seen_absent: Arc<Mutex<Option<(bool, bool)>>> = Arc::new(Mutex::new(None));
  let sa_c = Arc::clone(&seen_absent);
  let comps1 = ComponentMap::new();
  comps1.register(
    "bare-probe",
    Component::new(move |c| {
      *sa_c.lock().unwrap() = Some((c.get_service::<Fs>().is_some(), c.get_named::<u32>("custom:svc").is_some()));
      Ok(EffectOutput::None)
    }),
  );
  let ctx1 = Context::new();
  let (cfg_fs1, _m1) = ws.local_fs();
  let inc1 = Include::start(ctx1.clone(), cfg_fs1, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps1).await.expect("start bare optional absent");
  inc1.settle().await.expect("settle bare optional absent");
  assert_eq!(*seen_absent.lock().unwrap(), Some((false, false)));
  inc1.dispose().await.expect("dispose absent");
  ctx1.fiber().dispose().await.unwrap();

  // 2. When services are present, bare `{ required: false }` resolves them without inventing empty confinement metadata.
  let seen_present: Arc<Mutex<Option<(String, u32)>>> = Arc::new(Mutex::new(None));
  let sp_c = Arc::clone(&seen_present);
  let furl_c = furl.to_string();
  let comps2 = ComponentMap::new();
  comps2.register(
    "bare-probe",
    Component::with_config_async::<ConfigValue, _>(move |c, _| {
      let sp_c = Arc::clone(&sp_c);
      let furl_c = furl_c.clone();
      Box::pin(async move {
        let scoped_fs = c.get_service::<Fs>().expect("std:fs present");
        assert!(scoped_fs.resolve_intercept().is_unrestricted(), "bare optional std:fs must not invent confinement metadata");
        let fs_svc = Fs::from_scoped(&scoped_fs).expect("apply unrestricted FsIntercept");
        let text = fs_svc.read_text(PathInput::from(furl_c.as_str())).await.expect("unconfined bare optional std:fs must read");
        let custom = *c.get_named::<u32>("custom:svc").expect("custom:svc present");
        *sp_c.lock().unwrap() = Some((text, custom));
        Ok(EffectOutput::None)
      })
    }),
  );
  let ctx2 = Context::new();
  let host_fs = Arc::new(Fs::new());
  let _hm = host_fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let _pfs = ctx2.provide(Arc::clone(&host_fs)).unwrap();
  let _pc = ctx2.provide_named("custom:svc", Arc::new(99u32)).unwrap();

  let (cfg_fs2, _m2) = ws.local_fs();
  let inc2 = Include::start(ctx2.clone(), cfg_fs2, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps2).await.expect("start bare optional present");
  inc2.settle().await.expect("settle bare optional present");
  assert_eq!(*seen_present.lock().unwrap(), Some(("hello-bare".into(), 99)));
  inc2.dispose().await.expect("dispose present");
  ctx2.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn parse_yaml_rejects_alias_bomb_before_cloning() {
  // Exponential billion-laughs style YAML alias chain: 20 levels of 4x fanout = 4^20 > 1e12 nodes.
  // Checking node budget before cloning anchor subtrees must reject this immediately in O(1) memory/time.
  let mut yaml = String::from("a0: &a0 [1, 2, 3, 4]\n");
  for i in 1..=20 {
    yaml.push_str(&format!("a{i}: &a{i} [*a{prev}, *a{prev}, *a{prev}, *a{prev}]\n", prev = i - 1));
  }
  let ws = TestProject::new("yaml-alias-bomb").with_config(&yaml);
  let (fs, _m) = ws.local_fs();
  let start = std::time::Instant::now();
  let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("YAML alias bomb must be rejected");
  assert!(start.elapsed() < std::time::Duration::from_secs(2), "YAML alias bomb must fail fast without cloning, took {:?}", start.elapsed());
  assert!(err.to_string().contains("YAML node limit exceeded"), "unexpected error: {err}");
}

#[tokio::test]
async fn group_reconciles_create_update_remove_and_preserves_order() {
  let ctx = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_comp = Arc::clone(&seen);

  let comp = Component::with_config::<ConfigValue, _>(move |_ctx, cfg| {
    let label = cfg.get("label").and_then(ConfigValue::as_str).unwrap_or("none").to_owned();
    seen_comp.lock().unwrap().push(label);
    Ok(EffectOutput::None)
  });

  let map = ComponentMap::new();
  map.register("worker", comp);
  let group = Group::new(ctx.clone(), build_spec_spawner(map));

  let decl = |id: &str, label: &str| cfg_val!({ "id": ConfigValue::String(id.into()), "name": "worker", "config": { "label": ConfigValue::String(label.into()) } });

  group.reconcile(vec![decl("b", "first"), decl("a", "second")]).expect("reconcile initial");
  group.settle().await.expect("settle initial");

  let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
  assert_eq!(ids, vec!["b", "a"]);
  assert!(group.child("a").is_some());
  assert!(group.child("b").is_some());

  // Remove "b" and update "a"
  group.reconcile(vec![decl("a", "updated")]).expect("reconcile update");
  group.settle().await.expect("settle update");
  let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
  assert_eq!(ids, vec!["a"]);
  assert!(group.child("b").is_none());

  let err = group.reconcile(vec![cfg_val!(1), cfg_val!({ "name": "a" }), cfg_val!({ "id": "dup" }), cfg_val!({ "id": "dup" })]).expect_err("invalid group config must fail reconcile");
  let msg = err.to_string();
  assert!(msg.contains("object"), "got: {msg}");
  assert!(msg.contains("id is required"), "got: {msg}");
  assert!(msg.contains("duplicate id dup"), "got: {msg}");

  group.dispose().await;
  assert!(group.children().is_empty());
}

#[tokio::test]
async fn nested_group_component_runs_children() {
  let ctx = Context::new();
  let started = Arc::new(Mutex::new(0usize));
  let started_c = Arc::clone(&started);

  let map = ComponentMap::new();
  map.register(
    "leaf",
    Component::new(move |_| {
      *started_c.lock().unwrap() += 1;
      Ok(EffectOutput::None)
    }),
  );

  let group_comp = Group::component(build_spec_spawner(map));
  let items = vec![cfg_val!({ "id": "nested", "name": GROUP_NAME, "config": [{ "id": "leaf1", "name": "leaf" }] })];

  let fiber = ctx.use_component_with(group_comp, Arc::new(items), FiberOptions::default()).expect("mount group");
  fiber.await_active().await.expect("group active");
  ctx.flush().await;
  assert_eq!(*started.lock().unwrap(), 1);
  fiber.dispose().await.expect("dispose");
}

#[tokio::test]
async fn group_apply_actions_preserves_order_and_handles_recreate() {
  let ctx = Context::new();
  let map = ComponentMap::new();
  map.register("worker", Component::new(|_| Ok(EffectOutput::None)));
  let group = Group::new(ctx.clone(), build_spec_spawner(map));

  let decl = |id: &str, v: i64| cfg_val!({ "id": ConfigValue::String(id.into()), "name": "worker", "config": { "v": ConfigValue::Int(v) } });

  group
    .apply_actions(
      &[GroupAction::Create { id: "c".into(), config: decl("c", 1) }, GroupAction::Create { id: "a".into(), config: decl("a", 2) }, GroupAction::Create { id: "b".into(), config: decl("b", 3) }],
      None,
    )
    .expect("initial creates");
  group.settle().await.expect("settle initial");
  let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
  assert_eq!(ids, vec!["c", "a", "b"]);

  // Remove middle item "a", update "b", and re-create "c" in one batch.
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
    .expect("mixed batch");
  group.settle().await.expect("settle mixed");
  let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
  assert_eq!(ids, vec!["b", "c"]);
  assert!(group.child("a").is_none());
  assert!(group.child("b").is_some());
  assert!(group.child("c").is_some());

  group.dispose().await;
}

#[tokio::test]
async fn group_spawner_reentrant_child_lookup_succeeds_without_deadlock() {
  let ctx = Context::new();
  let saw_group_meta = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let saw_flag = Arc::clone(&saw_group_meta);

  let spawner: cordis_cli::SpecSpawner = Arc::new(move |child_ctx, _cfg| {
    let group = child_ctx.meta::<Group>("cordis.group").expect("cordis.group metadata must be present");
    let _ = group.child("existing");
    let _ = group.children();
    saw_flag.store(true, std::sync::atomic::Ordering::SeqCst);
    child_ctx.use_component_with(Component::new(|_| Ok(EffectOutput::None)), Arc::new(()), FiberOptions::default()).map_err(|e| CoreError::custom(e.to_string()))
  });

  let group = Group::new(ctx.clone(), spawner);
  let decl = |id: &str| cfg_val!({ "id": ConfigValue::String(id.into()), "name": "noop" });

  group.reconcile(vec![decl("existing"), decl("second")]).expect("re-entrant spawner must not deadlock");
  group.settle().await.expect("settle");
  assert!(saw_group_meta.load(std::sync::atomic::Ordering::SeqCst));
  assert_eq!(group.children().len(), 2);
  group.dispose().await;
}

#[tokio::test]
async fn group_mid_batch_spawner_failure_disposes_spawned_and_preserves_state() {
  let ctx = Context::new();
  let setup_count = Arc::new(AtomicUsize::new(0));
  let disposed_count = Arc::new(AtomicUsize::new(0));
  let spawned_new_ok: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let setup_clone = Arc::clone(&setup_count);
  let disposed_clone = Arc::clone(&disposed_count);
  let spawned_clone = Arc::clone(&spawned_new_ok);

  let spawner: cordis_cli::SpecSpawner = Arc::new(move |child_ctx, cfg| {
    let id = cfg.get("id").and_then(ConfigValue::as_str).unwrap_or("").to_owned();
    if id == "fail-me" {
      return Err(CoreError::custom("intentional mid-batch spawner failure"));
    }
    let track = id == "new-ok";
    let setup_c = Arc::clone(&setup_clone);
    let disp_c = Arc::clone(&disposed_clone);
    let comp = Component::new(move |_| {
      if track {
        setup_c.fetch_add(1, Ordering::SeqCst);
      }
      let c = Arc::clone(&disp_c);
      Ok(EffectOutput::sync(move || {
        if track {
          c.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
      }))
    });
    let fiber = child_ctx.use_component_with(comp, Arc::new(()), FiberOptions::default())?;
    if track {
      *spawned_clone.lock().unwrap() = Some(fiber.clone());
    }
    Ok(fiber)
  });

  let group = Group::new(ctx.clone(), spawner);
  let decl = |id: &str| cfg_val!({ "id": ConfigValue::String(id.into()), "name": "worker" });

  group.reconcile(vec![decl("keep")]).expect("initial reconcile");
  group.settle().await.expect("settle initial");
  assert_eq!(group.children().len(), 1);
  let keep_fiber_id = group.child("keep").expect("keep fiber").id();

  let err = group.reconcile(vec![decl("keep"), decl("new-ok"), decl("fail-me")]).expect_err("mid-batch spawner error must fail reconcile");
  assert!(err.to_string().contains("intentional mid-batch"));

  ctx.flush().await;

  // Prior state must remain intact and the pre-spawned `new-ok` fiber must be disposed.
  let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
  assert_eq!(ids, vec!["keep"]);
  assert_eq!(group.child("keep").expect("keep still active").id(), keep_fiber_id);
  assert!(group.child("new-ok").is_none());
  let new_ok_fiber = spawned_new_ok.lock().unwrap().clone().expect("new-ok fiber handle captured");
  assert_eq!(new_ok_fiber.snapshot(), FiberSnapshot::Disposed, "already-spawned fiber must be disposed on mid-batch failure");
  assert_eq!(disposed_count.load(Ordering::SeqCst), setup_count.load(Ordering::SeqCst), "every setup that ran must have executed its disposer");

  group.dispose().await;
}

crate::common::mt_test!(group_concurrent_dispose_during_unlocked_spawn_disposes_late_fibers, async {
  let ctx = Context::new();
  let entered = Arc::new(Barrier::new(2));
  let release = Arc::new(Barrier::new(2));
  let setup_count = Arc::new(AtomicUsize::new(0));
  let disposed_count = Arc::new(AtomicUsize::new(0));
  let late_fiber: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));

  let entered_c = Arc::clone(&entered);
  let release_c = Arc::clone(&release);
  let setup_c = Arc::clone(&setup_count);
  let disposed_c = Arc::clone(&disposed_count);
  let late_fiber_c = Arc::clone(&late_fiber);

  let spawner: cordis_cli::SpecSpawner = Arc::new(move |child_ctx, _cfg| {
    entered_c.wait();
    release_c.wait();
    let s = Arc::clone(&setup_c);
    let c = Arc::clone(&disposed_c);
    let comp = Component::new(move |_| {
      s.fetch_add(1, Ordering::SeqCst);
      let c = Arc::clone(&c);
      Ok(EffectOutput::sync(move || {
        c.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }))
    });
    let fiber = child_ctx.use_component_with(comp, Arc::new(()), FiberOptions::default())?;
    *late_fiber_c.lock().unwrap() = Some(fiber.clone());
    Ok(fiber)
  });

  let group = Group::new(ctx.clone(), spawner);
  let group_spawn = group.clone();
  let decl = cfg_val!({ "id": "late", "name": "worker" });

  let handle = tokio::task::spawn_blocking(move || group_spawn.reconcile(vec![decl]));

  // Wait until spawner has entered (outside the GroupState mutex).
  tokio::task::spawn_blocking(move || entered.wait()).await.expect("entered barrier");

  // While spawner is blocked outside the mutex, Group::child must not stall and Group::dispose must complete.
  assert!(group.child("late").is_none());
  group.dispose().await;

  // Release the spawner so it finishes and attempts to commit into the disposed Group.
  tokio::task::spawn_blocking(move || release.wait()).await.expect("release barrier");

  handle.await.expect("spawn_blocking join").expect("reconcile on disposed group returns Ok");
  ctx.flush().await;

  assert!(group.children().is_empty(), "disposed group must remain empty after late spawn commit");
  let fiber = late_fiber.lock().unwrap().clone().expect("late fiber handle captured");
  assert_eq!(fiber.snapshot(), FiberSnapshot::Disposed, "late-arriving spawned fiber must be disposed instead of leaked");
  assert_eq!(disposed_count.load(Ordering::SeqCst), setup_count.load(Ordering::SeqCst), "every setup that ran must have executed its disposer");
});

crate::common::mt_test!(spawn_decl_fiber_disposal_during_prev_teardown_skips_restart, async {
  let ctx = Context::new();
  let setup_count = Arc::new(AtomicUsize::new(0));
  let disposed_count = Arc::new(AtomicUsize::new(0));
  let teardown_entered = Arc::new(Notify::new());
  let teardown_release = Arc::new(Notify::new());

  let setup_c = Arc::clone(&setup_count);
  let disposed_c = Arc::clone(&disposed_count);
  let entered_c = Arc::clone(&teardown_entered);
  let release_c = Arc::clone(&teardown_release);

  let comp = Component::with_config::<ConfigValue, _>(move |_ctx, _cfg| {
    let idx = setup_c.fetch_add(1, Ordering::SeqCst);
    let disp = Arc::clone(&disposed_c);
    let entered = Arc::clone(&entered_c);
    let release = Arc::clone(&release_c);
    Ok(EffectOutput::async_disposer(move || {
      Box::pin(async move {
        if idx == 0 {
          entered.notify_one();
          release.notified().await;
        }
        disp.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })
    }))
  });

  let map = ComponentMap::new();
  map.register("gated", comp);
  let spawner = build_spec_spawner(map);

  let decl = |v: i64| cfg_val!({ "id": "w1", "name": "gated", "config": { "v": ConfigValue::Int(v) } });

  let controller = spawner(&ctx, decl(1)).expect("spawn decl controller");
  controller.await_active().await.expect("initial active");
  assert_eq!(setup_count.load(Ordering::SeqCst), 1);

  let ctrl_for_update = controller.clone();
  let update_task = tokio::spawn(async move { ctrl_for_update.update(Arc::new(decl(2))).await });

  // Wait until on_update is paused inside prev.dispose().await.
  teardown_entered.notified().await;

  // Start disposing the controller concurrently while prev.dispose().await is blocked.
  let dispose_sig = controller.signal();
  let ctrl_for_dispose = controller.clone();
  let dispose_task = tokio::spawn(async move { ctrl_for_dispose.dispose().await });
  dispose_sig.aborted().await;

  // Release the old child's teardown so on_update and controller.dispose() both complete.
  teardown_release.notify_one();
  dispose_task.await.expect("dispose task join").expect("controller dispose");
  let _ = update_task.await.expect("update task join");
  ctx.flush().await;

  assert_eq!(setup_count.load(Ordering::SeqCst), 1, "on_update must not start a replacement child after controller disposal");
  assert_eq!(disposed_count.load(Ordering::SeqCst), 1, "original child disposer must have run once");
});

crate::common::mt_test!(spawn_decl_fiber_disposal_during_start_inner_disposes_late_child, async {
  let ctx = Context::new();
  let setup_count = Arc::new(AtomicUsize::new(0));
  let disposed_count = Arc::new(AtomicUsize::new(0));
  let late_child: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let start_entered = Arc::new(Notify::new());
  let start_release = Arc::new(Notify::new());

  let setup_c = Arc::clone(&setup_count);
  let disposed_c = Arc::clone(&disposed_count);
  let late_c = Arc::clone(&late_child);
  let entered_c = Arc::clone(&start_entered);
  let release_c = Arc::clone(&start_release);

  let comp = Component::with_config_async::<ConfigValue, _>(move |child_ctx, cfg| {
    let v = match cfg.get("v") {
      Some(ConfigValue::Int(v)) => *v,
      _ => 0,
    };
    let setup = Arc::clone(&setup_c);
    let disp = Arc::clone(&disposed_c);
    let late = Arc::clone(&late_c);
    let entered = Arc::clone(&entered_c);
    let release = Arc::clone(&release_c);
    Box::pin(async move {
      if v == 2 {
        *late.lock().unwrap() = Some(child_ctx.fiber().clone());
        entered.notify_one();
        release.notified().await;
      }
      setup.fetch_add(1, Ordering::SeqCst);
      Ok(EffectOutput::sync(move || {
        disp.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }))
    })
  });

  let map = ComponentMap::new();
  map.register("gated-start", comp);
  let spawner = build_spec_spawner(map);

  let decl = |v: i64| cfg_val!({ "id": "w2", "name": "gated-start", "config": { "v": ConfigValue::Int(v) } });

  let controller = spawner(&ctx, decl(1)).expect("spawn decl controller");
  controller.await_active().await.expect("initial active");
  assert_eq!(setup_count.load(Ordering::SeqCst), 1);

  let ctrl_for_update = controller.clone();
  let update_task = tokio::spawn(async move { ctrl_for_update.update(Arc::new(decl(2))).await });

  // Wait until prev.dispose().await has finished and on_update is paused inside start_inner().await.
  start_entered.notified().await;

  // Start disposing the controller concurrently while start_inner().await is pending.
  let dispose_sig = controller.signal();
  let ctrl_for_dispose = controller.clone();
  let dispose_task = tokio::spawn(async move { ctrl_for_dispose.dispose().await });
  dispose_sig.aborted().await;

  // Release v2 startup so start_inner returns Some(late_child) and gets disposed immediately.
  start_release.notify_one();
  dispose_task.await.expect("dispose task join").expect("controller dispose");
  let _ = update_task.await.expect("update task join");
  ctx.flush().await;

  let late_fiber = late_child.lock().unwrap().clone().expect("late child fiber captured");
  assert_eq!(late_fiber.snapshot(), FiberSnapshot::Disposed, "late-started child fiber must be disposed instead of leaked");
  assert_eq!(setup_count.load(Ordering::SeqCst), 2, "both initial and late child ran setup");
  assert_eq!(disposed_count.load(Ordering::SeqCst), 2, "both initial and late child must be disposed (zero leaks)");
});

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
fn run_json(opts: &ConfigOptions, penv: &BTreeMap<String, String>) -> serde_json::Value {
  let ConfigOutput::Text(s) = run_config(opts, Some(penv)).expect("text output") else { panic!("expected text") };
  serde_json::from_str(&s).expect("valid json")
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[test]
fn config_overlays_origins_errors_doctor_and_yaml_round_trip() {
  let penv = BTreeMap::new();

  // 1. Mode overlays + env interpolation + redaction/reveal
  let dir = crate::common::TestProject::new("overlays-env").with_config("host: 127.0.0.1\nport: 3000\napi_token: ${API_TOKEN}\nmode_label: ${APP_LABEL}\n");
  let cfg = dir.cfg_path().to_path_buf();
  dir.write_file("cordis.production.yml", "host: 0.0.0.0\nport: 8080\n");
  dir.write_file("cordis.production.local.yml", "port: 9090\n");
  dir.write_file(".env", "API_TOKEN=super-secret-value\nAPP_LABEL=from-base-env\n");
  dir.write_file(".env.production", "APP_LABEL=from-prod-env\n");

  let mut opts = base_config_opts(&cfg);
  opts.env.mode = Some("production".into());
  let parsed = run_json(&opts, &penv);
  assert_eq!(
    (&parsed["host"], &parsed["port"], &parsed["mode_label"], &parsed["api_token"]),
    (&serde_json::json!("0.0.0.0"), &serde_json::json!(9090), &serde_json::json!("from-prod-env"), &serde_json::json!(REDACTED_VALUE))
  );
  opts.reveal = true;
  assert_eq!(run_json(&opts, &penv)["api_token"], "super-secret-value");

  // 2. Error cases for config & doctor (invalid base YAML, invalid overlay YAML, missing required env)
  for (name, base, overlay, mode, needle) in [
    ("bad-base", "host: [unterminated\n", None, None, "cordis.yml"),
    ("bad-overlay", "host: 127.0.0.1\n", Some(("cordis.production.yml", "port: [broken\n")), Some("production"), "cordis.production.yml"),
    ("missing-env", "secret: ${MISSING_REQUIRED_VAR:?must be provided}\n", None, None, "must be provided"),
  ] {
    let d = TestProject::new(name);
    let c = d.path().join("cordis.yml");
    std::fs::write(&c, base).unwrap();
    if let Some((ov_name, ov_body)) = overlay {
      std::fs::write(d.path().join(ov_name), ov_body).unwrap();
    }
    let mut o = base_config_opts(&c);
    o.env.mode = mode.map(str::to_owned);
    let err = run_config(&o, Some(&penv)).unwrap_err();
    assert!(err.contains(needle), "{name}: {err}");
    let rep = run_doctor(
      &cordis_cli::DoctorOptions {
        path: c.to_string_lossy().into_owned(),
        target: None,
        extra_plugins: [].to_vec(),
        trust_keys: [].to_vec(),
        allow_unsigned_wasm: true,
        env: o.env.clone(),
        config_overrides: Vec::new(),
        json: false,
        fix: false,
        dry_run: false,
      },
      Some(&penv),
      Some(d.path()),
    );
    assert!(rep.has_failures() && rep.checks.iter().any(|ch| ch.name == "config" && ch.status == CheckStatus::Fail));
  }
  let dok = TestProject::new("doc-ok").with_config("host: ${APP_HOST:-127.0.0.1}\n");
  let cok = dok.cfg_path().to_path_buf();
  assert!(
    run_doctor(
      &cordis_cli::DoctorOptions {
        path: cok.to_string_lossy().into_owned(),
        target: None,
        extra_plugins: [].to_vec(),
        trust_keys: [].to_vec(),
        allow_unsigned_wasm: true,
        env: EnvLoadOptions::default().clone(),
        config_overrides: Vec::new(),
        json: false,
        fix: false,
        dry_run: false,
      },
      Some(&penv),
      Some(dok.path())
    )
    .checks
    .iter()
    .any(|c| c.name == "config" && c.status == CheckStatus::Pass)
  );

  // 3. Origins tracking (base, overlay, .env:2) + redaction/reveal
  let odir = TestProject::new("origins").with_config("base_only: hello\noverridden: base-val\ndb_password: ${DB_PASS}\n");
  let ocfg = odir.cfg_path().to_path_buf();
  std::fs::write(odir.path().join("cordis.production.yml"), "overridden: prod-val\n").unwrap();
  std::fs::write(odir.path().join(".env"), "# comment\nDB_PASS=top-secret\n").unwrap();
  let mut oopts = base_config_opts(&ocfg);
  oopts.env.mode = Some("production".into());
  oopts.origins = true;
  let orig = run_json(&oopts, &penv);
  assert_eq!((&orig["base_only"]["value"], &orig["base_only"]["origin"], &orig["overridden"]["value"]), (&serde_json::json!("hello"), &serde_json::json!("base"), &serde_json::json!("prod-val")));
  assert!(orig["overridden"]["origin"].as_str().unwrap().ends_with("cordis.production.yml"));
  assert_eq!(orig["db_password"]["value"], REDACTED_VALUE);
  assert!(orig["db_password"]["origin"].as_str().unwrap().contains(".env:2"));
  oopts.reveal = true;
  assert_eq!(run_json(&oopts, &penv)["db_password"]["value"], "top-secret");

  // 4. dump_yaml emits real YAML 1.2 and round-trips identically + Mermaid isolated/connected nodes
  let val = ConfigValue::Array(vec![ConfigValue::object(vec![
    ("id".into(), cfg_val!("server")),
    ("name".into(), cfg_val!("@cordisjs/server")),
    (
      "config".into(),
      ConfigValue::object(vec![
        ("port".into(), cfg_val!(3000)),
        ("ratio".into(), cfg_val!(1.0)),
        ("enabled".into(), cfg_val!(true)),
        ("empty_list".into(), ConfigValue::Array(Vec::new())),
        ("empty_map".into(), ConfigValue::object(Vec::new())),
        ("secret".into(), cfg_val!("[REDACTED]")),
        ("literal_bool".into(), cfg_val!("true")),
        ("tags".into(), cfg_val!(["alpha", "beta: gamma"])),
      ]),
    ),
  ])]);
  let yaml = dump_yaml(&val);
  assert!(!yaml.trim_start().starts_with('[') && !yaml.trim_start().starts_with('{') && yaml.contains("- id: server"));
  let parsed_yaml = parse_yaml(&yaml);
  assert!(parsed_yaml.errors.is_empty() && parsed_yaml.value == val);

  let snap = DependencyGraphSnapshot {
    nodes: vec!["root".into(), "alpha".into(), "isolated_node".into(), "@cordisjs/server".into()],
    edges: vec![("root".into(), "alpha".into()), ("root".into(), "@cordisjs/server".into())],
  };
  let ConfigOutput::Text(mmd) = format_dependency_graph(&snap, GraphFormat::Mermaid).unwrap() else { panic!("expected text") };
  assert!(mmd.starts_with("graph TD\n") && mmd.contains("  isolated_node\n") && !mmd.contains("  alpha\n") && mmd.contains("  root --> alpha\n") && mmd.contains("  root --> \"@cordisjs/server\"\n"));
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[test]
fn config_diff_modes_shifted_arrays_key_origins_nested_groups_and_fallbacks() {
  let penv = BTreeMap::new();

  // 1. Flat mode diff across JSON (redacted & revealed), YAML, Postcard
  let d1 = TestProject::new("diff")
    .with_config("port: 3000\napi_secret: ${API_SECRET}\n")
    .with_file("cordis.development.yml", "dev_only: true\nport: 3001\n")
    .with_file("cordis.production.yml", "prod_only: true\nport: 8080\n")
    .with_file(".env.development", "API_SECRET=dev-sec\n")
    .with_file(".env.production", "API_SECRET=prod-sec\n");
  let mut o1 = d1.config_opts();
  o1.env.mode = Some("development".into());
  o1.diff = Some("production".into());
  let j1 = run_json(&o1, &penv);
  assert_eq!(
    (&j1["from_mode"], &j1["to_mode"], &j1["added"]["prod_only"], &j1["removed"]["dev_only"]),
    (&serde_json::json!("development"), &serde_json::json!("production"), &serde_json::json!(true), &serde_json::json!(true))
  );
  assert_eq!((&j1["changed"]["port"]["from"], &j1["changed"]["port"]["to"]), (&serde_json::json!(3001), &serde_json::json!(8080)));
  assert!(j1["changed"].get("api_secret").is_none());
  o1.reveal = true;
  let r1 = run_json(&o1, &penv);
  assert_eq!((&r1["changed"]["api_secret"]["from"], &r1["changed"]["api_secret"]["to"]), (&serde_json::json!("dev-sec"), &serde_json::json!("prod-sec")));
  o1.format = ConfigFormat::Yaml;
  let ConfigOutput::Text(y1) = run_config(&o1, Some(&penv)).unwrap() else { panic!("yaml") };
  let py1 = parse_yaml(&y1);
  assert!(py1.errors.is_empty() && py1.value.get("from_mode").and_then(ConfigValue::as_str) == Some("development") && py1.value.get("to_mode").and_then(ConfigValue::as_str) == Some("production"));
  o1.format = ConfigFormat::Postcard;
  let ConfigOutput::Binary(b1) = run_config(&o1, Some(&penv)).unwrap() else { panic!("postcard") };
  let ConfigValue::Object(e1) = postcard::from_bytes::<ConfigValue>(&b1).unwrap() else { panic!("obj") };
  assert!(e1.iter().any(|(k, v)| k == "from_mode" && v.as_str() == Some("development")) && e1.iter().any(|(k, v)| k == "to_mode" && v.as_str() == Some("production")));

  // 2. Shifted root plugin arrays use semantic spec-id paths across JSON/YAML/Postcard/reveal
  let d2 = TestProject::new("diff-shifted-root")
    .with_empty_config()
    .with_file("cordis.staging.yml", "- id: debug\n  name: ./debug.wasm\n  config:\n    verbose: true\n- id: server\n  name: \"@cordisjs/server\"\n  config:\n    host: 0.0.0.0\n    port: 3000\n    api_secret: ${API_SECRET}\n- id: cache\n  name: ./cache.wasm\n  config:\n    ttl: 60\n")
    .with_file("cordis.production.yml", "- id: cache\n  name: ./cache.wasm\n  config:\n    ttl: 60\n- id: server\n  name: \"@cordisjs/server\"\n  config:\n    host: 0.0.0.0\n    port: 8080\n    api_secret: ${API_SECRET}\n")
    .with_file(".env.staging", "API_SECRET=stage-sec\n")
    .with_file(".env.production", "API_SECRET=prod-sec\n");
  let mut o2 = d2.config_opts();
  o2.env.mode = Some("staging".into());
  o2.diff = Some("production".into());
  let j2 = run_json(&o2, &penv);
  let rem2 = j2["removed"].as_object().unwrap();
  assert!(j2["added"].as_object().unwrap().is_empty() && rem2.contains_key("debug.id") && rem2.contains_key("debug.name") && rem2.contains_key("debug.config.verbose"));
  assert!(!rem2.keys().any(|k| k.starts_with("cache.") || k.starts_with("server.")));
  assert_eq!(j2["changed"].as_object().unwrap().len(), 1);
  assert_eq!((&j2["changed"]["server.config.port"]["from"], &j2["changed"]["server.config.port"]["to"]), (&serde_json::json!(3000), &serde_json::json!(8080)));
  o2.format = ConfigFormat::Yaml;
  let ConfigOutput::Text(y2) = run_config(&o2, Some(&penv)).unwrap() else { panic!("yaml") };
  assert!(y2.contains("server.config.port") && !y2.contains("stage-sec") && !y2.contains("prod-sec"));
  o2.format = ConfigFormat::Postcard;
  let ConfigOutput::Binary(b2) = run_config(&o2, Some(&penv)).unwrap() else { panic!("postcard") };
  let ConfigValue::Object(rf2) = postcard::from_bytes::<ConfigValue>(&b2).unwrap() else { panic!("obj") };
  let ConfigValue::Object(ref ce2) = rf2.iter().find(|(k, _)| k == "changed").unwrap().1 else { panic!("changed obj") };
  assert!(ce2.len() == 1 && ce2[0].0 == "server.config.port");
  o2.format = ConfigFormat::Json;
  o2.reveal = true;
  let r2 = run_json(&o2, &penv);
  assert_eq!((&r2["changed"]["server.config.api_secret"]["from"], &r2["changed"]["server.config.api_secret"]["to"]), (&serde_json::json!("stage-sec"), &serde_json::json!("prod-sec")));

  // 3. --key + --origins on shifted plugins (full key, shorthand, added-only)
  let d3 = TestProject::new("diff-key-origins")
    .with_empty_config()
    .with_file("cordis.staging.yml", "- id: server\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: ${APP_PORT}\n")
    .with_file("cordis.production.yml", "- id: debug\n  name: ./debug.wasm\n- id: server\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: ${APP_PORT}\n")
    .with_file(".env.staging", "APP_PORT=3001\n")
    .with_file(".env.production", "# prod port\nAPP_PORT=8080\n");
  let mut o3 = d3.config_opts();
  o3.env.mode = Some("staging".into());
  o3.diff = Some("production".into());
  o3.key = Some("server".into());
  o3.origins = true;
  let j3 = run_json(&o3, &penv);
  let port3 = &j3["changed"]["server.config.port"];
  assert!(j3["added"].as_object().unwrap().is_empty() && j3["removed"].as_object().unwrap().is_empty() && j3["changed"].as_object().unwrap().len() == 1);
  assert_eq!((&port3["from"], &port3["to"]), (&serde_json::json!("3001"), &serde_json::json!("8080")));
  assert!(port3["from_origin"].as_str().unwrap().ends_with("cordis.staging.yml") && port3["to_origin"].as_str().unwrap().ends_with("cordis.production.yml"));
  assert!(port3["from_env_origin"].as_str().unwrap().contains(".env.staging:1") && port3["to_env_origin"].as_str().unwrap().contains(".env.production:2"));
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

  // 4. Nested group members shifted by spec id
  let d4 = TestProject::new("diff-nested-group")
    .with_empty_config()
    .with_file("cordis.staging.yml", "- id: web\n  name: \"@cordisjs/group\"\n  config:\n    - id: api\n      name: ./api.wasm\n      config:\n        port: 3000\n    - id: metrics\n      name: ./metrics.wasm\n      config:\n        enabled: true\n")
    .with_file("cordis.production.yml", "- id: web\n  name: \"@cordisjs/group\"\n  config:\n    - id: auth\n      name: ./auth.wasm\n      config:\n        strict: true\n    - id: metrics\n      name: ./metrics.wasm\n      config:\n        enabled: true\n    - id: api\n      name: ./api.wasm\n      config:\n        port: 9000\n");
  let mut o4 = d4.config_opts();
  o4.env.mode = Some("staging".into());
  o4.diff = Some("production".into());
  let j4 = run_json(&o4, &penv);
  let add4 = j4["added"].as_object().unwrap();
  assert!(add4.contains_key("web.config.auth.id") && add4.contains_key("web.config.auth.config.strict") && !add4.keys().any(|k| k.contains("metrics")));
  assert!(j4["removed"].as_object().unwrap().is_empty() && j4["changed"].as_object().unwrap().len() == 1);
  assert_eq!((&j4["changed"]["web.config.api.config.port"]["from"], &j4["changed"]["web.config.api.config.port"]["to"]), (&serde_json::json!(3000), &serde_json::json!(9000)));

  // 5. Anonymous, duplicate, and numeric ID fallback without collisions
  let d5 = TestProject::new("diff-fallback")
    .with_config("plugins: []\n")
    .with_file("cordis.staging.yml", "plugins:\n  - id: dup\n    name: ./first.wasm\n    config:\n      v: 1\n  - id: dup\n    name: ./second.wasm\n    config:\n      v: 2\n  - id: \"3\"\n    name: ./numeric-id.wasm\n    config:\n      v: 10\n  - name: ./anon.wasm\n    config:\n      v: 20\ntags:\n  - alpha\n  - beta\n")
    .with_file("cordis.production.yml", "plugins:\n  - id: dup\n    name: ./first.wasm\n    config:\n      v: 1\n  - id: dup\n    name: ./second.wasm\n    config:\n      v: 22\n  - id: \"3\"\n    name: ./numeric-id.wasm\n    config:\n      v: 10\n  - name: ./anon.wasm\n    config:\n      v: 200\ntags:\n  - alpha\n  - gamma\n");
  let mut o5 = d5.config_opts();
  o5.env.mode = Some("staging".into());
  o5.diff = Some("production".into());
  let j5 = run_json(&o5, &penv);
  let ch5 = j5["changed"].as_object().unwrap();
  assert!(j5["added"].as_object().unwrap().is_empty() && j5["removed"].as_object().unwrap().is_empty() && ch5.len() == 3);
  assert_eq!((&ch5["plugins.1.config.v"]["from"], &ch5["plugins.1.config.v"]["to"]), (&serde_json::json!(2), &serde_json::json!(22)));
  assert_eq!((&ch5["plugins.3.config.v"]["from"], &ch5["plugins.3.config.v"]["to"]), (&serde_json::json!(20), &serde_json::json!(200)));
  assert_eq!((&ch5["tags.1"]["from"], &ch5["tags.1"]["to"]), (&serde_json::json!("beta"), &serde_json::json!("gamma")));
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[test]
fn json_schema_export_cli_custom_depth_bounds_and_runtime_validate_parity() {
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
  for &(svc, title, expected_props) in cases {
    let val: serde_json::Value = serde_json::from_str(&export_config_json_schema(svc).unwrap()).unwrap();
    assert_eq!((&val["$schema"], &val["title"], &val["type"]), (&serde_json::json!("https://json-schema.org/draft/2020-12/schema"), &serde_json::json!(title), &serde_json::json!("object")));
    assert!(val["description"].as_str().is_some_and(|d| !d.is_empty()));
    let props = val["properties"].as_object().unwrap();
    for prop in expected_props {
      assert!(props.contains_key(*prop), "schema {svc:?} missing {prop}");
    }
  }
  assert!(export_config_json_schema(Some("@cordisjs/nonexistent")).is_err());

  let root: serde_json::Value = serde_json::from_str(&export_config_json_schema(None).unwrap()).unwrap();
  assert_eq!(root["properties"]["plugins"]["items"]["required"], serde_json::json!(["name"]));
  assert_eq!(root["properties"]["builds"]["items"]["required"], serde_json::json!(["output", "source"]));
  assert_eq!(root["properties"]["plugins"]["items"]["properties"]["profile"]["enum"], serde_json::json!(["minimal", "standard", "polyglot"]));
  assert!(root["properties"]["plugins"]["items"]["properties"]["inject"]["anyOf"].is_array());

  let server: serde_json::Value = serde_json::from_str(&export_config_json_schema(Some("@cordisjs/server")).unwrap()).unwrap();
  assert_eq!(
    (&server["properties"]["host"]["default"], &server["properties"]["port"]["minimum"], &server["properties"]["port"]["maximum"], &server["properties"]["workers"]["minimum"]),
    (&serde_json::json!("127.0.0.1"), &serde_json::json!(0), &serde_json::json!(65535), &serde_json::json!(1))
  );
  assert_eq!(server["properties"]["error_format"]["enum"], serde_json::json!(["json", "text", "html"]));

  let http: serde_json::Value = serde_json::from_str(&export_config_json_schema(Some("@cordisjs/http")).unwrap()).unwrap();
  assert_eq!(
    (&http["properties"]["headers"]["additionalProperties"]["type"], &http["properties"]["redirect"]["enum"], &http["properties"]["max_decompression_ratio"]["minimum"]),
    (&serde_json::json!("string"), &serde_json::json!(["follow", "error", "manual"]), &serde_json::json!(1))
  );

  let manifest: serde_json::Value = serde_json::from_str(&export_config_json_schema(Some("wasm-manifest")).unwrap()).unwrap();
  assert_eq!(manifest["additionalProperties"], false);
  assert_eq!(manifest["properties"]["limits"]["anyOf"][0]["additionalProperties"], false);
  assert_eq!(manifest["properties"]["limits"]["anyOf"][0]["properties"]["max_event_hops"]["anyOf"][0]["minimum"], 0.0);
  assert_eq!(manifest["properties"]["limits"]["anyOf"][0]["properties"]["max_event_hops"]["anyOf"][0]["maximum"], 255.0);
  assert_eq!(manifest["properties"]["wasi"]["anyOf"][0]["properties"]["stdio_mode"]["anyOf"][0]["enum"], serde_json::json!(["drop", "bounded_logger"]));
  assert_eq!(manifest["properties"]["wasi"]["anyOf"][0]["properties"]["env"]["anyOf"][0]["additionalProperties"]["type"], "string");
  assert_eq!(manifest["properties"]["signature"]["anyOf"][0]["required"], serde_json::json!(["algorithm", "signature"]));

  // Custom plugin schema + depth cutoff
  let plugin_schema = SchemaType::object()
    .field("api_key", SchemaType::String { min_len: Some(8), max_len: Some(64), one_of: None }, true)
    .with_description("API authentication token")
    .field_with_default("mode", SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["fast".into(), "safe".into()]) }, cfg_val!("safe"))
    .with_description("Execution mode")
    .field("concurrency", SchemaType::Integer { min: Some(1), max: Some(32) }, false)
    .field("tags", SchemaType::Array { items: Box::new(SchemaType::String { min_len: None, max_len: None, one_of: None }), max_items: Some(10) }, false)
    .field("labels", SchemaType::Map { values: Box::new(SchemaType::String { min_len: None, max_len: None, one_of: None }) }, false)
    .build();
  let val: serde_json::Value = serde_json::from_str(&export_schema_type_json_schema(&plugin_schema, Some("my-plugin"), Some("Custom WASM plugin config")).unwrap()).unwrap();
  assert_eq!(
    (&val["title"], &val["description"], &val["additionalProperties"], &val["required"]),
    (&serde_json::json!("my-plugin"), &serde_json::json!("Custom WASM plugin config"), &serde_json::json!(false), &serde_json::json!(["api_key"]))
  );
  assert_eq!(
    (&val["properties"]["api_key"]["minLength"], &val["properties"]["api_key"]["maxLength"], &val["properties"]["api_key"]["description"]),
    (&serde_json::json!(8), &serde_json::json!(64), &serde_json::json!("API authentication token"))
  );
  assert_eq!(
    (
      &val["properties"]["mode"]["enum"], &val["properties"]["mode"]["default"], &val["properties"]["concurrency"]["minimum"], &val["properties"]["concurrency"]["maximum"],
      &val["properties"]["tags"]["maxItems"], &val["properties"]["labels"]["additionalProperties"]["type"]
    ),
    (&serde_json::json!(["fast", "safe"]), &serde_json::json!("safe"), &serde_json::json!(1), &serde_json::json!(32), &serde_json::json!(10), &serde_json::json!("string"))
  );

  let mut deep = SchemaType::Boolean;
  for _ in 0..(MAX_SCHEMA_DEPTH + 16) {
    deep = SchemaType::Array { items: Box::new(deep), max_items: None };
  }
  let deep_raw = export_schema_type_json_schema(&deep, Some("deep-plugin"), None).unwrap();
  assert!(
    deep_raw.contains("\"$schema\": \"https://json-schema.org/draft/2020-12/schema\"")
      && deep_raw.matches("\"items\":").count() == MAX_SCHEMA_DEPTH
      && deep_raw.contains("\"items\": {}")
      && !deep_raw.contains("\"boolean\"")
  );
  let deep_doc = deep.to_json_schema(Some("deep-plugin"), None);
  let mut cur = &deep_doc;
  for _ in 0..MAX_SCHEMA_DEPTH {
    assert_eq!(cur.get("type"), Some(&cfg_val!("array")));
    cur = cur.get("items").unwrap();
  }
  assert_eq!(cur, &cfg_val!({}));

  // CLI parsing & file exports
  assert!(
    matches!(parse_args(&sv(&["schema", "--service", "wasm-manifest"]), WorkerConfig::default()), Ok(CliAction::Schema { service: Some(s), schema_path: None, out_path: None }) if s == "wasm-manifest")
  );
  assert!(
    matches!(parse_args(&sv(&["schema", "--schema", "plugin.schema.json", "--out", "out.json"]), WorkerConfig::default()), Ok(CliAction::Schema { service: None, schema_path: Some(p), out_path: Some(o) }) if p == "plugin.schema.json" && o == "out.json")
  );
  assert!(parse_args(&sv(&["schema", "--service", "server", "--schema", "plugin.schema.json"]), WorkerConfig::default()).is_err());

  let dir = TestProject::new("schema-export-cli");
  let manifest_out = dir.path().join("wasm-manifest.schema.json");
  assert!(run_schema(Some("wasm-manifest"), Some(manifest_out.to_str().unwrap())).unwrap().contains("Wrote JSON Schema"));
  let mj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&manifest_out).unwrap()).unwrap();
  assert_eq!((&mj["title"], &mj["additionalProperties"]), (&serde_json::json!("wasm-manifest"), &serde_json::json!(false)));

  let custom = SchemaType::object()
    .field("endpoint", SchemaType::String { min_len: Some(1), max_len: None, one_of: None }, true)
    .field("retries", SchemaType::Integer { min: Some(0), max: Some(5) }, false)
    .build();
  let direct_out = dir.path().join("direct.schema.json");
  run_schema_for_type(&custom, Some("custom-direct"), Some("Direct export"), Some(direct_out.to_str().unwrap())).unwrap();
  let dj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&direct_out).unwrap()).unwrap();
  assert_eq!((&dj["title"], &dj["required"]), (&serde_json::json!("custom-direct"), &serde_json::json!(["endpoint"])));

  let schema_in = dir.path().join("my-custom-plugin.json");
  std::fs::write(&schema_in, serde_json::to_string_pretty(&custom).unwrap()).unwrap();
  let file_out = dir.path().join("file.schema.json");
  run_schema_file(schema_in.to_str().unwrap(), Some(file_out.to_str().unwrap())).unwrap();
  let fj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&file_out).unwrap()).unwrap();
  assert_eq!(
    (&fj["title"], &fj["additionalProperties"], &fj["required"], &fj["properties"]["retries"]["maximum"]),
    (&serde_json::json!("my-custom-plugin"), &serde_json::json!(false), &serde_json::json!(["endpoint"]), &serde_json::json!(5))
  );

  // Runtime SchemaType::validate parity
  let obj = |pairs: Vec<(&str, ConfigValue)>| ConfigValue::object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>());
  let (server_schema, _, _) = builtin_config_schema(Some("@cordisjs/server")).unwrap();
  assert!(server_schema.validate(&obj(vec![("port", cfg_val!(8080)), ("error_format", cfg_val!("json"))])).is_ok());
  for bad in [obj(vec![("port", cfg_val!(70000))]), obj(vec![("port", cfg_val!(-1))]), obj(vec![("error_format", cfg_val!("xml"))])] {
    assert!(server_schema.validate(&bad).is_err());
  }
  let (tmpl_schema, _, _) = builtin_config_schema(Some("@cordisjs/template")).unwrap();
  assert!(tmpl_schema.validate(&obj(vec![("max_fuel", cfg_val!(1))])).is_ok() && tmpl_schema.validate(&obj(vec![("max_fuel", cfg_val!(0))])).is_err());
  assert!(
    tmpl_schema.validate(&obj(vec![("max_concurrent_renders", cfg_val!(1)), ("render_permit_timeout_ms", cfg_val!(0))])).is_ok()
      && tmpl_schema.validate(&obj(vec![("max_concurrent_renders", cfg_val!(0))])).is_err()
      && tmpl_schema.validate(&obj(vec![("render_permit_timeout_ms", cfg_val!(-1))])).is_err()
  );
  let tmpl_json: serde_json::Value = serde_json::from_str(&export_schema_type_json_schema(tmpl_schema, Some("@cordisjs/template"), Some("template")).unwrap()).unwrap();
  assert!(tmpl_json["properties"]["max_concurrent_renders"].is_object() && tmpl_json["properties"]["render_permit_timeout_ms"].is_object());
  let (root_schema, _, _) = builtin_config_schema(None).unwrap();
  assert!(
    root_schema
      .validate(&obj(vec![
        ("plugins", ConfigValue::Array(vec![obj(vec![("name", cfg_val!("@cordisjs/server"))])])),
        ("builds", ConfigValue::Array(vec![obj(vec![("source", cfg_val!("./src")), ("output", cfg_val!("./out.wasm"))])])),
      ]))
      .is_ok()
  );
  assert!(root_schema.validate(&obj(vec![("plugins", ConfigValue::Array(vec![obj(vec![("id", cfg_val!("p1"))])]))])).is_err());

  let (manifest_schema, _, _) = builtin_config_schema(Some("wasm-manifest")).unwrap();
  assert!(std::ptr::eq(manifest_schema, decl_wasm_manifest_schema()));
  assert!(
    manifest_schema
      .validate(&obj(vec![
        ("limits", obj(vec![("max_event_hops", cfg_val!(255))])),
        ("wasi", obj(vec![("stdio_mode", cfg_val!("drop"))])),
        ("signature", obj(vec![("algorithm", cfg_val!("ml-dsa-65")), ("signature", cfg_val!("deadbeef"))])),
      ]))
      .is_ok()
  );
  for bad in [
    obj(vec![("unknown_field", cfg_val!(true))]),
    obj(vec![("limits", obj(vec![("max_event_hops", cfg_val!(256))]))]),
    obj(vec![("wasi", obj(vec![("stdio_mode", cfg_val!("invalid"))]))]),
    obj(vec![("signature", obj(vec![("algorithm", cfg_val!("ml-dsa-65"))]))]),
  ] {
    assert!(manifest_schema.validate(&bad).is_err());
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn feature_table_info_doctor_and_check_diagnostics() {
  assert_eq!(BUILTIN_SERVICE_FEATURES.len(), 6);
  for &(svc, feat, enabled) in &[
    ("@cordisjs/server", "server", cfg!(feature = "server")),
    ("@cordisjs/http", "http", cfg!(feature = "http")),
    ("@cordisjs/timer", "timer", cfg!(feature = "timer")),
    ("@cordisjs/ssr", "ssr", cfg!(feature = "ssr")),
    ("@cordisjs/template", "template", cfg!(feature = "template")),
    ("@cordisjs/hmr", "hmr", cfg!(feature = "hmr")),
  ] {
    let entry = builtin_service_feature(svc).unwrap();
    assert_eq!((entry.service, entry.feature, entry.enabled), (svc, feat, enabled));
  }
  assert!(builtin_service_feature("@cordisjs/env").is_none() && builtin_service_feature("unknown-plugin").is_none());

  let dir = crate::common::TestProject::new("feat-info-doctor").with_empty_config();
  let cfg_path = dir.cfg_path().to_path_buf();
  let env_opts = crate::common::no_env_opts();
  let info =
    try_collect_info(&InfoOptions { config_path: cfg_path.to_string_lossy().into_owned(), log_level: None, env: env_opts.clone(), config_overrides: Vec::new(), json: false, graph: None }).unwrap();
  let expected = compiled_features();
  assert!(info.features == expected && info.features.iter().any(|f| f == "runtime"));
  let text = format_info(&info);
  assert!(text.contains("Features    :") && text.contains("runtime"));
  #[cfg(feature = "json")]
  {
    let parsed: serde_json::Value = serde_json::from_str(&format_report_json(&info).unwrap()).unwrap();
    let json_feats: Vec<String> = parsed["features"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect();
    assert_eq!(json_feats, expected);
  }

  let doctor = run_doctor(
    &cordis_cli::DoctorOptions {
      path: cfg_path.to_string_lossy().into_owned(),
      target: None,
      extra_plugins: [].to_vec(),
      trust_keys: [].to_vec(),
      allow_unsigned_wasm: true,
      env: env_opts.clone(),
      config_overrides: Vec::new(),
      json: false,
      fix: false,
      dry_run: false,
    },
    Some(&BTreeMap::new()),
    Some(dir.path()),
  );
  let feat_check = doctor.checks.iter().find(|c| c.name == "features").unwrap();
  #[cfg(all(feature = "server", feature = "http", feature = "timer", feature = "ssr", feature = "template", feature = "hmr"))]
  {
    assert_eq!(feat_check.status, CheckStatus::Pass);
    for f in ["server", "http", "timer", "ssr", "template", "hmr"] {
      assert!(info.features.iter().any(|x| x == f));
    }
  }
  #[cfg(not(all(feature = "server", feature = "http", feature = "timer", feature = "ssr", feature = "template", feature = "hmr")))]
  assert!(feat_check.status == CheckStatus::Warn && feat_check.message.contains("--features full-services"));

  #[cfg(feature = "server")]
  assert!(check_yaml_content("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 8080\n", "cordis.yml", "development").is_ok());
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(not(feature = "server"))]
#[tokio::test]
async fn slim_build_reports_feature_disabled_for_uncompiled_builtin_services() {
  let err = validate_builtin_service_config("@cordisjs/server", &cfg_val!(null)).unwrap_err();
  assert!(err.contains("feature_disabled") && err.contains("--features server") && err.contains("--features full-services"));
  let rep = check_yaml_content("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 8080\n", "cordis.yml", "development");
  assert!(!rep.is_ok() && rep.diagnostics.iter().any(|d| d.kind == "feature_disabled" && d.message.contains("--features server")));

  let dir = crate::common::TestProject::new("slim-check").with_config("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    port: 8080\n");
  let cfg_path = dir.cfg_path().to_path_buf();
  #[cfg(feature = "builder")]
  {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_cordis")).args(["check", "--no-env", cfg_path.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("--features server"));
  }
  let wcfg = crate::common::base_worker_config(&cfg_path);
  let boot_msg = NativeRuntime::boot(&wcfg, &build_logger(&wcfg).unwrap().logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
    .await
    .err()
    .unwrap()
    .to_string();
  assert!(boot_msg.contains("FEATURE_DISABLED") && boot_msg.contains("--features server") && !boot_msg.contains("MODULE_NOT_FOUND"));
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(all(feature = "builder", not(feature = "hmr")))]
#[tokio::test]
async fn slim_build_dev_rejects_explicit_hmr_port_and_warns_without_hmr() {
  let dir = crate::common::TestProject::new("slim-dev-hmr").with_empty_config();
  let cfg_path = dir.cfg_path().to_path_buf();
  let CliAction::Dev(dev_opts) = parse_args(&["dev".into(), cfg_path.to_string_lossy().into_owned(), "--no-env".into(), "--hmr-port".into(), "9000".into()], WorkerConfig::default()).unwrap() else {
    panic!("expected Dev")
  };
  assert!(dev_opts.hmr_port_explicit && dev_opts.hmr_port == 9000);
  let msg = run_dev(*dev_opts, cordis_cli::DevExec { process_env: Some(&BTreeMap::new()), ..Default::default() }, std::future::pending::<()>()).await.unwrap_err().to_string();
  assert!(msg.contains("--hmr-port 9000") && msg.contains("--features hmr") && msg.contains("--features full-services"));
  let out = std::process::Command::new(env!("CARGO_BIN_EXE_cordis")).args(["dev", "--no-env", "--hmr-port", "9000", cfg_path.to_str().unwrap()]).output().unwrap();
  assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("--features hmr"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn cli_parses_ledger_flags_and_enforces_trust_store_windows_and_revocation() {
  assert!(
    matches!(parse_args(&sv(&["run", "cordis.yml", "--ledger-out", "out/run.ledger.postcard"]), WorkerConfig::default()).unwrap(), CliAction::Run(o) if o.config.ledger_out.as_deref() == Some("out/run.ledger.postcard"))
  );
  assert!(
    matches!(parse_args(&sv(&["dev", "cordis.yml", "--ledger-out", "dev.ledger.postcard"]), WorkerConfig::default()).unwrap(), CliAction::Dev(o) if o.config.ledger_out.as_deref() == Some("dev.ledger.postcard"))
  );
  assert!(parse_args(&sv(&["run", "--ledger-out", "  "]), WorkerConfig::default()).is_err());
  assert_eq!(
    parse_args(&sv(&["verify-ledger", "runtime.ledger.postcard", "--sig", "custom.sig", "--trust-key", "k1.pk", "--trust-key", "k2.pk"]), WorkerConfig::default()).unwrap(),
    CliAction::VerifyLedger(VerifyLedgerOptions { ledger_path: "runtime.ledger.postcard".into(), sig_path: Some("custom.sig".into()), trust_keys: vec!["k1.pk".into(), "k2.pk".into()] })
  );
  assert!(parse_args(&sv(&["verify-ledger"]), WorkerConfig::default()).is_err());

  let dir = TestProject::new("ledger-trust-windows");
  let (ledger_path, sk_path, pk_path) = (dir.path().join("run.ledger.postcard"), dir.path().join("signer.sk"), dir.path().join("signer.pk"));
  let mut ledger = IntegrityLedger::new();
  ledger.append_postcard("test.event", &"payload").unwrap();
  std::fs::write(&ledger_path, ledger.to_postcard().unwrap()).unwrap();
  let kp = MlDsa65Keypair::generate().unwrap();
  std::fs::write(&sk_path, kp.secret_key().try_to_bytes().unwrap()).unwrap();
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&sk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  std::fs::write(&pk_path, kp.public_key().to_bytes()).unwrap();
  let signed = run_sign_ledger(&SignLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), secret_key_path: sk_path.to_string_lossy().into_owned(), out_path: None }).unwrap();
  let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();

  let verify_store = |name: &str, store: &TrustStore| {
    let p = dir.path().join(name);
    std::fs::write(&p, postcard::to_allocvec(store).unwrap()).unwrap();
    run_verify_ledger(&VerifyLedgerOptions {
      ledger_path: ledger_path.to_string_lossy().into_owned(),
      sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
      trust_keys: vec![p.to_string_lossy().into_owned()],
    })
  };

  let mut expired = TrustStore::new();
  expired.insert_with_window(kp.public_key().clone(), Some(1), Some(now.saturating_sub(60))).unwrap();
  assert!(verify_store("expired.ts", &expired).unwrap_err().to_ascii_lowercase().contains("expired"));

  let mut future = TrustStore::new();
  future.insert_with_window(kp.public_key().clone(), Some(now + 3600), Some(now + 7200)).unwrap();
  assert!(verify_store("future.ts", &future).unwrap_err().to_ascii_lowercase().contains("not yet valid"));

  let mut revoked = TrustStore::new();
  let key_id = revoked.insert_with_window(kp.public_key().clone(), Some(now.saturating_sub(60)), Some(now + 3600)).unwrap();
  revoked.revoke(key_id);
  assert!(verify_store("revoked.ts", &revoked).unwrap_err().to_ascii_lowercase().contains("revoked"));

  let mut valid = TrustStore::new();
  valid.insert_with_window(kp.public_key().clone(), Some(now.saturating_sub(60)), Some(now + 3600)).unwrap();
  assert_eq!(verify_store("valid.ts", &valid).unwrap().signer_key_id, Some(key_id));
}

#[cfg(not(target_arch = "wasm32"))]
crate::common::mt_test!(native_runtime_persists_unified_ledger_verify_tampering_and_keygen_boundaries, async {
  let dir = TestProject::new("ledger-e2e");
  let (cfg_path, wasm_path, ledger_path) = (dir.path().join("cordis.yml"), dir.path().join("hello.wasm"), dir.path().join("nested/runtime.ledger.postcard"));
  std::fs::write(&wasm_path, build_static_plugin_wasm(b"ok", b"ev")).unwrap();
  std::fs::write(&cfg_path, "- id: hello\n  name: ./hello.wasm\n").unwrap();

  let mut cfg = WorkerConfig {
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    path: cfg_path.to_string_lossy().into_owned(),
    allow_unsigned_wasm: true,
    ledger_out: Some(ledger_path.to_string_lossy().into_owned()),
    ..Default::default()
  };
  cfg.env.no_env = true;
  let rt = NativeRuntime::boot(&cfg, &build_logger(&cfg).unwrap().logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.unwrap();
  assert!(rt.ledger_out() == Some(ledger_path.as_path()) && !ledger_path.exists());
  rt.shutdown().await;
  assert!(ledger_path.is_file());

  let raw = std::fs::read(&ledger_path).unwrap();
  let decoded = IntegrityLedger::from_postcard_verified(&raw).unwrap();
  let kinds: Vec<&str> = decoded.iter().map(|e| e.kind.as_str()).collect();
  for k in ["include.read", "include.wasm.load", "include.wasm.unload"] {
    assert!(kinds.contains(&k));
  }

  let ls = ledger_path.to_string_lossy().into_owned();
  let u = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls.clone(), sig_path: None, trust_keys: Vec::new() }).unwrap();
  assert!(u.entry_count == decoded.total_count() && u.head_hash == decoded.head() && u.signature_path.is_none() && u.signer_key_id.is_none() && u.to_string().contains("Verified integrity ledger"));

  let (sk_path, pk_path) = (dir.path().join("audit.sk"), dir.path().join("audit.pk"));
  let kg =
    run_keygen(&KeygenOptions { out_secret: sk_path.to_string_lossy().into_owned(), out_public: pk_path.to_string_lossy().into_owned(), role: Default::default(), out_trust_store: None, force: true })
      .unwrap();
  assert!(run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls.clone(), sig_path: None, trust_keys: vec![pk_path.to_string_lossy().into_owned()] }).unwrap_err().contains("read checkpoint"));

  let signed = run_sign_ledger(&SignLedgerOptions { ledger_path: ls.clone(), secret_key_path: sk_path.to_string_lossy().into_owned(), out_path: None }).unwrap();
  assert!(signed.signature_path.is_file());
  let v = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls.clone(), sig_path: None, trust_keys: vec![pk_path.to_string_lossy().into_owned()] }).unwrap();
  assert!(
    v.entry_count == signed.entry_count
      && v.head_hash == signed.head_hash
      && v.signer_key_id == Some(kg.key_id)
      && v.signature_path.as_deref() == Some(signed.signature_path.as_path())
      && v.to_string().contains("Verified integrity ledger and checkpoint")
  );

  let sig_s = signed.signature_path.to_string_lossy().into_owned();
  assert!(run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls.clone(), sig_path: Some(sig_s.clone()), trust_keys: Vec::new() }).unwrap_err().contains("--trust-key"));

  let (other_sk, other_pk) = (dir.path().join("other.sk"), dir.path().join("other.pk"));
  run_keygen(&KeygenOptions { out_secret: other_sk.to_string_lossy().into_owned(), out_public: other_pk.to_string_lossy().into_owned(), role: Default::default(), out_trust_store: None, force: true })
    .unwrap();
  assert!(run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls.clone(), sig_path: None, trust_keys: vec![other_pk.to_string_lossy().into_owned()] }).unwrap_err().contains("untrusted"));

  let mut bad_sig = std::fs::read(&signed.signature_path).unwrap();
  *bad_sig.last_mut().unwrap() ^= 0x01;
  let bad_sig_path = dir.path().join("tampered.sig");
  std::fs::write(&bad_sig_path, &bad_sig).unwrap();
  assert!(
    run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls.clone(), sig_path: Some(bad_sig_path.to_string_lossy().into_owned()), trust_keys: vec![pk_path.to_string_lossy().into_owned()] }).is_err()
  );

  let mut bad_ledger = raw.clone();
  let mid = bad_ledger.len() / 2;
  bad_ledger[mid] ^= 0x01;
  let bad_lp = dir.path().join("tampered.ledger.postcard");
  std::fs::write(&bad_lp, &bad_ledger).unwrap();
  assert!(run_verify_ledger(&VerifyLedgerOptions { ledger_path: bad_lp.to_string_lossy().into_owned(), sig_path: None, trust_keys: Vec::new() }).is_err());
  assert!(
    run_verify_ledger(&VerifyLedgerOptions { ledger_path: bad_lp.to_string_lossy().into_owned(), sig_path: Some(sig_s.clone()), trust_keys: vec![pk_path.to_string_lossy().into_owned()] }).is_err()
  );

  let multi =
    run_verify_ledger(&VerifyLedgerOptions { ledger_path: ls, sig_path: Some(sig_s), trust_keys: vec![other_pk.to_string_lossy().into_owned(), pk_path.to_string_lossy().into_owned()] }).unwrap();
  assert_eq!(multi.signer_key_id, Some(kg.key_id));

  // Keygen rollback, raw 4032-byte key loading, unsupported version rejection
  let (sk_rb, pk_ex) = (dir.path().join("rollback.sk"), dir.path().join("existing.pk"));
  std::fs::write(&pk_ex, b"already-here").unwrap();
  assert!(
    run_keygen(&KeygenOptions { out_secret: sk_rb.to_string_lossy().into_owned(), out_public: pk_ex.to_string_lossy().into_owned(), role: Default::default(), out_trust_store: None, force: false })
      .unwrap_err()
      .contains("refusing to overwrite existing public key")
  );
  assert!(!sk_rb.exists());

  let kp = MlDsa65Keypair::generate().unwrap();
  let raw_bytes = kp.secret_key().try_to_bytes().unwrap();
  assert_eq!(raw_bytes.len(), ML_DSA_65_SECRET_KEY_LEN);
  let raw_sk = dir.path().join("raw.sk");
  std::fs::write(&raw_sk, &raw_bytes).unwrap();
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&raw_sk, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  assert_eq!(load_secret_key(&raw_sk).unwrap().try_to_bytes().unwrap(), raw_bytes);
  assert_eq!(load_secret_key_async(&raw_sk).await.unwrap().try_to_bytes().unwrap(), raw_bytes);

  #[derive(serde::Serialize)]
  struct BadVer {
    version: u16,
    secret_key_bytes: Vec<u8>,
  }
  let bad_env = postcard::to_allocvec(&BadVer { version: 99, secret_key_bytes: raw_bytes.to_vec() }).unwrap();
  assert_ne!(bad_env.len(), ML_DSA_65_SECRET_KEY_LEN);
  let bad_env_path = dir.path().join("bad-version.sk");
  std::fs::write(&bad_env_path, &bad_env).unwrap();
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&bad_env_path, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  assert!(load_secret_key(&bad_env_path).unwrap_err().contains("unsupported secret key version 99"));
  assert!(load_secret_key_async(&bad_env_path).await.unwrap_err().contains("unsupported secret key version 99"));
});

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
crate::common::mt_test!(env_watcher_ignores_nested_env_files_and_directory_events, async {
  let watched: HashSet<String> = [".env".to_owned(), ".env.local".to_owned()].into_iter().collect();
  assert!(matches_env_watch_path(&watched, ".env", false));
  assert!(matches_env_watch_path(&watched, ".env.local", false));
  assert!(!matches_env_watch_path(&watched, ".env", true), "directory events must never trigger env reload");
  assert!(!matches_env_watch_path(&watched, "sub/.env", false), "nested sub/.env must not trigger env reload");
  assert!(!matches_env_watch_path(&watched, "a/b/.env.local", false), "deeply nested env file must not trigger env reload");
  assert!(!matches_env_watch_path(&watched, "sub\\.env", false), "backslash nested env path must not trigger env reload");
  assert!(!matches_env_watch_path(&watched, ".env.other", false));

  let dir = TestProject::new("env-watch-nested-regression");
  let cfg_path = dir.path().join("cordis.yml");
  let root_env = dir.path().join(".env");
  let nested_dir = dir.path().join("sub");
  std::fs::create_dir_all(&nested_dir).unwrap();
  let nested_env = nested_dir.join(".env");

  std::fs::write(&root_env, "CORDIS__ENV_SVC__MODE=initial-mode\n").unwrap();
  std::fs::write(&nested_env, "CORDIS__ENV_SVC__MODE=nested-initial\n").unwrap();
  std::fs::write(&cfg_path, "- id: env_svc\n  name: \"@cordisjs/env\"\n  config:\n    mode: fallback-mode\n").unwrap();

  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into_owned(), watch: true, ..WorkerConfig::default() };
  let svc = build_logger(&cfg).unwrap();
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot(&cfg, &svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&penv), ..Default::default() }).await.expect("boot runtime");

  let tree_json = |r: &NativeRuntime| r.include().effective_tree().iter().map(cordis_cli::dump_json).collect::<Vec<_>>().join("\n");
  assert!(tree_json(&rt).contains("initial-mode"));

  let reload_notify = Arc::new(tokio::sync::Notify::new());
  let reload_hits = Arc::new(AtomicUsize::new(0));
  let (notify_c, hits_c) = (Arc::clone(&reload_notify), Arc::clone(&reload_hits));
  let _sub = rt
    .ctx()
    .on::<cordis_core::ServiceEvent, _>(
      move |_| {
        hits_c.fetch_add(1, Ordering::SeqCst);
        notify_c.notify_one();
        Ok(())
      },
      cordis_core::EventOptions::default(),
    )
    .expect("subscribe to service events");

  // Writing a nested sub/.env file must not trigger a reload.
  std::fs::write(&nested_env, "CORDIS__ENV_SVC__MODE=nested-updated\n").unwrap();
  assert!(tree_json(&rt).contains("initial-mode"), "nested sub/.env write must not change effective config");

  // Editing the watched direct-child .env file must still trigger a reload.
  std::fs::write(&root_env, "CORDIS__ENV_SVC__MODE=direct-reloaded\n").unwrap();
  let reloaded = tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let notified = reload_notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      if tree_json(&rt).contains("direct-reloaded") {
        return true;
      }
      notified.await;
    }
  })
  .await
  .unwrap_or(false);
  assert!(reloaded, "expected direct-child .env edit to trigger reload, got: {}", tree_json(&rt));
  assert!(reload_hits.load(Ordering::SeqCst) >= 1);
  rt.shutdown().await;
});

#[cfg(not(target_arch = "wasm32"))]
#[cfg(feature = "server")]
#[test]
fn config_de_decodes_pascal_case_enum_variants_and_deduplicates_mixed_case_overlays() {
  let dir = TestProject::new("config-de-enum-and-mixed-case");
  let cfg_path = dir.path().join("cordis.yml");
  let local_path = dir.path().join("cordis.local.yml");

  // Base config uses camelCase keys and PascalCase enum variants (unit + newtype).
  std::fs::write(
    &cfg_path,
    concat!(
      "- id: srv\n", "  name: \"@cordisjs/server\"\n", "  config:\n", "    maxConnections: 64\n", "    bodyLimit:\n", "      Bytes: 4096\n", "    trustProxy:\n", "      Hops: 2\n",
      "    errorFormat: ProblemDetails\n", "    cors:\n", "      origin:\n", "        Exact: https://example.com\n",
    ),
  )
  .unwrap();
  // Overlay overrides camelCase base keys with snake_case equivalents and a PascalCase enum variant.
  std::fs::write(&local_path, concat!("- id: srv\n", "  name: \"@cordisjs/server\"\n", "  config:\n", "    max_connections: 128\n", "    body_limit:\n", "      Bytes: 8192\n",)).unwrap();

  let env_opts = crate::common::no_env_opts();
  let env_res = cordis_cli::load_cli_env_for_config(&cfg_path.to_string_lossy(), &env_opts, Some(&BTreeMap::new())).unwrap();
  let resolved = resolve_config_sync(&cfg_path, &env_res, None, &[]).expect("resolve base + mixed-case overlay");
  let srv_cfg = resolved.value.as_array().unwrap()[0].get("config").unwrap();
  validate_builtin_service_config("@cordisjs/server", srv_cfg).expect("PascalCase enum variants and mixed-case overlay keys must decode cleanly");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn load_trust_store_from_paths_fails_closed_on_capacity_cap_and_disjoint_windows() {
  let dir = TestProject::new("trust-store-fail-closed");

  // 1. Disjoint validity windows for the same key across two files must fail closed.
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut s1 = TrustStore::new();
  s1.insert_with_window(kp.public_key().clone(), Some(100), Some(200)).unwrap();
  let mut s2 = TrustStore::new();
  s2.insert_with_window(kp.public_key().clone(), Some(300), Some(400)).unwrap();
  let p1 = dir.path().join("window-a.trust.postcard");
  let p2 = dir.path().join("window-b.trust.postcard");
  std::fs::write(&p1, s1.to_postcard().unwrap()).unwrap();
  std::fs::write(&p2, s2.to_postcard().unwrap()).unwrap();
  let err =
    load_trust_store_from_paths(&[p1.to_string_lossy().into_owned(), p2.to_string_lossy().into_owned()], None).expect_err("disjoint validity windows across trust store files must fail closed");
  assert!(err.contains("merge trust store"), "unexpected disjoint window error: {err}");

  // 2. Exceeding DEFAULT_MAX_TRUST_STORE_KEYS across multiple files must fail closed instead of dropping keys.
  let base_bytes = kp.public_key().to_bytes();
  let make_pk = |n: u32| {
    let mut buf = base_bytes;
    buf[..4].copy_from_slice(&n.to_le_bytes());
    cordis_integrity::MlDsa65PublicKey::try_from_slice(&buf).unwrap()
  };
  let mut full = TrustStore::new();
  for i in 0..TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS {
    full.insert(make_pk(u32::try_from(i).unwrap())).unwrap();
  }
  let mut extra = TrustStore::new();
  extra.insert(make_pk(u32::try_from(TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS).unwrap())).unwrap();
  let full_path = dir.path().join("full-store.trust.postcard");
  let extra_path = dir.path().join("extra-store.trust.postcard");
  std::fs::write(&full_path, full.to_postcard().unwrap()).unwrap();
  std::fs::write(&extra_path, extra.to_postcard().unwrap()).unwrap();
  let cap_err = load_trust_store_from_paths(&[full_path.to_string_lossy().into_owned(), extra_path.to_string_lossy().into_owned()], None)
    .expect_err("exceeding trust store key capacity across files must fail closed");
  assert!(cap_err.contains("merge trust store") || cap_err.contains("limit"), "unexpected capacity error: {cap_err}");
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(feature = "http")]
#[test]
fn config_de_rejects_non_finite_floats_instead_of_coercing_to_null() {
  for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
    let cfg = ConfigValue::object(vec![("timeout".into(), ConfigValue::Float(bad))]);
    let err = validate_builtin_service_config("@cordisjs/http", &cfg).expect_err("non-finite float must be rejected rather than coerced to null");
    assert!(err.contains("non-finite float"), "unexpected error for {bad}: {err}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn doctor_structured_fix_hints_dry_run_and_real_auto_fix() {
  const VALID_COMPONENT_WASM_A: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

  // 1. CLI argument validation: `--dry-run` requires `--fix`.
  let err = parse_args(&sv(&["doctor", "--dry-run"]), WorkerConfig::default()).expect_err("--dry-run without --fix must be rejected");
  assert!(matches!(err, CliError::Syntax(_)) && err.to_string().contains("--fix"), "unexpected error: {err}");
  assert!(matches!(parse_args(&sv(&["doctor", "--fix", "--dry-run"]), WorkerConfig::default()).unwrap(), CliAction::Doctor(o) if o.fix && o.dry_run));
  assert!(matches!(parse_args(&sv(&["doctor", "--fix"]), WorkerConfig::default()).unwrap(), CliAction::Doctor(o) if o.fix && !o.dry_run));

  let dir = TestProject::new("doctor-autofix");
  let keys_dir = dir.path().join("keys");
  std::fs::create_dir_all(&keys_dir).unwrap();
  let sk_path = keys_dir.join("dev.ml-dsa-65.sk");
  let pk_path = keys_dir.join("dev.ml-dsa-65.pk");
  run_keygen(&KeygenOptions { out_secret: sk_path.to_string_lossy().into_owned(), out_public: pk_path.to_string_lossy().into_owned(), role: Default::default(), out_trust_store: None, force: true })
    .expect("keygen");

  // 2. Real auto-fix for missing plugin signature when `sign_key` is configured.
  let sign_src = dir.path().join("sign_src");
  std::fs::create_dir_all(&sign_src).unwrap();
  let unsigned_wasm = dir.path().join("signed_plug.wasm");
  std::fs::write(&unsigned_wasm, VALID_COMPONENT_WASM_A).unwrap();
  let sig_path = dir.path().join("signed_plug.wasm.sig");
  let sign_cfg = dir.path().join("sign.yml");
  std::fs::write(&sign_cfg, "- id: signed-plug\n  name: ./signed_plug.wasm\n  source: ./sign_src\n  build: [sh, -c, \"true\"]\n  sign_key: ./keys/dev.ml-dsa-65.sk\n").unwrap();

  let base_opts = |path: &std::path::Path, trust_keys: Vec<String>, allow_unsigned_wasm: bool, fix: bool, dry_run: bool| DoctorOptions {
    path: path.to_string_lossy().into_owned(),
    target: None,
    extra_plugins: vec![],
    trust_keys,
    allow_unsigned_wasm,
    env: no_env_opts(),
    config_overrides: vec![],
    json: false,
    fix,
    dry_run,
  };
  let host_path = BTreeMap::from([("PATH".to_owned(), std::env::var("PATH").unwrap_or_default())]);

  // 2a. Structured fix metadata in JSON report (omitted on passing checks, present on failing fixable check).
  let before_sign = run_doctor(&base_opts(&sign_cfg, vec!["./keys/dev.ml-dsa-65.pk".into()], false, false, false), Some(&host_path), Some(dir.path()));
  assert!(before_sign.has_failures());
  assert!(before_sign.fixes.is_empty());
  #[cfg(feature = "json")]
  {
    let json_before: serde_json::Value = serde_json::from_str(&format_report_json(&before_sign).unwrap()).unwrap();
    assert!(json_before.get("fixes").is_none(), "empty fixes must be omitted from JSON");
    let checks_arr = json_before["checks"].as_array().unwrap();
    let env_json = checks_arr.iter().find(|c| c["name"] == "env").unwrap();
    assert!(env_json.get("fix_hint").is_none() && env_json.get("fix_command").is_none() && env_json.get("fixable").is_none(), "passing check must omit fix metadata: {env_json}");
    let plug_json = checks_arr.iter().find(|c| c["name"] == "plugin:./signed_plug.wasm").unwrap();
    assert_eq!(plug_json["fixable"], serde_json::Value::Bool(true));
    assert!(plug_json["fix_hint"].as_str().unwrap().contains("sign") || plug_json["fix_hint"].as_str().unwrap().contains("Sign"));
    assert!(plug_json["fix_command"].as_str().unwrap().contains("cordis sign-wasm ./signed_plug.wasm --key ./keys/dev.ml-dsa-65.sk"));
  }

  // 2b. `--fix --dry-run` plans signing without mutating disk.
  let dry_sign = run_doctor(&base_opts(&sign_cfg, vec!["./keys/dev.ml-dsa-65.pk".into()], false, true, true), Some(&host_path), Some(dir.path()));
  assert!(dry_sign.has_failures());
  assert!(!sig_path.exists(), "--fix --dry-run must not write signature file");
  assert_eq!(dry_sign.fixes.len(), 1);
  assert_eq!(dry_sign.fixes[0].status, DoctorFixStatus::Planned);
  assert!(format_doctor_report(&dry_sign).contains("Planned fixes (dry-run):"));

  // 2c. Real `--fix` signs the plugin and re-evaluates to Pass.
  let fixed_sign = run_doctor(&base_opts(&sign_cfg, vec!["./keys/dev.ml-dsa-65.pk".into()], false, true, false), Some(&host_path), Some(dir.path()));
  assert!(!fixed_sign.has_failures(), "expected all checks to pass after --fix: {:?}", fixed_sign.checks);
  assert!(sig_path.is_file(), "--fix must create detached signature file");
  assert_eq!(fixed_sign.fixes.len(), 1);
  assert_eq!(fixed_sign.fixes[0].status, DoctorFixStatus::Applied);
  assert_eq!(fixed_sign.checks.iter().find(|c| c.name == "plugin:./signed_plug.wasm").unwrap().status, CheckStatus::Pass);

  // 3. Real auto-fix for unbuilt WASM plugin artifact & missing Rust target (unix shims).
  #[cfg(all(unix, feature = "builder"))]
  {
    use std::os::unix::fs::PermissionsExt;

    let build_src = dir.path().join("build_src");
    std::fs::create_dir_all(&build_src).unwrap();
    let stub_wasm = dir.path().join("stub_component.wasm");
    std::fs::write(&stub_wasm, VALID_COMPONENT_WASM_A).unwrap();
    let out_wasm = dir.path().join("dist/auto_built.wasm");
    let build_cfg = dir.path().join("build.yml");
    std::fs::write(
      &build_cfg,
      format!(
        "- id: auto-plug\n  name: ./dist/auto_built.wasm\n  source: ./build_src\n  build: [sh, -c, \"mkdir -p '{}' && cp '{}' '{}'\"]\n",
        dir.path().join("dist").display(),
        stub_wasm.display(),
        out_wasm.display()
      ),
    )
    .unwrap();

    let dry_build = run_doctor(&base_opts(&build_cfg, vec![], true, true, true), Some(&host_path), Some(dir.path()));
    assert!(dry_build.has_failures());
    assert!(!out_wasm.exists(), "--fix --dry-run must not build wasm artifact");
    assert_eq!(dry_build.fixes.len(), 1);
    assert_eq!(dry_build.fixes[0].status, DoctorFixStatus::Planned);
    assert!(dry_build.fixes[0].command.contains("cordis build"));

    let fixed_build = run_doctor(&base_opts(&build_cfg, vec![], true, true, false), Some(&host_path), Some(dir.path()));
    assert!(!fixed_build.has_failures(), "expected build --fix to pass: {:?} fixes={:?}", fixed_build.checks, fixed_build.fixes);
    assert!(out_wasm.is_file(), "--fix must produce built wasm artifact");
    assert_eq!(fixed_build.fixes[0].status, DoctorFixStatus::Applied);

    // 4. Missing Rust target auto-fix using isolated fake rustc/cargo/rustup shims (zero host mutation).
    let bin_dir = dir.path().join("fake_bin");
    let sysroot_dir = dir.path().join("fake_sysroot");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(sysroot_dir.join("lib/rustlib")).unwrap();
    let write_sh = |name: &str, body: &str| {
      let p = bin_dir.join(name);
      std::fs::write(&p, body).unwrap();
      std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    write_sh("cargo", "#!/bin/sh\nexit 0\n");
    write_sh("rustc", &format!("#!/bin/sh\necho '{}'\n", sysroot_dir.display()));
    write_sh("rustup", &format!("#!/bin/sh\nif [ \"$1\" = \"target\" ] && [ \"$2\" = \"add\" ]; then mkdir -p '{}/lib/rustlib/'\"$3\"; exit 0; fi\nexit 1\n", sysroot_dir.display()));

    let rust_src = dir.path().join("rust_target_plug");
    std::fs::create_dir_all(&rust_src).unwrap();
    std::fs::write(rust_src.join("Cargo.toml"), "[package]\nname = \"tp\"\nversion = \"0.1.0\"\n").unwrap();
    let target_cfg = dir.path().join("target.yml");
    std::fs::write(&target_cfg, "builds:\n  - id: tp\n    source: ./rust_target_plug\n    output: ./dist/tp.wasm\n").unwrap();
    let fake_env = BTreeMap::from([("PATH".to_owned(), format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap_or_default()))]);

    let dry_target = run_doctor(&base_opts(&target_cfg, vec![], true, true, true), Some(&fake_env), Some(dir.path()));
    assert!(dry_target.has_failures());
    assert!(!sysroot_dir.join("lib/rustlib/wasm32-wasip2").exists(), "--fix --dry-run must not install target");
    assert_eq!(dry_target.fixes.len(), 1);
    assert_eq!(dry_target.fixes[0].command, "rustup target add wasm32-wasip2");

    let fixed_target = run_doctor(&base_opts(&target_cfg, vec![], true, true, false), Some(&fake_env), Some(dir.path()));
    assert!(!fixed_target.has_failures(), "expected target --fix to pass: {:?} fixes={:?}", fixed_target.checks, fixed_target.fixes);
    assert!(sysroot_dir.join("lib/rustlib/wasm32-wasip2").is_dir());
    assert_eq!(fixed_target.fixes[0].status, DoctorFixStatus::Applied);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn doctor_auto_fix_failure_branches_and_mixed_report() {
  const VALID_COMPONENT_WASM_A: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

  let dir = TestProject::new("doctor-autofix-failures");
  let keys_dir = dir.create_dir("keys");
  let sk_path = keys_dir.join("dev.ml-dsa-65.sk");
  let pk_path = keys_dir.join("dev.ml-dsa-65.pk");
  run_keygen(&KeygenOptions { out_secret: sk_path.to_string_lossy().into_owned(), out_public: pk_path.to_string_lossy().into_owned(), role: Default::default(), out_trust_store: None, force: true })
    .expect("keygen");

  let base_opts = |path: &std::path::Path, trust_keys: Vec<String>, allow_unsigned_wasm: bool| DoctorOptions {
    path: path.to_string_lossy().into_owned(),
    target: None,
    extra_plugins: vec![],
    trust_keys,
    allow_unsigned_wasm,
    env: no_env_opts(),
    config_overrides: vec![],
    json: false,
    fix: true,
    dry_run: false,
  };
  let host_path = BTreeMap::from([("PATH".to_owned(), std::env::var("PATH").unwrap_or_default())]);

  // 1. Mixed auto-fix: one SignPlugin succeeds (Applied) while a second SignPlugin fails (missing signing key -> Failed).
  dir.create_dir("good_src");
  dir.create_dir("bad_src");
  dir.write_file("good_sign.wasm", VALID_COMPONENT_WASM_A);
  dir.write_file("bad_sign.wasm", VALID_COMPONENT_WASM_A);
  let mixed_cfg = dir.write_file(
    "mixed.yml",
    concat!(
      "- id: good-plug\n", "  name: ./good_sign.wasm\n", "  source: ./good_src\n", "  build: [sh, -c, \"true\"]\n", "  sign_key: ./keys/dev.ml-dsa-65.sk\n", "- id: bad-sign-plug\n",
      "  name: ./bad_sign.wasm\n", "  source: ./bad_src\n", "  build: [sh, -c, \"true\"]\n", "  sign_key: ./keys/missing.sk\n",
    ),
  );

  let mixed = run_doctor(&base_opts(&mixed_cfg, vec!["./keys/dev.ml-dsa-65.pk".into()], false), Some(&host_path), Some(dir.path()));
  assert!(mixed.has_failures());
  assert_eq!(mixed.fixes.len(), 2);
  let good_fix = mixed.fixes.iter().find(|f| f.check == "plugin:./good_sign.wasm").expect("good_sign fix action");
  let bad_fix = mixed.fixes.iter().find(|f| f.check == "plugin:./bad_sign.wasm").expect("bad_sign fix action");
  assert_eq!(good_fix.status, DoctorFixStatus::Applied);
  assert_eq!(bad_fix.status, DoctorFixStatus::Failed);
  assert!(!bad_fix.message.is_empty());

  // Post-fix diagnostic refresh: fixed check becomes Pass, failed check stays Fail.
  assert_eq!(mixed.checks.iter().find(|c| c.name == "plugin:./good_sign.wasm").unwrap().status, CheckStatus::Pass);
  assert_eq!(mixed.checks.iter().find(|c| c.name == "plugin:./bad_sign.wasm").unwrap().status, CheckStatus::Fail);
  assert!(dir.path().join("good_sign.wasm.sig").is_file());
  assert!(!dir.path().join("bad_sign.wasm.sig").exists());

  // Text report uses `Fixes:` heading (not dry-run) with both `[FIXED]` and `[FAILED]` tags.
  let text = format_doctor_report(&mixed);
  assert!(text.contains("Fixes:\n"), "expected Fixes: heading in report:\n{text}");
  assert!(!text.contains("Planned fixes (dry-run):"), "non-dry-run report must not emit dry-run heading:\n{text}");
  assert!(text.contains("[FIXED] plugin:./good_sign.wasm:"), "expected [FIXED] tag:\n{text}");
  assert!(text.contains("[FAILED] plugin:./bad_sign.wasm:"), "expected [FAILED] tag:\n{text}");

  // JSON report serializes both `"applied"` and `"failed"` in `fixes`.
  #[cfg(feature = "json")]
  {
    let json: serde_json::Value = serde_json::from_str(&format_report_json(&mixed).unwrap()).unwrap();
    let fixes_arr = json["fixes"].as_array().expect("fixes array in JSON");
    assert_eq!(fixes_arr.len(), 2);
    assert!(fixes_arr.iter().any(|f| f["check"] == "plugin:./good_sign.wasm" && f["status"] == "applied"));
    assert!(fixes_arr.iter().any(|f| f["check"] == "plugin:./bad_sign.wasm" && f["status"] == "failed"));
  }

  // 2. BuildPlugin and InstallRustTarget failure branches (unix shims + builder feature).
  #[cfg(all(unix, feature = "builder"))]
  {
    use std::os::unix::fs::PermissionsExt;

    // 2a. BuildPlugin failure (failing custom build command).
    dir.create_dir("fail_build_src");
    let fail_build_cfg = dir.write_file("fail_build.yml", "- id: fail-plug\n  name: ./dist/fail_built.wasm\n  source: ./fail_build_src\n  build: [sh, -c, \"echo build-fix-boom >&2; exit 1\"]\n");
    let build_rep = run_doctor(&base_opts(&fail_build_cfg, vec![], true), Some(&host_path), Some(dir.path()));
    assert!(build_rep.has_failures());
    assert_eq!(build_rep.fixes.len(), 1);
    assert_eq!(build_rep.fixes[0].status, DoctorFixStatus::Failed);
    assert!(build_rep.fixes[0].message.contains("build-fix-boom") || !build_rep.fixes[0].message.is_empty());
    assert_eq!(build_rep.checks.iter().find(|c| c.name == "plugin:./dist/fail_built.wasm").unwrap().status, CheckStatus::Fail);
    assert!(format_doctor_report(&build_rep).contains("[FAILED] plugin:./dist/fail_built.wasm:"));

    // 2b. InstallRustTarget failure (isolated failing rustup shim on PATH).
    let bin_dir = dir.create_dir("fake_fail_bin");
    let sysroot_dir = dir.create_dir("fake_fail_sysroot");
    std::fs::create_dir_all(sysroot_dir.join("lib/rustlib")).unwrap();
    let write_sh = |name: &str, body: &str| {
      let p = bin_dir.join(name);
      std::fs::write(&p, body).unwrap();
      std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    write_sh("cargo", "#!/bin/sh\nexit 0\n");
    write_sh("rustc", &format!("#!/bin/sh\necho '{}'\n", sysroot_dir.display()));
    write_sh("rustup", "#!/bin/sh\necho 'rustup-fix-boom' >&2\nexit 1\n");

    dir.write_file("rust_fail_plug/Cargo.toml", "[package]\nname = \"tp\"\nversion = \"0.1.0\"\n");
    let target_cfg = dir.write_file("fail_target.yml", "builds:\n  - id: tp\n    source: ./rust_fail_plug\n    output: ./dist/tp.wasm\n");
    let fake_env = BTreeMap::from([("PATH".to_owned(), format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap_or_default()))]);

    let target_rep = run_doctor(&base_opts(&target_cfg, vec![], true), Some(&fake_env), Some(dir.path()));
    assert!(target_rep.has_failures());
    assert_eq!(target_rep.fixes.len(), 1);
    assert_eq!(target_rep.fixes[0].status, DoctorFixStatus::Failed);
    assert!(target_rep.fixes[0].message.contains("rustup-fix-boom"), "unexpected message: {}", target_rep.fixes[0].message);
    assert_eq!(target_rep.checks.iter().find(|c| c.name == "toolchain:tp").unwrap().status, CheckStatus::Fail);
    assert!(format_doctor_report(&target_rep).contains("[FAILED] toolchain:tp:"));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn doctor_synthetic_plugin_ids_corrupt_sidecar_resign_and_dotenv_propagation() {
  const VALID_COMPONENT_WASM_A: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];
  const VALID_COMPONENT_WASM_B: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x00];

  let dir = TestProject::new("doctor-ids-resign-dotenv");
  let keys_dir = dir.create_dir("keys");
  let sk_path = keys_dir.join("dev.ml-dsa-65.sk");
  let pk_path = keys_dir.join("dev.ml-dsa-65.pk");
  run_keygen(&KeygenOptions { out_secret: sk_path.to_string_lossy().into_owned(), out_public: pk_path.to_string_lossy().into_owned(), role: Default::default(), out_trust_store: None, force: true })
    .expect("keygen");
  let host_path = BTreeMap::from([("PATH".to_owned(), std::env::var("PATH").unwrap_or_default())]);

  // 1. Unnamed plugins in `cordis.yml` resolve to synthetic `plugin-{idx}` IDs in commands and dry-run plan messages.
  dir.create_dir("src_a");
  dir.create_dir("src_b");
  let unnamed_cfg = dir.write_file(
    "unnamed.yml",
    concat!("- name: ./dist/first.wasm\n", "  source: ./src_a\n", "  build: [sh, -c, \"true\"]\n", "- name: ./dist/second.wasm\n", "  source: ./src_b\n", "  build: [sh, -c, \"true\"]\n",),
  );
  let dry_unnamed = run_doctor(
    &DoctorOptions {
      path: unnamed_cfg.to_string_lossy().into_owned(),
      target: None,
      extra_plugins: vec![],
      trust_keys: vec![],
      allow_unsigned_wasm: true,
      env: no_env_opts(),
      config_overrides: vec![],
      json: false,
      fix: true,
      dry_run: true,
    },
    Some(&host_path),
    Some(dir.path()),
  );
  let c0 = dry_unnamed.checks.iter().find(|c| c.name == "plugin:./dist/first.wasm").expect("first plugin check");
  let c1 = dry_unnamed.checks.iter().find(|c| c.name == "plugin:./dist/second.wasm").expect("second plugin check");
  assert!(c0.fix_command.as_deref().unwrap_or_default().ends_with(" --plugin plugin-0"), "expected --plugin plugin-0, got {:?}", c0.fix_command);
  assert!(c1.fix_command.as_deref().unwrap_or_default().ends_with(" --plugin plugin-1"), "expected --plugin plugin-1, got {:?}", c1.fix_command);
  #[cfg(feature = "builder")]
  {
    assert_eq!(dry_unnamed.fixes.len(), 2);
    assert!(dry_unnamed.fixes[0].message.contains("`plugin-0`"), "expected plugin-0 in plan_message, got: {}", dry_unnamed.fixes[0].message);
    assert!(dry_unnamed.fixes[1].message.contains("`plugin-1`"), "expected plugin-1 in plan_message, got: {}", dry_unnamed.fixes[1].message);
  }

  // 2. Corrupt and stale .wasm.sig sidecars auto-repair when `sign_key` is configured, and remain manual when omitted.
  dir.create_dir("sig_src");
  let corrupt_wasm = dir.write_file("corrupt.wasm", VALID_COMPONENT_WASM_A);
  dir.write_file("corrupt.wasm.sig", b"not-a-valid-postcard-envelope");
  let stale_wasm = dir.write_file("stale.wasm", VALID_COMPONENT_WASM_A);
  cordis_cli::run_sign_wasm(&cordis_cli::SignWasmOptions {
    wasm_path: stale_wasm.to_string_lossy().into_owned(),
    secret_key_path: sk_path.to_string_lossy().into_owned(),
    out_path: None,
    plugin_name: Some("stale-plug".into()),
    manifest_path: None,
  })
  .expect("initial sign stale.wasm");
  // Mutate wasm bytes so the existing signature is now stale (verification fails).
  std::fs::write(&stale_wasm, VALID_COMPONENT_WASM_B).unwrap();

  let manual_wasm = dir.write_file("manual_corrupt.wasm", VALID_COMPONENT_WASM_A);
  dir.write_file("manual_corrupt.wasm.sig", b"corrupt-no-key");
  let _ = (&corrupt_wasm, &manual_wasm);

  let sig_cfg = dir.write_file(
    "sig.yml",
    concat!(
      "- id: corrupt-plug\n", "  name: ./corrupt.wasm\n", "  source: ./sig_src\n", "  build: [sh, -c, \"true\"]\n", "  sign_key: ./keys/dev.ml-dsa-65.sk\n", "- id: stale-plug\n",
      "  name: ./stale.wasm\n", "  source: ./sig_src\n", "  build: [sh, -c, \"true\"]\n", "  sign_key: ./keys/dev.ml-dsa-65.sk\n", "- id: manual-plug\n", "  name: ./manual_corrupt.wasm\n",
    ),
  );
  let dry_sig = run_doctor(
    &DoctorOptions {
      path: sig_cfg.to_string_lossy().into_owned(),
      target: None,
      extra_plugins: vec![],
      trust_keys: vec!["./keys/dev.ml-dsa-65.pk".into()],
      allow_unsigned_wasm: false,
      env: no_env_opts(),
      config_overrides: vec![],
      json: false,
      fix: true,
      dry_run: true,
    },
    Some(&host_path),
    Some(dir.path()),
  );
  let ch_corrupt = dry_sig.checks.iter().find(|c| c.name == "plugin:./corrupt.wasm").unwrap();
  let ch_stale = dry_sig.checks.iter().find(|c| c.name == "plugin:./stale.wasm").unwrap();
  let ch_manual = dry_sig.checks.iter().find(|c| c.name == "plugin:./manual_corrupt.wasm").unwrap();
  assert!(!ch_corrupt.fixable, "corrupt sidecar must fail closed even with sign_key");
  assert!(!ch_stale.fixable, "stale/tampered signature must fail closed even with sign_key");
  assert!(!ch_manual.fixable, "corrupt sidecar without sign_key must remain non-fixable");
  assert!(ch_corrupt.fix_command.is_none());
  assert!(ch_stale.fix_command.is_none());
  assert!(ch_manual.fix_command.is_none());

  let fixed_sig = run_doctor(
    &DoctorOptions {
      path: sig_cfg.to_string_lossy().into_owned(),
      target: None,
      extra_plugins: vec![],
      trust_keys: vec!["./keys/dev.ml-dsa-65.pk".into()],
      allow_unsigned_wasm: false,
      env: no_env_opts(),
      config_overrides: vec![],
      json: false,
      fix: true,
      dry_run: false,
    },
    Some(&host_path),
    Some(dir.path()),
  );
  assert_eq!(fixed_sig.checks.iter().find(|c| c.name == "plugin:./corrupt.wasm").unwrap().status, CheckStatus::Fail);
  assert_eq!(fixed_sig.checks.iter().find(|c| c.name == "plugin:./stale.wasm").unwrap().status, CheckStatus::Fail);
  assert_eq!(fixed_sig.checks.iter().find(|c| c.name == "plugin:./manual_corrupt.wasm").unwrap().status, CheckStatus::Fail);
  assert!(fixed_sig.fixes.is_empty(), "doctor --fix must never auto-re-sign corrupt or stale signatures");

  // 3. `.env` values are propagated into custom build commands during `doctor --fix`, with fallback to raw `penv` on `.env` error.
  #[cfg(all(unix, feature = "builder"))]
  {
    let env_dir = TestProject::new("doctor-dotenv-build");
    env_dir.create_dir("plug_src");
    env_dir.write_file(".env", "DOCTOR_BUILD_TOKEN=from-dotenv-42\n");
    let marker = env_dir.path().join("seen_env.txt");
    let out_wasm = env_dir.path().join("dist/env_plug.wasm");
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

    let rep = run_doctor(
      &DoctorOptions {
        path: env_cfg.to_string_lossy().into_owned(),
        target: None,
        extra_plugins: vec![],
        trust_keys: vec![],
        allow_unsigned_wasm: true,
        env: EnvLoadOptions::default(),
        config_overrides: vec![],
        json: false,
        fix: true,
        dry_run: false,
      },
      Some(&host_path),
      Some(env_dir.path()),
    );
    assert!(!rep.has_failures(), "expected doctor --fix with .env to pass: {:?} fixes={:?}", rep.checks, rep.fixes);
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "from-dotenv-42");

    // Fallback to raw `penv` when `.env` loading fails (e.g. missing explicit `--env-file`).
    std::fs::remove_file(&out_wasm).unwrap();
    let mut fallback_penv = host_path.clone();
    fallback_penv.insert("DOCTOR_BUILD_TOKEN".into(), "from-raw-penv".into());
    let rep_fb = run_doctor(
      &DoctorOptions {
        path: env_cfg.to_string_lossy().into_owned(),
        target: None,
        extra_plugins: vec![],
        trust_keys: vec![],
        allow_unsigned_wasm: true,
        env: EnvLoadOptions { env_files: vec!["nonexistent.env".into()], ..EnvLoadOptions::default() },
        config_overrides: vec![],
        json: false,
        fix: true,
        dry_run: false,
      },
      Some(&fallback_penv),
      Some(env_dir.path()),
    );
    assert_eq!(rep_fb.fixes.len(), 1);
    assert_eq!(rep_fb.fixes[0].status, DoctorFixStatus::Applied);
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "from-raw-penv");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn doctor_sign_fix_resolves_manifest_name_priority_and_plugin_name_flag() {
  use cordis_package_wasm::{WasmPluginManifest, decode_wasm_envelope, encode_postcard, verify_wasm_envelope};

  let dir = TestProject::new("doctor-sign-manifest-priority");
  let keys_dir = dir.create_dir("keys");
  let sk_path = keys_dir.join("dev.ml-dsa-65.sk");
  let pk_path = keys_dir.join("dev.ml-dsa-65.pk");
  run_keygen(&KeygenOptions { out_secret: sk_path.to_string_lossy().into_owned(), out_public: pk_path.to_string_lossy().into_owned(), role: Default::default(), out_trust_store: None, force: true })
    .expect("keygen");
  let host_path = BTreeMap::from([("PATH".to_owned(), std::env::var("PATH").unwrap_or_default())]);
  let wasm_bytes = build_static_plugin_wasm(b"v1", b"ev1");

  dir.create_dir("src");
  dir.write_file("manifest_plug.wasm", &wasm_bytes);
  let sidecar_man = WasmPluginManifest::new("manifest-canonical");
  dir.write_file("manifest_plug.manifest.postcard", encode_postcard(&sidecar_man).unwrap());

  dir.write_file("blank_manifest.wasm", &wasm_bytes);
  let blank_man = WasmPluginManifest::new("   ");
  dir.write_file("blank_manifest.manifest.postcard", encode_postcard(&blank_man).unwrap());

  dir.write_file("stem_only.wasm", &wasm_bytes);
  dir.write_file("same_stem.wasm", &wasm_bytes);
  dir.write_file("manual_stem.wasm", &wasm_bytes);

  dir.write_file("corrupt_man.wasm", &wasm_bytes);
  dir.write_file("corrupt_man.manifest.postcard", b"not-a-valid-manifest");

  let cfg = dir.write_file(
    "cordis.yml",
    concat!(
      "- id: cfg-alias\n", "  name: ./manifest_plug.wasm\n", "  source: ./src\n", "  build: [sh, -c, \"true\"]\n", "  sign_key: ./keys/dev.ml-dsa-65.sk\n", "- id: blank-manifest-id\n",
      "  name: ./blank_manifest.wasm\n", "  source: ./src\n", "  build: [sh, -c, \"true\"]\n", "  sign_key: ./keys/dev.ml-dsa-65.sk\n", "- id: cfg-custom-id\n", "  name: ./stem_only.wasm\n",
      "  source: ./src\n", "  build: [sh, -c, \"true\"]\n", "  sign_key: ./keys/dev.ml-dsa-65.sk\n", "- id: same_stem\n", "  name: ./same_stem.wasm\n", "  source: ./src\n",
      "  build: [sh, -c, \"true\"]\n", "  sign_key: ./keys/dev.ml-dsa-65.sk\n", "- id: manual-custom-id\n", "  name: ./manual_stem.wasm\n", "- id: corrupt-man-id\n", "  name: ./corrupt_man.wasm\n",
      "  source: ./src\n", "  build: [sh, -c, \"true\"]\n", "  sign_key: ./keys/dev.ml-dsa-65.sk\n",
    ),
  );

  let mk_opts = |fix: bool| DoctorOptions {
    path: cfg.to_string_lossy().into_owned(),
    target: None,
    extra_plugins: vec![],
    trust_keys: vec!["./keys/dev.ml-dsa-65.pk".into()],
    allow_unsigned_wasm: false,
    env: no_env_opts(),
    config_overrides: vec![],
    json: false,
    fix,
    dry_run: false,
  };

  let before = run_doctor(&mk_opts(false), Some(&host_path), Some(dir.path()));
  fn check_cmd<'a>(rep: &'a cordis_cli::DoctorReport, name: &str) -> Option<&'a str> {
    rep.checks.iter().find(|c| c.name == name).unwrap().fix_command.as_deref()
  }
  assert_eq!(check_cmd(&before, "plugin:./manifest_plug.wasm"), Some("cordis sign-wasm ./manifest_plug.wasm --key ./keys/dev.ml-dsa-65.sk"));
  assert_eq!(check_cmd(&before, "plugin:./blank_manifest.wasm"), Some("cordis sign-wasm ./blank_manifest.wasm --key ./keys/dev.ml-dsa-65.sk --plugin-name blank-manifest-id"));
  assert_eq!(check_cmd(&before, "plugin:./stem_only.wasm"), Some("cordis sign-wasm ./stem_only.wasm --key ./keys/dev.ml-dsa-65.sk --plugin-name cfg-custom-id"));
  assert_eq!(check_cmd(&before, "plugin:./same_stem.wasm"), Some("cordis sign-wasm ./same_stem.wasm --key ./keys/dev.ml-dsa-65.sk"));
  assert_eq!(check_cmd(&before, "plugin:./manual_stem.wasm"), Some("cordis sign-wasm ./manual_stem.wasm --key ./cordis.ml-dsa-65.sk --plugin-name manual-custom-id"));
  let corrupt_check = before.checks.iter().find(|c| c.name == "plugin:./corrupt_man.wasm").unwrap();
  assert_eq!(corrupt_check.status, CheckStatus::Fail);
  assert!(!corrupt_check.fixable, "corrupt sidecar manifest must skip sign remediation");

  let fixed = run_doctor(&mk_opts(true), Some(&host_path), Some(dir.path()));
  for name in ["plugin:./manifest_plug.wasm", "plugin:./blank_manifest.wasm", "plugin:./stem_only.wasm", "plugin:./same_stem.wasm"] {
    let ch = fixed.checks.iter().find(|c| c.name == name).unwrap();
    assert_eq!(ch.status, CheckStatus::Pass, "{name} must pass after doctor --fix: {ch:?}");
  }
  assert_eq!(fixed.fixes.len(), 4, "corrupt manifest and manual plugin must not be auto-fixed: {:?}", fixed.fixes);
  assert!(fixed.fixes.iter().all(|f| f.status == DoctorFixStatus::Applied));
  assert!(!dir.path().join("corrupt_man.wasm.sig").exists(), "corrupt sidecar manifest must not produce a signature");

  let store = load_trust_store_from_paths(&["./keys/dev.ml-dsa-65.pk".into()], Some(dir.path())).expect("load trust store");
  let manifest_env = decode_wasm_envelope(&std::fs::read(dir.path().join("manifest_plug.wasm.sig")).unwrap()).expect("decode manifest_plug.wasm.sig");
  assert_eq!(manifest_env.body.plugin_name.as_deref(), Some("manifest-canonical"));
  verify_wasm_envelope(&store, &wasm_bytes, &manifest_env, Some("manifest-canonical"), Some(&sidecar_man)).expect("manifest-priority signature must verify");

  let stem_env = decode_wasm_envelope(&std::fs::read(dir.path().join("stem_only.wasm.sig")).unwrap()).expect("decode stem_only.wasm.sig");
  assert_eq!(stem_env.body.plugin_name.as_deref(), Some("cfg-custom-id"));
  verify_wasm_envelope(&store, &wasm_bytes, &stem_env, Some("cfg-custom-id"), None).expect("config-id signature must verify");

  let blank_env = decode_wasm_envelope(&std::fs::read(dir.path().join("blank_manifest.wasm.sig")).unwrap()).expect("decode blank_manifest.wasm.sig");
  assert_eq!(blank_env.body.plugin_name.as_deref(), Some("blank-manifest-id"));
  verify_wasm_envelope(&store, &wasm_bytes, &blank_env, Some("blank-manifest-id"), Some(&blank_man)).expect("blank-manifest fallback signature must verify");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn doctor_fix_fails_closed_on_tampered_wasm_corrupted_sig_and_manifest_mismatch() {
  use cordis_package_wasm::{WasmPluginManifest, encode_postcard, encode_wasm_envelope, sign_wasm_artifact};

  let dir = TestProject::new("doctor-fix-fail-closed");
  let keys_dir = dir.create_dir("keys");
  let (sk_path, pk_path) = (keys_dir.join("dev.ml-dsa-65.sk"), keys_dir.join("dev.ml-dsa-65.pk"));
  run_keygen(&KeygenOptions { out_secret: sk_path.to_string_lossy().into(), out_public: pk_path.to_string_lossy().into(), role: Default::default(), out_trust_store: None, force: true })
    .expect("keygen");
  let kp = load_secret_key(&sk_path).expect("load secret key");

  let orig_wasm = build_static_plugin_wasm(b"orig", b"");
  let tampered_wasm = build_static_plugin_wasm(b"evil", b"");

  // 1. Tampered WASM binary: valid signature for orig_wasm, but tampered_wasm is on disk.
  std::fs::write(dir.path().join("tampered.wasm"), &tampered_wasm).unwrap();
  let tampered_sig = encode_wasm_envelope(&sign_wasm_artifact(&kp, &orig_wasm, Some("tampered".into()), None).unwrap()).unwrap();
  std::fs::write(dir.path().join("tampered.wasm.sig"), &tampered_sig).unwrap();

  // 2. Corrupted .wasm.sig envelope bytes.
  std::fs::write(dir.path().join("corrupt_sig.wasm"), &orig_wasm).unwrap();
  let corrupt_sig = b"not-a-valid-wasm-sig-envelope".to_vec();
  std::fs::write(dir.path().join("corrupt_sig.wasm.sig"), &corrupt_sig).unwrap();

  // 3. Manifest mismatch: signed with manifest A, but manifest B is on disk.
  std::fs::write(dir.path().join("mismatch.wasm"), &orig_wasm).unwrap();
  let man_a = WasmPluginManifest { name: "mismatch".into(), ..Default::default() };
  let mut man_b = WasmPluginManifest { name: "mismatch".into(), ..Default::default() };
  man_b.allowed_events = HashSet::from(["evil.event".into()]);
  let mismatch_sig = encode_wasm_envelope(&sign_wasm_artifact(&kp, &orig_wasm, Some("mismatch".into()), Some(&man_a)).unwrap()).unwrap();
  std::fs::write(dir.path().join("mismatch.wasm.sig"), &mismatch_sig).unwrap();
  std::fs::write(dir.path().join("mismatch.wasm.postcard"), encode_postcard(&man_b).unwrap()).unwrap();

  dir.write_file(
    "cordis.yml",
    r#"
- id: tampered
  name: "./tampered.wasm"
  sign_key: "./keys/dev.ml-dsa-65.sk"
- id: corrupt_sig
  name: "./corrupt_sig.wasm"
  sign_key: "./keys/dev.ml-dsa-65.sk"
- id: mismatch
  name: "./mismatch.wasm"
  sign_key: "./keys/dev.ml-dsa-65.sk"
"#,
  );

  let host_path = BTreeMap::from([("PATH".into(), std::env::var("PATH").unwrap_or_default())]);
  let report = run_doctor(
    &DoctorOptions {
      path: dir.cfg_path().to_string_lossy().into(),
      target: None,
      extra_plugins: vec![],
      trust_keys: vec!["./keys/dev.ml-dsa-65.pk".into()],
      allow_unsigned_wasm: false,
      env: no_env_opts(),
      config_overrides: vec![],
      json: false,
      fix: true,
      dry_run: false,
    },
    Some(&host_path),
    Some(dir.path()),
  );

  for name in ["plugin:./tampered.wasm", "plugin:./corrupt_sig.wasm", "plugin:./mismatch.wasm"] {
    let ch = report.checks.iter().find(|c| c.name == name).expect("plugin check present");
    assert_eq!(ch.status, CheckStatus::Fail, "{name} must fail closed: {ch:?}");
    assert!(!ch.fixable, "{name} must NOT be marked fixable when tampered/corrupted/mismatched: {ch:?}");
    assert!(ch.fix_command.is_none(), "{name} must NOT offer auto-re-sign fix_command: {ch:?}");
  }
  assert!(report.fixes.is_empty(), "doctor --fix must NEVER auto-re-sign tampered/corrupted/mismatched plugins: {:?}", report.fixes);
  assert_eq!(std::fs::read(dir.path().join("tampered.wasm.sig")).unwrap(), tampered_sig, "tampered.wasm.sig must remain untouched");
  assert_eq!(std::fs::read(dir.path().join("corrupt_sig.wasm.sig")).unwrap(), corrupt_sig, "corrupt_sig.wasm.sig must remain untouched");
  assert_eq!(std::fs::read(dir.path().join("mismatch.wasm.sig")).unwrap(), mismatch_sig, "mismatch.wasm.sig must remain untouched");
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[test]
fn decl_pos_index_preserves_earliest_mixed_case_declaration_order() {
  let ws = TestProject::new("decl-pos-ci-order").with_config(
    r#"
- id: MyPlugin
  name: custom
  config:
    port: 1000
- id: myplugin
  name: custom
  config:
    port: 2000
"#,
  );
  let env = BTreeMap::from([("CORDIS__MYPLUGIN__PORT".into(), "9090".into())]);
  let opts = ConfigOptions { env: EnvLoadOptions { env_prefix: Some(DEFAULT_ENV_PREFIX.into()), ..no_env_opts() }, ..base_config_opts(ws.cfg_path()) };
  let ConfigOutput::Text(rendered) = run_config(&opts, Some(&env)).expect("run_config with mixed-case and lowercase ids") else {
    panic!("expected YAML text output");
  };
  let parsed = parse_yaml(&rendered).value;
  let list = parsed.as_array().expect("declaration list");
  assert_eq!(list[0].get("id"), Some(&cfg_val!("MyPlugin")));
  assert_eq!(list[0].get("config").and_then(|c| c.get("port")), Some(&cfg_val!(9090)), "CORDIS__MYPLUGIN__PORT must target earliest declaration MyPlugin, not later lowercase myplugin");
  assert_eq!(list[1].get("id"), Some(&cfg_val!("myplugin")));
  assert_eq!(list[1].get("config").and_then(|c| c.get("port")), Some(&cfg_val!(2000)));
}
