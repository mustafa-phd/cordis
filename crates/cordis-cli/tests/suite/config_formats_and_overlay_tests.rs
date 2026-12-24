//! Consolidated config format (JSON, YAML), environment interpolation, and overlay patch tests.

mod interpolate {
  use std::collections::{BTreeMap, HashMap};

  use cordis_cli::runtime::include::{ConfigValue, MAX_INTERPOLATION_DEPTH, PathSegment, interpolate_env, interpolate_env_with};

  use crate::common::obj;

  #[test]
  fn interpolates_vars_defaults_nested_and_escapes() {
    let mut env = BTreeMap::new();
    env.insert("HOST".into(), "127.0.0.1".into());
    env.insert("EMPTY".into(), String::new());
    env.insert("FALLBACK".into(), "backup".into());

    let val = obj([
      ("url", ConfigValue::String("http://${HOST}:${PORT:-8080}".into())),
      ("nested", ConfigValue::String("${EMPTY:-${FALLBACK:-x}}".into())),
      ("escaped", ConfigValue::String("literal $${HOST}".into())),
      ("plain", ConfigValue::Int(7)),
    ]);

    let res = interpolate_env(&val, &env, &[]);
    assert!(res.issues.is_empty(), "issues: {:?}", res.issues);
    assert_eq!(res.value.get("url"), Some(&ConfigValue::String("http://127.0.0.1:8080".into())));
    assert_eq!(res.value.get("nested"), Some(&ConfigValue::String("backup".into())));
    assert_eq!(res.value.get("escaped"), Some(&ConfigValue::String("literal ${HOST}".into())));
    assert_eq!(res.value.get("plain"), Some(&ConfigValue::Int(7)));
  }

  #[test]
  fn reports_missing_and_required_vars_without_leaking_values() {
    let mut env = HashMap::new();
    env.insert("OTHER_SECRET".into(), "super-secret-value-123".into());
    env.insert("REQ_EMPTY".into(), String::new());

    let val = obj([("a", ConfigValue::String("${MISSING_VAR}".into())), ("b", ConfigValue::String("${REQ_EMPTY:?must set token}".into())), ("c", ConfigValue::String("${REQ_NO_MSG:?}".into()))]);

    let res = interpolate_env_with(&val, &env, &[PathSegment::Key("root".into())]);
    assert_eq!(res.issues.len(), 3);
    assert_eq!(res.issues[0].key, "MISSING_VAR");
    assert_eq!(res.issues[0].path, vec![PathSegment::Key("root".into()), PathSegment::Key("a".into())]);
    assert_eq!(res.issues[1].key, "REQ_EMPTY");
    assert!(res.issues[1].message.contains("must set token"));
    assert_eq!(res.issues[2].key, "REQ_NO_MSG");
    for issue in &res.issues {
      assert!(!issue.message.contains("super-secret-value-123"));
    }
  }

  #[test]
  fn enforces_interpolation_depth_limit() {
    let env = BTreeMap::new();
    let mut expr = String::from("ok");
    for _ in 0..=(MAX_INTERPOLATION_DEPTH + 2) {
      expr = format!("${{A:-{expr}}}");
    }
    let res = interpolate_env(&ConfigValue::String(expr), &env, &[]);
    assert!(res.issues.iter().any(|i| i.message.contains("depth limit")), "expected depth limit issue, got: {:?}", res.issues);
  }
}

mod json {
  use cordis_cli::runtime::diagnostics::{dump_json, dump_json_array};
  use cordis_spec::value::ConfigValue;

  #[test]
  fn preserves_object_key_order_with_two_space_indent() {
    let value = ConfigValue::object(vec![
      ("zebra".into(), ConfigValue::Int(1)),
      ("alpha".into(), ConfigValue::Bool(true)),
      ("middle".into(), ConfigValue::object(vec![("second".into(), ConfigValue::String("two".into())), ("first".into(), ConfigValue::Null)])),
    ]);

    let expected = "\
{
  \"zebra\": 1,
  \"alpha\": true,
  \"middle\": {
    \"second\": \"two\",
    \"first\": null
  }
}";
    assert_eq!(dump_json(&value), expected);
  }

  #[test]
  fn formats_native_variants_and_special_scalars() {
    let value = ConfigValue::Array(vec![
      ConfigValue::Null,
      ConfigValue::Bool(false),
      ConfigValue::Int(-42),
      ConfigValue::Float(2.5),
      ConfigValue::Float(3.0),
      ConfigValue::Float(f64::NAN),
      ConfigValue::Float(f64::INFINITY),
      ConfigValue::String("line1\n\t\"quoted\"\\end\x07".into()),
      ConfigValue::Array(vec![]),
      ConfigValue::object(vec![]),
    ]);

    let expected = "\
[
  null,
  false,
  -42,
  2.5,
  3.0,
  null,
  null,
  \"line1\\n\\t\\\"quoted\\\"\\\\end\\u0007\",
  [],
  {}
]";
    assert_eq!(dump_json(&value), expected);
  }

  #[test]
  fn dump_json_array_is_byte_identical_to_dump_json() {
    let empty: Vec<ConfigValue> = Vec::new();
    assert_eq!(dump_json_array(&empty), dump_json(&ConfigValue::Array(empty)));

    let items = vec![
      ConfigValue::object(vec![("id".into(), ConfigValue::String("p1".into())), ("zebra".into(), ConfigValue::Int(1)), ("alpha".into(), ConfigValue::Bool(false))]),
      ConfigValue::Float(2.5),
      ConfigValue::Float(3.0),
      ConfigValue::Float(-0.0),
      ConfigValue::Float(f64::NAN),
      ConfigValue::Float(f64::INFINITY),
      ConfigValue::String("line1\n\t\"quoted\"\\end\x07".into()),
      ConfigValue::Array(vec![]),
      ConfigValue::object(vec![]),
    ];

    assert_eq!(dump_json_array(&items), dump_json(&ConfigValue::Array(items.clone())));
  }
}

mod yaml {
  use cordis_cli::runtime::include::{ConfigValue, MAX_EVAL_DEPTH, MAX_EVAL_NODES, parse_yaml, resolve_core_scalar};

  use crate::common::obj;

  #[test]
  fn parses_core_scalars_and_structures() {
    let yaml = r#"
null_val: ~
bool_t: true
bool_f: false
dec: 42
hex: 0x2a
oct: 0o10
flt: 3.5
inf_val: .inf
str_val: "hello: world"
arr:
  - 1
  - two
"#;
    let doc = parse_yaml(yaml);
    assert!(doc.errors.is_empty(), "errors: {:?}", doc.errors);
    assert_eq!(doc.value.get("null_val"), Some(&ConfigValue::Null));
    assert_eq!(doc.value.get("bool_t"), Some(&ConfigValue::Bool(true)));
    assert_eq!(doc.value.get("bool_f"), Some(&ConfigValue::Bool(false)));
    assert_eq!(doc.value.get("dec"), Some(&ConfigValue::Int(42)));
    assert_eq!(doc.value.get("hex"), Some(&ConfigValue::Int(42)));
    assert_eq!(doc.value.get("oct"), Some(&ConfigValue::Int(8)));
    assert_eq!(doc.value.get("flt"), Some(&ConfigValue::Float(3.5)));
    assert_eq!(doc.value.get("str_val"), Some(&ConfigValue::String("hello: world".into())));
    assert!(matches!(
        doc.value.get("inf_val"),
        Some(ConfigValue::Float(f)) if f.is_infinite() && f.is_sign_positive()
    ));
    assert_eq!(resolve_core_scalar("null"), ConfigValue::Null);
    assert_eq!(resolve_core_scalar("0x10"), ConfigValue::Int(16));
  }

  #[test]
  fn resolves_anchors_aliases_and_merge_keys() {
    let yaml = r#"
defaults: &base
  host: localhost
  port: 8080
extra: &extra
  port: 9090
  tls: true
service:
  <<: [*base, *extra]
  name: api
alias_copy: *base
"#;
    let doc = parse_yaml(yaml);
    assert!(doc.errors.is_empty(), "errors: {:?}", doc.errors);
    let svc = doc.value.get("service").expect("service");
    assert_eq!(svc.get("host"), Some(&ConfigValue::String("localhost".into())));
    // First mapping in merge list wins when key appears in multiple merged maps.
    assert_eq!(svc.get("port"), Some(&ConfigValue::Int(8080)));
    assert_eq!(svc.get("tls"), Some(&ConfigValue::Bool(true)));
    assert_eq!(svc.get("name"), Some(&ConfigValue::String("api".into())));
    assert_eq!(doc.value.get("alias_copy").and_then(|v| v.get("port")), Some(&ConfigValue::Int(8080)));
  }

  #[test]
  fn rejects_js_tag_and_parses_raw_directly() {
    let js_doc = parse_yaml("expr: !js \"1 + 2\"\n");
    assert!(!js_doc.errors.is_empty(), "legacy !js tag must be rejected");
    assert!(js_doc.errors[0].message.contains("Unresolved tag: !js"), "got: {:?}", js_doc.errors[0]);

    let raw_yaml = r#"
raw_scalar: !raw 42
raw_obj: !raw
  nested: value
raw_seq: !raw
  - a
  - b
"#;
    let doc = parse_yaml(raw_yaml);
    assert!(doc.errors.is_empty(), "errors: {:?}", doc.errors);
    assert_eq!(doc.value.get("raw_scalar"), Some(&ConfigValue::Int(42)));
    assert_eq!(doc.value.get("raw_obj"), Some(&obj([("nested", ConfigValue::String("value".into()))])));
    assert_eq!(doc.value.get("raw_seq"), Some(&ConfigValue::Array(vec![ConfigValue::String("a".into()), ConfigValue::String("b".into())])));
  }

  #[test]
  fn rejects_unresolved_alias_with_location() {
    let doc = parse_yaml("a: *missing\n");
    assert!(!doc.errors.is_empty(), "must fail");
    assert!(doc.errors[0].message.contains("Unresolved alias"), "got: {:?}", doc.errors[0]);
    assert!(doc.errors[0].line > 0 && doc.errors[0].column > 0);
  }

  #[test]
  fn enforces_depth_limit() {
    let mut s = String::new();
    for _ in 0..=(MAX_EVAL_DEPTH + 4) {
      s.push('[');
    }
    for _ in 0..=(MAX_EVAL_DEPTH + 4) {
      s.push(']');
    }
    let doc = parse_yaml(&s);
    assert!(!doc.errors.is_empty(), "must hit depth limit");
    assert!(doc.errors[0].message.contains("depth"), "got: {:?}", doc.errors[0]);
  }

  #[test]
  fn round_trips_yaml_json_and_postcard() {
    let items = vec![obj([
      ("id", ConfigValue::String("p1".into())),
      ("name", ConfigValue::String("demo".into())),
      ("config", obj([("port", ConfigValue::Int(5140)), ("enabled", ConfigValue::Bool(true)), ("note", ConfigValue::String("a: b".into()))])),
    ])];

    let yaml_text = "- id: p1\n  name: demo\n  config:\n    port: 5140\n    enabled: true\n    note: \"a: b\"\n";
    let reparsed = parse_yaml(yaml_text);
    assert!(reparsed.errors.is_empty(), "errors: {:?}", reparsed.errors);
    assert_eq!(reparsed.value, ConfigValue::Array(items.clone()));

    let bytes = postcard::to_allocvec(&items).expect("postcard encode");
    let decoded: Vec<ConfigValue> = postcard::from_bytes(&bytes).expect("postcard decode");
    assert_eq!(decoded, items);
  }

  #[test]
  fn enforces_exact_depth_boundary_for_parse() {
    // Depth MAX_EVAL_DEPTH (64 nested arrays around a scalar) must succeed.
    let mut at_limit_yaml = String::new();
    for _ in 0..MAX_EVAL_DEPTH {
      at_limit_yaml.push('[');
    }
    at_limit_yaml.push('1');
    for _ in 0..MAX_EVAL_DEPTH {
      at_limit_yaml.push(']');
    }
    let ok_doc = parse_yaml(&at_limit_yaml);
    assert!(ok_doc.errors.is_empty(), "depth == MAX_EVAL_DEPTH ({MAX_EVAL_DEPTH}) should succeed, got: {:?}", ok_doc.errors);

    // Depth MAX_EVAL_DEPTH + 1 (65 nested arrays around a scalar) must fail with depth error.
    let over_limit_yaml = format!("[{at_limit_yaml}]");
    let err_doc = parse_yaml(&over_limit_yaml);
    assert!(!err_doc.errors.is_empty(), "depth == MAX_EVAL_DEPTH + 1 must fail");
    assert!(err_doc.errors[0].message.contains("depth"), "expected depth error, got: {:?}", err_doc.errors[0]);
  }

  #[test]
  fn rejects_alias_bomb_exceeding_max_eval_nodes() {
    // Classic "billion laughs" YAML alias expansion bomb: each level doubles the node count.
    // 2^15 = 32_768 > MAX_EVAL_NODES (10_000).
    let mut yaml = String::from("l0: &l0 [a, b]\n");
    for i in 1..=15 {
      let prev = i - 1;
      yaml.push_str(&format!("l{i}: &l{i} [*l{prev}, *l{prev}]\n"));
    }
    let doc = parse_yaml(&yaml);
    assert!(!doc.errors.is_empty(), "alias bomb exceeding MAX_EVAL_NODES ({MAX_EVAL_NODES}) must fail");
    assert!(doc.errors.iter().any(|e| e.message.contains("node") || e.message.contains("limit")), "expected node limit error, got: {:?}", doc.errors);
  }
}

mod overlay_patch {
  use cordis_cli::runtime::include::{ConfigValue, PatchOptions, apply_patches, overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths, validate_mode_name};
  use std::collections::HashMap;

  use crate::common::obj;

  #[test]
  fn validates_mode_names_and_resolves_overlay_paths() {
    assert!(validate_mode_name("dev").is_ok());
    assert!(validate_mode_name("prod-us_1").is_ok());
    assert!(validate_mode_name("").is_err());
    assert!(validate_mode_name("../evil").is_err());
    assert!(validate_mode_name("a/b").is_err());
    assert!(validate_mode_name("a\\b").is_err());
    assert!(validate_mode_name(".").is_err());
    assert!(validate_mode_name("a..b").is_err());

    let no_mode = resolve_overlay_paths("/app/cordis.yml", None).expect("valid");
    assert_eq!(no_mode, [Some("/app/cordis.local.yml".into()), None, None]);

    let with_mode = resolve_overlay_paths("/app/cordis.yml", Some("dev")).expect("valid");
    assert_eq!(with_mode, [Some("/app/cordis.local.yml".into()), Some("/app/cordis.dev.yml".into()), Some("/app/cordis.dev.local.yml".into()),]);
  }

  #[test]
  fn applies_overlay_layers_and_patches() {
    let base = vec![
      obj([
        ("id", ConfigValue::String("a".into())),
        ("name", ConfigValue::String("alpha".into())),
        ("config", obj([("host", ConfigValue::String("0.0.0.0".into())), ("port", ConfigValue::Int(8080))])),
      ]),
      obj([("id", ConfigValue::String("b".into())), ("name", ConfigValue::String("beta".into()))]),
    ];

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
    assert_eq!(patched.data[0].get("config").and_then(|c| c.get("host")), Some(&ConfigValue::String("0.0.0.0".into())));
    assert_eq!(patched.data[0].get("config").and_then(|c| c.get("port")), Some(&ConfigValue::Int(9090)));
    assert_eq!(patched.data[1].get("disabled"), Some(&ConfigValue::Bool(true)));
    assert_eq!(patched.data[2].get("id"), Some(&ConfigValue::String("c".into())));

    // Programmatic patch overrides "c"
    let updated = apply_patches(&patched.data, &[PatchOptions { id: Some("c".into()), insert: None, name: None, overrides: HashMap::from([("disabled".into(), ConfigValue::Bool(true))]) }]);
    assert_eq!(updated.data.len(), 3);
    assert_eq!(updated.data[2].get("disabled"), Some(&ConfigValue::Bool(true)));
  }

  #[test]
  fn insert_patch_validates_target_group_name_and_kind() {
    let base = vec![
      obj([
        ("id", ConfigValue::String("g1".into())),
        ("name", ConfigValue::String("@cordisjs/group".into())),
        ("config", ConfigValue::Array(vec![obj([("id", ConfigValue::String("m1".into())), ("name", ConfigValue::String("leaf".into()))])])),
      ]),
      obj([("id", ConfigValue::String("s1".into())), ("name", ConfigValue::String("service".into())), ("config", obj([("port", ConfigValue::Int(8080))]))]),
    ];

    let new_member = obj([("id", ConfigValue::String("m2".into())), ("name", ConfigValue::String("leaf".into()))]);

    // 1. Mismatched `name` emits mismatch warning and does not mutate group members.
    let mismatch = apply_patches(&base, &[PatchOptions { id: Some("g1".into()), name: Some("other-group".into()), insert: Some(vec![new_member.clone()]), overrides: HashMap::new() }]);
    assert_eq!(mismatch.warnings.len(), 1);
    assert!(mismatch.warnings[0].format.contains("patch name mismatch for %C: expected %C"), "unexpected warning: {:?}", mismatch.warnings[0]);
    assert_eq!(cordis_cli::runtime::include::group_members(&mismatch.data[0]).map(<[_]>::len), Some(1), "mismatched insert patch must not mutate group members");

    // 2. Matching `name` inserts cleanly with no warnings.
    let matched = apply_patches(&base, &[PatchOptions { id: Some("g1".into()), name: Some("@cordisjs/group".into()), insert: Some(vec![new_member.clone()]), overrides: HashMap::new() }]);
    assert!(matched.warnings.is_empty(), "warnings: {:?}", matched.warnings);
    assert_eq!(cordis_cli::runtime::include::group_members(&matched.data[0]).map(<[_]>::len), Some(2));

    // 3. `name: None` continues to insert cleanly.
    let unnamed = apply_patches(&base, &[PatchOptions { id: Some("g1".into()), name: None, insert: Some(vec![new_member.clone()]), overrides: HashMap::new() }]);
    assert!(unnamed.warnings.is_empty(), "warnings: {:?}", unnamed.warnings);
    assert_eq!(cordis_cli::runtime::include::group_members(&unnamed.data[0]).map(<[_]>::len), Some(2));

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
    let mut base: Vec<ConfigValue> =
      (0..200).map(|i| obj([("id", ConfigValue::String(format!("svc-{i}"))), ("name", ConfigValue::String("demo".into())), ("config", obj([("port", ConfigValue::Int(5000 + i))]))])).collect();
    base.push(obj([
      ("id", ConfigValue::String("grp-root".into())),
      ("name", ConfigValue::String("@cordisjs/group".into())),
      (
        "config",
        ConfigValue::Array(vec![obj([
          ("id", ConfigValue::String("grp-nested".into())),
          ("name", ConfigValue::String("@cordisjs/group".into())),
          ("config", ConfigValue::Array(vec![obj([("id", ConfigValue::String("deep-0".into())), ("name", ConfigValue::String("leaf".into()))])])),
        ])]),
      ),
    ]));

    let mut patches = Vec::new();
    // Patch every 10th top-level entry + insert into nested group + patch newly inserted member + insert top-level and patch it.
    for i in (0..200).step_by(10) {
      let mut p = PatchOptions { id: Some(format!("svc-{i}")), ..PatchOptions::default() };
      p.set_override("disabled".into(), ConfigValue::Bool(true));
      patches.push(p);
    }
    patches.push(PatchOptions {
      id: Some("grp-nested".into()),
      name: Some("@cordisjs/group".into()),
      insert: Some(vec![obj([("id", ConfigValue::String("deep-inserted".into())), ("name", ConfigValue::String("leaf".into()))])]),
      overrides: HashMap::new(),
    });
    let mut patch_inserted = PatchOptions { id: Some("deep-inserted".into()), name: Some("leaf".into()), ..PatchOptions::default() };
    patch_inserted.set_override("disabled".into(), ConfigValue::Bool(true));
    patches.push(patch_inserted);
    patches.push(PatchOptions {
      id: None,
      name: None,
      insert: Some(vec![obj([("id", ConfigValue::String("top-inserted".into())), ("name", ConfigValue::String("extra".into()))])]),
      overrides: HashMap::new(),
    });
    let mut patch_top = PatchOptions { id: Some("top-inserted".into()), ..PatchOptions::default() };
    patch_top.set_override("disabled".into(), ConfigValue::Bool(false));
    patches.push(patch_top);

    let res = apply_patches(&base, &patches);
    assert!(res.warnings.is_empty(), "expected zero warnings, got: {:?}", res.warnings);
    assert_eq!(res.data.len(), 202);
    for i in (0..200).step_by(10) {
      assert_eq!(res.data[i].get("disabled"), Some(&ConfigValue::Bool(true)));
    }
    assert_eq!(res.data[201].get("disabled"), Some(&ConfigValue::Bool(false)));
    let root_members = cordis_cli::runtime::include::group_members(&res.data[200]).expect("grp-root members");
    let nested_members = cordis_cli::runtime::include::group_members(&root_members[0]).expect("grp-nested members");
    assert_eq!(nested_members.len(), 2);
    assert_eq!(nested_members[1].get("id"), Some(&ConfigValue::String("deep-inserted".into())));
    assert_eq!(nested_members[1].get("disabled"), Some(&ConfigValue::Bool(true)));
  }

  #[test]
  fn apply_patches_handles_non_structural_config_and_structural_id_group_updates() {
    let base = vec![
      obj([("id", ConfigValue::String("svc".into())), ("name", ConfigValue::String("demo".into())), ("config", obj([("port", ConfigValue::Int(8080))]))]),
      obj([
        ("id", ConfigValue::String("grp".into())),
        ("name", ConfigValue::String("@cordisjs/group".into())),
        ("config", ConfigValue::Array(vec![obj([("id", ConfigValue::String("m1".into())), ("name", ConfigValue::String("leaf".into()))])])),
      ]),
    ];

    // Duplicate set_override on the same key applies last-write-wins, and non-structural config patch preserves group index.
    let mut p1 = PatchOptions { id: Some("svc".into()), ..PatchOptions::default() };
    p1.set_override("config".into(), obj([("port", ConfigValue::Int(9000))]));
    p1.set_override("config".into(), obj([("port", ConfigValue::Int(9001))]));

    // Structural id rename followed by patching the renamed id.
    let mut p2 = PatchOptions { id: Some("m1".into()), ..PatchOptions::default() };
    p2.set_override("id".into(), ConfigValue::String("m1-renamed".into()));
    let mut p3 = PatchOptions { id: Some("m1-renamed".into()), ..PatchOptions::default() };
    p3.set_override("disabled".into(), ConfigValue::Bool(true));

    let res = apply_patches(&base, &[p1, p2, p3]);
    assert!(res.warnings.is_empty(), "warnings: {:?}", res.warnings);
    assert_eq!(res.data[0].get("config").and_then(|c| c.get("port")), Some(&ConfigValue::Int(9001)));
    let members = cordis_cli::runtime::include::group_members(&res.data[1]).expect("group members");
    assert_eq!(members[0].get("id"), Some(&ConfigValue::String("m1-renamed".into())));
    assert_eq!(members[0].get("disabled"), Some(&ConfigValue::Bool(true)));
  }

  #[test]
  fn stress_incremental_id_index_and_o1_set_override() {
    const N: usize = 5_000;
    let mut base: Vec<ConfigValue> =
      (0..N).map(|i| obj([("id", ConfigValue::String(format!("svc-{i}"))), ("name", ConfigValue::String("demo".into())), ("config", obj([("port", ConfigValue::Int(i as i64))]))])).collect();
    base.push(obj([
      ("id", ConfigValue::String("grp-swap".into())),
      ("name", ConfigValue::String("@cordisjs/group".into())),
      (
        "config",
        ConfigValue::Array(vec![
          obj([("id", ConfigValue::String("old-child-0".into())), ("name", ConfigValue::String("leaf".into()))]),
          obj([("id", ConfigValue::String("old-child-1".into())), ("name", ConfigValue::String("leaf".into()))]),
        ]),
      ),
    ]));

    // O(1) set_override stress: 10,000 repeated overwrites on a single PatchOptions stays deduplicated in HashMap.
    let mut multi = PatchOptions { id: Some("svc-0".into()), ..PatchOptions::default() };
    for k in 0..10_000i64 {
      multi.set_override("config".into(), obj([("port", ConfigValue::Int(k))]));
    }
    assert_eq!(multi.overrides.len(), 1);

    let mut patches = vec![multi];
    // Rename 2,000 entries and immediately patch each renamed ID — would be O(N * 2,000) with full-tree reindex.
    for i in 1..=2_000 {
      let mut rename = PatchOptions { id: Some(format!("svc-{i}")), ..PatchOptions::default() };
      rename.set_override("id".into(), ConfigValue::String(format!("renamed-{i}")));
      patches.push(rename);

      let mut follow = PatchOptions { id: Some(format!("renamed-{i}")), ..PatchOptions::default() };
      follow.set_override("disabled".into(), ConfigValue::Bool(true));
      patches.push(follow);
    }

    // Replace group subtree config incrementally, verify old child IDs are evicted and new child IDs are indexed.
    let mut swap_grp = PatchOptions { id: Some("grp-swap".into()), ..PatchOptions::default() };
    swap_grp.set_override("config".into(), ConfigValue::Array(vec![obj([("id", ConfigValue::String("new-child-0".into())), ("name", ConfigValue::String("leaf".into()))])]));
    patches.push(swap_grp);

    let mut patch_new_child = PatchOptions { id: Some("new-child-0".into()), ..PatchOptions::default() };
    patch_new_child.set_override("disabled".into(), ConfigValue::Bool(true));
    patches.push(patch_new_child);

    let mut patch_evicted = PatchOptions { id: Some("old-child-0".into()), ..PatchOptions::default() };
    patch_evicted.set_override("disabled".into(), ConfigValue::Bool(true));
    patches.push(patch_evicted);

    let res = apply_patches(&base, &patches);
    // Only the evicted old-child-0 patch should warn.
    assert_eq!(res.warnings.len(), 1, "expected only evicted child warning, got: {:?}", res.warnings);
    assert!(res.warnings[0].args.iter().any(|a| a == "old-child-0"));
    assert_eq!(res.data[0].get("config").and_then(|c| c.get("port")), Some(&ConfigValue::Int(9_999)));
    for (i, item) in res.data.iter().enumerate().take(2_001).skip(1) {
      assert_eq!(item.get("id"), Some(&ConfigValue::String(format!("renamed-{i}"))));
      assert_eq!(item.get("disabled"), Some(&ConfigValue::Bool(true)));
    }
    let members = cordis_cli::runtime::include::group_members(&res.data[N]).expect("grp-swap members");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].get("id"), Some(&ConfigValue::String("new-child-0".into())));
    assert_eq!(members[0].get("disabled"), Some(&ConfigValue::Bool(true)));
  }
}
