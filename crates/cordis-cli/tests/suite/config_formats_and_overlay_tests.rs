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

#[cfg(not(target_arch = "wasm32"))]
mod overrides_and_security_tests {
  use std::collections::BTreeMap;
  #[cfg(feature = "builder")]
  use std::process::Command;
  use std::sync::Arc;
  use std::time::Duration;

  use cordis_cli::ConfigOutput;
  #[cfg(feature = "builder")]
  use cordis_cli::builder::{BuildError, validate_rust_plugin_source};
  use cordis_cli::cli::KeygenOptions;
  use cordis_cli::run_keygen;
  use cordis_cli::runtime::config::{DEFAULT_ENV_PREFIX, parse_cli_config_value, validate_secret_key_permissions};
  use cordis_cli::runtime::diagnostics::{CheckStatus, REDACTED_VALUE, run_check_with_env_and_overrides, run_config_with_process_env, run_doctor_with_env_and_overrides};
  use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
  use cordis_cli::{CliAction, CliError, parse_args};
  use cordis_cli::{EnvLoadOptions, WorkerConfig};
  use cordis_spec::ConfigValue;

  use crate::common::{TempDir, base_config_opts, sv};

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

  #[test]
  fn parse_cli_config_value_uses_json_with_scalar_coercion_fallback() {
    assert_eq!(parse_cli_config_value("8080"), ConfigValue::Int(8080));
    assert_eq!(parse_cli_config_value("true"), ConfigValue::Bool(true));
    assert_eq!(parse_cli_config_value("false"), ConfigValue::Bool(false));
    assert_eq!(parse_cli_config_value("null"), ConfigValue::Null);
    assert_eq!(parse_cli_config_value("\"8080\""), ConfigValue::String("8080".into()));
    assert_eq!(parse_cli_config_value("[1, 2]"), ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Int(2)]));
    // Fallback to coerce_env_scalar for non-JSON inputs:
    assert_eq!(parse_cli_config_value("hello-world"), ConfigValue::String("hello-world".into()));
    assert_eq!(parse_cli_config_value("TRUE"), ConfigValue::Bool(true));
    assert_eq!(parse_cli_config_value("~"), ConfigValue::Null);
    assert_eq!(parse_cli_config_value(""), ConfigValue::String(String::new()));
  }

  #[test]
  fn config_prefixed_env_binding_origins_diff_and_redaction() {
    let dir = TempDir::new("prefixed-env");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: 3000\n    api_token: base-token\n").unwrap();
    std::fs::write(dir.path().join(".env"), "CORDIS__SRV__API_TOKEN=super-secret-from-dotenv\n").unwrap();
    std::fs::write(dir.path().join(".env.production"), "CORDIS__SRV__PORT=9443\n").unwrap();

    let mut penv = BTreeMap::new();
    penv.insert("CORDIS__SRV__PORT".into(), "8080".into());
    penv.insert("MYAPP__SRV__PORT".into(), "7777".into());

    // 1. Default CORDIS__ binding + --origins (redacts secret, never leaks raw value in origin).
    let mut opts = base_config_opts(&cfg_path);
    opts.origins = true;
    let ConfigOutput::Text(json_text) = run_config_with_process_env(&opts, &penv).expect("resolve prefixed env origins") else {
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
    let ConfigOutput::Text(custom_json) = run_config_with_process_env(&custom_opts, &penv).expect("resolve custom prefix") else {
      panic!("expected text");
    };
    let custom_val: serde_json::Value = serde_json::from_str(&custom_json).unwrap();
    assert_eq!(custom_val[0]["config"]["port"], 7777);

    // 3. --no-env-prefix disables prefixed overrides.
    let mut no_pfx_opts = base_config_opts(&cfg_path);
    no_pfx_opts.env.env_prefix = None;
    let ConfigOutput::Text(no_pfx_json) = run_config_with_process_env(&no_pfx_opts, &penv).expect("resolve no prefix") else {
      panic!("expected text");
    };
    let no_pfx_val: serde_json::Value = serde_json::from_str(&no_pfx_json).unwrap();
    assert_eq!(no_pfx_val[0]["config"]["port"], 3000);

    // 4. --diff production --origins sees .env.production prefixed override under semantic path.
    let mut diff_opts = base_config_opts(&cfg_path);
    diff_opts.diff = Some("production".into());
    diff_opts.origins = true;
    let ConfigOutput::Text(diff_json) = run_config_with_process_env(&diff_opts, &BTreeMap::new()).expect("resolve diff") else {
      panic!("expected text");
    };
    let diff_val: serde_json::Value = serde_json::from_str(&diff_json).unwrap();
    assert_eq!(diff_val["changed"]["srv.config.port"]["from"], 3000);
    assert_eq!(diff_val["changed"]["srv.config.port"]["to"], 9443);
    let to_env_origin = diff_val["changed"]["srv.config.port"]["to_env_origin"].as_str().expect("to_env_origin for prefixed env override");
    assert!(to_env_origin.contains("EnvPrefixed") && to_env_origin.contains("CORDIS__SRV__PORT") && to_env_origin.contains(".env.production:1"), "unexpected diff to_env_origin: {to_env_origin}");
  }

  #[test]
  fn config_cli_overrides_origins_redaction_check_and_doctor() {
    let dir = TempDir::new("cli-overrides");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "server:\n  host: 127.0.0.1\n  port: 3000\napi_token: base-secret\n").unwrap();

    let mut opts = base_config_opts(&cfg_path);
    opts.origins = true;
    opts.config_overrides = vec![
      ("server.port".into(), "4000".into()),
      ("server.port".into(), "8080".into()), // last-flag-wins
      ("server.enabled".into(), "true".into()),
      ("api_token".into(), "cli-top-secret".into()),
    ];

    let ConfigOutput::Text(json_text) = run_config_with_process_env(&opts, &BTreeMap::new()).expect("config with --config") else {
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
    let ConfigOutput::Text(rev_text) = run_config_with_process_env(&opts, &BTreeMap::new()).expect("revealed config") else {
      panic!("expected text");
    };
    let rev: serde_json::Value = serde_json::from_str(&rev_text).unwrap();
    assert_eq!(rev["api_token"]["value"], "cli-top-secret");

    // check applies --config overrides before validating plugins (catches forbidden .so override).
    let decl_cfg = dir.path().join("decl.yml");
    std::fs::write(&decl_cfg, "- id: p1\n  name: \"@cordisjs/env\"\n  config:\n    mode: development\n").unwrap();
    let bad_check = run_check_with_env_and_overrides(&decl_cfg, &[], &EnvLoadOptions::default(), &BTreeMap::new(), &[("p1.name".into(), "evil.so".into())]);
    assert!(!bad_check.is_ok(), "check must reject forbidden .so introduced via --config override");

    // doctor applies --config overrides cleanly.
    let doc_rep = run_doctor_with_env_and_overrides(&decl_cfg, &EnvLoadOptions::default(), &BTreeMap::new(), &[], &[], true, dir.path(), &[("p1.config.mode".into(), "staging".into())]);
    assert!(doc_rep.checks.iter().any(|c| c.name == "config" && c.status == CheckStatus::Pass));
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn worker_applies_prefixed_env_hot_reload_and_cli_config_overrides() {
    let dir = TempDir::new("worker-overrides");
    let cfg_path = dir.path().join("cordis.yml");
    let env_path = dir.path().join(".env");

    std::fs::write(&env_path, "CORDIS__ENV_SVC__MODE=prefixed-initial\n").unwrap();
    std::fs::write(&cfg_path, "- id: env_svc\n  name: \"@cordisjs/env\"\n  config:\n    mode: base-mode\n    populate: false\n").unwrap();

    // 1. Default CORDIS__ prefix + watch hot-reload + --config override preserving sibling fields.
    let mut cfg = WorkerConfig { path: cfg_path.to_string_lossy().into_owned(), watch: true, config_overrides: vec![("env_svc.config.populate".into(), "true".into())], ..WorkerConfig::default() };
    let svc = build_logger(&cfg).unwrap();
    let penv = BTreeMap::new();
    let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot runtime with prefixed env and --config override");

    let tree_json = |r: &NativeRuntime| r.include().effective_tree().iter().map(cordis_cli::runtime::diagnostics::dump_json).collect::<Vec<_>>().join("\n");
    let initial_tree = tree_json(&rt);
    assert!(initial_tree.contains("prefixed-initial"), "expected CORDIS__ prefixed env override at startup: {initial_tree}");
    assert!(initial_tree.contains("\"populate\": true"), "expected --config override applied via PatchOptions: {initial_tree}");

    // Hot-reload .env with new CORDIS__ value (OS watcher is registered synchronously at boot).
    let svc_notify = Arc::new(tokio::sync::Notify::new());
    let svc_notify_c = Arc::clone(&svc_notify);
    let _svc_sub = rt
      .ctx()
      .events()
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
    let rt2 = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot runtime with --no-env-prefix");
    let no_pfx_tree = tree_json(&rt2);
    assert!(no_pfx_tree.contains("base-mode"), "expected base-mode when env_prefix is None: {no_pfx_tree}");
    rt2.shutdown().await;
  }

  #[cfg(feature = "builder")]
  #[test]
  fn cargo_gate_enforces_symlink_containment_and_blocks_cargo_config_overrides() {
    let dir = TempDir::new("cargo-gate-sec");
    let outside = TempDir::new("cargo-gate-outside");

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

  #[test]
  fn secret_key_permissions_and_symlink_output_are_hardened() {
    let dir = TempDir::new("sk-hardening");
    let sk = dir.path().join("test.ml-dsa-65.sk");
    let pk = dir.path().join("test.ml-dsa-65.pk");

    run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into_owned(), out_public: pk.to_string_lossy().into_owned(), force: false }).expect("keygen should succeed");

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
      let err = run_keygen(&KeygenOptions { out_secret: link.to_string_lossy().into_owned(), out_public: dir.path().join("symlink.pk").to_string_lossy().into_owned(), force: true })
        .expect_err("symlink secret key output must be rejected");
      assert!(err.contains("symlink"), "unexpected error: {err}");
      assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
    }
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn runtime_cli_overrides_beat_prefixed_env_preserve_literals_survive_watch_and_reject_native_libs() {
    let dir = TempDir::new("cli-ovr-stage");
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
    let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot runtime with --config beating CORDIS_* and literal ${...}");

    let get_field = |r: &NativeRuntime, field: &str| r.include().effective_tree().first().and_then(|d| d.get("config")).and_then(|c| c.get(field)).cloned();
    // 1. CLI override beats CORDIS_* env var at boot and preserves literal ${...} without interpolation.
    assert_eq!(get_field(&rt, "mode"), Some(ConfigValue::String("from-cli".into())));
    assert_eq!(get_field(&rt, "env_dir"), Some(ConfigValue::String("${UNSET_LITERAL_TOKEN}".into())));
    assert_eq!(get_field(&rt, "populate"), Some(ConfigValue::Bool(false)));

    let (svc_notify, _svc_sub) = crate::common::subscribe_service_notify(&rt);

    // 2. After .env hot-reload with a new CORDIS__ENV_SVC__MODE and sibling env_prefix, CLI override still wins.
    std::fs::write(&env_path, "CORDIS__ENV_SVC__MODE=from-env-reloaded\nCORDIS__ENV_SVC__ENV_PREFIX=RELOADED_\n").unwrap();
    let env_reloaded = crate::common::wait_notified(&svc_notify, Duration::from_secs(5), || get_field(&rt, "env_prefix") == Some(ConfigValue::String("RELOADED_".into()))).await;
    assert!(env_reloaded, "expected .env hot-reload to apply CORDIS__ENV_SVC__ENV_PREFIX");
    assert_eq!(get_field(&rt, "mode"), Some(ConfigValue::String("from-cli".into())));

    // 3. Watch-mode edit to sibling key (`populate: true`) in cordis.yml persists while CLI-overridden keys stay pinned.
    std::fs::write(&cfg_path, "- id: env_svc\n  name: \"@cordisjs/env\"\n  config:\n    mode: edited-base\n    populate: true\n    env_dir: edited-dir\n").unwrap();
    let sibling_updated = tokio::time::timeout(Duration::from_secs(5), async {
      loop {
        if get_field(&rt, "populate") == Some(ConfigValue::Bool(true)) {
          return true;
        }
        tokio::task::yield_now().await;
      }
    })
    .await
    .unwrap_or(false);
    assert!(sibling_updated, "sibling key edit in cordis.yml must survive watch-mode reload");
    assert_eq!(get_field(&rt, "mode"), Some(ConfigValue::String("from-cli".into())));
    assert_eq!(get_field(&rt, "env_dir"), Some(ConfigValue::String("${UNSET_LITERAL_TOKEN}".into())));
    rt.shutdown().await;

    // 4. Forbidden .so native library path via --config is still rejected at runtime boot.
    cfg.watch = false;
    cfg.config_overrides = vec![("env_svc.name".into(), "evil.so".into())];
    let err = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.err().expect("native .so via --config must be rejected at boot");
    assert!(err.to_string().contains("NATIVE_MODULE_REJECTED") || err.to_string().contains("forbidden"), "unexpected error: {err}");
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn env_load_errors_propagate_on_boot_info_and_reject_blank_entries() {
    use std::sync::Arc;

    use cordis_cli::cli::env::loader::resolve_cli_env_files;
    use cordis_cli::cli::env::{EnvConfig, EnvError, try_resolve_env_files};
    use cordis_logger::{Exporter, Message};
    use tokio::sync::Notify;

    struct NotifyExporter(Arc<Notify>);
    impl Exporter for NotifyExporter {
      fn export(&self, _message: &Message) -> Result<(), String> {
        self.0.notify_one();
        Ok(())
      }
    }

    let dir = TempDir::new("env-err-prop");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "[]\n").unwrap();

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
    let err = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&BTreeMap::new())).await.err().expect("boot_with_env must fail on missing explicit .env");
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
    let rt = NativeRuntime::boot_with_env(&cfg, &svc2.logger("cordis"), Some(&BTreeMap::new())).await.expect("boot watched runtime");
    // Remove the watched explicit .env file to trigger a reload error.
    std::fs::remove_file(&env_path).unwrap();
    let logged = crate::common::wait_notified(&log_notify, Duration::from_secs(5), || {
      svc2.flush();
      std::fs::read_to_string(&log_path).is_ok_and(|text| text.contains("failed to reload .env files"))
    })
    .await;
    assert!(logged, "expected watcher to log .env reload error to {}", log_path.display());
    rt.shutdown().await;
  }
}
