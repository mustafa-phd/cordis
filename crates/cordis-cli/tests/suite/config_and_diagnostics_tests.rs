mod config_formats_and_overlay {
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
}

mod include {
  use std::collections::HashMap;
  use std::sync::{Arc, Mutex};

  use crate::common::{TempDir, obj};
  use cordis_cli::runtime::include::{ComponentMap, ConfigValue, Include, IncludeConfig, IncludeError, parse_fs_intercept};
  use cordis_core::{Component, Context, EffectOutput};
  use cordis_package_wasm::wasm_policy::is_forbidden_native_extension;

  #[tokio::test]
  async fn loads_yaml_overlays_env_and_refreshes() {
    let ws = TempDir::new("yaml-ov");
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
    let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), mode: Some("dev".into()), ..Default::default() }.with_env(Arc::new(env1)), comps).await.expect("start include");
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
    let ws = TempDir::new("json-reload");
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

    let initial = vec![obj([("id", ConfigValue::String("n1".into())), ("name", ConfigValue::String("counter".into())), ("config", obj([("count", ConfigValue::Int(1))]))])];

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
    let ws = TempDir::new("err-event");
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
    let ws = TempDir::new("isolate");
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
        r_c.lock().unwrap().push(c.realm_of("svc"));
        Ok(EffectOutput::None)
      }),
    );

    let (fs, _mount) = ws.local_fs();
    let inc = Include::start(ctx.clone(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.expect("start isolate");
    inc.settle().await.expect("settle");

    let recorded = realms.lock().unwrap().clone();
    assert_eq!(recorded.len(), 3);
    let root_realm = ctx.root().realm_of("svc");
    assert_ne!(recorded[0], root_realm);
    assert_eq!(recorded[1], recorded[2]);
    assert_ne!(recorded[0], recorded[1]);

    // Verify std:fs intercept parsing
    let fs_cfg = parse_fs_intercept(&ConfigValue::String("file:///tmp/sub".into())).expect("valid fs intercept");
    assert!(fs_cfg.base_url().is_some());

    inc.dispose().await.expect("dispose");
  }

  #[tokio::test]
  async fn children_order_stays_in_sync_across_reorders_and_mid_list_insertions() {
    let ws = TempDir::new("children-order");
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
    let ws_primary = TempDir::new("oversized-primary");
    ws_primary.write_file("cordis.yml", &oversized);
    let (fs1, _m1) = ws_primary.local_fs();
    let err1 = Include::start(Context::new(), fs1, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("oversized primary config must fail");
    assert!(matches!(err1, cordis_cli::runtime::include::IncludeError::InvalidConfig(_)), "expected InvalidConfig, got: {err1}");
    assert!(err1.to_string().contains("exceeding maximum allowed size"), "got: {err1}");

    // 2. Oversized overlay config file is rejected cleanly.
    let ws_overlay = TempDir::new("oversized-overlay");
    ws_overlay.write_file("cordis.yml", "[]\n");
    ws_overlay.write_file("cordis.local.yml", &oversized);
    let (fs2, _m2) = ws_overlay.local_fs();
    let err2 = Include::start(Context::new(), fs2, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("oversized overlay config must fail");
    assert!(matches!(err2, cordis_cli::runtime::include::IncludeError::InvalidConfig(_)), "expected InvalidConfig, got: {err2}");
    assert!(err2.to_string().contains("exceeding maximum allowed size"), "got: {err2}");
  }

  #[tokio::test]
  async fn include_watch_recovers_from_truncated_mid_write_yaml() {
    use std::time::Duration;

    let ws = TempDir::new("watch-mid-write");
    ws.write_file("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 1\n");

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
    assert!(matches!(err, cordis_cli::runtime::include::IncludeError::LoadReconcile(cordis_cli::runtime::include::LoadReconcileError::Yaml(_))), "expected YAML parse error, got: {err}");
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
    use std::time::Duration;

    let ws = TempDir::new("watch-atomic-rename");
    ws.write_file("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 10\n");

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
    use std::time::Duration;

    let ws = TempDir::new("watch-dispose-confirm");
    ws.write_file("cordis.yml", "- id: app\n  name: item\n");

    let ctx = Context::new();
    let comps = ComponentMap::new();
    comps.register("item", Component::new(|_| Ok(EffectOutput::None)));

    let (fs, _mount) = ws.local_fs();
    let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), watch: true, ..Default::default() }, comps).await.expect("start watch include");
    inc.settle().await.expect("settle");

    // Trigger a watch event that enters the retry/confirmation window, then immediately dispose.
    ws.write_file("cordis.yml", "- id: app\n  name: [broken");
    tokio::task::yield_now().await;

    tokio::time::timeout(Duration::from_millis(500), inc.dispose()).await.expect("dispose must exit promptly during active retry/confirmation window").expect("dispose ok");
  }

  #[tokio::test]
  async fn optional_fs_inject_starts_when_absent_confines_when_present_and_fails_closed_on_malformed_spec() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use cordis_fs::{Fs, FsProvider, LocalFs, PathInput};
    use url::Url;

    let ws = TempDir::new("opt-fs-inject");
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
    use std::sync::Mutex;

    use cordis_fs::{Fs, FsProvider, LocalFs, PathInput};
    use url::Url;

    let ws = TempDir::new("bare-opt-inject");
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
    let ws = TempDir::new("yaml-alias-bomb");
    ws.write_file("cordis.yml", &yaml);
    let (fs, _m) = ws.local_fs();
    let start = std::time::Instant::now();
    let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("YAML alias bomb must be rejected");
    assert!(start.elapsed() < std::time::Duration::from_secs(2), "YAML alias bomb must fail fast without cloning, took {:?}", start.elapsed());
    assert!(err.to_string().contains("YAML node limit exceeded"), "unexpected error: {err}");
  }

  mod group_tests {
    use std::sync::{Arc, Mutex};

    use cordis_cli::runtime::include::{ComponentMap, ConfigValue, GROUP_NAME, Group, build_spec_spawner};
    use cordis_core::{Component, Context, EffectOutput, FiberOptions};

    use crate::common::obj;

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

      let decl = |id: &str, label: &str| obj([("id", ConfigValue::String(id.into())), ("name", ConfigValue::String("worker".into())), ("config", obj([("label", ConfigValue::String(label.into()))]))]);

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

      let err = group
        .reconcile(vec![ConfigValue::Int(1), obj([("name", ConfigValue::String("a".into()))]), obj([("id", ConfigValue::String("dup".into()))]), obj([("id", ConfigValue::String("dup".into()))])])
        .expect_err("invalid group config must fail reconcile");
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
      let items = vec![obj([
        ("id", ConfigValue::String("nested".into())),
        ("name", ConfigValue::String(GROUP_NAME.into())),
        ("config", ConfigValue::Array(vec![obj([("id", ConfigValue::String("leaf1".into())), ("name", ConfigValue::String("leaf".into()))])])),
      ])];

      let fiber = ctx.use_component_with(group_comp, Arc::new(items), FiberOptions::default()).expect("mount group");
      fiber.await_active().await.expect("group active");
      ctx.flush().await;
      assert_eq!(*started.lock().unwrap(), 1);
      fiber.dispose().await.expect("dispose");
    }

    #[tokio::test]
    async fn group_apply_actions_preserves_order_and_handles_recreate() {
      use cordis_cli::runtime::include::GroupAction;

      let ctx = Context::new();
      let map = ComponentMap::new();
      map.register("worker", Component::new(|_| Ok(EffectOutput::None)));
      let group = Group::new(ctx.clone(), build_spec_spawner(map));

      let decl = |id: &str, v: i64| obj([("id", ConfigValue::String(id.into())), ("name", ConfigValue::String("worker".into())), ("config", obj([("v", ConfigValue::Int(v))]))]);

      group
        .apply_actions(&[
          GroupAction::Create { id: "c".into(), config: decl("c", 1) },
          GroupAction::Create { id: "a".into(), config: decl("a", 2) },
          GroupAction::Create { id: "b".into(), config: decl("b", 3) },
        ])
        .expect("initial creates");
      group.settle().await.expect("settle initial");
      let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
      assert_eq!(ids, vec!["c", "a", "b"]);

      // Remove middle item "a", update "b", and re-create "c" in one batch.
      group
        .apply_actions(&[
          GroupAction::Remove { id: "a".into() },
          GroupAction::Update { id: "b".into(), config: decl("b", 30) },
          GroupAction::Remove { id: "c".into() },
          GroupAction::Create { id: "c".into(), config: decl("c", 10) },
        ])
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
      use cordis_core::CoreError;

      let ctx = Context::new();
      let saw_group_meta = Arc::new(std::sync::atomic::AtomicBool::new(false));
      let saw_flag = Arc::clone(&saw_group_meta);

      let spawner: cordis_cli::runtime::include::SpecSpawner = Arc::new(move |child_ctx, _cfg| {
        let group = child_ctx.meta::<Group>("cordis.group").expect("cordis.group metadata must be present");
        let _ = group.child("existing");
        let _ = group.children();
        saw_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        child_ctx.use_component_with(Component::new(|_| Ok(EffectOutput::None)), Arc::new(()), FiberOptions::default()).map_err(|e| CoreError::custom(e.to_string()))
      });

      let group = Group::new(ctx.clone(), spawner);
      let decl = |id: &str| obj([("id", ConfigValue::String(id.into())), ("name", ConfigValue::String("noop".into()))]);

      group.reconcile(vec![decl("existing"), decl("second")]).expect("re-entrant spawner must not deadlock");
      group.settle().await.expect("settle");
      assert!(saw_group_meta.load(std::sync::atomic::Ordering::SeqCst));
      assert_eq!(group.children().len(), 2);
      group.dispose().await;
    }

    #[tokio::test]
    async fn group_mid_batch_spawner_failure_disposes_spawned_and_preserves_state() {
      use cordis_core::{CoreError, Fiber, FiberSnapshot};
      use std::sync::atomic::{AtomicUsize, Ordering};

      let ctx = Context::new();
      let setup_count = Arc::new(AtomicUsize::new(0));
      let disposed_count = Arc::new(AtomicUsize::new(0));
      let spawned_new_ok: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
      let setup_clone = Arc::clone(&setup_count);
      let disposed_clone = Arc::clone(&disposed_count);
      let spawned_clone = Arc::clone(&spawned_new_ok);

      let spawner: cordis_cli::runtime::include::SpecSpawner = Arc::new(move |child_ctx, cfg| {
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
      let decl = |id: &str| obj([("id", ConfigValue::String(id.into())), ("name", ConfigValue::String("worker".into()))]);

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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn group_concurrent_dispose_during_unlocked_spawn_disposes_late_fibers() {
      use cordis_core::{Fiber, FiberSnapshot};
      use std::sync::Barrier;
      use std::sync::atomic::{AtomicUsize, Ordering};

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

      let spawner: cordis_cli::runtime::include::SpecSpawner = Arc::new(move |child_ctx, _cfg| {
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
      let decl = obj([("id", ConfigValue::String("late".into())), ("name", ConfigValue::String("worker".into()))]);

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
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawn_decl_fiber_disposal_during_prev_teardown_skips_restart() {
      use std::sync::atomic::{AtomicUsize, Ordering};
      use tokio::sync::Notify;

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

      let decl = |v: i64| obj([("id", ConfigValue::String("w1".into())), ("name", ConfigValue::String("gated".into())), ("config", obj([("v", ConfigValue::Int(v))]))]);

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
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawn_decl_fiber_disposal_during_start_inner_disposes_late_child() {
      use cordis_core::{Fiber, FiberSnapshot};
      use std::sync::atomic::{AtomicUsize, Ordering};
      use tokio::sync::Notify;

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

      let decl = |v: i64| obj([("id", ConfigValue::String("w2".into())), ("name", ConfigValue::String("gated-start".into())), ("config", obj([("v", ConfigValue::Int(v))]))]);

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
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod diagnostics {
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
      let missing_sig_err =
        run_verify_ledger(&VerifyLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), sig_path: None, trust_keys: vec![pk_path.to_string_lossy().into_owned()] })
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
      let no_key_err = run_verify_ledger(&VerifyLedgerOptions {
        ledger_path: ledger_path.to_string_lossy().into_owned(),
        sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
        trust_keys: Vec::new(),
      })
      .expect_err("--sig without --trust-key must fail closed");
      assert!(no_key_err.contains("--trust-key"), "got: {no_key_err}");

      // 6. Untrusted public key fails closed.
      let other_sk = dir.path().join("other.sk");
      let other_pk = dir.path().join("other.pk");
      run_keygen(&KeygenOptions { out_secret: other_sk.to_string_lossy().into_owned(), out_public: other_pk.to_string_lossy().into_owned(), force: true }).expect("other keygen");
      let untrusted_err =
        run_verify_ledger(&VerifyLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), sig_path: None, trust_keys: vec![other_pk.to_string_lossy().into_owned()] })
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
}
