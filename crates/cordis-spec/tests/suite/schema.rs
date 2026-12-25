use std::collections::BTreeMap;

use cordis_spec::schema::{Field, MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, SchemaType};
use cordis_spec::value::ConfigValue;

const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

fn s_str() -> SchemaType {
  SchemaType::string()
}
fn s(v: &str) -> ConfigValue {
  ConfigValue::String(v.into())
}
fn obj(entries: impl IntoIterator<Item = (&'static str, ConfigValue)>) -> ConfigValue {
  ConfigValue::object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect::<Vec<_>>())
}

fn assert_err_contains(res: Result<(), cordis_spec::schema::SchemaError>, needle: &str) {
  let err = res.expect_err("expected validation failure");
  assert!(err.message.contains(needle), "expected error containing {needle:?}, got {err}");
}

#[test]
fn primitives_numbers_and_integers_validate_and_reject_invalid() {
  assert!(SchemaType::Boolean.validate(&ConfigValue::Bool(true)).is_ok());
  assert_err_contains(SchemaType::Boolean.validate(&ConfigValue::Int(1)), "expected boolean, got number");
  assert_err_contains(SchemaType::Boolean.validate(&ConfigValue::Null), "expected boolean, got null");

  // Number with bounds, NaN rejection, and integer flag.
  let num = SchemaType::Number { min: Some(0.0), max: Some(10.0), integer: false };
  assert!(num.validate(&ConfigValue::Int(5)).is_ok());
  assert!(num.validate(&ConfigValue::Float(9.5)).is_ok());
  assert_err_contains(num.validate(&ConfigValue::Float(-0.1)), "below the minimum");
  assert_err_contains(num.validate(&ConfigValue::Float(10.1)), "above the maximum");
  assert_err_contains(num.validate(&ConfigValue::Float(f64::NAN)), "expected finite number");
  assert_err_contains(num.validate(&ConfigValue::Float(f64::INFINITY)), "expected finite number");

  let num_int = SchemaType::Number { min: Some(0.0), max: Some(10.0), integer: true };
  assert!(num_int.validate(&ConfigValue::Int(4)).is_ok());
  assert!(num_int.validate(&ConfigValue::Float(4.0)).is_ok());
  assert_err_contains(num_int.validate(&ConfigValue::Float(4.5)), "expected integer");

  // Integer exact i64 & f64 boundary handling.
  let int_s = SchemaType::Integer { min: Some(-10), max: Some(10) };
  assert!(int_s.validate(&ConfigValue::Int(-10)).is_ok());
  assert!(int_s.validate(&ConfigValue::Float(10.0)).is_ok());
  assert_err_contains(int_s.validate(&ConfigValue::Float(3.25)), "expected integer");
  assert_err_contains(int_s.validate(&ConfigValue::Int(11)), "above the maximum");
  assert_err_contains(int_s.validate(&ConfigValue::Float(f64::NAN)), "expected finite number");
  assert_err_contains(int_s.validate(&ConfigValue::Float(9_223_372_036_854_775_808.0)), "outside 64-bit signed integer range");
}

#[test]
fn string_constraints_small_and_large_one_of() {
  // Unicode scalar count (not UTF-8 byte length).
  let st = SchemaType::String { min_len: Some(2), max_len: Some(4), one_of: None };
  assert!(st.validate(&s("hé")).is_ok());
  assert_err_contains(st.validate(&s("🚀")), "shorter than 2 chars");
  assert_err_contains(st.validate(&s("abcde")), "longer than 4 chars");

  // Small one_of (linear scan).
  let small = SchemaType::one_of(["red", "green", "blue"]);
  assert!(small.validate(&s("green")).is_ok());
  assert_err_contains(small.validate(&s("yellow")), "value must be one of");

  // Large one_of (>= 24 triggers indexed lookup cache).
  let large = SchemaType::one_of((0..40).map(|i| format!("opt_{i}")));
  assert!(large.validate(&s("opt_0")).is_ok());
  assert!(large.validate(&s("opt_39")).is_ok());
  assert_err_contains(large.validate(&s("opt_40")), "value must be one of");
}

#[test]
fn array_max_items_and_element_validation() {
  let arr = SchemaType::array(SchemaType::Integer { min: Some(0), max: None }).max_items(4).build();
  assert!(arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Int(2)])).is_ok());
  assert_err_contains(arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(1); 5])), "more than 4 items");
  assert_err_contains(arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(-1)])), "below the minimum");
}

#[test]
fn object_strict_lenient_defaults_and_wide_objects() {
  let schema = SchemaType::object()
    .field("host", s_str(), true)
    .field_with_default("port", SchemaType::Integer { min: Some(1), max: Some(65535) }, ConfigValue::Int(8080))
    .field("debug", SchemaType::Boolean, false)
    .build();

  let input = obj([("host", s("localhost"))]);
  assert!(schema.validate(&input).is_ok());
  let resolved = schema.resolve(&input).unwrap();
  assert_eq!(resolved.get("port"), Some(&ConfigValue::Int(8080)));
  assert_eq!(resolved.get("host"), Some(&s("localhost")));

  // Strict rejects unknown field.
  let extra = obj([("host", s("localhost")), ("extra", ConfigValue::Int(1))]);
  assert_err_contains(schema.validate(&extra), "unknown field \"extra\"");

  // Lenient preserves unknown field.
  let lenient = SchemaType::object().field("host", s_str(), true).lenient().build();
  let resolved_lenient = lenient.resolve(&extra).unwrap();
  assert_eq!(resolved_lenient.get("extra"), Some(&ConfigValue::Int(1)));

  // Wide object (128 fields) exercises indexed resolution and default injection.
  let mut builder = SchemaType::object();
  let mut input_entries = Vec::new();
  for i in 0..128_i64 {
    let name = format!("f{i:03}");
    if i % 2 == 0 {
      builder = builder.field(&name, SchemaType::Integer { min: None, max: None }, true);
      input_entries.push((name, ConfigValue::Int(i)));
    } else {
      builder = builder.field_with_default(&name, SchemaType::Integer { min: None, max: None }, ConfigValue::Int(i * 10));
    }
  }
  let wide = builder.build();
  let resolved_wide = wide.resolve(&ConfigValue::object(input_entries)).unwrap();
  assert_eq!(resolved_wide.as_object_ref().unwrap().len(), 128);
  assert_eq!(resolved_wide.get("f001"), Some(&ConfigValue::Int(10)));
  assert_eq!(resolved_wide.get("f126"), Some(&ConfigValue::Int(126)));
}

#[test]
fn map_optional_and_union_with_kind_mask_and_tagged_variants() {
  let map_s = SchemaType::map(SchemaType::integer_range(Some(0), None));
  assert!(map_s.validate(&obj([("a", ConfigValue::Int(1)), ("b", ConfigValue::Int(2))])).is_ok());
  let map_err = map_s.validate(&obj([("a", ConfigValue::Int(-1))])).unwrap_err();
  assert_eq!(map_err.path, "$.a");
  assert!(map_err.message.contains("below the minimum"), "unexpected map error: {map_err}");

  let opt_s = SchemaType::Boolean.optional();
  assert!(opt_s.validate(&ConfigValue::Null).is_ok());
  assert!(opt_s.validate(&ConfigValue::Bool(true)).is_ok());
  assert_err_contains(opt_s.validate(&ConfigValue::Int(0)), "expected boolean, got number");

  // 64-variant tagged union exercises kind-mask prefilter and variant dispatch.
  let variants: Vec<SchemaType> =
    (0..64).map(|i| SchemaType::object().field("kind", SchemaType::one_of([format!("v{i}")]), true).field_with_default("val", SchemaType::integer(), ConfigValue::Int(i)).build()).collect();
  let union_s = SchemaType::Union { variants };

  let matched = union_s.resolve(&obj([("kind", s("v63"))])).unwrap();
  assert_eq!(matched.get("val"), Some(&ConfigValue::Int(63)));
  assert_err_contains(union_s.validate(&s("wrong-kind")), "no union variant matched a string");
  assert_err_contains(union_s.validate(&obj([("kind", s("v999"))])), "no union variant matched a object");
}

#[test]
fn validation_depth_limit() {
  // Depth boundary: MAX_SCHEMA_DEPTH - 1 nested arrays succeeds, MAX_SCHEMA_DEPTH fails.
  let mut s_ok = SchemaType::Integer { min: None, max: None };
  let mut v_ok = ConfigValue::Int(1);
  for _ in 0..(MAX_SCHEMA_DEPTH - 1) {
    s_ok = SchemaType::array(s_ok).build();
    v_ok = ConfigValue::Array(vec![v_ok]);
  }
  assert!(s_ok.validate(&v_ok).is_ok());
  assert!(s_ok.resolve(&v_ok).is_ok());

  let s_deep = SchemaType::array(s_ok).build();
  let v_deep = ConfigValue::Array(vec![v_ok]);
  let err = s_deep.validate(&v_deep).unwrap_err();
  assert!(err.message.contains("depth"), "unexpected error: {err}");
}

#[test]
fn json_schema_draft_2020_12_emission_all_variants_and_depth_guard() {
  let doc = SchemaType::Boolean.to_json_schema(Some("Flag"), Some("Toggle"));
  assert_eq!(doc.get("$schema"), Some(&s(DRAFT_2020_12)));
  assert_eq!(doc.get("title"), Some(&s("Flag")));
  assert_eq!(doc.get("description"), Some(&s("Toggle")));
  assert_eq!(doc.get("type"), Some(&s("boolean")));

  // Object with strict=true -> additionalProperties: false, required, default, description.
  let obj_s = SchemaType::object()
    .field("host", SchemaType::String { min_len: Some(1), max_len: Some(255), one_of: None }, true)
    .field_with_default("mode", SchemaType::one_of(["a", "b"]), s("a"))
    .with_description("Execution mode")
    .build();
  let js = obj_s.to_json_schema(None, None);
  assert_eq!(js.get("type"), Some(&s("object")));
  assert_eq!(js.get("additionalProperties"), Some(&ConfigValue::Bool(false)));
  assert_eq!(js.get("required"), Some(&ConfigValue::Array(vec![s("host")])));
  let mode_prop = js.get("properties").unwrap().get("mode").unwrap();
  assert_eq!(mode_prop.get("default"), Some(&s("a")));
  assert_eq!(mode_prop.get("description"), Some(&s("Execution mode")));
  assert_eq!(mode_prop.get("enum"), Some(&ConfigValue::Array(vec![s("a"), s("b")])));

  // Map, Array, Optional, Union.
  let map_js = SchemaType::map(SchemaType::integer_range(Some(0), Some(10))).to_json_schema(None, None);
  assert_eq!(map_js.get("additionalProperties").unwrap().get("type"), Some(&s("integer")));

  let arr_js = SchemaType::array(s_str()).max_items(5).build().to_json_schema(None, None);
  assert_eq!(arr_js.get("maxItems"), Some(&ConfigValue::Int(5)));

  let union_js = SchemaType::Union { variants: vec![s_str(), SchemaType::Boolean] }.to_json_schema(None, None);
  assert_eq!(union_js.get("anyOf").unwrap().as_array().unwrap().len(), 2);

  // Nested schema past MAX_SCHEMA_DEPTH degrades gracefully without stack overflow.
  let mut deep = SchemaType::Boolean;
  for _ in 0..(MAX_SCHEMA_DEPTH + 5) {
    deep = deep.optional();
  }
  let deep_js = deep.to_json_schema(None, None);
  assert_eq!(deep_js.get("$schema"), Some(&s(DRAFT_2020_12)));

  // SchemaType::name sanity.
  let mut fields = BTreeMap::new();
  fields.insert("k".to_owned(), Field::new(SchemaType::Boolean, false));
  assert_eq!(SchemaType::Object { fields, strict: false }.name(), "object");
}

#[test]
fn concise_schema_builders_field_description_and_object_helpers() {
  // Field::with_description attaches metadata cleanly.
  let field = Field::new(SchemaType::string(), true).with_description("Service host");
  assert_eq!(field.description.as_deref(), Some("Service host"));

  // one_of preserves variant order in validation and JSON Schema emission.
  let mode = SchemaType::one_of(["fast", "balanced", "strict"]);
  assert!(mode.validate(&s("balanced")).is_ok());
  assert_err_contains(mode.validate(&s("unknown")), "value must be one of");
  let mode_js = mode.to_json_schema(None, None);
  assert_eq!(mode_js.get("enum"), Some(&ConfigValue::Array(vec![s("fast"), s("balanced"), s("strict")])));

  // Open and closed numeric ranges (integer_range & number_range).
  let int_closed = SchemaType::integer_range(Some(1), Some(10));
  assert!(int_closed.validate(&ConfigValue::Int(1)).is_ok());
  assert!(int_closed.validate(&ConfigValue::Int(10)).is_ok());
  assert_err_contains(int_closed.validate(&ConfigValue::Int(0)), "below the minimum");
  assert_err_contains(int_closed.validate(&ConfigValue::Int(11)), "above the maximum");
  let int_lower = SchemaType::integer_range(Some(0), None);
  assert!(int_lower.validate(&ConfigValue::Int(i64::MAX)).is_ok());
  assert_err_contains(int_lower.validate(&ConfigValue::Int(-1)), "below the minimum");
  let int_lower_js = int_lower.to_json_schema(None, None);
  assert_eq!(int_lower_js.get("minimum"), Some(&ConfigValue::Int(0)));
  assert_eq!(int_lower_js.get("maximum"), None);

  let num_upper = SchemaType::number_range(None, Some(1.5));
  assert!(num_upper.validate(&ConfigValue::Float(-100.25)).is_ok());
  assert!(num_upper.validate(&ConfigValue::Float(1.5)).is_ok());
  assert_err_contains(num_upper.validate(&ConfigValue::Float(1.51)), "above the maximum");
  let num_upper_js = num_upper.to_json_schema(None, None);
  assert_eq!(num_upper_js.get("minimum"), None);
  assert_eq!(num_upper_js.get("maximum"), Some(&ConfigValue::Float(1.5)));

  // SchemaType::optional works both as associated function and method syntax.
  let opt_a = SchemaType::optional(SchemaType::boolean());
  let opt_b = SchemaType::boolean().optional();
  assert_eq!(opt_a, opt_b);
  assert!(opt_b.validate(&ConfigValue::Null).is_ok());
  assert!(opt_b.validate(&ConfigValue::Bool(false)).is_ok());
  assert_err_contains(opt_b.validate(&ConfigValue::Int(1)), "expected boolean, got number");

  // map, array, union, required_field, optional_field + chained with_default / with_description.
  let schema = SchemaType::object()
    .required_field("name", SchemaType::string())
    .with_description("Plugin name")
    .optional_field("enabled", SchemaType::boolean())
    .with_default(ConfigValue::Bool(true))
    .with_description("Enable plugin")
    .optional_field("retries", SchemaType::integer_range(Some(0), Some(5)))
    .with_default(ConfigValue::Int(2))
    .optional_field("ratio", SchemaType::number())
    .optional_field("count", SchemaType::integer())
    .optional_field("mode", mode)
    .with_default(s("balanced"))
    .optional_field("tags", SchemaType::array(SchemaType::string()).max_items(4).build())
    .optional_field("labels", SchemaType::map(SchemaType::string().optional()))
    .optional_field("target", SchemaType::union([SchemaType::string(), SchemaType::integer()]))
    .build();

  let input = obj([("name", s("demo")), ("labels", obj([("env", s("prod")), ("note", ConfigValue::Null)])), ("target", ConfigValue::Int(42))]);
  assert!(schema.validate(&input).is_ok());
  let resolved = schema.resolve(&input).unwrap();
  assert_eq!(resolved.get("enabled"), Some(&ConfigValue::Bool(true)));
  assert_eq!(resolved.get("retries"), Some(&ConfigValue::Int(2)));
  assert_eq!(resolved.get("mode"), Some(&s("balanced")));

  // Missing required field fails.
  assert_err_contains(schema.validate(&obj([])), "missing required field \"name\"");

  // JSON Schema reflects required_field, optional_field, defaults, descriptions, map, and union.
  let js = schema.to_json_schema(Some("Demo"), None);
  assert_eq!(js.get("required"), Some(&ConfigValue::Array(vec![s("name")])));
  let props = js.get("properties").unwrap();
  assert_eq!(props.get("name").unwrap().get("description"), Some(&s("Plugin name")));
  assert_eq!(props.get("enabled").unwrap().get("default"), Some(&ConfigValue::Bool(true)));
  assert_eq!(props.get("enabled").unwrap().get("description"), Some(&s("Enable plugin")));
  assert_eq!(props.get("target").unwrap().get("anyOf").unwrap().as_array().unwrap().len(), 2);
  assert_eq!(props.get("labels").unwrap().get("additionalProperties").unwrap().get("anyOf").unwrap().as_array().unwrap().len(), 2);
}

#[test]
fn path_stack_depths_16_and_17_formatting_and_union_truncation() {
  for depth in [16usize, 17usize] {
    // Build a mixed object/array schema and matching value of exact depth `depth` with an invalid leaf.
    let mut leaf_schema = SchemaType::integer_range(Some(10), None);
    let mut bad_val = ConfigValue::Int(1);
    let mut ok_val = ConfigValue::Int(42);
    let mut segs = Vec::with_capacity(depth);
    for level in (0..depth).rev() {
      if level % 2 == 0 {
        let key = format!("k{level}");
        leaf_schema = SchemaType::object().required_field(&key, leaf_schema).build();
        bad_val = ConfigValue::object(vec![(key.clone(), bad_val)]);
        ok_val = ConfigValue::object(vec![(key.clone(), ok_val)]);
        segs.push(format!(".{key}"));
      } else {
        leaf_schema = SchemaType::array(leaf_schema).build();
        bad_val = ConfigValue::Array(vec![bad_val]);
        ok_val = ConfigValue::Array(vec![ok_val]);
        segs.push("[0]".to_owned());
      }
    }
    segs.reverse();
    let expected_path = format!("${}", segs.concat());

    assert!(leaf_schema.validate(&ok_val).is_ok());
    let err = leaf_schema.validate(&bad_val).unwrap_err();
    assert_eq!(err.path, expected_path);
    assert!(err.message.contains("below the minimum 10"), "unexpected error: {err}");

    // Union branch 1 fails at depth 16/17; path stack must truncate cleanly before trying branch 2.
    let mut alt_schema = SchemaType::integer_range(Some(1), Some(5));
    for level in (0..depth).rev() {
      alt_schema = if level % 2 == 0 { SchemaType::object().required_field(&format!("k{level}"), alt_schema).build() } else { SchemaType::array(alt_schema).build() };
    }
    let union_pass = SchemaType::union(vec![leaf_schema.clone(), alt_schema]);
    assert!(union_pass.validate(&bad_val).is_ok());

    // When both union branches fail at depth 16/17, both reported reasons carry exact untruncated/uncorrupted paths.
    let mut alt_fail = SchemaType::integer_range(Some(100), None);
    for level in (0..depth).rev() {
      alt_fail = if level % 2 == 0 { SchemaType::object().required_field(&format!("k{level}"), alt_fail).build() } else { SchemaType::array(alt_fail).build() };
    }
    let union_fail = SchemaType::union(vec![leaf_schema, alt_fail]);
    let uerr = union_fail.validate(&bad_val).unwrap_err();
    assert_eq!(uerr.path, "$");
    assert!(uerr.message.contains(&format!("{expected_path}: 1 is below the minimum 10")), "missing first branch path: {uerr}");
    assert!(uerr.message.contains(&format!("{expected_path}: 1 is below the minimum 100")), "missing second branch path: {uerr}");
  }
}

#[test]
fn union_default_resolution_and_tag_default_exclusion() {
  // Union branch containing a required field with a default must resolve accurately (not fail probe or emit empty reasons).
  let v_defaulted_req = SchemaType::object().required_field("port", SchemaType::integer_range(Some(1), Some(65535))).with_default(ConfigValue::Int(8080)).required_field("host", s_str()).build();
  let v_alt = SchemaType::object().required_field("socket", s_str()).build();
  let u = SchemaType::union([v_defaulted_req, v_alt]);

  let input = obj([("host", s("localhost"))]);
  // validate() has RESOLVE=false so missing required "port" fails, while resolve() fills the default.
  assert!(u.validate(&input).is_err());
  let resolved = u.resolve(&input).unwrap();
  assert_eq!(resolved.get("host"), Some(&s("localhost")));
  assert_eq!(resolved.get("port"), Some(&ConfigValue::Int(8080)));

  // Failing resolve() on union must still emit non-empty diagnostic reasons.
  let bad = u.resolve(&obj([("host", ConfigValue::Int(99))])).unwrap_err();
  assert!(bad.message.contains("expected string, got number"), "missing diagnostic reason: {bad}");
  assert!(bad.message.contains("missing required field \"socket\""), "missing alt reason: {bad}");

  // Defaulted discriminator-like field MUST NOT be misclassified as a tag field.
  let tag_a = SchemaType::object().required_field("kind", SchemaType::one_of(["a"])).with_default(s("a")).optional_field("x", SchemaType::integer()).build();
  let tag_b = SchemaType::object().required_field("kind", SchemaType::one_of(["b"])).required_field("y", SchemaType::integer()).build();
  let u_tag_default = SchemaType::union([tag_a, tag_b]);

  // Input omits "kind": must still match tag_a via default injection instead of being rejected by tag dispatch.
  let resolved_default_tag = u_tag_default.resolve(&obj([("x", ConfigValue::Int(7))])).unwrap();
  assert_eq!(resolved_default_tag.get("kind"), Some(&s("a")));
  assert_eq!(resolved_default_tag.get("x"), Some(&ConfigValue::Int(7)));

  // Explicit "kind": "b" still matches tag_b.
  let resolved_b = u_tag_default.resolve(&obj([("kind", s("b")), ("y", ConfigValue::Int(9))])).unwrap();
  assert_eq!(resolved_b.get("kind"), Some(&s("b")));
  assert_eq!(resolved_b.get("y"), Some(&ConfigValue::Int(9)));

  // Nested union containing defaulted required object field resolves in single pass without corruption.
  let nested = SchemaType::union([SchemaType::Boolean, u]);
  let resolved_nested = nested.resolve(&input).unwrap();
  assert_eq!(resolved_nested.get("port"), Some(&ConfigValue::Int(8080)));

  // Invalid default inside a union branch fails cleanly with diagnostic reason.
  let bad_def = SchemaType::union([SchemaType::object().required_field("n", SchemaType::integer_range(Some(10), None)).with_default(ConfigValue::Int(1)).build(), SchemaType::Boolean]);
  let bad_def_err = bad_def.resolve(&obj([])).unwrap_err();
  assert!(bad_def_err.message.contains("below the minimum 10"), "unexpected error: {bad_def_err}");
}

#[test]
fn union_kind_mask_and_tag_dispatch_cache_across_array_items() {
  // 64-variant discriminated union evaluated across 200 array items exercises cached UnionPlan + O(1) tag dispatch.
  let variants: Vec<SchemaType> =
    (0..64).map(|i| SchemaType::object().required_field("kind", SchemaType::one_of([format!("v{i}")])).field_with_default("val", SchemaType::integer(), ConfigValue::Int(i)).build()).collect();
  let arr_schema = SchemaType::array(SchemaType::union(variants)).build();

  let items: Vec<ConfigValue> = (0..200).map(|i| obj([("kind", s(&format!("v{}", i % 64)))])).collect();
  let resolved = arr_schema.resolve(&ConfigValue::Array(items)).unwrap();
  let out = resolved.as_array().unwrap();
  assert_eq!(out.len(), 200);
  for (i, item) in out.iter().enumerate() {
    assert_eq!(item.get("val"), Some(&ConfigValue::Int((i % 64) as i64)));
  }

  // Wrong kind in array element is rejected immediately via cached all_mask.
  let err = arr_schema.validate(&ConfigValue::Array(vec![obj([("kind", s("v0"))]), s("not-an-object")])).unwrap_err();
  assert_eq!(err.path, "$[1]");
  assert!(err.message.contains("no union variant matched a string"), "unexpected error: {err}");

  // Missing tag in discriminated union fails with clear diagnostic.
  let err_missing = arr_schema.validate(&ConfigValue::Array(vec![obj([])])).unwrap_err();
  assert_eq!(err_missing.path, "$[0]");
  assert!(err_missing.message.contains("missing required field \"kind\""), "unexpected error: {err_missing}");

  // Unknown tag value in discriminated union fails with clear diagnostic.
  let err_unknown = arr_schema.validate(&ConfigValue::Array(vec![obj([("kind", s("nope"))])])).unwrap_err();
  assert_eq!(err_unknown.path, "$[0]");
  assert!(err_unknown.message.contains("value must be one of"), "unexpected error: {err_unknown}");
}

#[test]
fn object_composition_helpers_extend_merge_pick_omit_partial_required() {
  let base =
    SchemaType::object().required_field("host", s_str()).optional_field("port", SchemaType::integer()).with_default(ConfigValue::Int(8080)).optional_field("debug", SchemaType::Boolean).build();

  // extend adds new fields and overrides existing ones while preserving strictness.
  let extended = base.clone().extend([("tls", Field::new(SchemaType::Boolean, true)), ("port", Field::new(SchemaType::integer_range(Some(1), Some(65535)), true))]);
  assert!(extended.validate(&obj([("host", s("a")), ("port", ConfigValue::Int(443)), ("tls", ConfigValue::Bool(true))])).is_ok());
  assert_err_contains(extended.validate(&obj([("host", s("a")), ("port", ConfigValue::Int(443))])), "missing required field \"tls\"");
  assert_err_contains(extended.validate(&obj([("host", s("a")), ("port", ConfigValue::Int(0)), ("tls", ConfigValue::Bool(true))])), "below the minimum 1");

  // merge combines two object schemas, right-hand overrides fields and strictness.
  let rhs = SchemaType::object().required_field("region", s_str()).lenient().build();
  let merged = base.clone().merge(rhs);
  assert!(merged.validate(&obj([("host", s("a")), ("region", s("us")), ("extra", ConfigValue::Bool(false))])).is_ok());
  assert_err_contains(merged.validate(&obj([("host", s("a"))])), "missing required field \"region\"");

  // pick retains only specified fields.
  let picked = base.clone().pick(["host", "port"]);
  assert!(picked.validate(&obj([("host", s("a"))])).is_ok());
  assert_err_contains(picked.validate(&obj([("host", s("a")), ("debug", ConfigValue::Bool(true))])), "unknown field \"debug\"");

  // omit removes specified fields.
  let omitted = base.clone().omit(["host"]);
  assert!(omitted.validate(&obj([])).is_ok());
  assert_err_contains(omitted.validate(&obj([("host", s("a"))])), "unknown field \"host\"");

  // partial makes all fields optional while preserving defaults.
  let partial = base.clone().partial();
  assert!(partial.validate(&obj([])).is_ok());
  let resolved_partial = partial.resolve(&obj([])).unwrap();
  assert_eq!(resolved_partial.get("port"), Some(&ConfigValue::Int(8080)));

  // required makes all fields required.
  let all_req = base.required();
  assert_err_contains(all_req.validate(&obj([("host", s("a"))])), "missing required field");
  assert!(all_req.validate(&obj([("host", s("a")), ("port", ConfigValue::Int(80)), ("debug", ConfigValue::Bool(false))])).is_ok());

  // Non-object schemas are unchanged (no-op).
  assert_eq!(SchemaType::Boolean.extend([("k", Field::new(s_str(), true))]), SchemaType::Boolean);
  assert_eq!(SchemaType::Boolean.merge(SchemaType::object().build()), SchemaType::Boolean);
  assert_eq!(SchemaType::Boolean.pick(["k"]), SchemaType::Boolean);
  assert_eq!(SchemaType::Boolean.omit(["k"]), SchemaType::Boolean);
  assert_eq!(SchemaType::Boolean.partial(), SchemaType::Boolean);
  assert_eq!(SchemaType::Boolean.required(), SchemaType::Boolean);
}

#[test]
fn depth_limit_boundaries_and_validate_resolve_parity() {
  // Helper to wrap a schema/value with `depth` layers of a container.
  let wrap_array = |mut sch: SchemaType, mut val: ConfigValue, depth: usize| {
    for _ in 0..depth {
      sch = SchemaType::array(sch).build();
      val = ConfigValue::Array(vec![val]);
    }
    (sch, val)
  };
  let wrap_object = |mut sch: SchemaType, mut val: ConfigValue, depth: usize| {
    for _ in 0..depth {
      sch = SchemaType::object().required_field("n", sch).build();
      val = obj([("n", val)]);
    }
    (sch, val)
  };
  let wrap_map = |mut sch: SchemaType, mut val: ConfigValue, depth: usize| {
    for _ in 0..depth {
      sch = SchemaType::map(sch);
      val = obj([("k", val)]);
    }
    (sch, val)
  };

  // Array, Object, and Map: MAX_SCHEMA_DEPTH - 1 succeeds; MAX_SCHEMA_DEPTH and MAX_SCHEMA_DEPTH + 1 fail identically in validate() and resolve().
  for wrap in [wrap_array, wrap_object, wrap_map] {
    let (ok_s, ok_v) = wrap(SchemaType::integer(), ConfigValue::Int(7), MAX_SCHEMA_DEPTH - 1);
    assert!(ok_s.validate(&ok_v).is_ok());
    assert_eq!(ok_s.resolve(&ok_v).unwrap(), ok_v);

    for over in [MAX_SCHEMA_DEPTH, MAX_SCHEMA_DEPTH + 1] {
      let (deep_s, deep_v) = wrap(SchemaType::integer(), ConfigValue::Int(7), over);
      let v_err = deep_s.validate(&deep_v).unwrap_err();
      let r_err = deep_s.resolve(&deep_v).unwrap_err();
      assert_eq!(v_err, r_err);
      assert!(v_err.message.contains(&format!("nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")), "unexpected depth error: {v_err}");
    }
  }

  // Optional wrapper chain: MAX_SCHEMA_DEPTH - 1 succeeds for non-null; MAX_SCHEMA_DEPTH fails even for Null when wrapped in arrays.
  let mut opt_ok = SchemaType::integer();
  for _ in 0..(MAX_SCHEMA_DEPTH - 1) {
    opt_ok = opt_ok.optional();
  }
  assert!(opt_ok.validate(&ConfigValue::Int(3)).is_ok());
  assert_eq!(opt_ok.resolve(&ConfigValue::Int(3)).unwrap(), ConfigValue::Int(3));
  let opt_deep = opt_ok.optional();
  assert_eq!(opt_deep.validate(&ConfigValue::Int(3)).unwrap_err(), opt_deep.resolve(&ConfigValue::Int(3)).unwrap_err());
  let (arr_opt_at_limit, arr_null_at_limit) = wrap_array(SchemaType::integer().optional(), ConfigValue::Null, MAX_SCHEMA_DEPTH);
  let v_null_err = arr_opt_at_limit.validate(&arr_null_at_limit).unwrap_err();
  let r_null_err = arr_opt_at_limit.resolve(&arr_null_at_limit).unwrap_err();
  assert_eq!(v_null_err, r_null_err);
  assert!(v_null_err.message.contains("nesting depth exceeded"));

  // Union at depth MAX_SCHEMA_DEPTH - 1 hits `at_limit = d + 1 >= MAX_SCHEMA_DEPTH`: validate() and resolve() fail identically.
  let leaf_union = SchemaType::union([SchemaType::integer(), SchemaType::string()]);
  let (u_ok, v_u_ok) = wrap_array(leaf_union.clone(), ConfigValue::Int(1), MAX_SCHEMA_DEPTH - 2);
  assert!(u_ok.validate(&v_u_ok).is_ok());
  assert_eq!(u_ok.resolve(&v_u_ok).unwrap(), v_u_ok);

  let (u_limit, v_u_limit) = wrap_array(leaf_union, ConfigValue::Int(1), MAX_SCHEMA_DEPTH - 1);
  let uv_err = u_limit.validate(&v_u_limit).unwrap_err();
  let ur_err = u_limit.resolve(&v_u_limit).unwrap_err();
  assert_eq!(uv_err, ur_err);
  assert!(uv_err.message.contains("nesting depth exceeded"), "unexpected union depth error: {uv_err}");

  // Object default at depth MAX_SCHEMA_DEPTH - 2 resolves cleanly; at MAX_SCHEMA_DEPTH - 1, default evaluation crosses MAX_SCHEMA_DEPTH.
  let defaulted_leaf = SchemaType::object().field_with_default("def", SchemaType::integer(), ConfigValue::Int(9)).build();
  let (d_ok, v_d_ok) = wrap_object(defaulted_leaf.clone(), obj([]), MAX_SCHEMA_DEPTH - 2);
  assert!(d_ok.validate(&v_d_ok).is_ok());
  assert!(d_ok.resolve(&v_d_ok).is_ok());

  let (d_over, v_d_over) = wrap_object(defaulted_leaf, obj([]), MAX_SCHEMA_DEPTH - 1);
  assert!(d_over.validate(&v_d_over).is_ok());
  let def_err = d_over.resolve(&v_d_over).unwrap_err();
  assert!(def_err.path.ends_with(".def"), "expected default field path, got: {def_err}");
  assert!(def_err.message.contains("nesting depth exceeded"), "unexpected default depth error: {def_err}");
}

#[test]
fn silent_union_probing_no_default_or_error_leakage_and_reason_cap() {
  // 1. Earlier failing branch with top-level and nested defaults MUST NOT leak defaults into winning later branch.
  let failing_branch = SchemaType::object()
    .field_with_default("leaked_a", SchemaType::integer(), ConfigValue::Int(111))
    .field_with_default("leaked_b", SchemaType::string(), s("ghost"))
    .optional_field("nested", SchemaType::object().field_with_default("inner_leaked", SchemaType::integer(), ConfigValue::Int(222)).required_field("v", SchemaType::integer()).build())
    .required_field("z", SchemaType::integer_range(Some(100), None))
    .build();
  let winning_branch = SchemaType::object()
    .optional_field("nested", SchemaType::object().required_field("v", SchemaType::integer()).build())
    .required_field("z", SchemaType::integer_range(Some(0), Some(10)))
    .field_with_default("winner_def", SchemaType::string(), s("ok"))
    .build();
  let union_defaults = SchemaType::union([failing_branch, winning_branch]);

  let input = obj([("nested", obj([("v", ConfigValue::Int(1))])), ("z", ConfigValue::Int(5))]);
  assert!(union_defaults.validate(&input).is_ok());
  let resolved = union_defaults.resolve(&input).unwrap();
  assert_eq!(resolved.get("leaked_a"), None);
  assert_eq!(resolved.get("leaked_b"), None);
  assert_eq!(resolved.get("nested").unwrap().get("inner_leaked"), None);
  assert_eq!(resolved.get("z"), Some(&ConfigValue::Int(5)));
  assert_eq!(resolved.get("winner_def"), Some(&s("ok")));
  assert_eq!(resolved.as_object_ref().unwrap().len(), 3);

  // 2. SILENT fast-path (strict && entries.len() > fields.len()) and deep branch failures do not leak errors or corrupt paths.
  let b_short_strict = SchemaType::object().required_field("only", SchemaType::integer()).build();
  let b_deep_fail = SchemaType::object().required_field("a", SchemaType::array(SchemaType::integer_range(Some(10), None)).build()).required_field("b", s_str()).build();
  let b_deep_win = SchemaType::object().required_field("a", SchemaType::array(SchemaType::integer_range(Some(0), Some(5))).build()).required_field("b", s_str()).build();
  let u_probe = SchemaType::union([b_short_strict, b_deep_fail, b_deep_win]);

  let pass_input = obj([("a", ConfigValue::Array(vec![ConfigValue::Int(3)])), ("b", s("hi"))]);
  assert!(u_probe.validate(&pass_input).is_ok());
  assert_eq!(u_probe.resolve(&pass_input).unwrap(), pass_input);

  // When all branches fail, validate() and resolve() produce identical diagnostics with uncorrupted paths.
  let fail_input = obj([("a", ConfigValue::Array(vec![ConfigValue::Int(7)])), ("b", s("hi"))]);
  let v_err = u_probe.validate(&fail_input).unwrap_err();
  let r_err = u_probe.resolve(&fail_input).unwrap_err();
  assert_eq!(v_err, r_err);
  assert_eq!(v_err.path, "$");
  assert!(v_err.message.contains("missing required field \"only\""), "missing strict branch diagnostic: {v_err}");
  assert!(v_err.message.contains("$.a[0]: 7 is below the minimum 10"), "missing second branch path: {v_err}");
  assert!(v_err.message.contains("$.a[0]: 7 is above the maximum 5"), "missing third branch path: {v_err}");

  // 3. Nested union probing inside an object does not corrupt EvalCtx path segments for subsequent sibling fields.
  let outer = SchemaType::object().required_field("item", u_probe).required_field("after", SchemaType::integer_range(Some(10), None)).build();
  let sibling_fail = obj([("item", pass_input), ("after", ConfigValue::Int(1))]);
  let sv_err = outer.validate(&sibling_fail).unwrap_err();
  let sr_err = outer.resolve(&sibling_fail).unwrap_err();
  assert_eq!(sv_err, sr_err);
  assert_eq!(sv_err.path, "$.after");
  assert!(sv_err.message.contains("below the minimum 10"), "unexpected sibling error: {sv_err}");

  // 4. Union with >8 failing branches caps diagnostic reasons at MAX_UNION_REASONS (8) identically in validate() and resolve().
  let capped_variants: Vec<SchemaType> = (0..12_i64).map(|i| SchemaType::object().required_field("x", SchemaType::integer_range(Some(100 + i), None)).build()).collect();
  let capped_union = SchemaType::union(capped_variants);
  let capped_in = obj([("x", ConfigValue::Int(1))]);
  let cv_err = capped_union.validate(&capped_in).unwrap_err();
  let cr_err = capped_union.resolve(&capped_in).unwrap_err();
  assert_eq!(cv_err, cr_err);
  assert_eq!(cv_err.path, "$");
  assert!(cv_err.message.contains("below the minimum 100"), "missing first reason: {cv_err}");
  assert!(cv_err.message.contains("below the minimum 107"), "missing eighth reason: {cv_err}");
  assert!(!cv_err.message.contains("below the minimum 108"), "ninth reason should be capped: {cv_err}");
  assert!(cv_err.message.ends_with("; ... and 4 more)"), "missing cap suffix: {cv_err}");
}

#[test]
fn json_schema_round_trip_all_variants_and_validate_resolve_parity() {
  let complex = SchemaType::object()
    .required_field("flag", SchemaType::boolean())
    .with_description("Feature toggle")
    .optional_field("ratio", SchemaType::number_range(Some(-1.5), Some(99.5)))
    .with_default(ConfigValue::Float(0.5))
    .required_field("port", SchemaType::integer_range(Some(1), Some(65535)))
    .optional_field("name", SchemaType::String { min_len: Some(2), max_len: Some(16), one_of: None })
    .optional_field("mode", SchemaType::one_of(["fast", "balanced", "strict"]))
    .with_default(s("balanced"))
    .with_description("Execution mode")
    .optional_field("tags", SchemaType::array(SchemaType::string()).max_items(4).build())
    .optional_field("labels", SchemaType::map(SchemaType::integer_range(Some(0), Some(100))))
    .optional_field("nickname", SchemaType::string().optional())
    .optional_field("target", SchemaType::union([SchemaType::string(), SchemaType::integer_range(Some(0), None)]))
    .optional_field("extra_bag", SchemaType::object().optional_field("k", SchemaType::boolean()).lenient().build())
    .build();

  // Exact structural round-trip for every variant.
  let exported = complex.to_json_schema(Some("Complex"), Some("Round-trip test"));
  let imported = SchemaType::from_json_schema(&exported).unwrap();
  assert_eq!(imported, complex);

  // Validate and resolve produce identical results before and after round-trip.
  let valid_input = obj([
    ("flag", ConfigValue::Bool(true)),
    ("port", ConfigValue::Int(8080)),
    ("name", s("cordis")),
    ("tags", ConfigValue::Array(vec![s("a"), s("b")])),
    ("labels", obj([("cpu", ConfigValue::Int(50))])),
    ("nickname", ConfigValue::Null),
    ("target", ConfigValue::Int(42)),
    ("extra_bag", obj([("k", ConfigValue::Bool(false)), ("unknown", s("kept"))])),
  ]);
  assert!(complex.validate(&valid_input).is_ok());
  assert!(imported.validate(&valid_input).is_ok());
  assert_eq!(imported.resolve(&valid_input).unwrap(), complex.resolve(&valid_input).unwrap());

  // Invalid inputs fail with identical SchemaError.
  let bad_inputs = [
    obj([("flag", ConfigValue::Bool(true)), ("port", ConfigValue::Int(0))]),
    obj([("flag", ConfigValue::Bool(true)), ("port", ConfigValue::Int(80)), ("unknown_top", ConfigValue::Int(1))]),
    obj([("flag", ConfigValue::Bool(true)), ("port", ConfigValue::Int(80)), ("name", s("x"))]),
    obj([("flag", ConfigValue::Bool(true)), ("port", ConfigValue::Int(80)), ("labels", obj([("cpu", ConfigValue::Int(101))]))]),
  ];
  for bad in &bad_inputs {
    assert_eq!(imported.validate(bad), complex.validate(bad));
  }

  // Standalone primitive/container variants including Number { integer: true } -> Integer parity.
  let num_int = SchemaType::Number { min: Some(0.0), max: Some(10.0), integer: true };
  let num_int_rt = SchemaType::from_json_schema(&num_int.to_json_schema(None, None)).unwrap();
  assert_eq!(num_int_rt, SchemaType::Integer { min: Some(0), max: Some(10) });
  assert!(num_int_rt.validate(&ConfigValue::Int(5)).is_ok());
  assert!(num_int_rt.validate(&ConfigValue::Float(5.0)).is_ok());
  assert!(num_int_rt.validate(&ConfigValue::Float(5.5)).is_err());

  for standalone in [
    SchemaType::Boolean,
    SchemaType::number(),
    SchemaType::integer(),
    SchemaType::string(),
    SchemaType::array(SchemaType::boolean()).build(),
    SchemaType::map(SchemaType::string().optional()),
    SchemaType::boolean().optional(),
    SchemaType::union([SchemaType::boolean(), SchemaType::string()]),
    SchemaType::object().build(),
    SchemaType::object().lenient().build(),
  ] {
    let rt = SchemaType::from_json_schema(&standalone.to_json_schema(None, None)).unwrap();
    assert_eq!(rt, standalone);
  }
}

#[test]
fn json_schema_import_schemars_defs_ref_oneof_const_and_nullables() {
  // Representative schemars Draft 2020-12 schema with $defs, $ref (including DAG reuse & RFC 6901 escapes),
  // oneOf + const discriminated union, nullable type arrays, 2-branch anyOf/oneOf nullables, and defaults.
  let doc = obj([
    ("$schema", s(DRAFT_2020_12)),
    ("type", s("object")),
    ("additionalProperties", ConfigValue::Bool(false)),
    (
      "$defs",
      obj([
        (
          "a/b~c",
          obj([
            ("type", s("object")),
            ("additionalProperties", ConfigValue::Bool(false)),
            (
              "properties",
              obj([
                ("host", obj([("type", s("string")), ("minLength", ConfigValue::Int(1))])),
                ("port", obj([("type", s("integer")), ("minimum", ConfigValue::Int(1)), ("default", ConfigValue::Int(443))])),
              ]),
            ),
            ("required", ConfigValue::Array(vec![s("host")])),
          ]),
        ),
        (
          "Transport",
          obj([(
            "oneOf",
            ConfigValue::Array(vec![
              obj([
                ("type", s("object")),
                ("additionalProperties", ConfigValue::Bool(false)),
                ("properties", obj([("kind", obj([("const", s("tcp"))])), ("endpoint", obj([("$ref", s("#/$defs/a~1b~0c"))]))])),
                ("required", ConfigValue::Array(vec![s("kind"), s("endpoint")])),
              ]),
              obj([
                ("type", s("object")),
                ("additionalProperties", ConfigValue::Bool(false)),
                ("properties", obj([("kind", obj([("type", s("string")), ("const", s("unix"))])), ("socket", obj([("type", s("string"))]))])),
                ("required", ConfigValue::Array(vec![s("kind"), s("socket")])),
              ]),
            ]),
          )]),
        ),
      ]),
    ),
    (
      "properties",
      obj([
        ("primary", obj([("$ref", s("#/$defs/a~1b~0c")), ("description", s("Primary endpoint"))])),
        ("fallback", obj([("oneOf", ConfigValue::Array(vec![obj([("type", s("null"))]), obj([("$ref", s("#/$defs/a~1b~0c"))])]))])),
        ("transport", obj([("$ref", s("#/$defs/Transport"))])),
        ("note", obj([("type", ConfigValue::Array(vec![s("string"), s("null")])), ("default", ConfigValue::Null)])),
        ("retries", obj([("type", ConfigValue::Array(vec![s("null"), s("integer")])), ("minimum", ConfigValue::Int(0))])),
        ("headers", obj([("type", s("object")), ("additionalProperties", obj([("type", s("string"))]))])),
        ("level", obj([("enum", ConfigValue::Array(vec![s("info"), s("warn"), s("error")])), ("default", s("info"))])),
      ]),
    ),
    ("required", ConfigValue::Array(vec![s("primary"), s("transport")])),
  ]);

  let schema = SchemaType::from_json_schema(&doc).unwrap();

  // Verify Field description on $ref property and const -> single-element one_of for O(1) tag dispatch.
  let SchemaType::Object { fields, strict } = &schema else { panic!("expected Object") };
  assert!(*strict);
  assert_eq!(fields["primary"].description.as_deref(), Some("Primary endpoint"));
  let SchemaType::Union { variants } = &fields["transport"].schema else { panic!("expected Union") };
  let SchemaType::Object { fields: tcp_fields, .. } = &variants[0] else { panic!("expected Object") };
  assert_eq!(tcp_fields["kind"].schema, SchemaType::one_of(["tcp"]));
  assert!(tcp_fields["kind"].required);
  assert_eq!(tcp_fields["kind"].default, None);

  // Validate and resolve with nested defaults, DAG-reused $ref, nullable fields, and map.
  let input = obj([
    ("primary", obj([("host", s("api.example.com"))])),
    ("fallback", ConfigValue::Null),
    ("transport", obj([("kind", s("tcp")), ("endpoint", obj([("host", s("127.0.0.1"))]))])),
    ("retries", ConfigValue::Int(3)),
    ("headers", obj([("x-env", s("prod"))])),
  ]);
  assert!(schema.validate(&input).is_ok());
  let resolved = schema.resolve(&input).unwrap();
  assert_eq!(resolved.get("primary").unwrap().get("port"), Some(&ConfigValue::Int(443)));
  assert_eq!(resolved.get("transport").unwrap().get("endpoint").unwrap().get("port"), Some(&ConfigValue::Int(443)));
  assert_eq!(resolved.get("note"), Some(&ConfigValue::Null));
  assert_eq!(resolved.get("level"), Some(&s("info")));

  // Discriminated union rejects unknown tag cleanly.
  let bad_tag = obj([("primary", obj([("host", s("a"))])), ("transport", obj([("kind", s("quic"))]))]);
  let err = schema.validate(&bad_tag).unwrap_err();
  assert_eq!(err.path, "$.transport");
  assert!(err.message.contains("value must be one of"), "unexpected error: {err}");

  // Draft-07 style `definitions` + lenient `additionalProperties: true` + `const: null` nullable.
  let draft07 = obj([
    ("type", s("object")),
    ("additionalProperties", ConfigValue::Bool(true)),
    ("definitions", obj([("Port", obj([("type", s("integer")), ("minimum", ConfigValue::Int(1)), ("maximum", ConfigValue::Int(65535))]))])),
    ("properties", obj([("port", obj([("anyOf", ConfigValue::Array(vec![obj([("$ref", s("#/definitions/Port"))]), obj([("const", ConfigValue::Null)])]))]))])),
  ]);
  let d07_schema = SchemaType::from_json_schema(&draft07).unwrap();
  assert!(d07_schema.validate(&obj([("port", ConfigValue::Null), ("extra", s("ok"))])).is_ok());
  assert!(d07_schema.validate(&obj([("port", ConfigValue::Int(8080))])).is_ok());
  assert!(d07_schema.validate(&obj([("port", ConfigValue::Int(70000))])).is_err());

  // RFC 6901 `~01` must unescape to `~1` (not `/`).
  let tilde01 = obj([("$defs", obj([("a~1b", obj([("type", s("boolean"))]))])), ("$ref", s("#/$defs/a~01b"))]);
  assert_eq!(SchemaType::from_json_schema(&tilde01).unwrap(), SchemaType::Boolean);
}

#[test]
fn json_schema_import_security_cycles_depth_and_error_paths() {
  let assert_import_err = |doc: &ConfigValue, expected_path: &str, needle: &str| {
    let err = SchemaType::from_json_schema(doc).expect_err("expected import error");
    assert_eq!(err.path, expected_path, "unexpected error path in: {err}");
    assert!(err.message.contains(needle), "expected {needle:?} in: {err}");
  };

  // Non-object roots.
  for bad_root in [ConfigValue::Null, ConfigValue::Bool(true), ConfigValue::Int(1), s("string"), ConfigValue::Array(vec![])] {
    assert_import_err(&bad_root, "$", "expected schema object");
  }

  // Direct, indirect, and root `$ref` cycles.
  let direct_cycle = obj([("$defs", obj([("A", obj([("$ref", s("#/$defs/A"))]))])), ("$ref", s("#/$defs/A"))]);
  assert_import_err(&direct_cycle, "$.$ref", "circular $ref");

  let indirect_cycle =
    obj([("$defs", obj([("A", obj([("type", s("object")), ("properties", obj([("b", obj([("$ref", s("#/$defs/B"))]))]))])), ("B", obj([("$ref", s("#/$defs/A"))]))])), ("$ref", s("#/$defs/A"))]);
  assert_import_err(&indirect_cycle, "$.properties.b.$ref", "circular $ref");

  let root_cycle = obj([("type", s("object")), ("properties", obj([("self", obj([("$ref", s("#"))]))]))]);
  assert_import_err(&root_cycle, "$.properties.self.$ref", "circular $ref");

  // Remote $ref URIs, unsupported anchors, unresolvable pointers, invalid RFC 6901 escapes.
  assert_import_err(&obj([("$ref", s("https://example.com/schema.json"))]), "$.$ref", "remote $ref URI");
  assert_import_err(&obj([("$ref", s("other.json#/$defs/Foo"))]), "$.$ref", "remote $ref URI");
  assert_import_err(&obj([("$ref", s("#anchor"))]), "$.$ref", "unsupported local $ref");
  assert_import_err(&obj([("$ref", s("#/properties/foo"))]), "$.$ref", "must target #/$defs/... or #/definitions/...");
  assert_import_err(&obj([("$ref", s("#/$defs/Missing"))]), "$.$ref", "unresolvable $ref");
  assert_import_err(&obj([("$defs", obj([])), ("$ref", s("#/$defs"))]), "$.$ref", "missing definition name");
  assert_import_err(&obj([("$defs", obj([])), ("$ref", s("#/$defs/bad~2esc"))]), "$.$ref", "invalid JSON Pointer");
  assert_import_err(&obj([("$defs", obj([])), ("$ref", s("#/$defs/trailing~"))]), "$.$ref", "invalid JSON Pointer");

  // Invalid numeric bounds.
  assert_import_err(&obj([("type", s("number")), ("minimum", ConfigValue::Float(f64::NAN))]), "$.minimum", "finite");
  assert_import_err(&obj([("type", s("number")), ("maximum", ConfigValue::Float(f64::INFINITY))]), "$.maximum", "finite");
  assert_import_err(&obj([("type", s("number")), ("minimum", s("10"))]), "$.minimum", "expected number");
  assert_import_err(&obj([("type", s("number")), ("minimum", ConfigValue::Float(10.0)), ("maximum", ConfigValue::Float(5.0))]), "$", "exceeds maximum");
  assert_import_err(&obj([("type", s("integer")), ("minimum", ConfigValue::Float(1.5))]), "$.minimum", "invalid integer bound");
  assert_import_err(&obj([("type", s("integer")), ("minimum", ConfigValue::Int(10)), ("maximum", ConfigValue::Int(5))]), "$", "exceeds maximum");
  assert_import_err(&obj([("type", s("string")), ("minLength", ConfigValue::Int(-1))]), "$.minLength", "non-negative");
  assert_import_err(&obj([("type", s("string")), ("minLength", ConfigValue::Int(5)), ("maxLength", ConfigValue::Int(2))]), "$", "exceeds maxLength");
  assert_import_err(&obj([("type", s("array")), ("items", obj([("type", s("boolean"))])), ("maxItems", ConfigValue::Int(-2))]), "$.maxItems", "non-negative");

  // Non-string enum entries & invalid const / keywords.
  assert_import_err(&obj([("type", s("string")), ("enum", ConfigValue::Array(vec![s("ok"), ConfigValue::Int(42)]))]), "$.enum[1]", "non-string \"enum\" entry");
  assert_import_err(&obj([("const", ConfigValue::Int(7))]), "$.const", "non-string \"const\"");
  assert_import_err(&obj([("type", s("integer")), ("const", ConfigValue::Int(7))]), "$.const", "unsupported \"const\"");
  assert_import_err(&obj([("type", s("null"))]), "$.type", "standalone \"null\"");
  assert_import_err(&obj([("type", ConfigValue::Array(vec![s("null")]))]), "$.type", "standalone \"null\"");
  assert_import_err(&obj([("anyOf", ConfigValue::Array(vec![]))]), "$.anyOf", "must not be empty");
  assert_import_err(&obj([("type", s("array"))]), "$", "requires \"items\"");
  assert_import_err(&obj([("type", s("object")), ("properties", obj([])), ("additionalProperties", obj([("type", s("string"))]))]), "$.additionalProperties", "cannot combine");
  assert_import_err(&obj([("type", s("object")), ("properties", obj([])), ("required", ConfigValue::Array(vec![s("ghost")]))]), "$.required[0]", "not defined in \"properties\"");

  // Depth limit: structural nesting (MAX_SCHEMA_DEPTH - 1 passes, MAX_SCHEMA_DEPTH fails).
  let mut ok_arr = obj([("type", s("boolean"))]);
  for _ in 0..(MAX_SCHEMA_DEPTH - 1) {
    ok_arr = obj([("type", s("array")), ("items", ok_arr)]);
  }
  assert!(SchemaType::from_json_schema(&ok_arr).is_ok());
  let deep_arr = obj([("type", s("array")), ("items", ok_arr)]);
  let arr_err = SchemaType::from_json_schema(&deep_arr).unwrap_err();
  assert!(arr_err.path.starts_with("$.items"), "unexpected path: {arr_err}");
  assert!(arr_err.message.contains("depth exceeded"), "unexpected error: {arr_err}");

  // Depth limit: acyclic $ref chain (MAX_SCHEMA_DEPTH - 1 hops passes, MAX_SCHEMA_DEPTH hops fails).
  let build_ref_chain = |hops: usize| {
    let mut defs = Vec::with_capacity(hops);
    for i in 0..hops {
      let target = if i + 1 == hops { obj([("type", s("boolean"))]) } else { obj([("$ref", s(&format!("#/$defs/d{}", i + 1)))]) };
      defs.push((format!("d{i}"), target));
    }
    obj([("$defs", ConfigValue::object(defs)), ("$ref", s("#/$defs/d0"))])
  };
  assert_eq!(SchemaType::from_json_schema(&build_ref_chain(MAX_SCHEMA_DEPTH - 1)).unwrap(), SchemaType::Boolean);
  assert_import_err(&build_ref_chain(MAX_SCHEMA_DEPTH), "$", "depth exceeded");

  // Node budget: 30-level binary $ref DAG stays under MAX_SCHEMA_DEPTH but fails fast on node budget.
  let dag_levels = 30usize;
  let mut dag_defs = Vec::with_capacity(dag_levels + 1);
  for i in 0..dag_levels {
    let next = format!("#/$defs/d{}", i + 1);
    let node = obj([("type", s("object")), ("properties", obj([("a", obj([("$ref", s(&next))])), ("b", obj([("$ref", s(&next))]))]))]);
    dag_defs.push((format!("d{i}"), node));
  }
  dag_defs.push((format!("d{dag_levels}"), obj([("type", s("boolean"))])));
  let ref_dag = obj([("$defs", ConfigValue::object(dag_defs)), ("$ref", s("#/$defs/d0"))]);
  let dag_err = SchemaType::from_json_schema(&ref_dag).unwrap_err();
  assert!(dag_err.path.starts_with("$.properties."), "unexpected path: {dag_err}");
  assert!(dag_err.message.contains("node budget exceeded"), "unexpected error: {dag_err}");

  // Node budget: flat schema at exactly MAX_SCHEMA_NODES passes; MAX_SCHEMA_NODES + 1 fails.
  let build_flat = |prop_count: usize| {
    let props = (0..prop_count).map(|i| (format!("f{i}"), obj([("type", s("boolean"))]))).collect::<Vec<_>>();
    obj([("type", s("object")), ("properties", ConfigValue::object(props))])
  };
  assert!(SchemaType::from_json_schema(&build_flat(MAX_SCHEMA_NODES - 1)).is_ok());
  let flat_err = SchemaType::from_json_schema(&build_flat(MAX_SCHEMA_NODES)).unwrap_err();
  assert!(flat_err.path.starts_with("$.properties."), "unexpected path: {flat_err}");
  assert!(flat_err.message.contains("node budget exceeded"), "unexpected error: {flat_err}");
}
