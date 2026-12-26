use std::collections::BTreeMap;

use cordis_spec::schema::{Field, MAX_SCHEMA_DEPTH, ObjectAdditional, SchemaType, StringFormat};
#[cfg(feature = "json-schema-import")]
use cordis_spec::schema::{MAX_SCHEMA_NODES, TupleRest};
use cordis_spec::value::ConfigValue;

const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

fn s_str() -> SchemaType {
  SchemaType::string()
}

fn assert_err_contains<T: std::fmt::Debug>(res: Result<T, cordis_spec::schema::SchemaError>, needle: &str) {
  let err = res.expect_err("expected validation failure");
  assert!(err.message.contains(needle), "expected error containing {needle:?}, got {err}");
}

#[cfg(feature = "json-schema-import")]
fn assert_import_err(doc: &ConfigValue, expected_path: &str, needle: &str) {
  let err = SchemaType::from_json_schema(doc).expect_err(&format!("expected import error for {doc:?}"));
  assert_eq!(err.path, expected_path, "unexpected error path in: {err}");
  assert!(err.message.contains(needle), "expected {needle:?} in: {err}");
}

fn check_cases(schema: &SchemaType, ok: &[ConfigValue], bad: &[(ConfigValue, &str)]) {
  for v in ok {
    assert!(schema.validate(v).is_ok(), "expected ok for {v:?}");
  }
  for (v, needle) in bad {
    assert_err_contains(schema.validate(v), needle);
  }
}

#[test]
fn primitives_numbers_and_integers_validate_and_reject_invalid() {
  check_cases(&SchemaType::Boolean, &[cfg_val!(true)], &[(cfg_val!(1), "expected boolean, got number"), (cfg_val!(null), "expected boolean, got null")]);

  // Number with bounds, NaN rejection, and integer flag.
  check_cases(
    &SchemaType::Number { min: Some(0.0), max: Some(10.0), integer: false, exclusive_min: None, exclusive_max: None, multiple_of: None },
    &[cfg_val!(5), cfg_val!(9.5)],
    &[(cfg_val!(-0.1), "below the minimum"), (cfg_val!(10.1), "above the maximum"), (cfg_val!(f64::NAN), "expected finite number"), (cfg_val!(f64::INFINITY), "expected finite number")],
  );
  check_cases(
    &SchemaType::Number { min: Some(0.0), max: Some(10.0), integer: true, exclusive_min: None, exclusive_max: None, multiple_of: None },
    &[cfg_val!(4), cfg_val!(4.0)],
    &[(cfg_val!(4.5), "expected integer")],
  );

  // Integer exact i64 & f64 boundary handling.
  check_cases(
    &SchemaType::Integer { min: Some(-10), max: Some(10), exclusive_min: None, exclusive_max: None, multiple_of: None },
    &[cfg_val!(-10), cfg_val!(10.0)],
    &[
      (cfg_val!(3.25), "expected integer"),
      (cfg_val!(11), "above the maximum"),
      (cfg_val!(f64::NAN), "expected finite number"),
      (cfg_val!(9_223_372_036_854_775_808.0), "outside 64-bit signed integer range"),
    ],
  );
}

#[test]
fn string_constraints_small_and_large_one_of() {
  // Unicode scalar count (not UTF-8 byte length).
  check_cases(
    &SchemaType::String { min_len: Some(2), max_len: Some(4), one_of: None, format: None },
    &[cfg_val!("hé")],
    &[(cfg_val!("🚀"), "shorter than 2 chars"), (cfg_val!("abcde"), "longer than 4 chars")],
  );

  // Small one_of (linear scan) and large one_of (>= 24 triggers indexed lookup cache).
  check_cases(&SchemaType::one_of(["red", "green", "blue"]), &[cfg_val!("green")], &[(cfg_val!("yellow"), "value must be one of")]);
  check_cases(&SchemaType::one_of((0..40).map(|i| format!("opt_{i}"))), &[cfg_val!("opt_0"), cfg_val!("opt_39")], &[(cfg_val!("opt_40"), "value must be one of")]);
}

#[test]
fn array_max_items_and_element_validation() {
  let arr = SchemaType::array(SchemaType::integer_range(Some(0), None)).max_items(4).build();
  check_cases(&arr, &[cfg_val!([1, 2])], &[(ConfigValue::Array(vec![cfg_val!(1); 5]), "more than 4 items"), (cfg_val!([-1]), "below the minimum")]);
}

#[test]
fn object_strict_lenient_defaults_and_wide_objects() {
  let schema =
    SchemaType::object().field("host", s_str(), true).field_with_default("port", SchemaType::integer_range(Some(1), Some(65535)), cfg_val!(8080)).field("debug", SchemaType::Boolean, false).build();

  let input = cfg_val!({ "host" => "localhost" });
  assert!(schema.validate(&input).is_ok());
  let resolved = schema.resolve(&input).unwrap();
  assert_eq!(resolved.get("port"), Some(&cfg_val!(8080)));
  assert_eq!(resolved.get("host"), Some(&cfg_val!("localhost")));

  // Strict rejects unknown field; lenient preserves unknown field.
  let extra = cfg_val!({ "host" => "localhost", "extra" => 1 });
  assert_err_contains(schema.validate(&extra), "unknown field \"extra\"");
  let lenient = SchemaType::object().field("host", s_str(), true).lenient().build();
  assert_eq!(lenient.resolve(&extra).unwrap().get("extra"), Some(&cfg_val!(1)));

  // Wide object (128 fields) exercises indexed resolution and default injection.
  let mut builder = SchemaType::object();
  let mut input_entries = Vec::new();
  for i in 0..128_i64 {
    let name = format!("f{i:03}");
    if i % 2 == 0 {
      builder = builder.field(&name, SchemaType::integer(), true);
      input_entries.push((name, cfg_val!(i)));
    } else {
      builder = builder.field_with_default(&name, SchemaType::integer(), cfg_val!(i * 10));
    }
  }
  let resolved_wide = builder.build().resolve(&ConfigValue::object(input_entries)).unwrap();
  assert_eq!(resolved_wide.as_object_ref().unwrap().len(), 128);
  assert_eq!(resolved_wide.get("f001"), Some(&cfg_val!(10)));
  assert_eq!(resolved_wide.get("f126"), Some(&cfg_val!(126)));
}

#[test]
fn map_optional_and_union_with_kind_mask_and_tagged_variants() {
  let map_s = SchemaType::map(SchemaType::integer_range(Some(0), None));
  assert!(map_s.validate(&cfg_val!({ "a" => 1, "b" => 2 })).is_ok());
  let map_err = map_s.validate(&cfg_val!({ "a" => -1 })).unwrap_err();
  assert_eq!(map_err.path, "$.a");
  assert!(map_err.message.contains("below the minimum"), "unexpected map error: {map_err}");

  check_cases(&SchemaType::Boolean.optional(), &[cfg_val!(null), cfg_val!(true)], &[(cfg_val!(0), "expected boolean, got number")]);

  // 64-variant tagged union exercises kind-mask prefilter and variant dispatch.
  let variants: Vec<SchemaType> =
    (0..64).map(|i| SchemaType::object().field("kind", SchemaType::one_of([format!("v{i}")]), true).field_with_default("val", SchemaType::integer(), cfg_val!(i)).build()).collect();
  let union_s = SchemaType::Union { variants };

  assert_eq!(union_s.resolve(&cfg_val!({ "kind" => "v63" })).unwrap().get("val"), Some(&cfg_val!(63)));
  assert_err_contains(union_s.validate(&cfg_val!("wrong-kind")), "no union variant matched a string");
  assert_err_contains(union_s.validate(&cfg_val!({ "kind" => "v999" })), "no union variant matched a object");
}

#[test]
fn validation_depth_limit() {
  // Depth boundary: MAX_SCHEMA_DEPTH - 1 nested arrays succeeds, MAX_SCHEMA_DEPTH fails.
  let mut s_ok = SchemaType::integer();
  let mut v_ok = cfg_val!(1);
  for _ in 0..(MAX_SCHEMA_DEPTH - 1) {
    s_ok = SchemaType::array(s_ok).build();
    v_ok = cfg_val!([v_ok]);
  }
  assert!(s_ok.validate(&v_ok).is_ok());
  assert!(s_ok.resolve(&v_ok).is_ok());

  let err = SchemaType::array(s_ok).build().validate(&cfg_val!([v_ok])).unwrap_err();
  assert!(err.message.contains("depth"), "unexpected error: {err}");
}

#[test]
fn json_schema_draft_2020_12_emission_all_variants_and_depth_guard() {
  let doc = SchemaType::Boolean.to_json_schema(Some("Flag"), Some("Toggle"));
  for (k, v) in [("$schema", DRAFT_2020_12), ("title", "Flag"), ("description", "Toggle"), ("type", "boolean")] {
    assert_eq!(doc.get(k), Some(&cfg_val!(v)));
  }

  // Object with strict=true -> additionalProperties: false, required, default, description.
  let obj_s = SchemaType::object()
    .field("host", SchemaType::String { min_len: Some(1), max_len: Some(255), one_of: None, format: None }, true)
    .field_with_default("mode", SchemaType::one_of(["a", "b"]), cfg_val!("a"))
    .with_description("Execution mode")
    .build();
  let js = obj_s.to_json_schema(None, None);
  assert_eq!(js.get("type"), Some(&cfg_val!("object")));
  assert_eq!(js.get("additionalProperties"), Some(&cfg_val!(false)));
  assert_eq!(js.get("required"), Some(&cfg_val!(["host"])));
  let mode_prop = js.get("properties").unwrap().get("mode").unwrap();
  assert_eq!(mode_prop.get("default"), Some(&cfg_val!("a")));
  assert_eq!(mode_prop.get("description"), Some(&cfg_val!("Execution mode")));
  assert_eq!(mode_prop.get("enum"), Some(&cfg_val!(["a", "b"])));

  // Map, Array, Optional, Union.
  assert_eq!(SchemaType::map(SchemaType::integer_range(Some(0), Some(10))).to_json_schema(None, None).get("additionalProperties").unwrap().get("type"), Some(&cfg_val!("integer")));
  assert_eq!(SchemaType::array(s_str()).max_items(5).build().to_json_schema(None, None).get("maxItems"), Some(&cfg_val!(5)));
  assert_eq!(SchemaType::Union { variants: vec![s_str(), SchemaType::Boolean] }.to_json_schema(None, None).get("anyOf").unwrap().as_array().unwrap().len(), 2);

  // Nested schema past MAX_SCHEMA_DEPTH degrades gracefully without stack overflow.
  let deep = (0..(MAX_SCHEMA_DEPTH + 5)).fold(SchemaType::Boolean, |acc, _| acc.optional());
  assert_eq!(deep.to_json_schema(None, None).get("$schema"), Some(&cfg_val!(DRAFT_2020_12)));

  // SchemaType::name sanity.
  let fields = BTreeMap::from([("k".to_owned(), Field::new(SchemaType::Boolean, false))]);
  assert_eq!(SchemaType::Object { fields, additional: ObjectAdditional::Open, min_properties: None, max_properties: None }.name(), "object");
}

#[test]
fn concise_schema_builders_field_description_and_object_helpers() {
  assert_eq!(Field::new(SchemaType::string(), true).with_description("Service host").description.as_deref(), Some("Service host"));

  // one_of preserves variant order in validation and JSON Schema emission.
  let mode = SchemaType::one_of(["fast", "balanced", "strict"]);
  check_cases(&mode, &[cfg_val!("balanced")], &[(cfg_val!("unknown"), "value must be one of")]);
  assert_eq!(mode.to_json_schema(None, None).get("enum"), Some(&cfg_val!(["fast", "balanced", "strict"])));

  // Open and closed numeric ranges (integer_range & number_range).
  check_cases(&SchemaType::integer_range(Some(1), Some(10)), &[cfg_val!(1), cfg_val!(10)], &[(cfg_val!(0), "below the minimum"), (cfg_val!(11), "above the maximum")]);
  let int_lower = SchemaType::integer_range(Some(0), None);
  check_cases(&int_lower, &[cfg_val!(i64::MAX)], &[(cfg_val!(-1), "below the minimum")]);
  let int_lower_js = int_lower.to_json_schema(None, None);
  assert_eq!((int_lower_js.get("minimum"), int_lower_js.get("maximum")), (Some(&cfg_val!(0)), None));

  let num_upper = SchemaType::number_range(None, Some(1.5));
  check_cases(&num_upper, &[cfg_val!(-100.25), cfg_val!(1.5)], &[(cfg_val!(1.51), "above the maximum")]);
  let num_upper_js = num_upper.to_json_schema(None, None);
  assert_eq!((num_upper_js.get("minimum"), num_upper_js.get("maximum")), (None, Some(&cfg_val!(1.5))));

  // SchemaType::optional works both as associated function and method syntax.
  let opt_b = SchemaType::boolean().optional();
  assert_eq!(SchemaType::optional(SchemaType::boolean()), opt_b);
  check_cases(&opt_b, &[cfg_val!(null), cfg_val!(false)], &[(cfg_val!(1), "expected boolean, got number")]);

  // map, array, union, required_field, optional_field + chained with_default / with_description.
  let schema = SchemaType::object()
    .required_field("name", SchemaType::string())
    .with_description("Plugin name")
    .optional_field("enabled", SchemaType::boolean())
    .with_default(cfg_val!(true))
    .with_description("Enable plugin")
    .optional_field("retries", SchemaType::integer_range(Some(0), Some(5)))
    .with_default(cfg_val!(2))
    .optional_field("ratio", SchemaType::number())
    .optional_field("count", SchemaType::integer())
    .optional_field("mode", mode)
    .with_default(cfg_val!("balanced"))
    .optional_field("tags", SchemaType::array(SchemaType::string()).max_items(4).build())
    .optional_field("labels", SchemaType::map(SchemaType::string().optional()))
    .optional_field("target", SchemaType::union([SchemaType::string(), SchemaType::integer()]))
    .build();

  let input = cfg_val!({ "name" => "demo", "labels" => { "env" => "prod", "note" => null }, "target" => 42 });
  assert!(schema.validate(&input).is_ok());
  let resolved = schema.resolve(&input).unwrap();
  assert_eq!(resolved.get("enabled"), Some(&cfg_val!(true)));
  assert_eq!(resolved.get("retries"), Some(&cfg_val!(2)));
  assert_eq!(resolved.get("mode"), Some(&cfg_val!("balanced")));

  assert_err_contains(schema.validate(&cfg_val!({})), "missing required field \"name\"");

  // JSON Schema reflects required_field, optional_field, defaults, descriptions, map, and union.
  let js = schema.to_json_schema(Some("Demo"), None);
  assert_eq!(js.get("required"), Some(&cfg_val!(["name"])));
  let props = js.get("properties").unwrap();
  assert_eq!(props.get("name").unwrap().get("description"), Some(&cfg_val!("Plugin name")));
  assert_eq!(props.get("enabled").unwrap().get("default"), Some(&cfg_val!(true)));
  assert_eq!(props.get("enabled").unwrap().get("description"), Some(&cfg_val!("Enable plugin")));
  assert_eq!(props.get("target").unwrap().get("anyOf").unwrap().as_array().unwrap().len(), 2);
  assert_eq!(props.get("labels").unwrap().get("additionalProperties").unwrap().get("anyOf").unwrap().as_array().unwrap().len(), 2);
}

#[test]
fn path_stack_depths_16_and_17_formatting_and_union_truncation() {
  let wrap_mixed = |leaf: SchemaType, depth: usize| {
    (0..depth).rev().fold(leaf, |acc, level| if level % 2 == 0 { SchemaType::object().required_field(&format!("k{level}"), acc).build() } else { SchemaType::array(acc).build() })
  };

  for depth in [16usize, 17usize] {
    let leaf_schema = wrap_mixed(SchemaType::integer_range(Some(10), None), depth);
    let (mut bad_val, mut ok_val) = (cfg_val!(1), cfg_val!(42));
    let mut segs = Vec::with_capacity(depth);
    for level in (0..depth).rev() {
      if level % 2 == 0 {
        let key = format!("k{level}");
        bad_val = cfg_val!({ key.clone() => bad_val });
        ok_val = cfg_val!({ key.clone() => ok_val });
        segs.push(format!(".{key}"));
      } else {
        bad_val = cfg_val!([bad_val]);
        ok_val = cfg_val!([ok_val]);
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
    let union_pass = SchemaType::union(vec![leaf_schema.clone(), wrap_mixed(SchemaType::integer_range(Some(1), Some(5)), depth)]);
    assert!(union_pass.validate(&bad_val).is_ok());

    // When both union branches fail at depth 16/17, both reported reasons carry exact untruncated/uncorrupted paths.
    let union_fail = SchemaType::union(vec![leaf_schema, wrap_mixed(SchemaType::integer_range(Some(100), None), depth)]);
    let uerr = union_fail.validate(&bad_val).unwrap_err();
    assert_eq!(uerr.path, "$");
    assert!(uerr.message.contains(&format!("{expected_path}: 1 is below the minimum 10")), "missing first branch path: {uerr}");
    assert!(uerr.message.contains(&format!("{expected_path}: 1 is below the minimum 100")), "missing second branch path: {uerr}");
  }
}

#[test]
fn union_default_resolution_and_tag_default_exclusion() {
  // Union branch containing a required field with a default must resolve accurately (not fail probe or emit empty reasons).
  let v_defaulted_req = SchemaType::object().required_field("port", SchemaType::integer_range(Some(1), Some(65535))).with_default(cfg_val!(8080)).required_field("host", s_str()).build();
  let v_alt = SchemaType::object().required_field("socket", s_str()).build();
  let u = SchemaType::union([v_defaulted_req, v_alt]);

  let input = cfg_val!({ "host" => "localhost" });
  assert_err_contains(u.validate(&input), "missing required field \"port\"");
  let resolved = u.resolve(&input).unwrap();
  assert_eq!((resolved.get("host"), resolved.get("port")), (Some(&cfg_val!("localhost")), Some(&cfg_val!(8080))));

  let bad = u.resolve(&cfg_val!({ "host" => 99 })).unwrap_err();
  assert!(bad.message.contains("expected string, got number"), "missing diagnostic reason: {bad}");
  assert!(bad.message.contains("missing required field \"socket\""), "missing alt reason: {bad}");

  // Defaulted discriminator-like field MUST NOT be misclassified as a tag field.
  let tag_a = SchemaType::object().required_field("kind", SchemaType::one_of(["a"])).with_default(cfg_val!("a")).optional_field("x", SchemaType::integer()).build();
  let tag_b = SchemaType::object().required_field("kind", SchemaType::one_of(["b"])).required_field("y", SchemaType::integer()).build();
  let u_tag_default = SchemaType::union([tag_a, tag_b]);

  let resolved_default_tag = u_tag_default.resolve(&cfg_val!({ "x" => 7 })).unwrap();
  assert_eq!((resolved_default_tag.get("kind"), resolved_default_tag.get("x")), (Some(&cfg_val!("a")), Some(&cfg_val!(7))));

  let resolved_b = u_tag_default.resolve(&cfg_val!({ "kind" => "b", "y" => 9 })).unwrap();
  assert_eq!((resolved_b.get("kind"), resolved_b.get("y")), (Some(&cfg_val!("b")), Some(&cfg_val!(9))));

  // Nested union containing defaulted required object field resolves in single pass without corruption.
  let nested = SchemaType::union([SchemaType::Boolean, u]);
  assert_eq!(nested.resolve(&input).unwrap().get("port"), Some(&cfg_val!(8080)));

  // Invalid default inside a union branch fails cleanly with diagnostic reason.
  let bad_def = SchemaType::union([SchemaType::object().required_field("n", SchemaType::integer_range(Some(10), None)).with_default(cfg_val!(1)).build(), SchemaType::Boolean]);
  assert!(bad_def.resolve(&cfg_val!({})).unwrap_err().message.contains("below the minimum 10"));
}

#[test]
fn union_kind_mask_and_tag_dispatch_cache_across_array_items() {
  // 64-variant discriminated union evaluated across 200 array items exercises cached UnionPlan + O(1) tag dispatch.
  let variants: Vec<SchemaType> =
    (0..64).map(|i| SchemaType::object().required_field("kind", SchemaType::one_of([format!("v{i}")])).field_with_default("val", SchemaType::integer(), cfg_val!(i)).build()).collect();
  let arr_schema = SchemaType::array(SchemaType::union(variants)).build();

  let items: Vec<ConfigValue> = (0..200).map(|i| cfg_val!({ "kind" => format!("v{}", i % 64) })).collect();
  let resolved = arr_schema.resolve(&ConfigValue::Array(items)).unwrap();
  let out = resolved.as_array().unwrap();
  assert_eq!(out.len(), 200);
  for (i, item) in out.iter().enumerate() {
    assert_eq!(item.get("val"), Some(&cfg_val!((i % 64) as i64)));
  }

  for (val, path, needle) in [
    (cfg_val!([{ "kind" => "v0" }, "not-an-object"]), "$[1]", "no union variant matched a string"),
    (cfg_val!([{}]), "$[0]", "missing required field \"kind\""),
    (cfg_val!([{ "kind" => "nope" }]), "$[0]", "value must be one of"),
  ] {
    let err = arr_schema.validate(&val).unwrap_err();
    assert_eq!(err.path, path);
    assert!(err.message.contains(needle), "unexpected error: {err}");
  }
}

#[test]
fn object_composition_helpers_extend_merge_pick_omit_partial_required() {
  let base = SchemaType::object().required_field("host", s_str()).optional_field("port", SchemaType::integer()).with_default(cfg_val!(8080)).optional_field("debug", SchemaType::Boolean).build();

  let extended = base.clone().extend([("tls", Field::new(SchemaType::Boolean, true)), ("port", Field::new(SchemaType::integer_range(Some(1), Some(65535)), true))]);
  check_cases(
    &extended,
    &[cfg_val!({ "host" => "a", "port" => 443, "tls" => true })],
    &[(cfg_val!({ "host" => "a", "port" => 443 }), "missing required field \"tls\""), (cfg_val!({ "host" => "a", "port" => 0, "tls" => true }), "below the minimum 1")],
  );

  let merged = base.clone().merge(SchemaType::object().required_field("region", s_str()).lenient().build());
  check_cases(&merged, &[cfg_val!({ "host" => "a", "region" => "us", "extra" => false })], &[(cfg_val!({ "host" => "a" }), "missing required field \"region\"")]);

  check_cases(&base.clone().pick(["host", "port"]), &[cfg_val!({ "host" => "a" })], &[(cfg_val!({ "host" => "a", "debug" => true }), "unknown field \"debug\"")]);
  check_cases(&base.clone().omit(["host"]), &[cfg_val!({})], &[(cfg_val!({ "host" => "a" }), "unknown field \"host\"")]);

  let partial = base.clone().partial();
  assert!(partial.validate(&cfg_val!({})).is_ok());
  assert_eq!(partial.resolve(&cfg_val!({})).unwrap().get("port"), Some(&cfg_val!(8080)));

  check_cases(&base.required(), &[cfg_val!({ "host" => "a", "port" => 80, "debug" => false })], &[(cfg_val!({ "host" => "a" }), "missing required field")]);

  // Non-object schemas are unchanged (no-op).
  for unchanged in [
    SchemaType::Boolean.extend([("k", Field::new(s_str(), true))]),
    SchemaType::Boolean.merge(SchemaType::object().build()),
    SchemaType::Boolean.pick(["k"]),
    SchemaType::Boolean.omit(["k"]),
    SchemaType::Boolean.partial(),
    SchemaType::Boolean.required(),
  ] {
    assert_eq!(unchanged, SchemaType::Boolean);
  }
}

#[test]
fn depth_limit_boundaries_and_validate_resolve_parity() {
  let wrap_array = |mut sch: SchemaType, mut val: ConfigValue, depth: usize| {
    for _ in 0..depth {
      sch = SchemaType::array(sch).build();
      val = cfg_val!([val]);
    }
    (sch, val)
  };
  let wrap_object = |mut sch: SchemaType, mut val: ConfigValue, depth: usize| {
    for _ in 0..depth {
      sch = SchemaType::object().required_field("n", sch).build();
      val = cfg_val!({ "n" => val });
    }
    (sch, val)
  };
  let wrap_map = |mut sch: SchemaType, mut val: ConfigValue, depth: usize| {
    for _ in 0..depth {
      sch = SchemaType::map(sch);
      val = cfg_val!({ "k" => val });
    }
    (sch, val)
  };

  for wrap in [wrap_array, wrap_object, wrap_map] {
    let (ok_s, ok_v) = wrap(SchemaType::integer(), cfg_val!(7), MAX_SCHEMA_DEPTH - 1);
    assert!(ok_s.validate(&ok_v).is_ok());
    assert_eq!(ok_s.resolve(&ok_v).unwrap(), ok_v);

    for over in [MAX_SCHEMA_DEPTH, MAX_SCHEMA_DEPTH + 1] {
      let (deep_s, deep_v) = wrap(SchemaType::integer(), cfg_val!(7), over);
      let v_err = deep_s.validate(&deep_v).unwrap_err();
      assert_eq!(v_err, deep_s.resolve(&deep_v).unwrap_err());
      assert!(v_err.message.contains(&format!("nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")), "unexpected depth error: {v_err}");
    }
  }

  // Optional wrapper chain.
  let opt_ok = (0..(MAX_SCHEMA_DEPTH - 1)).fold(SchemaType::integer(), |acc, _| acc.optional());
  assert!(opt_ok.validate(&cfg_val!(3)).is_ok());
  assert_eq!(opt_ok.resolve(&cfg_val!(3)).unwrap(), cfg_val!(3));
  let opt_deep = opt_ok.optional();
  assert_eq!(opt_deep.validate(&cfg_val!(3)).unwrap_err(), opt_deep.resolve(&cfg_val!(3)).unwrap_err());
  let (arr_opt_at_limit, arr_null_at_limit) = wrap_array(SchemaType::integer().optional(), cfg_val!(null), MAX_SCHEMA_DEPTH);
  let v_null_err = arr_opt_at_limit.validate(&arr_null_at_limit).unwrap_err();
  assert_eq!(v_null_err, arr_opt_at_limit.resolve(&arr_null_at_limit).unwrap_err());
  assert!(v_null_err.message.contains("nesting depth exceeded"));

  // Union at depth MAX_SCHEMA_DEPTH - 1.
  let leaf_union = SchemaType::union([SchemaType::integer(), SchemaType::string()]);
  let (u_ok, v_u_ok) = wrap_array(leaf_union.clone(), cfg_val!(1), MAX_SCHEMA_DEPTH - 2);
  assert!(u_ok.validate(&v_u_ok).is_ok());
  assert_eq!(u_ok.resolve(&v_u_ok).unwrap(), v_u_ok);

  let (u_limit, v_u_limit) = wrap_array(leaf_union, cfg_val!(1), MAX_SCHEMA_DEPTH - 1);
  let uv_err = u_limit.validate(&v_u_limit).unwrap_err();
  assert_eq!(uv_err, u_limit.resolve(&v_u_limit).unwrap_err());
  assert!(uv_err.message.contains("nesting depth exceeded"), "unexpected union depth error: {uv_err}");

  // Object default at depth MAX_SCHEMA_DEPTH - 2 vs MAX_SCHEMA_DEPTH - 1.
  let defaulted_leaf = SchemaType::object().field_with_default("def", SchemaType::integer(), cfg_val!(9)).build();
  let (d_ok, v_d_ok) = wrap_object(defaulted_leaf.clone(), cfg_val!({}), MAX_SCHEMA_DEPTH - 2);
  assert!(d_ok.validate(&v_d_ok).is_ok() && d_ok.resolve(&v_d_ok).is_ok());

  let (d_over, v_d_over) = wrap_object(defaulted_leaf, cfg_val!({}), MAX_SCHEMA_DEPTH - 1);
  assert!(d_over.validate(&v_d_over).is_ok());
  let def_err = d_over.resolve(&v_d_over).unwrap_err();
  assert!(def_err.path.ends_with(".def") && def_err.message.contains("nesting depth exceeded"), "unexpected default depth error: {def_err}");
}

#[test]
fn silent_union_probing_no_default_or_error_leakage_and_reason_cap() {
  // 1. Earlier failing branch with defaults MUST NOT leak into winning later branch.
  let failing_branch = SchemaType::object()
    .field_with_default("leaked_a", SchemaType::integer(), cfg_val!(111))
    .field_with_default("leaked_b", SchemaType::string(), cfg_val!("ghost"))
    .optional_field("nested", SchemaType::object().field_with_default("inner_leaked", SchemaType::integer(), cfg_val!(222)).required_field("v", SchemaType::integer()).build())
    .required_field("z", SchemaType::integer_range(Some(100), None))
    .build();
  let winning_branch = SchemaType::object()
    .optional_field("nested", SchemaType::object().required_field("v", SchemaType::integer()).build())
    .required_field("z", SchemaType::integer_range(Some(0), Some(10)))
    .field_with_default("winner_def", SchemaType::string(), cfg_val!("ok"))
    .build();
  let union_defaults = SchemaType::union([failing_branch, winning_branch]);

  let input = cfg_val!({ "nested" => { "v" => 1 }, "z" => 5 });
  assert!(union_defaults.validate(&input).is_ok());
  let resolved = union_defaults.resolve(&input).unwrap();
  assert_eq!((resolved.get("leaked_a"), resolved.get("leaked_b"), resolved.get("nested").unwrap().get("inner_leaked")), (None, None, None));
  assert_eq!((resolved.get("z"), resolved.get("winner_def"), resolved.as_object_ref().unwrap().len()), (Some(&cfg_val!(5)), Some(&cfg_val!("ok")), 3));

  // 2. SILENT fast-path and deep branch failures do not leak errors or corrupt paths.
  let b_short_strict = SchemaType::object().required_field("only", SchemaType::integer()).build();
  let b_deep_fail = SchemaType::object().required_field("a", SchemaType::array(SchemaType::integer_range(Some(10), None)).build()).required_field("b", s_str()).build();
  let b_deep_win = SchemaType::object().required_field("a", SchemaType::array(SchemaType::integer_range(Some(0), Some(5))).build()).required_field("b", s_str()).build();
  let u_probe = SchemaType::union([b_short_strict, b_deep_fail, b_deep_win]);

  let pass_input = cfg_val!({ "a" => [3], "b" => "hi" });
  assert!(u_probe.validate(&pass_input).is_ok());
  assert_eq!(u_probe.resolve(&pass_input).unwrap(), pass_input);

  let fail_input = cfg_val!({ "a" => [7], "b" => "hi" });
  let v_err = u_probe.validate(&fail_input).unwrap_err();
  assert_eq!(v_err, u_probe.resolve(&fail_input).unwrap_err());
  assert_eq!(v_err.path, "$");
  for needle in ["missing required field \"only\"", "$.a[0]: 7 is below the minimum 10", "$.a[0]: 7 is above the maximum 5"] {
    assert!(v_err.message.contains(needle), "missing diagnostic {needle:?}: {v_err}");
  }

  // 3. Nested union probing inside an object does not corrupt sibling field paths.
  let outer = SchemaType::object().required_field("item", u_probe).required_field("after", SchemaType::integer_range(Some(10), None)).build();
  let sibling_fail = cfg_val!({ "item" => pass_input, "after" => 1 });
  let sv_err = outer.validate(&sibling_fail).unwrap_err();
  assert_eq!(sv_err, outer.resolve(&sibling_fail).unwrap_err());
  assert_eq!(sv_err.path, "$.after");
  assert!(sv_err.message.contains("below the minimum 10"), "unexpected sibling error: {sv_err}");

  // 4. Union with >8 failing branches caps diagnostic reasons at MAX_UNION_REASONS (8).
  let capped_union = SchemaType::union((0..12_i64).map(|i| SchemaType::object().required_field("x", SchemaType::integer_range(Some(100 + i), None)).build()).collect::<Vec<_>>());
  let capped_in = cfg_val!({ "x" => 1 });
  let cv_err = capped_union.validate(&capped_in).unwrap_err();
  assert_eq!(cv_err, capped_union.resolve(&capped_in).unwrap_err());
  assert_eq!(cv_err.path, "$");
  assert!(cv_err.message.contains("below the minimum 100") && cv_err.message.contains("below the minimum 107") && !cv_err.message.contains("below the minimum 108"));
  assert!(cv_err.message.ends_with("; ... and 4 more)"), "missing cap suffix: {cv_err}");
}

#[cfg(feature = "json-schema-import")]
#[test]
fn json_schema_round_trip_all_variants_and_validate_resolve_parity() {
  let complex = SchemaType::object()
    .required_field("flag", SchemaType::boolean())
    .with_description("Feature toggle")
    .optional_field("ratio", SchemaType::number_range(Some(-1.5), Some(99.5)))
    .with_default(cfg_val!(0.5))
    .required_field("port", SchemaType::integer_range(Some(1), Some(65535)))
    .optional_field("name", SchemaType::String { min_len: Some(2), max_len: Some(16), one_of: None, format: None })
    .optional_field("mode", SchemaType::one_of(["fast", "balanced", "strict"]))
    .with_default(cfg_val!("balanced"))
    .with_description("Execution mode")
    .optional_field("tags", SchemaType::array(SchemaType::string()).max_items(4).build())
    .optional_field("labels", SchemaType::map(SchemaType::integer_range(Some(0), Some(100))))
    .optional_field("nickname", SchemaType::string().optional())
    .optional_field("target", SchemaType::union([SchemaType::string(), SchemaType::integer_range(Some(0), None)]))
    .optional_field("extra_bag", SchemaType::object().optional_field("k", SchemaType::boolean()).lenient().build())
    .build();

  let exported = complex.to_json_schema(Some("Complex"), Some("Round-trip test"));
  let imported = SchemaType::from_json_schema(&exported).unwrap();
  assert_eq!(imported, complex);

  let valid_input = cfg_val!({
    "flag" => true,
    "port" => 8080,
    "name" => "cordis",
    "tags" => ["a", "b"],
    "labels" => { "cpu" => 50 },
    "nickname" => null,
    "target" => 42,
    "extra_bag" => { "k" => false, "unknown" => "kept" },
  });
  assert!(complex.validate(&valid_input).is_ok() && imported.validate(&valid_input).is_ok());
  assert_eq!(imported.resolve(&valid_input).unwrap(), complex.resolve(&valid_input).unwrap());

  for bad in [
    cfg_val!({ "flag" => true, "port" => 0 }),
    cfg_val!({ "flag" => true, "port" => 80, "unknown_top" => 1 }),
    cfg_val!({ "flag" => true, "port" => 80, "name" => "x" }),
    cfg_val!({ "flag" => true, "port" => 80, "labels" => { "cpu" => 101 } }),
  ] {
    assert_eq!(imported.validate(&bad), complex.validate(&bad));
  }

  let num_int = SchemaType::Number { min: Some(0.0), max: Some(10.0), integer: true, exclusive_min: None, exclusive_max: None, multiple_of: None };
  let num_int_rt = SchemaType::from_json_schema(&num_int.to_json_schema(None, None)).unwrap();
  assert_eq!(num_int_rt, SchemaType::integer_range(Some(0), Some(10)));
  assert!(num_int_rt.validate(&cfg_val!(5)).is_ok() && num_int_rt.validate(&cfg_val!(5.0)).is_ok());
  assert_err_contains(num_int_rt.validate(&cfg_val!(5.5)), "expected integer");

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
    assert_eq!(SchemaType::from_json_schema(&standalone.to_json_schema(None, None)).unwrap(), standalone);
  }
}

#[cfg(feature = "json-schema-import")]
#[test]
fn json_schema_import_schemars_defs_ref_oneof_const_and_nullables() {
  let doc = cfg_val!({
    "$schema" => DRAFT_2020_12,
    "type" => "object",
    "additionalProperties" => false,
    "$defs" => {
      "a/b~c" => {
        "type" => "object",
        "additionalProperties" => false,
        "properties" => {
          "host" => { "type" => "string", "minLength" => 1 },
          "port" => { "type" => "integer", "minimum" => 1, "default" => 443 },
        },
        "required" => ["host"],
      },
      "Transport" => {
        "oneOf" => [
          {
            "type" => "object",
            "additionalProperties" => false,
            "properties" => { "kind" => { "const" => "tcp" }, "endpoint" => { "$ref" => "#/$defs/a~1b~0c" } },
            "required" => ["kind", "endpoint"],
          },
          {
            "type" => "object",
            "additionalProperties" => false,
            "properties" => { "kind" => { "type" => "string", "const" => "unix" }, "socket" => { "type" => "string" } },
            "required" => ["kind", "socket"],
          },
        ],
      },
    },
    "properties" => {
      "primary" => { "$ref" => "#/$defs/a~1b~0c", "description" => "Primary endpoint" },
      "fallback" => { "oneOf" => [{ "type" => "null" }, { "$ref" => "#/$defs/a~1b~0c" }] },
      "transport" => { "$ref" => "#/$defs/Transport" },
      "note" => { "type" => ["string", "null"], "default" => null },
      "retries" => { "type" => ["null", "integer"], "minimum" => 0 },
      "headers" => { "type" => "object", "additionalProperties" => { "type" => "string" } },
      "level" => { "enum" => ["info", "warn", "error"], "default" => "info" },
    },
    "required" => ["primary", "transport"],
  });

  let schema = SchemaType::from_json_schema(&doc).unwrap();
  let SchemaType::Object { fields, additional, .. } = &schema else { panic!("expected Object") };
  assert_eq!(*additional, ObjectAdditional::Closed);
  assert_eq!(fields["primary"].description.as_deref(), Some("Primary endpoint"));
  let SchemaType::OneOf { variants } = &fields["transport"].schema else { panic!("expected OneOf") };
  let SchemaType::Object { fields: tcp_fields, .. } = &variants[0] else { panic!("expected Object") };
  assert_eq!((&tcp_fields["kind"].schema, tcp_fields["kind"].required, &tcp_fields["kind"].default), (&SchemaType::one_of(["tcp"]), true, &None));

  let input = cfg_val!({
    "primary" => { "host" => "api.example.com" },
    "fallback" => null,
    "transport" => { "kind" => "tcp", "endpoint" => { "host" => "127.0.0.1" } },
    "retries" => 3,
    "headers" => { "x-env" => "prod" },
  });
  assert!(schema.validate(&input).is_ok());
  let resolved = schema.resolve(&input).unwrap();
  assert_eq!(resolved.get("primary").unwrap().get("port"), Some(&cfg_val!(443)));
  assert_eq!(resolved.get("transport").unwrap().get("endpoint").unwrap().get("port"), Some(&cfg_val!(443)));
  assert_eq!((resolved.get("note"), resolved.get("level")), (Some(&cfg_val!(null)), Some(&cfg_val!("info"))));

  let bad_tag = cfg_val!({ "primary" => { "host" => "a" }, "transport" => { "kind" => "quic" } });
  let err = schema.validate(&bad_tag).unwrap_err();
  assert_eq!(err.path, "$.transport");
  assert!(err.message.contains("value must be one of"), "unexpected error: {err}");

  // Draft-07 `definitions` + lenient `additionalProperties: true` + `const: null` nullable.
  let draft07 = cfg_val!({
    "type" => "object",
    "additionalProperties" => true,
    "definitions" => { "Port" => { "type" => "integer", "minimum" => 1, "maximum" => 65535 } },
    "properties" => { "port" => { "anyOf" => [{ "$ref" => "#/definitions/Port" }, { "const" => null }] } },
  });
  let d07_schema = SchemaType::from_json_schema(&draft07).unwrap();
  assert!(d07_schema.validate(&cfg_val!({ "port" => null, "extra" => "ok" })).is_ok());
  assert!(d07_schema.validate(&cfg_val!({ "port" => 8080 })).is_ok());
  assert_err_contains(d07_schema.validate(&cfg_val!({ "port" => 70000 })), "above the maximum");

  // RFC 6901 `~01` must unescape to `~1` (not `/`).
  let tilde01 = cfg_val!({ "$defs" => { "a~1b" => { "type" => "boolean" } }, "$ref" => "#/$defs/a~01b" });
  assert_eq!(SchemaType::from_json_schema(&tilde01).unwrap(), SchemaType::Boolean);
}

#[cfg(feature = "json-schema-import")]
#[test]
fn json_schema_import_security_cycles_depth_and_error_paths() {
  for bad_root in [cfg_val!(null), cfg_val!(true), cfg_val!(1), cfg_val!("string"), cfg_val!([])] {
    assert_import_err(&bad_root, "$", "expected schema object");
  }

  for (doc, path, needle) in [
    // Direct, indirect, and root `$ref` cycles.
    (cfg_val!({ "$defs" => { "A" => { "$ref" => "#/$defs/A" } }, "$ref" => "#/$defs/A" }), "$.$ref", "circular $ref"),
    (
      cfg_val!({ "$defs" => { "A" => { "type" => "object", "properties" => { "b" => { "$ref" => "#/$defs/B" } } }, "B" => { "$ref" => "#/$defs/A" } }, "$ref" => "#/$defs/A" }),
      "$.properties.b.$ref",
      "circular $ref",
    ),
    (cfg_val!({ "type" => "object", "properties" => { "self" => { "$ref" => "#" } } }), "$.properties.self.$ref", "circular $ref"),
    // Remote $ref URIs, unsupported anchors, unresolvable pointers, invalid RFC 6901 escapes.
    (cfg_val!({ "$ref" => "https://example.com/schema.json" }), "$.$ref", "remote $ref URI"),
    (cfg_val!({ "$ref" => "other.json#/$defs/Foo" }), "$.$ref", "remote $ref URI"),
    (cfg_val!({ "$ref" => "#anchor" }), "$.$ref", "unsupported local $ref"),
    (cfg_val!({ "$ref" => "#/properties/foo" }), "$.$ref", "must target #/$defs/... or #/definitions/..."),
    (cfg_val!({ "$ref" => "#/$defs/Missing" }), "$.$ref", "unresolvable $ref"),
    (cfg_val!({ "$defs" => {}, "$ref" => "#/$defs" }), "$.$ref", "missing definition name"),
    (cfg_val!({ "$defs" => {}, "$ref" => "#/$defs/bad~2esc" }), "$.$ref", "invalid JSON Pointer"),
    (cfg_val!({ "$defs" => {}, "$ref" => "#/$defs/trailing~" }), "$.$ref", "invalid JSON Pointer"),
    // Invalid numeric bounds.
    (cfg_val!({ "type" => "number", "minimum" => f64::NAN }), "$.minimum", "finite"),
    (cfg_val!({ "type" => "number", "maximum" => f64::INFINITY }), "$.maximum", "finite"),
    (cfg_val!({ "type" => "number", "minimum" => "10" }), "$.minimum", "expected number"),
    (cfg_val!({ "type" => "number", "minimum" => 10.0, "maximum" => 5.0 }), "$", "exceeds maximum"),
    (cfg_val!({ "type" => "integer", "minimum" => 1.5 }), "$.minimum", "invalid integer bound"),
    (cfg_val!({ "type" => "integer", "minimum" => 10, "maximum" => 5 }), "$", "exceeds maximum"),
    (cfg_val!({ "type" => "string", "minLength" => -1 }), "$.minLength", "non-negative"),
    (cfg_val!({ "type" => "string", "minLength" => 5, "maxLength" => 2 }), "$", "exceeds maxLength"),
    (cfg_val!({ "type" => "array", "items" => { "type" => "boolean" }, "maxItems" => -2 }), "$.maxItems", "non-negative"),
    // Non-string enum entries & invalid const / keywords.
    (cfg_val!({ "type" => "string", "enum" => ["ok", 42] }), "$.enum[1]", "non-string \"enum\" entry"),
    (cfg_val!({ "const" => 7 }), "$.const", "non-string \"const\""),
    (cfg_val!({ "type" => "integer", "const" => 7 }), "$.const", "unsupported \"const\""),
    (cfg_val!({ "type" => "null" }), "$.type", "standalone \"null\""),
    (cfg_val!({ "type" => ["null"] }), "$.type", "standalone \"null\""),
    (cfg_val!({ "anyOf" => [] }), "$.anyOf", "must not be empty"),
    (cfg_val!({ "type" => "array" }), "$", "requires \"items\""),
    (cfg_val!({ "type" => "object", "properties" => {}, "additionalProperties" => 123 }), "$.additionalProperties", "must be a boolean or schema object"),
    (cfg_val!({ "type" => "object", "properties" => {}, "required" => ["ghost"] }), "$.required[0]", "not defined in \"properties\""),
  ] {
    assert_import_err(&doc, path, needle);
  }

  // Depth limit: structural nesting (MAX_SCHEMA_DEPTH - 1 passes, MAX_SCHEMA_DEPTH fails).
  let ok_arr = (0..(MAX_SCHEMA_DEPTH - 1)).fold(cfg_val!({ "type" => "boolean" }), |acc, _| cfg_val!({ "type" => "array", "items" => acc }));
  assert!(SchemaType::from_json_schema(&ok_arr).is_ok());
  let arr_err = SchemaType::from_json_schema(&cfg_val!({ "type" => "array", "items" => ok_arr })).unwrap_err();
  assert!(arr_err.path.starts_with("$.items") && arr_err.message.contains("depth exceeded"), "unexpected error: {arr_err}");

  // Depth limit: acyclic $ref chain.
  let build_ref_chain = |hops: usize| {
    let defs = (0..hops)
      .map(|i| {
        let target = if i + 1 == hops { cfg_val!({ "type" => "boolean" }) } else { cfg_val!({ "$ref" => format!("#/$defs/d{}", i + 1) }) };
        (format!("d{i}"), target)
      })
      .collect::<Vec<_>>();
    cfg_val!({ "$defs" => ConfigValue::object(defs), "$ref" => "#/$defs/d0" })
  };
  assert_eq!(SchemaType::from_json_schema(&build_ref_chain(MAX_SCHEMA_DEPTH - 1)).unwrap(), SchemaType::Boolean);
  assert_import_err(&build_ref_chain(MAX_SCHEMA_DEPTH), "$", "depth exceeded");

  // Node budget: 30-level binary acyclic $ref DAG fails fast without exponential expansion.
  let mut dag_defs = vec![("n0".into(), cfg_val!({ "type" => "boolean" }))];
  for i in 1..=30 {
    let target = format!("#/$defs/n{}", i - 1);
    dag_defs.push((format!("n{i}"), cfg_val!({ "type" => "object", "properties" => { "a" => { "$ref" => target.clone() }, "b" => { "$ref" => target } } })));
  }
  let dag_err = SchemaType::from_json_schema(&cfg_val!({ "$defs" => ConfigValue::object(dag_defs), "$ref" => "#/$defs/n30" })).unwrap_err();
  assert!(dag_err.path.starts_with("$.properties.") && dag_err.message.contains("node limit exceeded"), "unexpected error: {dag_err}");

  // Node budget: flat schema at exactly MAX_SCHEMA_NODES passes; MAX_SCHEMA_NODES + 1 fails.
  let build_flat_object = |prop_count: usize| {
    let props = (0..prop_count).map(|i| (format!("p{i}"), cfg_val!({ "type" => "boolean" }))).collect::<Vec<_>>();
    cfg_val!({ "type" => "object", "properties" => ConfigValue::object(props) })
  };
  assert!(SchemaType::from_json_schema(&build_flat_object(MAX_SCHEMA_NODES - 1)).is_ok());
  let flat_err = SchemaType::from_json_schema(&build_flat_object(MAX_SCHEMA_NODES)).unwrap_err();
  assert!(flat_err.path.starts_with("$.properties.") && flat_err.message.contains("node limit exceeded"), "unexpected error: {flat_err}");
}

#[cfg(feature = "json-schema-import")]
#[test]
fn json_schema_import_ref_array_pointer_boundaries() {
  let defs = cfg_val!({
    "arr" => [{ "type" => "boolean" }, { "type" => "integer", "minimum" => 1 }],
    "nested" => [{ "items" => [{ "type" => "string", "minLength" => 2 }] }],
    "scalar" => "not-a-container",
  });

  // Valid RFC 6901 array indices under both `$defs` and `definitions`.
  let s0 = SchemaType::from_json_schema(&cfg_val!({ "$defs" => defs.clone(), "$ref" => "#/$defs/arr/0" })).unwrap();
  assert_eq!(s0, SchemaType::Boolean);
  assert!(s0.validate(&cfg_val!(true)).is_ok() && s0.resolve(&cfg_val!(false)).unwrap() == cfg_val!(false));

  let s1 = SchemaType::from_json_schema(&cfg_val!({ "definitions" => defs.clone(), "$ref" => "#/definitions/arr/1" })).unwrap();
  assert_eq!(s1, SchemaType::integer_range(Some(1), None));
  assert!(s1.validate(&cfg_val!(5)).is_ok());
  assert_err_contains(s1.validate(&cfg_val!(0)), "below the minimum");

  let sn = SchemaType::from_json_schema(&cfg_val!({ "$defs" => defs.clone(), "$ref" => "#/$defs/nested/0/items/0" })).unwrap();
  assert_eq!(sn, SchemaType::String { min_len: Some(2), max_len: None, one_of: None, format: None });
  assert!(sn.validate(&cfg_val!("ok")).is_ok());
  assert_err_contains(sn.validate(&cfg_val!("x")), "shorter than 2 chars");

  // Out-of-bounds, usize overflow, non-numeric, `-`, scalar traversal, leading zeros, and signed indices.
  for ptr in [
    "#/$defs/arr/2", "#/$defs/arr/999999999999999999999999999999999999999", "#/$defs/arr/foo", "#/$defs/arr/1a", "#/$defs/arr/", "#/$defs/arr/-", "#/$defs/scalar/0", "#/$defs/scalar/key",
    "#/$defs/arr/00", "#/$defs/arr/01", "#/$defs/arr/+0", "#/$defs/arr/+1", "#/$defs/arr/-1",
  ] {
    let err = SchemaType::from_json_schema(&cfg_val!({ "$defs" => defs.clone(), "$ref" => ptr })).expect_err(ptr);
    assert_eq!(err.path, "$.$ref", "unexpected path for {ptr}: {err}");
    assert!(err.message.contains("unresolvable $ref"), "unexpected message for {ptr}: {err}");
  }
}

#[cfg(feature = "json-schema-import")]
#[test]
fn json_schema_import_typed_arrays_and_union_keywords() {
  // Multi-type array (`parse_typed`) + validate & resolve.
  let multi = SchemaType::from_json_schema(&cfg_val!({ "type" => ["string", "integer"] })).unwrap();
  assert_eq!(multi, SchemaType::Union { variants: vec![SchemaType::string(), SchemaType::integer()] });
  assert!(multi.validate(&cfg_val!("hi")).is_ok() && multi.validate(&cfg_val!(7)).is_ok());
  assert_err_contains(multi.validate(&cfg_val!(null)), "no union variant matched");
  assert_err_contains(multi.validate(&cfg_val!(true)), "no union variant matched");
  assert_eq!((multi.resolve(&cfg_val!("hi")).unwrap(), multi.resolve(&cfg_val!(7)).unwrap()), (cfg_val!("hi"), cfg_val!(7)));

  // Nullable multi-type array.
  let opt_multi = SchemaType::from_json_schema(&cfg_val!({ "type" => ["string", "integer", "null"] })).unwrap();
  assert_eq!(opt_multi, SchemaType::Optional { inner: Box::new(SchemaType::Union { variants: vec![SchemaType::string(), SchemaType::integer()] }) });
  for v in [cfg_val!(null), cfg_val!("ok"), cfg_val!(42)] {
    assert!(opt_multi.validate(&v).is_ok());
    assert_eq!(opt_multi.resolve(&v).unwrap(), v);
  }
  assert_err_contains(opt_multi.validate(&cfg_val!(false)), "no union variant matched");

  // Duplicate type deduplication (single, nullable single, and multi-type).
  assert_eq!(SchemaType::from_json_schema(&cfg_val!({ "type" => ["string", "string"] })).unwrap(), SchemaType::string());
  assert_eq!(SchemaType::from_json_schema(&cfg_val!({ "type" => ["string", "null", "string", "null"] })).unwrap(), SchemaType::string().optional());
  assert_eq!(SchemaType::from_json_schema(&cfg_val!({ "type" => ["string", "integer", "string"] })).unwrap(), SchemaType::Union { variants: vec![SchemaType::string(), SchemaType::integer()] });

  // Nullable multi-branch `oneOf` and `anyOf` exercising both `validate` and `resolve` (with object default).
  for kw in ["oneOf", "anyOf"] {
    let null_branch = if kw == "oneOf" { cfg_val!({ "type" => "null" }) } else { cfg_val!({ "const" => null }) };
    let doc = cfg_val!({
      kw => [
        { "type" => "integer", "minimum" => 1 },
        { "type" => "object", "additionalProperties" => false, "properties" => { "host" => { "type" => "string" }, "port" => { "type" => "integer", "default" => 8080 } }, "required" => ["host"] },
        null_branch,
      ]
    });
    let schema = SchemaType::from_json_schema(&doc).unwrap();
    if kw == "oneOf" {
      assert!(matches!(&schema, SchemaType::Optional { inner } if matches!(inner.as_ref(), SchemaType::OneOf { variants } if variants.len() == 2)));
    } else {
      assert!(matches!(&schema, SchemaType::Optional { inner } if matches!(inner.as_ref(), SchemaType::Union { variants } if variants.len() == 2)));
    }
    assert!(schema.validate(&cfg_val!(null)).is_ok() && schema.validate(&cfg_val!(3)).is_ok());
    assert!(schema.validate(&cfg_val!({ "host" => "localhost" })).is_ok());
    assert_err_contains(schema.validate(&cfg_val!(0)), "below the minimum");
    assert_err_contains(schema.validate(&cfg_val!(true)), "no union variant matched");
    assert_eq!(schema.resolve(&cfg_val!(null)).unwrap(), cfg_val!(null));
    assert_eq!(schema.resolve(&cfg_val!(3)).unwrap(), cfg_val!(3));
    assert_eq!(schema.resolve(&cfg_val!({ "host" => "localhost" })).unwrap(), cfg_val!({ "host" => "localhost", "port" => 8080 }));
  }

  // Error boundaries for `parse_typed` and `parse_union_keyword`.
  for (doc, expected_path, needle) in [
    (cfg_val!({ "type" => [] }), "$.type", "must not be empty"),
    (cfg_val!({ "type" => ["string", 42] }), "$.type[1]", "expected type name string"),
    (cfg_val!({ "type" => 123 }), "$.type", "must be a string or array of strings"),
    (cfg_val!({ "type" => "widget" }), "$.type", "unsupported schema type"),
    (cfg_val!({ "type" => ["string", "widget"] }), "$.type", "unsupported schema type"),
    (cfg_val!({ "oneOf" => [] }), "$.oneOf", "must not be empty"),
    (cfg_val!({ "oneOf" => "bad" }), "$.oneOf", "expected array of schemas"),
    (cfg_val!({ "anyOf" => 42 }), "$.anyOf", "expected array of schemas"),
    (cfg_val!({ "oneOf" => [{ "type" => "null" }] }), "$.oneOf", "standalone \"null\""),
    (cfg_val!({ "anyOf" => [{ "type" => "null" }, { "const" => null }] }), "$.anyOf", "standalone \"null\""),
  ] {
    let err = SchemaType::from_json_schema(&doc).expect_err("expected import error");
    assert_eq!(err.path, expected_path, "unexpected path in: {err}");
    assert!(err.message.contains(needle), "expected {needle:?} in: {err}");
  }
}

fn assert_compiled_parity(schema: &SchemaType, cases: &[ConfigValue]) {
  let compiled = schema.compile();
  for val in cases {
    assert_eq!(compiled.validate(val), schema.validate(val), "validate parity mismatch for {val:?}");
    let s_res = schema.resolve(val);
    let c_res = compiled.resolve(val);
    assert_eq!(c_res, s_res, "resolve parity mismatch for {val:?}");
    if let (Ok(ConfigValue::Object(so)), Ok(ConfigValue::Object(co))) = (&s_res, &c_res) {
      assert_eq!(co.as_slice(), so.as_slice(), "resolve deterministic field order mismatch for {val:?}");
    }
  }
}

#[test]
fn compiled_schema_is_send_sync_and_matches_schema_type_parity() {
  fn assert_send_sync<T: Send + Sync>() {}
  assert_send_sync::<cordis_spec::CompiledSchema>();

  // 1. Primitives, numbers, integers, strings, and large one_of enums.
  assert_compiled_parity(&SchemaType::Boolean, &[cfg_val!(true), cfg_val!(false), cfg_val!(1), cfg_val!(null)]);
  assert_compiled_parity(
    &SchemaType::Number { min: Some(-2.5), max: Some(10.0), integer: true, exclusive_min: None, exclusive_max: None, multiple_of: None },
    &[cfg_val!(0), cfg_val!(4.0), cfg_val!(-3), cfg_val!(10.5), cfg_val!(4.25), cfg_val!(f64::NAN), cfg_val!("x")],
  );
  assert_compiled_parity(&SchemaType::integer_range(Some(-10), Some(10)), &[cfg_val!(-10), cfg_val!(10.0), cfg_val!(-11), cfg_val!(11), cfg_val!(2.5), cfg_val!(9_223_372_036_854_775_808.0)]);
  let one_of_64 = SchemaType::one_of((0..64).map(|i| format!("opt_{i:02}")));
  assert_compiled_parity(&one_of_64, &[cfg_val!("opt_00"), cfg_val!("opt_63"), cfg_val!("missing"), cfg_val!(42)]);
  assert_compiled_parity(&SchemaType::String { min_len: Some(2), max_len: Some(4), one_of: None, format: None }, &[cfg_val!("hé"), cfg_val!("🚀"), cfg_val!("abcde")]);

  // 2. Nested strict & lenient objects, defaults, required+default, arrays, and maps.
  let mut req_def_fields = BTreeMap::new();
  req_def_fields.insert("host".into(), Field::new(SchemaType::string(), true));
  req_def_fields.insert("port".into(), Field::new(SchemaType::integer_range(Some(1), Some(65535)), true).with_default(cfg_val!(8080)));
  req_def_fields.insert("mode".into(), Field::new(one_of_64.clone(), false).with_default(cfg_val!("opt_01")));
  req_def_fields.insert("tags".into(), Field::new(SchemaType::array(SchemaType::string()).max_items(3).build(), false));
  req_def_fields.insert("labels".into(), Field::new(SchemaType::map(SchemaType::integer_range(Some(0), None)), false));
  req_def_fields.insert("nested".into(), Field::new(SchemaType::object().field_with_default("enabled", SchemaType::boolean(), cfg_val!(true)).build(), false));
  let strict_obj = SchemaType::Object { fields: req_def_fields.clone(), additional: ObjectAdditional::Closed, min_properties: None, max_properties: None };
  let lenient_obj = SchemaType::Object { fields: req_def_fields, additional: ObjectAdditional::Open, min_properties: None, max_properties: None };
  let obj_cases = vec![
    cfg_val!({ "host" => "localhost", "port" => 3000 }),
    cfg_val!({ "host" => "localhost" }), // missing required field with default: validate errs, resolve succeeds
    cfg_val!({ "port" => 3000 }),        // missing required field without default
    cfg_val!({ "host" => "localhost", "port" => 3000, "extra" => 1 }),
    cfg_val!({ "host" => "localhost", "port" => 3000, "nested" => {}, "tags" => ["a", "b"], "labels" => { "k" => 5 } }),
    cfg_val!({ "host" => "localhost", "port" => 3000, "tags" => ["a", "b", "c", "d"] }),
    cfg_val!({ "host" => "localhost", "port" => 3000, "labels" => { "bad" => -1 } }),
    cfg_val!(42),
  ];
  assert_compiled_parity(&strict_obj, &obj_cases);
  assert_compiled_parity(&lenient_obj, &obj_cases);

  // 3. Wide object (65..=256 fields) exercising InlineBits256 FieldBitSet path (WideBits handles > 256).
  let mut wide_builder = SchemaType::object();
  let mut wide_entries = Vec::new();
  for i in 0..96_i64 {
    let name = format!("f{i:03}");
    if i % 2 == 0 {
      wide_builder = wide_builder.required_field(&name, SchemaType::integer());
      wide_entries.push((name, cfg_val!(i)));
    } else {
      wide_builder = wide_builder.field_with_default(&name, SchemaType::integer(), cfg_val!(i * 10));
    }
  }
  let wide_schema = wide_builder.build();
  let mut wide_missing = wide_entries.clone();
  wide_missing.pop();
  let mut wide_extra = wide_entries.clone();
  wide_extra.push(("unknown_99".into(), cfg_val!(1)));
  assert_compiled_parity(&wide_schema, &[ConfigValue::object(wide_entries), ConfigValue::object(wide_missing), ConfigValue::object(wide_extra)]);

  // 4. Tagged unions (both <= 8 linear and > 8 hashed) & untagged unions.
  for n in [4usize, 16] {
    let variants: Vec<SchemaType> = (0..n)
      .map(|i| {
        SchemaType::object()
          .required_field("kind", SchemaType::one_of([format!("v{i}")]))
          .required_field("x", SchemaType::integer())
          .field_with_default("d", SchemaType::boolean(), cfg_val!(true))
          .build()
      })
      .collect();
    let union_s = SchemaType::union(variants);
    assert_compiled_parity(
      &union_s,
      &[
        cfg_val!({ "kind" => "v0", "x" => 1 }),
        cfg_val!({ "kind" => format!("v{}", n - 1), "x" => 9 }),
        cfg_val!({ "kind" => "unknown", "x" => 1 }),
        cfg_val!({ "kind" => "v0", "x" => "bad" }),
        cfg_val!("not-an-object"),
      ],
    );
  }
  let untagged = SchemaType::union([SchemaType::string().optional(), SchemaType::integer_range(Some(10), None)]);
  assert_compiled_parity(&untagged, &[cfg_val!(null), cfg_val!("ok"), cfg_val!(12), cfg_val!(5), cfg_val!(false)]);

  // 5. Depth limit boundaries.
  let mut s_ok = SchemaType::integer();
  let mut v_ok = cfg_val!(1);
  for _ in 0..(MAX_SCHEMA_DEPTH - 1) {
    s_ok = SchemaType::array(s_ok).build();
    v_ok = cfg_val!([v_ok]);
  }
  assert_compiled_parity(&s_ok, &[v_ok.clone()]);
  let s_too_deep = SchemaType::array(s_ok).build();
  assert_compiled_parity(&s_too_deep, &[cfg_val!([v_ok])]);
}

#[cfg(feature = "json-schema-import")]
#[test]
fn json_schema_import_shared_ref_dag_memoization_cycles_and_bomb_guard() {
  // 1. Shared $defs and definitions DAG with multiple $ref pointers.
  let dag_doc = cfg_val!({
    "type" => "object",
    "additionalProperties" => false,
    "$defs" => {
      "Leaf" => { "type" => "integer", "minimum" => 0, "maximum" => 100 },
      "Pair" => {
        "type" => "object",
        "additionalProperties" => false,
        "properties" => {
          "a" => { "$ref" => "#/$defs/Leaf" },
          "b" => { "$ref" => "#/$defs/Leaf" }
        },
        "required" => ["a", "b"]
      }
    },
    "properties" => {
      "first" => { "$ref" => "#/$defs/Pair" },
      "second" => { "$ref" => "#/$defs/Pair" },
      "third" => { "$ref" => "#/$defs/Pair" }
    },
    "required" => ["first", "second", "third"]
  });
  let schema = SchemaType::from_json_schema(&dag_doc).unwrap();
  let compiled = schema.compile();
  let ok_val = cfg_val!({
    "first" => { "a" => 1, "b" => 2 },
    "second" => { "a" => 3, "b" => 4 },
    "third" => { "a" => 5, "b" => 100 }
  });
  let bad_val = cfg_val!({
    "first" => { "a" => 1, "b" => 2 },
    "second" => { "a" => 3, "b" => 101 },
    "third" => { "a" => 5, "b" => 6 }
  });
  assert_eq!(compiled.validate(&ok_val), Ok(()));
  assert_eq!(compiled.validate(&bad_val), schema.validate(&bad_val));
  assert_eq!(compiled.validate(&bad_val).unwrap_err().path, "$.second.b");

  // 2. Circular $ref still rejected with memoization enabled.
  let cycle_doc = cfg_val!({
    "$defs" => {
      "A" => { "$ref" => "#/$defs/B" },
      "B" => { "$ref" => "#/$defs/A" }
    },
    "$ref" => "#/$defs/A"
  });
  let cycle_err = SchemaType::from_json_schema(&cycle_doc).unwrap_err();
  assert!(cycle_err.message.contains("circular $ref"), "unexpected cycle error: {cycle_err}");

  // 3. Exponential DAG expansion bomb (only 15 $defs in JSON, 2^15 > MAX_SCHEMA_NODES expanded nodes).
  let mut bomb_defs = vec![("D0".into(), cfg_val!({ "type" => "integer" }))];
  for i in 1..=15 {
    let prev = format!("#/$defs/D{}", i - 1);
    bomb_defs.push((
      format!("D{i}"),
      cfg_val!({
        "type" => "object",
        "properties" => {
          "l" => { "$ref" => prev.clone() },
          "r" => { "$ref" => prev }
        }
      }),
    ));
  }
  let bomb_doc = cfg_val!({
    "$defs" => ConfigValue::object(bomb_defs),
    "$ref" => "#/$defs/D15"
  });
  let bomb_err = SchemaType::from_json_schema(&bomb_doc).unwrap_err();
  assert!(bomb_err.message.contains("schema node limit exceeded"), "expected node limit error for DAG bomb, got: {bomb_err}");

  // 4. Cached $ref referenced at shallow depth (ok) and deep depth (exceeds MAX_SCHEMA_DEPTH).
  let mut deep_leaf = cfg_val!({ "type" => "integer" });
  for _ in 0..70 {
    deep_leaf = cfg_val!({ "type" => "array", "items" => deep_leaf });
  }
  let mut deep_wrapper = cfg_val!({ "$ref" => "#/$defs/DeepLeaf" });
  for _ in 0..70 {
    deep_wrapper = cfg_val!({ "type" => "array", "items" => deep_wrapper });
  }
  let depth_cache_doc = cfg_val!({
    "type" => "object",
    "$defs" => { "DeepLeaf" => deep_leaf },
    "properties" => {
      "shallow" => { "$ref" => "#/$defs/DeepLeaf" },
      "too_deep" => deep_wrapper
    }
  });
  let depth_err = SchemaType::from_json_schema(&depth_cache_doc).unwrap_err();
  assert!(depth_err.message.contains("nesting depth exceeded"), "expected depth error on cached ref, got: {depth_err}");
}

#[cfg(feature = "json-schema-import")]
#[test]
fn json_schema_import_fails_closed_on_unsupported_sibling_and_mismatched_constraints() {
  // 1. Unsupported numeric, string, array, object, and composition/conditional keywords.
  for (doc, path, kw) in [
    // Numeric (mismatched type)
    (cfg_val!({ "type" => "string", "multipleOf" => 2 }), "$.multipleOf", "multipleOf"),
    // String
    (cfg_val!({ "type" => "string", "pattern" => "^[a-z]+$" }), "$.pattern", "pattern"),
    (cfg_val!({ "type" => "string", "contentEncoding" => "base64" }), "$.contentEncoding", "contentEncoding"),
    (cfg_val!({ "type" => "string", "contentMediaType" => "application/json" }), "$.contentMediaType", "contentMediaType"),
    (cfg_val!({ "type" => "string", "contentSchema" => { "type" => "object" } }), "$.contentSchema", "contentSchema"),
    // Array
    (cfg_val!({ "type" => "string", "prefixItems" => [{ "type" => "string" }] }), "$.prefixItems", "prefixItems"),
    (cfg_val!({ "type" => "array", "items" => { "type" => "string" }, "contains" => { "type" => "string" } }), "$.contains", "contains"),
    (cfg_val!({ "type" => "array", "items" => { "type" => "string" }, "minContains" => 1 }), "$.minContains", "minContains"),
    (cfg_val!({ "type" => "array", "items" => { "type" => "string" }, "maxContains" => 2 }), "$.maxContains", "maxContains"),
    (cfg_val!({ "type" => "array", "items" => { "type" => "string" }, "additionalItems" => false }), "$.additionalItems", "additionalItems"),
    // Object
    (cfg_val!({ "type" => "string", "minProperties" => 1 }), "$.minProperties", "minProperties"),
    (cfg_val!({ "type" => "string", "maxProperties" => 5 }), "$.maxProperties", "maxProperties"),
    (cfg_val!({ "type" => "object", "patternProperties" => { "^x-" => { "type" => "string" } } }), "$.patternProperties", "patternProperties"),
    (cfg_val!({ "type" => "object", "propertyNames" => { "minLength" => 1 } }), "$.propertyNames", "propertyNames"),
    // Composition / conditional / unevaluated / dependencies
    (cfg_val!({ "not" => { "type" => "null" } }), "$.not", "not"),
    (cfg_val!({ "type" => "object", "if" => { "type" => "object" }, "then" => { "type" => "object" }, "else" => { "type" => "object" } }), "$.if", "if"),
    (cfg_val!({ "type" => "object", "dependentRequired" => { "a" => ["b"] } }), "$.dependentRequired", "dependentRequired"),
    (cfg_val!({ "type" => "object", "dependentSchemas" => { "a" => { "type" => "object" } } }), "$.dependentSchemas", "dependentSchemas"),
    (cfg_val!({ "type" => "object", "dependencies" => { "a" => ["b"] } }), "$.dependencies", "dependencies"),
    (cfg_val!({ "type" => "object", "unevaluatedProperties" => false }), "$.unevaluatedProperties", "unevaluatedProperties"),
    (cfg_val!({ "type" => "array", "items" => { "type" => "boolean" }, "unevaluatedItems" => false }), "$.unevaluatedItems", "unevaluatedItems"),
  ] {
    assert_import_err(&doc, path, kw);
  }

  // 2. Sibling validation constraints alongside `$ref`, `anyOf`, `oneOf`, and null branches.
  for (doc, path, kw) in [
    (cfg_val!({ "$defs" => { "S" => { "type" => "string" } }, "$ref" => "#/$defs/S", "minLength" => 3 }), "$.minLength", "minLength"),
    (cfg_val!({ "$defs" => { "N" => { "type" => "integer" } }, "$ref" => "#/$defs/N", "minimum" => 1 }), "$.minimum", "minimum"),
    (cfg_val!({ "$defs" => { "O" => { "type" => "object" } }, "$ref" => "#/$defs/O", "required" => ["a"] }), "$.required", "required"),
    (cfg_val!({ "anyOf" => [{ "type" => "string" }, { "type" => "integer" }], "minLength" => 1 }), "$.minLength", "minLength"),
    (cfg_val!({ "anyOf" => [{ "type" => "string" }], "oneOf" => [{ "type" => "integer" }] }), "$.oneOf", "oneOf"),
    (cfg_val!({ "oneOf" => [{ "type" => "string" }, { "type" => "integer" }], "minimum" => 0 }), "$.minimum", "minimum"),
    (cfg_val!({ "oneOf" => [{ "type" => "string" }], "type" => "string" }), "$.type", "type"),
    (cfg_val!({ "anyOf" => [{ "type" => "string" }, { "type" => "null", "not" => { "type" => "null" } }] }), "$.anyOf[1].not", "not"),
    (cfg_val!({ "oneOf" => [{ "type" => "string" }, { "const" => null, "minimum" => 1 }] }), "$.oneOf[1].minimum", "minimum"),
    (cfg_val!({ "type" => "string", "const" => "a", "enum" => ["a", "b"] }), "$.enum", "cannot combine"),
    (cfg_val!({ "type" => ["string", "integer"], "enum" => ["a", "b"] }), "$.enum", "enum"),
    (cfg_val!({ "type" => ["string", "integer"], "const" => "a" }), "$.const", "const"),
  ] {
    assert_import_err(&doc, path, kw);
  }

  // 3. `required` on map schemas (schema-valued `additionalProperties` without `properties`).
  for doc in [
    cfg_val!({ "type" => "object", "additionalProperties" => { "type" => "string" }, "required" => ["a"] }),
    cfg_val!({ "additionalProperties" => { "type" => "integer" }, "required" => ["a"] }),
    cfg_val!({ "type" => "object", "additionalProperties" => { "type" => "string" }, "required" => [] }),
  ] {
    assert_import_err(&doc, "$.required", "required");
  }

  // 4. Mismatched-type constraints.
  for (doc, path, kw) in [
    (cfg_val!({ "type" => "string", "minimum" => 1 }), "$.minimum", "minimum"),
    (cfg_val!({ "type" => "string", "maximum" => 10 }), "$.maximum", "maximum"),
    (cfg_val!({ "type" => "integer", "minLength" => 1 }), "$.minLength", "minLength"),
    (cfg_val!({ "type" => "number", "maxLength" => 5 }), "$.maxLength", "maxLength"),
    (cfg_val!({ "type" => "object", "items" => { "type" => "string" } }), "$.items", "items"),
    (cfg_val!({ "type" => "array", "items" => { "type" => "string" }, "properties" => {} }), "$.properties", "properties"),
    (cfg_val!({ "type" => "boolean", "minimum" => 0 }), "$.minimum", "minimum"),
    (cfg_val!({ "type" => "boolean", "enum" => ["true"] }), "$.enum", "enum"),
    (cfg_val!({ "type" => ["string", "integer"], "items" => { "type" => "boolean" } }), "$.items", "items"),
    (cfg_val!({ "const" => "ok", "minimum" => 1 }), "$.minimum", "minimum"),
    (cfg_val!({ "items" => { "type" => "string" }, "minLength" => 1 }), "$.minLength", "minLength"),
    (cfg_val!({ "properties" => { "a" => { "type" => "string" } }, "maxItems" => 2 }), "$.maxItems", "maxItems"),
  ] {
    assert_import_err(&doc, path, kw);
  }
}

#[cfg(feature = "json-schema-import")]
#[test]
fn json_schema_import_preserves_valid_metadata_and_annotation_keywords() {
  let doc = cfg_val!({
    "$schema" => DRAFT_2020_12,
    "$id" => "https://example.com/config.schema.json",
    "title" => "Root Config",
    "description" => "Top-level configuration",
    "$comment" => "Generated for test",
    "deprecated" => false,
    "readOnly" => false,
    "writeOnly" => false,
    "examples" => [{ "name" => "demo", "count" => 3 }],
    "default" => { "name" => "demo", "count" => 1 },
    "$defs" => {
      "Name" => {
        "title" => "Name",
        "description" => "Resource name",
        "$comment" => "non-empty",
        "examples" => ["alpha"],
        "type" => "string",
        "minLength" => 1
      }
    },
    "definitions" => {
      "Count" => {
        "type" => "integer",
        "minimum" => 0,
        "deprecated" => true,
        "readOnly" => true
      }
    },
    "type" => "object",
    "additionalProperties" => false,
    "properties" => {
      "name" => { "$ref" => "#/$defs/Name", "title" => "Name Ref", "description" => "Ref description", "$comment" => "ref comment", "writeOnly" => true },
      "count" => { "$ref" => "#/definitions/Count", "default" => 1 },
      "opt" => {
        "title" => "Optional Choice",
        "anyOf" => [
          { "type" => "string", "examples" => ["x"] },
          { "type" => "null", "description" => "No value", "$comment" => "nullable" }
        ]
      },
      "labels" => {
        "title" => "Labels Map",
        "type" => "object",
        "additionalProperties" => { "type" => "string", "deprecated" => false }
      }
    },
    "required" => ["name"]
  });

  let schema = SchemaType::from_json_schema(&doc).unwrap();
  assert_compiled_parity(
    &schema,
    &[
      cfg_val!({ "name" => "ok" }),
      cfg_val!({ "name" => "ok", "count" => 5, "opt" => null, "labels" => { "env" => "prod" } }),
      cfg_val!({ "name" => "" }),
      cfg_val!({ "name" => "ok", "count" => -1 }),
    ],
  );
}

#[cfg(feature = "json-schema-import")]
#[test]
fn json_schema_oneof_enforces_exclusive_match_with_compiled_parity() {
  // 1. Overlapping numeric ranges: [0..10] vs [5..15].
  let range_doc = cfg_val!({
    "oneOf" => [
      { "type" => "integer", "minimum" => 0, "maximum" => 10 },
      { "type" => "integer", "minimum" => 5, "maximum" => 15 }
    ]
  });
  let range_schema = SchemaType::from_json_schema(&range_doc).unwrap();
  assert!(matches!(&range_schema, SchemaType::OneOf { variants } if variants.len() == 2));
  // Round-trip via to_json_schema preserves `oneOf`.
  assert_eq!(SchemaType::from_json_schema(&range_schema.to_json_schema(None, None)).unwrap(), range_schema);

  // Only 0..4 and 11..15 match exactly one branch; 5..10 match BOTH and must be rejected; <0 or >15 match NONE.
  assert!(range_schema.validate(&cfg_val!(2)).is_ok());
  assert!(range_schema.validate(&cfg_val!(12)).is_ok());
  let overlap_err = range_schema.validate(&cfg_val!(7)).unwrap_err();
  assert!(overlap_err.message.contains("more than one"), "expected multi-match error, got: {overlap_err}");
  assert_err_contains(range_schema.validate(&cfg_val!(-1)), "below the minimum");
  assert_err_contains(range_schema.validate(&cfg_val!(20)), "above the maximum");
  assert_compiled_parity(&range_schema, &[cfg_val!(0), cfg_val!(4), cfg_val!(5), cfg_val!(7), cfg_val!(10), cfg_val!(11), cfg_val!(15), cfg_val!(-1), cfg_val!(16), cfg_val!("str")]);

  // 2. Overlapping object branches (including defaults in resolve).
  let obj_doc = cfg_val!({
    "oneOf" => [
      { "type" => "object", "properties" => { "a" => { "type" => "string" }, "d" => { "type" => "integer", "default" => 1 } }, "required" => ["a"] },
      { "type" => "object", "properties" => { "b" => { "type" => "string" } }, "required" => ["b"] }
    ]
  });
  let obj_schema = SchemaType::from_json_schema(&obj_doc).unwrap();
  assert!(obj_schema.validate(&cfg_val!({ "a" => "x" })).is_ok());
  assert!(obj_schema.validate(&cfg_val!({ "b" => "y" })).is_ok());
  assert_err_contains(obj_schema.validate(&cfg_val!({ "a" => "x", "b" => "y" })), "more than one");
  assert_err_contains(obj_schema.validate(&cfg_val!({})), "missing required field");
  assert_eq!(obj_schema.resolve(&cfg_val!({ "a" => "x" })).unwrap(), cfg_val!({ "a" => "x", "d" => 1 }));
  assert_err_contains(obj_schema.resolve(&cfg_val!({ "a" => "x", "b" => "y" })), "more than one");
  assert_compiled_parity(&obj_schema, &[cfg_val!({ "a" => "x" }), cfg_val!({ "b" => "y" }), cfg_val!({ "a" => "x", "b" => "y" }), cfg_val!({}), cfg_val!(42)]);

  // 3. Disjoint tagged oneOf (fast path) + compiled parity.
  let tagged_doc = cfg_val!({
    "oneOf" => [
      { "type" => "object", "additionalProperties" => false, "properties" => { "kind" => { "const" => "a" }, "v" => { "type" => "integer" } }, "required" => ["kind", "v"] },
      { "type" => "object", "additionalProperties" => false, "properties" => { "kind" => { "const" => "b" }, "s" => { "type" => "string" } }, "required" => ["kind", "s"] }
    ]
  });
  let tagged_schema = SchemaType::from_json_schema(&tagged_doc).unwrap();
  assert_compiled_parity(&tagged_schema, &[cfg_val!({ "kind" => "a", "v" => 1 }), cfg_val!({ "kind" => "b", "s" => "hi" }), cfg_val!({ "kind" => "c" }), cfg_val!({ "kind" => "a", "v" => "bad" })]);

  // 4. Overlapping null branches in `oneOf` fail closed at import time.
  for bad_null_oneof in
    [cfg_val!({ "oneOf" => [{ "type" => "null" }, { "const" => null }, { "type" => "string" }] }), cfg_val!({ "oneOf" => [{ "type" => "null" }, { "type" => ["string", "null"] }] })]
  {
    let err = SchemaType::from_json_schema(&bad_null_oneof).expect_err("expected overlapping null oneOf error");
    assert_eq!(err.path, "$.oneOf");
    assert!(err.message.contains("overlapping \"null\""), "unexpected error: {err}");
  }
}

#[test]
fn compiled_schema_deep_nesting_does_not_stack_overflow() {
  // Build a 2,048-level deep schema (far beyond MAX_SCHEMA_DEPTH = 64).
  let mut deep_schema = SchemaType::Boolean;
  for _ in 0..2048 {
    deep_schema = SchemaType::optional(deep_schema);
  }
  let compiled = deep_schema.compile();
  assert!(compiled.validate(&cfg_val!(null)).is_ok());

  let err_c = compiled.validate(&cfg_val!(true)).expect_err("expected depth error");
  assert!(err_c.message.contains("nesting depth exceeded"), "got: {err_c}");
  assert_eq!(compiled.resolve(&cfg_val!(true)), Err(err_c.clone()));
  assert_eq!(deep_schema.validate(&cfg_val!(true)), Err(err_c.clone()));
  assert_eq!(deep_schema.resolve(&cfg_val!(true)), Err(err_c));

  // Deeply nested array schema beyond MAX_SCHEMA_DEPTH.
  let mut deep_arr = SchemaType::integer();
  for _ in 0..2048 {
    deep_arr = SchemaType::array(deep_arr).build();
  }
  let compiled_arr = deep_arr.compile();
  let mut deep_val = cfg_val!(1);
  for _ in 0..(MAX_SCHEMA_DEPTH + 4) {
    deep_val = ConfigValue::Array(vec![deep_val]);
  }
  let err = compiled_arr.validate(&deep_val).expect_err("expected array depth error");
  assert!(err.message.contains("nesting depth exceeded"), "got: {err}");
  assert_eq!(deep_arr.validate(&deep_val), Err(err));
}

#[test]
fn string_format_scanners_rfc_edge_cases_and_json_schema_roundtrip() {
  let long_label = "a".repeat(63);
  let over_label = "a".repeat(64);
  let valid_long_host = format!("{long_label}.{long_label}.{long_label}.com");
  let over_253_host = format!("{long_label}.{long_label}.{long_label}.{long_label}.com");

  let cases: &[(StringFormat, &str, &[&str], &[&str])] = &[
    (
      StringFormat::Email,
      "email",
      &["user@example.com", "first.last+tag@sub.domain.co", "a@b.cd"],
      &["", "no-at", "a@b@c.com", "@example.com", "user@", ".user@example.com", "user.@example.com", "a..b@example.com", "user@nodot", "user@bad..com", "user name@example.com"],
    ),
    (
      StringFormat::Uri,
      "uri",
      &["https://example.com:8080/a%20b?x=1#frag", "urn:isbn:0451450523", "http://[::1]/path", "custom+scheme-1.0:opaque"],
      &["", "noscheme", "1abc:foo", ":missing", "https://example.com/has space", "https://example.com/%2", "https://example.com/%ZZ", "ht!tp://example.com"],
    ),
    (
      StringFormat::Uuid,
      "uuid",
      &["550e8400-e29b-41d4-a716-446655440000", "550E8400-E29B-41D4-A716-446655440000", "00000000-0000-0000-0000-000000000000"],
      &["", "550e8400e29b41d4a716446655440000", "550e8400-e29b-41d4-a716-44665544000", "550e8400-e29b-41d4-a716-44665544000g", "550e8400_e29b_41d4_a716_446655440000"],
    ),
    (
      StringFormat::Date,
      "date",
      &["2000-02-29", "2024-02-29", "2025-12-31", "1970-01-01"],
      &["", "1900-02-29", "2023-02-29", "2024-00-10", "2024-13-01", "2024-04-31", "2024-02-00", "2024/01/01", "2024-1-1", "2024-01-01T00:00:00Z"],
    ),
    (
      StringFormat::DateTime,
      "date-time",
      &["2024-02-29T23:59:59Z", "2024-02-29t12:30:00.123456+05:30", "2024-06-30T23:59:60Z", "2024-01-01T00:00:00-00:00"],
      &["", "2024-02-29", "2024-02-29T12:00:00", "2024-02-29T24:00:00Z", "2024-02-29T12:60:00Z", "2024-02-29T12:00:61Z", "2024-02-29T12:00:00+24:00", "2024-02-29T12:00:00.Z", "1900-02-29T00:00:00Z"],
    ),
    (
      StringFormat::Ipv4,
      "ipv4",
      &["0.0.0.0", "127.0.0.1", "192.168.1.42", "255.255.255.255"],
      &["", "01.2.3.4", "256.0.0.1", "1.2.3", "1.2.3.4.5", "1.2.3.", ".1.2.3", "1..2.3", "-1.0.0.0", "1.2.3.a"],
    ),
    (
      StringFormat::Ipv6,
      "ipv6",
      &["::", "::1", "2001:db8::1", "fe80::1ff:fe23:4567:890a", "::ffff:192.0.2.128", "2001:db8:0:0:0:0:2:1"],
      &["", "::1::2", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "12345::1", ":::", "::ffff:256.0.0.1", "2001:db8::g", ":1:2:3:4:5:6:7"],
    ),
    (
      StringFormat::Hostname,
      "hostname",
      &["localhost", "a.b-c.example.com", "0-9.example.org", valid_long_host.as_str()],
      &["", "-bad.com", "bad-.com", "a..b", "bad_host.com", "example.com.", over_label.as_str(), over_253_host.as_str()],
    ),
  ];

  for &(fmt, name, ok_vals, bad_vals) in cases {
    let schema = SchemaType::string_format(fmt);
    let doc = schema.to_json_schema(None, None);
    assert_eq!(doc.get("format"), Some(&cfg_val!(name)));
    #[cfg(feature = "json-schema-import")]
    assert_eq!(SchemaType::from_json_schema(&doc).unwrap(), schema);

    let mut samples: Vec<ConfigValue> = ok_vals.iter().map(|s| cfg_val!(*s)).collect();
    for s in ok_vals {
      assert!(schema.validate(&cfg_val!(*s)).is_ok(), "expected {name} to accept {s:?}");
    }
    for s in bad_vals {
      assert_err_contains(schema.validate(&cfg_val!(*s)), &format!("format \"{name}\""));
      samples.push(cfg_val!(*s));
    }
    assert_compiled_parity(&schema, &samples);
  }

  // format combined with one_of and min/max len.
  let fmt_one_of = SchemaType::String { min_len: Some(3), max_len: Some(32), one_of: Some(vec!["a@b.co".into(), "c@d.io".into()]), format: Some(StringFormat::Email) };
  assert_compiled_parity(&fmt_one_of, &[cfg_val!("a@b.co"), cfg_val!("x@y.zz"), cfg_val!("not-an-email"), cfg_val!("ab")]);

  // Unknown and non-string format names fail closed at import time.
  #[cfg(feature = "json-schema-import")]
  {
    let err = SchemaType::from_json_schema(&cfg_val!({ "type" => "string", "format" => "unknown-fmt" })).expect_err("expected unknown format error");
    assert!(err.message.contains("unsupported string format"), "got: {err}");
    let err = SchemaType::from_json_schema(&cfg_val!({ "type" => "string", "format" => 42 })).expect_err("expected non-string format error");
    assert!(err.message.contains("must be a string"), "got: {err}");
  }
}

#[test]
fn exclusive_numeric_bounds_tightening_and_json_schema_roundtrip() {
  // Exclusive number bounds + tightening with inclusive bounds.
  let num = SchemaType::number_exclusive_range(Some(0.0), Some(10.0));
  #[cfg(feature = "json-schema-import")]
  assert_eq!(SchemaType::from_json_schema(&num.to_json_schema(None, None)).unwrap(), num);
  check_cases(&num, &[cfg_val!(0.001), cfg_val!(5), cfg_val!(9.999)], &[(cfg_val!(0.0), "must be greater than 0"), (cfg_val!(0), "must be greater than 0"), (cfg_val!(10.0), "must be less than 10")]);
  assert_compiled_parity(&num, &[cfg_val!(-1.0), cfg_val!(0.0), cfg_val!(0.5), cfg_val!(10.0), cfg_val!(11.0)]);

  // Combined inclusive + exclusive tightening (exclusive wins when tighter or equal).
  let tightened_num = SchemaType::Number { min: Some(0.0), max: Some(10.0), integer: false, exclusive_min: Some(0.0), exclusive_max: Some(10.0), multiple_of: None };
  assert_compiled_parity(&tightened_num, &[cfg_val!(0.0), cfg_val!(0.1), cfg_val!(9.9), cfg_val!(10.0)]);
  assert_err_contains(tightened_num.validate(&cfg_val!(0.0)), "must be greater than 0");
  assert_err_contains(tightened_num.validate(&cfg_val!(10.0)), "must be less than 10");

  // Exclusive integer bounds + i64 boundary edge cases.
  let int_s = SchemaType::integer_exclusive_range(Some(0), Some(10));
  #[cfg(feature = "json-schema-import")]
  assert_eq!(SchemaType::from_json_schema(&int_s.to_json_schema(None, None)).unwrap(), int_s);
  check_cases(&int_s, &[cfg_val!(1), cfg_val!(9), cfg_val!(5.0)], &[(cfg_val!(0), "below the minimum"), (cfg_val!(10), "above the maximum"), (cfg_val!(5.5), "expected integer")]);
  assert_compiled_parity(&int_s, &[cfg_val!(0), cfg_val!(1), cfg_val!(9), cfg_val!(10), cfg_val!(5.0), cfg_val!(5.5)]);

  let empty_hi = SchemaType::integer_exclusive_range(Some(i64::MAX), None);
  assert_err_contains(empty_hi.validate(&cfg_val!(i64::MAX)), "above the maximum");
  assert_compiled_parity(&empty_hi, &[cfg_val!(i64::MAX), cfg_val!(0), cfg_val!(i64::MIN)]);

  let empty_lo = SchemaType::integer_exclusive_range(None, Some(i64::MIN));
  assert_err_contains(empty_lo.validate(&cfg_val!(i64::MIN)), "below the minimum");
  assert_compiled_parity(&empty_lo, &[cfg_val!(i64::MIN), cfg_val!(0), cfg_val!(i64::MAX)]);

  // Contradictory bounds fail closed at import time.
  #[cfg(feature = "json-schema-import")]
  for (bad_doc, path, needle) in [
    (cfg_val!({ "type" => "number", "exclusiveMinimum" => 5, "maximum" => 5 }), "$", "exceeds maximum"),
    (cfg_val!({ "type" => "number", "minimum" => 5, "exclusiveMaximum" => 5 }), "$", "exceeds maximum"),
    (cfg_val!({ "type" => "number", "exclusiveMinimum" => 5, "exclusiveMaximum" => 5 }), "$", "exceeds maximum"),
    (cfg_val!({ "type" => "integer", "exclusiveMinimum" => 5, "exclusiveMaximum" => 6 }), "$", "exceeds maximum"),
    (cfg_val!({ "type" => "integer", "exclusiveMinimum" => 1.5 }), "$.exclusiveMinimum", "invalid integer bound"),
  ] {
    assert_import_err(&bad_doc, path, needle);
  }
}

#[test]
fn array_min_items_and_unique_items_with_deep_equal_and_resolve() {
  // minItems + maxItems + uniqueItems round-trip.
  let schema = SchemaType::array(SchemaType::number()).min_items(2).max_items(20).unique_items(true).build();
  let doc = schema.to_json_schema(None, None);
  assert_eq!(doc.get("minItems"), Some(&cfg_val!(2)));
  assert_eq!(doc.get("uniqueItems"), Some(&cfg_val!(true)));
  #[cfg(feature = "json-schema-import")]
  assert_eq!(SchemaType::from_json_schema(&doc).unwrap(), schema);

  // Small array (<= 8 linear path): minItems, 1 == 1.0, -0.0 == 0.
  check_cases(
    &schema,
    &[cfg_val!([1, 2, 3]), cfg_val!([1.5, 2.5])],
    &[(cfg_val!([1]), "fewer than 2 items"), (cfg_val!([1, 1.0]), "duplicate array item"), (cfg_val!([-0.0, 0]), "duplicate array item")],
  );
  assert_compiled_parity(&schema, &[cfg_val!([1]), cfg_val!([1, 2]), cfg_val!([1, 1.0]), cfg_val!([-0.0, 0])]);

  // Large array (> 8 SlotTable + hash_config_value path): 1 == 1.0, -0.0 == 0, reordered object keys.
  let mut large_distinct: Vec<ConfigValue> = (0..12_i64).map(ConfigValue::Int).collect();
  assert!(schema.validate(&ConfigValue::Array(large_distinct.clone())).is_ok());
  large_distinct.push(ConfigValue::Float(3.0)); // duplicates Int(3)
  let err = schema.validate(&ConfigValue::Array(large_distinct.clone())).expect_err("expected duplicate 3.0");
  assert_eq!(err.path, "$[12]");
  assert!(err.message.contains("duplicate array item"), "got: {err}");
  assert_compiled_parity(&schema, &[ConfigValue::Array(large_distinct)]);

  let mut neg_zero_large: Vec<ConfigValue> = (0..10_i64).map(ConfigValue::Int).collect();
  neg_zero_large.push(ConfigValue::Float(-0.0)); // duplicates Int(0)
  assert_compiled_parity(&schema, &[ConfigValue::Array(neg_zero_large.clone())]);
  assert_err_contains(schema.validate(&ConfigValue::Array(neg_zero_large)), "duplicate array item");

  // Reordered object keys in uniqueItems (both <= 8 and > 8).
  let obj_arr = SchemaType::array(SchemaType::object().field("a", SchemaType::integer(), true).field_with_default("b", SchemaType::integer(), cfg_val!(2)).build()).unique_items(true).build();
  let reordered_small = cfg_val!([{ "a" => 1, "b" => 2 }, { "b" => 2, "a" => 1 }]);
  assert_err_contains(obj_arr.validate(&reordered_small), "duplicate array item");
  assert_compiled_parity(&obj_arr, &[reordered_small]);

  let mut reordered_large: Vec<ConfigValue> = (0..10_i64).map(|i| cfg_val!({ "a" => i, "b" => i + 10 })).collect();
  reordered_large.push(cfg_val!({ "b" => 15, "a" => 5 })); // matches index 5 with reversed key order
  let err_large = obj_arr.validate(&ConfigValue::Array(reordered_large.clone())).expect_err("expected reordered dup");
  assert_eq!(err_large.path, "$[10]");
  assert_compiled_parity(&obj_arr, &[ConfigValue::Array(reordered_large)]);

  // Default-induced duplicate during resolve: distinct before defaults, duplicate after!
  let def_dup = cfg_val!([{ "a" => 1 }, { "a" => 1, "b" => 2 }]);
  assert!(obj_arr.validate(&def_dup).is_ok());
  let err_res = obj_arr.resolve(&def_dup).expect_err("expected duplicate after default resolution");
  assert_eq!(err_res.path, "$[1]");
  assert!(err_res.message.contains("duplicate array item"), "got: {err_res}");
  assert_compiled_parity(&obj_arr, &[def_dup]);

  // Invalid import constraints fail closed.
  #[cfg(feature = "json-schema-import")]
  {
    assert_import_err(&cfg_val!({ "type" => "array", "items" => { "type" => "integer" }, "minItems" => 5, "maxItems" => 2 }), "$", "exceeds maxItems");
    assert_import_err(&cfg_val!({ "type" => "array", "items" => { "type" => "integer" }, "uniqueItems" => "yes" }), "$.uniqueItems", "must be a boolean");
  }
}

#[test]
fn all_of_conjunction_sequential_defaults_and_zod_schemars_roundtrip() {
  // 1. Numeric intersection via allOf.
  let num_all = SchemaType::all_of(vec![SchemaType::integer_range(Some(0), None), SchemaType::integer_range(None, Some(10))]);
  #[cfg(feature = "json-schema-import")]
  assert_eq!(SchemaType::from_json_schema(&num_all.to_json_schema(None, None)).unwrap(), num_all);
  check_cases(&num_all, &[cfg_val!(0), cfg_val!(5), cfg_val!(10)], &[(cfg_val!(-1), "below the minimum"), (cfg_val!(11), "above the maximum")]);
  assert_compiled_parity(&num_all, &[cfg_val!(-1), cfg_val!(0), cfg_val!(5), cfg_val!(10), cfg_val!(11), cfg_val!("bad")]);

  // 2. Realistic Zod / schemars Draft 2020-12 schema combining $defs/$ref, allOf, format, exclusive bounds, minItems, uniqueItems, and sequential defaults.
  #[cfg(feature = "json-schema-import")]
  {
    let doc = cfg_val!({
      "$schema" => DRAFT_2020_12,
      "$defs" => {
        "BaseEndpoint" => {
          "type" => "object",
          "properties" => {
            "url" => { "type" => "string", "format" => "uri" },
            "timeout" => { "type" => "number", "exclusiveMinimum" => 0, "maximum" => 60, "default" => 5.0 }
          },
          "required" => ["url"]
        }
      },
      "allOf" => [
        { "$ref" => "#/$defs/BaseEndpoint" },
        {
          "type" => "object",
          "properties" => {
            "contact" => { "type" => "string", "format" => "email" },
            "tags" => { "type" => "array", "items" => { "type" => "string", "minLength" => 1 }, "minItems" => 1, "uniqueItems" => true, "default" => ["default"] }
          },
          "required" => ["contact"]
        }
      ]
    });
    let schema = SchemaType::from_json_schema(&doc).unwrap();
    assert_eq!(SchemaType::from_json_schema(&schema.to_json_schema(None, None)).unwrap(), schema);

    let minimal = cfg_val!({ "url" => "https://api.example.com/v1", "contact" => "ops@example.com" });
    assert!(schema.validate(&minimal).is_ok());
    let resolved = schema.resolve(&minimal).unwrap();
    assert_eq!(resolved.get("timeout"), Some(&cfg_val!(5.0)));
    assert_eq!(resolved.get("tags"), Some(&cfg_val!(["default"])));

    let samples = [
      minimal,
      cfg_val!({ "url" => "not a uri", "contact" => "ops@example.com" }),
      cfg_val!({ "url" => "https://api.example.com", "contact" => "bad-email" }),
      cfg_val!({ "url" => "https://api.example.com", "contact" => "ops@example.com", "timeout" => 0 }),
      cfg_val!({ "url" => "https://api.example.com", "contact" => "ops@example.com", "tags" => ["a", "a"] }),
      cfg_val!({ "url" => "https://api.example.com", "contact" => "ops@example.com", "tags" => [] }),
    ];
    assert_compiled_parity(&schema, &samples);

    // Empty allOf fails closed at import time.
    assert_import_err(&cfg_val!({ "allOf" => [] }), "$.allOf", "must not be empty");
  }
}

#[test]
fn compiled_compound_defaults_preserve_depth_limit_parity() {
  let wrap_objects = |mut sch: SchemaType, mut val: ConfigValue, depth: usize| {
    for _ in 0..depth {
      sch = SchemaType::object().required_field("n", sch).build();
      val = cfg_val!({ "n" => val });
    }
    (sch, val)
  };

  // Helper: place `field_schema` with `default_val` as an optional defaulted field on an object
  // nested `outer_depth` levels deep (so the field's schema sits at depth `outer_depth + 1`).
  // At `at_limit_outer`, both uncompiled and compiled `resolve` must accept; at `at_limit_outer + 1`,
  // both must reject with identical depth errors.
  let assert_default_boundary = |field_schema: SchemaType, default_val: ConfigValue, at_limit_outer: usize| {
    let leaf_obj = SchemaType::object().field_with_default("def", field_schema, default_val).build();

    let (ok_schema, ok_input) = wrap_objects(leaf_obj.clone(), cfg_val!({}), at_limit_outer);
    assert!(ok_schema.resolve(&ok_input).is_ok(), "expected at-limit default to resolve at outer_depth={at_limit_outer}");
    assert_compiled_parity(&ok_schema, &[ok_input]);

    let (over_schema, over_input) = wrap_objects(leaf_obj, cfg_val!({}), at_limit_outer + 1);
    let err = over_schema.resolve(&over_input).expect_err("expected over-limit default to fail");
    assert!(err.message.contains("nesting depth exceeded"), "unexpected error: {err}");
    assert_compiled_parity(&over_schema, &[over_input]);
  };

  // 1. Nested Optional wrappers (3 levels -> relative depth 3 for non-null, 0 for null).
  let opt3 = SchemaType::integer().optional().optional().optional();
  assert_default_boundary(opt3.clone(), cfg_val!(42), MAX_SCHEMA_DEPTH - 5);
  assert_default_boundary(opt3, cfg_val!(null), MAX_SCHEMA_DEPTH - 2);

  // 2. Union default (Union adds 1, nested Optional adds 2 -> relative depth 3).
  let union_s = SchemaType::union([SchemaType::string(), SchemaType::integer().optional().optional()]);
  assert_default_boundary(union_s, cfg_val!(7), MAX_SCHEMA_DEPTH - 5);

  // 3. OneOf default (OneOf adds 1, nested Optional adds 2 -> relative depth 3).
  let one_of_s = SchemaType::OneOf { variants: vec![SchemaType::string(), SchemaType::integer().optional().optional()] };
  assert_default_boundary(one_of_s, cfg_val!(9), MAX_SCHEMA_DEPTH - 5);

  // 4. AllOf default (AllOf adds 1, deeper branch adds 2 -> relative depth 3).
  let all_of_s = SchemaType::all_of([SchemaType::integer_range(Some(0), None), SchemaType::integer_range(None, Some(100)).optional().optional()]);
  assert_default_boundary(all_of_s, cfg_val!(10), MAX_SCHEMA_DEPTH - 5);

  // 5. Nested compound defaults (outer object default relies on inner object field default).
  let inner_defaulted = SchemaType::object().field_with_default("x", SchemaType::integer().optional(), cfg_val!(1)).build();
  assert_default_boundary(inner_defaulted, cfg_val!({}), MAX_SCHEMA_DEPTH - 4);

  // 6. Non-strict object default with deeply nested extra field (> MAX_SCHEMA_DEPTH) does not
  //    overflow or diverge, while its known field still enforces the exact depth boundary.
  let mut deep_extra = cfg_val!(1);
  for _ in 0..(MAX_SCHEMA_DEPTH + 16) {
    deep_extra = cfg_val!([deep_extra]);
  }
  let lenient_field = SchemaType::object().optional_field("known", SchemaType::integer().optional()).lenient().build();
  let lenient_default = cfg_val!({ "known" => 5, "extra_deep" => deep_extra.clone() });
  assert_default_boundary(lenient_field.clone(), lenient_default, MAX_SCHEMA_DEPTH - 4);

  // When only the deeply nested extra field is present in the non-strict default, known field is not
  // traversed, so depth is bounded by the object itself (relative depth 0).
  assert_default_boundary(lenient_field, cfg_val!({ "extra_deep" => deep_extra }), MAX_SCHEMA_DEPTH - 2);
}

#[cfg(feature = "json-schema-import")]
#[test]
fn json_schema_import_multi_type_map_accepts_sibling_keywords_and_rejects_invalid() {
  // 1. Multi-type map + string with sibling string constraints (`minLength`, `maxLength`, `format`).
  let map_or_str_doc = cfg_val!({
    "type" => ["object", "string"],
    "additionalProperties" => { "type" => "integer", "minimum" => 0 },
    "minLength" => 2,
    "maxLength" => 10
  });
  let map_or_str = SchemaType::from_json_schema(&map_or_str_doc).unwrap();
  assert_eq!(
    map_or_str,
    SchemaType::Union { variants: vec![SchemaType::map(SchemaType::integer_range(Some(0), None)), SchemaType::String { min_len: Some(2), max_len: Some(10), one_of: None, format: None },] }
  );
  check_cases(
    &map_or_str,
    &[cfg_val!("ok"), cfg_val!({ "a" => 1, "b" => 0 }), cfg_val!({})],
    &[(cfg_val!("x"), "shorter than 2 chars"), (cfg_val!("waytoolongstring"), "longer than 10 chars"), (cfg_val!({ "a" => -1 }), "below the minimum"), (cfg_val!(42), "no union variant matched")],
  );
  assert_compiled_parity(&map_or_str, &[cfg_val!("ok"), cfg_val!("x"), cfg_val!({ "a" => 1 }), cfg_val!({ "a" => -1 }), cfg_val!(42)]);

  // 2. Nullable multi-type map + string with format.
  let nullable_doc = cfg_val!({
    "type" => ["object", "string", "null"],
    "additionalProperties" => { "type" => "boolean" },
    "format" => "email"
  });
  let nullable_s = SchemaType::from_json_schema(&nullable_doc).unwrap();
  assert_compiled_parity(&nullable_s, &[cfg_val!(null), cfg_val!("a@b.co"), cfg_val!("bad"), cfg_val!({ "k" => true }), cfg_val!({ "k" => 1 })]);
  assert!(nullable_s.validate(&cfg_val!(null)).is_ok());
  assert!(nullable_s.validate(&cfg_val!("a@b.co")).is_ok());
  assert!(nullable_s.validate(&cfg_val!({ "k" => true })).is_ok());
  assert_err_contains(nullable_s.validate(&cfg_val!("not-an-email")), "format \"email\"");

  // 3. Multi-type map + number + array with sibling constraints for all three types.
  let triple_doc = cfg_val!({
    "type" => ["object", "number", "array"],
    "additionalProperties" => { "type" => "string" },
    "minimum" => 1.5,
    "items" => { "type" => "integer" },
    "minItems" => 1
  });
  let triple_s = SchemaType::from_json_schema(&triple_doc).unwrap();
  assert_compiled_parity(&triple_s, &[cfg_val!({ "k" => "v" }), cfg_val!(2.5), cfg_val!(1.0), cfg_val!([1, 2]), cfg_val!([]), cfg_val!(true)]);
  assert!(triple_s.validate(&cfg_val!({ "k" => "v" })).is_ok());
  assert!(triple_s.validate(&cfg_val!(2.5)).is_ok());
  assert!(triple_s.validate(&cfg_val!([1, 2])).is_ok());
  assert_err_contains(triple_s.validate(&cfg_val!(1.0)), "below the minimum");
  assert_err_contains(triple_s.validate(&cfg_val!([])), "fewer than 1 items");

  // 4. Negative cases: invalid, mismatched, or disallowed keywords must still be rejected.
  for (doc, expected_path, needle) in [
    // `required` is still rejected on multi-type map schemas.
    (cfg_val!({ "type" => ["object", "string"], "additionalProperties" => { "type" => "integer" }, "required" => ["a"] }), "$.required", "required"),
    // Keyword belonging to a type NOT in the union is rejected.
    (cfg_val!({ "type" => ["object", "string"], "additionalProperties" => { "type" => "integer" }, "minimum" => 1 }), "$.minimum", "minimum"),
    // `const` / `enum` remain disallowed on multi-type schemas.
    (cfg_val!({ "type" => ["object", "string"], "additionalProperties" => { "type" => "integer" }, "const" => "a" }), "$.const", "const"),
    (cfg_val!({ "type" => ["object", "string"], "additionalProperties" => { "type" => "integer" }, "enum" => ["a"] }), "$.enum", "enum"),
    // Unknown JSON Schema keyword is rejected.
    (cfg_val!({ "type" => ["object", "string"], "additionalProperties" => { "type" => "integer" }, "minLength" => 1, "pattern" => "^a" }), "$.pattern", "pattern"),
    // Single-type and nullable single-type map schemas still reject sibling string keywords.
    (cfg_val!({ "type" => "object", "additionalProperties" => { "type" => "integer" }, "minLength" => 1 }), "$.minLength", "minLength"),
    (cfg_val!({ "type" => ["object", "null"], "additionalProperties" => { "type" => "integer" }, "minLength" => 1 }), "$.minLength", "minLength"),
    // Typeless map schema still rejects sibling string keywords and `required`.
    (cfg_val!({ "additionalProperties" => { "type" => "integer" }, "minLength" => 1 }), "$.minLength", "minLength"),
    (cfg_val!({ "additionalProperties" => { "type" => "integer" }, "required" => ["a"] }), "$.required", "required"),
  ] {
    assert_import_err(&doc, expected_path, needle);
  }
}

#[test]
fn one_of_masks_heap_over_16_variants_tagged_and_untagged() {
  // 1. Untagged OneOf with 20 variants (> INLINE_MASKS = 16 -> Masks::Heap).
  let mut variants: Vec<SchemaType> = (0..18).map(|i| SchemaType::one_of([format!("v{i}")])).collect();
  variants.push(SchemaType::integer_range(Some(0), Some(10)));
  variants.push(SchemaType::integer_range(Some(5), Some(15)));
  let untagged = SchemaType::OneOf { variants };

  assert!(untagged.validate(&cfg_val!("v0")).is_ok());
  assert!(untagged.validate(&cfg_val!("v17")).is_ok());
  assert!(untagged.validate(&cfg_val!(2)).is_ok());
  assert!(untagged.validate(&cfg_val!(12)).is_ok());
  assert_err_contains(untagged.validate(&cfg_val!(7)), "more than one");
  assert_err_contains(untagged.validate(&cfg_val!("v18")), "value must be one of");
  assert_err_contains(untagged.validate(&cfg_val!(true)), "no union variant matched");
  assert_compiled_parity(&untagged, &[cfg_val!("v0"), cfg_val!("v17"), cfg_val!("v18"), cfg_val!(2), cfg_val!(7), cfg_val!(12), cfg_val!(-1), cfg_val!(true)]);

  // 2. Tagged OneOf with 20 object variants (> 16 -> Masks::Heap + SlotTable tag dispatch).
  let tagged_variants: Vec<SchemaType> =
    (0..20).map(|i| SchemaType::object().required_field("kind", SchemaType::one_of([format!("t{i}")])).required_field("n", SchemaType::integer_range(Some(i), Some(i + 10))).build()).collect();
  let tagged = SchemaType::OneOf { variants: tagged_variants };

  assert!(tagged.validate(&cfg_val!({ "kind" => "t0", "n" => 5 })).is_ok());
  assert!(tagged.validate(&cfg_val!({ "kind" => "t19", "n" => 25 })).is_ok());
  assert_err_contains(tagged.validate(&cfg_val!({ "kind" => "t19", "n" => 1 })), "no union variant matched");
  assert_err_contains(tagged.validate(&cfg_val!({ "kind" => "unknown", "n" => 1 })), "no union variant matched");
  assert_compiled_parity(
    &tagged,
    &[
      cfg_val!({ "kind" => "t0", "n" => 5 }),
      cfg_val!({ "kind" => "t17", "n" => 20 }),
      cfg_val!({ "kind" => "t19", "n" => 25 }),
      cfg_val!({ "kind" => "t19", "n" => 1 }),
      cfg_val!({ "kind" => "unknown", "n" => 1 }),
    ],
  );
}

#[cfg(feature = "json-schema-import")]
#[test]
fn json_schema_import_ref_cache_and_required_fields_over_8_entries() {
  // 16 distinct $defs referenced twice each (> 8 promotes RefCache to SlotTable + triggers needs_grow)
  // and 12 required fields (> 8 builds req_table SlotTable in parse_object).
  const DEFS: usize = 16;
  const REQ: usize = 12;

  let mut defs = Vec::with_capacity(DEFS);
  let mut props = Vec::with_capacity(DEFS * 2);
  let mut required = Vec::with_capacity(REQ);
  for i in 0..DEFS {
    defs.push((format!("D{i}"), cfg_val!({ "type" => "integer", "minimum" => i as i64 })));
    let target = format!("#/$defs/D{i}");
    props.push((format!("f{i}"), cfg_val!({ "$ref" => target.clone() })));
    props.push((format!("g{i}"), cfg_val!({ "$ref" => target })));
    if i < REQ {
      required.push(cfg_val!(format!("f{i}")));
    }
  }
  let doc = cfg_val!({
    "type" => "object",
    "additionalProperties" => false,
    "$defs" => ConfigValue::object(defs),
    "properties" => ConfigValue::object(props),
    "required" => ConfigValue::Array(required),
  });

  let schema = SchemaType::from_json_schema(&doc).unwrap();
  let SchemaType::Object { fields, additional, .. } = &schema else { panic!("expected Object") };
  assert_eq!(*additional, ObjectAdditional::Closed);
  assert_eq!(fields.len(), DEFS * 2);
  for i in 0..DEFS {
    assert_eq!(fields[&format!("f{i}")].required, i < REQ);
    assert!(!fields[&format!("g{i}")].required);
    assert_eq!(fields[&format!("f{i}")].schema, SchemaType::integer_range(Some(i as i64), None));
    assert_eq!(fields[&format!("g{i}")].schema, SchemaType::integer_range(Some(i as i64), None));
  }

  let valid_entries: Vec<(String, ConfigValue)> = (0..REQ).map(|i| (format!("f{i}"), cfg_val!(i as i64))).collect();
  let valid_obj = ConfigValue::object(valid_entries.clone());
  assert!(schema.validate(&valid_obj).is_ok());

  let mut missing_last = valid_entries;
  missing_last.pop();
  let missing_obj = ConfigValue::object(missing_last);
  assert_err_contains(schema.validate(&missing_obj), "missing required field \"f11\"");
  assert_compiled_parity(&schema, &[valid_obj, missing_obj]);

  // Undefined required field in a >8-entry required list fails closed with exact index path.
  let bad_props: Vec<(String, ConfigValue)> = (0..9).map(|i| (format!("p{i}"), cfg_val!({ "type" => "boolean" }))).collect();
  let mut bad_req: Vec<ConfigValue> = (0..9).map(|i| cfg_val!(format!("p{i}"))).collect();
  bad_req.push(cfg_val!("ghost"));
  let bad_doc = cfg_val!({
    "type" => "object",
    "properties" => ConfigValue::object(bad_props),
    "required" => ConfigValue::Array(bad_req),
  });
  assert_import_err(&bad_doc, "$.required[9]", "required field \"ghost\" is not defined in \"properties\"");
}

#[test]
fn one_of_and_union_default_resolution_parity_all_of_and_unique_items() {
  // 1. OneOf ambiguity detection with AllOf default chaining:
  //    Branch 1 accepts any lenient object with `a`.
  //    Branch 2 is AllOf([sets default `x = 10`, requires `x >= 5`]), which ONLY matches after defaults materialize!
  let branch_direct = SchemaType::object().required_field("a", SchemaType::string()).lenient().build();
  let branch_all_of_def = SchemaType::all_of([
    SchemaType::object().required_field("a", SchemaType::string()).field_with_default("x", SchemaType::integer(), cfg_val!(10)).lenient().build(),
    SchemaType::object().required_field("x", SchemaType::integer_range(Some(5), None)).lenient().build(),
  ]);
  let one_of_ambig = SchemaType::OneOf { variants: vec![branch_direct.clone(), branch_all_of_def.clone()] };
  let input_a = cfg_val!({ "a" => "hello" });
  // Without defaults (validate), branch 2 fails missing `x`, so validate accepts branch 1.
  assert!(one_of_ambig.validate(&input_a).is_ok());
  // With defaults (resolve), BOTH branches match -> must report ambiguity!
  let err = one_of_ambig.resolve(&input_a).expect_err("expected OneOf ambiguity after AllOf default chaining");
  assert!(err.message.contains("more than one"), "unexpected error: {err}");
  assert_compiled_parity(&one_of_ambig, &[input_a.clone(), cfg_val!({ "a" => "hello", "x" => 1 })]);
  // Reversed branch order must also report ambiguity.
  let one_of_ambig_rev = SchemaType::OneOf { variants: vec![branch_all_of_def, branch_direct] };
  assert_err_contains(one_of_ambig_rev.resolve(&input_a), "more than one");
  assert_compiled_parity(&one_of_ambig_rev, &[input_a]);

  // 2. OneOf acceptance when secondary branch fails `unique_items` ONLY after object defaults materialize.
  let item_obj = SchemaType::object().required_field("a", SchemaType::integer()).field_with_default("b", SchemaType::integer(), cfg_val!(2)).build();
  let branch_plain_arr = SchemaType::array(item_obj.clone()).build();
  let branch_unique_arr = SchemaType::array(item_obj).unique_items(true).build();
  let one_of_unique = SchemaType::OneOf { variants: vec![branch_plain_arr, branch_unique_arr] };

  // Elements are distinct before defaults, duplicate after `b = 2` materializes -> only branch 1 matches!
  let dup_after_def = cfg_val!([{ "a" => 1 }, { "a" => 1, "b" => 2 }]);
  let resolved = one_of_unique.resolve(&dup_after_def).expect("secondary branch must fail unique_items after defaults");
  assert_eq!(resolved, cfg_val!([{ "a" => 1, "b" => 2 }, { "a" => 1, "b" => 2 }]));
  // Distinct even after defaults -> both branches match -> ambiguity!
  let distinct_after_def = cfg_val!([{ "a" => 1 }, { "a" => 2 }]);
  assert_err_contains(one_of_unique.resolve(&distinct_after_def), "more than one");
  assert_compiled_parity(&one_of_unique, &[dup_after_def, distinct_after_def]);

  // 3. Union and OneOf error diagnostics preserve post-default failure paths & messages.
  //    Branch 1: AllOf where `x` defaults to 3, then second branch requires `x >= 10` -> fails at `$.x` ("below the minimum").
  //    Branch 2: AllOf where `y` defaults to "short", then second branch requires `min_len: 10` -> fails at `$.y` ("shorter than 10 chars").
  let fail_all_of_1 = SchemaType::all_of([
    SchemaType::object().field_with_default("x", SchemaType::integer(), cfg_val!(3)).lenient().build(),
    SchemaType::object().required_field("x", SchemaType::integer_range(Some(10), None)).lenient().build(),
  ]);
  let fail_all_of_2 = SchemaType::all_of([
    SchemaType::object().field_with_default("y", SchemaType::string(), cfg_val!("short")).lenient().build(),
    SchemaType::object().required_field("y", SchemaType::String { min_len: Some(10), max_len: None, one_of: None, format: None }).lenient().build(),
  ]);
  for schema in [SchemaType::Union { variants: vec![fail_all_of_1.clone(), fail_all_of_2.clone()] }, SchemaType::OneOf { variants: vec![fail_all_of_1, fail_all_of_2] }] {
    let err = schema.resolve(&cfg_val!({})).expect_err("expected post-default union failure");
    assert_eq!(err.path, "$");
    assert!(err.message.contains("$.x: 3 is below the minimum 10"), "missing post-default AllOf path/msg in: {err}");
    assert!(err.message.contains("$.y: string shorter than 10 chars"), "missing second post-default AllOf path/msg in: {err}");
    assert_compiled_parity(&schema, &[cfg_val!({})]);
  }

  //    Array unique_items post-default failure diagnostics in Union and OneOf.
  let dup_branch = SchemaType::array(SchemaType::object().required_field("a", SchemaType::integer()).field_with_default("b", SchemaType::integer(), cfg_val!(2)).build()).unique_items(true).build();
  let str_arr_branch = SchemaType::array(SchemaType::string()).build();
  let dup_input = cfg_val!([{ "a" => 1 }, { "a" => 1, "b" => 2 }]);
  for schema in [SchemaType::Union { variants: vec![dup_branch.clone(), str_arr_branch.clone()] }, SchemaType::OneOf { variants: vec![dup_branch, str_arr_branch] }] {
    let err = schema.resolve(&dup_input).expect_err("expected post-default unique_items union failure");
    assert!(err.message.contains("$[1]: duplicate array item"), "missing post-default duplicate path/msg in: {err}");
    assert_compiled_parity(&schema, std::slice::from_ref(&dup_input));
  }
}

#[test]
fn tuple_closed_open_rest_defaults_unique_union_and_postcard_roundtrip() {
  // 1. Closed tuple via builder (`items: false`): (string, integer >= 0, boolean)
  let closed = SchemaType::tuple([SchemaType::string(), SchemaType::integer_range(Some(0), None), SchemaType::boolean()]).min_items(2).build();
  assert_eq!(closed.name(), "array");
  check_cases(
    &closed,
    &[cfg_val!(["ok", 42]), cfg_val!(["ok", 0, true])],
    &[
      (cfg_val!(["only-one"]), "fewer than 2 items"),
      (cfg_val!(["ok", 1, true, "extra"]), "more than 3 items"),
      (cfg_val!([123, 1]), "expected string, got number"),
      (cfg_val!(["ok", -5]), "below the minimum"),
      (cfg_val!(["ok", 1, "nope"]), "expected boolean, got string"),
      (cfg_val!("not-an-array"), "expected array, got string"),
    ],
  );
  let err_pos = closed.validate(&cfg_val!(["ok", -5])).unwrap_err();
  assert_eq!(err_pos.path, "$[1]");
  assert_compiled_parity(&closed, &[cfg_val!(["ok", 42]), cfg_val!(["ok", 0, true]), cfg_val!(["only-one"]), cfg_val!(["ok", 1, true, "extra"]), cfg_val!(["ok", -5]), cfg_val!("not-an-array")]);

  // 2. Open tuple: validates prefix positions, allows arbitrary trailing items up to max_items.
  let open = SchemaType::tuple([SchemaType::string(), SchemaType::integer()]).open().max_items(4).build();
  check_cases(
    &open,
    &[cfg_val!([]), cfg_val!(["a"]), cfg_val!(["a", 1]), cfg_val!(["a", 1, true, { "k" => "v" }])],
    &[(cfg_val!(["a", "bad"]), "expected number, got string"), (cfg_val!(["a", 1, 2, 3, 4]), "more than 4 items")],
  );
  assert_compiled_parity(&open, &[cfg_val!([]), cfg_val!(["a", 1, true, null]), cfg_val!(["a", "bad"]), cfg_val!(["a", 1, 2, 3, 4])]);

  // 3. Rest-typed tuple (`items: { ... }`): validates prefix positionally and tail against rest schema.
  let rest_typed = SchemaType::tuple([SchemaType::string(), SchemaType::boolean()]).rest(SchemaType::integer_range(Some(10), None)).build();
  check_cases(
    &rest_typed,
    &[cfg_val!(["head", true]), cfg_val!(["head", false, 10, 20, 30])],
    &[(cfg_val!(["head", true, 5]), "below the minimum"), (cfg_val!(["head", true, 10, "bad"]), "expected number, got string")],
  );
  let err_tail = rest_typed.validate(&cfg_val!(["head", true, 10, "bad"])).unwrap_err();
  assert_eq!(err_tail.path, "$[3]");
  assert_compiled_parity(&rest_typed, &[cfg_val!(["head", true]), cfg_val!(["head", false, 10, 20]), cfg_val!(["head", true, 5]), cfg_val!(["head", true, 10, "bad"])]);

  // 4. Nested defaults in prefix AND rest items, plus open tuple preserving trailing items when prefix defaults materialize.
  let def_obj = SchemaType::object().required_field("a", SchemaType::integer()).field_with_default("b", SchemaType::integer(), cfg_val!(2)).build();
  let open_with_defs = SchemaType::tuple([def_obj.clone(), SchemaType::string()]).open().build();
  let open_in = cfg_val!([{ "a" => 1 }, "tag", { "extra" => true }, 99]);
  assert_eq!(open_with_defs.resolve(&open_in).unwrap(), cfg_val!([{ "a" => 1, "b" => 2 }, "tag", { "extra" => true }, 99]));
  assert_compiled_parity(&open_with_defs, &[open_in, cfg_val!([{ "a" => 1, "b" => 9 }, "tag", "tail"])]);

  let rest_with_defs = SchemaType::tuple([def_obj.clone()]).rest(def_obj.clone()).unique_items(true).build();
  let tup_ok = cfg_val!([{ "a" => 1 }, { "a" => 2 }]);
  assert_eq!(rest_with_defs.resolve(&tup_ok).unwrap(), cfg_val!([{ "a" => 1, "b" => 2 }, { "a" => 2, "b" => 2 }]));
  // Distinct before defaults, duplicate after defaults materialize across prefix and rest!
  let tup_dup = cfg_val!([{ "a" => 1 }, { "a" => 1, "b" => 2 }]);
  assert!(rest_with_defs.validate(&tup_dup).is_ok());
  let err_dup = rest_with_defs.resolve(&tup_dup).expect_err("expected post-default tuple duplicate");
  assert_eq!(err_dup.path, "$[1]");
  assert!(err_dup.message.contains("duplicate array item"), "got: {err_dup}");
  assert_compiled_parity(&rest_with_defs, &[tup_ok, tup_dup]);

  // 5. Tuple in Union & OneOf (kind-mask bit 16 + overlapping array/tuple variants).
  let union_s = SchemaType::Union { variants: vec![SchemaType::string(), closed.clone()] };
  let one_of_s = SchemaType::OneOf {
    variants: vec![SchemaType::tuple([SchemaType::string(), SchemaType::integer()]).closed().build(), SchemaType::tuple([SchemaType::boolean(), SchemaType::integer()]).closed().build()],
  };
  assert_compiled_parity(&union_s, &[cfg_val!("hi"), cfg_val!(["ok", 1]), cfg_val!(["ok", -1]), cfg_val!(42)]);
  assert_compiled_parity(&one_of_s, &[cfg_val!(["a", 1]), cfg_val!([true, 2]), cfg_val!([1, 2]), cfg_val!("bad")]);

  // 6. Postcard binary round-trip for all TupleRest variants and unchanged SchemaType::Array compatibility.
  for s in [&closed, &open, &rest_typed, &rest_with_defs] {
    let bytes = postcard::to_allocvec(s).expect("postcard encode tuple");
    let decoded: SchemaType = postcard::from_bytes(&bytes).expect("postcard decode tuple");
    assert_eq!(&decoded, s);
  }
  let arr_s = SchemaType::array(SchemaType::integer()).min_items(1).max_items(5).unique_items(true).build();
  let arr_bytes = postcard::to_allocvec(&arr_s).expect("postcard encode array");
  // SchemaType::Array discriminant must remain 3 (0=Boolean, 1=Number, 2=String, 3=Array).
  assert_eq!(arr_bytes[0], 3);
  assert_eq!(postcard::from_bytes::<SchemaType>(&arr_bytes).unwrap(), arr_s);
}

#[cfg(feature = "json-schema-import")]
#[test]
fn json_schema_draft_2020_12_prefix_items_roundtrip_and_rejection() {
  // 1. schemars-style closed tuple: prefixItems + items: false + minItems/maxItems
  let closed_doc = cfg_val!({
    "$schema" => DRAFT_2020_12,
    "type" => "array",
    "prefixItems" => [
      { "type" => "string", "minLength" => 1 },
      { "type" => "integer", "minimum" => 0 }
    ],
    "items" => false,
    "minItems" => 2,
    "maxItems" => 2
  });
  let closed_s = SchemaType::from_json_schema(&closed_doc).unwrap();
  assert!(matches!(&closed_s, SchemaType::Tuple { prefix_items, rest: TupleRest::Closed, min_items: Some(2), max_items: Some(2), unique_items: false } if prefix_items.len() == 2));
  let exported_closed = closed_s.to_json_schema(None, None);
  assert_eq!(exported_closed.get("type"), Some(&cfg_val!("array")));
  assert_eq!(exported_closed.get("items"), Some(&cfg_val!(false)));
  assert_eq!(SchemaType::from_json_schema(&exported_closed).unwrap(), closed_s);

  // 2. Open tuple: omitted items AND items: true both import as TupleRest::Open, export omits items.
  let open_omitted_doc = cfg_val!({ "type" => "array", "prefixItems" => [{ "type" => "string" }, { "type" => "boolean" }] });
  let open_true_doc = cfg_val!({ "type" => "array", "prefixItems" => [{ "type" => "string" }, { "type" => "boolean" }], "items" => true });
  let open_s = SchemaType::from_json_schema(&open_omitted_doc).unwrap();
  assert_eq!(SchemaType::from_json_schema(&open_true_doc).unwrap(), open_s);
  assert!(matches!(&open_s, SchemaType::Tuple { rest: TupleRest::Open, .. }));
  let exported_open = open_s.to_json_schema(None, None);
  assert_eq!(exported_open.get("items"), None);
  assert_eq!(SchemaType::from_json_schema(&exported_open).unwrap(), open_s);

  // 3. Rest-typed tuple: prefixItems + items schema + uniqueItems.
  let rest_doc = cfg_val!({
    "type" => "array",
    "prefixItems" => [{ "type" => "string" }],
    "items" => { "type" => "number", "minimum" => 0.0 },
    "uniqueItems" => true
  });
  let rest_s = SchemaType::from_json_schema(&rest_doc).unwrap();
  assert!(matches!(&rest_s, SchemaType::Tuple { rest: TupleRest::Schema(_), unique_items: true, .. }));
  assert_eq!(SchemaType::from_json_schema(&rest_s.to_json_schema(None, None)).unwrap(), rest_s);

  // 4. Typeless prefixItems and multi-type ["array", "string"] with prefixItems.
  let typeless_s = SchemaType::from_json_schema(&cfg_val!({ "prefixItems" => [{ "type" => "integer" }], "items" => false })).unwrap();
  assert!(matches!(typeless_s, SchemaType::Tuple { rest: TupleRest::Closed, .. }));
  let multi_s = SchemaType::from_json_schema(&cfg_val!({
    "type" => ["array", "string"],
    "prefixItems" => [{ "type" => "integer" }],
    "items" => false,
    "minLength" => 2
  }))
  .unwrap();
  assert_compiled_parity(&multi_s, &[cfg_val!([1]), cfg_val!([1, 2]), cfg_val!("ok"), cfg_val!("x"), cfg_val!(true)]);

  // 5. Invalid prefixItems / items rejection with accurate paths.
  for (doc, path, needle) in [
    (cfg_val!({ "type" => "array", "prefixItems" => [] }), "$.prefixItems", "must not be empty"),
    (cfg_val!({ "type" => "array", "prefixItems" => { "type" => "string" } }), "$.prefixItems", "must be an array"),
    (cfg_val!({ "type" => "array", "prefixItems" => [{ "type" => "string" }, 42] }), "$.prefixItems[1]", "expected schema object"),
    (cfg_val!({ "type" => "array", "prefixItems" => [{ "type" => "string" }], "items" => 42 }), "$.items", "must be a boolean or schema object"),
    (cfg_val!({ "type" => "array", "items" => false }), "$.items", "expected schema object"),
    (cfg_val!({ "type" => "array", "items" => [{ "type" => "string" }] }), "$.items", "expected schema object"),
    (cfg_val!({ "type" => "array", "prefixItems" => [{ "type" => "string" }], "minItems" => 3, "maxItems" => 1 }), "$", "exceeds maxItems"),
  ] {
    assert_import_err(&doc, path, needle);
  }

  // 6. Depth limit and node limit enforcement on prefixItems import & tuple validation.
  let mut deep_doc = cfg_val!({ "type" => "boolean" });
  for _ in 0..MAX_SCHEMA_DEPTH {
    deep_doc = cfg_val!({ "type" => "array", "prefixItems" => [deep_doc], "items" => false });
  }
  let depth_err = SchemaType::from_json_schema(&deep_doc).expect_err("expected depth limit error");
  assert!(depth_err.message.contains("nesting depth exceeded"), "got: {depth_err}");

  let too_many = ConfigValue::Array(vec![cfg_val!({ "type" => "boolean" }); MAX_SCHEMA_NODES]);
  let node_err = SchemaType::from_json_schema(&cfg_val!({ "type" => "array", "prefixItems" => too_many })).expect_err("expected node limit error");
  assert!(node_err.message.contains("node limit exceeded"), "got: {node_err}");

  let mut deep_tuple = SchemaType::boolean();
  let mut deep_val = cfg_val!(true);
  for _ in 0..MAX_SCHEMA_DEPTH {
    deep_tuple = SchemaType::tuple([deep_tuple]).build();
    deep_val = cfg_val!([deep_val]);
  }
  let runtime_depth_err = deep_tuple.validate(&deep_val).expect_err("expected runtime tuple depth error");
  assert!(runtime_depth_err.message.contains("nesting depth exceeded"), "got: {runtime_depth_err}");
  assert_compiled_parity(&deep_tuple, &[deep_val]);
}

#[test]
fn direct_ast_evaluator_object_error_precedence_and_key_order_parity() {
  // Error precedence: invalid known field (in input order) > missing required > invalid default > unknown field.
  let schema = SchemaType::object()
    .required_field("a", SchemaType::integer_range(Some(0), Some(10)))
    .required_field("b", SchemaType::string())
    .field_with_default("c", SchemaType::integer_range(Some(1), Some(5)), ConfigValue::Int(999))
    .required_field("z", SchemaType::boolean())
    .build();

  let samples = [
    // Multiple invalid fields in reverse-alphabetical order: must report $.z (input order), not $.a.
    cfg_val!({ "z" => "bad", "a" => 99, "b" => "ok" }),
    // Unknown field before invalid known field: must report invalid known field $.z.
    cfg_val!({ "extra" => 1, "z" => "bad", "a" => 5, "b" => "ok" }),
    // Unknown field + missing required field: must report missing required "b".
    cfg_val!({ "extra" => 1, "a" => 5, "z" => true }),
    // Unknown field + invalid default (resolve): must report $.c default error before unknown field.
    cfg_val!({ "extra" => 1, "a" => 5, "b" => "ok", "z" => true }),
    // Missing required field + invalid default (resolve): must report missing required "b" before $.c.
    cfg_val!({ "a" => 5, "z" => true }),
    // Only unknown field (with valid c supplied): must report first unknown field in input order.
    cfg_val!({ "u2" => 1, "u1" => 2, "a" => 5, "b" => "ok", "c" => 3, "z" => true }),
  ];
  assert_compiled_parity(&schema, &samples);

  // Required field with default: validate rejects missing, resolve applies default.
  let req_with_def = SchemaType::Object {
    fields: BTreeMap::from([
      ("req_def".into(), Field::new(SchemaType::integer_range(Some(1), Some(10)), true).with_default(ConfigValue::Int(7))),
      ("nested".into(), Field::new(SchemaType::object().required_field("x", SchemaType::integer()).field_with_default("y", SchemaType::string(), ConfigValue::String("def_y".into())).build(), true)),
    ]),
    additional: ObjectAdditional::Closed,
    min_properties: None,
    max_properties: None,
  };
  let input = cfg_val!({ "nested" => { "x" => 42 } });
  assert_compiled_parity(&req_with_def, &[input.clone(), cfg_val!({ "nested" => { "x" => 42 }, "req_def" => 3 })]);
  assert_err_contains(req_with_def.validate(&input), "missing required field \"req_def\"");
  let resolved_direct = req_with_def.resolve(&input).unwrap();
  let resolved_compiled = req_with_def.compile().resolve(&input).unwrap();
  assert_eq!(resolved_direct, resolved_compiled);
  // Exact entry ordering preserved: existing "nested" first, appended default "req_def" second.
  let keys: Vec<&str> = resolved_direct.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
  assert_eq!(keys, vec!["nested", "req_def"]);

  // Wide object (> 64 fields) with both valid, invalid, missing, and defaulted fields.
  let mut wide_b = SchemaType::object();
  let mut wide_entries = Vec::new();
  for i in 0..72 {
    let k = format!("f_{i:02}");
    if i % 9 == 0 {
      wide_b = wide_b.field_with_default(&k, SchemaType::integer_range(Some(0), Some(100)), ConfigValue::Int(i as i64));
    } else {
      wide_b = wide_b.required_field(&k, SchemaType::integer_range(Some(0), Some(100)));
      wide_entries.push((k, ConfigValue::Int(i as i64)));
    }
  }
  let wide_schema = wide_b.build();
  let wide_val = ConfigValue::object(wide_entries.clone());
  let mut wide_bad = wide_entries.clone();
  wide_bad[63].1 = ConfigValue::Int(999);
  let mut wide_unk = wide_entries;
  wide_unk.push(("extra".into(), ConfigValue::Bool(true)));
  assert_compiled_parity(&wide_schema, &[wide_val, ConfigValue::object(wide_bad), ConfigValue::object(wide_unk)]);
}

#[test]
fn direct_ast_evaluator_all_variants_union_allof_depth_and_unique_parity() {
  // 1. All 12 SchemaType variants combined in one schema.
  let all_variants = SchemaType::object()
    .required_field("b", SchemaType::boolean())
    .required_field("i", SchemaType::integer_range(Some(-10), Some(10)).exclusive_min_i64(-10).exclusive_max_i64(10))
    .required_field("n", SchemaType::number_range(Some(0.0), Some(1.0)).exclusive_max_f64(1.0))
    .required_field("s", SchemaType::one_of(["alpha@example.com", "beta@example.com"]).with_format(StringFormat::Email))
    .optional_field("opt", SchemaType::integer().optional())
    .required_field("arr", SchemaType::array(SchemaType::object().field_with_default("k", SchemaType::integer(), ConfigValue::Int(1)).build()).min_items(1).max_items(3).unique_items(true).build())
    .required_field("tup_closed", SchemaType::tuple([SchemaType::string(), SchemaType::integer()]).closed().build())
    .required_field("tup_open", SchemaType::tuple([SchemaType::object().field_with_default("v", SchemaType::integer(), ConfigValue::Int(5)).build()]).open().build())
    .required_field("tup_rest", SchemaType::tuple([SchemaType::string()]).rest(SchemaType::integer()).unique_items(true).build())
    .required_field("map", SchemaType::map(SchemaType::object().field_with_default("d", SchemaType::boolean(), ConfigValue::Bool(true)).build()))
    .required_field("uni", SchemaType::union([SchemaType::string(), SchemaType::integer()]))
    .required_field("one", SchemaType::OneOf { variants: vec![SchemaType::integer_range(Some(0), Some(10)), SchemaType::integer_range(Some(5), Some(20))] })
    .required_field(
      "all",
      SchemaType::all_of([
        SchemaType::object().lenient().field_with_default("from_first", SchemaType::integer(), ConfigValue::Int(7)).build(),
        SchemaType::object().lenient().required_field("from_first", SchemaType::integer_range(Some(1), Some(10))).build(),
      ]),
    )
    .build();

  let valid = cfg_val!({
    "b" => true,
    "i" => 0,
    "n" => 0.5,
    "s" => "alpha@example.com",
    "opt" => null,
    "arr" => [{ "k" => 1 }, { "k" => 2 }],
    "tup_closed" => ["hi", 1],
    "tup_open" => [{}, "extra_kept"],
    "tup_rest" => ["tag", 1, 2],
    "map" => { "m1" => {} },
    "uni" => "ok",
    "one" => 2,
    "all" => {}
  });
  let dup_after_default = cfg_val!({
    "b" => true,
    "i" => 0,
    "n" => 0.5,
    "s" => "alpha@example.com",
    "arr" => [{}, { "k" => 1 }],
    "tup_closed" => ["hi", 1],
    "tup_open" => [{}],
    "tup_rest" => ["tag", 1, 1],
    "map" => {},
    "uni" => 3,
    "one" => 15,
    "all" => {}
  });
  let ambiguous_oneof = cfg_val!({
    "b" => true,
    "i" => 0,
    "n" => 0.5,
    "s" => "alpha@example.com",
    "arr" => [{ "k" => 1 }],
    "tup_closed" => ["hi", 1],
    "tup_open" => [{}],
    "tup_rest" => ["tag", 1],
    "map" => {},
    "uni" => false,
    "one" => 7,
    "all" => {}
  });
  assert_compiled_parity(&all_variants, &[valid, dup_after_default, ambiguous_oneof, cfg_val!(42)]);

  // 2. AllOf where variant 1 creates an owned value via default and variant 2 fails with a nested field path.
  let allof_owned_err = SchemaType::all_of([
    SchemaType::object().lenient().field_with_default("injected", SchemaType::integer(), ConfigValue::Int(99)).build(),
    SchemaType::object().lenient().required_field("injected", SchemaType::integer_range(Some(1), Some(10))).build(),
  ]);
  assert_compiled_parity(&allof_owned_err, &[cfg_val!({}), cfg_val!({ "injected" => 5 })]);

  // 3. Union & OneOf: empty variants, > MAX_UNION_REASONS truncation, and OneOf with invalid default on one branch.
  assert_compiled_parity(&SchemaType::Union { variants: vec![] }, &[cfg_val!(1), cfg_val!("x")]);
  assert_compiled_parity(&SchemaType::OneOf { variants: vec![] }, &[cfg_val!(1), cfg_val!(null)]);

  let many_variants = SchemaType::Union { variants: (0..12).map(|i| SchemaType::one_of([format!("v{i}")])).collect() };
  assert_compiled_parity(&many_variants, &[cfg_val!("v11"), cfg_val!("nope"), cfg_val!(123)]);

  let oneof_bad_def = SchemaType::OneOf {
    variants: vec![
      SchemaType::object().lenient().field_with_default("x", SchemaType::integer_range(Some(1), Some(5)), ConfigValue::Int(999)).build(),
      SchemaType::object().lenient().field_with_default("y", SchemaType::integer_range(Some(1), Some(5)), ConfigValue::Int(3)).build(),
    ],
  };
  assert_compiled_parity(&oneof_bad_def, &[cfg_val!({}), cfg_val!({ "x" => 2 })]);

  // 4. Depth boundaries: empty array at depth MAX_SCHEMA_DEPTH - 1 succeeds; non-empty fails at $[...][0].
  let mut arr_127 = SchemaType::boolean();
  for _ in 0..MAX_SCHEMA_DEPTH {
    arr_127 = SchemaType::array(arr_127).build();
  }
  let mut empty_at_127 = ConfigValue::Array(vec![]);
  let mut nonempty_at_127 = ConfigValue::Array(vec![ConfigValue::Bool(true)]);
  for _ in 0..(MAX_SCHEMA_DEPTH - 1) {
    empty_at_127 = ConfigValue::Array(vec![empty_at_127]);
    nonempty_at_127 = ConfigValue::Array(vec![nonempty_at_127]);
  }
  assert!(arr_127.validate(&empty_at_127).is_ok());
  assert_compiled_parity(&arr_127, &[empty_at_127, nonempty_at_127]);

  // 5. Deep Optional inside Union near MAX_SCHEMA_DEPTH (exercises Optional unwrapping in collect_union_reasons).
  let mut deep_opt = SchemaType::boolean();
  for _ in 0..10 {
    deep_opt = deep_opt.optional();
  }
  let mut nested_union = SchemaType::union([deep_opt, SchemaType::string()]);
  let mut nested_val = cfg_val!(42);
  for _ in 0..(MAX_SCHEMA_DEPTH - 6) {
    nested_union = SchemaType::array(nested_union).build();
    nested_val = cfg_val!([nested_val]);
  }
  assert_compiled_parity(&nested_union, &[nested_val]);
}

#[test]
fn wide_bits_260_field_schema_validation_and_resolution() {
  // 260 fields span 5 u64 words in WideBits (> 256 fields): words 0..4 cover 0..256, word 4 covers 256..260.
  let mut fields = BTreeMap::new();
  let mut all_required_entries = Vec::new();
  for i in 0..260_i64 {
    let name = format!("f{i:03}");
    if i % 2 == 0 {
      // Required without default (includes word-boundary indices 0, 64, 128, 192, 256, 258).
      fields.insert(name.clone(), Field::new(SchemaType::integer(), true));
      all_required_entries.push((name, cfg_val!(i)));
    } else if i == 1 || i == 257 {
      // Required with default across word 0 and word 4 (validate rejects missing; resolve injects default).
      fields.insert(name.clone(), Field::new(SchemaType::integer(), true).with_default(cfg_val!(i * 10)));
      all_required_entries.push((name, cfg_val!(i)));
    } else {
      // Optional with default (includes 63, 127, 191, 255, 259).
      fields.insert(name, Field::new(SchemaType::integer(), false).with_default(cfg_val!(i * 10)));
    }
  }
  let strict_schema = SchemaType::Object { fields: fields.clone(), additional: ObjectAdditional::Closed, min_properties: None, max_properties: None };
  let lenient_schema = SchemaType::Object { fields, additional: ObjectAdditional::Open, min_properties: None, max_properties: None };
  let strict_compiled = strict_schema.compile();
  let lenient_compiled = lenient_schema.compile();

  // 1. All required fields present, optional defaults omitted -> validate succeeds, resolve fills defaults < 256 and >= 256.
  let valid = ConfigValue::object(all_required_entries.clone());
  assert_eq!(strict_compiled.validate(&valid), Ok(()));
  let resolved = strict_compiled.resolve(&valid).unwrap();
  assert_eq!(resolved.as_object().unwrap().len(), 260);
  assert_eq!(resolved.get("f000"), Some(&cfg_val!(0)));
  assert_eq!(resolved.get("f003"), Some(&cfg_val!(30)));
  assert_eq!(resolved.get("f255"), Some(&cfg_val!(2550)));
  assert_eq!(resolved.get("f256"), Some(&cfg_val!(256)));
  assert_eq!(resolved.get("f257"), Some(&cfg_val!(257)));
  assert_eq!(resolved.get("f259"), Some(&cfg_val!(2590)));

  // 2. Omitting required-with-default above 256 (f257 in word 4): validate fails, resolve injects default.
  let missing_req_def_hi = ConfigValue::object(all_required_entries.iter().filter(|(k, _)| k != "f257").cloned().collect::<Vec<_>>());
  let err_hi_def = strict_compiled.validate(&missing_req_def_hi).unwrap_err();
  assert_eq!(err_hi_def.path, "$");
  assert!(err_hi_def.message.contains("missing required field \"f257\""), "unexpected err: {err_hi_def}");
  let resolved_hi_def = strict_compiled.resolve(&missing_req_def_hi).unwrap();
  assert_eq!(resolved_hi_def.get("f257"), Some(&cfg_val!(2570)));
  assert_eq!(resolved_hi_def.get("f259"), Some(&cfg_val!(2590)));

  // 3. Explicit overrides for defaults above 256 (f257, f259) are preserved by resolve.
  let mut overridden_entries = all_required_entries.clone();
  overridden_entries.iter_mut().find(|(k, _)| k == "f257").unwrap().1 = cfg_val!(9257);
  overridden_entries.push(("f259".into(), cfg_val!(9259)));
  let overridden = ConfigValue::object(overridden_entries);
  let resolved_overridden = strict_compiled.resolve(&overridden).unwrap();
  assert_eq!(resolved_overridden.get("f257"), Some(&cfg_val!(9257)));
  assert_eq!(resolved_overridden.get("f259"), Some(&cfg_val!(9259)));

  // 4. Missing required field below 256 (f064 in word 1) and above 256 (f258 in word 4).
  let missing_below_256 = ConfigValue::object(all_required_entries.iter().filter(|(k, _)| k != "f064").cloned().collect::<Vec<_>>());
  let missing_above_256 = ConfigValue::object(all_required_entries.iter().filter(|(k, _)| k != "f258").cloned().collect::<Vec<_>>());
  assert!(strict_compiled.validate(&missing_below_256).unwrap_err().message.contains("missing required field \"f064\""));
  assert!(strict_compiled.resolve(&missing_below_256).unwrap_err().message.contains("missing required field \"f064\""));
  assert!(strict_compiled.validate(&missing_above_256).unwrap_err().message.contains("missing required field \"f258\""));
  assert!(strict_compiled.resolve(&missing_above_256).unwrap_err().message.contains("missing required field \"f258\""));

  // 5. Invalid field value above 256 (f258) reports exact path.
  let mut bad_above_256_entries = all_required_entries.clone();
  bad_above_256_entries.iter_mut().find(|(k, _)| k == "f258").unwrap().1 = cfg_val!("not-an-int");
  let bad_above_256 = ConfigValue::object(bad_above_256_entries);
  assert_eq!(strict_compiled.validate(&bad_above_256).unwrap_err().path, "$.f258");
  assert_eq!(strict_compiled.resolve(&bad_above_256).unwrap_err().path, "$.f258");

  // 6. Unknown field handling: strict rejects, lenient accepts and preserves.
  let mut unknown_entries = all_required_entries.clone();
  unknown_entries.push(("extra_260".into(), cfg_val!("kept")));
  let with_unknown = ConfigValue::object(unknown_entries);
  assert!(strict_compiled.validate(&with_unknown).unwrap_err().message.contains("unknown field \"extra_260\""));
  assert!(strict_compiled.resolve(&with_unknown).unwrap_err().message.contains("unknown field \"extra_260\""));
  assert_eq!(lenient_compiled.validate(&with_unknown), Ok(()));
  let lenient_resolved = lenient_compiled.resolve(&with_unknown).unwrap();
  assert_eq!(lenient_resolved.get("extra_260"), Some(&cfg_val!("kept")));
  assert_eq!(lenient_resolved.get("f259"), Some(&cfg_val!(2590)));

  // 7. Reversed key order exercises hash lookup + WideBits::set across all 5 words.
  let mut reversed_entries = all_required_entries;
  reversed_entries.reverse();
  let reversed = ConfigValue::object(reversed_entries);

  let cases = [valid, missing_req_def_hi, overridden, missing_below_256, missing_above_256, bad_above_256, with_unknown, reversed];
  assert_compiled_parity(&strict_schema, &cases);
  assert_compiled_parity(&lenient_schema, &cases);
}

#[test]
fn object_catchall_validation_defaults_merge_json_schema_postcard_and_depth() {
  // 1. ObjectBuilder .strict(), .lenient(), .catchall(), and SchemaType::merge precedence.
  let scalar_catchall = SchemaType::object()
    .required_field("id", SchemaType::string())
    .field_with_default("enabled", SchemaType::boolean(), cfg_val!(true))
    .lenient()
    .strict()
    .catchall(SchemaType::integer_range(Some(0), Some(100)))
    .build();
  let SchemaType::Object { additional, .. } = &scalar_catchall else { panic!("expected Object") };
  assert_eq!(*additional, ObjectAdditional::Schema(Box::new(SchemaType::integer_range(Some(0), Some(100)))));

  let merged_catchall =
    SchemaType::object().required_field("a", SchemaType::string()).build().merge(SchemaType::object().optional_field("b", SchemaType::boolean()).catchall(SchemaType::string()).build());
  let SchemaType::Object { fields: mf, additional: ma, .. } = &merged_catchall else { panic!("expected Object") };
  assert!(mf.contains_key("a") && mf.contains_key("b"));
  assert_eq!(*ma, ObjectAdditional::Schema(Box::new(SchemaType::string())));

  let merged_closed = merged_catchall.clone().merge(SchemaType::object().strict().build());
  let SchemaType::Object { additional: mc, .. } = &merged_closed else { panic!("expected Object") };
  assert_eq!(*mc, ObjectAdditional::Closed);

  // 2. Scalar catchall validation, resolution, exact field-path errors, and compiled/direct parity.
  let ok_scalar = cfg_val!({ "id" => "svc", "extra_a" => 10, "extra_b" => 100 });
  let bad_scalar = cfg_val!({ "id" => "svc", "extra_a" => 10, "extra_bad" => 101 });
  let bad_type_scalar = cfg_val!({ "id" => "svc", "extra_bad" => "nope" });
  let missing_req_and_bad_extra = cfg_val!({ "extra_bad" => -5 });
  assert_compiled_parity(&scalar_catchall, &[ok_scalar.clone(), bad_scalar.clone(), bad_type_scalar.clone(), missing_req_and_bad_extra.clone()]);
  let resolved_scalar = scalar_catchall.compile().resolve(&ok_scalar).unwrap();
  assert_eq!(resolved_scalar.get("enabled"), Some(&cfg_val!(true)));
  assert_eq!(resolved_scalar.get("extra_a"), Some(&cfg_val!(10)));
  let err_bad = scalar_catchall.compile().validate(&bad_scalar).unwrap_err();
  assert_eq!(err_bad.path, "$.extra_bad");
  assert!(err_bad.message.contains("above the maximum 100"), "unexpected err: {err_bad}");
  let err_prec = scalar_catchall.compile().validate(&missing_req_and_bad_extra).unwrap_err();
  assert_eq!(err_prec.path, "$.extra_bad");

  // 3. Nested object catchall with defaults propagated inside unknown keys.
  let ext_entry = SchemaType::object().required_field("url", SchemaType::string()).field_with_default("retries", SchemaType::integer_range(Some(0), Some(5)), cfg_val!(3)).build();
  let nested_catchall = SchemaType::object().required_field("name", SchemaType::string()).field_with_default("version", SchemaType::integer(), cfg_val!(1)).catchall(ext_entry).build();
  let nested_in = cfg_val!({
    "name" => "plugin",
    "hook_a" => { "url" => "https://a.example" },
    "hook_b" => { "url" => "https://b.example", "retries" => 1 },
  });
  let nested_bad = cfg_val!({
    "name" => "plugin",
    "hook_a" => { "url" => "https://a.example", "retries" => 9 },
  });
  assert_compiled_parity(&nested_catchall, &[nested_in.clone(), nested_bad.clone(), cfg_val!({ "name" => "plugin" })]);
  let nested_res = nested_catchall.compile().resolve(&nested_in).unwrap();
  assert_eq!(nested_res.get("version"), Some(&cfg_val!(1)));
  assert_eq!(nested_res.get("hook_a").unwrap().get("retries"), Some(&cfg_val!(3)));
  assert_eq!(nested_res.get("hook_b").unwrap().get("retries"), Some(&cfg_val!(1)));
  let nested_err = nested_catchall.compile().validate(&nested_bad).unwrap_err();
  assert_eq!(nested_err.path, "$.hook_a.retries");

  // 4. JSON Schema round-trip for Closed, Open, and Schema catchall; properties-less map stays SchemaType::Map.
  #[cfg(feature = "json-schema-import")]
  {
    for s in [&scalar_catchall, &nested_catchall] {
      let exported = s.to_json_schema(Some("Catchall"), None);
      let imported = SchemaType::from_json_schema(&exported).unwrap();
      assert_eq!(&imported, s);
    }
    let empty_props_catchall_doc = cfg_val!({ "type" => "object", "properties" => {}, "additionalProperties" => { "type" => "string" } });
    assert_eq!(
      SchemaType::from_json_schema(&empty_props_catchall_doc).unwrap(),
      SchemaType::Object { fields: BTreeMap::new(), additional: ObjectAdditional::Schema(Box::new(SchemaType::string())), min_properties: None, max_properties: None }
    );
    let pure_map_doc = cfg_val!({ "type" => "object", "additionalProperties" => { "type" => "string" } });
    assert_eq!(SchemaType::from_json_schema(&pure_map_doc).unwrap(), SchemaType::map(SchemaType::string()));

    // schemars-style $ref inside additionalProperties alongside properties.
    let schemars_doc = cfg_val!({
      "$defs" => { "Tag" => { "type" => "string", "minLength" => 1 } },
      "type" => "object",
      "properties" => { "id" => { "type" => "integer" } },
      "required" => ["id"],
      "additionalProperties" => { "$ref" => "#/$defs/Tag" },
    });
    let schemars_imported = SchemaType::from_json_schema(&schemars_doc).unwrap();
    assert_compiled_parity(&schemars_imported, &[cfg_val!({ "id" => 1, "env" => "prod" }), cfg_val!({ "id" => 1, "env" => "" })]);
  }

  // 5. postcard round-trip for Closed, Open, and Schema ObjectAdditional + depth guard.
  for s in
    [SchemaType::object().required_field("a", SchemaType::boolean()).strict().build(), SchemaType::object().required_field("a", SchemaType::boolean()).lenient().build(), nested_catchall.clone()]
  {
    let bytes = postcard::to_allocvec(&s).unwrap();
    let decoded: SchemaType = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, s);
  }

  // 6. MAX_SCHEMA_DEPTH enforcement through catchall nesting (both evaluation and serde).
  let mut deep_catchall = SchemaType::boolean();
  let mut deep_ok_val = cfg_val!(true);
  for _ in 0..(MAX_SCHEMA_DEPTH - 1) {
    deep_catchall = SchemaType::object().catchall(deep_catchall).build();
    deep_ok_val = cfg_val!({ "k" => deep_ok_val });
  }
  assert!(deep_catchall.validate(&deep_ok_val).is_ok());
  assert_compiled_parity(&deep_catchall, std::slice::from_ref(&deep_ok_val));

  let too_deep_catchall = SchemaType::object().catchall(deep_catchall).build();
  let too_deep_val = cfg_val!({ "k" => deep_ok_val });
  assert_compiled_parity(&too_deep_catchall, std::slice::from_ref(&too_deep_val));
  let depth_err = too_deep_catchall.compile().validate(&too_deep_val).unwrap_err();
  assert!(depth_err.message.contains("depth exceeded"), "unexpected depth err: {depth_err}");

  // Serde depth guard on ObjectAdditional::Schema (depth 128 fails at 129).
  let mut serde_deep = SchemaType::Boolean;
  for _ in 0..=MAX_SCHEMA_DEPTH {
    serde_deep = SchemaType::Object { fields: BTreeMap::new(), additional: ObjectAdditional::Schema(Box::new(serde_deep)), min_properties: None, max_properties: None };
  }
  assert_eq!(postcard::to_allocvec(&serde_deep), Err(postcard::Error::SerdeSerCustom));
}

#[test]
fn uncompiled_ast_engine_handles_in_place_mutation_and_many_schemas() {
  // 1. In-place mutation of an uncompiled SchemaType is immediately reflected by AstEngine validate/resolve.
  let mut schema =
    SchemaType::object().required_field("port", SchemaType::integer_range(Some(1), Some(100))).field_with_default("mode", SchemaType::one_of(["fast", "safe"]), cfg_val!("safe")).build();
  assert!(schema.validate(&cfg_val!({ "port" => 80 })).is_ok());
  assert_eq!(schema.resolve(&cfg_val!({ "port" => 80 })).unwrap().get("mode"), Some(&cfg_val!("safe")));

  if let SchemaType::Object { fields, additional, .. } = &mut schema {
    fields.get_mut("port").unwrap().schema = SchemaType::integer_range(Some(1000), Some(2000));
    fields.get_mut("mode").unwrap().default = Some(cfg_val!("fast"));
    *additional = ObjectAdditional::Open;
  }
  assert_err_contains(schema.validate(&cfg_val!({ "port" => 80 })), "below the minimum");
  let resolved = schema.resolve(&cfg_val!({ "port" => 1500, "extra" => true })).unwrap();
  assert_eq!(resolved.get("mode"), Some(&cfg_val!("fast")));
  assert_eq!(resolved.get("extra"), Some(&cfg_val!(true)));

  // 2. Mutating a compound default in-place is immediately reflected by AstEngine resolve.
  let inner = SchemaType::object().field_with_default("x", SchemaType::integer(), cfg_val!(1)).build();
  let mut outer = SchemaType::object().field_with_default("inner", inner, cfg_val!({})).build();
  assert_eq!(outer.resolve(&cfg_val!({})).unwrap().get("inner").unwrap().get("x"), Some(&cfg_val!(1)));
  if let SchemaType::Object { fields, .. } = &mut outer {
    fields.get_mut("inner").unwrap().default = Some(cfg_val!({ "x" => 9 }));
  }
  assert_eq!(outer.resolve(&cfg_val!({})).unwrap().get("inner").unwrap().get("x"), Some(&cfg_val!(9)));

  // 3. Evaluating many distinct uncompiled schemas in sequence produces accurate results without cross-schema interference.
  let schemas: Vec<SchemaType> = (0..16_i64).map(|i| SchemaType::integer_range(Some(i), Some(i))).collect();
  for (i, s) in schemas.iter().enumerate() {
    assert!(s.validate(&cfg_val!(i as i64)).is_ok());
    assert_err_contains(s.validate(&cfg_val!(i as i64 + 1)), "above the maximum");
  }
  for (i, s) in schemas.iter().enumerate().rev() {
    assert!(s.validate(&cfg_val!(i as i64)).is_ok());
    assert_err_contains(s.validate(&cfg_val!(i as i64 - 1)), "below the minimum");
  }
}

#[test]
fn multiple_of_min_max_properties_boundaries_and_roundtrip() {
  // 1. Number multipleOf: decimal steps (0.3/0.1, 1.05/0.05), zero, negatives, non-multiples, non-finite, large i64.
  let num_tenth = SchemaType::number().multiple_of_f64(0.1);
  check_cases(
    &num_tenth,
    &[cfg_val!(0.0), cfg_val!(0), cfg_val!(0.1), cfg_val!(0.3), cfg_val!(-0.3), cfg_val!(1.0), cfg_val!(-12.7)],
    &[
      (cfg_val!(0.35), "not a multiple of 0.1"),
      (cfg_val!(-0.35), "not a multiple of 0.1"),
      (cfg_val!(0.3000001), "not a multiple of 0.1"),
      (cfg_val!(f64::NAN), "expected finite number"),
      (cfg_val!(f64::INFINITY), "expected finite number"),
    ],
  );
  assert_compiled_parity(&num_tenth, &[cfg_val!(0.0), cfg_val!(0.3), cfg_val!(-0.3), cfg_val!(0.35), cfg_val!(f64::NAN), cfg_val!("x")]);

  let num_nickels = SchemaType::number_range(Some(-5.0), Some(5.0)).multiple_of_f64(0.05);
  check_cases(&num_nickels, &[cfg_val!(0.0), cfg_val!(1.05), cfg_val!(-1.05), cfg_val!(5.0)], &[(cfg_val!(1.02), "not a multiple of 0.05"), (cfg_val!(5.05), "above the maximum")]);
  assert_compiled_parity(&num_nickels, &[cfg_val!(1.05), cfg_val!(-1.05), cfg_val!(1.02), cfg_val!(5.05)]);

  // Exact i64 step on Number rejects odd i64::MAX without float precision loss.
  let num_even = SchemaType::number().multiple_of_f64(2.0);
  assert_compiled_parity(&num_even, &[cfg_val!(0), cfg_val!(2), cfg_val!(i64::MAX - 1), cfg_val!(i64::MAX), cfg_val!(i64::MIN)]);
  assert_err_contains(num_even.compile().validate(&cfg_val!(i64::MAX)), "not a multiple of 2");

  // 2. Integer multipleOf: zero, positive, negative, i64::MIN, float-encoded ints, array-of-stepped-ints.
  let int_step = SchemaType::integer_range(Some(-100), Some(100)).multiple_of_i64(10);
  check_cases(
    &int_step,
    &[cfg_val!(0), cfg_val!(10), cfg_val!(-30), cfg_val!(40.0), cfg_val!(100)],
    &[(cfg_val!(15), "not a multiple of 10"), (cfg_val!(-1), "not a multiple of 10"), (cfg_val!(10.5), "expected integer"), (cfg_val!(110), "above the maximum")],
  );
  assert_compiled_parity(&int_step, &[cfg_val!(0), cfg_val!(-30), cfg_val!(40.0), cfg_val!(15), cfg_val!(10.5), cfg_val!(110)]);

  let int_even = SchemaType::integer().multiple_of_i64(2);
  assert_compiled_parity(&int_even, &[cfg_val!(i64::MIN), cfg_val!(i64::MAX - 1), cfg_val!(i64::MAX)]);
  assert_err_contains(int_even.compile().validate(&cfg_val!(i64::MAX)), "not a multiple of 2");

  // Array of stepped integers must not bypass multipleOf via fast int-range slice check.
  let stepped_arr = SchemaType::array(SchemaType::integer_range(Some(0), Some(100)).multiple_of_i64(5)).build();
  assert_compiled_parity(&stepped_arr, &[cfg_val!([0, 5, 10, 100]), cfg_val!([0, 5, 7, 10])]);
  assert_err_contains(stepped_arr.compile().validate(&cfg_val!([0, 5, 7, 10])), "not a multiple of 5");

  // Direct construction with non-positive / non-finite multiple_of fails closed.
  let bad_int_step = SchemaType::integer().multiple_of_i64(0);
  let bad_num_step = SchemaType::number().multiple_of_f64(-0.5);
  let nan_num_step = SchemaType::number().multiple_of_f64(f64::NAN);
  assert_compiled_parity(&bad_int_step, &[cfg_val!(0)]);
  assert_compiled_parity(&bad_num_step, &[cfg_val!(0.0)]);
  assert_compiled_parity(&nan_num_step, &[cfg_val!(0.0)]);
  assert_err_contains(bad_int_step.compile().validate(&cfg_val!(0)), "invalid multipleOf");
  assert_err_contains(bad_num_step.compile().validate(&cfg_val!(0.0)), "invalid multipleOf");
  assert_err_contains(nan_num_step.compile().validate(&cfg_val!(0.0)), "invalid multipleOf");

  // 3. Object & Map minProperties / maxProperties at exact boundaries (min-1, min, max, max+1).
  let obj_bounded = SchemaType::object().optional_field("a", SchemaType::integer()).optional_field("b", SchemaType::integer()).lenient().min_properties(1).max_properties(3).build();
  let obj_cases = [
    cfg_val!({}),                                         // min - 1 (0)
    cfg_val!({ "a" => 1 }),                               // min (1)
    cfg_val!({ "a" => 1, "b" => 2, "c" => 3 }),           // max (3)
    cfg_val!({ "a" => 1, "b" => 2, "c" => 3, "d" => 4 }), // max + 1 (4)
  ];
  assert_compiled_parity(&obj_bounded, &obj_cases);
  assert_err_contains(obj_bounded.compile().validate(&obj_cases[0]), "fewer than 1 properties");
  assert!(obj_bounded.compile().validate(&obj_cases[1]).is_ok());
  assert!(obj_bounded.compile().validate(&obj_cases[2]).is_ok());
  assert_err_contains(obj_bounded.compile().validate(&obj_cases[3]), "more than 3 properties");

  let map_bounded = SchemaType::map(SchemaType::integer()).min_properties(2).max_properties(3);
  let map_cases = [
    cfg_val!({ "a" => 1 }),                               // min - 1 (1)
    cfg_val!({ "a" => 1, "b" => 2 }),                     // min (2)
    cfg_val!({ "a" => 1, "b" => 2, "c" => 3 }),           // max (3)
    cfg_val!({ "a" => 1, "b" => 2, "c" => 3, "d" => 4 }), // max + 1 (4)
  ];
  assert_compiled_parity(&map_bounded, &map_cases);
  assert_err_contains(map_bounded.compile().validate(&map_cases[0]), "fewer than 2 properties");
  assert!(map_bounded.compile().validate(&map_cases[1]).is_ok());
  assert!(map_bounded.compile().validate(&map_cases[2]).is_ok());
  assert_err_contains(map_bounded.compile().validate(&map_cases[3]), "more than 3 properties");

  // Postcard round-trip for all new constraint fields.
  for s in [&num_tenth, &int_step, &obj_bounded, &map_bounded] {
    let bytes = postcard::to_allocvec(s).unwrap();
    let decoded: SchemaType = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(&decoded, s);
  }

  // 4. JSON Schema Draft 2020-12 export + import round-trip and invalid import rejection.
  #[cfg(feature = "json-schema-import")]
  {
    for s in [&num_tenth, &num_nickels, &int_step, &obj_bounded, &map_bounded] {
      let exported = s.to_json_schema(Some("Bounded"), None);
      let imported = SchemaType::from_json_schema(&exported).unwrap();
      assert_eq!(&imported, s);
    }

    assert_import_err(&cfg_val!({ "type" => "number", "multipleOf" => 0 }), "$.multipleOf", "invalid multipleOf");
    assert_import_err(&cfg_val!({ "type" => "number", "multipleOf" => -5 }), "$.multipleOf", "invalid multipleOf");
    assert_import_err(&cfg_val!({ "type" => "number", "multipleOf" => f64::NAN }), "$.multipleOf", "expected finite number");
    assert_import_err(&cfg_val!({ "type" => "number", "multipleOf" => f64::INFINITY }), "$.multipleOf", "expected finite number");
    assert_import_err(&cfg_val!({ "type" => "integer", "multipleOf" => 0 }), "$.multipleOf", "invalid multipleOf");
    assert_import_err(&cfg_val!({ "type" => "integer", "multipleOf" => -2 }), "$.multipleOf", "invalid multipleOf");
    assert_import_err(&cfg_val!({ "type" => "integer", "multipleOf" => 1.5 }), "$.multipleOf", "invalid integer bound");
    assert_import_err(&cfg_val!({ "type" => "object", "properties" => {}, "minProperties" => -1 }), "$.minProperties", "invalid non-negative bound");
    assert_import_err(&cfg_val!({ "type" => "object", "properties" => {}, "maxProperties" => -1 }), "$.maxProperties", "invalid non-negative bound");
    assert_import_err(&cfg_val!({ "type" => "object", "properties" => {}, "minProperties" => 1.5 }), "$.minProperties", "invalid integer bound");
    assert_import_err(&cfg_val!({ "type" => "object", "properties" => {}, "minProperties" => 4, "maxProperties" => 2 }), "$", "minProperties 4 exceeds maxProperties 2");
    assert_import_err(&cfg_val!({ "type" => "object", "additionalProperties" => { "type" => "string" }, "minProperties" => 3, "maxProperties" => 1 }), "$", "minProperties 3 exceeds maxProperties 1");
    assert_import_err(&cfg_val!({ "type" => "string", "multipleOf" => 2 }), "$.multipleOf", "unsupported \"multipleOf\" keyword on string");
    assert_import_err(&cfg_val!({ "type" => "array", "items" => { "type" => "string" }, "minProperties" => 1 }), "$.minProperties", "unsupported \"minProperties\" keyword on array");
  }
}

#[test]
fn inline_to_heap_spill_thresholds_8_vs_9_and_64_vs_65() {
  // 1. SmallStrTable 8 vs 9 boundary in tagged unions (detect_tag) and JSON Schema import ($ref + required).
  for count in [8usize, 9] {
    let variants: Vec<SchemaType> = (0..count).map(|i| SchemaType::object().required_field("kind", SchemaType::one_of([format!("k{i}")])).required_field("v", SchemaType::integer()).build()).collect();
    let union = SchemaType::union(variants);
    let cases = [
      cfg_val!({ "kind" => "k0", "v" => 1 }),
      cfg_val!({ "kind" => format!("k{}", count - 1), "v" => 2 }),
      cfg_val!({ "kind" => "missing", "v" => 3 }),
      cfg_val!({ "kind" => format!("k{}", count - 1), "v" => "bad" }),
    ];
    assert_compiled_parity(&union, &cases);
    assert!(union.compile().validate(&cases[1]).is_ok());
    assert_err_contains(union.compile().validate(&cases[2]), "no union variant matched");
  }

  #[cfg(feature = "json-schema-import")]
  for count in [8usize, 9] {
    let mut defs = Vec::with_capacity(count);
    let mut props = Vec::with_capacity(count);
    let mut required = Vec::with_capacity(count);
    for i in 0..count {
      defs.push((format!("D{i}"), cfg_val!({ "type" => "integer", "minimum" => i as i64 })));
      props.push((format!("f{i}"), cfg_val!({ "$ref" => format!("#/$defs/D{i}") })));
      required.push(cfg_val!(format!("f{i}")));
    }
    let doc = cfg_val!({
      "type" => "object",
      "$defs" => ConfigValue::object(defs),
      "properties" => ConfigValue::object(props),
      "required" => ConfigValue::Array(required),
      "additionalProperties" => false,
    });
    let imported = SchemaType::from_json_schema(&doc).unwrap();
    let SchemaType::Object { fields, .. } = &imported else { panic!("expected Object") };
    assert_eq!(fields.len(), count);
    assert!(fields.values().all(|f| f.required));
  }

  // 2. FieldBitSet 64 (InlineBits) vs 65 (SliceBits) exact boundary.
  for count in [64usize, 65] {
    let mut b = SchemaType::object();
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
      let name = format!("f{i:02}");
      if i == count - 1 {
        b = b.field_with_default(&name, SchemaType::integer(), cfg_val!(i as i64));
      } else {
        b = b.required_field(&name, SchemaType::integer());
        entries.push((name, cfg_val!(i as i64)));
      }
    }
    let schema = b.build();
    let valid = ConfigValue::object(entries.clone());
    let missing_last_req = ConfigValue::object(entries[..entries.len() - 1].to_vec());
    let mut with_unknown = entries;
    with_unknown.push(("extra".into(), cfg_val!(1)));
    assert_compiled_parity(&schema, &[valid.clone(), missing_last_req.clone(), ConfigValue::object(with_unknown.clone())]);

    let resolved = schema.compile().resolve(&valid).unwrap();
    assert_eq!(resolved.get(&format!("f{:02}", count - 1)), Some(&cfg_val!((count - 1) as i64)));
    assert_err_contains(schema.compile().validate(&missing_last_req), &format!("missing required field \"f{:02}\"", count - 2));
    assert_err_contains(schema.compile().validate(&ConfigValue::object(with_unknown)), "unknown field \"extra\"");
  }
}

#[test]
fn ast_nested_array_compilation_depth_parity_and_bounds() {
  // 1. Nested arrays (d >= 1, N >= 16) for all complex item kinds: Object, Union, OneOf, AllOf, Array, Tuple, Map, Optional[Object], large String::one_of.
  let tagged_variants: Vec<SchemaType> =
    (0..16).map(|i| SchemaType::object().required_field("kind", SchemaType::one_of([format!("k{i:02}")])).required_field("v", SchemaType::integer_range(Some(0), Some(100))).build()).collect();
  let item_union = SchemaType::Union { variants: tagged_variants.clone() };
  let item_oneof = SchemaType::OneOf { variants: tagged_variants };
  let item_obj = SchemaType::object().required_field("id", SchemaType::integer_range(Some(0), Some(100))).build();
  let item_allof =
    SchemaType::all_of([SchemaType::object().required_field("a", SchemaType::integer()).lenient().build(), SchemaType::object().required_field("b", SchemaType::boolean()).lenient().build()]);
  let item_tuple = SchemaType::tuple([SchemaType::string(), SchemaType::integer()]).closed().build();
  let item_map = SchemaType::map(SchemaType::integer_range(Some(0), Some(50)));
  let item_large_enum = SchemaType::one_of((0..24).map(|i| format!("e{i:02}")));

  let nested_schema = SchemaType::object()
    .required_field("objs", SchemaType::array(item_obj.clone()).build())
    .required_field("unions", SchemaType::array(item_union).build())
    .required_field("oneofs", SchemaType::array(item_oneof).build())
    .required_field("allofs", SchemaType::array(item_allof).build())
    .required_field("nested_arrs", SchemaType::array(SchemaType::array(SchemaType::integer_range(Some(0), Some(50))).build()).build())
    .required_field("tuples", SchemaType::array(item_tuple).build())
    .required_field("maps", SchemaType::array(item_map).build())
    .required_field("opt_objs", SchemaType::array(item_obj.optional()).build())
    .required_field("enums", SchemaType::array(item_large_enum).build())
    .build();

  let ok_root = cfg_val!({
    "objs" => ConfigValue::Array((0..20).map(|i| cfg_val!({ "id" => i })).collect()),
    "unions" => ConfigValue::Array((0..20).map(|i| cfg_val!({ "kind" => format!("k{:02}", i % 16), "v" => i })).collect()),
    "oneofs" => ConfigValue::Array((0..20).map(|i| cfg_val!({ "kind" => format!("k{:02}", i % 16), "v" => i })).collect()),
    "allofs" => ConfigValue::Array((0..20).map(|i| cfg_val!({ "a" => i, "b" => i % 2 == 0 })).collect()),
    "nested_arrs" => ConfigValue::Array((0..20).map(|i| cfg_val!([i, i + 1])).collect()),
    "tuples" => ConfigValue::Array((0..20).map(|i| cfg_val!([format!("t{i}"), i])).collect()),
    "maps" => ConfigValue::Array((0..20).map(|i| cfg_val!({ "x" => i })).collect()),
    "opt_objs" => ConfigValue::Array((0..20).map(|i| if i % 2 == 0 { cfg_val!(null) } else { cfg_val!({ "id" => i }) }).collect()),
    "enums" => ConfigValue::Array((0..20).map(|i| cfg_val!(format!("e{:02}", i % 24))).collect()),
  });

  let mut bad_union_root = ok_root.clone();
  if let ConfigValue::Object(ref mut obj) = bad_union_root {
    let mut bad_items: Vec<ConfigValue> = (0..20).map(|i| cfg_val!({ "kind" => format!("k{:02}", i % 16), "v" => i })).collect();
    bad_items[17] = cfg_val!({ "kind" => "k01", "v" => 999 });
    obj.insert("unions", ConfigValue::Array(bad_items));
  }
  let mut bad_enum_root = ok_root.clone();
  if let ConfigValue::Object(ref mut obj) = bad_enum_root {
    let mut bad_items: Vec<ConfigValue> = (0..20).map(|i| cfg_val!(format!("e{:02}", i % 24))).collect();
    bad_items[18] = cfg_val!("not_in_enum");
    obj.insert("enums", ConfigValue::Array(bad_items));
  }
  assert_compiled_parity(&nested_schema, &[ok_root, bad_union_root, bad_enum_root]);

  // 2. Near MAX_SCHEMA_DEPTH: nested array of default-bearing objects at exact boundary (valid vs depth exceeded).
  // Array at depth d, Object item at d + 1, Integer field at d + 2.
  // Valid when d + 2 == MAX_SCHEMA_DEPTH - 1 => d == MAX_SCHEMA_DEPTH - 3 (125).
  let item_with_def = SchemaType::object().field_with_default("x", SchemaType::integer(), cfg_val!(7)).build();
  let mut s_ok = SchemaType::array(item_with_def.clone()).build();
  let mut v_ok = ConfigValue::Array((0..20).map(|_| cfg_val!({})).collect());
  for _ in 0..(MAX_SCHEMA_DEPTH - 3) {
    s_ok = SchemaType::array(s_ok).build();
    v_ok = cfg_val!([v_ok]);
  }
  assert_compiled_parity(&s_ok, std::slice::from_ref(&v_ok));
  assert!(s_ok.validate(&v_ok).is_ok());
  let resolved_ok = s_ok.resolve(&v_ok).unwrap();
  assert_eq!(resolved_ok, s_ok.compile().resolve(&v_ok).unwrap());

  // One level deeper: Object item is at MAX_SCHEMA_DEPTH - 1, its field/default is at MAX_SCHEMA_DEPTH => depth exceeded.
  let s_too_deep = SchemaType::array(s_ok).build();
  let v_too_deep = cfg_val!([v_ok]);
  assert_compiled_parity(&s_too_deep, std::slice::from_ref(&v_too_deep));
  assert_err_contains(s_too_deep.resolve(&v_too_deep), "depth exceeded");
}

#[test]
fn ast_default_free_vs_default_bearing_resolve_parity() {
  // 1. Default-free Array[Union32] takes validation fast path in SchemaType::resolve.
  let union32 = SchemaType::Union {
    variants: (0..32)
      .map(|i| SchemaType::object().required_field("kind", SchemaType::one_of([format!("u{i:02}")])).required_field("val", SchemaType::integer_range(Some(0), Some(1000))).build())
      .collect(),
  };
  let arr_no_def = SchemaType::array(union32).build();
  let arr_ok = ConfigValue::Array((0..32).map(|i| cfg_val!({ "kind" => format!("u{i:02}"), "val" => i })).collect());
  let mut arr_bad = (0..32).map(|i| cfg_val!({ "kind" => format!("u{i:02}"), "val" => i })).collect::<Vec<_>>();
  arr_bad[25] = cfg_val!({ "kind" => "u25", "val" => -1 });
  assert_compiled_parity(&arr_no_def, &[arr_ok, ConfigValue::Array(arr_bad)]);

  // 2. Default-bearing nested array (N >= 16) exercises resolve_array_fast with min/max/unique constraints.
  let item_def = SchemaType::object().required_field("id", SchemaType::integer()).field_with_default("active", SchemaType::boolean(), cfg_val!(true)).build();
  let nested_def = SchemaType::object().required_field("rows", SchemaType::array(item_def).min_items(1).max_items(24).unique_items(true).build()).build();
  let rows_ok = cfg_val!({ "rows" => ConfigValue::Array((0..20).map(|i| cfg_val!({ "id" => i })).collect()) });
  let mut rows_dup = (0..20).map(|i| cfg_val!({ "id" => i })).collect::<Vec<_>>();
  rows_dup[19] = cfg_val!({ "id" => 0, "active" => true }); // collides after default injection on row 0
  let rows_too_many = cfg_val!({ "rows" => ConfigValue::Array((0..25).map(|i| cfg_val!({ "id" => i })).collect()) });
  assert_compiled_parity(&nested_def, &[rows_ok.clone(), cfg_val!({ "rows" => ConfigValue::Array(rows_dup) }), rows_too_many]);
  let resolved = nested_def.resolve(&rows_ok).unwrap();
  assert_eq!(resolved.as_object().unwrap()[0].1.as_array().unwrap()[0].get("active"), Some(&cfg_val!(true)));
}

#[test]
fn ast_kind_mask_filtering_and_tagged_union_oneof_ambiguity() {
  // 1. Untagged Union & OneOf kind-mask filtering across all value kinds.
  let mixed_variants = vec![
    SchemaType::boolean(),
    SchemaType::integer_range(Some(0), Some(100)),
    SchemaType::string(),
    SchemaType::array(SchemaType::integer()).build(),
    SchemaType::object().required_field("a", SchemaType::integer()).build(),
  ];
  let mixed_cases = [cfg_val!(true), cfg_val!(42), cfg_val!(-5), cfg_val!("hi"), cfg_val!([1, 2]), cfg_val!({ "a" => 1 }), cfg_val!(null)];
  assert_compiled_parity(&SchemaType::Union { variants: mixed_variants.clone() }, &mixed_cases);
  assert_compiled_parity(&SchemaType::OneOf { variants: mixed_variants }, &mixed_cases);

  // 2. 64-variant tagged Union vs OneOf: valid, unknown tag, missing tag, non-string tag, non-object, wrong payload.
  let tagged64_vars: Vec<SchemaType> =
    (0..64).map(|i| SchemaType::object().required_field("kind", SchemaType::one_of([format!("v{i:02}")])).required_field("val", SchemaType::integer_range(Some(0), Some(1000))).build()).collect();
  let tagged64_cases = [
    cfg_val!({ "kind" => "v00", "val" => 1 }),
    cfg_val!({ "kind" => "v32", "val" => 500 }),
    cfg_val!({ "kind" => "v63", "val" => 999 }),
    cfg_val!({ "kind" => "v99", "val" => 1 }),
    cfg_val!({ "val" => 1 }),
    cfg_val!({ "kind" => 123, "val" => 1 }),
    cfg_val!({ "kind" => "v57", "val" => -1 }),
    cfg_val!("not-an-object"),
  ];
  assert_compiled_parity(&SchemaType::Union { variants: tagged64_vars.clone() }, &tagged64_cases);
  assert_compiled_parity(&SchemaType::OneOf { variants: tagged64_vars }, &tagged64_cases);

  // 3. Ambiguous duplicate tag: Union matches first variant; OneOf fails with ambiguity error.
  let dup_vars = vec![
    SchemaType::object().required_field("kind", SchemaType::one_of(["dup"])).field_with_default("src", SchemaType::string(), cfg_val!("first")).build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["dup"])).field_with_default("src", SchemaType::string(), cfg_val!("second")).build(),
  ];
  let dup_val = cfg_val!({ "kind" => "dup" });
  let dup_union = SchemaType::Union { variants: dup_vars.clone() };
  let dup_oneof = SchemaType::OneOf { variants: dup_vars };
  assert_compiled_parity(&dup_union, std::slice::from_ref(&dup_val));
  assert_compiled_parity(&dup_oneof, std::slice::from_ref(&dup_val));
  assert_eq!(dup_union.resolve(&dup_val).unwrap().get("src"), Some(&cfg_val!("first")));
  assert_err_contains(dup_oneof.validate(&dup_val), "matched more than one oneOf variant");

  // 4. Nested tagged union (re-entrant UNION_TAG_CACHE access).
  let inner_union =
    SchemaType::Union { variants: (0..12).map(|i| SchemaType::object().required_field("sub", SchemaType::one_of([format!("s{i}")])).required_field("n", SchemaType::integer()).build()).collect() };
  let outer_union =
    SchemaType::Union { variants: (0..12).map(|i| SchemaType::object().required_field("top", SchemaType::one_of([format!("t{i}")])).required_field("body", inner_union.clone()).build()).collect() };
  assert_compiled_parity(&outer_union, &[cfg_val!({ "top" => "t9", "body" => { "sub" => "s11", "n" => 7 } }), cfg_val!({ "top" => "t9", "body" => { "sub" => "missing", "n" => 7 } })]);

  // 5. ABA drop/reallocation loop across distinct tagged unions.
  for round in 0..24 {
    let tag_key = if round % 2 == 0 { "kind" } else { "type" };
    let variants: Vec<SchemaType> =
      (0..16).map(|i| SchemaType::object().required_field(tag_key, SchemaType::one_of([format!("r{round}_v{i}")])).required_field("n", SchemaType::integer()).build()).collect();
    let u = SchemaType::Union { variants };
    assert!(u.validate(&cfg_val!({ tag_key => format!("r{round}_v15"), "n" => round as i64 })).is_ok());
    assert!(u.validate(&cfg_val!({ tag_key => format!("r{}_v15", round + 1), "n" => 0 })).is_err());
  }
}

#[test]
fn ast_large_one_of_enum_parity_mutation_and_aba() {
  // 1. 256-value string one_of enum parity (direct and with length/format checks).
  let vals256: Vec<String> = (0..256).map(|i| format!("option_{i:03}")).collect();
  let enum256 = SchemaType::String { min_len: Some(10), max_len: Some(10), one_of: Some(vals256), format: None };
  let cases = [cfg_val!("option_000"), cfg_val!("option_128"), cfg_val!("option_255"), cfg_val!("option_999"), cfg_val!("short"), cfg_val!(42)];
  assert_compiled_parity(&enum256, &cases);

  // 2. In-place mutation of an interior element (index 42, not first/mid/last) is immediately observed.
  let mut mutable_enum = SchemaType::one_of((0..64).map(|i| format!("m_{i:02}")));
  assert!(mutable_enum.validate(&cfg_val!("m_42")).is_ok());
  assert!(mutable_enum.validate(&cfg_val!("mutated_42")).is_err());
  if let SchemaType::String { one_of: Some(ref mut vals), .. } = mutable_enum {
    vals[42] = "mutated_42".into();
  }
  assert!(mutable_enum.validate(&cfg_val!("m_42")).is_err());
  assert!(mutable_enum.validate(&cfg_val!("mutated_42")).is_ok());

  // 3. ABA drop/reallocation loop across distinct 32-value one_of schemas.
  for round in 0..32 {
    let s = SchemaType::one_of((0..32).map(|i| format!("aba_{round}_{i:02}")));
    assert!(s.validate(&cfg_val!(format!("aba_{round}_31"))).is_ok());
    assert!(s.validate(&cfg_val!(format!("aba_{}_31", round + 1))).is_err());
  }
}

#[test]
fn ast_fast_paths_nested_arrays_unions_enums_defaults_and_mutation_soundness() {
  // 1. Nested array at depth >= 1 (default-free and with defaults) with >= 16 items triggers compiled fast path.
  let item_no_def = SchemaType::object().required_field("id", SchemaType::integer_range(Some(0), Some(1000))).required_field("kind", SchemaType::one_of((0..16).map(|i| format!("k{i:02}")))).build();
  let item_with_def = SchemaType::object().required_field("id", SchemaType::integer_range(Some(0), Some(1000))).field_with_default("flag", SchemaType::boolean(), cfg_val!(true)).build();
  let nested_no_def = SchemaType::object().required_field("items", SchemaType::array(item_no_def).build()).build();
  let nested_with_def = SchemaType::object()
    .field_with_default("ver", SchemaType::integer(), cfg_val!(1))
    .required_field("items", SchemaType::array(item_with_def).build())
    .required_field("plain", SchemaType::array(SchemaType::integer_range(Some(0), Some(100))).build())
    .required_field("tags", SchemaType::map(SchemaType::string()))
    .build();
  let ok_items: Vec<ConfigValue> = (0..20).map(|i| cfg_val!({ "id" => i, "kind" => format!("k{:02}", i % 16) })).collect();
  let mut bad_items = ok_items.clone();
  bad_items[17] = cfg_val!({ "id" => 17, "kind" => "nope" });
  assert_compiled_parity(&nested_no_def, &[cfg_val!({ "items" => ConfigValue::Array(ok_items) }), cfg_val!({ "items" => ConfigValue::Array(bad_items) })]);

  let def_items: Vec<ConfigValue> = (0..20).map(|i| cfg_val!({ "id" => i })).collect();
  let plain_ints: Vec<ConfigValue> = (0..20).map(ConfigValue::Int).collect();
  let mut bad_plain = plain_ints.clone();
  bad_plain[15] = cfg_val!(999);
  assert_compiled_parity(
    &nested_with_def,
    &[
      cfg_val!({ "items" => ConfigValue::Array(def_items.clone()), "plain" => ConfigValue::Array(plain_ints), "tags" => { "a" => "x" } }),
      cfg_val!({ "items" => ConfigValue::Array(def_items), "plain" => ConfigValue::Array(bad_plain), "tags" => { "a" => "x" } }),
    ],
  );

  // 2. Tagged Union & OneOf (64 variants) + nested tagged union re-entrancy.
  let inner_variants: Vec<SchemaType> =
    (0..12).map(|i| SchemaType::object().required_field("sub", SchemaType::one_of([format!("s{i:02}")])).required_field("n", SchemaType::integer()).build()).collect();
  let outer_variants: Vec<SchemaType> =
    (0..24).map(|i| SchemaType::object().required_field("kind", SchemaType::one_of([format!("v{i:02}")])).required_field("inner", SchemaType::union(inner_variants.clone())).build()).collect();
  let nested_union = SchemaType::union(outer_variants.clone());
  let nested_oneof = SchemaType::OneOf { variants: outer_variants };
  let union_cases = [
    cfg_val!({ "kind" => "v19", "inner" => { "sub" => "s10", "n" => 7 } }),
    cfg_val!({ "kind" => "v00", "inner" => { "sub" => "s00", "n" => 0 } }),
    cfg_val!({ "kind" => "missing", "inner" => { "sub" => "s00", "n" => 0 } }),
    cfg_val!({ "kind" => "v19", "inner" => { "sub" => "s10", "n" => "bad" } }),
    cfg_val!(42),
  ];
  assert_compiled_parity(&nested_union, &union_cases);
  assert_compiled_parity(&nested_oneof, &union_cases);

  // 3. In-place mutation & ABA soundness for string one_of cache.
  let mut enum_schema = SchemaType::one_of((0..16).map(|i| format!("opt_{i:02}")));
  assert!(enum_schema.validate(&cfg_val!("opt_09")).is_ok());
  assert!(enum_schema.validate(&cfg_val!("changed")).is_err());
  if let SchemaType::String { one_of: Some(vals), .. } = &mut enum_schema {
    vals[9] = "changed".into();
  }
  assert!(enum_schema.validate(&cfg_val!("opt_09")).is_err());
  assert!(enum_schema.validate(&cfg_val!("changed")).is_ok());
  assert!(enum_schema.validate(&cfg_val!("changed")).is_ok());

  // 4. In-place mutation soundness for tagged Union and OneOf (duplicate tag becomes ambiguous).
  let mut mut_union =
    SchemaType::Union { variants: (0..12).map(|i| SchemaType::object().required_field("tag", SchemaType::one_of([format!("t{i:02}")])).required_field("x", SchemaType::integer()).build()).collect() };
  assert!(mut_union.validate(&cfg_val!({ "tag" => "t07", "x" => 1 })).is_ok());
  if let SchemaType::Union { variants } = &mut mut_union {
    variants[7] = SchemaType::object().required_field("tag", SchemaType::one_of(["t_new"])).required_field("x", SchemaType::integer()).build();
  }
  assert!(mut_union.validate(&cfg_val!({ "tag" => "t07", "x" => 1 })).is_err());
  assert!(mut_union.validate(&cfg_val!({ "tag" => "t_new", "x" => 1 })).is_ok());

  let mut mut_oneof =
    SchemaType::OneOf { variants: (0..12).map(|i| SchemaType::object().required_field("tag", SchemaType::one_of([format!("t{i:02}")])).required_field("x", SchemaType::integer()).build()).collect() };
  assert!(mut_oneof.validate(&cfg_val!({ "tag" => "t05", "x" => 1 })).is_ok());
  if let SchemaType::OneOf { variants } = &mut mut_oneof {
    variants[6] = SchemaType::object().required_field("tag", SchemaType::one_of(["t05"])).required_field("x", SchemaType::integer()).build();
  }
  assert_err_contains(mut_oneof.validate(&cfg_val!({ "tag" => "t05", "x" => 1 })), "more than one oneOf variant");

  // 5. ABA heap reuse loop across distinct freshly allocated schemas.
  for round in 0..16 {
    let e = SchemaType::one_of((0..16).map(|i| format!("r{round}_{i:02}")));
    assert!(e.validate(&cfg_val!(format!("r{round}_13"))).is_ok());
    assert!(e.validate(&cfg_val!(format!("r{}_13", round + 1))).is_err());
    let u = SchemaType::union((0..16).map(|i| SchemaType::object().required_field("k", SchemaType::one_of([format!("u{round}_{i:02}")])).build()).collect::<Vec<_>>());
    assert!(u.validate(&cfg_val!({ "k" => format!("u{round}_11") })).is_ok());
    assert!(u.validate(&cfg_val!({ "k" => format!("u{}_11", round + 1) })).is_err());
  }
}
