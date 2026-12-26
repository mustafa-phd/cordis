use std::collections::BTreeMap;

use cordis_spec::schema::{Field, MAX_SCHEMA_DEPTH, ObjectAdditional, SchemaError, SchemaType, StringFormat};
use cordis_spec::value::ConfigValue;

const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

fn s_str() -> SchemaType {
  SchemaType::string()
}
fn s_int() -> SchemaType {
  SchemaType::integer()
}
fn s_ir(lo: Option<i64>, hi: Option<i64>) -> SchemaType {
  SchemaType::integer_range(lo, hi)
}
fn wrap_arr(mut s: SchemaType, mut v: ConfigValue, n: usize) -> (SchemaType, ConfigValue) {
  for _ in 0..n {
    s = SchemaType::array(s).build();
    v = cfg_val!([v]);
  }
  (s, v)
}
fn wrap_obj(mut s: SchemaType, mut v: ConfigValue, n: usize) -> (SchemaType, ConfigValue) {
  for _ in 0..n {
    s = SchemaType::object().required_field("n", s).build();
    v = cfg_val!({ "n" => v });
  }
  (s, v)
}
fn wrap_map(mut s: SchemaType, mut v: ConfigValue, n: usize) -> (SchemaType, ConfigValue) {
  for _ in 0..n {
    s = SchemaType::map(s);
    v = cfg_val!({ "k" => v });
  }
  (s, v)
}
fn tagged_variants(n: usize, key: &str, mut tag: impl FnMut(usize) -> String, mut add: impl FnMut(cordis_spec::schema::ObjectBuilder, usize) -> cordis_spec::schema::ObjectBuilder) -> Vec<SchemaType> {
  (0..n).map(|i| add(SchemaType::object().required_field(key, SchemaType::one_of([tag(i)])), i).build()).collect()
}
fn assert_postcard_rt(s: &SchemaType) {
  let bytes = postcard::to_allocvec(s).expect("postcard encode");
  assert_eq!(&postcard::from_bytes::<SchemaType>(&bytes).expect("postcard decode"), s);
}
fn assert_err_contains<T: std::fmt::Debug>(res: Result<T, SchemaError>, needle: &str) {
  let err = res.expect_err("expected validation failure");
  assert!(err.message.contains(needle), "expected error containing {needle:?}, got {err}");
}
fn assert_err_path_contains<T: std::fmt::Debug>(res: Result<T, SchemaError>, path: &str, needle: &str) {
  let err = res.expect_err("expected validation failure");
  assert_eq!(err.path, path, "unexpected path in {err}");
  assert!(err.message.contains(needle), "expected {needle:?} in {err}");
}
fn check_cases(schema: &SchemaType, ok: &[ConfigValue], bad: &[(ConfigValue, &str)]) {
  for v in ok {
    assert!(schema.validate(v).is_ok(), "expected ok for {v:?}");
  }
  for (v, needle) in bad {
    assert_err_contains(schema.validate(v), needle);
  }
}
fn assert_compiled_parity(schema: &SchemaType, cases: &[ConfigValue]) {
  let compiled = schema.compile();
  for val in cases {
    assert_eq!(compiled.validate(val), schema.validate(val), "validate parity mismatch for {val:?}");
    let (s_res, c_res) = (schema.resolve(val), compiled.resolve(val));
    assert_eq!(c_res, s_res, "resolve parity mismatch for {val:?}");
    if let (Ok(ConfigValue::Object(so)), Ok(ConfigValue::Object(co))) = (&s_res, &c_res) {
      assert_eq!(co.as_slice(), so.as_slice(), "resolve deterministic field order mismatch for {val:?}");
    }
  }
}

#[test]
fn primitives_numbers_and_integers_validate_and_reject_invalid() {
  check_cases(&SchemaType::Boolean, &[cfg_val!(true)], &[(cfg_val!(1), "expected boolean, got number"), (cfg_val!(null), "expected boolean, got null")]);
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
  check_cases(
    &s_ir(Some(-10), Some(10)),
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
  check_cases(
    &SchemaType::String { min_len: Some(2), max_len: Some(4), one_of: None, format: None },
    &[cfg_val!("hé")],
    &[(cfg_val!("🚀"), "shorter than 2 chars"), (cfg_val!("abcde"), "longer than 4 chars")],
  );
  check_cases(&SchemaType::one_of(["red", "green", "blue"]), &[cfg_val!("green")], &[(cfg_val!("yellow"), "value must be one of")]);
  check_cases(&SchemaType::one_of((0..40).map(|i| format!("opt_{i}"))), &[cfg_val!("opt_0"), cfg_val!("opt_39")], &[(cfg_val!("opt_40"), "value must be one of")]);
}

#[test]
fn array_max_items_and_element_validation() {
  let arr = SchemaType::array(s_ir(Some(0), None)).max_items(4).build();
  check_cases(&arr, &[cfg_val!([1, 2])], &[(ConfigValue::Array(vec![cfg_val!(1); 5]), "more than 4 items"), (cfg_val!([-1]), "below the minimum")]);
}

#[test]
fn object_strict_lenient_defaults_and_wide_objects() {
  let schema = SchemaType::object().field("host", s_str(), true).field_with_default("port", s_ir(Some(1), Some(65535)), cfg_val!(8080)).field("debug", SchemaType::Boolean, false).build();
  let input = cfg_val!({ "host" => "localhost" });
  assert!(schema.validate(&input).is_ok());
  let resolved = schema.resolve(&input).unwrap();
  assert_eq!((resolved.get("port"), resolved.get("host")), (Some(&cfg_val!(8080)), Some(&cfg_val!("localhost"))));

  let extra = cfg_val!({ "host" => "localhost", "extra" => 1 });
  assert_err_contains(schema.validate(&extra), "unknown field \"extra\"");
  assert_eq!(SchemaType::object().field("host", s_str(), true).lenient().build().resolve(&extra).unwrap().get("extra"), Some(&cfg_val!(1)));

  let (mut builder, mut entries) = (SchemaType::object(), Vec::new());
  for i in 0..128_i64 {
    let name = format!("f{i:03}");
    if i % 2 == 0 {
      builder = builder.field(&name, s_int(), true);
      entries.push((name, cfg_val!(i)));
    } else {
      builder = builder.field_with_default(&name, s_int(), cfg_val!(i * 10));
    }
  }
  let wide = builder.build().resolve(&ConfigValue::object(entries)).unwrap();
  assert_eq!((wide.as_object_ref().unwrap().len(), wide.get("f001"), wide.get("f126")), (128, Some(&cfg_val!(10)), Some(&cfg_val!(126))));
}

#[test]
fn map_optional_and_union_with_kind_mask_and_tagged_variants() {
  let map_s = SchemaType::map(s_ir(Some(0), None));
  assert!(map_s.validate(&cfg_val!({ "a" => 1, "b" => 2 })).is_ok());
  assert_err_path_contains(map_s.validate(&cfg_val!({ "a" => -1 })), "$.a", "below the minimum");
  check_cases(&SchemaType::Boolean.optional(), &[cfg_val!(null), cfg_val!(true)], &[(cfg_val!(0), "expected boolean, got number")]);

  let union_s = SchemaType::Union { variants: tagged_variants(64, "kind", |i| format!("v{i}"), |b, i| b.field_with_default("val", s_int(), cfg_val!(i as i64))) };
  assert_eq!(union_s.resolve(&cfg_val!({ "kind" => "v63" })).unwrap().get("val"), Some(&cfg_val!(63)));
  assert_err_contains(union_s.validate(&cfg_val!("wrong-kind")), "no union variant matched a string");
  assert_err_contains(union_s.validate(&cfg_val!({ "kind" => "v999" })), "no union variant matched a object");
}

#[test]
fn validation_depth_limit() {
  let (s_ok, v_ok) = wrap_arr(s_int(), cfg_val!(1), MAX_SCHEMA_DEPTH - 1);
  assert!(s_ok.validate(&v_ok).is_ok() && s_ok.resolve(&v_ok).is_ok());
  assert_err_contains(SchemaType::array(s_ok).build().validate(&cfg_val!([v_ok])), "depth");
}

#[test]
fn json_schema_draft_2020_12_emission_all_variants_and_depth_guard() {
  let doc = SchemaType::Boolean.to_json_schema(Some("Flag"), Some("Toggle"));
  for (k, v) in [("$schema", DRAFT_2020_12), ("title", "Flag"), ("description", "Toggle"), ("type", "boolean")] {
    assert_eq!(doc.get(k), Some(&cfg_val!(v)));
  }

  let obj_s = SchemaType::object()
    .field("host", SchemaType::String { min_len: Some(1), max_len: Some(255), one_of: None, format: None }, true)
    .field_with_default("mode", SchemaType::one_of(["a", "b"]), cfg_val!("a"))
    .with_description("Execution mode")
    .build();
  let js = obj_s.to_json_schema(None, None);
  assert_eq!((js.get("type"), js.get("additionalProperties"), js.get("required")), (Some(&cfg_val!("object")), Some(&cfg_val!(false)), Some(&cfg_val!(["host"]))));
  let mode = js.get("properties").unwrap().get("mode").unwrap();
  assert_eq!((mode.get("default"), mode.get("description"), mode.get("enum")), (Some(&cfg_val!("a")), Some(&cfg_val!("Execution mode")), Some(&cfg_val!(["a", "b"]))));

  assert_eq!(SchemaType::map(s_ir(Some(0), Some(10))).to_json_schema(None, None).get("additionalProperties").unwrap().get("type"), Some(&cfg_val!("integer")));
  assert_eq!(SchemaType::array(s_str()).max_items(5).build().to_json_schema(None, None).get("maxItems"), Some(&cfg_val!(5)));
  assert_eq!(SchemaType::Union { variants: vec![s_str(), SchemaType::Boolean] }.to_json_schema(None, None).get("anyOf").unwrap().as_array().unwrap().len(), 2);

  let deep = (0..(MAX_SCHEMA_DEPTH + 5)).fold(SchemaType::Boolean, |acc, _| acc.optional());
  assert_eq!(deep.to_json_schema(None, None).get("$schema"), Some(&cfg_val!(DRAFT_2020_12)));
  assert_eq!(
    SchemaType::Object { fields: BTreeMap::from([("k".into(), Field::new(SchemaType::Boolean, false))]), additional: ObjectAdditional::Open, min_properties: None, max_properties: None }.name(),
    "object"
  );
}

#[test]
fn concise_schema_builders_field_description_and_object_helpers() {
  assert_eq!(Field::new(s_str(), true).with_description("Service host").description.as_deref(), Some("Service host"));

  let mode = SchemaType::one_of(["fast", "balanced", "strict"]);
  check_cases(&mode, &[cfg_val!("balanced")], &[(cfg_val!("unknown"), "value must be one of")]);
  assert_eq!(mode.to_json_schema(None, None).get("enum"), Some(&cfg_val!(["fast", "balanced", "strict"])));

  check_cases(&s_ir(Some(1), Some(10)), &[cfg_val!(1), cfg_val!(10)], &[(cfg_val!(0), "below the minimum"), (cfg_val!(11), "above the maximum")]);
  let int_lower = s_ir(Some(0), None);
  check_cases(&int_lower, &[cfg_val!(i64::MAX)], &[(cfg_val!(-1), "below the minimum")]);
  let il_js = int_lower.to_json_schema(None, None);
  assert_eq!((il_js.get("minimum"), il_js.get("maximum")), (Some(&cfg_val!(0)), None));

  let num_upper = SchemaType::number_range(None, Some(1.5));
  check_cases(&num_upper, &[cfg_val!(-100.25), cfg_val!(1.5)], &[(cfg_val!(1.51), "above the maximum")]);
  let nu_js = num_upper.to_json_schema(None, None);
  assert_eq!((nu_js.get("minimum"), nu_js.get("maximum")), (None, Some(&cfg_val!(1.5))));

  let opt_b = SchemaType::boolean().optional();
  assert_eq!(SchemaType::optional(SchemaType::boolean()), opt_b);
  check_cases(&opt_b, &[cfg_val!(null), cfg_val!(false)], &[(cfg_val!(1), "expected boolean, got number")]);

  let schema = SchemaType::object()
    .required_field("name", s_str())
    .with_description("Plugin name")
    .optional_field("enabled", SchemaType::boolean())
    .with_default(cfg_val!(true))
    .with_description("Enable plugin")
    .optional_field("retries", s_ir(Some(0), Some(5)))
    .with_default(cfg_val!(2))
    .optional_field("ratio", SchemaType::number())
    .optional_field("count", s_int())
    .optional_field("mode", mode)
    .with_default(cfg_val!("balanced"))
    .optional_field("tags", SchemaType::array(s_str()).max_items(4).build())
    .optional_field("labels", SchemaType::map(s_str().optional()))
    .optional_field("target", SchemaType::union([s_str(), s_int()]))
    .build();

  let input = cfg_val!({ "name" => "demo", "labels" => { "env" => "prod", "note" => null }, "target" => 42 });
  assert!(schema.validate(&input).is_ok());
  let r = schema.resolve(&input).unwrap();
  assert_eq!((r.get("enabled"), r.get("retries"), r.get("mode")), (Some(&cfg_val!(true)), Some(&cfg_val!(2)), Some(&cfg_val!("balanced"))));
  assert_err_contains(schema.validate(&cfg_val!({})), "missing required field \"name\"");

  let js = schema.to_json_schema(Some("Demo"), None);
  assert_eq!(js.get("required"), Some(&cfg_val!(["name"])));
  let props = js.get("properties").unwrap();
  assert_eq!(props.get("name").unwrap().get("description"), Some(&cfg_val!("Plugin name")));
  assert_eq!((props.get("enabled").unwrap().get("default"), props.get("enabled").unwrap().get("description")), (Some(&cfg_val!(true)), Some(&cfg_val!("Enable plugin"))));
  assert_eq!(props.get("target").unwrap().get("anyOf").unwrap().as_array().unwrap().len(), 2);
  assert_eq!(props.get("labels").unwrap().get("additionalProperties").unwrap().get("anyOf").unwrap().as_array().unwrap().len(), 2);
}

#[test]
fn path_stack_depths_16_and_17_formatting_and_union_truncation() {
  let wrap_mixed = |leaf: SchemaType, depth: usize| {
    (0..depth).rev().fold(leaf, |acc, lv| if lv % 2 == 0 { SchemaType::object().required_field(&format!("k{lv}"), acc).build() } else { SchemaType::array(acc).build() })
  };

  for depth in [16usize, 17] {
    let leaf_schema = wrap_mixed(s_ir(Some(10), None), depth);
    let (mut bad_val, mut ok_val, mut segs) = (cfg_val!(1), cfg_val!(42), Vec::with_capacity(depth));
    for lv in (0..depth).rev() {
      if lv % 2 == 0 {
        let key = format!("k{lv}");
        bad_val = cfg_val!({ key.clone() => bad_val });
        ok_val = cfg_val!({ key.clone() => ok_val });
        segs.push(format!(".{key}"));
      } else {
        bad_val = cfg_val!([bad_val]);
        ok_val = cfg_val!([ok_val]);
        segs.push("[0]".into());
      }
    }
    segs.reverse();
    let expected_path = format!("${}", segs.concat());

    assert!(leaf_schema.validate(&ok_val).is_ok());
    assert_err_path_contains(leaf_schema.validate(&bad_val), &expected_path, "below the minimum 10");
    assert!(SchemaType::union(vec![leaf_schema.clone(), wrap_mixed(s_ir(Some(1), Some(5)), depth)]).validate(&bad_val).is_ok());

    let uerr = SchemaType::union(vec![leaf_schema, wrap_mixed(s_ir(Some(100), None), depth)]).validate(&bad_val).unwrap_err();
    assert_eq!(uerr.path, "$");
    assert!(uerr.message.contains(&format!("{expected_path}: 1 is below the minimum 10")));
    assert!(uerr.message.contains(&format!("{expected_path}: 1 is below the minimum 100")));
  }
}

#[test]
fn union_default_resolution_and_tag_default_exclusion() {
  let v_def = SchemaType::object().required_field("port", s_ir(Some(1), Some(65535))).with_default(cfg_val!(8080)).required_field("host", s_str()).build();
  let u = SchemaType::union([v_def, SchemaType::object().required_field("socket", s_str()).build()]);

  let input = cfg_val!({ "host" => "localhost" });
  assert_err_contains(u.validate(&input), "missing required field \"port\"");
  let r = u.resolve(&input).unwrap();
  assert_eq!((r.get("host"), r.get("port")), (Some(&cfg_val!("localhost")), Some(&cfg_val!(8080))));

  let bad = u.resolve(&cfg_val!({ "host" => 99 })).unwrap_err();
  assert!(bad.message.contains("expected string, got number") && bad.message.contains("missing required field \"socket\""));

  let u_tag_def = SchemaType::union([
    SchemaType::object().required_field("kind", SchemaType::one_of(["a"])).with_default(cfg_val!("a")).optional_field("x", s_int()).build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["b"])).required_field("y", s_int()).build(),
  ]);
  let ra = u_tag_def.resolve(&cfg_val!({ "x" => 7 })).unwrap();
  assert_eq!((ra.get("kind"), ra.get("x")), (Some(&cfg_val!("a")), Some(&cfg_val!(7))));
  let rb = u_tag_def.resolve(&cfg_val!({ "kind" => "b", "y" => 9 })).unwrap();
  assert_eq!((rb.get("kind"), rb.get("y")), (Some(&cfg_val!("b")), Some(&cfg_val!(9))));

  assert_eq!(SchemaType::union([SchemaType::Boolean, u]).resolve(&input).unwrap().get("port"), Some(&cfg_val!(8080)));
  let bad_def = SchemaType::union([SchemaType::object().required_field("n", s_ir(Some(10), None)).with_default(cfg_val!(1)).build(), SchemaType::Boolean]);
  assert_err_contains(bad_def.resolve(&cfg_val!({})), "below the minimum 10");
}

#[test]
fn union_kind_mask_and_tag_dispatch_cache_across_array_items() {
  let arr_schema = SchemaType::array(SchemaType::union(tagged_variants(64, "kind", |i| format!("v{i}"), |b, i| b.field_with_default("val", s_int(), cfg_val!(i as i64))))).build();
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
    assert_err_path_contains(arr_schema.validate(&val), path, needle);
  }
}

#[test]
fn object_composition_helpers_extend_merge_pick_omit_partial_required() {
  let base = SchemaType::object().required_field("host", s_str()).optional_field("port", s_int()).with_default(cfg_val!(8080)).optional_field("debug", SchemaType::Boolean).build();

  let extended = base.clone().extend([("tls", Field::new(SchemaType::Boolean, true)), ("port", Field::new(s_ir(Some(1), Some(65535)), true))]);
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
  for wrap in [wrap_arr as fn(SchemaType, ConfigValue, usize) -> _, wrap_obj, wrap_map] {
    let (ok_s, ok_v) = wrap(s_int(), cfg_val!(7), MAX_SCHEMA_DEPTH - 1);
    assert!(ok_s.validate(&ok_v).is_ok() && ok_s.resolve(&ok_v).unwrap() == ok_v);
    for over in [MAX_SCHEMA_DEPTH, MAX_SCHEMA_DEPTH + 1] {
      let (deep_s, deep_v) = wrap(s_int(), cfg_val!(7), over);
      let v_err = deep_s.validate(&deep_v).unwrap_err();
      assert_eq!(v_err, deep_s.resolve(&deep_v).unwrap_err());
      assert!(v_err.message.contains(&format!("nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")));
    }
  }

  let opt_ok = (0..(MAX_SCHEMA_DEPTH - 1)).fold(s_int(), |acc, _| acc.optional());
  assert!(opt_ok.validate(&cfg_val!(3)).is_ok() && opt_ok.resolve(&cfg_val!(3)).unwrap() == cfg_val!(3));
  let opt_deep = opt_ok.optional();
  assert_eq!(opt_deep.validate(&cfg_val!(3)).unwrap_err(), opt_deep.resolve(&cfg_val!(3)).unwrap_err());

  let (arr_opt, arr_null) = wrap_arr(s_int().optional(), cfg_val!(null), MAX_SCHEMA_DEPTH);
  let v_null_err = arr_opt.validate(&arr_null).unwrap_err();
  assert_eq!(v_null_err, arr_opt.resolve(&arr_null).unwrap_err());
  assert!(v_null_err.message.contains("nesting depth exceeded"));

  let leaf_union = SchemaType::union([s_int(), s_str()]);
  let (u_ok, v_u_ok) = wrap_arr(leaf_union.clone(), cfg_val!(1), MAX_SCHEMA_DEPTH - 2);
  assert!(u_ok.validate(&v_u_ok).is_ok() && u_ok.resolve(&v_u_ok).unwrap() == v_u_ok);
  let (u_limit, v_u_limit) = wrap_arr(leaf_union, cfg_val!(1), MAX_SCHEMA_DEPTH - 1);
  let uv_err = u_limit.validate(&v_u_limit).unwrap_err();
  assert_eq!(uv_err, u_limit.resolve(&v_u_limit).unwrap_err());
  assert!(uv_err.message.contains("nesting depth exceeded"));

  let defaulted_leaf = SchemaType::object().field_with_default("def", s_int(), cfg_val!(9)).build();
  let (d_ok, v_d_ok) = wrap_obj(defaulted_leaf.clone(), cfg_val!({}), MAX_SCHEMA_DEPTH - 2);
  assert!(d_ok.validate(&v_d_ok).is_ok() && d_ok.resolve(&v_d_ok).is_ok());
  let (d_over, v_d_over) = wrap_obj(defaulted_leaf, cfg_val!({}), MAX_SCHEMA_DEPTH - 1);
  assert!(d_over.validate(&v_d_over).is_ok());
  let def_err = d_over.resolve(&v_d_over).unwrap_err();
  assert!(def_err.path.ends_with(".def") && def_err.message.contains("nesting depth exceeded"));
}

#[test]
fn silent_union_probing_no_default_or_error_leakage_and_reason_cap() {
  let failing = SchemaType::object()
    .field_with_default("leaked_a", s_int(), cfg_val!(111))
    .field_with_default("leaked_b", s_str(), cfg_val!("ghost"))
    .optional_field("nested", SchemaType::object().field_with_default("inner_leaked", s_int(), cfg_val!(222)).required_field("v", s_int()).build())
    .required_field("z", s_ir(Some(100), None))
    .build();
  let winning = SchemaType::object()
    .optional_field("nested", SchemaType::object().required_field("v", s_int()).build())
    .required_field("z", s_ir(Some(0), Some(10)))
    .field_with_default("winner_def", s_str(), cfg_val!("ok"))
    .build();
  let union_defaults = SchemaType::union([failing, winning]);
  let input = cfg_val!({ "nested" => { "v" => 1 }, "z" => 5 });
  assert!(union_defaults.validate(&input).is_ok());
  let r = union_defaults.resolve(&input).unwrap();
  assert_eq!((r.get("leaked_a"), r.get("leaked_b"), r.get("nested").unwrap().get("inner_leaked")), (None, None, None));
  assert_eq!((r.get("z"), r.get("winner_def"), r.as_object_ref().unwrap().len()), (Some(&cfg_val!(5)), Some(&cfg_val!("ok")), 3));

  let u_probe = SchemaType::union([
    SchemaType::object().required_field("only", s_int()).build(),
    SchemaType::object().required_field("a", SchemaType::array(s_ir(Some(10), None)).build()).required_field("b", s_str()).build(),
    SchemaType::object().required_field("a", SchemaType::array(s_ir(Some(0), Some(5))).build()).required_field("b", s_str()).build(),
  ]);
  let pass_in = cfg_val!({ "a" => [3], "b" => "hi" });
  assert!(u_probe.validate(&pass_in).is_ok() && u_probe.resolve(&pass_in).unwrap() == pass_in);

  let fail_in = cfg_val!({ "a" => [7], "b" => "hi" });
  let v_err = u_probe.validate(&fail_in).unwrap_err();
  assert_eq!(v_err, u_probe.resolve(&fail_in).unwrap_err());
  assert_eq!(v_err.path, "$");
  for needle in ["missing required field \"only\"", "$.a[0]: 7 is below the minimum 10", "$.a[0]: 7 is above the maximum 5"] {
    assert!(v_err.message.contains(needle), "missing {needle:?}: {v_err}");
  }

  let outer = SchemaType::object().required_field("item", u_probe).required_field("after", s_ir(Some(10), None)).build();
  let sibling_fail = cfg_val!({ "item" => pass_in, "after" => 1 });
  let sv_err = outer.validate(&sibling_fail).unwrap_err();
  assert_eq!(sv_err, outer.resolve(&sibling_fail).unwrap_err());
  assert_eq!(sv_err.path, "$.after");
  assert!(sv_err.message.contains("below the minimum 10"));

  let capped = SchemaType::union((0..12_i64).map(|i| SchemaType::object().required_field("x", s_ir(Some(100 + i), None)).build()).collect::<Vec<_>>());
  let cv_err = capped.validate(&cfg_val!({ "x" => 1 })).unwrap_err();
  assert_eq!(cv_err, capped.resolve(&cfg_val!({ "x" => 1 })).unwrap_err());
  assert_eq!(cv_err.path, "$");
  assert!(cv_err.message.contains("below the minimum 100") && cv_err.message.contains("below the minimum 107") && !cv_err.message.contains("below the minimum 108"));
  assert!(cv_err.message.ends_with("; ... and 4 more)"));
}

#[test]
fn compiled_schema_is_send_sync_and_matches_schema_type_parity() {
  fn assert_send_sync<T: Send + Sync>() {}
  assert_send_sync::<cordis_spec::CompiledSchema>();

  assert_compiled_parity(&SchemaType::Boolean, &[cfg_val!(true), cfg_val!(false), cfg_val!(1), cfg_val!(null)]);
  assert_compiled_parity(
    &SchemaType::Number { min: Some(-2.5), max: Some(10.0), integer: true, exclusive_min: None, exclusive_max: None, multiple_of: None },
    &[cfg_val!(0), cfg_val!(4.0), cfg_val!(-3), cfg_val!(10.5), cfg_val!(4.25), cfg_val!(f64::NAN), cfg_val!("x")],
  );
  assert_compiled_parity(&s_ir(Some(-10), Some(10)), &[cfg_val!(-10), cfg_val!(10.0), cfg_val!(-11), cfg_val!(11), cfg_val!(2.5), cfg_val!(9_223_372_036_854_775_808.0)]);
  let one_of_64 = SchemaType::one_of((0..64).map(|i| format!("opt_{i:02}")));
  assert_compiled_parity(&one_of_64, &[cfg_val!("opt_00"), cfg_val!("opt_63"), cfg_val!("missing"), cfg_val!(42)]);
  assert_compiled_parity(&SchemaType::String { min_len: Some(2), max_len: Some(4), one_of: None, format: None }, &[cfg_val!("hé"), cfg_val!("🚀"), cfg_val!("abcde")]);

  let req_def_fields = BTreeMap::from([
    ("host".into(), Field::new(s_str(), true)),
    ("port".into(), Field::new(s_ir(Some(1), Some(65535)), true).with_default(cfg_val!(8080))),
    ("mode".into(), Field::new(one_of_64, false).with_default(cfg_val!("opt_01"))),
    ("tags".into(), Field::new(SchemaType::array(s_str()).max_items(3).build(), false)),
    ("labels".into(), Field::new(SchemaType::map(s_ir(Some(0), None)), false)),
    ("nested".into(), Field::new(SchemaType::object().field_with_default("enabled", SchemaType::boolean(), cfg_val!(true)).build(), false)),
  ]);
  let obj_cases = [
    cfg_val!({ "host" => "localhost", "port" => 3000 }),
    cfg_val!({ "host" => "localhost" }),
    cfg_val!({ "port" => 3000 }),
    cfg_val!({ "host" => "localhost", "port" => 3000, "extra" => 1 }),
    cfg_val!({ "host" => "localhost", "port" => 3000, "nested" => {}, "tags" => ["a", "b"], "labels" => { "k" => 5 } }),
    cfg_val!({ "host" => "localhost", "port" => 3000, "tags" => ["a", "b", "c", "d"] }),
    cfg_val!({ "host" => "localhost", "port" => 3000, "labels" => { "bad" => -1 } }),
    cfg_val!(42),
  ];
  assert_compiled_parity(&SchemaType::Object { fields: req_def_fields.clone(), additional: ObjectAdditional::Closed, min_properties: None, max_properties: None }, &obj_cases);
  assert_compiled_parity(&SchemaType::Object { fields: req_def_fields, additional: ObjectAdditional::Open, min_properties: None, max_properties: None }, &obj_cases);

  let (mut wb, mut we) = (SchemaType::object(), Vec::new());
  for i in 0..96_i64 {
    let name = format!("f{i:03}");
    if i % 2 == 0 {
      wb = wb.required_field(&name, s_int());
      we.push((name, cfg_val!(i)));
    } else {
      wb = wb.field_with_default(&name, s_int(), cfg_val!(i * 10));
    }
  }
  let (mut w_miss, mut w_extra) = (we.clone(), we.clone());
  w_miss.pop();
  w_extra.push(("unknown_99".into(), cfg_val!(1)));
  assert_compiled_parity(&wb.build(), &[ConfigValue::object(we), ConfigValue::object(w_miss), ConfigValue::object(w_extra)]);

  for n in [4usize, 16] {
    let union_s = SchemaType::union(tagged_variants(n, "kind", |i| format!("v{i}"), |b, _| b.required_field("x", s_int()).field_with_default("d", SchemaType::boolean(), cfg_val!(true))));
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
  assert_compiled_parity(&SchemaType::union([s_str().optional(), s_ir(Some(10), None)]), &[cfg_val!(null), cfg_val!("ok"), cfg_val!(12), cfg_val!(5), cfg_val!(false)]);

  let (s_ok, v_ok) = wrap_arr(s_int(), cfg_val!(1), MAX_SCHEMA_DEPTH - 1);
  assert_compiled_parity(&s_ok, std::slice::from_ref(&v_ok));
  assert_compiled_parity(&SchemaType::array(s_ok).build(), &[cfg_val!([v_ok])]);
}

#[test]
fn compiled_schema_deep_nesting_does_not_stack_overflow() {
  let deep = (0..2048).fold(SchemaType::Boolean, |s, _| s.optional());
  let compiled = deep.compile();
  assert!(compiled.validate(&cfg_val!(null)).is_ok());
  let err_c = compiled.validate(&cfg_val!(true)).unwrap_err();
  assert!(err_c.message.contains("nesting depth exceeded"));
  assert_eq!((compiled.resolve(&cfg_val!(true)), deep.validate(&cfg_val!(true)), deep.resolve(&cfg_val!(true))), (Err(err_c.clone()), Err(err_c.clone()), Err(err_c)));

  let deep_arr = (0..2048).fold(s_int(), |s, _| SchemaType::array(s).build());
  let deep_val = (0..(MAX_SCHEMA_DEPTH + 4)).fold(cfg_val!(1), |v, _| ConfigValue::Array(vec![v]));
  let err = deep_arr.compile().validate(&deep_val).unwrap_err();
  assert!(err.message.contains("nesting depth exceeded"));
  assert_eq!(deep_arr.validate(&deep_val), Err(err));
}

#[test]
fn string_format_scanners_rfc_edge_cases_and_json_schema_roundtrip() {
  let (long_label, over_label) = ("a".repeat(63), "a".repeat(64));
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

  let fmt_one_of = SchemaType::String { min_len: Some(3), max_len: Some(32), one_of: Some(vec!["a@b.co".into(), "c@d.io".into()]), format: Some(StringFormat::Email) };
  assert_compiled_parity(&fmt_one_of, &[cfg_val!("a@b.co"), cfg_val!("x@y.zz"), cfg_val!("not-an-email"), cfg_val!("ab")]);
}

#[test]
fn exclusive_numeric_bounds_tightening_and_json_schema_roundtrip() {
  let num = SchemaType::number_exclusive_range(Some(0.0), Some(10.0));
  check_cases(&num, &[cfg_val!(0.001), cfg_val!(5), cfg_val!(9.999)], &[(cfg_val!(0.0), "must be greater than 0"), (cfg_val!(0), "must be greater than 0"), (cfg_val!(10.0), "must be less than 10")]);
  assert_compiled_parity(&num, &[cfg_val!(-1.0), cfg_val!(0.0), cfg_val!(0.5), cfg_val!(10.0), cfg_val!(11.0)]);

  let tightened = SchemaType::Number { min: Some(0.0), max: Some(10.0), integer: false, exclusive_min: Some(0.0), exclusive_max: Some(10.0), multiple_of: None };
  assert_compiled_parity(&tightened, &[cfg_val!(0.0), cfg_val!(0.1), cfg_val!(9.9), cfg_val!(10.0)]);
  assert_err_contains(tightened.validate(&cfg_val!(0.0)), "must be greater than 0");
  assert_err_contains(tightened.validate(&cfg_val!(10.0)), "must be less than 10");

  let int_s = SchemaType::integer_exclusive_range(Some(0), Some(10));
  check_cases(&int_s, &[cfg_val!(1), cfg_val!(9), cfg_val!(5.0)], &[(cfg_val!(0), "below the minimum"), (cfg_val!(10), "above the maximum"), (cfg_val!(5.5), "expected integer")]);
  assert_compiled_parity(&int_s, &[cfg_val!(0), cfg_val!(1), cfg_val!(9), cfg_val!(10), cfg_val!(5.0), cfg_val!(5.5)]);

  let empty_hi = SchemaType::integer_exclusive_range(Some(i64::MAX), None);
  assert_err_contains(empty_hi.validate(&cfg_val!(i64::MAX)), "above the maximum");
  assert_compiled_parity(&empty_hi, &[cfg_val!(i64::MAX), cfg_val!(0), cfg_val!(i64::MIN)]);

  let empty_lo = SchemaType::integer_exclusive_range(None, Some(i64::MIN));
  assert_err_contains(empty_lo.validate(&cfg_val!(i64::MIN)), "below the minimum");
  assert_compiled_parity(&empty_lo, &[cfg_val!(i64::MIN), cfg_val!(0), cfg_val!(i64::MAX)]);
}

#[test]
fn array_min_items_and_unique_items_with_deep_equal_and_resolve() {
  let schema = SchemaType::array(SchemaType::number()).min_items(2).max_items(20).unique_items(true).build();
  let doc = schema.to_json_schema(None, None);
  assert_eq!((doc.get("minItems"), doc.get("uniqueItems")), (Some(&cfg_val!(2)), Some(&cfg_val!(true))));

  check_cases(
    &schema,
    &[cfg_val!([1, 2, 3]), cfg_val!([1.5, 2.5])],
    &[(cfg_val!([1]), "fewer than 2 items"), (cfg_val!([1, 1.0]), "duplicate array item"), (cfg_val!([-0.0, 0]), "duplicate array item")],
  );
  assert_compiled_parity(&schema, &[cfg_val!([1]), cfg_val!([1, 2]), cfg_val!([1, 1.0]), cfg_val!([-0.0, 0])]);

  let mut large: Vec<ConfigValue> = (0..12_i64).map(ConfigValue::Int).collect();
  assert!(schema.validate(&ConfigValue::Array(large.clone())).is_ok());
  large.push(ConfigValue::Float(3.0));
  assert_err_path_contains(schema.validate(&ConfigValue::Array(large.clone())), "$[12]", "duplicate array item");
  assert_compiled_parity(&schema, &[ConfigValue::Array(large)]);

  let mut neg_zero: Vec<ConfigValue> = (0..10_i64).map(ConfigValue::Int).collect();
  neg_zero.push(ConfigValue::Float(-0.0));
  assert_compiled_parity(&schema, &[ConfigValue::Array(neg_zero.clone())]);
  assert_err_contains(schema.validate(&ConfigValue::Array(neg_zero)), "duplicate array item");

  let obj_arr = SchemaType::array(SchemaType::object().field("a", s_int(), true).field_with_default("b", s_int(), cfg_val!(2)).build()).unique_items(true).build();
  let reordered_small = cfg_val!([{ "a" => 1, "b" => 2 }, { "b" => 2, "a" => 1 }]);
  assert_err_contains(obj_arr.validate(&reordered_small), "duplicate array item");
  assert_compiled_parity(&obj_arr, &[reordered_small]);

  let mut reordered_large: Vec<ConfigValue> = (0..10_i64).map(|i| cfg_val!({ "a" => i, "b" => i + 10 })).collect();
  reordered_large.push(cfg_val!({ "b" => 15, "a" => 5 }));
  assert_eq!(obj_arr.validate(&ConfigValue::Array(reordered_large.clone())).unwrap_err().path, "$[10]");
  assert_compiled_parity(&obj_arr, &[ConfigValue::Array(reordered_large)]);

  let def_dup = cfg_val!([{ "a" => 1 }, { "a" => 1, "b" => 2 }]);
  assert!(obj_arr.validate(&def_dup).is_ok());
  assert_err_path_contains(obj_arr.resolve(&def_dup), "$[1]", "duplicate array item");
  assert_compiled_parity(&obj_arr, &[def_dup]);
}

#[test]
fn all_of_conjunction_sequential_defaults_and_zod_schemars_roundtrip() {
  let num_all = SchemaType::all_of(vec![s_ir(Some(0), None), s_ir(None, Some(10))]);
  check_cases(&num_all, &[cfg_val!(0), cfg_val!(5), cfg_val!(10)], &[(cfg_val!(-1), "below the minimum"), (cfg_val!(11), "above the maximum")]);
  assert_compiled_parity(&num_all, &[cfg_val!(-1), cfg_val!(0), cfg_val!(5), cfg_val!(10), cfg_val!(11), cfg_val!("bad")]);
}

#[test]
fn compiled_compound_defaults_preserve_depth_limit_parity() {
  let check_boundary = |field_schema: SchemaType, default_val: ConfigValue, at_limit: usize| {
    let leaf = SchemaType::object().field_with_default("def", field_schema, default_val).build();
    let (ok_s, ok_in) = wrap_obj(leaf.clone(), cfg_val!({}), at_limit);
    assert!(ok_s.resolve(&ok_in).is_ok());
    assert_compiled_parity(&ok_s, &[ok_in]);
    let (over_s, over_in) = wrap_obj(leaf, cfg_val!({}), at_limit + 1);
    assert_err_contains(over_s.resolve(&over_in), "nesting depth exceeded");
    assert_compiled_parity(&over_s, &[over_in]);
  };

  let opt3 = s_int().optional().optional().optional();
  check_boundary(opt3.clone(), cfg_val!(42), MAX_SCHEMA_DEPTH - 5);
  check_boundary(opt3, cfg_val!(null), MAX_SCHEMA_DEPTH - 2);
  check_boundary(SchemaType::union([s_str(), s_int().optional().optional()]), cfg_val!(7), MAX_SCHEMA_DEPTH - 5);
  check_boundary(SchemaType::OneOf { variants: vec![s_str(), s_int().optional().optional()] }, cfg_val!(9), MAX_SCHEMA_DEPTH - 5);
  check_boundary(SchemaType::all_of([s_ir(Some(0), None), s_ir(None, Some(100)).optional().optional()]), cfg_val!(10), MAX_SCHEMA_DEPTH - 5);
  check_boundary(SchemaType::object().field_with_default("x", s_int().optional(), cfg_val!(1)).build(), cfg_val!({}), MAX_SCHEMA_DEPTH - 4);

  let deep_extra = (0..(MAX_SCHEMA_DEPTH + 16)).fold(cfg_val!(1), |v, _| cfg_val!([v]));
  let lenient = SchemaType::object().optional_field("known", s_int().optional()).lenient().build();
  check_boundary(lenient.clone(), cfg_val!({ "known" => 5, "extra_deep" => deep_extra.clone() }), MAX_SCHEMA_DEPTH - 4);
  check_boundary(lenient, cfg_val!({ "extra_deep" => deep_extra }), MAX_SCHEMA_DEPTH - 2);
}

#[test]
fn one_of_masks_heap_over_16_variants_tagged_and_untagged() {
  let mut variants: Vec<SchemaType> = (0..18).map(|i| SchemaType::one_of([format!("v{i}")])).collect();
  variants.extend([s_ir(Some(0), Some(10)), s_ir(Some(5), Some(15))]);
  let untagged = SchemaType::OneOf { variants };
  check_cases(
    &untagged,
    &[cfg_val!("v0"), cfg_val!("v17"), cfg_val!(2), cfg_val!(12)],
    &[(cfg_val!(7), "more than one"), (cfg_val!("v18"), "value must be one of"), (cfg_val!(true), "no union variant matched")],
  );
  assert_compiled_parity(&untagged, &[cfg_val!("v0"), cfg_val!("v17"), cfg_val!("v18"), cfg_val!(2), cfg_val!(7), cfg_val!(12), cfg_val!(-1), cfg_val!(true)]);

  let tagged = SchemaType::OneOf { variants: tagged_variants(20, "kind", |i| format!("t{i}"), |b, i| b.required_field("n", s_ir(Some(i as i64), Some(i as i64 + 10)))) };
  check_cases(
    &tagged,
    &[cfg_val!({ "kind" => "t0", "n" => 5 }), cfg_val!({ "kind" => "t19", "n" => 25 })],
    &[(cfg_val!({ "kind" => "t19", "n" => 1 }), "no union variant matched"), (cfg_val!({ "kind" => "unknown", "n" => 1 }), "no union variant matched")],
  );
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

#[test]
fn one_of_and_union_default_resolution_parity_all_of_and_unique_items() {
  let b_direct = SchemaType::object().required_field("a", s_str()).lenient().build();
  let b_allof = SchemaType::all_of([
    SchemaType::object().required_field("a", s_str()).field_with_default("x", s_int(), cfg_val!(10)).lenient().build(),
    SchemaType::object().required_field("x", s_ir(Some(5), None)).lenient().build(),
  ]);
  let one_of_ambig = SchemaType::OneOf { variants: vec![b_direct.clone(), b_allof.clone()] };
  let input_a = cfg_val!({ "a" => "hello" });
  assert!(one_of_ambig.validate(&input_a).is_ok());
  assert_err_contains(one_of_ambig.resolve(&input_a), "more than one");
  assert_compiled_parity(&one_of_ambig, &[input_a.clone(), cfg_val!({ "a" => "hello", "x" => 1 })]);

  let one_of_rev = SchemaType::OneOf { variants: vec![b_allof, b_direct] };
  assert_err_contains(one_of_rev.resolve(&input_a), "more than one");
  assert_compiled_parity(&one_of_rev, &[input_a]);

  let item_obj = SchemaType::object().required_field("a", s_int()).field_with_default("b", s_int(), cfg_val!(2)).build();
  let one_of_unique = SchemaType::OneOf { variants: vec![SchemaType::array(item_obj.clone()).build(), SchemaType::array(item_obj.clone()).unique_items(true).build()] };
  let dup_after_def = cfg_val!([{ "a" => 1 }, { "a" => 1, "b" => 2 }]);
  assert_eq!(one_of_unique.resolve(&dup_after_def).unwrap(), cfg_val!([{ "a" => 1, "b" => 2 }, { "a" => 1, "b" => 2 }]));
  let distinct = cfg_val!([{ "a" => 1 }, { "a" => 2 }]);
  assert_err_contains(one_of_unique.resolve(&distinct), "more than one");
  assert_compiled_parity(&one_of_unique, &[dup_after_def.clone(), distinct]);

  let f1 = SchemaType::all_of([SchemaType::object().field_with_default("x", s_int(), cfg_val!(3)).lenient().build(), SchemaType::object().required_field("x", s_ir(Some(10), None)).lenient().build()]);
  let f2 = SchemaType::all_of([
    SchemaType::object().field_with_default("y", s_str(), cfg_val!("short")).lenient().build(),
    SchemaType::object().required_field("y", SchemaType::String { min_len: Some(10), max_len: None, one_of: None, format: None }).lenient().build(),
  ]);
  for schema in [SchemaType::Union { variants: vec![f1.clone(), f2.clone()] }, SchemaType::OneOf { variants: vec![f1, f2] }] {
    let err = schema.resolve(&cfg_val!({})).unwrap_err();
    assert_eq!(err.path, "$");
    assert!(err.message.contains("$.x: 3 is below the minimum 10") && err.message.contains("$.y: string shorter than 10 chars"));
    assert_compiled_parity(&schema, &[cfg_val!({})]);
  }

  let (dup_b, str_b) = (SchemaType::array(item_obj).unique_items(true).build(), SchemaType::array(s_str()).build());
  for schema in [SchemaType::Union { variants: vec![dup_b.clone(), str_b.clone()] }, SchemaType::OneOf { variants: vec![dup_b, str_b] }] {
    assert_err_contains(schema.resolve(&dup_after_def), "$[1]: duplicate array item");
    assert_compiled_parity(&schema, std::slice::from_ref(&dup_after_def));
  }
}

#[test]
fn tuple_closed_open_rest_defaults_unique_union_and_postcard_roundtrip() {
  let closed = SchemaType::tuple([s_str(), s_ir(Some(0), None), SchemaType::boolean()]).min_items(2).build();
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
  assert_eq!(closed.validate(&cfg_val!(["ok", -5])).unwrap_err().path, "$[1]");
  assert_compiled_parity(&closed, &[cfg_val!(["ok", 42]), cfg_val!(["ok", 0, true]), cfg_val!(["only-one"]), cfg_val!(["ok", 1, true, "extra"]), cfg_val!(["ok", -5]), cfg_val!("not-an-array")]);

  let open = SchemaType::tuple([s_str(), s_int()]).open().max_items(4).build();
  check_cases(
    &open,
    &[cfg_val!([]), cfg_val!(["a"]), cfg_val!(["a", 1]), cfg_val!(["a", 1, true, { "k" => "v" }])],
    &[(cfg_val!(["a", "bad"]), "expected number, got string"), (cfg_val!(["a", 1, 2, 3, 4]), "more than 4 items")],
  );
  assert_compiled_parity(&open, &[cfg_val!([]), cfg_val!(["a", 1, true, null]), cfg_val!(["a", "bad"]), cfg_val!(["a", 1, 2, 3, 4])]);

  let rest_typed = SchemaType::tuple([s_str(), SchemaType::boolean()]).rest(s_ir(Some(10), None)).build();
  check_cases(
    &rest_typed,
    &[cfg_val!(["head", true]), cfg_val!(["head", false, 10, 20, 30])],
    &[(cfg_val!(["head", true, 5]), "below the minimum"), (cfg_val!(["head", true, 10, "bad"]), "expected number, got string")],
  );
  assert_eq!(rest_typed.validate(&cfg_val!(["head", true, 10, "bad"])).unwrap_err().path, "$[3]");
  assert_compiled_parity(&rest_typed, &[cfg_val!(["head", true]), cfg_val!(["head", false, 10, 20]), cfg_val!(["head", true, 5]), cfg_val!(["head", true, 10, "bad"])]);

  let def_obj = SchemaType::object().required_field("a", s_int()).field_with_default("b", s_int(), cfg_val!(2)).build();
  let open_defs = SchemaType::tuple([def_obj.clone(), s_str()]).open().build();
  let open_in = cfg_val!([{ "a" => 1 }, "tag", { "extra" => true }, 99]);
  assert_eq!(open_defs.resolve(&open_in).unwrap(), cfg_val!([{ "a" => 1, "b" => 2 }, "tag", { "extra" => true }, 99]));
  assert_compiled_parity(&open_defs, &[open_in, cfg_val!([{ "a" => 1, "b" => 9 }, "tag", "tail"])]);

  let rest_defs = SchemaType::tuple([def_obj.clone()]).rest(def_obj).unique_items(true).build();
  let tup_ok = cfg_val!([{ "a" => 1 }, { "a" => 2 }]);
  assert_eq!(rest_defs.resolve(&tup_ok).unwrap(), cfg_val!([{ "a" => 1, "b" => 2 }, { "a" => 2, "b" => 2 }]));
  let tup_dup = cfg_val!([{ "a" => 1 }, { "a" => 1, "b" => 2 }]);
  assert!(rest_defs.validate(&tup_dup).is_ok());
  assert_err_path_contains(rest_defs.resolve(&tup_dup), "$[1]", "duplicate array item");
  assert_compiled_parity(&rest_defs, &[tup_ok, tup_dup]);

  assert_compiled_parity(&SchemaType::Union { variants: vec![s_str(), closed.clone()] }, &[cfg_val!("hi"), cfg_val!(["ok", 1]), cfg_val!(["ok", -1]), cfg_val!(42)]);
  let one_of_s = SchemaType::OneOf { variants: vec![SchemaType::tuple([s_str(), s_int()]).closed().build(), SchemaType::tuple([SchemaType::boolean(), s_int()]).closed().build()] };
  assert_compiled_parity(&one_of_s, &[cfg_val!(["a", 1]), cfg_val!([true, 2]), cfg_val!([1, 2]), cfg_val!("bad")]);

  for s in [&closed, &open, &rest_typed, &rest_defs] {
    assert_postcard_rt(s);
  }
  let arr_s = SchemaType::array(s_int()).min_items(1).max_items(5).unique_items(true).build();
  let arr_bytes = postcard::to_allocvec(&arr_s).unwrap();
  assert_eq!((arr_bytes[0], postcard::from_bytes::<SchemaType>(&arr_bytes).unwrap()), (3, arr_s));
}

#[test]
fn direct_ast_evaluator_object_error_precedence_and_key_order_parity() {
  let schema = SchemaType::object()
    .required_field("a", s_ir(Some(0), Some(10)))
    .required_field("b", s_str())
    .field_with_default("c", s_ir(Some(1), Some(5)), cfg_val!(999))
    .required_field("z", SchemaType::boolean())
    .build();
  assert_compiled_parity(
    &schema,
    &[
      cfg_val!({ "z" => "bad", "a" => 99, "b" => "ok" }),
      cfg_val!({ "extra" => 1, "z" => "bad", "a" => 5, "b" => "ok" }),
      cfg_val!({ "extra" => 1, "a" => 5, "z" => true }),
      cfg_val!({ "extra" => 1, "a" => 5, "b" => "ok", "z" => true }),
      cfg_val!({ "a" => 5, "z" => true }),
      cfg_val!({ "u2" => 1, "u1" => 2, "a" => 5, "b" => "ok", "c" => 3, "z" => true }),
    ],
  );

  let req_with_def = SchemaType::Object {
    fields: BTreeMap::from([
      ("req_def".into(), Field::new(s_ir(Some(1), Some(10)), true).with_default(cfg_val!(7))),
      ("nested".into(), Field::new(SchemaType::object().required_field("x", s_int()).field_with_default("y", s_str(), cfg_val!("def_y")).build(), true)),
    ]),
    additional: ObjectAdditional::Closed,
    min_properties: None,
    max_properties: None,
  };
  let input = cfg_val!({ "nested" => { "x" => 42 } });
  assert_compiled_parity(&req_with_def, &[input.clone(), cfg_val!({ "nested" => { "x" => 42 }, "req_def" => 3 })]);
  assert_err_contains(req_with_def.validate(&input), "missing required field \"req_def\"");
  let resolved = req_with_def.resolve(&input).unwrap();
  assert_eq!(resolved, req_with_def.compile().resolve(&input).unwrap());
  let keys: Vec<&str> = resolved.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
  assert_eq!(keys, vec!["nested", "req_def"]);

  let (mut wb, mut we) = (SchemaType::object(), Vec::new());
  for i in 0..72_i64 {
    let k = format!("f_{i:02}");
    if i % 9 == 0 {
      wb = wb.field_with_default(&k, s_ir(Some(0), Some(100)), cfg_val!(i));
    } else {
      wb = wb.required_field(&k, s_ir(Some(0), Some(100)));
      we.push((k, cfg_val!(i)));
    }
  }
  let (mut w_bad, mut w_unk) = (we.clone(), we.clone());
  w_bad[63].1 = cfg_val!(999);
  w_unk.push(("extra".into(), cfg_val!(true)));
  assert_compiled_parity(&wb.build(), &[ConfigValue::object(we), ConfigValue::object(w_bad), ConfigValue::object(w_unk)]);
}

#[test]
fn direct_ast_evaluator_all_variants_union_allof_depth_and_unique_parity() {
  let all_variants = SchemaType::object()
    .required_field("b", SchemaType::boolean())
    .required_field("i", s_ir(Some(-10), Some(10)).exclusive_min_i64(-10).exclusive_max_i64(10))
    .required_field("n", SchemaType::number_range(Some(0.0), Some(1.0)).exclusive_max_f64(1.0))
    .required_field("s", SchemaType::one_of(["alpha@example.com", "beta@example.com"]).with_format(StringFormat::Email))
    .optional_field("opt", s_int().optional())
    .required_field("arr", SchemaType::array(SchemaType::object().field_with_default("k", s_int(), cfg_val!(1)).build()).min_items(1).max_items(3).unique_items(true).build())
    .required_field("tup_closed", SchemaType::tuple([s_str(), s_int()]).closed().build())
    .required_field("tup_open", SchemaType::tuple([SchemaType::object().field_with_default("v", s_int(), cfg_val!(5)).build()]).open().build())
    .required_field("tup_rest", SchemaType::tuple([s_str()]).rest(s_int()).unique_items(true).build())
    .required_field("map", SchemaType::map(SchemaType::object().field_with_default("d", SchemaType::boolean(), cfg_val!(true)).build()))
    .required_field("uni", SchemaType::union([s_str(), s_int()]))
    .required_field("one", SchemaType::OneOf { variants: vec![s_ir(Some(0), Some(10)), s_ir(Some(5), Some(20))] })
    .required_field(
      "all",
      SchemaType::all_of([
        SchemaType::object().lenient().field_with_default("from_first", s_int(), cfg_val!(7)).build(),
        SchemaType::object().lenient().required_field("from_first", s_ir(Some(1), Some(10))).build(),
      ]),
    )
    .build();

  let valid = cfg_val!({ "b" => true, "i" => 0, "n" => 0.5, "s" => "alpha@example.com", "opt" => null, "arr" => [{ "k" => 1 }, { "k" => 2 }], "tup_closed" => ["hi", 1], "tup_open" => [{}, "extra_kept"], "tup_rest" => ["tag", 1, 2], "map" => { "m1" => {} }, "uni" => "ok", "one" => 2, "all" => {} });
  let dup_def = cfg_val!({ "b" => true, "i" => 0, "n" => 0.5, "s" => "alpha@example.com", "arr" => [{}, { "k" => 1 }], "tup_closed" => ["hi", 1], "tup_open" => [{}], "tup_rest" => ["tag", 1, 1], "map" => {}, "uni" => 3, "one" => 15, "all" => {} });
  let ambig = cfg_val!({ "b" => true, "i" => 0, "n" => 0.5, "s" => "alpha@example.com", "arr" => [{ "k" => 1 }], "tup_closed" => ["hi", 1], "tup_open" => [{}], "tup_rest" => ["tag", 1], "map" => {}, "uni" => false, "one" => 7, "all" => {} });
  assert_compiled_parity(&all_variants, &[valid, dup_def, ambig, cfg_val!(42)]);

  let allof_err = SchemaType::all_of([
    SchemaType::object().lenient().field_with_default("injected", s_int(), cfg_val!(99)).build(),
    SchemaType::object().lenient().required_field("injected", s_ir(Some(1), Some(10))).build(),
  ]);
  assert_compiled_parity(&allof_err, &[cfg_val!({}), cfg_val!({ "injected" => 5 })]);
  assert_compiled_parity(&SchemaType::Union { variants: vec![] }, &[cfg_val!(1), cfg_val!("x")]);
  assert_compiled_parity(&SchemaType::OneOf { variants: vec![] }, &[cfg_val!(1), cfg_val!(null)]);
  assert_compiled_parity(&SchemaType::Union { variants: (0..12).map(|i| SchemaType::one_of([format!("v{i}")])).collect() }, &[cfg_val!("v11"), cfg_val!("nope"), cfg_val!(123)]);

  let oneof_bad_def = SchemaType::OneOf {
    variants: vec![
      SchemaType::object().lenient().field_with_default("x", s_ir(Some(1), Some(5)), cfg_val!(999)).build(),
      SchemaType::object().lenient().field_with_default("y", s_ir(Some(1), Some(5)), cfg_val!(3)).build(),
    ],
  };
  assert_compiled_parity(&oneof_bad_def, &[cfg_val!({}), cfg_val!({ "x" => 2 })]);

  let arr_127 = (0..MAX_SCHEMA_DEPTH).fold(SchemaType::boolean(), |s, _| SchemaType::array(s).build());
  let (mut empty_127, mut nonempty_127) = (cfg_val!([]), cfg_val!([true]));
  for _ in 0..(MAX_SCHEMA_DEPTH - 1) {
    empty_127 = cfg_val!([empty_127]);
    nonempty_127 = cfg_val!([nonempty_127]);
  }
  assert!(arr_127.validate(&empty_127).is_ok());
  assert_compiled_parity(&arr_127, &[empty_127, nonempty_127]);

  let deep_opt = (0..10).fold(SchemaType::boolean(), |s, _| s.optional());
  let (nested_u, nested_v) = wrap_arr(SchemaType::union([deep_opt, s_str()]), cfg_val!(42), MAX_SCHEMA_DEPTH - 6);
  assert_compiled_parity(&nested_u, &[nested_v]);
}

#[test]
fn wide_bits_260_field_schema_validation_and_resolution() {
  let (mut fields, mut req_entries) = (BTreeMap::new(), Vec::new());
  for i in 0..260_i64 {
    let name = format!("f{i:03}");
    if i % 2 == 0 {
      fields.insert(name.clone(), Field::new(s_int(), true));
      req_entries.push((name, cfg_val!(i)));
    } else if i == 1 || i == 257 {
      fields.insert(name.clone(), Field::new(s_int(), true).with_default(cfg_val!(i * 10)));
      req_entries.push((name, cfg_val!(i)));
    } else {
      fields.insert(name, Field::new(s_int(), false).with_default(cfg_val!(i * 10)));
    }
  }
  let strict_s = SchemaType::Object { fields: fields.clone(), additional: ObjectAdditional::Closed, min_properties: None, max_properties: None };
  let lenient_s = SchemaType::Object { fields, additional: ObjectAdditional::Open, min_properties: None, max_properties: None };
  let (strict_c, lenient_c) = (strict_s.compile(), lenient_s.compile());

  let valid = ConfigValue::object(req_entries.clone());
  assert_eq!(strict_c.validate(&valid), Ok(()));
  let res = strict_c.resolve(&valid).unwrap();
  assert_eq!(res.as_object().unwrap().len(), 260);
  for (k, v) in [("f000", 0), ("f003", 30), ("f255", 2550), ("f256", 256), ("f257", 257), ("f259", 2590)] {
    assert_eq!(res.get(k), Some(&cfg_val!(v)));
  }

  let omit = |drop_k: &str| ConfigValue::object(req_entries.iter().filter(|(k, _)| k != drop_k).cloned().collect::<Vec<_>>());
  let miss_257 = omit("f257");
  assert_err_path_contains(strict_c.validate(&miss_257), "$", "missing required field \"f257\"");
  let res_257 = strict_c.resolve(&miss_257).unwrap();
  assert_eq!((res_257.get("f257"), res_257.get("f259")), (Some(&cfg_val!(2570)), Some(&cfg_val!(2590))));

  let mut ov_e = req_entries.clone();
  ov_e.iter_mut().find(|(k, _)| k == "f257").unwrap().1 = cfg_val!(9257);
  ov_e.push(("f259".into(), cfg_val!(9259)));
  let overridden = ConfigValue::object(ov_e);
  let res_ov = strict_c.resolve(&overridden).unwrap();
  assert_eq!((res_ov.get("f257"), res_ov.get("f259")), (Some(&cfg_val!(9257)), Some(&cfg_val!(9259))));

  let (miss_64, miss_258) = (omit("f064"), omit("f258"));
  for (val, key) in [(&miss_64, "f064"), (&miss_258, "f258")] {
    assert_err_contains(strict_c.validate(val), &format!("missing required field \"{key}\""));
    assert_err_contains(strict_c.resolve(val), &format!("missing required field \"{key}\""));
  }

  let mut bad_e = req_entries.clone();
  bad_e.iter_mut().find(|(k, _)| k == "f258").unwrap().1 = cfg_val!("not-an-int");
  let bad_258 = ConfigValue::object(bad_e);
  assert_eq!((strict_c.validate(&bad_258).unwrap_err().path.as_str(), strict_c.resolve(&bad_258).unwrap_err().path.as_str()), ("$.f258", "$.f258"));

  let mut unk_e = req_entries.clone();
  unk_e.push(("extra_260".into(), cfg_val!("kept")));
  let with_unk = ConfigValue::object(unk_e);
  assert_err_contains(strict_c.validate(&with_unk), "unknown field \"extra_260\"");
  assert_err_contains(strict_c.resolve(&with_unk), "unknown field \"extra_260\"");
  assert_eq!(lenient_c.validate(&with_unk), Ok(()));
  let lr = lenient_c.resolve(&with_unk).unwrap();
  assert_eq!((lr.get("extra_260"), lr.get("f259")), (Some(&cfg_val!("kept")), Some(&cfg_val!(2590))));

  req_entries.reverse();
  let cases = [valid, miss_257, overridden, miss_64, miss_258, bad_258, with_unk, ConfigValue::object(req_entries)];
  assert_compiled_parity(&strict_s, &cases);
  assert_compiled_parity(&lenient_s, &cases);
}

#[test]
fn object_catchall_validation_defaults_merge_json_schema_postcard_and_depth() {
  let scalar_catchall =
    SchemaType::object().required_field("id", s_str()).field_with_default("enabled", SchemaType::boolean(), cfg_val!(true)).lenient().strict().catchall(s_ir(Some(0), Some(100))).build();
  assert!(matches!(&scalar_catchall, SchemaType::Object { additional, .. } if *additional == ObjectAdditional::Schema(Box::new(s_ir(Some(0), Some(100))))));

  let merged = SchemaType::object().required_field("a", s_str()).build().merge(SchemaType::object().optional_field("b", SchemaType::boolean()).catchall(s_str()).build());
  let SchemaType::Object { fields: mf, additional: ma, .. } = &merged else { panic!("expected Object") };
  assert!(mf.contains_key("a") && mf.contains_key("b") && *ma == ObjectAdditional::Schema(Box::new(s_str())));
  assert!(matches!(merged.merge(SchemaType::object().strict().build()), SchemaType::Object { additional: ObjectAdditional::Closed, .. }));

  let (ok_s, bad_s, bad_t, miss_bad) = (
    cfg_val!({ "id" => "svc", "extra_a" => 10, "extra_b" => 100 }),
    cfg_val!({ "id" => "svc", "extra_a" => 10, "extra_bad" => 101 }),
    cfg_val!({ "id" => "svc", "extra_bad" => "nope" }),
    cfg_val!({ "extra_bad" => -5 }),
  );
  assert_compiled_parity(&scalar_catchall, &[ok_s.clone(), bad_s.clone(), bad_t, miss_bad.clone()]);
  let sc = scalar_catchall.compile();
  let rs = sc.resolve(&ok_s).unwrap();
  assert_eq!((rs.get("enabled"), rs.get("extra_a")), (Some(&cfg_val!(true)), Some(&cfg_val!(10))));
  assert_err_path_contains(sc.validate(&bad_s), "$.extra_bad", "above the maximum 100");
  assert_eq!(sc.validate(&miss_bad).unwrap_err().path, "$.extra_bad");

  let ext = SchemaType::object().required_field("url", s_str()).field_with_default("retries", s_ir(Some(0), Some(5)), cfg_val!(3)).build();
  let nested = SchemaType::object().required_field("name", s_str()).field_with_default("version", s_int(), cfg_val!(1)).catchall(ext).build();
  let nested_in = cfg_val!({ "name" => "plugin", "hook_a" => { "url" => "https://a.example" }, "hook_b" => { "url" => "https://b.example", "retries" => 1 } });
  let nested_bad = cfg_val!({ "name" => "plugin", "hook_a" => { "url" => "https://a.example", "retries" => 9 } });
  assert_compiled_parity(&nested, &[nested_in.clone(), nested_bad.clone(), cfg_val!({ "name" => "plugin" })]);
  let nr = nested.compile().resolve(&nested_in).unwrap();
  assert_eq!((nr.get("version"), nr.get("hook_a").unwrap().get("retries"), nr.get("hook_b").unwrap().get("retries")), (Some(&cfg_val!(1)), Some(&cfg_val!(3)), Some(&cfg_val!(1))));
  assert_eq!(nested.compile().validate(&nested_bad).unwrap_err().path, "$.hook_a.retries");

  for s in [SchemaType::object().required_field("a", SchemaType::boolean()).strict().build(), SchemaType::object().required_field("a", SchemaType::boolean()).lenient().build(), nested] {
    assert_postcard_rt(&s);
  }

  let (mut deep_c, mut deep_v) = (SchemaType::boolean(), cfg_val!(true));
  for _ in 0..(MAX_SCHEMA_DEPTH - 1) {
    deep_c = SchemaType::object().catchall(deep_c).build();
    deep_v = cfg_val!({ "k" => deep_v });
  }
  assert!(deep_c.validate(&deep_v).is_ok());
  assert_compiled_parity(&deep_c, std::slice::from_ref(&deep_v));
  let (too_deep_c, too_deep_v) = (SchemaType::object().catchall(deep_c).build(), cfg_val!({ "k" => deep_v }));
  assert_compiled_parity(&too_deep_c, std::slice::from_ref(&too_deep_v));
  assert_err_contains(too_deep_c.compile().validate(&too_deep_v), "depth exceeded");

  let serde_deep = (0..=MAX_SCHEMA_DEPTH).fold(SchemaType::Boolean, |s, _| SchemaType::Object {
    fields: BTreeMap::new(),
    additional: ObjectAdditional::Schema(Box::new(s)),
    min_properties: None,
    max_properties: None,
  });
  assert_eq!(postcard::to_allocvec(&serde_deep), Err(postcard::Error::SerdeSerCustom));
}

#[test]
fn uncompiled_ast_engine_handles_in_place_mutation_and_many_schemas() {
  let mut schema = SchemaType::object().required_field("port", s_ir(Some(1), Some(100))).field_with_default("mode", SchemaType::one_of(["fast", "safe"]), cfg_val!("safe")).build();
  assert!(schema.validate(&cfg_val!({ "port" => 80 })).is_ok());
  assert_eq!(schema.resolve(&cfg_val!({ "port" => 80 })).unwrap().get("mode"), Some(&cfg_val!("safe")));

  if let SchemaType::Object { fields, additional, .. } = &mut schema {
    fields.get_mut("port").unwrap().schema = s_ir(Some(1000), Some(2000));
    fields.get_mut("mode").unwrap().default = Some(cfg_val!("fast"));
    *additional = ObjectAdditional::Open;
  }
  assert_err_contains(schema.validate(&cfg_val!({ "port" => 80 })), "below the minimum");
  let r = schema.resolve(&cfg_val!({ "port" => 1500, "extra" => true })).unwrap();
  assert_eq!((r.get("mode"), r.get("extra")), (Some(&cfg_val!("fast")), Some(&cfg_val!(true))));

  let inner = SchemaType::object().field_with_default("x", s_int(), cfg_val!(1)).build();
  let mut outer = SchemaType::object().field_with_default("inner", inner, cfg_val!({})).build();
  assert_eq!(outer.resolve(&cfg_val!({})).unwrap().get("inner").unwrap().get("x"), Some(&cfg_val!(1)));
  if let SchemaType::Object { fields, .. } = &mut outer {
    fields.get_mut("inner").unwrap().default = Some(cfg_val!({ "x" => 9 }));
  }
  assert_eq!(outer.resolve(&cfg_val!({})).unwrap().get("inner").unwrap().get("x"), Some(&cfg_val!(9)));

  let schemas: Vec<SchemaType> = (0..16_i64).map(|i| s_ir(Some(i), Some(i))).collect();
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

  let num_even = SchemaType::number().multiple_of_f64(2.0);
  assert_compiled_parity(&num_even, &[cfg_val!(0), cfg_val!(2), cfg_val!(i64::MAX - 1), cfg_val!(i64::MAX), cfg_val!(i64::MIN)]);
  assert_err_contains(num_even.compile().validate(&cfg_val!(i64::MAX)), "not a multiple of 2");

  let int_step = s_ir(Some(-100), Some(100)).multiple_of_i64(10);
  check_cases(
    &int_step,
    &[cfg_val!(0), cfg_val!(10), cfg_val!(-30), cfg_val!(40.0), cfg_val!(100)],
    &[(cfg_val!(15), "not a multiple of 10"), (cfg_val!(-1), "not a multiple of 10"), (cfg_val!(10.5), "expected integer"), (cfg_val!(110), "above the maximum")],
  );
  assert_compiled_parity(&int_step, &[cfg_val!(0), cfg_val!(-30), cfg_val!(40.0), cfg_val!(15), cfg_val!(10.5), cfg_val!(110)]);

  let int_even = s_int().multiple_of_i64(2);
  assert_compiled_parity(&int_even, &[cfg_val!(i64::MIN), cfg_val!(i64::MAX - 1), cfg_val!(i64::MAX)]);
  assert_err_contains(int_even.compile().validate(&cfg_val!(i64::MAX)), "not a multiple of 2");

  let stepped_arr = SchemaType::array(s_ir(Some(0), Some(100)).multiple_of_i64(5)).build();
  assert_compiled_parity(&stepped_arr, &[cfg_val!([0, 5, 10, 100]), cfg_val!([0, 5, 7, 10])]);
  assert_err_contains(stepped_arr.compile().validate(&cfg_val!([0, 5, 7, 10])), "not a multiple of 5");

  for (bad_s, sample) in [(s_int().multiple_of_i64(0), cfg_val!(0)), (SchemaType::number().multiple_of_f64(-0.5), cfg_val!(0.0)), (SchemaType::number().multiple_of_f64(f64::NAN), cfg_val!(0.0))] {
    assert_compiled_parity(&bad_s, std::slice::from_ref(&sample));
    assert_err_contains(bad_s.compile().validate(&sample), "invalid multipleOf");
  }

  let obj_bounded = SchemaType::object().optional_field("a", s_int()).optional_field("b", s_int()).lenient().min_properties(1).max_properties(3).build();
  let obj_cases = [cfg_val!({}), cfg_val!({ "a" => 1 }), cfg_val!({ "a" => 1, "b" => 2, "c" => 3 }), cfg_val!({ "a" => 1, "b" => 2, "c" => 3, "d" => 4 })];
  assert_compiled_parity(&obj_bounded, &obj_cases);
  assert_err_contains(obj_bounded.compile().validate(&obj_cases[0]), "fewer than 1 properties");
  assert!(obj_bounded.compile().validate(&obj_cases[1]).is_ok() && obj_bounded.compile().validate(&obj_cases[2]).is_ok());
  assert_err_contains(obj_bounded.compile().validate(&obj_cases[3]), "more than 3 properties");

  let map_bounded = SchemaType::map(s_int()).min_properties(2).max_properties(3);
  let map_cases = [cfg_val!({ "a" => 1 }), cfg_val!({ "a" => 1, "b" => 2 }), cfg_val!({ "a" => 1, "b" => 2, "c" => 3 }), cfg_val!({ "a" => 1, "b" => 2, "c" => 3, "d" => 4 })];
  assert_compiled_parity(&map_bounded, &map_cases);
  assert_err_contains(map_bounded.compile().validate(&map_cases[0]), "fewer than 2 properties");
  assert!(map_bounded.compile().validate(&map_cases[1]).is_ok() && map_bounded.compile().validate(&map_cases[2]).is_ok());
  assert_err_contains(map_bounded.compile().validate(&map_cases[3]), "more than 3 properties");

  for s in [&num_tenth, &int_step, &obj_bounded, &map_bounded] {
    assert_postcard_rt(s);
  }
}

#[test]
fn inline_to_heap_spill_thresholds_8_vs_9_and_64_vs_65() {
  for count in [8usize, 9] {
    let union = SchemaType::union(tagged_variants(count, "kind", |i| format!("k{i}"), |b, _| b.required_field("v", s_int())));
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

  for count in [64usize, 65] {
    let (mut b, mut entries) = (SchemaType::object(), Vec::with_capacity(count));
    for i in 0..count {
      let name = format!("f{i:02}");
      if i == count - 1 {
        b = b.field_with_default(&name, s_int(), cfg_val!(i as i64));
      } else {
        b = b.required_field(&name, s_int());
        entries.push((name, cfg_val!(i as i64)));
      }
    }
    let schema = b.build();
    let (valid, miss) = (ConfigValue::object(entries.clone()), ConfigValue::object(entries[..entries.len() - 1].to_vec()));
    entries.push(("extra".into(), cfg_val!(1)));
    let unk = ConfigValue::object(entries);
    assert_compiled_parity(&schema, &[valid.clone(), miss.clone(), unk.clone()]);
    assert_eq!(schema.compile().resolve(&valid).unwrap().get(&format!("f{:02}", count - 1)), Some(&cfg_val!((count - 1) as i64)));
    assert_err_contains(schema.compile().validate(&miss), &format!("missing required field \"f{:02}\"", count - 2));
    assert_err_contains(schema.compile().validate(&unk), "unknown field \"extra\"");
  }
}

#[test]
fn ast_nested_array_compilation_depth_parity_and_bounds() {
  let tv = tagged_variants(16, "kind", |i| format!("k{i:02}"), |b, _| b.required_field("v", s_ir(Some(0), Some(100))));
  let item_obj = SchemaType::object().required_field("id", s_ir(Some(0), Some(100))).build();
  let nested_schema = SchemaType::object()
    .required_field("objs", SchemaType::array(item_obj.clone()).build())
    .required_field("unions", SchemaType::array(SchemaType::Union { variants: tv.clone() }).build())
    .required_field("oneofs", SchemaType::array(SchemaType::OneOf { variants: tv }).build())
    .required_field(
      "allofs",
      SchemaType::array(SchemaType::all_of([SchemaType::object().required_field("a", s_int()).lenient().build(), SchemaType::object().required_field("b", SchemaType::boolean()).lenient().build()]))
        .build(),
    )
    .required_field("nested_arrs", SchemaType::array(SchemaType::array(s_ir(Some(0), Some(50))).build()).build())
    .required_field("tuples", SchemaType::array(SchemaType::tuple([s_str(), s_int()]).closed().build()).build())
    .required_field("maps", SchemaType::array(SchemaType::map(s_ir(Some(0), Some(50)))).build())
    .required_field("opt_objs", SchemaType::array(item_obj.optional()).build())
    .required_field("enums", SchemaType::array(SchemaType::one_of((0..24).map(|i| format!("e{i:02}")))).build())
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
  let (mut bad_union, mut bad_enum) = (ok_root.clone(), ok_root.clone());
  if let ConfigValue::Object(ref mut obj) = bad_union {
    let mut items: Vec<_> = (0..20).map(|i| cfg_val!({ "kind" => format!("k{:02}", i % 16), "v" => i })).collect();
    items[17] = cfg_val!({ "kind" => "k01", "v" => 999 });
    obj.insert("unions", ConfigValue::Array(items));
  }
  if let ConfigValue::Object(ref mut obj) = bad_enum {
    let mut items: Vec<_> = (0..20).map(|i| cfg_val!(format!("e{:02}", i % 24))).collect();
    items[18] = cfg_val!("not_in_enum");
    obj.insert("enums", ConfigValue::Array(items));
  }
  assert_compiled_parity(&nested_schema, &[ok_root, bad_union, bad_enum]);

  let item_def = SchemaType::object().field_with_default("x", s_int(), cfg_val!(7)).build();
  let (s_ok, v_ok) = wrap_arr(SchemaType::array(item_def).build(), ConfigValue::Array(vec![cfg_val!({}); 20]), MAX_SCHEMA_DEPTH - 3);
  assert_compiled_parity(&s_ok, std::slice::from_ref(&v_ok));
  assert!(s_ok.validate(&v_ok).is_ok() && s_ok.resolve(&v_ok).unwrap() == s_ok.compile().resolve(&v_ok).unwrap());
  let (s_deep, v_deep) = (SchemaType::array(s_ok).build(), cfg_val!([v_ok]));
  assert_compiled_parity(&s_deep, std::slice::from_ref(&v_deep));
  assert_err_contains(s_deep.resolve(&v_deep), "depth exceeded");
}

#[test]
fn ast_default_free_vs_default_bearing_resolve_parity() {
  let union32 = SchemaType::Union { variants: tagged_variants(32, "kind", |i| format!("u{i:02}"), |b, _| b.required_field("val", s_ir(Some(0), Some(1000)))) };
  let arr_ok: Vec<_> = (0..32).map(|i| cfg_val!({ "kind" => format!("u{i:02}"), "val" => i })).collect();
  let mut arr_bad = arr_ok.clone();
  arr_bad[25] = cfg_val!({ "kind" => "u25", "val" => -1 });
  assert_compiled_parity(&SchemaType::array(union32).build(), &[ConfigValue::Array(arr_ok), ConfigValue::Array(arr_bad)]);

  let item_def = SchemaType::object().required_field("id", s_int()).field_with_default("active", SchemaType::boolean(), cfg_val!(true)).build();
  let nested_def = SchemaType::object().required_field("rows", SchemaType::array(item_def).min_items(1).max_items(24).unique_items(true).build()).build();
  let rows_ok = cfg_val!({ "rows" => ConfigValue::Array((0..20).map(|i| cfg_val!({ "id" => i })).collect()) });
  let mut rows_dup: Vec<_> = (0..20).map(|i| cfg_val!({ "id" => i })).collect();
  rows_dup[19] = cfg_val!({ "id" => 0, "active" => true });
  let rows_too_many = cfg_val!({ "rows" => ConfigValue::Array((0..25).map(|i| cfg_val!({ "id" => i })).collect()) });
  assert_compiled_parity(&nested_def, &[rows_ok.clone(), cfg_val!({ "rows" => ConfigValue::Array(rows_dup) }), rows_too_many]);
  assert_eq!(nested_def.resolve(&rows_ok).unwrap().as_object().unwrap()[0].1.as_array().unwrap()[0].get("active"), Some(&cfg_val!(true)));
}

#[test]
fn ast_kind_mask_filtering_and_tagged_union_oneof_ambiguity() {
  let mixed = vec![SchemaType::boolean(), s_ir(Some(0), Some(100)), s_str(), SchemaType::array(s_int()).build(), SchemaType::object().required_field("a", s_int()).build()];
  let mixed_cases = [cfg_val!(true), cfg_val!(42), cfg_val!(-5), cfg_val!("hi"), cfg_val!([1, 2]), cfg_val!({ "a" => 1 }), cfg_val!(null)];
  assert_compiled_parity(&SchemaType::Union { variants: mixed.clone() }, &mixed_cases);
  assert_compiled_parity(&SchemaType::OneOf { variants: mixed }, &mixed_cases);

  let tv64 = tagged_variants(64, "kind", |i| format!("v{i:02}"), |b, _| b.required_field("val", s_ir(Some(0), Some(1000))));
  let cases64 = [
    cfg_val!({ "kind" => "v00", "val" => 1 }),
    cfg_val!({ "kind" => "v32", "val" => 500 }),
    cfg_val!({ "kind" => "v63", "val" => 999 }),
    cfg_val!({ "kind" => "v99", "val" => 1 }),
    cfg_val!({ "val" => 1 }),
    cfg_val!({ "kind" => 123, "val" => 1 }),
    cfg_val!({ "kind" => "v57", "val" => -1 }),
    cfg_val!("not-an-object"),
  ];
  assert_compiled_parity(&SchemaType::Union { variants: tv64.clone() }, &cases64);
  assert_compiled_parity(&SchemaType::OneOf { variants: tv64 }, &cases64);

  let dup_vars = vec![
    SchemaType::object().required_field("kind", SchemaType::one_of(["dup"])).field_with_default("src", s_str(), cfg_val!("first")).build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["dup"])).field_with_default("src", s_str(), cfg_val!("second")).build(),
  ];
  let (dup_val, dup_u, dup_o) = (cfg_val!({ "kind" => "dup" }), SchemaType::Union { variants: dup_vars.clone() }, SchemaType::OneOf { variants: dup_vars });
  assert_compiled_parity(&dup_u, std::slice::from_ref(&dup_val));
  assert_compiled_parity(&dup_o, std::slice::from_ref(&dup_val));
  assert_eq!(dup_u.resolve(&dup_val).unwrap().get("src"), Some(&cfg_val!("first")));
  assert_err_contains(dup_o.validate(&dup_val), "matched more than one oneOf variant");

  let inner_u = SchemaType::Union { variants: tagged_variants(12, "sub", |i| format!("s{i}"), |b, _| b.required_field("n", s_int())) };
  let outer_u = SchemaType::Union { variants: tagged_variants(12, "top", |i| format!("t{i}"), |b, _| b.required_field("body", inner_u.clone())) };
  assert_compiled_parity(&outer_u, &[cfg_val!({ "top" => "t9", "body" => { "sub" => "s11", "n" => 7 } }), cfg_val!({ "top" => "t9", "body" => { "sub" => "missing", "n" => 7 } })]);

  for round in 0..24 {
    let key = if round % 2 == 0 { "kind" } else { "type" };
    let u = SchemaType::Union { variants: tagged_variants(16, key, |i| format!("r{round}_v{i}"), |b, _| b.required_field("n", s_int())) };
    assert!(u.validate(&cfg_val!({ key => format!("r{round}_v15"), "n" => round as i64 })).is_ok());
    assert!(u.validate(&cfg_val!({ key => format!("r{}_v15", round + 1), "n" => 0 })).is_err());
  }
}

#[test]
fn ast_large_one_of_enum_parity_mutation_and_aba() {
  let enum256 = SchemaType::String { min_len: Some(10), max_len: Some(10), one_of: Some((0..256).map(|i| format!("option_{i:03}")).collect()), format: None };
  assert_compiled_parity(&enum256, &[cfg_val!("option_000"), cfg_val!("option_128"), cfg_val!("option_255"), cfg_val!("option_999"), cfg_val!("short"), cfg_val!(42)]);

  let mut mutable = SchemaType::one_of((0..64).map(|i| format!("m_{i:02}")));
  assert!(mutable.validate(&cfg_val!("m_42")).is_ok() && mutable.validate(&cfg_val!("mutated_42")).is_err());
  if let SchemaType::String { one_of: Some(ref mut vals), .. } = mutable {
    vals[42] = "mutated_42".into();
  }
  assert!(mutable.validate(&cfg_val!("m_42")).is_err() && mutable.validate(&cfg_val!("mutated_42")).is_ok());

  for round in 0..32 {
    let s = SchemaType::one_of((0..32).map(|i| format!("aba_{round}_{i:02}")));
    assert!(s.validate(&cfg_val!(format!("aba_{round}_31"))).is_ok() && s.validate(&cfg_val!(format!("aba_{}_31", round + 1))).is_err());
  }
}

#[test]
fn ast_fast_paths_nested_arrays_unions_enums_defaults_and_mutation_soundness() {
  let item_def = SchemaType::object().required_field("id", s_ir(Some(0), Some(1000))).field_with_default("flag", SchemaType::boolean(), cfg_val!(true)).build();
  let nested_with_def = SchemaType::object()
    .field_with_default("ver", s_int(), cfg_val!(1))
    .required_field("items", SchemaType::array(item_def).build())
    .required_field("plain", SchemaType::array(s_ir(Some(0), Some(100))).build())
    .required_field("tags", SchemaType::map(s_str()))
    .build();
  let def_items: Vec<_> = (0..20).map(|i| cfg_val!({ "id" => i })).collect();
  let plain_ints: Vec<_> = (0..20).map(ConfigValue::Int).collect();
  let mut bad_plain = plain_ints.clone();
  bad_plain[15] = cfg_val!(999);
  assert_compiled_parity(
    &nested_with_def,
    &[
      cfg_val!({ "items" => ConfigValue::Array(def_items.clone()), "plain" => ConfigValue::Array(plain_ints), "tags" => { "a" => "x" } }),
      cfg_val!({ "items" => ConfigValue::Array(def_items), "plain" => ConfigValue::Array(bad_plain), "tags" => { "a" => "x" } }),
    ],
  );

  let mut mut_u = SchemaType::Union { variants: tagged_variants(12, "tag", |i| format!("t{i:02}"), |b, _| b.required_field("x", s_int())) };
  assert!(mut_u.validate(&cfg_val!({ "tag" => "t07", "x" => 1 })).is_ok());
  if let SchemaType::Union { variants } = &mut mut_u {
    variants[7] = SchemaType::object().required_field("tag", SchemaType::one_of(["t_new"])).required_field("x", s_int()).build();
  }
  assert!(mut_u.validate(&cfg_val!({ "tag" => "t07", "x" => 1 })).is_err() && mut_u.validate(&cfg_val!({ "tag" => "t_new", "x" => 1 })).is_ok());

  let mut mut_o = SchemaType::OneOf { variants: tagged_variants(12, "tag", |i| format!("t{i:02}"), |b, _| b.required_field("x", s_int())) };
  assert!(mut_o.validate(&cfg_val!({ "tag" => "t05", "x" => 1 })).is_ok());
  if let SchemaType::OneOf { variants } = &mut mut_o {
    variants[6] = SchemaType::object().required_field("tag", SchemaType::one_of(["t05"])).required_field("x", s_int()).build();
  }
  assert_err_contains(mut_o.validate(&cfg_val!({ "tag" => "t05", "x" => 1 })), "more than one oneOf variant");
}

#[test]
fn resolve_enforces_max_and_min_properties_after_default_injection() {
  // Open object where raw input fits within maxProperties=2, but injected defaults push count to 3.
  let open_max = SchemaType::object().field_with_default("a", s_int(), cfg_val!(1)).field_with_default("b", s_int(), cfg_val!(2)).lenient().max_properties(2).build();
  let compiled_max = open_max.compile();
  let cases_max = [
    cfg_val!({}),
    cfg_val!({ "a" => 10 }),
    cfg_val!({ "extra" => 99 }),
    cfg_val!({ "extra1" => 1, "extra2" => 2 }),
    cfg_val!({ "a" => 10, "extra" => 99 }),
    cfg_val!({ "a" => 1, "b" => 2, "extra" => 3 }),
  ];
  assert_compiled_parity(&open_max, &cases_max);

  // {} -> injects a,b -> 2 props (ok)
  let r_empty = open_max.resolve(&cases_max[0]).unwrap();
  assert!(open_max.validate(&r_empty).is_ok() && compiled_max.validate(&r_empty).is_ok());
  assert_eq!(r_empty.as_object_ref().unwrap().len(), 2);

  // {"extra": 99} -> injects a,b -> 3 props > maxProperties(2) (must fail!)
  assert_err_contains(open_max.resolve(&cases_max[2]), "more than 2 properties");
  assert_err_contains(compiled_max.resolve(&cases_max[2]), "more than 2 properties");

  // {"a": 10, "extra": 99} -> injects b -> 3 props > maxProperties(2) (must fail!)
  assert_err_contains(open_max.resolve(&cases_max[4]), "more than 2 properties");
  assert_err_contains(compiled_max.resolve(&cases_max[4]), "more than 2 properties");

  // Closed/catchall object with minProperties=2 where defaults bring count from 0/1 up to 2.
  let min_max_def = SchemaType::object().field_with_default("a", s_int(), cfg_val!(1)).optional_field("b", s_int()).catchall(s_int()).min_properties(2).max_properties(3).build();
  let compiled_mm = min_max_def.compile();
  let cases_mm =
    [cfg_val!({}), cfg_val!({ "b" => 2 }), cfg_val!({ "a" => 1 }), cfg_val!({ "x" => 10, "y" => 20 }), cfg_val!({ "x" => 10, "y" => 20, "z" => 30 }), cfg_val!({ "a" => 1, "x" => 10, "y" => 20 })];
  assert_compiled_parity(&min_max_def, &cases_mm);
  // {} -> injects a -> 1 prop < minProperties(2)
  assert_err_contains(min_max_def.resolve(&cases_mm[0]), "fewer than 2 properties");
  assert_err_contains(compiled_mm.resolve(&cases_mm[0]), "fewer than 2 properties");
  // {"b": 2} -> injects a -> 2 props (satisfies minProperties=2 and validate(resolve(x)))
  let r_b = min_max_def.resolve(&cases_mm[1]).unwrap();
  assert!(min_max_def.validate(&r_b).is_ok() && compiled_mm.validate(&r_b).is_ok());
  assert_eq!((r_b.get("a"), r_b.get("b")), (Some(&cfg_val!(1)), Some(&cfg_val!(2))));
  // {"x": 10, "y": 20, "z": 30} -> injects a -> 4 props > maxProperties(3)
  assert_err_contains(min_max_def.resolve(&cases_mm[4]), "more than 3 properties");
  assert_err_contains(compiled_mm.resolve(&cases_mm[4]), "more than 3 properties");

  // Invariant: for every case where resolve succeeds, validate(resolved) MUST succeed.
  for s in [&open_max, &min_max_def] {
    let cs = s.compile();
    for v in cases_max.iter().chain(&cases_mm) {
      if let Ok(resolved) = s.resolve(v) {
        assert!(s.validate(&resolved).is_ok(), "AST validate(resolve({v:?})) failed");
        assert!(cs.validate(&resolved).is_ok(), "compiled validate(resolve({v:?})) failed");
      }
    }
  }

  // Union fallback when first variant's defaults push it over maxProperties.
  let union_s = SchemaType::union([open_max, SchemaType::object().field_with_default("fallback", SchemaType::boolean(), cfg_val!(true)).lenient().max_properties(4).build()]);
  let u_cases = [cfg_val!({ "extra" => 99 }), cfg_val!({})];
  assert_compiled_parity(&union_s, &u_cases);
  let ur = union_s.resolve(&u_cases[0]).unwrap();
  assert_eq!((ur.get("extra"), ur.get("fallback")), (Some(&cfg_val!(99)), Some(&cfg_val!(true))));
  assert!(union_s.validate(&ur).is_ok());
}

#[test]
fn non_string_const_and_enum_validation_resolution_parity_and_roundtrips() {
  let c_int = SchemaType::literal(42_i64);
  let c_float = SchemaType::literal(3.5_f64);
  let c_bool = SchemaType::literal(true);
  let c_null = SchemaType::literal(ConfigValue::Null);
  let c_arr = SchemaType::literal(cfg_val!([1, "two", false]));
  let c_obj = SchemaType::literal(cfg_val!({ "a" => 1, "b" => true }));
  let c_str = SchemaType::literal("hello");

  assert_eq!(c_int.name(), "const");
  assert_compiled_parity(&c_int, &[cfg_val!(42), cfg_val!(42.0), cfg_val!(41), cfg_val!("42"), cfg_val!(null), cfg_val!([42]), cfg_val!({ "a" => 42 })]);
  assert!(c_int.validate(&cfg_val!(42)).is_ok() && c_int.validate(&cfg_val!(42.0)).is_ok());
  assert_err_contains(c_int.validate(&cfg_val!(41)), "value must equal");

  assert_compiled_parity(&c_float, &[cfg_val!(3.5), cfg_val!(3.25), cfg_val!(3), cfg_val!("3.5")]);
  assert!(c_float.validate(&cfg_val!(3.5)).is_ok());

  assert_compiled_parity(&c_bool, &[cfg_val!(true), cfg_val!(false), cfg_val!(1), cfg_val!("true")]);
  assert!(c_bool.validate(&cfg_val!(true)).is_ok() && c_bool.validate(&cfg_val!(false)).is_err());

  assert_compiled_parity(&c_null, &[cfg_val!(null), cfg_val!(false), cfg_val!(0), cfg_val!("")]);
  assert!(c_null.validate(&cfg_val!(null)).is_ok() && c_null.validate(&cfg_val!(false)).is_err());

  assert_compiled_parity(&c_arr, &[cfg_val!([1, "two", false]), cfg_val!([1.0, "two", false]), cfg_val!([1, "two"]), cfg_val!(1)]);
  assert!(c_arr.validate(&cfg_val!([1.0, "two", false])).is_ok());
  assert_err_contains(c_arr.validate(&cfg_val!([1, "two"])), "value must equal");

  // Object const uses deep_equal (key-order independent, 1 == 1.0).
  assert_compiled_parity(&c_obj, &[cfg_val!({ "b" => true, "a" => 1.0 }), cfg_val!({ "a" => 1, "b" => false }), cfg_val!({})]);
  assert!(c_obj.validate(&cfg_val!({ "b" => true, "a" => 1.0 })).is_ok());
  assert_err_contains(c_obj.validate(&cfg_val!({ "a" => 1, "b" => false })), "value must equal");

  assert_compiled_parity(&c_str, &[cfg_val!("hello"), cfg_val!("world"), cfg_val!(1)]);

  // Mixed enum, numeric enum, boolean enum, empty enum, and large enum (>= 8 items -> SlotTable O(1) lookup).
  let e_mixed = SchemaType::enum_values([cfg_val!(0), cfg_val!(1.5), cfg_val!(true), cfg_val!(null), cfg_val!("auto"), cfg_val!([1, 2]), cfg_val!({ "k" => "v" })]);
  assert_eq!(e_mixed.name(), "enum");
  assert_compiled_parity(
    &e_mixed,
    &[
      cfg_val!(0),
      cfg_val!(-0.0),
      cfg_val!(1.5),
      cfg_val!(true),
      cfg_val!(false),
      cfg_val!(null),
      cfg_val!("auto"),
      cfg_val!("manual"),
      cfg_val!([1.0, 2]),
      cfg_val!({ "k" => "v" }),
      cfg_val!({ "k" => "x" }),
    ],
  );
  assert!(e_mixed.validate(&cfg_val!(-0.0)).is_ok() && e_mixed.validate(&cfg_val!([1.0, 2])).is_ok() && e_mixed.validate(&cfg_val!(null)).is_ok());
  assert_err_contains(e_mixed.validate(&cfg_val!(false)), "value must be one of");

  let e_empty = SchemaType::Enum(Vec::new());
  assert_compiled_parity(&e_empty, &[cfg_val!(null), cfg_val!(0), cfg_val!("a"), cfg_val!([])]);
  assert_err_contains(e_empty.validate(&cfg_val!(null)), "value must be one of []");

  let mut large_enum = SchemaType::enum_values((0..48_i64).map(ConfigValue::Int).chain([cfg_val!(true), cfg_val!(null), cfg_val!({ "x" => 1 })]));
  assert_compiled_parity(&large_enum, &[cfg_val!(0), cfg_val!(47), cfg_val!(47.0), cfg_val!(48), cfg_val!(true), cfg_val!(false), cfg_val!(null), cfg_val!({ "x" => 1.0 })]);
  assert!(large_enum.validate(&cfg_val!(47.0)).is_ok() && large_enum.validate(&cfg_val!(48)).is_err());
  // Verify AST_ENUM_CACHE mutation soundness.
  if let SchemaType::Enum(ref mut vals) = large_enum {
    vals[10] = cfg_val!(999);
  }
  assert!(large_enum.validate(&cfg_val!(10)).is_err() && large_enum.validate(&cfg_val!(999)).is_ok());

  // Object with Const/Enum fields and defaults + tagged union using SchemaType::literal.
  let obj_with_lits = SchemaType::object()
    .required_field("version", SchemaType::literal(2_i64))
    .field_with_default("level", SchemaType::enum_values([cfg_val!(0), cfg_val!(1), cfg_val!(2)]), cfg_val!(1))
    .field_with_default("enabled", SchemaType::literal(true), cfg_val!(true))
    .build();
  assert_compiled_parity(&obj_with_lits, &[cfg_val!({ "version" => 2 }), cfg_val!({ "version" => 2.0, "level" => 2 }), cfg_val!({ "version" => 3 })]);
  let resolved = obj_with_lits.resolve(&cfg_val!({ "version" => 2 })).unwrap();
  assert_eq!((resolved.get("version"), resolved.get("level"), resolved.get("enabled")), (Some(&cfg_val!(2)), Some(&cfg_val!(1)), Some(&cfg_val!(true))));

  let tagged_const_union = SchemaType::union([
    SchemaType::object().required_field("kind", SchemaType::literal("a")).required_field("x", s_int()).build(),
    SchemaType::object().required_field("kind", SchemaType::literal("b")).required_field("y", SchemaType::boolean()).build(),
  ]);
  assert_compiled_parity(&tagged_const_union, &[cfg_val!({ "kind" => "a", "x" => 1 }), cfg_val!({ "kind" => "b", "y" => true }), cfg_val!({ "kind" => "c" })]);

  // Postcard round-trips for all Const/Enum schemas.
  for s in [&c_int, &c_float, &c_bool, &c_null, &c_arr, &c_obj, &c_str, &e_mixed, &e_empty, &large_enum, &obj_with_lits] {
    assert_postcard_rt(s);
  }

  // JSON Schema Draft 2020-12 export & import round-trips.
}
