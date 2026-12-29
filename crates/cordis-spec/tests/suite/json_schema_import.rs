use cordis_spec::schema::{MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, ObjectAdditional, SchemaError, SchemaKind, SchemaType, StringFormat, TupleRest};
use cordis_spec::value::ConfigValue;

fn assert_err_contains<T: std::fmt::Debug>(res: Result<T, SchemaError>, needle: &str) {
  let err = res.expect_err("expected error");
  assert!(err.message.contains(needle), "expected {needle:?}, got {err}");
}

fn assert_round_trip(schema: &SchemaType, ok: &[ConfigValue], bad: &[ConfigValue]) {
  let doc = schema.to_json_schema(Some("RoundTrip"), Some("Generated schema"));
  let imported = SchemaType::from_json_schema(&doc).unwrap_or_else(|e| panic!("from_json_schema failed: {e}\ndoc: {doc:?}"));
  for v in ok {
    assert!(schema.validate(v).is_ok(), "original schema rejected valid value {v:?}");
    assert!(imported.validate(v).is_ok(), "imported schema rejected valid value {v:?}: {:?}", imported.validate(v));
  }
  for v in bad {
    assert!(schema.validate(v).is_err(), "original schema accepted invalid value {v:?}");
    assert!(imported.validate(v).is_err(), "imported schema accepted invalid value {v:?}\nimported: {imported:?}\ndoc: {doc:?}");
  }
}

#[test]
fn silent_object_validation_propagates_fatal_unresolved_ref_with_unknown_keys() {
  // Case A: entries.len() > fields.len() (1 known field with unresolved $ref + 1 disallowed unknown key)
  let single_ref_obj = SchemaType::object().required_field("bad", SchemaType::ref_def("Missing")).strict().build();
  let extra_after = cfg_val!({ "bad" => 1, "unknown" => 2 });
  let extra_before = cfg_val!({ "unknown" => 2, "bad" => 1 });

  // Case B: entries.len() <= fields.len() (2 known fields, unknown key appears before fatal known field)
  let two_field_obj = SchemaType::object().optional_field("ok", SchemaType::integer()).optional_field("bad", SchemaType::ref_def("Missing")).strict().build();
  let unknown_first = cfg_val!({ "unknown" => 99, "bad" => 1 });

  for (obj, val) in [(&single_ref_obj, &extra_after), (&single_ref_obj, &extra_before), (&two_field_obj, &unknown_first)] {
    // Non-silent baseline must report unresolved ref
    assert_err_contains(obj.validate(val), "unresolved schema reference \"Missing\"");

    // Silent composite operators must propagate the exact same fatal error rather than swallowing it
    assert_err_contains(SchemaType::not(obj.clone()).validate(val), "unresolved schema reference \"Missing\"");
    assert_err_contains(SchemaType::union([obj.clone(), SchemaType::integer()]).validate(val), "unresolved schema reference \"Missing\"");
    assert_err_contains(SchemaType::from(SchemaKind::OneOf { variants: vec![obj.clone(), SchemaType::integer()] }).validate(val), "unresolved schema reference \"Missing\"");
    assert_err_contains(SchemaType::conditional(obj.clone(), Some(SchemaType::boolean()), Some(SchemaType::boolean())).validate(val), "unresolved schema reference \"Missing\"");
    assert_err_contains(SchemaType::array(SchemaType::all_of([])).contains(obj.clone()).build().validate(&cfg_val!([val.clone()])), "unresolved schema reference \"Missing\"");
    assert_err_contains(SchemaType::tuple([]).open().contains(obj.clone()).build().validate(&cfg_val!([val.clone()])), "unresolved schema reference \"Missing\"");
  }
}

#[test]
fn silent_object_validation_propagates_depth_and_step_budget_with_unknown_keys() {
  // 1. MaxDepth fatal error on a known field alongside disallowed unknown keys
  let depth_burner =
    SchemaType::defs([("Loop", SchemaType::ref_def("Loop"))], SchemaType::object().optional_field("ok", SchemaType::integer()).optional_field("burn", SchemaType::ref_def("Loop")).strict().build());
  let val = cfg_val!({ "extra_key" => 1, "burn" => 2, "extra_key_2" => 3 });

  for (schema, expected) in [
    // Cyclic ref -> MaxDepth
    (depth_burner, "nesting depth exceeded"),
    // Shallow 2^15 branching union -> StepBudget (hits 16,384 steps at depth ~15 << 128)
    (
      {
        let mut defs: Vec<(String, SchemaType)> = vec![("B0".into(), SchemaType::integer_range(Some(999), Some(1000)))];
        for i in 1..=15 {
          let prev = format!("B{}", i - 1);
          defs.push((format!("B{i}"), SchemaType::union([SchemaType::ref_def(&prev), SchemaType::ref_def(&prev)])));
        }
        SchemaType::defs(defs, SchemaType::object().optional_field("ok", SchemaType::integer()).optional_field("burn", SchemaType::ref_def("B15")).strict().build())
      },
      "step budget exceeded",
    ),
  ] {
    assert_err_contains(schema.validate(&val), expected);
    assert_err_contains(SchemaType::not(schema.clone()).validate(&val), expected);
    assert_err_contains(SchemaType::union([schema.clone(), SchemaType::boolean()]).validate(&val), expected);
    assert_err_contains(SchemaType::from(SchemaKind::OneOf { variants: vec![schema.clone(), SchemaType::boolean()] }).validate(&val), expected);
    assert_err_contains(SchemaType::conditional(schema.clone(), Some(SchemaType::integer()), Some(SchemaType::integer())).validate(&val), expected);
    assert_err_contains(SchemaType::array(SchemaType::all_of([])).contains(schema).build().validate(&cfg_val!([val.clone()])), expected);
  }
}

#[test]
fn from_json_schema_round_trip_primitives_bounds_and_strings() {
  assert_round_trip(&SchemaType::boolean(), &[cfg_val!(true), cfg_val!(false)], &[cfg_val!(1), cfg_val!("true"), cfg_val!(null)]);

  assert_round_trip(
    &SchemaType::integer_range(Some(-10), Some(100)).multiple_of_i64(5),
    &[cfg_val!(-10), cfg_val!(0), cfg_val!(100)],
    &[cfg_val!(-15), cfg_val!(3), cfg_val!(105), cfg_val!(5.5), cfg_val!("5")],
  );

  assert_round_trip(&SchemaType::integer_exclusive_range(Some(0), Some(10)), &[cfg_val!(1), cfg_val!(9)], &[cfg_val!(0), cfg_val!(10), cfg_val!(5.5)]);

  assert_round_trip(
    &SchemaType::number_range(Some(0.5), Some(10.5)).multiple_of_f64(0.5),
    &[cfg_val!(0.5), cfg_val!(2), cfg_val!(10.5)],
    &[cfg_val!(0.0), cfg_val!(1.25), cfg_val!(11.0), cfg_val!("2")],
  );

  assert_round_trip(&SchemaType::number_exclusive_range(Some(0.0), Some(1.0)), &[cfg_val!(0.25), cfg_val!(0.99)], &[cfg_val!(0.0), cfg_val!(1.0)]);

  assert_round_trip(
    &SchemaType::from(SchemaKind::String { min_len: Some(2), max_len: Some(6), one_of: None, format: None }),
    &[cfg_val!("ab"), cfg_val!("héllo")],
    &[cfg_val!("a"), cfg_val!("abcdefg"), cfg_val!(123)],
  );

  assert_round_trip(&SchemaType::one_of(["fast", "balanced", "strict"]), &[cfg_val!("fast"), cfg_val!("strict")], &[cfg_val!("slow"), cfg_val!(1)]);

  for (fmt, good, bad) in [
    (StringFormat::Email, "user@example.com", "not-an-email"),
    (StringFormat::Uri, "https://example.com/a", "no scheme"),
    (StringFormat::Uuid, "550e8400-e29b-41d4-a716-446655440000", "not-a-uuid"),
    (StringFormat::DateTime, "2026-01-02T03:04:05Z", "2026-01-02"),
    (StringFormat::Date, "2026-01-02", "not-a-date"),
    (StringFormat::Ipv4, "192.168.1.1", "999.1.1.1"),
    (StringFormat::Ipv6, "2001:db8::1", "not-ipv6"),
    (StringFormat::Hostname, "example.com", "-bad.host"),
  ] {
    assert_round_trip(&SchemaType::string_format(fmt), &[cfg_val!(good)], &[cfg_val!(bad)]);
  }
}

#[test]
fn from_json_schema_round_trip_arrays_tuples_objects_maps_and_defaults() {
  assert_round_trip(
    &SchemaType::array(SchemaType::integer_range(Some(0), None))
      .min_items(1)
      .max_items(4)
      .unique_items(true)
      .contains(SchemaType::integer_range(Some(10), None))
      .min_contains(1)
      .max_contains(2)
      .build(),
    &[cfg_val!([1, 10]), cfg_val!([10, 20, 3])],
    &[cfg_val!([]), cfg_val!([1, 1, 10]), cfg_val!([1, 2, 3]), cfg_val!([10, 20, 30]), cfg_val!([1, 2, 3, 4, 10])],
  );

  assert_round_trip(&SchemaType::tuple([SchemaType::string(), SchemaType::integer()]).closed().build(), &[cfg_val!(["a", 1]), cfg_val!(["a"])], &[cfg_val!(["a", 1, true]), cfg_val!([1, 2])]);

  assert_round_trip(&SchemaType::tuple([SchemaType::string()]).rest(SchemaType::boolean()).min_items(1).build(), &[cfg_val!(["a"]), cfg_val!(["a", true, false])], &[cfg_val!([]), cfg_val!(["a", 1])]);

  assert_round_trip(
    &SchemaType::map(SchemaType::integer_range(Some(1), Some(100))).min_properties(1).max_properties(3),
    &[cfg_val!({ "a" => 1 }), cfg_val!({ "a" => 1, "b" => 50 })],
    &[cfg_val!({}), cfg_val!({ "a" => 0 }), cfg_val!({ "a" => 1, "b" => 2, "c" => 3, "d" => 4 })],
  );

  let obj = SchemaType::object()
    .required_field("host", SchemaType::string())
    .with_description("Server host")
    .field_with_default("port", SchemaType::integer_range(Some(1), Some(65535)), cfg_val!(8080))
    .with_description("Server port")
    .optional_field("tls", SchemaType::boolean())
    .optional_field("cert", SchemaType::string())
    .dependent_required("tls", ["cert"])
    .strict()
    .min_properties(1)
    .max_properties(4)
    .property_names(SchemaType::from(SchemaKind::String { min_len: Some(2), max_len: Some(16), one_of: None, format: None }))
    .build();

  let doc = obj.to_json_schema(Some("Server"), Some("Server config"));
  let imported = SchemaType::from_json_schema(&doc).expect("import object");

  // Validate round-trip behavior
  assert!(imported.validate(&cfg_val!({ "host" => "localhost" })).is_ok());
  assert!(imported.validate(&cfg_val!({ "host" => "localhost", "tls" => true, "cert" => "/etc/cert.pem" })).is_ok());
  assert!(imported.validate(&cfg_val!({ "host" => "localhost", "tls" => true })).is_err());
  assert!(imported.validate(&cfg_val!({ "host" => "localhost", "extra" => 1 })).is_err());

  // Resolve defaults and verify description preservation
  let resolved = imported.resolve(&cfg_val!({ "host" => "localhost" })).expect("resolve imported");
  assert_eq!(resolved.get("port"), Some(&cfg_val!(8080)));
  if let SchemaKind::PropertyNames { inner, .. } = imported.kind()
    && let SchemaKind::Object { fields, .. } = inner.kind()
  {
    assert_eq!(fields["host"].description.as_deref(), Some("Server host"));
    assert_eq!(fields["port"].description.as_deref(), Some("Server port"));
  } else {
    panic!("expected PropertyNames(Object), got {:?}", imported.kind());
  }
}

#[test]
fn from_json_schema_round_trip_composition_refs_defs_and_unevaluated() {
  assert_round_trip(&SchemaType::union([SchemaType::string(), SchemaType::integer()]), &[cfg_val!("hi"), cfg_val!(42)], &[cfg_val!(true), cfg_val!(null)]);

  assert_round_trip(&SchemaType::string().optional(), &[cfg_val!("ok"), cfg_val!(null)], &[cfg_val!(123)]);

  assert_round_trip(
    &SchemaType::from(SchemaKind::OneOf { variants: vec![SchemaType::integer_range(Some(0), Some(10)), SchemaType::integer_range(Some(5), Some(15))] }),
    &[cfg_val!(2), cfg_val!(12)],
    &[cfg_val!(7), cfg_val!(20)],
  );

  assert_round_trip(
    &SchemaType::all_of([SchemaType::object().required_field("a", SchemaType::integer()).lenient().build(), SchemaType::object().required_field("b", SchemaType::string()).lenient().build()])
      .unevaluated_properties(ObjectAdditional::Closed),
    &[cfg_val!({ "a" => 1, "b" => "x" })],
    &[cfg_val!({ "a" => 1, "b" => "x", "c" => true })],
  );

  assert_round_trip(&SchemaType::tuple([SchemaType::string()]).open().build().unevaluated_items(TupleRest::Closed), &[cfg_val!(["a"])], &[cfg_val!(["a", "b"])]);

  assert_round_trip(&SchemaType::literal(cfg_val!({ "k" => [1, 2] })), &[cfg_val!({ "k" => [1, 2] })], &[cfg_val!({ "k" => [1, 3] })]);
  assert_round_trip(&SchemaType::enum_values([cfg_val!(1), cfg_val!("a"), cfg_val!(null)]), &[cfg_val!(1), cfg_val!("a"), cfg_val!(null)], &[cfg_val!(2), cfg_val!(false)]);
  assert_round_trip(&SchemaType::not(SchemaType::string()), &[cfg_val!(1), cfg_val!(true)], &[cfg_val!("nope")]);

  assert_round_trip(
    &SchemaType::conditional(
      SchemaType::object().required_field("kind", SchemaType::literal("num")).lenient().build(),
      Some(SchemaType::object().required_field("value", SchemaType::integer()).lenient().build()),
      Some(SchemaType::object().required_field("value", SchemaType::string()).lenient().build()),
    ),
    &[cfg_val!({ "kind" => "num", "value" => 5 }), cfg_val!({ "kind" => "str", "value" => "hi" })],
    &[cfg_val!({ "kind" => "num", "value" => "bad" }), cfg_val!({ "kind" => "str", "value" => 5 })],
  );

  // Recursive $defs/$ref and JSON Pointer escaped names (`~` and `/`)
  let recursive = SchemaType::defs(
    [("a/b~c", SchemaType::object().required_field("val", SchemaType::integer()).optional_field("next", SchemaType::ref_def("a/b~c")).strict().build())],
    SchemaType::ref_def("a/b~c"),
  );
  assert_round_trip(
    &recursive,
    &[cfg_val!({ "val" => 1 }), cfg_val!({ "val" => 1, "next" => { "val" => 2 } })],
    &[cfg_val!({ "val" => 1, "next" => { "val" => "bad" } }), cfg_val!({ "val" => 1, "extra" => true })],
  );
}

#[test]
fn from_json_schema_direct_draft_2020_12_features() {
  // Boolean schemas: true accepts anything, false rejects everything
  let s_true = SchemaType::from_json_schema(&cfg_val!(true)).unwrap();
  for v in [cfg_val!(null), cfg_val!(false), cfg_val!(42), cfg_val!("x"), cfg_val!([1]), cfg_val!({ "a" => 1 })] {
    assert!(s_true.validate(&v).is_ok());
  }
  let s_false = SchemaType::from_json_schema(&cfg_val!(false)).unwrap();
  for v in [cfg_val!(null), cfg_val!(true), cfg_val!(0), cfg_val!(""), cfg_val!([]), cfg_val!({})] {
    assert!(s_false.validate(&v).is_err());
  }

  // Empty schema `{}` accepts anything
  let s_empty = SchemaType::from_json_schema(&cfg_val!({})).unwrap();
  assert!(s_empty.validate(&cfg_val!({ "any" => [1, null, "x"] })).is_ok());

  // Explicit `type: "null"`
  let s_null = SchemaType::from_json_schema(&cfg_val!({ "type" => "null" })).unwrap();
  assert!(s_null.validate(&cfg_val!(null)).is_ok());
  assert!(s_null.validate(&cfg_val!(false)).is_err());

  // Multi-type array with type-specific bounds
  let multi = SchemaType::from_json_schema(&cfg_val!({
    "type" => ["string", "integer", "null"],
    "minLength" => 2,
    "minimum" => 10
  }))
  .unwrap();
  assert!(multi.validate(&cfg_val!("ok")).is_ok());
  assert!(multi.validate(&cfg_val!(10)).is_ok());
  assert!(multi.validate(&cfg_val!(null)).is_ok());
  assert!(multi.validate(&cfg_val!("x")).is_err());
  assert!(multi.validate(&cfg_val!(5)).is_err());
  assert!(multi.validate(&cfg_val!(true)).is_err());

  // Fractional bound on integer type
  let frac_int = SchemaType::from_json_schema(&cfg_val!({ "type" => "integer", "minimum" => 1.5, "maximum" => 3.5 })).unwrap();
  assert!(frac_int.validate(&cfg_val!(2)).is_ok());
  assert!(frac_int.validate(&cfg_val!(3)).is_ok());
  assert!(frac_int.validate(&cfg_val!(1)).is_err());
  assert!(frac_int.validate(&cfg_val!(4)).is_err());
  assert!(frac_int.validate(&cfg_val!(2.5)).is_err());

  // `items: false` on array allows only empty array
  let empty_arr = SchemaType::from_json_schema(&cfg_val!({ "type" => "array", "items" => false })).unwrap();
  assert!(empty_arr.validate(&cfg_val!([])).is_ok());
  assert!(empty_arr.validate(&cfg_val!([1])).is_err());

  // `required` key absent from `properties` with open/schema/closed `additionalProperties`
  let req_open = SchemaType::from_json_schema(&cfg_val!({ "type" => "object", "required" => ["id"] })).unwrap();
  assert!(req_open.validate(&cfg_val!({ "id" => "abc", "other" => 1 })).is_ok());
  assert!(req_open.validate(&cfg_val!({ "other" => 1 })).is_err());

  let req_schema = SchemaType::from_json_schema(&cfg_val!({ "type" => "object", "required" => ["id"], "additionalProperties" => { "type" => "integer" } })).unwrap();
  assert!(req_schema.validate(&cfg_val!({ "id" => 1, "extra" => 2 })).is_ok());
  assert!(req_schema.validate(&cfg_val!({ "id" => "bad" })).is_err());

  let req_closed = SchemaType::from_json_schema(&cfg_val!({ "type" => "object", "required" => ["id"], "additionalProperties" => false })).unwrap();
  assert!(req_closed.validate(&cfg_val!({ "id" => 1 })).is_err());
  assert!(req_closed.validate(&cfg_val!({})).is_err());
}

#[test]
fn from_json_schema_structured_errors_and_limits() {
  // Non-object/non-bool roots
  for bad_root in [cfg_val!(null), cfg_val!(42), cfg_val!("string"), cfg_val!([])] {
    assert_err_contains(SchemaType::from_json_schema(&bad_root), "expected JSON Schema object or boolean");
  }

  // Unsupported keywords
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => "string", "pattern" => "^[a-z]+$" })), "unsupported JSON Schema keyword \"pattern\"");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "patternProperties" => {} })), "unsupported JSON Schema keyword \"patternProperties\"");

  // Malformed type / bounds / format / enum / $ref
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => "date" })), "unsupported JSON Schema type");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => [] })), "non-empty array");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => [123] })), "must be strings");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => "number", "minimum" => "low" })), "finite number");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => "number", "maximum" => f64::INFINITY })), "finite number");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => "number", "multipleOf" => 0 })), "strictly positive");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => "number", "multipleOf" => -2 })), "strictly positive");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => "string", "minLength" => -1 })), "non-negative integer");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => "string", "format" => "unknown-fmt" })), "unsupported string format");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => "array", "uniqueItems" => "yes" })), "must be a boolean");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "enum" => "not-array" })), "enum must be an array");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "anyOf" => {} })), "anyOf must be an array");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => "object", "properties" => [] })), "properties must be an object");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => "object", "required" => "a" })), "required must be an array");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "type" => "object", "additionalProperties" => 5 })), "expected boolean or schema object");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "$defs" => [] })), "$defs must be an object");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "$ref" => 123 })), "$ref must be a string");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "$ref" => "https://example.com/a.json" })), "unsupported $ref");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "$ref" => "#/$defs/" })), "unsupported $ref");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "$ref" => "#/$defs/a/b" })), "unsupported $ref");
  assert_err_contains(SchemaType::from_json_schema(&cfg_val!({ "$ref" => "#/$defs/bad~2esc" })), "invalid JSON Pointer escape");

  // Depth limit exceeded
  let mut deep = cfg_val!({ "type" => "boolean" });
  for _ in 0..=MAX_SCHEMA_DEPTH {
    deep = cfg_val!({ "not" => deep });
  }
  assert_err_contains(SchemaType::from_json_schema(&deep), "schema nesting depth exceeded");

  // Node limit exceeded
  let wide = ConfigValue::object(vec![("anyOf".into(), ConfigValue::Array(vec![cfg_val!({ "type" => "boolean" }); MAX_SCHEMA_NODES + 5]))]);
  assert_err_contains(SchemaType::from_json_schema(&wide), "schema node limit exceeded");
}
