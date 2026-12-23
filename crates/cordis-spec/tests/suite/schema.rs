use std::collections::{BTreeMap, HashMap};

use cordis_spec::schema::*;
use cordis_spec::value::ConfigValue;

#[test]
fn validates_primitives_and_null() {
  assert!(SchemaType::Any.validate(&ConfigValue::Null).is_ok());
  assert!(SchemaType::Any.validate(&ConfigValue::Int(7)).is_ok());

  assert!(SchemaType::Null.validate(&ConfigValue::Null).is_ok());
  let err = SchemaType::Null.validate(&ConfigValue::Bool(true)).unwrap_err();
  assert_eq!(err.path, "$");
  assert_eq!(err.message, "expected null, got boolean");

  assert!(SchemaType::Boolean.validate(&ConfigValue::Bool(false)).is_ok());
  let err = SchemaType::Boolean.validate(&ConfigValue::String("true".into())).unwrap_err();
  assert_eq!(err.path, "$");
  assert_eq!(err.message, "expected boolean, got string");
}

#[test]
fn validates_number_bounds_integer_and_finite() {
  let int_schema = SchemaType::Number { min: Some(0.0), max: Some(100.0), integer: true };
  assert!(int_schema.validate(&ConfigValue::Int(0)).is_ok());
  assert!(int_schema.validate(&ConfigValue::Int(100)).is_ok());
  assert!(int_schema.validate(&ConfigValue::Float(42.0)).is_ok());

  let err = int_schema.validate(&ConfigValue::Int(-1)).unwrap_err();
  assert_eq!(err.path, "$");
  assert!(err.message.contains("below the minimum"));

  let err = int_schema.validate(&ConfigValue::Int(101)).unwrap_err();
  assert!(err.message.contains("above the maximum"));

  let err = int_schema.validate(&ConfigValue::Float(1.5)).unwrap_err();
  assert!(err.message.contains("expected integer"));

  let err = int_schema.validate(&ConfigValue::Float(f64::NAN)).unwrap_err();
  assert!(err.message.contains("finite"));

  let err = int_schema.validate(&ConfigValue::Float(f64::INFINITY)).unwrap_err();
  assert!(err.message.contains("finite"));
}

#[test]
fn validates_string_constraints() {
  let s_schema = SchemaType::String { min_len: Some(2), max_len: Some(5), one_of: Some(vec!["dev".into(), "prod".into()]) };
  assert!(s_schema.validate(&ConfigValue::String("dev".into())).is_ok());
  assert!(s_schema.validate(&ConfigValue::String("prod".into())).is_ok());

  let err = s_schema.validate(&ConfigValue::String("a".into())).unwrap_err();
  assert!(err.message.contains("shorter than 2"));

  let err = s_schema.validate(&ConfigValue::String("staging".into())).unwrap_err();
  assert!(err.message.contains("longer than 5"));

  let err = s_schema.validate(&ConfigValue::String("test".into())).unwrap_err();
  assert!(err.message.contains("must be one of"));
}

#[test]
fn validates_array_and_element_paths() {
  let arr_schema = SchemaType::Array { items: Box::new(SchemaType::String { min_len: Some(1), max_len: None, one_of: None }), max_items: Some(2) };
  assert!(arr_schema.validate(&ConfigValue::Array(vec![ConfigValue::String("a".into()), ConfigValue::String("b".into()),])).is_ok());

  let err = arr_schema.validate(&ConfigValue::Array(vec![ConfigValue::String("a".into()), ConfigValue::Int(123)])).unwrap_err();
  assert_eq!(err.path, "$[1]");
  assert_eq!(err.message, "expected string, got number");

  let err = arr_schema.validate(&ConfigValue::Array(vec![ConfigValue::String("a".into()), ConfigValue::String("b".into()), ConfigValue::String("c".into())])).unwrap_err();
  assert_eq!(err.path, "$");
  assert!(err.message.contains("more than 2 items"));
}

#[test]
fn validates_nested_object_strict_and_lenient_paths() {
  let retry_schema = SchemaType::object().field("backoffFactor", SchemaType::Number { min: Some(1.0), max: None, integer: false }, false).build();
  let root_schema = SchemaType::object().field("timeout", u64::schema(), true).field("retry", SchemaType::Optional { inner: Box::new(retry_schema) }, false).build();

  let valid = ConfigValue::object(vec![("timeout".into(), ConfigValue::Int(3000)), ("retry".into(), ConfigValue::object(vec![("backoffFactor".into(), ConfigValue::Float(2.0))]))]);
  assert!(root_schema.validate(&valid).is_ok());

  // Null optional passes
  let null_retry = ConfigValue::object(vec![("timeout".into(), ConfigValue::Int(100)), ("retry".into(), ConfigValue::Null)]);
  assert!(root_schema.validate(&null_retry).is_ok());

  // Deep path diagnostic
  let bad_backoff = ConfigValue::object(vec![("timeout".into(), ConfigValue::Int(3000)), ("retry".into(), ConfigValue::object(vec![("backoffFactor".into(), ConfigValue::Float(0.5))]))]);
  let err = root_schema.validate(&bad_backoff).unwrap_err();
  assert_eq!(err.path, "$.retry.backoffFactor");
  assert_eq!(err.to_string(), "$.retry.backoffFactor: 0.5 is below the minimum 1");

  // Missing required field
  let missing_req = ConfigValue::object(vec![]);
  let err = root_schema.validate(&missing_req).unwrap_err();
  assert_eq!(err.path, "$");
  assert!(err.message.contains("missing required field \"timeout\""));

  // Unknown field rejected in strict mode
  let unknown_field = ConfigValue::object(vec![("timeout".into(), ConfigValue::Int(100)), ("extra".into(), ConfigValue::Bool(true))]);
  let err = root_schema.validate(&unknown_field).unwrap_err();
  assert_eq!(err.path, "$");
  assert!(err.message.contains("unknown field \"extra\""));

  // Unknown field accepted in lenient mode
  let lenient = SchemaType::object().field("timeout", u64::schema(), false).lenient().build();
  assert!(lenient.validate(&unknown_field).is_ok());
}

#[test]
fn validates_union_and_optional() {
  let union = SchemaType::Union { variants: vec![SchemaType::Boolean, SchemaType::String { min_len: None, max_len: None, one_of: None }] };
  assert!(union.validate(&ConfigValue::Bool(true)).is_ok());
  assert!(union.validate(&ConfigValue::String("auto".into())).is_ok());
  let err = union.validate(&ConfigValue::Int(42)).unwrap_err();
  assert_eq!(err.path, "$");
  assert!(err.message.starts_with("no union variant matched a number"));
  assert!(err.message.contains("expected boolean, got number"));
  assert!(err.message.contains("expected string, got number"));

  let opt = Option::<bool>::schema();
  assert!(opt.validate(&ConfigValue::Null).is_ok());
  assert!(opt.validate(&ConfigValue::Bool(false)).is_ok());
  assert!(opt.validate(&ConfigValue::Int(1)).is_err());
}

#[test]
fn schema_type_round_trips_through_postcard() {
  let schema = SchemaType::object()
    .field("mode", SchemaType::String { min_len: Some(1), max_len: Some(16), one_of: Some(vec!["dev".into(), "prod".into()]) }, true)
    .field(
      "retry",
      SchemaType::Optional {
        inner: Box::new(
          SchemaType::object()
            .field("maxRetries", u32::schema(), false)
            .field("backoffFactor", SchemaType::Number { min: Some(1.0), max: None, integer: false }, false)
            .field("tags", SchemaType::Array { items: Box::new(String::schema()), max_items: Some(8) }, false)
            .lenient()
            .build(),
        ),
      },
      false,
    )
    .field("flag", SchemaType::Union { variants: vec![SchemaType::Null, SchemaType::Boolean, SchemaType::Any] }, false)
    .field("headers", BTreeMap::<String, String>::schema(), false)
    .build();

  let bytes = postcard::to_allocvec(&schema).expect("encode schema with postcard");
  let (decoded, trailing): (SchemaType, _) = postcard::take_from_bytes(&bytes).expect("decode schema with postcard");
  assert!(trailing.is_empty());
  assert_eq!(decoded, schema);
}

#[test]
fn validate_all_collects_multiple_errors_across_objects_arrays_and_maps() {
  let schema = SchemaType::object()
    .field("host", String::schema(), true)
    .field("port", u16::schema(), true)
    .field("tags", SchemaType::Array { items: Box::new(String::schema()), max_items: Some(2) }, false)
    .field("headers", HashMap::<String, String>::schema(), false)
    .build();

  let invalid = ConfigValue::object(vec![
    ("port".into(), ConfigValue::Int(-5)),
    ("tags".into(), ConfigValue::Array(vec![ConfigValue::String("ok".into()), ConfigValue::Int(1), ConfigValue::Bool(false)])),
    ("headers".into(), ConfigValue::object(vec![("X-Ok".into(), ConfigValue::String("yes".into())), ("X-Bad".into(), ConfigValue::Int(42))])),
    ("hosst".into(), ConfigValue::String("typo".into())),
    ("unknown_key".into(), ConfigValue::Bool(true)),
  ]);

  let errs = schema.validate_all(&invalid).unwrap_err();
  assert!(errs.len() >= 6, "expected all errors, got: {errs:?}");
  assert!(errs.iter().any(|e| e.path == "$" && e.message.contains("missing required field \"host\"")));
  assert!(errs.iter().any(|e| e.path == "$.port" && e.message.contains("below the minimum")));
  assert!(errs.iter().any(|e| e.path == "$.tags" && e.message.contains("more than 2 items")));
  assert!(errs.iter().any(|e| e.path == "$.tags[1]"));
  assert!(errs.iter().any(|e| e.path == "$.tags[2]"));
  assert!(errs.iter().any(|e| e.path == "$.headers.X-Bad" && e.message == "expected string, got number"));
  assert!(errs.iter().any(|e| e.path == "$" && e.message == "unknown field \"hosst\""));
  assert!(errs.iter().any(|e| e.path == "$" && e.message == "unknown field \"unknown_key\""));

  // validate() remains backward-compatible and returns the first collected error.
  let first = schema.validate(&invalid).unwrap_err();
  assert_eq!(first, errs[0]);
}

#[test]
fn reports_direct_errors_for_one_of_and_strict_fields() {
  let env_schema = SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["development".into(), "production".into()]) };
  let err = env_schema.validate(&ConfigValue::String("producton".into())).unwrap_err();
  assert_eq!(err.message, "value must be one of [\"development\", \"production\"]");

  let far = env_schema.validate(&ConfigValue::String("zzzzzz".into())).unwrap_err();
  assert_eq!(far.message, "value must be one of [\"development\", \"production\"]");

  let strict_obj = SchemaType::object().field("host", String::schema(), true).build();
  let field_err = strict_obj.validate(&ConfigValue::object(vec![("host".into(), ConfigValue::String("localhost".into())), ("hosst".into(), ConfigValue::String("typo".into()))])).unwrap_err();
  assert_eq!(field_err.path, "$");
  assert_eq!(field_err.message, "unknown field \"hosst\"");
}

#[test]
fn validates_btreemap_and_hashmap_values_with_map_schema() {
  let port_map = BTreeMap::<String, u16>::schema();
  assert!(matches!(port_map, SchemaType::Map { .. }));
  assert!(port_map.validate(&ConfigValue::object(vec![("http".into(), ConfigValue::Int(80)), ("https".into(), ConfigValue::Int(443)),])).is_ok());

  let errs = port_map
    .validate_all(&ConfigValue::object(vec![("http".into(), ConfigValue::Int(80)), ("bad_str".into(), ConfigValue::String("8080".into())), ("too_big".into(), ConfigValue::Int(70000))]))
    .unwrap_err();
  assert_eq!(errs.len(), 2);
  assert_eq!(errs[0].path, "$.bad_str");
  assert_eq!(errs[0].message, "expected number, got string");
  assert_eq!(errs[1].path, "$.too_big");
  assert!(errs[1].message.contains("above the maximum"));

  let str_map = HashMap::<String, String>::schema();
  let err = str_map.validate(&ConfigValue::object(vec![("Authorization".into(), ConfigValue::Bool(true))])).unwrap_err();
  assert_eq!(err.path, "$.Authorization");
  assert_eq!(err.message, "expected string, got boolean");

  let non_obj = str_map.validate(&ConfigValue::Array(vec![])).unwrap_err();
  assert_eq!(non_obj.path, "$");
  assert_eq!(non_obj.message, "expected map, got array");
}

#[test]
fn union_reports_per_variant_failure_reasons() {
  let union = SchemaType::Union { variants: vec![SchemaType::object().field("url", String::schema(), true).build(), SchemaType::Number { min: Some(1.0), max: None, integer: true }] };
  let err = union.validate(&ConfigValue::object(vec![("url".into(), ConfigValue::Int(7))])).unwrap_err();
  assert!(err.message.contains("$.url: expected string, got number"));
  assert!(err.message.contains("expected number, got object"));
}

#[test]
fn enforces_max_schema_depth_without_stack_overflow() {
  let mut schema = SchemaType::Boolean;
  let mut value = ConfigValue::Bool(true);
  for _ in 0..=MAX_SCHEMA_DEPTH {
    schema = SchemaType::Array { items: Box::new(schema), max_items: None };
    value = ConfigValue::Array(vec![value]);
  }
  let err = schema.validate(&value).unwrap_err();
  assert!(err.message.contains("nesting depth exceeded"), "unexpected error: {err:?}");
}

#[test]
fn handles_huge_unknown_field_without_excessive_alloc() {
  let schema = SchemaType::object().field("host", String::schema(), false).build();
  let huge_key = "x".repeat(65_536);
  let value = ConfigValue::object(vec![(huge_key.clone(), ConfigValue::Int(1))]);
  let err = schema.validate(&value).unwrap_err();
  assert!(err.message.contains("unknown field"));
  assert!(!err.message.contains("did you mean"));
}

#[test]
fn path_materializes_deep_nested_object_and_array_path() {
  let depth = 21;
  let mut schema = SchemaType::Boolean;
  let mut valid = ConfigValue::Bool(true);
  let mut invalid = ConfigValue::Int(42);
  for level in (0..depth).rev() {
    if level % 2 == 0 {
      schema = SchemaType::object().field("n", schema, true).build();
      valid = ConfigValue::object(vec![("n".into(), valid)]);
      invalid = ConfigValue::object(vec![("n".into(), invalid)]);
    } else {
      schema = SchemaType::Array { items: Box::new(schema), max_items: None };
      valid = ConfigValue::Array(vec![valid]);
      invalid = ConfigValue::Array(vec![invalid]);
    }
  }
  assert!(schema.validate(&valid).is_ok());
  let err = schema.validate(&invalid).unwrap_err();
  let mut expected_path = "$".to_string();
  for level in 0..depth {
    if level % 2 == 0 {
      expected_path.push_str(".n");
    } else {
      expected_path.push_str("[0]");
    }
  }
  assert_eq!(err.path, expected_path);
  assert_eq!(err.message, "expected boolean, got number");
}

#[test]
fn validates_numeric_bound_edge_cases_and_lazy_diagnostics() {
  let exact = SchemaType::Number { min: Some(42.0), max: Some(42.0), integer: true };
  assert!(exact.validate(&ConfigValue::Int(42)).is_ok());
  assert!(exact.validate(&ConfigValue::Float(42.0)).is_ok());
  assert_eq!(exact.validate(&ConfigValue::Int(41)).unwrap_err().message, "41 is below the minimum 42");
  assert_eq!(exact.validate(&ConfigValue::Int(43)).unwrap_err().message, "43 is above the maximum 42");

  let zero_int = SchemaType::Number { min: Some(0.0), max: Some(0.0), integer: true };
  assert!(zero_int.validate(&ConfigValue::Float(-0.0)).is_ok());
  assert!(zero_int.validate(&ConfigValue::Float(f64::NEG_INFINITY)).unwrap_err().message.contains("finite"));

  assert!(i64::schema().validate(&ConfigValue::Int(i64::MIN)).is_ok());
  assert!(i64::schema().validate(&ConfigValue::Int(i64::MAX)).is_ok());
  let u64_err = u64::schema().validate(&ConfigValue::Int(i64::MIN)).unwrap_err();
  assert!(u64_err.message.contains(&i64::MIN.to_string()));
  assert!(u64_err.message.contains("below the minimum"));

  // validate_all collects integer and bound violations together on floats.
  let multi = SchemaType::Number { min: Some(2.0), max: Some(1.0), integer: true };
  let errs = multi.validate_all(&ConfigValue::Float(1.5)).unwrap_err();
  assert_eq!(errs.len(), 3);
  assert_eq!(errs[0].message, "expected integer, got 1.5");
  assert_eq!(errs[1].message, "1.5 is below the minimum 2");
  assert_eq!(errs[2].message, "1.5 is above the maximum 1");

  // Bulk numeric validation on valid ints & floats.
  let bulk_schema = SchemaType::Array { items: Box::new(SchemaType::Number { min: Some(-1000.0), max: Some(1000.0), integer: false }), max_items: None };
  let bulk = ConfigValue::Array((0..2000).map(|i| if i % 2 == 0 { ConfigValue::Int(i - 1000) } else { ConfigValue::Float((i - 1000) as f64 + 0.5) }).collect());
  assert!(bulk_schema.validate(&bulk).is_ok());
}

#[test]
fn resolve_fills_nested_defaults_and_preserves_field_order() {
  let retry = SchemaType::object()
    .field_with_default("maxRetries", u32::schema(), ConfigValue::Int(3))
    .with_description("Maximum retry attempts")
    .field("backoff", SchemaType::Number { min: Some(1.0), max: None, integer: false }, false)
    .with_default(ConfigValue::Float(1.5))
    .build();
  let endpoint = SchemaType::object().field("url", String::schema(), true).field_with_default("timeoutMs", u32::schema(), ConfigValue::Int(5000)).build();
  let root = SchemaType::object()
    .field("zebra", String::schema(), true)
    .field("alpha", u16::schema(), true)
    .field_with_default("host", String::schema(), ConfigValue::String("127.0.0.1".into()))
    .field("retry", SchemaType::Optional { inner: Box::new(retry.clone()) }, false)
    .with_default(ConfigValue::object(vec![]))
    .field("endpoints", SchemaType::Array { items: Box::new(endpoint.clone()), max_items: None }, false)
    .field("services", SchemaType::Map { values: Box::new(endpoint) }, false)
    .field("mode", SchemaType::Union { variants: vec![String::schema(), retry] }, false)
    .build();

  let input = ConfigValue::object(vec![
    ("zebra".into(), ConfigValue::String("z".into())),
    ("alpha".into(), ConfigValue::Int(8080)),
    ("endpoints".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("url".into(), ConfigValue::String("https://a.test".into()))])])),
    (
      "services".into(),
      ConfigValue::object(vec![
        ("second".into(), ConfigValue::object(vec![("url".into(), ConfigValue::String("https://s2.test".into()))])),
        ("first".into(), ConfigValue::object(vec![("url".into(), ConfigValue::String("https://s1.test".into()))])),
      ]),
    ),
    ("mode".into(), ConfigValue::object(vec![])),
  ]);

  let resolved = root.resolve(&input).expect("resolve valid input");
  let keys: Vec<&str> = resolved.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
  assert_eq!(keys, vec!["zebra", "alpha", "endpoints", "services", "mode", "host", "retry"]);
  assert_eq!(resolved.get("host"), Some(&ConfigValue::String("127.0.0.1".into())));

  // Nested default object materializes its own inner defaults.
  let retry_val = resolved.get("retry").unwrap();
  assert_eq!(retry_val.get("maxRetries"), Some(&ConfigValue::Int(3)));
  assert_eq!(retry_val.get("backoff"), Some(&ConfigValue::Float(1.5)));

  // Array elements and Map values materialize defaults while preserving map key order.
  assert_eq!(resolved.get("endpoints").unwrap().as_array().unwrap()[0].get("timeoutMs"), Some(&ConfigValue::Int(5000)));
  let svc_keys: Vec<&str> = resolved.get("services").unwrap().as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
  assert_eq!(svc_keys, vec!["second", "first"]);
  assert_eq!(resolved.get("services").unwrap().get("first").unwrap().get("timeoutMs"), Some(&ConfigValue::Int(5000)));

  // Union object variant materializes defaults.
  assert_eq!(resolved.get("mode").unwrap().get("maxRetries"), Some(&ConfigValue::Int(3)));

  // Explicit null on optional field is preserved rather than replaced by default.
  let with_null = ConfigValue::object(vec![("zebra".into(), ConfigValue::String("z".into())), ("alpha".into(), ConfigValue::Int(80)), ("retry".into(), ConfigValue::Null)]);
  let resolved_null = root.resolve(&with_null).expect("resolve explicit null");
  assert_eq!(resolved_null.get("retry"), Some(&ConfigValue::Null));
}

#[test]
fn resolve_reports_validation_errors_after_applying_defaults() {
  let schema = SchemaType::object()
    .field("required_no_default", String::schema(), true)
    .field("required_with_default", u16::schema(), true)
    .with_default(ConfigValue::Int(443))
    .field_with_default("bad_default", u16::schema(), ConfigValue::Int(-1))
    .build();

  // Required field with default succeeds when present only via default, while missing required,
  // invalid default, and unknown strict fields are all reported.
  let errs = schema.resolve(&ConfigValue::object(vec![("extra".into(), ConfigValue::Bool(true))])).unwrap_err();
  assert!(errs.iter().any(|e| e.path == "$" && e.message.contains("missing required field \"required_no_default\"")));
  assert!(!errs.iter().any(|e| e.message.contains("required_with_default")));
  assert!(errs.iter().any(|e| e.path == "$.bad_default" && e.message.contains("below the minimum")));
  assert!(errs.iter().any(|e| e.path == "$" && e.message.contains("unknown field \"extra\"")));
}

#[test]
fn resolve_enforces_max_schema_depth() {
  let mut schema = SchemaType::Boolean;
  let mut value = ConfigValue::Bool(true);
  for _ in 0..=MAX_SCHEMA_DEPTH {
    schema = SchemaType::Array { items: Box::new(schema), max_items: None };
    value = ConfigValue::Array(vec![value]);
  }
  let errs = schema.resolve(&value).unwrap_err();
  assert!(errs.iter().any(|e| e.message.contains("nesting depth exceeded")), "unexpected errors: {errs:?}");
}

#[test]
fn field_postcard_roundtrip_compatibility() {
  let bare = Field::new(SchemaType::Boolean, true);
  let bare_bytes = postcard::to_allocvec(&bare).expect("encode bare Field with postcard");
  let (bare_decoded, bare_trailing): (Field, _) = postcard::take_from_bytes(&bare_bytes).expect("decode bare Field with postcard");
  assert!(bare_trailing.is_empty());
  assert_eq!(bare_decoded, bare);

  let rich = SchemaType::object().field("plain", String::schema(), true).field_with_default("port", u16::schema(), ConfigValue::Int(8080)).with_description("HTTP port").build();
  let bytes = postcard::to_allocvec(&rich).expect("encode rich SchemaType with postcard");
  let (decoded, trailing): (SchemaType, _) = postcard::take_from_bytes(&bytes).expect("decode rich SchemaType with postcard");
  assert!(trailing.is_empty());
  assert_eq!(decoded, rich);
}

#[test]
fn resolve_without_any_defaults_preserves_values_and_reports_errors() {
  let item_schema = SchemaType::object().field("name", String::schema(), true).field("count", u32::schema(), true).build();
  let schema = SchemaType::object()
    .field("items", SchemaType::Array { items: Box::new(item_schema), max_items: None }, true)
    .field("labels", SchemaType::Map { values: Box::new(String::schema()) }, true)
    .field("note", SchemaType::Optional { inner: Box::new(String::schema()) }, false)
    .field("mode", SchemaType::Union { variants: vec![SchemaType::Boolean, String::schema()] }, true)
    .build();

  let input = ConfigValue::object(vec![
    ("mode".into(), ConfigValue::String("fast".into())),
    ("items".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("count".into(), ConfigValue::Int(2)), ("name".into(), ConfigValue::String("a".into()))])])),
    ("labels".into(), ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into())), ("tier".into(), ConfigValue::String("edge".into()))])),
    ("note".into(), ConfigValue::Null),
  ]);

  let resolved = schema.resolve(&input).expect("resolve schema without defaults");
  assert_eq!(resolved, input);
  let keys: Vec<&str> = resolved.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
  assert_eq!(keys, vec!["mode", "items", "labels", "note"]);

  // Invalid input on a no-default schema still reports all validation errors.
  let bad = ConfigValue::object(vec![
    ("mode".into(), ConfigValue::Int(99)),
    ("items".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("name".into(), ConfigValue::String("a".into()))])])),
    ("labels".into(), ConfigValue::object(vec![("k".into(), ConfigValue::Bool(false))])),
  ]);
  let errs = schema.resolve(&bad).unwrap_err();
  assert!(errs.iter().any(|e| e.path == "$.mode" && e.message.contains("no union variant matched")));
  assert!(errs.iter().any(|e| e.path == "$.items[0]" && e.message.contains("missing required field \"count\"")));
  assert!(errs.iter().any(|e| e.path == "$.labels.k" && e.message == "expected string, got boolean"));
}

#[test]
fn resolve_mixed_defaults_and_already_populated_fields() {
  let plain_nested = SchemaType::object().field("id", String::schema(), true).field("tags", Vec::<String>::schema(), false).build();
  let defaulted_item = SchemaType::object().field("name", String::schema(), true).field_with_default("enabled", bool::schema(), ConfigValue::Bool(true)).build();
  let schema = SchemaType::object()
    .field("meta", plain_nested, true)
    .field("items", SchemaType::Array { items: Box::new(defaulted_item.clone()), max_items: None }, false)
    .field("services", SchemaType::Map { values: Box::new(defaulted_item.clone()) }, false)
    .field("optional_item", SchemaType::Optional { inner: Box::new(defaulted_item) }, false)
    .field_with_default("retries", u32::schema(), ConfigValue::Int(3))
    .build();

  // Case 1: All defaulted fields are already explicitly provided -> values preserved identically.
  let fully_populated = ConfigValue::object(vec![
    ("meta".into(), ConfigValue::object(vec![("id".into(), ConfigValue::String("m1".into())), ("tags".into(), ConfigValue::Array(vec![ConfigValue::String("v1".into())]))])),
    ("items".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("name".into(), ConfigValue::String("i1".into())), ("enabled".into(), ConfigValue::Bool(false))])])),
    ("services".into(), ConfigValue::object(vec![("s1".into(), ConfigValue::object(vec![("name".into(), ConfigValue::String("svc".into())), ("enabled".into(), ConfigValue::Bool(false))]))])),
    ("optional_item".into(), ConfigValue::object(vec![("name".into(), ConfigValue::String("opt".into())), ("enabled".into(), ConfigValue::Bool(false))])),
    ("retries".into(), ConfigValue::Int(7)),
  ]);
  let resolved_full = schema.resolve(&fully_populated).expect("resolve fully populated");
  assert_eq!(resolved_full, fully_populated);

  // Case 2: Partial input populates only missing defaults in array, map, optional, and root while keeping plain sibling untouched.
  let partial = ConfigValue::object(vec![
    ("meta".into(), ConfigValue::object(vec![("id".into(), ConfigValue::String("m2".into()))])),
    (
      "items".into(),
      ConfigValue::Array(vec![
        ConfigValue::object(vec![("name".into(), ConfigValue::String("keep".into())), ("enabled".into(), ConfigValue::Bool(false))]),
        ConfigValue::object(vec![("name".into(), ConfigValue::String("fill".into()))]),
      ]),
    ),
    (
      "services".into(),
      ConfigValue::object(vec![
        ("a".into(), ConfigValue::object(vec![("name".into(), ConfigValue::String("sa".into())), ("enabled".into(), ConfigValue::Bool(false))])),
        ("b".into(), ConfigValue::object(vec![("name".into(), ConfigValue::String("sb".into()))])),
      ]),
    ),
    ("optional_item".into(), ConfigValue::object(vec![("name".into(), ConfigValue::String("opt2".into()))])),
  ]);
  let resolved_partial = schema.resolve(&partial).expect("resolve partial");
  assert_eq!(resolved_partial.get("retries"), Some(&ConfigValue::Int(3)));
  assert_eq!(resolved_partial.get("items").unwrap().as_array().unwrap()[0].get("enabled"), Some(&ConfigValue::Bool(false)));
  assert_eq!(resolved_partial.get("items").unwrap().as_array().unwrap()[1].get("enabled"), Some(&ConfigValue::Bool(true)));
  assert_eq!(resolved_partial.get("services").unwrap().get("a").unwrap().get("enabled"), Some(&ConfigValue::Bool(false)));
  assert_eq!(resolved_partial.get("services").unwrap().get("b").unwrap().get("enabled"), Some(&ConfigValue::Bool(true)));
  assert_eq!(resolved_partial.get("optional_item").unwrap().get("enabled"), Some(&ConfigValue::Bool(true)));
}

#[test]
fn resolve_union_with_mixed_default_and_non_default_variants() {
  let no_default_obj = SchemaType::object().field("token", String::schema(), true).build();
  let defaulted_obj = SchemaType::object().field("host", String::schema(), true).field_with_default("port", u16::schema(), ConfigValue::Int(443)).build();
  let union = SchemaType::Union { variants: vec![no_default_obj, defaulted_obj, SchemaType::Boolean] };

  // Matches first (no-default) variant without applying second variant's defaults.
  let token_in = ConfigValue::object(vec![("token".into(), ConfigValue::String("abc".into()))]);
  let token_out = union.resolve(&token_in).expect("resolve token variant");
  assert_eq!(token_out, token_in);
  assert_eq!(token_out.get("port"), None);

  // Fails first variant, matches second variant and materializes its default.
  let host_in = ConfigValue::object(vec![("host".into(), ConfigValue::String("example.com".into()))]);
  let host_out = union.resolve(&host_in).expect("resolve defaulted host variant");
  assert_eq!(host_out.get("host"), Some(&ConfigValue::String("example.com".into())));
  assert_eq!(host_out.get("port"), Some(&ConfigValue::Int(443)));

  // Matches third (no-default primitive) variant after skipping defaulted second variant.
  assert_eq!(union.resolve(&ConfigValue::Bool(true)).expect("resolve bool variant"), ConfigValue::Bool(true));

  // Matches no variant -> reports union failure with per-variant reasons.
  let errs = union.resolve(&ConfigValue::Int(123)).unwrap_err();
  assert_eq!(errs.len(), 1);
  assert!(errs[0].message.starts_with("no union variant matched a number"));
}

#[test]
fn resolve_respects_max_schema_depth_with_nested_defaults() {
  // Just below MAX_SCHEMA_DEPTH: nested default is applied and validates.
  let mut ok_schema = SchemaType::object().field_with_default("v", u32::schema(), ConfigValue::Int(42)).build();
  let mut ok_val = ConfigValue::object(vec![]);
  for _ in 0..(MAX_SCHEMA_DEPTH - 2) {
    ok_schema = SchemaType::Array { items: Box::new(ok_schema), max_items: None };
    ok_val = ConfigValue::Array(vec![ok_val]);
  }
  let resolved = ok_schema.resolve(&ok_val).expect("resolve just below max depth");
  let mut cur = &resolved;
  for _ in 0..(MAX_SCHEMA_DEPTH - 2) {
    cur = &cur.as_array().unwrap()[0];
  }
  assert_eq!(cur.get("v"), Some(&ConfigValue::Int(42)));

  // Exceeding MAX_SCHEMA_DEPTH: returns nesting depth exceeded error without stack overflow.
  let too_deep_schema = SchemaType::Array { items: Box::new(SchemaType::Array { items: Box::new(ok_schema), max_items: None }), max_items: None };
  let too_deep_val = ConfigValue::Array(vec![ConfigValue::Array(vec![ok_val])]);
  let errs = too_deep_schema.resolve(&too_deep_val).unwrap_err();
  assert!(errs.iter().any(|e| e.message.contains("nesting depth exceeded")), "unexpected errors: {errs:?}");
}

#[test]
fn resolves_nested_defaults_and_reports_multi_error_diagnostics() {
  let endpoint = SchemaType::object().field("url", String::schema(), true).field_with_default("timeoutMs", u32::schema(), ConfigValue::Int(5000)).build();
  let schema = SchemaType::object()
    .field_with_default("host", String::schema(), ConfigValue::String("127.0.0.1".into()))
    .field("endpoints", SchemaType::Array { items: Box::new(endpoint.clone()), max_items: Some(4) }, true)
    .field("services", SchemaType::Map { values: Box::new(endpoint) }, true)
    .field("note", SchemaType::Optional { inner: Box::new(String::schema()) }, false)
    .build();

  let input = ConfigValue::object(vec![
    ("endpoints".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("url".into(), ConfigValue::String("https://a.test".into()))])])),
    ("services".into(), ConfigValue::object(vec![("svc".into(), ConfigValue::object(vec![("url".into(), ConfigValue::String("https://s.test".into()))]))])),
  ]);
  let resolved = schema.resolve(&input).expect("schema resolve");
  assert_eq!(resolved.get("host"), Some(&ConfigValue::String("127.0.0.1".into())));
  assert_eq!(resolved.get("endpoints").unwrap().as_array().unwrap()[0].get("timeoutMs"), Some(&ConfigValue::Int(5000)));
  assert_eq!(resolved.get("services").unwrap().get("svc").unwrap().get("timeoutMs"), Some(&ConfigValue::Int(5000)));

  // Already-populated input preserves exact values and passes validation.
  assert_eq!(schema.resolve(&resolved), Ok(resolved.clone()));
  assert!(schema.validate(&resolved).is_ok());
  assert!(schema.validate_all(&resolved).is_ok());

  // Invalid input produces multi-error diagnostics and custom root paths.
  let bad = ConfigValue::object(vec![
    ("endpoints".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("url".into(), ConfigValue::Int(1))])])),
    ("services".into(), ConfigValue::object(vec![("svc".into(), ConfigValue::object(vec![]))])),
    ("extra".into(), ConfigValue::Bool(true)),
  ]);
  let errs = schema.validate_all(&bad).unwrap_err();
  assert_eq!(schema.validate(&bad).unwrap_err(), errs[0]);
  assert!(errs.iter().any(|e| e.path == "$.endpoints[0].url" && e.message == "expected string, got number"));
  assert!(errs.iter().any(|e| e.path == "$.services.svc" && e.message.contains("missing required field \"url\"")));
  assert!(errs.iter().any(|e| e.path == "$" && e.message == "unknown field \"extra\""));

  let custom_errs = schema.validate_all_at(&bad, "$.root").unwrap_err();
  assert!(custom_errs.iter().any(|e| e.path == "$.root.endpoints[0].url"));
  assert!(custom_errs.iter().any(|e| e.path == "$.root.services.svc"));
  assert_eq!(schema.resolve(&bad).unwrap_err(), errs);
}

#[test]
fn union_structural_prefilter_mixed_variants_and_failure_diagnostics() {
  let v_defaulted_req = SchemaType::object().field_with_default("a_default", u16::schema(), ConfigValue::Int(80)).field("z_required", String::schema(), true).build();
  let v_other_obj = SchemaType::object().field("token", String::schema(), true).field_with_default("ttl", u32::schema(), ConfigValue::Int(60)).build();
  let v_opt_num = SchemaType::Optional { inner: Box::new(SchemaType::Number { min: Some(1.0), max: Some(10.0), integer: true }) };
  let v_arr = SchemaType::Array { items: Box::new(String::schema()), max_items: Some(2) };
  let union = SchemaType::Union { variants: vec![v_defaulted_req, v_other_obj, v_opt_num, v_arr] };

  // Matches second variant even though first variant has an alphabetically earlier default field.
  let tok = ConfigValue::object(vec![("token".into(), ConfigValue::String("xyz".into()))]);
  let resolved = union.resolve(&tok).expect("union resolve token");
  assert_eq!(resolved.get("ttl"), Some(&ConfigValue::Int(60)));
  assert_eq!(resolved.get("a_default"), None);

  // Null matches Optional variant.
  assert_eq!(union.resolve(&ConfigValue::Null), Ok(ConfigValue::Null));

  // Valid array within max_items matches fourth variant; oversized array fails all variants.
  let ok_arr = ConfigValue::Array(vec![ConfigValue::String("a".into())]);
  assert_eq!(union.resolve(&ok_arr), Ok(ok_arr));
  let too_long = ConfigValue::Array(vec![ConfigValue::String("a".into()), ConfigValue::String("b".into()), ConfigValue::String("c".into())]);
  let arr_errs = union.validate_all(&too_long).unwrap_err();
  assert_eq!(arr_errs.len(), 1);
  assert!(arr_errs[0].message.contains("more than 2 items"));
  assert_eq!(union.resolve(&too_long).unwrap_err(), arr_errs);

  // Total mismatch on object with nested type error and missing required field produces diagnostics.
  let bad_obj = ConfigValue::object(vec![("z_required".into(), ConfigValue::Int(99))]);
  let err_msg = &union.resolve(&bad_obj).unwrap_err()[0].message;
  assert!(err_msg.contains("$.z_required: expected string, got number"), "unexpected: {err_msg}");
  assert!(err_msg.contains("missing required field \"token\""), "unexpected: {err_msg}");
  assert_eq!(union.validate(&bad_obj).unwrap_err().message, *err_msg);

  // Union variant whose only failure is an invalid default still fails instead of silently accepting.
  let bad_def_union = SchemaType::Union { variants: vec![SchemaType::object().field_with_default("port", u16::schema(), ConfigValue::Int(-5)).build(), SchemaType::Boolean] };
  let empty = ConfigValue::object(vec![]);
  let u_errs = bad_def_union.resolve(&empty).unwrap_err();
  assert!(u_errs[0].message.contains("below the minimum"), "unexpected: {u_errs:?}");

  // Empty union fails.
  let empty_union = SchemaType::Union { variants: vec![] };
  let empty_err = empty_union.resolve(&ConfigValue::Null).unwrap_err();
  assert_eq!(empty_err[0].message, "no union variant matched a null");
}

#[test]
fn enforces_max_schema_depth_and_large_one_of() {
  // Large one_of (1024 entries): hit (first, middle, last) and miss.
  let values: Vec<String> = (0..1024).map(|i| format!("variant_{i:04}")).collect();
  let one_of_schema = SchemaType::String { min_len: Some(1), max_len: Some(32), one_of: Some(values) };
  for probe in ["variant_0000", "variant_0512", "variant_1023"] {
    let val = ConfigValue::String(probe.into());
    assert!(one_of_schema.validate(&val).is_ok());
    assert_eq!(one_of_schema.resolve(&val), Ok(val));
  }
  let miss = ConfigValue::String("variant_9999".into());
  let miss_err = one_of_schema.validate(&miss).unwrap_err();
  assert!(miss_err.message.starts_with("value must be one of [\"variant_0000\""));
  assert_eq!(one_of_schema.validate_all(&miss).unwrap_err(), vec![miss_err.clone()]);
  assert_eq!(one_of_schema.resolve(&miss).unwrap_err(), vec![miss_err]);
}

fn tag_str(tags: &[&str]) -> SchemaType {
  SchemaType::String { min_len: None, max_len: None, one_of: Some(tags.iter().map(|s| (*s).into()).collect()) }
}

#[test]
fn tagged_union_64_variants_dispatch_and_errors() {
  let variants: Vec<SchemaType> = (0..64)
    .map(|i| {
      SchemaType::object()
        .field("env", tag_str(&["dev", "prod"]), true)
        .field("kind", tag_str(&[&format!("v{i:02}")]), true)
        .field("payload", u32::schema(), true)
        .field_with_default("retries", u16::schema(), ConfigValue::Int(i as i64))
        .build()
    })
    .collect();
  let union = SchemaType::Union { variants };

  for idx in [0usize, 31, 63] {
    let input =
      ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into())), ("kind".into(), ConfigValue::String(format!("v{idx:02}"))), ("payload".into(), ConfigValue::Int(idx as i64))]);
    assert!(union.validate(&input).is_ok());
    assert_eq!(union.validate_all(&input), Ok(()));
    let resolved = union.resolve(&input).expect("resolve tagged variant");
    assert_eq!(resolved.get("retries"), Some(&ConfigValue::Int(idx as i64)));
  }

  for bad in [
    ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into())), ("kind".into(), ConfigValue::String("v99".into())), ("payload".into(), ConfigValue::Int(1))]),
    ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into())), ("kind".into(), ConfigValue::Int(0)), ("payload".into(), ConfigValue::Int(1))]),
    ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into())), ("payload".into(), ConfigValue::Int(1))]),
    ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into())), ("kind".into(), ConfigValue::String("v63".into())), ("payload".into(), ConfigValue::String("bad".into()))]),
  ] {
    let err = union.validate(&bad).unwrap_err();
    assert!(err.message.starts_with("no union variant matched a object"));
    assert_eq!(union.validate_all(&bad).unwrap_err(), vec![err.clone()]);
    assert_eq!(union.resolve(&bad).unwrap_err(), vec![err]);
  }
}

#[test]
fn tagged_union_overlapping_tags_fallback_precedence_and_defaulted_optional_tags() {
  // Overlapping tags + fallback variant placed between tagged variants to verify declaration order.
  let union = SchemaType::Union {
    variants: vec![
      SchemaType::object().field("type", tag_str(&["shared"]), true).field("a", String::schema(), true).field_with_default("src", String::schema(), ConfigValue::String("v0".into())).build(),
      SchemaType::object().field("type", tag_str(&["shared"]), true).field("b", u32::schema(), true).field_with_default("src", String::schema(), ConfigValue::String("v1".into())).build(),
      SchemaType::object().field("fallback_only", bool::schema(), true).field_with_default("src", String::schema(), ConfigValue::String("v2_fallback".into())).lenient().build(),
      SchemaType::object().field("type", tag_str(&["later"]), true).field_with_default("src", String::schema(), ConfigValue::String("v3_later".into())).lenient().build(),
    ],
  };

  // Overlapping tag dispatches to v0 or v1 based on fields.
  let hit_v0 = ConfigValue::object(vec![("type".into(), ConfigValue::String("shared".into())), ("a".into(), ConfigValue::String("ok".into()))]);
  let hit_v1 = ConfigValue::object(vec![("type".into(), ConfigValue::String("shared".into())), ("b".into(), ConfigValue::Int(7))]);
  assert_eq!(union.resolve(&hit_v0).unwrap().get("src"), Some(&ConfigValue::String("v0".into())));
  assert_eq!(union.resolve(&hit_v1).unwrap().get("src"), Some(&ConfigValue::String("v1".into())));

  // Input matching both v2 (earlier fallback) and v3 (later tagged) must pick v2 in declaration order.
  let both_v2_v3 = ConfigValue::object(vec![("type".into(), ConfigValue::String("later".into())), ("fallback_only".into(), ConfigValue::Bool(true))]);
  let res_order = union.resolve(&both_v2_v3).expect("resolve declaration order");
  assert_eq!(res_order.get("src"), Some(&ConfigValue::String("v2_fallback".into())));

  // Defaulted and optional tag fields fall back safely and resolve defaults.
  let def_opt_union = SchemaType::Union {
    variants: vec![
      SchemaType::object().field("type", tag_str(&["explicit"]), true).field("x", u32::schema(), true).build(),
      SchemaType::object().field_with_default("type", tag_str(&["defaulted"]), ConfigValue::String("defaulted".into())).field("y", String::schema(), true).build(),
      SchemaType::object().field("type", tag_str(&["optional"]), false).field("z", bool::schema(), true).build(),
    ],
  };

  assert!(def_opt_union.validate(&ConfigValue::object(vec![("type".into(), ConfigValue::String("explicit".into())), ("x".into(), ConfigValue::Int(1))])).is_ok());
  assert_eq!(def_opt_union.resolve(&ConfigValue::object(vec![("y".into(), ConfigValue::String("hi".into()))])).unwrap().get("type"), Some(&ConfigValue::String("defaulted".into())));
  assert!(def_opt_union.validate(&ConfigValue::object(vec![("z".into(), ConfigValue::Bool(true))])).is_ok());
  assert!(def_opt_union.validate(&ConfigValue::object(vec![("type".into(), ConfigValue::String("optional".into())), ("z".into(), ConfigValue::Bool(false))])).is_ok());
  assert!(def_opt_union.validate(&ConfigValue::object(vec![("type".into(), ConfigValue::String("unknown".into()))])).is_err());
}

#[test]
fn undiscriminated_and_nested_tagged_unions() {
  let inner_union = SchemaType::Union {
    variants: vec![
      SchemaType::object().field("op", tag_str(&["read"]), true).field("path", String::schema(), true).build(),
      SchemaType::object().field("op", tag_str(&["write"]), true).field("bytes", u64::schema(), true).build(),
    ],
  };
  let outer_union = SchemaType::Union {
    variants: vec![
      SchemaType::object().field("kind", tag_str(&["ping"]), true).build(),
      inner_union.clone(),
      SchemaType::object().field("kind", tag_str(&["nested"]), true).field("action", inner_union, true).build(),
    ],
  };

  for ok in [
    ConfigValue::object(vec![("kind".into(), ConfigValue::String("ping".into()))]),
    ConfigValue::object(vec![("op".into(), ConfigValue::String("write".into())), ("bytes".into(), ConfigValue::Int(128))]),
    ConfigValue::object(vec![
      ("kind".into(), ConfigValue::String("nested".into())),
      ("action".into(), ConfigValue::object(vec![("op".into(), ConfigValue::String("read".into())), ("path".into(), ConfigValue::String("/etc".into()))])),
    ]),
  ] {
    assert!(outer_union.validate(&ok).is_ok());
    assert_eq!(outer_union.resolve(&ok), Ok(ok));
  }
  let bad_nested = ConfigValue::object(vec![("kind".into(), ConfigValue::String("nested".into())), ("action".into(), ConfigValue::object(vec![("op".into(), ConfigValue::String("delete".into()))]))]);
  let err = outer_union.validate(&bad_nested).unwrap_err();
  assert!(err.message.contains("$.action: no union variant matched a object"));

  // Undiscriminated object union (no one_of string fields at all).
  let undisc = SchemaType::Union {
    variants: vec![SchemaType::object().field("host", String::schema(), true).field("port", u16::schema(), true).build(), SchemaType::object().field("socket", String::schema(), true).build()],
  };
  assert!(undisc.validate(&ConfigValue::object(vec![("socket".into(), ConfigValue::String("/tmp/a.sock".into()))])).is_ok());
  assert!(undisc.validate(&ConfigValue::object(vec![("host".into(), ConfigValue::String("localhost".into())), ("port".into(), ConfigValue::Int(80))])).is_ok());
  assert!(undisc.validate(&ConfigValue::object(vec![("unknown".into(), ConfigValue::Bool(true))])).is_err());
}

#[test]
fn strict_and_lenient_large_object_field_validation() {
  for field_count in [16usize, 256] {
    let mut builder = SchemaType::object();
    let mut entries = Vec::with_capacity(field_count);
    for i in 0..field_count {
      let name = format!("f_{i:03}");
      builder = builder.field(&name, u32::schema(), i == 0);
      entries.push((name, ConfigValue::Int(i as i64)));
    }
    let strict_schema = builder.clone().build();
    let lenient_schema = builder.lenient().build();

    let valid = ConfigValue::object(entries.clone());
    assert!(strict_schema.validate(&valid).is_ok());
    assert_eq!(strict_schema.resolve(&valid), Ok(valid));

    // Single unknown field rejected in strict mode, accepted in lenient mode.
    let mut with_unknown = entries.clone();
    with_unknown.push(("unexpected_field".into(), ConfigValue::Bool(true)));
    let unknown_val = ConfigValue::object(with_unknown);
    let err = strict_schema.validate(&unknown_val).unwrap_err();
    assert_eq!(err.path, "$");
    assert_eq!(err.message, "unknown field \"unexpected_field\"");
    assert!(lenient_schema.validate(&unknown_val).is_ok());

    // Missing required field + bad value + multiple unknown fields preserve exact error order.
    let mut multi_bad = entries[1..].to_vec();
    multi_bad[0].1 = ConfigValue::String("not_a_number".into());
    multi_bad.push(("extra_a".into(), ConfigValue::Null));
    multi_bad.push(("extra_b".into(), ConfigValue::Int(1)));
    let multi_val = ConfigValue::object(multi_bad);
    let errs = strict_schema.validate_all(&multi_val).unwrap_err();
    assert_eq!(errs.len(), 4);
    assert_eq!(errs[0].message, "missing required field \"f_000\"");
    assert_eq!(errs[1].path, "$.f_001");
    assert_eq!(errs[1].message, "expected number, got string");
    assert_eq!(errs[2].message, "unknown field \"extra_a\"");
    assert_eq!(errs[3].message, "unknown field \"extra_b\"");
    assert_eq!(strict_schema.resolve(&multi_val).unwrap_err(), errs);
  }
}

#[test]
fn lazy_path_stack_and_custom_prefix_formatting() {
  let item_union = SchemaType::Union {
    variants: vec![
      SchemaType::object().field("tag", tag_str(&["a"]), true).field("count", u16::schema(), true).build(),
      SchemaType::object().field("tag", tag_str(&["b"]), true).field("label", String::schema(), true).build(),
    ],
  };
  let root = SchemaType::object().field("groups", SchemaType::Map { values: Box::new(SchemaType::Array { items: Box::new(item_union), max_items: None }) }, true).build();

  let bad = ConfigValue::object(vec![(
    "groups".into(),
    ConfigValue::object(vec![(
      "primary".into(),
      ConfigValue::Array(vec![
        ConfigValue::object(vec![("tag".into(), ConfigValue::String("b".into())), ("label".into(), ConfigValue::String("ok".into()))]),
        ConfigValue::object(vec![("tag".into(), ConfigValue::String("a".into())), ("count".into(), ConfigValue::Int(-3))]),
      ]),
    )]),
  )]);

  for prefix in ["$", "cfg.root", ""] {
    let errs = root.validate_all_at(&bad, prefix).unwrap_err();
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].path, format!("{prefix}.groups.primary[1]"));
    assert!(errs[0].message.contains(&format!("{prefix}.groups.primary[1].count: -3 is below the minimum 0")));
  }
  assert_eq!(root.resolve(&bad).unwrap_err()[0].path, "$.groups.primary[1]");
}

#[test]
fn exact_64bit_integer_and_float_bounds() {
  let check = |schema: &SchemaType, val: &ConfigValue, expect_ok: bool| {
    let one = schema.validate(val);
    assert_eq!(one.is_ok(), expect_ok, "unexpected validate result for {val:?}: {one:?}");
    let all = schema.validate_all(val);
    assert_eq!(all.is_ok(), expect_ok);
    let at = schema.validate_all_at(val, "$.num");
    assert_eq!(at.is_ok(), expect_ok);
    let res = schema.resolve(val);
    assert_eq!(res.is_ok(), expect_ok);
  };

  let pow53: i64 = 1_i64 << 53; // 9007199254740992
  let pow63_f: f64 = 9_223_372_036_854_775_808.0; // 2^63 (strictly > i64::MAX)
  let min_i64_f: f64 = -9_223_372_036_854_775_808.0; // -2^63 == i64::MIN
  let below_min_i64_f: f64 = -9_223_372_036_854_777_856.0; // -2^63 - 2048

  // i64::schema() rejects 2^63 and -2^63 - 2048 while accepting i64::MIN, i64::MAX, 42.0, -2^63.
  let i64_s = i64::schema();
  assert_eq!(i64_s.name(), "number");
  check(&i64_s, &ConfigValue::Int(i64::MIN), true);
  check(&i64_s, &ConfigValue::Int(i64::MAX), true);
  check(&i64_s, &ConfigValue::Float(42.0), true);
  check(&i64_s, &ConfigValue::Float(-0.0), true);
  check(&i64_s, &ConfigValue::Float(min_i64_f), true);
  check(&i64_s, &ConfigValue::Float(9_223_372_036_854_774_784.0), true);
  check(&i64_s, &ConfigValue::Float(pow63_f), false);
  check(&i64_s, &ConfigValue::Float(below_min_i64_f), false);
  check(&i64_s, &ConfigValue::Float(42.5), false);
  check(&i64_s, &ConfigValue::Float(f64::NAN), false);
  check(&i64_s, &ConfigValue::Float(f64::INFINITY), false);

  // isize::schema() rejects 2^63 and -2^63 - 2048 while accepting exact platform bounds.
  let isize_s = isize::schema();
  check(&isize_s, &ConfigValue::Int(isize::MIN as i64), true);
  check(&isize_s, &ConfigValue::Int(isize::MAX as i64), true);
  check(&isize_s, &ConfigValue::Float(42.0), true);
  check(&isize_s, &ConfigValue::Float(pow63_f), false);
  check(&isize_s, &ConfigValue::Float(below_min_i64_f), false);

  // u64::schema() and usize::schema() reject negative values and 2^63.
  for unsigned_s in [u64::schema(), usize::schema()] {
    check(&unsigned_s, &ConfigValue::Int(0), true);
    check(&unsigned_s, &ConfigValue::Float(-0.0), true);
    check(&unsigned_s, &ConfigValue::Float(42.0), true);
    check(&unsigned_s, &ConfigValue::Int(-1), false);
    check(&unsigned_s, &ConfigValue::Int(i64::MIN), false);
    check(&unsigned_s, &ConfigValue::Float(-1.0), false);
    check(&unsigned_s, &ConfigValue::Float(pow63_f), false);
  }
  check(&u64::schema(), &ConfigValue::Int(i64::MAX), true);
  check(&usize::schema(), &ConfigValue::Int(i64::try_from(usize::MAX).unwrap_or(i64::MAX)), true);

  // Custom bounded schemas at 2^53 reject 2^53 + 1 for both SchemaType::Integer and SchemaType::Number.
  let max_pow53_int = SchemaType::Integer { min: None, max: Some(pow53) };
  let max_pow53_num = SchemaType::Number { min: None, max: Some(pow53 as f64), integer: true };
  for schema in [&max_pow53_int, &max_pow53_num] {
    check(schema, &ConfigValue::Int(pow53), true);
    check(schema, &ConfigValue::Float(pow53 as f64), true);
    check(schema, &ConfigValue::Int(pow53 + 1), false);
    check(schema, &ConfigValue::Int(i64::MAX), false);
  }

  // Exact odd integer bound above 2^53 (unrepresentable in f64).
  let exact_odd = SchemaType::Integer { min: Some(pow53 + 1), max: Some(pow53 + 1) };
  check(&exact_odd, &ConfigValue::Int(pow53 + 1), true);
  check(&exact_odd, &ConfigValue::Int(pow53), false);
  check(&exact_odd, &ConfigValue::Int(pow53 + 2), false);
  check(&exact_odd, &ConfigValue::Float(pow53 as f64), false);
  check(&exact_odd, &ConfigValue::Float((pow53 + 2) as f64), false);

  // Fractional float bounds compare accurately against integers.
  let frac_bounds = SchemaType::Number { min: Some(-0.5), max: Some(0.5), integer: false };
  check(&frac_bounds, &ConfigValue::Int(0), true);
  check(&frac_bounds, &ConfigValue::Int(-1), false);
  check(&frac_bounds, &ConfigValue::Int(1), false);
}

#[test]
fn resolve_build_on_write_partial_and_full_array_map_and_object_updates() {
  let item = SchemaType::object().field("id", String::schema(), true).field_with_default("enabled", bool::schema(), ConfigValue::Bool(true)).build();
  let arr_schema = SchemaType::Array { items: Box::new(item.clone()), max_items: None };

  let populated = |id: &str| ConfigValue::object(vec![("id".into(), ConfigValue::String(id.into())), ("enabled".into(), ConfigValue::Bool(false))]);
  let omitted = |id: &str| ConfigValue::object(vec![("id".into(), ConfigValue::String(id.into()))]);

  // Array: no-op, first-only, middle-only, last-only, alternating, full.
  for (case, expected_flags) in [
    (vec![populated("a"), populated("b"), populated("c")], vec![false, false, false]),
    (vec![omitted("a"), populated("b"), populated("c")], vec![true, false, false]),
    (vec![populated("a"), omitted("b"), populated("c")], vec![false, true, false]),
    (vec![populated("a"), populated("b"), omitted("c")], vec![false, false, true]),
    (vec![omitted("a"), populated("b"), omitted("c"), populated("d")], vec![true, false, true, false]),
    (vec![omitted("a"), omitted("b"), omitted("c")], vec![true, true, true]),
  ] {
    let val = ConfigValue::Array(case);
    let res = arr_schema.resolve(&val).expect("schema array resolve");
    let flags: Vec<bool> = res.as_array().unwrap().iter().map(|v| matches!(v.get("enabled"), Some(ConfigValue::Bool(true)))).collect();
    assert_eq!(flags, expected_flags);
  }

  // Map: no-op, first-only, middle-only, last-only, full; verify key order and hash lookup.
  let map_schema = SchemaType::Map { values: Box::new(item.clone()) };
  for (case, expected_flags) in [
    (vec![("z".into(), populated("z")), ("a".into(), populated("a")), ("m".into(), populated("m"))], vec![false, false, false]),
    (vec![("z".into(), omitted("z")), ("a".into(), populated("a")), ("m".into(), populated("m"))], vec![true, false, false]),
    (vec![("z".into(), populated("z")), ("a".into(), omitted("a")), ("m".into(), populated("m"))], vec![false, true, false]),
    (vec![("z".into(), populated("z")), ("a".into(), populated("a")), ("m".into(), omitted("m"))], vec![false, false, true]),
    (vec![("z".into(), omitted("z")), ("a".into(), omitted("a")), ("m".into(), omitted("m"))], vec![true, true, true]),
  ] {
    let val = ConfigValue::object(case);
    let res = map_schema.resolve(&val).expect("schema map resolve");
    let keys: Vec<&str> = res.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, vec!["z", "a", "m"]);
    let flags: Vec<bool> = ["z", "a", "m"].iter().map(|k| matches!(res.get(k).unwrap().get("enabled"), Some(ConfigValue::Bool(true)))).collect();
    assert_eq!(flags, expected_flags);
  }

  // Object: no-op, in-place-only, append-only, mixed in-place + append; verify exact order & lookups.
  let obj_schema = SchemaType::object()
    .field("zebra", item.clone(), true)
    .field("alpha", item, true)
    .field_with_default("beta_def", u16::schema(), ConfigValue::Int(80))
    .field_with_default("gamma_def", String::schema(), ConfigValue::String("ok".into()))
    .build();

  let obj_cases = [
    (
      vec![("zebra".into(), populated("z")), ("alpha".into(), populated("a")), ("gamma_def".into(), ConfigValue::String("g".into())), ("beta_def".into(), ConfigValue::Int(90))],
      vec!["zebra", "alpha", "gamma_def", "beta_def"],
    ),
    (
      vec![("zebra".into(), omitted("z")), ("alpha".into(), populated("a")), ("gamma_def".into(), ConfigValue::String("g".into())), ("beta_def".into(), ConfigValue::Int(90))],
      vec!["zebra", "alpha", "gamma_def", "beta_def"],
    ),
    (vec![("zebra".into(), populated("z")), ("alpha".into(), populated("a"))], vec!["zebra", "alpha", "beta_def", "gamma_def"]),
    (vec![("zebra".into(), omitted("z")), ("alpha".into(), omitted("a"))], vec!["zebra", "alpha", "beta_def", "gamma_def"]),
  ];
  for (entries, expected_keys) in obj_cases {
    let val = ConfigValue::object(entries);
    let res = obj_schema.resolve(&val).expect("schema obj resolve");
    let keys: Vec<&str> = res.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, expected_keys);
    for k in &expected_keys {
      assert!(res.get(k).is_some(), "missing lookup for {k}");
    }
  }

  // Failure after partial update reports errors.
  let bad_arr = ConfigValue::Array(vec![omitted("a"), ConfigValue::object(vec![])]);
  let arr_errs = arr_schema.resolve(&bad_arr).unwrap_err();
  assert_eq!(arr_errs[0].path, "$[1]");
  assert!(arr_errs[0].message.contains("missing required field \"id\""));

  let bad_obj = ConfigValue::object(vec![("zebra".into(), omitted("z")), ("alpha".into(), populated("a")), ("unknown".into(), ConfigValue::Bool(true))]);
  let obj_errs = obj_schema.resolve(&bad_obj).unwrap_err();
  assert_eq!(obj_errs[0].path, "$");
  assert_eq!(obj_errs[0].message, "unknown field \"unknown\"");
}

#[test]
fn resolves_deeply_nested_static_defaults() {
  let retry = SchemaType::object()
    .field_with_default("maxRetries", u32::schema(), ConfigValue::Int(3))
    .field_with_default("backoff", SchemaType::Number { min: Some(1.0), max: None, integer: false }, ConfigValue::Float(1.5))
    .build();
  let tls = SchemaType::object().field_with_default("enabled", bool::schema(), ConfigValue::Bool(true)).field_with_default("retry", retry.clone(), ConfigValue::object(vec![])).build();
  let root = SchemaType::object()
    .field("name", String::schema(), true)
    .field_with_default("tls", tls, ConfigValue::object(vec![]))
    .field("opt_retry", SchemaType::Optional { inner: Box::new(retry.clone()) }, false)
    .with_default(ConfigValue::object(vec![]))
    .field_with_default("mode", SchemaType::Union { variants: vec![String::schema(), retry] }, ConfigValue::object(vec![]))
    .build();

  let input = ConfigValue::object(vec![("name".into(), ConfigValue::String("svc".into()))]);
  let actual = root.resolve(&input).expect("schema resolve nested defaults");
  assert_eq!(actual.get("tls").unwrap().get("enabled"), Some(&ConfigValue::Bool(true)));
  assert_eq!(actual.get("tls").unwrap().get("retry").unwrap().get("maxRetries"), Some(&ConfigValue::Int(3)));
  assert_eq!(actual.get("tls").unwrap().get("retry").unwrap().get("backoff"), Some(&ConfigValue::Float(1.5)));
  assert_eq!(actual.get("opt_retry").unwrap().get("maxRetries"), Some(&ConfigValue::Int(3)));
  assert_eq!(actual.get("mode").unwrap().get("backoff"), Some(&ConfigValue::Float(1.5)));

  // Explicit null on optional field still preserves null rather than inserting default.
  let with_null = ConfigValue::object(vec![("name".into(), ConfigValue::String("svc".into())), ("opt_retry".into(), ConfigValue::Null)]);
  assert_eq!(root.resolve(&with_null).unwrap().get("opt_retry"), Some(&ConfigValue::Null));
}

#[test]
fn handles_invalid_static_defaults_when_supplied_or_omitted() {
  let inner_bad = SchemaType::object().field_with_default("port", u16::schema(), ConfigValue::Int(-1)).build();
  let schema = SchemaType::object()
    .field_with_default("ok_field", String::schema(), ConfigValue::String("good".into()))
    .field_with_default("bad_scalar", u16::schema(), ConfigValue::Int(-42))
    .field_with_default("bad_nested", inner_bad, ConfigValue::object(vec![]))
    .build();

  // Supplying the invalid-default fields allows valid inputs to pass while still applying ok_field.
  let supplied = ConfigValue::object(vec![("bad_scalar".into(), ConfigValue::Int(8080)), ("bad_nested".into(), ConfigValue::object(vec![("port".into(), ConfigValue::Int(443))]))]);
  let ok = schema.resolve(&supplied).expect("schema resolve with supplied fields");
  assert_eq!(ok.get("ok_field"), Some(&ConfigValue::String("good".into())));

  // Omitting invalid-default fields reports exact runtime error paths and messages.
  let omitted = ConfigValue::object(vec![]);
  let errs = schema.resolve(&omitted).unwrap_err();
  assert!(errs.iter().any(|e| e.path == "$.bad_scalar" && e.message.contains("below the minimum")));
  assert!(errs.iter().any(|e| e.path == "$.bad_nested.port" && e.message.contains("below the minimum")));
}

#[test]
fn enforces_max_schema_depth_on_nested_defaults() {
  let wrap_arrays = |mut s: SchemaType, mut v: ConfigValue, levels: usize| {
    for _ in 0..levels {
      s = SchemaType::Array { items: Box::new(s), max_items: None };
      v = ConfigValue::Array(vec![v]);
    }
    (s, v)
  };

  // Nested static default (depth = 1): outer omits `inner` -> `{ leaf: 42 }`.
  let inner = SchemaType::object().field_with_default("leaf", u32::schema(), ConfigValue::Int(42)).build();
  let outer = SchemaType::object().field_with_default("inner", inner.clone(), ConfigValue::object(vec![])).build();

  // At MAX_SCHEMA_DEPTH - 3 arrays: outer at d=125, inner at 126, leaf at 127 (< 128) -> OK.
  let (ok_s, ok_v) = wrap_arrays(outer.clone(), ConfigValue::object(vec![]), MAX_SCHEMA_DEPTH - 3);
  assert!(ok_s.resolve(&ok_v).is_ok());

  // At MAX_SCHEMA_DEPTH - 2 arrays: outer at d=126, inner at 127, leaf at 128 (>= 128) -> Err.
  let (edge_s, edge_v) = wrap_arrays(outer.clone(), ConfigValue::object(vec![]), MAX_SCHEMA_DEPTH - 2);
  let edge_err = edge_s.resolve(&edge_v).unwrap_err();
  assert!(edge_err[0].path.ends_with(".inner.leaf"), "unexpected path: {:?}", edge_err);
  assert!(edge_err[0].message.contains("nesting depth exceeded"));

  // At MAX_SCHEMA_DEPTH - 1 arrays: outer at d=127, inner at 128 (>= 128) -> Err.
  let (deep_s, deep_v) = wrap_arrays(outer, ConfigValue::object(vec![]), MAX_SCHEMA_DEPTH - 1);
  assert!(deep_s.resolve(&deep_v).is_err());

  // Union-wrapped nested static default (depth = 2): outer omits `choice` -> Union -> inner -> leaf.
  let union_outer = SchemaType::object().field_with_default("choice", SchemaType::Union { variants: vec![String::schema(), inner] }, ConfigValue::object(vec![])).build();
  let (u_ok_s, u_ok_v) = wrap_arrays(union_outer.clone(), ConfigValue::object(vec![]), MAX_SCHEMA_DEPTH - 4);
  assert!(u_ok_s.resolve(&u_ok_v).is_ok());

  let (u_err_s, u_err_v) = wrap_arrays(union_outer, ConfigValue::object(vec![]), MAX_SCHEMA_DEPTH - 3);
  assert!(u_err_s.resolve(&u_err_v).is_err());
}

#[test]
fn resolve_map_hash_index_preservation_at_and_above_threshold() {
  let item = SchemaType::object().field("id", String::schema(), true).field_with_default("enabled", bool::schema(), ConfigValue::Bool(true)).build();
  let map_schema = SchemaType::Map { values: Box::new(item) };

  let populated = |id: &str| ConfigValue::object(vec![("id".into(), ConfigValue::String(id.into())), ("enabled".into(), ConfigValue::Bool(false))]);
  let omitted = |id: &str| ConfigValue::object(vec![("id".into(), ConfigValue::String(id.into()))]);

  for count in [8usize, 9, 16] {
    let keys: Vec<String> = (0..count).map(|i| format!("k_{i:02}")).collect();
    let patterns: Vec<Vec<usize>> = vec![
      vec![],               // unchanged (borrowed/CoW)
      vec![0],              // first key only
      vec![count / 2],      // middle key
      vec![7, count - 1],   // threshold boundary + tail
      (0..count).collect(), // all keys mutated
    ];

    for mutated_indices in patterns {
      let entries: Vec<(String, ConfigValue)> = keys.iter().enumerate().map(|(i, k)| (k.clone(), if mutated_indices.contains(&i) { omitted(k) } else { populated(k) })).collect();
      let input = ConfigValue::object(entries);
      let input_snapshot = input.clone();

      let mut resolved = map_schema.resolve(&input).expect("resolve hash-indexed map");
      assert_eq!(input, input_snapshot);

      let resolved_keys: Vec<&str> = resolved.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
      assert_eq!(resolved_keys, keys.iter().map(String::as_str).collect::<Vec<_>>());
      assert_eq!(resolved.get("__missing__"), None);

      for (i, k) in keys.iter().enumerate() {
        let expected_enabled = mutated_indices.contains(&i);
        let entry = resolved.get(k).expect("key lookup after map resolve");
        assert_eq!(entry.get("id"), Some(&ConfigValue::String(k.clone())));
        assert_eq!(entry.get("enabled"), Some(&ConfigValue::Bool(expected_enabled)));
      }

      // Verify cloned hash index supports post-resolution get_mut, insert, and swap-remove.
      let obj = resolved.as_object_mut().unwrap();
      let last_key = keys[count - 1].clone();
      *obj.get_mut(&last_key).expect("get_mut tail key") = ConfigValue::Int(999);
      assert_eq!(obj.get(&last_key), Some(&ConfigValue::Int(999)));

      assert!(obj.remove(&keys[0]).is_some());
      assert!(!obj.contains_key(&keys[0]));
      assert_eq!(obj.get(&keys[0]), None);
      // Tail key swapped into index 0 must remain indexed and retrievable.
      assert_eq!(obj.as_slice()[0].0, last_key);
      assert_eq!(obj.get(&last_key), Some(&ConfigValue::Int(999)));

      obj.insert("fresh_key", ConfigValue::Bool(true));
      assert_eq!(obj.get("fresh_key"), Some(&ConfigValue::Bool(true)));
      assert_eq!(input.get(&keys[0]).unwrap().get("id"), Some(&ConfigValue::String(keys[0].clone())));
    }

    // Error after partial CoW mutation reports the failing key path cleanly.
    let mut bad_entries: Vec<(String, ConfigValue)> = keys.iter().enumerate().map(|(i, k)| (k.clone(), if i == 0 { omitted(k) } else { populated(k) })).collect();
    bad_entries[count - 1].1 = ConfigValue::object(vec![]);
    let errs = map_schema.resolve(&ConfigValue::object(bad_entries)).unwrap_err();
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].path, format!("$.{}", keys[count - 1]));
    assert!(errs[0].message.contains("missing required field \"id\""));
  }
}

#[test]
fn resolve_object_hash_index_updates_and_appends_at_and_above_threshold() {
  let item = SchemaType::object().field("id", String::schema(), true).field_with_default("enabled", bool::schema(), ConfigValue::Bool(true)).build();
  let populated = |id: &str| ConfigValue::object(vec![("id".into(), ConfigValue::String(id.into())), ("enabled".into(), ConfigValue::Bool(false))]);
  let omitted = |id: &str| ConfigValue::object(vec![("id".into(), ConfigValue::String(id.into()))]);

  // Exercise exact threshold (8+0, 8+2), above threshold (9+0, 9+3), and crossing below->above (6+3).
  for (present_count, append_count) in [(8usize, 0usize), (8, 2), (9, 0), (9, 3), (6, 3)] {
    let mut builder = SchemaType::object();
    let present_keys: Vec<String> = (0..present_count).map(|i| format!("p_{i:02}")).collect();
    let default_keys: Vec<String> = (0..append_count).map(|i| format!("d_{i:02}")).collect();
    for k in &present_keys {
      builder = builder.field(k, item.clone(), true);
    }
    for (i, k) in default_keys.iter().enumerate() {
      builder = builder.field_with_default(k, item.clone(), ConfigValue::object(vec![("id".into(), ConfigValue::String(format!("def_{i}")))]));
    }
    let schema = builder.build();

    // Test all 4 paths: (update_present, omit_defaults) = unchanged, update-only, append-only, mixed.
    for (update_present, omit_defaults) in [(false, false), (true, false), (false, true), (true, true)] {
      let mut entries: Vec<(String, ConfigValue)> = present_keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
          let use_omitted = update_present && (i == 0 || i == present_count / 2 || i == present_count - 1);
          (k.clone(), if use_omitted { omitted(k) } else { populated(k) })
        })
        .collect();
      if !omit_defaults {
        for k in &default_keys {
          entries.push((k.clone(), populated(k)));
        }
      }
      let input = ConfigValue::object(entries);
      let input_snapshot = input.clone();

      let mut resolved = schema.resolve(&input).expect("resolve hash-indexed object");
      assert_eq!(input, input_snapshot);

      let expected_keys: Vec<String> = present_keys.iter().chain(default_keys.iter()).cloned().collect();
      let actual_keys: Vec<&str> = resolved.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
      assert_eq!(actual_keys, expected_keys.iter().map(String::as_str).collect::<Vec<_>>());
      assert_eq!(resolved.get("__missing__"), None);

      for (i, k) in present_keys.iter().enumerate() {
        let expect_updated = update_present && (i == 0 || i == present_count / 2 || i == present_count - 1);
        let entry = resolved.get(k).expect("lookup present key");
        assert_eq!(entry.get("id"), Some(&ConfigValue::String(k.clone())));
        assert_eq!(entry.get("enabled"), Some(&ConfigValue::Bool(expect_updated)));
      }
      for (i, k) in default_keys.iter().enumerate() {
        let entry = resolved.get(k).expect("lookup defaulted key");
        if omit_defaults {
          assert_eq!(entry.get("id"), Some(&ConfigValue::String(format!("def_{i}"))));
          assert_eq!(entry.get("enabled"), Some(&ConfigValue::Bool(true)));
        } else {
          assert_eq!(entry.get("id"), Some(&ConfigValue::String(k.clone())));
          assert_eq!(entry.get("enabled"), Some(&ConfigValue::Bool(false)));
        }
      }

      // Verify post-resolution hash-index consistency on updated and newly appended keys.
      let obj = resolved.as_object_mut().unwrap();
      let tail_key = expected_keys.last().unwrap().clone();
      *obj.get_mut(&present_keys[0]).expect("get_mut first key") = ConfigValue::Int(111);
      *obj.get_mut(&tail_key).expect("get_mut tail key") = ConfigValue::Int(222);
      assert_eq!(obj.get(&present_keys[0]), Some(&ConfigValue::Int(111)));
      assert_eq!(obj.get(&tail_key), Some(&ConfigValue::Int(222)));

      assert_eq!(obj.remove(&present_keys[0]), Some(ConfigValue::Int(111)));
      assert!(!obj.contains_key(&present_keys[0]));
      assert_eq!(obj.as_slice()[0].0, tail_key);
      assert_eq!(obj.get(&tail_key), Some(&ConfigValue::Int(222)));

      obj.insert("post_resolve", ConfigValue::Bool(true));
      assert_eq!(obj.get("post_resolve"), Some(&ConfigValue::Bool(true)));
    }
  }
}

#[test]
fn validates_and_resolves_number_with_nan_bounds() {
  let check_all = |schema: &SchemaType, val: &ConfigValue, expect_ok: bool| {
    assert_eq!(schema.validate(val).is_ok(), expect_ok, "validate mismatch for {schema:?} on {val:?}");
    assert_eq!(schema.validate_all(val).is_ok(), expect_ok, "validate_all mismatch for {schema:?} on {val:?}");
    assert_eq!(schema.validate_all_at(val, "$.n").is_ok(), expect_ok, "validate_all_at mismatch for {schema:?} on {val:?}");
    assert_eq!(schema.resolve(val).is_ok(), expect_ok, "resolve mismatch for {schema:?} on {val:?}");
  };

  let nan_min = SchemaType::Number { min: Some(f64::NAN), max: None, integer: false };
  let nan_max = SchemaType::Number { min: None, max: Some(f64::NAN), integer: false };
  let nan_both = SchemaType::Number { min: Some(f64::NAN), max: Some(f64::NAN), integer: false };
  let nan_both_int = SchemaType::Number { min: Some(f64::NAN), max: Some(f64::NAN), integer: true };

  // Pure NaN bounds accept finite ints and floats without panicking, while still rejecting non-finite values.
  for schema in [&nan_min, &nan_max, &nan_both] {
    for finite in [ConfigValue::Int(i64::MIN), ConfigValue::Int(0), ConfigValue::Int(i64::MAX), ConfigValue::Float(-1.5), ConfigValue::Float(0.0), ConfigValue::Float(42.25)] {
      check_all(schema, &finite, true);
    }
    for non_finite in [ConfigValue::Float(f64::NAN), ConfigValue::Float(f64::INFINITY), ConfigValue::Float(f64::NEG_INFINITY)] {
      check_all(schema, &non_finite, false);
      assert!(schema.validate(&non_finite).unwrap_err().message.contains("expected finite number"));
    }
    let json = schema.to_json_schema(None, None);
    assert_eq!(json.get("minimum"), None);
    assert_eq!(json.get("maximum"), None);
  }

  // Integer mode with NaN bounds still enforces integrality on floats and rejects non-finite floats.
  check_all(&nan_both_int, &ConfigValue::Int(42), true);
  check_all(&nan_both_int, &ConfigValue::Float(42.0), true);
  check_all(&nan_both_int, &ConfigValue::Float(1.5), false);
  assert!(nan_both_int.validate(&ConfigValue::Float(1.5)).unwrap_err().message.contains("expected integer"));
  check_all(&nan_both_int, &ConfigValue::Float(f64::NAN), false);

  // Mixed NaN + finite bounds still enforce the finite bound on both Int (check_int) and Float (check_float).
  let nan_min_finite_max = SchemaType::Number { min: Some(f64::NAN), max: Some(10.0), integer: false };
  check_all(&nan_min_finite_max, &ConfigValue::Int(-100), true);
  check_all(&nan_min_finite_max, &ConfigValue::Int(10), true);
  check_all(&nan_min_finite_max, &ConfigValue::Int(11), false);
  check_all(&nan_min_finite_max, &ConfigValue::Float(10.0), true);
  check_all(&nan_min_finite_max, &ConfigValue::Float(10.5), false);
  check_all(&nan_min_finite_max, &ConfigValue::Float(f64::NAN), false);
  assert_eq!(nan_min_finite_max.to_json_schema(None, None).get("minimum"), None);
  assert_eq!(nan_min_finite_max.to_json_schema(None, None).get("maximum"), Some(&ConfigValue::Float(10.0)));

  let finite_min_nan_max = SchemaType::Number { min: Some(0.0), max: Some(f64::NAN), integer: false };
  check_all(&finite_min_nan_max, &ConfigValue::Int(-1), false);
  check_all(&finite_min_nan_max, &ConfigValue::Int(0), true);
  check_all(&finite_min_nan_max, &ConfigValue::Int(100), true);
  check_all(&finite_min_nan_max, &ConfigValue::Float(-0.5), false);
  check_all(&finite_min_nan_max, &ConfigValue::Float(0.0), true);
  check_all(&finite_min_nan_max, &ConfigValue::Float(f64::NAN), false);
  assert_eq!(finite_min_nan_max.to_json_schema(None, None).get("minimum"), Some(&ConfigValue::Float(0.0)));
  assert_eq!(finite_min_nan_max.to_json_schema(None, None).get("maximum"), None);
}
