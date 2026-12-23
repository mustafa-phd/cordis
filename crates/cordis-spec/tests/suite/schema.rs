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
fn compiled_schema_matches_schema_type_on_nested_defaults() {
  let endpoint = SchemaType::object().field("url", String::schema(), true).field_with_default("timeoutMs", u32::schema(), ConfigValue::Int(5000)).build();
  let schema = SchemaType::object()
    .field_with_default("host", String::schema(), ConfigValue::String("127.0.0.1".into()))
    .field("endpoints", SchemaType::Array { items: Box::new(endpoint.clone()), max_items: Some(4) }, true)
    .field("services", SchemaType::Map { values: Box::new(endpoint) }, true)
    .field("note", SchemaType::Optional { inner: Box::new(String::schema()) }, false)
    .build();
  let compiled: cordis_spec::CompiledSchema = schema.compile();

  let input = ConfigValue::object(vec![
    ("endpoints".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("url".into(), ConfigValue::String("https://a.test".into()))])])),
    ("services".into(), ConfigValue::object(vec![("svc".into(), ConfigValue::object(vec![("url".into(), ConfigValue::String("https://s.test".into()))]))])),
  ]);
  let resolved = compiled.resolve(&input).expect("compiled resolve");
  assert_eq!(resolved, schema.resolve(&input).expect("schema resolve"));
  assert_eq!(resolved.get("host"), Some(&ConfigValue::String("127.0.0.1".into())));
  assert_eq!(resolved.get("endpoints").unwrap().as_array().unwrap()[0].get("timeoutMs"), Some(&ConfigValue::Int(5000)));
  assert_eq!(resolved.get("services").unwrap().get("svc").unwrap().get("timeoutMs"), Some(&ConfigValue::Int(5000)));

  // Already-populated input preserves exact values and field ordering without cloning regressions.
  let populated = compiled.resolve(&input).unwrap();
  assert_eq!(compiled.resolve(&populated), schema.resolve(&populated));
  assert_eq!(compiled.validate(&populated), schema.validate(&populated));
  assert_eq!(compiled.validate_all(&populated), schema.validate_all(&populated));

  // Invalid input produces identical multi-error diagnostics and paths.
  let bad = ConfigValue::object(vec![
    ("endpoints".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("url".into(), ConfigValue::Int(1))])])),
    ("services".into(), ConfigValue::object(vec![("svc".into(), ConfigValue::object(vec![]))])),
    ("extra".into(), ConfigValue::Bool(true)),
  ]);
  assert_eq!(compiled.validate(&bad), schema.validate(&bad));
  assert_eq!(compiled.validate_all(&bad), schema.validate_all(&bad));
  assert_eq!(compiled.validate_all_at(&bad, "$.root"), schema.validate_all_at(&bad, "$.root"));
  assert_eq!(compiled.resolve(&bad), schema.resolve(&bad));
}

#[test]
fn union_structural_prefilter_mixed_variants_and_failure_diagnostics_parity() {
  let v_defaulted_req = SchemaType::object().field_with_default("a_default", u16::schema(), ConfigValue::Int(80)).field("z_required", String::schema(), true).build();
  let v_other_obj = SchemaType::object().field("token", String::schema(), true).field_with_default("ttl", u32::schema(), ConfigValue::Int(60)).build();
  let v_opt_num = SchemaType::Optional { inner: Box::new(SchemaType::Number { min: Some(1.0), max: Some(10.0), integer: true }) };
  let v_arr = SchemaType::Array { items: Box::new(String::schema()), max_items: Some(2) };
  let union = SchemaType::Union { variants: vec![v_defaulted_req, v_other_obj, v_opt_num, v_arr] };
  let compiled = union.compile();

  // Matches second variant even though first variant has an alphabetically earlier default field.
  let tok = ConfigValue::object(vec![("token".into(), ConfigValue::String("xyz".into()))]);
  let resolved = union.resolve(&tok).expect("union resolve token");
  assert_eq!(compiled.resolve(&tok).expect("compiled union resolve token"), resolved);
  assert_eq!(resolved.get("ttl"), Some(&ConfigValue::Int(60)));
  assert_eq!(resolved.get("a_default"), None);

  // Null matches Optional variant via kind bucket without cloning.
  assert_eq!(union.resolve(&ConfigValue::Null), Ok(ConfigValue::Null));
  assert_eq!(compiled.resolve(&ConfigValue::Null), Ok(ConfigValue::Null));

  // Valid array within max_items matches fourth variant; oversized array fails all variants identically.
  let ok_arr = ConfigValue::Array(vec![ConfigValue::String("a".into())]);
  assert_eq!(compiled.resolve(&ok_arr), union.resolve(&ok_arr));
  let too_long = ConfigValue::Array(vec![ConfigValue::String("a".into()), ConfigValue::String("b".into()), ConfigValue::String("c".into())]);
  assert_eq!(compiled.validate_all(&too_long), union.validate_all(&too_long));
  assert_eq!(compiled.resolve(&too_long), union.resolve(&too_long));

  // Total mismatch on object with nested type error and unknown field produces identical diagnostics.
  let bad_obj = ConfigValue::object(vec![("z_required".into(), ConfigValue::Int(99))]);
  assert_eq!(compiled.validate(&bad_obj), union.validate(&bad_obj));
  assert_eq!(compiled.validate_all(&bad_obj), union.validate_all(&bad_obj));
  assert_eq!(compiled.resolve(&bad_obj), union.resolve(&bad_obj));
  let err_msg = &union.resolve(&bad_obj).unwrap_err()[0].message;
  assert!(err_msg.contains("$.z_required: expected string, got number"), "unexpected: {err_msg}");
  assert!(err_msg.contains("missing required field \"token\""), "unexpected: {err_msg}");

  // Union variant whose only failure is an invalid default still fails instead of silently accepting.
  let bad_def_union = SchemaType::Union { variants: vec![SchemaType::object().field_with_default("port", u16::schema(), ConfigValue::Int(-5)).build(), SchemaType::Boolean] };
  let bad_def_compiled = bad_def_union.compile();
  let empty = ConfigValue::object(vec![]);
  let u_errs = bad_def_union.resolve(&empty).unwrap_err();
  let c_errs = bad_def_compiled.resolve(&empty).unwrap_err();
  assert_eq!(c_errs, u_errs);
  assert!(u_errs[0].message.contains("below the minimum"), "unexpected: {u_errs:?}");

  // Empty union fails identically.
  let empty_union = SchemaType::Union { variants: vec![] };
  assert_eq!(empty_union.compile().resolve(&ConfigValue::Null), empty_union.resolve(&ConfigValue::Null));
}

#[test]
fn compiled_schema_enforces_max_schema_depth_and_large_one_of_parity() {
  // MAX_SCHEMA_DEPTH parity (both below and above limit).
  let mut ok_schema = SchemaType::object().field_with_default("v", u32::schema(), ConfigValue::Int(42)).build();
  let mut ok_val = ConfigValue::object(vec![]);
  for _ in 0..(MAX_SCHEMA_DEPTH - 2) {
    ok_schema = SchemaType::Array { items: Box::new(ok_schema), max_items: None };
    ok_val = ConfigValue::Array(vec![ok_val]);
  }
  assert_eq!(ok_schema.compile().resolve(&ok_val), ok_schema.resolve(&ok_val));

  let too_deep_schema = SchemaType::Array { items: Box::new(SchemaType::Array { items: Box::new(ok_schema), max_items: None }), max_items: None };
  let too_deep_val = ConfigValue::Array(vec![ConfigValue::Array(vec![ok_val])]);
  let too_deep_compiled = too_deep_schema.compile();
  assert_eq!(too_deep_compiled.validate(&too_deep_val), too_deep_schema.validate(&too_deep_val));
  assert_eq!(too_deep_compiled.validate_all(&too_deep_val), too_deep_schema.validate_all(&too_deep_val));
  assert_eq!(too_deep_compiled.resolve(&too_deep_val), too_deep_schema.resolve(&too_deep_val));

  // Large one_of (1024 entries): exact parity on hit (first, middle, last) and miss.
  let values: Vec<String> = (0..1024).map(|i| format!("variant_{i:04}")).collect();
  let one_of_schema = SchemaType::String { min_len: Some(1), max_len: Some(32), one_of: Some(values) };
  let compiled = one_of_schema.compile();
  for probe in ["variant_0000", "variant_0512", "variant_1023"] {
    let val = ConfigValue::String(probe.into());
    assert!(one_of_schema.validate(&val).is_ok());
    assert!(compiled.validate(&val).is_ok());
    assert_eq!(compiled.resolve(&val), Ok(val));
  }
  let miss = ConfigValue::String("variant_9999".into());
  assert_eq!(compiled.validate(&miss), one_of_schema.validate(&miss));
  assert_eq!(compiled.validate_all(&miss), one_of_schema.validate_all(&miss));
  assert_eq!(compiled.resolve(&miss), one_of_schema.resolve(&miss));
}

fn tag_str(tags: &[&str]) -> SchemaType {
  SchemaType::String { min_len: None, max_len: None, one_of: Some(tags.iter().map(|s| (*s).into()).collect()) }
}

#[test]
fn tagged_union_64_variants_discriminator_dispatch_and_error_parity() {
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
  let compiled = union.compile();

  for idx in [0usize, 31, 63] {
    let input =
      ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into())), ("kind".into(), ConfigValue::String(format!("v{idx:02}"))), ("payload".into(), ConfigValue::Int(idx as i64))]);
    assert!(compiled.validate(&input).is_ok());
    assert_eq!(compiled.validate_all(&input), Ok(()));
    let resolved = compiled.resolve(&input).expect("resolve tagged variant");
    assert_eq!(resolved, union.resolve(&input).expect("schema resolve tagged variant"));
    assert_eq!(resolved.get("retries"), Some(&ConfigValue::Int(idx as i64)));
  }

  for bad in [
    ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into())), ("kind".into(), ConfigValue::String("v99".into())), ("payload".into(), ConfigValue::Int(1))]),
    ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into())), ("kind".into(), ConfigValue::Int(0)), ("payload".into(), ConfigValue::Int(1))]),
    ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into())), ("payload".into(), ConfigValue::Int(1))]),
    ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into())), ("kind".into(), ConfigValue::String("v63".into())), ("payload".into(), ConfigValue::String("bad".into()))]),
  ] {
    assert_eq!(compiled.validate(&bad), union.validate(&bad));
    assert_eq!(compiled.validate_all(&bad), union.validate_all(&bad));
    assert_eq!(compiled.resolve(&bad), union.resolve(&bad));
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
  let compiled = union.compile();

  // Overlapping tag dispatches to v0 or v1 based on fields.
  let hit_v0 = ConfigValue::object(vec![("type".into(), ConfigValue::String("shared".into())), ("a".into(), ConfigValue::String("ok".into()))]);
  let hit_v1 = ConfigValue::object(vec![("type".into(), ConfigValue::String("shared".into())), ("b".into(), ConfigValue::Int(7))]);
  assert_eq!(compiled.resolve(&hit_v0), union.resolve(&hit_v0));
  assert_eq!(compiled.resolve(&hit_v0).unwrap().get("src"), Some(&ConfigValue::String("v0".into())));
  assert_eq!(compiled.resolve(&hit_v1), union.resolve(&hit_v1));
  assert_eq!(compiled.resolve(&hit_v1).unwrap().get("src"), Some(&ConfigValue::String("v1".into())));

  // Input matching both v2 (earlier fallback) and v3 (later tagged) must pick v2 in declaration order.
  let both_v2_v3 = ConfigValue::object(vec![("type".into(), ConfigValue::String("later".into())), ("fallback_only".into(), ConfigValue::Bool(true))]);
  let res_order = compiled.resolve(&both_v2_v3).expect("resolve declaration order");
  assert_eq!(res_order, union.resolve(&both_v2_v3).unwrap());
  assert_eq!(res_order.get("src"), Some(&ConfigValue::String("v2_fallback".into())));

  // Defaulted and optional tag fields fall back safely and resolve defaults identically.
  let def_opt_union = SchemaType::Union {
    variants: vec![
      SchemaType::object().field("type", tag_str(&["explicit"]), true).field("x", u32::schema(), true).build(),
      SchemaType::object().field_with_default("type", tag_str(&["defaulted"]), ConfigValue::String("defaulted".into())).field("y", String::schema(), true).build(),
      SchemaType::object().field("type", tag_str(&["optional"]), false).field("z", bool::schema(), true).build(),
    ],
  };
  let def_opt_compiled = def_opt_union.compile();

  for val in [
    ConfigValue::object(vec![("type".into(), ConfigValue::String("explicit".into())), ("x".into(), ConfigValue::Int(1))]),
    ConfigValue::object(vec![("y".into(), ConfigValue::String("hi".into()))]),
    ConfigValue::object(vec![("z".into(), ConfigValue::Bool(true))]),
    ConfigValue::object(vec![("type".into(), ConfigValue::String("optional".into())), ("z".into(), ConfigValue::Bool(false))]),
    ConfigValue::object(vec![("type".into(), ConfigValue::String("unknown".into()))]),
  ] {
    assert_eq!(def_opt_compiled.validate(&val), def_opt_union.validate(&val));
    assert_eq!(def_opt_compiled.resolve(&val), def_opt_union.resolve(&val));
  }
  assert_eq!(def_opt_compiled.resolve(&ConfigValue::object(vec![("y".into(), ConfigValue::String("hi".into()))])).unwrap().get("type"), Some(&ConfigValue::String("defaulted".into())));
}

#[test]
fn undiscriminated_and_nested_tagged_unions_parity() {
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
  let compiled = outer_union.compile();

  for val in [
    ConfigValue::object(vec![("kind".into(), ConfigValue::String("ping".into()))]),
    ConfigValue::object(vec![("op".into(), ConfigValue::String("write".into())), ("bytes".into(), ConfigValue::Int(128))]),
    ConfigValue::object(vec![
      ("kind".into(), ConfigValue::String("nested".into())),
      ("action".into(), ConfigValue::object(vec![("op".into(), ConfigValue::String("read".into())), ("path".into(), ConfigValue::String("/etc".into()))])),
    ]),
    ConfigValue::object(vec![("kind".into(), ConfigValue::String("nested".into())), ("action".into(), ConfigValue::object(vec![("op".into(), ConfigValue::String("delete".into()))]))]),
  ] {
    assert_eq!(compiled.validate(&val), outer_union.validate(&val));
    assert_eq!(compiled.validate_all(&val), outer_union.validate_all(&val));
    assert_eq!(compiled.resolve(&val), outer_union.resolve(&val));
  }

  // Undiscriminated object union (no one_of string fields at all).
  let undisc = SchemaType::Union {
    variants: vec![SchemaType::object().field("host", String::schema(), true).field("port", u16::schema(), true).build(), SchemaType::object().field("socket", String::schema(), true).build()],
  };
  let undisc_compiled = undisc.compile();
  for val in [
    ConfigValue::object(vec![("socket".into(), ConfigValue::String("/tmp/a.sock".into()))]),
    ConfigValue::object(vec![("host".into(), ConfigValue::String("localhost".into())), ("port".into(), ConfigValue::Int(80))]),
    ConfigValue::object(vec![("unknown".into(), ConfigValue::Bool(true))]),
  ] {
    assert_eq!(undisc_compiled.validate(&val), undisc.validate(&val));
    assert_eq!(undisc_compiled.resolve(&val), undisc.resolve(&val));
  }
}

#[test]
fn strict_object_hash_field_index_above_threshold_parity() {
  for field_count in [16usize, 256] {
    let mut builder = SchemaType::object();
    let mut entries = Vec::with_capacity(field_count);
    for i in 0..field_count {
      let name = format!("f_{i:03}");
      builder = builder.field(&name, u32::schema(), i == 0);
      entries.push((name, ConfigValue::Int(i as i64)));
    }
    let strict_schema = builder.clone().build();
    let strict_compiled = strict_schema.compile();
    let lenient_compiled = builder.lenient().build().compile();

    let valid = ConfigValue::object(entries.clone());
    assert!(strict_compiled.validate(&valid).is_ok());
    assert_eq!(strict_compiled.resolve(&valid), Ok(valid));

    // Single unknown field rejected with identical error.
    let mut with_unknown = entries.clone();
    with_unknown.push(("unexpected_field".into(), ConfigValue::Bool(true)));
    let unknown_val = ConfigValue::object(with_unknown);
    assert_eq!(strict_compiled.validate(&unknown_val), strict_schema.validate(&unknown_val));
    assert_eq!(strict_compiled.validate_all(&unknown_val), strict_schema.validate_all(&unknown_val));
    assert_eq!(strict_compiled.resolve(&unknown_val), strict_schema.resolve(&unknown_val));
    assert!(lenient_compiled.validate(&unknown_val).is_ok());

    // Missing required field + bad value + multiple unknown fields preserve exact error order.
    let mut multi_bad = entries[1..].to_vec();
    multi_bad[0].1 = ConfigValue::String("not_a_number".into());
    multi_bad.push(("extra_a".into(), ConfigValue::Null));
    multi_bad.push(("extra_b".into(), ConfigValue::Int(1)));
    let multi_val = ConfigValue::object(multi_bad);
    assert_eq!(strict_compiled.validate(&multi_val), strict_schema.validate(&multi_val));
    assert_eq!(strict_compiled.validate_all(&multi_val), strict_schema.validate_all(&multi_val));
    assert_eq!(strict_compiled.resolve(&multi_val), strict_schema.resolve(&multi_val));
  }
}

#[test]
fn lazy_path_stack_and_silent_probe_formatting_parity() {
  let item_union = SchemaType::Union {
    variants: vec![
      SchemaType::object().field("tag", tag_str(&["a"]), true).field("count", u16::schema(), true).build(),
      SchemaType::object().field("tag", tag_str(&["b"]), true).field("label", String::schema(), true).build(),
    ],
  };
  let root = SchemaType::object().field("groups", SchemaType::Map { values: Box::new(SchemaType::Array { items: Box::new(item_union), max_items: None }) }, true).build();
  let compiled = root.compile();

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
    let s_errs = root.validate_all_at(&bad, prefix).unwrap_err();
    let c_errs = compiled.validate_all_at(&bad, prefix).unwrap_err();
    assert_eq!(c_errs, s_errs);
    assert_eq!(s_errs.len(), 1);
    assert_eq!(s_errs[0].path, format!("{prefix}.groups.primary[1]"));
    assert!(s_errs[0].message.contains(&format!("{prefix}.groups.primary[1].count: -3 is below the minimum 0")));
  }
  assert_eq!(compiled.resolve(&bad), root.resolve(&bad));
}

#[test]
fn exact_64bit_integer_and_float_bounds_parity() {
  let assert_parity = |schema: &SchemaType, val: &ConfigValue, expect_ok: bool| {
    let compiled = schema.compile();
    let s_one = schema.validate(val);
    let c_one = compiled.validate(val);
    assert_eq!(c_one, s_one, "validate parity failed for {val:?}");
    assert_eq!(s_one.is_ok(), expect_ok, "unexpected validate result for {val:?}: {s_one:?}");

    let s_all = schema.validate_all(val);
    let c_all = compiled.validate_all(val);
    assert_eq!(c_all, s_all, "validate_all parity failed for {val:?}");

    let s_at = schema.validate_all_at(val, "$.num");
    let c_at = compiled.validate_all_at(val, "$.num");
    assert_eq!(c_at, s_at, "validate_all_at parity failed for {val:?}");

    let s_res = schema.resolve(val);
    let c_res = compiled.resolve(val);
    assert_eq!(c_res, s_res, "resolve parity failed for {val:?}");
  };

  let pow53: i64 = 1_i64 << 53; // 9007199254740992
  let pow63_f: f64 = 9_223_372_036_854_775_808.0; // 2^63 (strictly > i64::MAX)
  let min_i64_f: f64 = -9_223_372_036_854_775_808.0; // -2^63 == i64::MIN
  let below_min_i64_f: f64 = -9_223_372_036_854_777_856.0; // -2^63 - 2048

  // i64::schema() rejects 2^63 and -2^63 - 2048 while accepting i64::MIN, i64::MAX, 42.0, -2^63.
  let i64_s = i64::schema();
  assert_eq!(i64_s.name(), "number");
  assert_parity(&i64_s, &ConfigValue::Int(i64::MIN), true);
  assert_parity(&i64_s, &ConfigValue::Int(i64::MAX), true);
  assert_parity(&i64_s, &ConfigValue::Float(42.0), true);
  assert_parity(&i64_s, &ConfigValue::Float(-0.0), true);
  assert_parity(&i64_s, &ConfigValue::Float(min_i64_f), true);
  assert_parity(&i64_s, &ConfigValue::Float(9_223_372_036_854_774_784.0), true);
  assert_parity(&i64_s, &ConfigValue::Float(pow63_f), false);
  assert_parity(&i64_s, &ConfigValue::Float(below_min_i64_f), false);
  assert_parity(&i64_s, &ConfigValue::Float(42.5), false);
  assert_parity(&i64_s, &ConfigValue::Float(f64::NAN), false);
  assert_parity(&i64_s, &ConfigValue::Float(f64::INFINITY), false);

  // isize::schema() rejects 2^63 and -2^63 - 2048 while accepting exact platform bounds.
  let isize_s = isize::schema();
  assert_parity(&isize_s, &ConfigValue::Int(isize::MIN as i64), true);
  assert_parity(&isize_s, &ConfigValue::Int(isize::MAX as i64), true);
  assert_parity(&isize_s, &ConfigValue::Float(42.0), true);
  assert_parity(&isize_s, &ConfigValue::Float(pow63_f), false);
  assert_parity(&isize_s, &ConfigValue::Float(below_min_i64_f), false);

  // u64::schema() and usize::schema() reject negative values and 2^63.
  for unsigned_s in [u64::schema(), usize::schema()] {
    assert_parity(&unsigned_s, &ConfigValue::Int(0), true);
    assert_parity(&unsigned_s, &ConfigValue::Float(-0.0), true);
    assert_parity(&unsigned_s, &ConfigValue::Float(42.0), true);
    assert_parity(&unsigned_s, &ConfigValue::Int(-1), false);
    assert_parity(&unsigned_s, &ConfigValue::Int(i64::MIN), false);
    assert_parity(&unsigned_s, &ConfigValue::Float(-1.0), false);
    assert_parity(&unsigned_s, &ConfigValue::Float(pow63_f), false);
  }
  assert_parity(&u64::schema(), &ConfigValue::Int(i64::MAX), true);
  assert_parity(&usize::schema(), &ConfigValue::Int(i64::try_from(usize::MAX).unwrap_or(i64::MAX)), true);

  // Custom bounded schemas at 2^53 reject 2^53 + 1 for both SchemaType::Integer and SchemaType::Number.
  let max_pow53_int = SchemaType::Integer { min: None, max: Some(pow53) };
  let max_pow53_num = SchemaType::Number { min: None, max: Some(pow53 as f64), integer: true };
  for schema in [&max_pow53_int, &max_pow53_num] {
    assert_parity(schema, &ConfigValue::Int(pow53), true);
    assert_parity(schema, &ConfigValue::Float(pow53 as f64), true);
    assert_parity(schema, &ConfigValue::Int(pow53 + 1), false);
    assert_parity(schema, &ConfigValue::Int(i64::MAX), false);
  }

  // Exact odd integer bound above 2^53 (unrepresentable in f64).
  let exact_odd = SchemaType::Integer { min: Some(pow53 + 1), max: Some(pow53 + 1) };
  assert_parity(&exact_odd, &ConfigValue::Int(pow53 + 1), true);
  assert_parity(&exact_odd, &ConfigValue::Int(pow53), false);
  assert_parity(&exact_odd, &ConfigValue::Int(pow53 + 2), false);
  assert_parity(&exact_odd, &ConfigValue::Float(pow53 as f64), false);
  assert_parity(&exact_odd, &ConfigValue::Float((pow53 + 2) as f64), false);

  // Fractional float bounds compare accurately against integers.
  let frac_bounds = SchemaType::Number { min: Some(-0.5), max: Some(0.5), integer: false };
  assert_parity(&frac_bounds, &ConfigValue::Int(0), true);
  assert_parity(&frac_bounds, &ConfigValue::Int(-1), false);
  assert_parity(&frac_bounds, &ConfigValue::Int(1), false);
}

#[test]
fn resolve_build_on_write_partial_and_full_array_map_and_object_updates() {
  let item = SchemaType::object().field("id", String::schema(), true).field_with_default("enabled", bool::schema(), ConfigValue::Bool(true)).build();
  let arr_schema = SchemaType::Array { items: Box::new(item.clone()), max_items: None };
  let arr_compiled = arr_schema.compile();

  let populated = |id: &str| ConfigValue::object(vec![("id".into(), ConfigValue::String(id.into())), ("enabled".into(), ConfigValue::Bool(false))]);
  let omitted = |id: &str| ConfigValue::object(vec![("id".into(), ConfigValue::String(id.into()))]);

  // Array: no-op, first-only, middle-only, last-only, alternating, full.
  for case in [
    vec![populated("a"), populated("b"), populated("c")],
    vec![omitted("a"), populated("b"), populated("c")],
    vec![populated("a"), omitted("b"), populated("c")],
    vec![populated("a"), populated("b"), omitted("c")],
    vec![omitted("a"), populated("b"), omitted("c"), populated("d")],
    vec![omitted("a"), omitted("b"), omitted("c")],
  ] {
    let val = ConfigValue::Array(case);
    let s_res = arr_schema.resolve(&val).expect("schema array resolve");
    let c_res = arr_compiled.resolve(&val).expect("compiled array resolve");
    assert_eq!(c_res, s_res);
  }

  // Map: no-op, first-only, middle-only, last-only, full; verify key order and hash lookup.
  let map_schema = SchemaType::Map { values: Box::new(item.clone()) };
  let map_compiled = map_schema.compile();
  for case in [
    vec![("z".into(), populated("z")), ("a".into(), populated("a")), ("m".into(), populated("m"))],
    vec![("z".into(), omitted("z")), ("a".into(), populated("a")), ("m".into(), populated("m"))],
    vec![("z".into(), populated("z")), ("a".into(), omitted("a")), ("m".into(), populated("m"))],
    vec![("z".into(), populated("z")), ("a".into(), populated("a")), ("m".into(), omitted("m"))],
    vec![("z".into(), omitted("z")), ("a".into(), omitted("a")), ("m".into(), omitted("m"))],
  ] {
    let val = ConfigValue::object(case);
    let s_res = map_schema.resolve(&val).expect("schema map resolve");
    let c_res = map_compiled.resolve(&val).expect("compiled map resolve");
    assert_eq!(c_res, s_res);
    let keys: Vec<&str> = c_res.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, vec!["z", "a", "m"]);
    for k in ["z", "a", "m"] {
      assert!(c_res.get(k).unwrap().get("enabled").is_some());
    }
  }

  // Object: no-op, in-place-only, append-only, mixed in-place + append; verify exact order & lookups.
  let obj_schema = SchemaType::object()
    .field("zebra", item.clone(), true)
    .field("alpha", item, true)
    .field_with_default("beta_def", u16::schema(), ConfigValue::Int(80))
    .field_with_default("gamma_def", String::schema(), ConfigValue::String("ok".into()))
    .build();
  let obj_compiled = obj_schema.compile();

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
    let s_res = obj_schema.resolve(&val).expect("schema obj resolve");
    let c_res = obj_compiled.resolve(&val).expect("compiled obj resolve");
    assert_eq!(c_res, s_res);
    let keys: Vec<&str> = c_res.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, expected_keys);
    for k in &expected_keys {
      assert!(c_res.get(k).is_some(), "missing lookup for {k}");
    }
  }

  // Failure after partial update reports identical errors.
  let bad_arr = ConfigValue::Array(vec![omitted("a"), ConfigValue::object(vec![])]);
  assert_eq!(arr_compiled.resolve(&bad_arr), arr_schema.resolve(&bad_arr));
  let bad_obj = ConfigValue::object(vec![("zebra".into(), omitted("z")), ("alpha".into(), populated("a")), ("unknown".into(), ConfigValue::Bool(true))]);
  assert_eq!(obj_compiled.resolve(&bad_obj), obj_schema.resolve(&bad_obj));
}

#[test]
fn compiled_schema_pre_resolves_nested_static_defaults() {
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
  let compiled = root.compile();

  let input = ConfigValue::object(vec![("name".into(), ConfigValue::String("svc".into()))]);
  let expected = root.resolve(&input).expect("schema resolve nested defaults");
  for _ in 0..3 {
    let actual = compiled.resolve(&input).expect("compiled resolve nested defaults");
    assert_eq!(actual, expected);
    assert_eq!(actual.get("tls").unwrap().get("enabled"), Some(&ConfigValue::Bool(true)));
    assert_eq!(actual.get("tls").unwrap().get("retry").unwrap().get("maxRetries"), Some(&ConfigValue::Int(3)));
    assert_eq!(actual.get("tls").unwrap().get("retry").unwrap().get("backoff"), Some(&ConfigValue::Float(1.5)));
    assert_eq!(actual.get("opt_retry").unwrap().get("maxRetries"), Some(&ConfigValue::Int(3)));
    assert_eq!(actual.get("mode").unwrap().get("backoff"), Some(&ConfigValue::Float(1.5)));
  }

  // Explicit null on optional field still preserves null rather than inserting pre-resolved default.
  let with_null = ConfigValue::object(vec![("name".into(), ConfigValue::String("svc".into())), ("opt_retry".into(), ConfigValue::Null)]);
  assert_eq!(compiled.resolve(&with_null), root.resolve(&with_null));
  assert_eq!(compiled.resolve(&with_null).unwrap().get("opt_retry"), Some(&ConfigValue::Null));
}

#[test]
fn compiled_schema_handles_invalid_static_defaults_when_supplied_or_omitted() {
  let inner_bad = SchemaType::object().field_with_default("port", u16::schema(), ConfigValue::Int(-1)).build();
  let schema = SchemaType::object()
    .field_with_default("ok_field", String::schema(), ConfigValue::String("good".into()))
    .field_with_default("bad_scalar", u16::schema(), ConfigValue::Int(-42))
    .field_with_default("bad_nested", inner_bad, ConfigValue::object(vec![]))
    .build();

  // compile() must remain infallible even with invalid static defaults.
  let compiled = schema.compile();

  // Supplying the invalid-default fields allows valid inputs to pass while still applying ok_field.
  let supplied = ConfigValue::object(vec![("bad_scalar".into(), ConfigValue::Int(8080)), ("bad_nested".into(), ConfigValue::object(vec![("port".into(), ConfigValue::Int(443))]))]);
  let s_ok = schema.resolve(&supplied).expect("schema resolve with supplied fields");
  let c_ok = compiled.resolve(&supplied).expect("compiled resolve with supplied fields");
  assert_eq!(c_ok, s_ok);
  assert_eq!(c_ok.get("ok_field"), Some(&ConfigValue::String("good".into())));

  // Omitting invalid-default fields reports exact runtime error paths and messages.
  let omitted = ConfigValue::object(vec![]);
  let s_err = schema.resolve(&omitted).unwrap_err();
  let c_err = compiled.resolve(&omitted).unwrap_err();
  assert_eq!(c_err, s_err);
  assert!(c_err.iter().any(|e| e.path == "$.bad_scalar" && e.message.contains("below the minimum")));
  assert!(c_err.iter().any(|e| e.path == "$.bad_nested.port" && e.message.contains("below the minimum")));
}

#[test]
fn compiled_schema_enforces_max_schema_depth_on_pre_resolved_defaults() {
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
  let ok_c = ok_s.compile();
  assert_eq!(ok_c.resolve(&ok_v), ok_s.resolve(&ok_v));
  assert!(ok_c.resolve(&ok_v).is_ok());

  // At MAX_SCHEMA_DEPTH - 2 arrays: outer at d=126, inner at 127, leaf at 128 (>= 128) -> Err parity.
  let (edge_s, edge_v) = wrap_arrays(outer.clone(), ConfigValue::object(vec![]), MAX_SCHEMA_DEPTH - 2);
  let edge_c = edge_s.compile();
  let edge_s_err = edge_s.resolve(&edge_v).unwrap_err();
  let edge_c_err = edge_c.resolve(&edge_v).unwrap_err();
  assert_eq!(edge_c_err, edge_s_err);
  assert!(edge_c_err[0].path.ends_with(".inner.leaf"), "unexpected path: {:?}", edge_c_err);
  assert!(edge_c_err[0].message.contains("nesting depth exceeded"));

  // At MAX_SCHEMA_DEPTH - 1 arrays: outer at d=127, inner at 128 (>= 128) -> Err parity.
  let (deep_s, deep_v) = wrap_arrays(outer, ConfigValue::object(vec![]), MAX_SCHEMA_DEPTH - 1);
  let deep_c = deep_s.compile();
  assert_eq!(deep_c.resolve(&deep_v), deep_s.resolve(&deep_v));
  assert!(deep_c.resolve(&deep_v).is_err());

  // Union-wrapped nested static default (depth = 2): outer omits `choice` -> Union -> inner -> leaf.
  let union_outer = SchemaType::object().field_with_default("choice", SchemaType::Union { variants: vec![String::schema(), inner] }, ConfigValue::object(vec![])).build();
  let (u_ok_s, u_ok_v) = wrap_arrays(union_outer.clone(), ConfigValue::object(vec![]), MAX_SCHEMA_DEPTH - 4);
  assert_eq!(u_ok_s.compile().resolve(&u_ok_v), u_ok_s.resolve(&u_ok_v));
  assert!(u_ok_s.compile().resolve(&u_ok_v).is_ok());

  let (u_err_s, u_err_v) = wrap_arrays(union_outer, ConfigValue::object(vec![]), MAX_SCHEMA_DEPTH - 3);
  let u_err_c = u_err_s.compile();
  assert_eq!(u_err_c.resolve(&u_err_v), u_err_s.resolve(&u_err_v));
  assert!(u_err_c.resolve(&u_err_v).is_err());
}
