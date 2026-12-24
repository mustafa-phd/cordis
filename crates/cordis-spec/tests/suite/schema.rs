use std::collections::{BTreeMap, HashMap};

use cordis_spec::schema::*;
use cordis_spec::value::ConfigValue;

trait TestSchema {
  fn schema() -> SchemaType;
}
impl TestSchema for bool {
  fn schema() -> SchemaType {
    SchemaType::Boolean
  }
}
impl TestSchema for String {
  fn schema() -> SchemaType {
    SchemaType::String { min_len: None, max_len: None, one_of: None }
  }
}
impl TestSchema for f32 {
  fn schema() -> SchemaType {
    SchemaType::Number { min: None, max: None, integer: false }
  }
}
impl TestSchema for f64 {
  fn schema() -> SchemaType {
    SchemaType::Number { min: None, max: None, integer: false }
  }
}
impl TestSchema for i64 {
  fn schema() -> SchemaType {
    SchemaType::Integer { min: Some(i64::MIN), max: Some(i64::MAX) }
  }
}
impl TestSchema for isize {
  fn schema() -> SchemaType {
    SchemaType::Integer { min: Some(isize::MIN as i64), max: Some(isize::MAX as i64) }
  }
}
impl TestSchema for u8 {
  fn schema() -> SchemaType {
    SchemaType::Integer { min: Some(0), max: Some(u8::MAX as i64) }
  }
}
impl TestSchema for u16 {
  fn schema() -> SchemaType {
    SchemaType::Integer { min: Some(0), max: Some(u16::MAX as i64) }
  }
}
impl TestSchema for u32 {
  fn schema() -> SchemaType {
    SchemaType::Integer { min: Some(0), max: Some(u32::MAX as i64) }
  }
}
impl TestSchema for u64 {
  fn schema() -> SchemaType {
    SchemaType::Integer { min: Some(0), max: Some(i64::MAX) }
  }
}
impl TestSchema for usize {
  fn schema() -> SchemaType {
    SchemaType::Integer { min: Some(0), max: Some(i64::try_from(usize::MAX).unwrap_or(i64::MAX)) }
  }
}
impl<T: TestSchema> TestSchema for Option<T> {
  fn schema() -> SchemaType {
    SchemaType::Optional { inner: Box::new(T::schema()) }
  }
}
impl<T: TestSchema> TestSchema for Vec<T> {
  fn schema() -> SchemaType {
    SchemaType::Array { items: Box::new(T::schema()), max_items: None }
  }
}
impl<T: TestSchema> TestSchema for BTreeMap<String, T> {
  fn schema() -> SchemaType {
    SchemaType::Map { values: Box::new(T::schema()) }
  }
}
impl<T: TestSchema> TestSchema for HashMap<String, T> {
  fn schema() -> SchemaType {
    SchemaType::Map { values: Box::new(T::schema()) }
  }
}

#[test]
fn validates_primitives_and_optional_null() {
  assert!(SchemaType::Boolean.validate(&ConfigValue::Bool(false)).is_ok());
  let err = SchemaType::Boolean.validate(&ConfigValue::String("true".into())).unwrap_err();
  assert_eq!(err.path, "$");
  assert_eq!(err.message, "expected boolean, got string");

  let opt_bool = SchemaType::Optional { inner: Box::new(SchemaType::Boolean) };
  assert!(opt_bool.validate(&ConfigValue::Null).is_ok());
  assert!(opt_bool.validate(&ConfigValue::Bool(true)).is_ok());
  let err = opt_bool.validate(&ConfigValue::Int(7)).unwrap_err();
  assert_eq!(err.path, "$");
  assert_eq!(err.message, "expected boolean, got number");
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
    .field("flag", SchemaType::Union { variants: vec![SchemaType::Boolean, String::schema(), u16::schema()] }, false)
    .field("headers", BTreeMap::<String, String>::schema(), false)
    .build();

  let bytes = postcard::to_allocvec(&schema).expect("encode schema with postcard");
  let (decoded, trailing): (SchemaType, _) = postcard::take_from_bytes(&bytes).expect("decode schema with postcard");
  assert!(trailing.is_empty());
  assert_eq!(decoded, schema);
}

#[test]
fn validate_reports_first_error_across_objects_arrays_and_maps() {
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

  let first = schema.validate(&invalid).unwrap_err();
  assert!(first.path == "$.headers.X-Bad" || first.path == "$");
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

  let err = port_map.validate(&ConfigValue::object(vec![("http".into(), ConfigValue::Int(80)), ("bad_str".into(), ConfigValue::String("8080".into()))])).unwrap_err();
  assert_eq!(err.path, "$.bad_str");
  assert_eq!(err.message, "expected number, got string");
  let err2 = port_map.validate(&ConfigValue::object(vec![("http".into(), ConfigValue::Int(80)), ("too_big".into(), ConfigValue::Int(70000))])).unwrap_err();
  assert_eq!(err2.path, "$.too_big");
  assert!(err2.message.contains("above the maximum"));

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

  let multi = SchemaType::Number { min: Some(2.0), max: Some(1.0), integer: true };
  let err = multi.validate(&ConfigValue::Float(1.5)).unwrap_err();
  assert_eq!(err.message, "expected integer, got 1.5");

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

  let err = schema.resolve(&ConfigValue::object(vec![("extra".into(), ConfigValue::Bool(true))])).unwrap_err();
  assert_eq!(err.path, "$.bad_default");
  assert!(err.message.contains("below the minimum"));

  let err2 = schema.resolve(&ConfigValue::object(vec![("bad_default".into(), ConfigValue::Int(80)), ("extra".into(), ConfigValue::Bool(true))])).unwrap_err();
  assert_eq!(err2.path, "$");
  assert!(err2.message.contains("missing required field \"required_no_default\""));

  let err3 = schema
    .resolve(&ConfigValue::object(vec![("required_no_default".into(), ConfigValue::String("ok".into())), ("bad_default".into(), ConfigValue::Int(80)), ("extra".into(), ConfigValue::Bool(true))]))
    .unwrap_err();
  assert_eq!(err3.path, "$");
  assert!(err3.message.contains("unknown field \"extra\""));
}

#[test]
fn resolve_enforces_max_schema_depth() {
  let mut schema = SchemaType::Boolean;
  let mut value = ConfigValue::Bool(true);
  for _ in 0..=MAX_SCHEMA_DEPTH {
    schema = SchemaType::Array { items: Box::new(schema), max_items: None };
    value = ConfigValue::Array(vec![value]);
  }
  let err = schema.resolve(&value).unwrap_err();
  assert!(err.message.contains("nesting depth exceeded"), "unexpected error: {err:?}");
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
  let err = schema.resolve(&bad).unwrap_err();
  assert_eq!(err.path, "$.items[0]");
  assert!(err.message.contains("missing required field \"count\""));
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
  let err = union.resolve(&ConfigValue::Int(123)).unwrap_err();
  assert!(err.message.starts_with("no union variant matched a number"));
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
  let err = too_deep_schema.resolve(&too_deep_val).unwrap_err();
  assert!(err.message.contains("nesting depth exceeded"), "unexpected error: {err:?}");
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

  let bad = ConfigValue::object(vec![
    ("endpoints".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("url".into(), ConfigValue::Int(1))])])),
    ("services".into(), ConfigValue::object(vec![("svc".into(), ConfigValue::object(vec![]))])),
    ("extra".into(), ConfigValue::Bool(true)),
  ]);
  let err = schema.validate(&bad).unwrap_err();
  assert_eq!(err.path, "$.endpoints[0].url");
  assert_eq!(err.message, "expected string, got number");
  assert_eq!(schema.resolve(&bad).unwrap_err(), err);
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
  let arr_err = union.validate(&too_long).unwrap_err();
  assert!(arr_err.message.contains("more than 2 items"));
  assert_eq!(union.resolve(&too_long).unwrap_err(), arr_err);

  // Total mismatch on object with nested type error and missing required field produces diagnostics.
  let bad_obj = ConfigValue::object(vec![("z_required".into(), ConfigValue::Int(99))]);
  let err_msg = union.resolve(&bad_obj).unwrap_err().message;
  assert!(err_msg.contains("$.z_required: expected string, got number"), "unexpected: {err_msg}");
  assert!(err_msg.contains("missing required field \"token\""), "unexpected: {err_msg}");
  assert_eq!(union.validate(&bad_obj).unwrap_err().message, err_msg);

  // Union variant whose only failure is an invalid default still fails instead of silently accepting.
  let bad_def_union = SchemaType::Union { variants: vec![SchemaType::object().field_with_default("port", u16::schema(), ConfigValue::Int(-5)).build(), SchemaType::Boolean] };
  let empty = ConfigValue::object(vec![]);
  let u_err = bad_def_union.resolve(&empty).unwrap_err();
  assert!(u_err.message.contains("below the minimum"), "unexpected: {u_err:?}");

  // Empty union fails.
  let empty_union = SchemaType::Union { variants: vec![] };
  let empty_err = empty_union.resolve(&ConfigValue::Null).unwrap_err();
  assert_eq!(empty_err.message, "no union variant matched a null");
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
  assert_eq!(one_of_schema.resolve(&miss).unwrap_err(), miss_err);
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
    assert_eq!(union.resolve(&bad).unwrap_err(), err);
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
    let err = strict_schema.validate(&multi_val).unwrap_err();
    assert_eq!(err.message, "missing required field \"f_000\"");
    assert_eq!(strict_schema.resolve(&multi_val).unwrap_err(), err);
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

  let err = root.validate(&bad).unwrap_err();
  assert_eq!(err.path, "$.groups.primary[1]");
  assert!(err.message.contains("$.groups.primary[1].count: -3 is below the minimum 0"));
  assert_eq!(root.resolve(&bad).unwrap_err().path, "$.groups.primary[1]");
}

#[test]
fn exact_64bit_integer_and_float_bounds() {
  let check = |schema: &SchemaType, val: &ConfigValue, expect_ok: bool| {
    let one = schema.validate(val);
    assert_eq!(one.is_ok(), expect_ok, "unexpected validate result for {val:?}: {one:?}");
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
  let arr_err = arr_schema.resolve(&bad_arr).unwrap_err();
  assert_eq!(arr_err.path, "$[1]");
  assert!(arr_err.message.contains("missing required field \"id\""));

  let bad_obj = ConfigValue::object(vec![("zebra".into(), omitted("z")), ("alpha".into(), populated("a")), ("unknown".into(), ConfigValue::Bool(true))]);
  let obj_err = obj_schema.resolve(&bad_obj).unwrap_err();
  assert_eq!(obj_err.path, "$");
  assert_eq!(obj_err.message, "unknown field \"unknown\"");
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
  let err = schema.resolve(&omitted).unwrap_err();
  assert!(err.path == "$.bad_nested.port" || err.path == "$.bad_scalar");
  assert!(err.message.contains("below the minimum"));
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
  assert!(edge_err.path.ends_with(".inner.leaf"), "unexpected path: {:?}", edge_err);
  assert!(edge_err.message.contains("nesting depth exceeded"));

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
    let err = map_schema.resolve(&ConfigValue::object(bad_entries)).unwrap_err();
    assert_eq!(err.path, format!("$.{}", keys[count - 1]));
    assert!(err.message.contains("missing required field \"id\""));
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
  let assert_err_contains = |schema: &SchemaType, val: &ConfigValue, needle: &str| {
    let v_err = schema.validate(val).unwrap_err();
    let r_err = schema.resolve(val).unwrap_err();
    assert!(v_err.message.contains(needle), "expected {needle:?} in validate error {v_err:?} for {schema:?} on {val:?}");
    assert_eq!(r_err, v_err);
  };

  let nan_min = SchemaType::Number { min: Some(f64::NAN), max: None, integer: false };
  let nan_max = SchemaType::Number { min: None, max: Some(f64::NAN), integer: false };
  let nan_both = SchemaType::Number { min: Some(f64::NAN), max: Some(f64::NAN), integer: false };
  let nan_both_int = SchemaType::Number { min: Some(f64::NAN), max: Some(f64::NAN), integer: true };

  // NaN bounds fail closed on all finite ints and floats while still rejecting non-finite values first.
  for (schema, bound_msg) in [(&nan_min, "invalid minimum bound NaN"), (&nan_max, "invalid maximum bound NaN"), (&nan_both, "invalid minimum bound NaN")] {
    for finite in [ConfigValue::Int(i64::MIN), ConfigValue::Int(0), ConfigValue::Int(i64::MAX), ConfigValue::Float(-1.5), ConfigValue::Float(0.0), ConfigValue::Float(42.25)] {
      assert_err_contains(schema, &finite, bound_msg);
    }
    for non_finite in [ConfigValue::Float(f64::NAN), ConfigValue::Float(f64::INFINITY), ConfigValue::Float(f64::NEG_INFINITY)] {
      assert_err_contains(schema, &non_finite, "expected finite number");
    }
    let json = schema.to_json_schema(None, None);
    assert_eq!(json.get("minimum"), None);
    assert_eq!(json.get("maximum"), None);
  }

  // Integer mode with NaN bounds still enforces integrality and finite checks first, then fails closed on NaN bounds.
  assert_err_contains(&nan_both_int, &ConfigValue::Int(42), "invalid minimum bound NaN");
  assert_err_contains(&nan_both_int, &ConfigValue::Float(42.0), "invalid minimum bound NaN");
  assert_err_contains(&nan_both_int, &ConfigValue::Float(1.5), "expected integer, got 1.5");
  assert_err_contains(&nan_both_int, &ConfigValue::Float(f64::NAN), "expected finite number");

  // Mixed NaN + finite bounds fail closed on all inputs while preserving finite bounds in JSON Schema output.
  let nan_min_finite_max = SchemaType::Number { min: Some(f64::NAN), max: Some(10.0), integer: false };
  for finite in [ConfigValue::Int(-100), ConfigValue::Int(10), ConfigValue::Int(11), ConfigValue::Float(10.0), ConfigValue::Float(10.5)] {
    assert_err_contains(&nan_min_finite_max, &finite, "invalid minimum bound NaN");
  }
  assert_err_contains(&nan_min_finite_max, &ConfigValue::Float(f64::NAN), "expected finite number");
  assert_eq!(nan_min_finite_max.to_json_schema(None, None).get("minimum"), None);
  assert_eq!(nan_min_finite_max.to_json_schema(None, None).get("maximum"), Some(&ConfigValue::Float(10.0)));

  let finite_min_nan_max = SchemaType::Number { min: Some(0.0), max: Some(f64::NAN), integer: false };
  assert_err_contains(&finite_min_nan_max, &ConfigValue::Int(-1), "below the minimum 0");
  assert_err_contains(&finite_min_nan_max, &ConfigValue::Float(-0.5), "below the minimum 0");
  for in_min in [ConfigValue::Int(0), ConfigValue::Int(100), ConfigValue::Float(0.0), ConfigValue::Float(5.5)] {
    assert_err_contains(&finite_min_nan_max, &in_min, "invalid maximum bound NaN");
  }
  assert_err_contains(&finite_min_nan_max, &ConfigValue::Float(f64::NAN), "expected finite number");
  assert_eq!(finite_min_nan_max.to_json_schema(None, None).get("minimum"), Some(&ConfigValue::Float(0.0)));
  assert_eq!(finite_min_nan_max.to_json_schema(None, None).get("maximum"), None);

  // deep_equal continues returning false for Int vs Float(NaN).
  assert!(!cordis_spec::value::deep_equal(&ConfigValue::Int(0), &ConfigValue::Float(f64::NAN)));
}

#[test]
fn enforces_i64_range_for_unbounded_and_half_bounded_integer_floats() {
  let pow63_f: f64 = 9_223_372_036_854_775_808.0; // 2^63 (strictly > i64::MAX)
  let max_f64_in_i64: f64 = 9_223_372_036_854_774_784.0; // 2^63 - 1024
  let min_i64_f: f64 = -9_223_372_036_854_775_808.0; // -2^63 == i64::MIN
  let below_min_i64_f: f64 = -9_223_372_036_854_777_856.0; // -2^63 - 2048

  let check = |schema: &SchemaType, val: &ConfigValue, expect_ok: bool| {
    let v = schema.validate(val);
    assert_eq!(v.is_ok(), expect_ok, "validate mismatch for {schema:?} on {val:?}: {v:?}");
    let r = schema.resolve(val);
    assert_eq!(r.is_ok(), expect_ok, "resolve mismatch for {schema:?} on {val:?}: {r:?}");
  };

  // Unbounded integer schemas (both SchemaType::Integer and SchemaType::Number { integer: true }).
  for schema in [SchemaType::Integer { min: None, max: None }, SchemaType::Number { min: None, max: None, integer: true }] {
    check(&schema, &ConfigValue::Int(i64::MIN), true);
    check(&schema, &ConfigValue::Int(i64::MAX), true);
    check(&schema, &ConfigValue::Float(-0.0), true);
    check(&schema, &ConfigValue::Float(min_i64_f), true);
    check(&schema, &ConfigValue::Float(max_f64_in_i64), true);

    for oob in [1e30, pow63_f, below_min_i64_f] {
      let val = ConfigValue::Float(oob);
      check(&schema, &val, false);
      let err = schema.validate(&val).unwrap_err();
      assert!(err.message.contains("outside 64-bit signed integer range"), "unexpected err: {err:?}");
    }

    for frac in [1.5, -0.5] {
      let val = ConfigValue::Float(frac);
      check(&schema, &val, false);
      assert_eq!(schema.validate(&val).unwrap_err().message, format!("expected integer, got {frac}"));
    }
  }

  // Half-bounded lower-only integer schemas still reject >= 2^63 and 1e30.
  for schema in [SchemaType::Integer { min: Some(0), max: None }, SchemaType::Number { min: Some(0.0), max: None, integer: true }] {
    check(&schema, &ConfigValue::Float(-0.0), true);
    check(&schema, &ConfigValue::Float(max_f64_in_i64), true);
    check(&schema, &ConfigValue::Float(pow63_f), false);
    check(&schema, &ConfigValue::Float(1e30), false);
    check(&schema, &ConfigValue::Float(min_i64_f), false);
    check(&schema, &ConfigValue::Float(below_min_i64_f), false);
    assert_eq!(schema.validate(&ConfigValue::Float(2.5)).unwrap_err().message, "expected integer, got 2.5");
  }

  // Half-bounded upper-only integer schemas still accept -2^63 and reject -2^63 - 2048.
  for schema in [SchemaType::Integer { min: None, max: Some(0) }, SchemaType::Number { min: None, max: Some(0.0), integer: true }] {
    check(&schema, &ConfigValue::Float(-0.0), true);
    check(&schema, &ConfigValue::Float(min_i64_f), true);
    check(&schema, &ConfigValue::Float(below_min_i64_f), false);
    check(&schema, &ConfigValue::Float(max_f64_in_i64), false);
    check(&schema, &ConfigValue::Float(pow63_f), false);
    check(&schema, &ConfigValue::Float(1e30), false);
    assert_eq!(schema.validate(&ConfigValue::Float(-2.5)).unwrap_err().message, "expected integer, got -2.5");
  }

  // Non-integer Number schema continues to accept large finite floats outside i64 range.
  let float_schema = SchemaType::Number { min: None, max: None, integer: false };
  for v in [1e30, pow63_f, below_min_i64_f, max_f64_in_i64, min_i64_f, -0.0, 1.5] {
    check(&float_schema, &ConfigValue::Float(v), true);
  }
}

#[test]
fn evaluates_sparse_objects_and_union_happy_and_error_paths() {
  // Large object with many optional fields: empty & sparse inputs skip unnecessary lookups while preserving strictness and defaults.
  let mut builder = SchemaType::object().field_with_default("a_def", u16::schema(), ConfigValue::Int(80));
  for i in 0..64 {
    builder = builder.field(&format!("opt_{i:02}"), String::schema(), false);
  }
  builder = builder.field_with_default("z_def", bool::schema(), ConfigValue::Bool(true));
  let strict = builder.clone().build();
  let lenient = builder.lenient().build();

  let empty = ConfigValue::object(vec![]);
  assert!(strict.validate(&empty).is_ok());
  let resolved_empty = strict.resolve(&empty).expect("resolve empty sparse object");
  assert_eq!(resolved_empty.get("a_def"), Some(&ConfigValue::Int(80)));
  assert_eq!(resolved_empty.get("z_def"), Some(&ConfigValue::Bool(true)));
  assert_eq!(resolved_empty.as_object().unwrap().len(), 2);

  let sparse = ConfigValue::object(vec![("opt_00".into(), ConfigValue::String("first".into()))]);
  assert!(strict.validate(&sparse).is_ok());
  let resolved_sparse = strict.resolve(&sparse).expect("resolve single-field sparse object");
  assert_eq!(resolved_sparse.get("opt_00"), Some(&ConfigValue::String("first".into())));
  assert_eq!(resolved_sparse.get("a_def"), Some(&ConfigValue::Int(80)));
  assert_eq!(resolved_sparse.get("z_def"), Some(&ConfigValue::Bool(true)));

  let sparse_unknown = ConfigValue::object(vec![("opt_00".into(), ConfigValue::String("ok".into())), ("rogue".into(), ConfigValue::Int(1))]);
  let err = strict.validate(&sparse_unknown).unwrap_err();
  assert_eq!(err.message, "unknown field \"rogue\"");
  assert!(lenient.validate(&sparse_unknown).is_ok());

  // Nested union: first-variant match and multi-variant failure with nested path prefixing.
  let nested_union = SchemaType::object()
    .field(
      "item",
      SchemaType::Union {
        variants: vec![
          SchemaType::object().field("id", u32::schema(), true).build(),
          SchemaType::object().field("name", String::schema(), true).field_with_default("active", bool::schema(), ConfigValue::Bool(true)).build(),
        ],
      },
      true,
    )
    .build();
  let v1 = ConfigValue::object(vec![("item".into(), ConfigValue::object(vec![("id".into(), ConfigValue::Int(7))]))]);
  assert_eq!(nested_union.resolve(&v1), Ok(v1));

  let v2 = ConfigValue::object(vec![("item".into(), ConfigValue::object(vec![("name".into(), ConfigValue::String("svc".into()))]))]);
  assert_eq!(nested_union.resolve(&v2).unwrap().get("item").unwrap().get("active"), Some(&ConfigValue::Bool(true)));

  let bad = ConfigValue::object(vec![("item".into(), ConfigValue::object(vec![("id".into(), ConfigValue::String("x".into())), ("name".into(), ConfigValue::Int(3))]))]);
  let u_err = nested_union.validate(&bad).unwrap_err();
  assert_eq!(u_err.path, "$.item");
  assert!(u_err.message.contains("$.item.id: expected number, got string"), "unexpected: {u_err}");
  assert!(u_err.message.contains("$.item.name: expected string, got number"), "unexpected: {u_err}");
}

#[test]
fn sparse_object_256_declared_fields_validate_resolve_strict_lenient_and_defaults() {
  let nested_def = SchemaType::object().field_with_default("retries", u16::schema(), ConfigValue::Int(3)).field_with_default("enabled", bool::schema(), ConfigValue::Bool(true)).build();
  let mut builder = SchemaType::object()
    .field("req_a", String::schema(), true)
    .field("req_z", u32::schema(), true)
    .field_with_default("def_a", String::schema(), ConfigValue::String("alpha".into()))
    .field_with_default("def_m", nested_def, ConfigValue::object(vec![]))
    .field_with_default("def_z", u16::schema(), ConfigValue::Int(8080));
  for i in 0..251 {
    builder = builder.field(&format!("opt_{i:03}"), String::schema(), false);
  }
  let strict = builder.clone().build();
  let lenient = builder.lenient().build();

  let sparse = ConfigValue::object(vec![("req_z".into(), ConfigValue::Int(42)), ("opt_199".into(), ConfigValue::String("hit".into())), ("req_a".into(), ConfigValue::String("ok".into()))]);

  // Repeated validate & resolve calls exercise the lazily built ObjectIndex on sparse inputs.
  for _ in 0..100 {
    assert!(strict.validate(&sparse).is_ok());
    assert!(lenient.validate(&sparse).is_ok());
    let resolved = strict.resolve(&sparse).expect("resolve sparse 256-field object");
    assert_eq!(resolved.get("req_a"), Some(&ConfigValue::String("ok".into())));
    assert_eq!(resolved.get("req_z"), Some(&ConfigValue::Int(42)));
    assert_eq!(resolved.get("opt_199"), Some(&ConfigValue::String("hit".into())));
    assert_eq!(resolved.get("def_a"), Some(&ConfigValue::String("alpha".into())));
    assert_eq!(resolved.get("def_z"), Some(&ConfigValue::Int(8080)));
    assert_eq!(resolved.get("def_m").unwrap().get("retries"), Some(&ConfigValue::Int(3)));
    assert_eq!(resolved.get("def_m").unwrap().get("enabled"), Some(&ConfigValue::Bool(true)));
    let keys: Vec<&str> = resolved.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, vec!["req_z", "opt_199", "req_a", "def_a", "def_m", "def_z"]);
  }

  // Missing required field detected without scanning optional fields.
  let missing_req = ConfigValue::object(vec![("req_a".into(), ConfigValue::String("ok".into()))]);
  let miss_err = strict.validate(&missing_req).unwrap_err();
  assert_eq!(miss_err.path, "$");
  assert_eq!(miss_err.message, "missing required field \"req_z\"");
  assert_eq!(strict.resolve(&missing_req).unwrap_err(), miss_err);

  // Unknown field rejected in strict mode, accepted in lenient mode.
  let with_unknown = ConfigValue::object(vec![("req_a".into(), ConfigValue::String("ok".into())), ("req_z".into(), ConfigValue::Int(1)), ("rogue_key".into(), ConfigValue::Bool(true))]);
  let unk_err = strict.validate(&with_unknown).unwrap_err();
  assert_eq!(unk_err.path, "$");
  assert_eq!(unk_err.message, "unknown field \"rogue_key\"");
  assert_eq!(strict.resolve(&with_unknown).unwrap_err(), unk_err);
  assert!(lenient.validate(&with_unknown).is_ok());
  assert_eq!(lenient.resolve(&with_unknown).unwrap().get("rogue_key"), Some(&ConfigValue::Bool(true)));

  // Postcard round-trip preserves sparse validation and resolution semantics.
  let bytes = postcard::to_allocvec(&strict).expect("encode 256-field schema");
  let (decoded, trailing): (SchemaType, _) = postcard::take_from_bytes(&bytes).expect("decode 256-field schema");
  assert!(trailing.is_empty());
  assert_eq!(decoded, strict);
  assert!(decoded.validate(&sparse).is_ok());
  assert_eq!(decoded.resolve(&sparse), strict.resolve(&sparse));
}

#[test]
fn complex_multi_variant_union_discriminator_single_pass_and_error_reporting() {
  let nested_cfg = SchemaType::object().field("target", String::schema(), true).field_with_default("timeout", u32::schema(), ConfigValue::Int(1000)).build();
  let mut variants: Vec<SchemaType> = (0..32)
    .map(|i| {
      SchemaType::object()
        .field("env", tag_str(&["dev", "prod"]), true)
        .field("kind", tag_str(&[&format!("svc_{i:02}")]), true)
        .field("cfg", nested_cfg.clone(), true)
        .field_with_default("weight", u16::schema(), ConfigValue::Int((i + 1) as i64))
        .build()
    })
    .collect();
  // Add an overlapping tag variant, a lenient fallback object, and a primitive variant.
  variants.push(
    SchemaType::object()
      .field("env", tag_str(&["dev", "prod"]), true)
      .field("kind", tag_str(&["svc_31"]), true)
      .field("alt_flag", bool::schema(), true)
      .field_with_default("weight", u16::schema(), ConfigValue::Int(999))
      .build(),
  );
  variants.push(SchemaType::object().field("legacy", String::schema(), true).field_with_default("weight", u16::schema(), ConfigValue::Int(500)).lenient().build());
  variants.push(SchemaType::Boolean);

  let union = SchemaType::Union { variants };

  // High-cardinality `kind` discriminator dispatches directly to matching variant and materializes defaults.
  for idx in [0usize, 15, 31] {
    let input = ConfigValue::object(vec![
      ("env".into(), ConfigValue::String("prod".into())),
      ("kind".into(), ConfigValue::String(format!("svc_{idx:02}"))),
      ("cfg".into(), ConfigValue::object(vec![("target".into(), ConfigValue::String("https://svc.local".into()))])),
    ]);
    assert!(union.validate(&input).is_ok());
    let resolved = union.resolve(&input).expect("resolve discriminated variant");
    assert_eq!(resolved.get("weight"), Some(&ConfigValue::Int((idx + 1) as i64)));
    assert_eq!(resolved.get("cfg").unwrap().get("timeout"), Some(&ConfigValue::Int(1000)));
  }

  // Overlapping tag falls through to the second `svc_31` variant when `alt_flag` is present.
  let overlap = ConfigValue::object(vec![("env".into(), ConfigValue::String("dev".into())), ("kind".into(), ConfigValue::String("svc_31".into())), ("alt_flag".into(), ConfigValue::Bool(true))]);
  let resolved_overlap = union.resolve(&overlap).expect("resolve overlapping tag variant");
  assert_eq!(resolved_overlap.get("weight"), Some(&ConfigValue::Int(999)));

  // Lenient fallback and primitive variants still match.
  let fallback_in = ConfigValue::object(vec![("legacy".into(), ConfigValue::String("v1".into()))]);
  assert_eq!(union.resolve(&fallback_in).unwrap().get("weight"), Some(&ConfigValue::Int(500)));
  assert_eq!(union.resolve(&ConfigValue::Bool(false)), Ok(ConfigValue::Bool(false)));

  // Non-matching input reports exact per-variant errors including nested path.
  let bad = ConfigValue::object(vec![
    ("env".into(), ConfigValue::String("prod".into())),
    ("kind".into(), ConfigValue::String("svc_31".into())),
    ("cfg".into(), ConfigValue::object(vec![("target".into(), ConfigValue::Int(7))])),
  ]);
  let err = union.validate(&bad).unwrap_err();
  assert_eq!(err.path, "$");
  assert!(err.message.starts_with("no union variant matched a object"));
  assert!(err.message.contains("$.cfg.target: expected string, got number"), "unexpected: {err}");
  assert_eq!(union.resolve(&bad).unwrap_err(), err);

  // Postcard round-trip preserves union dispatch behavior.
  let bytes = postcard::to_allocvec(&union).expect("encode complex union");
  let (decoded, trailing): (SchemaType, _) = postcard::take_from_bytes(&bytes).expect("decode complex union");
  assert!(trailing.is_empty());
  assert_eq!(decoded, union);
  assert_eq!(decoded.resolve(&overlap).unwrap().get("weight"), Some(&ConfigValue::Int(999)));
}

#[test]
fn large_one_of_enum_hits_misses_aba_safety_and_serde_roundtrip() {
  let values: Vec<String> = (0..256).map(|i| format!("region_{i:03}")).collect();
  let standalone = SchemaType::String { min_len: Some(1), max_len: Some(32), one_of: Some(values.clone()) };
  let obj_schema = SchemaType::object().field("region", standalone.clone(), true).field("backup_region", SchemaType::Optional { inner: Box::new(standalone.clone()) }, false).build();

  // Standalone & field-level hits and misses across repeated calls.
  for probe in ["region_000", "region_127", "region_255"] {
    let s_val = ConfigValue::String(probe.into());
    assert!(standalone.validate(&s_val).is_ok());
    assert_eq!(standalone.resolve(&s_val), Ok(s_val.clone()));

    let o_val = ConfigValue::object(vec![("region".into(), s_val.clone()), ("backup_region".into(), s_val)]);
    assert!(obj_schema.validate(&o_val).is_ok());
    assert_eq!(obj_schema.resolve(&o_val), Ok(o_val));
  }

  let miss = ConfigValue::String("region_999".into());
  let miss_err = standalone.validate(&miss).unwrap_err();
  assert!(miss_err.message.starts_with("value must be one of [\"region_000\""));
  assert_eq!(standalone.resolve(&miss).unwrap_err(), miss_err);

  let obj_miss = ConfigValue::object(vec![("region".into(), ConfigValue::String("region_000".into())), ("backup_region".into(), miss)]);
  let obj_miss_err = obj_schema.validate(&obj_miss).unwrap_err();
  assert_eq!(obj_miss_err.path, "$.backup_region");
  assert!(obj_miss_err.message.starts_with("value must be one of [\"region_000\""));

  // ABA safety: recreating modified 256-entry standalone one_of enums in a loop must never return stale results.
  for iter in 0..4 {
    let mut mutated = values.clone();
    mutated[128] = format!("custom_{iter}");
    let s = SchemaType::String { min_len: None, max_len: None, one_of: Some(mutated) };
    assert!(s.validate(&ConfigValue::String(format!("custom_{iter}"))).is_ok());
    assert!(s.validate(&ConfigValue::String("region_128".into())).is_err());
    if iter > 0 {
      assert!(s.validate(&ConfigValue::String(format!("custom_{}", iter - 1))).is_err());
    }
  }

  // Postcard round-trip preserves O(1) index behavior on deserialized schemas.
  let bytes = postcard::to_allocvec(&obj_schema).expect("encode one_of object schema");
  let (decoded, trailing): (SchemaType, _) = postcard::take_from_bytes(&bytes).expect("decode one_of object schema");
  assert!(trailing.is_empty());
  assert_eq!(decoded, obj_schema);
  let valid_obj = ConfigValue::object(vec![("region".into(), ConfigValue::String("region_200".into()))]);
  assert!(decoded.validate(&valid_obj).is_ok());
  assert_eq!(decoded.resolve(&valid_obj), Ok(valid_obj));
  assert!(decoded.validate(&obj_miss).is_err());
}

#[test]
fn default_heavy_nested_schema_cached_resolution_clone_isolation_and_invalid_defaults() {
  let leaf = SchemaType::object()
    .field_with_default("a", u16::schema(), ConfigValue::Int(10))
    .field_with_default("b", String::schema(), ConfigValue::String("leaf".into()))
    .field_with_default("c", bool::schema(), ConfigValue::Bool(true))
    .build();
  let mid = SchemaType::object()
    .field_with_default("first", leaf.clone(), ConfigValue::object(vec![]))
    .field_with_default("second", leaf.clone(), ConfigValue::object(vec![("a".into(), ConfigValue::Int(20))]))
    .build();
  let mut root_b = SchemaType::object().field("id", String::schema(), true);
  for i in 0..12 {
    root_b = root_b.field_with_default(&format!("group_{i:02}"), mid.clone(), ConfigValue::object(vec![]));
  }
  let root = root_b.build();

  let input = ConfigValue::object(vec![("id".into(), ConfigValue::String("svc".into()))]);
  let first_resolved = root.resolve(&input).expect("first resolve default-heavy schema");
  for _ in 0..20 {
    let repeated = root.resolve(&input).expect("repeated resolve default-heavy schema");
    assert_eq!(repeated, first_resolved);
  }
  assert_eq!(first_resolved.get("group_11").unwrap().get("first").unwrap().get("a"), Some(&ConfigValue::Int(10)));
  assert_eq!(first_resolved.get("group_11").unwrap().get("second").unwrap().get("a"), Some(&ConfigValue::Int(20)));

  // Clone isolation: mutating a cloned schema's default must not observe the original's cached default.
  let mut cloned = leaf.clone();
  let _ = leaf.resolve(&ConfigValue::object(vec![])).unwrap();
  if let SchemaType::Object { fields, .. } = &mut cloned {
    fields.get_mut("a").unwrap().default = Some(ConfigValue::Int(99));
  }
  assert_eq!(leaf.resolve(&ConfigValue::object(vec![])).unwrap().get("a"), Some(&ConfigValue::Int(10)));
  assert_eq!(cloned.resolve(&ConfigValue::object(vec![])).unwrap().get("a"), Some(&ConfigValue::Int(99)));

  // Invalid static defaults fail consistently on repeated calls with exact paths, but pass when overridden.
  let bad_nested = SchemaType::object().field_with_default("port", u16::schema(), ConfigValue::Int(70000)).build();
  let bad_root = SchemaType::object().field_with_default("net", bad_nested, ConfigValue::object(vec![])).build();
  for _ in 0..5 {
    let err = bad_root.resolve(&ConfigValue::object(vec![])).unwrap_err();
    assert_eq!(err.path, "$.net.port");
    assert!(err.message.contains("above the maximum 65535"), "unexpected: {err}");
  }
  let override_ok = ConfigValue::object(vec![("net".into(), ConfigValue::object(vec![("port".into(), ConfigValue::Int(443))]))]);
  assert_eq!(bad_root.resolve(&override_ok), Ok(override_ok));
}

#[test]
fn schema_type_clone_partial_eq_debug_and_serde_roundtrip_after_warming_caches() {
  let one_of_vals: Vec<String> = (0..32).map(|i| format!("mode_{i:02}")).collect();
  let mut b =
    SchemaType::object().field("mode", SchemaType::String { min_len: None, max_len: None, one_of: Some(one_of_vals) }, true).field_with_default("port", u16::schema(), ConfigValue::Int(8080)).field(
      "choice",
      SchemaType::Union {
        variants: vec![
          SchemaType::object().field("kind", tag_str(&["a"]), true).field("v", u32::schema(), true).build(),
          SchemaType::object().field("kind", tag_str(&["b"]), true).field("s", String::schema(), true).build(),
        ],
      },
      false,
    );
  for i in 0..16 {
    b = b.field(&format!("extra_{i:02}"), String::schema(), false);
  }
  let schema = b.build();
  let cold_clone = schema.clone();

  // Warm ObjectIndex, UnionIndex, FieldCache::one_of, and FieldCache::default_res on `schema`.
  let sample = ConfigValue::object(vec![
    ("mode".into(), ConfigValue::String("mode_31".into())),
    ("choice".into(), ConfigValue::object(vec![("kind".into(), ConfigValue::String("b".into())), ("s".into(), ConfigValue::String("hi".into()))])),
  ]);
  assert!(schema.validate(&sample).is_ok());
  let expected_resolved = schema.resolve(&sample).expect("warm resolve");

  let warm_clone = schema.clone();
  let bytes = postcard::to_allocvec(&schema).expect("encode warmed schema");
  let (decoded, trailing): (SchemaType, _) = postcard::take_from_bytes(&bytes).expect("decode warmed schema");
  assert!(trailing.is_empty());

  assert_eq!(cold_clone, schema);
  assert_eq!(warm_clone, schema);
  assert_eq!(decoded, schema);
  assert_eq!(format!("{cold_clone:?}"), format!("{schema:?}"));
  assert_eq!(format!("{warm_clone:?}"), format!("{schema:?}"));
  assert_eq!(format!("{decoded:?}"), format!("{schema:?}"));
  assert_eq!(cold_clone.resolve(&sample), Ok(expected_resolved.clone()));
  assert_eq!(warm_clone.resolve(&sample), Ok(expected_resolved.clone()));
  assert_eq!(decoded.resolve(&sample), Ok(expected_resolved));
}

#[test]
fn in_place_object_key_swap_and_required_default_toggles_after_eval() {
  // Exceeds INDEX_THRESHOLD (8) so previous ObjectIndex path would have been primed.
  let mut b = SchemaType::object().field("a_first", String::schema(), true);
  for i in 0..10 {
    b = b.field(&format!("opt_{i:02}"), String::schema(), false);
  }
  b = b.field("z_last", String::schema(), true);
  let mut schema = b.build();

  let initial = ConfigValue::object(vec![("a_first".into(), ConfigValue::String("ok".into())), ("z_last".into(), ConfigValue::String("ok".into()))]);
  assert!(schema.validate(&initial).is_ok());
  assert_eq!(schema.resolve(&initial), Ok(initial.clone()));

  // 1. Key swap with identical field count (remove z_last, insert y_swapped as required).
  if let SchemaType::Object { fields, .. } = &mut schema {
    fields.remove("z_last");
    fields.insert("y_swapped".into(), Field::new(String::schema(), true));
  }
  assert!(schema.validate(&initial).is_err());
  let swapped_ok = ConfigValue::object(vec![("a_first".into(), ConfigValue::String("ok".into())), ("y_swapped".into(), ConfigValue::String("ok".into()))]);
  assert!(schema.validate(&swapped_ok).is_ok());
  let missing_swapped = ConfigValue::object(vec![("a_first".into(), ConfigValue::String("ok".into()))]);
  let err = schema.validate(&missing_swapped).unwrap_err();
  assert!(err.message.contains("missing required field \"y_swapped\""), "unexpected: {err}");

  // 2. Toggle `required` false -> true on an existing field and true -> false on y_swapped.
  if let SchemaType::Object { fields, .. } = &mut schema {
    fields.get_mut("opt_05").unwrap().required = true;
    fields.get_mut("y_swapped").unwrap().required = false;
  }
  let err = schema.validate(&swapped_ok).unwrap_err();
  assert!(err.message.contains("missing required field \"opt_05\""), "unexpected: {err}");
  let with_opt05 = ConfigValue::object(vec![("a_first".into(), ConfigValue::String("ok".into())), ("opt_05".into(), ConfigValue::String("present".into()))]);
  assert!(schema.validate(&with_opt05).is_ok());

  // 3. Add a default to opt_02 and later remove it (with required = false).
  if let SchemaType::Object { fields, .. } = &mut schema {
    fields.get_mut("opt_02").unwrap().default = Some(ConfigValue::String("def_v1".into()));
  }
  let resolved = schema.resolve(&with_opt05).expect("resolve after adding default");
  assert_eq!(resolved.get("opt_02"), Some(&ConfigValue::String("def_v1".into())));

  if let SchemaType::Object { fields, .. } = &mut schema {
    fields.get_mut("opt_02").unwrap().default = None;
  }
  let resolved_removed = schema.resolve(&with_opt05).expect("resolve after removing default");
  assert_eq!(resolved_removed.get("opt_02"), None);
}

#[test]
fn in_place_union_variant_mutations_after_eval() {
  let mut union = SchemaType::Union {
    variants: vec![
      SchemaType::object().field("kind", tag_str(&["a"]), true).field_with_default("v", u32::schema(), ConfigValue::Int(1)).build(),
      SchemaType::object().field("kind", tag_str(&["b"]), true).field_with_default("v", u32::schema(), ConfigValue::Int(2)).build(),
    ],
  };

  let a_in = ConfigValue::object(vec![("kind".into(), ConfigValue::String("a".into()))]);
  let b_in = ConfigValue::object(vec![("kind".into(), ConfigValue::String("b".into()))]);
  assert_eq!(union.resolve(&a_in).unwrap().get("v"), Some(&ConfigValue::Int(1)));
  assert_eq!(union.resolve(&b_in).unwrap().get("v"), Some(&ConfigValue::Int(2)));

  // 1. Mutate variant 1's tag `one_of` in place from "b" to "c" (same variant count).
  if let SchemaType::Union { variants } = &mut union
    && let SchemaType::Object { fields, .. } = &mut variants[1]
    && let SchemaType::String { one_of: Some(vals), .. } = &mut fields.get_mut("kind").unwrap().schema
  {
    vals[0] = "c".into();
  }
  assert!(union.validate(&b_in).is_err());
  let c_in = ConfigValue::object(vec![("kind".into(), ConfigValue::String("c".into()))]);
  assert_eq!(union.resolve(&c_in).unwrap().get("v"), Some(&ConfigValue::Int(2)));

  // 2. Replace variant 1 with a completely different kind (Boolean) keeping same variant count.
  if let SchemaType::Union { variants } = &mut union {
    variants[1] = SchemaType::Boolean;
  }
  assert!(union.validate(&c_in).is_err());
  assert!(union.validate(&ConfigValue::Bool(true)).is_ok());
  assert_eq!(union.resolve(&ConfigValue::Bool(false)), Ok(ConfigValue::Bool(false)));

  // 3. Swap variants so Boolean is first and Object is second.
  if let SchemaType::Union { variants } = &mut union {
    variants.swap(0, 1);
  }
  assert!(union.validate(&ConfigValue::Bool(true)).is_ok());
  assert_eq!(union.resolve(&a_in).unwrap().get("v"), Some(&ConfigValue::Int(1)));
}

#[test]
fn in_place_default_and_schema_mutations_after_resolve_default() {
  let inner = SchemaType::object().field_with_default("port", u16::schema(), ConfigValue::Int(8080)).build();
  let mut outer = SchemaType::object().field_with_default("net", inner, ConfigValue::object(vec![])).build();

  let empty = ConfigValue::object(vec![]);
  assert_eq!(outer.resolve(&empty).unwrap().get("net").unwrap().get("port"), Some(&ConfigValue::Int(8080)));

  // 1. Mutate nested default value in place.
  if let SchemaType::Object { fields, .. } = &mut outer
    && let SchemaType::Object { fields: inner_fields, .. } = &mut fields.get_mut("net").unwrap().schema
  {
    inner_fields.get_mut("port").unwrap().default = Some(ConfigValue::Int(9090));
  }
  assert_eq!(outer.resolve(&empty).unwrap().get("net").unwrap().get("port"), Some(&ConfigValue::Int(9090)));

  // 2. Mutate nested schema constraint so the current default becomes invalid.
  if let SchemaType::Object { fields, .. } = &mut outer
    && let SchemaType::Object { fields: inner_fields, .. } = &mut fields.get_mut("net").unwrap().schema
  {
    inner_fields.get_mut("port").unwrap().schema = SchemaType::Integer { min: Some(1000), max: Some(2000) };
  }
  let err = outer.resolve(&empty).unwrap_err();
  assert_eq!(err.path, "$.net.port");
  assert!(err.message.contains("above the maximum 2000"), "unexpected: {err}");

  // 3. Mutate outer field's `default` directly to satisfy the new nested schema.
  if let SchemaType::Object { fields, .. } = &mut outer {
    fields.get_mut("net").unwrap().default = Some(ConfigValue::object(vec![("port".into(), ConfigValue::Int(1500))]));
  }
  assert_eq!(outer.resolve(&empty).unwrap().get("net").unwrap().get("port"), Some(&ConfigValue::Int(1500)));
}

#[test]
fn in_place_one_of_mutations_after_eval() {
  // Exceeds INDEX_THRESHOLD (8) so ONE_OF_CACHE is exercised.
  let vals: Vec<String> = (0..12).map(|i| format!("v{i:02}")).collect();
  let mut schema = SchemaType::object().field("mode", SchemaType::String { min_len: None, max_len: None, one_of: Some(vals) }, true).build();

  let make = |s: &str| ConfigValue::object(vec![("mode".into(), ConfigValue::String(s.into()))]);
  assert!(schema.validate(&make("v00")).is_ok());
  assert!(schema.validate(&make("v11")).is_ok());
  assert!(schema.validate(&make("v99")).is_err());

  // 1. Replace an element in place (same ptr & same len).
  if let SchemaType::Object { fields, .. } = &mut schema
    && let SchemaType::String { one_of: Some(list), .. } = &mut fields.get_mut("mode").unwrap().schema
  {
    list[0] = "v99".into();
  }
  assert!(schema.validate(&make("v00")).is_err());
  assert!(schema.validate(&make("v99")).is_ok());
  assert!(schema.validate(&make("v11")).is_ok());

  // 2. Push and pop elements.
  if let SchemaType::Object { fields, .. } = &mut schema
    && let SchemaType::String { one_of: Some(list), .. } = &mut fields.get_mut("mode").unwrap().schema
  {
    list.push("v_extra".into());
    list.retain(|x| x != "v11");
  }
  assert!(schema.validate(&make("v_extra")).is_ok());
  assert!(schema.validate(&make("v11")).is_err());
}

#[test]
fn array_builder_min_items_max_items_and_unique_items_validation() {
  let s = SchemaType::array(String::schema()).min_items(2).max_items(4).unique_items(true).build();
  assert_eq!(s.name(), "array");

  // Too few items.
  let err_short = s.validate(&ConfigValue::Array(vec![ConfigValue::String("a".into())])).unwrap_err();
  assert_eq!(err_short.path, "$");
  assert!(err_short.message.contains("fewer than 2 items"), "unexpected: {err_short}");

  // Too many items.
  let err_long = s.validate(&ConfigValue::Array((0..5).map(|i| ConfigValue::String(format!("s{i}"))).collect())).unwrap_err();
  assert_eq!(err_long.path, "$");
  assert!(err_long.message.contains("more than 4 items"), "unexpected: {err_long}");

  // Duplicate items.
  let err_dup = s.validate(&ConfigValue::Array(vec![ConfigValue::String("a".into()), ConfigValue::String("b".into()), ConfigValue::String("a".into())])).unwrap_err();
  assert_eq!(err_dup.path, "$");
  assert!(err_dup.message.contains("duplicate item at index 2 (matches index 0)"), "unexpected: {err_dup}");

  // Valid array.
  let ok = ConfigValue::Array(vec![ConfigValue::String("a".into()), ConfigValue::String("b".into())]);
  assert!(s.validate(&ok).is_ok());
  assert_eq!(s.resolve(&ok), Ok(ok));

  // Unbounded builder without min_items/unique_items produces SchemaType::Array for compatibility.
  let plain = SchemaType::array(String::schema()).max_items(3).build();
  assert_eq!(plain, SchemaType::Array { items: Box::new(String::schema()), max_items: Some(3) });

  // Postcard round-trip of BoundedArray.
  let bytes = postcard::to_allocvec(&s).expect("encode BoundedArray");
  let (decoded, trailing): (SchemaType, _) = postcard::take_from_bytes(&bytes).expect("decode BoundedArray");
  assert!(trailing.is_empty());
  assert_eq!(decoded, s);
}

#[test]
fn unique_items_handles_numeric_equivalence_objects_resolved_defaults_and_large_arrays() {
  // 1. Numeric equivalence: Int(1) == Float(1.0) and Float(-0.0) == Int(0).
  let num_arr = SchemaType::array(SchemaType::Number { min: None, max: None, integer: false }).unique_items(true).build();
  assert!(num_arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Float(1.0)])).is_err());
  assert!(num_arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(0), ConfigValue::Float(-0.0)])).is_err());
  assert!(num_arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Float(1.5)])).is_ok());

  // 2. Order-independent object duplicates.
  let obj_arr = SchemaType::array(SchemaType::object().lenient().build()).unique_items(true).build();
  let obj_a = ConfigValue::object(vec![("a".into(), ConfigValue::Int(1)), ("b".into(), ConfigValue::Bool(true))]);
  let obj_b = ConfigValue::object(vec![("b".into(), ConfigValue::Bool(true)), ("a".into(), ConfigValue::Int(1))]);
  assert!(obj_arr.validate(&ConfigValue::Array(vec![obj_a, obj_b])).is_err());

  // 3. Resolved defaults producing duplicates in `resolve()`.
  let item = SchemaType::object().field("name", String::schema(), true).field_with_default("enabled", bool::schema(), ConfigValue::Bool(true)).build();
  let arr_with_defaults = SchemaType::array(item).unique_items(true).build();
  let raw = ConfigValue::Array(vec![
    ConfigValue::object(vec![("name".into(), ConfigValue::String("svc".into()))]),
    ConfigValue::object(vec![("name".into(), ConfigValue::String("svc".into())), ("enabled".into(), ConfigValue::Bool(true))]),
  ]);
  assert!(arr_with_defaults.validate(&raw).is_ok());
  let err = arr_with_defaults.resolve(&raw).unwrap_err();
  assert!(err.message.contains("duplicate item at index 1 (matches index 0)"), "unexpected: {err}");

  // 4. Large array (> 16 items) exercising hash-bucketed duplicate detection.
  let mut large: Vec<ConfigValue> = (0..64).map(|i| ConfigValue::object(vec![("id".into(), ConfigValue::Int(i)), ("tag".into(), ConfigValue::String(format!("t{i}")))])).collect();
  assert!(obj_arr.validate(&ConfigValue::Array(large.clone())).is_ok());
  large.push(ConfigValue::object(vec![("tag".into(), ConfigValue::String("t17".into())), ("id".into(), ConfigValue::Float(17.0))]));
  let err_large = obj_arr.validate(&ConfigValue::Array(large)).unwrap_err();
  assert!(err_large.message.contains("duplicate item at index 64 (matches index 17)"), "unexpected: {err_large}");
}

#[test]
fn eval_object_incremental_build_and_map_lazy_resolution_across_threshold_12() {
  let item = SchemaType::object().field("id", String::schema(), true).field_with_default("enabled", bool::schema(), ConfigValue::Bool(true)).build();
  let populated = |id: &str| ConfigValue::object(vec![("id".into(), ConfigValue::String(id.into())), ("enabled".into(), ConfigValue::Bool(false))]);
  let omitted = |id: &str| ConfigValue::object(vec![("id".into(), ConfigValue::String(id.into()))]);

  // 12 present fields in reverse order + 2 appended defaults -> crosses 12 -> 14 with out-of-order updates.
  let mut builder = SchemaType::object();
  let present_keys: Vec<String> = (0..12).rev().map(|i| format!("f_{i:02}")).collect();
  for k in &present_keys {
    builder = builder.field(k, item.clone(), true);
  }
  builder =
    builder.field_with_default("def_a", item.clone(), ConfigValue::object(vec![("id".into(), ConfigValue::String("da".into()))])).field_with_default("def_z", u16::schema(), ConfigValue::Int(8080));
  let obj_schema = builder.build();

  let input_entries: Vec<(String, ConfigValue)> = present_keys.iter().enumerate().map(|(i, k)| (k.clone(), if i == 0 || i == 5 || i == 11 { omitted(k) } else { populated(k) })).collect();
  let input = ConfigValue::object(input_entries);
  let snapshot = input.clone();

  let mut resolved = obj_schema.resolve(&input).expect("resolve incremental object crossing 12 -> 14");
  assert_eq!(input, snapshot);
  let expected_keys: Vec<String> = present_keys.iter().cloned().chain(["def_a".into(), "def_z".into()]).collect();
  let actual_keys: Vec<&str> = resolved.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
  assert_eq!(actual_keys, expected_keys.iter().map(String::as_str).collect::<Vec<_>>());
  for (i, k) in present_keys.iter().enumerate() {
    let want_enabled = i == 0 || i == 5 || i == 11;
    assert_eq!(resolved.get(k).unwrap().get("enabled"), Some(&ConfigValue::Bool(want_enabled)));
  }
  assert_eq!(resolved.get("def_a").unwrap().get("enabled"), Some(&ConfigValue::Bool(true)));
  assert_eq!(resolved.get("def_z"), Some(&ConfigValue::Int(8080)));

  // Post-resolution mutations verify the promoted KeyIndex on the 14-field object.
  let obj_mut = resolved.as_object_mut().unwrap();
  assert!(obj_mut.remove("f_11").is_some());
  assert_eq!(obj_mut.get("def_z"), Some(&ConfigValue::Int(8080)));
  obj_mut.insert("extra", ConfigValue::Bool(true));
  assert_eq!(obj_mut.get("extra"), Some(&ConfigValue::Bool(true)));

  // Lazy SchemaType::Map resolution at exact threshold (12) and above (13, 16).
  let map_schema = SchemaType::Map { values: Box::new(item) };
  for count in [12usize, 13, 16] {
    let keys: Vec<String> = (0..count).map(|i| format!("m_{i:02}")).collect();
    for mutated in [vec![], vec![0], vec![count / 2], vec![count - 1], vec![0, count - 1]] {
      let entries: Vec<(String, ConfigValue)> = keys.iter().enumerate().map(|(i, k)| (k.clone(), if mutated.contains(&i) { omitted(k) } else { populated(k) })).collect();
      let map_in = ConfigValue::object(entries);
      let mut map_out = map_schema.resolve(&map_in).expect("resolve lazy map");
      let out_keys: Vec<&str> = map_out.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
      assert_eq!(out_keys, keys.iter().map(String::as_str).collect::<Vec<_>>());
      for (i, k) in keys.iter().enumerate() {
        assert_eq!(map_out.get(k).unwrap().get("enabled"), Some(&ConfigValue::Bool(mutated.contains(&i))));
      }
      let m_obj = map_out.as_object_mut().unwrap();
      assert!(m_obj.remove(&keys[0]).is_some());
      assert_eq!(m_obj.get(&keys[count - 1]).unwrap().get("id"), Some(&ConfigValue::String(keys[count - 1].clone())));
    }
  }
}

#[test]
fn wide_schema_object_o1_lookup_and_live_field_mutations_between_calls() {
  let mut builder = SchemaType::object();
  for i in 0..24 {
    builder = builder.field(&format!("f_{i:02}"), u32::schema(), i == 0);
  }
  let mut schema = builder.build();

  let make_full = |extra: Option<(&str, ConfigValue)>| {
    let mut entries: Vec<(String, ConfigValue)> = (0..24_i64).map(|i| (format!("f_{i:02}"), ConfigValue::Int(i))).collect();
    if let Some((k, v)) = extra {
      entries.push((k.into(), v));
    }
    ConfigValue::object(entries)
  };

  let valid = make_full(None);
  let with_added = make_full(Some(("added_live", ConfigValue::String("hello".into()))));

  assert!(schema.validate(&valid).is_ok());
  assert_eq!(schema.validate(&with_added).unwrap_err().message, "unknown field \"added_live\"");

  // Array of wide objects exercises per-call EvalCtx field_sets reuse across elements.
  let arr_schema = SchemaType::Array { items: Box::new(schema.clone()), max_items: None };
  let arr_bad = ConfigValue::Array(vec![valid.clone(), with_added.clone()]);
  let arr_err = arr_schema.validate(&arr_bad).unwrap_err();
  assert_eq!(arr_err.path, "$[1]");
  assert_eq!(arr_err.message, "unknown field \"added_live\"");

  // 1. Live insert into SchemaType::Object.fields: previously unknown field is now valid & defaulted.
  if let SchemaType::Object { fields, .. } = &mut schema {
    fields.insert("added_live".into(), Field::new(String::schema(), false).with_default(ConfigValue::String("def".into())));
  }
  assert!(schema.validate(&with_added).is_ok());
  assert_eq!(schema.resolve(&valid).unwrap().get("added_live"), Some(&ConfigValue::String("def".into())));

  // 2. Live remove from SchemaType::Object.fields: previously known field is now rejected as unknown.
  if let SchemaType::Object { fields, .. } = &mut schema {
    fields.remove("f_10");
  }
  assert_eq!(schema.validate(&valid).unwrap_err().message, "unknown field \"f_10\"");

  // 3. Live strict toggle: unknown field accepted when lenient, rejected again when strict.
  if let SchemaType::Object { strict, .. } = &mut schema {
    *strict = false;
  }
  assert!(schema.validate(&valid).is_ok());
  if let SchemaType::Object { strict, .. } = &mut schema {
    *strict = true;
  }
  assert_eq!(schema.validate(&valid).unwrap_err().message, "unknown field \"f_10\"");
}

#[test]
fn deeply_nested_eval_union_completes_in_linear_time_without_exponential_blowup() {
  use std::time::Instant;

  // Nested union chain where every level matches the value's kind mask (String),
  // failing only at the leaf constraint. With two-pass re-evaluation, depth 40 would
  // trigger O(2^40) recursive evaluations and hang indefinitely.
  for depth in [40usize, 80, MAX_SCHEMA_DEPTH - 2] {
    let mut schema = SchemaType::String { min_len: Some(10), max_len: None, one_of: None };
    for _ in 0..depth {
      schema = SchemaType::Union { variants: vec![schema, SchemaType::Boolean] };
    }

    let failing = ConfigValue::String("short".into());
    let start = Instant::now();
    let val_err = schema.validate(&failing).unwrap_err();
    let res_err = schema.resolve(&failing).unwrap_err();
    let elapsed = start.elapsed();

    assert!(elapsed.as_secs() < 2, "nested union depth {depth} took too long: {elapsed:?}");
    assert_eq!(val_err, res_err);
    assert!(val_err.message.contains("shorter than 10 chars"), "unexpected error: {val_err:?}");
    assert!(schema.validate(&ConfigValue::String("long_enough_string".into())).is_ok());
  }

  // Exceeding MAX_SCHEMA_DEPTH inside nested unions must return a clean nesting depth error.
  let mut too_deep = SchemaType::Boolean;
  for _ in 0..=MAX_SCHEMA_DEPTH {
    too_deep = SchemaType::Union { variants: vec![too_deep] };
  }
  let err = too_deep.validate(&ConfigValue::Bool(true)).unwrap_err();
  assert!(err.message.contains("nesting depth exceeded"), "unexpected error: {err:?}");
}

#[test]
fn unique_items_handles_adversarial_and_deeply_nested_inputs() {
  // 1. Large array (>16 items, triggering hashed bucket path) of deeply nested objects & arrays
  //    at MAX_SCHEMA_DEPTH - 2 (distinct leaves) plus a duplicate at the end.
  let wrap_nested = |depth: usize, leaf: ConfigValue| {
    let mut v = leaf;
    for i in 0..depth {
      if i % 2 == 0 {
        v = ConfigValue::Array(vec![v]);
      } else {
        v = ConfigValue::object(vec![("k".into(), v)]);
      }
    }
    v
  };

  let inner_depth = MAX_SCHEMA_DEPTH - 4;
  let mut inner_schema = SchemaType::Integer { min: None, max: None };
  for i in 0..inner_depth {
    if i % 2 == 0 {
      inner_schema = SchemaType::Array { items: Box::new(inner_schema), max_items: None };
    } else {
      inner_schema = SchemaType::object().field("k", inner_schema, true).build();
    }
  }
  let unique_nested = SchemaType::array(inner_schema).unique_items(true).build();

  let mut items: Vec<ConfigValue> = (0..128_i64).map(|i| wrap_nested(inner_depth, ConfigValue::Int(i))).collect();
  assert!(unique_nested.validate(&ConfigValue::Array(items.clone())).is_ok());

  // Duplicate using Float(42.0) matching Int(42) at deep leaf.
  items.push(wrap_nested(inner_depth, ConfigValue::Float(42.0)));
  let err = unique_nested.validate(&ConfigValue::Array(items)).unwrap_err();
  assert!(err.message.contains("duplicate item at index 128 (matches index 42)"), "unexpected: {err:?}");

  // 2. Objects with many keys in different insertion orders (must detect duplicate via order-independent seeded hash).
  let unique_objs = SchemaType::array(SchemaType::object().lenient().build()).unique_items(true).build();
  let mut objs: Vec<ConfigValue> =
    (0..64_i64).map(|i| ConfigValue::object(vec![("a".into(), ConfigValue::Int(i)), ("b".into(), ConfigValue::String(format!("v{i}"))), ("c".into(), ConfigValue::Bool(i % 2 == 0))])).collect();
  assert!(unique_objs.validate(&ConfigValue::Array(objs.clone())).is_ok());

  objs.push(ConfigValue::object(vec![("c".into(), ConfigValue::Bool(true)), ("b".into(), ConfigValue::String("v10".into())), ("a".into(), ConfigValue::Int(10))]));
  let err = unique_objs.validate(&ConfigValue::Array(objs)).unwrap_err();
  assert!(err.message.contains("duplicate item at index 64 (matches index 10)"), "unexpected: {err:?}");

  // 3. Values whose inner nesting exceeds MAX_SCHEMA_DEPTH inside a lenient object validated by unique_items.
  let deep_obj_arr = SchemaType::array(SchemaType::object().lenient().build()).unique_items(true).build();
  let make_beyond_depth = |tag: i64| {
    let mut v = ConfigValue::object(vec![(format!("leaf_{tag}"), ConfigValue::Int(tag))]);
    for _ in 0..MAX_SCHEMA_DEPTH {
      v = ConfigValue::Array(vec![v]);
    }
    ConfigValue::object(vec![("payload".into(), v)])
  };
  let mut deep_items: Vec<ConfigValue> = (0..40_i64).map(make_beyond_depth).collect();
  assert!(deep_obj_arr.validate(&ConfigValue::Array(deep_items.clone())).is_ok());

  deep_items.push(make_beyond_depth(17));
  let err = deep_obj_arr.validate(&ConfigValue::Array(deep_items)).unwrap_err();
  assert!(err.message.contains("duplicate item at index 40 (matches index 17)"), "unexpected: {err:?}");
}

#[test]
fn validate_all_and_resolve_all_succeed_on_valid_inputs() {
  let endpoint = SchemaType::object().field("url", String::schema(), true).field_with_default("timeoutMs", u32::schema(), ConfigValue::Int(5000)).build();
  let schema = SchemaType::object()
    .field_with_default("host", String::schema(), ConfigValue::String("127.0.0.1".into()))
    .field("endpoints", SchemaType::array(endpoint.clone()).min_items(1).max_items(4).unique_items(true).build(), true)
    .field("services", SchemaType::Map { values: Box::new(endpoint) }, true)
    .field("mode", SchemaType::Union { variants: vec![SchemaType::Boolean, String::schema()] }, true)
    .build();

  let input = ConfigValue::object(vec![
    ("endpoints".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("url".into(), ConfigValue::String("https://a.test".into()))])])),
    ("services".into(), ConfigValue::object(vec![("svc".into(), ConfigValue::object(vec![("url".into(), ConfigValue::String("https://s.test".into()))]))])),
    ("mode".into(), ConfigValue::String("fast".into())),
  ]);

  assert_eq!(schema.validate_all(&input), Ok(()));
  let resolved = schema.resolve_all(&input).expect("resolve_all valid input");
  assert_eq!(resolved, schema.resolve(&input).expect("resolve valid input"));
  assert_eq!(resolved.get("host"), Some(&ConfigValue::String("127.0.0.1".into())));
  assert_eq!(resolved.get("endpoints").unwrap().as_array().unwrap()[0].get("timeoutMs"), Some(&ConfigValue::Int(5000)));
  assert_eq!(resolved.get("services").unwrap().get("svc").unwrap().get("timeoutMs"), Some(&ConfigValue::Int(5000)));
}

#[test]
fn validate_all_and_resolve_all_collect_all_strict_object_errors() {
  let nested = SchemaType::object().field("retries", u16::schema(), true).field_with_default("bad_nested_def", u16::schema(), ConfigValue::Int(-2)).build();
  let schema = SchemaType::object()
    .field("host", String::schema(), true)
    .field("port", u16::schema(), true)
    .field("token", String::schema(), true)
    .field("nested", nested, false)
    .field_with_default("bad_default_a", u16::schema(), ConfigValue::Int(-1))
    .field_with_default("bad_default_b", SchemaType::Boolean, ConfigValue::String("nope".into()))
    .build();

  let invalid = ConfigValue::object(vec![
    ("host".into(), ConfigValue::Int(123)),
    ("nested".into(), ConfigValue::object(vec![("retries".into(), ConfigValue::String("three".into())), ("nested_extra".into(), ConfigValue::Bool(true))])),
    ("unknown_one".into(), ConfigValue::Bool(true)),
    ("unknown_two".into(), ConfigValue::Int(9)),
  ]);

  let val_errs = schema.validate_all(&invalid).unwrap_err();
  let val_pairs: Vec<(&str, &str)> = val_errs.iter().map(|e| (e.path.as_str(), e.message.as_str())).collect();
  assert_eq!(
    val_pairs,
    vec![
      ("$.host", "expected string, got number"),
      ("$.nested.retries", "expected number, got string"),
      ("$.nested", "unknown field \"nested_extra\""),
      ("$", "missing required field \"port\""),
      ("$", "missing required field \"token\""),
      ("$", "unknown field \"unknown_one\""),
      ("$", "unknown field \"unknown_two\""),
    ]
  );

  let res_errs = schema.resolve_all(&invalid).unwrap_err();
  let res_pairs: Vec<(&str, &str)> = res_errs.iter().map(|e| (e.path.as_str(), e.message.as_str())).collect();
  assert_eq!(
    res_pairs,
    vec![
      ("$.bad_default_a", "-1 is below the minimum 0"),
      ("$.bad_default_b", "expected boolean, got string"),
      ("$.host", "expected string, got number"),
      ("$.nested.bad_nested_def", "-2 is below the minimum 0"),
      ("$.nested.retries", "expected number, got string"),
      ("$.nested", "unknown field \"nested_extra\""),
      ("$", "missing required field \"port\""),
      ("$", "missing required field \"token\""),
      ("$", "unknown field \"unknown_one\""),
      ("$", "unknown field \"unknown_two\""),
    ]
  );

  // Large strict object (>12 fields) inside an array exercises ctx.field_sets cache reuse across elements.
  let mut large_builder = SchemaType::object();
  for i in 0..16 {
    large_builder = large_builder.field(&format!("f{i:02}"), u32::schema(), false);
  }
  let large_arr = SchemaType::Array { items: Box::new(large_builder.build()), max_items: None };
  let make_large_obj = |u1: &str, u2: &str| {
    let mut entries: Vec<(String, ConfigValue)> = (0..14).map(|i| (format!("f{i:02}"), ConfigValue::Int(i))).collect();
    entries.push((u1.into(), ConfigValue::Bool(true)));
    entries.push((u2.into(), ConfigValue::Bool(false)));
    ConfigValue::object(entries)
  };
  let large_input = ConfigValue::Array(vec![make_large_obj("extra_a", "extra_b"), make_large_obj("extra_c", "extra_d")]);
  let large_errs = large_arr.validate_all(&large_input).unwrap_err();
  let large_pairs: Vec<(&str, &str)> = large_errs.iter().map(|e| (e.path.as_str(), e.message.as_str())).collect();
  assert_eq!(large_pairs, vec![("$[0]", "unknown field \"extra_a\""), ("$[0]", "unknown field \"extra_b\""), ("$[1]", "unknown field \"extra_c\""), ("$[1]", "unknown field \"extra_d\""),]);
}

#[test]
fn validate_all_and_resolve_all_collect_array_length_item_and_duplicate_errors() {
  // Small array (<= 16): min_items + invalid elements + multiple duplicates (including triplicate).
  let small_schema = SchemaType::array(u16::schema()).min_items(8).unique_items(true).build();
  let small_input =
    ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::String("bad1".into()), ConfigValue::Int(1), ConfigValue::Int(1), ConfigValue::String("bad2".into()), ConfigValue::String("bad1".into())]);
  let errs = small_schema.validate_all(&small_input).unwrap_err();
  let pairs: Vec<(&str, &str)> = errs.iter().map(|e| (e.path.as_str(), e.message.as_str())).collect();
  assert_eq!(
    pairs,
    vec![
      ("$", "fewer than 8 items"),
      ("$[1]", "expected number, got string"),
      ("$[4]", "expected number, got string"),
      ("$[5]", "expected number, got string"),
      ("$", "duplicate item at index 2 (matches index 0)"),
      ("$", "duplicate item at index 3 (matches index 0)"),
      ("$", "duplicate item at index 5 (matches index 1)"),
    ]
  );
  assert_eq!(small_schema.resolve_all(&small_input).unwrap_err(), errs);

  // Large array (> 16, hashed bucket path): max_items + invalid items + multiple duplicates within the max_items prefix.
  let large_schema = SchemaType::array(u16::schema()).max_items(21).unique_items(true).build();
  let mut large_items: Vec<ConfigValue> = (0..18).map(ConfigValue::Int).collect();
  large_items[3] = ConfigValue::String("bad_a".into());
  large_items[10] = ConfigValue::Int(-5);
  large_items.push(ConfigValue::Int(0)); // index 18 -> dup of 0
  large_items.push(ConfigValue::Float(5.0)); // index 19 -> dup of 5
  large_items.push(ConfigValue::Int(0)); // index 20 -> dup of 0
  large_items.push(ConfigValue::String("ignored_past_cap".into())); // index 21 -> past max_items(21), not inspected
  let large_errs = large_schema.validate_all(&ConfigValue::Array(large_items)).unwrap_err();
  let large_pairs: Vec<(&str, &str)> = large_errs.iter().map(|e| (e.path.as_str(), e.message.as_str())).collect();
  assert_eq!(
    large_pairs,
    vec![
      ("$", "more than 21 items"),
      ("$[3]", "expected number, got string"),
      ("$[10]", "-5 is below the minimum 0"),
      ("$", "duplicate item at index 18 (matches index 0)"),
      ("$", "duplicate item at index 19 (matches index 5)"),
      ("$", "duplicate item at index 20 (matches index 0)"),
    ]
  );

  // resolve_all detects duplicates created after materializing defaults on valid items.
  let item_obj = SchemaType::object().field_with_default("v", u16::schema(), ConfigValue::Int(1)).build();
  let unique_defaulted = SchemaType::array(item_obj).unique_items(true).build();
  let dup_after_default = ConfigValue::Array(vec![ConfigValue::object(vec![]), ConfigValue::object(vec![("v".into(), ConfigValue::Int(1))])]);
  assert!(unique_defaulted.validate_all(&dup_after_default).is_ok());
  let dup_errs = unique_defaulted.resolve_all(&dup_after_default).unwrap_err();
  assert_eq!(dup_errs.len(), 1);
  assert_eq!(dup_errs[0].path, "$");
  assert_eq!(dup_errs[0].message, "duplicate item at index 1 (matches index 0)");
}

#[test]
fn validate_all_and_resolve_all_bound_oversized_unique_array_to_max_items() {
  use std::time::Instant;

  let schema = SchemaType::array(u32::schema()).max_items(8).unique_items(true).build();

  // 100,000-element valid array: must complete quickly and only report max_items.
  let valid_100k = ConfigValue::Array((0..100_000_i64).map(ConfigValue::Int).collect());
  let start = Instant::now();
  let val_errs = schema.validate_all(&valid_100k).unwrap_err();
  let res_errs = schema.resolve_all(&valid_100k).unwrap_err();
  let elapsed = start.elapsed();
  assert!(elapsed.as_secs() < 2, "oversized unique array took too long: {elapsed:?}");
  assert_eq!(val_errs, vec![SchemaError { path: "$".into(), message: "more than 8 items".into() }]);
  assert_eq!(res_errs, val_errs);

  // Poison elements at indices >= 8 with invalid types and duplicates to prove at most 8 elements are inspected.
  let mut poisoned: Vec<ConfigValue> = (0..8_i64).map(ConfigValue::Int).collect();
  poisoned.push(ConfigValue::String("must_not_be_inspected".into())); // index 8
  poisoned.push(ConfigValue::Int(0)); // index 9 (duplicate of index 0, must not be hashed/inspected)
  poisoned.resize(100_000, ConfigValue::Bool(false));
  let poisoned_val = ConfigValue::Array(poisoned);
  assert_eq!(schema.validate_all(&poisoned_val).unwrap_err(), val_errs);
  assert_eq!(schema.resolve_all(&poisoned_val).unwrap_err(), val_errs);

  // Errors within the first 8 elements are still collected alongside max_items.
  let mut prefix_bad: Vec<ConfigValue> = (0..20_i64).map(ConfigValue::Int).collect();
  prefix_bad[2] = ConfigValue::String("bad_in_prefix".into());
  prefix_bad[5] = ConfigValue::Int(0); // dup of index 0 inside prefix
  prefix_bad[10] = ConfigValue::String("past_cap".into());
  let prefix_errs = schema.validate_all(&ConfigValue::Array(prefix_bad)).unwrap_err();
  let pairs: Vec<(&str, &str)> = prefix_errs.iter().map(|e| (e.path.as_str(), e.message.as_str())).collect();
  assert_eq!(pairs, vec![("$", "more than 8 items"), ("$[2]", "expected number, got string"), ("$", "duplicate item at index 5 (matches index 0)")]);
}

#[test]
fn validate_all_and_resolve_all_collect_all_map_errors() {
  let map_schema = SchemaType::Map { values: Box::new(u16::schema()) };
  let input = ConfigValue::object(vec![
    ("ok".into(), ConfigValue::Int(80)),
    ("first_bad".into(), ConfigValue::String("8080".into())),
    ("second_bad".into(), ConfigValue::Int(70_000)),
    ("third_bad".into(), ConfigValue::Bool(false)),
  ]);
  let errs = map_schema.validate_all(&input).unwrap_err();
  let pairs: Vec<(&str, &str)> = errs.iter().map(|e| (e.path.as_str(), e.message.as_str())).collect();
  assert_eq!(pairs, vec![("$.first_bad", "expected number, got string"), ("$.second_bad", "70000 is above the maximum 65535"), ("$.third_bad", "expected number, got boolean"),]);
  assert_eq!(map_schema.resolve_all(&input).unwrap_err(), errs);
}

#[test]
fn validate_all_and_resolve_all_handle_unions_without_leaking_candidate_errors() {
  let v1 = SchemaType::object().field("a", String::schema(), true).field("b", u16::schema(), true).build();
  let v2 = SchemaType::object().field("host", String::schema(), true).field_with_default("port", u16::schema(), ConfigValue::Int(443)).build();
  let union = SchemaType::Union { variants: vec![v1, v2] };

  // Earlier variant fails with multiple errors, later variant matches -> zero leaked errors.
  let matching = ConfigValue::object(vec![("host".into(), ConfigValue::String("example.com".into()))]);
  assert_eq!(union.validate_all(&matching), Ok(()));
  let resolved = union.resolve_all(&matching).expect("resolve_all matching later union variant");
  assert_eq!(resolved.get("port"), Some(&ConfigValue::Int(443)));

  // Failing union inside a larger object records a single union error and continues sibling fields.
  let root = SchemaType::object().field("alpha", u16::schema(), true).field("choice", union, true).field("omega", String::schema(), true).build();
  let bad = ConfigValue::object(vec![("alpha".into(), ConfigValue::String("not_num".into())), ("choice".into(), ConfigValue::Int(99)), ("extra".into(), ConfigValue::Bool(true))]);
  let errs = root.validate_all(&bad).unwrap_err();
  assert_eq!(errs.len(), 4, "unexpected errors: {errs:?}");
  assert_eq!(errs[0].path, "$.alpha");
  assert_eq!(errs[0].message, "expected number, got string");
  assert_eq!(errs[1].path, "$.choice");
  assert!(errs[1].message.starts_with("no union variant matched a number"), "unexpected: {:?}", errs[1]);
  assert_eq!(errs[2].path, "$");
  assert_eq!(errs[2].message, "missing required field \"omega\"");
  assert_eq!(errs[3].path, "$");
  assert_eq!(errs[3].message, "unknown field \"extra\"");
  assert_eq!(root.resolve_all(&bad).unwrap_err(), errs);

  // In resolve_all, a union variant whose default is invalid does not match; later valid variant wins.
  let def_union = SchemaType::Union {
    variants: vec![
      SchemaType::object().field_with_default("port", u16::schema(), ConfigValue::Int(-1)).build(),
      SchemaType::object().field_with_default("port", u16::schema(), ConfigValue::Int(8080)).build(),
    ],
  };
  let resolved_def = def_union.resolve_all(&ConfigValue::object(vec![])).expect("resolve_all falls through invalid default variant");
  assert_eq!(resolved_def.get("port"), Some(&ConfigValue::Int(8080)));
}

#[test]
fn validate_all_and_resolve_all_cap_errors_and_enforce_max_depth() {
  assert_eq!(MAX_VALIDATION_ERRORS, 64);

  // 1. Large invalid array caps at MAX_VALIDATION_ERRORS.
  let arr_schema = SchemaType::Array { items: Box::new(u16::schema()), max_items: None };
  let many_bad = ConfigValue::Array((0..200).map(|i| ConfigValue::String(format!("bad_{i}"))).collect());
  let arr_errs = arr_schema.validate_all(&many_bad).unwrap_err();
  assert_eq!(arr_errs.len(), MAX_VALIDATION_ERRORS);
  assert_eq!(arr_errs[0].path, "$[0]");
  assert_eq!(arr_errs[MAX_VALIDATION_ERRORS - 1].path, format!("$[{}]", MAX_VALIDATION_ERRORS - 1));
  assert_eq!(arr_schema.resolve_all(&many_bad).unwrap_err(), arr_errs);

  // 2. Strict object with many unknown keys caps at MAX_VALIDATION_ERRORS.
  let strict_obj = SchemaType::object().field("known", String::schema(), false).build();
  let many_unknown = ConfigValue::object((0..120).map(|i| (format!("u{i}"), ConfigValue::Int(i))).collect::<Vec<_>>());
  let obj_errs = strict_obj.validate_all(&many_unknown).unwrap_err();
  assert_eq!(obj_errs.len(), MAX_VALIDATION_ERRORS);

  // 3. unique_items with many duplicates caps at MAX_VALIDATION_ERRORS.
  let uniq_schema = SchemaType::array(u16::schema()).unique_items(true).build();
  let many_dups = ConfigValue::Array(vec![ConfigValue::Int(7); 200]);
  let dup_errs = uniq_schema.validate_all(&many_dups).unwrap_err();
  assert_eq!(dup_errs.len(), MAX_VALIDATION_ERRORS);

  // 4. Map with many invalid entries caps at MAX_VALIDATION_ERRORS.
  let map_schema = SchemaType::Map { values: Box::new(SchemaType::Boolean) };
  let many_map_bad = ConfigValue::object((0..120).map(|i| (format!("k{i}"), ConfigValue::Int(i))).collect::<Vec<_>>());
  let map_errs = map_schema.validate_all(&many_map_bad).unwrap_err();
  assert_eq!(map_errs.len(), MAX_VALIDATION_ERRORS);

  // 5. MAX_SCHEMA_DEPTH is strictly enforced in both validate_all and resolve_all, while sibling errors still collect.
  let mut deep_schema = SchemaType::Boolean;
  let mut deep_val = ConfigValue::Bool(true);
  for _ in 0..=MAX_SCHEMA_DEPTH {
    deep_schema = SchemaType::Array { items: Box::new(deep_schema), max_items: None };
    deep_val = ConfigValue::Array(vec![deep_val]);
  }
  let wrapper = SchemaType::object().field("deep", deep_schema, true).field("sibling", u16::schema(), true).build();
  let wrapped_val = ConfigValue::object(vec![("deep".into(), deep_val), ("sibling".into(), ConfigValue::String("bad".into()))]);
  let depth_errs = wrapper.validate_all(&wrapped_val).unwrap_err();
  assert_eq!(depth_errs.len(), 2, "unexpected depth errors: {depth_errs:?}");
  assert!(depth_errs[0].message.contains("nesting depth exceeded"));
  assert_eq!(depth_errs[1].path, "$.sibling");
  assert_eq!(depth_errs[1].message, "expected number, got string");
  assert_eq!(wrapper.resolve_all(&wrapped_val).unwrap_err(), depth_errs);
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
  let mut h = 0xcbf2_9ce4_8422_2325_u64;
  for &b in bytes {
    h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
  }
  h
}

#[test]
fn unique_items_resists_fnv1a_collision_workload_for_strings_and_objects() {
  use std::time::Instant;

  let mut colliding = Vec::with_capacity(1024);
  let mut n = 0_u64;
  while colliding.len() < 1024 {
    let candidate = format!("item_{n}");
    if (fnv1a_64(candidate.as_bytes()) & 0x7ff) == 0 {
      colliding.push(candidate);
    }
    n += 1;
  }

  let start = Instant::now();
  let str_unique = SchemaType::array(String::schema()).unique_items(true).build();
  let mut str_items: Vec<ConfigValue> = colliding.iter().cloned().map(ConfigValue::String).collect();
  assert!(str_unique.validate(&ConfigValue::Array(str_items.clone())).is_ok());

  str_items.push(ConfigValue::String(colliding[512].clone()));
  let err = str_unique.validate(&ConfigValue::Array(str_items)).unwrap_err();
  assert!(err.message.contains("duplicate item at index 1024 (matches index 512)"), "unexpected: {err:?}");

  let obj_unique = SchemaType::array(SchemaType::object().field("k", String::schema(), true).build()).unique_items(true).build();
  let mut obj_items: Vec<ConfigValue> = colliding.iter().cloned().map(|s| ConfigValue::object(vec![("k".into(), ConfigValue::String(s))])).collect();
  assert!(obj_unique.validate(&ConfigValue::Array(obj_items.clone())).is_ok());

  obj_items.push(ConfigValue::object(vec![("k".into(), ConfigValue::String(colliding[77].clone()))]));
  let err = obj_unique.validate(&ConfigValue::Array(obj_items)).unwrap_err();
  assert!(err.message.contains("duplicate item at index 1024 (matches index 77)"), "unexpected: {err:?}");
  assert!(start.elapsed().as_secs() < 2, "unique_items collision workload took too long: {:?}", start.elapsed());
}

#[test]
fn eval_union_cached_kind_mask_nested_mixed_kinds_depth_boundary_and_fallbacks() {
  use std::time::Instant;

  // Build a nested union covering all schema kinds: Optional(Boolean), Integer, Number, String,
  // BoundedArray, Object (with default), Map, and an empty Union.
  let obj_variant = SchemaType::object()
    .field("kind", SchemaType::String { min_len: Some(1), max_len: None, one_of: Some(vec!["svc".into()]) }, true)
    .field_with_default("retries", SchemaType::Integer { min: Some(0), max: Some(5) }, ConfigValue::Int(2))
    .build();
  let arr_variant = SchemaType::array(SchemaType::Integer { min: Some(1), max: Some(100) }).min_items(1).unique_items(true).build();
  let map_variant = SchemaType::Map { values: Box::new(SchemaType::Boolean) };

  let mut nested_leaf = SchemaType::Union {
    variants: vec![SchemaType::Union { variants: vec![] }, SchemaType::Optional { inner: Box::new(SchemaType::Boolean) }, SchemaType::String { min_len: Some(3), max_len: Some(16), one_of: None }],
  };
  for _ in 0..40 {
    nested_leaf = SchemaType::Union { variants: vec![nested_leaf] };
  }
  let mixed_union = SchemaType::Union { variants: vec![nested_leaf, SchemaType::Integer { min: Some(10), max: Some(20) }, arr_variant, obj_variant, map_variant] };

  // Validate and resolve a 1,024-element array of mixed valid values exercising cached kind masks.
  let batch_schema = SchemaType::Array { items: Box::new(mixed_union.clone()), max_items: None };
  let batch_items: Vec<ConfigValue> = (0..1024_i64)
    .map(|i| match i % 6 {
      0 => ConfigValue::Null,
      1 => ConfigValue::Bool(i % 2 == 0),
      2 => ConfigValue::String(format!("val_{i:04}")),
      3 => ConfigValue::Int(10 + (i % 11)),
      4 => ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Int(2)]),
      _ => ConfigValue::object(vec![("kind".into(), ConfigValue::String("svc".into()))]),
    })
    .collect();
  let batch = ConfigValue::Array(batch_items);

  let start = Instant::now();
  assert!(batch_schema.validate(&batch).is_ok());
  let resolved = batch_schema.resolve(&batch).expect("resolve mixed union batch");
  assert!(start.elapsed().as_secs() < 2, "cached union mask batch took too long: {:?}", start.elapsed());

  // Verify object default was applied on resolved object elements.
  let resolved_items = resolved.as_array().expect("resolved array");
  assert_eq!(resolved_items[5].get("retries"), Some(&ConfigValue::Int(2)));

  // Non-matching / constraint-failing values produce accurate per-variant error reasons.
  let err_short = mixed_union.validate(&ConfigValue::String("ab".into())).unwrap_err();
  assert!(err_short.message.starts_with("no union variant matched a string"), "unexpected: {err_short:?}");
  assert!(err_short.message.contains("shorter than 3 chars"), "unexpected: {err_short:?}");

  let err_num = mixed_union.validate(&ConfigValue::Int(99)).unwrap_err();
  assert!(err_num.message.starts_with("no union variant matched a number"), "unexpected: {err_num:?}");
  assert!(err_num.message.contains("99 is above the maximum 20"), "unexpected: {err_num:?}");

  // Fallback to map variant when object variant rejects an unknown field.
  let map_val = ConfigValue::object(vec![("flag".into(), ConfigValue::Bool(true))]);
  assert!(mixed_union.validate(&map_val).is_ok());

  // Depth boundary: Optional chain inside Union right at MAX_SCHEMA_DEPTH - 2 (valid) vs MAX_SCHEMA_DEPTH (rejected).
  let mut opt_at_limit = SchemaType::Boolean;
  for _ in 0..(MAX_SCHEMA_DEPTH - 2) {
    opt_at_limit = SchemaType::Optional { inner: Box::new(opt_at_limit) };
  }
  let boundary_union = SchemaType::Union { variants: vec![opt_at_limit, SchemaType::String { min_len: None, max_len: None, one_of: None }] };
  assert!(boundary_union.validate(&ConfigValue::Bool(true)).is_ok());
  assert!(boundary_union.validate(&ConfigValue::Null).is_ok());
  assert!(boundary_union.validate(&ConfigValue::String("ok".into())).is_ok());
  assert!(boundary_union.validate(&ConfigValue::Int(1)).is_err());

  let mut opt_over_limit = SchemaType::Boolean;
  for _ in 0..MAX_SCHEMA_DEPTH {
    opt_over_limit = SchemaType::Optional { inner: Box::new(opt_over_limit) };
  }
  let over_limit_union = SchemaType::Union { variants: vec![opt_over_limit] };
  let depth_err = over_limit_union.validate(&ConfigValue::Bool(true)).unwrap_err();
  assert!(depth_err.message.contains("nesting depth exceeded"), "unexpected: {depth_err:?}");
}

#[test]
fn unique_items_flat_table_handles_hash_collisions_and_duplicate_reporting() {
  fn deep_leaf_object(leaf: i64) -> ConfigValue {
    let mut inner = ConfigValue::Int(leaf);
    for _ in 0..=MAX_SCHEMA_DEPTH {
      inner = ConfigValue::Array(vec![inner]);
    }
    ConfigValue::object(vec![("deep".into(), inner)])
  }

  // Values differing only beyond MAX_SCHEMA_DEPTH hash identically in hash_config_value,
  // forcing true 64-bit hash collisions in the flat open-addressed table (> 16 items).
  let lenient_unique = SchemaType::array(SchemaType::object().lenient().build()).unique_items(true).build();
  let mut colliding: Vec<ConfigValue> = (0..24_i64).map(deep_leaf_object).collect();
  assert!(lenient_unique.validate(&ConfigValue::Array(colliding.clone())).is_ok());
  assert!(lenient_unique.validate_all(&ConfigValue::Array(colliding.clone())).is_ok());

  // Append duplicates of index 0, index 5, and a third copy of index 0 (must still report first match 0).
  colliding.push(deep_leaf_object(0));
  colliding.push(deep_leaf_object(5));
  colliding.push(deep_leaf_object(0));
  let colliding_arr = ConfigValue::Array(colliding);
  let first_err = lenient_unique.validate(&colliding_arr).unwrap_err();
  assert_eq!(first_err.path, "$");
  assert_eq!(first_err.message, "duplicate item at index 24 (matches index 0)");

  let all_errs = lenient_unique.validate_all(&colliding_arr).unwrap_err();
  let msgs: Vec<&str> = all_errs.iter().map(|e| e.message.as_str()).collect();
  assert_eq!(msgs, vec!["duplicate item at index 24 (matches index 0)", "duplicate item at index 25 (matches index 5)", "duplicate item at index 26 (matches index 0)",]);

  // Order-independent object hashing on > 16 items.
  let mut objs: Vec<ConfigValue> = (0..20_i64).map(|i| ConfigValue::object(vec![("a".into(), ConfigValue::Int(i)), ("b".into(), ConfigValue::String(format!("v{i}")))])).collect();
  objs.push(ConfigValue::object(vec![("b".into(), ConfigValue::String("v3".into())), ("a".into(), ConfigValue::Int(3))]));
  let obj_arr = ConfigValue::Array(objs);
  assert_eq!(lenient_unique.validate(&obj_arr).unwrap_err().message, "duplicate item at index 20 (matches index 3)");
  let obj_errs = lenient_unique.validate_all(&obj_arr).unwrap_err();
  assert_eq!(obj_errs.len(), 1);
  assert_eq!(obj_errs[0].message, "duplicate item at index 20 (matches index 3)");

  // Numeric & NaN equivalence across > 16 items (Int(0) == Float(-0.0), Int(7) == Float(7.0), NaN == NaN).
  let num_unique = SchemaType::array(SchemaType::Union { variants: vec![SchemaType::Number { min: None, max: None, integer: false }, SchemaType::Boolean] }).unique_items(true).build();
  let mut nums: Vec<ConfigValue> = (0..18_i64).map(ConfigValue::Int).collect();
  nums.push(ConfigValue::Float(f64::NAN));
  nums.push(ConfigValue::Float(-0.0));
  nums.push(ConfigValue::Float(7.0));
  nums.push(ConfigValue::Float(f64::NAN));
  // Validate with lenient object wrapper so NaN is allowed through item schema into check_unique_items.
  let wrapped: Vec<ConfigValue> = nums.into_iter().map(|v| ConfigValue::object(vec![("n".into(), v)])).collect();
  let wrapped_arr = ConfigValue::Array(wrapped);
  assert_eq!(lenient_unique.validate(&wrapped_arr).unwrap_err().message, "duplicate item at index 19 (matches index 0)");
  let num_errs = lenient_unique.validate_all(&wrapped_arr).unwrap_err();
  let num_msgs: Vec<&str> = num_errs.iter().map(|e| e.message.as_str()).collect();
  assert_eq!(num_msgs, vec!["duplicate item at index 19 (matches index 0)", "duplicate item at index 20 (matches index 7)", "duplicate item at index 21 (matches index 18)",]);
  // Sanity-check non-NaN numeric array with unique_items > 16 passes when distinct.
  let distinct_nums: Vec<ConfigValue> = (0..32_i64).map(ConfigValue::Int).collect();
  assert!(num_unique.validate(&ConfigValue::Array(distinct_nums)).is_ok());
}
