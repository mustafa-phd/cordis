use std::collections::BTreeMap;

use cordis_spec::schema::{Field, MAX_SCHEMA_DEPTH, MAX_VALIDATION_ERRORS, SchemaType};
use cordis_spec::value::ConfigValue;

const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

fn s(v: &str) -> ConfigValue {
  ConfigValue::String(v.into())
}
fn obj(entries: impl IntoIterator<Item = (&'static str, ConfigValue)>) -> ConfigValue {
  ConfigValue::object(entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>())
}
fn s_str() -> SchemaType {
  SchemaType::string()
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
  let s = SchemaType::String { min_len: Some(2), max_len: Some(4), one_of: None };
  assert!(s.validate(&ConfigValue::String("hé".into())).is_ok());
  assert_err_contains(s.validate(&ConfigValue::String("🚀".into())), "shorter than 2 chars");
  assert_err_contains(s.validate(&ConfigValue::String("abcde".into())), "longer than 4 chars");

  // Small one_of (linear scan).
  let small = SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["red".into(), "green".into(), "blue".into()]) };
  assert!(small.validate(&ConfigValue::String("green".into())).is_ok());
  assert_err_contains(small.validate(&ConfigValue::String("yellow".into())), "value must be one of");

  // Large one_of (>= 24 triggers indexed lookup cache).
  let choices: Vec<String> = (0..40).map(|i| format!("opt_{i}")).collect();
  let large = SchemaType::String { min_len: None, max_len: None, one_of: Some(choices) };
  assert!(large.validate(&ConfigValue::String("opt_0".into())).is_ok());
  assert!(large.validate(&ConfigValue::String("opt_39".into())).is_ok());
  assert_err_contains(large.validate(&ConfigValue::String("opt_40".into())), "value must be one of");
}

#[test]
fn array_bounds_and_unique_items_with_numeric_equivalence_and_large_sets() {
  let any_num_or_obj = SchemaType::Union {
    variants: vec![SchemaType::Number { min: None, max: None, integer: false }, SchemaType::Map { values: Box::new(SchemaType::Number { min: None, max: None, integer: false }) }],
  };
  let arr = SchemaType::array(any_num_or_obj).min_items(1).max_items(4).unique_items(true).build();
  assert_err_contains(arr.validate(&ConfigValue::Array(vec![])), "fewer than 1 items");
  assert_err_contains(arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(1); 5])), "more than 4 items");
  // Int(1) == Float(1.0) must be caught as duplicate.
  assert_err_contains(arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Float(1.0)])), "duplicate item at index 1");
  // Key-order-independent object duplicates.
  let o1 = ConfigValue::object(vec![("a".into(), ConfigValue::Int(1)), ("b".into(), ConfigValue::Int(2))]);
  let o2 = ConfigValue::object(vec![("b".into(), ConfigValue::Int(2)), ("a".into(), ConfigValue::Float(1.0))]);
  assert_err_contains(arr.validate(&ConfigValue::Array(vec![o1, o2])), "duplicate item at index 1");

  let big_schema = SchemaType::array(SchemaType::integer()).unique_items(true).build();
  let mut items: Vec<ConfigValue> = (0..64).map(ConfigValue::Int).collect();
  assert!(big_schema.validate(&ConfigValue::Array(items.clone())).is_ok());
  items.push(ConfigValue::Float(32.0));
  assert_err_contains(big_schema.validate(&ConfigValue::Array(items)), "duplicate item at index 64 (matches index 32)");
}

#[test]
fn object_strict_lenient_defaults_and_wide_objects() {
  let schema = SchemaType::object()
    .field("host", s_str(), true)
    .field_with_default("port", SchemaType::integer_range(Some(1), Some(65535)), ConfigValue::Int(8080))
    .field("debug", SchemaType::Boolean, false)
    .build();

  let input = obj([("host", s("localhost"))]);
  assert!(schema.validate(&input).is_ok());
  let resolved = schema.resolve(&input).unwrap();
  assert_eq!(resolved.get("port"), Some(&ConfigValue::Int(8080)));
  assert_eq!(resolved.get("host"), Some(&s("localhost")));

  let extra = obj([("host", s("localhost")), ("extra", ConfigValue::Int(1))]);
  assert_err_contains(schema.validate(&extra), "unknown field \"extra\"");

  let lenient = SchemaType::object().field("host", s_str(), true).lenient().build();
  assert_eq!(lenient.resolve(&extra).unwrap().get("extra"), Some(&ConfigValue::Int(1)));

  let (mut builder, mut input_entries) = (SchemaType::object(), Vec::new());
  for i in 0..128_i64 {
    let name = format!("f{i:03}");
    if i % 2 == 0 {
      builder = builder.field(&name, SchemaType::integer(), true);
      input_entries.push((name, ConfigValue::Int(i)));
    } else {
      builder = builder.field_with_default(&name, SchemaType::integer(), ConfigValue::Int(i * 10));
    }
  }
  let resolved_wide = builder.build().resolve(&ConfigValue::object(input_entries)).unwrap();
  assert_eq!(resolved_wide.as_object_ref().unwrap().len(), 128);
  assert_eq!(resolved_wide.get("f001"), Some(&ConfigValue::Int(10)));
  assert_eq!(resolved_wide.get("f126"), Some(&ConfigValue::Int(126)));
}

#[test]
fn map_optional_and_union_with_kind_mask_and_tagged_variants() {
  let map_s = SchemaType::Map { values: Box::new(SchemaType::Integer { min: Some(0), max: None }) };
  assert!(map_s.validate(&ConfigValue::object(vec![("a".into(), ConfigValue::Int(1)), ("b".into(), ConfigValue::Int(2))])).is_ok());
  let map_err = map_s.validate(&ConfigValue::object(vec![("a".into(), ConfigValue::Int(-1))])).unwrap_err();
  assert_eq!(map_err.path, "$.a");
  assert!(map_err.message.contains("below the minimum"), "unexpected map error: {map_err}");

  let opt_s = SchemaType::Optional { inner: Box::new(SchemaType::Boolean) };
  assert!(opt_s.validate(&ConfigValue::Null).is_ok());
  assert!(opt_s.validate(&ConfigValue::Bool(true)).is_ok());
  assert_err_contains(opt_s.validate(&ConfigValue::Int(0)), "expected boolean, got number");

  // 64-variant tagged union exercises kind-mask prefilter and variant dispatch.
  let variants: Vec<SchemaType> = (0..64)
    .map(|i| {
      SchemaType::object()
        .field("kind", SchemaType::String { min_len: None, max_len: None, one_of: Some(vec![format!("v{i}")]) }, true)
        .field_with_default("val", SchemaType::Integer { min: None, max: None }, ConfigValue::Int(i))
        .build()
    })
    .collect();
  let union_s = SchemaType::Union { variants };

  let matched = union_s.resolve(&ConfigValue::object(vec![("kind".into(), ConfigValue::String("v63".into()))])).unwrap();
  assert_eq!(matched.get("val"), Some(&ConfigValue::Int(63)));
  assert_err_contains(union_s.validate(&ConfigValue::String("wrong-kind".into())), "no union variant matched a string");
  assert_err_contains(union_s.validate(&ConfigValue::object(vec![("kind".into(), ConfigValue::String("v999".into()))])), "no union variant matched a object");
}

#[test]
fn validate_all_and_resolve_all_error_cap_and_depth_limit() {
  // More than MAX_VALIDATION_ERRORS (64) invalid elements must cap at 64 errors.
  let arr_s = SchemaType::array(SchemaType::Integer { min: Some(0), max: None }).build();
  let bad = ConfigValue::Array(vec![ConfigValue::Int(-1); 100]);
  let errs = arr_s.validate_all(&bad).unwrap_err();
  assert_eq!(errs.len(), MAX_VALIDATION_ERRORS);
  assert_eq!(errs[0].path, "$[0]");

  let r_errs = arr_s.resolve_all(&bad).unwrap_err();
  assert_eq!(r_errs.len(), MAX_VALIDATION_ERRORS);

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
  assert_eq!((doc.get("$schema"), doc.get("title"), doc.get("description"), doc.get("type")), (Some(&s(DRAFT_2020_12)), Some(&s("Flag")), Some(&s("Toggle")), Some(&s("boolean"))));
  assert_eq!(SchemaType::Boolean.to_json_schema_document(Some("Flag"), Some("Toggle")).0, doc);

  let obj_s = SchemaType::object()
    .field("host", SchemaType::String { min_len: Some(1), max_len: Some(255), one_of: None }, true)
    .field_with_default("mode", SchemaType::one_of(["a", "b"]), s("a"))
    .with_description("Execution mode")
    .build();
  let js = obj_s.to_json_schema(None, None);
  assert_eq!((js.get("type"), js.get("additionalProperties"), js.get("required")), (Some(&s("object")), Some(&ConfigValue::Bool(false)), Some(&ConfigValue::Array(vec![s("host")]))));
  let mode_prop = js.get("properties").unwrap().get("mode").unwrap();
  assert_eq!((mode_prop.get("default"), mode_prop.get("description"), mode_prop.get("enum")), (Some(&s("a")), Some(&s("Execution mode")), Some(&ConfigValue::Array(vec![s("a"), s("b")]))));

  let map_js = SchemaType::map(SchemaType::integer_range(Some(0), Some(10))).to_json_schema(None, None);
  assert_eq!(map_js.get("additionalProperties").unwrap().get("type"), Some(&s("integer")));
  let arr_js = SchemaType::array(s_str()).min_items(1).max_items(5).unique_items(true).build().to_json_schema(None, None);
  assert_eq!((arr_js.get("minItems"), arr_js.get("maxItems"), arr_js.get("uniqueItems")), (Some(&ConfigValue::Int(1)), Some(&ConfigValue::Int(5)), Some(&ConfigValue::Bool(true))));
  assert_eq!(SchemaType::union([s_str(), SchemaType::Boolean]).to_json_schema(None, None).get("anyOf").unwrap().as_array().unwrap().len(), 2);

  let mut deep = SchemaType::Boolean;
  for _ in 0..(MAX_SCHEMA_DEPTH + 5) {
    deep = SchemaType::Optional { inner: Box::new(deep) };
  }
  assert_eq!(deep.to_json_schema(None, None).get("$schema"), Some(&s(DRAFT_2020_12)));

  let mut fields = BTreeMap::new();
  fields.insert("k".to_owned(), Field::new(SchemaType::Boolean, false));
  assert_eq!(SchemaType::Object { fields, strict: false }.name(), "object");
}

#[test]
fn concise_schema_builders_field_description_and_object_helpers() {
  assert_eq!(Field::new(SchemaType::string(), true).with_description("Service host").description.as_deref(), Some("Service host"));

  let mode = SchemaType::one_of(["fast", "balanced", "strict"]);
  assert!(mode.validate(&s("balanced")).is_ok());
  assert_err_contains(mode.validate(&s("unknown")), "value must be one of");
  assert_eq!(mode.to_json_schema(None, None).get("enum"), Some(&ConfigValue::Array(vec![s("fast"), s("balanced"), s("strict")])));

  let int_closed = SchemaType::integer_range(Some(1), Some(10));
  assert!(int_closed.validate(&ConfigValue::Int(1)).is_ok() && int_closed.validate(&ConfigValue::Int(10)).is_ok());
  assert_err_contains(int_closed.validate(&ConfigValue::Int(0)), "below the minimum");
  assert_err_contains(int_closed.validate(&ConfigValue::Int(11)), "above the maximum");
  let int_lower = SchemaType::integer_range(Some(0), None);
  assert!(int_lower.validate(&ConfigValue::Int(i64::MAX)).is_ok());
  assert_err_contains(int_lower.validate(&ConfigValue::Int(-1)), "below the minimum");
  let int_lower_js = int_lower.to_json_schema(None, None);
  assert_eq!((int_lower_js.get("minimum"), int_lower_js.get("maximum")), (Some(&ConfigValue::Int(0)), None));

  let num_upper = SchemaType::number_range(None, Some(1.5));
  assert!(num_upper.validate(&ConfigValue::Float(-100.25)).is_ok() && num_upper.validate(&ConfigValue::Float(1.5)).is_ok());
  assert_err_contains(num_upper.validate(&ConfigValue::Float(1.51)), "above the maximum");
  let num_upper_js = num_upper.to_json_schema(None, None);
  assert_eq!((num_upper_js.get("minimum"), num_upper_js.get("maximum")), (None, Some(&ConfigValue::Float(1.5))));

  let opt_b = SchemaType::boolean().optional();
  assert_eq!(SchemaType::optional(SchemaType::boolean()), opt_b);
  assert!(opt_b.validate(&ConfigValue::Null).is_ok() && opt_b.validate(&ConfigValue::Bool(false)).is_ok());
  assert_err_contains(opt_b.validate(&ConfigValue::Int(1)), "expected boolean, got number");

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
  assert_eq!((resolved.get("enabled"), resolved.get("retries"), resolved.get("mode")), (Some(&ConfigValue::Bool(true)), Some(&ConfigValue::Int(2)), Some(&s("balanced"))));
  assert_err_contains(schema.validate(&obj([])), "missing required field \"name\"");

  let js = schema.to_json_schema(Some("Demo"), None);
  assert_eq!(js.get("required"), Some(&ConfigValue::Array(vec![s("name")])));
  let props = js.get("properties").unwrap();
  assert_eq!(props.get("name").unwrap().get("description"), Some(&s("Plugin name")));
  assert_eq!((props.get("enabled").unwrap().get("default"), props.get("enabled").unwrap().get("description")), (Some(&ConfigValue::Bool(true)), Some(&s("Enable plugin"))));
  assert_eq!(props.get("target").unwrap().get("anyOf").unwrap().as_array().unwrap().len(), 2);
  assert_eq!(props.get("labels").unwrap().get("additionalProperties").unwrap().get("anyOf").unwrap().as_array().unwrap().len(), 2);
}

#[test]
fn const_literal_matching_errors_and_json_schema() {
  let c_str = SchemaType::const_value("create");
  assert_eq!(c_str.name(), "const");
  assert!(c_str.validate(&s("create")).is_ok());
  assert_eq!(c_str.resolve(&s("create")).unwrap(), s("create"));
  assert_err_contains(c_str.validate(&s("delete")), "expected const \"create\", got \"delete\"");
  assert_err_contains(c_str.validate(&ConfigValue::Int(1)), "expected const \"create\", got number");

  let c_int = SchemaType::const_value(42_i64);
  assert!(c_int.validate(&ConfigValue::Int(42)).is_ok() && c_int.validate(&ConfigValue::Float(42.0)).is_ok());
  assert_err_contains(c_int.validate(&ConfigValue::Int(99)), "expected const 42, got 99");

  let c_bool = SchemaType::const_value(true);
  assert!(c_bool.validate(&ConfigValue::Bool(true)).is_ok());
  assert_err_contains(c_bool.validate(&ConfigValue::Bool(false)), "expected const true, got false");

  let c_null = SchemaType::const_value(ConfigValue::Null);
  assert!(c_null.validate(&ConfigValue::Null).is_ok());
  assert_err_contains(c_null.validate(&ConfigValue::Bool(false)), "expected const null, got boolean");

  let c_arr = SchemaType::const_value(vec![ConfigValue::Int(1), s("a")]);
  assert!(c_arr.validate(&ConfigValue::Array(vec![ConfigValue::Float(1.0), s("a")])).is_ok());
  assert_err_contains(c_arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(1)])), "expected const array value");
  assert_err_contains(c_arr.validate(&ConfigValue::Int(1)), "expected const array, got number");

  let c_obj = SchemaType::const_value(obj([("a", ConfigValue::Int(1)), ("b", ConfigValue::Bool(true))]));
  assert!(c_obj.validate(&obj([("b", ConfigValue::Bool(true)), ("a", ConfigValue::Float(1.0))])).is_ok());
  assert_err_contains(c_obj.validate(&obj([("a", ConfigValue::Int(2))])), "expected const object value");

  let u = SchemaType::union([SchemaType::const_value("auto"), SchemaType::integer_range(Some(1), Some(10))]);
  assert!(u.validate(&s("auto")).is_ok() && u.validate(&ConfigValue::Int(5)).is_ok());
  assert_err_contains(u.validate(&s("manual")), "expected const \"auto\", got \"manual\"");

  let js_str = c_str.to_json_schema(Some("Action"), None);
  assert_eq!((js_str.get("$schema"), js_str.get("const"), js_str.get("type")), (Some(&s(DRAFT_2020_12)), Some(&s("create")), None));
  let js_int = c_int.to_json_schema(None, None);
  assert_eq!((js_int.get("const"), js_int.get("type")), (Some(&ConfigValue::Int(42)), None));
}

#[test]
fn discriminated_union_o1_dispatch_pinpoint_errors_and_edge_cases() {
  // Explicit discriminator field preserved, and omitted discriminator field auto-populated as required Const.
  let http_branch = SchemaType::object()
    .required_field("type", SchemaType::const_value("http"))
    .with_description("HTTP transport")
    .required_field("url", SchemaType::String { min_len: Some(1), max_len: None, one_of: None })
    .field_with_default("timeout_ms", SchemaType::integer_range(Some(1), Some(60_000)), ConfigValue::Int(5_000))
    .build();
  let local_branch = SchemaType::object()
    .required_field("path", SchemaType::String { min_len: Some(1), max_len: None, one_of: None })
    .field_with_default("readonly", SchemaType::boolean(), ConfigValue::Bool(false))
    .build();

  let transport = SchemaType::discriminated_union("type").variant("http", http_branch).variant("local", local_branch).build();
  assert_eq!(transport.name(), "object");

  let http_in = obj([("type", s("http")), ("url", s("https://example.com"))]);
  assert!(transport.validate(&http_in).is_ok());
  assert_eq!(transport.resolve(&http_in).unwrap().get("timeout_ms"), Some(&ConfigValue::Int(5_000)));
  let local_in = obj([("type", s("local")), ("path", s("/tmp/data"))]);
  assert!(transport.validate(&local_in).is_ok());
  assert_eq!(transport.resolve(&local_in).unwrap().get("readonly"), Some(&ConfigValue::Bool(false)));

  let bad_http = obj([("type", s("http")), ("url", s("https://example.com")), ("timeout_ms", ConfigValue::Int(99_999))]);
  let err = transport.validate(&bad_http).unwrap_err();
  assert_eq!(err.path, "$.timeout_ms");
  assert!(err.message.contains("above the maximum 60000") && !err.message.contains("no union variant"), "got {err}");

  let multi_bad = obj([("type", s("http")), ("timeout_ms", ConfigValue::Int(0)), ("extra", ConfigValue::Bool(true))]);
  let all_errs = transport.validate_all(&multi_bad).unwrap_err();
  assert_eq!(all_errs.len(), 3, "expected 3 errors: {all_errs:?}");
  assert!(all_errs.iter().any(|e| e.path == "$" && e.message.contains("missing required field \"url\"")));
  assert!(all_errs.iter().any(|e| e.path == "$.timeout_ms" && e.message.contains("below the minimum")));
  assert!(all_errs.iter().any(|e| e.path == "$" && e.message.contains("unknown field \"extra\"")));
  assert_eq!(transport.resolve_all(&multi_bad).unwrap_err(), all_errs);

  let non_obj = transport.validate(&ConfigValue::Int(7)).unwrap_err();
  assert_eq!((non_obj.path.as_str(), non_obj.message.contains("expected object, got number")), ("$", true));
  let missing_disc = transport.validate(&obj([("url", s("x"))])).unwrap_err();
  assert_eq!((missing_disc.path.as_str(), missing_disc.message.contains("missing discriminator field \"type\"")), ("$", true));
  let non_str_disc = transport.validate(&obj([("type", ConfigValue::Int(123))])).unwrap_err();
  assert_eq!((non_str_disc.path.as_str(), non_str_disc.message.contains("expected string for discriminator field \"type\", got number")), ("$.type", true));
  let unknown_disc = transport.validate(&obj([("type", s("grpc"))])).unwrap_err();
  assert_eq!(unknown_disc.path, "$.type");
  assert!(unknown_disc.message.contains("unknown discriminator value \"grpc\"") && unknown_disc.message.contains("\"http\"") && unknown_disc.message.contains("\"local\""));

  let empty_err = SchemaType::discriminated_union("kind").build().validate(&obj([("kind", s("x"))])).unwrap_err();
  assert_eq!((empty_err.path.as_str(), empty_err.message.contains("no variants defined")), ("$.kind", true));

  let large = SchemaType::discriminated_union("kind")
    .variants((0..128_i64).map(|i| {
      (
        format!("v{i}"),
        SchemaType::object().required_field("payload", SchemaType::integer_range(Some(i), Some(i + 10))).field_with_default("tag_id", SchemaType::integer(), ConfigValue::Int(i)).build(),
      )
    }))
    .build();
  assert_eq!(large.resolve(&obj([("kind", s("v127")), ("payload", ConfigValue::Int(130))])).unwrap().get("tag_id"), Some(&ConfigValue::Int(127)));
  let branch_err = large.validate(&obj([("kind", s("v127")), ("payload", ConfigValue::Int(1))])).unwrap_err();
  assert_eq!((branch_err.path.as_str(), branch_err.message.contains("below the minimum 127")), ("$.payload", true));
  assert_err_contains(large.validate(&obj([("kind", s("v999"))])), "... and 120 more");

  let js = transport.to_json_schema(Some("Transport"), Some("Connection transport"));
  assert_eq!(js.get("$schema"), Some(&s(DRAFT_2020_12)));
  assert_eq!(js.get("type"), Some(&s("object")));
  assert_eq!(js.get("discriminator").and_then(|d| d.get("propertyName")), Some(&s("type")));
  let one_of = js.get("oneOf").and_then(ConfigValue::as_array).unwrap();
  assert_eq!(one_of.len(), 2);
  let http_js_type = one_of[0].get("properties").unwrap().get("type").unwrap();
  assert_eq!((http_js_type.get("const"), http_js_type.get("description")), (Some(&s("http")), Some(&s("HTTP transport"))));
  assert_eq!(one_of[1].get("properties").unwrap().get("type").unwrap().get("const"), Some(&s("local")));

  let mut deep_du = SchemaType::object().required_field("leaf", SchemaType::boolean()).build();
  for _ in 0..MAX_SCHEMA_DEPTH {
    deep_du = SchemaType::discriminated_union("k").variant("a", deep_du).build();
  }
  assert_err_contains(deep_du.validate(&obj([("k", s("a")), ("leaf", ConfigValue::Bool(true))])), "depth");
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
fn compiled_schema_o1_one_of_and_64_variant_tagged_union_dispatch() {
  let one_of_schema = SchemaType::one_of((0..128).map(|i| format!("opt_{i}")));
  let compiled_enum = one_of_schema.compile();
  assert_eq!(compiled_enum.schema(), &one_of_schema);
  for _ in 0..16 {
    for idx in [0, 64, 127] {
      let val = ConfigValue::String(format!("opt_{idx}"));
      assert!(compiled_enum.validate(&val).is_ok());
      assert_eq!(compiled_enum.resolve(&val).unwrap(), val);
    }
    assert_err_contains(compiled_enum.validate(&s("opt_128")), "value must be one of");
  }

  for use_const in [true, false] {
    let variants: Vec<SchemaType> = (0..64_i64)
      .map(|i| {
        let tag = format!("v{i}");
        let disc = if use_const { SchemaType::const_value(tag) } else { SchemaType::one_of([tag]) };
        SchemaType::object()
          .required_field("kind", disc)
          .required_field("payload", SchemaType::integer_range(Some(i), Some(i + 10)))
          .field_with_default("tag_id", SchemaType::integer(), ConfigValue::Int(i))
          .build()
      })
      .collect();
    let compiled = SchemaType::union(variants).compile();
    for _ in 0..8 {
      for idx in [0_i64, 31, 63] {
        let input = obj([("kind", ConfigValue::String(format!("v{idx}"))), ("payload", ConfigValue::Int(idx + 5))]);
        assert!(compiled.validate(&input).is_ok());
        let resolved = compiled.resolve(&input).unwrap();
        assert_eq!(resolved.get("tag_id"), Some(&ConfigValue::Int(idx)));
        assert_eq!(compiled.resolve_all(&input).unwrap(), resolved);
      }
    }
    assert_err_contains(compiled.validate(&obj([("payload", ConfigValue::Int(5))])), "no union variant matched a object");
    assert_err_contains(compiled.validate(&obj([("kind", ConfigValue::Int(5)), ("payload", ConfigValue::Int(5))])), "no union variant matched a object");
    assert_err_contains(compiled.validate(&obj([("kind", s("v999")), ("payload", ConfigValue::Int(5))])), "no union variant matched a object");
    let bad_payload = obj([("kind", s("v63")), ("payload", ConfigValue::Int(1))]);
    let err = compiled.validate(&bad_payload).unwrap_err();
    assert!(err.message.contains("$.payload: 1 is below the minimum 63"), "expected pinpoint payload error, got {err}");
    assert_eq!(compiled.validate_all(&bad_payload).unwrap_err(), vec![err]);
  }
}

#[test]
fn compiled_schema_mixed_and_untagged_union_fallback_and_nested_plans() {
  let mut variants: Vec<SchemaType> =
    (0..64_i64).map(|i| SchemaType::object().required_field("kind", SchemaType::const_value(format!("t{i}"))).field_with_default("id", SchemaType::integer(), ConfigValue::Int(i)).build()).collect();
  variants.push(SchemaType::object().required_field("fallback", SchemaType::boolean()).field_with_default("src", SchemaType::string(), s("untagged")).build());
  variants.push(SchemaType::one_of((0..16).map(|i| format!("mode_{i}"))));

  let compiled =
    SchemaType::object().required_field("item", SchemaType::union(variants)).optional_field("list", SchemaType::array(SchemaType::one_of((0..16).map(|i| format!("e{i}")))).build()).build().compile();

  let r_tag = compiled.resolve(&obj([("item", obj([("kind", s("t63"))])), ("list", ConfigValue::Array(vec![s("e15")]))])).unwrap();
  assert_eq!(r_tag.get("item").unwrap().get("id"), Some(&ConfigValue::Int(63)));
  let r_fb = compiled.resolve(&obj([("item", obj([("fallback", ConfigValue::Bool(true))]))])).unwrap();
  assert_eq!(r_fb.get("item").unwrap().get("src"), Some(&s("untagged")));
  assert!(compiled.validate(&obj([("item", s("mode_12"))])).is_ok());

  let bad_obj = compiled.validate(&obj([("item", obj([("kind", s("unknown"))]))])).unwrap_err();
  assert_eq!((bad_obj.path.as_str(), bad_obj.message.contains("missing required field \"fallback\"")), ("$.item", true));
  let bad_num = compiled.validate(&obj([("item", ConfigValue::Int(7))])).unwrap_err();
  assert_eq!((bad_num.path.as_str(), bad_num.message.contains("no union variant matched a number")), ("$.item", true));

  let untagged =
    SchemaType::union([SchemaType::object().required_field("a", SchemaType::integer_range(Some(10), None)).build(), SchemaType::object().required_field("b", SchemaType::boolean()).build()]).compile();
  assert!(untagged.validate(&obj([("b", ConfigValue::Bool(false))])).is_ok());
  let u_err = untagged.validate(&obj([("a", ConfigValue::Int(1))])).unwrap_err();
  assert!(u_err.message.contains("1 is below the minimum 10") && u_err.message.contains("missing required field \"b\""));

  let mut deep = SchemaType::Boolean;
  for _ in 0..(MAX_SCHEMA_DEPTH + 5) {
    deep = SchemaType::Optional { inner: Box::new(deep) };
  }
  assert!(deep.compile().validate(&ConfigValue::Bool(true)).is_err());
}
