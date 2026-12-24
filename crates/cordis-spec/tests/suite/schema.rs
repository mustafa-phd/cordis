use std::collections::BTreeMap;

use cordis_spec::schema::{Field, MAX_SCHEMA_DEPTH, MAX_VALIDATION_ERRORS, SchemaType};
use cordis_spec::value::ConfigValue;

const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

fn s_str() -> SchemaType {
  SchemaType::String { min_len: None, max_len: None, one_of: None }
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

  // Large unique array (> 16 triggers hash table path).
  let big_schema = SchemaType::array(SchemaType::Integer { min: None, max: None }).unique_items(true).build();
  let mut items: Vec<ConfigValue> = (0..64).map(ConfigValue::Int).collect();
  assert!(big_schema.validate(&ConfigValue::Array(items.clone())).is_ok());
  items.push(ConfigValue::Float(32.0));
  assert_err_contains(big_schema.validate(&ConfigValue::Array(items)), "duplicate item at index 64 (matches index 32)");
}

#[test]
fn object_strict_lenient_defaults_and_wide_objects() {
  let schema = SchemaType::object()
    .field("host", s_str(), true)
    .field_with_default("port", SchemaType::Integer { min: Some(1), max: Some(65535) }, ConfigValue::Int(8080))
    .field("debug", SchemaType::Boolean, false)
    .build();

  let input = ConfigValue::object(vec![("host".into(), ConfigValue::String("localhost".into()))]);
  assert!(schema.validate(&input).is_ok());
  let resolved = schema.resolve(&input).unwrap();
  assert_eq!(resolved.get("port"), Some(&ConfigValue::Int(8080)));
  assert_eq!(resolved.get("host"), Some(&ConfigValue::String("localhost".into())));

  // Strict rejects unknown field.
  let extra = ConfigValue::object(vec![("host".into(), ConfigValue::String("localhost".into())), ("extra".into(), ConfigValue::Int(1))]);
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
  assert_eq!(doc.get("$schema"), Some(&ConfigValue::String(DRAFT_2020_12.into())));
  assert_eq!(doc.get("title"), Some(&ConfigValue::String("Flag".into())));
  assert_eq!(doc.get("description"), Some(&ConfigValue::String("Toggle".into())));
  assert_eq!(doc.get("type"), Some(&ConfigValue::String("boolean".into())));

  // Document wrapper matches to_json_schema.
  assert_eq!(SchemaType::Boolean.to_json_schema_document(Some("Flag"), Some("Toggle")).0, doc);

  // Object with strict=true -> additionalProperties: false, required, default, description.
  let obj = SchemaType::object()
    .field("host", SchemaType::String { min_len: Some(1), max_len: Some(255), one_of: None }, true)
    .field_with_default("mode", SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["a".into(), "b".into()]) }, ConfigValue::String("a".into()))
    .with_description("Execution mode")
    .build();
  let js = obj.to_json_schema(None, None);
  assert_eq!(js.get("type"), Some(&ConfigValue::String("object".into())));
  assert_eq!(js.get("additionalProperties"), Some(&ConfigValue::Bool(false)));
  assert_eq!(js.get("required"), Some(&ConfigValue::Array(vec![ConfigValue::String("host".into())])));
  let mode_prop = js.get("properties").unwrap().get("mode").unwrap();
  assert_eq!(mode_prop.get("default"), Some(&ConfigValue::String("a".into())));
  assert_eq!(mode_prop.get("description"), Some(&ConfigValue::String("Execution mode".into())));
  assert_eq!(mode_prop.get("enum"), Some(&ConfigValue::Array(vec![ConfigValue::String("a".into()), ConfigValue::String("b".into())])));

  // Map, Array, Optional, Union.
  let map_js = SchemaType::Map { values: Box::new(SchemaType::Integer { min: Some(0), max: Some(10) }) }.to_json_schema(None, None);
  assert_eq!(map_js.get("additionalProperties").unwrap().get("type"), Some(&ConfigValue::String("integer".into())));

  let arr_js = SchemaType::array(s_str()).min_items(1).max_items(5).unique_items(true).build().to_json_schema(None, None);
  assert_eq!(arr_js.get("minItems"), Some(&ConfigValue::Int(1)));
  assert_eq!(arr_js.get("maxItems"), Some(&ConfigValue::Int(5)));
  assert_eq!(arr_js.get("uniqueItems"), Some(&ConfigValue::Bool(true)));

  let union_js = SchemaType::Union { variants: vec![s_str(), SchemaType::Boolean] }.to_json_schema(None, None);
  assert_eq!(union_js.get("anyOf").unwrap().as_array().unwrap().len(), 2);

  // Nested schema past MAX_SCHEMA_DEPTH degrades gracefully without stack overflow.
  let mut deep = SchemaType::Boolean;
  for _ in 0..(MAX_SCHEMA_DEPTH + 5) {
    deep = SchemaType::Optional { inner: Box::new(deep) };
  }
  let deep_js = deep.to_json_schema(None, None);
  assert_eq!(deep_js.get("$schema"), Some(&ConfigValue::String(DRAFT_2020_12.into())));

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
  assert!(mode.validate(&ConfigValue::String("balanced".into())).is_ok());
  assert_err_contains(mode.validate(&ConfigValue::String("unknown".into())), "value must be one of");
  let mode_js = mode.to_json_schema(None, None);
  assert_eq!(mode_js.get("enum"), Some(&ConfigValue::Array(vec![ConfigValue::String("fast".into()), ConfigValue::String("balanced".into()), ConfigValue::String("strict".into())])));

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
    .with_default(ConfigValue::String("balanced".into()))
    .optional_field("tags", SchemaType::array(SchemaType::string()).max_items(4).build())
    .optional_field("labels", SchemaType::map(SchemaType::string().optional()))
    .optional_field("target", SchemaType::union([SchemaType::string(), SchemaType::integer()]))
    .build();

  let input = ConfigValue::object(vec![
    ("name".into(), ConfigValue::String("demo".into())),
    ("labels".into(), ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into())), ("note".into(), ConfigValue::Null)])),
    ("target".into(), ConfigValue::Int(42)),
  ]);
  assert!(schema.validate(&input).is_ok());
  let resolved = schema.resolve(&input).unwrap();
  assert_eq!(resolved.get("enabled"), Some(&ConfigValue::Bool(true)));
  assert_eq!(resolved.get("retries"), Some(&ConfigValue::Int(2)));
  assert_eq!(resolved.get("mode"), Some(&ConfigValue::String("balanced".into())));

  // Missing required field fails.
  assert_err_contains(schema.validate(&ConfigValue::object(vec![])), "missing required field \"name\"");

  // JSON Schema reflects required_field, optional_field, defaults, descriptions, map, and union.
  let js = schema.to_json_schema(Some("Demo"), None);
  assert_eq!(js.get("required"), Some(&ConfigValue::Array(vec![ConfigValue::String("name".into())])));
  let props = js.get("properties").unwrap();
  assert_eq!(props.get("name").unwrap().get("description"), Some(&ConfigValue::String("Plugin name".into())));
  assert_eq!(props.get("enabled").unwrap().get("default"), Some(&ConfigValue::Bool(true)));
  assert_eq!(props.get("enabled").unwrap().get("description"), Some(&ConfigValue::String("Enable plugin".into())));
  assert_eq!(props.get("target").unwrap().get("anyOf").unwrap().as_array().unwrap().len(), 2);
  assert_eq!(props.get("labels").unwrap().get("additionalProperties").unwrap().get("anyOf").unwrap().as_array().unwrap().len(), 2);
}

#[test]
fn const_literal_matching_errors_and_json_schema() {
  // String, integer/float equivalence, boolean, null, array, and object const literals.
  let c_str = SchemaType::const_value("create");
  assert_eq!(c_str.name(), "const");
  assert!(c_str.validate(&ConfigValue::String("create".into())).is_ok());
  assert_eq!(c_str.resolve(&ConfigValue::String("create".into())).unwrap(), ConfigValue::String("create".into()));
  assert_err_contains(c_str.validate(&ConfigValue::String("delete".into())), "expected const \"create\", got \"delete\"");
  assert_err_contains(c_str.validate(&ConfigValue::Int(1)), "expected const \"create\", got number");

  // Numeric equivalence: Int(42) matches Float(42.0) via deep_equal.
  let c_int = SchemaType::const_value(42_i64);
  assert!(c_int.validate(&ConfigValue::Int(42)).is_ok());
  assert!(c_int.validate(&ConfigValue::Float(42.0)).is_ok());
  assert_err_contains(c_int.validate(&ConfigValue::Int(99)), "expected const 42, got 99");

  let c_bool = SchemaType::const_value(true);
  assert!(c_bool.validate(&ConfigValue::Bool(true)).is_ok());
  assert_err_contains(c_bool.validate(&ConfigValue::Bool(false)), "expected const true, got false");

  let c_null = SchemaType::const_value(ConfigValue::Null);
  assert!(c_null.validate(&ConfigValue::Null).is_ok());
  assert_err_contains(c_null.validate(&ConfigValue::Bool(false)), "expected const null, got boolean");

  // Compound literals (array and order-independent object).
  let c_arr = SchemaType::const_value(vec![ConfigValue::Int(1), ConfigValue::String("a".into())]);
  assert!(c_arr.validate(&ConfigValue::Array(vec![ConfigValue::Float(1.0), ConfigValue::String("a".into())])).is_ok());
  assert_err_contains(c_arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(1)])), "expected const array value");
  assert_err_contains(c_arr.validate(&ConfigValue::Int(1)), "expected const array, got number");

  let c_obj = SchemaType::const_value(ConfigValue::object(vec![("a".into(), ConfigValue::Int(1)), ("b".into(), ConfigValue::Bool(true))]));
  assert!(c_obj.validate(&ConfigValue::object(vec![("b".into(), ConfigValue::Bool(true)), ("a".into(), ConfigValue::Float(1.0))])).is_ok());
  assert_err_contains(c_obj.validate(&ConfigValue::object(vec![("a".into(), ConfigValue::Int(2))])), "expected const object value");

  // Const inside regular Union uses kind-mask prefiltering cleanly.
  let u = SchemaType::union([SchemaType::const_value("auto"), SchemaType::integer_range(Some(1), Some(10))]);
  assert!(u.validate(&ConfigValue::String("auto".into())).is_ok());
  assert!(u.validate(&ConfigValue::Int(5)).is_ok());
  assert_err_contains(u.validate(&ConfigValue::String("manual".into())), "expected const \"auto\", got \"manual\"");

  // JSON Schema 2020-12 export emits `const` without redundant `type`.
  let js_str = c_str.to_json_schema(Some("Action"), None);
  assert_eq!(js_str.get("$schema"), Some(&ConfigValue::String(DRAFT_2020_12.into())));
  assert_eq!(js_str.get("const"), Some(&ConfigValue::String("create".into())));
  assert_eq!(js_str.get("type"), None);

  let js_int = c_int.to_json_schema(None, None);
  assert_eq!(js_int.get("const"), Some(&ConfigValue::Int(42)));
  assert_eq!(js_int.get("type"), None);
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

  // Valid dispatch + default resolution on both explicit and auto-populated branches.
  let http_in = ConfigValue::object(vec![("type".into(), ConfigValue::String("http".into())), ("url".into(), ConfigValue::String("https://example.com".into()))]);
  assert!(transport.validate(&http_in).is_ok());
  let http_resolved = transport.resolve(&http_in).unwrap();
  assert_eq!(http_resolved.get("timeout_ms"), Some(&ConfigValue::Int(5_000)));

  let local_in = ConfigValue::object(vec![("type".into(), ConfigValue::String("local".into())), ("path".into(), ConfigValue::String("/tmp/data".into()))]);
  assert!(transport.validate(&local_in).is_ok());
  let local_resolved = transport.resolve(&local_in).unwrap();
  assert_eq!(local_resolved.get("readonly"), Some(&ConfigValue::Bool(false)));

  // Pinpoint error on matched branch (no noisy multi-variant error).
  let bad_http =
    ConfigValue::object(vec![("type".into(), ConfigValue::String("http".into())), ("url".into(), ConfigValue::String("https://example.com".into())), ("timeout_ms".into(), ConfigValue::Int(99_999))]);
  let err = transport.validate(&bad_http).unwrap_err();
  assert_eq!(err.path, "$.timeout_ms");
  assert!(err.message.contains("above the maximum 60000"), "expected pinpoint branch error, got {err}");
  assert!(!err.message.contains("no union variant"), "should not emit generic union backtracking error: {err}");

  // validate_all / resolve_all collect all pinpoint errors within the matched branch.
  let multi_bad = ConfigValue::object(vec![("type".into(), ConfigValue::String("http".into())), ("timeout_ms".into(), ConfigValue::Int(0)), ("extra".into(), ConfigValue::Bool(true))]);
  let all_errs = transport.validate_all(&multi_bad).unwrap_err();
  assert_eq!(all_errs.len(), 3, "expected missing url, timeout below min, and unknown extra: {all_errs:?}");
  assert!(all_errs.iter().any(|e| e.path == "$" && e.message.contains("missing required field \"url\"")));
  assert!(all_errs.iter().any(|e| e.path == "$.timeout_ms" && e.message.contains("below the minimum")));
  assert!(all_errs.iter().any(|e| e.path == "$" && e.message.contains("unknown field \"extra\"")));
  assert_eq!(transport.resolve_all(&multi_bad).unwrap_err(), all_errs);

  // Edge cases: non-object input, missing discriminator, non-string discriminator, unknown discriminator.
  let non_obj = transport.validate(&ConfigValue::Int(7)).unwrap_err();
  assert_eq!(non_obj.path, "$");
  assert!(non_obj.message.contains("expected object, got number"), "unexpected error: {non_obj}");

  let missing_disc = transport.validate(&ConfigValue::object(vec![("url".into(), ConfigValue::String("x".into()))])).unwrap_err();
  assert_eq!(missing_disc.path, "$");
  assert!(missing_disc.message.contains("missing discriminator field \"type\""), "unexpected error: {missing_disc}");

  let non_str_disc = transport.validate(&ConfigValue::object(vec![("type".into(), ConfigValue::Int(123))])).unwrap_err();
  assert_eq!(non_str_disc.path, "$.type");
  assert!(non_str_disc.message.contains("expected string for discriminator field \"type\", got number"), "unexpected error: {non_str_disc}");

  let unknown_disc = transport.validate(&ConfigValue::object(vec![("type".into(), ConfigValue::String("grpc".into()))])).unwrap_err();
  assert_eq!(unknown_disc.path, "$.type");
  assert!(unknown_disc.message.contains("unknown discriminator value \"grpc\""), "unexpected error: {unknown_disc}");
  assert!(unknown_disc.message.contains("\"http\"") && unknown_disc.message.contains("\"local\""), "expected known tags in error: {unknown_disc}");

  // Empty discriminated union reports clear error.
  let empty_du = SchemaType::discriminated_union("kind").build();
  let empty_err = empty_du.validate(&ConfigValue::object(vec![("kind".into(), ConfigValue::String("x".into()))])).unwrap_err();
  assert_eq!(empty_err.path, "$.kind");
  assert!(empty_err.message.contains("no variants defined"), "unexpected error: {empty_err}");

  // Large 128-variant discriminated union exercises O(1) KeyIndex dispatch and capped error listing.
  let large = SchemaType::discriminated_union("kind")
    .variants((0..128_i64).map(|i| {
      (
        format!("v{i}"),
        SchemaType::object().required_field("payload", SchemaType::integer_range(Some(i), Some(i + 10))).field_with_default("tag_id", SchemaType::integer(), ConfigValue::Int(i)).build(),
      )
    }))
    .build();
  let hit = large.resolve(&ConfigValue::object(vec![("kind".into(), ConfigValue::String("v127".into())), ("payload".into(), ConfigValue::Int(130))])).unwrap();
  assert_eq!(hit.get("tag_id"), Some(&ConfigValue::Int(127)));
  let branch_err = large.validate(&ConfigValue::object(vec![("kind".into(), ConfigValue::String("v127".into())), ("payload".into(), ConfigValue::Int(1))])).unwrap_err();
  assert_eq!(branch_err.path, "$.payload");
  assert!(branch_err.message.contains("below the minimum 127"), "unexpected error: {branch_err}");
  let miss_err = large.validate(&ConfigValue::object(vec![("kind".into(), ConfigValue::String("v999".into()))])).unwrap_err();
  assert!(miss_err.message.contains("... and 120 more"), "expected capped variant list, got {miss_err}");

  // JSON Schema 2020-12 export emits type=object, discriminator.propertyName, and oneOf with const tags.
  let js = transport.to_json_schema(Some("Transport"), Some("Connection transport"));
  assert_eq!(js.get("$schema"), Some(&ConfigValue::String(DRAFT_2020_12.into())));
  assert_eq!(js.get("type"), Some(&ConfigValue::String("object".into())));
  assert_eq!(js.get("discriminator").and_then(|d| d.get("propertyName")), Some(&ConfigValue::String("type".into())));
  let one_of = js.get("oneOf").and_then(ConfigValue::as_array).unwrap();
  assert_eq!(one_of.len(), 2);
  let http_js_type = one_of[0].get("properties").unwrap().get("type").unwrap();
  assert_eq!(http_js_type.get("const"), Some(&ConfigValue::String("http".into())));
  assert_eq!(http_js_type.get("description"), Some(&ConfigValue::String("HTTP transport".into())));
  let local_js_type = one_of[1].get("properties").unwrap().get("type").unwrap();
  assert_eq!(local_js_type.get("const"), Some(&ConfigValue::String("local".into())));

  // Nested discriminated union respects MAX_SCHEMA_DEPTH.
  let mut deep_du = SchemaType::object().required_field("leaf", SchemaType::boolean()).build();
  for _ in 0..MAX_SCHEMA_DEPTH {
    deep_du = SchemaType::discriminated_union("k").variant("a", deep_du).build();
  }
  let deep_err = deep_du.validate(&ConfigValue::object(vec![("k".into(), ConfigValue::String("a".into())), ("leaf".into(), ConfigValue::Bool(true))])).unwrap_err();
  assert!(deep_err.message.contains("depth"), "expected depth error, got {deep_err}");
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
fn tagged_object_union_64_variants_validate_resolve_and_compiled_parity() {
  // 64-variant Const-tagged object union where defaults appear alphabetically before the tag field.
  let const_variants: Vec<SchemaType> = (0..64_i64)
    .map(|i| {
      SchemaType::object()
        .field_with_default("a_default", SchemaType::string(), ConfigValue::String(format!("def_{i}")))
        .required_field("b_payload", SchemaType::integer_range(Some(i), Some(i + 100)))
        .required_field("type", SchemaType::const_value(format!("v{i}")))
        .field_with_default("z_default", SchemaType::integer(), ConfigValue::Int(i * 10))
        .build()
    })
    .collect();
  let const_union = SchemaType::union(const_variants);
  let compiled_const = const_union.compile();
  assert_eq!(compiled_const.schema(), &const_union);

  for idx in [0_i64, 31, 63] {
    let input = ConfigValue::object(vec![("type".into(), ConfigValue::String(format!("v{idx}"))), ("b_payload".into(), ConfigValue::Int(idx + 5))]);
    assert!(const_union.validate(&input).is_ok());
    assert!(compiled_const.validate(&input).is_ok());
    assert!(const_union.validate_all(&input).is_ok());
    assert!(compiled_const.validate_all(&input).is_ok());

    let resolved = const_union.resolve(&input).unwrap();
    let compiled_resolved = compiled_const.resolve(&input).unwrap();
    assert_eq!(resolved, compiled_resolved);
    assert_eq!(resolved.get("a_default"), Some(&ConfigValue::String(format!("def_{idx}"))));
    assert_eq!(resolved.get("z_default"), Some(&ConfigValue::Int(idx * 10)));
    assert_eq!(const_union.resolve_all(&input).unwrap(), resolved);
    assert_eq!(compiled_const.resolve_all(&input).unwrap(), resolved);
  }

  // Non-matching inputs must produce identical errors and MAX_UNION_REASONS (8) truncation ("... and 56 more").
  let non_matching_cases = [
    ConfigValue::object(vec![("type".into(), ConfigValue::String("v999".into())), ("b_payload".into(), ConfigValue::Int(1))]),
    ConfigValue::object(vec![("b_payload".into(), ConfigValue::Int(1))]),
    ConfigValue::object(vec![("type".into(), ConfigValue::Int(42)), ("b_payload".into(), ConfigValue::Int(1))]),
    ConfigValue::object(vec![("type".into(), ConfigValue::String("v63".into())), ("b_payload".into(), ConfigValue::Int(0))]),
    ConfigValue::Bool(true),
  ];
  for bad in &non_matching_cases {
    let err_raw = const_union.validate(bad).unwrap_err();
    let err_compiled = compiled_const.validate(bad).unwrap_err();
    assert_eq!(err_raw, err_compiled);
    assert!(err_raw.message.contains("... and 56 more"), "expected MAX_UNION_REASONS truncation, got: {err_raw}");
    assert_eq!(const_union.resolve(bad).unwrap_err(), err_raw);
    assert_eq!(compiled_const.resolve(bad).unwrap_err(), err_compiled);
    assert_eq!(const_union.validate_all(bad).unwrap_err(), vec![err_raw.clone()]);
    assert_eq!(compiled_const.validate_all(bad).unwrap_err(), vec![err_compiled.clone()]);
    assert_eq!(const_union.resolve_all(bad).unwrap_err(), vec![err_raw]);
    assert_eq!(compiled_const.resolve_all(bad).unwrap_err(), vec![err_compiled]);
  }

  // Mixed union (primitive + 64 single-value one_of tagged objects) dispatches both primitives and objects cleanly.
  let mut mixed_variants = vec![SchemaType::string()];
  mixed_variants
    .extend((0..64_i64).map(|i| SchemaType::object().field_with_default("a_tag_id", SchemaType::integer(), ConfigValue::Int(i)).required_field("kind", SchemaType::one_of([format!("t{i}")])).build()));
  let mixed = SchemaType::union(mixed_variants).compile();
  assert!(mixed.validate(&ConfigValue::String("plain".into())).is_ok());
  let hit = mixed.resolve(&ConfigValue::object(vec![("kind".into(), ConfigValue::String("t63".into()))])).unwrap();
  assert_eq!(hit.get("a_tag_id"), Some(&ConfigValue::Int(63)));
  let miss = mixed.validate(&ConfigValue::object(vec![("kind".into(), ConfigValue::String("t999".into()))])).unwrap_err();
  assert!(miss.message.contains("... and 57 more"), "expected truncation for 65 variants, got: {miss}");
}

#[test]
fn large_one_of_repeated_validate_resolve_and_compiled_parity() {
  for size in [256usize, 1024usize] {
    let choices: Vec<String> = (0..size).map(|i| format!("choice_{i:04}")).collect();
    let schema = SchemaType::one_of(choices);
    let compiled = schema.compile();

    let hits = [ConfigValue::String("choice_0000".into()), ConfigValue::String(format!("choice_{:04}", size / 2)), ConfigValue::String(format!("choice_{:04}", size - 1))];
    let misses = [ConfigValue::String(format!("choice_{size:04}")), ConfigValue::String("choice_000".into()), ConfigValue::String("choice_0000_extra".into())];

    for _ in 0..16 {
      for ok in &hits {
        assert!(schema.validate(ok).is_ok());
        assert!(compiled.validate(ok).is_ok());
        assert_eq!(schema.resolve(ok).unwrap(), *ok);
        assert_eq!(compiled.resolve(ok).unwrap(), *ok);
      }
      for bad in &misses {
        let e1 = schema.validate(bad).unwrap_err();
        let e2 = compiled.validate(bad).unwrap_err();
        assert_eq!(e1, e2);
        assert!(e1.message.contains("value must be one of"), "unexpected error: {e1}");
        assert_eq!(schema.resolve(bad).unwrap_err(), e1);
        assert_eq!(compiled.resolve(bad).unwrap_err(), e2);
      }
    }
  }

  // CompiledSchema with wide strict Object (> 12 fields) + nested one_of/array/map/optional/discriminated union.
  let big_enum = SchemaType::one_of((0..256).map(|i| format!("e_{i}")));
  let mut obj_builder = SchemaType::object();
  let mut valid_entries = Vec::new();
  for i in 0..24_i64 {
    let key = format!("k_{i:02}");
    obj_builder = obj_builder.required_field(&key, SchemaType::integer());
    valid_entries.push((key, ConfigValue::Int(i)));
  }
  obj_builder = obj_builder.required_field("mode", big_enum.clone()).optional_field("tags", SchemaType::array(big_enum.clone()).build()).optional_field("labels", SchemaType::map(big_enum.optional()));
  let wide_schema = obj_builder.build();
  let wide_compiled = wide_schema.compile();

  valid_entries.push(("mode".into(), ConfigValue::String("e_255".into())));
  valid_entries.push(("tags".into(), ConfigValue::Array(vec![ConfigValue::String("e_0".into()), ConfigValue::String("e_128".into())])));
  valid_entries.push(("labels".into(), ConfigValue::object(vec![("a".into(), ConfigValue::String("e_42".into())), ("b".into(), ConfigValue::Null)])));
  let valid_obj = ConfigValue::object(valid_entries.clone());
  assert!(wide_compiled.validate(&valid_obj).is_ok());
  assert_eq!(wide_compiled.resolve(&valid_obj).unwrap(), valid_obj);

  // Unknown field on wide strict object matches SchemaType error exactly.
  let mut unknown_entries = valid_entries;
  unknown_entries.push(("unexpected".into(), ConfigValue::Bool(false)));
  let unknown_obj = ConfigValue::object(unknown_entries);
  assert_eq!(wide_schema.validate(&unknown_obj), wide_compiled.validate(&unknown_obj));
  assert_err_contains(wide_compiled.validate(&unknown_obj), "unknown field \"unexpected\"");

  // Deeply nested schema compiles safely without stack overflow.
  let mut deep = SchemaType::Boolean;
  for _ in 0..(MAX_SCHEMA_DEPTH + 5) {
    deep = SchemaType::Optional { inner: Box::new(deep) };
  }
  let deep_compiled = deep.compile();
  assert!(deep_compiled.validate(&ConfigValue::Bool(true)).is_err());
}
