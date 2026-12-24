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
