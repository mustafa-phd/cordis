use cordis_spec::schema::{ObjectAdditional, SchemaKind, SchemaType, StringFormat, TupleRest};
use cordis_spec::value::{ConfigObject, ConfigValue};
use cordis_spec::{SchemaErrorCode, deep_equal};
use std::borrow::Cow;

#[test]
fn cow_resolve_owned_preserves_unchanged_sibling_pointers_and_matches_resolve() {
  // 1. Nested object: mutating `child` in-place must NOT clone unchanged string/object siblings.
  let schema = SchemaType::object()
    .required_field("child", SchemaType::object().required_field("a", SchemaType::integer()).field_with_default("b", SchemaType::integer(), ConfigValue::Int(2)).build())
    .required_field("sib_str", SchemaType::string())
    .required_field("sib_obj", SchemaType::object().required_field("x", SchemaType::integer()).build())
    .required_field("sib_arr", SchemaType::array(SchemaType::integer()).build())
    .build()
    .compile();

  let input = ConfigValue::object(vec![
    ("child".into(), ConfigValue::object(vec![("a".into(), ConfigValue::Int(1))])),
    ("sib_str".into(), ConfigValue::String("unchanged_payload_string".into())),
    ("sib_obj".into(), ConfigValue::object(vec![("x".into(), ConfigValue::Int(9))])),
    ("sib_arr".into(), ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Int(2), ConfigValue::Int(3)])),
  ]);
  let expected = schema.resolve(&input).unwrap();

  let sib_str_ptr = input.get("sib_str").unwrap().as_str().unwrap().as_ptr();
  let sib_arr_ptr = input.get("sib_arr").unwrap().as_array().unwrap().as_ptr();
  let sib_obj_ptr = input.get("sib_obj").unwrap().as_object().unwrap().as_ptr();

  let owned = schema.resolve_owned(input).unwrap();
  assert!(deep_equal(&owned, &expected));
  assert_eq!(owned.get("child").unwrap().get("b"), Some(&ConfigValue::Int(2)));
  // Exact same heap buffers: unchanged siblings were NOT cloned!
  assert_eq!(owned.get("sib_str").unwrap().as_str().unwrap().as_ptr(), sib_str_ptr);
  assert_eq!(owned.get("sib_arr").unwrap().as_array().unwrap().as_ptr(), sib_arr_ptr);
  assert_eq!(owned.get("sib_obj").unwrap().as_object().unwrap().as_ptr(), sib_obj_ptr);

  // When already resolved, resolve_cow borrows with zero allocations.
  assert!(matches!(schema.resolve_cow(&owned).unwrap(), Cow::Borrowed(_)));
}

#[test]
fn cow_resolve_owned_array_map_strip_and_shared_arc_parity() {
  // 1. Array: mutating element 0 in-place preserves exact pointers of unchanged sibling elements.
  let item_schema = SchemaType::object().required_field("id", SchemaType::string()).field_with_default("count", SchemaType::integer(), ConfigValue::Int(1)).build();
  let arr_schema = SchemaType::array(item_schema).build().compile();
  let arr_input = ConfigValue::Array(vec![
    ConfigValue::object(vec![("id".into(), "first".into())]),
    ConfigValue::object(vec![("id".into(), "second".into()), ("count".into(), ConfigValue::Int(5))]),
    ConfigValue::object(vec![("id".into(), "third".into()), ("count".into(), ConfigValue::Int(9))]),
  ]);
  let expected_arr = arr_schema.resolve(&arr_input).unwrap();
  let elem1_ptr = arr_input.as_array().unwrap()[1].as_object().unwrap().as_ptr();
  let elem2_ptr = arr_input.as_array().unwrap()[2].as_object().unwrap().as_ptr();
  let resolved_arr = arr_schema.resolve_owned(arr_input).unwrap();
  assert!(deep_equal(&resolved_arr, &expected_arr));
  assert_eq!(resolved_arr.as_array().unwrap()[1].as_object().unwrap().as_ptr(), elem1_ptr);
  assert_eq!(resolved_arr.as_array().unwrap()[2].as_object().unwrap().as_ptr(), elem2_ptr);

  // 2. Map (dict): trimming 1 entry preserves pointers of all other entries and keys.
  let map_schema = SchemaType::map(SchemaType::string().trim()).compile();
  let map_input = ConfigValue::object(vec![("dirty".into(), "  hello  ".into()), ("clean_a".into(), "alpha_payload".into()), ("clean_b".into(), "beta_payload".into())]);
  let expected_map = map_schema.resolve(&map_input).unwrap();
  let clean_a_ptr = map_input.get("clean_a").unwrap().as_str().unwrap().as_ptr();
  let resolved_map = map_schema.resolve_owned(map_input).unwrap();
  assert!(deep_equal(&resolved_map, &expected_map));
  assert_eq!(resolved_map.get("dirty"), Some(&ConfigValue::String("hello".into())));
  assert_eq!(resolved_map.get("clean_a").unwrap().as_str().unwrap().as_ptr(), clean_a_ptr);

  // 3. Strip object: stripping unknown fields preserves field order and sibling pointers.
  let strip_schema = SchemaType::object()
    .strip()
    .required_field("a", SchemaType::string())
    .required_field("b", SchemaType::string())
    .field_with_default("c", SchemaType::integer(), ConfigValue::Int(7))
    .build()
    .compile();
  let strip_input =
    ConfigValue::object(vec![("extra1".into(), ConfigValue::Int(1)), ("a".into(), "keep_a_payload".into()), ("extra2".into(), ConfigValue::Int(2)), ("b".into(), "keep_b_payload".into())]);
  let expected_strip = strip_schema.resolve(&strip_input).unwrap();
  let a_ptr = strip_input.get("a").unwrap().as_str().unwrap().as_ptr();
  let b_ptr = strip_input.get("b").unwrap().as_str().unwrap().as_ptr();
  let resolved_strip = strip_schema.resolve_owned(strip_input).unwrap();
  assert!(deep_equal(&resolved_strip, &expected_strip));
  assert_eq!(resolved_strip.get("a").unwrap().as_str().unwrap().as_ptr(), a_ptr);
  assert_eq!(resolved_strip.get("b").unwrap().as_str().unwrap().as_ptr(), b_ptr);
  let keys: Vec<&str> = resolved_strip.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
  assert_eq!(keys, vec!["a", "b", "c"]);

  // 4. Shared Arc ConfigObject with mutation must NOT corrupt the other Arc clone.
  let shared = ConfigValue::object(vec![("a".into(), "keep_a".into()), ("extra".into(), ConfigValue::Int(1)), ("b".into(), "keep_b".into())]);
  let observer = shared.clone();
  let resolved_shared = strip_schema.resolve_owned(shared).unwrap();
  assert_eq!(observer.as_object().unwrap().len(), 3);
  assert_eq!(resolved_shared.as_object().unwrap().len(), 3);
  assert!(observer.get("extra").is_some());
  assert!(resolved_shared.get("extra").is_none());

  // 5. Error parity between resolve and resolve_owned.
  let bad = ConfigValue::object(vec![("a".into(), ConfigValue::Int(123)), ("b".into(), "ok".into())]);
  assert_eq!(strip_schema.resolve(&bad), strip_schema.resolve_owned(bad.clone()));

  // 6. Open tuple with mutation on prefix element preserves tail elements.
  let tup = SchemaType::tuple([SchemaType::string().trim(), SchemaType::integer()]).open().build().compile();
  let tup_val = ConfigValue::Array(vec!["  hi  ".into(), ConfigValue::Int(1), "tail_unchanged".into()]);
  let expected_tup = tup.resolve(&tup_val).unwrap();
  let tail_ptr = tup_val.as_array().unwrap()[2].as_str().unwrap().as_ptr();
  let owned_tup = tup.resolve_owned(tup_val).unwrap();
  assert!(deep_equal(&owned_tup, &expected_tup));
  assert_eq!(owned_tup.as_array().unwrap()[2].as_str().unwrap().as_ptr(), tail_ptr);
}

#[test]
fn json_schema_2020_12_booleans_primitives_numbers_strings_and_meta() {
  // Boolean schemas
  assert_eq!(SchemaType::from_json_schema_str("true").unwrap(), SchemaType::any());
  assert_eq!(SchemaType::from_json_schema_str("false").unwrap(), SchemaType::never());
  assert!(SchemaType::from_json_schema(&ConfigValue::Bool(true)).unwrap().validate(&ConfigValue::Int(42)).is_ok());
  assert!(SchemaType::from_json_schema(&ConfigValue::Bool(false)).unwrap().validate(&ConfigValue::Null).is_err());

  // Empty object schema == Any
  let empty = SchemaType::from_json_schema_str("{}").unwrap();
  assert_eq!(empty, SchemaType::any());

  // {"not": {}} == Never
  let not_empty = SchemaType::from_json_schema_str(r#"{"not": {}}"#).unwrap();
  assert_eq!(not_empty, SchemaType::never());

  // Primitives + metadata + unicode escapes + surrogate pair
  let s = SchemaType::from_json_schema_str(
    r#"{
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "title": "Port\u0020Number",
      "description": "TCP port \uD83D\uDE80",
      "type": "integer",
      "minimum": 1,
      "maximum": 65535,
      "multipleOf": 1,
      "default": 8080,
      "examples": [80, 443, 8080],
      "deprecated": false,
      "readOnly": false,
      "writeOnly": false
    }"#,
  )
  .unwrap();
  let meta = s.meta().unwrap();
  assert_eq!(meta.title.as_deref(), Some("Port Number"));
  assert_eq!(meta.description.as_deref(), Some("TCP port \u{1F680}"));
  assert_eq!(meta.default, Some(ConfigValue::Int(8080)));
  assert_eq!(meta.examples.as_ref().map(Vec::len), Some(3));
  assert!(s.validate(&ConfigValue::Int(8080)).is_ok());
  assert_eq!(s.validate(&ConfigValue::Int(0)).unwrap_err().code, SchemaErrorCode::Minimum);
  assert_eq!(s.validate(&ConfigValue::Int(70000)).unwrap_err().code, SchemaErrorCode::Maximum);

  // Fractional float bounds on integer
  let frac_int = SchemaType::from_json_schema_str(r#"{"type": "integer", "minimum": 1.5, "maximum": 4.5}"#).unwrap();
  assert!(frac_int.validate(&ConfigValue::Int(2)).is_ok());
  assert!(frac_int.validate(&ConfigValue::Int(4)).is_ok());
  assert!(frac_int.validate(&ConfigValue::Int(1)).is_err());
  assert!(frac_int.validate(&ConfigValue::Int(5)).is_err());

  // Number exclusive bounds + multipleOf
  let num = SchemaType::from_json_schema_str(r#"{"type": "number", "exclusiveMinimum": 0.0, "exclusiveMaximum": 1.0, "multipleOf": 0.25}"#).unwrap();
  assert!(num.validate(&ConfigValue::Float(0.25)).is_ok());
  assert!(num.validate(&ConfigValue::Float(0.0)).is_err());
  assert!(num.validate(&ConfigValue::Float(1.0)).is_err());
  assert!(num.validate(&ConfigValue::Float(0.3)).is_err());

  // String length, format, enum
  let str_s = SchemaType::from_json_schema_str(r#"{"type": "string", "minLength": 2, "maxLength": 10, "enum": ["alpha", "beta"]}"#).unwrap();
  assert!(str_s.validate(&ConfigValue::String("alpha".into())).is_ok());
  assert!(str_s.validate(&ConfigValue::String("gamma".into())).is_err());

  let email_s = SchemaType::from_json_schema_str(r#"{"type": "string", "format": "email"}"#).unwrap();
  assert!(matches!(email_s.kind(), SchemaKind::String { format: Some(StringFormat::Email), .. }));
  assert!(email_s.validate(&ConfigValue::String("dev@example.com".into())).is_ok());
  assert!(email_s.validate(&ConfigValue::String("not-an-email".into())).is_err());

  // Multi-type array ["string", "null"]
  let nullable = SchemaType::from_json_schema_str(r#"{"type": ["string", "null"], "minLength": 1}"#).unwrap();
  assert!(nullable.validate(&ConfigValue::Null).is_ok());
  assert!(nullable.validate(&ConfigValue::String("ok".into())).is_ok());
  assert!(nullable.validate(&ConfigValue::String(String::new())).is_err());
  assert!(nullable.validate(&ConfigValue::Int(1)).is_err());
}

#[test]
fn json_schema_2020_12_objects_arrays_tuples_combinators_and_conditionals() {
  // Object with properties, required, default, additionalProperties: false, dependentRequired
  let obj_s = SchemaType::from_json_schema_str(
    r#"{
      "type": "object",
      "properties": {
        "host": { "type": "string", "default": "127.0.0.1", "description": "Bind host" },
        "tls": { "type": "boolean" },
        "cert": { "type": "string" }
      },
      "required": ["host"],
      "additionalProperties": false,
      "dependentRequired": { "tls": ["cert"] }
    }"#,
  )
  .unwrap();
  let resolved = obj_s.resolve(&ConfigValue::object(vec![])).unwrap();
  assert_eq!(resolved.get("host"), Some(&ConfigValue::String("127.0.0.1".into())));
  assert!(obj_s.validate(&ConfigValue::object(vec![("host".into(), "a".into()), ("tls".into(), ConfigValue::Bool(true))])).is_err());
  assert!(obj_s.validate(&ConfigValue::object(vec![("host".into(), "a".into()), ("unknown".into(), ConfigValue::Int(1))])).is_err());

  // Unlisted required key with additionalProperties: false is unsatisfiable per JSON Schema 2020-12 §10.3.2.3
  let closed_unlisted = SchemaType::from_json_schema_str(
    r#"{
      "type": "object",
      "properties": { "host": { "type": "string", "default": "127.0.0.1" } },
      "required": ["host", "extra_req"],
      "additionalProperties": false
    }"#,
  )
  .unwrap();
  let err = closed_unlisted.resolve(&ConfigValue::object(vec![("extra_req".into(), ConfigValue::Bool(true))])).unwrap_err();
  assert_eq!(err.code, SchemaErrorCode::UnknownField);

  // Default additionalProperties in JSON Schema 2020-12 is Open (true)
  let open_obj = SchemaType::from_json_schema_str(r#"{"type": "object", "properties": {"a": {"type": "integer"}}}"#).unwrap();
  assert!(matches!(open_obj.kind(), SchemaKind::Object { additional: ObjectAdditional::Open, .. }));
  assert!(open_obj.validate(&ConfigValue::object(vec![("a".into(), ConfigValue::Int(1)), ("extra".into(), "ok".into())])).is_ok());

  // Pure map (dict) schema
  let map_s = SchemaType::from_json_schema_str(r#"{"type": "object", "additionalProperties": {"type": "integer"}, "minProperties": 1, "maxProperties": 3}"#).unwrap();
  assert!(matches!(map_s.kind(), SchemaKind::Map { .. }));
  assert!(map_s.validate(&ConfigValue::object(vec![("a".into(), ConfigValue::Int(1))])).is_ok());
  assert!(map_s.validate(&ConfigValue::object(vec![("a".into(), "bad".into())])).is_err());
  assert!(map_s.validate(&ConfigValue::Object(ConfigObject::new())).is_err());

  // Tuple with prefixItems + closed/open/schema rest
  let closed_tup = SchemaType::from_json_schema_str(r#"{"type": "array", "prefixItems": [{"type": "string"}, {"type": "integer"}], "items": false}"#).unwrap();
  assert!(matches!(closed_tup.kind(), SchemaKind::Tuple { rest: TupleRest::Closed, .. }));
  assert!(closed_tup.validate(&ConfigValue::Array(vec!["a".into(), ConfigValue::Int(1)])).is_ok());
  assert!(closed_tup.validate(&ConfigValue::Array(vec!["a".into(), ConfigValue::Int(1), ConfigValue::Int(2)])).is_err());

  let rest_tup = SchemaType::from_json_schema_str(r#"{"type": "array", "prefixItems": [{"type": "string"}], "items": {"type": "boolean"}, "uniqueItems": true}"#).unwrap();
  assert!(rest_tup.validate(&ConfigValue::Array(vec!["a".into(), ConfigValue::Bool(true), ConfigValue::Bool(false)])).is_ok());
  assert!(rest_tup.validate(&ConfigValue::Array(vec!["a".into(), ConfigValue::Bool(true), ConfigValue::Bool(true)])).is_err());

  // items: false -> only empty array allowed
  let empty_arr = SchemaType::from_json_schema_str(r#"{"type": "array", "items": false}"#).unwrap();
  assert!(empty_arr.validate(&ConfigValue::Array(vec![])).is_ok());
  assert!(empty_arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(1)])).is_err());

  // contains / minContains / maxContains
  let contains_s = SchemaType::from_json_schema_str(r#"{"type": "array", "contains": {"type": "integer", "minimum": 10}, "minContains": 1, "maxContains": 2}"#).unwrap();
  assert!(contains_s.validate(&ConfigValue::Array(vec!["x".into(), ConfigValue::Int(15)])).is_ok());
  assert!(contains_s.validate(&ConfigValue::Array(vec!["x".into(), ConfigValue::Int(5)])).is_err());
  assert!(contains_s.validate(&ConfigValue::Array(vec![ConfigValue::Int(10), ConfigValue::Int(20), ConfigValue::Int(30)])).is_err());

  // anyOf / oneOf / allOf / const / enum / if-then-else
  let comb = SchemaType::from_json_schema_str(
    r#"{
      "allOf": [
        {"type": "object", "properties": {"kind": {"enum": ["a", "b"]}}, "required": ["kind"]},
        {"if": {"properties": {"kind": {"const": "a"}}}, "then": {"required": ["x"]}, "else": {"required": ["y"]}}
      ]
    }"#,
  )
  .unwrap();
  assert!(comb.validate(&ConfigValue::object(vec![("kind".into(), "a".into()), ("x".into(), ConfigValue::Int(1))])).is_ok());
  assert!(comb.validate(&ConfigValue::object(vec![("kind".into(), "a".into()), ("y".into(), ConfigValue::Int(1))])).is_err());
  assert!(comb.validate(&ConfigValue::object(vec![("kind".into(), "b".into()), ("y".into(), ConfigValue::Int(1))])).is_ok());

  let one_of = SchemaType::from_json_schema_str(r#"{"oneOf": [{"type": "integer", "multipleOf": 3}, {"type": "integer", "multipleOf": 5}]}"#).unwrap();
  assert!(one_of.validate(&ConfigValue::Int(9)).is_ok());
  assert!(one_of.validate(&ConfigValue::Int(10)).is_ok());
  assert_eq!(one_of.validate(&ConfigValue::Int(15)).unwrap_err().code, SchemaErrorCode::OneOfAmbiguous);
}

#[test]
fn json_schema_2020_12_openapi_mcp_wasm_and_roundtrip_schemas() {
  // MCP Tool Input / OpenAPI 3.1 style schema with $defs, JSON Pointer escaping, sibling keywords, and postcard roundtrip
  let mcp_tool = SchemaType::from_json_schema_str(
    r##"{
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "title": "SearchDocumentsInput",
      "description": "MCP tool input schema for document search",
      "type": "object",
      "$defs": {
        "filter~item/v1": {
          "type": "object",
          "properties": {
            "field": { "type": "string", "minLength": 1 },
            "op": { "type": "string", "enum": ["eq", "ne", "gt", "lt"] },
            "value": { "anyOf": [{ "type": "string" }, { "type": "number" }, { "type": "boolean" }] }
          },
          "required": ["field", "op", "value"],
          "additionalProperties": false
        }
      },
      "properties": {
        "query": { "type": "string", "minLength": 1, "maxLength": 256 },
        "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 },
        "filters": { "type": "array", "items": { "$ref": "#/$defs/filter~0item~1v1" }, "maxItems": 10 },
        "mode": { "type": "string", "enum": ["semantic", "keyword", "hybrid"], "default": "hybrid" }
      },
      "required": ["query"],
      "additionalProperties": false
    }"##,
  )
  .unwrap();

  // Round-trip through postcard to ensure imported SchemaType is fully serializable & deterministic.
  let encoded = postcard::to_allocvec(&mcp_tool).unwrap();
  let decoded: SchemaType = postcard::from_bytes(&encoded).unwrap();
  assert_eq!(mcp_tool, decoded);

  let req = ConfigValue::object(vec![
    ("query".into(), "cordis schema".into()),
    ("filters".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("field".into(), "lang".into()), ("op".into(), "eq".into()), ("value".into(), "rust".into())])])),
  ]);
  let resolved = decoded.resolve(&req).unwrap();
  assert_eq!(resolved.get("limit"), Some(&ConfigValue::Int(20)));
  assert_eq!(resolved.get("mode"), Some(&ConfigValue::String("hybrid".into())));

  let bad_filter = ConfigValue::object(vec![
    ("query".into(), "cordis".into()),
    ("filters".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("field".into(), "lang".into()), ("op".into(), "invalid".into()), ("value".into(), "rust".into())])])),
  ]);
  assert_eq!(decoded.validate(&bad_filter).unwrap_err().code, SchemaErrorCode::EnumMismatch);

  // Guarded recursive tree schema (WASM plugin AST / menu tree) is accepted and validates nested trees.
  let tree = SchemaType::from_json_schema_str(
    r##"{
      "$defs": {
        "Node": {
          "type": "object",
          "properties": {
            "name": { "type": "string", "minLength": 1 },
            "children": { "type": "array", "items": { "$ref": "#/$defs/Node" } }
          },
          "required": ["name"],
          "additionalProperties": false
        }
      },
      "$ref": "#/$defs/Node"
    }"##,
  )
  .unwrap();
  let leaf = ConfigValue::object(vec![("name".into(), "leaf".into())]);
  let root = ConfigValue::object(vec![("name".into(), "root".into()), ("children".into(), ConfigValue::Array(vec![leaf]))]);
  assert!(tree.validate(&root).is_ok());
  let bad_child = ConfigValue::object(vec![("name".into(), "root".into()), ("children".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("name".into(), String::new().into())])]))]);
  assert_eq!(tree.validate(&bad_child).unwrap_err().code, SchemaErrorCode::MinLength);
}

#[test]
fn json_schema_2020_12_cycle_unresolved_depth_node_and_syntax_rejection() {
  // 1. Direct unguarded cycle A -> A
  let direct = SchemaType::from_json_schema_str(r##"{"$defs": {"A": {"$ref": "#/$defs/A"}}, "$ref": "#/$defs/A"}"##).unwrap_err();
  assert_eq!(direct.code, SchemaErrorCode::InvalidSchema);
  assert!(direct.message.contains("cyclic"));

  // 2. Mutual unguarded cycle A -> B -> A
  let mutual = SchemaType::from_json_schema_str(r##"{"$defs": {"A": {"$ref": "#/$defs/B"}, "B": {"$ref": "#/$defs/A"}}, "$ref": "#/$defs/A"}"##).unwrap_err();
  assert_eq!(mutual.code, SchemaErrorCode::InvalidSchema);

  // 3. Combinator-wrapped unguarded cycle A -> anyOf [$ref A, string]
  let comb_cycle = SchemaType::from_json_schema_str(r##"{"$defs": {"A": {"anyOf": [{"$ref": "#/$defs/A"}, {"type": "string"}]}}, "$ref": "#/$defs/A"}"##).unwrap_err();
  assert_eq!(comb_cycle.code, SchemaErrorCode::InvalidSchema);

  // 4. Unresolved local $ref and external $ref
  assert_eq!(SchemaType::from_json_schema_str(r##"{"$ref": "#/$defs/DoesNotExist"}"##).unwrap_err().code, SchemaErrorCode::UnresolvedRef);
  assert_eq!(SchemaType::from_json_schema_str(r#"{"$ref": "https://example.com/schema.json"}"#).unwrap_err().code, SchemaErrorCode::UnresolvedRef);

  // 5. Depth limit rejection
  let mut deep = ConfigValue::object(vec![("type".into(), "string".into())]);
  for _ in 0..140 {
    deep = ConfigValue::object(vec![("type".into(), "array".into()), ("items".into(), deep)]);
  }
  assert_eq!(SchemaType::from_json_schema(&deep).unwrap_err().code, SchemaErrorCode::MaxDepthExceeded);

  let deep_json = format!("{}{}{}", "{\"items\":".repeat(140), "true", "}".repeat(140));
  assert_eq!(SchemaType::from_json_schema_str(&deep_json).unwrap_err().code, SchemaErrorCode::MaxDepthExceeded);

  // 6. Node limit rejection
  let wide =
    ConfigValue::object(vec![("type".into(), "object".into()), ("properties".into(), ConfigValue::object((0..4_200).map(|i| (format!("f{i}"), ConfigValue::Bool(true))).collect::<Vec<_>>()))]);
  assert_eq!(SchemaType::from_json_schema(&wide).unwrap_err().code, SchemaErrorCode::MaxNodesExceeded);

  // 7. Malformed JSON and invalid keyword types
  assert_eq!(SchemaType::from_json_schema_str("{not json}").unwrap_err().code, SchemaErrorCode::InvalidSchema);
  assert_eq!(SchemaType::from_json_schema_str("true trailing").unwrap_err().code, SchemaErrorCode::InvalidSchema);
  assert_eq!(SchemaType::from_json_schema_str(r#"{"type": "unknown_type"}"#).unwrap_err().code, SchemaErrorCode::InvalidSchema);
  assert_eq!(SchemaType::from_json_schema_str(r#"{"type": "number", "multipleOf": 0}"#).unwrap_err().code, SchemaErrorCode::InvalidSchema);
  assert_eq!(SchemaType::from_json_schema_str(r#"{"anyOf": []}"#).unwrap_err().code, SchemaErrorCode::InvalidSchema);
  assert_eq!(SchemaType::from_json_schema(&ConfigValue::Int(123)).unwrap_err().code, SchemaErrorCode::InvalidSchema);
}

#[test]
fn json_schema_2020_12_untyped_single_and_multi_type_keywords() {
  // 1. Untyped string keyword: constrains strings only, lets all other JSON types pass.
  let min_len = SchemaType::from_json_schema_str(r#"{"minLength": 3}"#).unwrap();
  assert!(min_len.validate(&ConfigValue::String("hello".into())).is_ok());
  assert_eq!(min_len.validate(&ConfigValue::String("hi".into())).unwrap_err().code, SchemaErrorCode::MinLength);
  for other in [ConfigValue::Int(42), ConfigValue::Float(1.5), ConfigValue::Bool(true), ConfigValue::Null, ConfigValue::Array(vec![]), ConfigValue::object(vec![])] {
    assert!(min_len.validate(&other).is_ok(), "expected {other:?} to pass untyped minLength schema");
  }

  // 2. Untyped numeric keyword: constrains numbers only, lets all other JSON types pass.
  let min_num = SchemaType::from_json_schema_str(r#"{"minimum": 10}"#).unwrap();
  assert!(min_num.validate(&ConfigValue::Int(10)).is_ok());
  assert!(min_num.validate(&ConfigValue::Float(12.5)).is_ok());
  assert_eq!(min_num.validate(&ConfigValue::Int(5)).unwrap_err().code, SchemaErrorCode::Minimum);
  assert_eq!(min_num.validate(&ConfigValue::Float(9.5)).unwrap_err().code, SchemaErrorCode::Minimum);
  for other in [ConfigValue::String("hi".into()), ConfigValue::Bool(false), ConfigValue::Null, ConfigValue::Array(vec![]), ConfigValue::object(vec![])] {
    assert!(min_num.validate(&other).is_ok(), "expected {other:?} to pass untyped minimum schema");
  }

  // 3. Untyped object keywords: constrain objects only, resolve defaults for objects, borrow non-objects.
  let untyped_obj = SchemaType::from_json_schema_str(
    r#"{
      "properties": {
        "a": { "type": "integer" },
        "b": { "type": "string", "default": "fallback" }
      },
      "required": ["a"],
      "additionalProperties": false
    }"#,
  )
  .unwrap()
  .compile();
  assert!(untyped_obj.validate(&ConfigValue::object(vec![("a".into(), ConfigValue::Int(1))])).is_ok());
  assert_eq!(untyped_obj.validate(&ConfigValue::object(vec![])).unwrap_err().code, SchemaErrorCode::MissingRequired);
  assert_eq!(untyped_obj.validate(&ConfigValue::object(vec![("a".into(), "bad".into())])).unwrap_err().code, SchemaErrorCode::TypeMismatch);
  assert_eq!(untyped_obj.validate(&ConfigValue::object(vec![("a".into(), ConfigValue::Int(1)), ("extra".into(), ConfigValue::Bool(true))])).unwrap_err().code, SchemaErrorCode::UnknownField);
  let resolved_obj = untyped_obj.resolve(&ConfigValue::object(vec![("a".into(), ConfigValue::Int(1))])).unwrap();
  assert_eq!(resolved_obj.get("b"), Some(&ConfigValue::String("fallback".into())));
  for other in [ConfigValue::String("x".into()), ConfigValue::Int(7), ConfigValue::Bool(true), ConfigValue::Null, ConfigValue::Array(vec![])] {
    assert!(untyped_obj.validate(&other).is_ok());
    assert!(matches!(untyped_obj.resolve_cow(&other).unwrap(), Cow::Borrowed(_)));
  }

  // 4. Untyped array keywords: constrain arrays only, lets all other JSON types pass.
  let untyped_arr = SchemaType::from_json_schema_str(r#"{"minItems": 2, "items": {"type": "integer"}}"#).unwrap();
  assert!(untyped_arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Int(2)])).is_ok());
  assert_eq!(untyped_arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(1)])).unwrap_err().code, SchemaErrorCode::MinItems);
  assert_eq!(untyped_arr.validate(&ConfigValue::Array(vec![ConfigValue::Int(1), "bad".into()])).unwrap_err().code, SchemaErrorCode::TypeMismatch);
  for other in [ConfigValue::String("x".into()), ConfigValue::Int(7), ConfigValue::Bool(true), ConfigValue::Null, ConfigValue::object(vec![])] {
    assert!(untyped_arr.validate(&other).is_ok());
  }

  // 5. Untyped multi-type keyword combination: {"minLength": 3, "minimum": 10}
  let str_and_num = SchemaType::from_json_schema_str(r#"{"minLength": 3, "minimum": 10}"#).unwrap();
  assert!(str_and_num.validate(&ConfigValue::String("hello".into())).is_ok());
  assert!(str_and_num.validate(&ConfigValue::Int(42)).is_ok());
  assert!(str_and_num.validate(&ConfigValue::Bool(true)).is_ok());
  assert!(str_and_num.validate(&ConfigValue::Null).is_ok());
  assert!(str_and_num.validate(&ConfigValue::Array(vec![])).is_ok());
  assert!(str_and_num.validate(&ConfigValue::object(vec![])).is_ok());
  assert_eq!(str_and_num.validate(&ConfigValue::String("hi".into())).unwrap_err().code, SchemaErrorCode::MinLength);
  assert_eq!(str_and_num.validate(&ConfigValue::Int(5)).unwrap_err().code, SchemaErrorCode::Minimum);

  // 6. All four type-specific keyword groups combined without `type`: satisfiable and independent.
  let all_four = SchemaType::from_json_schema_str(
    r#"{
      "minLength": 3,
      "minimum": 10,
      "required": ["id"],
      "minItems": 2
    }"#,
  )
  .unwrap();
  assert!(all_four.validate(&ConfigValue::String("hello".into())).is_ok());
  assert_eq!(all_four.validate(&ConfigValue::String("hi".into())).unwrap_err().code, SchemaErrorCode::MinLength);
  assert!(all_four.validate(&ConfigValue::Int(10)).is_ok());
  assert_eq!(all_four.validate(&ConfigValue::Int(9)).unwrap_err().code, SchemaErrorCode::Minimum);
  assert!(all_four.validate(&ConfigValue::object(vec![("id".into(), ConfigValue::Int(1))])).is_ok());
  assert_eq!(all_four.validate(&ConfigValue::object(vec![])).unwrap_err().code, SchemaErrorCode::MissingRequired);
  assert!(all_four.validate(&ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Int(2)])).is_ok());
  assert_eq!(all_four.validate(&ConfigValue::Array(vec![ConfigValue::Int(1)])).unwrap_err().code, SchemaErrorCode::MinItems);
  assert!(all_four.validate(&ConfigValue::Bool(true)).is_ok());
  assert!(all_four.validate(&ConfigValue::Null).is_ok());

  // Postcard roundtrip of imported untyped multi-keyword schema.
  let encoded = postcard::to_allocvec(&all_four).unwrap();
  let decoded: SchemaType = postcard::from_bytes(&encoded).unwrap();
  assert_eq!(all_four, decoded);

  // 7. Untyped string keyword combined with type-agnostic `enum`: enum still constrains all types.
  let untyped_str_enum = SchemaType::from_json_schema_str(r#"{"minLength": 3, "enum": ["hello", "hi"]}"#).unwrap();
  assert!(untyped_str_enum.validate(&ConfigValue::String("hello".into())).is_ok());
  assert_eq!(untyped_str_enum.validate(&ConfigValue::String("hi".into())).unwrap_err().code, SchemaErrorCode::MinLength);
  assert_eq!(untyped_str_enum.validate(&ConfigValue::String("world".into())).unwrap_err().code, SchemaErrorCode::EnumMismatch);
  assert_eq!(untyped_str_enum.validate(&ConfigValue::Int(42)).unwrap_err().code, SchemaErrorCode::EnumMismatch);

  // 8. Explicit multi-type array with multiple type-specific keyword groups still rejects unlisted types.
  let explicit_multi = SchemaType::from_json_schema_str(
    r#"{
      "type": ["string", "number"],
      "minLength": 3,
      "minimum": 10
    }"#,
  )
  .unwrap();
  assert!(explicit_multi.validate(&ConfigValue::String("hello".into())).is_ok());
  assert!(explicit_multi.validate(&ConfigValue::Int(42)).is_ok());
  assert!(explicit_multi.validate(&ConfigValue::String("hi".into())).is_err());
  assert!(explicit_multi.validate(&ConfigValue::Int(5)).is_err());
  assert!(explicit_multi.validate(&ConfigValue::Bool(true)).is_err());
  assert!(explicit_multi.validate(&ConfigValue::Null).is_err());
  assert!(explicit_multi.validate(&ConfigValue::Array(vec![])).is_err());
  assert!(explicit_multi.validate(&ConfigValue::object(vec![])).is_err());
}

#[test]
fn json_schema_2020_12_strict_keywords_unknown_formats_and_i64_precision() {
  // Unsupported Draft 2020-12 / legacy validation keywords must fail closed with InvalidSchema
  let unsupported = [
    r#"{"type": "string", "pattern": "^[a-z]+$"}"#, r#"{"type": "object", "patternProperties": {"^S_": {"type": "string"}}}"#, r#"{"type": "object", "propertyNames": {"minLength": 2}}"#,
    r#"{"type": "object", "unevaluatedProperties": false}"#, r#"{"type": "array", "unevaluatedItems": false}"#, r#"{"type": "array", "prefixItems": [{"type": "string"}], "additionalItems": false}"#,
    r#"{"type": "object", "dependencies": {"a": ["b"]}}"#, r##"{"$dynamicRef": "#meta"}"##, r#"{"$dynamicAnchor": "meta", "type": "string"}"#, r##"{"$recursiveRef": "#"}"##,
    r#"{"$recursiveAnchor": true}"#, r#"{"type": "string", "contentEncoding": "base64"}"#, r#"{"type": "string", "contentMediaType": "application/json"}"#,
    r#"{"type": "string", "contentSchema": {"type": "object"}}"#,
  ];
  for raw in unsupported {
    let err = SchemaType::from_json_schema_str(raw).expect_err(raw);
    assert_eq!(err.code, SchemaErrorCode::InvalidSchema, "expected InvalidSchema for {raw}, got {err:?}");
    assert!(err.message.contains("unsupported JSON Schema keyword"), "unexpected message for {raw}: {err}");
  }

  // Unrecognized format names must fail closed with InvalidSchema
  for fmt in ["unknown-format", "regex", "relative-json-pointer", "idn-email", ""] {
    let raw = format!(r#"{{"type": "string", "format": "{fmt}"}}"#);
    let err = SchemaType::from_json_schema_str(&raw).expect_err(&raw);
    assert_eq!(err.code, SchemaErrorCode::InvalidSchema, "expected InvalidSchema for format {fmt:?}, got {err:?}");
    assert!(err.message.contains("unsupported JSON Schema format"), "unexpected message for format {fmt:?}: {err}");
  }

  // Large i64 precision (> 2^53) preserved by serde_json without f64 rounding
  let big_schema = SchemaType::from_json_schema_str(
    r#"{
      "type": "integer",
      "minimum": 9007199254740993,
      "maximum": 9223372036854775807
    }"#,
  )
  .unwrap();
  assert!(big_schema.validate(&ConfigValue::Int(9_007_199_254_740_993)).is_ok());
  assert!(big_schema.validate(&ConfigValue::Int(i64::MAX)).is_ok());
  assert_eq!(big_schema.validate(&ConfigValue::Int(9_007_199_254_740_992)).unwrap_err().code, SchemaErrorCode::Minimum);

  let min_i64_schema = SchemaType::from_json_schema_str(r#"{"const": -9223372036854775808}"#).unwrap();
  assert!(min_i64_schema.validate(&ConfigValue::Int(i64::MIN)).is_ok());
  assert_eq!(min_i64_schema.validate(&ConfigValue::Int(i64::MIN + 1)).unwrap_err().code, SchemaErrorCode::ConstMismatch);

  // Overflowing float literal rejected as NonFiniteNumber
  let non_finite = SchemaType::from_json_schema_str(r#"{"minimum": 1e400}"#).unwrap_err();
  assert_eq!(non_finite.code, SchemaErrorCode::NonFiniteNumber);
}

#[test]
fn json_schema_2020_12_unlisted_required_keys_with_additional_properties() {
  // 1. additionalProperties: false -> unlisted required key rejected with UnknownField
  let closed = SchemaType::from_json_schema_str(
    r#"{
      "type": "object",
      "properties": { "a": { "type": "integer" } },
      "required": ["a", "b"],
      "additionalProperties": false
    }"#,
  )
  .unwrap();
  assert_eq!(closed.validate(&ConfigValue::object(vec![("a".into(), ConfigValue::Int(1)), ("b".into(), ConfigValue::Int(2))])).unwrap_err().code, SchemaErrorCode::UnknownField);
  assert_eq!(closed.validate(&ConfigValue::object(vec![("a".into(), ConfigValue::Int(1))])).unwrap_err().code, SchemaErrorCode::MissingRequired);

  // 2. Typed additionalProperties -> unlisted required key must be present AND match additionalProperties schema
  let typed_extra = SchemaType::from_json_schema_str(
    r#"{
      "type": "object",
      "properties": { "name": { "type": "string" } },
      "required": ["name", "count"],
      "additionalProperties": { "type": "integer", "minimum": 1 }
    }"#,
  )
  .unwrap();
  assert!(typed_extra.validate(&ConfigValue::object(vec![("name".into(), "x".into()), ("count".into(), ConfigValue::Int(5))])).is_ok());
  assert_eq!(typed_extra.validate(&ConfigValue::object(vec![("name".into(), "x".into()), ("count".into(), "not-an-int".into())])).unwrap_err().code, SchemaErrorCode::TypeMismatch);
  assert_eq!(typed_extra.validate(&ConfigValue::object(vec![("name".into(), "x".into()), ("count".into(), ConfigValue::Int(0))])).unwrap_err().code, SchemaErrorCode::Minimum);
  assert_eq!(typed_extra.validate(&ConfigValue::object(vec![("name".into(), "x".into())])).unwrap_err().code, SchemaErrorCode::MissingRequired);

  // 3. Open additionalProperties (default / true) -> unlisted required key accepts any value
  let open = SchemaType::from_json_schema_str(
    r#"{
      "type": "object",
      "properties": { "name": { "type": "string" } },
      "required": ["name", "meta"],
      "additionalProperties": true
    }"#,
  )
  .unwrap();
  assert!(open.validate(&ConfigValue::object(vec![("name".into(), "x".into()), ("meta".into(), ConfigValue::Bool(true))])).is_ok());
  assert_eq!(open.validate(&ConfigValue::object(vec![("name".into(), "x".into())])).unwrap_err().code, SchemaErrorCode::MissingRequired);
}

#[test]
fn json_schema_2020_12_defs_vs_definitions_and_no_lexical_shadowing() {
  // $defs and definitions with the same key name must remain distinct
  let distinct = SchemaType::from_json_schema_str(
    r##"{
      "$defs": { "x": { "type": "string" } },
      "definitions": { "x": { "type": "integer" } },
      "type": "object",
      "properties": {
        "from_defs": { "$ref": "#/$defs/x" },
        "from_definitions": { "$ref": "#/definitions/x" }
      },
      "required": ["from_defs", "from_definitions"]
    }"##,
  )
  .unwrap();
  assert!(distinct.validate(&ConfigValue::object(vec![("from_defs".into(), "hi".into()), ("from_definitions".into(), ConfigValue::Int(7))])).is_ok());
  assert_eq!(
    distinct.validate(&ConfigValue::object(vec![("from_defs".into(), ConfigValue::Int(1)), ("from_definitions".into(), ConfigValue::Int(7))])).unwrap_err().code,
    SchemaErrorCode::TypeMismatch
  );
  assert_eq!(distinct.validate(&ConfigValue::object(vec![("from_defs".into(), "hi".into()), ("from_definitions".into(), "bad".into())])).unwrap_err().code, SchemaErrorCode::TypeMismatch);

  // Nested $defs/item must NOT lexically shadow document-root #/$defs/item
  let no_shadow = SchemaType::from_json_schema_str(
    r##"{
      "$defs": {
        "item": { "type": "integer" }
      },
      "type": "object",
      "properties": {
        "nested": {
          "$defs": {
            "item": { "type": "string" }
          },
          "type": "object",
          "properties": {
            "root_ref": { "$ref": "#/$defs/item" },
            "local_ref": { "$ref": "#/properties/nested/$defs/item" }
          },
          "required": ["root_ref", "local_ref"]
        }
      },
      "required": ["nested"]
    }"##,
  )
  .unwrap();
  let good = ConfigValue::object(vec![("nested".into(), ConfigValue::object(vec![("root_ref".into(), ConfigValue::Int(42)), ("local_ref".into(), "ok".into())]))]);
  assert!(no_shadow.validate(&good).is_ok());
  let swapped = ConfigValue::object(vec![("nested".into(), ConfigValue::object(vec![("root_ref".into(), "wrong".into()), ("local_ref".into(), "ok".into())]))]);
  assert_eq!(no_shadow.validate(&swapped).unwrap_err().code, SchemaErrorCode::TypeMismatch);
}

#[test]
fn json_schema_2020_12_pointers_rfc6901_and_plain_name_anchors() {
  // 1. Root self-reference "#" (recursive linked list)
  let root_self = SchemaType::from_json_schema_str(
    r##"{
      "type": "object",
      "properties": {
        "val": { "type": "integer" },
        "next": { "$ref": "#" }
      },
      "required": ["val"],
      "additionalProperties": false
    }"##,
  )
  .unwrap();
  let list_ok = ConfigValue::object(vec![("val".into(), ConfigValue::Int(1)), ("next".into(), ConfigValue::object(vec![("val".into(), ConfigValue::Int(2))]))]);
  assert!(root_self.validate(&list_ok).is_ok());
  let list_bad = ConfigValue::object(vec![("val".into(), ConfigValue::Int(1)), ("next".into(), ConfigValue::object(vec![("val".into(), "bad".into())]))]);
  assert_eq!(root_self.validate(&list_bad).unwrap_err().code, SchemaErrorCode::TypeMismatch);

  // 2. Nested JSON Pointers with RFC 6901 ~0/~1 unescaping, percent-decoding, and array indices
  let ptr_schema = SchemaType::from_json_schema_str(
    r##"{
      "$defs": {
        "a/b": {
          "properties": {
            "c~d": { "type": "string", "minLength": 2 },
            "with space": { "type": "integer", "minimum": 10 }
          }
        }
      },
      "anyOf": [
        { "type": "boolean" },
        {
          "type": "object",
          "properties": {
            "s": { "$ref": "#/$defs/a~1b/properties/c~0d" },
            "n": { "$ref": "#/$defs/a~1b/properties/with%20space" },
            "b": { "$ref": "#/anyOf/0" }
          },
          "required": ["s", "n", "b"]
        }
      ]
    }"##,
  )
  .unwrap();
  let ptr_ok = ConfigValue::object(vec![("s".into(), "hi".into()), ("n".into(), ConfigValue::Int(12)), ("b".into(), ConfigValue::Bool(true))]);
  assert!(ptr_schema.validate(&ptr_ok).is_ok());
  let ptr_bad = ConfigValue::object(vec![("s".into(), "x".into()), ("n".into(), ConfigValue::Int(12)), ("b".into(), ConfigValue::Bool(true))]);
  assert!(ptr_schema.validate(&ptr_bad).is_err());

  // 3. Plain-name $anchor on root and nested subschemas (plus $anchor inside default/const ignored)
  let anchor_schema = SchemaType::from_json_schema_str(
    r##"{
      "$anchor": "rootNode",
      "$defs": {
        "leaf": {
          "$anchor": "my_leaf-1.0",
          "type": "integer",
          "minimum": 0
        }
      },
      "type": "object",
      "properties": {
        "leaf": { "$ref": "#my_leaf-1.0", "default": 5 },
        "child": { "$ref": "#rootNode" },
        "data": {
          "default": { "$anchor": "not_a_schema_anchor" }
        }
      },
      "required": ["leaf"]
    }"##,
  )
  .unwrap();
  let resolved = anchor_schema.resolve(&ConfigValue::object(vec![])).unwrap();
  assert_eq!(resolved.get("leaf"), Some(&ConfigValue::Int(5)));
  assert!(anchor_schema.validate(&ConfigValue::object(vec![("leaf".into(), ConfigValue::Int(1)), ("child".into(), ConfigValue::object(vec![("leaf".into(), ConfigValue::Int(2))])),])).is_ok());
  assert_eq!(
    anchor_schema.validate(&ConfigValue::object(vec![("leaf".into(), ConfigValue::Int(1)), ("child".into(), ConfigValue::object(vec![("leaf".into(), ConfigValue::Int(-1))])),])).unwrap_err().code,
    SchemaErrorCode::Minimum
  );

  // Unresolved, invalid, and duplicate $anchor rejection
  assert_eq!(SchemaType::from_json_schema_str(r##"{"$ref": "#missingAnchor"}"##).unwrap_err().code, SchemaErrorCode::UnresolvedRef);
  assert_eq!(SchemaType::from_json_schema_str(r#"{"$anchor": "1startsWithDigit"}"#).unwrap_err().code, SchemaErrorCode::InvalidSchema);
  assert_eq!(
    SchemaType::from_json_schema_str(
      r#"{
        "$defs": {
          "a": { "$anchor": "dup", "type": "string" },
          "b": { "$anchor": "dup", "type": "integer" }
        }
      }"#
    )
    .unwrap_err()
    .code,
    SchemaErrorCode::InvalidSchema
  );
}

#[test]
fn json_schema_2020_12_unguarded_cycles_in_dependent_schemas_cross_scope_and_anchors() {
  // 1. Unguarded cycle via dependentSchemas
  let dep_cycle = SchemaType::from_json_schema_str(
    r##"{
      "$defs": {
        "loop": {
          "type": "object",
          "dependentSchemas": {
            "trigger": { "$ref": "#/$defs/loop" }
          }
        }
      },
      "$ref": "#/$defs/loop"
    }"##,
  )
  .unwrap_err();
  assert_eq!(dep_cycle.code, SchemaErrorCode::InvalidSchema);
  assert!(dep_cycle.message.contains("unguarded"), "got: {dep_cycle}");

  // 2. Cross-scope $ref cycle (#/$defs/a -> #/properties/b -> #/$defs/a)
  let cross_cycle = SchemaType::from_json_schema_str(
    r##"{
      "$defs": {
        "a": { "$ref": "#/properties/b" }
      },
      "properties": {
        "b": { "$ref": "#/$defs/a" }
      },
      "$ref": "#/$defs/a"
    }"##,
  )
  .unwrap_err();
  assert_eq!(cross_cycle.code, SchemaErrorCode::InvalidSchema);
  assert!(cross_cycle.message.contains("unguarded"), "got: {cross_cycle}");

  // 3. Direct root "#" unguarded cycle
  let root_cycle = SchemaType::from_json_schema_str(r##"{"$ref": "#"}"##).unwrap_err();
  assert_eq!(root_cycle.code, SchemaErrorCode::InvalidSchema);
  assert!(root_cycle.message.contains("unguarded"), "got: {root_cycle}");

  // 4. Plain-name $anchor unguarded cycle
  let anchor_cycle = SchemaType::from_json_schema_str(r##"{"$anchor": "selfLoop", "allOf": [{"$ref": "#selfLoop"}]}"##).unwrap_err();
  assert_eq!(anchor_cycle.code, SchemaErrorCode::InvalidSchema);
  assert!(anchor_cycle.message.contains("unguarded"), "got: {anchor_cycle}");
}

#[test]
fn owned_eval_in_place_parity_and_pointer_preservation_for_combinators_and_deps() {
  // Helper asserting exact parity across resolve, resolve_cow, resolve_owned, and compiled variants
  let check_parity = |schema: &SchemaType, val: &ConfigValue| {
    let compiled = schema.compile();
    let r_bor = schema.resolve(val);
    let r_cow = schema.resolve_cow(val).map(Cow::into_owned);
    let r_own = schema.resolve_owned(val.clone());
    let c_bor = compiled.resolve(val);
    let c_own = compiled.resolve_owned(val.clone());
    assert_eq!(r_cow, r_bor, "resolve_cow mismatch");
    assert_eq!(r_own, r_bor, "resolve_owned mismatch");
    assert_eq!(c_bor, r_bor, "compiled.resolve mismatch");
    assert_eq!(c_own, r_bor, "compiled.resolve_owned mismatch");
  };

  // 1. AllOf with default injection + string trim + unchanged sibling pointer preservation
  let all_of_schema = SchemaType::all_of(vec![
    SchemaType::object().required_field("keep", SchemaType::string()).required_field("trimmed", SchemaType::string().trim()).lenient().build(),
    SchemaType::object().field_with_default("injected", SchemaType::integer(), ConfigValue::Int(99)).lenient().build(),
  ]);
  let mut keep_val = ConfigValue::String("unchanged-payload-value-for-pointer-check".into());
  let keep_ptr = keep_val.as_str().unwrap().as_ptr();
  let input = ConfigValue::object(vec![("keep".into(), keep_val.clone()), ("trimmed".into(), "  hi  ".into())]);
  check_parity(&all_of_schema, &input);
  let owned_in = ConfigValue::object(vec![("keep".into(), std::mem::replace(&mut keep_val, ConfigValue::Null)), ("trimmed".into(), "  hi  ".into())]);
  let resolved = all_of_schema.resolve_owned(owned_in).unwrap();
  assert_eq!(resolved.get("keep").unwrap().as_str().unwrap().as_ptr(), keep_ptr, "AllOf resolve_owned should preserve unchanged sibling String pointer");
  assert_eq!(resolved.get("trimmed"), Some(&ConfigValue::String("hi".into())));
  assert_eq!(resolved.get("injected"), Some(&ConfigValue::Int(99)));

  // 2. Conditional (then and else branches) with in-place mutation
  let cond_schema = SchemaType::conditional(
    SchemaType::object().required_field("mode", SchemaType::one_of(["strict"])).lenient().build(),
    Some(SchemaType::object().field_with_default("retries", SchemaType::integer(), ConfigValue::Int(0)).lenient().build()),
    Some(SchemaType::object().field_with_default("retries", SchemaType::integer(), ConfigValue::Int(3)).lenient().build()),
  );
  let cond_then = ConfigValue::object(vec![("mode".into(), "strict".into()), ("payload".into(), "preserve-me-then".into())]);
  let cond_else = ConfigValue::object(vec![("mode".into(), "relaxed".into()), ("payload".into(), "preserve-me-else".into())]);
  check_parity(&cond_schema, &cond_then);
  check_parity(&cond_schema, &cond_else);
  let then_ptr = cond_then.get("payload").unwrap().as_str().unwrap().as_ptr();
  let then_res = cond_schema.resolve_owned(cond_then).unwrap();
  assert_eq!(then_res.get("payload").unwrap().as_str().unwrap().as_ptr(), then_ptr, "Conditional then branch should mutate in place");
  assert_eq!(then_res.get("retries"), Some(&ConfigValue::Int(0)));

  // 3. Non-discriminated unique-by-kind Union (object vs string vs integer)
  let kind_union = SchemaType::union(vec![
    SchemaType::string().trim(),
    SchemaType::integer_range(Some(0), Some(100)),
    SchemaType::object().required_field("big", SchemaType::string()).field_with_default("flag", SchemaType::boolean(), ConfigValue::Bool(true)).build(),
  ]);
  for v in [ConfigValue::String("  padded  ".into()), ConfigValue::Int(42), ConfigValue::object(vec![("big".into(), "keep-union-ptr".into())]), ConfigValue::Bool(false)] {
    check_parity(&kind_union, &v);
  }
  let union_obj = ConfigValue::object(vec![("big".into(), "keep-union-ptr".into())]);
  let union_ptr = union_obj.get("big").unwrap().as_str().unwrap().as_ptr();
  let union_res = kind_union.resolve_owned(union_obj).unwrap();
  assert_eq!(union_res.get("big").unwrap().as_str().unwrap().as_ptr(), union_ptr, "unique-by-kind Union should mutate in place");
  assert_eq!(union_res.get("flag"), Some(&ConfigValue::Bool(true)));

  // 4. Coerce and Fallback
  let coerce_int = SchemaType::integer_range(Some(1), Some(100)).coerce();
  for v in [ConfigValue::String("42".into()), ConfigValue::Int(7), ConfigValue::String("bad".into())] {
    check_parity(&coerce_int, &v);
  }
  let fallback_obj = SchemaType::object()
    .required_field("keep", SchemaType::string())
    .field_with_default("d", SchemaType::integer(), ConfigValue::Int(1))
    .build()
    .fallback(ConfigValue::object(vec![("keep".into(), "default".into()), ("d".into(), ConfigValue::Int(0))]));
  check_parity(&fallback_obj, &ConfigValue::object(vec![("keep".into(), "ok".into())]));
  check_parity(&fallback_obj, &ConfigValue::Int(123));
  let fb_in = ConfigValue::object(vec![("keep".into(), "fallback-keep-ptr".into())]);
  let fb_ptr = fb_in.get("keep").unwrap().as_str().unwrap().as_ptr();
  let fb_res = fallback_obj.resolve_owned(fb_in).unwrap();
  assert_eq!(fb_res.get("keep").unwrap().as_str().unwrap().as_ptr(), fb_ptr, "Fallback inner success should mutate in place");

  // 5. Object with dependentSchemas
  let dep_obj = SchemaType::from_json_schema_str(
    r#"{
      "type": "object",
      "properties": {
        "keep": { "type": "string" },
        "tls": { "type": "boolean" }
      },
      "dependentSchemas": {
        "tls": {
          "type": "object",
          "properties": {
            "port": { "type": "integer", "default": 443 }
          },
          "required": ["port"]
        }
      }
    }"#,
  )
  .unwrap();
  let dep_in = ConfigValue::object(vec![("keep".into(), "dep-keep-ptr".into()), ("tls".into(), ConfigValue::Bool(true))]);
  check_parity(&dep_obj, &dep_in);
  check_parity(&dep_obj, &ConfigValue::object(vec![("keep".into(), "no-tls".into())]));
  let dep_ptr = dep_in.get("keep").unwrap().as_str().unwrap().as_ptr();
  let dep_res = dep_obj.resolve_owned(dep_in).unwrap();
  assert_eq!(dep_res.get("keep").unwrap().as_str().unwrap().as_ptr(), dep_ptr, "Object with dependentSchemas should mutate in place");
  assert_eq!(dep_res.get("port"), Some(&ConfigValue::Int(443)));
}
