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
  // Object with properties, required (including unlisted required key), default, additionalProperties, dependentRequired, dependentSchemas
  let obj_s = SchemaType::from_json_schema_str(
    r#"{
      "type": "object",
      "properties": {
        "host": { "type": "string", "default": "127.0.0.1", "description": "Bind host" },
        "tls": { "type": "boolean" },
        "cert": { "type": "string" }
      },
      "required": ["host", "extra_req"],
      "additionalProperties": false,
      "dependentRequired": { "tls": ["cert"] }
    }"#,
  )
  .unwrap();
  let resolved = obj_s.resolve(&ConfigValue::object(vec![("extra_req".into(), ConfigValue::Bool(true))])).unwrap();
  assert_eq!(resolved.get("host"), Some(&ConfigValue::String("127.0.0.1".into())));
  assert!(obj_s.validate(&ConfigValue::object(vec![("host".into(), "a".into()), ("extra_req".into(), ConfigValue::Null), ("tls".into(), ConfigValue::Bool(true))])).is_err());
  assert!(obj_s.validate(&ConfigValue::object(vec![("host".into(), "a".into()), ("extra_req".into(), ConfigValue::Null), ("unknown".into(), ConfigValue::Int(1))])).is_err());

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
