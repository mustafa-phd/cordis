use std::collections::BTreeMap;

use cordis_spec::schema::*;
use cordis_spec::value::ConfigValue;

fn s_str() -> SchemaType {
  SchemaType::String { min_len: None, max_len: None, one_of: None }
}
fn s_u16() -> SchemaType {
  SchemaType::Integer { min: Some(0), max: Some(65535) }
}
fn s_u8() -> SchemaType {
  SchemaType::Integer { min: Some(0), max: Some(255) }
}

const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

#[test]
fn emits_draft_2020_12_root_metadata_and_primitives() {
  let bool_plain = SchemaType::Boolean.to_json_schema(None, None);
  assert_eq!(bool_plain, ConfigValue::object(vec![("$schema".into(), ConfigValue::String(DRAFT_2020_12.into())), ("type".into(), ConfigValue::String("boolean".into()))]));

  let bool_titled = SchemaType::Boolean.to_json_schema(Some("FlagConfig"), None);
  assert_eq!(
    bool_titled,
    ConfigValue::object(vec![
      ("$schema".into(), ConfigValue::String(DRAFT_2020_12.into())),
      ("title".into(), ConfigValue::String("FlagConfig".into())),
      ("type".into(), ConfigValue::String("boolean".into())),
    ])
  );

  let opt_desc = SchemaType::Optional { inner: Box::new(SchemaType::Boolean) }.to_json_schema(None, Some("Optional toggle"));
  assert_eq!(
    opt_desc,
    ConfigValue::object(vec![
      ("$schema".into(), ConfigValue::String(DRAFT_2020_12.into())),
      ("description".into(), ConfigValue::String("Optional toggle".into())),
      (
        "anyOf".into(),
        ConfigValue::Array(vec![ConfigValue::object(vec![("type".into(), ConfigValue::String("boolean".into()))]), ConfigValue::object(vec![("type".into(), ConfigValue::String("null".into()))]),]),
      ),
    ])
  );

  let bool_full = SchemaType::Boolean.to_json_schema(Some("Flag"), Some("Toggle feature"));
  assert_eq!(
    bool_full,
    ConfigValue::object(vec![
      ("$schema".into(), ConfigValue::String(DRAFT_2020_12.into())),
      ("title".into(), ConfigValue::String("Flag".into())),
      ("description".into(), ConfigValue::String("Toggle feature".into())),
      ("type".into(), ConfigValue::String("boolean".into())),
    ])
  );
}

#[test]
fn emits_number_and_integer_variants_with_bounds() {
  let float_plain = SchemaType::Number { min: None, max: None, integer: false }.to_json_schema(None, None);
  assert_eq!(float_plain.get("type"), Some(&ConfigValue::String("number".into())));
  assert_eq!(float_plain.get("minimum"), None);
  assert_eq!(float_plain.get("maximum"), None);

  let float_bounded = SchemaType::Number { min: Some(-1.5), max: Some(99.25), integer: false }.to_json_schema(None, None);
  assert_eq!(float_bounded.get("type"), Some(&ConfigValue::String("number".into())));
  assert_eq!(float_bounded.get("minimum"), Some(&ConfigValue::Float(-1.5)));
  assert_eq!(float_bounded.get("maximum"), Some(&ConfigValue::Float(99.25)));

  let num_int = SchemaType::Number { min: Some(0.0), max: Some(100.0), integer: true }.to_json_schema(None, None);
  assert_eq!(num_int.get("type"), Some(&ConfigValue::String("integer".into())));
  assert_eq!(num_int.get("minimum"), Some(&ConfigValue::Float(0.0)));
  assert_eq!(num_int.get("maximum"), Some(&ConfigValue::Float(100.0)));

  let non_finite = SchemaType::Number { min: Some(f64::NAN), max: Some(f64::INFINITY), integer: false }.to_json_schema(None, None);
  assert_eq!(non_finite.get("type"), Some(&ConfigValue::String("number".into())));
  assert_eq!(non_finite.get("minimum"), None);
  assert_eq!(non_finite.get("maximum"), None);

  let int_unbounded = SchemaType::Integer { min: None, max: None }.to_json_schema(None, None);
  assert_eq!(int_unbounded.get("type"), Some(&ConfigValue::String("integer".into())));
  assert_eq!(int_unbounded.get("minimum"), None);
  assert_eq!(int_unbounded.get("maximum"), None);

  let int_exact = SchemaType::Integer { min: Some(i64::MIN), max: Some(i64::MAX) }.to_json_schema(None, None);
  assert_eq!(int_exact.get("type"), Some(&ConfigValue::String("integer".into())));
  assert!(matches!(int_exact.get("minimum"), Some(ConfigValue::Int(i64::MIN))));
  assert!(matches!(int_exact.get("maximum"), Some(ConfigValue::Int(i64::MAX))));

  let port = s_u16().to_json_schema(None, None);
  assert_eq!(port.get("type"), Some(&ConfigValue::String("integer".into())));
  assert_eq!(port.get("minimum"), Some(&ConfigValue::Int(0)));
  assert_eq!(port.get("maximum"), Some(&ConfigValue::Int(65535)));
}

#[test]
fn emits_string_array_map_union_and_optional_variants() {
  let str_schema = SchemaType::String { min_len: Some(2), max_len: Some(16), one_of: Some(vec!["dev".into(), "prod".into()]) }.to_json_schema(None, None);
  assert_eq!(str_schema.get("type"), Some(&ConfigValue::String("string".into())));
  assert_eq!(str_schema.get("minLength"), Some(&ConfigValue::Int(2)));
  assert_eq!(str_schema.get("maxLength"), Some(&ConfigValue::Int(16)));
  assert_eq!(str_schema.get("enum"), Some(&ConfigValue::Array(vec![ConfigValue::String("dev".into()), ConfigValue::String("prod".into())])));

  let str_plain = s_str().to_json_schema(None, None);
  assert_eq!(str_plain.get("type"), Some(&ConfigValue::String("string".into())));
  assert_eq!(str_plain.get("minLength"), None);
  assert_eq!(str_plain.get("maxLength"), None);
  assert_eq!(str_plain.get("enum"), None);

  let arr_bounded = SchemaType::Array { items: Box::new(SchemaType::Boolean), max_items: Some(5) }.to_json_schema(None, None);
  assert_eq!(arr_bounded.get("type"), Some(&ConfigValue::String("array".into())));
  assert_eq!(arr_bounded.get("items"), Some(&ConfigValue::object(vec![("type".into(), ConfigValue::String("boolean".into()))])));
  assert_eq!(arr_bounded.get("maxItems"), Some(&ConfigValue::Int(5)));

  let arr_unbounded = SchemaType::Array { items: Box::new(s_str()), max_items: None }.to_json_schema(None, None);
  assert_eq!(arr_unbounded.get("maxItems"), None);
  assert_eq!(arr_unbounded.get("items"), Some(&ConfigValue::object(vec![("type".into(), ConfigValue::String("string".into()))])));

  let map_schema = SchemaType::Map { values: Box::new(s_u16()) }.to_json_schema(None, None);
  assert_eq!(map_schema.get("type"), Some(&ConfigValue::String("object".into())));
  assert_eq!(
    map_schema.get("additionalProperties"),
    Some(&ConfigValue::object(vec![("type".into(), ConfigValue::String("integer".into())), ("minimum".into(), ConfigValue::Int(0)), ("maximum".into(), ConfigValue::Int(65535)),]))
  );

  let union_schema = SchemaType::Union { variants: vec![SchemaType::Boolean, s_str()] }.to_json_schema(None, None);
  assert_eq!(
    union_schema.get("anyOf"),
    Some(&ConfigValue::Array(vec![
      ConfigValue::object(vec![("type".into(), ConfigValue::String("boolean".into()))]),
      ConfigValue::object(vec![("type".into(), ConfigValue::String("string".into()))]),
    ]))
  );

  let opt_schema = SchemaType::Optional { inner: Box::new(s_str()) }.to_json_schema(None, None);
  assert_eq!(
    opt_schema.get("anyOf"),
    Some(&ConfigValue::Array(vec![ConfigValue::object(vec![("type".into(), ConfigValue::String("string".into()))]), ConfigValue::object(vec![("type".into(), ConfigValue::String("null".into()))]),]))
  );
}

#[test]
fn emits_object_strict_lenient_required_defaults_and_descriptions() {
  let strict_obj = SchemaType::object()
    .field("host", s_str(), true)
    .with_description("Bind hostname")
    .field_with_default("port", s_u16(), ConfigValue::Int(8080))
    .with_description("TCP listening port")
    .field("extra", SchemaType::object().lenient().build(), false)
    .with_default(ConfigValue::object(vec![("enabled".into(), ConfigValue::Bool(true))]))
    .with_description("Arbitrary extension payload")
    .build();

  let json = strict_obj.to_json_schema(Some("ServerConfig"), Some("HTTP server configuration"));
  assert_eq!(json.get("$schema"), Some(&ConfigValue::String(DRAFT_2020_12.into())));
  assert_eq!(json.get("title"), Some(&ConfigValue::String("ServerConfig".into())));
  assert_eq!(json.get("description"), Some(&ConfigValue::String("HTTP server configuration".into())));
  assert_eq!(json.get("type"), Some(&ConfigValue::String("object".into())));
  assert_eq!(json.get("additionalProperties"), Some(&ConfigValue::Bool(false)));
  assert_eq!(json.get("required"), Some(&ConfigValue::Array(vec![ConfigValue::String("host".into())])));

  let props = json.get("properties").and_then(ConfigValue::as_object_ref).expect("properties object");
  let prop_keys: Vec<&str> = props.as_slice().iter().map(|(k, _)| k.as_str()).collect();
  assert_eq!(prop_keys, vec!["extra", "host", "port"]);

  let host = props.get("host").expect("host property");
  assert_eq!(host.get("type"), Some(&ConfigValue::String("string".into())));
  assert_eq!(host.get("description"), Some(&ConfigValue::String("Bind hostname".into())));
  assert_eq!(host.get("default"), None);

  let port = props.get("port").expect("port property");
  assert_eq!(port.get("type"), Some(&ConfigValue::String("integer".into())));
  assert_eq!(port.get("minimum"), Some(&ConfigValue::Int(0)));
  assert_eq!(port.get("maximum"), Some(&ConfigValue::Int(65535)));
  assert_eq!(port.get("description"), Some(&ConfigValue::String("TCP listening port".into())));
  assert_eq!(port.get("default"), Some(&ConfigValue::Int(8080)));

  let extra = props.get("extra").expect("extra property");
  assert_eq!(extra.get("type"), Some(&ConfigValue::String("object".into())));
  assert_eq!(extra.get("additionalProperties"), None);
  assert_eq!(extra.get("description"), Some(&ConfigValue::String("Arbitrary extension payload".into())));
  assert_eq!(extra.get("default"), Some(&ConfigValue::object(vec![("enabled".into(), ConfigValue::Bool(true))])));

  // Lenient object with no required fields omits `required` and `additionalProperties`.
  let lenient_empty = SchemaType::object().lenient().build().to_json_schema(None, None);
  assert_eq!(lenient_empty.get("type"), Some(&ConfigValue::String("object".into())));
  assert_eq!(lenient_empty.get("properties"), Some(&ConfigValue::object(vec![])));
  assert_eq!(lenient_empty.get("required"), None);
  assert_eq!(lenient_empty.get("additionalProperties"), None);
}

#[test]
fn emits_complex_nested_schema_and_round_trips_postcard() {
  let retry = SchemaType::object()
    .field_with_default("attempts", s_u8(), ConfigValue::Int(3))
    .with_description("Max retry attempts")
    .field("backoff", SchemaType::Number { min: Some(1.0), max: Some(60.0), integer: false }, false)
    .lenient()
    .build();

  let root = SchemaType::object()
    .field("mode", SchemaType::String { min_len: Some(1), max_len: Some(12), one_of: Some(vec!["dev".into(), "prod".into()]) }, true)
    .field("retry", SchemaType::Optional { inner: Box::new(retry) }, false)
    .with_description("Optional retry policy")
    .field("headers", SchemaType::Map { values: Box::new(s_str()) }, false)
    .field(
      "targets",
      SchemaType::Array {
        items: Box::new(SchemaType::Union { variants: vec![s_str(), SchemaType::Optional { inner: Box::new(SchemaType::Object { fields: BTreeMap::new(), strict: true }) }] }),
        max_items: Some(10),
      },
      true,
    )
    .build();

  let emitted = root.to_json_schema(Some("PluginConfig"), None);

  assert_eq!(emitted.get("required"), Some(&ConfigValue::Array(vec![ConfigValue::String("mode".into()), ConfigValue::String("targets".into())])));
  let props = emitted.get("properties").expect("properties");

  let retry_prop = props.get("retry").expect("retry");
  assert_eq!(retry_prop.get("description"), Some(&ConfigValue::String("Optional retry policy".into())));
  let retry_any_of = retry_prop.get("anyOf").and_then(ConfigValue::as_array).expect("retry anyOf");
  assert_eq!(retry_any_of.len(), 2);
  assert_eq!(retry_any_of[0].get("type"), Some(&ConfigValue::String("object".into())));
  assert_eq!(retry_any_of[0].get("additionalProperties"), None);
  assert_eq!(retry_any_of[1], ConfigValue::object(vec![("type".into(), ConfigValue::String("null".into()))]));

  let headers_prop = props.get("headers").expect("headers");
  assert_eq!(headers_prop.get("type"), Some(&ConfigValue::String("object".into())));
  assert_eq!(headers_prop.get("additionalProperties"), Some(&ConfigValue::object(vec![("type".into(), ConfigValue::String("string".into()))])));

  let targets_prop = props.get("targets").expect("targets");
  assert_eq!(targets_prop.get("maxItems"), Some(&ConfigValue::Int(10)));
  let item_any_of = targets_prop.get("items").and_then(|i| i.get("anyOf")).and_then(ConfigValue::as_array).expect("items anyOf");
  assert_eq!(item_any_of.len(), 2);

  // Emitted ConfigValue round-trips losslessly through postcard.
  let bytes = postcard::to_allocvec(&emitted).expect("encode emitted json schema");
  let (decoded, trailing): (ConfigValue, _) = postcard::take_from_bytes(&bytes).expect("decode emitted json schema");
  assert!(trailing.is_empty());
  assert_eq!(decoded, emitted);
}

#[test]
fn enforces_max_schema_depth_boundary_without_stack_overflow() {
  // Depth MAX_SCHEMA_DEPTH - 1: leaf sits at depth MAX_SCHEMA_DEPTH - 1 (< MAX_SCHEMA_DEPTH), so leaf emits.
  let mut at_limit = SchemaType::Boolean;
  for _ in 0..(MAX_SCHEMA_DEPTH - 1) {
    at_limit = SchemaType::Array { items: Box::new(at_limit), max_items: None };
  }
  let emitted_ok = at_limit.to_json_schema(None, None);
  let mut cursor = &emitted_ok;
  for _ in 0..(MAX_SCHEMA_DEPTH - 1) {
    assert_eq!(cursor.get("type"), Some(&ConfigValue::String("array".into())));
    cursor = cursor.get("items").expect("items at valid depth");
  }
  assert_eq!(cursor.get("type"), Some(&ConfigValue::String("boolean".into())));

  // Depth MAX_SCHEMA_DEPTH + 64: terminates at MAX_SCHEMA_DEPTH with empty schema `{}` and never overflows.
  let mut over_limit = SchemaType::Boolean;
  for _ in 0..(MAX_SCHEMA_DEPTH + 64) {
    over_limit = SchemaType::Array { items: Box::new(over_limit), max_items: None };
  }
  let emitted_bounded = over_limit.to_json_schema(None, None);
  let mut cursor = &emitted_bounded;
  for _ in 0..MAX_SCHEMA_DEPTH {
    assert_eq!(cursor.get("type"), Some(&ConfigValue::String("array".into())));
    cursor = cursor.get("items").expect("items before depth cutoff");
  }
  assert_eq!(cursor, &ConfigValue::object(vec![]));

  // Also verify depth cutoff across Object / Map / Optional / Union wrappers.
  let mut mixed = SchemaType::String { min_len: Some(1), max_len: None, one_of: None };
  for i in 0..(MAX_SCHEMA_DEPTH + 16) {
    mixed = match i % 4 {
      0 => SchemaType::object().field("next", mixed, true).build(),
      1 => SchemaType::Map { values: Box::new(mixed) },
      2 => SchemaType::Optional { inner: Box::new(mixed) },
      _ => SchemaType::Union { variants: vec![mixed] },
    };
  }
  let mixed_emitted = mixed.to_json_schema(Some("DeepMixed"), None);
  assert_eq!(mixed_emitted.get("$schema"), Some(&ConfigValue::String(DRAFT_2020_12.into())));
  assert_eq!(mixed_emitted.get("title"), Some(&ConfigValue::String("DeepMixed".into())));
}

// Minimal JSON serializer used solely to verify `serde::Serialize` output without extra dev-dependencies.
struct JsonOut(String);
#[derive(Debug)]
struct JsonErr(String);
impl std::fmt::Display for JsonErr {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(&self.0)
  }
}
impl std::error::Error for JsonErr {}
impl serde::ser::Error for JsonErr {
  fn custom<T: std::fmt::Display>(msg: T) -> Self {
    Self(msg.to_string())
  }
}
fn write_json_str(out: &mut String, s: &str) {
  out.push('"');
  for ch in s.chars() {
    match ch {
      '"' => out.push_str("\\\""),
      '\\' => out.push_str("\\\\"),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      c => out.push(c),
    }
  }
  out.push('"');
}
struct JsonSeq<'a>(&'a mut String, bool);
impl serde::ser::SerializeSeq for JsonSeq<'_> {
  type Ok = ();
  type Error = JsonErr;
  fn serialize_element<T: ?Sized + serde::Serialize>(&mut self, value: &T) -> Result<(), JsonErr> {
    if self.1 {
      self.0.push(',');
    }
    self.1 = true;
    value.serialize(JsonSer(self.0))
  }
  fn end(self) -> Result<(), JsonErr> {
    self.0.push(']');
    Ok(())
  }
}
struct JsonMap<'a>(&'a mut String, bool);
impl serde::ser::SerializeMap for JsonMap<'_> {
  type Ok = ();
  type Error = JsonErr;
  fn serialize_key<T: ?Sized + serde::Serialize>(&mut self, key: &T) -> Result<(), JsonErr> {
    if self.1 {
      self.0.push(',');
    }
    self.1 = true;
    key.serialize(JsonSer(self.0))?;
    self.0.push(':');
    Ok(())
  }
  fn serialize_value<T: ?Sized + serde::Serialize>(&mut self, value: &T) -> Result<(), JsonErr> {
    value.serialize(JsonSer(self.0))
  }
  fn end(self) -> Result<(), JsonErr> {
    self.0.push('}');
    Ok(())
  }
}
struct JsonSer<'a>(&'a mut String);
impl<'a> serde::Serializer for JsonSer<'a> {
  type Ok = ();
  type Error = JsonErr;
  type SerializeSeq = JsonSeq<'a>;
  type SerializeTuple = serde::ser::Impossible<(), JsonErr>;
  type SerializeTupleStruct = serde::ser::Impossible<(), JsonErr>;
  type SerializeTupleVariant = serde::ser::Impossible<(), JsonErr>;
  type SerializeMap = JsonMap<'a>;
  type SerializeStruct = serde::ser::Impossible<(), JsonErr>;
  type SerializeStructVariant = serde::ser::Impossible<(), JsonErr>;
  fn serialize_bool(self, v: bool) -> Result<(), JsonErr> {
    self.0.push_str(if v { "true" } else { "false" });
    Ok(())
  }
  fn serialize_i8(self, v: i8) -> Result<(), JsonErr> {
    self.serialize_i64(i64::from(v))
  }
  fn serialize_i16(self, v: i16) -> Result<(), JsonErr> {
    self.serialize_i64(i64::from(v))
  }
  fn serialize_i32(self, v: i32) -> Result<(), JsonErr> {
    self.serialize_i64(i64::from(v))
  }
  fn serialize_i64(self, v: i64) -> Result<(), JsonErr> {
    use std::fmt::Write as _;
    let _ = write!(self.0, "{v}");
    Ok(())
  }
  fn serialize_u8(self, v: u8) -> Result<(), JsonErr> {
    self.serialize_u64(u64::from(v))
  }
  fn serialize_u16(self, v: u16) -> Result<(), JsonErr> {
    self.serialize_u64(u64::from(v))
  }
  fn serialize_u32(self, v: u32) -> Result<(), JsonErr> {
    self.serialize_u64(u64::from(v))
  }
  fn serialize_u64(self, v: u64) -> Result<(), JsonErr> {
    use std::fmt::Write as _;
    let _ = write!(self.0, "{v}");
    Ok(())
  }
  fn serialize_f32(self, v: f32) -> Result<(), JsonErr> {
    self.serialize_f64(f64::from(v))
  }
  fn serialize_f64(self, v: f64) -> Result<(), JsonErr> {
    use std::fmt::Write as _;
    let _ = write!(self.0, "{v}");
    Ok(())
  }
  fn serialize_char(self, v: char) -> Result<(), JsonErr> {
    write_json_str(self.0, &v.to_string());
    Ok(())
  }
  fn serialize_str(self, v: &str) -> Result<(), JsonErr> {
    write_json_str(self.0, v);
    Ok(())
  }
  fn serialize_bytes(self, _: &[u8]) -> Result<(), JsonErr> {
    Err(JsonErr("bytes unsupported".into()))
  }
  fn serialize_none(self) -> Result<(), JsonErr> {
    self.serialize_unit()
  }
  fn serialize_some<T: ?Sized + serde::Serialize>(self, value: &T) -> Result<(), JsonErr> {
    value.serialize(self)
  }
  fn serialize_unit(self) -> Result<(), JsonErr> {
    self.0.push_str("null");
    Ok(())
  }
  fn serialize_unit_struct(self, _: &'static str) -> Result<(), JsonErr> {
    self.serialize_unit()
  }
  fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), JsonErr> {
    Err(JsonErr("tagged variant".into()))
  }
  fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(self, _: &'static str, value: &T) -> Result<(), JsonErr> {
    value.serialize(self)
  }
  fn serialize_newtype_variant<T: ?Sized + serde::Serialize>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<(), JsonErr> {
    Err(JsonErr("tagged variant".into()))
  }
  fn serialize_seq(self, _: Option<usize>) -> Result<JsonSeq<'a>, JsonErr> {
    self.0.push('[');
    Ok(JsonSeq(self.0, false))
  }
  fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, JsonErr> {
    Err(JsonErr("tuple unsupported".into()))
  }
  fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, JsonErr> {
    Err(JsonErr("tuple struct unsupported".into()))
  }
  fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, JsonErr> {
    Err(JsonErr("tagged variant".into()))
  }
  fn serialize_map(self, _: Option<usize>) -> Result<JsonMap<'a>, JsonErr> {
    self.0.push('{');
    Ok(JsonMap(self.0, false))
  }
  fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, JsonErr> {
    Err(JsonErr("struct unsupported".into()))
  }
  fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, JsonErr> {
    Err(JsonErr("tagged variant".into()))
  }
}
fn to_json<T: serde::Serialize>(v: &T) -> String {
  let mut out = JsonOut(String::new());
  v.serialize(JsonSer(&mut out.0)).expect("serialize untagged JSON");
  out.0
}

#[test]
fn emits_min_items_and_unique_items_in_json_schema() {
  let arr = SchemaType::array(s_str()).min_items(1).max_items(8).unique_items(true).build();
  let doc = arr.to_json_schema(Some("Tags"), Some("Unique tag list"));
  assert_eq!(doc.get("type"), Some(&ConfigValue::String("array".into())));
  assert_eq!(doc.get("minItems"), Some(&ConfigValue::Int(1)));
  assert_eq!(doc.get("maxItems"), Some(&ConfigValue::Int(8)));
  assert_eq!(doc.get("uniqueItems"), Some(&ConfigValue::Bool(true)));
  assert_eq!(doc.get("items"), Some(&ConfigValue::object(vec![("type".into(), ConfigValue::String("string".into()))])));

  // When unique_items is false and max_items is omitted, only minItems is emitted.
  let min_only = SchemaType::array(SchemaType::Boolean).min_items(2).build().to_json_schema(None, None);
  assert_eq!(min_only.get("minItems"), Some(&ConfigValue::Int(2)));
  assert_eq!(min_only.get("maxItems"), None);
  assert_eq!(min_only.get("uniqueItems"), None);

  // When min_items is omitted and unique_items is true, only uniqueItems is emitted.
  let unique_only = SchemaType::array(s_u16()).unique_items(true).build().to_json_schema(None, None);
  assert_eq!(unique_only.get("minItems"), None);
  assert_eq!(unique_only.get("maxItems"), None);
  assert_eq!(unique_only.get("uniqueItems"), Some(&ConfigValue::Bool(true)));
}

#[test]
fn serializes_untagged_config_values_and_json_schema_documents_directly() {
  use cordis_spec::value::UntaggedConfigValue;

  // Primitives, non-finite floats, arrays, and nested objects.
  assert_eq!(to_json(&ConfigValue::Null.as_untagged()), "null");
  assert_eq!(to_json(&ConfigValue::Bool(true).as_untagged()), "true");
  assert_eq!(to_json(&ConfigValue::Int(-42).as_untagged()), "-42");
  assert_eq!(to_json(&ConfigValue::Float(1.5).as_untagged()), "1.5");
  assert_eq!(to_json(&ConfigValue::Float(f64::NAN).as_untagged()), "null");
  assert_eq!(to_json(&ConfigValue::Float(f64::INFINITY).as_untagged()), "null");
  assert_eq!(to_json(&ConfigValue::String("hi".into()).as_untagged()), "\"hi\"");

  let nested = ConfigValue::object(vec![
    ("arr".into(), ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Bool(false), ConfigValue::Null])),
    ("obj".into(), ConfigValue::object(vec![("k".into(), ConfigValue::String("v".into()))])),
  ]);
  let expected_nested = "{\"arr\":[1,false,null],\"obj\":{\"k\":\"v\"}}";
  assert_eq!(to_json(&nested.as_untagged()), expected_nested);
  assert_eq!(to_json(&UntaggedConfigValue::<false>::from(nested.clone())), expected_nested);
  assert_eq!(to_json(&UntaggedConfigValue::<true>(nested)), expected_nested);

  // Exported JSON Schema document (object + bounded array + primitives).
  let schema = SchemaType::object()
    .field("host", s_str(), true)
    .field_with_default("port", s_u16(), ConfigValue::Int(8080))
    .field("tags", SchemaType::array(s_str()).min_items(1).max_items(5).unique_items(true).build(), false)
    .build();

  let doc_via_helper = to_json(&schema.to_json_schema_document(Some("App"), None));
  let doc_via_ref = to_json(&schema.to_json_schema(Some("App"), None).as_untagged());
  assert_eq!(doc_via_helper, doc_via_ref);
  assert_eq!(
    doc_via_helper,
    format!(
      "{{\"$schema\":\"{DRAFT_2020_12}\",\"title\":\"App\",\"type\":\"object\",\"properties\":{{\"host\":{{\"type\":\"string\"}},\"port\":{{\"type\":\"integer\",\"minimum\":0,\"maximum\":65535,\"default\":8080}},\"tags\":{{\"type\":\"array\",\"items\":{{\"type\":\"string\"}},\"minItems\":1,\"maxItems\":5,\"uniqueItems\":true}}}},\"required\":[\"host\"],\"additionalProperties\":false}}"
    )
  );
}
