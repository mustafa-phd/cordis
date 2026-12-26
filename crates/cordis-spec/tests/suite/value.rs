use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use cordis_spec::cmp_i64_f64;
use cordis_spec::schema::{Field, ObjectAdditional, SchemaType};
use cordis_spec::value::{ConfigObject, ConfigValue, PathSegment, deep_equal};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

fn assert_object_matches(obj: &ConfigObject, expected: &[(String, ConfigValue)]) {
  assert_eq!(obj.len(), expected.len());
  assert_eq!(obj.is_empty(), expected.is_empty());
  assert_eq!(obj.as_slice(), expected);
  assert_eq!(obj.into_iter().cloned().collect::<Vec<_>>(), expected);
  for (k, v) in expected {
    assert!(obj.contains_key(k), "missing {k}");
    assert_eq!(obj.get(k), Some(v), "mismatch {k}");
  }
  assert!(!obj.contains_key("__missing__"));
  assert_eq!(obj.get("__missing__"), None);
}

#[test]
fn config_object_below_at_and_above_index_threshold() {
  let mut obj = ConfigObject::new();
  let mut expected = Vec::new();
  assert_object_matches(&obj, &expected);
  assert_eq!(obj.get_mut("missing"), None);
  assert_eq!(obj.remove("missing"), None);

  // Grow past threshold (12) to 20, checking every step.
  for i in 0..20_i64 {
    let k = format!("k{i}");
    let v = cfg_val!(i);
    obj.insert(k.clone(), v.clone());
    expected.push((k, v));
    assert_object_matches(&obj, &expected);
  }

  // Overwrite existing keys & mutate via get_mut.
  obj.insert("k0", cfg_val!(100));
  expected[0].1 = cfg_val!(100);
  *obj.get_mut("k15").unwrap() = cfg_val!("fifteen");
  expected[15].1 = cfg_val!("fifteen");
  assert_object_matches(&obj, &expected);

  // Clone preserves indexed lookups and independence.
  let mut cloned = obj.clone();
  cloned.insert("k1", cfg_val!(true));
  assert_eq!(obj.get("k1"), Some(&cfg_val!(1)));
  assert_eq!(cloned.get("k1"), Some(&cfg_val!(true)));

  // Remove across threshold boundary down to empty, then regrow.
  for key in ["k0", "k10", "k19", "k5", "k12", "k7", "k3", "k15", "k1"] {
    let idx = expected.iter().position(|(k, _)| k == key).unwrap();
    let removed = expected.swap_remove(idx).1;
    assert_eq!(obj.remove(key), Some(removed));
    assert_eq!(obj.remove(key), None);
    assert_object_matches(&obj, &expected);
  }
  while let Some((k, v)) = expected.pop() {
    assert_eq!(obj.remove(&k), Some(v));
  }
  assert!(obj.is_empty());

  // Regrow above threshold after draining.
  for i in 0..16_i64 {
    obj.insert(format!("r{i}"), cfg_val!(i * 2));
  }
  assert_eq!(obj.len(), 16);
  assert_eq!(obj.get("r15"), Some(&cfg_val!(30)));
}

#[test]
fn config_object_from_entries_deduplicates_last_wins() {
  let mut entries: Vec<(String, ConfigValue)> = (0..18_i64).map(|i| (format!("k{i}"), cfg_val!(i))).collect();
  entries.push(("k2".into(), cfg_val!(200)));
  entries.push(("k15".into(), cfg_val!(1500)));
  let obj = ConfigObject::from_entries(entries);
  assert_eq!(obj.len(), 18);
  assert_eq!(obj.get("k2"), Some(&cfg_val!(200)));
  assert_eq!(obj.get("k15"), Some(&cfg_val!(1500)));

  // Small path dedup too.
  let small = ConfigObject::from_entries(vec![("a".into(), cfg_val!(1)), ("b".into(), cfg_val!(2)), ("a".into(), cfg_val!(3))]);
  assert_eq!(small.as_slice(), &[("a".into(), cfg_val!(3)), ("b".into(), cfg_val!(2))]);
}

#[test]
fn config_object_handles_large_tables() {
  let mut obj = ConfigObject::with_capacity(256);
  for i in 0..256_i64 {
    obj.insert(format!("field_{i:04}"), cfg_val!(i));
  }
  for i in 0..256_i64 {
    assert_eq!(obj.get(&format!("field_{i:04}")), Some(&cfg_val!(i)));
  }
}

#[test]
fn config_value_accessors_paths_and_spec_metadata() {
  assert_eq!(cfg_val!(null).kind(), "null");
  assert!(cfg_val!(null).is_null());
  assert_eq!(cfg_val!(true).as_bool(), Some(true));
  assert_eq!(cfg_val!(42_i64).as_i64(), Some(42));
  assert_eq!(cfg_val!(42_i64).as_f64(), Some(42.0));
  assert_eq!(cfg_val!(1.5_f64).as_f64(), Some(1.5));
  assert_eq!(cfg_val!("hi").as_str(), Some("hi"));

  let mut root = cfg_val!({ "id" => "svc-1", "name" => "demo", "items" => [{ "port" => 8080 }] });
  assert_eq!(root.spec_id(), Some("svc-1"));
  assert_eq!(root.spec_name(), Some("demo"));

  let path = [PathSegment::Key("items".into()), PathSegment::Index(0), PathSegment::Key("port".into())];
  assert_eq!(root.get_path(&path), Some(&cfg_val!(8080)));
  assert_eq!(root.get_path(&[PathSegment::Key("items".into()), PathSegment::Index(99)]), None);

  root.set_field("extra", cfg_val!(true));
  assert_eq!(root.get("extra"), Some(&cfg_val!(true)));
}

#[test]
fn cmp_i64_f64_and_deep_equal_exact_boundaries() {
  for (i, f, expected) in [
    (0, 0.0, Some(Ordering::Equal)),
    (0, -0.0, Some(Ordering::Equal)),
    (0, f64::NAN, None),
    (i64::MAX, f64::INFINITY, Some(Ordering::Less)),
    (i64::MIN, f64::NEG_INFINITY, Some(Ordering::Greater)),
    (i64::MAX, 9_223_372_036_854_775_808.0, Some(Ordering::Less)),      // 2^63 > i64::MAX
    (i64::MIN, -9_223_372_036_854_775_808.0, Some(Ordering::Equal)),    // -2^63 == i64::MIN
    ((1_i64 << 53) + 1, (1_i64 << 53) as f64, Some(Ordering::Greater)), // beyond 2^53 precision
  ] {
    assert_eq!(cmp_i64_f64(i, f), expected);
  }

  for (a, b, eq) in [
    (cfg_val!(42), cfg_val!(42.0), true),
    (cfg_val!(0), cfg_val!(-0.0), true),
    (cfg_val!((1_i64 << 53) + 1), cfg_val!((1_i64 << 53) as f64), false),
    (cfg_val!(f64::NAN), cfg_val!(f64::NAN), true),
    (cfg_val!({ "a" => 1, "b" => 2.0 }), cfg_val!({ "b" => 2, "a" => 1.0 }), true), // key-order independent
  ] {
    assert_eq!(deep_equal(&a, &b), eq);
  }

  // Deep nesting (2,000 levels) must not stack overflow in iterative deep_equal.
  let (mut deep_a, mut deep_b) = (cfg_val!(7), cfg_val!(7.0));
  for _ in 0..2_000 {
    deep_a = cfg_val!([deep_a]);
    deep_b = cfg_val!([deep_b]);
  }
  assert!(deep_equal(&deep_a, &deep_b));
}

#[derive(Debug)]
struct TestDeErr(String);
impl fmt::Display for TestDeErr {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}
impl std::error::Error for TestDeErr {}

fn nested_array(depth: usize) -> ConfigValue {
  (0..depth).fold(ConfigValue::Null, |acc, _| ConfigValue::Array(vec![acc]))
}

fn decode_strict<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
  let (val, trailing) = postcard::take_from_bytes(bytes)?;
  if !trailing.is_empty() {
    return Err(postcard::Error::DeserializeBadEncoding);
  }
  Ok(val)
}

#[test]
fn postcard_roundtrip_strict_decode_and_corruption_guards() {
  let val = cfg_val!({
    "null" => null,
    "bool" => true,
    "int" => -9_007_199_254_740_991_i64,
    "float" => std::f64::consts::PI,
    "str" => "héllo 🚀",
    "arr" => [1, null],
  });
  let bytes = postcard::to_allocvec(&val).unwrap();
  assert_eq!(decode_strict::<ConfigValue>(&bytes).unwrap(), val);

  // Trailing bytes, empty input, and every truncated prefix must fail.
  let mut trailing = bytes.clone();
  trailing.push(0);
  assert_eq!(decode_strict::<ConfigValue>(&trailing), Err(postcard::Error::DeserializeBadEncoding));
  assert_eq!(decode_strict::<ConfigValue>(&[]), Err(postcard::Error::DeserializeUnexpectedEnd));
  for len in 0..bytes.len() {
    let err = decode_strict::<ConfigValue>(&bytes[..len]).expect_err(&format!("truncated prefix len={len} must fail"));
    assert!(
      matches!(err, postcard::Error::DeserializeUnexpectedEnd | postcard::Error::DeserializeBadEncoding | postcard::Error::DeserializeBadUtf8),
      "unexpected postcard error for len={len}: {err:?}"
    );
  }

  // Invalid discriminant fails cleanly.
  assert_eq!(decode_strict::<ConfigValue>(&[99]), Err(postcard::Error::SerdeDeCustom));

  // PathSegment & SchemaType roundtrip.
  let path = vec![PathSegment::Key("a".into()), PathSegment::Index(3)];
  assert_eq!(decode_strict::<Vec<PathSegment>>(&postcard::to_allocvec(&path).unwrap()).unwrap(), path);

  let schema = SchemaType::object()
    .field("host", SchemaType::String { min_len: Some(1), max_len: Some(64), one_of: None, format: None }, true)
    .field_with_default("port", SchemaType::integer_range(Some(1), Some(65535)), cfg_val!(8080))
    .with_description("HTTP port")
    .build();
  let schema_bytes = postcard::to_allocvec(&schema).unwrap();
  assert_eq!(decode_strict::<SchemaType>(&schema_bytes).unwrap(), schema);

  // Postcard Field roundtrip with default & description.
  let fields = BTreeMap::from([("f".to_owned(), Field::new(SchemaType::Boolean, false).with_default(cfg_val!(false)))]);
  let obj_schema = SchemaType::Object { fields, additional: ObjectAdditional::Closed, min_properties: None, max_properties: None };
  assert_eq!(decode_strict::<SchemaType>(&postcard::to_allocvec(&obj_schema).unwrap()).unwrap(), obj_schema);
}

#[test]
fn postcard_depth_limit_enforced_for_config_value_and_schema() {
  // ConfigValue at depth 128 roundtrips; depth 129 fails serialize and forged deep wire bytes fail deserialize.
  let v_ok = nested_array(128);
  let ok_bytes = postcard::to_allocvec(&v_ok).unwrap();
  assert!(decode_strict::<ConfigValue>(&ok_bytes).is_ok());

  let v_deep = ConfigValue::Array(vec![v_ok]);
  assert_eq!(postcard::to_allocvec(&v_deep), Err(postcard::Error::SerdeSerCustom));
  // Manually prepend one more Array(len=1) frame (discriminant 5, len 1) to test deserialize guard.
  let mut forged_v_deep = vec![5, 1];
  forged_v_deep.extend_from_slice(&ok_bytes);
  assert_eq!(decode_strict::<ConfigValue>(&forged_v_deep), Err(postcard::Error::SerdeDeCustom));

  // SchemaType at depth 128 roundtrips; depth 129 fails serialize and forged deep wire bytes fail deserialize.
  let mut s_ok = SchemaType::Boolean;
  for _ in 0..128 {
    s_ok = SchemaType::Optional { inner: Box::new(s_ok) };
  }
  let s_ok_bytes = postcard::to_allocvec(&s_ok).unwrap();
  assert!(decode_strict::<SchemaType>(&s_ok_bytes).is_ok());

  let s_deep = SchemaType::Optional { inner: Box::new(s_ok) };
  assert_eq!(postcard::to_allocvec(&s_deep), Err(postcard::Error::SerdeSerCustom));
  // Manually prepend one more Optional frame (discriminant 6) to test deserialize guard.
  let mut forged_s_deep = vec![6];
  forged_s_deep.extend_from_slice(&s_ok_bytes);
  assert_eq!(decode_strict::<SchemaType>(&forged_s_deep), Err(postcard::Error::SerdeDeCustom));
}

#[derive(Debug, PartialEq)]
enum SerNode {
  Null,
  Bool(bool),
  I64(i64),
  F64(f64),
  Str(String),
  Seq(Vec<SerNode>),
  Map(Vec<(String, SerNode)>),
  Struct(&'static str, Vec<(&'static str, SerNode)>),
  Variant(&'static str, Box<SerNode>),
}

impl serde::ser::Error for TestDeErr {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self(msg.to_string())
  }
}

struct HumanSer;
struct HumanSeq(Vec<SerNode>);
struct HumanMap(Vec<(String, SerNode)>, Option<String>);
struct HumanFields(Option<&'static str>, &'static str, Vec<(&'static str, SerNode)>);

impl serde::ser::SerializeSeq for HumanSeq {
  type Ok = SerNode;
  type Error = TestDeErr;
  fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), TestDeErr> {
    self.0.push(value.serialize(HumanSer)?);
    Ok(())
  }
  fn end(self) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Seq(self.0))
  }
}

impl serde::ser::SerializeMap for HumanMap {
  type Ok = SerNode;
  type Error = TestDeErr;
  fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), TestDeErr> {
    match key.serialize(HumanSer)? {
      SerNode::Str(s) => {
        self.1 = Some(s);
        Ok(())
      }
      other => Err(TestDeErr(format!("expected string map key, got {other:?}"))),
    }
  }
  fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), TestDeErr> {
    let k = self.1.take().unwrap();
    self.0.push((k, value.serialize(HumanSer)?));
    Ok(())
  }
  fn end(self) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Map(self.0))
  }
}

impl serde::ser::SerializeStruct for HumanFields {
  type Ok = SerNode;
  type Error = TestDeErr;
  fn serialize_field<T: ?Sized + Serialize>(&mut self, key: &'static str, value: &T) -> Result<(), TestDeErr> {
    self.2.push((key, value.serialize(HumanSer)?));
    Ok(())
  }
  fn end(self) -> Result<SerNode, TestDeErr> {
    let node = SerNode::Struct(self.1, self.2);
    Ok(match self.0 {
      Some(v) => SerNode::Variant(v, Box::new(node)),
      None => node,
    })
  }
}

impl serde::ser::SerializeStructVariant for HumanFields {
  type Ok = SerNode;
  type Error = TestDeErr;
  fn serialize_field<T: ?Sized + Serialize>(&mut self, key: &'static str, value: &T) -> Result<(), TestDeErr> {
    serde::ser::SerializeStruct::serialize_field(self, key, value)
  }
  fn end(self) -> Result<SerNode, TestDeErr> {
    serde::ser::SerializeStruct::end(self)
  }
}

macro_rules! ser_prim {
  ($($m:ident($($v:ident: $t:ty)?) => $e:expr;)+) => {
    $(fn $m(self $(, $v: $t)?) -> Result<SerNode, TestDeErr> { Ok($e) })+
  };
}
macro_rules! ser_err {
  ($($m:ident($($p:tt)*) -> $r:ty => $k:literal;)+) => {
    $(fn $m(self, $($p)*) -> Result<$r, TestDeErr> { Err(TestDeErr(concat!($k, " unsupported").into())) })+
  };
}

impl serde::Serializer for HumanSer {
  type Ok = SerNode;
  type Error = TestDeErr;
  type SerializeSeq = HumanSeq;
  type SerializeTuple = serde::ser::Impossible<SerNode, TestDeErr>;
  type SerializeTupleStruct = serde::ser::Impossible<SerNode, TestDeErr>;
  type SerializeTupleVariant = serde::ser::Impossible<SerNode, TestDeErr>;
  type SerializeMap = HumanMap;
  type SerializeStruct = HumanFields;
  type SerializeStructVariant = HumanFields;

  fn is_human_readable(&self) -> bool {
    true
  }
  ser_prim! {
    serialize_bool(v: bool) => SerNode::Bool(v);
    serialize_i8(v: i8) => SerNode::I64(i64::from(v));
    serialize_i16(v: i16) => SerNode::I64(i64::from(v));
    serialize_i32(v: i32) => SerNode::I64(i64::from(v));
    serialize_i64(v: i64) => SerNode::I64(v);
    serialize_u8(v: u8) => SerNode::I64(i64::from(v));
    serialize_u16(v: u16) => SerNode::I64(i64::from(v));
    serialize_u32(v: u32) => SerNode::I64(i64::from(v));
    serialize_f32(v: f32) => SerNode::F64(f64::from(v));
    serialize_f64(v: f64) => SerNode::F64(v);
    serialize_char(v: char) => SerNode::Str(v.to_string());
    serialize_str(v: &str) => SerNode::Str(v.to_owned());
    serialize_none() => SerNode::Null;
    serialize_unit() => SerNode::Null;
    serialize_unit_struct(_n: &'static str) => SerNode::Null;
  }
  fn serialize_u64(self, v: u64) -> Result<SerNode, TestDeErr> {
    i64::try_from(v).map(SerNode::I64).map_err(|_| TestDeErr("u64 overflow".into()))
  }
  fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<SerNode, TestDeErr> {
    value.serialize(self)
  }
  fn serialize_newtype_struct<T: ?Sized + Serialize>(self, _: &'static str, value: &T) -> Result<SerNode, TestDeErr> {
    value.serialize(self)
  }
  fn serialize_unit_variant(self, _: &'static str, _: u32, variant: &'static str) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Variant(variant, Box::new(SerNode::Null)))
  }
  fn serialize_newtype_variant<T: ?Sized + Serialize>(self, _: &'static str, _: u32, variant: &'static str, value: &T) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Variant(variant, Box::new(value.serialize(self)?)))
  }
  fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, TestDeErr> {
    Ok(HumanSeq(Vec::new()))
  }
  fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, TestDeErr> {
    Ok(HumanMap(Vec::new(), None))
  }
  fn serialize_struct(self, name: &'static str, _: usize) -> Result<Self::SerializeStruct, TestDeErr> {
    Ok(HumanFields(None, name, Vec::new()))
  }
  fn serialize_struct_variant(self, _: &'static str, _: u32, variant: &'static str, _: usize) -> Result<Self::SerializeStructVariant, TestDeErr> {
    Ok(HumanFields(Some(variant), variant, Vec::new()))
  }
  ser_err! {
    serialize_bytes(_: &[u8]) -> SerNode => "bytes";
    serialize_tuple(_: usize) -> Self::SerializeTuple => "tuple";
    serialize_tuple_struct(_: &'static str, _: usize) -> Self::SerializeTupleStruct => "tuple_struct";
    serialize_tuple_variant(_: &'static str, _: u32, _: &'static str, _: usize) -> Self::SerializeTupleVariant => "tuple_variant";
  }
}

#[test]
fn human_readable_serializer_omits_none_field_metadata() {
  // Human-readable Field serialization omits None `default`/`description` and includes Some fields.
  let bare = Field::new(SchemaType::Boolean, true);
  let bare_node = bare.serialize(HumanSer).unwrap();
  assert_eq!(bare_node, SerNode::Struct("Field", vec![("schema", SerNode::Variant("Boolean", Box::new(SerNode::Null))), ("required", SerNode::Bool(true))]));

  let rich = Field::new(SchemaType::integer_range(Some(0), None), true).with_default(ConfigValue::Int(5)).with_description("count");
  let rich_node = rich.serialize(HumanSer).unwrap();
  assert_eq!(
    rich_node,
    SerNode::Struct(
      "Field",
      vec![
        (
          "schema",
          SerNode::Variant(
            "Integer",
            Box::new(SerNode::Struct(
              "Integer",
              vec![("min", SerNode::I64(0)), ("max", SerNode::Null), ("exclusive_min", SerNode::Null), ("exclusive_max", SerNode::Null), ("multiple_of", SerNode::Null)]
            )),
          ),
        ),
        ("required", SerNode::Bool(true)),
        ("default", SerNode::Variant("Int", Box::new(SerNode::I64(5)))),
        ("description", SerNode::Str("count".into())),
      ]
    )
  );

  // Non-human-readable (postcard) still emits all positional fields for both None and Some.
  #[derive(Serialize, Deserialize, PartialEq, Debug)]
  struct Wrap(Field);
  for f in [bare, rich] {
    let w = Wrap(f);
    let wb = postcard::to_allocvec(&w).unwrap();
    assert_eq!(decode_strict::<Wrap>(&wb).unwrap(), w);
  }
}

#[test]
fn concurrent_and_panic_safe_serde_depth_enforcement() {
  // Concurrent threads serializing/deserializing at depth 128 (ok) and 129 (err) must never race or leak depth.
  let handles: Vec<_> = (0..8)
    .map(|_| {
      std::thread::spawn(|| {
        let v_ok = nested_array(128);
        let ok_bytes = postcard::to_allocvec(&v_ok).unwrap();
        assert!(decode_strict::<ConfigValue>(&ok_bytes).is_ok());
        let v_deep = ConfigValue::Array(vec![v_ok]);
        assert_eq!(postcard::to_allocvec(&v_deep), Err(postcard::Error::SerdeSerCustom));
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }

  // Panicking mid-serialization must unwind DepthGuard cleanly so subsequent depth-128 serialization succeeds.
  struct PanicSer;
  impl serde::Serializer for PanicSer {
    type Ok = SerNode;
    type Error = TestDeErr;
    type SerializeSeq = serde::ser::Impossible<SerNode, TestDeErr>;
    type SerializeTuple = serde::ser::Impossible<SerNode, TestDeErr>;
    type SerializeTupleStruct = serde::ser::Impossible<SerNode, TestDeErr>;
    type SerializeTupleVariant = serde::ser::Impossible<SerNode, TestDeErr>;
    type SerializeMap = serde::ser::Impossible<SerNode, TestDeErr>;
    type SerializeStruct = serde::ser::Impossible<SerNode, TestDeErr>;
    type SerializeStructVariant = serde::ser::Impossible<SerNode, TestDeErr>;
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, TestDeErr> {
      panic!("intentional panic inside guarded serialize");
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(self, _: &'static str, _: u32, _: &'static str, value: &T) -> Result<SerNode, TestDeErr> {
      value.serialize(self)
    }
    ser_prim! {
      serialize_bool(_v: bool) => SerNode::Null; serialize_i8(_v: i8) => SerNode::Null; serialize_i16(_v: i16) => SerNode::Null; serialize_i32(_v: i32) => SerNode::Null; serialize_i64(_v: i64) => SerNode::Null;
      serialize_u8(_v: u8) => SerNode::Null; serialize_u16(_v: u16) => SerNode::Null; serialize_u32(_v: u32) => SerNode::Null; serialize_u64(_v: u64) => SerNode::Null;
      serialize_f32(_v: f32) => SerNode::Null; serialize_f64(_v: f64) => SerNode::Null; serialize_char(_v: char) => SerNode::Null; serialize_str(_v: &str) => SerNode::Null;
      serialize_none() => SerNode::Null; serialize_unit() => SerNode::Null; serialize_unit_struct(_n: &'static str) => SerNode::Null;
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<SerNode, TestDeErr> {
      value.serialize(self)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(self, _: &'static str, value: &T) -> Result<SerNode, TestDeErr> {
      value.serialize(self)
    }
    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<SerNode, TestDeErr> {
      Ok(SerNode::Null)
    }
    ser_err! {
      serialize_bytes(_: &[u8]) -> SerNode => "bytes";
      serialize_tuple(_: usize) -> Self::SerializeTuple => "tuple";
      serialize_tuple_struct(_: &'static str, _: usize) -> Self::SerializeTupleStruct => "tuple_struct";
      serialize_tuple_variant(_: &'static str, _: u32, _: &'static str, _: usize) -> Self::SerializeTupleVariant => "tuple_variant";
      serialize_map(_: Option<usize>) -> Self::SerializeMap => "map";
      serialize_struct(_: &'static str, _: usize) -> Self::SerializeStruct => "struct";
      serialize_struct_variant(_: &'static str, _: u32, _: &'static str, _: usize) -> Self::SerializeStructVariant => "struct_variant";
    }
  }

  let nested = ConfigValue::Array(vec![ConfigValue::Array(vec![ConfigValue::Null])]);
  assert!(std::panic::catch_unwind(|| nested.serialize(PanicSer)).is_err());

  let v_ok = nested_array(128);
  assert!(postcard::to_allocvec(&v_ok).is_ok());
}

#[test]
fn serde_depth_guard_survives_tls_teardown() {
  use std::cell::RefCell;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

  struct SerdeOnTlsDrop(Option<(ConfigValue, SchemaType, Arc<AtomicUsize>)>);
  impl Drop for SerdeOnTlsDrop {
    fn drop(&mut self) {
      if let Some((val, schema, hits)) = self.0.take() {
        let val_bytes = postcard::to_allocvec(&val).unwrap();
        assert_eq!(decode_strict::<ConfigValue>(&val_bytes).unwrap(), val);
        let schema_bytes = postcard::to_allocvec(&schema).unwrap();
        assert_eq!(decode_strict::<SchemaType>(&schema_bytes).unwrap(), schema);
        hits.fetch_add(1, AtomicOrdering::SeqCst);
      }
    }
  }

  thread_local! {
    static TEARDOWN_SERDE: RefCell<SerdeOnTlsDrop> = const { RefCell::new(SerdeOnTlsDrop(None)) };
  }

  let sample_val = cfg_val!({ "nested" => [{ "k" => [1, 2, 3] }, null] });
  let sample_schema = SchemaType::Optional { inner: Box::new(SchemaType::array(SchemaType::Boolean).build()) };
  let hits = Arc::new(AtomicUsize::new(0));

  // Order 1: touch SERDE_DEPTH before initializing TEARDOWN_SERDE.
  {
    let val = sample_val.clone();
    let schema = sample_schema.clone();
    let hits = Arc::clone(&hits);
    std::thread::spawn(move || {
      let warmed = postcard::to_allocvec(&val).unwrap();
      assert_eq!(decode_strict::<ConfigValue>(&warmed).unwrap(), val);
      TEARDOWN_SERDE.with(|cell| {
        cell.borrow_mut().0 = Some((val, schema, hits));
      });
    })
    .join()
    .unwrap();
  }

  // Order 2: initialize TEARDOWN_SERDE before touching SERDE_DEPTH on the thread.
  {
    let val = sample_val;
    let schema = sample_schema;
    let hits = Arc::clone(&hits);
    std::thread::spawn(move || {
      TEARDOWN_SERDE.with(|cell| {
        cell.borrow_mut().0 = Some((val, schema, hits));
      });
    })
    .join()
    .unwrap();
  }

  assert_eq!(hits.load(AtomicOrdering::SeqCst), 2);
}

#[test]
fn config_object_key_index_large_churn_and_backward_shift() {
  let mut obj = ConfigObject::new();
  let mut expected = Vec::new();
  for i in 0..128_i64 {
    let k = format!("key_{i:03}");
    obj.insert(k.clone(), ConfigValue::Int(i));
    expected.push((k, ConfigValue::Int(i)));
  }
  // Remove every third key while staying above index threshold, exercising backward-shift deletion and swap_remove.
  for i in (0..128).step_by(3) {
    let k = format!("key_{i:03}");
    let idx = expected.iter().position(|(ek, _)| ek == &k).unwrap();
    let exp = expected.swap_remove(idx).1;
    assert_eq!(obj.remove(&k), Some(exp));
    assert_eq!(obj.get(&k), None);
  }
  assert_object_matches(&obj, &expected);
  // Re-insert removed keys and overwrite remaining keys.
  for i in (0..128_i64).step_by(3) {
    let k = format!("key_{i:03}");
    obj.insert(k.clone(), ConfigValue::Int(i + 1000));
    expected.push((k, ConfigValue::Int(i + 1000)));
  }
  assert_object_matches(&obj, &expected);
}

#[test]
fn config_object_adversarial_hash_patterns_and_postcard_roundtrip() {
  // Known FNV-1a 64-bit collision pairs plus 8-byte suffix patterns that previously collided on low bits.
  let mut entries: Vec<(String, ConfigValue)> = ["costarring", "liquid", "declinate", "macallums", "altarage", "zinke", "altarages", "zinkes", "liquid\x00a", "costarring\x00a"]
    .into_iter()
    .enumerate()
    .map(|(i, k)| (k.to_owned(), ConfigValue::Int(i as i64)))
    .collect();
  for i in 0..2_048_i64 {
    entries.push((format!("field_{i:02}"), ConfigValue::Int(i + 100)));
  }

  let mut obj = ConfigObject::from_entries(entries.clone());
  assert_eq!(obj.len(), entries.len());
  for (k, v) in &entries {
    assert_eq!(obj.get(k), Some(v), "lookup mismatch for {k}");
  }

  // Overwrite, swap_remove backward-shift deletion, and equality checks across adversarial keys.
  obj.insert("costarring", ConfigValue::Int(9999));
  assert_eq!(obj.get("costarring"), Some(&ConfigValue::Int(9999)));
  assert_eq!(obj.get("liquid"), Some(&ConfigValue::Int(1)));

  let mut expected = entries.clone();
  expected[0].1 = ConfigValue::Int(9999);
  for k in ["liquid", "declinate", "field_00", "field_31", "field_512", "field_2047"] {
    let idx = expected.iter().position(|(ek, _)| ek == k).unwrap();
    let exp_v = expected.swap_remove(idx).1;
    assert_eq!(obj.remove(k), Some(exp_v));
    assert_eq!(obj.get(k), None);
  }
  assert_eq!(obj.as_slice(), expected.as_slice());

  // Reversed insertion order still compares equal via PartialEq and round-trips through postcard.
  let mut rev_entries = expected.clone();
  rev_entries.reverse();
  let rev_obj = ConfigObject::from_entries(rev_entries);
  assert_eq!(obj, rev_obj);

  let encoded = postcard::to_allocvec(&obj).unwrap();
  let decoded: ConfigObject = decode_strict(&encoded).unwrap();
  assert_eq!(decoded.as_slice(), obj.as_slice());
  assert_eq!(decoded, obj);
}

#[test]
fn config_object_small_cow_sharing_and_mutation() {
  // Base small object (4 entries, well within ObjectRepr::Small <= 8).
  let base_expected = vec![("a".into(), cfg_val!(1)), ("b".into(), cfg_val!("two")), ("c".into(), cfg_val!(true)), ("d".into(), cfg_val!([10, 20]))];
  let base = ConfigObject::from_entries(base_expected.clone());

  // 1. Mutating an existing entry via get_mut on a shared clone leaves the original untouched.
  let mut via_get_mut = base.clone();
  assert_eq!(via_get_mut.get_mut("missing"), None);
  *via_get_mut.get_mut("b").unwrap() = cfg_val!("updated");
  assert_object_matches(&base, &base_expected);
  assert_object_matches(&via_get_mut, &[("a".into(), cfg_val!(1)), ("b".into(), cfg_val!("updated")), ("c".into(), cfg_val!(true)), ("d".into(), cfg_val!([10, 20]))]);

  // 2. Updating an existing entry via insert on a shared clone preserves both copies independently.
  let mut via_overwrite = base.clone();
  via_overwrite.insert("c", cfg_val!(false));
  assert_object_matches(&base, &base_expected);
  assert_object_matches(&via_overwrite, &[("a".into(), cfg_val!(1)), ("b".into(), cfg_val!("two")), ("c".into(), cfg_val!(false)), ("d".into(), cfg_val!([10, 20]))]);

  // 3. Inserting new entries while remaining in Small (4 -> 8 entries) leaves original untouched.
  let mut grown_small = base.clone();
  let mut grown_expected = base_expected.clone();
  for (k, v) in [("e", cfg_val!(5)), ("f", cfg_val!(6)), ("g", cfg_val!(7)), ("h", cfg_val!(8))] {
    grown_small.insert(k, v.clone());
    grown_expected.push((k.into(), v));
  }
  assert_eq!(grown_small.len(), 8);
  assert_object_matches(&base, &base_expected);
  assert_object_matches(&grown_small, &grown_expected);

  // 4. Promoting a shared 8-entry Small object to Indexed (9 entries) leaves the 8-entry clone intact.
  let mut promoted = grown_small.clone();
  promoted.insert("i", cfg_val!(9));
  let mut promoted_expected = grown_expected.clone();
  promoted_expected.push(("i".into(), cfg_val!(9)));
  assert_object_matches(&grown_small, &grown_expected);
  assert_object_matches(&promoted, &promoted_expected);

  // 5. Removing an entry from a shared multi-entry Small object leaves the original intact.
  let mut removed_one = base.clone();
  assert_eq!(removed_one.remove("missing"), None);
  assert_eq!(removed_one.remove("b"), Some(cfg_val!("two")));
  assert_object_matches(&base, &base_expected);
  assert_object_matches(&removed_one, &[("a".into(), cfg_val!(1)), ("c".into(), cfg_val!(true)), ("d".into(), cfg_val!([10, 20]))]);

  // 6. Removing the sole entry from a shared 1-entry Small object transitions the clone to Empty without affecting the original.
  let single = ConfigObject::from_entries(vec![("only".into(), cfg_val!(42))]);
  let mut drained = single.clone();
  assert_eq!(drained.remove("only"), Some(cfg_val!(42)));
  assert_object_matches(&drained, &[]);
  assert_object_matches(&single, &[("only".into(), cfg_val!(42))]);
}
