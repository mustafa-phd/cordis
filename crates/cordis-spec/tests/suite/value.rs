use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use cordis_spec::schema::{Field, SchemaType};
use cordis_spec::value::{ConfigObject, ConfigValue, PathSegment, UntaggedConfigValue, deep_equal};
use cordis_spec::{cmp_i64_f64, hash_key_once};
use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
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
    let v = ConfigValue::Int(i);
    obj.insert(k.clone(), v.clone());
    expected.push((k, v));
    assert_object_matches(&obj, &expected);
  }

  // Overwrite existing keys & mutate via get_mut.
  obj.insert("k0", ConfigValue::Int(100));
  expected[0].1 = ConfigValue::Int(100);
  *obj.get_mut("k15").unwrap() = ConfigValue::String("fifteen".into());
  expected[15].1 = ConfigValue::String("fifteen".into());
  assert_object_matches(&obj, &expected);

  // Clone preserves indexed lookups and independence.
  let mut cloned = obj.clone();
  cloned.insert("k1", ConfigValue::Bool(true));
  assert_eq!(obj.get("k1"), Some(&ConfigValue::Int(1)));
  assert_eq!(cloned.get("k1"), Some(&ConfigValue::Bool(true)));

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
    obj.insert(format!("r{i}"), ConfigValue::Int(i * 2));
  }
  assert_eq!(obj.len(), 16);
  assert_eq!(obj.get("r15"), Some(&ConfigValue::Int(30)));
}

#[test]
fn config_object_from_entries_deduplicates_last_wins() {
  let mut entries: Vec<(String, ConfigValue)> = (0..18_i64).map(|i| (format!("k{i}"), ConfigValue::Int(i))).collect();
  entries.push(("k2".into(), ConfigValue::Int(200)));
  entries.push(("k15".into(), ConfigValue::Int(1500)));
  let obj = ConfigObject::from_entries(entries);
  assert_eq!(obj.len(), 18);
  assert_eq!(obj.get("k2"), Some(&ConfigValue::Int(200)));
  assert_eq!(obj.get("k15"), Some(&ConfigValue::Int(1500)));

  // Small path dedup too.
  let small = ConfigObject::from_entries(vec![("a".into(), ConfigValue::Int(1)), ("b".into(), ConfigValue::Int(2)), ("a".into(), ConfigValue::Int(3))]);
  assert_eq!(small.as_slice(), &[("a".into(), ConfigValue::Int(3)), ("b".into(), ConfigValue::Int(2))]);
}

#[test]
fn config_object_keyed_hasher_handles_large_tables_and_randomizes_seeds() {
  // Each hash_key_once invocation uses a fresh keyed seed (collision-resistance).
  let hashes: std::collections::HashSet<u64> = (0..8).map(|_| hash_key_once("cordis.service.http")).collect();
  assert!(hashes.len() > 1, "expected randomized per-table hash seeds");

  let mut obj = ConfigObject::with_capacity(256);
  for i in 0..256_i64 {
    obj.insert(format!("field_{i:04}"), ConfigValue::Int(i));
  }
  for i in 0..256_i64 {
    assert_eq!(obj.get(&format!("field_{i:04}")), Some(&ConfigValue::Int(i)));
  }
}

#[test]
fn config_value_accessors_paths_and_spec_metadata() {
  assert_eq!(ConfigValue::Null.kind(), "null");
  assert!(ConfigValue::Null.is_null());
  assert_eq!(ConfigValue::from(true).as_bool(), Some(true));
  assert_eq!(ConfigValue::from(42_i64).as_i64(), Some(42));
  assert_eq!(ConfigValue::from(42_i64).as_f64(), Some(42.0));
  assert_eq!(ConfigValue::from(1.5_f64).as_f64(), Some(1.5));
  assert_eq!(ConfigValue::from("hi").as_str(), Some("hi"));

  let mut root = ConfigValue::object(vec![
    ("id".into(), ConfigValue::String("svc-1".into())),
    ("name".into(), ConfigValue::String("demo".into())),
    ("items".into(), ConfigValue::Array(vec![ConfigValue::object(vec![("port".into(), ConfigValue::Int(8080))])])),
  ]);
  assert_eq!(root.spec_id(), Some("svc-1"));
  assert_eq!(root.spec_name(), Some("demo"));

  let path = [PathSegment::Key("items".into()), PathSegment::Index(0), PathSegment::Key("port".into())];
  assert_eq!(root.get_path(&path), Some(&ConfigValue::Int(8080)));
  *root.get_path_mut(&path).unwrap() = ConfigValue::Int(9090);
  assert_eq!(root.get_path(&path), Some(&ConfigValue::Int(9090)));
  assert_eq!(root.get_path(&[PathSegment::Key("items".into()), PathSegment::Index(99)]), None);

  root.set_field("extra", ConfigValue::Bool(true));
  assert_eq!(root.get("extra"), Some(&ConfigValue::Bool(true)));
}

#[test]
fn cmp_i64_f64_and_deep_equal_exact_boundaries() {
  assert_eq!(cmp_i64_f64(0, 0.0), Some(Ordering::Equal));
  assert_eq!(cmp_i64_f64(0, -0.0), Some(Ordering::Equal));
  assert_eq!(cmp_i64_f64(0, f64::NAN), None);
  assert_eq!(cmp_i64_f64(i64::MAX, f64::INFINITY), Some(Ordering::Less));
  assert_eq!(cmp_i64_f64(i64::MIN, f64::NEG_INFINITY), Some(Ordering::Greater));
  // 2^63 as f64 is strictly greater than i64::MAX (2^63 - 1).
  assert_eq!(cmp_i64_f64(i64::MAX, 9_223_372_036_854_775_808.0), Some(Ordering::Less));
  // -2^63 as f64 equals i64::MIN exactly.
  assert_eq!(cmp_i64_f64(i64::MIN, -9_223_372_036_854_775_808.0), Some(Ordering::Equal));
  // Beyond 2^53 precision: i64(2^53 + 1) > f64(2^53).
  assert_eq!(cmp_i64_f64((1_i64 << 53) + 1, (1_i64 << 53) as f64), Some(Ordering::Greater));

  assert!(deep_equal(&ConfigValue::Int(42), &ConfigValue::Float(42.0)));
  assert!(deep_equal(&ConfigValue::Int(0), &ConfigValue::Float(-0.0)));
  assert!(!deep_equal(&ConfigValue::Int((1_i64 << 53) + 1), &ConfigValue::Float((1_i64 << 53) as f64)));
  assert!(deep_equal(&ConfigValue::Float(f64::NAN), &ConfigValue::Float(f64::NAN)));

  // Object equality is key-order independent.
  let o1 = ConfigValue::object(vec![("a".into(), ConfigValue::Int(1)), ("b".into(), ConfigValue::Float(2.0))]);
  let o2 = ConfigValue::object(vec![("b".into(), ConfigValue::Int(2)), ("a".into(), ConfigValue::Float(1.0))]);
  assert!(deep_equal(&o1, &o2));

  // Deep nesting (2,000 levels) must not stack overflow in iterative deep_equal.
  let mut deep_a = ConfigValue::Int(7);
  let mut deep_b = ConfigValue::Float(7.0);
  for _ in 0..2_000 {
    deep_a = ConfigValue::Array(vec![deep_a]);
    deep_b = ConfigValue::Array(vec![deep_b]);
  }
  assert!(deep_equal(&deep_a, &deep_b));
}

// ── Custom Serde deserializers to test UntaggedConfigValue security & edge cases without serde_json ──

#[derive(Debug)]
struct TestDeErr(String);
impl fmt::Display for TestDeErr {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}
impl std::error::Error for TestDeErr {}
impl de::Error for TestDeErr {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self(msg.to_string())
  }
}

struct MapDe(Vec<(String, i64)>, Option<usize>);
impl<'de> de::Deserializer<'de> for MapDe {
  type Error = TestDeErr;
  fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    struct Access {
      iter: std::vec::IntoIter<(String, i64)>,
      pending: Option<i64>,
      hint: Option<usize>,
    }
    impl<'de> MapAccess<'de> for Access {
      type Error = TestDeErr;
      fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
        let Some((k, val)) = self.iter.next() else { return Ok(None) };
        self.pending = Some(val);
        seed.deserialize(de::value::StringDeserializer::<TestDeErr>::new(k)).map(Some)
      }
      fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
        let val = self.pending.take().unwrap();
        seed.deserialize(de::value::I64Deserializer::<TestDeErr>::new(val))
      }
      fn size_hint(&self) -> Option<usize> {
        self.hint
      }
    }
    v.visit_map(Access { iter: self.0.into_iter(), pending: None, hint: self.1 })
  }
  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit
    unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
  }
}

struct DeepSeqDe(usize, Option<usize>);
impl<'de> de::Deserializer<'de> for DeepSeqDe {
  type Error = TestDeErr;
  fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    if self.0 == 0 {
      return v.visit_i64(1);
    }
    struct Access(Option<usize>, Option<usize>);
    impl<'de> SeqAccess<'de> for Access {
      type Error = TestDeErr;
      fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
        let Some(rem) = self.0.take() else { return Ok(None) };
        seed.deserialize(DeepSeqDe(rem, None)).map(Some)
      }
      fn size_hint(&self) -> Option<usize> {
        self.1
      }
    }
    v.visit_seq(Access(Some(self.0 - 1), self.1))
  }
  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit
    unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
  }
}

#[test]
fn untagged_config_value_strict_keys_u64_depth_and_forged_size_hints() {
  // Lenient mode deduplicates duplicate keys (last wins) and permits empty keys.
  let dup = vec![("a".into(), 1), ("a".into(), 2), ("".into(), 3)];
  let lenient = UntaggedConfigValue::<false>::deserialize(MapDe(dup.clone(), None)).unwrap().0;
  assert_eq!(lenient.get("a"), Some(&ConfigValue::Int(2)));
  assert_eq!(lenient.get(""), Some(&ConfigValue::Int(3)));

  // Strict mode rejects duplicate keys and empty keys.
  let dup_err = UntaggedConfigValue::<true>::deserialize(MapDe(vec![("a".into(), 1), ("a".into(), 2)], None)).unwrap_err();
  assert!(dup_err.0.contains("duplicate config field `a`"), "unexpected error: {}", dup_err.0);
  let empty_err = UntaggedConfigValue::<true>::deserialize(MapDe(vec![("".into(), 1)], None)).unwrap_err();
  assert!(empty_err.0.contains("empty config field key"), "unexpected error: {}", empty_err.0);

  // Forged huge size_hint (usize::MAX) must be capped and must not OOM.
  let map_forged = UntaggedConfigValue::<false>::deserialize(MapDe(vec![("ok".into(), 7)], Some(usize::MAX))).unwrap().0;
  assert_eq!(map_forged.get("ok"), Some(&ConfigValue::Int(7)));
  let seq_forged = UntaggedConfigValue::<false>::deserialize(DeepSeqDe(1, Some(usize::MAX))).unwrap().0;
  assert_eq!(seq_forged, ConfigValue::Array(vec![ConfigValue::Int(1)]));

  // u64 <= i64::MAX becomes Int; u64 > i64::MAX is rejected to avoid precision loss.
  let u_small = UntaggedConfigValue::<false>::deserialize(de::value::U64Deserializer::<TestDeErr>::new(i64::MAX as u64)).unwrap().0;
  assert_eq!(u_small, ConfigValue::Int(i64::MAX));
  let u_err = UntaggedConfigValue::<false>::deserialize(de::value::U64Deserializer::<TestDeErr>::new((i64::MAX as u64) + 1)).unwrap_err();
  assert!(u_err.0.contains("exceeds i64::MAX"), "unexpected error: {}", u_err.0);

  // Depth limit (128): 128 succeeds, 129 fails.
  assert!(UntaggedConfigValue::<false>::deserialize(DeepSeqDe(128, None)).is_ok());
  let depth_err = UntaggedConfigValue::<false>::deserialize(DeepSeqDe(129, None)).unwrap_err();
  assert!(depth_err.0.contains("nesting depth exceeded"), "unexpected error: {}", depth_err.0);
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
  let val = ConfigValue::object(vec![
    ("null".into(), ConfigValue::Null),
    ("bool".into(), ConfigValue::Bool(true)),
    ("int".into(), ConfigValue::Int(-9_007_199_254_740_991)),
    ("float".into(), ConfigValue::Float(std::f64::consts::PI)),
    ("str".into(), ConfigValue::String("héllo 🚀".into())),
    ("arr".into(), ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Null])),
  ]);
  let bytes = postcard::to_allocvec(&val).unwrap();
  assert_eq!(decode_strict::<ConfigValue>(&bytes).unwrap(), val);

  // Trailing bytes, empty input, and every truncated prefix must fail.
  let mut trailing = bytes.clone();
  trailing.push(0);
  assert_eq!(decode_strict::<ConfigValue>(&trailing), Err(postcard::Error::DeserializeBadEncoding));
  assert_eq!(decode_strict::<ConfigValue>(&[]), Err(postcard::Error::DeserializeUnexpectedEnd));
  for len in 0..bytes.len() {
    assert!(decode_strict::<ConfigValue>(&bytes[..len]).is_err());
  }

  // Invalid discriminant fails cleanly.
  assert!(decode_strict::<ConfigValue>(&[99]).is_err());

  // PathSegment & SchemaType roundtrip.
  let path = vec![PathSegment::Key("a".into()), PathSegment::Index(3)];
  assert_eq!(decode_strict::<Vec<PathSegment>>(&postcard::to_allocvec(&path).unwrap()).unwrap(), path);

  let schema = SchemaType::object()
    .field("host", SchemaType::String { min_len: Some(1), max_len: Some(64), one_of: None }, true)
    .field_with_default("port", SchemaType::Integer { min: Some(1), max: Some(65535) }, ConfigValue::Int(8080))
    .with_description("HTTP port")
    .build();
  let schema_bytes = postcard::to_allocvec(&schema).unwrap();
  let decoded_schema: SchemaType = decode_strict(&schema_bytes).unwrap();
  assert_eq!(decoded_schema, schema);

  // Postcard Field roundtrip with default & description.
  let mut fields = BTreeMap::new();
  fields.insert("f".to_owned(), Field::new(SchemaType::Boolean, false).with_default(ConfigValue::Bool(false)));
  let obj_schema = SchemaType::Object { fields, strict: true };
  assert_eq!(decode_strict::<SchemaType>(&postcard::to_allocvec(&obj_schema).unwrap()).unwrap(), obj_schema);
}

#[test]
fn postcard_depth_limit_enforced_for_config_value_and_schema() {
  // ConfigValue at depth 128 roundtrips; depth 129 fails serialize and forged deep wire bytes fail deserialize.
  let mut v_ok = ConfigValue::Null;
  for _ in 0..128 {
    v_ok = ConfigValue::Array(vec![v_ok]);
  }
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
struct HumanStruct(&'static str, Vec<(&'static str, SerNode)>);
struct HumanStructVariant(&'static str, Vec<(&'static str, SerNode)>);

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

impl serde::ser::SerializeStruct for HumanStruct {
  type Ok = SerNode;
  type Error = TestDeErr;
  fn serialize_field<T: ?Sized + Serialize>(&mut self, key: &'static str, value: &T) -> Result<(), TestDeErr> {
    self.1.push((key, value.serialize(HumanSer)?));
    Ok(())
  }
  fn end(self) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Struct(self.0, self.1))
  }
}

impl serde::ser::SerializeStructVariant for HumanStructVariant {
  type Ok = SerNode;
  type Error = TestDeErr;
  fn serialize_field<T: ?Sized + Serialize>(&mut self, key: &'static str, value: &T) -> Result<(), TestDeErr> {
    self.1.push((key, value.serialize(HumanSer)?));
    Ok(())
  }
  fn end(self) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Variant(self.0, Box::new(SerNode::Struct(self.0, self.1))))
  }
}

impl serde::Serializer for HumanSer {
  type Ok = SerNode;
  type Error = TestDeErr;
  type SerializeSeq = HumanSeq;
  type SerializeTuple = serde::ser::Impossible<SerNode, TestDeErr>;
  type SerializeTupleStruct = serde::ser::Impossible<SerNode, TestDeErr>;
  type SerializeTupleVariant = serde::ser::Impossible<SerNode, TestDeErr>;
  type SerializeMap = HumanMap;
  type SerializeStruct = HumanStruct;
  type SerializeStructVariant = HumanStructVariant;

  fn is_human_readable(&self) -> bool {
    true
  }
  fn serialize_bool(self, v: bool) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Bool(v))
  }
  fn serialize_i8(self, v: i8) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::I64(i64::from(v)))
  }
  fn serialize_i16(self, v: i16) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::I64(i64::from(v)))
  }
  fn serialize_i32(self, v: i32) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::I64(i64::from(v)))
  }
  fn serialize_i64(self, v: i64) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::I64(v))
  }
  fn serialize_u8(self, v: u8) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::I64(i64::from(v)))
  }
  fn serialize_u16(self, v: u16) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::I64(i64::from(v)))
  }
  fn serialize_u32(self, v: u32) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::I64(i64::from(v)))
  }
  fn serialize_u64(self, v: u64) -> Result<SerNode, TestDeErr> {
    i64::try_from(v).map(SerNode::I64).map_err(|_| TestDeErr("u64 overflow".into()))
  }
  fn serialize_f32(self, v: f32) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::F64(f64::from(v)))
  }
  fn serialize_f64(self, v: f64) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::F64(v))
  }
  fn serialize_char(self, v: char) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Str(v.to_string()))
  }
  fn serialize_str(self, v: &str) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Str(v.to_owned()))
  }
  fn serialize_bytes(self, _: &[u8]) -> Result<SerNode, TestDeErr> {
    Err(TestDeErr("bytes unsupported".into()))
  }
  fn serialize_none(self) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Null)
  }
  fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<SerNode, TestDeErr> {
    value.serialize(self)
  }
  fn serialize_unit(self) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Null)
  }
  fn serialize_unit_struct(self, _: &'static str) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Null)
  }
  fn serialize_unit_variant(self, _: &'static str, _: u32, variant: &'static str) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Variant(variant, Box::new(SerNode::Null)))
  }
  fn serialize_newtype_struct<T: ?Sized + Serialize>(self, _: &'static str, value: &T) -> Result<SerNode, TestDeErr> {
    value.serialize(self)
  }
  fn serialize_newtype_variant<T: ?Sized + Serialize>(self, _: &'static str, _: u32, variant: &'static str, value: &T) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Variant(variant, Box::new(value.serialize(self)?)))
  }
  fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, TestDeErr> {
    Ok(HumanSeq(Vec::new()))
  }
  fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, TestDeErr> {
    Err(TestDeErr("tuple unsupported".into()))
  }
  fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, TestDeErr> {
    Err(TestDeErr("tuple_struct unsupported".into()))
  }
  fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, TestDeErr> {
    Err(TestDeErr("tuple_variant unsupported".into()))
  }
  fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, TestDeErr> {
    Ok(HumanMap(Vec::new(), None))
  }
  fn serialize_struct(self, name: &'static str, _: usize) -> Result<Self::SerializeStruct, TestDeErr> {
    Ok(HumanStruct(name, Vec::new()))
  }
  fn serialize_struct_variant(self, _: &'static str, _: u32, variant: &'static str, _: usize) -> Result<Self::SerializeStructVariant, TestDeErr> {
    Ok(HumanStructVariant(variant, Vec::new()))
  }
}

#[test]
fn human_readable_serializer_omits_none_field_metadata_and_emits_untagged_values() {
  // UntaggedConfigValueRef emits raw map/primitives and normalizes non-finite floats to null.
  let v = ConfigValue::object(vec![("a".into(), ConfigValue::Int(1)), ("nan".into(), ConfigValue::Float(f64::NAN))]);
  let serialized = v.as_untagged().serialize(HumanSer).unwrap();
  assert_eq!(serialized, SerNode::Map(vec![("a".into(), SerNode::I64(1)), ("nan".into(), SerNode::Null)]));

  // Human-readable Field serialization omits None `default`/`description` and includes Some fields.
  let bare = Field::new(SchemaType::Boolean, true);
  let bare_node = bare.serialize(HumanSer).unwrap();
  assert_eq!(bare_node, SerNode::Struct("Field", vec![("schema", SerNode::Variant("Boolean", Box::new(SerNode::Null))), ("required", SerNode::Bool(true))]));

  let rich = Field::new(SchemaType::Integer { min: Some(0), max: None }, true).with_default(ConfigValue::Int(5)).with_description("count");
  let rich_node = rich.serialize(HumanSer).unwrap();
  assert_eq!(
    rich_node,
    SerNode::Struct(
      "Field",
      vec![
        ("schema", SerNode::Variant("Integer", Box::new(SerNode::Struct("Integer", vec![("min", SerNode::I64(0)), ("max", SerNode::Null)])))),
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
fn postcard_roundtrip_and_depth_limit_for_const_and_discriminated_union() {
  let schema = SchemaType::discriminated_union("mode")
    .variants((0..16_i64).map(|i| (format!("m{i}"), SchemaType::object().required_field("version", SchemaType::const_value(i)).optional_field("label", SchemaType::string()).build())))
    .build();
  let bytes = postcard::to_allocvec(&schema).unwrap();
  let decoded: SchemaType = decode_strict(&bytes).unwrap();
  assert_eq!(decoded, schema);
  // Decoded DiscriminatedUnion preserves O(1) dispatch after deserialization.
  let ok_val = ConfigValue::object(vec![("mode".into(), ConfigValue::String("m15".into())), ("version".into(), ConfigValue::Int(15))]);
  assert!(decoded.validate(&ok_val).is_ok());
  let bad_val = ConfigValue::object(vec![("mode".into(), ConfigValue::String("m15".into())), ("version".into(), ConfigValue::Int(14))]);
  assert!(decoded.validate(&bad_val).is_err());

  // Deeply nested DiscriminatedUnion hits serde DepthGuard instead of stack overflow.
  let mut deep = SchemaType::const_value("end");
  for _ in 0..=cordis_spec::schema::MAX_SCHEMA_DEPTH {
    deep = SchemaType::discriminated_union("k").variant("a", deep).build();
  }
  assert_eq!(postcard::to_allocvec(&deep), Err(postcard::Error::SerdeSerCustom));
}
