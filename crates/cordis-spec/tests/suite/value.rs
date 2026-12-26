use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use cordis_spec::cmp_i64_f64;
use cordis_spec::schema::{Field, ObjectAdditional, SchemaType};
use cordis_spec::value::{ConfigObject, ConfigValue, PathSegment, deep_equal};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

fn assert_object_matches(obj: &ConfigObject, expected: &[(String, ConfigValue)]) {
  assert_eq!((obj.len(), obj.is_empty(), obj.as_slice()), (expected.len(), expected.is_empty(), expected));
  assert_eq!(obj.into_iter().cloned().collect::<Vec<_>>(), expected);
  for (k, v) in expected {
    assert!(obj.contains_key(k), "missing {k}");
    assert_eq!(obj.get(k), Some(v), "mismatch {k}");
  }
  assert!(!obj.contains_key("__missing__") && obj.get("__missing__").is_none());
}

fn nested_array(depth: usize) -> ConfigValue {
  (0..depth).fold(ConfigValue::Null, |acc, _| ConfigValue::Array(vec![acc]))
}

fn decode_strict<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
  let (val, trailing) = postcard::take_from_bytes(bytes)?;
  if trailing.is_empty() { Ok(val) } else { Err(postcard::Error::DeserializeBadEncoding) }
}

#[test]
fn config_object_below_at_and_above_index_threshold() {
  let (mut obj, mut expected) = (ConfigObject::new(), Vec::new());
  assert_object_matches(&obj, &expected);
  assert!(obj.get_mut("missing").is_none() && obj.remove("missing").is_none());
  for i in 0..20_i64 {
    let (k, v) = (format!("k{i}"), cfg_val!(i));
    obj.insert(k.clone(), v.clone());
    expected.push((k, v));
    assert_object_matches(&obj, &expected);
  }
  obj.insert("k0", cfg_val!(100));
  expected[0].1 = cfg_val!(100);
  *obj.get_mut("k15").unwrap() = cfg_val!("fifteen");
  expected[15].1 = cfg_val!("fifteen");
  assert_object_matches(&obj, &expected);

  let mut cloned = obj.clone();
  cloned.insert("k1", cfg_val!(true));
  assert_eq!((obj.get("k1"), cloned.get("k1")), (Some(&cfg_val!(1)), Some(&cfg_val!(true))));

  for key in ["k0", "k10", "k19", "k5", "k12", "k7", "k3", "k15", "k1"] {
    let removed = expected.swap_remove(expected.iter().position(|(k, _)| k == key).unwrap()).1;
    assert_eq!((obj.remove(key), obj.remove(key)), (Some(removed), None));
    assert_object_matches(&obj, &expected);
  }
  while let Some((k, v)) = expected.pop() {
    assert_eq!(obj.remove(&k), Some(v));
  }
  assert!(obj.is_empty());
  for i in 0..16_i64 {
    obj.insert(format!("r{i}"), cfg_val!(i * 2));
  }
  assert_eq!((obj.len(), obj.get("r15")), (16, Some(&cfg_val!(30))));
}

#[test]
fn config_object_from_entries_deduplicates_last_wins() {
  let mut entries: Vec<_> = (0..18_i64).map(|i| (format!("k{i}"), cfg_val!(i))).collect();
  entries.extend([("k2".into(), cfg_val!(200)), ("k15".into(), cfg_val!(1500))]);
  let obj = ConfigObject::from_entries(entries);
  assert_eq!((obj.len(), obj.get("k2"), obj.get("k15")), (18, Some(&cfg_val!(200)), Some(&cfg_val!(1500))));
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
  assert_eq!((cfg_val!(42_i64).as_i64(), cfg_val!(42_i64).as_f64(), cfg_val!(1.5_f64).as_f64(), cfg_val!("hi").as_str()), (Some(42), Some(42.0), Some(1.5), Some("hi")));
  let mut root = cfg_val!({ "id" => "svc-1", "name" => "demo", "items" => [{ "port" => 8080 }] });
  assert_eq!((root.spec_id(), root.spec_name()), (Some("svc-1"), Some("demo")));
  assert_eq!(root.get_path(&[PathSegment::Key("items".into()), PathSegment::Index(0), PathSegment::Key("port".into())]), Some(&cfg_val!(8080)));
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
    (i64::MAX, 9_223_372_036_854_775_808.0, Some(Ordering::Less)),
    (i64::MIN, -9_223_372_036_854_775_808.0, Some(Ordering::Equal)),
    ((1_i64 << 53) + 1, (1_i64 << 53) as f64, Some(Ordering::Greater)),
  ] {
    assert_eq!(cmp_i64_f64(i, f), expected);
  }
  for (a, b, eq) in [
    (cfg_val!(42), cfg_val!(42.0), true),
    (cfg_val!(0), cfg_val!(-0.0), true),
    (cfg_val!((1_i64 << 53) + 1), cfg_val!((1_i64 << 53) as f64), false),
    (cfg_val!(f64::NAN), cfg_val!(f64::NAN), true),
    (cfg_val!({ "a" => 1, "b" => 2.0 }), cfg_val!({ "b" => 2, "a" => 1.0 }), true),
  ] {
    assert_eq!(deep_equal(&a, &b), eq);
  }
  let (deep_a, deep_b) = (0..2_000).fold((cfg_val!(7), cfg_val!(7.0)), |(a, b), _| (cfg_val!([a]), cfg_val!([b])));
  assert!(deep_equal(&deep_a, &deep_b));
}

#[test]
fn postcard_roundtrip_strict_decode_and_corruption_guards() {
  let val = cfg_val!({ "null" => null, "bool" => true, "int" => -9_007_199_254_740_991_i64, "float" => std::f64::consts::PI, "str" => "héllo 🚀", "arr" => [1, null] });
  let bytes = postcard::to_allocvec(&val).unwrap();
  assert_eq!(decode_strict::<ConfigValue>(&bytes).unwrap(), val);

  let mut trailing = bytes.clone();
  trailing.push(0);
  assert_eq!(decode_strict::<ConfigValue>(&trailing), Err(postcard::Error::DeserializeBadEncoding));
  assert_eq!(decode_strict::<ConfigValue>(&[]), Err(postcard::Error::DeserializeUnexpectedEnd));
  for len in 0..bytes.len() {
    let err = decode_strict::<ConfigValue>(&bytes[..len]).expect_err(&format!("truncated prefix len={len} must fail"));
    assert!(matches!(err, postcard::Error::DeserializeUnexpectedEnd | postcard::Error::DeserializeBadEncoding | postcard::Error::DeserializeBadUtf8), "len={len}: {err:?}");
  }
  assert_eq!(decode_strict::<ConfigValue>(&[99]), Err(postcard::Error::SerdeDeCustom));

  let path = vec![PathSegment::Key("a".into()), PathSegment::Index(3)];
  assert_eq!(decode_strict::<Vec<PathSegment>>(&postcard::to_allocvec(&path).unwrap()).unwrap(), path);

  let schema = SchemaType::object()
    .field("host", SchemaType::String { min_len: Some(1), max_len: Some(64), one_of: None, format: None }, true)
    .field_with_default("port", SchemaType::integer_range(Some(1), Some(65535)), cfg_val!(8080))
    .with_description("HTTP port")
    .build();
  assert_eq!(decode_strict::<SchemaType>(&postcard::to_allocvec(&schema).unwrap()).unwrap(), schema);

  let obj_schema = SchemaType::Object {
    fields: BTreeMap::from([("f".to_owned(), Field::new(SchemaType::Boolean, false).with_default(cfg_val!(false)))]),
    additional: ObjectAdditional::Closed,
    min_properties: None,
    max_properties: None,
  };
  assert_eq!(decode_strict::<SchemaType>(&postcard::to_allocvec(&obj_schema).unwrap()).unwrap(), obj_schema);
}

#[test]
fn postcard_depth_limit_enforced_for_config_value_and_schema() {
  let v_ok = nested_array(128);
  let ok_bytes = postcard::to_allocvec(&v_ok).unwrap();
  assert!(decode_strict::<ConfigValue>(&ok_bytes).is_ok());
  assert_eq!(postcard::to_allocvec(&ConfigValue::Array(vec![v_ok])), Err(postcard::Error::SerdeSerCustom));
  assert_eq!(decode_strict::<ConfigValue>(&[&[5, 1][..], &ok_bytes].concat()), Err(postcard::Error::SerdeDeCustom));

  let s_ok = (0..128).fold(SchemaType::Boolean, |acc, _| SchemaType::Optional { inner: Box::new(acc) });
  let s_ok_bytes = postcard::to_allocvec(&s_ok).unwrap();
  assert!(decode_strict::<SchemaType>(&s_ok_bytes).is_ok());
  assert_eq!(postcard::to_allocvec(&SchemaType::Optional { inner: Box::new(s_ok) }), Err(postcard::Error::SerdeSerCustom));
  assert_eq!(decode_strict::<SchemaType>(&[&[6][..], &s_ok_bytes].concat()), Err(postcard::Error::SerdeDeCustom));
}

#[derive(Debug)]
struct TestDeErr(String);
impl fmt::Display for TestDeErr {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}
impl std::error::Error for TestDeErr {}
impl serde::ser::Error for TestDeErr {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self(msg.to_string())
  }
}

#[derive(Debug, PartialEq)]
enum SerNode {
  Null,
  Bool(bool),
  I64(i64),
  F64(f64),
  Str(String),
  Struct(&'static str, Vec<(&'static str, SerNode)>),
  Variant(&'static str, Box<SerNode>),
}

#[derive(Clone, Copy)]
struct TestSer(bool);
struct HumanFields(Option<&'static str>, &'static str, Vec<(&'static str, SerNode)>);

impl serde::ser::SerializeStruct for HumanFields {
  type Ok = SerNode;
  type Error = TestDeErr;
  fn serialize_field<T: ?Sized + Serialize>(&mut self, k: &'static str, v: &T) -> Result<(), TestDeErr> {
    self.2.push((k, v.serialize(TestSer(false))?));
    Ok(())
  }
  fn end(self) -> Result<SerNode, TestDeErr> {
    let n = SerNode::Struct(self.1, self.2);
    Ok(if let Some(v) = self.0 { SerNode::Variant(v, Box::new(n)) } else { n })
  }
}
impl serde::ser::SerializeStructVariant for HumanFields {
  type Ok = SerNode;
  type Error = TestDeErr;
  fn serialize_field<T: ?Sized + Serialize>(&mut self, k: &'static str, v: &T) -> Result<(), TestDeErr> {
    serde::ser::SerializeStruct::serialize_field(self, k, v)
  }
  fn end(self) -> Result<SerNode, TestDeErr> {
    serde::ser::SerializeStruct::end(self)
  }
}

macro_rules! ser_prim {
  ($($m:ident($($v:ident: $t:ty)?) => $e:expr;)+) => { $(fn $m(self $(, $v: $t)?) -> Result<SerNode, TestDeErr> { Ok($e) })+ };
  (err $($m:ident($($p:tt)*) -> $r:ty => $k:literal;)+) => { $(fn $m(self, $($p)*) -> Result<$r, TestDeErr> { Err(TestDeErr(concat!($k, " unsupported").into())) })+ };
}

impl serde::Serializer for TestSer {
  type Ok = SerNode;
  type Error = TestDeErr;
  type SerializeSeq = serde::ser::Impossible<SerNode, TestDeErr>;
  type SerializeTuple = serde::ser::Impossible<SerNode, TestDeErr>;
  type SerializeTupleStruct = serde::ser::Impossible<SerNode, TestDeErr>;
  type SerializeTupleVariant = serde::ser::Impossible<SerNode, TestDeErr>;
  type SerializeMap = serde::ser::Impossible<SerNode, TestDeErr>;
  type SerializeStruct = HumanFields;
  type SerializeStructVariant = HumanFields;

  fn is_human_readable(&self) -> bool {
    true
  }
  ser_prim! {
    serialize_bool(v: bool) => SerNode::Bool(v); serialize_i8(v: i8) => SerNode::I64(i64::from(v)); serialize_i16(v: i16) => SerNode::I64(i64::from(v));
    serialize_i32(v: i32) => SerNode::I64(i64::from(v)); serialize_i64(v: i64) => SerNode::I64(v); serialize_u8(v: u8) => SerNode::I64(i64::from(v));
    serialize_u16(v: u16) => SerNode::I64(i64::from(v)); serialize_u32(v: u32) => SerNode::I64(i64::from(v)); serialize_f32(v: f32) => SerNode::F64(f64::from(v));
    serialize_f64(v: f64) => SerNode::F64(v); serialize_char(v: char) => SerNode::Str(v.to_string()); serialize_str(v: &str) => SerNode::Str(v.to_owned());
    serialize_none() => SerNode::Null; serialize_unit() => SerNode::Null; serialize_unit_struct(_n: &'static str) => SerNode::Null;
  }
  fn serialize_u64(self, v: u64) -> Result<SerNode, TestDeErr> {
    i64::try_from(v).map(SerNode::I64).map_err(|_| TestDeErr("u64 overflow".into()))
  }
  fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> Result<SerNode, TestDeErr> {
    v.serialize(self)
  }
  fn serialize_newtype_struct<T: ?Sized + Serialize>(self, _: &'static str, v: &T) -> Result<SerNode, TestDeErr> {
    v.serialize(self)
  }
  fn serialize_unit_variant(self, _: &'static str, _: u32, variant: &'static str) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Variant(variant, Box::new(SerNode::Null)))
  }
  fn serialize_newtype_variant<T: ?Sized + Serialize>(self, _: &'static str, _: u32, variant: &'static str, v: &T) -> Result<SerNode, TestDeErr> {
    Ok(SerNode::Variant(variant, Box::new(v.serialize(self)?)))
  }
  fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, TestDeErr> {
    assert!(!self.0, "intentional panic inside guarded serialize");
    Err(TestDeErr("seq unsupported".into()))
  }
  fn serialize_struct(self, name: &'static str, _: usize) -> Result<Self::SerializeStruct, TestDeErr> {
    Ok(HumanFields(None, name, Vec::new()))
  }
  fn serialize_struct_variant(self, _: &'static str, _: u32, variant: &'static str, _: usize) -> Result<Self::SerializeStructVariant, TestDeErr> {
    Ok(HumanFields(Some(variant), variant, Vec::new()))
  }
  ser_prim! {
    err
    serialize_bytes(_: &[u8]) -> SerNode => "bytes";
    serialize_map(_: Option<usize>) -> Self::SerializeMap => "map";
    serialize_tuple(_: usize) -> Self::SerializeTuple => "tuple";
    serialize_tuple_struct(_: &'static str, _: usize) -> Self::SerializeTupleStruct => "tuple_struct";
    serialize_tuple_variant(_: &'static str, _: u32, _: &'static str, _: usize) -> Self::SerializeTupleVariant => "tuple_variant";
  }
}

#[test]
fn human_readable_serializer_omits_none_field_metadata() {
  let bare = Field::new(SchemaType::Boolean, true);
  assert_eq!(bare.serialize(TestSer(false)).unwrap(), SerNode::Struct("Field", vec![("schema", SerNode::Variant("Boolean", Box::new(SerNode::Null))), ("required", SerNode::Bool(true))]));

  let rich = Field::new(SchemaType::integer_range(Some(0), None), true).with_default(ConfigValue::Int(5)).with_description("count");
  assert_eq!(
    rich.serialize(TestSer(false)).unwrap(),
    SerNode::Struct(
      "Field",
      vec![
        (
          "schema",
          SerNode::Variant(
            "Integer",
            Box::new(SerNode::Struct(
              "Integer",
              vec![("min", SerNode::I64(0)), ("max", SerNode::Null), ("exclusive_min", SerNode::Null), ("exclusive_max", SerNode::Null), ("multiple_of", SerNode::Null)],
            )),
          ),
        ),
        ("required", SerNode::Bool(true)),
        ("default", SerNode::Variant("Int", Box::new(SerNode::I64(5)))),
        ("description", SerNode::Str("count".into())),
      ],
    )
  );

  #[derive(Serialize, Deserialize, PartialEq, Debug)]
  struct Wrap(Field);
  for f in [bare, rich] {
    let w = Wrap(f);
    assert_eq!(decode_strict::<Wrap>(&postcard::to_allocvec(&w).unwrap()).unwrap(), w);
  }
}

#[test]
fn concurrent_and_panic_safe_serde_depth_enforcement() {
  let handles: Vec<_> = (0..8)
    .map(|_| {
      std::thread::spawn(|| {
        let v_ok = nested_array(128);
        assert!(decode_strict::<ConfigValue>(&postcard::to_allocvec(&v_ok).unwrap()).is_ok());
        assert_eq!(postcard::to_allocvec(&ConfigValue::Array(vec![v_ok])), Err(postcard::Error::SerdeSerCustom));
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  let nested = ConfigValue::Array(vec![ConfigValue::Array(vec![ConfigValue::Null])]);
  assert!(std::panic::catch_unwind(|| nested.serialize(TestSer(true))).is_err());
  assert!(postcard::to_allocvec(&nested_array(128)).is_ok());
}

#[test]
fn serde_depth_guard_survives_tls_teardown() {
  use std::{
    cell::RefCell,
    sync::{Arc, atomic::AtomicUsize, atomic::Ordering as AtomicOrdering},
  };
  struct SerdeOnTlsDrop(Option<(ConfigValue, SchemaType, Arc<AtomicUsize>)>);
  impl Drop for SerdeOnTlsDrop {
    fn drop(&mut self) {
      if let Some((val, schema, hits)) = self.0.take() {
        assert_eq!(decode_strict::<ConfigValue>(&postcard::to_allocvec(&val).unwrap()).unwrap(), val);
        assert_eq!(decode_strict::<SchemaType>(&postcard::to_allocvec(&schema).unwrap()).unwrap(), schema);
        hits.fetch_add(1, AtomicOrdering::SeqCst);
      }
    }
  }
  thread_local! { static TEARDOWN_SERDE: RefCell<SerdeOnTlsDrop> = const { RefCell::new(SerdeOnTlsDrop(None)) }; }

  let sample_val = cfg_val!({ "nested" => [{ "k" => [1, 2, 3] }, null] });
  let sample_schema = SchemaType::Optional { inner: Box::new(SchemaType::array(SchemaType::Boolean).build()) };
  let hits = Arc::new(AtomicUsize::new(0));
  for warm in [true, false] {
    let (val, schema, hits) = (sample_val.clone(), sample_schema.clone(), Arc::clone(&hits));
    std::thread::spawn(move || {
      if warm {
        assert_eq!(decode_strict::<ConfigValue>(&postcard::to_allocvec(&val).unwrap()).unwrap(), val);
      }
      TEARDOWN_SERDE.with(|cell| cell.borrow_mut().0 = Some((val, schema, hits)));
    })
    .join()
    .unwrap();
  }
  assert_eq!(hits.load(AtomicOrdering::SeqCst), 2);
}

#[test]
fn config_object_key_index_large_churn_and_backward_shift() {
  let (mut obj, mut expected) = (ConfigObject::new(), Vec::new());
  for i in 0..128_i64 {
    let k = format!("key_{i:03}");
    obj.insert(k.clone(), ConfigValue::Int(i));
    expected.push((k, ConfigValue::Int(i)));
  }
  for i in (0..128).step_by(3) {
    let k = format!("key_{i:03}");
    let exp = expected.swap_remove(expected.iter().position(|(ek, _)| ek == &k).unwrap()).1;
    assert_eq!((obj.remove(&k), obj.get(&k)), (Some(exp), None));
  }
  assert_object_matches(&obj, &expected);
  for i in (0..128_i64).step_by(3) {
    let k = format!("key_{i:03}");
    obj.insert(k.clone(), ConfigValue::Int(i + 1000));
    expected.push((k, ConfigValue::Int(i + 1000)));
  }
  assert_object_matches(&obj, &expected);
}

#[test]
fn config_object_adversarial_hash_patterns_and_postcard_roundtrip() {
  let mut entries: Vec<_> = ["costarring", "liquid", "declinate", "macallums", "altarage", "zinke", "altarages", "zinkes", "liquid\x00a", "costarring\x00a"]
    .into_iter()
    .enumerate()
    .map(|(i, k)| (k.to_owned(), ConfigValue::Int(i as i64)))
    .chain((0..2_048_i64).map(|i| (format!("field_{i:02}"), ConfigValue::Int(i + 100))))
    .collect();
  let mut obj = ConfigObject::from_entries(entries.clone());
  assert_eq!(obj.len(), entries.len());
  for (k, v) in &entries {
    assert_eq!(obj.get(k), Some(v), "lookup mismatch for {k}");
  }
  obj.insert("costarring", ConfigValue::Int(9999));
  assert_eq!((obj.get("costarring"), obj.get("liquid")), (Some(&ConfigValue::Int(9999)), Some(&ConfigValue::Int(1))));

  entries[0].1 = ConfigValue::Int(9999);
  for k in ["liquid", "declinate", "field_00", "field_31", "field_512", "field_2047"] {
    let exp_v = entries.swap_remove(entries.iter().position(|(ek, _)| ek == k).unwrap()).1;
    assert_eq!((obj.remove(k), obj.get(k)), (Some(exp_v), None));
  }
  assert_eq!(obj.as_slice(), entries.as_slice());

  entries.reverse();
  assert_eq!(obj, ConfigObject::from_entries(entries));
  let decoded: ConfigObject = decode_strict(&postcard::to_allocvec(&obj).unwrap()).unwrap();
  assert_eq!((decoded.as_slice(), &decoded), (obj.as_slice(), &obj));
}

#[test]
fn config_object_small_cow_sharing_and_mutation() {
  let base_exp = vec![("a".into(), cfg_val!(1)), ("b".into(), cfg_val!("two")), ("c".into(), cfg_val!(true)), ("d".into(), cfg_val!([10, 20]))];
  let base = ConfigObject::from_entries(base_exp.clone());

  let mut via_mut = base.clone();
  assert_eq!(via_mut.get_mut("missing"), None);
  *via_mut.get_mut("b").unwrap() = cfg_val!("updated");
  assert_object_matches(&base, &base_exp);
  assert_object_matches(&via_mut, &[("a".into(), cfg_val!(1)), ("b".into(), cfg_val!("updated")), ("c".into(), cfg_val!(true)), ("d".into(), cfg_val!([10, 20]))]);

  let mut via_ow = base.clone();
  via_ow.insert("c", cfg_val!(false));
  assert_object_matches(&base, &base_exp);
  assert_object_matches(&via_ow, &[("a".into(), cfg_val!(1)), ("b".into(), cfg_val!("two")), ("c".into(), cfg_val!(false)), ("d".into(), cfg_val!([10, 20]))]);

  let (mut grown, mut grown_exp) = (base.clone(), base_exp.clone());
  for (k, v) in [("e", cfg_val!(5)), ("f", cfg_val!(6)), ("g", cfg_val!(7)), ("h", cfg_val!(8))] {
    grown.insert(k, v.clone());
    grown_exp.push((k.into(), v));
  }
  assert_object_matches(&base, &base_exp);
  assert_object_matches(&grown, &grown_exp);

  let (mut promoted, mut promoted_exp) = (grown.clone(), grown_exp.clone());
  promoted.insert("i", cfg_val!(9));
  promoted_exp.push(("i".into(), cfg_val!(9)));
  assert_object_matches(&grown, &grown_exp);
  assert_object_matches(&promoted, &promoted_exp);

  let mut rem = base.clone();
  assert_eq!((rem.remove("missing"), rem.remove("b")), (None, Some(cfg_val!("two"))));
  assert_object_matches(&base, &base_exp);
  assert_object_matches(&rem, &[("a".into(), cfg_val!(1)), ("c".into(), cfg_val!(true)), ("d".into(), cfg_val!([10, 20]))]);

  let single = ConfigObject::from_entries(vec![("only".into(), cfg_val!(42))]);
  let mut drained = single.clone();
  assert_eq!(drained.remove("only"), Some(cfg_val!(42)));
  assert_object_matches(&drained, &[]);
  assert_object_matches(&single, &[("only".into(), cfg_val!(42))]);
}
