use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use cordis_spec::cmp_i64_f64;
use cordis_spec::schema::{Field, ObjectAdditional, SchemaType};
use cordis_spec::value::{ConfigObject, ConfigValue, PathSegment, deep_equal};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

fn assert_obj(obj: &ConfigObject, exp: &[(String, ConfigValue)]) {
  assert_eq!((obj.len(), obj.is_empty(), obj.as_slice()), (exp.len(), exp.is_empty(), exp));
  assert_eq!(obj.into_iter().cloned().collect::<Vec<_>>(), exp);
  for (k, v) in exp {
    assert!(obj.contains_key(k) && obj.get(k) == Some(v), "mismatch {k}");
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
fn assert_rt<T: Serialize + DeserializeOwned + PartialEq + fmt::Debug>(val: &T) {
  assert_eq!(&decode_strict::<T>(&postcard::to_allocvec(val).unwrap()).unwrap(), val);
}

#[test]
fn config_object_lifecycle_dedup_large_churn_cow_and_adversarial() {
  let (mut obj, mut exp) = (ConfigObject::new(), Vec::new());
  assert_obj(&obj, &exp);
  assert!(obj.get_mut("missing").is_none() && obj.remove("missing").is_none());
  for i in 0..20_i64 {
    let (k, v) = (format!("k{i}"), cfg_val!(i));
    obj.insert(k.clone(), v.clone());
    exp.push((k, v));
    assert_obj(&obj, &exp);
  }
  obj.insert("k0", cfg_val!(100));
  exp[0].1 = cfg_val!(100);
  *obj.get_mut("k15").unwrap() = cfg_val!("fifteen");
  exp[15].1 = cfg_val!("fifteen");
  assert_obj(&obj, &exp);

  let mut cloned = obj.clone();
  cloned.insert("k1", cfg_val!(true));
  assert_eq!((obj.get("k1"), cloned.get("k1")), (Some(&cfg_val!(1)), Some(&cfg_val!(true))));

  for key in ["k0", "k10", "k19", "k5", "k12", "k7", "k3", "k15", "k1"] {
    let rem = exp.swap_remove(exp.iter().position(|(k, _)| k == key).unwrap()).1;
    assert_eq!((obj.remove(key), obj.remove(key)), (Some(rem), None));
    assert_obj(&obj, &exp);
  }
  while let Some((k, v)) = exp.pop() {
    assert_eq!(obj.remove(&k), Some(v));
  }
  assert!(obj.is_empty());
  for i in 0..16_i64 {
    obj.insert(format!("r{i}"), cfg_val!(i * 2));
  }
  assert_eq!((obj.len(), obj.get("r15")), (16, Some(&cfg_val!(30))));

  let mut dup: Vec<_> = (0..18_i64).map(|i| (format!("k{i}"), cfg_val!(i))).collect();
  dup.extend([("k2".into(), cfg_val!(200)), ("k15".into(), cfg_val!(1500))]);
  let d_obj = ConfigObject::from_entries(dup);
  assert_eq!((d_obj.len(), d_obj.get("k2"), d_obj.get("k15")), (18, Some(&cfg_val!(200)), Some(&cfg_val!(1500))));
  assert_eq!(ConfigObject::from_entries(vec![("a".into(), cfg_val!(1)), ("b".into(), cfg_val!(2)), ("a".into(), cfg_val!(3))]).as_slice(), &[("a".into(), cfg_val!(3)), ("b".into(), cfg_val!(2))]);

  let mut cap = ConfigObject::with_capacity(256);
  for i in 0..256_i64 {
    cap.insert(format!("field_{i:04}"), cfg_val!(i));
  }
  for i in 0..256_i64 {
    assert_eq!(cap.get(&format!("field_{i:04}")), Some(&cfg_val!(i)));
  }

  let (mut churn, mut cexp) = (ConfigObject::new(), Vec::new());
  for i in 0..128_i64 {
    let k = format!("key_{i:03}");
    churn.insert(k.clone(), ConfigValue::Int(i));
    cexp.push((k, ConfigValue::Int(i)));
  }
  for i in (0..128).step_by(3) {
    let k = format!("key_{i:03}");
    let e = cexp.swap_remove(cexp.iter().position(|(ek, _)| ek == &k).unwrap()).1;
    assert_eq!((churn.remove(&k), churn.get(&k)), (Some(e), None));
  }
  assert_obj(&churn, &cexp);
  for i in (0..128_i64).step_by(3) {
    let k = format!("key_{i:03}");
    churn.insert(k.clone(), ConfigValue::Int(i + 1000));
    cexp.push((k, ConfigValue::Int(i + 1000)));
  }
  assert_obj(&churn, &cexp);

  let mut adv: Vec<_> = ["costarring", "liquid", "declinate", "macallums", "altarage", "zinke", "altarages", "zinkes", "liquid\x00a", "costarring\x00a"]
    .into_iter()
    .enumerate()
    .map(|(i, k)| (k.to_owned(), ConfigValue::Int(i as i64)))
    .chain((0..2_048_i64).map(|i| (format!("field_{i:02}"), ConfigValue::Int(i + 100))))
    .collect();
  let mut aobj = ConfigObject::from_entries(adv.clone());
  assert_eq!(aobj.len(), adv.len());
  for (k, v) in &adv {
    assert_eq!(aobj.get(k), Some(v));
  }
  aobj.insert("costarring", ConfigValue::Int(9999));
  assert_eq!((aobj.get("costarring"), aobj.get("liquid")), (Some(&ConfigValue::Int(9999)), Some(&ConfigValue::Int(1))));
  adv[0].1 = ConfigValue::Int(9999);
  for k in ["liquid", "declinate", "field_00", "field_31", "field_512", "field_2047"] {
    let ev = adv.swap_remove(adv.iter().position(|(ek, _)| ek == k).unwrap()).1;
    assert_eq!((aobj.remove(k), aobj.get(k)), (Some(ev), None));
  }
  assert_eq!(aobj.as_slice(), adv.as_slice());
  adv.reverse();
  assert_eq!(aobj, ConfigObject::from_entries(adv));
  let dec: ConfigObject = decode_strict(&postcard::to_allocvec(&aobj).unwrap()).unwrap();
  assert_eq!((dec.as_slice(), &dec), (aobj.as_slice(), &aobj));

  let base_exp = vec![("a".into(), cfg_val!(1)), ("b".into(), cfg_val!("two")), ("c".into(), cfg_val!(true)), ("d".into(), cfg_val!([10, 20]))];
  let base = ConfigObject::from_entries(base_exp.clone());
  let mut via_mut = base.clone();
  assert_eq!(via_mut.get_mut("missing"), None);
  *via_mut.get_mut("b").unwrap() = cfg_val!("updated");
  assert_obj(&base, &base_exp);
  assert_obj(&via_mut, &[("a".into(), cfg_val!(1)), ("b".into(), cfg_val!("updated")), ("c".into(), cfg_val!(true)), ("d".into(), cfg_val!([10, 20]))]);
  let mut via_ow = base.clone();
  via_ow.insert("c", cfg_val!(false));
  assert_obj(&base, &base_exp);
  assert_obj(&via_ow, &[("a".into(), cfg_val!(1)), ("b".into(), cfg_val!("two")), ("c".into(), cfg_val!(false)), ("d".into(), cfg_val!([10, 20]))]);
  let (mut grown, mut gexp) = (base.clone(), base_exp.clone());
  for (k, v) in [("e", cfg_val!(5)), ("f", cfg_val!(6)), ("g", cfg_val!(7)), ("h", cfg_val!(8))] {
    grown.insert(k, v.clone());
    gexp.push((k.into(), v));
  }
  assert_obj(&base, &base_exp);
  assert_obj(&grown, &gexp);
  let (mut prom, mut pexp) = (grown.clone(), gexp.clone());
  prom.insert("i", cfg_val!(9));
  pexp.push(("i".into(), cfg_val!(9)));
  assert_obj(&grown, &gexp);
  assert_obj(&prom, &pexp);
  let mut rem = base.clone();
  assert_eq!((rem.remove("missing"), rem.remove("b")), (None, Some(cfg_val!("two"))));
  assert_obj(&base, &base_exp);
  assert_obj(&rem, &[("a".into(), cfg_val!(1)), ("c".into(), cfg_val!(true)), ("d".into(), cfg_val!([10, 20]))]);
  let single = ConfigObject::from_entries(vec![("only".into(), cfg_val!(42))]);
  let mut drained = single.clone();
  assert_eq!(drained.remove("only"), Some(cfg_val!(42)));
  assert_obj(&drained, &[]);
  assert_obj(&single, &[("only".into(), cfg_val!(42))]);
}

#[test]
fn config_value_accessors_cmp_deep_equal_and_postcard() {
  assert_eq!((cfg_val!(null).kind(), cfg_val!(null).is_null(), cfg_val!(true).as_bool()), ("null", true, Some(true)));
  assert_eq!((cfg_val!(42_i64).as_i64(), cfg_val!(42_i64).as_f64(), cfg_val!(1.5_f64).as_f64(), cfg_val!("hi").as_str()), (Some(42), Some(42.0), Some(1.5), Some("hi")));
  let mut root = cfg_val!({ "id" => "svc-1", "name" => "demo", "items" => [{ "port" => 8080 }] });
  assert_eq!((root.spec_id(), root.spec_name()), (Some("svc-1"), Some("demo")));
  assert_eq!(root.get_path(&[PathSegment::Key("items".into()), PathSegment::Index(0), PathSegment::Key("port".into())]), Some(&cfg_val!(8080)));
  assert_eq!(root.get_path(&[PathSegment::Key("items".into()), PathSegment::Index(99)]), None);
  root.set_field("extra", cfg_val!(true));
  assert_eq!(root.get("extra"), Some(&cfg_val!(true)));

  for (i, f, exp) in [
    (0, 0.0, Some(Ordering::Equal)),
    (0, -0.0, Some(Ordering::Equal)),
    (0, f64::NAN, None),
    (i64::MAX, f64::INFINITY, Some(Ordering::Less)),
    (i64::MIN, f64::NEG_INFINITY, Some(Ordering::Greater)),
    (i64::MAX, 9_223_372_036_854_775_808.0, Some(Ordering::Less)),
    (i64::MIN, -9_223_372_036_854_775_808.0, Some(Ordering::Equal)),
    ((1_i64 << 53) + 1, (1_i64 << 53) as f64, Some(Ordering::Greater)),
  ] {
    assert_eq!(cmp_i64_f64(i, f), exp);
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

  let val = cfg_val!({ "null" => null, "bool" => true, "int" => -9_007_199_254_740_991_i64, "float" => std::f64::consts::PI, "str" => "héllo 🚀", "arr" => [1, null] });
  let bytes = postcard::to_allocvec(&val).unwrap();
  assert_eq!(decode_strict::<ConfigValue>(&bytes).unwrap(), val);
  assert_eq!(decode_strict::<ConfigValue>(&[&bytes[..], &[0]].concat()), Err(postcard::Error::DeserializeBadEncoding));
  assert_eq!(decode_strict::<ConfigValue>(&[]), Err(postcard::Error::DeserializeUnexpectedEnd));
  for len in 0..bytes.len() {
    let err = decode_strict::<ConfigValue>(&bytes[..len]).expect_err("truncated prefix must fail");
    assert!(matches!(err, postcard::Error::DeserializeUnexpectedEnd | postcard::Error::DeserializeBadEncoding | postcard::Error::DeserializeBadUtf8));
  }
  assert_eq!(decode_strict::<ConfigValue>(&[99]), Err(postcard::Error::SerdeDeCustom));
  assert_rt(&vec![PathSegment::Key("a".into()), PathSegment::Index(3)]);
  assert_rt(
    &SchemaType::object()
      .field("host", SchemaType::string().non_empty().max_len(64), true)
      .field_with_default("port", SchemaType::integer_range(Some(1), Some(65535)), cfg_val!(8080))
      .with_description("HTTP port")
      .build(),
  );
  assert_rt(&SchemaType::from(cordis_spec::SchemaKind::Object {
    fields: BTreeMap::from([("f".to_owned(), Field::new(SchemaType::boolean(), false).with_default(cfg_val!(false)))]),
    additional: ObjectAdditional::Closed,
    min_properties: None,
    max_properties: None,
    dependent_required: BTreeMap::new(),
    dependent_schemas: BTreeMap::new(),
  }));

  let v_ok = nested_array(128);
  let ok_bytes = postcard::to_allocvec(&v_ok).unwrap();
  assert!(decode_strict::<ConfigValue>(&ok_bytes).is_ok());
  assert_eq!(postcard::to_allocvec(&ConfigValue::Array(vec![v_ok])), Err(postcard::Error::SerdeSerCustom));
  assert_eq!(decode_strict::<ConfigValue>(&[&[5, 1][..], &ok_bytes].concat()), Err(postcard::Error::SerdeDeCustom));
  let s_ok = (0..128).fold(SchemaType::boolean(), |acc, _| acc.optional());
  let s_ok_bytes = postcard::to_allocvec(&s_ok).unwrap();
  assert!(decode_strict::<SchemaType>(&s_ok_bytes).is_ok());
  assert_eq!(postcard::to_allocvec(&s_ok.optional()), Err(postcard::Error::SerdeSerCustom));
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
    Ok(match self.0 {
      Some(v) => SerNode::Variant(v, Box::new(n)),
      None => n,
    })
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
fn human_readable_serializer_and_serde_depth_guards() {
  let bare = Field::new(SchemaType::boolean(), true);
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
              vec![("min", SerNode::I64(0)), ("max", SerNode::Null), ("exclusive_min", SerNode::Null), ("exclusive_max", SerNode::Null), ("multiple_of", SerNode::Null)]
            ))
          )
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
    assert_rt(&Wrap(f));
  }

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

  use std::{
    cell::RefCell,
    sync::{Arc, atomic::AtomicUsize, atomic::Ordering as AtomicOrdering},
  };
  struct SerdeOnTlsDrop(Option<(ConfigValue, SchemaType, Arc<AtomicUsize>)>);
  impl Drop for SerdeOnTlsDrop {
    fn drop(&mut self) {
      if let Some((val, schema, hits)) = self.0.take() {
        assert_rt(&val);
        assert_rt(&schema);
        hits.fetch_add(1, AtomicOrdering::SeqCst);
      }
    }
  }
  thread_local! { static TEARDOWN_SERDE: RefCell<SerdeOnTlsDrop> = const { RefCell::new(SerdeOnTlsDrop(None)) }; }
  let sample_val = cfg_val!({ "nested" => [{ "k" => [1, 2, 3] }, null] });
  let sample_schema = SchemaType::array(SchemaType::boolean()).build().optional();
  let hits = Arc::new(AtomicUsize::new(0));
  for warm in [true, false] {
    let (val, schema, hits) = (sample_val.clone(), sample_schema.clone(), Arc::clone(&hits));
    std::thread::spawn(move || {
      if warm {
        assert_rt(&val);
      }
      TEARDOWN_SERDE.with(|cell| cell.borrow_mut().0 = Some((val, schema, hits)));
    })
    .join()
    .unwrap();
  }
  assert_eq!(hits.load(AtomicOrdering::SeqCst), 2);
}

#[test]
fn config_object_o1_remove_backward_shift_collisions_and_large_scale() {
  // High-load-factor table (22 entries -> 32-slot table, ~69% load, guaranteed probe chains & wrap-around)
  let (mut obj, mut exp) = (ConfigObject::new(), Vec::new());
  for i in 0..22_i64 {
    let k = format!("slot_key_{i:02}");
    obj.insert(k.clone(), cfg_val!(i));
    exp.push((k, cfg_val!(i)));
  }
  assert_obj(&obj, &exp);

  // COW preservation on indexed object: missing key and present key removal
  let snap = obj.clone();
  let mut cow = obj.clone();
  assert_eq!(cow.remove("nonexistent_key"), None);
  assert_obj(&cow, &exp);
  assert_eq!(cow.remove("slot_key_00"), Some(cfg_val!(0)));
  assert_obj(&snap, &exp);
  assert_eq!(cow.get("slot_key_00"), None);
  assert_eq!(cow.get("slot_key_21"), Some(&cfg_val!(21)));

  // Remove first, last, middle, and interleaved entries down across OBJECT_INDEX_THRESHOLD to empty
  let order = [0usize, 21, 10, 1, 19, 5, 14, 2, 18, 7, 13, 3, 17, 8, 12, 4, 16, 9, 11, 6, 15, 20];
  for idx in order {
    let k = format!("slot_key_{idx:02}");
    let pos = exp.iter().position(|(ek, _)| ek == &k).unwrap();
    let expected = if exp.len() > 8 { exp.swap_remove(pos).1 } else { exp.remove(pos).1 };
    assert_eq!(obj.remove(&k), Some(expected));
    assert_eq!(obj.remove(&k), None);
    assert_obj(&obj, &exp);
  }
  assert!(obj.is_empty());

  // Re-insert past threshold, overwrite, remove every even key, then re-insert with new values
  for i in 0..40_i64 {
    let k = format!("re_{i:02}");
    obj.insert(k.clone(), cfg_val!(i));
    exp.push((k, cfg_val!(i)));
  }
  for i in (0..40).step_by(2) {
    let k = format!("re_{i:02}");
    let pos = exp.iter().position(|(ek, _)| ek == &k).unwrap();
    let expected = exp.swap_remove(pos).1;
    assert_eq!(obj.remove(&k), Some(expected));
  }
  assert_obj(&obj, &exp);
  for i in (0..40_i64).step_by(2) {
    let k = format!("re_{i:02}");
    obj.insert(k.clone(), cfg_val!(i + 500));
    exp.push((k, cfg_val!(i + 500)));
  }
  assert_obj(&obj, &exp);

  // Large-object repeated deletion (4,096 keys removed in interleaved stride order — O(n) total)
  const N: usize = 4_096;
  let mut big = ConfigObject::with_capacity(N);
  for i in 0..N {
    big.insert(format!("big_{i:04}"), cfg_val!(i as i64));
  }
  // Stride 157 is coprime to 4096, visiting every index exactly once in scrambled order
  let mut idx = 0usize;
  for step in 0..N {
    let k = format!("big_{idx:04}");
    assert_eq!(big.remove(&k), Some(cfg_val!(idx as i64)));
    assert_eq!(big.get(&k), None);
    if step % 512 == 0 {
      let probe = (idx + 157) % N;
      if step + 1 < N {
        assert_eq!(big.get(&format!("big_{probe:04}")), Some(&cfg_val!(probe as i64)));
      }
    }
    idx = (idx + 157) % N;
  }
  assert!(big.is_empty());
  for i in 0..64_i64 {
    big.insert(format!("post_{i}"), cfg_val!(i));
  }
  assert_eq!((big.len(), big.get("post_0"), big.get("post_63")), (64, Some(&cfg_val!(0)), Some(&cfg_val!(63))));
}

#[test]
fn serde_guard_fails_closed_on_depth_and_node_limits() {
  // Over-depth ConfigValue fails closed on both serialize and deserialize
  let over_depth = nested_array(129);
  assert_eq!(postcard::to_allocvec(&over_depth), Err(postcard::Error::SerdeSerCustom));
  let valid_depth = nested_array(128);
  let valid_bytes = postcard::to_allocvec(&valid_depth).unwrap();
  assert_eq!(decode_strict::<ConfigValue>(&valid_bytes).unwrap(), valid_depth);

  // Over-node SchemaType fails closed on deserialize
  let over_nodes = (0..4_100).fold(SchemaType::object(), |b, i| b.optional_field(&format!("f{i}"), SchemaType::boolean())).build();
  let schema_bytes = postcard::to_allocvec(&over_nodes).unwrap();
  assert_eq!(postcard::from_bytes::<SchemaType>(&schema_bytes), Err(postcard::Error::SerdeDeCustom));

  // Guard state remains clean after failed deserialization
  let ok_schema = SchemaType::array(SchemaType::integer()).contains(SchemaType::integer_range(Some(1), None)).min_contains(1).max_contains(3).build();
  assert_rt(&ok_schema);
}

#[test]
fn deep_equal_bounded_stack_and_deep_heap_fallback() {
  // Flat arrays and reordered objects (both linear and hash-indexed > 8 keys)
  assert!(deep_equal(&cfg_val!([1, 2.0, "a", true, null]), &cfg_val!([1.0, 2, "a", true, null])));
  assert!(!deep_equal(&cfg_val!([1, 2, 3]), &cfg_val!([1, 2, 4])));
  assert!(deep_equal(&cfg_val!({ "a" => 1, "b" => 2 }), &cfg_val!({ "b" => 2.0, "a" => 1 })));
  assert!(!deep_equal(&cfg_val!({ "a" => 1, "b" => 2 }), &cfg_val!({ "b" => 3, "a" => 1 })));

  let mut obj_a = ConfigObject::new();
  let mut obj_b = ConfigObject::new();
  for i in 0..16 {
    obj_a.insert(format!("k{i}"), cfg_val!(i as i64));
  }
  for i in (0..16).rev() {
    obj_b.insert(format!("k{i}"), cfg_val!(i as f64));
  }
  assert_eq!(obj_a, obj_b);
  assert!(deep_equal(&ConfigValue::Object(obj_a.clone()), &ConfigValue::Object(obj_b.clone())));
  obj_b.insert("k7", cfg_val!(999));
  assert_ne!(obj_a, obj_b);

  // Deeply nested arrays beyond INLINE_EQ_DEPTH (500 levels) transition to heap fallback without stack overflow
  let deep_a = nested_array(500);
  let deep_b = nested_array(500);
  assert!(deep_equal(&deep_a, &deep_b));
  assert_eq!(deep_a, deep_b);

  let mut deep_diff = cfg_val!(99);
  for _ in 0..500 {
    deep_diff = ConfigValue::Array(vec![deep_diff]);
  }
  assert!(!deep_equal(&deep_a, &deep_diff));

  // Deeply nested objects beyond INLINE_EQ_DEPTH (200 levels)
  let build_nested_obj = |leaf: ConfigValue| {
    let mut cur = leaf;
    for _ in 0..200 {
      cur = ConfigValue::object(vec![("n".into(), cur)]);
    }
    cur
  };
  let dobj_a = build_nested_obj(cfg_val!(42));
  let dobj_b = build_nested_obj(cfg_val!(42.0));
  let dobj_c = build_nested_obj(cfg_val!(43));
  assert!(deep_equal(&dobj_a, &dobj_b));
  assert!(!deep_equal(&dobj_a, &dobj_c));
}
