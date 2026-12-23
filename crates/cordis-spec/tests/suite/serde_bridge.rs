use std::collections::{BTreeMap, HashMap};

use cordis_spec::{ConfigSerdeError, ConfigValue, ResolveError, Schema, SchemaType, from_config_value, from_config_value_ref, to_config_value};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Primitives {
  b: bool,
  i8v: i8,
  i16v: i16,
  i32v: i32,
  i64v: i64,
  i128v: i128,
  u8v: u8,
  u16v: u16,
  u32v: u32,
  u64v: u64,
  u128v: u128,
  f32v: f32,
  f64v: f64,
  ch: char,
  s: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct UnitStruct;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NewtypeStruct(u32);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TupleStruct(String, i32, bool);

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
enum KeyEnum {
  Alpha,
  Beta,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum ExternalEnum {
  Unit,
  Newtype(String),
  Tuple(i32, bool),
  Struct { host: String, port: u16 },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind")]
enum InternalEnum {
  Ping,
  Connect { host: String, port: u16 },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", content = "c")]
enum AdjacentEnum {
  Empty,
  Pair(String, i32),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
enum UntaggedEnum {
  Int(i64),
  Float(f64),
  Text(String),
  Obj { flag: bool },
}

#[test]
fn roundtrip_all_primitives() {
  let src = Primitives {
    b: true,
    i8v: i8::MIN,
    i16v: i16::MIN,
    i32v: i32::MIN,
    i64v: i64::MIN,
    i128v: i64::MAX as i128,
    u8v: u8::MAX,
    u16v: u16::MAX,
    u32v: u32::MAX,
    u64v: i64::MAX as u64,
    u128v: i64::MAX as u128,
    f32v: 1.5,
    f64v: std::f64::consts::PI,
    ch: '🚀',
    s: "hello cordis".into(),
  };

  let val = to_config_value(&src).expect("serialize primitives");
  let decoded_ref: Primitives = from_config_value_ref(&val).expect("deserialize ref");
  let decoded_owned: Primitives = from_config_value(val).expect("deserialize owned");
  assert_eq!(decoded_ref, src);
  assert_eq!(decoded_owned, src);
}

#[test]
fn roundtrip_options_units_newtypes_tuples_and_seqs() {
  #[derive(Debug, PartialEq, Serialize, Deserialize)]
  struct Container {
    some: Option<i32>,
    none: Option<i32>,
    unit: (),
    unit_s: UnitStruct,
    newtype: NewtypeStruct,
    tuple: (String, i64, bool),
    tuple_s: TupleStruct,
    list: Vec<Option<String>>,
  }

  let src = Container {
    some: Some(-42),
    none: None,
    unit: (),
    unit_s: UnitStruct,
    newtype: NewtypeStruct(77),
    tuple: ("ok".into(), 9, false),
    tuple_s: TupleStruct("ts".into(), -3, true),
    list: vec![Some("a".into()), None, Some("b".into())],
  };

  let val = to_config_value(&src).expect("serialize container");
  assert_eq!(val.get("none"), Some(&ConfigValue::Null));
  assert_eq!(val.get("unit"), Some(&ConfigValue::Null));
  assert_eq!(val.get("newtype"), Some(&ConfigValue::Int(77)));

  let decoded_ref: Container = from_config_value_ref(&val).expect("deserialize ref");
  let decoded_owned: Container = from_config_value(val).expect("deserialize owned");
  assert_eq!(decoded_ref, src);
  assert_eq!(decoded_owned, src);
}

#[test]
fn roundtrip_maps_with_scalar_and_enum_keys() {
  let mut str_map = BTreeMap::new();
  str_map.insert("a".to_string(), 1_i32);
  str_map.insert("b".to_string(), 2_i32);
  let val = to_config_value(&str_map).expect("serialize BTreeMap<String, i32>");
  assert_eq!(from_config_value_ref::<BTreeMap<String, i32>>(&val).unwrap(), str_map);
  assert_eq!(from_config_value::<BTreeMap<String, i32>>(val).unwrap(), str_map);

  let mut int_map = BTreeMap::new();
  int_map.insert(-5_i32, "neg".to_string());
  int_map.insert(42_i32, "pos".to_string());
  let val = to_config_value(&int_map).expect("serialize BTreeMap<i32, String>");
  assert_eq!(from_config_value_ref::<BTreeMap<i32, String>>(&val).unwrap(), int_map);
  assert_eq!(from_config_value::<BTreeMap<i32, String>>(val).unwrap(), int_map);

  let mut enum_map = HashMap::new();
  enum_map.insert(KeyEnum::Alpha, true);
  enum_map.insert(KeyEnum::Beta, false);
  let val = to_config_value(&enum_map).expect("serialize HashMap<KeyEnum, bool>");
  assert_eq!(from_config_value_ref::<HashMap<KeyEnum, bool>>(&val).unwrap(), enum_map);
  assert_eq!(from_config_value::<HashMap<KeyEnum, bool>>(val).unwrap(), enum_map);

  // Non-scalar map keys must fail cleanly.
  let mut bad_map = BTreeMap::new();
  bad_map.insert(vec![1_i32, 2], "nope");
  assert!(to_config_value(&bad_map).is_err());
}

#[test]
fn roundtrip_all_enum_representations() {
  let externals = vec![ExternalEnum::Unit, ExternalEnum::Newtype("hello".into()), ExternalEnum::Tuple(-7, true), ExternalEnum::Struct { host: "127.0.0.1".into(), port: 8080 }];
  let val = to_config_value(&externals).expect("serialize ExternalEnum");
  assert_eq!(from_config_value_ref::<Vec<ExternalEnum>>(&val).unwrap(), externals);
  assert_eq!(from_config_value::<Vec<ExternalEnum>>(val).unwrap(), externals);

  let internals = vec![InternalEnum::Ping, InternalEnum::Connect { host: "example.com".into(), port: 443 }];
  let val = to_config_value(&internals).expect("serialize InternalEnum");
  assert_eq!(from_config_value_ref::<Vec<InternalEnum>>(&val).unwrap(), internals);
  assert_eq!(from_config_value::<Vec<InternalEnum>>(val).unwrap(), internals);

  let adjacents = vec![AdjacentEnum::Empty, AdjacentEnum::Pair("k".into(), 99)];
  let val = to_config_value(&adjacents).expect("serialize AdjacentEnum");
  assert_eq!(from_config_value_ref::<Vec<AdjacentEnum>>(&val).unwrap(), adjacents);
  assert_eq!(from_config_value::<Vec<AdjacentEnum>>(val).unwrap(), adjacents);

  let untagged = vec![UntaggedEnum::Int(7), UntaggedEnum::Float(2.5), UntaggedEnum::Text("hi".into()), UntaggedEnum::Obj { flag: true }];
  let val = to_config_value(&untagged).expect("serialize UntaggedEnum");
  assert_eq!(from_config_value_ref::<Vec<UntaggedEnum>>(&val).unwrap(), untagged);
  assert_eq!(from_config_value::<Vec<UntaggedEnum>>(val).unwrap(), untagged);
}

#[test]
fn supports_zero_copy_borrowed_deserialization() {
  #[derive(Debug, PartialEq, Deserialize)]
  struct Borrowed<'a> {
    name: &'a str,
    tags: Vec<&'a str>,
    labels: BTreeMap<&'a str, &'a str>,
  }

  let val = ConfigValue::object(vec![
    ("name".into(), ConfigValue::String("cordis".into())),
    ("tags".into(), ConfigValue::Array(vec![ConfigValue::String("fast".into()), ConfigValue::String("wasm".into())])),
    ("labels".into(), ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into()))])),
  ]);

  let borrowed: Borrowed<'_> = from_config_value_ref(&val).expect("borrowed deserialize");
  assert_eq!(borrowed.name, "cordis");
  assert_eq!(borrowed.tags, vec!["fast", "wasm"]);
  assert_eq!(borrowed.labels.get("env"), Some(&"prod"));

  // Confirm pointer identity (true zero-copy borrow into ConfigValue::String).
  let src_name = val.get("name").and_then(ConfigValue::as_str).unwrap();
  assert_eq!(borrowed.name.as_ptr(), src_name.as_ptr());
}

#[test]
fn supports_bytes_and_struct_flatten() {
  #[derive(Debug, PartialEq, Serialize, Deserialize)]
  struct Extra {
    region: String,
  }
  #[derive(Debug, PartialEq, Serialize, Deserialize)]
  struct Flattened {
    id: u32,
    #[serde(flatten)]
    extra: Extra,
  }

  let src = Flattened { id: 10, extra: Extra { region: "us-west".into() } };
  let val = to_config_value(&src).expect("serialize flattened");
  assert_eq!(val.get("region"), Some(&ConfigValue::String("us-west".into())));
  assert_eq!(from_config_value_ref::<Flattened>(&val).unwrap(), src);
  assert_eq!(from_config_value::<Flattened>(val).unwrap(), src);

  // Explicit byte array round-trip via custom Serialize/Deserialize using serialize_bytes / deserialize_byte_buf.
  struct RawBytes(Vec<u8>);
  impl Serialize for RawBytes {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      s.serialize_bytes(&self.0)
    }
  }
  impl<'de> Deserialize<'de> for RawBytes {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      struct V;
      impl serde::de::Visitor<'_> for V {
        type Value = RawBytes;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
          f.write_str("bytes")
        }
        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
          Ok(RawBytes(v.to_vec()))
        }
        fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
          Ok(RawBytes(v))
        }
      }
      d.deserialize_byte_buf(V)
    }
  }

  let bytes_val = to_config_value(&RawBytes(vec![0, 127, 255])).expect("serialize bytes");
  assert_eq!(from_config_value_ref::<RawBytes>(&bytes_val).unwrap().0, vec![0, 127, 255]);
  assert_eq!(from_config_value::<RawBytes>(bytes_val).unwrap().0, vec![0, 127, 255]);
  assert_eq!(from_config_value_ref::<RawBytes>(&ConfigValue::String("hi".into())).unwrap().0, b"hi");
}

#[test]
fn numeric_boundaries_and_error_cases() {
  // Serializer overflow checks
  assert!(to_config_value(&u64::MAX).is_err());
  assert!(to_config_value(&(i64::MAX as u64 + 1)).is_err());
  assert!(to_config_value(&i128::MAX).is_err());
  assert!(to_config_value(&i128::MIN).is_err());
  assert!(to_config_value(&u128::MAX).is_err());
  assert_eq!(to_config_value(&(i64::MAX as u64)).unwrap(), ConfigValue::Int(i64::MAX));
  assert_eq!(to_config_value(&(i64::MIN as i128)).unwrap(), ConfigValue::Int(i64::MIN));

  // Deserializer integer range checks
  assert!(from_config_value::<u8>(ConfigValue::Int(-1)).is_err());
  assert!(from_config_value::<u8>(ConfigValue::Int(256)).is_err());
  assert!(from_config_value::<i8>(ConfigValue::Int(128)).is_err());
  assert!(from_config_value::<i8>(ConfigValue::Int(-129)).is_err());
  assert!(from_config_value::<u64>(ConfigValue::Int(-1)).is_err());

  // Whole-number finite float -> integer works; fractional / non-finite / out-of-range fail.
  assert_eq!(from_config_value::<u16>(ConfigValue::Float(42.0)).unwrap(), 42);
  assert_eq!(from_config_value::<u16>(ConfigValue::Float(-0.0)).unwrap(), 0);
  assert!(from_config_value::<u16>(ConfigValue::Float(1.5)).is_err());
  assert!(from_config_value::<i64>(ConfigValue::Float(f64::NAN)).is_err());
  assert!(from_config_value::<i64>(ConfigValue::Float(f64::INFINITY)).is_err());
  assert!(from_config_value::<i64>(ConfigValue::Float(f64::NEG_INFINITY)).is_err());
  assert!(from_config_value::<i64>(ConfigValue::Float(1e30)).is_err());

  // Int -> float conversion
  assert_eq!(from_config_value::<f64>(ConfigValue::Int(42)).unwrap(), 42.0);
  assert_eq!(from_config_value::<f32>(ConfigValue::Int(-3)).unwrap(), -3.0);

  // Char errors
  assert!(from_config_value::<char>(ConfigValue::String(String::new())).is_err());
  assert!(from_config_value::<char>(ConfigValue::String("ab".into())).is_err());
  assert!(from_config_value::<char>(ConfigValue::Int(65)).is_err());

  // Enum errors
  assert!(from_config_value::<ExternalEnum>(ConfigValue::object(vec![])).is_err());
  assert!(from_config_value::<ExternalEnum>(ConfigValue::object(vec![("Unit".into(), ConfigValue::Null), ("Other".into(), ConfigValue::Null)])).is_err());
  assert!(from_config_value::<ExternalEnum>(ConfigValue::String("Newtype".into())).is_err());
  assert!(from_config_value::<ExternalEnum>(ConfigValue::Int(1)).is_err());

  // Type mismatch & error Display/message
  let err: ConfigSerdeError = from_config_value::<bool>(ConfigValue::String("true".into())).unwrap_err();
  assert!(err.message().contains("expected boolean"));
  assert_eq!(err.to_string(), err.message());
}

#[test]
fn schema_resolve_typed_applies_defaults_and_reports_errors() {
  #[derive(Debug, PartialEq, Deserialize)]
  #[serde(rename_all = "camelCase")]
  struct RetryCfg {
    max_retries: u32,
    backoff: f64,
  }
  #[derive(Debug, PartialEq, Deserialize)]
  struct ServerCfg {
    host: String,
    port: u16,
    retry: RetryCfg,
    tags: Vec<String>,
    optional_note: Option<String>,
  }

  let retry_schema = SchemaType::object()
    .field_with_default("maxRetries", u32::schema(), ConfigValue::Int(3))
    .field_with_default("backoff", SchemaType::Number { min: Some(1.0), max: None, integer: false }, ConfigValue::Float(1.5))
    .build();
  let schema = SchemaType::object()
    .field_with_default("host", String::schema(), ConfigValue::String("127.0.0.1".into()))
    .field("port", u16::schema(), true)
    .field_with_default("retry", retry_schema, ConfigValue::object(vec![]))
    .field_with_default("tags", Vec::<String>::schema(), ConfigValue::Array(vec![]))
    .field("optional_note", Option::<String>::schema(), false)
    .build();

  let input = ConfigValue::object(vec![("port".into(), ConfigValue::Int(8080))]);
  let cfg: ServerCfg = schema.resolve_typed(&input).expect("resolve_typed valid config");
  assert_eq!(cfg, ServerCfg { host: "127.0.0.1".into(), port: 8080, retry: RetryCfg { max_retries: 3, backoff: 1.5 }, tags: vec![], optional_note: None });

  // Unit schema resolves both Null and empty Object to ().
  let unit_schema = <()>::schema();
  assert_eq!(unit_schema.resolve_typed::<()>(&ConfigValue::Null).unwrap(), ());
  assert_eq!(unit_schema.resolve_typed::<()>(&ConfigValue::object(vec![])).unwrap(), ());

  // Schema validation error returns ResolveError::Schema.
  let schema_err = schema.resolve_typed::<ServerCfg>(&ConfigValue::object(vec![("port".into(), ConfigValue::Int(-1))])).unwrap_err();
  assert!(matches!(schema_err, ResolveError::Schema(ref errs) if errs.iter().any(|e| e.path == "$.port")));
  assert!(schema_err.to_string().contains("$.port"));

  // Deserialization mismatch after schema passes returns ResolveError::Serde.
  let serde_err = SchemaType::Any.resolve_typed::<u16>(&ConfigValue::String("not-a-number".into())).unwrap_err();
  assert!(matches!(serde_err, ResolveError::Serde(_)));
  assert!(serde_err.to_string().contains("expected u16"));
}
