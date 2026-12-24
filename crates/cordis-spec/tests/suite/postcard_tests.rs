use cordis_spec::schema::SchemaType;
use cordis_spec::value::{ConfigValue, PathSegment};
use serde::de::DeserializeOwned;

fn decode_strict<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
  let (value, trailing) = postcard::take_from_bytes(bytes)?;
  if !trailing.is_empty() {
    return Err(postcard::Error::DeserializeBadEncoding);
  }
  Ok(value)
}

#[test]
fn postcard_roundtrip_all_config_value_variants() {
  let val = ConfigValue::object(vec![
    ("null".into(), ConfigValue::Null),
    ("bool_t".into(), ConfigValue::Bool(true)),
    ("bool_f".into(), ConfigValue::Bool(false)),
    ("int_zero".into(), ConfigValue::Int(0)),
    ("int_pos".into(), ConfigValue::Int(9_007_199_254_740_991)),
    ("int_neg".into(), ConfigValue::Int(-9_007_199_254_740_991)),
    ("float".into(), ConfigValue::Float(std::f64::consts::PI)),
    ("string".into(), ConfigValue::String("héllo 🚀".into())),
    ("array".into(), ConfigValue::Array(vec![ConfigValue::Int(-1), ConfigValue::String("x".into()), ConfigValue::Null])),
  ]);

  let bytes = postcard::to_allocvec(&val).expect("encode ConfigValue");
  let decoded: ConfigValue = decode_strict(&bytes).expect("decode ConfigValue");
  assert_eq!(val, decoded);
}

#[test]
fn postcard_roundtrip_path_segments() {
  let path = vec![PathSegment::Index(0), PathSegment::Key("config".into()), PathSegment::Key("hosts".into()), PathSegment::Index(128)];
  let bytes = postcard::to_allocvec(&path).expect("encode PathSegment");
  let decoded: Vec<PathSegment> = decode_strict(&bytes).expect("decode PathSegment");
  assert_eq!(path, decoded);
}

#[test]
fn postcard_strict_decode_rejects_trailing_bytes() {
  let val = ConfigValue::object(vec![("host".into(), ConfigValue::String("localhost".into())), ("port".into(), ConfigValue::Int(8080))]);
  let valid = postcard::to_allocvec(&val).expect("encode ConfigValue");
  let decoded: ConfigValue = decode_strict(&valid).expect("decode valid frame");
  assert_eq!(val, decoded);

  // Single trailing byte
  let mut one_extra = valid.clone();
  one_extra.push(0x00);
  assert_eq!(decode_strict::<ConfigValue>(&one_extra), Err(postcard::Error::DeserializeBadEncoding));

  // Multiple trailing bytes
  let mut multi_extra = valid.clone();
  multi_extra.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
  assert_eq!(decode_strict::<ConfigValue>(&multi_extra), Err(postcard::Error::DeserializeBadEncoding));

  // Two concatenated valid frames
  let mut concatenated = valid.clone();
  concatenated.extend_from_slice(&valid);
  assert_eq!(decode_strict::<ConfigValue>(&concatenated), Err(postcard::Error::DeserializeBadEncoding));
}

#[test]
fn postcard_strict_decode_rejects_empty_input() {
  assert_eq!(decode_strict::<ConfigValue>(&[]), Err(postcard::Error::DeserializeUnexpectedEnd));
  assert_eq!(decode_strict::<PathSegment>(&[]), Err(postcard::Error::DeserializeUnexpectedEnd));
  assert_eq!(decode_strict::<SchemaType>(&[]), Err(postcard::Error::DeserializeUnexpectedEnd));
}

#[test]
fn postcard_strict_decode_rejects_truncated_frames() {
  let val = ConfigValue::object(vec![
    ("host".into(), ConfigValue::String("localhost".into())),
    ("port".into(), ConfigValue::Int(8080)),
    ("ratio".into(), ConfigValue::Float(1.25)),
    ("nested".into(), ConfigValue::Array(vec![ConfigValue::Bool(true), ConfigValue::Int(42)])),
  ]);
  let val_bytes = postcard::to_allocvec(&val).expect("encode ConfigValue");
  assert_eq!(decode_strict::<ConfigValue>(&val_bytes), Ok(val));
  for len in 0..val_bytes.len() {
    assert!(decode_strict::<ConfigValue>(&val_bytes[..len]).is_err(), "expected truncated ConfigValue prefix of len {len}/{} to fail", val_bytes.len());
  }

  let path = vec![PathSegment::Key("service".into()), PathSegment::Index(1024), PathSegment::Key("endpoint".into())];
  let path_bytes = postcard::to_allocvec(&path).expect("encode Vec<PathSegment>");
  assert_eq!(decode_strict::<Vec<PathSegment>>(&path_bytes), Ok(path));
  for len in 0..path_bytes.len() {
    assert!(decode_strict::<Vec<PathSegment>>(&path_bytes[..len]).is_err(), "expected truncated PathSegment prefix of len {len}/{} to fail", path_bytes.len());
  }

  let str_schema = || SchemaType::String { min_len: None, max_len: None, one_of: None };
  let schema = SchemaType::object().field("host", str_schema(), true).field("port", SchemaType::Integer { min: Some(0), max: Some(65535) }, false).build();
  let schema_bytes = postcard::to_allocvec(&schema).expect("encode SchemaType");
  assert_eq!(decode_strict::<SchemaType>(&schema_bytes), Ok(schema));
  for len in 0..schema_bytes.len() {
    assert!(decode_strict::<SchemaType>(&schema_bytes[..len]).is_err(), "expected truncated SchemaType prefix of len {len}/{} to fail", schema_bytes.len());
  }
}

#[test]
fn postcard_strict_decode_rejects_corrupted_and_malformed_bytes() {
  // Invalid enum discriminants (ConfigValue has 7 variants: 0..=6; PathSegment has 2: 0..=1).
  assert_eq!(decode_strict::<ConfigValue>(&[7]), Err(postcard::Error::SerdeDeCustom));
  assert_eq!(decode_strict::<ConfigValue>(&[0x7f]), Err(postcard::Error::SerdeDeCustom));
  assert_eq!(decode_strict::<PathSegment>(&[2]), Err(postcard::Error::SerdeDeCustom));

  // Unterminated varints.
  assert_eq!(decode_strict::<ConfigValue>(&[0x80]), Err(postcard::Error::DeserializeUnexpectedEnd));
  assert_eq!(decode_strict::<ConfigValue>(&[0x80, 0x80, 0x80]), Err(postcard::Error::DeserializeUnexpectedEnd));

  // Overflowing varints (more continuation bytes than fit in u32/u64).
  assert_eq!(decode_strict::<ConfigValue>(&[0x80; 11]), Err(postcard::Error::DeserializeBadVarint));
  assert_eq!(decode_strict::<u64>(&[0xff; 11]), Err(postcard::Error::DeserializeBadVarint));

  // Invalid UTF-8 in ConfigValue::String (variant 4) and PathSegment::Key (variant 0).
  assert_eq!(decode_strict::<ConfigValue>(&[4, 2, 0xff, 0xfe]), Err(postcard::Error::DeserializeBadUtf8));
  assert_eq!(decode_strict::<PathSegment>(&[0, 2, 0xc0, 0xaf]), Err(postcard::Error::DeserializeBadUtf8));

  // Invalid boolean byte in ConfigValue::Bool (variant 1; valid values are 0 or 1).
  assert_eq!(decode_strict::<ConfigValue>(&[1, 2]), Err(postcard::Error::DeserializeBadBool));
}

#[test]
fn postcard_roundtrip_exact_numeric_bounds() {
  let pow53_plus_1: i64 = (1_i64 << 53) + 1;
  let schema = SchemaType::object()
    .field("id", SchemaType::Integer { min: Some(i64::MIN), max: Some(i64::MAX) }, true)
    .field("offset", SchemaType::Integer { min: Some(isize::MIN as i64), max: Some(isize::MAX as i64) }, false)
    .field("count", SchemaType::Integer { min: Some(0), max: Some(i64::MAX) }, true)
    .field("size", SchemaType::Integer { min: Some(0), max: Some(i64::MAX) }, false)
    .field("exact_odd", SchemaType::Integer { min: Some(pow53_plus_1), max: Some(pow53_plus_1) }, true)
    .field("ratio", SchemaType::Number { min: Some(0.5), max: Some(9_007_199_254_740_992.0), integer: false }, false)
    .build();

  let bytes = postcard::to_allocvec(&schema).expect("encode SchemaType with exact numeric bounds");
  let decoded: SchemaType = decode_strict(&bytes).expect("decode SchemaType with exact numeric bounds");
  assert_eq!(decoded, schema);

  let valid = ConfigValue::object(vec![
    ("id".into(), ConfigValue::Int(i64::MAX)),
    ("count".into(), ConfigValue::Int(i64::MAX)),
    ("exact_odd".into(), ConfigValue::Int(pow53_plus_1)),
    ("ratio".into(), ConfigValue::Int(1_i64 << 53)),
  ]);
  assert!(decoded.validate(&valid).is_ok());

  for (field, bad_val) in
    [("id", ConfigValue::Float(9_223_372_036_854_775_808.0)), ("count", ConfigValue::Int(-1)), ("exact_odd", ConfigValue::Int(1_i64 << 53)), ("ratio", ConfigValue::Int(pow53_plus_1))]
  {
    let mut obj = valid.clone();
    obj.set_field(field, bad_val);
    let err = decoded.validate(&obj).unwrap_err();
    assert_eq!(err.path, format!("$.{field}"));
  }
}

#[test]
fn postcard_strict_decode_rejects_spoofed_huge_length_prefixes_without_oom() {
  use cordis_spec::value::ConfigObject;

  // LEB128 varint encoding for u64::MAX (0xff * 9 + 0x01) and u32::MAX (0xff * 4 + 0x0f).
  const VARINT_U64_MAX: &[u8] = &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
  const VARINT_U32_MAX: &[u8] = &[0xff, 0xff, 0xff, 0xff, 0x0f];

  for huge_len in [VARINT_U32_MAX, VARINT_U64_MAX] {
    // ConfigValue::String (variant 4), ConfigValue::Array (variant 5), ConfigValue::Object (variant 6)
    for variant in [4u8, 5u8, 6u8] {
      let mut frame = vec![variant];
      frame.extend_from_slice(huge_len);
      assert_eq!(decode_strict::<ConfigValue>(&frame), Err(postcard::Error::DeserializeUnexpectedEnd));
    }

    // ConfigObject (serialized as Vec<(String, ConfigValue)>)
    assert_eq!(decode_strict::<ConfigObject>(huge_len), Err(postcard::Error::DeserializeUnexpectedEnd));

    // SchemaType::Object (variant 4, BTreeMap<String, Field>) and SchemaType::Union (variant 5, Vec<SchemaType>)
    for variant in [4u8, 5u8] {
      let mut frame = vec![variant];
      frame.extend_from_slice(huge_len);
      assert_eq!(decode_strict::<SchemaType>(&frame), Err(postcard::Error::DeserializeUnexpectedEnd));
    }
  }
}
