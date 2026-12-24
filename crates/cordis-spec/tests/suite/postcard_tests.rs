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

fn drop_config_value_iteratively(root: ConfigValue) {
  let mut stack = vec![root];
  while let Some(val) = stack.pop() {
    match val {
      ConfigValue::Array(items) => stack.extend(items),
      ConfigValue::Object(obj) => stack.extend(obj.into_entries().into_iter().map(|(_, v)| v)),
      _ => {}
    }
  }
}

fn drop_schema_iteratively(root: SchemaType) {
  let mut stack = vec![root];
  while let Some(s) = stack.pop() {
    match s {
      SchemaType::Array { items, .. } | SchemaType::BoundedArray { items, .. } => stack.push(*items),
      SchemaType::Optional { inner } => stack.push(*inner),
      SchemaType::Map { values } => stack.push(*values),
      SchemaType::Union { variants } => stack.extend(variants),
      SchemaType::Object { fields, .. } => {
        for (_, f) in fields {
          stack.push(f.schema);
          if let Some(def) = f.default {
            drop_config_value_iteratively(def);
          }
        }
      }
      _ => {}
    }
  }
}

#[test]
fn postcard_decode_rejects_deeply_nested_config_value_and_config_object_without_stack_overflow() {
  use cordis_spec::schema::MAX_SCHEMA_DEPTH;
  use cordis_spec::value::ConfigObject;

  // ConfigValue::Array (variant 5, len 1) repeated `depth` times + ConfigValue::Null (variant 0).
  let nested_cv_array = |depth: usize| {
    let mut buf = Vec::with_capacity(depth * 2 + 1);
    for _ in 0..depth {
      buf.extend_from_slice(&[5, 1]);
    }
    buf.push(0);
    buf
  };

  // ConfigValue::Object (variant 6, len 1, key "a") repeated `depth` times + ConfigValue::Null (0).
  let nested_cv_object = |depth: usize| {
    let mut buf = Vec::with_capacity(depth * 4 + 1);
    for _ in 0..depth {
      buf.extend_from_slice(&[6, 1, 1, b'a']);
    }
    buf.push(0);
    buf
  };

  // Bare ConfigObject (len 1, key "a", then ConfigValue::Object...) repeated `depth` times + Null (0).
  let nested_bare_object = |depth: usize| {
    let mut buf = Vec::with_capacity(depth * 4);
    buf.extend_from_slice(&[1, 1, b'a']);
    for _ in 1..depth {
      buf.extend_from_slice(&[6, 1, 1, b'a']);
    }
    buf.push(0);
    buf
  };

  // Exact MAX_SCHEMA_DEPTH succeeds.
  assert!(decode_strict::<ConfigValue>(&nested_cv_array(MAX_SCHEMA_DEPTH)).is_ok());
  assert!(decode_strict::<ConfigValue>(&nested_cv_object(MAX_SCHEMA_DEPTH)).is_ok());
  assert!(decode_strict::<ConfigObject>(&nested_bare_object(MAX_SCHEMA_DEPTH)).is_ok());

  // Exceeding MAX_SCHEMA_DEPTH (including adversarial depth 512) rejects cleanly without stack overflow.
  for depth in [MAX_SCHEMA_DEPTH + 1, MAX_SCHEMA_DEPTH + 512] {
    assert_eq!(decode_strict::<ConfigValue>(&nested_cv_array(depth)), Err(postcard::Error::SerdeDeCustom));
    assert_eq!(decode_strict::<ConfigValue>(&nested_cv_object(depth)), Err(postcard::Error::SerdeDeCustom));
    assert_eq!(decode_strict::<ConfigObject>(&nested_bare_object(depth)), Err(postcard::Error::SerdeDeCustom));
  }
}

#[test]
fn postcard_decode_rejects_deeply_nested_schema_type_and_field_without_stack_overflow() {
  use cordis_spec::schema::{Field, MAX_SCHEMA_DEPTH};

  // SchemaType::Optional (variant 6) repeated `depth` times + SchemaType::Boolean (variant 0).
  let nested_optional = |depth: usize| {
    let mut buf = vec![6; depth];
    buf.push(0);
    buf
  };

  // SchemaType::Array (variant 3, items, max_items = None (0))
  let nested_array = |depth: usize| {
    let mut buf = Vec::with_capacity(depth * 2 + 1);
    buf.resize(depth, 3);
    buf.push(0);
    buf.resize(depth * 2 + 1, 0);
    buf
  };

  // SchemaType::Union (variant 5, len 1) repeated `depth` times + SchemaType::Boolean (0).
  let nested_union = |depth: usize| {
    let mut buf = Vec::with_capacity(depth * 2 + 1);
    for _ in 0..depth {
      buf.extend_from_slice(&[5, 1]);
    }
    buf.push(0);
    buf
  };

  // SchemaType::Object (variant 4, map len 1, key "a", Field { schema, required: false, default: None, description: None }, strict: true).
  let nested_object_schema = |depth: usize| {
    let mut buf = Vec::new();
    for _ in 0..depth {
      buf.extend_from_slice(&[4, 1, 1, b'a']);
    }
    buf.push(0); // SchemaType::Boolean leaf
    for _ in 0..depth {
      // Field tail: required=false(0), default=None(0), description=None(0); then Object strict=true(1)
      buf.extend_from_slice(&[0, 0, 0, 1]);
    }
    buf
  };

  // Field with deeply nested `schema` (Optional chain) and Field with deeply nested `default` (ConfigValue::Array chain).
  let field_with_deep_schema = |depth: usize| {
    let mut buf = nested_optional(depth);
    buf.extend_from_slice(&[1, 0, 0]); // required=true, default=None, description=None
    buf
  };
  let field_with_deep_default = |depth: usize| {
    let mut buf = vec![0, 0, 1]; // schema=Boolean, required=false, default=Some(...)
    for _ in 0..depth {
      buf.extend_from_slice(&[5, 1]); // ConfigValue::Array len 1
    }
    buf.push(0); // ConfigValue::Null
    buf.push(0); // description=None
    buf
  };

  // Exact MAX_SCHEMA_DEPTH succeeds.
  assert!(decode_strict::<SchemaType>(&nested_optional(MAX_SCHEMA_DEPTH)).is_ok());
  assert!(decode_strict::<SchemaType>(&nested_array(MAX_SCHEMA_DEPTH)).is_ok());
  assert!(decode_strict::<SchemaType>(&nested_union(MAX_SCHEMA_DEPTH)).is_ok());
  assert!(decode_strict::<SchemaType>(&nested_object_schema(MAX_SCHEMA_DEPTH)).is_ok());
  assert!(decode_strict::<Field>(&field_with_deep_schema(MAX_SCHEMA_DEPTH)).is_ok());
  assert!(decode_strict::<Field>(&field_with_deep_default(MAX_SCHEMA_DEPTH)).is_ok());

  // Exceeding MAX_SCHEMA_DEPTH rejects cleanly without stack overflow.
  for depth in [MAX_SCHEMA_DEPTH + 1, MAX_SCHEMA_DEPTH + 512] {
    assert_eq!(decode_strict::<SchemaType>(&nested_optional(depth)), Err(postcard::Error::SerdeDeCustom));
    assert_eq!(decode_strict::<SchemaType>(&nested_array(depth)), Err(postcard::Error::SerdeDeCustom));
    assert_eq!(decode_strict::<SchemaType>(&nested_union(depth)), Err(postcard::Error::SerdeDeCustom));
    assert_eq!(decode_strict::<SchemaType>(&nested_object_schema(depth)), Err(postcard::Error::SerdeDeCustom));
    assert_eq!(decode_strict::<Field>(&field_with_deep_schema(depth)), Err(postcard::Error::SerdeDeCustom));
    assert_eq!(decode_strict::<Field>(&field_with_deep_default(depth)), Err(postcard::Error::SerdeDeCustom));
  }
}

#[test]
fn serialize_enforces_max_schema_depth_for_config_value_object_untagged_schema_and_field() {
  use cordis_spec::schema::{Field, MAX_SCHEMA_DEPTH};
  use cordis_spec::value::{ConfigObject, UntaggedConfigValue};

  let build_arr = |depth: usize| {
    let mut v = ConfigValue::Null;
    for _ in 0..depth {
      v = ConfigValue::Array(vec![v]);
    }
    v
  };
  let build_obj = |depth: usize| {
    let mut v = ConfigValue::Null;
    for _ in 0..depth {
      v = ConfigValue::object(vec![("a".into(), v)]);
    }
    v
  };
  let build_schema = |depth: usize| {
    let mut s = SchemaType::Boolean;
    for _ in 0..depth {
      s = SchemaType::Optional { inner: Box::new(s) };
    }
    s
  };

  // Exact MAX_SCHEMA_DEPTH serializes cleanly.
  let ok_arr = build_arr(MAX_SCHEMA_DEPTH);
  assert!(postcard::to_allocvec(&ok_arr).is_ok());
  assert!(postcard::to_allocvec(&ok_arr.as_untagged()).is_ok());
  assert!(postcard::to_allocvec(&UntaggedConfigValue::<false>(ok_arr.clone())).is_ok());
  drop_config_value_iteratively(ok_arr);

  let ok_obj = build_obj(MAX_SCHEMA_DEPTH);
  assert!(postcard::to_allocvec(&ok_obj).is_ok());
  assert!(postcard::to_allocvec(&ok_obj.as_untagged()).is_ok());
  if let ConfigValue::Object(ref o) = ok_obj {
    assert!(postcard::to_allocvec(o).is_ok());
  }
  drop_config_value_iteratively(ok_obj);

  let ok_schema = build_schema(MAX_SCHEMA_DEPTH);
  assert!(postcard::to_allocvec(&ok_schema).is_ok());
  let ok_field = Field::new(ok_schema, true);
  assert!(postcard::to_allocvec(&ok_field).is_ok());
  drop_schema_iteratively(ok_field.schema);

  // Exceeding MAX_SCHEMA_DEPTH returns a clean serde error instead of overflowing the stack.
  let deep_arr = build_arr(MAX_SCHEMA_DEPTH + 1);
  assert_eq!(postcard::to_allocvec(&deep_arr), Err(postcard::Error::SerdeSerCustom));
  assert_eq!(postcard::to_allocvec(&deep_arr.as_untagged()), Err(postcard::Error::SerdeSerCustom));
  drop_config_value_iteratively(deep_arr);

  let deep_obj = build_obj(MAX_SCHEMA_DEPTH + 1);
  assert_eq!(postcard::to_allocvec(&deep_obj), Err(postcard::Error::SerdeSerCustom));
  assert_eq!(postcard::to_allocvec(&deep_obj.as_untagged()), Err(postcard::Error::SerdeSerCustom));
  let ConfigValue::Object(bare_deep_obj) = deep_obj else { panic!("expected object") };
  assert_eq!(postcard::to_allocvec(&bare_deep_obj), Err(postcard::Error::SerdeSerCustom));
  drop_config_value_iteratively(ConfigValue::Object(bare_deep_obj));

  let deep_schema = build_schema(MAX_SCHEMA_DEPTH + 1);
  assert_eq!(postcard::to_allocvec(&deep_schema), Err(postcard::Error::SerdeSerCustom));
  let deep_field = Field::new(deep_schema, false);
  assert_eq!(postcard::to_allocvec(&deep_field), Err(postcard::Error::SerdeSerCustom));
  drop_schema_iteratively(deep_field.schema);

  let deep_default_field = Field::new(SchemaType::Boolean, false).with_default(build_arr(MAX_SCHEMA_DEPTH + 1));
  assert_eq!(postcard::to_allocvec(&deep_default_field), Err(postcard::Error::SerdeSerCustom));
  if let Some(def) = deep_default_field.default {
    drop_config_value_iteratively(def);
  }
  let _ = ConfigObject::new();
}

#[test]
fn postcard_golden_wire_parity_for_config_value_object_field_and_schema_type() {
  use cordis_spec::schema::Field;
  use cordis_spec::value::ConfigObject;

  // ConfigValue discriminants: Null=0, Bool=1, Int=2, Float=3, String=4, Array=5, Object=6.
  assert_eq!(postcard::to_allocvec(&ConfigValue::Null).unwrap(), vec![0]);
  assert_eq!(postcard::to_allocvec(&ConfigValue::Bool(true)).unwrap(), vec![1, 1]);
  assert_eq!(postcard::to_allocvec(&ConfigValue::Int(0)).unwrap(), vec![2, 0]);
  assert_eq!(postcard::to_allocvec(&ConfigValue::String("ab".into())).unwrap(), vec![4, 2, b'a', b'b']);
  assert_eq!(postcard::to_allocvec(&ConfigValue::Array(vec![ConfigValue::Null])).unwrap(), vec![5, 1, 0]);
  assert_eq!(postcard::to_allocvec(&ConfigValue::object(vec![("k".into(), ConfigValue::Null)])).unwrap(), vec![6, 1, 1, b'k', 0]);

  // ConfigObject serializes identically to Vec<(String, ConfigValue)>.
  let obj = ConfigObject::from_entries(vec![("k".into(), ConfigValue::Bool(false))]);
  assert_eq!(postcard::to_allocvec(&obj).unwrap(), vec![1, 1, b'k', 1, 0]);

  // Field in non-human-readable postcard always emits all 4 fields: schema, required, default, description.
  let bare_field = Field::new(SchemaType::Boolean, true);
  assert_eq!(postcard::to_allocvec(&bare_field).unwrap(), vec![0, 1, 0, 0]);
  let mut rich_field = Field::new(SchemaType::Boolean, false).with_default(ConfigValue::Null);
  rich_field.description = Some("d".into());
  assert_eq!(postcard::to_allocvec(&rich_field).unwrap(), vec![0, 0, 1, 0, 1, 1, b'd']);
  assert_eq!(decode_strict::<Field>(&[0, 0, 1, 0, 1, 1, b'd']).unwrap(), rich_field);

  // SchemaType discriminants: Boolean=0, Number=1, String=2, Array=3, Object=4, Union=5, Optional=6, Map=7, Integer=8, BoundedArray=9.
  assert_eq!(postcard::to_allocvec(&SchemaType::Boolean).unwrap(), vec![0]);
  assert_eq!(postcard::to_allocvec(&SchemaType::Array { items: Box::new(SchemaType::Boolean), max_items: None }).unwrap(), vec![3, 0, 0]);
  assert_eq!(postcard::to_allocvec(&SchemaType::Union { variants: vec![SchemaType::Boolean] }).unwrap(), vec![5, 1, 0]);
  assert_eq!(postcard::to_allocvec(&SchemaType::Optional { inner: Box::new(SchemaType::Boolean) }).unwrap(), vec![6, 0]);
  assert_eq!(postcard::to_allocvec(&SchemaType::Map { values: Box::new(SchemaType::Boolean) }).unwrap(), vec![7, 0]);
  assert_eq!(postcard::to_allocvec(&SchemaType::Integer { min: None, max: None }).unwrap(), vec![8, 0, 0]);
  let bounded = SchemaType::array(SchemaType::Boolean).min_items(1).max_items(4).unique_items(true).build();
  assert_eq!(postcard::to_allocvec(&bounded).unwrap(), vec![9, 0, 1, 1, 1, 4, 1]);
  assert_eq!(decode_strict::<SchemaType>(&[9, 0, 1, 1, 1, 4, 1]).unwrap(), bounded);
}

#[test]
fn human_readable_field_serialization_omits_none_and_preserves_some() {
  use cordis_spec::schema::Field;

  // Minimal human-readable serializer that records struct field names emitted by Field::serialize.
  struct FieldNameCollector(Vec<&'static str>);
  #[derive(Debug)]
  struct DummyErr(String);
  impl std::fmt::Display for DummyErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str(&self.0)
    }
  }
  impl std::error::Error for DummyErr {}
  impl serde::ser::Error for DummyErr {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
      Self(msg.to_string())
    }
  }
  struct Discard;
  impl serde::ser::SerializeSeq for Discard {
    type Ok = ();
    type Error = DummyErr;
    fn serialize_element<T: ?Sized + serde::Serialize>(&mut self, _: &T) -> Result<(), DummyErr> {
      Ok(())
    }
    fn end(self) -> Result<(), DummyErr> {
      Ok(())
    }
  }
  impl serde::ser::SerializeTuple for Discard {
    type Ok = ();
    type Error = DummyErr;
    fn serialize_element<T: ?Sized + serde::Serialize>(&mut self, _: &T) -> Result<(), DummyErr> {
      Ok(())
    }
    fn end(self) -> Result<(), DummyErr> {
      Ok(())
    }
  }
  impl serde::ser::SerializeTupleStruct for Discard {
    type Ok = ();
    type Error = DummyErr;
    fn serialize_field<T: ?Sized + serde::Serialize>(&mut self, _: &T) -> Result<(), DummyErr> {
      Ok(())
    }
    fn end(self) -> Result<(), DummyErr> {
      Ok(())
    }
  }
  impl serde::ser::SerializeTupleVariant for Discard {
    type Ok = ();
    type Error = DummyErr;
    fn serialize_field<T: ?Sized + serde::Serialize>(&mut self, _: &T) -> Result<(), DummyErr> {
      Ok(())
    }
    fn end(self) -> Result<(), DummyErr> {
      Ok(())
    }
  }
  impl serde::ser::SerializeMap for Discard {
    type Ok = ();
    type Error = DummyErr;
    fn serialize_key<T: ?Sized + serde::Serialize>(&mut self, _: &T) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_value<T: ?Sized + serde::Serialize>(&mut self, _: &T) -> Result<(), DummyErr> {
      Ok(())
    }
    fn end(self) -> Result<(), DummyErr> {
      Ok(())
    }
  }
  impl serde::ser::SerializeStructVariant for Discard {
    type Ok = ();
    type Error = DummyErr;
    fn serialize_field<T: ?Sized + serde::Serialize>(&mut self, _: &'static str, _: &T) -> Result<(), DummyErr> {
      Ok(())
    }
    fn end(self) -> Result<(), DummyErr> {
      Ok(())
    }
  }
  struct FieldRecorder<'a>(&'a mut Vec<&'static str>);
  impl serde::ser::SerializeStruct for FieldRecorder<'_> {
    type Ok = ();
    type Error = DummyErr;
    fn serialize_field<T: ?Sized + serde::Serialize>(&mut self, key: &'static str, _: &T) -> Result<(), DummyErr> {
      self.0.push(key);
      Ok(())
    }
    fn end(self) -> Result<(), DummyErr> {
      Ok(())
    }
  }
  impl<'a> serde::Serializer for &'a mut FieldNameCollector {
    type Ok = ();
    type Error = DummyErr;
    type SerializeSeq = Discard;
    type SerializeTuple = Discard;
    type SerializeTupleStruct = Discard;
    type SerializeTupleVariant = Discard;
    type SerializeMap = Discard;
    type SerializeStruct = FieldRecorder<'a>;
    type SerializeStructVariant = Discard;
    fn is_human_readable(&self) -> bool {
      true
    }
    fn serialize_bool(self, _: bool) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_i8(self, _: i8) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_i16(self, _: i16) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_i32(self, _: i32) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_i64(self, _: i64) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_u8(self, _: u8) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_u16(self, _: u16) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_u32(self, _: u32) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_u64(self, _: u64) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_f32(self, _: f32) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_f64(self, _: f64) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_char(self, _: char) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_str(self, _: &str) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_none(self) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_some<T: ?Sized + serde::Serialize>(self, _: &T) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_unit(self) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(self, _: &'static str, _: &T) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_newtype_variant<T: ?Sized + serde::Serialize>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<(), DummyErr> {
      Ok(())
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Discard, DummyErr> {
      Ok(Discard)
    }
    fn serialize_tuple(self, _: usize) -> Result<Discard, DummyErr> {
      Ok(Discard)
    }
    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Discard, DummyErr> {
      Ok(Discard)
    }
    fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Discard, DummyErr> {
      Ok(Discard)
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Discard, DummyErr> {
      Ok(Discard)
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<FieldRecorder<'a>, DummyErr> {
      Ok(FieldRecorder(&mut self.0))
    }
    fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Discard, DummyErr> {
      Ok(Discard)
    }
  }

  let bare = Field::new(SchemaType::Boolean, true);
  let mut c1 = FieldNameCollector(Vec::new());
  serde::Serialize::serialize(&bare, &mut c1).expect("human-readable bare Field");
  assert_eq!(c1.0, vec!["schema", "required"]);

  let mut rich = Field::new(SchemaType::Boolean, false).with_default(ConfigValue::Bool(true));
  rich.description = Some("desc".into());
  let mut c2 = FieldNameCollector(Vec::new());
  serde::Serialize::serialize(&rich, &mut c2).expect("human-readable rich Field");
  assert_eq!(c2.0, vec!["schema", "required", "default", "description"]);
}
