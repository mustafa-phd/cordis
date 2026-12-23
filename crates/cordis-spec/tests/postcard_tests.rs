use cordis_spec::schema::{Schema, SchemaType};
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
        (
            "array".into(),
            ConfigValue::Array(vec![
                ConfigValue::Int(-1),
                ConfigValue::String("x".into()),
                ConfigValue::Null,
            ]),
        ),
        ("js_expr".into(), ConfigValue::JsExpr("1 + foo".into())),
        (
            "raw".into(),
            ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![ConfigValue::Int(42)]))),
        ),
        ("opaque".into(), ConfigValue::Opaque(999_999_999_999)),
    ]);

    let bytes = postcard::to_allocvec(&val).expect("encode ConfigValue");
    let decoded: ConfigValue = decode_strict(&bytes).expect("decode ConfigValue");
    assert_eq!(val, decoded);
}

#[test]
fn postcard_roundtrip_path_segments() {
    let path = vec![
        PathSegment::Index(0),
        PathSegment::Key("config".into()),
        PathSegment::Key("hosts".into()),
        PathSegment::Index(128),
    ];
    let bytes = postcard::to_allocvec(&path).expect("encode PathSegment");
    let decoded: Vec<PathSegment> = decode_strict(&bytes).expect("decode PathSegment");
    assert_eq!(path, decoded);
}

#[test]
fn postcard_strict_decode_rejects_trailing_bytes() {
    let val = ConfigValue::object(vec![
        ("host".into(), ConfigValue::String("localhost".into())),
        ("port".into(), ConfigValue::Int(8080)),
    ]);
    let valid = postcard::to_allocvec(&val).expect("encode ConfigValue");
    let decoded: ConfigValue = decode_strict(&valid).expect("decode valid frame");
    assert_eq!(val, decoded);

    // Single trailing byte
    let mut one_extra = valid.clone();
    one_extra.push(0x00);
    assert_eq!(
        decode_strict::<ConfigValue>(&one_extra),
        Err(postcard::Error::DeserializeBadEncoding)
    );

    // Multiple trailing bytes
    let mut multi_extra = valid.clone();
    multi_extra.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(
        decode_strict::<ConfigValue>(&multi_extra),
        Err(postcard::Error::DeserializeBadEncoding)
    );

    // Two concatenated valid frames
    let mut concatenated = valid.clone();
    concatenated.extend_from_slice(&valid);
    assert_eq!(
        decode_strict::<ConfigValue>(&concatenated),
        Err(postcard::Error::DeserializeBadEncoding)
    );
}

#[test]
fn postcard_strict_decode_rejects_empty_input() {
    assert_eq!(
        decode_strict::<ConfigValue>(&[]),
        Err(postcard::Error::DeserializeUnexpectedEnd)
    );
    assert_eq!(
        decode_strict::<PathSegment>(&[]),
        Err(postcard::Error::DeserializeUnexpectedEnd)
    );
    assert_eq!(
        decode_strict::<SchemaType>(&[]),
        Err(postcard::Error::DeserializeUnexpectedEnd)
    );
}

#[test]
fn postcard_strict_decode_rejects_truncated_frames() {
    let val = ConfigValue::object(vec![
        ("host".into(), ConfigValue::String("localhost".into())),
        ("port".into(), ConfigValue::Int(8080)),
        ("ratio".into(), ConfigValue::Float(1.25)),
        (
            "nested".into(),
            ConfigValue::Array(vec![ConfigValue::Bool(true), ConfigValue::Opaque(42)]),
        ),
    ]);
    let val_bytes = postcard::to_allocvec(&val).expect("encode ConfigValue");
    assert_eq!(decode_strict::<ConfigValue>(&val_bytes), Ok(val));
    for len in 0..val_bytes.len() {
        assert!(
            decode_strict::<ConfigValue>(&val_bytes[..len]).is_err(),
            "expected truncated ConfigValue prefix of len {len}/{} to fail",
            val_bytes.len()
        );
    }

    let path = vec![
        PathSegment::Key("service".into()),
        PathSegment::Index(1024),
        PathSegment::Key("endpoint".into()),
    ];
    let path_bytes = postcard::to_allocvec(&path).expect("encode Vec<PathSegment>");
    assert_eq!(decode_strict::<Vec<PathSegment>>(&path_bytes), Ok(path));
    for len in 0..path_bytes.len() {
        assert!(
            decode_strict::<Vec<PathSegment>>(&path_bytes[..len]).is_err(),
            "expected truncated PathSegment prefix of len {len}/{} to fail",
            path_bytes.len()
        );
    }

    let schema = SchemaType::object()
        .field("host", String::schema(), true)
        .field("port", u16::schema(), false)
        .build();
    let schema_bytes = postcard::to_allocvec(&schema).expect("encode SchemaType");
    assert_eq!(decode_strict::<SchemaType>(&schema_bytes), Ok(schema));
    for len in 0..schema_bytes.len() {
        assert!(
            decode_strict::<SchemaType>(&schema_bytes[..len]).is_err(),
            "expected truncated SchemaType prefix of len {len}/{} to fail",
            schema_bytes.len()
        );
    }
}

#[test]
fn postcard_strict_decode_rejects_corrupted_and_malformed_bytes() {
    // Invalid enum discriminants (ConfigValue has 10 variants: 0..=9; PathSegment has 2: 0..=1).
    assert_eq!(
        decode_strict::<ConfigValue>(&[10]),
        Err(postcard::Error::SerdeDeCustom)
    );
    assert_eq!(
        decode_strict::<ConfigValue>(&[0x7f]),
        Err(postcard::Error::SerdeDeCustom)
    );
    assert_eq!(
        decode_strict::<PathSegment>(&[2]),
        Err(postcard::Error::SerdeDeCustom)
    );

    // Unterminated varints.
    assert_eq!(
        decode_strict::<ConfigValue>(&[0x80]),
        Err(postcard::Error::DeserializeUnexpectedEnd)
    );
    assert_eq!(
        decode_strict::<ConfigValue>(&[0x80, 0x80, 0x80]),
        Err(postcard::Error::DeserializeUnexpectedEnd)
    );

    // Overflowing varints (more continuation bytes than fit in u32/u64).
    assert_eq!(
        decode_strict::<ConfigValue>(&[0x80; 11]),
        Err(postcard::Error::DeserializeBadVarint)
    );
    assert_eq!(
        decode_strict::<u64>(&[0xff; 11]),
        Err(postcard::Error::DeserializeBadVarint)
    );

    // Invalid UTF-8 in ConfigValue::String (variant 4), ConfigValue::JsExpr (variant 7),
    // and PathSegment::Key (variant 0).
    assert_eq!(
        decode_strict::<ConfigValue>(&[4, 2, 0xff, 0xfe]),
        Err(postcard::Error::DeserializeBadUtf8)
    );
    assert_eq!(
        decode_strict::<ConfigValue>(&[7, 3, 0xe2, 0x28, 0xa1]),
        Err(postcard::Error::DeserializeBadUtf8)
    );
    assert_eq!(
        decode_strict::<PathSegment>(&[0, 2, 0xc0, 0xaf]),
        Err(postcard::Error::DeserializeBadUtf8)
    );

    // Invalid boolean byte in ConfigValue::Bool (variant 1; valid values are 0 or 1).
    assert_eq!(
        decode_strict::<ConfigValue>(&[1, 2]),
        Err(postcard::Error::DeserializeBadBool)
    );
}
