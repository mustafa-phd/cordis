use cordis_spec::value::{ConfigValue, PathSegment};
use cordis_spec::{decode_wire, encode_wire};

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

    let bytes = encode_wire(&val).expect("encode ConfigValue");
    let decoded: ConfigValue = decode_wire(&bytes).expect("decode ConfigValue");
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
    let bytes = encode_wire(&path).expect("encode PathSegment");
    let decoded: Vec<PathSegment> = decode_wire(&bytes).expect("decode PathSegment");
    assert_eq!(path, decoded);
}

#[test]
fn decode_wire_rejects_trailing_bytes() {
    let val = ConfigValue::object(vec![
        ("host".into(), ConfigValue::String("localhost".into())),
        ("port".into(), ConfigValue::Int(8080)),
    ]);
    let valid = encode_wire(&val).expect("encode ConfigValue");
    let decoded: ConfigValue = decode_wire(&valid).expect("decode valid frame");
    assert_eq!(val, decoded);

    // Single trailing byte
    let mut one_extra = valid.clone();
    one_extra.push(0x00);
    assert_eq!(
        decode_wire::<ConfigValue>(&one_extra),
        Err(postcard::Error::DeserializeBadEncoding)
    );

    // Multiple trailing bytes
    let mut multi_extra = valid.clone();
    multi_extra.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(
        decode_wire::<ConfigValue>(&multi_extra),
        Err(postcard::Error::DeserializeBadEncoding)
    );

    // Two concatenated valid frames
    let mut concatenated = valid.clone();
    concatenated.extend_from_slice(&valid);
    assert_eq!(
        decode_wire::<ConfigValue>(&concatenated),
        Err(postcard::Error::DeserializeBadEncoding)
    );
}
