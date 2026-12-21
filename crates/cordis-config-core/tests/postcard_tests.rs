use cordis_config_core::value::{ConfigValue, PathSegment};
use cordis_config_core::yaml::{MAX_EVAL_DEPTH, ParsedDocument, parse_yaml};
use cordis_config_core::{decode_wire, encode_wire};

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
fn parse_yaml_rejects_alias_bomb_with_bounded_output() {
    let mut lines = vec!["a: &a [x, x, x, x, x, x, x, x, x, x]".to_string()];
    let names = ['a', 'b', 'c', 'd', 'e', 'f'];
    for i in 1..names.len() {
        let prev = names[i - 1];
        let cur = names[i];
        let refs = std::iter::repeat_n(format!("*{prev}"), 10)
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("{cur}: &{cur} [{refs}]"));
    }
    let bomb = lines.join("\n") + "\n";

    let parsed = parse_yaml(&bomb);
    let out_bytes = encode_wire(&parsed).unwrap();
    assert!(
        out_bytes.len() < 8_192,
        "expected bounded postcard output for alias bomb, got {} bytes",
        out_bytes.len()
    );

    let decoded: ParsedDocument = decode_wire(&out_bytes).unwrap();
    assert!(
        !decoded.errors.is_empty(),
        "expected non-empty errors for 6-level alias bomb"
    );
    assert_eq!(decoded.value, ConfigValue::Null);
}

#[test]
fn parse_yaml_rejects_deep_nesting_and_allows_valid_aliases() {
    // Deeply nested sequence exceeding MAX_EVAL_DEPTH
    let over = MAX_EVAL_DEPTH + 1;
    let deep_seq = format!("{}1{}", "[".repeat(over), "]".repeat(over));
    let seq_doc = parse_yaml(&deep_seq);
    assert!(!seq_doc.errors.is_empty());
    assert_eq!(seq_doc.value, ConfigValue::Null);

    // Deeply nested mapping exceeding MAX_EVAL_DEPTH
    let deep_map = format!("{}1{}", "{a: ".repeat(over), "}".repeat(over));
    let map_doc = parse_yaml(&deep_map);
    assert!(!map_doc.errors.is_empty());
    assert_eq!(map_doc.value, ConfigValue::Null);

    // Valid anchors and aliases within budget
    let valid = "base: &base [1, 2, 3]\ncopy: *base\n";
    let valid_doc = parse_yaml(valid);
    assert!(
        valid_doc.errors.is_empty(),
        "unexpected errors: {:?}",
        valid_doc.errors
    );
    assert_eq!(
        valid_doc.value.get("copy"),
        Some(&ConfigValue::Array(vec![
            ConfigValue::Int(1),
            ConfigValue::Int(2),
            ConfigValue::Int(3),
        ]))
    );
}
