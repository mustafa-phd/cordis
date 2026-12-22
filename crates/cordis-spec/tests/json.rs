use cordis_spec::value::ConfigValue;
use cordis_spec::{dump_json, dump_json_array};

#[test]
fn preserves_object_key_order_with_two_space_indent() {
    let value = ConfigValue::object(vec![
        ("zebra".into(), ConfigValue::Int(1)),
        ("alpha".into(), ConfigValue::Bool(true)),
        (
            "middle".into(),
            ConfigValue::object(vec![
                ("second".into(), ConfigValue::String("two".into())),
                ("first".into(), ConfigValue::Null),
            ]),
        ),
    ]);

    let expected = "\
{
  \"zebra\": 1,
  \"alpha\": true,
  \"middle\": {
    \"second\": \"two\",
    \"first\": null
  }
}";
    assert_eq!(dump_json(&value), expected);
}

#[test]
fn formats_extension_variants_and_special_scalars() {
    let value = ConfigValue::Array(vec![
        ConfigValue::JsExpr("1 + 2".into()),
        ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![ConfigValue::Int(42)]))),
        ConfigValue::Opaque(99),
        ConfigValue::Float(2.5),
        ConfigValue::Float(3.0),
        ConfigValue::Float(f64::NAN),
        ConfigValue::Float(f64::INFINITY),
        ConfigValue::String("line1\n\t\"quoted\"\\end\x07".into()),
        ConfigValue::Array(vec![]),
        ConfigValue::object(vec![]),
    ]);

    let expected = "\
[
  {
    \"__jsExpr\": \"1 + 2\"
  },
  {
    \"__rawValue\": [
      42
    ]
  },
  99,
  2.5,
  3.0,
  null,
  null,
  \"line1\\n\\t\\\"quoted\\\"\\\\end\\u0007\",
  [],
  {}
]";
    assert_eq!(dump_json(&value), expected);
}

#[test]
fn dump_json_array_is_byte_identical_to_dump_json() {
    let empty: Vec<ConfigValue> = Vec::new();
    assert_eq!(
        dump_json_array(&empty),
        dump_json(&ConfigValue::Array(empty))
    );

    let items = vec![
        ConfigValue::object(vec![
            ("id".into(), ConfigValue::String("p1".into())),
            ("zebra".into(), ConfigValue::Int(1)),
            ("alpha".into(), ConfigValue::Bool(false)),
        ]),
        ConfigValue::JsExpr("1 + 2".into()),
        ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![ConfigValue::Int(42)]))),
        ConfigValue::Opaque(99),
        ConfigValue::Float(2.5),
        ConfigValue::Float(3.0),
        ConfigValue::Float(-0.0),
        ConfigValue::Float(f64::NAN),
        ConfigValue::Float(f64::INFINITY),
        ConfigValue::String("line1\n\t\"quoted\"\\end\x07".into()),
        ConfigValue::Array(vec![]),
        ConfigValue::object(vec![]),
    ];

    assert_eq!(
        dump_json_array(&items),
        dump_json(&ConfigValue::Array(items.clone()))
    );
}
