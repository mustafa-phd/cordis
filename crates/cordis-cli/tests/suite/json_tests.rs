use cordis_cli::runtime::diagnostics::{dump_json, dump_json_array};
use cordis_spec::value::ConfigValue;

#[test]
fn preserves_object_key_order_with_two_space_indent() {
  let value = ConfigValue::object(vec![
    ("zebra".into(), ConfigValue::Int(1)),
    ("alpha".into(), ConfigValue::Bool(true)),
    ("middle".into(), ConfigValue::object(vec![("second".into(), ConfigValue::String("two".into())), ("first".into(), ConfigValue::Null)])),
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
fn formats_native_variants_and_special_scalars() {
  let value = ConfigValue::Array(vec![
    ConfigValue::Null,
    ConfigValue::Bool(false),
    ConfigValue::Int(-42),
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
  null,
  false,
  -42,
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
  assert_eq!(dump_json_array(&empty), dump_json(&ConfigValue::Array(empty)));

  let items = vec![
    ConfigValue::object(vec![("id".into(), ConfigValue::String("p1".into())), ("zebra".into(), ConfigValue::Int(1)), ("alpha".into(), ConfigValue::Bool(false))]),
    ConfigValue::Float(2.5),
    ConfigValue::Float(3.0),
    ConfigValue::Float(-0.0),
    ConfigValue::Float(f64::NAN),
    ConfigValue::Float(f64::INFINITY),
    ConfigValue::String("line1\n\t\"quoted\"\\end\x07".into()),
    ConfigValue::Array(vec![]),
    ConfigValue::object(vec![]),
  ];

  assert_eq!(dump_json_array(&items), dump_json(&ConfigValue::Array(items.clone())));
}
