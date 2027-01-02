use cordis_spec::schema::{SchemaErrorCode, SchemaKind, SchemaType};
use cordis_spec::value::{ConfigObject, ConfigValue};

#[test]
fn any_accepts_all_values_and_roundtrips() {
  let schema = SchemaType::any();
  assert_eq!(schema.name(), "any");
  let samples = [
    ConfigValue::Null,
    ConfigValue::Bool(true),
    ConfigValue::Int(42),
    ConfigValue::Float(3.5),
    ConfigValue::String("hello".into()),
    ConfigValue::Array(vec![ConfigValue::Int(1)]),
    ConfigValue::Object(ConfigObject::default()),
  ];
  for val in &samples {
    assert!(schema.validate(val).is_ok(), "any should accept {val:?}");
    assert_eq!(schema.resolve(val).unwrap(), *val);
  }
  let bytes = postcard::to_allocvec(&schema).unwrap();
  let from_pc: SchemaType = postcard::from_bytes(&bytes).unwrap();
  assert_eq!(from_pc.kind(), &SchemaKind::Any);
}

#[test]
fn never_rejects_all_values_and_roundtrips() {
  let schema = SchemaType::never();
  assert_eq!(schema.name(), "never");
  let samples = [
    ConfigValue::Null,
    ConfigValue::Bool(false),
    ConfigValue::Int(0),
    ConfigValue::Float(0.0),
    ConfigValue::String(String::new()),
    ConfigValue::Array(vec![]),
    ConfigValue::Object(ConfigObject::default()),
  ];
  for val in &samples {
    assert!(schema.validate(val).is_err(), "never should reject {val:?}");
  }
  let union_never_str = SchemaType::union(vec![SchemaType::never(), SchemaType::string()]);
  assert!(union_never_str.validate(&ConfigValue::String("ok".into())).is_ok());
  assert!(union_never_str.validate(&ConfigValue::Int(1)).is_err());

  let bytes = postcard::to_allocvec(&schema).unwrap();
  let from_pc: SchemaType = postcard::from_bytes(&bytes).unwrap();
  assert_eq!(from_pc.kind(), &SchemaKind::Never);
}

#[test]
fn invalid_schema_parameters_propagate_fatally_through_combinators() {
  let bad_int = SchemaType::integer().multiple_of_i64(0);
  let bad_float = SchemaType::number_range(Some(f64::NAN), None);
  let bad_tuple = SchemaType::tuple([SchemaType::string()]).contains(SchemaType::string()).min_contains(5).max_contains(2).build();

  let assert_invalid_schema = |schema: &SchemaType, val: &ConfigValue, label: &str| {
    let err = schema.validate(val).expect_err(label);
    assert_eq!(err.code, SchemaErrorCode::InvalidSchema, "{label}: got {err:?}");
  };

  assert_invalid_schema(&SchemaType::not(bad_int.clone()), &ConfigValue::Int(4), "Not(bad_int)");
  assert_invalid_schema(&SchemaType::union(vec![bad_int.clone(), SchemaType::string()]), &ConfigValue::Int(4), "Union(bad_int, string)");
  assert_invalid_schema(&SchemaType::one_of_schemas(vec![bad_float.clone(), SchemaType::string()]), &ConfigValue::Float(1.0), "OneOf(bad_float, string)");
  assert_invalid_schema(&SchemaType::conditional(bad_int.clone(), Some(SchemaType::string()), Some(SchemaType::any())), &ConfigValue::Int(4), "Conditional(bad_int, ..)");
  assert_invalid_schema(&bad_int.clone().fallback(ConfigValue::Int(0)), &ConfigValue::Int(4), "Fallback(bad_int, ..)");
  assert_invalid_schema(&SchemaType::not(bad_tuple.clone()), &ConfigValue::Array(vec![ConfigValue::String("a".into())]), "Not(bad_tuple)");

  // Fatal InvalidSchema must NEVER be masked by non-fatal type/bound/length mismatches
  let bad_int_bounded = SchemaType::integer_range(Some(10), Some(20)).multiple_of_i64(-2);
  let bad_float_mult = SchemaType::number_range(Some(0.0), Some(10.0)).multiple_of_f64(0.0);
  let bad_float_excl_nan = SchemaType::number_exclusive_range(None, Some(f64::NAN));
  let bad_array = SchemaType::array(SchemaType::integer()).min_items(3).contains(SchemaType::integer()).min_contains(4).max_contains(1).build();

  let fatal_schemas = [
    ("bad_int_bounded", bad_int_bounded),
    ("bad_float_nan", bad_float),
    ("bad_float_excl_nan", bad_float_excl_nan),
    ("bad_float_mult", bad_float_mult),
    ("bad_array", bad_array),
    ("bad_tuple", bad_tuple),
  ];
  let masking_inputs = [
    ConfigValue::Null,
    ConfigValue::Bool(true),
    ConfigValue::String("wrong-type".into()),
    ConfigValue::Int(-999),
    ConfigValue::Float(f64::NAN),
    ConfigValue::Array(vec![]),
    ConfigValue::Object(ConfigObject::default()),
  ];

  for (name, bad) in fatal_schemas {
    let wrapped = [
      (format!("direct({name})"), bad.clone()),
      (format!("Not({name})"), SchemaType::not(bad.clone())),
      (format!("Union({name}, any)"), SchemaType::union(vec![bad.clone(), SchemaType::any()])),
      (format!("OneOf({name}, any)"), SchemaType::one_of_schemas(vec![bad.clone(), SchemaType::any()])),
      (format!("Conditional({name})"), SchemaType::conditional(bad.clone(), Some(SchemaType::any()), Some(SchemaType::any()))),
      (format!("Fallback({name})"), bad.clone().fallback(ConfigValue::Int(0))),
      (format!("Coerce({name})"), bad.clone().coerce()),
    ];
    for (label, schema) in wrapped {
      let compiled = schema.compile();
      for input in &masking_inputs {
        let v_err = schema.validate(input).expect_err(&label);
        assert_eq!(v_err.code, SchemaErrorCode::InvalidSchema, "{label} validate({input:?}): {v_err:?}");
        let r_err = schema.resolve(input).expect_err(&label);
        assert_eq!(r_err.code, SchemaErrorCode::InvalidSchema, "{label} resolve({input:?}): {r_err:?}");
        let c_err = compiled.validate(input).expect_err(&label);
        assert_eq!(c_err.code, SchemaErrorCode::InvalidSchema, "{label} compiled.validate({input:?}): {c_err:?}");
        let o_err = compiled.resolve_owned(input.clone()).expect_err(&label);
        assert_eq!(o_err.code, SchemaErrorCode::InvalidSchema, "{label} resolve_owned({input:?}): {o_err:?}");
      }
    }
  }
}
