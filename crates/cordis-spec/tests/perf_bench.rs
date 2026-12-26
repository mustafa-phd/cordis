#![forbid(unsafe_code)]

#[path = "../../../tests/common_bench.rs"]
mod common_bench;

use std::hint::black_box;

use common_bench::bench;
use cordis_spec::schema::SchemaType;
use cordis_spec::value::{ConfigObject, ConfigValue, deep_equal};

fn make_rich_schema() -> SchemaType {
  let item = SchemaType::object()
    .required_field("id", SchemaType::String { min_len: Some(1), max_len: Some(64), one_of: None, format: None })
    .required_field("kind", SchemaType::one_of((0..32).map(|i| format!("kind_{i:02}"))))
    .required_field("port", SchemaType::integer_range(Some(1), Some(65535)))
    .required_field("ratio", SchemaType::number_range(Some(0.0), Some(1.0)))
    .required_field("enabled", SchemaType::boolean())
    .optional_field("tag", SchemaType::string())
    .field_with_default("retries", SchemaType::integer_range(Some(0), Some(10)), ConfigValue::Int(3))
    .field_with_default("mode", SchemaType::one_of(["fast", "safe", "strict"]), ConfigValue::String("safe".into()))
    .build();

  let variants: Vec<SchemaType> = (0..16)
    .map(|i| {
      SchemaType::object()
        .required_field("type", SchemaType::one_of([format!("variant_{i:02}")]))
        .required_field("payload", SchemaType::integer_range(Some(0), Some(100_000)))
        .field_with_default("priority", SchemaType::integer_range(Some(0), Some(10)), ConfigValue::Int(1))
        .build()
    })
    .collect();

  SchemaType::object()
    .required_field("name", SchemaType::String { min_len: Some(1), max_len: Some(128), one_of: None, format: None })
    .required_field("items", SchemaType::array(item).max_items(500).build())
    .required_field("event", SchemaType::Union { variants })
    .optional_field("labels", SchemaType::map(SchemaType::string()))
    .field_with_default("version", SchemaType::integer_range(Some(1), Some(99)), ConfigValue::Int(1))
    .build()
}

fn make_obj_schema(n: usize, with_defaults: bool) -> SchemaType {
  let mut b = SchemaType::object();
  for i in 0..n {
    let k = format!("field_{i:03}");
    if with_defaults && i % 2 == 1 {
      b = b.field_with_default(&k, SchemaType::integer_range(Some(0), Some(100_000)), ConfigValue::Int(i as i64));
    } else if i % 3 == 0 {
      b = b.required_field(&k, SchemaType::String { min_len: Some(1), max_len: Some(64), one_of: None, format: None });
    } else if i % 3 == 1 {
      b = b.required_field(&k, SchemaType::integer_range(Some(0), Some(100_000)));
    } else {
      b = b.required_field(&k, SchemaType::boolean());
    }
  }
  b.build()
}

fn make_obj_val(n: usize, skip_odd: bool) -> ConfigValue {
  let mut entries = Vec::with_capacity(n);
  for i in 0..n {
    if skip_odd && i % 2 == 1 {
      continue;
    }
    let k = format!("field_{i:03}");
    let v = if i % 3 == 0 {
      ConfigValue::String(format!("value_{i:03}"))
    } else if i % 3 == 1 {
      ConfigValue::Int(i as i64 * 7)
    } else {
      ConfigValue::Bool(i % 2 == 0)
    };
    entries.push((k, v));
  }
  ConfigValue::object(entries)
}

#[cfg(feature = "json-schema-import")]
fn make_json_schema_with_refs() -> ConfigValue {
  let mut defs = Vec::new();
  for i in 0..16 {
    let mut props = Vec::new();
    props.push(("id".into(), ConfigValue::object(vec![("type".into(), ConfigValue::String("string".into())), ("minLength".into(), ConfigValue::Int(1))])));
    props.push(("count".into(), ConfigValue::object(vec![("type".into(), ConfigValue::String("integer".into())), ("minimum".into(), ConfigValue::Int(0))])));
    if i > 0 {
      props.push(("prev".into(), ConfigValue::object(vec![("$ref".into(), ConfigValue::String(format!("#/$defs/Node{}", i - 1)))])));
    }
    let def = ConfigValue::object(vec![
      ("type".into(), ConfigValue::String("object".into())),
      ("properties".into(), ConfigValue::object(props)),
      ("required".into(), ConfigValue::Array(vec![ConfigValue::String("id".into()), ConfigValue::String("count".into())])),
      ("additionalProperties".into(), ConfigValue::Bool(false)),
    ]);
    defs.push((format!("Node{i}"), def));
  }
  let mut root_props = Vec::new();
  for i in 0..16 {
    root_props.push((format!("n{i}"), ConfigValue::object(vec![("$ref".into(), ConfigValue::String(format!("#/$defs/Node{i}")))])));
  }
  ConfigValue::object(vec![
    ("$schema".into(), ConfigValue::String("https://json-schema.org/draft/2020-12/schema".into())),
    ("type".into(), ConfigValue::String("object".into())),
    ("$defs".into(), ConfigValue::object(defs)),
    ("properties".into(), ConfigValue::object(root_props)),
    ("additionalProperties".into(), ConfigValue::Bool(false)),
  ])
}

#[test]
#[ignore]
fn run_perf_benchmarks() {
  // 1-3: ConfigObject operations
  let small_entries: Vec<(String, ConfigValue)> = (0..5).map(|i| (format!("k{i}"), ConfigValue::Int(i))).collect();
  let small_obj = ConfigObject::from_entries(small_entries);
  bench("value_object_lookup_small", 500_000, || {
    black_box(small_obj.get(black_box("k3")));
    black_box(small_obj.get(black_box("missing")));
  });

  let large_entries: Vec<(String, ConfigValue)> = (0..64).map(|i| (format!("field_{i:03}"), ConfigValue::Int(i))).collect();
  let large_obj = ConfigObject::from_entries(large_entries.clone());
  let lookup_keys: Vec<String> = (0..16).map(|i| format!("field_{:03}", i * 4)).collect();
  bench("value_object_lookup_large_16", 100_000, || {
    for k in &lookup_keys {
      black_box(large_obj.get(black_box(k.as_str())));
    }
    black_box(large_obj.get(black_box("not_present")));
  });

  bench("value_object_from_entries_64", 10_000, || {
    black_box(ConfigObject::from_entries(black_box(large_entries.clone())));
  });

  // 4-5: deep_equal
  let eq_a = ConfigValue::object((0..32).map(|i| (format!("k_{i:02}"), make_obj_val(8, false))).collect::<Vec<_>>());
  let eq_b = eq_a.clone();
  let mut rev_entries: Vec<(String, ConfigValue)> = eq_a.as_object().unwrap().to_vec();
  rev_entries.reverse();
  let eq_rev = ConfigValue::object(rev_entries);

  bench("value_deep_equal_same_order", 20_000, || {
    black_box(deep_equal(black_box(&eq_a), black_box(&eq_b)));
  });
  bench("value_deep_equal_rev_order", 20_000, || {
    black_box(deep_equal(black_box(&eq_a), black_box(&eq_rev)));
  });

  // 6: postcard roundtrip
  let serde_val = make_obj_val(32, false);
  bench("value_postcard_roundtrip_32", 10_000, || {
    let bytes = postcard::to_allocvec(black_box(&serde_val)).unwrap();
    let decoded: ConfigValue = postcard::from_bytes(black_box(&bytes)).unwrap();
    black_box(decoded);
  });

  // 7: SchemaType::compile
  let rich_schema = make_rich_schema();
  bench("schema_compile_rich", 5_000, || {
    black_box(black_box(&rich_schema).compile());
  });

  // 8-9: CompiledSchema::validate object (16 and 96 fields)
  let obj16_schema = make_obj_schema(16, false);
  let obj16_compiled = obj16_schema.compile();
  let obj16_val = make_obj_val(16, false);
  bench("compiled_validate_obj_16", 100_000, || {
    black_box(obj16_compiled.validate(black_box(&obj16_val))).unwrap();
  });

  let obj96_schema = make_obj_schema(96, false);
  let obj96_compiled = obj96_schema.compile();
  let obj96_val = make_obj_val(96, false);
  bench("compiled_validate_obj_96", 20_000, || {
    black_box(obj96_compiled.validate(black_box(&obj96_val))).unwrap();
  });

  // 10: CompiledSchema::validate array of 1000 ints
  let arr_int_schema = SchemaType::array(SchemaType::integer_range(Some(0), Some(10_000))).max_items(2000).build();
  let arr_int_compiled = arr_int_schema.compile();
  let arr_int_val = ConfigValue::Array((0..1000).map(ConfigValue::Int).collect());
  bench("compiled_validate_arr_1000_ints", 10_000, || {
    black_box(arr_int_compiled.validate(black_box(&arr_int_val))).unwrap();
  });

  // 11: CompiledSchema::validate array of 200 objects (8 fields each)
  let arr_obj_schema = SchemaType::array(make_obj_schema(8, false)).build();
  let arr_obj_compiled = arr_obj_schema.compile();
  let arr_obj_val = ConfigValue::Array((0..200).map(|_| make_obj_val(8, false)).collect());
  bench("compiled_validate_arr_200_objs", 2_000, || {
    black_box(arr_obj_compiled.validate(black_box(&arr_obj_val))).unwrap();
  });

  // 11b: CompiledSchema::validate heterogeneous tuple
  let tuple_schema = SchemaType::tuple([
    SchemaType::String { min_len: Some(1), max_len: Some(64), one_of: None, format: None },
    SchemaType::integer_range(Some(0), Some(100_000)),
    SchemaType::boolean(),
    SchemaType::number_range(Some(0.0), Some(1.0)),
  ])
  .rest(SchemaType::integer_range(Some(0), Some(10_000)))
  .max_items(32)
  .build();
  let tuple_compiled = tuple_schema.compile();
  let tuple_val = ConfigValue::Array(vec![
    ConfigValue::String("event_alpha".into()),
    ConfigValue::Int(42),
    ConfigValue::Bool(true),
    ConfigValue::Float(0.75),
    ConfigValue::Int(10),
    ConfigValue::Int(20),
    ConfigValue::Int(30),
    ConfigValue::Int(40),
  ]);
  bench("compiled_validate_tuple_hetero", 200_000, || {
    black_box(tuple_compiled.validate(black_box(&tuple_val))).unwrap();
  });

  // 12: CompiledSchema & SchemaType::validate/resolve 64-variant tagged union
  let tagged_variants: Vec<SchemaType> =
    (0..64).map(|i| SchemaType::object().required_field("kind", SchemaType::one_of([format!("v{i:02}")])).required_field("val", SchemaType::integer_range(Some(0), Some(1000))).build()).collect();
  let tagged_schema = SchemaType::Union { variants: tagged_variants };
  let tagged_compiled = tagged_schema.compile();
  let tagged_val = ConfigValue::object(vec![("kind".into(), ConfigValue::String("v57".into())), ("val".into(), ConfigValue::Int(42))]);
  bench("compiled_validate_tagged_union_64", 200_000, || {
    black_box(tagged_compiled.validate(black_box(&tagged_val))).unwrap();
  });
  bench("uncompiled_validate_tagged_union_64", 20_000, || {
    black_box(tagged_schema.validate(black_box(&tagged_val))).unwrap();
  });
  bench("uncompiled_resolve_tagged_union_64", 20_000, || {
    black_box(tagged_schema.resolve(black_box(&tagged_val))).unwrap();
  });

  // 13: CompiledSchema::validate untagged 5-variant OneOf
  let untagged_compiled = SchemaType::OneOf {
    variants: vec![SchemaType::boolean(), SchemaType::integer_range(Some(0), Some(1000)), SchemaType::string(), SchemaType::array(SchemaType::integer()).build(), make_obj_schema(4, false)],
  }
  .compile();
  let untagged_val = ConfigValue::Int(500);
  bench("compiled_validate_untagged_oneof", 200_000, || {
    black_box(untagged_compiled.validate(black_box(&untagged_val))).unwrap();
  });

  // 14: CompiledSchema & SchemaType::validate/resolve 32-value string one_of
  let enum_schema = SchemaType::one_of((0..32).map(|i| format!("option_{i:02}")));
  let enum_compiled = enum_schema.compile();
  let enum_val = ConfigValue::String("option_27".into());
  bench("compiled_validate_str_enum_32", 500_000, || {
    black_box(enum_compiled.validate(black_box(&enum_val))).unwrap();
  });
  bench("uncompiled_validate_str_enum_32", 200_000, || {
    black_box(enum_schema.validate(black_box(&enum_val))).unwrap();
  });
  bench("uncompiled_resolve_str_enum_32", 200_000, || {
    black_box(enum_schema.resolve(black_box(&enum_val))).unwrap();
  });

  // 15: CompiledSchema::resolve with defaults
  let def_schema = make_obj_schema(16, true);
  let def_compiled = def_schema.compile();
  let def_input = make_obj_val(16, true);
  bench("compiled_resolve_obj_16_defs", 50_000, || {
    black_box(def_compiled.resolve(black_box(&def_input))).unwrap();
  });

  // 16: CompiledSchema & SchemaType::resolve with NO defaults (200 objects)
  bench("compiled_resolve_arr_200_no_defs", 2_000, || {
    black_box(arr_obj_compiled.resolve(black_box(&arr_obj_val))).unwrap();
  });
  bench("uncompiled_resolve_arr_200_no_defs", 1_000, || {
    black_box(arr_obj_schema.resolve(black_box(&arr_obj_val))).unwrap();
  });

  // 16b: Nested array of 200 objects (depth 1, no defaults)
  let nested_arr_schema = SchemaType::object().required_field("items", arr_obj_schema.clone()).build();
  let nested_arr_compiled = nested_arr_schema.compile();
  let nested_arr_val = ConfigValue::object(vec![("items".into(), arr_obj_val.clone())]);
  bench("compiled_validate_nested_arr_200_objs", 2_000, || {
    black_box(nested_arr_compiled.validate(black_box(&nested_arr_val))).unwrap();
  });
  bench("uncompiled_validate_nested_arr_200_objs", 1_000, || {
    black_box(nested_arr_schema.validate(black_box(&nested_arr_val))).unwrap();
  });
  bench("compiled_resolve_nested_arr_200_no_defs", 2_000, || {
    black_box(nested_arr_compiled.resolve(black_box(&nested_arr_val))).unwrap();
  });
  bench("uncompiled_resolve_nested_arr_200_no_defs", 1_000, || {
    black_box(nested_arr_schema.resolve(black_box(&nested_arr_val))).unwrap();
  });

  // 17-18: Uncompiled SchemaType::validate & resolve
  bench("uncompiled_validate_arr_200_objs", 1_000, || {
    black_box(arr_obj_schema.validate(black_box(&arr_obj_val))).unwrap();
  });
  bench("uncompiled_resolve_obj_16_defs", 20_000, || {
    black_box(def_schema.resolve(black_box(&def_input))).unwrap();
  });

  // 18b-18e: Flat 12-field & nested/enum 12-field uncompiled vs compiled
  let flat12_schema = make_obj_schema(12, false);
  let flat12_compiled = flat12_schema.compile();
  let flat12_val = make_obj_val(12, false);
  bench("compiled_validate_flat_12", 100_000, || {
    black_box(flat12_compiled.validate(black_box(&flat12_val))).unwrap();
  });
  bench("uncompiled_validate_flat_12", 50_000, || {
    black_box(flat12_schema.validate(black_box(&flat12_val))).unwrap();
  });
  let flat12_def_schema = make_obj_schema(12, true);
  let flat12_def_compiled = flat12_def_schema.compile();
  let flat12_def_val = make_obj_val(12, true);
  bench("compiled_resolve_flat_12", 50_000, || {
    black_box(flat12_def_compiled.resolve(black_box(&flat12_def_val))).unwrap();
  });
  bench("uncompiled_resolve_flat_12", 20_000, || {
    black_box(flat12_def_schema.resolve(black_box(&flat12_def_val))).unwrap();
  });

  let nested_enum_12_schema = SchemaType::object()
    .required_field("name", SchemaType::String { min_len: Some(1), max_len: Some(64), one_of: None, format: None })
    .required_field("mode", SchemaType::one_of(["fast", "safe", "strict", "balanced"]))
    .required_field("port", SchemaType::integer_range(Some(1), Some(65535)))
    .required_field("ratio", SchemaType::number_range(Some(0.0), Some(1.0)))
    .required_field("enabled", SchemaType::boolean())
    .optional_field("label", SchemaType::string().optional())
    .required_field("tags", SchemaType::array(SchemaType::string()).max_items(16).build())
    .required_field(
      "limits",
      SchemaType::object()
        .required_field("max_conn", SchemaType::integer_range(Some(1), Some(10_000)))
        .field_with_default("timeout_ms", SchemaType::integer_range(Some(1), Some(60_000)), ConfigValue::Int(5000))
        .build(),
    )
    .optional_field("meta", SchemaType::map(SchemaType::string()))
    .field_with_default("retries", SchemaType::integer_range(Some(0), Some(10)), ConfigValue::Int(3))
    .field_with_default("level", SchemaType::one_of(["debug", "info", "warn", "error"]), ConfigValue::String("info".into()))
    .field_with_default("version", SchemaType::integer_range(Some(1), Some(99)), ConfigValue::Int(1))
    .build();
  let nested_enum_12_compiled = nested_enum_12_schema.compile();
  let nested_enum_12_val = ConfigValue::object(vec![
    ("name".into(), ConfigValue::String("worker".into())),
    ("mode".into(), ConfigValue::String("safe".into())),
    ("port".into(), ConfigValue::Int(8080)),
    ("ratio".into(), ConfigValue::Float(0.5)),
    ("enabled".into(), ConfigValue::Bool(true)),
    ("label".into(), ConfigValue::String("prod".into())),
    ("tags".into(), ConfigValue::Array(vec![ConfigValue::String("a".into()), ConfigValue::String("b".into())])),
    ("limits".into(), ConfigValue::object(vec![("max_conn".into(), ConfigValue::Int(128))])),
    ("meta".into(), ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into()))])),
    ("retries".into(), ConfigValue::Int(2)),
    ("level".into(), ConfigValue::String("warn".into())),
    ("version".into(), ConfigValue::Int(1)),
  ]);
  let nested_enum_12_resolve_val = ConfigValue::object(vec![
    ("name".into(), ConfigValue::String("worker".into())),
    ("mode".into(), ConfigValue::String("safe".into())),
    ("port".into(), ConfigValue::Int(8080)),
    ("ratio".into(), ConfigValue::Float(0.5)),
    ("enabled".into(), ConfigValue::Bool(true)),
    ("label".into(), ConfigValue::String("prod".into())),
    ("tags".into(), ConfigValue::Array(vec![ConfigValue::String("a".into()), ConfigValue::String("b".into())])),
    ("limits".into(), ConfigValue::object(vec![("max_conn".into(), ConfigValue::Int(128))])),
    ("meta".into(), ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into()))])),
  ]);
  bench("compiled_validate_nested_enum_12", 100_000, || {
    black_box(nested_enum_12_compiled.validate(black_box(&nested_enum_12_val))).unwrap();
  });
  bench("uncompiled_validate_nested_enum_12", 20_000, || {
    black_box(nested_enum_12_schema.validate(black_box(&nested_enum_12_val))).unwrap();
  });
  bench("compiled_resolve_nested_enum_12", 50_000, || {
    black_box(nested_enum_12_compiled.resolve(black_box(&nested_enum_12_resolve_val))).unwrap();
  });
  bench("uncompiled_resolve_nested_enum_12", 20_000, || {
    black_box(nested_enum_12_schema.resolve(black_box(&nested_enum_12_resolve_val))).unwrap();
  });

  // 18f-18j: AST engine fast-path workloads (nested arrays, tagged union 64, str enum 256, default-free resolve, small N<16)
  let union32_variants: Vec<SchemaType> =
    (0..32).map(|i| SchemaType::object().required_field("kind", SchemaType::one_of([format!("u{i:02}")])).required_field("val", SchemaType::integer_range(Some(0), Some(10_000))).build()).collect();
  let union32 = SchemaType::Union { variants: union32_variants };
  let nested_arr_union32_schema = SchemaType::object().required_field("items", SchemaType::array(union32.clone()).build()).build();
  let nested_arr_union32_compiled = nested_arr_union32_schema.compile();
  let nested_arr_1024_val = ConfigValue::object(vec![(
    "items".into(),
    ConfigValue::Array((0..1024).map(|i| ConfigValue::object(vec![("kind".into(), ConfigValue::String(format!("u{:02}", i % 32))), ("val".into(), ConfigValue::Int(i as i64))])).collect()),
  )]);
  bench("compiled_validate_nested_arr_u32_1024", 1_000, || {
    black_box(nested_arr_union32_compiled.validate(black_box(&nested_arr_1024_val))).unwrap();
  });
  bench("uncompiled_validate_nested_arr_u32_1024", 200, || {
    black_box(nested_arr_union32_schema.validate(black_box(&nested_arr_1024_val))).unwrap();
  });

  let nested_arr_small_8_val = ConfigValue::object(vec![(
    "items".into(),
    ConfigValue::Array((0..8).map(|i| ConfigValue::object(vec![("kind".into(), ConfigValue::String(format!("u{:02}", i % 32))), ("val".into(), ConfigValue::Int(i as i64))])).collect()),
  )]);
  bench("uncompiled_validate_nested_arr_u32_8", 20_000, || {
    black_box(nested_arr_union32_schema.validate(black_box(&nested_arr_small_8_val))).unwrap();
  });

  let enum256_schema = SchemaType::one_of((0..256).map(|i| format!("option_{i:03}")));
  let enum256_compiled = enum256_schema.compile();
  let enum256_val = ConfigValue::String("option_241".into());
  bench("compiled_validate_str_enum_256", 500_000, || {
    black_box(enum256_compiled.validate(black_box(&enum256_val))).unwrap();
  });
  bench("uncompiled_validate_str_enum_256", 100_000, || {
    black_box(enum256_schema.validate(black_box(&enum256_val))).unwrap();
  });

  let arr_u32_schema = SchemaType::array(union32).build();
  let arr_u32_compiled = arr_u32_schema.compile();
  let arr_u32_256_val =
    ConfigValue::Array((0..256).map(|i| ConfigValue::object(vec![("kind".into(), ConfigValue::String(format!("u{:02}", i % 32))), ("val".into(), ConfigValue::Int(i as i64))])).collect());
  bench("compiled_resolve_arr_u32_256_no_defs", 2_000, || {
    black_box(arr_u32_compiled.resolve(black_box(&arr_u32_256_val))).unwrap();
  });
  bench("uncompiled_resolve_arr_u32_256_no_defs", 500, || {
    black_box(arr_u32_schema.resolve(black_box(&arr_u32_256_val))).unwrap();
  });

  // 19-20: JSON Schema import & emission
  #[cfg(feature = "json-schema-import")]
  {
    let json_schema_doc = make_json_schema_with_refs();
    bench("schema_from_json_schema_refs", 5_000, || {
      black_box(SchemaType::from_json_schema(black_box(&json_schema_doc))).unwrap();
    });
  }
  bench("schema_to_json_schema_rich", 5_000, || {
    black_box(rich_schema.to_json_schema(Some("Rich"), Some("Benchmark schema")));
  });
}
