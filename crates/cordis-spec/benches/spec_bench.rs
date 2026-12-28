#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::Instant;

use cordis_spec::{ConfigObject, ConfigValue, SchemaKind, SchemaType, deep_equal};

fn bench_ns(name: &str, iters: u64, mut f: impl FnMut()) -> f64 {
  let warmup = (iters / 20).clamp(1, 5_000);
  for _ in 0..warmup {
    f();
  }
  let t0 = Instant::now();
  for _ in 0..iters {
    f();
  }
  let ns = t0.elapsed().as_nanos() as f64 / iters as f64;
  eprintln!("  {name:<36} {ns:>9.2} ns/iter ({:>8.2} Mops/s)", 1e3 / ns);
  ns
}

fn str_len(min: usize, max: usize) -> SchemaType {
  SchemaType::from(SchemaKind::String { min_len: Some(min), max_len: Some(max), one_of: None, format: None })
}

fn make_obj_schema(n: usize, with_defaults: bool) -> SchemaType {
  (0..n)
    .fold(SchemaType::object(), |b, i| {
      let k = format!("field_{i:03}");
      if with_defaults && i % 2 == 1 {
        b.field_with_default(&k, SchemaType::integer_range(Some(0), Some(100_000)), ConfigValue::Int(i as i64))
      } else if i % 3 == 0 {
        b.required_field(&k, str_len(1, 64))
      } else if i % 3 == 1 {
        b.required_field(&k, SchemaType::integer_range(Some(0), Some(100_000)))
      } else {
        b.required_field(&k, SchemaType::boolean())
      }
    })
    .build()
}

fn make_obj_val(n: usize, skip_odd: bool) -> ConfigValue {
  ConfigValue::object(
    (0..n)
      .filter(|i| !(skip_odd && i % 2 == 1))
      .map(|i| {
        let v = if i % 3 == 0 {
          ConfigValue::String(format!("value_{i:03}"))
        } else if i % 3 == 1 {
          ConfigValue::Int(i as i64 * 7)
        } else {
          ConfigValue::Bool(i % 2 == 0)
        };
        (format!("field_{i:03}"), v)
      })
      .collect::<Vec<_>>(),
  )
}

fn tagged_union(n: usize, extra_field: bool) -> SchemaType {
  SchemaType::union(
    (0..n)
      .map(|i| {
        let b = SchemaType::object().required_field("kind", SchemaType::one_of([format!("v{i:02}")])).required_field("val", SchemaType::integer_range(Some(0), Some(1_000)));
        if extra_field { b.required_field("flag", SchemaType::boolean()).build() } else { b.build() }
      })
      .collect::<Vec<_>>(),
  )
}

fn make_rich_schema() -> SchemaType {
  let item = SchemaType::object()
    .required_field("id", str_len(1, 64))
    .required_field("kind", SchemaType::one_of((0..32).map(|i| format!("kind_{i:02}"))))
    .required_field("port", SchemaType::integer_range(Some(1), Some(65535)))
    .required_field("ratio", SchemaType::number_range(Some(0.0), Some(1.0)))
    .required_field("enabled", SchemaType::boolean())
    .optional_field("tag", SchemaType::string())
    .field_with_default("retries", SchemaType::integer_range(Some(0), Some(10)), ConfigValue::Int(3))
    .field_with_default("mode", SchemaType::one_of(["fast", "safe", "strict"]), ConfigValue::String("safe".into()))
    .build();
  let variants: Vec<_> = (0..16)
    .map(|i| {
      SchemaType::object()
        .required_field("type", SchemaType::one_of([format!("variant_{i:02}")]))
        .required_field("payload", SchemaType::integer_range(Some(0), Some(100_000)))
        .field_with_default("priority", SchemaType::integer_range(Some(0), Some(10)), ConfigValue::Int(1))
        .build()
    })
    .collect();
  SchemaType::object()
    .required_field("name", str_len(1, 128))
    .required_field("items", SchemaType::array(item).max_items(500).build())
    .required_field("event", SchemaType::union(variants))
    .optional_field("labels", SchemaType::map(SchemaType::string()))
    .field_with_default("version", SchemaType::integer_range(Some(1), Some(99)), ConfigValue::Int(1))
    .build()
}

fn main() {
  eprintln!("cordis-spec benchmark:");

  // 1. ConfigObject lookup, construction, mutation, and deep_equal
  let small_obj = ConfigObject::from_entries((0..5).map(|i| (format!("k{i}"), ConfigValue::Int(i))).collect());
  bench_ns("obj_lookup_small", 500_000, || {
    black_box(small_obj.get(black_box("k3")));
    black_box(small_obj.get(black_box("missing")));
  });

  let large_entries: Vec<_> = (0..64).map(|i| (format!("field_{i:03}"), ConfigValue::Int(i))).collect();
  let large_obj = ConfigObject::from_entries(large_entries.clone());
  let lookup_keys: Vec<_> = (0..16).map(|i| format!("field_{:03}", i * 4)).collect();
  bench_ns("obj_lookup_large_64", 100_000, || {
    for k in &lookup_keys {
      black_box(large_obj.get(black_box(k.as_str())));
    }
    black_box(large_obj.get(black_box("not_present")));
  });

  bench_ns("obj_from_entries_64", 10_000, || {
    black_box(ConfigObject::from_entries(black_box(large_entries.clone())));
  });

  let mut mut_obj = large_obj.clone();
  bench_ns("obj_insert_remove_64", 200_000, || {
    mut_obj.insert("transient_key", ConfigValue::Int(99));
    mut_obj.insert("transient_key", ConfigValue::Int(100));
    black_box(mut_obj.remove(black_box("transient_key")));
  });

  let eq_a = ConfigValue::object((0..32).map(|i| (format!("k_{i:02}"), make_obj_val(8, false))).collect::<Vec<_>>());
  let mut rev_entries = eq_a.as_object().unwrap().to_vec();
  rev_entries.reverse();
  let eq_rev = ConfigValue::object(rev_entries);
  bench_ns("deep_equal_rev_32", 20_000, || {
    black_box(deep_equal(black_box(&eq_a), black_box(&eq_rev)));
  });

  // 2. Compiled object / array / union validation and resolve
  let (obj16_s, obj16_v) = (make_obj_schema(16, false), make_obj_val(16, false));
  let obj16_c = obj16_s.compile();
  let mut obj16_rev = obj16_v.as_object().unwrap().to_vec();
  obj16_rev.reverse();
  let obj16_shuffled_v = ConfigValue::object(obj16_rev);
  bench_ns("compiled_validate_obj_16", 100_000, || {
    black_box(obj16_c.validate(black_box(&obj16_v))).unwrap();
  });
  bench_ns("compiled_validate_obj_16_shuffled", 100_000, || {
    black_box(obj16_c.validate(black_box(&obj16_shuffled_v))).unwrap();
  });

  let arr_int_c = SchemaType::array(SchemaType::integer_range(Some(0), Some(10_000))).max_items(2_000).build().compile();
  let arr_int_v = ConfigValue::Array((0..1_000).map(ConfigValue::Int).collect());
  bench_ns("compiled_validate_arr_1000_ints", 20_000, || {
    black_box(arr_int_c.validate(black_box(&arr_int_v))).unwrap();
  });

  let arr_obj_s = SchemaType::array(make_obj_schema(8, false)).build();
  let arr_obj_c = arr_obj_s.compile();
  let arr_obj_v = ConfigValue::Array((0..200).map(|_| make_obj_val(8, false)).collect());
  bench_ns("compiled_validate_arr_200_objs", 3_000, || {
    black_box(arr_obj_c.validate(black_box(&arr_obj_v))).unwrap();
  });

  let tagged_2f_s = tagged_union(64, false);
  let tagged_2f_c = tagged_2f_s.compile();
  let tagged_2f_v = ConfigValue::object(vec![("kind".into(), "v57".into()), ("val".into(), 42_i64.into())]);
  bench_ns("compiled_validate_tagged_union_64", 300_000, || {
    black_box(tagged_2f_c.validate(black_box(&tagged_2f_v))).unwrap();
  });

  let tagged_3f_c = tagged_union(64, true).compile();
  let tagged_3f_v = ConfigValue::object(vec![("kind".into(), "v57".into()), ("val".into(), 42_i64.into()), ("flag".into(), true.into())]);
  bench_ns("compiled_validate_tagged_union_3f", 300_000, || {
    black_box(tagged_3f_c.validate(black_box(&tagged_3f_v))).unwrap();
  });

  let enum_s = SchemaType::one_of((0..32).map(|i| format!("option_{i:02}")));
  let enum_c = enum_s.compile();
  let enum_v = ConfigValue::String("option_27".into());
  bench_ns("compiled_validate_str_enum_32", 500_000, || {
    black_box(enum_c.validate(black_box(&enum_v))).unwrap();
  });

  let (def16_s, def16_v) = (make_obj_schema(16, true), make_obj_val(16, true));
  let def16_c = def16_s.compile();
  bench_ns("compiled_resolve_obj_16_defs", 50_000, || {
    black_box(def16_c.resolve(black_box(&def16_v))).unwrap();
  });

  // 3. Uncompiled SchemaType::validate and resolve
  let (flat12_s, flat12_v) = (make_obj_schema(12, false), make_obj_val(12, false));
  bench_ns("uncompiled_validate_flat_12", 50_000, || {
    black_box(flat12_s.validate(black_box(&flat12_v))).unwrap();
  });

  let (flat12_ds, flat12_dv) = (make_obj_schema(12, true), make_obj_val(12, true));
  bench_ns("uncompiled_resolve_flat_12_defs", 20_000, || {
    black_box(flat12_ds.resolve(black_box(&flat12_dv))).unwrap();
  });

  bench_ns("uncompiled_validate_tagged_union_64", 50_000, || {
    black_box(tagged_2f_s.validate(black_box(&tagged_2f_v))).unwrap();
  });

  bench_ns("uncompiled_validate_arr_200_objs", 2_000, || {
    black_box(arr_obj_s.validate(black_box(&arr_obj_v))).unwrap();
  });

  bench_ns("uncompiled_resolve_arr_200_objs", 2_000, || {
    black_box(arr_obj_s.resolve(black_box(&arr_obj_v))).unwrap();
  });

  bench_ns("uncompiled_validate_str_enum_32", 200_000, || {
    black_box(enum_s.validate(black_box(&enum_v))).unwrap();
  });

  let enum256_s = SchemaType::one_of((0..256).map(|i| format!("option_{i:03}")));
  let enum256_v = ConfigValue::String("option_241".into());
  bench_ns("uncompiled_validate_str_enum_256", 50_000, || {
    black_box(enum256_s.validate(black_box(&enum256_v))).unwrap();
  });

  // 4. Schema compilation latency
  let rich_schema = make_rich_schema();
  bench_ns("schema_compile_rich", 5_000, || {
    black_box(black_box(&rich_schema).compile());
  });
}
