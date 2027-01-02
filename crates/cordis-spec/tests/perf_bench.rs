#![forbid(unsafe_code)]

#[path = "../../../tests/common_bench.rs"]
mod common_bench;

use std::hint::black_box;

use common_bench::bench;
use cordis_spec::schema::{SchemaKind, SchemaType, StringFormat};
use cordis_spec::value::{ConfigObject, ConfigValue, deep_equal};

fn str_len(min: usize, max: usize) -> SchemaType {
  SchemaType::string().min_len(min).max_len(max)
}
fn tagged_union(n: usize, field: &str, prefix: &str, max_v: i64, with_prio: bool) -> SchemaType {
  SchemaType::union(
    (0..n)
      .map(|i| {
        let b = SchemaType::object().required_field(field, SchemaType::one_of([format!("{prefix}{i:02}")])).required_field("val", SchemaType::integer_range(Some(0), Some(max_v)));
        if with_prio { b.field_with_default("priority", SchemaType::integer_range(Some(0), Some(10)), ConfigValue::Int(1)).build() } else { b.build() }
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

fn make_open_obj_schema(n: usize) -> SchemaType {
  (0..n)
    .fold(SchemaType::object(), |b, i| {
      let k = format!("field_{i:03}");
      if i % 3 == 0 {
        b.required_field(&k, str_len(1, 64))
      } else if i % 3 == 1 {
        b.required_field(&k, SchemaType::integer_range(Some(0), Some(100_000)))
      } else {
        b.required_field(&k, SchemaType::boolean())
      }
    })
    .lenient()
    .build()
}

fn tagged_oneof(n: usize) -> SchemaType {
  SchemaType::from(SchemaKind::OneOf {
    variants: (0..n)
      .map(|i| SchemaType::object().required_field("kind", SchemaType::one_of([format!("v{i:04}")])).required_field("val", SchemaType::integer_range(Some(0), Some(1000))).build())
      .collect(),
  })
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

fn u32_arr(n: usize) -> ConfigValue {
  ConfigValue::Array((0..n).map(|i| ConfigValue::object(vec![("kind".into(), ConfigValue::String(format!("u{:02}", i % 32))), ("val".into(), ConfigValue::Int(i as i64))])).collect())
}

#[test]
#[ignore]
fn run_perf_benchmarks() {
  macro_rules! b {
    ($name:expr, $n:expr, $e:expr) => {
      bench($name, $n, || {
        black_box($e);
      });
    };
    (ok $name:expr, $n:expr, $e:expr) => {
      bench($name, $n, || {
        black_box($e).unwrap();
      });
    };
  }

  let small_obj = ConfigObject::from_entries((0..5).map(|i| (format!("k{i}"), ConfigValue::Int(i))).collect());
  bench("value_object_lookup_small", 500_000, || {
    black_box(small_obj.get(black_box("k3")));
    black_box(small_obj.get(black_box("missing")));
  });

  let large_entries: Vec<_> = (0..64).map(|i| (format!("field_{i:03}"), ConfigValue::Int(i))).collect();
  let large_obj = ConfigObject::from_entries(large_entries.clone());
  let lookup_keys: Vec<_> = (0..16).map(|i| format!("field_{:03}", i * 4)).collect();
  bench("value_object_lookup_large_16", 100_000, || {
    for k in &lookup_keys {
      black_box(large_obj.get(black_box(k.as_str())));
    }
    black_box(large_obj.get(black_box("not_present")));
  });
  b!("value_object_from_entries_64", 10_000, ConfigObject::from_entries(black_box(large_entries.clone())));

  let mut mut_obj = large_obj.clone();
  bench("obj_insert_remove_64", 200_000, || {
    mut_obj.insert("transient_key", ConfigValue::Int(99));
    mut_obj.insert("transient_key", ConfigValue::Int(100));
    black_box(mut_obj.remove(black_box("transient_key")));
  });

  let eq_a = ConfigValue::object((0..32).map(|i| (format!("k_{i:02}"), make_obj_val(8, false))).collect::<Vec<_>>());
  let eq_b = eq_a.clone();
  let mut rev_entries = eq_a.as_object().unwrap().to_vec();
  rev_entries.reverse();
  let eq_rev = ConfigValue::object(rev_entries);
  b!("value_deep_equal_same_order", 20_000, deep_equal(black_box(&eq_a), black_box(&eq_b)));
  b!("value_deep_equal_rev_order", 20_000, deep_equal(black_box(&eq_a), black_box(&eq_rev)));

  let serde_val = make_obj_val(32, false);
  bench("value_postcard_roundtrip_32", 10_000, || {
    let bytes = postcard::to_allocvec(black_box(&serde_val)).unwrap();
    black_box(postcard::from_bytes::<ConfigValue>(black_box(&bytes)).unwrap());
  });

  let rich_schema = make_rich_schema();
  b!("schema_compile_rich", 5_000, black_box(&rich_schema).compile());

  let fwd_chain_schema = {
    let mut defs: Vec<(String, SchemaType)> = (0..4_080).map(|i| (format!("d{i:04}"), SchemaType::ref_def(format!("d{:04}", i + 1)))).collect();
    defs.push(("d4080".into(), SchemaType::object().field_with_default("x", SchemaType::integer(), ConfigValue::Int(1)).build()));
    SchemaType::defs(defs, SchemaType::ref_def("d0000"))
  };
  b!("schema_compile_fwd_ref_chain_4080", 20, black_box(&fwd_chain_schema).compile());

  let rev_chain_schema = {
    let mut defs = Vec::with_capacity(4_081);
    defs.push(("d0000".into(), SchemaType::integer()));
    for i in 1..=4_080 {
      defs.push((format!("d{i:04}"), SchemaType::ref_def(format!("d{:04}", i - 1))));
    }
    SchemaType::defs(defs, SchemaType::union([SchemaType::string(), SchemaType::ref_def("d4080")]))
  };
  b!("schema_compile_rev_ref_chain_4080", 20, black_box(&rev_chain_schema).compile());

  let many_defaults_schema = {
    let mut defs = Vec::with_capacity(34);
    for i in 0..32usize {
      let next = format!("n{i:02}_next");
      defs.push((format!("n{i:02}"), SchemaType::union([SchemaType::ref_def(&next), SchemaType::ref_def(&next)])));
      defs.push((next, SchemaType::ref_def(format!("n{:02}", i + 1))));
    }
    defs.push(("n32".into(), SchemaType::integer_range(Some(10), Some(20))));
    let mut obj = SchemaType::object();
    for i in 0..2_000usize {
      obj = obj.field_with_default(&format!("f{i:04}"), SchemaType::ref_def("n00"), ConfigValue::Int(0));
    }
    SchemaType::defs(defs, obj.build())
  };
  b!("schema_compile_2000_defaults_budget", 5, black_box(&many_defaults_schema).compile());

  for (name, n, iters) in [("compiled_validate_obj_16", 16, 100_000), ("compiled_validate_obj_96", 96, 20_000)] {
    let (c, v) = (make_obj_schema(n, false).compile(), make_obj_val(n, false));
    b!(ok name, iters, c.validate(black_box(&v)));
    if n == 16 {
      let mut rev = v.as_object().unwrap().to_vec();
      rev.reverse();
      let shuffled = ConfigValue::object(rev);
      b!(ok "compiled_validate_obj_16_shuffled", iters, c.validate(black_box(&shuffled)));
    }
  }

  let arr_int_c = SchemaType::array(SchemaType::integer_range(Some(0), Some(10_000))).max_items(2000).build().compile();
  let arr_int_v = ConfigValue::Array((0..1000).map(ConfigValue::Int).collect());
  b!(ok "compiled_validate_arr_1000_ints", 10_000, arr_int_c.validate(black_box(&arr_int_v)));

  let arr_obj_s = SchemaType::array(make_obj_schema(8, false)).build();
  let arr_obj_c = arr_obj_s.compile();
  let arr_obj_v = ConfigValue::Array((0..200).map(|_| make_obj_val(8, false)).collect());
  b!(ok "compiled_validate_arr_200_objs", 2_000, arr_obj_c.validate(black_box(&arr_obj_v)));

  let tuple_c = SchemaType::tuple([str_len(1, 64), SchemaType::integer_range(Some(0), Some(100_000)), SchemaType::boolean(), SchemaType::number_range(Some(0.0), Some(1.0))])
    .rest(SchemaType::integer_range(Some(0), Some(10_000)))
    .max_items(32)
    .build()
    .compile();
  let tuple_v = ConfigValue::Array(vec!["event_alpha".into(), 42_i64.into(), true.into(), 0.75_f64.into(), 10_i64.into(), 20_i64.into(), 30_i64.into(), 40_i64.into()]);
  b!(ok "compiled_validate_tuple_hetero", 200_000, tuple_c.validate(black_box(&tuple_v)));

  let tagged_s = tagged_union(64, "kind", "v", 1000, false);
  let tagged_c = tagged_s.compile();
  let tagged_v = ConfigValue::object(vec![("kind".into(), "v57".into()), ("val".into(), 42_i64.into())]);
  b!(ok "compiled_validate_tagged_union_64", 200_000, tagged_c.validate(black_box(&tagged_v)));
  b!(ok "uncompiled_validate_tagged_union_64", 20_000, tagged_s.validate(black_box(&tagged_v)));
  b!(ok "uncompiled_resolve_tagged_union_64", 20_000, tagged_s.resolve(black_box(&tagged_v)));

  let tagged_3f_c = SchemaType::union(
    (0..64)
      .map(|i| {
        SchemaType::object()
          .required_field("kind", SchemaType::one_of([format!("v{i:02}")]))
          .required_field("val", SchemaType::integer_range(Some(0), Some(1_000)))
          .required_field("flag", SchemaType::boolean())
          .build()
      })
      .collect::<Vec<_>>(),
  )
  .compile();
  let tagged_3f_v = ConfigValue::object(vec![("kind".into(), "v57".into()), ("val".into(), 42_i64.into()), ("flag".into(), true.into())]);
  b!(ok "compiled_validate_tagged_union_3f", 300_000, tagged_3f_c.validate(black_box(&tagged_3f_v)));

  let untagged_c = SchemaType::from(SchemaKind::OneOf {
    variants: vec![SchemaType::boolean(), SchemaType::integer_range(Some(0), Some(1000)), SchemaType::string(), SchemaType::array(SchemaType::integer()).build(), make_obj_schema(4, false)],
  })
  .compile();
  let untagged_v = ConfigValue::Int(500);
  b!(ok "compiled_validate_untagged_oneof", 200_000, untagged_c.validate(black_box(&untagged_v)));

  let enum_s = SchemaType::one_of((0..32).map(|i| format!("option_{i:02}")));
  let enum_c = enum_s.compile();
  let enum_v = ConfigValue::String("option_27".into());
  b!(ok "compiled_validate_str_enum_32", 500_000, enum_c.validate(black_box(&enum_v)));
  b!(ok "uncompiled_validate_str_enum_32", 200_000, enum_s.validate(black_box(&enum_v)));
  b!(ok "uncompiled_resolve_str_enum_32", 200_000, enum_s.resolve(black_box(&enum_v)));

  let (def_s, def_in) = (make_obj_schema(16, true), make_obj_val(16, true));
  let def_c = def_s.compile();
  b!(ok "compiled_resolve_obj_16_defs", 50_000, def_c.resolve(black_box(&def_in)));
  b!(ok "compiled_resolve_arr_200_no_defs", 2_000, arr_obj_c.resolve(black_box(&arr_obj_v)));
  b!(ok "uncompiled_resolve_arr_200_no_defs", 1_000, arr_obj_s.resolve(black_box(&arr_obj_v)));

  let nested_arr_s = SchemaType::object().required_field("items", arr_obj_s.clone()).build();
  let nested_arr_c = nested_arr_s.compile();
  let nested_arr_v = ConfigValue::object(vec![("items".into(), arr_obj_v.clone())]);
  b!(ok "compiled_validate_nested_arr_200_objs", 2_000, nested_arr_c.validate(black_box(&nested_arr_v)));
  b!(ok "uncompiled_validate_nested_arr_200_objs", 1_000, nested_arr_s.validate(black_box(&nested_arr_v)));
  b!(ok "compiled_resolve_nested_arr_200_no_defs", 2_000, nested_arr_c.resolve(black_box(&nested_arr_v)));
  b!(ok "uncompiled_resolve_nested_arr_200_no_defs", 1_000, nested_arr_s.resolve(black_box(&nested_arr_v)));
  b!(ok "uncompiled_validate_arr_200_objs", 1_000, arr_obj_s.validate(black_box(&arr_obj_v)));
  b!(ok "uncompiled_resolve_obj_16_defs", 20_000, def_s.resolve(black_box(&def_in)));

  let (flat12_s, flat12_v) = (make_obj_schema(12, false), make_obj_val(12, false));
  let flat12_c = flat12_s.compile();
  b!(ok "compiled_validate_flat_12", 100_000, flat12_c.validate(black_box(&flat12_v)));
  b!(ok "uncompiled_validate_flat_12", 50_000, flat12_s.validate(black_box(&flat12_v)));
  let (flat12_ds, flat12_dv) = (make_obj_schema(12, true), make_obj_val(12, true));
  let flat12_dc = flat12_ds.compile();
  b!(ok "compiled_resolve_flat_12", 50_000, flat12_dc.resolve(black_box(&flat12_dv)));
  b!(ok "uncompiled_resolve_flat_12", 20_000, flat12_ds.resolve(black_box(&flat12_dv)));

  let ne12_s = SchemaType::object()
    .required_field("name", str_len(1, 64))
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
        .field_with_default("timeout_ms", SchemaType::integer_range(Some(1), Some(60_000)), 5000_i64.into())
        .build(),
    )
    .optional_field("meta", SchemaType::map(SchemaType::string()))
    .field_with_default("retries", SchemaType::integer_range(Some(0), Some(10)), 3_i64.into())
    .field_with_default("level", SchemaType::one_of(["debug", "info", "warn", "error"]), "info".into())
    .field_with_default("version", SchemaType::integer_range(Some(1), Some(99)), 1_i64.into())
    .build();
  let ne12_c = ne12_s.compile();
  let base_e = vec![
    ("name".into(), "worker".into()),
    ("mode".into(), "safe".into()),
    ("port".into(), 8080_i64.into()),
    ("ratio".into(), 0.5_f64.into()),
    ("enabled".into(), true.into()),
    ("label".into(), "prod".into()),
    ("tags".into(), ConfigValue::Array(vec!["a".into(), "b".into()])),
    ("limits".into(), ConfigValue::object(vec![("max_conn".into(), 128_i64.into())])),
    ("meta".into(), ConfigValue::object(vec![("env".into(), "prod".into())])),
  ];
  let ne12_res_v = ConfigValue::object(base_e.clone());
  let mut full_e = base_e;
  full_e.extend([("retries".into(), 2_i64.into()), ("level".into(), "warn".into()), ("version".into(), 1_i64.into())]);
  let ne12_v = ConfigValue::object(full_e);
  b!(ok "compiled_validate_nested_enum_12", 100_000, ne12_c.validate(black_box(&ne12_v)));
  b!(ok "uncompiled_validate_nested_enum_12", 20_000, ne12_s.validate(black_box(&ne12_v)));
  b!(ok "compiled_resolve_nested_enum_12", 50_000, ne12_c.resolve(black_box(&ne12_res_v)));
  b!(ok "uncompiled_resolve_nested_enum_12", 20_000, ne12_s.resolve(black_box(&ne12_res_v)));

  let union32 = tagged_union(32, "kind", "u", 10_000, false);
  let nu32_s = SchemaType::object().required_field("items", SchemaType::array(union32.clone()).build()).build();
  let nu32_c = nu32_s.compile();
  let nu32_1024 = ConfigValue::object(vec![("items".into(), u32_arr(1024))]);
  b!(ok "compiled_validate_nested_arr_u32_1024", 1_000, nu32_c.validate(black_box(&nu32_1024)));
  b!(ok "uncompiled_validate_nested_arr_u32_1024", 200, nu32_s.validate(black_box(&nu32_1024)));
  let nu32_8 = ConfigValue::object(vec![("items".into(), u32_arr(8))]);
  b!(ok "uncompiled_validate_nested_arr_u32_8", 20_000, nu32_s.validate(black_box(&nu32_8)));

  let enum256_s = SchemaType::one_of((0..256).map(|i| format!("option_{i:03}")));
  let enum256_c = enum256_s.compile();
  let enum256_v = ConfigValue::String("option_241".into());
  b!(ok "compiled_validate_str_enum_256", 500_000, enum256_c.validate(black_box(&enum256_v)));
  b!(ok "uncompiled_validate_str_enum_256", 100_000, enum256_s.validate(black_box(&enum256_v)));

  let arr_u32_s = SchemaType::array(union32).build();
  let arr_u32_c = arr_u32_s.compile();
  let arr_u32_v = u32_arr(256);
  b!(ok "compiled_resolve_arr_u32_256_no_defs", 2_000, arr_u32_c.resolve(black_box(&arr_u32_v)));
  b!(ok "uncompiled_resolve_arr_u32_256_no_defs", 500, arr_u32_s.resolve(black_box(&arr_u32_v)));

  // Large-schema open objects (n = 16, 64, 256, 1024)
  for (n, c_iters, u_iters) in [(16, 100_000, 10_000), (64, 20_000, 2_000), (256, 5_000, 500), (1024, 1_000, 100)] {
    let open_s = make_open_obj_schema(n);
    let open_c = open_s.compile();
    let open_v = make_obj_val(n, false);
    let (cn, un, urn) = (format!("compiled_validate_open_obj_{n}"), format!("uncompiled_validate_open_obj_{n}"), format!("uncompiled_resolve_open_obj_{n}"));
    b!(ok cn.as_str(), c_iters, open_c.validate(black_box(&open_v)));
    b!(ok un.as_str(), u_iters, open_s.validate(black_box(&open_v)));
    b!(ok urn.as_str(), u_iters, open_s.resolve(black_box(&open_v)));
  }

  // 64+ field closed objects (n = 64, 96, 256)
  for (n, c_iters, u_iters) in [(64, 20_000, 2_000), (96, 20_000, 2_000), (256, 5_000, 500)] {
    let closed_s = make_obj_schema(n, false);
    let closed_c = closed_s.compile();
    let closed_v = make_obj_val(n, false);
    let (cn, un) = (format!("compiled_validate_closed_obj_{n}"), format!("uncompiled_validate_closed_obj_{n}"));
    b!(ok cn.as_str(), c_iters, closed_c.validate(black_box(&closed_v)));
    b!(ok un.as_str(), u_iters, closed_s.validate(black_box(&closed_v)));
  }

  // Validation errors on closed objects (n = 64, 256)
  for (n, c_iters, u_iters) in [(64, 20_000, 2_000), (256, 5_000, 500)] {
    let err_s = make_obj_schema(n, false);
    let err_c = err_s.compile();
    let mut entries = make_obj_val(n, false).as_object().unwrap().to_vec();
    entries[0].1 = ConfigValue::Int(-1);
    let err_v = ConfigValue::object(entries);
    bench(&format!("compiled_validate_err_obj_{n}"), c_iters, || {
      assert!(black_box(err_c.validate(black_box(&err_v))).is_err());
    });
    bench(&format!("uncompiled_validate_err_obj_{n}"), u_iters, || {
      assert!(black_box(err_s.validate(black_box(&err_v))).is_err());
    });
  }

  // Tagged OneOf (n = 16, 64, 256, 1024)
  for (n, c_iters, u_iters) in [(16, 200_000, 10_000), (64, 200_000, 2_000), (256, 200_000, 500), (1024, 200_000, 100)] {
    let oneof_s = tagged_oneof(n);
    let oneof_c = oneof_s.compile();
    let oneof_v = ConfigValue::object(vec![("kind".into(), format!("v{:04}", n - 1).into()), ("val".into(), 42_i64.into())]);
    let (cn, un, urn) = (format!("compiled_validate_tagged_oneof_{n}"), format!("uncompiled_validate_tagged_oneof_{n}"), format!("uncompiled_resolve_tagged_oneof_{n}"));
    b!(ok cn.as_str(), c_iters, oneof_c.validate(black_box(&oneof_v)));
    b!(ok un.as_str(), u_iters, oneof_s.validate(black_box(&oneof_v)));
    b!(ok urn.as_str(), u_iters, oneof_s.resolve(black_box(&oneof_v)));
  }
}

#[test]
#[ignore]
fn run_multiple_of_benchmarks() {
  macro_rules! b {
    (ok $name:expr, $n:expr, $e:expr) => {
      bench($name, $n, || {
        black_box($e).unwrap();
      });
    };
  }

  let (int_v, int_3_v, flt_v) = (ConfigValue::Int(42), ConfigValue::Int(45), ConfigValue::Float(1.5));
  for (name, schema, val) in [
    ("mult_single_i64_step_10", SchemaType::integer().multiple_of_i64(10), ConfigValue::Int(40)),
    ("mult_single_int_pow2_2_0", SchemaType::number().multiple_of_f64(2.0), int_v.clone()),
    ("mult_single_int_dec_0_01", SchemaType::number().multiple_of_f64(0.01), int_v.clone()),
    ("mult_single_int_dec_0_1", SchemaType::number().multiple_of_f64(0.1), int_v.clone()),
    ("mult_single_int_dec_0_05", SchemaType::number().multiple_of_f64(0.05), int_v.clone()),
    ("mult_single_int_dec_0_3", SchemaType::number().multiple_of_f64(0.3), int_3_v),
    ("mult_single_flt_pow2_2_0", SchemaType::number().multiple_of_f64(2.0), ConfigValue::Float(42.0)),
    ("mult_single_flt_dec_0_01", SchemaType::number().multiple_of_f64(0.01), flt_v.clone()),
    ("mult_single_flt_dec_0_1", SchemaType::number().multiple_of_f64(0.1), flt_v.clone()),
    ("mult_single_flt_dec_0_05", SchemaType::number().multiple_of_f64(0.05), flt_v),
  ] {
    let c = schema.compile();
    b!(ok name, 500_000, c.validate(black_box(&val)));
  }

  let obj_pow2 = SchemaType::object()
    .required_field("a", SchemaType::number().multiple_of_f64(2.0))
    .required_field("b", SchemaType::number().multiple_of_f64(2.0))
    .required_field("c", SchemaType::number().multiple_of_f64(2.0))
    .required_field("d", SchemaType::number().multiple_of_f64(2.0))
    .build()
    .compile();
  let obj_dec = SchemaType::object()
    .required_field("a", SchemaType::number().multiple_of_f64(0.01))
    .required_field("b", SchemaType::number().multiple_of_f64(0.1))
    .required_field("c", SchemaType::number().multiple_of_f64(0.05))
    .required_field("d", SchemaType::number().multiple_of_f64(0.01))
    .build()
    .compile();
  let obj_int_v = ConfigValue::object(vec![("a".into(), 100_i64.into()), ("b".into(), 20_i64.into()), ("c".into(), 50_i64.into()), ("d".into(), 4_i64.into())]);
  let obj_flt_v = ConfigValue::object(vec![("a".into(), 1.25_f64.into()), ("b".into(), 2.3_f64.into()), ("c".into(), 0.75_f64.into()), ("d".into(), 9.99_f64.into())]);
  let obj_pow2_flt_v = ConfigValue::object(vec![("a".into(), 10.0_f64.into()), ("b".into(), 20.0_f64.into()), ("c".into(), 30.0_f64.into()), ("d".into(), 40.0_f64.into())]);
  b!(ok "mult_obj4_int_pow2", 200_000, obj_pow2.validate(black_box(&obj_int_v)));
  b!(ok "mult_obj4_int_dec_001_01_005", 200_000, obj_dec.validate(black_box(&obj_int_v)));
  b!(ok "mult_obj4_flt_pow2", 200_000, obj_pow2.validate(black_box(&obj_pow2_flt_v)));
  b!(ok "mult_obj4_flt_dec_001_01_005", 200_000, obj_dec.validate(black_box(&obj_flt_v)));
}

#[test]
#[ignore]
fn run_format_and_object_benchmarks() {
  macro_rules! b {
    (ok $name:expr, $n:expr, $e:expr) => {
      bench($name, $n, || {
        black_box($e).unwrap();
      });
    };
    (err $name:expr, $n:expr, $e:expr) => {
      bench($name, $n, || {
        assert!(black_box($e).is_err());
      });
    };
  }

  for (name, fmt, val, ok) in [
    ("fmt_email_valid", StringFormat::Email, "alice.bob+tag_123@sub.example-domain.com", true),
    ("fmt_email_invalid_dots", StringFormat::Email, "alice..bob@example.com", false),
    ("fmt_uri_valid", StringFormat::Uri, "https://api.example.com:8443/v1/items/123?q=hello%20world&sort=asc#top", true),
    ("fmt_uri_ref_relative", StringFormat::UriReference, "/v1/projects/alpha-beta/resources/42?filter=active&page=2#sec", true),
    ("fmt_uri_ref_full", StringFormat::UriReference, "https://cdn.example.org/assets/app.bundle.js?v=12345", true),
    ("fmt_hostname_valid", StringFormat::Hostname, "us-east-1.prod.internal.example-service.io", true),
    ("fmt_json_ptr_clean_long", StringFormat::JsonPointer, "/services/gateway/routes/v1/clusters/primary/endpoints/0/address", true),
    ("fmt_json_ptr_escaped", StringFormat::JsonPointer, "/paths/~1v1~1users~1{id}/responses/200/content/application~1json~0patch", true),
    ("fmt_uuid_valid", StringFormat::Uuid, "550e8400-e29b-41d4-a716-446655440000", true),
    ("fmt_datetime_valid", StringFormat::DateTime, "2026-12-30T16:16:31.123456+08:00", true),
  ] {
    let c = SchemaType::string_format(fmt).compile();
    let v = ConfigValue::String(val.into());
    if ok {
      b!(ok name, 500_000, c.validate(black_box(&v)));
    } else {
      b!(err name, 200_000, c.validate(black_box(&v)));
    }
  }

  for (n, iters) in [(16, 100_000), (64, 30_000), (96, 20_000), (256, 5_000)] {
    let c = make_obj_schema(n, false).compile();
    let in_order = make_obj_val(n, false);

    let mut partial_entries = in_order.as_object().unwrap().to_vec();
    partial_entries.swap(n - 2, n - 1);
    let partial = ConfigValue::object(partial_entries);

    let mut rev_entries = in_order.as_object().unwrap().to_vec();
    rev_entries.reverse();
    let out_of_order = ConfigValue::object(rev_entries);

    b!(ok format!("obj_{n}_in_order").as_str(), iters, c.validate(black_box(&in_order)));
    b!(ok format!("obj_{n}_partial_tail_swap").as_str(), iters, c.validate(black_box(&partial)));
    b!(ok format!("obj_{n}_out_of_order").as_str(), iters, c.validate(black_box(&out_of_order)));
  }
}

#[test]
#[ignore]
fn run_unique_items_benchmarks() {
  macro_rules! b {
    (ok $name:expr, $n:expr, $e:expr) => {
      bench($name, $n, || {
        black_box($e).unwrap();
      });
    };
  }

  for (n, iters) in [(16, 200_000), (64, 50_000), (256, 10_000)] {
    let int_c = SchemaType::array(SchemaType::integer()).unique_items(true).build().compile();
    let int_v = ConfigValue::Array((0..n as i64).map(ConfigValue::Int).collect());
    b!(ok format!("unique_items_int_{n}").as_str(), iters, int_c.validate(black_box(&int_v)));

    let str_c = SchemaType::array(SchemaType::string()).unique_items(true).build().compile();
    let str_v = ConfigValue::Array((0..n).map(|i| ConfigValue::String(format!("item_{i:04}"))).collect());
    b!(ok format!("unique_items_str_{n}").as_str(), iters, str_c.validate(black_box(&str_v)));
  }

  let def16_c = make_obj_schema(16, true).compile();
  let def16_full = def16_c.resolve(&make_obj_val(16, true)).unwrap();
  b!(ok "compiled_resolve_obj_16_full_present", 100_000, def16_c.resolve(black_box(&def16_full)));

  let nested_parent_s = SchemaType::object()
    .required_field("child", SchemaType::object().required_field("a", SchemaType::integer()).field_with_default("b", SchemaType::integer(), ConfigValue::Int(2)).build())
    .required_field("k01", SchemaType::integer())
    .required_field("k02", SchemaType::integer())
    .required_field("k03", SchemaType::integer())
    .required_field("k04", SchemaType::integer())
    .required_field("k05", SchemaType::integer())
    .required_field("k06", SchemaType::integer())
    .required_field("k07", SchemaType::integer())
    .required_field("k08", SchemaType::integer())
    .required_field("k09", SchemaType::integer())
    .required_field("k10", SchemaType::integer())
    .required_field("k11", SchemaType::integer())
    .required_field("k12", SchemaType::integer())
    .build()
    .compile();
  let mut nested_entries: Vec<(String, ConfigValue)> = (1..=12).map(|i| (format!("k{i:02}"), ConfigValue::Int(i))).collect();
  nested_entries.insert(0, ("child".into(), ConfigValue::object(vec![("a".into(), ConfigValue::Int(1))])));
  let nested_parent_v = ConfigValue::object(nested_entries);
  b!(ok "compiled_resolve_nested_child_13", 50_000, nested_parent_s.resolve(black_box(&nested_parent_v)));

  // Zero-copy resolve_cow / resolve_owned benchmarks
  let arr_obj_c = SchemaType::array(make_obj_schema(8, false)).build().compile();
  let arr_obj_v = ConfigValue::Array((0..200).map(|_| make_obj_val(8, false)).collect());
  b!(ok "compiled_resolve_cow_arr_200_no_defs", 2_000, arr_obj_c.resolve_cow(black_box(&arr_obj_v)));
  b!(ok "compiled_resolve_cow_obj_16_full_present", 100_000, def16_c.resolve_cow(black_box(&def16_full)));

  // Precompiled dependent_required & dependent_schemas benchmarks
  let mut dep_req_b = SchemaType::object();
  for i in 0..64 {
    dep_req_b = dep_req_b.optional_field(&format!("f{i:02}"), SchemaType::integer());
  }
  for i in 0..16 {
    dep_req_b = dep_req_b.dependent_required(format!("f{:02}", i * 4), [format!("f{:02}", i * 4 + 1), format!("f{:02}", i * 4 + 2)]);
  }
  let dep_req_c = dep_req_b.build().compile();
  let dep_req_v = ConfigValue::object((0..64_i64).map(|i| (format!("f{i:02}"), ConfigValue::Int(i))).collect::<Vec<_>>());
  b!(ok "compiled_validate_dep_reqs_64", 20_000, dep_req_c.validate(black_box(&dep_req_v)));

  let mut dep_sch_b = SchemaType::object().optional_field("a", SchemaType::integer()).optional_field("b", SchemaType::integer());
  for i in 0..14 {
    dep_sch_b = dep_sch_b.optional_field(&format!("k{i:02}"), SchemaType::integer());
  }
  let dep_sch_c =
    dep_sch_b.dependent_schema("a", SchemaType::object().lenient().field_with_default("b", SchemaType::integer(), ConfigValue::Int(42)).build()).dependent_required("a", ["b"]).build().compile();
  let mut dep_sch_entries: Vec<(String, ConfigValue)> = (0..14_i64).map(|i| (format!("k{i:02}"), ConfigValue::Int(i))).collect();
  dep_sch_entries.insert(0, ("a".into(), ConfigValue::Int(1)));
  let dep_sch_v = ConfigValue::object(dep_sch_entries);
  b!(ok "compiled_resolve_dep_schemas_16", 50_000, dep_sch_c.resolve(black_box(&dep_sch_v)));

  // Strip resolution benchmark
  let mut strip_b = SchemaType::object().strip();
  for i in 0..16 {
    strip_b = strip_b.required_field(&format!("f{i:02}"), SchemaType::integer());
  }
  let strip_c = strip_b.build().compile();
  let mut strip_entries: Vec<(String, ConfigValue)> = (0..16_i64).map(|i| (format!("f{i:02}"), ConfigValue::Int(i))).collect();
  for i in 0..4_i64 {
    strip_entries.push((format!("extra_{i:02}"), ConfigValue::Int(i)));
  }
  let strip_v = ConfigValue::object(strip_entries);
  b!(ok "compiled_resolve_strip_obj_16", 50_000, strip_c.resolve(black_box(&strip_v)));
}

#[test]
#[ignore]
fn run_cow_benchmarks() {
  macro_rules! b {
    (ok $name:expr, $n:expr, $e:expr) => {
      bench($name, $n, || {
        black_box($e).unwrap();
      });
    };
  }

  // 1. Array of 200 objects where every item has a default injected (tests array COW pre-cloning waste)
  let arr_def_c = SchemaType::array(make_obj_schema(8, true)).build().compile();
  let arr_def_v = ConfigValue::Array((0..200).map(|_| make_obj_val(8, true)).collect());
  b!(ok "cow_resolve_arr_200_all_defs", 1_000, arr_def_c.resolve(black_box(&arr_def_v)));
  b!(ok "cow_resolve_cow_arr_200_all_defs", 1_000, arr_def_c.resolve_cow(black_box(&arr_def_v)));
  bench("cow_resolve_owned_arr_200_all_defs", 1_000, || {
    let v = arr_def_v.clone();
    black_box(arr_def_c.resolve_owned(black_box(v))).unwrap();
  });

  // 2. Array of 64 heavy objects where only 1 item mutates (unchanged sibling cloning test)
  let full_obj_8 = make_obj_schema(8, true).resolve(&make_obj_val(8, true)).unwrap();
  let mut arr_one_items: Vec<ConfigValue> = (0..64).map(|_| full_obj_8.clone()).collect();
  arr_one_items[0] = make_obj_val(8, true);
  let arr_one_v = ConfigValue::Array(arr_one_items);
  b!(ok "cow_resolve_arr_64_one_mut", 5_000, arr_def_c.resolve(black_box(&arr_one_v)));
  bench("cow_resolve_owned_arr_64_one_mut", 5_000, || {
    let v = arr_one_v.clone();
    black_box(arr_def_c.resolve_owned(black_box(v))).unwrap();
  });

  // 3. Nested object with 12 unchanged siblings + 1 child (present vs missing default)
  let nested_c = SchemaType::object()
    .required_field("child", SchemaType::object().required_field("a", SchemaType::integer()).field_with_default("b", SchemaType::integer(), ConfigValue::Int(2)).build())
    .required_field("k01", SchemaType::string())
    .required_field("k02", SchemaType::string())
    .required_field("k03", SchemaType::string())
    .required_field("k04", SchemaType::string())
    .required_field("k05", SchemaType::string())
    .required_field("k06", SchemaType::string())
    .required_field("k07", SchemaType::string())
    .required_field("k08", SchemaType::string())
    .required_field("k09", SchemaType::string())
    .required_field("k10", SchemaType::string())
    .required_field("k11", SchemaType::string())
    .required_field("k12", SchemaType::string())
    .build()
    .compile();
  let mut entries_present: Vec<(String, ConfigValue)> = (1..=12).map(|i| (format!("k{i:02}"), ConfigValue::String(format!("payload_value_string_{i:02}")))).collect();
  entries_present.insert(0, ("child".into(), ConfigValue::object(vec![("a".into(), ConfigValue::Int(1)), ("b".into(), ConfigValue::Int(2))])));
  let nested_present_v = ConfigValue::object(entries_present);
  b!(ok "cow_resolve_cow_nested_13_unchanged", 100_000, nested_c.resolve_cow(black_box(&nested_present_v)));

  let mut entries_missing: Vec<(String, ConfigValue)> = (1..=12).map(|i| (format!("k{i:02}"), ConfigValue::String(format!("payload_value_string_{i:02}")))).collect();
  entries_missing.insert(0, ("child".into(), ConfigValue::object(vec![("a".into(), ConfigValue::Int(1))])));
  let nested_missing_v = ConfigValue::object(entries_missing);
  b!(ok "cow_resolve_nested_13_child_mut", 50_000, nested_c.resolve(black_box(&nested_missing_v)));
  bench("cow_resolve_owned_nested_13_child_mut", 50_000, || {
    let v = ConfigValue::object(nested_missing_v.as_object().unwrap().to_vec());
    black_box(nested_c.resolve_owned(black_box(v))).unwrap();
  });

  // 4. Map (dict) of 32 string entries where 1 entry needs trim
  let map_c = SchemaType::map(SchemaType::string().trim()).compile();
  let mut map_entries: Vec<(String, ConfigValue)> = (0..32).map(|i| (format!("entry_{i:02}"), ConfigValue::String(format!("clean_value_{i:02}")))).collect();
  map_entries[0].1 = ConfigValue::String("  trimmed_value  ".into());
  let map_v = ConfigValue::object(map_entries);
  b!(ok "cow_resolve_map_32_one_trim", 20_000, map_c.resolve(black_box(&map_v)));
  bench("cow_resolve_owned_map_32_one_trim", 20_000, || {
    let v = ConfigValue::object(map_v.as_object().unwrap().to_vec());
    black_box(map_c.resolve_owned(black_box(v))).unwrap();
  });

  // 5. Strip object of 16 fields + 4 extra fields
  let mut strip_b = SchemaType::object().strip();
  for i in 0..16 {
    strip_b = strip_b.required_field(&format!("f{i:02}"), SchemaType::string());
  }
  let strip_c = strip_b.build().compile();
  let mut strip_entries: Vec<(String, ConfigValue)> = (0..16).map(|i| (format!("f{i:02}"), ConfigValue::String(format!("val_{i:02}")))).collect();
  for i in 0..4 {
    strip_entries.push((format!("extra_{i:02}"), ConfigValue::Int(i)));
  }
  let strip_v = ConfigValue::object(strip_entries);
  bench("cow_resolve_owned_strip_obj_16", 20_000, || {
    let v = ConfigValue::object(strip_v.as_object().unwrap().to_vec());
    black_box(strip_c.resolve_owned(black_box(v))).unwrap();
  });
}
