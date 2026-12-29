use std::collections::BTreeMap;

use cordis_spec::schema::{Field, MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, ObjectAdditional, SchemaError, SchemaKind, SchemaType, StringFormat};
use cordis_spec::value::ConfigValue;

const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

fn s_str() -> SchemaType {
  SchemaType::string()
}
fn s_int() -> SchemaType {
  SchemaType::integer()
}
fn s_ir(lo: Option<i64>, hi: Option<i64>) -> SchemaType {
  SchemaType::integer_range(lo, hi)
}
fn wrap_arr(mut s: SchemaType, mut v: ConfigValue, n: usize) -> (SchemaType, ConfigValue) {
  for _ in 0..n {
    (s, v) = (SchemaType::array(s).build(), cfg_val!([v]));
  }
  (s, v)
}
fn wrap_obj(mut s: SchemaType, mut v: ConfigValue, n: usize) -> (SchemaType, ConfigValue) {
  for _ in 0..n {
    (s, v) = (SchemaType::object().required_field("n", s).build(), cfg_val!({ "n" => v }));
  }
  (s, v)
}
fn wrap_map(mut s: SchemaType, mut v: ConfigValue, n: usize) -> (SchemaType, ConfigValue) {
  for _ in 0..n {
    (s, v) = (SchemaType::map(s), cfg_val!({ "k" => v }));
  }
  (s, v)
}
fn tagged_variants(n: usize, key: &str, mut tag: impl FnMut(usize) -> String, mut add: impl FnMut(cordis_spec::schema::ObjectBuilder, usize) -> cordis_spec::schema::ObjectBuilder) -> Vec<SchemaType> {
  (0..n).map(|i| add(SchemaType::object().required_field(key, SchemaType::one_of([tag(i)])), i).build()).collect()
}
fn assert_postcard_rt(s: &SchemaType) {
  assert_eq!(&postcard::from_bytes::<SchemaType>(&postcard::to_allocvec(s).expect("encode")).expect("decode"), s);
}
fn assert_err_contains<T: std::fmt::Debug>(res: Result<T, SchemaError>, needle: &str) {
  let err = res.expect_err("expected failure");
  assert!(err.message.contains(needle), "expected {needle:?}, got {err}");
}
fn assert_err_path_contains<T: std::fmt::Debug>(res: Result<T, SchemaError>, path: &str, needle: &str) {
  let err = res.expect_err("expected failure");
  assert_eq!(err.path, path, "unexpected path in {err}");
  assert!(err.message.contains(needle), "expected {needle:?} in {err}");
}
fn check_cases(schema: &SchemaType, ok: &[ConfigValue], bad: &[(ConfigValue, &str)]) {
  for v in ok {
    assert!(schema.validate(v).is_ok(), "expected ok for {v:?}");
  }
  for (v, needle) in bad {
    assert_err_contains(schema.validate(v), needle);
  }
}
fn assert_compiled_parity(schema: &SchemaType, cases: &[ConfigValue]) {
  let compiled = schema.compile();
  for val in cases {
    assert_eq!(compiled.validate(val), schema.validate(val), "validate parity mismatch for {val:?}");
    let (s_res, c_res) = (schema.resolve(val), compiled.resolve(val));
    assert_eq!(c_res, s_res, "resolve parity mismatch for {val:?}");
    if let (Ok(ConfigValue::Object(so)), Ok(ConfigValue::Object(co))) = (&s_res, &c_res) {
      assert_eq!(co.as_slice(), so.as_slice(), "resolve deterministic field order mismatch for {val:?}");
    }
  }
}

#[test]
fn primitives_strings_arrays_objects_builders_and_composition() {
  check_cases(&SchemaType::boolean(), &[cfg_val!(true)], &[(cfg_val!(1), "expected boolean, got number"), (cfg_val!(null), "expected boolean, got null")]);
  check_cases(
    &SchemaType::number_range(Some(0.0), Some(10.0)),
    &[cfg_val!(5), cfg_val!(9.5)],
    &[(cfg_val!(-0.1), "below the minimum"), (cfg_val!(10.1), "above the maximum"), (cfg_val!(f64::NAN), "expected finite number"), (cfg_val!(f64::INFINITY), "expected finite number")],
  );
  check_cases(
    &SchemaType::from(SchemaKind::Number { min: Some(0.0), max: Some(10.0), integer: true, exclusive_min: None, exclusive_max: None, multiple_of: None }),
    &[cfg_val!(4), cfg_val!(4.0)],
    &[(cfg_val!(4.5), "expected integer")],
  );
  check_cases(
    &s_ir(Some(-10), Some(10)),
    &[cfg_val!(-10), cfg_val!(10.0)],
    &[
      (cfg_val!(3.25), "expected integer"),
      (cfg_val!(11), "above the maximum"),
      (cfg_val!(f64::NAN), "expected finite number"),
      (cfg_val!(9_223_372_036_854_775_808.0), "outside 64-bit signed integer range"),
    ],
  );
  check_cases(
    &SchemaType::from(SchemaKind::String { min_len: Some(2), max_len: Some(4), one_of: None, format: None }),
    &[cfg_val!("hé")],
    &[(cfg_val!("🚀"), "shorter than 2 chars"), (cfg_val!("abcde"), "longer than 4 chars")],
  );
  check_cases(&SchemaType::one_of(["red", "green", "blue"]), &[cfg_val!("green")], &[(cfg_val!("yellow"), "value must be one of")]);
  check_cases(&SchemaType::one_of((0..40).map(|i| format!("opt_{i}"))), &[cfg_val!("opt_0"), cfg_val!("opt_39")], &[(cfg_val!("opt_40"), "value must be one of")]);
  check_cases(
    &SchemaType::array(s_ir(Some(0), None)).max_items(4).build(),
    &[cfg_val!([1, 2])],
    &[(ConfigValue::Array(vec![cfg_val!(1); 5]), "more than 4 items"), (cfg_val!([-1]), "below the minimum")],
  );

  let obj_s = SchemaType::object().field("host", s_str(), true).field_with_default("port", s_ir(Some(1), Some(65535)), cfg_val!(8080)).field("debug", SchemaType::boolean(), false).build();
  let input = cfg_val!({ "host" => "localhost" });
  assert!(obj_s.validate(&input).is_ok());
  let resolved = obj_s.resolve(&input).unwrap();
  assert_eq!((resolved.get("port"), resolved.get("host")), (Some(&cfg_val!(8080)), Some(&cfg_val!("localhost"))));
  let extra = cfg_val!({ "host" => "localhost", "extra" => 1 });
  assert_err_contains(obj_s.validate(&extra), "unknown field \"extra\"");
  assert_eq!(SchemaType::object().field("host", s_str(), true).lenient().build().resolve(&extra).unwrap().get("extra"), Some(&cfg_val!(1)));

  let (mut b, mut entries) = (SchemaType::object(), Vec::new());
  for i in 0..128_i64 {
    let name = format!("f{i:03}");
    if i % 2 == 0 {
      b = b.field(&name, s_int(), true);
      entries.push((name, cfg_val!(i)));
    } else {
      b = b.field_with_default(&name, s_int(), cfg_val!(i * 10));
    }
  }
  let wide = b.build().resolve(&ConfigValue::object(entries)).unwrap();
  assert_eq!((wide.as_object_ref().unwrap().len(), wide.get("f001"), wide.get("f126")), (128, Some(&cfg_val!(10)), Some(&cfg_val!(126))));

  assert_eq!(Field::new(s_str(), true).with_description("Service host").description.as_deref(), Some("Service host"));
  let mode = SchemaType::one_of(["fast", "balanced", "strict"]);
  assert_eq!(mode.to_json_schema(None, None).get("enum"), Some(&cfg_val!(["fast", "balanced", "strict"])));
  check_cases(&s_ir(Some(1), Some(10)), &[cfg_val!(1), cfg_val!(10)], &[(cfg_val!(0), "below the minimum"), (cfg_val!(11), "above the maximum")]);
  let int_lower = s_ir(Some(0), None);
  check_cases(&int_lower, &[cfg_val!(i64::MAX)], &[(cfg_val!(-1), "below the minimum")]);
  assert_eq!((int_lower.to_json_schema(None, None).get("minimum"), int_lower.to_json_schema(None, None).get("maximum")), (Some(&cfg_val!(0)), None));
  let num_upper = SchemaType::number_range(None, Some(1.5));
  check_cases(&num_upper, &[cfg_val!(-100.25), cfg_val!(1.5)], &[(cfg_val!(1.51), "above the maximum")]);
  assert_eq!((num_upper.to_json_schema(None, None).get("minimum"), num_upper.to_json_schema(None, None).get("maximum")), (None, Some(&cfg_val!(1.5))));
  assert_eq!(SchemaType::optional(SchemaType::boolean()), SchemaType::boolean().optional());
  check_cases(&SchemaType::boolean().optional(), &[cfg_val!(null), cfg_val!(false)], &[(cfg_val!(1), "expected boolean, got number")]);

  let rich = SchemaType::object()
    .required_field("name", s_str())
    .with_description("Plugin name")
    .optional_field("enabled", SchemaType::boolean())
    .with_default(cfg_val!(true))
    .with_description("Enable plugin")
    .optional_field("retries", s_ir(Some(0), Some(5)))
    .with_default(cfg_val!(2))
    .optional_field("ratio", SchemaType::number())
    .optional_field("count", s_int())
    .optional_field("mode", mode)
    .with_default(cfg_val!("balanced"))
    .optional_field("tags", SchemaType::array(s_str()).max_items(4).build())
    .optional_field("labels", SchemaType::map(s_str().optional()))
    .optional_field("target", SchemaType::union([s_str(), s_int()]))
    .build();
  let r_in = cfg_val!({ "name" => "demo", "labels" => { "env" => "prod", "note" => null }, "target" => 42 });
  assert!(rich.validate(&r_in).is_ok());
  let r = rich.resolve(&r_in).unwrap();
  assert_eq!((r.get("enabled"), r.get("retries"), r.get("mode")), (Some(&cfg_val!(true)), Some(&cfg_val!(2)), Some(&cfg_val!("balanced"))));
  assert_err_contains(rich.validate(&cfg_val!({})), "missing required field \"name\"");
  let js = rich.to_json_schema(Some("Demo"), None);
  let props = js.get("properties").unwrap();
  assert_eq!((js.get("required"), props.get("name").unwrap().get("description")), (Some(&cfg_val!(["name"])), Some(&cfg_val!("Plugin name"))));
  assert_eq!((props.get("enabled").unwrap().get("default"), props.get("enabled").unwrap().get("description")), (Some(&cfg_val!(true)), Some(&cfg_val!("Enable plugin"))));
  assert_eq!(
    (props.get("target").unwrap().get("anyOf").unwrap().as_array().unwrap().len(), props.get("labels").unwrap().get("additionalProperties").unwrap().get("anyOf").unwrap().as_array().unwrap().len()),
    (2, 2)
  );

  let base = SchemaType::object().required_field("host", s_str()).optional_field("port", s_int()).with_default(cfg_val!(8080)).optional_field("debug", SchemaType::boolean()).build();
  check_cases(
    &base.clone().extend([("tls", Field::new(SchemaType::boolean(), true)), ("port", Field::new(s_ir(Some(1), Some(65535)), true))]),
    &[cfg_val!({ "host" => "a", "port" => 443, "tls" => true })],
    &[(cfg_val!({ "host" => "a", "port" => 443 }), "missing required field \"tls\""), (cfg_val!({ "host" => "a", "port" => 0, "tls" => true }), "below the minimum 1")],
  );
  check_cases(
    &base.clone().merge(SchemaType::object().required_field("region", s_str()).lenient().build()),
    &[cfg_val!({ "host" => "a", "region" => "us", "extra" => false })],
    &[(cfg_val!({ "host" => "a" }), "missing required field \"region\"")],
  );
  check_cases(&base.clone().pick(["host", "port"]), &[cfg_val!({ "host" => "a" })], &[(cfg_val!({ "host" => "a", "debug" => true }), "unknown field \"debug\"")]);
  check_cases(&base.clone().omit(["host"]), &[cfg_val!({})], &[(cfg_val!({ "host" => "a" }), "unknown field \"host\"")]);
  let partial = base.clone().partial();
  assert!(partial.validate(&cfg_val!({})).is_ok() && partial.resolve(&cfg_val!({})).unwrap().get("port") == Some(&cfg_val!(8080)));
  check_cases(&base.required(), &[cfg_val!({ "host" => "a", "port" => 80, "debug" => false })], &[(cfg_val!({ "host" => "a" }), "missing required field")]);
  for u in [
    SchemaType::boolean().extend([("k", Field::new(s_str(), true))]),
    SchemaType::boolean().merge(SchemaType::object().build()),
    SchemaType::boolean().pick(["k"]),
    SchemaType::boolean().omit(["k"]),
    SchemaType::boolean().partial(),
    SchemaType::boolean().required(),
  ] {
    assert_eq!(u, SchemaType::boolean());
  }
}

#[test]
fn json_schema_emission_and_string_format_scanners() {
  let doc = SchemaType::boolean().to_json_schema(Some("Flag"), Some("Toggle"));
  for (k, v) in [("$schema", DRAFT_2020_12), ("title", "Flag"), ("description", "Toggle"), ("type", "boolean")] {
    assert_eq!(doc.get(k), Some(&cfg_val!(v)));
  }
  let obj_s = SchemaType::object()
    .field("host", SchemaType::from(SchemaKind::String { min_len: Some(1), max_len: Some(255), one_of: None, format: None }), true)
    .field_with_default("mode", SchemaType::one_of(["a", "b"]), cfg_val!("a"))
    .with_description("Execution mode")
    .build();
  let js = obj_s.to_json_schema(None, None);
  assert_eq!((js.get("type"), js.get("additionalProperties"), js.get("required")), (Some(&cfg_val!("object")), Some(&cfg_val!(false)), Some(&cfg_val!(["host"]))));
  let mode = js.get("properties").unwrap().get("mode").unwrap();
  assert_eq!((mode.get("default"), mode.get("description"), mode.get("enum")), (Some(&cfg_val!("a")), Some(&cfg_val!("Execution mode")), Some(&cfg_val!(["a", "b"]))));
  assert_eq!(SchemaType::map(s_ir(Some(0), Some(10))).to_json_schema(None, None).get("additionalProperties").unwrap().get("type"), Some(&cfg_val!("integer")));
  assert_eq!(SchemaType::array(s_str()).max_items(5).build().to_json_schema(None, None).get("maxItems"), Some(&cfg_val!(5)));
  assert_eq!(SchemaType::from(SchemaKind::Union { variants: vec![s_str(), SchemaType::boolean()] }).to_json_schema(None, None).get("anyOf").unwrap().as_array().unwrap().len(), 2);
  let deep = (0..(MAX_SCHEMA_DEPTH + 5)).fold(SchemaType::boolean(), |acc, _| acc.optional());
  assert_eq!(deep.to_json_schema(None, None).get("$schema"), Some(&cfg_val!(DRAFT_2020_12)));
  assert_eq!(
    SchemaType::from(SchemaKind::Object {
      fields: BTreeMap::from([("k".into(), Field::new(SchemaType::boolean(), false))]),
      additional: ObjectAdditional::Open,
      min_properties: None,
      max_properties: None,
      dependent_required: BTreeMap::new(),
    })
    .name(),
    "object"
  );

  let (long_label, over_label) = ("a".repeat(63), "a".repeat(64));
  let (valid_long_host, over_253_host) = (format!("{long_label}.{long_label}.{long_label}.com"), format!("{long_label}.{long_label}.{long_label}.{long_label}.com"));
  let cases: &[(StringFormat, &str, &[&str], &[&str])] = &[
    (
      StringFormat::Email,
      "email",
      &["user@example.com", "first.last+tag@sub.domain.co", "a@b.cd"],
      &["", "no-at", "a@b@c.com", "@example.com", "user@", ".user@example.com", "user.@example.com", "a..b@example.com", "user@nodot", "user@bad..com", "user name@example.com"],
    ),
    (
      StringFormat::Uri,
      "uri",
      &["https://example.com:8080/a%20b?x=1#frag", "urn:isbn:0451450523", "http://[::1]/path", "custom+scheme-1.0:opaque"],
      &["", "noscheme", "1abc:foo", ":missing", "https://example.com/has space", "https://example.com/%2", "https://example.com/%ZZ", "ht!tp://example.com"],
    ),
    (
      StringFormat::Uuid,
      "uuid",
      &["550e8400-e29b-41d4-a716-446655440000", "550E8400-E29B-41D4-A716-446655440000", "00000000-0000-0000-0000-000000000000"],
      &["", "550e8400e29b41d4a716446655440000", "550e8400-e29b-41d4-a716-44665544000", "550e8400-e29b-41d4-a716-44665544000g", "550e8400_e29b_41d4_a716_446655440000"],
    ),
    (
      StringFormat::Date,
      "date",
      &["2000-02-29", "2024-02-29", "2025-12-31", "1970-01-01"],
      &["", "1900-02-29", "2023-02-29", "2024-00-10", "2024-13-01", "2024-04-31", "2024-02-00", "2024/01/01", "2024-1-1", "2024-01-01T00:00:00Z"],
    ),
    (
      StringFormat::DateTime,
      "date-time",
      &["2024-02-29T23:59:59Z", "2024-02-29t12:30:00.123456+05:30", "2024-06-30T23:59:60Z", "2024-01-01T00:00:00-00:00"],
      &["", "2024-02-29", "2024-02-29T12:00:00", "2024-02-29T24:00:00Z", "2024-02-29T12:60:00Z", "2024-02-29T12:00:61Z", "2024-02-29T12:00:00+24:00", "2024-02-29T12:00:00.Z", "1900-02-29T00:00:00Z"],
    ),
    (
      StringFormat::Ipv4,
      "ipv4",
      &["0.0.0.0", "127.0.0.1", "192.168.1.42", "255.255.255.255"],
      &["", "01.2.3.4", "256.0.0.1", "1.2.3", "1.2.3.4.5", "1.2.3.", ".1.2.3", "1..2.3", "-1.0.0.0", "1.2.3.a"],
    ),
    (
      StringFormat::Ipv6,
      "ipv6",
      &["::", "::1", "2001:db8::1", "fe80::1ff:fe23:4567:890a", "::ffff:192.0.2.128", "2001:db8:0:0:0:0:2:1"],
      &["", "::1::2", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "12345::1", ":::", "::ffff:256.0.0.1", "2001:db8::g", ":1:2:3:4:5:6:7"],
    ),
    (
      StringFormat::Hostname,
      "hostname",
      &["localhost", "a.b-c.example.com", "0-9.example.org", valid_long_host.as_str()],
      &["", "-bad.com", "bad-.com", "a..b", "bad_host.com", "example.com.", over_label.as_str(), over_253_host.as_str()],
    ),
  ];
  for &(fmt, name, ok_vals, bad_vals) in cases {
    let schema = SchemaType::string_format(fmt);
    assert_eq!(schema.to_json_schema(None, None).get("format"), Some(&cfg_val!(name)));
    let mut samples: Vec<ConfigValue> = ok_vals.iter().map(|s| cfg_val!(*s)).collect();
    for s in ok_vals {
      assert!(schema.validate(&cfg_val!(*s)).is_ok(), "{name} rejected {s:?}");
    }
    for s in bad_vals {
      assert_err_contains(schema.validate(&cfg_val!(*s)), &format!("format \"{name}\""));
      samples.push(cfg_val!(*s));
    }
    assert_compiled_parity(&schema, &samples);
  }
  assert_compiled_parity(
    &SchemaType::from(SchemaKind::String { min_len: Some(3), max_len: Some(32), one_of: Some(vec!["a@b.co".into(), "c@d.io".into()]), format: Some(StringFormat::Email) }),
    &[cfg_val!("a@b.co"), cfg_val!("x@y.zz"), cfg_val!("not-an-email"), cfg_val!("ab")],
  );
}

#[test]
fn numeric_bounds_multiple_of_properties_unique_items_and_all_of() {
  let num = SchemaType::number_exclusive_range(Some(0.0), Some(10.0));
  check_cases(&num, &[cfg_val!(0.001), cfg_val!(5), cfg_val!(9.999)], &[(cfg_val!(0.0), "must be greater than 0"), (cfg_val!(0), "must be greater than 0"), (cfg_val!(10.0), "must be less than 10")]);
  assert_compiled_parity(&num, &[cfg_val!(-1.0), cfg_val!(0.0), cfg_val!(0.5), cfg_val!(10.0), cfg_val!(11.0)]);

  let tightened = SchemaType::from(SchemaKind::Number { min: Some(0.0), max: Some(10.0), integer: false, exclusive_min: Some(0.0), exclusive_max: Some(10.0), multiple_of: None });
  assert_compiled_parity(&tightened, &[cfg_val!(0.0), cfg_val!(0.1), cfg_val!(9.9), cfg_val!(10.0)]);
  assert_err_contains(tightened.validate(&cfg_val!(0.0)), "must be greater than 0");
  assert_err_contains(tightened.validate(&cfg_val!(10.0)), "must be less than 10");

  let int_s = SchemaType::integer_exclusive_range(Some(0), Some(10));
  check_cases(&int_s, &[cfg_val!(1), cfg_val!(9), cfg_val!(5.0)], &[(cfg_val!(0), "below the minimum"), (cfg_val!(10), "above the maximum"), (cfg_val!(5.5), "expected integer")]);
  assert_compiled_parity(&int_s, &[cfg_val!(0), cfg_val!(1), cfg_val!(9), cfg_val!(10), cfg_val!(5.0), cfg_val!(5.5)]);

  for (s, val, needle, cases) in [
    (SchemaType::integer_exclusive_range(Some(i64::MAX), None), cfg_val!(i64::MAX), "above the maximum", vec![cfg_val!(i64::MAX), cfg_val!(0), cfg_val!(i64::MIN)]),
    (SchemaType::integer_exclusive_range(None, Some(i64::MIN)), cfg_val!(i64::MIN), "below the minimum", vec![cfg_val!(i64::MIN), cfg_val!(0), cfg_val!(i64::MAX)]),
  ] {
    assert_err_contains(s.validate(&val), needle);
    assert_compiled_parity(&s, &cases);
  }

  let num_tenth = SchemaType::number().multiple_of_f64(0.1);
  check_cases(
    &num_tenth,
    &[cfg_val!(0.0), cfg_val!(0), cfg_val!(0.1), cfg_val!(0.3), cfg_val!(-0.3), cfg_val!(1.0), cfg_val!(-12.7)],
    &[
      (cfg_val!(0.35), "not a multiple of 0.1"),
      (cfg_val!(-0.35), "not a multiple of 0.1"),
      (cfg_val!(0.3000001), "not a multiple of 0.1"),
      (cfg_val!(f64::NAN), "expected finite number"),
      (cfg_val!(f64::INFINITY), "expected finite number"),
    ],
  );
  assert_compiled_parity(&num_tenth, &[cfg_val!(0.0), cfg_val!(0.3), cfg_val!(-0.3), cfg_val!(0.35), cfg_val!(f64::NAN), cfg_val!("x")]);
  let num_nickels = SchemaType::number_range(Some(-5.0), Some(5.0)).multiple_of_f64(0.05);
  check_cases(&num_nickels, &[cfg_val!(0.0), cfg_val!(1.05), cfg_val!(-1.05), cfg_val!(5.0)], &[(cfg_val!(1.02), "not a multiple of 0.05"), (cfg_val!(5.05), "above the maximum")]);
  assert_compiled_parity(&num_nickels, &[cfg_val!(1.05), cfg_val!(-1.05), cfg_val!(1.02), cfg_val!(5.05)]);
  let num_even = SchemaType::number().multiple_of_f64(2.0);
  assert_compiled_parity(&num_even, &[cfg_val!(0), cfg_val!(2), cfg_val!(i64::MAX - 1), cfg_val!(i64::MAX), cfg_val!(i64::MIN)]);
  assert_err_contains(num_even.compile().validate(&cfg_val!(i64::MAX)), "not a multiple of 2");
  let int_step = s_ir(Some(-100), Some(100)).multiple_of_i64(10);
  check_cases(
    &int_step,
    &[cfg_val!(0), cfg_val!(10), cfg_val!(-30), cfg_val!(40.0), cfg_val!(100)],
    &[(cfg_val!(15), "not a multiple of 10"), (cfg_val!(-1), "not a multiple of 10"), (cfg_val!(10.5), "expected integer"), (cfg_val!(110), "above the maximum")],
  );
  assert_compiled_parity(&int_step, &[cfg_val!(0), cfg_val!(-30), cfg_val!(40.0), cfg_val!(15), cfg_val!(10.5), cfg_val!(110)]);
  let int_even = s_int().multiple_of_i64(2);
  assert_compiled_parity(&int_even, &[cfg_val!(i64::MIN), cfg_val!(i64::MAX - 1), cfg_val!(i64::MAX)]);
  assert_err_contains(int_even.compile().validate(&cfg_val!(i64::MAX)), "not a multiple of 2");
  let stepped_arr = SchemaType::array(s_ir(Some(0), Some(100)).multiple_of_i64(5)).build();
  assert_compiled_parity(&stepped_arr, &[cfg_val!([0, 5, 10, 100]), cfg_val!([0, 5, 7, 10])]);
  assert_err_contains(stepped_arr.compile().validate(&cfg_val!([0, 5, 7, 10])), "not a multiple of 5");
  for (bad_s, sample) in [(s_int().multiple_of_i64(0), cfg_val!(0)), (SchemaType::number().multiple_of_f64(-0.5), cfg_val!(0.0)), (SchemaType::number().multiple_of_f64(f64::NAN), cfg_val!(0.0))] {
    assert_compiled_parity(&bad_s, std::slice::from_ref(&sample));
    assert_err_contains(bad_s.compile().validate(&sample), "invalid multipleOf");
  }

  let obj_b = SchemaType::object().optional_field("a", s_int()).optional_field("b", s_int()).lenient().min_properties(1).max_properties(3).build();
  let oc = [cfg_val!({}), cfg_val!({ "a" => 1 }), cfg_val!({ "a" => 1, "b" => 2, "c" => 3 }), cfg_val!({ "a" => 1, "b" => 2, "c" => 3, "d" => 4 })];
  assert_compiled_parity(&obj_b, &oc);
  assert_err_contains(obj_b.compile().validate(&oc[0]), "fewer than 1 properties");
  assert!(obj_b.compile().validate(&oc[1]).is_ok() && obj_b.compile().validate(&oc[2]).is_ok());
  assert_err_contains(obj_b.compile().validate(&oc[3]), "more than 3 properties");
  let map_b = SchemaType::map(s_int()).min_properties(2).max_properties(3);
  let mc = [cfg_val!({ "a" => 1 }), cfg_val!({ "a" => 1, "b" => 2 }), cfg_val!({ "a" => 1, "b" => 2, "c" => 3 }), cfg_val!({ "a" => 1, "b" => 2, "c" => 3, "d" => 4 })];
  assert_compiled_parity(&map_b, &mc);
  assert_err_contains(map_b.compile().validate(&mc[0]), "fewer than 2 properties");
  assert!(map_b.compile().validate(&mc[1]).is_ok() && map_b.compile().validate(&mc[2]).is_ok());
  assert_err_contains(map_b.compile().validate(&mc[3]), "more than 3 properties");
  for s in [&num_tenth, &int_step, &obj_b, &map_b] {
    assert_postcard_rt(s);
  }

  let uniq = SchemaType::array(SchemaType::number()).min_items(2).max_items(20).unique_items(true).build();
  assert_eq!((uniq.to_json_schema(None, None).get("minItems"), uniq.to_json_schema(None, None).get("uniqueItems")), (Some(&cfg_val!(2)), Some(&cfg_val!(true))));
  check_cases(
    &uniq,
    &[cfg_val!([1, 2, 3]), cfg_val!([1.5, 2.5])],
    &[(cfg_val!([1]), "fewer than 2 items"), (cfg_val!([1, 1.0]), "duplicate array item"), (cfg_val!([-0.0, 0]), "duplicate array item")],
  );
  assert_compiled_parity(&uniq, &[cfg_val!([1]), cfg_val!([1, 2]), cfg_val!([1, 1.0]), cfg_val!([-0.0, 0])]);
  let mut large: Vec<ConfigValue> = (0..12_i64).map(ConfigValue::Int).collect();
  assert!(uniq.validate(&ConfigValue::Array(large.clone())).is_ok());
  large.push(ConfigValue::Float(3.0));
  assert_err_path_contains(uniq.validate(&ConfigValue::Array(large.clone())), "$[12]", "duplicate array item");
  assert_compiled_parity(&uniq, &[ConfigValue::Array(large)]);
  let mut neg_zero: Vec<ConfigValue> = (0..10_i64).map(ConfigValue::Int).collect();
  neg_zero.push(ConfigValue::Float(-0.0));
  assert_compiled_parity(&uniq, &[ConfigValue::Array(neg_zero.clone())]);
  assert_err_contains(uniq.validate(&ConfigValue::Array(neg_zero)), "duplicate array item");
  let obj_arr = SchemaType::array(SchemaType::object().field("a", s_int(), true).field_with_default("b", s_int(), cfg_val!(2)).build()).unique_items(true).build();
  let reord = cfg_val!([{ "a" => 1, "b" => 2 }, { "b" => 2, "a" => 1 }]);
  assert_err_contains(obj_arr.validate(&reord), "duplicate array item");
  assert_compiled_parity(&obj_arr, &[reord]);
  let mut rl: Vec<ConfigValue> = (0..10_i64).map(|i| cfg_val!({ "a" => i, "b" => i + 10 })).collect();
  rl.push(cfg_val!({ "b" => 15, "a" => 5 }));
  assert_eq!(obj_arr.validate(&ConfigValue::Array(rl.clone())).unwrap_err().path, "$[10]");
  assert_compiled_parity(&obj_arr, &[ConfigValue::Array(rl)]);
  let def_dup = cfg_val!([{ "a" => 1 }, { "a" => 1, "b" => 2 }]);
  assert!(obj_arr.validate(&def_dup).is_ok());
  assert_err_path_contains(obj_arr.resolve(&def_dup), "$[1]", "duplicate array item");
  assert_compiled_parity(&obj_arr, &[def_dup]);

  let num_all = SchemaType::all_of(vec![s_ir(Some(0), None), s_ir(None, Some(10))]);
  check_cases(&num_all, &[cfg_val!(0), cfg_val!(5), cfg_val!(10)], &[(cfg_val!(-1), "below the minimum"), (cfg_val!(11), "above the maximum")]);
  assert_compiled_parity(&num_all, &[cfg_val!(-1), cfg_val!(0), cfg_val!(5), cfg_val!(10), cfg_val!(11), cfg_val!("bad")]);
}

#[test]
fn unions_one_of_defaults_probing_paths_and_ambiguity() {
  let map_s = SchemaType::map(s_ir(Some(0), None));
  assert!(map_s.validate(&cfg_val!({ "a" => 1, "b" => 2 })).is_ok());
  assert_err_path_contains(map_s.validate(&cfg_val!({ "a" => -1 })), "$.a", "below the minimum");
  let union_s = SchemaType::from(SchemaKind::Union { variants: tagged_variants(64, "kind", |i| format!("v{i}"), |b, i| b.field_with_default("val", s_int(), cfg_val!(i as i64))) });
  assert_eq!(union_s.resolve(&cfg_val!({ "kind" => "v63" })).unwrap().get("val"), Some(&cfg_val!(63)));
  assert_err_contains(union_s.validate(&cfg_val!("wrong-kind")), "no union variant matched a string");
  assert_err_contains(union_s.validate(&cfg_val!({ "kind" => "v999" })), "no union variant matched a object");

  let arr_u = SchemaType::array(union_s).build();
  let items: Vec<ConfigValue> = (0..200).map(|i| cfg_val!({ "kind" => format!("v{}", i % 64) })).collect();
  let out = arr_u.resolve(&ConfigValue::Array(items)).unwrap();
  assert_eq!(out.as_array().unwrap().len(), 200);
  for (i, item) in out.as_array().unwrap().iter().enumerate() {
    assert_eq!(item.get("val"), Some(&cfg_val!((i % 64) as i64)));
  }
  for (val, path, needle) in [
    (cfg_val!([{ "kind" => "v0" }, "not-an-object"]), "$[1]", "no union variant matched a string"),
    (cfg_val!([{}]), "$[0]", "missing required field \"kind\""),
    (cfg_val!([{ "kind" => "nope" }]), "$[0]", "value must be one of"),
  ] {
    assert_err_path_contains(arr_u.validate(&val), path, needle);
  }

  let wrap_mixed = |leaf: SchemaType, depth: usize| {
    (0..depth).rev().fold(leaf, |acc, lv| if lv % 2 == 0 { SchemaType::object().required_field(&format!("k{lv}"), acc).build() } else { SchemaType::array(acc).build() })
  };
  for depth in [16usize, 17] {
    let leaf_s = wrap_mixed(s_ir(Some(10), None), depth);
    let (mut bad_v, mut ok_v, mut segs) = (cfg_val!(1), cfg_val!(42), Vec::with_capacity(depth));
    for lv in (0..depth).rev() {
      if lv % 2 == 0 {
        let key = format!("k{lv}");
        (bad_v, ok_v) = (cfg_val!({ key.clone() => bad_v }), cfg_val!({ key.clone() => ok_v }));
        segs.push(format!(".{key}"));
      } else {
        (bad_v, ok_v) = (cfg_val!([bad_v]), cfg_val!([ok_v]));
        segs.push("[0]".into());
      }
    }
    segs.reverse();
    let exp_path = format!("${}", segs.concat());
    assert!(leaf_s.validate(&ok_v).is_ok());
    assert_err_path_contains(leaf_s.validate(&bad_v), &exp_path, "below the minimum 10");
    assert!(SchemaType::union(vec![leaf_s.clone(), wrap_mixed(s_ir(Some(1), Some(5)), depth)]).validate(&bad_v).is_ok());
    let uerr = SchemaType::union(vec![leaf_s, wrap_mixed(s_ir(Some(100), None), depth)]).validate(&bad_v).unwrap_err();
    assert!(uerr.path == "$" && uerr.message.contains(&format!("{exp_path}: 1 is below the minimum 10")) && uerr.message.contains(&format!("{exp_path}: 1 is below the minimum 100")));
  }

  let v_def = SchemaType::object().required_field("port", s_ir(Some(1), Some(65535))).with_default(cfg_val!(8080)).required_field("host", s_str()).build();
  let u = SchemaType::union([v_def, SchemaType::object().required_field("socket", s_str()).build()]);
  let host_in = cfg_val!({ "host" => "localhost" });
  assert_err_contains(u.validate(&host_in), "missing required field \"port\"");
  let ru = u.resolve(&host_in).unwrap();
  assert_eq!((ru.get("host"), ru.get("port")), (Some(&cfg_val!("localhost")), Some(&cfg_val!(8080))));
  let bad = u.resolve(&cfg_val!({ "host" => 99 })).unwrap_err();
  assert!(bad.message.contains("expected string, got number") && bad.message.contains("missing required field \"socket\""));
  let u_tag_def = SchemaType::union([
    SchemaType::object().required_field("kind", SchemaType::one_of(["a"])).with_default(cfg_val!("a")).optional_field("x", s_int()).build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["b"])).required_field("y", s_int()).build(),
  ]);
  assert_eq!(
    (u_tag_def.resolve(&cfg_val!({ "x" => 7 })).unwrap().get("kind"), u_tag_def.resolve(&cfg_val!({ "kind" => "b", "y" => 9 })).unwrap().get("y")),
    (Some(&cfg_val!("a")), Some(&cfg_val!(9)))
  );
  assert_eq!(SchemaType::union([SchemaType::boolean(), u]).resolve(&host_in).unwrap().get("port"), Some(&cfg_val!(8080)));
  assert_err_contains(
    SchemaType::union([SchemaType::object().required_field("n", s_ir(Some(10), None)).with_default(cfg_val!(1)).build(), SchemaType::boolean()]).resolve(&cfg_val!({})),
    "below the minimum 10",
  );

  let failing = SchemaType::object()
    .field_with_default("leaked_a", s_int(), cfg_val!(111))
    .field_with_default("leaked_b", s_str(), cfg_val!("ghost"))
    .optional_field("nested", SchemaType::object().field_with_default("inner_leaked", s_int(), cfg_val!(222)).required_field("v", s_int()).build())
    .required_field("z", s_ir(Some(100), None))
    .build();
  let winning = SchemaType::object()
    .optional_field("nested", SchemaType::object().required_field("v", s_int()).build())
    .required_field("z", s_ir(Some(0), Some(10)))
    .field_with_default("winner_def", s_str(), cfg_val!("ok"))
    .build();
  let u_defs = SchemaType::union([failing, winning]);
  let in_z = cfg_val!({ "nested" => { "v" => 1 }, "z" => 5 });
  assert!(u_defs.validate(&in_z).is_ok());
  let rz = u_defs.resolve(&in_z).unwrap();
  assert_eq!(
    (rz.get("leaked_a"), rz.get("leaked_b"), rz.get("nested").unwrap().get("inner_leaked"), rz.get("z"), rz.get("winner_def"), rz.as_object_ref().unwrap().len()),
    (None, None, None, Some(&cfg_val!(5)), Some(&cfg_val!("ok")), 3)
  );

  let u_probe = SchemaType::union([
    SchemaType::object().required_field("only", s_int()).build(),
    SchemaType::object().required_field("a", SchemaType::array(s_ir(Some(10), None)).build()).required_field("b", s_str()).build(),
    SchemaType::object().required_field("a", SchemaType::array(s_ir(Some(0), Some(5))).build()).required_field("b", s_str()).build(),
  ]);
  let pass_in = cfg_val!({ "a" => [3], "b" => "hi" });
  assert!(u_probe.validate(&pass_in).is_ok() && u_probe.resolve(&pass_in).unwrap() == pass_in);
  let fail_in = cfg_val!({ "a" => [7], "b" => "hi" });
  let ve = u_probe.validate(&fail_in).unwrap_err();
  assert_eq!((&ve, ve.path.as_str()), (&u_probe.resolve(&fail_in).unwrap_err(), "$"));
  for needle in ["missing required field \"only\"", "$.a[0]: 7 is below the minimum 10", "$.a[0]: 7 is above the maximum 5"] {
    assert!(ve.message.contains(needle));
  }
  let outer = SchemaType::object().required_field("item", u_probe).required_field("after", s_ir(Some(10), None)).build();
  let sf = cfg_val!({ "item" => pass_in, "after" => 1 });
  let sve = outer.validate(&sf).unwrap_err();
  assert!(sve == outer.resolve(&sf).unwrap_err() && sve.path == "$.after" && sve.message.contains("below the minimum 10"));
  let capped = SchemaType::union((0..12_i64).map(|i| SchemaType::object().required_field("x", s_ir(Some(100 + i), None)).build()).collect::<Vec<_>>());
  let cve = capped.validate(&cfg_val!({ "x" => 1 })).unwrap_err();
  assert!(
    cve == capped.resolve(&cfg_val!({ "x" => 1 })).unwrap_err()
      && cve.path == "$"
      && cve.message.contains("below the minimum 100")
      && cve.message.contains("below the minimum 107")
      && !cve.message.contains("below the minimum 108")
      && cve.message.ends_with("; ... and 4 more)")
  );

  let mut variants: Vec<SchemaType> = (0..18).map(|i| SchemaType::one_of([format!("v{i}")])).collect();
  variants.extend([s_ir(Some(0), Some(10)), s_ir(Some(5), Some(15))]);
  let untagged = SchemaType::from(SchemaKind::OneOf { variants });
  check_cases(
    &untagged,
    &[cfg_val!("v0"), cfg_val!("v17"), cfg_val!(2), cfg_val!(12)],
    &[(cfg_val!(7), "more than one"), (cfg_val!("v18"), "value must be one of"), (cfg_val!(true), "no union variant matched")],
  );
  assert_compiled_parity(&untagged, &[cfg_val!("v0"), cfg_val!("v17"), cfg_val!("v18"), cfg_val!(2), cfg_val!(7), cfg_val!(12), cfg_val!(-1), cfg_val!(true)]);
  let tagged = SchemaType::from(SchemaKind::OneOf { variants: tagged_variants(20, "kind", |i| format!("t{i}"), |b, i| b.required_field("n", s_ir(Some(i as i64), Some(i as i64 + 10)))) });
  check_cases(
    &tagged,
    &[cfg_val!({ "kind" => "t0", "n" => 5 }), cfg_val!({ "kind" => "t19", "n" => 25 })],
    &[(cfg_val!({ "kind" => "t19", "n" => 1 }), "no union variant matched"), (cfg_val!({ "kind" => "unknown", "n" => 1 }), "no union variant matched")],
  );
  assert_compiled_parity(
    &tagged,
    &[
      cfg_val!({ "kind" => "t0", "n" => 5 }),
      cfg_val!({ "kind" => "t17", "n" => 20 }),
      cfg_val!({ "kind" => "t19", "n" => 25 }),
      cfg_val!({ "kind" => "t19", "n" => 1 }),
      cfg_val!({ "kind" => "unknown", "n" => 1 }),
    ],
  );

  let b_direct = SchemaType::object().required_field("a", s_str()).lenient().build();
  let b_allof = SchemaType::all_of([
    SchemaType::object().required_field("a", s_str()).field_with_default("x", s_int(), cfg_val!(10)).lenient().build(),
    SchemaType::object().required_field("x", s_ir(Some(5), None)).lenient().build(),
  ]);
  let in_a = cfg_val!({ "a" => "hello" });
  let oo_ambig = SchemaType::from(SchemaKind::OneOf { variants: vec![b_direct.clone(), b_allof.clone()] });
  assert!(oo_ambig.validate(&in_a).is_ok());
  assert_err_contains(oo_ambig.resolve(&in_a), "more than one");
  assert_compiled_parity(&oo_ambig, &[in_a.clone(), cfg_val!({ "a" => "hello", "x" => 1 })]);
  let oo_rev = SchemaType::from(SchemaKind::OneOf { variants: vec![b_allof, b_direct] });
  assert_err_contains(oo_rev.resolve(&in_a), "more than one");
  assert_compiled_parity(&oo_rev, &[in_a]);

  let item_obj = SchemaType::object().required_field("a", s_int()).field_with_default("b", s_int(), cfg_val!(2)).build();
  let oo_uniq = SchemaType::from(SchemaKind::OneOf { variants: vec![SchemaType::array(item_obj.clone()).build(), SchemaType::array(item_obj.clone()).unique_items(true).build()] });
  let dup_def = cfg_val!([{ "a" => 1 }, { "a" => 1, "b" => 2 }]);
  assert_eq!(oo_uniq.resolve(&dup_def).unwrap(), cfg_val!([{ "a" => 1, "b" => 2 }, { "a" => 1, "b" => 2 }]));
  let distinct = cfg_val!([{ "a" => 1 }, { "a" => 2 }]);
  assert_err_contains(oo_uniq.resolve(&distinct), "more than one");
  assert_compiled_parity(&oo_uniq, &[dup_def.clone(), distinct]);

  let f1 = SchemaType::all_of([SchemaType::object().field_with_default("x", s_int(), cfg_val!(3)).lenient().build(), SchemaType::object().required_field("x", s_ir(Some(10), None)).lenient().build()]);
  let f2 = SchemaType::all_of([
    SchemaType::object().field_with_default("y", s_str(), cfg_val!("short")).lenient().build(),
    SchemaType::object().required_field("y", SchemaType::from(SchemaKind::String { min_len: Some(10), max_len: None, one_of: None, format: None })).lenient().build(),
  ]);
  for s in [SchemaType::from(SchemaKind::Union { variants: vec![f1.clone(), f2.clone()] }), SchemaType::from(SchemaKind::OneOf { variants: vec![f1, f2] })] {
    let e = s.resolve(&cfg_val!({})).unwrap_err();
    assert!(e.path == "$" && e.message.contains("$.x: 3 is below the minimum 10") && e.message.contains("$.y: string shorter than 10 chars"));
    assert_compiled_parity(&s, &[cfg_val!({})]);
  }
  let (dup_b, str_b) = (SchemaType::array(item_obj).unique_items(true).build(), SchemaType::array(s_str()).build());
  for s in [SchemaType::from(SchemaKind::Union { variants: vec![dup_b.clone(), str_b.clone()] }), SchemaType::from(SchemaKind::OneOf { variants: vec![dup_b, str_b] })] {
    assert_err_contains(s.resolve(&dup_def), "$[1]: duplicate array item");
    assert_compiled_parity(&s, std::slice::from_ref(&dup_def));
  }
}

#[test]
fn depth_limits_and_compound_default_boundaries() {
  for wrap in [wrap_arr as fn(SchemaType, ConfigValue, usize) -> _, wrap_obj, wrap_map] {
    let (ok_s, ok_v) = wrap(s_int(), cfg_val!(7), MAX_SCHEMA_DEPTH - 1);
    assert!(ok_s.validate(&ok_v).is_ok() && ok_s.resolve(&ok_v).unwrap() == ok_v);
    for over in [MAX_SCHEMA_DEPTH, MAX_SCHEMA_DEPTH + 1] {
      let (ds, dv) = wrap(s_int(), cfg_val!(7), over);
      let ve = ds.validate(&dv).unwrap_err();
      assert!(ve == ds.resolve(&dv).unwrap_err() && ve.message.contains(&format!("nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")));
    }
  }
  let opt_ok = (0..(MAX_SCHEMA_DEPTH - 1)).fold(s_int(), |acc, _| acc.optional());
  assert!(opt_ok.validate(&cfg_val!(3)).is_ok() && opt_ok.resolve(&cfg_val!(3)).unwrap() == cfg_val!(3));
  let opt_deep = opt_ok.optional();
  assert_eq!(opt_deep.validate(&cfg_val!(3)).unwrap_err(), opt_deep.resolve(&cfg_val!(3)).unwrap_err());
  let (arr_opt, arr_null) = wrap_arr(s_int().optional(), cfg_val!(null), MAX_SCHEMA_DEPTH);
  assert!(arr_opt.validate(&arr_null).unwrap_err() == arr_opt.resolve(&arr_null).unwrap_err() && arr_opt.validate(&arr_null).unwrap_err().message.contains("nesting depth exceeded"));
  let leaf_u = SchemaType::union([s_int(), s_str()]);
  let (u_ok, v_u_ok) = wrap_arr(leaf_u.clone(), cfg_val!(1), MAX_SCHEMA_DEPTH - 2);
  assert!(u_ok.validate(&v_u_ok).is_ok() && u_ok.resolve(&v_u_ok).unwrap() == v_u_ok);
  let (u_lim, v_u_lim) = wrap_arr(leaf_u, cfg_val!(1), MAX_SCHEMA_DEPTH - 1);
  assert!(u_lim.validate(&v_u_lim).unwrap_err() == u_lim.resolve(&v_u_lim).unwrap_err() && u_lim.validate(&v_u_lim).unwrap_err().message.contains("nesting depth exceeded"));
  let def_leaf = SchemaType::object().field_with_default("def", s_int(), cfg_val!(9)).build();
  let (d_ok, v_d_ok) = wrap_obj(def_leaf.clone(), cfg_val!({}), MAX_SCHEMA_DEPTH - 2);
  assert!(d_ok.validate(&v_d_ok).is_ok() && d_ok.resolve(&v_d_ok).is_ok());
  let (d_over, v_d_over) = wrap_obj(def_leaf, cfg_val!({}), MAX_SCHEMA_DEPTH - 1);
  assert!(d_over.validate(&v_d_over).is_ok());
  let de = d_over.resolve(&v_d_over).unwrap_err();
  assert!(de.path.ends_with(".def") && de.message.contains("nesting depth exceeded"));

  let check_boundary = |field_schema: SchemaType, default_val: ConfigValue, at_limit: usize| {
    let leaf = SchemaType::object().field_with_default("def", field_schema, default_val).build();
    let (ok_s, ok_in) = wrap_obj(leaf.clone(), cfg_val!({}), at_limit);
    assert!(ok_s.resolve(&ok_in).is_ok());
    assert_compiled_parity(&ok_s, &[ok_in]);
    let (over_s, over_in) = wrap_obj(leaf, cfg_val!({}), at_limit + 1);
    assert_err_contains(over_s.resolve(&over_in), "nesting depth exceeded");
    assert_compiled_parity(&over_s, &[over_in]);
  };
  let opt3 = s_int().optional().optional().optional();
  check_boundary(opt3.clone(), cfg_val!(42), MAX_SCHEMA_DEPTH - 5);
  check_boundary(opt3, cfg_val!(null), MAX_SCHEMA_DEPTH - 2);
  check_boundary(SchemaType::union([s_str(), s_int().optional().optional()]), cfg_val!(7), MAX_SCHEMA_DEPTH - 5);
  check_boundary(SchemaType::from(SchemaKind::OneOf { variants: vec![s_str(), s_int().optional().optional()] }), cfg_val!(9), MAX_SCHEMA_DEPTH - 5);
  check_boundary(SchemaType::all_of([s_ir(Some(0), None), s_ir(None, Some(100)).optional().optional()]), cfg_val!(10), MAX_SCHEMA_DEPTH - 5);
  check_boundary(SchemaType::object().field_with_default("x", s_int().optional(), cfg_val!(1)).build(), cfg_val!({}), MAX_SCHEMA_DEPTH - 4);
  let deep_extra = (0..(MAX_SCHEMA_DEPTH + 16)).fold(cfg_val!(1), |v, _| cfg_val!([v]));
  let lenient = SchemaType::object().optional_field("known", s_int().optional()).lenient().build();
  check_boundary(lenient.clone(), cfg_val!({ "known" => 5, "extra_deep" => deep_extra.clone() }), MAX_SCHEMA_DEPTH - 4);
  check_boundary(lenient, cfg_val!({ "extra_deep" => deep_extra }), MAX_SCHEMA_DEPTH - 2);

  let deep = (0..2048).fold(SchemaType::boolean(), |s, _| s.optional());
  let compiled = deep.compile();
  assert!(compiled.validate(&cfg_val!(null)).is_ok());
  let err_c = compiled.validate(&cfg_val!(true)).unwrap_err();
  assert!(err_c.message.contains("nesting depth exceeded"));
  assert_eq!((compiled.resolve(&cfg_val!(true)), deep.validate(&cfg_val!(true)), deep.resolve(&cfg_val!(true))), (Err(err_c.clone()), Err(err_c.clone()), Err(err_c)));
  let deep_arr = (0..2048).fold(s_int(), |s, _| SchemaType::array(s).build());
  let deep_val = (0..(MAX_SCHEMA_DEPTH + 4)).fold(cfg_val!(1), |v, _| ConfigValue::Array(vec![v]));
  let err = deep_arr.compile().validate(&deep_val).unwrap_err();
  assert!(err.message.contains("nesting depth exceeded") && deep_arr.validate(&deep_val) == Err(err));
}

#[test]
fn recursive_ref_prevalidated_defaults_respect_max_schema_depth() {
  let make_rec = |def_schema: SchemaType, def_val: ConfigValue| {
    SchemaType::defs([("node", SchemaType::object().optional_field("next", SchemaType::ref_def("node")).field_with_default("def", def_schema, def_val).build())], SchemaType::ref_def("node"))
  };
  let nest_next = |n: usize| (0..n).fold(cfg_val!({}), |v, _| cfg_val!({ "next" => v }));
  let check_rec_boundary = |def_schema: SchemaType, def_val: ConfigValue, ok_hops: usize| {
    let schema = make_rec(def_schema, def_val);
    let (ok_in, over_in) = (nest_next(ok_hops), nest_next(ok_hops + 1));
    let resolved = schema.resolve(&ok_in).expect("expected resolution within depth limit");
    assert!(schema.validate(&resolved).is_ok(), "resolved value must pass validate()");
    assert_compiled_parity(&schema, &[ok_in, resolved]);
    assert!(schema.validate(&over_in).is_ok(), "input without default should still validate at boundary");
    assert_err_contains(schema.resolve(&over_in), "nesting depth exceeded");
    assert_compiled_parity(&schema, &[over_in]);
  };

  // 1. Leaf default in recursive Ref object (child_depth = 2 + 2*hops < 128 => hops = 62 ok, 63 fails)
  check_rec_boundary(s_int(), cfg_val!(7), 62);

  // 2. Optional default: non-null traverses Optional layers, null matches at Optional directly
  check_rec_boundary(s_int().optional().optional(), cfg_val!(42), 61);
  check_rec_boundary(s_int().optional().optional(), cfg_val!(null), 62);

  // 3. Nested object defaults (both 1-level and deeper nested object with inner Optional default)
  let nested_1 = SchemaType::object().field_with_default("x", s_int(), cfg_val!(1)).build();
  check_rec_boundary(nested_1, cfg_val!({}), 62);
  let nested_2 = SchemaType::object().field_with_default("x", s_int().optional(), cfg_val!(1)).build();
  check_rec_boundary(nested_2, cfg_val!({}), 61);
}

#[test]
fn tuples_catchall_const_enum_and_default_injection_bounds() {
  let closed = SchemaType::tuple([s_str(), s_ir(Some(0), None), SchemaType::boolean()]).min_items(2).build();
  assert_eq!(closed.name(), "array");
  check_cases(
    &closed,
    &[cfg_val!(["ok", 42]), cfg_val!(["ok", 0, true])],
    &[
      (cfg_val!(["only-one"]), "fewer than 2 items"),
      (cfg_val!(["ok", 1, true, "extra"]), "more than 3 items"),
      (cfg_val!([123, 1]), "expected string, got number"),
      (cfg_val!(["ok", -5]), "below the minimum"),
      (cfg_val!(["ok", 1, "nope"]), "expected boolean, got string"),
      (cfg_val!("not-an-array"), "expected array, got string"),
    ],
  );
  assert_eq!(closed.validate(&cfg_val!(["ok", -5])).unwrap_err().path, "$[1]");
  assert_compiled_parity(&closed, &[cfg_val!(["ok", 42]), cfg_val!(["ok", 0, true]), cfg_val!(["only-one"]), cfg_val!(["ok", 1, true, "extra"]), cfg_val!(["ok", -5]), cfg_val!("not-an-array")]);

  let open = SchemaType::tuple([s_str(), s_int()]).open().max_items(4).build();
  check_cases(
    &open,
    &[cfg_val!([]), cfg_val!(["a"]), cfg_val!(["a", 1]), cfg_val!(["a", 1, true, { "k" => "v" }])],
    &[(cfg_val!(["a", "bad"]), "expected number, got string"), (cfg_val!(["a", 1, 2, 3, 4]), "more than 4 items")],
  );
  assert_compiled_parity(&open, &[cfg_val!([]), cfg_val!(["a", 1, true, null]), cfg_val!(["a", "bad"]), cfg_val!(["a", 1, 2, 3, 4])]);

  let rest_typed = SchemaType::tuple([s_str(), SchemaType::boolean()]).rest(s_ir(Some(10), None)).build();
  check_cases(
    &rest_typed,
    &[cfg_val!(["head", true]), cfg_val!(["head", false, 10, 20, 30])],
    &[(cfg_val!(["head", true, 5]), "below the minimum"), (cfg_val!(["head", true, 10, "bad"]), "expected number, got string")],
  );
  assert_eq!(rest_typed.validate(&cfg_val!(["head", true, 10, "bad"])).unwrap_err().path, "$[3]");
  assert_compiled_parity(&rest_typed, &[cfg_val!(["head", true]), cfg_val!(["head", false, 10, 20]), cfg_val!(["head", true, 5]), cfg_val!(["head", true, 10, "bad"])]);

  let def_obj = SchemaType::object().required_field("a", s_int()).field_with_default("b", s_int(), cfg_val!(2)).build();
  let open_defs = SchemaType::tuple([def_obj.clone(), s_str()]).open().build();
  let open_in = cfg_val!([{ "a" => 1 }, "tag", { "extra" => true }, 99]);
  assert_eq!(open_defs.resolve(&open_in).unwrap(), cfg_val!([{ "a" => 1, "b" => 2 }, "tag", { "extra" => true }, 99]));
  assert_compiled_parity(&open_defs, &[open_in, cfg_val!([{ "a" => 1, "b" => 9 }, "tag", "tail"])]);

  let rest_defs = SchemaType::tuple([def_obj.clone()]).rest(def_obj).unique_items(true).build();
  let (tup_ok, tup_dup) = (cfg_val!([{ "a" => 1 }, { "a" => 2 }]), cfg_val!([{ "a" => 1 }, { "a" => 1, "b" => 2 }]));
  assert_eq!(rest_defs.resolve(&tup_ok).unwrap(), cfg_val!([{ "a" => 1, "b" => 2 }, { "a" => 2, "b" => 2 }]));
  assert!(rest_defs.validate(&tup_dup).is_ok());
  assert_err_path_contains(rest_defs.resolve(&tup_dup), "$[1]", "duplicate array item");
  assert_compiled_parity(&rest_defs, &[tup_ok, tup_dup]);
  assert_compiled_parity(&SchemaType::from(SchemaKind::Union { variants: vec![s_str(), closed.clone()] }), &[cfg_val!("hi"), cfg_val!(["ok", 1]), cfg_val!(["ok", -1]), cfg_val!(42)]);
  assert_compiled_parity(
    &SchemaType::from(SchemaKind::OneOf { variants: vec![SchemaType::tuple([s_str(), s_int()]).closed().build(), SchemaType::tuple([SchemaType::boolean(), s_int()]).closed().build()] }),
    &[cfg_val!(["a", 1]), cfg_val!([true, 2]), cfg_val!([1, 2]), cfg_val!("bad")],
  );
  for s in [&closed, &open, &rest_typed, &rest_defs] {
    assert_postcard_rt(s);
  }
  let arr_s = SchemaType::array(s_int()).min_items(1).max_items(5).unique_items(true).build();
  let arr_bytes = postcard::to_allocvec(&arr_s).unwrap();
  assert_eq!((arr_bytes[0], postcard::from_bytes::<SchemaType>(&arr_bytes).unwrap()), (3, arr_s));

  let scalar_catchall =
    SchemaType::object().required_field("id", s_str()).field_with_default("enabled", SchemaType::boolean(), cfg_val!(true)).lenient().strict().catchall(s_ir(Some(0), Some(100))).build();
  assert!(matches!(scalar_catchall.kind(), SchemaKind::Object { additional, .. } if *additional == ObjectAdditional::Schema(Box::new(s_ir(Some(0), Some(100))))));
  let merged = SchemaType::object().required_field("a", s_str()).build().merge(SchemaType::object().optional_field("b", SchemaType::boolean()).catchall(s_str()).build());
  assert!(matches!(merged.kind(), SchemaKind::Object { fields, additional, .. } if fields.contains_key("a") && fields.contains_key("b") && *additional == ObjectAdditional::Schema(Box::new(s_str()))));
  assert!(matches!(merged.merge(SchemaType::object().strict().build()).kind(), SchemaKind::Object { additional: ObjectAdditional::Closed, .. }));
  let (ok_s, bad_s, bad_t, miss_bad) = (
    cfg_val!({ "id" => "svc", "extra_a" => 10, "extra_b" => 100 }),
    cfg_val!({ "id" => "svc", "extra_a" => 10, "extra_bad" => 101 }),
    cfg_val!({ "id" => "svc", "extra_bad" => "nope" }),
    cfg_val!({ "extra_bad" => -5 }),
  );
  assert_compiled_parity(&scalar_catchall, &[ok_s.clone(), bad_s.clone(), bad_t, miss_bad.clone()]);
  let sc = scalar_catchall.compile();
  assert_eq!((sc.resolve(&ok_s).unwrap().get("enabled"), sc.resolve(&ok_s).unwrap().get("extra_a")), (Some(&cfg_val!(true)), Some(&cfg_val!(10))));
  assert_err_path_contains(sc.validate(&bad_s), "$.extra_bad", "above the maximum 100");
  assert_eq!(sc.validate(&miss_bad).unwrap_err().path, "$.extra_bad");
  let ext = SchemaType::object().required_field("url", s_str()).field_with_default("retries", s_ir(Some(0), Some(5)), cfg_val!(3)).build();
  let nested = SchemaType::object().required_field("name", s_str()).field_with_default("version", s_int(), cfg_val!(1)).catchall(ext).build();
  let (nested_in, nested_bad) = (
    cfg_val!({ "name" => "plugin", "hook_a" => { "url" => "https://a.example" }, "hook_b" => { "url" => "https://b.example", "retries" => 1 } }),
    cfg_val!({ "name" => "plugin", "hook_a" => { "url" => "https://a.example", "retries" => 9 } }),
  );
  assert_compiled_parity(&nested, &[nested_in.clone(), nested_bad.clone(), cfg_val!({ "name" => "plugin" })]);
  let nr = nested.compile().resolve(&nested_in).unwrap();
  assert_eq!((nr.get("version"), nr.get("hook_a").unwrap().get("retries"), nr.get("hook_b").unwrap().get("retries")), (Some(&cfg_val!(1)), Some(&cfg_val!(3)), Some(&cfg_val!(1))));
  assert_eq!(nested.compile().validate(&nested_bad).unwrap_err().path, "$.hook_a.retries");
  for s in [SchemaType::object().required_field("a", SchemaType::boolean()).strict().build(), SchemaType::object().required_field("a", SchemaType::boolean()).lenient().build(), nested] {
    assert_postcard_rt(&s);
  }
  let (mut deep_c, mut deep_v) = (SchemaType::boolean(), cfg_val!(true));
  for _ in 0..(MAX_SCHEMA_DEPTH - 1) {
    (deep_c, deep_v) = (SchemaType::object().catchall(deep_c).build(), cfg_val!({ "k" => deep_v }));
  }
  assert!(deep_c.validate(&deep_v).is_ok());
  assert_compiled_parity(&deep_c, std::slice::from_ref(&deep_v));
  let (td_c, td_v) = (SchemaType::object().catchall(deep_c).build(), cfg_val!({ "k" => deep_v }));
  assert_compiled_parity(&td_c, std::slice::from_ref(&td_v));
  assert_err_contains(td_c.compile().validate(&td_v), "depth exceeded");
  let serde_deep = (0..=MAX_SCHEMA_DEPTH).fold(SchemaType::boolean(), |s, _| {
    SchemaType::from(SchemaKind::Object { fields: BTreeMap::new(), additional: ObjectAdditional::Schema(Box::new(s)), min_properties: None, max_properties: None, dependent_required: BTreeMap::new() })
  });
  assert_eq!(postcard::to_allocvec(&serde_deep), Err(postcard::Error::SerdeSerCustom));

  let open_max = SchemaType::object().field_with_default("a", s_int(), cfg_val!(1)).field_with_default("b", s_int(), cfg_val!(2)).lenient().max_properties(2).build();
  let cases_max = [
    cfg_val!({}),
    cfg_val!({ "a" => 10 }),
    cfg_val!({ "extra" => 99 }),
    cfg_val!({ "extra1" => 1, "extra2" => 2 }),
    cfg_val!({ "a" => 10, "extra" => 99 }),
    cfg_val!({ "a" => 1, "b" => 2, "extra" => 3 }),
  ];
  assert_compiled_parity(&open_max, &cases_max);
  assert_eq!(open_max.resolve(&cases_max[0]).unwrap().as_object_ref().unwrap().len(), 2);
  for idx in [2, 4] {
    assert_err_contains(open_max.resolve(&cases_max[idx]), "more than 2 properties");
  }
  let min_max_def = SchemaType::object().field_with_default("a", s_int(), cfg_val!(1)).optional_field("b", s_int()).catchall(s_int()).min_properties(2).max_properties(3).build();
  let cases_mm =
    [cfg_val!({}), cfg_val!({ "b" => 2 }), cfg_val!({ "a" => 1 }), cfg_val!({ "x" => 10, "y" => 20 }), cfg_val!({ "x" => 10, "y" => 20, "z" => 30 }), cfg_val!({ "a" => 1, "x" => 10, "y" => 20 })];
  assert_compiled_parity(&min_max_def, &cases_mm);
  assert_err_contains(min_max_def.resolve(&cases_mm[0]), "fewer than 2 properties");
  assert_err_contains(min_max_def.resolve(&cases_mm[4]), "more than 3 properties");
  let r_b = min_max_def.resolve(&cases_mm[1]).unwrap();
  assert_eq!((r_b.get("a"), r_b.get("b")), (Some(&cfg_val!(1)), Some(&cfg_val!(2))));
  for s in [&open_max, &min_max_def] {
    let cs = s.compile();
    for v in cases_max.iter().chain(&cases_mm) {
      if let Ok(resolved) = s.resolve(v) {
        assert!(s.validate(&resolved).is_ok() && cs.validate(&resolved).is_ok());
      }
    }
  }
  let union_fb = SchemaType::union([open_max, SchemaType::object().field_with_default("fallback", SchemaType::boolean(), cfg_val!(true)).lenient().max_properties(4).build()]);
  assert_compiled_parity(&union_fb, &[cfg_val!({ "extra" => 99 }), cfg_val!({})]);
  let ur = union_fb.resolve(&cfg_val!({ "extra" => 99 })).unwrap();
  assert!(ur.get("fallback") == Some(&cfg_val!(true)) && union_fb.validate(&ur).is_ok());

  let const_cases: Vec<(SchemaType, Vec<ConfigValue>, Vec<ConfigValue>)> = vec![
    (SchemaType::literal(42_i64), vec![cfg_val!(42), cfg_val!(42.0)], vec![cfg_val!(41), cfg_val!("42"), cfg_val!(null), cfg_val!([42]), cfg_val!({ "a" => 42 })]),
    (SchemaType::literal(3.5_f64), vec![cfg_val!(3.5)], vec![cfg_val!(3.25), cfg_val!(3), cfg_val!("3.5")]),
    (SchemaType::literal(true), vec![cfg_val!(true)], vec![cfg_val!(false), cfg_val!(1), cfg_val!("true")]),
    (SchemaType::literal(ConfigValue::Null), vec![cfg_val!(null)], vec![cfg_val!(false), cfg_val!(0), cfg_val!("")]),
    (SchemaType::literal(cfg_val!([1, "two", false])), vec![cfg_val!([1, "two", false]), cfg_val!([1.0, "two", false])], vec![cfg_val!([1, "two"]), cfg_val!(1)]),
    (SchemaType::literal(cfg_val!({ "a" => 1, "b" => true })), vec![cfg_val!({ "b" => true, "a" => 1.0 })], vec![cfg_val!({ "a" => 1, "b" => false }), cfg_val!({})]),
    (SchemaType::literal("hello"), vec![cfg_val!("hello")], vec![cfg_val!("world"), cfg_val!(1)]),
  ];
  assert_eq!(const_cases[0].0.name(), "const");
  for (s, ok, bad) in &const_cases {
    assert_postcard_rt(s);
    let all: Vec<_> = ok.iter().chain(bad).cloned().collect();
    assert_compiled_parity(s, &all);
    for v in ok {
      assert!(s.validate(v).is_ok());
    }
    for v in bad {
      assert_err_contains(s.validate(v), "value must equal");
    }
  }
  let e_mixed = SchemaType::enum_values([cfg_val!(0), cfg_val!(1.5), cfg_val!(true), cfg_val!(null), cfg_val!("auto"), cfg_val!([1, 2]), cfg_val!({ "k" => "v" })]);
  assert_eq!(e_mixed.name(), "enum");
  assert_compiled_parity(
    &e_mixed,
    &[
      cfg_val!(0),
      cfg_val!(-0.0),
      cfg_val!(1.5),
      cfg_val!(true),
      cfg_val!(false),
      cfg_val!(null),
      cfg_val!("auto"),
      cfg_val!("manual"),
      cfg_val!([1.0, 2]),
      cfg_val!({ "k" => "v" }),
      cfg_val!({ "k" => "x" }),
    ],
  );
  assert!(e_mixed.validate(&cfg_val!(-0.0)).is_ok() && e_mixed.validate(&cfg_val!([1.0, 2])).is_ok() && e_mixed.validate(&cfg_val!(null)).is_ok());
  assert_err_contains(e_mixed.validate(&cfg_val!(false)), "value must be one of");
  let e_empty = SchemaType::from(SchemaKind::Enum(Vec::new()));
  assert_compiled_parity(&e_empty, &[cfg_val!(null), cfg_val!(0), cfg_val!("a"), cfg_val!([])]);
  assert_err_contains(e_empty.validate(&cfg_val!(null)), "value must be one of []");
  let mut large_enum = SchemaType::enum_values((0..48_i64).map(ConfigValue::Int).chain([cfg_val!(true), cfg_val!(null), cfg_val!({ "x" => 1 })]));
  assert_compiled_parity(&large_enum, &[cfg_val!(0), cfg_val!(47), cfg_val!(47.0), cfg_val!(48), cfg_val!(true), cfg_val!(false), cfg_val!(null), cfg_val!({ "x" => 1.0 })]);
  if let SchemaKind::Enum(vals) = large_enum.kind_mut() {
    vals[10] = cfg_val!(999);
  }
  assert!(large_enum.validate(&cfg_val!(10)).is_err() && large_enum.validate(&cfg_val!(999)).is_ok());
  let obj_lits = SchemaType::object()
    .required_field("version", SchemaType::literal(2_i64))
    .field_with_default("level", SchemaType::enum_values([cfg_val!(0), cfg_val!(1), cfg_val!(2)]), cfg_val!(1))
    .field_with_default("enabled", SchemaType::literal(true), cfg_val!(true))
    .build();
  assert_compiled_parity(&obj_lits, &[cfg_val!({ "version" => 2 }), cfg_val!({ "version" => 2.0, "level" => 2 }), cfg_val!({ "version" => 3 })]);
  let r_lits = obj_lits.resolve(&cfg_val!({ "version" => 2 })).unwrap();
  assert_eq!((r_lits.get("version"), r_lits.get("level"), r_lits.get("enabled")), (Some(&cfg_val!(2)), Some(&cfg_val!(1)), Some(&cfg_val!(true))));
  assert_compiled_parity(
    &SchemaType::union([
      SchemaType::object().required_field("kind", SchemaType::literal("a")).required_field("x", s_int()).build(),
      SchemaType::object().required_field("kind", SchemaType::literal("b")).required_field("y", SchemaType::boolean()).build(),
    ]),
    &[cfg_val!({ "kind" => "a", "x" => 1 }), cfg_val!({ "kind" => "b", "y" => true }), cfg_val!({ "kind" => "c" })],
  );
  for s in [&e_mixed, &e_empty, &large_enum, &obj_lits] {
    assert_postcard_rt(s);
  }
}

#[test]
fn compiled_parity_wide_objects_thresholds_and_ast_mutation_soundness() {
  fn assert_send_sync<T: Send + Sync>() {}
  assert_send_sync::<cordis_spec::CompiledSchema>();

  let one_of_64 = SchemaType::one_of((0..64).map(|i| format!("opt_{i:02}")));
  for (s, cases) in [
    (SchemaType::boolean(), vec![cfg_val!(true), cfg_val!(false), cfg_val!(1), cfg_val!(null)]),
    (
      SchemaType::from(SchemaKind::Number { min: Some(-2.5), max: Some(10.0), integer: true, exclusive_min: None, exclusive_max: None, multiple_of: None }),
      vec![cfg_val!(0), cfg_val!(4.0), cfg_val!(-3), cfg_val!(10.5), cfg_val!(4.25), cfg_val!(f64::NAN), cfg_val!("x")],
    ),
    (s_ir(Some(-10), Some(10)), vec![cfg_val!(-10), cfg_val!(10.0), cfg_val!(-11), cfg_val!(11), cfg_val!(2.5), cfg_val!(9_223_372_036_854_775_808.0)]),
    (one_of_64.clone(), vec![cfg_val!("opt_00"), cfg_val!("opt_63"), cfg_val!("missing"), cfg_val!(42)]),
    (SchemaType::from(SchemaKind::String { min_len: Some(2), max_len: Some(4), one_of: None, format: None }), vec![cfg_val!("hé"), cfg_val!("🚀"), cfg_val!("abcde")]),
    (SchemaType::union([s_str().optional(), s_ir(Some(10), None)]), vec![cfg_val!(null), cfg_val!("ok"), cfg_val!(12), cfg_val!(5), cfg_val!(false)]),
    (SchemaType::from(SchemaKind::Union { variants: vec![] }), vec![cfg_val!(1), cfg_val!("x")]),
    (SchemaType::from(SchemaKind::OneOf { variants: vec![] }), vec![cfg_val!(1), cfg_val!(null)]),
    (SchemaType::from(SchemaKind::Union { variants: (0..12).map(|i| SchemaType::one_of([format!("v{i}")])).collect() }), vec![cfg_val!("v11"), cfg_val!("nope"), cfg_val!(123)]),
  ] {
    assert_compiled_parity(&s, &cases);
  }

  let req_def = BTreeMap::from([
    ("host".into(), Field::new(s_str(), true)),
    ("port".into(), Field::new(s_ir(Some(1), Some(65535)), true).with_default(cfg_val!(8080))),
    ("mode".into(), Field::new(one_of_64, false).with_default(cfg_val!("opt_01"))),
    ("tags".into(), Field::new(SchemaType::array(s_str()).max_items(3).build(), false)),
    ("labels".into(), Field::new(SchemaType::map(s_ir(Some(0), None)), false)),
    ("nested".into(), Field::new(SchemaType::object().field_with_default("enabled", SchemaType::boolean(), cfg_val!(true)).build(), false)),
  ]);
  let obj_cases = [
    cfg_val!({ "host" => "localhost", "port" => 3000 }),
    cfg_val!({ "host" => "localhost" }),
    cfg_val!({ "port" => 3000 }),
    cfg_val!({ "host" => "localhost", "port" => 3000, "extra" => 1 }),
    cfg_val!({ "host" => "localhost", "port" => 3000, "nested" => {}, "tags" => ["a", "b"], "labels" => { "k" => 5 } }),
    cfg_val!({ "host" => "localhost", "port" => 3000, "tags" => ["a", "b", "c", "d"] }),
    cfg_val!({ "host" => "localhost", "port" => 3000, "labels" => { "bad" => -1 } }),
    cfg_val!(42),
  ];
  for addl in [ObjectAdditional::Closed, ObjectAdditional::Open] {
    assert_compiled_parity(
      &SchemaType::from(SchemaKind::Object { fields: req_def.clone(), additional: addl, min_properties: None, max_properties: None, dependent_required: BTreeMap::new() }),
      &obj_cases,
    );
  }

  for n in [4usize, 8, 9, 16] {
    let u = SchemaType::union(tagged_variants(n, "kind", |i| format!("v{i}"), |b, _| b.required_field("x", s_int()).field_with_default("d", SchemaType::boolean(), cfg_val!(true))));
    assert_compiled_parity(
      &u,
      &[
        cfg_val!({ "kind" => "v0", "x" => 1 }),
        cfg_val!({ "kind" => format!("v{}", n - 1), "x" => 9 }),
        cfg_val!({ "kind" => "unknown", "x" => 1 }),
        cfg_val!({ "kind" => "v0", "x" => "bad" }),
        cfg_val!("not-an-object"),
      ],
    );
  }
  for count in [64usize, 65, 96] {
    let (mut b, mut e) = (SchemaType::object(), Vec::with_capacity(count));
    for i in 0..count {
      let name = format!("f{i:03}");
      if i == count - 1 || (count == 96 && i % 2 == 1) {
        b = b.field_with_default(&name, s_int(), cfg_val!(i as i64 * 10));
      } else {
        b = b.required_field(&name, s_int());
        e.push((name, cfg_val!(i as i64)));
      }
    }
    let schema = b.build();
    let (valid, miss) = (ConfigValue::object(e.clone()), ConfigValue::object(e[..e.len() - 1].to_vec()));
    e.push(("extra".into(), cfg_val!(1)));
    assert_compiled_parity(&schema, &[valid.clone(), miss, ConfigValue::object(e)]);
    assert_eq!(schema.compile().resolve(&valid).unwrap().get(&format!("f{:03}", count - 1)), Some(&cfg_val!((count - 1) as i64 * 10)));
  }

  let (mut f260, mut r260) = (BTreeMap::new(), Vec::new());
  for i in 0..260_i64 {
    let name = format!("f{i:03}");
    if i % 2 == 0 {
      f260.insert(name.clone(), Field::new(s_int(), true));
      r260.push((name, cfg_val!(i)));
    } else if i == 1 || i == 257 {
      f260.insert(name.clone(), Field::new(s_int(), true).with_default(cfg_val!(i * 10)));
      r260.push((name, cfg_val!(i)));
    } else {
      f260.insert(name, Field::new(s_int(), false).with_default(cfg_val!(i * 10)));
    }
  }
  let strict_s = SchemaType::from(SchemaKind::Object { fields: f260.clone(), additional: ObjectAdditional::Closed, min_properties: None, max_properties: None, dependent_required: BTreeMap::new() });
  let lenient_s = SchemaType::from(SchemaKind::Object { fields: f260, additional: ObjectAdditional::Open, min_properties: None, max_properties: None, dependent_required: BTreeMap::new() });
  let (strict_c, lenient_c) = (strict_s.compile(), lenient_s.compile());
  let valid = ConfigValue::object(r260.clone());
  assert_eq!(strict_c.validate(&valid), Ok(()));
  let res = strict_c.resolve(&valid).unwrap();
  assert_eq!(res.as_object().unwrap().len(), 260);
  for (k, v) in [("f000", 0), ("f003", 30), ("f255", 2550), ("f256", 256), ("f257", 257), ("f259", 2590)] {
    assert_eq!(res.get(k), Some(&cfg_val!(v)));
  }
  let omit = |drop_k: &str| ConfigValue::object(r260.iter().filter(|(k, _)| k != drop_k).cloned().collect::<Vec<_>>());
  let miss_257 = omit("f257");
  assert_err_path_contains(strict_c.validate(&miss_257), "$", "missing required field \"f257\"");
  assert_eq!(strict_c.resolve(&miss_257).unwrap().get("f257"), Some(&cfg_val!(2570)));
  let mut ov_e = r260.clone();
  ov_e.iter_mut().find(|(k, _)| k == "f257").unwrap().1 = cfg_val!(9257);
  ov_e.push(("f259".into(), cfg_val!(9259)));
  let overridden = ConfigValue::object(ov_e);
  assert_eq!((strict_c.resolve(&overridden).unwrap().get("f257"), strict_c.resolve(&overridden).unwrap().get("f259")), (Some(&cfg_val!(9257)), Some(&cfg_val!(9259))));
  let (miss_64, miss_258) = (omit("f064"), omit("f258"));
  for (val, key) in [(&miss_64, "f064"), (&miss_258, "f258")] {
    assert_err_contains(strict_c.validate(val), &format!("missing required field \"{key}\""));
    assert_err_contains(strict_c.resolve(val), &format!("missing required field \"{key}\""));
  }
  let mut bad_e = r260.clone();
  bad_e.iter_mut().find(|(k, _)| k == "f258").unwrap().1 = cfg_val!("not-an-int");
  let bad_258 = ConfigValue::object(bad_e);
  assert_eq!((strict_c.validate(&bad_258).unwrap_err().path.as_str(), strict_c.resolve(&bad_258).unwrap_err().path.as_str()), ("$.f258", "$.f258"));
  let mut unk_e = r260.clone();
  unk_e.push(("extra_260".into(), cfg_val!("kept")));
  let with_unk = ConfigValue::object(unk_e);
  assert_err_contains(strict_c.validate(&with_unk), "unknown field \"extra_260\"");
  assert!(lenient_c.validate(&with_unk).is_ok() && lenient_c.resolve(&with_unk).unwrap().get("extra_260") == Some(&cfg_val!("kept")));
  r260.reverse();
  let c260 = [valid, miss_257, overridden, miss_64, miss_258, bad_258, with_unk, ConfigValue::object(r260)];
  assert_compiled_parity(&strict_s, &c260);
  assert_compiled_parity(&lenient_s, &c260);

  let ord_s = SchemaType::object()
    .required_field("a", s_ir(Some(0), Some(10)))
    .required_field("b", s_str())
    .field_with_default("c", s_ir(Some(1), Some(5)), cfg_val!(999))
    .required_field("z", SchemaType::boolean())
    .build();
  assert_compiled_parity(
    &ord_s,
    &[
      cfg_val!({ "z" => "bad", "a" => 99, "b" => "ok" }),
      cfg_val!({ "extra" => 1, "z" => "bad", "a" => 5, "b" => "ok" }),
      cfg_val!({ "extra" => 1, "a" => 5, "z" => true }),
      cfg_val!({ "extra" => 1, "a" => 5, "b" => "ok", "z" => true }),
      cfg_val!({ "a" => 5, "z" => true }),
      cfg_val!({ "u2" => 1, "u1" => 2, "a" => 5, "b" => "ok", "c" => 3, "z" => true }),
    ],
  );

  let req_with_def = SchemaType::from(SchemaKind::Object {
    fields: BTreeMap::from([
      ("req_def".into(), Field::new(s_ir(Some(1), Some(10)), true).with_default(cfg_val!(7))),
      ("nested".into(), Field::new(SchemaType::object().required_field("x", s_int()).field_with_default("y", s_str(), cfg_val!("def_y")).build(), true)),
    ]),
    additional: ObjectAdditional::Closed,
    min_properties: None,
    max_properties: None,
    dependent_required: BTreeMap::new(),
  });
  let rwd_in = cfg_val!({ "nested" => { "x" => 42 } });
  assert_compiled_parity(&req_with_def, &[rwd_in.clone(), cfg_val!({ "nested" => { "x" => 42 }, "req_def" => 3 })]);
  assert_err_contains(req_with_def.validate(&rwd_in), "missing required field \"req_def\"");
  let rwd_out = req_with_def.resolve(&rwd_in).unwrap();
  assert_eq!(rwd_out.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), vec!["nested", "req_def"]);

  let all_vars = SchemaType::object()
    .required_field("b", SchemaType::boolean())
    .required_field("i", s_ir(Some(-10), Some(10)).exclusive_min_i64(-10).exclusive_max_i64(10))
    .required_field("n", SchemaType::number_range(Some(0.0), Some(1.0)).exclusive_max_f64(1.0))
    .required_field("s", SchemaType::one_of(["alpha@example.com", "beta@example.com"]).with_format(StringFormat::Email))
    .optional_field("opt", s_int().optional())
    .required_field("arr", SchemaType::array(SchemaType::object().field_with_default("k", s_int(), cfg_val!(1)).build()).min_items(1).max_items(3).unique_items(true).build())
    .required_field("tup_closed", SchemaType::tuple([s_str(), s_int()]).closed().build())
    .required_field("tup_open", SchemaType::tuple([SchemaType::object().field_with_default("v", s_int(), cfg_val!(5)).build()]).open().build())
    .required_field("tup_rest", SchemaType::tuple([s_str()]).rest(s_int()).unique_items(true).build())
    .required_field("map", SchemaType::map(SchemaType::object().field_with_default("d", SchemaType::boolean(), cfg_val!(true)).build()))
    .required_field("uni", SchemaType::union([s_str(), s_int()]))
    .required_field("one", SchemaType::from(SchemaKind::OneOf { variants: vec![s_ir(Some(0), Some(10)), s_ir(Some(5), Some(20))] }))
    .required_field(
      "all",
      SchemaType::all_of([
        SchemaType::object().lenient().field_with_default("from_first", s_int(), cfg_val!(7)).build(),
        SchemaType::object().lenient().required_field("from_first", s_ir(Some(1), Some(10))).build(),
      ]),
    )
    .build();
  assert_compiled_parity(
    &all_vars,
    &[
      cfg_val!({ "b" => true, "i" => 0, "n" => 0.5, "s" => "alpha@example.com", "opt" => null, "arr" => [{ "k" => 1 }, { "k" => 2 }], "tup_closed" => ["hi", 1], "tup_open" => [{}, "extra_kept"], "tup_rest" => ["tag", 1, 2], "map" => { "m1" => {} }, "uni" => "ok", "one" => 2, "all" => {} }),
      cfg_val!({ "b" => true, "i" => 0, "n" => 0.5, "s" => "alpha@example.com", "arr" => [{}, { "k" => 1 }], "tup_closed" => ["hi", 1], "tup_open" => [{}], "tup_rest" => ["tag", 1, 1], "map" => {}, "uni" => 3, "one" => 15, "all" => {} }),
      cfg_val!({ "b" => true, "i" => 0, "n" => 0.5, "s" => "alpha@example.com", "arr" => [{ "k" => 1 }], "tup_closed" => ["hi", 1], "tup_open" => [{}], "tup_rest" => ["tag", 1], "map" => {}, "uni" => false, "one" => 7, "all" => {} }),
      cfg_val!(42),
    ],
  );

  let tv = tagged_variants(16, "kind", |i| format!("k{i:02}"), |b, _| b.required_field("v", s_ir(Some(0), Some(100))));
  let item_obj = SchemaType::object().required_field("id", s_ir(Some(0), Some(100))).build();
  let nested_s = SchemaType::object()
    .required_field("objs", SchemaType::array(item_obj.clone()).build())
    .required_field("unions", SchemaType::array(SchemaType::from(SchemaKind::Union { variants: tv.clone() })).build())
    .required_field("oneofs", SchemaType::array(SchemaType::from(SchemaKind::OneOf { variants: tv })).build())
    .required_field(
      "allofs",
      SchemaType::array(SchemaType::all_of([SchemaType::object().required_field("a", s_int()).lenient().build(), SchemaType::object().required_field("b", SchemaType::boolean()).lenient().build()]))
        .build(),
    )
    .required_field("nested_arrs", SchemaType::array(SchemaType::array(s_ir(Some(0), Some(50))).build()).build())
    .required_field("tuples", SchemaType::array(SchemaType::tuple([s_str(), s_int()]).closed().build()).build())
    .required_field("maps", SchemaType::array(SchemaType::map(s_ir(Some(0), Some(50)))).build())
    .required_field("opt_objs", SchemaType::array(item_obj.optional()).build())
    .required_field("enums", SchemaType::array(SchemaType::one_of((0..24).map(|i| format!("e{i:02}")))).build())
    .build();
  let ok_root = cfg_val!({
    "objs" => ConfigValue::Array((0..20).map(|i| cfg_val!({ "id" => i })).collect()),
    "unions" => ConfigValue::Array((0..20).map(|i| cfg_val!({ "kind" => format!("k{:02}", i % 16), "v" => i })).collect()),
    "oneofs" => ConfigValue::Array((0..20).map(|i| cfg_val!({ "kind" => format!("k{:02}", i % 16), "v" => i })).collect()),
    "allofs" => ConfigValue::Array((0..20).map(|i| cfg_val!({ "a" => i, "b" => i % 2 == 0 })).collect()),
    "nested_arrs" => ConfigValue::Array((0..20).map(|i| cfg_val!([i, i + 1])).collect()),
    "tuples" => ConfigValue::Array((0..20).map(|i| cfg_val!([format!("t{i}"), i])).collect()),
    "maps" => ConfigValue::Array((0..20).map(|i| cfg_val!({ "x" => i })).collect()),
    "opt_objs" => ConfigValue::Array((0..20).map(|i| if i % 2 == 0 { cfg_val!(null) } else { cfg_val!({ "id" => i }) }).collect()),
    "enums" => ConfigValue::Array((0..20).map(|i| cfg_val!(format!("e{:02}", i % 24))).collect()),
  });
  let (mut bad_u, mut bad_e) = (ok_root.clone(), ok_root.clone());
  if let ConfigValue::Object(ref mut obj) = bad_u {
    let mut it: Vec<_> = (0..20).map(|i| cfg_val!({ "kind" => format!("k{:02}", i % 16), "v" => i })).collect();
    it[17] = cfg_val!({ "kind" => "k01", "v" => 999 });
    obj.insert("unions", ConfigValue::Array(it));
  }
  if let ConfigValue::Object(ref mut obj) = bad_e {
    let mut it: Vec<_> = (0..20).map(|i| cfg_val!(format!("e{:02}", i % 24))).collect();
    it[18] = cfg_val!("not_in_enum");
    obj.insert("enums", ConfigValue::Array(it));
  }
  assert_compiled_parity(&nested_s, &[ok_root, bad_u, bad_e]);

  let dup_vars = vec![
    SchemaType::object().required_field("kind", SchemaType::one_of(["dup"])).field_with_default("src", s_str(), cfg_val!("first")).build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["dup"])).field_with_default("src", s_str(), cfg_val!("second")).build(),
  ];
  let dup_val = cfg_val!({ "kind" => "dup" });
  let (dup_u, dup_o) = (SchemaType::from(SchemaKind::Union { variants: dup_vars.clone() }), SchemaType::from(SchemaKind::OneOf { variants: dup_vars }));
  assert_compiled_parity(&dup_u, std::slice::from_ref(&dup_val));
  assert_compiled_parity(&dup_o, std::slice::from_ref(&dup_val));
  assert_eq!(dup_u.resolve(&dup_val).unwrap().get("src"), Some(&cfg_val!("first")));
  assert_err_contains(dup_o.validate(&dup_val), "matched more than one oneOf variant");

  let enum256 = SchemaType::from(SchemaKind::String { min_len: Some(10), max_len: Some(10), one_of: Some((0..256).map(|i| format!("option_{i:03}")).collect()), format: None });
  assert_compiled_parity(&enum256, &[cfg_val!("option_000"), cfg_val!("option_128"), cfg_val!("option_255"), cfg_val!("option_999"), cfg_val!("short"), cfg_val!(42)]);

  let mut mut_obj = SchemaType::object().required_field("port", s_ir(Some(1), Some(100))).field_with_default("mode", SchemaType::one_of(["fast", "safe"]), cfg_val!("safe")).build();
  assert!(mut_obj.validate(&cfg_val!({ "port" => 80 })).is_ok() && mut_obj.resolve(&cfg_val!({ "port" => 80 })).unwrap().get("mode") == Some(&cfg_val!("safe")));
  if let SchemaKind::Object { fields, additional, .. } = mut_obj.kind_mut() {
    fields.get_mut("port").unwrap().schema = s_ir(Some(1000), Some(2000));
    fields.get_mut("mode").unwrap().default = Some(cfg_val!("fast"));
    *additional = ObjectAdditional::Open;
  }
  assert_err_contains(mut_obj.validate(&cfg_val!({ "port" => 80 })), "below the minimum");
  let rm = mut_obj.resolve(&cfg_val!({ "port" => 1500, "extra" => true })).unwrap();
  assert_eq!((rm.get("mode"), rm.get("extra")), (Some(&cfg_val!("fast")), Some(&cfg_val!(true))));

  let mut mut_enum = SchemaType::one_of((0..64).map(|i| format!("m_{i:02}")));
  assert!(mut_enum.validate(&cfg_val!("m_42")).is_ok() && mut_enum.validate(&cfg_val!("mutated_42")).is_err());
  if let SchemaKind::String { one_of: Some(vals), .. } = mut_enum.kind_mut() {
    vals[42] = "mutated_42".into();
  }
  assert!(mut_enum.validate(&cfg_val!("m_42")).is_err() && mut_enum.validate(&cfg_val!("mutated_42")).is_ok());

  let mut mut_u = SchemaType::from(SchemaKind::Union { variants: tagged_variants(12, "tag", |i| format!("t{i:02}"), |b, _| b.required_field("x", s_int())) });
  assert!(mut_u.validate(&cfg_val!({ "tag" => "t07", "x" => 1 })).is_ok());
  if let SchemaKind::Union { variants } = mut_u.kind_mut() {
    variants[7] = SchemaType::object().required_field("tag", SchemaType::one_of(["t_new"])).required_field("x", s_int()).build();
  }
  assert!(mut_u.validate(&cfg_val!({ "tag" => "t07", "x" => 1 })).is_err() && mut_u.validate(&cfg_val!({ "tag" => "t_new", "x" => 1 })).is_ok());

  let mut mut_o = SchemaType::from(SchemaKind::OneOf { variants: tagged_variants(12, "tag", |i| format!("t{i:02}"), |b, _| b.required_field("x", s_int())) });
  assert!(mut_o.validate(&cfg_val!({ "tag" => "t05", "x" => 1 })).is_ok());
  if let SchemaKind::OneOf { variants } = mut_o.kind_mut() {
    variants[6] = SchemaType::object().required_field("tag", SchemaType::one_of(["t05"])).required_field("x", s_int()).build();
  }
  assert_err_contains(mut_o.validate(&cfg_val!({ "tag" => "t05", "x" => 1 })), "more than one oneOf variant");

  for round in 0..24 {
    let key = if round % 2 == 0 { "kind" } else { "type" };
    let u = SchemaType::from(SchemaKind::Union { variants: tagged_variants(16, key, |i| format!("r{round}_v{i}"), |b, _| b.required_field("n", s_int())) });
    assert!(u.validate(&cfg_val!({ key => format!("r{round}_v15"), "n" => round as i64 })).is_ok());
    assert!(u.validate(&cfg_val!({ key => format!("r{}_v15", round + 1), "n" => 0 })).is_err());
  }
  for round in 0..32 {
    let s = SchemaType::one_of((0..32).map(|i| format!("aba_{round}_{i:02}")));
    assert!(s.validate(&cfg_val!(format!("aba_{round}_31"))).is_ok() && s.validate(&cfg_val!(format!("aba_{}_31", round + 1))).is_err());
  }
  let schemas: Vec<SchemaType> = (0..16_i64).map(|i| s_ir(Some(i), Some(i))).collect();
  for (i, s) in schemas.iter().enumerate() {
    assert!(s.validate(&cfg_val!(i as i64)).is_ok());
    assert_err_contains(s.validate(&cfg_val!(i as i64 + 1)), "above the maximum");
  }
  for (i, s) in schemas.iter().enumerate().rev() {
    assert!(s.validate(&cfg_val!(i as i64)).is_ok());
    assert_err_contains(s.validate(&cfg_val!(i as i64 - 1)), "below the minimum");
  }
}

#[test]
fn cache_soundness_union_mutation_box_reuse_and_complex_default_parity() {
  // 1. In-place mutation of Union schemas: adding/changing defaults & reordering/modifying variants.
  let mut u = SchemaType::from(SchemaKind::Union { variants: tagged_variants(12, "kind", |i| format!("k{i:02}"), |b, _| b.required_field("val", s_int())) });
  let v7 = cfg_val!({ "kind" => "k07", "val" => 42 });
  // Warm cache with has_defaults[0] == false
  assert_eq!(u.resolve(&v7).unwrap(), v7);

  // Add a default to variants[7] in place — must NOT be dropped due to stale c.has_defaults[0]
  if let SchemaKind::Union { variants } = u.kind_mut() {
    variants[7] = SchemaType::object().required_field("kind", SchemaType::one_of(["k07"])).required_field("val", s_int()).field_with_default("retries", s_ir(Some(0), Some(10)), cfg_val!(3)).build();
  }
  let res_added = u.resolve(&v7).unwrap();
  assert_eq!(res_added.get("retries"), Some(&cfg_val!(3)));
  assert_compiled_parity(&u, std::slice::from_ref(&v7));

  // Change the default in place
  if let SchemaKind::Union { variants } = u.kind_mut()
    && let SchemaKind::Object { fields, .. } = variants[7].kind_mut()
  {
    fields.get_mut("retries").unwrap().default = Some(cfg_val!(9));
  }
  assert_eq!(u.resolve(&v7).unwrap().get("retries"), Some(&cfg_val!(9)));

  // Mutate an earlier variant (variants[0]) to ALSO match k07 with a different default — must pick variants[0]!
  if let SchemaKind::Union { variants } = u.kind_mut() {
    variants[0] = SchemaType::object().required_field("kind", SchemaType::one_of(["k07"])).required_field("val", s_int()).field_with_default("retries", s_ir(Some(0), Some(10)), cfg_val!(1)).build();
  }
  assert_eq!(u.resolve(&v7).unwrap().get("retries"), Some(&cfg_val!(1)));
  assert_compiled_parity(&u, std::slice::from_ref(&v7));

  // Reorder variants via swap and verify dispatch & defaults
  if let SchemaKind::Union { variants } = u.kind_mut() {
    variants.swap(0, 11);
  }
  // Now variants[7] (retries=9) comes before variants[11] (retries=1)
  assert_eq!(u.resolve(&v7).unwrap().get("retries"), Some(&cfg_val!(9)));
  assert_compiled_parity(&u, std::slice::from_ref(&v7));

  // Mutate matched variant to open object — must fall back to fingerprint-verified get_or_compile
  if let SchemaKind::Union { variants } = u.kind_mut() {
    variants[7] =
      SchemaType::object().required_field("kind", SchemaType::one_of(["k07"])).required_field("val", s_int()).field_with_default("retries", s_ir(Some(0), Some(10)), cfg_val!(5)).lenient().build();
  }
  let v7_extra = cfg_val!({ "kind" => "k07", "val" => 42, "extra" => "kept" });
  let res_open = u.resolve(&v7_extra).unwrap();
  assert_eq!((res_open.get("retries"), res_open.get("extra")), (Some(&cfg_val!(5)), Some(&cfg_val!("kept"))));
  assert_compiled_parity(&u, &[v7.clone(), v7_extra]);

  // 2. Dropping Box<SchemaType> and allocating a different SchemaType at the reused address.
  // Test Union defaults, one_of membership, and Union dispatch across address reuse.
  let mut saw_union_reuse = false;
  for _ in 0..32 {
    let b1 = Box::new(SchemaType::from(SchemaKind::Union { variants: tagged_variants(10, "kind", |i| format!("t{i:02}"), |b, _| b.required_field("n", s_int())) }));
    let p1 = (&*b1 as *const SchemaType) as usize;
    let probe = cfg_val!({ "kind" => "t05", "n" => 1 });
    assert_eq!(b1.resolve(&probe).unwrap(), probe);
    drop(b1);

    let b2 = Box::new(SchemaType::from(SchemaKind::Union {
      variants: tagged_variants(10, "kind", |i| format!("t{i:02}"), |b, i| b.required_field("n", s_int()).field_with_default("tag", s_str(), cfg_val!(format!("def_{i}")))),
    }));
    let p2 = (&*b2 as *const SchemaType) as usize;
    if p1 == p2 {
      saw_union_reuse = true;
    }
    let resolved = b2.resolve(&probe).unwrap();
    assert_eq!(resolved.get("tag"), Some(&cfg_val!("def_5")));
    assert_compiled_parity(&b2, std::slice::from_ref(&probe));
  }
  assert!(saw_union_reuse, "expected allocator to reuse Box<SchemaType> address across iterations");

  let mut saw_oneof_reuse = false;
  for round in 0..32 {
    let b1 = Box::new(SchemaType::one_of((0..24).map(|i| format!("old_{round}_{i:02}"))));
    let p1 = (&*b1 as *const SchemaType) as usize;
    let old_v = cfg_val!(format!("old_{round}_17"));
    assert!(b1.validate(&old_v).is_ok());
    assert_eq!(b1.resolve(&old_v).unwrap(), old_v);
    drop(b1);

    let b2 = Box::new(SchemaType::one_of((0..24).map(|i| format!("new_{round}_{i:02}"))));
    let p2 = (&*b2 as *const SchemaType) as usize;
    if p1 == p2 {
      saw_oneof_reuse = true;
    }
    let new_v = cfg_val!(format!("new_{round}_17"));
    assert!(b2.validate(&old_v).is_err());
    assert!(b2.resolve(&old_v).is_err());
    assert!(b2.validate(&new_v).is_ok());
    assert_eq!(b2.resolve(&new_v).unwrap(), new_v);
  }
  assert!(saw_oneof_reuse, "expected allocator to reuse Box<SchemaType> address for one_of");

  // 3. Complex-default fallback parity between SchemaType::resolve and CompiledSchema::resolve.
  let inner_with_def = SchemaType::object().required_field("host", s_str()).field_with_default("port", s_ir(Some(1), Some(65535)), cfg_val!(8080)).build();
  let complex_obj = SchemaType::object()
    .required_field("name", s_str())
    .field_with_default("server", inner_with_def.clone(), cfg_val!({ "host" => "127.0.0.1" }))
    .field_with_default("tags", SchemaType::array(s_str()).build(), cfg_val!(["alpha", "beta"]))
    .field_with_default("meta", SchemaType::map(s_int()), cfg_val!({ "a" => 1 }))
    .field_with_default("tier", SchemaType::enum_values([cfg_val!(1), cfg_val!("pro")]), cfg_val!("pro"))
    .build();
  let complex_cases = [
    cfg_val!({ "name" => "svc" }),
    cfg_val!({ "name" => "svc", "server" => { "host" => "0.0.0.0" } }),
    cfg_val!({ "name" => "svc", "server" => { "host" => "0.0.0.0", "port" => 443 }, "tags" => ["x"] }),
    cfg_val!({ "name" => 123 }),
  ];
  assert_compiled_parity(&complex_obj, &complex_cases);
  let resolved_complex = complex_obj.resolve(&complex_cases[0]).unwrap();
  assert_eq!(resolved_complex.get("server").unwrap().get("port"), Some(&cfg_val!(8080)));
  assert_eq!(resolved_complex.get("tags"), Some(&cfg_val!(["alpha", "beta"])));

  let complex_union = SchemaType::from(SchemaKind::Union {
    variants: vec![
      SchemaType::object().required_field("kind", SchemaType::one_of(["http"])).field_with_default("server", inner_with_def, cfg_val!({ "host" => "localhost" })).build(),
      SchemaType::object().required_field("kind", SchemaType::one_of(["noop"])).build(),
    ],
  });
  let cu_in = cfg_val!({ "kind" => "http" });
  assert_compiled_parity(&complex_union, &[cu_in.clone(), cfg_val!({ "kind" => "noop" })]);
  assert_eq!(complex_union.resolve(&cu_in).unwrap().get("server").unwrap().get("port"), Some(&cfg_val!(8080)));

  let bad_default_obj = SchemaType::object().required_field("name", s_str()).field_with_default("server", SchemaType::object().required_field("host", s_str()).build(), cfg_val!({})).build();
  assert_compiled_parity(&bad_default_obj, &[cfg_val!({ "name" => "svc" })]);
  assert_err_path_contains(bad_default_obj.resolve(&cfg_val!({ "name" => "svc" })), "$.server", "missing required field \"host\"");
}

#[test]
fn dependent_required_and_conditional_draft_2020_12() {
  // 1. dependentRequired on declared fields
  let dep_obj = SchemaType::object()
    .optional_field("credit_card", s_str())
    .optional_field("billing_address", s_str())
    .optional_field("cvv", s_str())
    .optional_field("name", s_str())
    .dependent_required("credit_card", ["billing_address", "cvv"])
    .build();
  let dep_cases = [
    cfg_val!({ "name" => "Alice" }),
    cfg_val!({ "credit_card" => "4111", "billing_address" => "123 Main", "cvv" => "123" }),
    cfg_val!({ "credit_card" => "4111", "billing_address" => "123 Main" }),
    cfg_val!({ "credit_card" => "4111" }),
  ];
  assert_compiled_parity(&dep_obj, &dep_cases);
  assert!(dep_obj.validate(&dep_cases[0]).is_ok());
  assert!(dep_obj.validate(&dep_cases[1]).is_ok());
  assert_err_contains(dep_obj.validate(&dep_cases[2]), "missing required field \"cvv\" (required by \"credit_card\")");
  assert_err_contains(dep_obj.validate(&dep_cases[3]), "missing required field \"billing_address\" (required by \"credit_card\")");

  // 2. dependentRequired on open/lenient objects (undeclared trigger & undeclared required keys)
  let open_dep = SchemaType::object().lenient().optional_field("tls", SchemaType::boolean()).dependent_required("tls", ["cert_path"]).dependent_required("custom_trigger", ["custom_target"]).build();
  let open_cases = [
    cfg_val!({}),
    cfg_val!({ "tls" => true, "cert_path" => "/etc/cert.pem" }),
    cfg_val!({ "tls" => true }),
    cfg_val!({ "custom_trigger" => 1, "custom_target" => 2 }),
    cfg_val!({ "custom_trigger" => 1 }),
  ];
  assert_compiled_parity(&open_dep, &open_cases);
  assert!(open_dep.validate(&open_cases[1]).is_ok() && open_dep.validate(&open_cases[3]).is_ok());
  assert_err_contains(open_dep.validate(&open_cases[2]), "missing required field \"cert_path\" (required by \"tls\")");
  assert_err_contains(open_dep.validate(&open_cases[4]), "missing required field \"custom_target\" (required by \"custom_trigger\")");

  // 3. dependentRequired on wide objects (> 64 fields)
  let mut wide_b = SchemaType::object();
  for i in 0..80 {
    wide_b = wide_b.optional_field(&format!("f{i:02}"), s_int());
  }
  let wide_dep = wide_b.dependent_required("f70", ["f05", "f75"]).build();
  let wide_cases = [cfg_val!({ "f01" => 1 }), cfg_val!({ "f70" => 1, "f05" => 2, "f75" => 3 }), cfg_val!({ "f70" => 1, "f05" => 2 }), cfg_val!({ "f70" => 1, "f75" => 3 })];
  assert_compiled_parity(&wide_dep, &wide_cases);
  assert!(wide_dep.validate(&wide_cases[0]).is_ok() && wide_dep.validate(&wide_cases[1]).is_ok());
  assert_err_contains(wide_dep.validate(&wide_cases[2]), "missing required field \"f75\" (required by \"f70\")");
  assert_err_contains(wide_dep.validate(&wide_cases[3]), "missing required field \"f05\" (required by \"f70\")");

  // 4. dependentRequired + defaults during resolve vs validate
  let dep_def = SchemaType::object().optional_field("tls", SchemaType::boolean()).field_with_default("cert", s_str(), cfg_val!("/default/cert.pem")).dependent_required("tls", ["cert"]).build();
  let tls_only = cfg_val!({ "tls" => true });
  assert_compiled_parity(&dep_def, std::slice::from_ref(&tls_only));
  assert_err_contains(dep_def.validate(&tls_only), "missing required field \"cert\" (required by \"tls\")");
  assert_eq!(dep_def.resolve(&tls_only).unwrap().get("cert"), Some(&cfg_val!("/default/cert.pem")));

  // 5. merge / pick / omit preserve and prune dependent_required
  let other_dep = SchemaType::object().optional_field("a", s_int()).optional_field("b", s_int()).dependent_required("a", ["b"]).build();
  let merged = dep_obj.clone().merge(other_dep);
  assert_err_contains(merged.validate(&cfg_val!({ "a" => 1 })), "missing required field \"b\" (required by \"a\")");
  assert_err_contains(merged.validate(&cfg_val!({ "credit_card" => "4111" })), "missing required field \"billing_address\" (required by \"credit_card\")");
  assert!(merged.validate(&cfg_val!({ "a" => 1, "b" => 2 })).is_ok());
  let picked = merged.clone().pick(["credit_card", "billing_address"]);
  assert!(picked.validate(&cfg_val!({ "credit_card" => "4111", "billing_address" => "123" })).is_ok());
  assert_err_contains(picked.validate(&cfg_val!({ "credit_card" => "4111" })), "missing required field \"billing_address\" (required by \"credit_card\")");
  let omitted = dep_obj.clone().omit(["cvv"]);
  assert!(omitted.validate(&cfg_val!({ "credit_card" => "4111", "billing_address" => "123" })).is_ok());
  assert_err_contains(omitted.validate(&cfg_val!({ "credit_card" => "4111" })), "missing required field \"billing_address\" (required by \"credit_card\")");

  // 6. Conditional (if / then / else)
  let cond_full = SchemaType::conditional(
    SchemaType::object().lenient().required_field("country", SchemaType::literal("US")).field_with_default("if_only_def", s_str(), cfg_val!("must_not_inject")).build(),
    Some(SchemaType::object().lenient().required_field("zip", s_str()).field_with_default("currency", s_str(), cfg_val!("USD")).build()),
    Some(SchemaType::object().lenient().required_field("postal_code", s_str()).field_with_default("currency", s_str(), cfg_val!("EUR")).build()),
  );
  assert_eq!(cond_full.name(), "conditional");
  let cond_cases =
    [cfg_val!({ "country" => "US", "zip" => "94107" }), cfg_val!({ "country" => "US" }), cfg_val!({ "country" => "DE", "postal_code" => "10115" }), cfg_val!({ "country" => "DE" }), cfg_val!(42)];
  assert_compiled_parity(&cond_full, &cond_cases);
  assert!(cond_full.validate(&cond_cases[0]).is_ok() && cond_full.validate(&cond_cases[2]).is_ok());
  assert_err_contains(cond_full.validate(&cond_cases[1]), "missing required field \"zip\"");
  assert_err_contains(cond_full.validate(&cond_cases[3]), "missing required field \"postal_code\"");
  let res_us = cond_full.resolve(&cond_cases[0]).unwrap();
  assert_eq!(res_us.get("currency"), Some(&cfg_val!("USD")));
  assert_eq!(res_us.get("if_only_def"), None); // if_schema must NEVER inject defaults
  let res_de = cond_full.resolve(&cond_cases[2]).unwrap();
  assert_eq!(res_de.get("currency"), Some(&cfg_val!("EUR")));
  assert_eq!(res_de.get("if_only_def"), None);

  // Missing else_schema (then-only) and missing then_schema (else-only) and neither
  let then_only = SchemaType::conditional(SchemaType::integer(), Some(s_ir(Some(10), Some(20))), None);
  assert_compiled_parity(&then_only, &[cfg_val!(15), cfg_val!(5), cfg_val!("non-int-passes")]);
  assert!(then_only.validate(&cfg_val!(15)).is_ok() && then_only.validate(&cfg_val!("non-int-passes")).is_ok());
  assert_err_contains(then_only.validate(&cfg_val!(5)), "below the minimum");

  let else_only = SchemaType::conditional(SchemaType::integer(), None, Some(s_str()));
  assert_compiled_parity(&else_only, &[cfg_val!(99), cfg_val!("ok"), cfg_val!(true)]);
  assert!(else_only.validate(&cfg_val!(99)).is_ok() && else_only.validate(&cfg_val!("ok")).is_ok());
  assert_err_contains(else_only.validate(&cfg_val!(true)), "expected string, got boolean");

  let neither = SchemaType::conditional(SchemaType::integer(), None, None);
  assert_compiled_parity(&neither, &[cfg_val!(1), cfg_val!("any"), cfg_val!(null)]);
  assert!(neither.validate(&cfg_val!(null)).is_ok());

  // Conditional inside Union (exercises compute_kind_mask)
  let cond_in_union = SchemaType::union([SchemaType::boolean(), SchemaType::conditional(SchemaType::integer(), Some(s_ir(Some(10), None)), Some(s_str()))]);
  assert_compiled_parity(&cond_in_union, &[cfg_val!(true), cfg_val!(12), cfg_val!(5), cfg_val!("hi"), cfg_val!(null)]);
  assert!(cond_in_union.validate(&cfg_val!(12)).is_ok() && cond_in_union.validate(&cfg_val!("hi")).is_ok() && cond_in_union.validate(&cfg_val!(5)).is_err());

  // 7. JSON Schema Draft 2020-12 export
  let dep_js = dep_obj.to_json_schema(Some("Dep"), None);
  assert_eq!(dep_js.get("$schema"), Some(&cfg_val!(DRAFT_2020_12)));
  assert_eq!(dep_js.get("dependentRequired").unwrap().get("credit_card"), Some(&cfg_val!(["billing_address", "cvv"])));
  assert_eq!(SchemaType::object().optional_field("x", s_int()).build().to_json_schema(None, None).get("dependentRequired"), None);

  let cond_js = cond_full.to_json_schema(None, None);
  assert_eq!(cond_js.get("$schema"), Some(&cfg_val!(DRAFT_2020_12)));
  assert_eq!(cond_js.get("type"), None);
  assert!(cond_js.get("if").is_some() && cond_js.get("then").is_some() && cond_js.get("else").is_some());
  let then_only_js = then_only.to_json_schema(None, None);
  assert!(then_only_js.get("if").is_some() && then_only_js.get("then").is_some() && then_only_js.get("else").is_none());

  // 8. Postcard round-trips & depth guard for Conditional
  for s in [&dep_obj, &open_dep, &cond_full, &then_only, &else_only, &neither] {
    assert_postcard_rt(s);
  }
  let deep_cond = (0..=MAX_SCHEMA_DEPTH).fold(SchemaType::boolean(), |acc, _| SchemaType::conditional(SchemaType::boolean(), Some(acc), None));
  assert_eq!(postcard::to_allocvec(&deep_cond), Err(postcard::Error::SerdeSerCustom));
  assert_err_contains(deep_cond.validate(&cfg_val!(true)), "depth exceeded");

  // 9. Cache invalidation on in-place mutation of dependent_required and Conditional
  let mut mut_dep = SchemaType::object().optional_field("a", s_int()).optional_field("b", s_int()).build();
  assert!(mut_dep.validate(&cfg_val!({ "a" => 1 })).is_ok());
  if let SchemaKind::Object { dependent_required, .. } = mut_dep.kind_mut() {
    dependent_required.insert("a".into(), vec!["b".into()]);
  }
  assert_err_contains(mut_dep.validate(&cfg_val!({ "a" => 1 })), "missing required field \"b\" (required by \"a\")");

  let mut mut_cond = SchemaType::conditional(SchemaType::integer(), Some(s_ir(Some(0), Some(10))), Some(s_str()));
  assert!(mut_cond.validate(&cfg_val!(5)).is_ok() && mut_cond.validate(&cfg_val!("hi")).is_ok());
  if let SchemaKind::Conditional { then_schema, else_schema, .. } = mut_cond.kind_mut() {
    *then_schema = Some(Box::new(s_ir(Some(100), Some(200))));
    *else_schema = Some(Box::new(SchemaType::boolean()));
  }
  assert!(mut_cond.validate(&cfg_val!(5)).is_err() && mut_cond.validate(&cfg_val!(150)).is_ok());
  assert!(mut_cond.validate(&cfg_val!("hi")).is_err() && mut_cond.validate(&cfg_val!(true)).is_ok());
}

#[test]
fn defs_and_ref_recursive_shared_json_schema_limits_and_postcard() {
  // 1. Recursive tree with field defaults and deep descendant path reporting
  let tree_node = SchemaType::object()
    .required_field("name", s_str())
    .field_with_default("weight", s_ir(Some(1), Some(100)), cfg_val!(1))
    .optional_field("children", SchemaType::array(SchemaType::ref_def("Node")).build())
    .build();
  let tree_schema = SchemaType::ref_def("Node").with_def("Node", tree_node);
  let valid_tree = cfg_val!({
    "name" => "root",
    "children" => [
      { "name" => "left" },
      { "name" => "right", "weight" => 5, "children" => [{ "name" => "leaf" }] }
    ]
  });
  let bad_tree = cfg_val!({
    "name" => "root",
    "children" => [
      { "name" => "left" },
      { "name" => "right", "children" => [{ "name" => "bad_leaf", "weight" => 0 }] }
    ]
  });
  assert_compiled_parity(&tree_schema, &[valid_tree.clone(), bad_tree.clone()]);
  assert!(tree_schema.validate(&valid_tree).is_ok());
  let resolved_tree = tree_schema.resolve(&valid_tree).unwrap();
  assert_eq!(resolved_tree.get("weight"), Some(&cfg_val!(1)));
  let right = &resolved_tree.get("children").unwrap().as_array().unwrap()[1];
  assert_eq!(right.get("weight"), Some(&cfg_val!(5)));
  let leaf = &right.get("children").unwrap().as_array().unwrap()[0];
  assert_eq!(leaf.get("weight"), Some(&cfg_val!(1)));
  assert_err_path_contains(tree_schema.validate(&bad_tree), "$.children[1].children[0].weight", "below the minimum 1");

  // 2. Recursive linked list (Optional(Ref)) and mutual recursion (A <-> B)
  let list_schema =
    SchemaType::defs([("ListNode", SchemaType::object().required_field("val", s_int()).optional_field("next", SchemaType::ref_def("ListNode").optional()).build())], SchemaType::ref_def("ListNode"));
  let valid_list = cfg_val!({ "val" => 1, "next" => { "val" => 2, "next" => { "val" => 3, "next" => null } } });
  let bad_list = cfg_val!({ "val" => 1, "next" => { "val" => 2, "next" => { "val" => "nope" } } });
  assert_compiled_parity(&list_schema, &[valid_list.clone(), bad_list.clone()]);
  assert!(list_schema.validate(&valid_list).is_ok());
  assert_err_path_contains(list_schema.validate(&bad_list), "$.next.next.val", "expected number, got string");

  let mutual = SchemaType::ref_def("A").with_defs([
    ("A", SchemaType::object().required_field("a", s_int()).optional_field("b", SchemaType::ref_def("B")).build()),
    ("B", SchemaType::object().required_field("b", s_str()).optional_field("a", SchemaType::ref_def("A")).build()),
  ]);
  let valid_mutual = cfg_val!({ "a" => 1, "b" => { "b" => "ok", "a" => { "a" => 2 } } });
  let bad_mutual = cfg_val!({ "a" => 1, "b" => { "b" => "ok", "a" => { "a" => "bad" } } });
  assert_compiled_parity(&mutual, &[valid_mutual.clone(), bad_mutual.clone()]);
  assert!(mutual.validate(&valid_mutual).is_ok());
  assert_err_path_contains(mutual.validate(&bad_mutual), "$.b.a.a", "expected number, got string");

  // 3. Shared subschema reuse across 5 fields + Draft 2020-12 $defs/$ref export + RFC 6901 escaping
  let endpoint = SchemaType::object().required_field("host", s_str()).field_with_default("port", s_ir(Some(1), Some(65535)), cfg_val!(443)).build();
  let shared = SchemaType::object()
    .required_field("primary", SchemaType::ref_def("Endpoint"))
    .required_field("secondary", SchemaType::ref_def("Endpoint"))
    .optional_field("metrics", SchemaType::ref_def("Endpoint"))
    .optional_field("admin", SchemaType::ref_def("Endpoint"))
    .optional_field("webhook", SchemaType::ref_def("Endpoint"))
    .build()
    .with_def("Endpoint", endpoint);
  let shared_val = cfg_val!({ "primary" => { "host" => "a.example" }, "secondary" => { "host" => "b.example", "port" => 8443 } });
  assert_compiled_parity(&shared, std::slice::from_ref(&shared_val));
  let shared_res = shared.resolve(&shared_val).unwrap();
  assert_eq!(shared_res.get("primary").unwrap().get("port"), Some(&cfg_val!(443)));
  assert_eq!(shared_res.get("secondary").unwrap().get("port"), Some(&cfg_val!(8443)));

  let js = shared.to_json_schema(Some("Cluster"), Some("Shared endpoints"));
  assert_eq!(js.get("$schema"), Some(&cfg_val!(DRAFT_2020_12)));
  assert_eq!(js.get("type"), Some(&cfg_val!("object")));
  let defs_obj = js.get("$defs").unwrap();
  assert_eq!(defs_obj.as_object_ref().unwrap().len(), 1);
  assert_eq!(defs_obj.get("Endpoint").unwrap().get("type"), Some(&cfg_val!("object")));
  let props = js.get("properties").unwrap();
  for k in ["primary", "secondary", "metrics", "admin", "webhook"] {
    let field_js = props.get(k).unwrap();
    assert_eq!(field_js.get("$ref"), Some(&cfg_val!("#/$defs/Endpoint")));
    assert_eq!(field_js.get("properties"), None, "shared ref should not clone target inline");
  }

  // RFC 6901 escaping (~ -> ~0, / -> ~1), empty $defs omission, and directly nested Defs merge
  let escaped = SchemaType::ref_def("ns/type~v1").with_def("ns/type~v1", s_int());
  let esc_js = escaped.to_json_schema(None, None);
  assert_eq!(esc_js.get("$ref"), Some(&cfg_val!("#/$defs/ns~1type~0v1")));
  assert_eq!(esc_js.get("$defs").unwrap().get("ns/type~v1").unwrap().get("type"), Some(&cfg_val!("integer")));

  let empty_defs = SchemaType::from(SchemaKind::Defs { defs: BTreeMap::new(), root: Box::new(s_str()) });
  assert_eq!(empty_defs.to_json_schema(None, None).get("$defs"), None);
  assert!(empty_defs.validate(&cfg_val!("ok")).is_ok());

  let nested_defs = SchemaType::from(SchemaKind::Defs {
    defs: BTreeMap::from([("T".into(), s_str()), ("Outer".into(), SchemaType::boolean())]),
    root: Box::new(SchemaType::from(SchemaKind::Defs { defs: BTreeMap::from([("T".into(), s_int())]), root: Box::new(SchemaType::ref_def("T")) })),
  });
  assert_compiled_parity(&nested_defs, &[cfg_val!(42), cfg_val!("no")]);
  assert!(nested_defs.validate(&cfg_val!(42)).is_ok() && nested_defs.validate(&cfg_val!("no")).is_err());
  let nested_js = nested_defs.to_json_schema(None, None);
  assert_eq!(nested_js.get("$ref"), Some(&cfg_val!("#/$defs/T__1")));
  assert_eq!(nested_js.get("$defs").unwrap().get("T").unwrap().get("type"), Some(&cfg_val!("string")));
  assert_eq!(nested_js.get("$defs").unwrap().get("T__1").unwrap().get("type"), Some(&cfg_val!("integer")));
  assert_eq!(nested_js.get("$defs").unwrap().get("Outer").unwrap().get("type"), Some(&cfg_val!("boolean")));

  // Lexical scoping: inner Defs shadows outer Defs without leaking to sibling fields
  let scoped = SchemaType::object()
    .required_field("outer_before", SchemaType::ref_def("T"))
    .required_field("inner", SchemaType::ref_def("T").with_def("T", s_int()))
    .required_field("outer_after", SchemaType::ref_def("T"))
    .build()
    .with_def("T", s_str());
  assert_compiled_parity(&scoped, &[cfg_val!({ "outer_before" => "a", "inner" => 1, "outer_after" => "b" }), cfg_val!({ "outer_before" => "a", "inner" => "bad", "outer_after" => "b" })]);
  assert!(scoped.validate(&cfg_val!({ "outer_before" => "a", "inner" => 1, "outer_after" => "b" })).is_ok());
  assert_err_path_contains(scoped.validate(&cfg_val!({ "outer_before" => "a", "inner" => "bad", "outer_after" => "b" })), "$.inner", "expected number, got string");

  // Union with Ref variants (exercises compute_kind_mask + collect_union_reasons ref unwrapping)
  let ref_union = SchemaType::union([SchemaType::ref_def("Num"), SchemaType::ref_def("Flag")]).with_defs([("Num", s_int()), ("Flag", SchemaType::boolean())]);
  assert_compiled_parity(&ref_union, &[cfg_val!(7), cfg_val!(true), cfg_val!("nope")]);
  assert!(ref_union.validate(&cfg_val!(7)).is_ok() && ref_union.validate(&cfg_val!(true)).is_ok());
  assert_err_contains(ref_union.validate(&cfg_val!("nope")), "expected number, got string");

  // 4. Unresolved ref, direct/mutual cycles, deep recursive input, and MAX_SCHEMA_NODES limit
  let missing_root = SchemaType::ref_def("DoesNotExist");
  assert_compiled_parity(&missing_root, &[cfg_val!(1)]);
  assert_err_path_contains(missing_root.validate(&cfg_val!(1)), "$", "unresolved schema reference \"DoesNotExist\"");

  let missing_nested = SchemaType::object().required_field("item", SchemaType::ref_def("Ghost")).build().with_def("Other", s_int());
  assert_compiled_parity(&missing_nested, &[cfg_val!({ "item" => 1 })]);
  assert_err_path_contains(missing_nested.validate(&cfg_val!({ "item" => 1 })), "$.item", "unresolved schema reference \"Ghost\"");

  let direct_cycle = SchemaType::ref_def("A").with_def("A", SchemaType::ref_def("A"));
  assert_compiled_parity(&direct_cycle, &[cfg_val!(null)]);
  assert_err_contains(direct_cycle.validate(&cfg_val!(null)), "nesting depth exceeded");
  assert_err_contains(direct_cycle.resolve(&cfg_val!(null)), "nesting depth exceeded");

  let mutual_cycle = SchemaType::ref_def("A").with_defs([("A", SchemaType::ref_def("B")), ("B", SchemaType::ref_def("A"))]);
  assert_compiled_parity(&mutual_cycle, &[cfg_val!(1)]);
  assert_err_contains(mutual_cycle.validate(&cfg_val!(1)), "nesting depth exceeded");

  let mut deep_list = cfg_val!({ "val" => 0, "next" => null });
  for i in 1..=MAX_SCHEMA_DEPTH {
    deep_list = cfg_val!({ "val" => i as i64, "next" => deep_list });
  }
  assert_err_contains(list_schema.validate(&deep_list), "nesting depth exceeded");

  // MAX_SCHEMA_NODES compilation cap
  let mut wide_builder = SchemaType::object();
  for i in 0..=MAX_SCHEMA_NODES {
    wide_builder = wide_builder.optional_field(&format!("f{i:04}"), s_int());
  }
  let over_nodes = wide_builder.build();
  assert_err_contains(over_nodes.validate(&cfg_val!({ "f4096" => 1 })), "schema node limit exceeded");

  // 5. Postcard round-trip and serde depth guard for Defs
  for s in [&tree_schema, &list_schema, &mutual, &shared, &escaped, &scoped, &ref_union] {
    assert_postcard_rt(s);
  }
  let deep_defs =
    (0..=MAX_SCHEMA_DEPTH).fold(SchemaType::boolean(), |acc, i| SchemaType::from(SchemaKind::Defs { defs: BTreeMap::from([(format!("d{i}"), SchemaType::boolean())]), root: Box::new(acc) }));
  assert_eq!(postcard::to_allocvec(&deep_defs), Err(postcard::Error::SerdeSerCustom));
  assert_err_contains(deep_defs.validate(&cfg_val!(true)), "nesting depth exceeded");

  // 6. Cache invalidation on in-place mutation of Defs and Ref
  let mut mut_defs = SchemaType::ref_def("Val").with_def("Val", s_ir(Some(0), Some(10)));
  assert!(mut_defs.validate(&cfg_val!(5)).is_ok());
  if let SchemaKind::Defs { defs, .. } = mut_defs.kind_mut() {
    defs.insert("Val".into(), s_ir(Some(100), Some(200)));
  }
  assert!(mut_defs.validate(&cfg_val!(5)).is_err() && mut_defs.validate(&cfg_val!(150)).is_ok());
}

#[test]
fn cache_fingerprint_soundness_in_place_mutation_and_pointer_reuse() {
  // 1. In-place mutation of String { one_of } (>=8 entries)
  let mut s_oneof = SchemaType::one_of((0..16).map(|i| format!("old_{i:02}")));
  let old_val = cfg_val!("old_11");
  let new_val = cfg_val!("new_11");
  assert!(s_oneof.validate(&old_val).is_ok());
  assert_eq!(s_oneof.resolve(&old_val).unwrap(), old_val);
  assert!(s_oneof.validate(&new_val).is_err());
  if let SchemaKind::String { one_of: Some(vals), .. } = s_oneof.kind_mut() {
    for (i, v) in vals.iter_mut().enumerate() {
      *v = format!("new_{i:02}");
    }
  }
  assert!(s_oneof.validate(&old_val).is_err());
  assert!(s_oneof.resolve(&old_val).is_err());
  assert!(s_oneof.validate(&new_val).is_ok());
  assert_eq!(s_oneof.resolve(&new_val).unwrap(), new_val);
  assert_compiled_parity(&s_oneof, &[old_val, new_val]);

  // 2. In-place mutation of tagged Union (same variant count, mutated tags/fields)
  let mut u = SchemaType::from(SchemaKind::Union { variants: tagged_variants(10, "kind", |i| format!("v{i:02}"), |b, _| b.required_field("n", s_ir(Some(0), Some(10)))) });
  let u_old = cfg_val!({ "kind" => "v05", "n" => 5 });
  let u_new = cfg_val!({ "kind" => "w05", "n" => 50 });
  assert!(u.validate(&u_old).is_ok());
  assert_eq!(u.resolve(&u_old).unwrap(), u_old);
  if let SchemaKind::Union { variants } = u.kind_mut() {
    *variants = tagged_variants(10, "kind", |i| format!("w{i:02}"), |b, _| b.required_field("n", s_ir(Some(40), Some(60))));
  }
  assert!(u.validate(&u_old).is_err());
  assert!(u.resolve(&u_old).is_err());
  assert!(u.validate(&u_new).is_ok());
  assert_eq!(u.resolve(&u_new).unwrap(), u_new);
  assert_compiled_parity(&u, &[u_old, u_new]);

  // 3. In-place mutation of nested Object schema (same field count, mutated child one_of & range)
  let mut nested = SchemaType::object()
    .required_field("inner", SchemaType::object().required_field("tag", SchemaType::one_of((0..12).map(|i| format!("alpha_{i:02}")))).required_field("count", s_ir(Some(0), Some(10))).build())
    .build();
  let n_old = cfg_val!({ "inner" => { "tag" => "alpha_09", "count" => 5 } });
  let n_new = cfg_val!({ "inner" => { "tag" => "beta_09", "count" => 50 } });
  assert!(nested.validate(&n_old).is_ok());
  assert_eq!(nested.resolve(&n_old).unwrap(), n_old);
  if let SchemaKind::Object { fields, .. } = nested.kind_mut()
    && let SchemaKind::Object { fields: inner_fields, .. } = fields.get_mut("inner").unwrap().schema.kind_mut()
  {
    inner_fields.get_mut("tag").unwrap().schema = SchemaType::one_of((0..12).map(|i| format!("beta_{i:02}")));
    inner_fields.get_mut("count").unwrap().schema = s_ir(Some(40), Some(60));
  }
  assert!(nested.validate(&n_old).is_err());
  assert!(nested.resolve(&n_old).is_err());
  assert!(nested.validate(&n_new).is_ok());
  assert_eq!(nested.resolve(&n_new).unwrap(), n_new);
  assert_compiled_parity(&nested, &[n_old, n_new]);

  // 4. Stack pointer address reuse across distinct SchemaType values in a loop
  let mut prev_addr = 0usize;
  let mut saw_stack_reuse = false;
  for i in 0..16usize {
    let s = SchemaType::one_of((0..12).map(|j| format!("stack_{i}_{j:02}")));
    let addr = (&s as *const SchemaType) as usize;
    if i > 0 && addr == prev_addr {
      saw_stack_reuse = true;
    }
    prev_addr = addr;
    let cur = cfg_val!(format!("stack_{i}_07"));
    assert!(s.validate(&cur).is_ok());
    assert_eq!(s.resolve(&cur).unwrap(), cur);
    if i > 0 {
      let stale = cfg_val!(format!("stack_{}_07", i - 1));
      assert!(s.validate(&stale).is_err());
      assert!(s.resolve(&stale).is_err());
    }
  }
  assert!(saw_stack_reuse, "expected local SchemaType stack slot to be reused across loop iterations");

  // 5. Heap pointer address reuse across distinct tagged Union schemas
  let mut saw_heap_reuse = false;
  for i in 0..32usize {
    let b1 = Box::new(SchemaType::from(SchemaKind::Union { variants: tagged_variants(10, "t", |j| format!("a_{i}_{j:02}"), |b, _| b.required_field("x", s_int())) }));
    let p1 = (&*b1 as *const SchemaType) as usize;
    let v1 = cfg_val!({ "t" => format!("a_{i}_04"), "x" => 1 });
    assert!(b1.validate(&v1).is_ok());
    assert_eq!(b1.resolve(&v1).unwrap(), v1);
    drop(b1);

    let b2 = Box::new(SchemaType::from(SchemaKind::Union { variants: tagged_variants(10, "t", |j| format!("b_{i}_{j:02}"), |b, _| b.required_field("x", s_int())) }));
    let p2 = (&*b2 as *const SchemaType) as usize;
    if p1 == p2 {
      saw_heap_reuse = true;
    }
    let v2 = cfg_val!({ "t" => format!("b_{i}_04"), "x" => 2 });
    assert!(b2.validate(&v1).is_err());
    assert!(b2.resolve(&v1).is_err());
    assert!(b2.validate(&v2).is_ok());
    assert_eq!(b2.resolve(&v2).unwrap(), v2);
  }
  assert!(saw_heap_reuse, "expected allocator to reuse Box<SchemaType> address");
}

#[test]
fn fixed_point_kind_masks_step_budget_and_unified_node_limits() {
  // 1. 3-node cyclic Defs/Ref schema (both Union and AllOf) compiles & evaluates in bounded time
  let cyclic_union =
    SchemaType::ref_def("A").with_defs([("A", SchemaType::union([SchemaType::ref_def("B"), SchemaType::ref_def("C")])), ("B", SchemaType::ref_def("A")), ("C", SchemaType::ref_def("A"))]);
  assert_err_path_contains(cyclic_union.compile().validate(&cfg_val!(null)), "$", "schema validation nesting depth exceeded");
  assert_err_path_contains(cyclic_union.validate(&cfg_val!(null)), "$", "schema validation nesting depth exceeded");
  assert_err_path_contains(cyclic_union.resolve(&cfg_val!(null)), "$", "schema validation nesting depth exceeded");

  let cyclic_allof =
    SchemaType::ref_def("A").with_defs([("A", SchemaType::all_of([SchemaType::ref_def("B"), SchemaType::ref_def("C")])), ("B", SchemaType::ref_def("A")), ("C", SchemaType::ref_def("A"))]);
  assert_err_path_contains(cyclic_allof.compile().validate(&cfg_val!(null)), "$", "schema validation nesting depth exceeded");
  assert_err_path_contains(cyclic_allof.validate(&cfg_val!(null)), "$", "schema validation nesting depth exceeded");

  // 2. 32-node branching Ref DAG (exponential without fixed-point masks + step budget)
  let mut dag_defs = Vec::with_capacity(33);
  for i in 0..32usize {
    let next = format!("N{}", i + 1);
    dag_defs.push((format!("N{i}"), SchemaType::union([SchemaType::ref_def(&next), SchemaType::ref_def(&next)])));
  }
  dag_defs.push(("N32".into(), SchemaType::integer_range(Some(10), Some(20))));
  let dag_schema = SchemaType::ref_def("N0").with_defs(dag_defs);
  let dag_compiled = dag_schema.compile();
  assert_err_path_contains(dag_compiled.validate(&cfg_val!(null)), "$", "no union variant matched a null");
  assert_err_path_contains(dag_schema.validate(&cfg_val!(null)), "$", "no union variant matched a null");
  assert_err_contains(dag_compiled.validate(&cfg_val!(0)), "step budget exceeded");
  assert_err_contains(dag_schema.validate(&cfg_val!(0)), "step budget exceeded");
  assert!(dag_compiled.validate(&cfg_val!(15)).is_ok());

  // 3. Valid recursive container schemas (Object + Array) still validate & resolve properly
  let tree = SchemaType::ref_def("Node").with_def(
    "Node",
    SchemaType::object().required_field("val", s_int()).field_with_default("weight", s_int(), cfg_val!(1)).optional_field("children", SchemaType::array(SchemaType::ref_def("Node")).build()).build(),
  );
  let tree_val = cfg_val!({ "val" => 1, "children" => [{ "val" => 2 }, { "val" => 3, "children" => [{ "val" => 4 }] }] });
  assert!(tree.validate(&tree_val).is_ok());
  let resolved_tree = tree.resolve(&tree_val).unwrap();
  assert_eq!(resolved_tree.get("weight"), Some(&cfg_val!(1)));
  assert_eq!(resolved_tree.get("children").unwrap().as_array().unwrap()[0].get("weight"), Some(&cfg_val!(1)));
  assert_compiled_parity(&tree, &[tree_val, cfg_val!({ "val" => 1, "children" => [{ "val" => "bad" }] })]);

  // 4. Nested object schema with >4,096 total nodes fails closed EVERYWHERE even on empty {}
  let mut nested_over_builder = SchemaType::object();
  for i in 0..100usize {
    let mut child = SchemaType::object();
    for j in 0..42usize {
      child = child.optional_field(&format!("c{j:02}"), s_int());
    }
    nested_over_builder = nested_over_builder.optional_field(&format!("g{i:02}"), child.build());
  }
  let nested_over = nested_over_builder.build();
  let empty = cfg_val!({});
  assert_err_contains(nested_over.validate(&empty), "schema node limit exceeded");
  assert_err_contains(nested_over.resolve(&empty), "schema node limit exceeded");
  let compiled_over = nested_over.compile();
  assert_err_contains(compiled_over.validate(&empty), "schema node limit exceeded");
  assert_err_contains(compiled_over.resolve(&empty), "schema node limit exceeded");
  assert_err_contains(compiled_over.validate(&cfg_val!(null)), "schema node limit exceeded");

  // Deserialization enforces MAX_SCHEMA_NODES and cleanly resets thread-local counter on error
  let over_bytes = postcard::to_allocvec(&nested_over).expect("encode oversized schema");
  assert_eq!(postcard::from_bytes::<SchemaType>(&over_bytes), Err(postcard::Error::SerdeDeCustom));
  let small = SchemaType::object().required_field("ok", SchemaType::boolean()).build();
  assert_postcard_rt(&small);

  // 5. JSON Schema export caps total emitted nodes at MAX_SCHEMA_NODES on wide schemas
  fn count_json_nodes(v: &ConfigValue) -> usize {
    match v {
      ConfigValue::Object(obj) => {
        let mut n = 1usize;
        if let Some(ConfigValue::Object(props)) = obj.get("properties") {
          n += props.iter().map(|(_, pv)| count_json_nodes(pv)).sum::<usize>();
        }
        for kw in ["anyOf", "oneOf", "allOf", "prefixItems"] {
          if let Some(ConfigValue::Array(arr)) = obj.get(kw) {
            n += arr.iter().map(count_json_nodes).sum::<usize>();
          }
        }
        if let Some(ConfigValue::Object(defs)) = obj.get("$defs") {
          n += defs.iter().map(|(_, dv)| count_json_nodes(dv)).sum::<usize>();
        }
        n
      }
      _ => 0,
    }
  }
  let mut wide_obj = SchemaType::object();
  for i in 0..(MAX_SCHEMA_NODES + 500) {
    wide_obj = wide_obj.optional_field(&format!("f{i:05}"), s_int());
  }
  let wide_obj_js = wide_obj.build().to_json_schema(None, None);
  assert_eq!(count_json_nodes(&wide_obj_js), MAX_SCHEMA_NODES);

  let wide_union = SchemaType::union((0..(MAX_SCHEMA_NODES + 500)).map(|_| s_int()).collect::<Vec<_>>());
  let wide_union_js = wide_union.to_json_schema(None, None);
  assert_eq!(count_json_nodes(&wide_union_js), MAX_SCHEMA_NODES);
}

#[test]
fn json_schema_hoists_nested_and_shadowed_defs_with_lexical_refs() {
  fn unescape_rfc6901(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
      if c == '~' {
        match chars.next() {
          Some('0') => out.push('~'),
          Some('1') => out.push('/'),
          Some(other) => {
            out.push('~');
            out.push(other);
          }
          None => out.push('~'),
        }
      } else {
        out.push(c);
      }
    }
    out
  }

  fn walk_and_check(v: &ConfigValue, is_root: bool, root_defs: Option<&cordis_spec::value::ConfigObject>) {
    match v {
      ConfigValue::Object(obj) => {
        for (k, child) in obj.iter() {
          if k == "$defs" {
            assert!(is_root, "found nested $defs outside root schema");
            if let ConfigValue::Object(defs_obj) = child {
              for (_, def_val) in defs_obj.iter() {
                walk_and_check(def_val, false, root_defs);
              }
            }
          } else if k == "$ref" {
            let ptr = child.as_str().expect("$ref must be a string");
            let encoded = ptr.strip_prefix("#/$defs/").expect("$ref must start with #/$defs/");
            let key = unescape_rfc6901(encoded);
            let defs = root_defs.expect("document with $ref must have root $defs");
            assert!(defs.get(&key).is_some(), "$ref {ptr:?} resolved to missing root $defs key {key:?}");
          } else {
            walk_and_check(child, false, root_defs);
          }
        }
      }
      ConfigValue::Array(arr) => {
        for item in arr {
          walk_and_check(item, false, root_defs);
        }
      }
      _ => {}
    }
  }

  fn assert_valid_hoisted_doc(doc: &ConfigValue) {
    assert_eq!(doc.get("$schema"), Some(&cfg_val!(DRAFT_2020_12)));
    let root_defs = doc.get("$defs").and_then(ConfigValue::as_object_ref);
    walk_and_check(doc, true, root_defs);
  }

  // 1. Flat top-level SchemaType::Defs with unique names keeps identical $defs keys and #/$defs/<name> pointers
  let flat = SchemaType::object().required_field("a", SchemaType::ref_def("Alpha")).required_field("b", SchemaType::ref_def("Beta")).build().with_defs([("Alpha", s_str()), ("Beta", s_int())]);
  let flat_js = flat.to_json_schema(Some("Flat"), None);
  assert_valid_hoisted_doc(&flat_js);
  let flat_defs = flat_js.get("$defs").unwrap();
  assert_eq!(flat_defs.as_object_ref().unwrap().len(), 2);
  assert_eq!(flat_defs.get("Alpha").unwrap().get("type"), Some(&cfg_val!("string")));
  assert_eq!(flat_defs.get("Beta").unwrap().get("type"), Some(&cfg_val!("integer")));
  assert_eq!(flat_js.get("properties").unwrap().get("a").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/Alpha")));
  assert_eq!(flat_js.get("properties").unwrap().get("b").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/Beta")));

  // 2. Nested Defs inside Object, Array, Union, AllOf, and Conditional
  let in_obj = SchemaType::object().required_field("wrapped", SchemaType::ref_def("ObjDef").with_def("ObjDef", s_int())).with_description("Nested def field").with_default(cfg_val!(7)).build();
  let in_arr = SchemaType::array(SchemaType::ref_def("ArrDef").with_def("ArrDef", s_str())).build();
  let in_union = SchemaType::union([SchemaType::boolean(), SchemaType::ref_def("UnionDef").with_def("UnionDef", s_ir(Some(0), Some(10)))]);
  let in_allof = SchemaType::all_of([SchemaType::ref_def("AllDef").with_def("AllDef", s_ir(Some(1), None)), s_ir(None, Some(99))]);
  let in_cond = SchemaType::conditional(
    SchemaType::ref_def("IfDef").with_def("IfDef", s_int()),
    Some(SchemaType::ref_def("ThenDef").with_def("ThenDef", s_ir(Some(10), None))),
    Some(SchemaType::ref_def("ElseDef").with_def("ElseDef", s_str())),
  );
  let containers =
    SchemaType::object().required_field("obj", in_obj).required_field("arr", in_arr).required_field("uni", in_union).required_field("all", in_allof).required_field("cond", in_cond).build();
  let containers_js = containers.to_json_schema(None, None);
  assert_valid_hoisted_doc(&containers_js);
  let c_defs = containers_js.get("$defs").unwrap();
  for k in ["ObjDef", "ArrDef", "UnionDef", "AllDef", "IfDef", "ThenDef", "ElseDef"] {
    assert!(c_defs.get(k).is_some(), "missing hoisted def {k}");
  }
  let obj_wrapped = containers_js.get("properties").unwrap().get("obj").unwrap().get("properties").unwrap().get("wrapped").unwrap();
  assert_eq!(obj_wrapped.get("$ref"), Some(&cfg_val!("#/$defs/ObjDef")));
  assert_eq!(obj_wrapped.get("description"), Some(&cfg_val!("Nested def field")));
  assert_eq!(obj_wrapped.get("default"), Some(&cfg_val!(7)));

  // 3. Shadowed inner definitions + sibling reuse + pre-existing __1 collision
  let shadowed = SchemaType::object()
    .required_field("outer_before", SchemaType::ref_def("T"))
    .required_field("inner_one", SchemaType::ref_def("T").with_def("T", s_int()))
    .required_field("outer_mid", SchemaType::ref_def("T"))
    .required_field("inner_two", SchemaType::ref_def("T").with_def("T", SchemaType::boolean()))
    .required_field("outer_after", SchemaType::ref_def("T"))
    .required_field("pre_existing", SchemaType::ref_def("T__1"))
    .build()
    .with_defs([("T", s_str()), ("T__1", SchemaType::number())]);
  assert_compiled_parity(
    &shadowed,
    &[
      cfg_val!({ "outer_before" => "a", "inner_one" => 1, "outer_mid" => "b", "inner_two" => true, "outer_after" => "c", "pre_existing" => 1.5 }),
      cfg_val!({ "outer_before" => "a", "inner_one" => "wrong", "outer_mid" => "b", "inner_two" => true, "outer_after" => "c", "pre_existing" => 1.5 }),
    ],
  );
  let shadowed_js = shadowed.to_json_schema(None, None);
  assert_valid_hoisted_doc(&shadowed_js);
  let s_defs = shadowed_js.get("$defs").unwrap();
  assert_eq!(s_defs.as_object_ref().unwrap().len(), 4);
  assert_eq!(s_defs.get("T").unwrap().get("type"), Some(&cfg_val!("string")));
  assert_eq!(s_defs.get("T__1").unwrap().get("type"), Some(&cfg_val!("number")));
  assert_eq!(s_defs.get("T__2").unwrap().get("type"), Some(&cfg_val!("integer")));
  assert_eq!(s_defs.get("T__3").unwrap().get("type"), Some(&cfg_val!("boolean")));
  let s_props = shadowed_js.get("properties").unwrap();
  assert_eq!(s_props.get("outer_before").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/T")));
  assert_eq!(s_props.get("inner_one").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/T__2")));
  assert_eq!(s_props.get("outer_mid").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/T")));
  assert_eq!(s_props.get("inner_two").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/T__3")));
  assert_eq!(s_props.get("outer_after").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/T")));
  assert_eq!(s_props.get("pre_existing").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/T__1")));

  // 4. Self-recursive and mutually recursive definitions in nested/shadowed frames
  let outer_node = SchemaType::object().required_field("label", s_str()).optional_field("next", SchemaType::ref_def("Node").optional()).build();
  let inner_mutual = SchemaType::ref_def("Node").with_defs([
    ("Node", SchemaType::object().required_field("id", s_int()).optional_field("peer", SchemaType::ref_def("Peer")).build()),
    ("Peer", SchemaType::object().required_field("flag", SchemaType::boolean()).optional_field("back", SchemaType::ref_def("Node")).build()),
  ]);
  let recursive_shadow = SchemaType::object()
    .required_field("outer_tree", SchemaType::ref_def("Node"))
    .required_field("inner_graph", inner_mutual)
    .required_field("outer_tail", SchemaType::ref_def("Node"))
    .build()
    .with_def("Node", outer_node);
  let rec_ok = cfg_val!({
    "outer_tree" => { "label" => "root", "next" => { "label" => "child", "next" => null } },
    "inner_graph" => { "id" => 1, "peer" => { "flag" => true, "back" => { "id" => 2 } } },
    "outer_tail" => { "label" => "tail" }
  });
  assert!(recursive_shadow.validate(&rec_ok).is_ok());
  assert_compiled_parity(&recursive_shadow, &[rec_ok]);
  let rec_js = recursive_shadow.to_json_schema(None, None);
  assert_valid_hoisted_doc(&rec_js);
  let rec_defs = rec_js.get("$defs").unwrap();
  assert_eq!(rec_defs.as_object_ref().unwrap().len(), 3);
  // Outer Node self-ref points to #/$defs/Node
  let outer_next_anyof = rec_defs.get("Node").unwrap().get("properties").unwrap().get("next").unwrap().get("anyOf").unwrap().as_array().unwrap();
  assert_eq!(outer_next_anyof[0].get("$ref"), Some(&cfg_val!("#/$defs/Node")));
  // Shadowed inner Node -> Node__1 references Peer, and Peer references Node__1
  assert_eq!(rec_defs.get("Node__1").unwrap().get("properties").unwrap().get("peer").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/Peer")));
  assert_eq!(rec_defs.get("Peer").unwrap().get("properties").unwrap().get("back").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/Node__1")));
  let rec_props = rec_js.get("properties").unwrap();
  assert_eq!(rec_props.get("outer_tree").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/Node")));
  assert_eq!(rec_props.get("inner_graph").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/Node__1")));
  assert_eq!(rec_props.get("outer_tail").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/Node")));

  // 5. RFC 6901 escaping (~ and /) on original and disambiguated keys
  let rfc_shadow = SchemaType::object()
    .required_field("outer", SchemaType::ref_def("ns/type~v1"))
    .required_field("inner", SchemaType::ref_def("ns/type~v1").with_def("ns/type~v1", s_int()))
    .build()
    .with_def("ns/type~v1", s_str());
  let rfc_js = rfc_shadow.to_json_schema(None, None);
  assert_valid_hoisted_doc(&rfc_js);
  let rfc_defs = rfc_js.get("$defs").unwrap();
  assert_eq!(rfc_defs.get("ns/type~v1").unwrap().get("type"), Some(&cfg_val!("string")));
  assert_eq!(rfc_defs.get("ns/type~v1__1").unwrap().get("type"), Some(&cfg_val!("integer")));
  assert_eq!(rfc_js.get("properties").unwrap().get("outer").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/ns~1type~0v1")));
  assert_eq!(rfc_js.get("properties").unwrap().get("inner").unwrap().get("$ref"), Some(&cfg_val!("#/$defs/ns~1type~0v1__1")));
}

#[test]
fn tagged_union_enforces_discriminator_length_and_format_constraints() {
  // 1. Two-field tagged union with min_len violated by discriminator literal
  let bad_min = SchemaType::union([
    SchemaType::object()
      .required_field("kind", SchemaType::from(SchemaKind::String { min_len: Some(4), max_len: None, one_of: Some(vec!["a".into()]), format: None }))
      .required_field("val", s_int())
      .build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["ok"])).required_field("val", s_str()).optional_field("flag", SchemaType::boolean()).with_default(cfg_val!(true)).build(),
  ]);
  assert_compiled_parity(&bad_min, &[cfg_val!({ "kind" => "a", "val" => 1 }), cfg_val!({ "kind" => "ok", "val" => "hi" })]);
  assert!(bad_min.validate(&cfg_val!({ "kind" => "a", "val" => 1 })).is_err());
  assert!(bad_min.resolve(&cfg_val!({ "kind" => "a", "val" => 1 })).is_err());
  assert_eq!(bad_min.resolve(&cfg_val!({ "kind" => "ok", "val" => "hi" })).unwrap().get("flag"), Some(&cfg_val!(true)));

  // 2. Two-field tagged union with max_len violated by discriminator literal (no defaults anywhere)
  let bad_max = SchemaType::union([
    SchemaType::object()
      .required_field("kind", SchemaType::from(SchemaKind::String { min_len: None, max_len: Some(2), one_of: Some(vec!["long_tag".into()]), format: None }))
      .required_field("val", s_int())
      .build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["b"])).required_field("val", s_str()).build(),
  ]);
  assert_compiled_parity(&bad_max, &[cfg_val!({ "kind" => "long_tag", "val" => 7 }), cfg_val!({ "kind" => "b", "val" => "x" })]);
  assert!(bad_max.validate(&cfg_val!({ "kind" => "long_tag", "val" => 7 })).is_err());
  assert!(bad_max.resolve(&cfg_val!({ "kind" => "long_tag", "val" => 7 })).is_err());
  assert!(bad_max.validate(&cfg_val!({ "kind" => "b", "val" => "x" })).is_ok());

  // 3. Two-field tagged union & oneOf with format constraint violated by discriminator literal
  let bad_fmt_variants = vec![
    SchemaType::object()
      .required_field("kind", SchemaType::from(SchemaKind::String { min_len: None, max_len: None, one_of: Some(vec!["not-an-email".into()]), format: Some(StringFormat::Email) }))
      .required_field("val", s_int())
      .build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["other"])).required_field("val", s_str()).build(),
  ];
  for s in [SchemaType::union(bad_fmt_variants.clone()), SchemaType::from(SchemaKind::OneOf { variants: bad_fmt_variants })] {
    let invalid = cfg_val!({ "kind" => "not-an-email", "val" => 42 });
    let valid = cfg_val!({ "kind" => "other", "val" => "ok" });
    assert_compiled_parity(&s, &[invalid.clone(), valid.clone()]);
    assert!(s.validate(&invalid).is_err());
    assert!(s.resolve(&invalid).is_err());
    assert!(s.validate(&valid).is_ok());
  }

  // 4. Valid constrained discriminator (satisfies min_len, max_len, and format) + plain tagged union fast path
  let good_constrained = SchemaType::union([
    SchemaType::object()
      .required_field("kind", SchemaType::from(SchemaKind::String { min_len: Some(5), max_len: Some(32), one_of: Some(vec!["a@b.com".into()]), format: Some(StringFormat::Email) }))
      .required_field("val", s_int())
      .build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["plain"])).required_field("val", s_str()).build(),
  ]);
  assert_compiled_parity(&good_constrained, &[cfg_val!({ "kind" => "a@b.com", "val" => 1 }), cfg_val!({ "kind" => "plain", "val" => "hi" }), cfg_val!({ "kind" => "a@b.com", "val" => "wrong" })]);
  assert!(good_constrained.validate(&cfg_val!({ "kind" => "a@b.com", "val" => 1 })).is_ok());
  assert!(good_constrained.validate(&cfg_val!({ "kind" => "plain", "val" => "hi" })).is_ok());
  assert!(good_constrained.validate(&cfg_val!({ "kind" => "a@b.com", "val" => "wrong" })).is_err());

  // 5. Large (>8 variants) plain tagged union fast path
  let big_union = SchemaType::union(tagged_variants(12, "type", |i| format!("v{i}"), |b, _| b.required_field("n", s_int())));
  assert_compiled_parity(&big_union, &[cfg_val!({ "type" => "v0", "n" => 1 }), cfg_val!({ "type" => "v11", "n" => 2 }), cfg_val!({ "type" => "v11", "n" => "bad" })]);
  assert!(big_union.validate(&cfg_val!({ "type" => "v11", "n" => 2 })).is_ok());
  assert!(big_union.validate(&cfg_val!({ "type" => "v11", "n" => "bad" })).is_err());
}

#[test]
fn property_names_validation_resolution_composition_and_json_schema() {
  // 1. Map with length-constrained keys (including UTF-8 char length)
  let len_map = SchemaType::map(s_int()).property_names(SchemaType::from(SchemaKind::String { min_len: Some(2), max_len: Some(5), one_of: None, format: None }));
  let map_cases = [cfg_val!({}), cfg_val!({ "ab" => 1, "héllo" => 2 }), cfg_val!({ "x" => 1 }), cfg_val!({ "toolong" => 1 }), cfg_val!({ "ab" => "not_int" })];
  assert_compiled_parity(&len_map, &map_cases);
  assert!(len_map.validate(&cfg_val!({ "ab" => 1, "héllo" => 2 })).is_ok());
  assert_err_path_contains(len_map.validate(&cfg_val!({ "x" => 1 })), "$", "invalid property name \"x\"");
  assert_err_path_contains(len_map.validate(&cfg_val!({ "toolong" => 1 })), "$", "longer than 5 chars");
  assert_postcard_rt(&len_map);

  // 2. Map with format-constrained keys (hostname) & min/max_properties chained after property_names
  let host_map = SchemaType::map(s_str()).property_names(SchemaType::string_format(StringFormat::Hostname)).min_properties(1).max_properties(2);
  let host_cases = [cfg_val!({ "api.example.com" => "ok" }), cfg_val!({ "bad host!" => "no" }), cfg_val!({}), cfg_val!({ "a.com" => "1", "b.com" => "2", "c.com" => "3" })];
  assert_compiled_parity(&host_map, &host_cases);
  assert!(host_map.validate(&cfg_val!({ "api.example.com" => "ok" })).is_ok());
  assert_err_contains(host_map.validate(&cfg_val!({ "bad host!" => "no" })), "invalid property name \"bad host!\"");
  assert_err_contains(host_map.validate(&cfg_val!({})), "fewer than 1 properties");
  assert_err_contains(host_map.validate(&cfg_val!({ "a.com" => "1", "b.com" => "2", "c.com" => "3" })), "more than 2 properties");

  // 3. ObjectBuilder::property_names with one_of and defaults (both valid and invalid default key)
  let obj_pn =
    SchemaType::object().required_field("env", s_str()).field_with_default("tier", s_str(), cfg_val!("prod")).lenient().property_names(SchemaType::one_of(["env", "tier", "region"])).build();
  let obj_cases = [cfg_val!({ "env" => "us" }), cfg_val!({ "env" => "us", "region" => "east" }), cfg_val!({ "env" => "us", "bad" => "x" })];
  assert_compiled_parity(&obj_pn, &obj_cases);
  let resolved = obj_pn.resolve(&cfg_val!({ "env" => "us" })).unwrap();
  assert_eq!(resolved.get("tier"), Some(&cfg_val!("prod")));
  assert_err_path_contains(obj_pn.validate(&cfg_val!({ "env" => "us", "bad" => "x" })), "$", "invalid property name \"bad\"");
  assert_postcard_rt(&obj_pn);

  // Default-injected key violating propertyNames must fail during resolve()
  let bad_def_key =
    SchemaType::object().field_with_default("x", s_int(), cfg_val!(1)).property_names(SchemaType::from(SchemaKind::String { min_len: Some(3), max_len: None, one_of: None, format: None })).build();
  assert!(bad_def_key.validate(&cfg_val!({})).is_ok());
  assert_err_contains(bad_def_key.resolve(&cfg_val!({})), "invalid property name \"x\"");

  // 4. Nested object path + non-string/union key schema + composition helpers (partial, extend, merge)
  let nested =
    SchemaType::object().required_field("cfg", SchemaType::map(s_int()).property_names(SchemaType::union([SchemaType::one_of(["a"]), SchemaType::string_format(StringFormat::Email)]))).build();
  assert_compiled_parity(&nested, &[cfg_val!({ "cfg" => { "a" => 1, "u@example.com" => 2 } }), cfg_val!({ "cfg" => { "bad" => 1 } })]);
  assert!(nested.validate(&cfg_val!({ "cfg" => { "a" => 1, "u@example.com" => 2 } })).is_ok());
  assert_err_path_contains(nested.validate(&cfg_val!({ "cfg" => { "bad" => 1 } })), "$.cfg", "invalid property name \"bad\"");

  let composed = obj_pn.clone().partial().extend([("region", Field::new(s_str(), false))]);
  assert!(composed.validate(&cfg_val!({})).is_ok());
  assert!(composed.validate(&cfg_val!({ "bad" => "x" })).is_err());
  let merged = SchemaType::object().required_field("a", s_int()).build().merge(SchemaType::object().optional_field("b", s_int()).lenient().property_names(SchemaType::one_of(["a", "b"])).build());
  assert!(merged.validate(&cfg_val!({ "a" => 1, "b" => 2 })).is_ok());
  assert!(merged.validate(&cfg_val!({ "a" => 1, "c" => 3 })).is_err());

  // 5. JSON Schema 2020-12 export emits "propertyNames" inline on both Object and Map, and omits when unset
  let obj_js = obj_pn.to_json_schema(Some("ObjPN"), None);
  assert_eq!(obj_js.get("$schema"), Some(&cfg_val!(DRAFT_2020_12)));
  assert_eq!(obj_js.get("type"), Some(&cfg_val!("object")));
  assert!(obj_js.get("properties").is_some());
  assert_eq!(obj_js.get("propertyNames").and_then(|p| p.get("enum")), Some(&cfg_val!(["env", "tier", "region"])));

  let map_js = host_map.to_json_schema(None, None);
  assert_eq!(map_js.get("type"), Some(&cfg_val!("object")));
  assert_eq!(map_js.get("additionalProperties").and_then(|a| a.get("type")), Some(&cfg_val!("string")));
  assert_eq!(map_js.get("propertyNames").and_then(|p| p.get("format")), Some(&cfg_val!("hostname")));
  assert_eq!(map_js.get("minProperties"), Some(&cfg_val!(1)));
  assert_eq!(map_js.get("maxProperties"), Some(&cfg_val!(2)));

  let plain_js = SchemaType::map(s_int()).to_json_schema(None, None);
  assert_eq!(plain_js.get("propertyNames"), None);
}

#[test]
fn wrapped_property_names_validates_inserted_default_keys() {
  let wrap_pn = |inner: SchemaType, names: SchemaType| SchemaType::from(SchemaKind::PropertyNames { inner: Box::new(inner), names: Box::new(names) });
  let min3 = SchemaType::from(SchemaKind::String { min_len: Some(3), max_len: None, one_of: None, format: None });
  let bad_obj = SchemaType::object().field_with_default("x", s_int(), cfg_val!(1)).lenient().build();
  let good_obj = SchemaType::object().field_with_default("good_key", s_int(), cfg_val!(1)).lenient().build();
  let ok_in_obj = SchemaType::object().optional_field("ok_in", s_int()).lenient().build();

  let build_wrapped = |obj: &SchemaType| -> Vec<(&'static str, SchemaType)> {
    vec![
      ("defs", wrap_pn(SchemaType::defs([("inner", obj.clone())], SchemaType::ref_def("inner")), min3.clone())),
      ("ref", SchemaType::defs([("inner", obj.clone())], wrap_pn(SchemaType::ref_def("inner"), min3.clone()))),
      ("all_of", wrap_pn(SchemaType::all_of([ok_in_obj.clone(), obj.clone()]), min3.clone())),
      ("conditional", wrap_pn(SchemaType::conditional(ok_in_obj.clone(), Some(obj.clone()), None), min3.clone())),
      ("union", wrap_pn(SchemaType::union([s_str(), obj.clone()]), min3.clone())),
      ("optional", wrap_pn(obj.clone().optional(), min3.clone())),
      ("nested_property_names", wrap_pn(obj.clone().property_names(s_str()), min3.clone())),
    ]
  };

  for (label, schema) in build_wrapped(&bad_obj) {
    let cases = [cfg_val!({}), cfg_val!({ "ok_in" => 1 }), cfg_val!({ "k" => 2 })];
    assert!(schema.validate(&cfg_val!({})).is_ok(), "{label}: empty input should validate");
    assert_err_contains(schema.resolve(&cfg_val!({})), "invalid property name \"x\"");
    assert_err_contains(schema.resolve(&cfg_val!({ "ok_in" => 1 })), "invalid property name \"x\"");
    assert_err_contains(schema.validate(&cfg_val!({ "k" => 2 })), "invalid property name \"k\"");
    assert_compiled_parity(&schema, &cases);
  }

  for (label, schema) in build_wrapped(&good_obj) {
    let cases = [cfg_val!({}), cfg_val!({ "ok_in" => 1 }), cfg_val!({ "k" => 2 })];
    let resolved = schema.resolve(&cfg_val!({})).unwrap_or_else(|e| panic!("{label}: unexpected resolve error {e}"));
    assert_eq!(resolved.get("good_key"), Some(&cfg_val!(1)), "{label}: missing default key");
    assert!(schema.validate(&resolved).is_ok(), "{label}: resolved value must pass validate()");
    assert_err_contains(schema.validate(&cfg_val!({ "k" => 2 })), "invalid property name \"k\"");
    assert_compiled_parity(&schema, &cases);
  }

  // Optional wrapped PropertyNames still accepts null without error
  let opt_good = wrap_pn(good_obj.optional(), min3.clone());
  assert_eq!(opt_good.resolve(&cfg_val!(null)).unwrap(), cfg_val!(null));
  assert!(opt_good.validate(&cfg_val!(null)).is_ok());
  assert_compiled_parity(&opt_good, &[cfg_val!(null), cfg_val!({})]);

  // Wrapped PropertyNames with invalid default key used inside an outer default must not be cached as valid
  let outer = SchemaType::object().field_with_default("cfg", wrap_pn(SchemaType::all_of([ok_in_obj, bad_obj]), min3), cfg_val!({})).build();
  assert!(outer.validate(&cfg_val!({})).is_ok());
  assert_err_path_contains(outer.resolve(&cfg_val!({})), "$.cfg", "invalid property name \"x\"");
  assert_compiled_parity(&outer, &[cfg_val!({})]);
}

#[test]
fn bulk_step_budget_enforced_across_collections_uniqueness_and_property_names() {
  // 1. Oversized integer array (hits all_ints_in_range fast path in validate_array_items)
  let int_arr = SchemaType::array(s_ir(Some(0), Some(100_000))).build();
  let big_ints = ConfigValue::Array((0..16_385_i64).map(ConfigValue::Int).collect());
  assert_err_contains(int_arr.validate(&big_ints), "step budget exceeded");
  assert_err_contains(int_arr.resolve(&big_ints), "step budget exceeded");
  let int_arr_c = int_arr.compile();
  assert_err_contains(int_arr_c.validate(&big_ints), "step budget exceeded");
  assert_err_contains(int_arr_c.resolve(&big_ints), "step budget exceeded");

  // 2. Oversized array of objects (hits validate_obj_arr + eval_object_fast)
  let item_obj = SchemaType::object().required_field("a", s_int()).required_field("b", s_int()).required_field("c", s_int()).required_field("d", s_int()).build();
  let obj_arr = SchemaType::array(item_obj).build();
  let many_objs = ConfigValue::Array((0..4_000_i64).map(|i| cfg_val!({ "a" => i, "b" => i, "c" => i, "d" => i })).collect());
  assert_err_contains(obj_arr.validate(&many_objs), "step budget exceeded");
  assert_err_contains(obj_arr.compile().validate(&many_objs), "step budget exceeded");

  // 3. Oversized map / open object (hits eval_object_slow)
  let big_map_val = ConfigValue::object((0..16_385).map(|i| (format!("k{i}"), ConfigValue::Int(i as i64))).collect::<Vec<_>>());
  let int_map = SchemaType::map(s_int());
  assert_err_contains(int_map.validate(&big_map_val), "step budget exceeded");
  assert_err_contains(int_map.resolve(&big_map_val), "step budget exceeded");
  let open_obj = SchemaType::object().lenient().build();
  assert_err_contains(open_obj.validate(&big_map_val), "step budget exceeded");

  // 4. Uniqueness DoS inputs (array & open tuple with unique_items)
  let uniq_arr = SchemaType::array(s_int()).unique_items(true).build();
  let half_plus_ints = ConfigValue::Array((0..9_000_i64).map(ConfigValue::Int).collect());
  assert_err_contains(uniq_arr.validate(&half_plus_ints), "step budget exceeded");
  assert_err_contains(uniq_arr.compile().validate(&half_plus_ints), "step budget exceeded");
  let uniq_open_tuple = SchemaType::tuple([s_int()]).open().unique_items(true).build();
  assert_err_contains(uniq_open_tuple.validate(&big_ints), "step budget exceeded");
  assert_err_contains(uniq_open_tuple.resolve(&big_ints), "step budget exceeded");

  // 5. PropertyNames step exhaustion (both fused Map/Object and non-fused AllOf wrapper)
  let pn_map = SchemaType::map(s_int()).property_names(SchemaType::from(SchemaKind::String { min_len: Some(1), max_len: Some(32), one_of: None, format: None }));
  let medium_map = ConfigValue::object((0..9_000).map(|i| (format!("k{i}"), ConfigValue::Int(i as i64))).collect::<Vec<_>>());
  assert_err_contains(pn_map.validate(&medium_map), "step budget exceeded");
  assert_err_contains(pn_map.compile().validate(&medium_map), "step budget exceeded");

  let pn_non_fused = SchemaType::from(SchemaKind::PropertyNames {
    inner: Box::new(SchemaType::all_of([SchemaType::object().lenient().build()])),
    names: Box::new(SchemaType::from(SchemaKind::String { min_len: Some(1), max_len: Some(32), one_of: None, format: None })),
  });
  assert_err_contains(pn_non_fused.validate(&big_map_val), "step budget exceeded");
  assert_err_contains(pn_non_fused.compile().validate(&big_map_val), "step budget exceeded");

  // 6. Step exhaustion inside a Union variant must propagate step-budget error (not "no union variant matched")
  let union_arr = SchemaType::union([SchemaType::array(s_int()).build(), SchemaType::boolean()]);
  assert_err_contains(union_arr.validate(&big_ints), "step budget exceeded");
  assert_err_contains(union_arr.compile().validate(&big_ints), "step budget exceeded");
}

#[test]
fn fast_path_enforces_max_schema_nodes_on_matching_branches_for_validate_and_resolve() {
  let mut huge_b = SchemaType::object();
  for i in 0..=MAX_SCHEMA_NODES {
    huge_b = huge_b.optional_field(&format!("h{i}"), s_int());
  }
  let huge_obj = huge_b.build();

  // 1. Tagged union where the matching first variant is tiny, but a non-matching second variant exceeds MAX_SCHEMA_NODES
  let huge_tagged_union = SchemaType::union([
    SchemaType::object().required_field("kind", SchemaType::one_of(["tiny"])).required_field("v", s_int()).build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["huge"])).optional_field("payload", huge_obj.clone()).build(),
  ]);
  let tiny_union_val = cfg_val!({ "kind" => "tiny", "v" => 42 });
  assert_err_contains(huge_tagged_union.validate(&tiny_union_val), "schema node limit exceeded");
  assert_err_contains(huge_tagged_union.resolve(&tiny_union_val), "schema node limit exceeded");
  assert_compiled_parity(&huge_tagged_union, std::slice::from_ref(&tiny_union_val));

  // 2. Object with tiny required field + oversized omitted optional field
  let opt_field_obj = SchemaType::object().required_field("a", s_int()).optional_field("huge", huge_obj.clone()).build();
  let small_a = cfg_val!({ "a" => 1 });
  assert_err_contains(opt_field_obj.validate(&small_a), "schema node limit exceeded");
  assert_err_contains(opt_field_obj.resolve(&small_a), "schema node limit exceeded");
  assert_compiled_parity(&opt_field_obj, std::slice::from_ref(&small_a));

  // 3. Object with Optional { inner: huge } field receiving null
  let null_opt_obj = SchemaType::object().required_field("x", huge_obj.clone().optional()).build();
  let null_x = cfg_val!({ "x" => null });
  assert_err_contains(null_opt_obj.validate(&null_x), "schema node limit exceeded");
  assert_err_contains(null_opt_obj.resolve(&null_x), "schema node limit exceeded");
  assert_compiled_parity(&null_opt_obj, std::slice::from_ref(&null_x));

  // 4. Object with empty Array or empty Map whose item/value schema is oversized
  let empty_arr_obj = SchemaType::object().required_field("items", SchemaType::array(huge_obj.clone()).build()).build();
  let empty_items = cfg_val!({ "items" => [] });
  assert_err_contains(empty_arr_obj.validate(&empty_items), "schema node limit exceeded");
  assert_err_contains(empty_arr_obj.resolve(&empty_items), "schema node limit exceeded");
  assert_compiled_parity(&empty_arr_obj, std::slice::from_ref(&empty_items));

  let empty_map_obj = SchemaType::object().required_field("entries", SchemaType::map(huge_obj)).build();
  let empty_entries = cfg_val!({ "entries" => {} });
  assert_err_contains(empty_map_obj.validate(&empty_entries), "schema node limit exceeded");
  assert_err_contains(empty_map_obj.resolve(&empty_entries), "schema node limit exceeded");
  assert_compiled_parity(&empty_map_obj, std::slice::from_ref(&empty_entries));
}

#[test]
fn compiled_cache_exact_structural_equality_and_slot_churn() {
  // 1. Cycle > CACHE_SLOTS (64) distinct schemas through direct-indexed COMPILED_CACHE (guaranteeing slot collisions)
  let schemas: Vec<SchemaType> =
    (0..128_i64).map(|i| SchemaType::array(SchemaType::object().required_field("id", s_ir(Some(i), Some(i))).field_with_default("tag", s_str(), cfg_val!(format!("t{i}"))).build()).build()).collect();
  for round in 0..3 {
    for (i, s) in schemas.iter().enumerate() {
      let ok = cfg_val!([{ "id" => i as i64 }]);
      let bad = cfg_val!([{ "id" => i as i64 + 1 }]);
      assert!(s.validate(&ok).is_ok(), "round {round} schema {i}");
      assert!(s.validate(&bad).is_err(), "round {round} schema {i}");
      let res = s.resolve(&ok).unwrap();
      assert_eq!(res.as_array().unwrap()[0].get("tag"), Some(&cfg_val!(format!("t{i}"))));
    }
  }

  // 2. Subtle mutations on cached schemas (NaN bounds, exclusive bounds, default value, PropertyNames)
  let nan_schema = SchemaType::array(SchemaType::number_range(Some(f64::NAN), None)).build();
  assert_compiled_parity(&nan_schema, &[cfg_val!([1.0]), cfg_val!([])]);

  let mut subtle = SchemaType::array(SchemaType::integer_range(Some(10), Some(20))).build();
  assert!(subtle.validate(&cfg_val!([10])).is_ok());
  if let SchemaKind::Array { items, .. } = subtle.kind_mut() {
    **items = SchemaType::integer_exclusive_range(Some(10), Some(20));
  }
  assert!(subtle.validate(&cfg_val!([10])).is_err());
  assert!(subtle.validate(&cfg_val!([11])).is_ok());
}

#[test]
fn inline_oncelock_cache_invalidation_mutators_and_concurrency() {
  fn assert_send_sync<T: Send + Sync>() {}
  assert_send_sync::<SchemaType>();
  assert!(std::mem::size_of::<std::sync::OnceLock<Box<cordis_spec::CompiledSchema>>>() <= 16);

  // Builder mutators directly on a warmed SchemaType (without cloning) must invalidate the inline cache
  let warmed = SchemaType::object().required_field("a", s_ir(Some(0), Some(10))).required_field("b", s_str()).build();
  assert!(warmed.validate(&cfg_val!({ "a" => 5, "b" => "ok" })).is_ok());
  assert!(warmed.validate(&cfg_val!({ "a" => 5 })).is_err());
  let partial = warmed.partial();
  assert!(partial.validate(&cfg_val!({ "a" => 5 })).is_ok());

  let warmed2 = SchemaType::object().required_field("a", s_ir(Some(0), Some(10))).required_field("b", s_str()).build();
  assert!(warmed2.validate(&cfg_val!({ "a" => 5, "b" => "ok" })).is_ok());
  let picked = warmed2.pick(["a"]);
  assert!(picked.validate(&cfg_val!({ "a" => 5 })).is_ok());
  assert!(picked.validate(&cfg_val!({ "a" => 5, "b" => "ok" })).is_err());

  let warmed3 = SchemaType::object().required_field("a", s_ir(Some(0), Some(10))).required_field("b", s_str()).build();
  assert!(warmed3.validate(&cfg_val!({ "a" => 5, "b" => "ok" })).is_ok());
  let extended = warmed3.extend([("c", Field::new(SchemaType::boolean(), true))]);
  assert!(extended.validate(&cfg_val!({ "a" => 5, "b" => "ok" })).is_err());
  assert!(extended.validate(&cfg_val!({ "a" => 5, "b" => "ok", "c" => true })).is_ok());

  let email = SchemaType::string();
  assert!(email.validate(&cfg_val!("not-an-email")).is_ok());
  let email = email.with_format(StringFormat::Email);
  assert!(email.validate(&cfg_val!("not-an-email")).is_err());
  assert!(email.validate(&cfg_val!("a@b.co")).is_ok());

  // Concurrent validation & resolution on a shared uninitialized &SchemaType
  let shared = SchemaType::object().required_field("id", s_ir(Some(1), Some(100))).field_with_default("mode", SchemaType::one_of(["a", "b"]), cfg_val!("a")).build();
  std::thread::scope(|scope| {
    for i in 1..=8_i64 {
      let s = &shared;
      scope.spawn(move || {
        let ok = cfg_val!({ "id" => i });
        let bad = cfg_val!({ "id" => 999 });
        assert!(s.validate(&ok).is_ok());
        assert!(s.validate(&bad).is_err());
        let resolved = s.resolve(&ok).unwrap();
        assert_eq!(resolved.get("mode"), Some(&cfg_val!("a")));
      });
    }
  });
}

#[test]
fn depth_parity_union_oneof_allof_at_max_schema_depth() {
  fn wrap_depth(target: SchemaType, total_wrappers: usize) -> SchemaType {
    let mut root = SchemaType::ref_def("target");
    for _ in 0..total_wrappers {
      root = root.optional();
    }
    SchemaType::defs([("target", target)], root)
  }

  let def_obj = SchemaType::object().field_with_default("d", s_int(), cfg_val!(1)).required_field("req", s_str()).build();
  let cases: Vec<(&str, SchemaType, usize)> = vec![
    ("union_no_def", SchemaType::union([s_int(), s_str()]), MAX_SCHEMA_DEPTH - 3),
    ("union_with_def", SchemaType::union([s_int(), def_obj.clone()]), MAX_SCHEMA_DEPTH - 3),
    ("oneof_no_def", SchemaType::from(SchemaKind::OneOf { variants: vec![s_int(), s_str()] }), MAX_SCHEMA_DEPTH - 3),
    ("oneof_with_def", SchemaType::from(SchemaKind::OneOf { variants: vec![s_int(), def_obj.clone()] }), MAX_SCHEMA_DEPTH - 3),
    ("allof_no_def", SchemaType::all_of([s_int()]), MAX_SCHEMA_DEPTH - 3),
    ("allof_with_def", SchemaType::all_of([s_int(), SchemaType::union([s_int(), def_obj])]), MAX_SCHEMA_DEPTH - 4),
  ];

  let val = cfg_val!(42);
  for (label, combinator, ok_wrappers) in cases {
    // One level below MAX_SCHEMA_DEPTH: leaf evaluated at d = 127 (< 128) must succeed.
    let ok_schema = wrap_depth(combinator.clone(), ok_wrappers);
    assert!(ok_schema.validate(&val).is_ok(), "{label}: depth 127 leaf should validate");
    assert_eq!(ok_schema.resolve(&val).unwrap(), val, "{label}: depth 127 leaf should resolve");

    // At MAX_SCHEMA_DEPTH - 2 Optional wrappers + 1 Ref => combinator at d = 127, leaf at d = 128 (== MAX_SCHEMA_DEPTH):
    // both validate() and resolve() (compiled and cached) must reject with nesting depth limit error.
    let limit_schema = wrap_depth(combinator, MAX_SCHEMA_DEPTH - 2);
    assert_err_contains(limit_schema.validate(&val), "nesting depth exceeded");
    assert_err_contains(limit_schema.resolve(&val), "nesting depth exceeded");
    let compiled = limit_schema.compile();
    assert_err_contains(compiled.validate(&val), "nesting depth exceeded");
    assert_err_contains(compiled.resolve(&val), "nesting depth exceeded");
    assert_compiled_parity(&limit_schema, std::slice::from_ref(&val));
  }
}

#[test]
fn not_schema_applicator_validation_export_serde_and_limits() {
  // 1. Scalar negation & SchemaType::name()
  let not_int = SchemaType::not(s_int());
  assert_eq!(not_int.name(), "not");
  assert!(not_int.validate(&cfg_val!(42)).is_err());
  for ok in [cfg_val!("hello"), cfg_val!(true), cfg_val!(null), cfg_val!([]), cfg_val!({})] {
    assert!(not_int.validate(&ok).is_ok());
    assert_eq!(not_int.resolve(&ok).unwrap(), ok);
  }
  assert_compiled_parity(&not_int, &[cfg_val!(42), cfg_val!("hello"), cfg_val!(true), cfg_val!(null)]);

  // 2. Object negation
  let not_forbidden = SchemaType::not(SchemaType::object().required_field("forbidden", s_str()).build());
  assert!(not_forbidden.validate(&cfg_val!({ "forbidden" => "secret" })).is_err());
  assert!(not_forbidden.validate(&cfg_val!({ "forbidden" => 123 })).is_ok());
  assert!(not_forbidden.validate(&cfg_val!({ "allowed" => "ok" })).is_ok());
  assert!(not_forbidden.validate(&cfg_val!(7)).is_ok());
  assert_compiled_parity(&not_forbidden, &[cfg_val!({ "forbidden" => "secret" }), cfg_val!({ "allowed" => "ok" }), cfg_val!(7)]);

  // 3. Double negation
  let double_not = SchemaType::not(SchemaType::not(s_int()));
  assert!(double_not.validate(&cfg_val!(99)).is_ok());
  assert!(double_not.validate(&cfg_val!("nope")).is_err());
  assert_compiled_parity(&double_not, &[cfg_val!(99), cfg_val!("nope")]);

  // 4. Not inside Union, OneOf, AllOf, and Defs/Ref
  let union_not = SchemaType::union([SchemaType::not(s_str()), SchemaType::literal("ok")]);
  assert!(union_not.validate(&cfg_val!(123)).is_ok());
  assert!(union_not.validate(&cfg_val!(true)).is_ok());
  assert!(union_not.validate(&cfg_val!("ok")).is_ok());
  assert!(union_not.validate(&cfg_val!("bad")).is_err());
  assert_compiled_parity(&union_not, &[cfg_val!(123), cfg_val!("ok"), cfg_val!("bad")]);

  let oneof_not = SchemaType::from(SchemaKind::OneOf { variants: vec![SchemaType::not(s_int()), s_str()] });
  assert!(oneof_not.validate(&cfg_val!(true)).is_ok());
  assert!(oneof_not.validate(&cfg_val!("hi")).is_err());
  assert!(oneof_not.validate(&cfg_val!(42)).is_err());
  assert_compiled_parity(&oneof_not, &[cfg_val!(true), cfg_val!("hi"), cfg_val!(42)]);

  let allof_not = SchemaType::all_of([s_str(), SchemaType::not(SchemaType::literal("admin"))]);
  assert!(allof_not.validate(&cfg_val!("user")).is_ok());
  assert!(allof_not.validate(&cfg_val!("admin")).is_err());
  assert!(allof_not.validate(&cfg_val!(1)).is_err());
  assert_compiled_parity(&allof_not, &[cfg_val!("user"), cfg_val!("admin"), cfg_val!(1)]);

  let ref_not = SchemaType::defs([("blocked", SchemaType::literal("blocked"))], SchemaType::not(SchemaType::ref_def("blocked")));
  assert!(ref_not.validate(&cfg_val!("allowed")).is_ok());
  assert!(ref_not.validate(&cfg_val!("blocked")).is_err());
  assert_compiled_parity(&ref_not, &[cfg_val!("allowed"), cfg_val!("blocked")]);

  // 5. JSON Schema Draft 2020-12 "not" export
  let js = SchemaType::not(s_str()).to_json_schema(None, None);
  assert_eq!(js.get("$schema"), Some(&cfg_val!("https://json-schema.org/draft/2020-12/schema")));
  assert_eq!(js.get("type"), None);
  assert_eq!(js.get("not").and_then(|v| v.get("type")), Some(&cfg_val!("string")));

  // 6. Serde round-trip
  let bytes = postcard::to_allocvec(&allof_not).unwrap();
  let decoded: SchemaType = postcard::from_bytes(&bytes).unwrap();
  assert_eq!(decoded, allof_not);
  assert!(decoded.validate(&cfg_val!("user")).is_ok());
  assert!(decoded.validate(&cfg_val!("admin")).is_err());

  // 7. resolve() default suppression inside Not (standalone and nested inside an object with defaults)
  let inner_with_def = SchemaType::object().field_with_default("x", s_int(), cfg_val!(7)).required_field("req", s_str()).build();
  let not_with_def = SchemaType::not(inner_with_def);
  let empty_obj = cfg_val!({});
  assert_eq!(not_with_def.resolve(&empty_obj).unwrap(), empty_obj);
  let outer = SchemaType::object().required_field("payload", not_with_def).field_with_default("flag", SchemaType::boolean(), cfg_val!(true)).build();
  let resolved = outer.resolve(&cfg_val!({ "payload" => {} })).unwrap();
  assert_eq!(resolved.get("flag"), Some(&cfg_val!(true)));
  assert_eq!(resolved.get("payload"), Some(&empty_obj));

  // 8. MAX_SCHEMA_DEPTH enforcement on Not
  let mut deep_root = SchemaType::ref_def("n");
  for _ in 0..(MAX_SCHEMA_DEPTH - 2) {
    deep_root = deep_root.optional();
  }
  let deep_not = SchemaType::defs([("n", SchemaType::not(s_int()))], deep_root);
  assert_err_contains(deep_not.validate(&cfg_val!("ok")), "nesting depth exceeded");
  assert_err_contains(deep_not.resolve(&cfg_val!("ok")), "nesting depth exceeded");
  assert_err_contains(deep_not.validate(&cfg_val!(42)), "nesting depth exceeded");

  // 9. MAX_EVAL_STEPS enforcement on Not (must propagate step budget error instead of flipping to valid)
  let big_arr = ConfigValue::Array((0..20_000_i64).map(ConfigValue::Int).collect());
  let not_arr = SchemaType::not(SchemaType::array(s_int()).build());
  assert_err_contains(not_arr.validate(&big_arr), "step budget exceeded");
  assert_err_contains(not_arr.resolve(&big_arr), "step budget exceeded");
  assert_err_contains(not_arr.compile().validate(&big_arr), "step budget exceeded");
}

#[test]
fn fatal_error_propagation_across_not_conditional_union_and_oneof() {
  let check_fatal = |schema: &SchemaType, val: &ConfigValue, needle: &str| {
    assert_err_contains(schema.validate(val), needle);
    assert_err_contains(schema.resolve(val), needle);
    let c = schema.compile();
    assert_err_contains(c.validate(val), needle);
    assert_err_contains(c.resolve(val), needle);
    assert_compiled_parity(schema, std::slice::from_ref(val));
  };

  // 1. UnresolvedRef propagation (validate + resolve, plus path preservation)
  let unresolved = SchemaType::ref_def("MissingDef");
  let not_unres = SchemaType::not(unresolved.clone());
  check_fatal(&not_unres, &cfg_val!(1), "unresolved schema reference \"MissingDef\"");
  let nested_not_unres = SchemaType::object().required_field("inner", not_unres).build();
  assert_err_path_contains(nested_not_unres.validate(&cfg_val!({ "inner" => 1 })), "$.inner", "unresolved schema reference \"MissingDef\"");
  assert_err_path_contains(nested_not_unres.resolve(&cfg_val!({ "inner" => 1 })), "$.inner", "unresolved schema reference \"MissingDef\"");

  let cond_unres = SchemaType::conditional(unresolved.clone(), Some(s_int()), Some(s_str()));
  check_fatal(&cond_unres, &cfg_val!("fallback"), "unresolved schema reference \"MissingDef\"");

  let union_unres = SchemaType::union([unresolved.clone(), s_int()]);
  check_fatal(&union_unres, &cfg_val!(42), "unresolved schema reference \"MissingDef\"");

  let oneof_unres = SchemaType::from(SchemaKind::OneOf { variants: vec![unresolved.clone(), s_int()] });
  check_fatal(&oneof_unres, &cfg_val!(42), "unresolved schema reference \"MissingDef\"");

  let tagged_unres = SchemaType::union([
    SchemaType::object().required_field("kind", SchemaType::one_of(["a"])).required_field("v", unresolved).build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["b"])).required_field("v", s_int()).build(),
  ]);
  check_fatal(&tagged_unres, &cfg_val!({ "kind" => "a", "v" => 1 }), "unresolved schema reference \"MissingDef\"");
  assert!(tagged_unres.validate(&cfg_val!({ "kind" => "b", "v" => 1 })).is_ok());

  // 2. MAX_SCHEMA_NODES (CompiledNode::Limit(true)) propagation
  let huge_obj = (0..(MAX_SCHEMA_NODES + 8)).fold(SchemaType::object(), |b, i| b.optional_field(&format!("f{i}"), s_int())).build();
  check_fatal(&SchemaType::not(huge_obj.clone()), &cfg_val!(1), "schema node limit exceeded");
  check_fatal(&SchemaType::conditional(huge_obj.clone(), Some(s_int()), Some(s_str())), &cfg_val!("ok"), "schema node limit exceeded");
  check_fatal(&SchemaType::union([huge_obj.clone(), s_int()]), &cfg_val!(42), "schema node limit exceeded");
  check_fatal(&SchemaType::from(SchemaKind::OneOf { variants: vec![huge_obj, s_int()] }), &cfg_val!(42), "schema node limit exceeded");

  // 3. MAX_SCHEMA_DEPTH propagation via recursive Ref cycle and deep Optional chain
  let cycle = SchemaType::defs([("loop", SchemaType::ref_def("loop"))], SchemaType::ref_def("loop"));
  let mut deep_int = s_int();
  for _ in 0..(MAX_SCHEMA_DEPTH - 1) {
    deep_int = deep_int.optional();
  }
  check_fatal(&SchemaType::not(cycle.clone()), &cfg_val!(1), "nesting depth exceeded");
  check_fatal(&SchemaType::conditional(cycle, Some(s_int()), Some(s_str())), &cfg_val!("ok"), "nesting depth exceeded");
  check_fatal(&SchemaType::union([deep_int.clone(), s_int()]), &cfg_val!(42), "nesting depth exceeded");
  check_fatal(&SchemaType::from(SchemaKind::OneOf { variants: vec![deep_int, s_int()] }), &cfg_val!(42), "nesting depth exceeded");

  // 4. MAX_EVAL_STEPS propagation
  let big_arr = ConfigValue::Array((0..20_000_i64).map(ConfigValue::Int).collect());
  let arr_int = SchemaType::array(s_int()).build();
  check_fatal(&SchemaType::not(arr_int.clone()), &big_arr, "step budget exceeded");
  check_fatal(&SchemaType::conditional(arr_int.clone(), Some(s_int()), Some(SchemaType::array(s_int()).build())), &big_arr, "step budget exceeded");
  check_fatal(&SchemaType::union([arr_int.clone(), SchemaType::boolean()]), &big_arr, "step budget exceeded");
  check_fatal(&SchemaType::from(SchemaKind::OneOf { variants: vec![arr_int, SchemaType::boolean()] }), &big_arr, "step budget exceeded");

  // 5. Normal mismatch behavior preserved across Not, Conditional, Union, OneOf
  let cond_ok = SchemaType::conditional(s_int(), Some(s_ir(Some(10), None)), Some(s_str()));
  assert!(cond_ok.validate(&cfg_val!("hello")).is_ok());
  assert!(cond_ok.validate(&cfg_val!(12)).is_ok());
  assert!(cond_ok.validate(&cfg_val!(5)).is_err());
  assert_compiled_parity(&cond_ok, &[cfg_val!("hello"), cfg_val!(12), cfg_val!(5), cfg_val!(true)]);

  let union_ok = SchemaType::union([s_str(), s_int()]);
  assert!(union_ok.validate(&cfg_val!(42)).is_ok());
  assert_err_contains(union_ok.validate(&cfg_val!(true)), "no union variant matched");
}

#[test]
fn check_unique_depth_and_step_budget_hardening() {
  fn deep_val(depth: usize) -> ConfigValue {
    let mut v = ConfigValue::Int(1);
    for _ in 0..depth {
      v = ConfigValue::Array(vec![v]);
    }
    v
  }

  let any_uniq = SchemaType::array(SchemaType::not(SchemaType::boolean())).unique_items(true).build();
  let any_uniq_c = any_uniq.compile();

  // 1. Deep value (>= MAX_SCHEMA_DEPTH) rejected in hashed path (> INDEX_THRESHOLD)
  let mut deep_items: Vec<ConfigValue> = (0..9_i64).map(ConfigValue::Int).collect();
  deep_items.push(deep_val(MAX_SCHEMA_DEPTH + 2));
  let deep_arr_large = ConfigValue::Array(deep_items);
  assert_err_contains(any_uniq.validate(&deep_arr_large), "nesting depth exceeded");
  assert_err_contains(any_uniq.resolve(&deep_arr_large), "nesting depth exceeded");
  assert_err_contains(any_uniq_c.validate(&deep_arr_large), "nesting depth exceeded");
  assert_err_contains(any_uniq_c.resolve(&deep_arr_large), "nesting depth exceeded");

  // 2. Deep identical values (>= MAX_SCHEMA_DEPTH) rejected in small-N path (<= INDEX_THRESHOLD)
  let deep_arr_small = ConfigValue::Array(vec![deep_val(MAX_SCHEMA_DEPTH + 2), deep_val(MAX_SCHEMA_DEPTH + 2)]);
  assert_err_contains(any_uniq.validate(&deep_arr_small), "nesting depth exceeded");
  assert_err_contains(any_uniq.resolve(&deep_arr_small), "nesting depth exceeded");
  assert_err_contains(any_uniq_c.validate(&deep_arr_small), "nesting depth exceeded");

  // 3. Large nested arrays bounded by MAX_EVAL_STEPS in both small-N and hashed paths
  let make_big_inner = |tail: i64| {
    let mut v: Vec<ConfigValue> = (0..17_000_i64).map(ConfigValue::Int).collect();
    v.push(ConfigValue::Int(tail));
    ConfigValue::Array(v)
  };
  let big_pair = ConfigValue::Array(vec![make_big_inner(1), make_big_inner(2)]);
  assert_err_contains(any_uniq.validate(&big_pair), "step budget exceeded");
  assert_err_contains(any_uniq.resolve(&big_pair), "step budget exceeded");
  assert_err_contains(any_uniq_c.validate(&big_pair), "step budget exceeded");

  let big_hashed = ConfigValue::Array((0..10_i64).map(|i| ConfigValue::Array((0..2_500_i64).map(|j| ConfigValue::Int(i * 10_000 + j)).collect())).collect());
  assert_err_contains(any_uniq.validate(&big_hashed), "step budget exceeded");
  assert_err_contains(any_uniq.resolve(&big_hashed), "step budget exceeded");
  assert_err_contains(any_uniq_c.validate(&big_hashed), "step budget exceeded");

  // 4. Normal unique_items still works for nested values within limits
  let ok_nested = ConfigValue::Array((0..12_i64).map(|i| cfg_val!({ "id" => i, "tags" => [i, i + 1] })).collect());
  assert!(any_uniq.validate(&ok_nested).is_ok());
  assert!(any_uniq_c.validate(&ok_nested).is_ok());
  let mut dup_nested = ok_nested.as_array().unwrap().to_vec();
  dup_nested.push(cfg_val!({ "id" => 3, "tags" => [3, 4] }));
  assert_err_path_contains(any_uniq.validate(&ConfigValue::Array(dup_nested)), "$[12]", "duplicate array item");
}

#[test]
fn draft_2020_12_contains_min_max_bounds_defaults_export_serde_and_fatal() {
  // 1. Default contains (min = 1, max = usize::MAX) on Array
  let has_pos = SchemaType::array(s_int()).contains(s_ir(Some(10), None)).build();
  assert!(has_pos.validate(&cfg_val!([])).is_err());
  assert!(has_pos.validate(&cfg_val!([1, 2, 3])).is_err());
  assert!(has_pos.validate(&cfg_val!([1, 10, 2])).is_ok());
  assert!(has_pos.validate(&cfg_val!([10, 20, 30])).is_ok());
  assert_compiled_parity(&has_pos, &[cfg_val!([]), cfg_val!([1, 2]), cfg_val!([1, 10]), cfg_val!([10, 20])]);

  // 2. min_contains(0) without max_contains (O(1) short-circuit)
  let min0 = SchemaType::array(s_int()).contains(s_ir(Some(100), None)).min_contains(0).build();
  assert!(min0.validate(&cfg_val!([])).is_ok());
  assert!(min0.validate(&cfg_val!([1, 2, 3])).is_ok());
  assert!(min0.validate(&cfg_val!([100, 200])).is_ok());
  assert_compiled_parity(&min0, &[cfg_val!([]), cfg_val!([1, 2]), cfg_val!([100])]);

  // 3. min_contains(0) + max_contains(0) (forbids any matching element)
  let none_gt10 = SchemaType::array(s_int()).contains(s_ir(Some(11), None)).min_contains(0).max_contains(0).build();
  assert!(none_gt10.validate(&cfg_val!([])).is_ok());
  assert!(none_gt10.validate(&cfg_val!([1, 5, 10])).is_ok());
  assert_err_contains(none_gt10.validate(&cfg_val!([1, 11, 2])), "more than 0 matching items");
  assert_compiled_parity(&none_gt10, &[cfg_val!([]), cfg_val!([1, 10]), cfg_val!([1, 11])]);

  // 4. Combined bounds min_contains(2) + max_contains(3)
  let two_to_three = SchemaType::array(s_int()).contains(s_ir(Some(10), None)).min_contains(2).max_contains(3).build();
  assert_err_contains(two_to_three.validate(&cfg_val!([10])), "fewer than 2 matching items");
  assert_err_contains(two_to_three.validate(&cfg_val!([1, 2, 10])), "fewer than 2 matching items");
  assert!(two_to_three.validate(&cfg_val!([1, 10, 2, 20])).is_ok());
  assert!(two_to_three.validate(&cfg_val!([10, 20, 30])).is_ok());
  assert_err_contains(two_to_three.validate(&cfg_val!([10, 20, 30, 40])), "more than 3 matching items");
  assert_compiled_parity(&two_to_three, &[cfg_val!([10]), cfg_val!([10, 20]), cfg_val!([10, 20, 30]), cfg_val!([10, 20, 30, 40])]);

  // 5. Unsatisfiable bounds (min > max) fail fast
  let unsat = SchemaType::array(s_int()).contains(s_int()).min_contains(3).max_contains(1).build();
  assert_err_contains(unsat.validate(&cfg_val!([])), "unsatisfiable contains bounds");
  assert_err_contains(unsat.validate(&cfg_val!([1, 2])), "unsatisfiable contains bounds");
  assert_compiled_parity(&unsat, &[cfg_val!([]), cfg_val!([1, 2])]);

  // 6. min_contains / max_contains without contains are ignored per Draft 2020-12
  let no_contains_arr = SchemaType::array(s_int()).min_contains(5).max_contains(1).build();
  assert!(no_contains_arr.validate(&cfg_val!([])).is_ok());
  assert!(no_contains_arr.validate(&cfg_val!([1, 2, 3])).is_ok());
  let no_contains_tup = SchemaType::tuple([s_int()]).open().min_contains(5).max_contains(0).build();
  assert!(no_contains_tup.validate(&cfg_val!([1])).is_ok());

  // 7. Tuple with contains + min/max
  let tup_contains = SchemaType::tuple([s_str()]).rest(s_int()).contains(s_ir(Some(50), None)).min_contains(1).max_contains(2).build();
  assert!(tup_contains.validate(&cfg_val!(["hdr", 10, 20])).is_err());
  assert!(tup_contains.validate(&cfg_val!(["hdr", 10, 55])).is_ok());
  assert!(tup_contains.validate(&cfg_val!(["hdr", 55, 60])).is_ok());
  assert!(tup_contains.validate(&cfg_val!(["hdr", 55, 60, 70])).is_err());
  assert_compiled_parity(&tup_contains, &[cfg_val!(["hdr", 10]), cfg_val!(["hdr", 55]), cfg_val!(["hdr", 55, 60, 70])]);

  // 8. resolve() evaluates contains AFTER item default resolution (Array and Tuple)
  let item_with_def = SchemaType::object().required_field("name", s_str()).field_with_default("role", s_str(), cfg_val!("admin")).build();
  let is_admin = SchemaType::object().required_field("role", SchemaType::literal("admin")).lenient().build();
  let arr_res = SchemaType::array(item_with_def.clone()).contains(is_admin.clone()).min_contains(1).build();
  let raw_input = cfg_val!([{ "name" => "alice" }]);
  assert!(arr_res.validate(&raw_input).is_err());
  let resolved = arr_res.resolve(&raw_input).unwrap();
  assert_eq!(resolved, cfg_val!([{ "name" => "alice", "role" => "admin" }]));
  assert_compiled_parity(&arr_res, std::slice::from_ref(&raw_input));

  let tup_res = SchemaType::tuple([item_with_def]).contains(is_admin).min_contains(1).build();
  assert!(tup_res.validate(&raw_input).is_err());
  assert_eq!(tup_res.resolve(&raw_input).unwrap(), cfg_val!([{ "name" => "alice", "role" => "admin" }]));
  assert_compiled_parity(&tup_res, std::slice::from_ref(&raw_input));

  // 9. to_json_schema() emits contains, minContains, maxContains
  let js_arr = two_to_three.to_json_schema(None, None);
  assert_eq!(js_arr.get("contains").and_then(|v| v.get("minimum")), Some(&cfg_val!(10)));
  assert_eq!(js_arr.get("minContains"), Some(&cfg_val!(2)));
  assert_eq!(js_arr.get("maxContains"), Some(&cfg_val!(3)));
  let js_plain = SchemaType::array(s_int()).build().to_json_schema(None, None);
  assert_eq!(js_plain.get("contains"), None);
  assert_eq!(js_plain.get("minContains"), None);
  assert_eq!(js_plain.get("maxContains"), None);
  let js_tup = tup_contains.to_json_schema(None, None);
  assert_eq!(js_tup.get("contains").and_then(|v| v.get("minimum")), Some(&cfg_val!(50)));
  assert_eq!(js_tup.get("minContains"), Some(&cfg_val!(1)));
  assert_eq!(js_tup.get("maxContains"), Some(&cfg_val!(2)));

  // 10. Postcard serde round-trip
  for s in [&two_to_three, &tup_contains] {
    let bytes = postcard::to_allocvec(s).unwrap();
    let decoded: SchemaType = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(&decoded, s);
  }

  // 11. Fatal error propagation inside contains (UnresolvedRef, MaxNodes, MaxDepth, StepBudget)
  let contains_unres = SchemaType::array(s_int()).contains(SchemaType::ref_def("Ghost")).build();
  assert_err_contains(contains_unres.validate(&cfg_val!([1])), "unresolved schema reference \"Ghost\"");
  assert_err_contains(contains_unres.resolve(&cfg_val!([1])), "unresolved schema reference \"Ghost\"");

  let huge_obj = (0..(MAX_SCHEMA_NODES + 8)).fold(SchemaType::object(), |b, i| b.optional_field(&format!("f{i}"), s_int())).build();
  let contains_limit = SchemaType::array(s_int()).contains(huge_obj).build();
  assert_err_contains(contains_limit.validate(&cfg_val!([1])), "schema node limit exceeded");
  assert_err_contains(contains_limit.resolve(&cfg_val!([1])), "schema node limit exceeded");

  let cycle = SchemaType::defs([("c", SchemaType::ref_def("c"))], SchemaType::ref_def("c"));
  let contains_depth = SchemaType::tuple([s_int()]).contains(cycle).build();
  assert_err_contains(contains_depth.validate(&cfg_val!([1])), "nesting depth exceeded");
  assert_err_contains(contains_depth.resolve(&cfg_val!([1])), "nesting depth exceeded");

  let contains_steps = SchemaType::array(SchemaType::not(SchemaType::boolean())).contains(SchemaType::array(s_int()).build()).build();
  let big_inner = ConfigValue::Array(vec![ConfigValue::Array((0..20_000_i64).map(ConfigValue::Int).collect())]);
  assert_err_contains(contains_steps.validate(&big_inner), "step budget exceeded");
  assert_err_contains(contains_steps.resolve(&big_inner), "step budget exceeded");
}

#[test]
fn const_and_enum_budget_and_kind_mask_hardening() {
  fn deep_arr(depth: usize) -> ConfigValue {
    (0..depth).fold(ConfigValue::Int(1), |acc, _| ConfigValue::Array(vec![acc]))
  }
  fn deep_obj(depth: usize) -> ConfigValue {
    (0..depth).fold(ConfigValue::Int(1), |acc, _| cfg_val!({ "k" => acc }))
  }
  fn big_arr(n: usize, tail: i64) -> ConfigValue {
    let mut v: Vec<ConfigValue> = (0..n as i64).map(ConfigValue::Int).collect();
    v.push(ConfigValue::Int(tail));
    ConfigValue::Array(v)
  }

  // 1. Primitive-only indexed enum (>= 8 variants) rejects oversized/over-deep composite values in O(1) without fatal budget/depth errors
  let prim_enum = SchemaType::enum_values((0..16_i64).map(|i| cfg_val!(format!("opt_{i}"))));
  let prim_c = prim_enum.compile();
  assert!(prim_enum.validate(&cfg_val!("opt_7")).is_ok());
  assert!(prim_c.validate(&cfg_val!("opt_7")).is_ok());
  for bad in [cfg_val!("opt_99"), big_arr(25_000, 1), deep_arr(MAX_SCHEMA_DEPTH + 10), deep_obj(MAX_SCHEMA_DEPTH + 10)] {
    assert_err_contains(prim_enum.validate(&bad), "value must be one of");
    assert_err_contains(prim_enum.resolve(&bad), "value must be one of");
    assert_err_contains(prim_c.validate(&bad), "value must be one of");
    assert_err_contains(prim_c.resolve(&bad), "value must be one of");
  }

  // 2. Composite const enforces MAX_EVAL_STEPS and MAX_SCHEMA_DEPTH (including starting depth d)
  let big_const = SchemaType::literal(big_arr(20_000, 1));
  assert_err_contains(big_const.validate(&big_arr(20_000, 2)), "step budget exceeded");
  assert_err_contains(big_const.resolve(&big_arr(20_000, 2)), "step budget exceeded");

  let deep_const = SchemaType::literal(deep_arr(MAX_SCHEMA_DEPTH + 2));
  assert_err_contains(deep_const.validate(&deep_arr(MAX_SCHEMA_DEPTH + 2)), "nesting depth exceeded");
  assert_err_contains(deep_const.resolve(&deep_arr(MAX_SCHEMA_DEPTH + 2)), "nesting depth exceeded");

  let half = MAX_SCHEMA_DEPTH / 2 + 10;
  let (nested_const_s, nested_const_v) = wrap_obj(SchemaType::literal(deep_arr(half)), deep_arr(half), half);
  assert_err_contains(nested_const_s.validate(&nested_const_v), "nesting depth exceeded");
  assert_err_contains(nested_const_s.resolve(&nested_const_v), "nesting depth exceeded");

  let prim_const = SchemaType::literal(cfg_val!(42));
  assert_err_contains(prim_const.validate(&big_arr(25_000, 1)), "value must equal");

  // 3. Small composite enum (< 8 variants) enforces MAX_EVAL_STEPS and MAX_SCHEMA_DEPTH
  let small_big_enum = SchemaType::enum_values([cfg_val!(1), big_arr(20_000, 1)]);
  assert_err_contains(small_big_enum.validate(&big_arr(20_000, 2)), "step budget exceeded");
  let small_deep_enum = SchemaType::enum_values([cfg_val!(1), deep_arr(MAX_SCHEMA_DEPTH + 2)]);
  assert_err_contains(small_deep_enum.validate(&deep_arr(MAX_SCHEMA_DEPTH + 2)), "nesting depth exceeded");
  let (nested_small_s, nested_small_v) = wrap_obj(SchemaType::enum_values([cfg_val!(1), deep_arr(half)]), deep_arr(half), half);
  assert_err_contains(nested_small_s.validate(&nested_small_v), "nesting depth exceeded");

  // 4. Indexed composite enum (>= 8 variants) enforces MAX_EVAL_STEPS and MAX_SCHEMA_DEPTH (including starting depth d)
  let mut mixed_vals: Vec<ConfigValue> = (0..7_i64).map(ConfigValue::Int).collect();
  mixed_vals.push(cfg_val!([1, 2]));
  mixed_vals.push(cfg_val!({ "a" => 1 }));
  let indexed_comp = SchemaType::enum_values(mixed_vals);
  let indexed_c = indexed_comp.compile();
  assert_compiled_parity(&indexed_comp, &[cfg_val!(3), cfg_val!([1, 2]), cfg_val!({ "a" => 1 }), cfg_val!([1, 3]), cfg_val!("nope")]);
  assert!(indexed_c.validate(&cfg_val!([1, 2])).is_ok());
  assert!(indexed_c.validate(&cfg_val!({ "a" => 1 })).is_ok());
  assert_err_contains(indexed_c.validate(&cfg_val!([1, 3])), "value must be one of");
  assert_err_contains(indexed_c.validate(&cfg_val!("nope")), "value must be one of");

  assert_err_contains(indexed_comp.validate(&big_arr(20_000, 1)), "step budget exceeded");
  assert_err_contains(indexed_comp.resolve(&big_arr(20_000, 1)), "step budget exceeded");
  assert_err_contains(indexed_c.validate(&big_arr(20_000, 1)), "step budget exceeded");

  assert_err_contains(indexed_comp.validate(&deep_arr(MAX_SCHEMA_DEPTH + 2)), "nesting depth exceeded");
  assert_err_contains(indexed_comp.validate(&deep_obj(MAX_SCHEMA_DEPTH + 2)), "nesting depth exceeded");
  assert_err_contains(indexed_c.validate(&deep_obj(MAX_SCHEMA_DEPTH + 2)), "nesting depth exceeded");

  let (nested_idx_s, nested_idx_v) = wrap_obj(indexed_comp, deep_arr(half), half);
  assert_err_contains(nested_idx_s.validate(&nested_idx_v), "nesting depth exceeded");
  assert_err_contains(nested_idx_s.resolve(&nested_idx_v), "nesting depth exceeded");
}

#[test]
fn property_names_json_schema_collision_wrapping() {
  fn assert_unique_keys(v: &ConfigValue) {
    match v {
      ConfigValue::Object(o) => {
        let mut seen = std::collections::HashSet::new();
        for (k, val) in o.as_slice() {
          assert!(seen.insert(k.as_str()), "duplicate JSON Schema key {k:?} in {o:?}");
          assert_unique_keys(val);
        }
      }
      ConfigValue::Array(arr) => arr.iter().for_each(assert_unique_keys),
      _ => {}
    }
  }
  let wrap_pn = |inner: SchemaType, names: SchemaType| SchemaType::from(SchemaKind::PropertyNames { inner: Box::new(inner), names: Box::new(names) });
  let min2 = SchemaType::from(SchemaKind::String { min_len: Some(2), max_len: None, one_of: None, format: None });
  let max8 = SchemaType::from(SchemaKind::String { min_len: None, max_len: Some(8), one_of: None, format: None });
  let email = SchemaType::string_format(StringFormat::Email);

  // 1. Chained PropertyNames wraps inner in allOf and preserves root metadata outside allOf
  let chained = wrap_pn(SchemaType::map(s_int()).property_names(min2.clone()), max8.clone());
  let js = chained.to_json_schema(Some("ChainedPN"), Some("Two key constraints"));
  assert_unique_keys(&js);
  assert_eq!(js.get("$schema"), Some(&cfg_val!(DRAFT_2020_12)));
  assert_eq!(js.get("title"), Some(&cfg_val!("ChainedPN")));
  assert_eq!(js.get("description"), Some(&cfg_val!("Two key constraints")));
  assert_eq!(js.get("propertyNames").and_then(|v| v.get("maxLength")), Some(&cfg_val!(8)));
  let inner_arr = js.get("allOf").and_then(ConfigValue::as_array).expect("chained propertyNames must wrap in allOf");
  assert_eq!(inner_arr.len(), 1);
  assert_eq!(inner_arr[0].get("$schema"), None);
  assert_eq!(inner_arr[0].get("title"), None);
  assert_eq!(inner_arr[0].get("type"), Some(&cfg_val!("object")));
  assert_eq!(inner_arr[0].get("propertyNames").and_then(|v| v.get("minLength")), Some(&cfg_val!(2)));

  // 2. Indirect nesting through Defs and sibling UnevaluatedProperties
  let via_defs =
    wrap_pn(SchemaType::defs([("keyRule", min2.clone())], SchemaType::object().optional_field("ab", s_int()).lenient().property_names(SchemaType::ref_def("keyRule")).build()), max8.clone());
  let js_defs = via_defs.to_json_schema(Some("ViaDefs"), None);
  assert_unique_keys(&js_defs);
  assert!(js_defs.get("$defs").is_some());
  assert_eq!(js_defs.get("propertyNames").and_then(|v| v.get("maxLength")), Some(&cfg_val!(8)));
  assert_eq!(js_defs.get("allOf").and_then(ConfigValue::as_array).map(<[_]>::len), Some(1));

  let via_uneval = wrap_pn(SchemaType::object().optional_field("ab", s_int()).lenient().property_names(min2.clone()).build().unevaluated_properties(ObjectAdditional::Closed), max8.clone());
  let js_uneval = via_uneval.to_json_schema(None, None);
  assert_unique_keys(&js_uneval);
  assert_eq!(js_uneval.get("propertyNames").and_then(|v| v.get("maxLength")), Some(&cfg_val!(8)));
  let u_inner = &js_uneval.get("allOf").and_then(ConfigValue::as_array).expect("wrapped in allOf")[0];
  assert_eq!(u_inner.get("unevaluatedProperties"), Some(&cfg_val!(false)));
  assert_eq!(u_inner.get("propertyNames").and_then(|v| v.get("minLength")), Some(&cfg_val!(2)));

  // 3. Triple-nested PropertyNames preserves all three constraints with unique keys
  let triple = wrap_pn(wrap_pn(SchemaType::map(s_int()).property_names(min2), max8), email);
  let js_triple = triple.to_json_schema(None, None);
  assert_unique_keys(&js_triple);
  assert_eq!(js_triple.get("propertyNames").and_then(|v| v.get("format")), Some(&cfg_val!("email")));
  let mid = &js_triple.get("allOf").and_then(ConfigValue::as_array).expect("outer allOf")[0];
  assert_eq!(mid.get("propertyNames").and_then(|v| v.get("maxLength")), Some(&cfg_val!(8)));
  let leaf = &mid.get("allOf").and_then(ConfigValue::as_array).expect("mid allOf")[0];
  assert_eq!(leaf.get("propertyNames").and_then(|v| v.get("minLength")), Some(&cfg_val!(2)));
}

#[test]
fn combinator_per_variant_step_budget_and_kind_bucketed_union_dispatch() {
  let uri_rule = || SchemaType::string_format(StringFormat::Uri);
  let seven_one_of = || SchemaType::one_of(["a0", "a1", "a2", "a3", "a4", "a5", "a6"]);

  // 1. AllOf of 4,000 StringRule URI validators against an 8,000-string array fails fast with StepBudget
  let all_of_uris = SchemaType::array(SchemaType::all_of((0..4_000).map(|_| uri_rule()).collect::<Vec<_>>())).build();
  let all_of_uris_c = all_of_uris.compile();
  let uris_8k = ConfigValue::Array((0..8_000).map(|_| cfg_val!("https://example.com/resource")).collect());
  assert_err_contains(all_of_uris.validate(&uris_8k), "step budget exceeded");
  assert_err_contains(all_of_uris.resolve(&uris_8k), "step budget exceeded");
  assert_err_contains(all_of_uris_c.validate(&uris_8k), "step budget exceeded");
  assert_err_contains(all_of_uris_c.resolve(&uris_8k), "step budget exceeded");

  // Exercise AllOf M::RESOLVE (try_fold) branch directly with has_defaults == true
  let mut all_of_def_vars: Vec<SchemaType> = vec![SchemaType::object().field_with_default("d", s_int(), cfg_val!(1)).lenient().build()];
  all_of_def_vars.extend((0..3_900).map(|_| SchemaType::object().lenient().build()));
  let all_of_def = SchemaType::array(SchemaType::all_of(all_of_def_vars)).build();
  let all_of_def_c = all_of_def.compile();
  let objs_10 = ConfigValue::Array((0..10).map(|_| cfg_val!({})).collect());
  assert_err_contains(all_of_def.validate(&objs_10), "step budget exceeded");
  assert_err_contains(all_of_def.resolve(&objs_10), "step budget exceeded");
  assert_err_contains(all_of_def_c.validate(&objs_10), "step budget exceeded");
  assert_err_contains(all_of_def_c.resolve(&objs_10), "step budget exceeded");

  // 2. Union and OneOf of 4,000 7-item one_of rules against an 8,000-string array fail fast with StepBudget
  let mut union_vars: Vec<SchemaType> = (0..3_999).map(|_| seven_one_of()).collect();
  union_vars.push(SchemaType::one_of(["b0", "b1", "b2", "b3", "b4", "b5", "target"]));
  let union_one_of = SchemaType::array(SchemaType::union(union_vars.clone())).build();
  let oneof_one_of = SchemaType::array(SchemaType::from(SchemaKind::OneOf { variants: union_vars })).build();
  let target_8k = ConfigValue::Array((0..8_000).map(|_| cfg_val!("target")).collect());
  for schema in [&union_one_of, &oneof_one_of] {
    let c = schema.compile();
    assert_err_contains(schema.validate(&target_8k), "step budget exceeded");
    assert_err_contains(schema.resolve(&target_8k), "step budget exceeded");
    assert_err_contains(c.validate(&target_8k), "step budget exceeded");
    assert_err_contains(c.resolve(&target_8k), "step budget exceeded");
  }

  // union_none diagnostic re-evaluation also enforces StepBudget when remaining steps run out during error formatting
  let eight_rules = SchemaType::array(SchemaType::union((0..8).map(|i| SchemaType::one_of([format!("k{i}")])).collect::<Vec<_>>())).build();
  let mut near_limit: Vec<ConfigValue> = (0..8_186).map(|_| cfg_val!("k0")).collect();
  near_limit.push(cfg_val!("miss"));
  assert_err_contains(eight_rules.validate(&ConfigValue::Array(near_limit)), "step budget exceeded");

  // 3. Mixed-kind untagged Union (3,998 Integer + 2 String) validated against 8,000-string array completes in O(1) per element
  let mut mixed_vars: Vec<SchemaType> = (0..3_998).map(|_| s_ir(Some(0), Some(10))).collect();
  mixed_vars.push(SchemaType::one_of(["alpha", "beta"]));
  mixed_vars.push(SchemaType::one_of(["gamma", "delta"]));
  let mixed_union = SchemaType::array(SchemaType::union(mixed_vars.clone())).build();
  let mixed_union_c = mixed_union.compile();
  let alpha_8k = ConfigValue::Array((0..8_000).map(|_| cfg_val!("alpha")).collect());
  assert!(mixed_union.validate(&alpha_8k).is_ok());
  assert!(mixed_union_c.validate(&alpha_8k).is_ok());
  assert!(mixed_union_c.resolve(&alpha_8k).is_ok());

  // Second String bucket variant also dispatches without scanning the 3,998 Integer variants
  let gamma_4k = ConfigValue::Array((0..4_000).map(|_| cfg_val!("gamma")).collect());
  assert!(mixed_union_c.validate(&gamma_4k).is_ok());

  // Non-matching kind (boolean) short-circuits in O(1) via all_mask without scanning any of the 4,000 variants
  let mixed_single = SchemaType::union(mixed_vars);
  let mixed_single_c = mixed_single.compile();
  assert_err_contains(mixed_single_c.validate(&cfg_val!(true)), "no union variant matched a boolean");
  assert_err_contains(mixed_single_c.validate(&cfg_val!("zzz")), "no union variant matched a string");

  // 4. Preserve OneOf multi-match diagnostics and normal union_none errors within MAX_EVAL_STEPS
  let small_oneof = SchemaType::from(SchemaKind::OneOf { variants: vec![s_ir(Some(0), Some(10)), s_ir(Some(5), Some(20)), SchemaType::one_of(["x"]), SchemaType::one_of(["x", "y"])] });
  assert_compiled_parity(&small_oneof, &[cfg_val!(2), cfg_val!(7), cfg_val!(15), cfg_val!(99), cfg_val!("x"), cfg_val!("y"), cfg_val!("z"), cfg_val!(false)]);
  assert_err_contains(small_oneof.validate(&cfg_val!("x")), "matched more than one oneOf variant for a string");
  assert_err_contains(small_oneof.validate(&cfg_val!(7)), "matched more than one oneOf variant for a number");
  assert_err_contains(small_oneof.validate(&cfg_val!(false)), "no union variant matched a boolean");
}

#[test]
fn fatal_mask_propagation_and_unguarded_cycles_in_unions() {
  // 1. Direct cyclic Ref inside Union and OneOf
  let cyc_union = SchemaType::defs([("loop", SchemaType::ref_def("loop"))], SchemaType::union([s_str(), SchemaType::ref_def("loop")]));
  let cyc_oneof = SchemaType::defs([("loop", SchemaType::ref_def("loop"))], SchemaType::from(SchemaKind::OneOf { variants: vec![s_str(), SchemaType::ref_def("loop")] }));
  for v in [cfg_val!(42), cfg_val!(true), cfg_val!(null)] {
    assert_err_contains(cyc_union.validate(&v), "nesting depth exceeded");
    assert_err_contains(cyc_union.resolve(&v), "nesting depth exceeded");
    assert_compiled_parity(&cyc_union, std::slice::from_ref(&v));
  }
  assert!(cyc_union.validate(&cfg_val!("ok")).is_ok());
  assert_err_contains(cyc_oneof.validate(&cfg_val!("ok")), "nesting depth exceeded");
  assert_err_contains(cyc_oneof.resolve(&cfg_val!("ok")), "nesting depth exceeded");
  assert_err_contains(cyc_oneof.validate(&cfg_val!(42)), "nesting depth exceeded");
  assert_compiled_parity(&cyc_oneof, &[cfg_val!("ok"), cfg_val!(42)]);

  // 2. Optional(Ref) cycle inside Union and OneOf
  let opt_cyc_union = SchemaType::defs([("opt", SchemaType::ref_def("opt").optional())], SchemaType::union([s_str(), SchemaType::ref_def("opt")]));
  let opt_cyc_oneof = SchemaType::defs([("opt", SchemaType::ref_def("opt").optional())], SchemaType::from(SchemaKind::OneOf { variants: vec![s_str(), SchemaType::ref_def("opt")] }));
  assert!(opt_cyc_union.validate(&cfg_val!(null)).is_ok());
  assert_err_contains(opt_cyc_union.validate(&cfg_val!(42)), "nesting depth exceeded");
  assert_err_contains(opt_cyc_union.resolve(&cfg_val!(42)), "nesting depth exceeded");
  assert_compiled_parity(&opt_cyc_union, &[cfg_val!(null), cfg_val!("ok"), cfg_val!(42)]);
  assert_err_contains(opt_cyc_oneof.validate(&cfg_val!("ok")), "nesting depth exceeded");
  assert_err_contains(opt_cyc_oneof.validate(&cfg_val!(42)), "nesting depth exceeded");
  assert_compiled_parity(&opt_cyc_oneof, &[cfg_val!(null), cfg_val!("ok"), cfg_val!(42)]);

  // 3. Long acyclic unguarded Ref chain exceeding MAX_SCHEMA_DEPTH inside Union
  let mut chain_defs: Vec<(String, SchemaType)> = (0..MAX_SCHEMA_DEPTH).map(|i| (format!("d{i}"), SchemaType::ref_def(format!("d{}", i + 1)))).collect();
  chain_defs.push((format!("d{MAX_SCHEMA_DEPTH}"), s_int()));
  let chain_union = SchemaType::defs(chain_defs, SchemaType::union([s_str(), SchemaType::ref_def("d0")]));
  assert_err_contains(chain_union.validate(&cfg_val!(true)), "nesting depth exceeded");
  assert_err_contains(chain_union.resolve(&cfg_val!(true)), "nesting depth exceeded");
  assert_compiled_parity(&chain_union, &[cfg_val!("ok"), cfg_val!(true)]);

  // 4. AllOf with disjoint kinds + fatal subschema (UnresolvedRef / Not(UnresolvedRef)) inside Union and OneOf
  let allof_fatal = SchemaType::all_of([s_int(), SchemaType::ref_def("missing"), s_str()]);
  let allof_union = SchemaType::union([SchemaType::boolean(), allof_fatal.clone()]);
  let allof_oneof = SchemaType::from(SchemaKind::OneOf { variants: vec![SchemaType::boolean(), SchemaType::all_of([SchemaType::ref_def("missing"), s_str(), s_int()])] });
  assert_err_contains(allof_union.validate(&cfg_val!(42)), "unresolved schema reference \"missing\"");
  assert_err_contains(allof_union.resolve(&cfg_val!(42)), "unresolved schema reference \"missing\"");
  assert_compiled_parity(&allof_union, &[cfg_val!(true), cfg_val!(42)]);
  assert_err_contains(allof_oneof.validate(&cfg_val!(true)), "unresolved schema reference \"missing\"");
  assert_err_contains(allof_oneof.validate(&cfg_val!(42)), "unresolved schema reference \"missing\"");
  assert_compiled_parity(&allof_oneof, &[cfg_val!(true), cfg_val!(42)]);

  let allof_not_fatal = SchemaType::union([s_str(), SchemaType::all_of([SchemaType::not(SchemaType::ref_def("missing_not")), s_int()])]);
  assert_err_contains(allof_not_fatal.validate(&cfg_val!(true)), "unresolved schema reference \"missing_not\"");
  assert_compiled_parity(&allof_not_fatal, &[cfg_val!("ok"), cfg_val!(true)]);

  // 5. Conditional with fatal subschema in if / then / else inside Union and OneOf
  let cond_if = SchemaType::union([SchemaType::boolean(), SchemaType::conditional(SchemaType::ref_def("miss_if"), Some(s_int()), Some(s_str()))]);
  assert_err_contains(cond_if.validate(&cfg_val!(42)), "unresolved schema reference \"miss_if\"");
  assert_err_contains(cond_if.resolve(&cfg_val!(42)), "unresolved schema reference \"miss_if\"");
  assert_compiled_parity(&cond_if, &[cfg_val!(true), cfg_val!(42)]);

  let cond_then = SchemaType::union([SchemaType::boolean(), SchemaType::conditional(s_int(), Some(SchemaType::ref_def("miss_then")), Some(s_str()))]);
  assert_err_contains(cond_then.validate(&cfg_val!(42)), "unresolved schema reference \"miss_then\"");
  assert_compiled_parity(&cond_then, &[cfg_val!(42), cfg_val!("ok")]);

  let cond_else = SchemaType::from(SchemaKind::OneOf { variants: vec![SchemaType::boolean(), SchemaType::conditional(s_int(), Some(s_int()), Some(SchemaType::ref_def("miss_else")))] });
  assert_err_contains(cond_else.validate(&cfg_val!(true)), "unresolved schema reference \"miss_else\"");
  assert_compiled_parity(&cond_else, &[cfg_val!(true), cfg_val!(5)]);

  // 6. PropertyNames (unfused) with fatal names subschema inside Union and OneOf
  let pn_unres = SchemaType::from(SchemaKind::PropertyNames { inner: Box::new(s_int()), names: Box::new(SchemaType::ref_def("miss_pn")) });
  let pn_union = SchemaType::union([s_str(), pn_unres.clone()]);
  let pn_oneof = SchemaType::from(SchemaKind::OneOf { variants: vec![s_str(), pn_unres] });
  let obj_k = cfg_val!({ "k" => 1 });
  assert_err_contains(pn_union.validate(&obj_k), "unresolved schema reference \"miss_pn\"");
  assert_err_contains(pn_union.resolve(&obj_k), "unresolved schema reference \"miss_pn\"");
  assert_err_contains(pn_oneof.validate(&obj_k), "unresolved schema reference \"miss_pn\"");
  assert_compiled_parity(&pn_union, &[cfg_val!("ok"), obj_k.clone()]);
  assert_compiled_parity(&pn_oneof, &[cfg_val!("ok"), obj_k.clone()]);

  let pn_cyc = SchemaType::defs(
    [("loop", SchemaType::ref_def("loop"))],
    SchemaType::union([s_str(), SchemaType::from(SchemaKind::PropertyNames { inner: Box::new(s_int()), names: Box::new(SchemaType::ref_def("loop")) })]),
  );
  assert_err_contains(pn_cyc.validate(&obj_k), "nesting depth exceeded");
  assert_compiled_parity(&pn_cyc, &[cfg_val!("ok"), obj_k]);

  // 7. Normal recursive Object and Array unions remain non-fatal and preserve normal dispatch
  let rec_val = SchemaType::defs(
    [(
      "val",
      SchemaType::union([
        s_int(),
        s_str(),
        SchemaType::array(SchemaType::ref_def("val")).build(),
        SchemaType::object().optional_field("child", SchemaType::ref_def("val")).field_with_default("tag", s_str(), cfg_val!("ok")).build(),
      ]),
    )],
    SchemaType::ref_def("val"),
  );
  let nested = cfg_val!({ "child" => [1, "two", { "child" => 3 }] });
  assert!(rec_val.validate(&nested).is_ok());
  let resolved = rec_val.resolve(&nested).unwrap();
  assert_eq!(resolved.get("tag"), Some(&cfg_val!("ok")));
  assert_eq!(resolved.get("child").unwrap().as_array().unwrap()[2].get("tag"), Some(&cfg_val!("ok")));
  assert_err_contains(rec_val.validate(&cfg_val!(true)), "no union variant matched a boolean");
  assert_compiled_parity(&rec_val, &[nested, cfg_val!(true), cfg_val!(null)]);
}

#[test]
fn tagged_union_depth_limit_guard_in_silent_and_non_silent_contexts() {
  let tagged = SchemaType::union(tagged_variants(4, "kind", |i| format!("v{i}"), |b, _| b.required_field("x", s_int()).field_with_default("d", s_int(), cfg_val!(1))));
  let cases = [cfg_val!(42), cfg_val!({ "x" => 1 }), cfg_val!({ "kind" => "unknown", "x" => 1 })];

  // Non-silent: tagged union directly at MAX_SCHEMA_DEPTH - 1
  for input in &cases {
    let (s, v) = wrap_arr(tagged.clone(), input.clone(), MAX_SCHEMA_DEPTH - 1);
    assert_err_contains(s.validate(&v), "nesting depth exceeded");
    assert_err_contains(s.resolve(&v), "nesting depth exceeded");
    assert_compiled_parity(&s, &[v]);
  }

  // Silent contexts at MAX_SCHEMA_DEPTH - 2 (so inner tagged union runs at MAX_SCHEMA_DEPTH - 1 in SILENT = true mode)
  let silent_wrappers = [
    SchemaType::not(tagged.clone()),
    SchemaType::conditional(tagged.clone(), Some(s_int()), Some(s_str())),
    SchemaType::union([tagged.clone(), s_str()]),
    SchemaType::from(SchemaKind::OneOf { variants: vec![tagged.clone(), s_str()] }),
  ];
  for wrapper in &silent_wrappers {
    for input in &cases {
      let (s, v) = wrap_arr(wrapper.clone(), input.clone(), MAX_SCHEMA_DEPTH - 2);
      assert_err_contains(s.validate(&v), "nesting depth exceeded");
      assert_err_contains(s.resolve(&v), "nesting depth exceeded");
      assert_compiled_parity(&s, &[v]);
    }
  }

  // One level shallower works normally without spurious MaxDepth
  let (not_ok_s, not_ok_v) = wrap_arr(SchemaType::not(tagged.clone()), cfg_val!(42), MAX_SCHEMA_DEPTH - 3);
  assert!(not_ok_s.validate(&not_ok_v).is_ok());
  assert_compiled_parity(&not_ok_s, &[not_ok_v]);
  let (u_ok_s, u_ok_v) = wrap_arr(SchemaType::union([tagged, s_str()]), cfg_val!("fallback"), MAX_SCHEMA_DEPTH - 3);
  assert!(u_ok_s.validate(&u_ok_v).is_ok());
  assert_compiled_parity(&u_ok_s, &[u_ok_v]);
}

#[test]
fn open_tuple_resolution_bounded_to_prefix_length() {
  let def_obj = SchemaType::object().required_field("a", s_int()).field_with_default("b", s_int(), cfg_val!(7)).build();

  // 1. Open tuple with prefix defaults and > 16,384 items passes both validate and resolve in O(prefix)
  let open_tup = SchemaType::tuple([def_obj.clone(), s_str()]).open().build();
  let mut items = Vec::with_capacity(20_000);
  items.push(cfg_val!({ "a" => 1 }));
  items.push(cfg_val!("head"));
  for i in 0..19_998_i64 {
    items.push(ConfigValue::Int(i));
  }
  let big_arr = ConfigValue::Array(items);
  assert!(open_tup.validate(&big_arr).is_ok());
  let resolved = open_tup.resolve(&big_arr).expect("open tuple resolve must not hit step budget on unchecked tail");
  let arr = resolved.as_array().unwrap();
  assert_eq!(arr.len(), 20_000);
  assert_eq!(arr[0], cfg_val!({ "a" => 1, "b" => 7 }));
  assert_eq!(arr[1], cfg_val!("head"));
  assert_eq!(arr[2], cfg_val!(0));
  assert_eq!(arr[19_999], cfg_val!(19_997));
  assert_compiled_parity(&open_tup, &[big_arr, cfg_val!([{ "a" => 5 }]), cfg_val!([])]);

  // 2. Tuple with rest schema still resolves defaults in tail elements
  let rest_tup = SchemaType::tuple([s_str()]).rest(def_obj.clone()).build();
  let rest_in = cfg_val!(["hdr", { "a" => 1 }, { "a" => 2 }]);
  assert_eq!(rest_tup.resolve(&rest_in).unwrap(), cfg_val!(["hdr", { "a" => 1, "b" => 7 }, { "a" => 2, "b" => 7 }]));
  assert_compiled_parity(&rest_tup, &[rest_in, cfg_val!(["hdr"])]);

  // 3. Closed tuple still rejects extra items in both validate and resolve
  let closed_tup = SchemaType::tuple([def_obj, s_str()]).closed().build();
  let extra = cfg_val!([{ "a" => 1 }, "ok", "extra"]);
  assert_err_contains(closed_tup.validate(&extra), "more than 2 items");
  assert_err_contains(closed_tup.resolve(&extra), "more than 2 items");
  assert_compiled_parity(&closed_tup, &[extra, cfg_val!([{ "a" => 1 }, "ok"])]);
}
