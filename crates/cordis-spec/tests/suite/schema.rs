use std::borrow::Cow;
use std::collections::BTreeMap;

use cordis_spec::StringCase;
use cordis_spec::schema::{Field, ObjectAdditional, SchemaError, SchemaErrorCode, SchemaKind, SchemaType, StringFormat};
use cordis_spec::value::{ConfigValue, PathSegment};

const MAX_SCHEMA_DEPTH: usize = 128;
const MAX_SCHEMA_NODES: usize = 4_096;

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
  check_cases(&SchemaType::integer_range(Some(0), Some(10)), &[cfg_val!(4), cfg_val!(4.0)], &[(cfg_val!(4.5), "expected integer")]);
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
  check_cases(&SchemaType::string().min_len(2).max_len(4), &[cfg_val!("hé")], &[(cfg_val!("🚀"), "shorter than 2 chars"), (cfg_val!("abcde"), "longer than 4 chars")]);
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
  check_cases(&s_ir(Some(1), Some(10)), &[cfg_val!(1), cfg_val!(10)], &[(cfg_val!(0), "below the minimum"), (cfg_val!(11), "above the maximum")]);
  let int_lower = s_ir(Some(0), None);
  check_cases(&int_lower, &[cfg_val!(i64::MAX)], &[(cfg_val!(-1), "below the minimum")]);
  let num_upper = SchemaType::number_range(None, Some(1.5));
  check_cases(&num_upper, &[cfg_val!(-100.25), cfg_val!(1.5)], &[(cfg_val!(1.51), "above the maximum")]);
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
fn string_format_scanners_and_schema_names() {
  assert_eq!(
    SchemaType::from(SchemaKind::Object {
      fields: BTreeMap::from([("k".into(), Field::new(SchemaType::boolean(), false))]),
      additional: ObjectAdditional::Open,
      min_properties: None,
      max_properties: None,
      dependent_required: BTreeMap::new(),
      dependent_schemas: BTreeMap::new(),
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
    (
      StringFormat::Time,
      "time",
      &["00:00:00Z", "23:59:59z", "23:59:60Z", "12:30:00.123456+05:30", "08:15:30-00:00", "08:15:30.5+00:00"],
      &["", "12:00:00", "24:00:00Z", "12:60:00Z", "12:00:61Z", "12:00:00+24:00", "12:00:00-00:60", "12:00:00.Z", "12:00:00+0500", "2024-01-01T12:00:00Z", "1:00:00Z", "12:00:00Zextra"],
    ),
    (
      StringFormat::Duration,
      "duration",
      &["P1W", "P12W", "P0W", "P1Y", "P2M", "P3D", "P1Y2M3D", "P1Y3D", "P3Y6M4DT12H30M5S", "PT1H", "PT30M", "PT5S", "PT1H30M5S", "PT1H5S", "PT0S"],
      &["", "P", "PT", "P1DT", "PW", "P1W2D", "P1WT1H", "P1Y2W", "P1D1Y", "P1Y2Y", "PT1S1H", "PT1M2M", "P1H", "PT1D", "P1", "PT1", "PT1.5S", "-P1D", "P-1D", "p1d", "P1d", "1D"],
    ),
    (
      StringFormat::JsonPointer,
      "json-pointer",
      &["", "/", "/foo", "/foo/0", "/a~1b", "/m~0n", "/~01", "/~0~1", "//a//b", "/ ", "/c%d", "/e^f", "/g|h", "/i\\j", "/k\"l", "/unicode/日本語"],
      &["foo", "a/b", "/~", "/a/b~", "/~2", "/~a", "/~~0", "~0"],
    ),
    (
      StringFormat::UriReference,
      "uri-reference",
      &[
        "", "/api/v1/health", "?q=1", "#frag", "//example.com:8080/path", "relative/path", "./foo:bar", "../a/b?x=1:2#sec:1", "https://example.com:8080/a%20b?x=1#frag", "urn:isbn:0451450523",
        "http://[::1]/path", "custom+scheme-1.0:opaque",
      ],
      &["1abc:foo", ":missing", "ht!tp://example.com", "/has space", "/bad/%2", "/bad/%ZZ", "/bad\\slash", "/a<b>c"],
    ),
  ];
  for &(fmt, name, ok_vals, bad_vals) in cases {
    assert_eq!(fmt.as_str(), name);
    assert_eq!(StringFormat::from_name(name), Some(fmt));
    let schema = SchemaType::string_format(fmt);
    assert_postcard_rt(&schema);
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
    &SchemaType::one_of(["a@b.co", "c@d.io"]).min_len(3).max_len(32).with_format(StringFormat::Email),
    &[cfg_val!("a@b.co"), cfg_val!("x@y.zz"), cfg_val!("not-an-email"), cfg_val!("ab")],
  );
}

#[test]
fn numeric_bounds_multiple_of_properties_unique_items_and_all_of() {
  let num = SchemaType::number_exclusive_range(Some(0.0), Some(10.0));
  check_cases(&num, &[cfg_val!(0.001), cfg_val!(5), cfg_val!(9.999)], &[(cfg_val!(0.0), "must be greater than 0"), (cfg_val!(0), "must be greater than 0"), (cfg_val!(10.0), "must be less than 10")]);
  assert_compiled_parity(&num, &[cfg_val!(-1.0), cfg_val!(0.0), cfg_val!(0.5), cfg_val!(10.0), cfg_val!(11.0)]);

  let tightened = SchemaType::from(SchemaKind::Number { min: Some(0.0), max: Some(10.0), exclusive_min: Some(0.0), exclusive_max: Some(10.0), multiple_of: None });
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
    SchemaType::object().required_field("y", SchemaType::string().min_len(10)).lenient().build(),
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
    SchemaType::from(SchemaKind::Object {
      fields: BTreeMap::new(),
      additional: ObjectAdditional::Schema(Box::new(s)),
      min_properties: None,
      max_properties: None,
      dependent_required: BTreeMap::new(),
      dependent_schemas: BTreeMap::new(),
    })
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
  assert_err_contains(large_enum.validate(&cfg_val!(10)), "value must be one of");
  assert!(large_enum.validate(&cfg_val!(999)).is_ok());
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
    (SchemaType::integer_range(Some(-2), Some(10)), vec![cfg_val!(0), cfg_val!(4.0), cfg_val!(-3), cfg_val!(10.5), cfg_val!(4.25), cfg_val!(f64::NAN), cfg_val!("x")]),
    (s_ir(Some(-10), Some(10)), vec![cfg_val!(-10), cfg_val!(10.0), cfg_val!(-11), cfg_val!(11), cfg_val!(2.5), cfg_val!(9_223_372_036_854_775_808.0)]),
    (one_of_64.clone(), vec![cfg_val!("opt_00"), cfg_val!("opt_63"), cfg_val!("missing"), cfg_val!(42)]),
    (SchemaType::string().min_len(2).max_len(4), vec![cfg_val!("hé"), cfg_val!("🚀"), cfg_val!("abcde")]),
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
      &SchemaType::from(SchemaKind::Object {
        fields: req_def.clone(),
        additional: addl,
        min_properties: None,
        max_properties: None,
        dependent_required: BTreeMap::new(),
        dependent_schemas: BTreeMap::new(),
      }),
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
  let strict_s = SchemaType::from(SchemaKind::Object {
    fields: f260.clone(),
    additional: ObjectAdditional::Closed,
    min_properties: None,
    max_properties: None,
    dependent_required: BTreeMap::new(),
    dependent_schemas: BTreeMap::new(),
  });
  let lenient_s = SchemaType::from(SchemaKind::Object {
    fields: f260,
    additional: ObjectAdditional::Open,
    min_properties: None,
    max_properties: None,
    dependent_required: BTreeMap::new(),
    dependent_schemas: BTreeMap::new(),
  });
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
    dependent_schemas: BTreeMap::new(),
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

  let enum256 = SchemaType::one_of((0..256).map(|i| format!("option_{i:03}"))).min_len(10).max_len(10);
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
  assert!(mut_enum.validate(&cfg_val!("m_42")).is_ok());
  assert_err_contains(mut_enum.validate(&cfg_val!("mutated_42")), "must be one of");
  if let SchemaKind::String { one_of: Some(vals), .. } = mut_enum.kind_mut() {
    vals[42] = "mutated_42".into();
  }
  assert_err_contains(mut_enum.validate(&cfg_val!("m_42")), "must be one of");
  assert!(mut_enum.validate(&cfg_val!("mutated_42")).is_ok());

  let mut mut_u = SchemaType::from(SchemaKind::Union { variants: tagged_variants(12, "tag", |i| format!("t{i:02}"), |b, _| b.required_field("x", s_int())) });
  assert!(mut_u.validate(&cfg_val!({ "tag" => "t07", "x" => 1 })).is_ok());
  if let SchemaKind::Union { variants } = mut_u.kind_mut() {
    variants[7] = SchemaType::object().required_field("tag", SchemaType::one_of(["t_new"])).required_field("x", s_int()).build();
  }
  assert_err_contains(mut_u.validate(&cfg_val!({ "tag" => "t07", "x" => 1 })), "no union variant matched");
  assert!(mut_u.validate(&cfg_val!({ "tag" => "t_new", "x" => 1 })).is_ok());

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
    assert_err_contains(u.validate(&cfg_val!({ key => format!("r{}_v15", round + 1), "n" => 0 })), "no union variant matched");
  }
  for round in 0..32 {
    let s = SchemaType::one_of((0..32).map(|i| format!("aba_{round}_{i:02}")));
    assert!(s.validate(&cfg_val!(format!("aba_{round}_31"))).is_ok());
    assert_err_contains(s.validate(&cfg_val!(format!("aba_{}_31", round + 1))), "must be one of");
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

  // Mutate matched variant to open object — kind_mut() invalidates the inline OnceLock cache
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
    assert_err_contains(b2.validate(&old_v), "must be one of");
    assert_err_contains(b2.resolve(&old_v), "must be one of");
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
  assert!(cond_in_union.validate(&cfg_val!(12)).is_ok() && cond_in_union.validate(&cfg_val!("hi")).is_ok());
  assert_err_contains(cond_in_union.validate(&cfg_val!(5)), "no union variant matched");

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
  assert_err_contains(mut_cond.validate(&cfg_val!(5)), "below the minimum 100");
  assert!(mut_cond.validate(&cfg_val!(150)).is_ok());
  assert_err_contains(mut_cond.validate(&cfg_val!("hi")), "expected boolean, got string");
  assert!(mut_cond.validate(&cfg_val!(true)).is_ok());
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

  let empty_defs = SchemaType::from(SchemaKind::Defs { defs: BTreeMap::new(), root: Box::new(s_str()) });
  assert!(empty_defs.validate(&cfg_val!("ok")).is_ok());

  let nested_defs = SchemaType::from(SchemaKind::Defs {
    defs: BTreeMap::from([("T".into(), s_str()), ("Outer".into(), SchemaType::boolean())]),
    root: Box::new(SchemaType::from(SchemaKind::Defs { defs: BTreeMap::from([("T".into(), s_int())]), root: Box::new(SchemaType::ref_def("T")) })),
  });
  assert_compiled_parity(&nested_defs, &[cfg_val!(42), cfg_val!("no")]);
  assert!(nested_defs.validate(&cfg_val!(42)).is_ok());
  assert_err_contains(nested_defs.validate(&cfg_val!("no")), "expected number, got string");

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
  for s in [&tree_schema, &list_schema, &mutual, &shared, &scoped, &ref_union] {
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
  assert_err_contains(mut_defs.validate(&cfg_val!(5)), "below the minimum 100");
  assert!(mut_defs.validate(&cfg_val!(150)).is_ok());
}

#[test]
fn cache_fingerprint_soundness_in_place_mutation_and_pointer_reuse() {
  // 1. In-place mutation of String { one_of } (>=8 entries)
  let mut s_oneof = SchemaType::one_of((0..16).map(|i| format!("old_{i:02}")));
  let old_val = cfg_val!("old_11");
  let new_val = cfg_val!("new_11");
  assert!(s_oneof.validate(&old_val).is_ok());
  assert_eq!(s_oneof.resolve(&old_val).unwrap(), old_val);
  assert_err_contains(s_oneof.validate(&new_val), "must be one of");
  if let SchemaKind::String { one_of: Some(vals), .. } = s_oneof.kind_mut() {
    for (i, v) in vals.iter_mut().enumerate() {
      *v = format!("new_{i:02}");
    }
  }
  assert_err_contains(s_oneof.validate(&old_val), "must be one of");
  assert_err_contains(s_oneof.resolve(&old_val), "must be one of");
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
  assert_err_contains(u.validate(&u_old), "no union variant matched");
  assert_err_contains(u.resolve(&u_old), "no union variant matched");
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
  assert_err_path_contains(nested.validate(&n_old), "$.inner.tag", "must be one of");
  assert_err_path_contains(nested.resolve(&n_old), "$.inner.tag", "must be one of");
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
      assert_err_contains(s.validate(&stale), "must be one of");
      assert_err_contains(s.resolve(&stale), "must be one of");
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
    assert_err_contains(b2.validate(&v1), "no union variant matched");
    assert_err_contains(b2.resolve(&v1), "no union variant matched");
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
}

#[test]
fn tagged_union_enforces_discriminator_length_and_format_constraints() {
  // 1. Two-field tagged union with min_len violated by discriminator literal
  let bad_min = SchemaType::union([
    SchemaType::object().required_field("kind", SchemaType::one_of(["a"]).min_len(4)).required_field("val", s_int()).build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["ok"])).required_field("val", s_str()).optional_field("flag", SchemaType::boolean()).with_default(cfg_val!(true)).build(),
  ]);
  assert_compiled_parity(&bad_min, &[cfg_val!({ "kind" => "a", "val" => 1 }), cfg_val!({ "kind" => "ok", "val" => "hi" })]);
  assert_err_contains(bad_min.validate(&cfg_val!({ "kind" => "a", "val" => 1 })), "no union variant matched");
  assert_err_contains(bad_min.resolve(&cfg_val!({ "kind" => "a", "val" => 1 })), "no union variant matched");
  assert_eq!(bad_min.resolve(&cfg_val!({ "kind" => "ok", "val" => "hi" })).unwrap().get("flag"), Some(&cfg_val!(true)));

  // 2. Two-field tagged union with max_len violated by discriminator literal (no defaults anywhere)
  let bad_max = SchemaType::union([
    SchemaType::object().required_field("kind", SchemaType::one_of(["long_tag"]).max_len(2)).required_field("val", s_int()).build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["b"])).required_field("val", s_str()).build(),
  ]);
  assert_compiled_parity(&bad_max, &[cfg_val!({ "kind" => "long_tag", "val" => 7 }), cfg_val!({ "kind" => "b", "val" => "x" })]);
  assert_err_contains(bad_max.validate(&cfg_val!({ "kind" => "long_tag", "val" => 7 })), "no union variant matched");
  assert_err_contains(bad_max.resolve(&cfg_val!({ "kind" => "long_tag", "val" => 7 })), "no union variant matched");
  assert!(bad_max.validate(&cfg_val!({ "kind" => "b", "val" => "x" })).is_ok());

  // 3. Two-field tagged union & oneOf with format constraint violated by discriminator literal
  let bad_fmt_variants = vec![
    SchemaType::object().required_field("kind", SchemaType::one_of(["not-an-email"]).with_format(StringFormat::Email)).required_field("val", s_int()).build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["other"])).required_field("val", s_str()).build(),
  ];
  for s in [SchemaType::union(bad_fmt_variants.clone()), SchemaType::from(SchemaKind::OneOf { variants: bad_fmt_variants })] {
    let invalid = cfg_val!({ "kind" => "not-an-email", "val" => 42 });
    let valid = cfg_val!({ "kind" => "other", "val" => "ok" });
    assert_compiled_parity(&s, &[invalid.clone(), valid.clone()]);
    assert_err_contains(s.validate(&invalid), "variant matched");
    assert_err_contains(s.resolve(&invalid), "variant matched");
    assert!(s.validate(&valid).is_ok());
  }

  // 4. Valid constrained discriminator (satisfies min_len, max_len, and format) + plain tagged union fast path
  let good_constrained = SchemaType::union([
    SchemaType::object().required_field("kind", SchemaType::one_of(["a@b.com"]).min_len(5).max_len(32).with_format(StringFormat::Email)).required_field("val", s_int()).build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["plain"])).required_field("val", s_str()).build(),
  ]);
  assert_compiled_parity(&good_constrained, &[cfg_val!({ "kind" => "a@b.com", "val" => 1 }), cfg_val!({ "kind" => "plain", "val" => "hi" }), cfg_val!({ "kind" => "a@b.com", "val" => "wrong" })]);
  assert!(good_constrained.validate(&cfg_val!({ "kind" => "a@b.com", "val" => 1 })).is_ok());
  assert!(good_constrained.validate(&cfg_val!({ "kind" => "plain", "val" => "hi" })).is_ok());
  assert_err_contains(good_constrained.validate(&cfg_val!({ "kind" => "a@b.com", "val" => "wrong" })), "no union variant matched");

  // 5. Large (>8 variants) plain tagged union fast path
  let big_union = SchemaType::union(tagged_variants(12, "type", |i| format!("v{i}"), |b, _| b.required_field("n", s_int())));
  assert_compiled_parity(&big_union, &[cfg_val!({ "type" => "v0", "n" => 1 }), cfg_val!({ "type" => "v11", "n" => 2 }), cfg_val!({ "type" => "v11", "n" => "bad" })]);
  assert!(big_union.validate(&cfg_val!({ "type" => "v11", "n" => 2 })).is_ok());
  assert_err_contains(big_union.validate(&cfg_val!({ "type" => "v11", "n" => "bad" })), "no union variant matched");
}

#[test]
fn bulk_step_budget_enforced_across_collections_and_uniqueness() {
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
  // 1. Validate and resolve >64 distinct schemas, each with its own inline OnceLock cache
  let schemas: Vec<SchemaType> =
    (0..128_i64).map(|i| SchemaType::array(SchemaType::object().required_field("id", s_ir(Some(i), Some(i))).field_with_default("tag", s_str(), cfg_val!(format!("t{i}"))).build()).build()).collect();
  for round in 0..3 {
    for (i, s) in schemas.iter().enumerate() {
      let ok = cfg_val!([{ "id" => i as i64 }]);
      let bad = cfg_val!([{ "id" => i as i64 + 1 }]);
      assert!(s.validate(&ok).is_ok(), "round {round} schema {i}");
      assert_err_path_contains(s.validate(&bad), "$[0].id", "above the maximum");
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
  assert_err_path_contains(subtle.validate(&cfg_val!([10])), "$[0]", "below the minimum 11");
  assert!(subtle.validate(&cfg_val!([11])).is_ok());
}

#[test]
fn inline_oncelock_cache_invalidation_mutators_and_concurrency() {
  fn assert_send_sync<T: Send + Sync>() {}
  assert_send_sync::<SchemaType>();
  assert!(size_of::<std::sync::OnceLock<Box<cordis_spec::CompiledSchema>>>() <= 16);

  // Builder mutators directly on a warmed SchemaType (without cloning) must invalidate the inline cache
  let warmed = SchemaType::object().required_field("a", s_ir(Some(0), Some(10))).required_field("b", s_str()).build();
  assert!(warmed.validate(&cfg_val!({ "a" => 5, "b" => "ok" })).is_ok());
  assert_err_path_contains(warmed.validate(&cfg_val!({ "a" => 5 })), "$", "missing required field \"b\"");
  let partial = warmed.partial();
  assert!(partial.validate(&cfg_val!({ "a" => 5 })).is_ok());

  let warmed2 = SchemaType::object().required_field("a", s_ir(Some(0), Some(10))).required_field("b", s_str()).build();
  assert!(warmed2.validate(&cfg_val!({ "a" => 5, "b" => "ok" })).is_ok());
  let picked = warmed2.pick(["a"]);
  assert!(picked.validate(&cfg_val!({ "a" => 5 })).is_ok());
  assert_err_path_contains(picked.validate(&cfg_val!({ "a" => 5, "b" => "ok" })), "$", "unknown field \"b\"");

  let warmed3 = SchemaType::object().required_field("a", s_ir(Some(0), Some(10))).required_field("b", s_str()).build();
  assert!(warmed3.validate(&cfg_val!({ "a" => 5, "b" => "ok" })).is_ok());
  let extended = warmed3.extend([("c", Field::new(SchemaType::boolean(), true))]);
  assert_err_path_contains(extended.validate(&cfg_val!({ "a" => 5, "b" => "ok" })), "$", "missing required field \"c\"");
  assert!(extended.validate(&cfg_val!({ "a" => 5, "b" => "ok", "c" => true })).is_ok());

  let email = SchemaType::string();
  assert!(email.validate(&cfg_val!("not-an-email")).is_ok());
  let email = email.with_format(StringFormat::Email);
  assert_err_contains(email.validate(&cfg_val!("not-an-email")), "email");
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
        assert_err_path_contains(s.validate(&bad), "$.id", "above the maximum");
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
  assert_err_contains(not_int.validate(&cfg_val!(42)), "value matched negated schema");
  for ok in [cfg_val!("hello"), cfg_val!(true), cfg_val!(null), cfg_val!([]), cfg_val!({})] {
    assert!(not_int.validate(&ok).is_ok());
    assert_eq!(not_int.resolve(&ok).unwrap(), ok);
  }
  assert_compiled_parity(&not_int, &[cfg_val!(42), cfg_val!("hello"), cfg_val!(true), cfg_val!(null)]);

  // 2. Object negation
  let not_forbidden = SchemaType::not(SchemaType::object().required_field("forbidden", s_str()).build());
  assert_err_contains(not_forbidden.validate(&cfg_val!({ "forbidden" => "secret" })), "value matched negated schema");
  assert!(not_forbidden.validate(&cfg_val!({ "forbidden" => 123 })).is_ok());
  assert!(not_forbidden.validate(&cfg_val!({ "allowed" => "ok" })).is_ok());
  assert!(not_forbidden.validate(&cfg_val!(7)).is_ok());
  assert_compiled_parity(&not_forbidden, &[cfg_val!({ "forbidden" => "secret" }), cfg_val!({ "allowed" => "ok" }), cfg_val!(7)]);

  // 3. Double negation
  let double_not = SchemaType::not(SchemaType::not(s_int()));
  assert!(double_not.validate(&cfg_val!(99)).is_ok());
  assert_err_contains(double_not.validate(&cfg_val!("nope")), "value matched negated schema");
  assert_compiled_parity(&double_not, &[cfg_val!(99), cfg_val!("nope")]);

  // 4. Not inside Union, OneOf, AllOf, and Defs/Ref
  let union_not = SchemaType::union([SchemaType::not(s_str()), SchemaType::literal("ok")]);
  assert!(union_not.validate(&cfg_val!(123)).is_ok());
  assert!(union_not.validate(&cfg_val!(true)).is_ok());
  assert!(union_not.validate(&cfg_val!("ok")).is_ok());
  assert_err_contains(union_not.validate(&cfg_val!("bad")), "no union variant matched");
  assert_compiled_parity(&union_not, &[cfg_val!(123), cfg_val!("ok"), cfg_val!("bad")]);

  let oneof_not = SchemaType::from(SchemaKind::OneOf { variants: vec![SchemaType::not(s_int()), s_str()] });
  assert!(oneof_not.validate(&cfg_val!(true)).is_ok());
  assert_err_contains(oneof_not.validate(&cfg_val!("hi")), "more than one oneOf variant");
  assert_err_contains(oneof_not.validate(&cfg_val!(42)), "no union variant matched");
  assert_compiled_parity(&oneof_not, &[cfg_val!(true), cfg_val!("hi"), cfg_val!(42)]);

  let allof_not = SchemaType::all_of([s_str(), SchemaType::not(SchemaType::literal("admin"))]);
  assert!(allof_not.validate(&cfg_val!("user")).is_ok());
  assert_err_contains(allof_not.validate(&cfg_val!("admin")), "value matched negated schema");
  assert_err_contains(allof_not.validate(&cfg_val!(1)), "expected string, got number");
  assert_compiled_parity(&allof_not, &[cfg_val!("user"), cfg_val!("admin"), cfg_val!(1)]);

  let ref_not = SchemaType::defs([("blocked", SchemaType::literal("blocked"))], SchemaType::not(SchemaType::ref_def("blocked")));
  assert!(ref_not.validate(&cfg_val!("allowed")).is_ok());
  assert_err_contains(ref_not.validate(&cfg_val!("blocked")), "value matched negated schema");
  assert_compiled_parity(&ref_not, &[cfg_val!("allowed"), cfg_val!("blocked")]);

  // 6. Serde round-trip
  let bytes = postcard::to_allocvec(&allof_not).unwrap();
  let decoded: SchemaType = postcard::from_bytes(&bytes).unwrap();
  assert_eq!(decoded, allof_not);
  assert!(decoded.validate(&cfg_val!("user")).is_ok());
  assert_err_contains(decoded.validate(&cfg_val!("admin")), "value matched negated schema");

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
  assert_err_contains(cond_ok.validate(&cfg_val!(5)), "below the minimum 10");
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
  assert_err_contains(has_pos.validate(&cfg_val!([])), "fewer than 1 matching items");
  assert_err_contains(has_pos.validate(&cfg_val!([1, 2, 3])), "fewer than 1 matching items");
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
  assert_err_contains(tup_contains.validate(&cfg_val!(["hdr", 10, 20])), "fewer than 1 matching items");
  assert!(tup_contains.validate(&cfg_val!(["hdr", 10, 55])).is_ok());
  assert!(tup_contains.validate(&cfg_val!(["hdr", 55, 60])).is_ok());
  assert_err_contains(tup_contains.validate(&cfg_val!(["hdr", 55, 60, 70])), "more than 2 matching items");
  assert_compiled_parity(&tup_contains, &[cfg_val!(["hdr", 10]), cfg_val!(["hdr", 55]), cfg_val!(["hdr", 55, 60, 70])]);

  // 8. resolve() evaluates contains AFTER item default resolution (Array and Tuple)
  let item_with_def = SchemaType::object().required_field("name", s_str()).field_with_default("role", s_str(), cfg_val!("admin")).build();
  let is_admin = SchemaType::object().required_field("role", SchemaType::literal("admin")).lenient().build();
  let arr_res = SchemaType::array(item_with_def.clone()).contains(is_admin.clone()).min_contains(1).build();
  let raw_input = cfg_val!([{ "name" => "alice" }]);
  assert_err_contains(arr_res.validate(&raw_input), "fewer than 1 matching items");
  let resolved = arr_res.resolve(&raw_input).unwrap();
  assert_eq!(resolved, cfg_val!([{ "name" => "alice", "role" => "admin" }]));
  assert_compiled_parity(&arr_res, std::slice::from_ref(&raw_input));

  let tup_res = SchemaType::tuple([item_with_def]).contains(is_admin).min_contains(1).build();
  assert_err_contains(tup_res.validate(&raw_input), "fewer than 1 matching items");
  assert_eq!(tup_res.resolve(&raw_input).unwrap(), cfg_val!([{ "name" => "alice", "role" => "admin" }]));
  assert_compiled_parity(&tup_res, std::slice::from_ref(&raw_input));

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

#[test]
fn string_affix_constraints_validation_unicode_serde_and_tagged_unions() {
  // 1. Individual starts_with, ends_with, contains constraints + fast-path parity
  let pfx = SchemaType::string().starts_with("https://");
  assert!(pfx.validate(&cfg_val!("https://example.com")).is_ok());
  assert_err_contains(pfx.validate(&cfg_val!("http://example.com")), "must start with");
  assert_compiled_parity(&pfx, &[cfg_val!("https://example.com"), cfg_val!("http://example.com"), cfg_val!(""), cfg_val!(42)]);

  let sfx = SchemaType::string().ends_with(".wasm");
  assert!(sfx.validate(&cfg_val!("plugin.wasm")).is_ok());
  assert_err_contains(sfx.validate(&cfg_val!("plugin.js")), "must end with");
  assert_compiled_parity(&sfx, &[cfg_val!("plugin.wasm"), cfg_val!("plugin.js"), cfg_val!("")]);

  let sub = SchemaType::string().contains("://");
  assert!(sub.validate(&cfg_val!("https://cordis.dev")).is_ok());
  assert_err_contains(sub.validate(&cfg_val!("cordis.dev")), "must contain");
  assert_compiled_parity(&sub, &[cfg_val!("https://cordis.dev"), cfg_val!("cordis.dev"), cfg_val!("")]);

  // 2. Empty affixes are always satisfied
  let empty_affix = SchemaType::string().starts_with("").ends_with("").contains("");
  assert!(empty_affix.validate(&cfg_val!("")).is_ok());
  assert!(empty_affix.validate(&cfg_val!("anything")).is_ok());
  assert_compiled_parity(&empty_affix, &[cfg_val!(""), cfg_val!("anything")]);

  // 3. Unicode / multi-byte UTF-8 affixes
  let uni = SchemaType::string().starts_with("🚀-").ends_with("-日本語").contains("café");
  assert!(uni.validate(&cfg_val!("🚀-café-日本語")).is_ok());
  assert_err_contains(uni.validate(&cfg_val!("🚀-cafe-日本語")), "must contain");
  assert_err_contains(uni.validate(&cfg_val!("x-café-日本語")), "must start with");
  assert_err_contains(uni.validate(&cfg_val!("🚀-café-en")), "must end with");
  assert_compiled_parity(&uni, &[cfg_val!("🚀-café-日本語"), cfg_val!("🚀-cafe-日本語"), cfg_val!("x-café-日本語"), cfg_val!("🚀-café-en")]);

  // 4. Combined with min_len, max_len, format, and one_of
  let combined = SchemaType::one_of(["https://api.cordis.dev/v1.json", "http://legacy.cordis.dev/v1.json"])
    .min_len(10)
    .max_len(40)
    .with_format(StringFormat::Uri)
    .starts_with("https://")
    .ends_with(".json")
    .contains("cordis.dev");
  assert!(combined.validate(&cfg_val!("https://api.cordis.dev/v1.json")).is_ok());
  assert_err_contains(combined.validate(&cfg_val!("http://legacy.cordis.dev/v1.json")), "must start with");
  assert_err_contains(combined.validate(&cfg_val!("https://other.cordis.dev/v1.json")), "value must be one of");
  assert_compiled_parity(&combined, &[cfg_val!("https://api.cordis.dev/v1.json"), cfg_val!("http://legacy.cordis.dev/v1.json"), cfg_val!("https://other.cordis.dev/v1.json")]);

  // 5. Postcard round-trip preserves affix fields
  assert_postcard_rt(&uni);
  assert_postcard_rt(&combined);

  // 6. Calling affix mutators on non-string schemas is a no-op
  assert_eq!(SchemaType::boolean().starts_with("a").ends_with("b").contains("c"), SchemaType::boolean());

  // 7. Tagged union dispatch checks affix constraints on discriminator literals
  let bad_pfx_union = SchemaType::union([
    SchemaType::object().required_field("kind", SchemaType::one_of(["alpha"]).starts_with("beta")).required_field("val", s_int()).build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["ok"]).starts_with("o").ends_with("k").contains("o")).required_field("val", s_str()).build(),
  ]);
  assert_err_contains(bad_pfx_union.validate(&cfg_val!({ "kind" => "alpha", "val" => 1 })), "no union variant matched");
  assert_err_contains(bad_pfx_union.resolve(&cfg_val!({ "kind" => "alpha", "val" => 1 })), "no union variant matched");
  assert!(bad_pfx_union.validate(&cfg_val!({ "kind" => "ok", "val" => "hi" })).is_ok());
  assert_compiled_parity(&bad_pfx_union, &[cfg_val!({ "kind" => "alpha", "val" => 1 }), cfg_val!({ "kind" => "ok", "val" => "hi" }), cfg_val!({ "kind" => "ok", "val" => 9 })]);
}

#[test]
fn linear_compile_forward_and_reverse_4096_ref_chains() {
  // 1. Forward 4,080-node Defs/Ref chain with default at tail (O(V+E) propagate_has_defaults)
  let mut fwd_long: Vec<(String, SchemaType)> = (0..4_080).map(|i| (format!("d{i:04}"), SchemaType::ref_def(format!("d{:04}", i + 1)))).collect();
  fwd_long.push(("d4080".into(), SchemaType::object().field_with_default("x", s_int(), cfg_val!(7)).build()));
  let fwd_long_schema = SchemaType::defs(fwd_long, SchemaType::ref_def("d0000"));
  let fwd_long_compiled = fwd_long_schema.compile();
  assert_err_contains(fwd_long_compiled.validate(&cfg_val!({})), "nesting depth exceeded");
  assert_err_contains(fwd_long_compiled.resolve(&cfg_val!({})), "nesting depth exceeded");

  // Forward chain within MAX_SCHEMA_DEPTH verifies exact has_defaults propagation to root
  let mut fwd_ok: Vec<(String, SchemaType)> = (0..60).map(|i| (format!("d{i:04}"), SchemaType::ref_def(format!("d{:04}", i + 1)))).collect();
  fwd_ok.push(("d0060".into(), SchemaType::object().field_with_default("x", s_int(), cfg_val!(7)).build()));
  let fwd_ok_schema = SchemaType::defs(fwd_ok, SchemaType::ref_def("d0000"));
  assert_eq!(fwd_ok_schema.resolve(&cfg_val!({})).unwrap(), cfg_val!({ "x" => 7 }));
  assert_compiled_parity(&fwd_ok_schema, &[cfg_val!({}), cfg_val!({ "x" => 9 })]);

  // 2. Reverse 4,080-node Defs/Ref chain inside Union (O(V+E) compute_union_kind_masks + MASK_FATAL)
  let mut rev_long = Vec::with_capacity(4_081);
  rev_long.push(("d0000".into(), s_int()));
  for i in 1..=4_080 {
    rev_long.push((format!("d{i:04}"), SchemaType::ref_def(format!("d{:04}", i - 1))));
  }
  let rev_long_schema = SchemaType::defs(rev_long, SchemaType::union([s_str(), SchemaType::ref_def("d4080")]));
  let rev_long_compiled = rev_long_schema.compile();
  assert!(rev_long_compiled.validate(&cfg_val!("ok")).is_ok());
  assert_err_contains(rev_long_compiled.validate(&cfg_val!(true)), "nesting depth exceeded");
  assert_err_contains(rev_long_compiled.resolve(&cfg_val!(true)), "nesting depth exceeded");
  assert_compiled_parity(&rev_long_schema, &[cfg_val!("ok"), cfg_val!(true)]);

  // Reverse chain within MAX_SCHEMA_DEPTH preserves exact non-fatal kind mask dispatch
  let mut rev_ok = Vec::with_capacity(61);
  rev_ok.push(("d0000".into(), s_int()));
  for i in 1..=60 {
    rev_ok.push((format!("d{i:04}"), SchemaType::ref_def(format!("d{:04}", i - 1))));
  }
  let rev_ok_schema = SchemaType::defs(rev_ok, SchemaType::union([s_str(), SchemaType::ref_def("d0060")]));
  assert!(rev_ok_schema.validate(&cfg_val!("ok")).is_ok());
  assert!(rev_ok_schema.validate(&cfg_val!(42)).is_ok());
  assert_err_contains(rev_ok_schema.validate(&cfg_val!(true)), "no union variant matched a boolean");
  assert_compiled_parity(&rev_ok_schema, &[cfg_val!("ok"), cfg_val!(42), cfg_val!(true)]);

  // 3. 4,080-node cyclic Defs/Ref ring (single large Tarjan SCC) inside Union and OneOf
  let ring_defs = || (0..4_080usize).map(|i| (format!("r{i:04}"), SchemaType::ref_def(format!("r{:04}", (i + 1) % 4_080)))).collect::<Vec<_>>();
  let ring_union = SchemaType::defs(ring_defs(), SchemaType::union([s_str(), SchemaType::ref_def("r0000")]));
  let ring_oneof = SchemaType::defs(ring_defs(), SchemaType::from(SchemaKind::OneOf { variants: vec![s_str(), SchemaType::ref_def("r0000")] }));
  assert!(ring_union.validate(&cfg_val!("ok")).is_ok());
  assert_err_contains(ring_union.validate(&cfg_val!(42)), "nesting depth exceeded");
  assert_err_contains(ring_oneof.validate(&cfg_val!("ok")), "nesting depth exceeded");
  assert_compiled_parity(&ring_union, &[cfg_val!("ok"), cfg_val!(42)]);
  assert_compiled_parity(&ring_oneof, &[cfg_val!("ok"), cfg_val!(42)]);

  // 4. Compound has_defaults propagation across Optional, Tuple, AllOf, Conditional, Union, Object
  let compound = SchemaType::defs(
    [
      ("a_root", SchemaType::ref_def("b_opt")),
      ("b_opt", SchemaType::ref_def("c_cond").optional()),
      ("c_cond", SchemaType::conditional(SchemaType::boolean(), Some(SchemaType::boolean()), Some(SchemaType::ref_def("d_all")))),
      ("d_all", SchemaType::all_of([SchemaType::ref_def("e_tuple")])),
      ("e_tuple", SchemaType::tuple([SchemaType::ref_def("f_union")]).build()),
      ("f_union", SchemaType::union([s_str(), SchemaType::ref_def("g_obj")])),
      ("g_obj", SchemaType::object().field_with_default("k", s_int(), cfg_val!(99)).build()),
    ],
    SchemaType::ref_def("a_root"),
  );
  assert_eq!(compound.resolve(&cfg_val!([{}])).unwrap(), cfg_val!([{ "k" => 99 }]));
  assert_compiled_parity(&compound, &[cfg_val!(null), cfg_val!([{}]), cfg_val!(["s"])]);
}

#[test]
fn shared_compile_budget_across_2000_defaults() {
  // 1. 2,000 leaf defaults compile quickly and resolve completely
  let mut leaf_obj = SchemaType::object();
  for i in 0..2_000usize {
    leaf_obj = leaf_obj.field_with_default(&format!("f{i:04}"), s_int(), cfg_val!(i as i64));
  }
  let leaf_schema = leaf_obj.build();
  let leaf_resolved = leaf_schema.resolve(&cfg_val!({})).unwrap();
  assert_eq!(leaf_resolved.as_object().unwrap().len(), 2_000);
  assert_eq!(leaf_resolved.get("f0000"), Some(&cfg_val!(0)));
  assert_eq!(leaf_resolved.get("f1999"), Some(&cfg_val!(1999)));

  // 2. 2,000 expensive non-leaf defaults share a single compile-time step budget
  let mut dag_defs = Vec::with_capacity(65);
  for i in 0..32usize {
    let next = format!("n{i:02}_next");
    dag_defs.push((format!("n{i:02}"), SchemaType::union([SchemaType::ref_def(&next), SchemaType::ref_def(&next)])));
    dag_defs.push((next, SchemaType::ref_def(format!("n{:02}", i + 1))));
  }
  dag_defs.push(("n32".into(), s_ir(Some(10), Some(20))));
  let mut exp_obj = SchemaType::object();
  for i in 0..2_000usize {
    exp_obj = exp_obj.field_with_default(&format!("f{i:04}"), SchemaType::ref_def("n00"), cfg_val!(0));
  }
  let exp_schema = SchemaType::defs(dag_defs.clone(), exp_obj.build());
  let exp_compiled = exp_schema.compile();
  assert!(exp_compiled.validate(&cfg_val!({})).is_ok());
  assert_err_contains(exp_compiled.resolve(&cfg_val!({})), "step budget exceeded");

  // 3. When compile-time budget is exhausted by one default, remaining non-leaf defaults stay
  // uncached (depth 0) and still evaluate lazily and accurately at runtime under MAX_EVAL_STEPS
  dag_defs.push(("inner".into(), SchemaType::object().field_with_default("x", s_int(), cfg_val!(42)).build()));
  let mut mixed_obj = SchemaType::object();
  for i in 0..1_999usize {
    mixed_obj = mixed_obj.field_with_default(&format!("f{i:04}"), SchemaType::ref_def("inner"), cfg_val!({}));
  }
  // f1999 is pre-evaluated first (reverse order) and exhausts the shared compile-time step budget
  mixed_obj = mixed_obj.field_with_default("f1999", SchemaType::ref_def("n00"), cfg_val!(0));
  let mixed_schema = SchemaType::defs(dag_defs, mixed_obj.build());
  let mixed_compiled = mixed_schema.compile();
  // Provide f1999 explicitly (valid value 15) and most fields, leaving f0000..f0004 omitted
  let mut input_entries: Vec<(String, ConfigValue)> = (5..1_999usize).map(|i| (format!("f{i:04}"), cfg_val!({ "x" => i as i64 }))).collect();
  input_entries.push(("f1999".into(), cfg_val!(15)));
  let input = ConfigValue::object(input_entries);
  let resolved = mixed_compiled.resolve(&input).unwrap();
  for i in 0..5usize {
    assert_eq!(resolved.get(&format!("f{i:04}")), Some(&cfg_val!({ "x" => 42 })));
  }
  assert_eq!(resolved.get("f1999"), Some(&cfg_val!(15)));
  assert_compiled_parity(&mixed_schema, &[input]);
}

#[test]
fn union_kind_masks_propagate_nested_object_and_tuple_fatals() {
  let missing = || SchemaType::ref_def("missing");
  let assert_fatal = |schema: &SchemaType, val: &ConfigValue, ok_val: &ConfigValue, needle: &str| {
    assert_err_contains(schema.validate(val), needle);
    assert_err_contains(schema.resolve(val), needle);
    assert!(schema.validate(ok_val).is_ok());
    assert_compiled_parity(schema, &[val.clone(), ok_val.clone()]);
  };

  // 1. AllOf wrapping Object (field + additional) with UnresolvedRef inside Union
  let obj_field = SchemaType::object().required_field("a", missing()).build();
  let obj_addl = SchemaType::object().catchall(missing()).build();
  assert_fatal(&SchemaType::union([SchemaType::all_of([obj_field.clone(), s_str()]), s_int()]), &cfg_val!({ "a" => 1 }), &cfg_val!(7), "unresolved schema reference \"missing\"");
  assert_fatal(&SchemaType::union([SchemaType::all_of([obj_addl.clone(), s_str()]), s_int()]), &cfg_val!({ "extra" => 1 }), &cfg_val!(7), "unresolved schema reference \"missing\"");

  // 2. Conditional wrapping Object (field + additional) with UnresolvedRef inside Union
  let cond_obj_field = SchemaType::union([SchemaType::conditional(obj_field, Some(s_str()), Some(s_int())), SchemaType::boolean()]);
  let cond_obj_addl = SchemaType::union([SchemaType::conditional(obj_addl, Some(s_str()), Some(s_int())), SchemaType::boolean()]);
  assert_fatal(&cond_obj_field, &cfg_val!({ "a" => 1 }), &cfg_val!(true), "unresolved schema reference \"missing\"");
  assert_fatal(&cond_obj_addl, &cfg_val!({ "extra" => 1 }), &cfg_val!(true), "unresolved schema reference \"missing\"");

  // 3. AllOf and Conditional wrapping Tuple (prefix_items, rest, contains) with UnresolvedRef inside Union
  let tup_prefix = SchemaType::tuple([missing()]).build();
  let tup_rest = SchemaType::tuple([s_int()]).rest(missing()).build();
  let tup_contains = SchemaType::tuple([s_int()]).contains(missing()).build();
  for (tup, val) in [(&tup_prefix, cfg_val!([1])), (&tup_rest, cfg_val!([1, 2])), (&tup_contains, cfg_val!([1]))] {
    assert_fatal(&SchemaType::union([SchemaType::all_of([tup.clone(), s_str()]), SchemaType::boolean()]), &val, &cfg_val!(true), "unresolved schema reference \"missing\"");
    assert_fatal(&SchemaType::union([SchemaType::conditional(tup.clone(), Some(s_str()), Some(s_int())), SchemaType::boolean()]), &val, &cfg_val!(true), "unresolved schema reference \"missing\"");
  }

  // 4. Not wrapping Object with UnresolvedRef inside AllOf + Union
  let not_obj = SchemaType::union([SchemaType::all_of([SchemaType::not(SchemaType::object().required_field("a", missing()).build()), s_str()]), s_int()]);
  assert_fatal(&not_obj, &cfg_val!({ "a" => 1 }), &cfg_val!(7), "unresolved schema reference \"missing\"");

  // 5. Compile-time depth Limit inside Object and Tuple wrapped by AllOf and Conditional inside Union
  let (deep_obj, deep_obj_val) = wrap_obj(s_int(), cfg_val!(1), MAX_SCHEMA_DEPTH);
  assert_fatal(&SchemaType::union([SchemaType::all_of([deep_obj.clone(), s_str()]), s_int()]), &deep_obj_val, &cfg_val!(7), "nesting depth exceeded");
  assert_fatal(&SchemaType::union([SchemaType::conditional(deep_obj, Some(s_str()), Some(s_int())), SchemaType::boolean()]), &deep_obj_val, &cfg_val!(true), "nesting depth exceeded");

  let (deep_arr, deep_arr_val) = wrap_arr(s_int(), cfg_val!(1), MAX_SCHEMA_DEPTH);
  assert_fatal(&SchemaType::union([SchemaType::all_of([deep_arr.clone(), s_str()]), s_int()]), &deep_arr_val, &cfg_val!(7), "nesting depth exceeded");
  assert_fatal(&SchemaType::union([SchemaType::conditional(deep_arr, Some(s_str()), Some(s_int())), SchemaType::boolean()]), &deep_arr_val, &cfg_val!(true), "nesting depth exceeded");

  // 6. Valid recursive Object and Tuple unions keep O(1) kind dispatch without false fatal errors
  let rec_obj_union = SchemaType::defs(
    [("node", SchemaType::object().required_field("v", s_int()).optional_field("next", SchemaType::ref_def("node").optional()).build())],
    SchemaType::union([SchemaType::ref_def("node"), s_str()]),
  );
  let rec_obj_val = cfg_val!({ "v" => 1, "next" => { "v" => 2, "next" => null } });
  assert!(rec_obj_union.validate(&rec_obj_val).is_ok());
  assert!(rec_obj_union.validate(&cfg_val!("ok")).is_ok());
  assert_err_contains(rec_obj_union.validate(&cfg_val!(true)), "no union variant matched a boolean");
  assert_compiled_parity(&rec_obj_union, &[rec_obj_val, cfg_val!("ok"), cfg_val!(true)]);

  let rec_tup_union = SchemaType::defs([("list", SchemaType::tuple([s_int()]).rest(SchemaType::ref_def("list")).build())], SchemaType::union([SchemaType::ref_def("list"), s_str()]));
  let rec_tup_val = cfg_val!([1, [2, [3]]]);
  assert!(rec_tup_union.validate(&rec_tup_val).is_ok());
  assert!(rec_tup_union.validate(&cfg_val!("ok")).is_ok());
  assert_err_contains(rec_tup_union.validate(&cfg_val!(true)), "no union variant matched a boolean");
  assert_compiled_parity(&rec_tup_union, &[rec_tup_val, cfg_val!("ok"), cfg_val!(true)]);
}

#[test]
fn string_length_builders_min_max_and_non_empty() {
  let bounded = SchemaType::string().min_len(2).max_len(5);
  check_cases(&bounded, &[cfg_val!("ab"), cfg_val!("héllo")], &[(cfg_val!("a"), "shorter than 2 chars"), (cfg_val!("abcdef"), "longer than 5 chars")]);
  assert_compiled_parity(&bounded, &[cfg_val!(""), cfg_val!("a"), cfg_val!("ab"), cfg_val!("héllo"), cfg_val!("abcdef")]);

  let ne = SchemaType::string().non_empty();
  assert_eq!(ne, SchemaType::string().min_len(1));
  check_cases(&ne, &[cfg_val!("x"), cfg_val!("🚀")], &[(cfg_val!(""), "shorter than 1 chars")]);
  assert_compiled_parity(&ne, &[cfg_val!(""), cfg_val!("x")]);

  let chained =
    SchemaType::one_of(["https://a.example/x", "http://b.example/y"]).non_empty().min_len(12).max_len(24).with_format(StringFormat::Uri).starts_with("https://").ends_with("/x").contains("example");
  assert!(chained.validate(&cfg_val!("https://a.example/x")).is_ok());
  assert_err_contains(chained.validate(&cfg_val!("http://b.example/y")), "must start with");
  assert_compiled_parity(&chained, &[cfg_val!("https://a.example/x"), cfg_val!("http://b.example/y"), cfg_val!("short")]);

  // Overwrite behavior and inverted bounds (min_len > max_len)
  let overwritten = SchemaType::string().min_len(10).min_len(2).max_len(1).max_len(4);
  assert_eq!(overwritten, SchemaType::string().min_len(2).max_len(4));
  let inverted = SchemaType::string().min_len(5).max_len(2);
  assert_err_contains(inverted.validate(&cfg_val!("abc")), "shorter than 5 chars");
  assert_compiled_parity(&inverted, &[cfg_val!("a"), cfg_val!("abc"), cfg_val!("abcdef")]);

  // Silent no-op on non-string schemas
  for base in [SchemaType::integer(), SchemaType::boolean(), SchemaType::number(), SchemaType::object().build(), SchemaType::array(SchemaType::string()).build()] {
    assert_eq!(base.clone().min_len(3), base);
    assert_eq!(base.clone().max_len(10), base);
    assert_eq!(base.clone().non_empty(), base);
  }
}

#[test]
fn all_of_resolve_revalidates_earlier_branches_after_default_injection() {
  // 1. Strict object requiring `a` + lenient object defaulting `b: 42`
  let strict_plus_default = SchemaType::all_of([SchemaType::object().required_field("a", s_int()).build(), SchemaType::object().field_with_default("b", s_int(), cfg_val!(42)).lenient().build()]);
  let input = cfg_val!({ "a" => 1 });
  assert_err_contains(strict_plus_default.resolve(&input), "unknown field \"b\"");
  assert_compiled_parity(&strict_plus_default, &[input, cfg_val!({ "a" => 1, "b" => 42 })]);

  // 2. `Not` branch before a defaulting branch rejects violating defaults
  let not_plus_default = SchemaType::all_of([
    SchemaType::not(SchemaType::object().required_field("b", SchemaType::literal(cfg_val!(42))).lenient().build()),
    SchemaType::object().required_field("a", s_int()).field_with_default("b", s_int(), cfg_val!(42)).build(),
  ]);
  let not_in = cfg_val!({ "a" => 1 });
  assert_err_contains(not_plus_default.resolve(&not_in), "value matched negated schema");
  let not_ok = cfg_val!({ "a" => 1, "b" => 7 });
  let resolved_ok = not_plus_default.resolve(&not_ok).unwrap();
  assert!(not_plus_default.validate(&resolved_ok).is_ok());
  assert_compiled_parity(&not_plus_default, &[not_in, not_ok]);

  // 3. Valid AllOf resolution where earlier branch accepts injected default and where only branch 0 injects defaults
  let lenient_plus_default =
    SchemaType::all_of([SchemaType::object().required_field("a", s_int()).lenient().build(), SchemaType::object().field_with_default("b", s_int(), cfg_val!(42)).lenient().build()]);
  let res_lenient = lenient_plus_default.resolve(&cfg_val!({ "a" => 1 })).unwrap();
  assert_eq!(res_lenient, cfg_val!({ "a" => 1, "b" => 42 }));
  assert!(lenient_plus_default.validate(&res_lenient).is_ok());
  assert_compiled_parity(&lenient_plus_default, &[cfg_val!({ "a" => 1 }), res_lenient]);

  let branch0_default = SchemaType::all_of([
    SchemaType::object().required_field("a", s_int()).field_with_default("b", s_int(), cfg_val!(42)).build(),
    SchemaType::object().required_field("a", s_int()).required_field("b", s_int()).build(),
  ]);
  let res_b0 = branch0_default.resolve(&cfg_val!({ "a" => 1 })).unwrap();
  assert_eq!(res_b0, cfg_val!({ "a" => 1, "b" => 42 }));
  assert!(branch0_default.validate(&res_b0).is_ok());
  assert_compiled_parity(&branch0_default, &[cfg_val!({ "a" => 1 }), res_b0]);
}

#[test]
fn multiple_of_exact_i64_precision_above_2_pow_53() {
  let step_1_5 = SchemaType::number().multiple_of_f64(1.5);
  check_cases(
    &step_1_5,
    &[cfg_val!(9_007_199_254_740_993_i64), cfg_val!(-9_007_199_254_740_993_i64), cfg_val!(0)],
    &[
      (cfg_val!(9_007_199_254_740_992_i64), "9007199254740992 is not a multiple of 1.5"),
      (cfg_val!(9_007_199_254_740_994_i64), "9007199254740994 is not a multiple of 1.5"),
      (cfg_val!(-9_007_199_254_740_994_i64), "-9007199254740994 is not a multiple of 1.5"),
    ],
  );
  assert_compiled_parity(
    &step_1_5,
    &[cfg_val!(9_007_199_254_740_992_i64), cfg_val!(9_007_199_254_740_993_i64), cfg_val!(9_007_199_254_740_994_i64), cfg_val!(-9_007_199_254_740_993_i64), cfg_val!(-9_007_199_254_740_994_i64)],
  );

  let step_2_5 = SchemaType::number().multiple_of_f64(2.5);
  check_cases(
    &step_2_5,
    &[cfg_val!(9_007_199_254_740_995_i64), cfg_val!(-9_007_199_254_740_995_i64), cfg_val!(0)],
    &[(cfg_val!(9_007_199_254_741_001_i64), "9007199254741001 is not a multiple of 2.5"), (cfg_val!(-9_007_199_254_741_001_i64), "-9007199254741001 is not a multiple of 2.5")],
  );
  assert_compiled_parity(&step_2_5, &[cfg_val!(9_007_199_254_740_995_i64), cfg_val!(9_007_199_254_741_001_i64), cfg_val!(-9_007_199_254_740_995_i64), cfg_val!(-9_007_199_254_741_001_i64)]);

  // Boundary: i64::MIN with 2^63, 0 with 0.1, step >= 2^64, and subnormal step
  let step_2_63 = SchemaType::number().multiple_of_f64((1u64 << 63) as f64);
  check_cases(&step_2_63, &[cfg_val!(i64::MIN), cfg_val!(0)], &[(cfg_val!(i64::MAX), "is not a multiple of"), (cfg_val!(1), "is not a multiple of")]);
  assert_compiled_parity(&step_2_63, &[cfg_val!(i64::MIN), cfg_val!(0), cfg_val!(i64::MAX), cfg_val!(1)]);

  let step_2_64 = SchemaType::number().multiple_of_f64(18446744073709551616.0);
  check_cases(&step_2_64, &[cfg_val!(0)], &[(cfg_val!(i64::MIN), "is not a multiple of"), (cfg_val!(1), "is not a multiple of")]);
  assert_compiled_parity(&step_2_64, &[cfg_val!(0), cfg_val!(i64::MIN), cfg_val!(1)]);

  let step_tenth = SchemaType::number().multiple_of_f64(0.1);
  assert!(step_tenth.validate(&cfg_val!(0)).is_ok());
  assert!(step_tenth.validate(&cfg_val!(1)).is_ok());
  assert_compiled_parity(&step_tenth, &[cfg_val!(0), cfg_val!(1)]);

  let step_subnormal = SchemaType::number().multiple_of_f64(f64::from_bits(1));
  check_cases(&step_subnormal, &[cfg_val!(0), cfg_val!(1), cfg_val!(i64::MIN), cfg_val!(i64::MAX)], &[]);
  assert_compiled_parity(&step_subnormal, &[cfg_val!(0), cfg_val!(1), cfg_val!(i64::MIN), cfg_val!(i64::MAX)]);
}

#[test]
fn multiple_of_decimal_integers_and_float_parity() {
  for step in [0.1, 0.01, 0.05, 0.2, 0.02, 0.04, 0.001, 1e-10] {
    let s = SchemaType::number().multiple_of_f64(step);
    let ok = [cfg_val!(0), cfg_val!(1), cfg_val!(-1), cfg_val!(10), cfg_val!(-10), cfg_val!(1.0), cfg_val!(10.0), cfg_val!(i64::MAX), cfg_val!(i64::MIN)];
    check_cases(&s, &ok, &[]);
    assert_compiled_parity(&s, &ok);
  }

  let step_0_3 = SchemaType::number().multiple_of_f64(0.3);
  check_cases(
    &step_0_3,
    &[cfg_val!(0), cfg_val!(3), cfg_val!(-3), cfg_val!(9), cfg_val!(3.0), cfg_val!(9_007_199_254_740_993_i64)],
    &[
      (cfg_val!(1), "1 is not a multiple of 0.3"),
      (cfg_val!(-1), "-1 is not a multiple of 0.3"),
      (cfg_val!(2), "2 is not a multiple of 0.3"),
      (cfg_val!(10), "10 is not a multiple of 0.3"),
      (cfg_val!(9_007_199_254_740_992_i64), "9007199254740992 is not a multiple of 0.3"),
    ],
  );
  assert_compiled_parity(&step_0_3, &[cfg_val!(1), cfg_val!(3), cfg_val!(3.0), cfg_val!(1.0), cfg_val!(9_007_199_254_740_992_i64), cfg_val!(9_007_199_254_740_993_i64)]);

  for (step, ok_ints, bad_ints) in [
    (0.4, &[0_i64, 2, -2, 10][..], &[1_i64, -1, 3, 5][..]),
    (0.6, &[0, 3, -3, 6], &[1, 2, 4, 5]),
    (0.35, &[0, 7, -7, 14], &[1, 3, 5, 10]),
    (1.2, &[0, 6, -6, 12], &[1, 2, 3, 5, 10]),
    (0.08, &[0, 2, -2, 4], &[1, -1, 3]),
  ] {
    let s = SchemaType::number().multiple_of_f64(step);
    let mut all = Vec::new();
    for &n in ok_ints {
      assert!(s.validate(&cfg_val!(n)).is_ok(), "{n} should be multiple of {step}");
      assert!(s.validate(&cfg_val!(n as f64)).is_ok(), "{n}.0 should be multiple of {step}");
      all.push(cfg_val!(n));
      all.push(cfg_val!(n as f64));
    }
    for &n in bad_ints {
      assert_err_contains(s.validate(&cfg_val!(n)), &format!("{n} is not a multiple of {step}"));
      assert_err_contains(s.validate(&cfg_val!(n as f64)), "is not a multiple of");
      all.push(cfg_val!(n));
      all.push(cfg_val!(n as f64));
    }
    assert_compiled_parity(&s, &all);
  }

  let small_dyadic = SchemaType::number().multiple_of_f64(2.0_f64.powi(-50));
  check_cases(&small_dyadic, &[cfg_val!(0), cfg_val!(1), cfg_val!(-1), cfg_val!(i64::MAX), cfg_val!(i64::MIN)], &[]);
  assert_compiled_parity(&small_dyadic, &[cfg_val!(0), cfg_val!(1), cfg_val!(i64::MAX), cfg_val!(i64::MIN)]);
}

#[test]
fn dependent_schemas_draft_2020_12() {
  // 1. Trigger present vs absent, nested constraints, and error paths
  let payment = SchemaType::object()
    .optional_field("name", s_str())
    .optional_field("credit_card", s_str())
    .optional_field("billing_address", SchemaType::object().optional_field("street", s_str()).optional_field("zip", s_str()).build())
    .dependent_schema(
      "credit_card",
      SchemaType::object().lenient().required_field("billing_address", SchemaType::object().required_field("street", s_str().non_empty()).required_field("zip", s_str().min_len(5)).build()).build(),
    )
    .build();
  let root = SchemaType::object().required_field("payment", payment.clone()).build();

  let ok_no_trigger = cfg_val!({ "payment" => { "name" => "Alice" } });
  let ok_triggered = cfg_val!({ "payment" => { "credit_card" => "4111", "billing_address" => { "street" => "123 Main", "zip" => "94107" } } });
  let bad_missing = cfg_val!({ "payment" => { "credit_card" => "4111" } });
  let bad_nested_zip = cfg_val!({ "payment" => { "credit_card" => "4111", "billing_address" => { "street" => "123 Main", "zip" => "12" } } });
  assert_compiled_parity(&root, &[ok_no_trigger.clone(), ok_triggered.clone(), bad_missing.clone(), bad_nested_zip.clone()]);
  assert!(root.validate(&ok_no_trigger).is_ok());
  assert!(root.validate(&ok_triggered).is_ok());
  assert_err_path_contains(root.validate(&bad_missing), "$.payment", "missing required field \"billing_address\"");
  assert_err_path_contains(root.validate(&bad_nested_zip), "$.payment.billing_address.zip", "shorter than 5 chars");

  // 2. Multiple triggers, lenient undeclared trigger, and non-object dependent subschema (Not)
  let multi = SchemaType::object()
    .lenient()
    .dependent_schemas([
      ("tls", SchemaType::object().lenient().required_field("cert", s_str().non_empty()).field_with_default("min_version", s_str(), cfg_val!("1.3")).build()),
      ("legacy", SchemaType::not(SchemaType::object().lenient().required_field("strict_mode", SchemaType::literal(true)).build())),
    ])
    .build();
  let m_cases = [
    cfg_val!({}),
    cfg_val!({ "tls" => true, "cert" => "/etc/cert.pem" }),
    cfg_val!({ "tls" => true, "cert" => "" }),
    cfg_val!({ "legacy" => true, "strict_mode" => false }),
    cfg_val!({ "legacy" => true, "strict_mode" => true }),
  ];
  assert_compiled_parity(&multi, &m_cases);
  assert!(multi.validate(&m_cases[0]).is_ok() && multi.validate(&m_cases[1]).is_ok() && multi.validate(&m_cases[3]).is_ok());
  assert_err_path_contains(multi.validate(&m_cases[2]), "$.cert", "shorter than 1 chars");
  assert_err_path_contains(multi.validate(&m_cases[4]), "$", "value matched negated schema");
  // Default injection only when trigger is present
  assert_eq!(multi.resolve(&m_cases[0]).unwrap().get("min_version"), None);
  assert_eq!(multi.resolve(&m_cases[1]).unwrap().get("min_version"), Some(&cfg_val!("1.3")));

  // 3. Parent default injects trigger -> dependent_schema fires during resolve & respects min_properties
  let def_trigger = SchemaType::object()
    .field_with_default("mode", s_str(), cfg_val!("secure"))
    .lenient()
    .min_properties(2)
    .dependent_schema("mode", SchemaType::object().lenient().field_with_default("cipher", s_str(), cfg_val!("aes-256-gcm")).build())
    .build();
  let resolved = def_trigger.resolve(&cfg_val!({})).unwrap();
  assert_eq!((resolved.get("mode"), resolved.get("cipher")), (Some(&cfg_val!("secure")), Some(&cfg_val!("aes-256-gcm"))));
  assert_compiled_parity(&def_trigger, &[cfg_val!({})]);

  // 4. Tagged union fast-path MUST NOT bypass dependent_schemas
  let tagged = SchemaType::union([
    SchemaType::object()
      .required_field("kind", SchemaType::literal("a"))
      .required_field("x", s_int())
      .dependent_schema("x", SchemaType::object().lenient().required_field("x", s_ir(Some(10), None)).build())
      .build(),
    SchemaType::object().required_field("kind", SchemaType::literal("b")).required_field("y", s_int()).build(),
  ]);
  let t_ok = cfg_val!({ "kind" => "a", "x" => 15 });
  let t_bad = cfg_val!({ "kind" => "a", "x" => 5 });
  assert_compiled_parity(&tagged, &[t_ok.clone(), t_bad.clone()]);
  assert!(tagged.validate(&t_ok).is_ok());
  assert_err_contains(tagged.validate(&t_bad), "below the minimum 10");

  // 5. merge / pick / omit preserve and prune dependent_schemas
  let merged = SchemaType::object()
    .optional_field("a", s_int())
    .dependent_schema("a", SchemaType::object().lenient().required_field("b", s_int()).build())
    .build()
    .merge(SchemaType::object().optional_field("b", s_int()).optional_field("c", s_int()).dependent_schema("c", SchemaType::object().lenient().required_field("b", s_int()).build()).build());
  assert_err_contains(merged.validate(&cfg_val!({ "a" => 1 })), "missing required field \"b\"");
  assert_err_contains(merged.validate(&cfg_val!({ "c" => 1 })), "missing required field \"b\"");
  let picked = merged.clone().pick(["a", "b"]);
  assert!(picked.validate(&cfg_val!({ "a" => 1, "b" => 2 })).is_ok());
  assert_err_contains(picked.validate(&cfg_val!({ "a" => 1 })), "missing required field \"b\"");
  let omitted = merged.omit(["a"]);
  assert!(omitted.validate(&cfg_val!({ "b" => 2 })).is_ok());
  assert_err_contains(omitted.validate(&cfg_val!({ "c" => 1 })), "missing required field \"b\"");

  // 6. Fatal error propagation (UnresolvedRef inside dependent_schema inside Union)
  let fatal_u = SchemaType::union([SchemaType::object().optional_field("k", s_int()).dependent_schema("k", SchemaType::ref_def("missing_def")).build(), SchemaType::boolean()]);
  assert_err_contains(fatal_u.validate(&cfg_val!({ "k" => 1 })), "unresolved schema reference \"missing_def\"");
  assert_compiled_parity(&fatal_u, &[cfg_val!({ "k" => 1 }), cfg_val!(true)]);

  // 7. Postcard round-trip, serde depth guard, and kind_mut cache invalidation
  assert_postcard_rt(&payment);
  assert_postcard_rt(&multi);
  let deep_ds = (0..=MAX_SCHEMA_DEPTH).fold(SchemaType::boolean(), |acc, _| SchemaType::object().optional_field("k", s_int()).dependent_schema("k", acc).build());
  assert_eq!(postcard::to_allocvec(&deep_ds), Err(postcard::Error::SerdeSerCustom));

  let mut mut_ds = SchemaType::object().optional_field("a", s_int()).optional_field("b", s_int()).build();
  assert!(mut_ds.validate(&cfg_val!({ "a" => 1 })).is_ok());
  if let SchemaKind::Object { dependent_schemas, .. } = mut_ds.kind_mut() {
    dependent_schemas.insert("a".into(), SchemaType::object().lenient().required_field("b", s_int()).build());
  }
  assert_err_contains(mut_ds.validate(&cfg_val!({ "a" => 1 })), "missing required field \"b\"");
}

#[test]
fn precompiled_multiple_of_boundaries_and_parity() {
  // 1. Common and tiny decimal steps across zero, negatives, i64 extremes, and floats
  for (step, ok_f, bad_f) in [
    (0.01, &[0.0, -0.0, 0.01, -0.01, 1.25, -99.99][..], &[0.005, -0.005, 1.234][..]),
    (0.1, &[0.0, -0.0, 0.1, -0.3, 12.7], &[0.05, -0.15, 0.30001]),
    (0.05, &[0.0, -0.0, 0.05, -1.05, 5.0], &[0.02, -0.03, 1.01]),
    (0.0001, &[0.0, -0.0, 0.0001, -0.0003, 1.2345], &[0.00005, -0.00015]),
    (1e-10, &[0.0, -0.0, 1e-10, -5e-10, 1.0], &[5e-11, -1.5e-10]),
    (1e-15, &[0.0, -0.0, 1e-15, -3e-15], &[5e-16]),
  ] {
    let s = SchemaType::number().multiple_of_f64(step);
    let mut ok: Vec<ConfigValue> = [0_i64, 1, -1, 42, -42, i64::MIN, i64::MIN + 1, i64::MAX - 1, i64::MAX].into_iter().map(ConfigValue::Int).collect();
    ok.extend(ok_f.iter().copied().map(ConfigValue::Float));
    let bad: Vec<(ConfigValue, String)> = bad_f.iter().copied().map(|f| (ConfigValue::Float(f), format!("{f} is not a multiple of {step}"))).collect();
    let bad_refs: Vec<(ConfigValue, &str)> = bad.iter().map(|(v, m)| (v.clone(), m.as_str())).collect();
    check_cases(&s, &ok, &bad_refs);
    let all: Vec<ConfigValue> = ok.into_iter().chain(bad.into_iter().map(|(v, _)| v)).collect();
    assert_compiled_parity(&s, &all);
  }

  // 2. Integer, power-of-two, and large steps (including > 2^63 -> ZeroOnly)
  let step_1 = SchemaType::number().multiple_of_f64(1.0);
  check_cases(&step_1, &[cfg_val!(0), cfg_val!(1), cfg_val!(-1), cfg_val!(i64::MIN), cfg_val!(i64::MAX), cfg_val!(3.0), cfg_val!(-0.0)], &[(cfg_val!(0.5), "is not a multiple of 1")]);
  assert_compiled_parity(&step_1, &[cfg_val!(0), cfg_val!(i64::MIN), cfg_val!(i64::MAX), cfg_val!(0.5)]);

  let step_4 = SchemaType::number().multiple_of_f64(4.0);
  check_cases(
    &step_4,
    &[cfg_val!(0), cfg_val!(4), cfg_val!(-4), cfg_val!(i64::MIN), cfg_val!(i64::MAX - 3), cfg_val!(8.0)],
    &[(cfg_val!(2), "2 is not a multiple of 4"), (cfg_val!(-2), "-2 is not a multiple of 4"), (cfg_val!(i64::MAX), "is not a multiple of 4"), (cfg_val!(i64::MIN + 1), "is not a multiple of 4")],
  );
  assert_compiled_parity(&step_4, &[cfg_val!(i64::MIN), cfg_val!(i64::MIN + 1), cfg_val!(i64::MAX - 3), cfg_val!(i64::MAX)]);

  let step_1e18 = SchemaType::number().multiple_of_f64(1e18);
  check_cases(
    &step_1e18,
    &[cfg_val!(0), cfg_val!(1_000_000_000_000_000_000_i64), cfg_val!(-9_000_000_000_000_000_000_i64)],
    &[(cfg_val!(1), "is not a multiple of"), (cfg_val!(i64::MIN), "is not a multiple of"), (cfg_val!(i64::MAX), "is not a multiple of")],
  );
  assert_compiled_parity(&step_1e18, &[cfg_val!(0), cfg_val!(1_000_000_000_000_000_000_i64), cfg_val!(i64::MIN), cfg_val!(i64::MAX)]);

  // 3 * 2^62 = 1.5 * 2^63 > 2^63 (e_adj = 62 < 64, but m_odd << e_adj overflows i64::MIN.unsigned_abs())
  for big_step in [3.0 * (1u64 << 62) as f64, 1e20, f64::MAX] {
    let s = SchemaType::number().multiple_of_f64(big_step);
    check_cases(
      &s,
      &[cfg_val!(0), cfg_val!(0.0), cfg_val!(-0.0), cfg_val!(big_step)],
      &[(cfg_val!(1), "is not a multiple of"), (cfg_val!(-1), "is not a multiple of"), (cfg_val!(i64::MIN), "is not a multiple of"), (cfg_val!(i64::MAX), "is not a multiple of")],
    );
    assert_compiled_parity(&s, &[cfg_val!(0), cfg_val!(1), cfg_val!(i64::MIN), cfg_val!(i64::MAX), cfg_val!(big_step)]);
  }

  // 3. Non-terminating, scientific-notation, and DivOr steps (exact parity with binary + decimal divisors)
  let step_0_3 = SchemaType::number().multiple_of_f64(0.3);
  // 0.3 binary significand m_odd = 5_404_319_552_844_595 (not divisible by 3)
  let m_0_3 = (1u64 << 52) | (0.3_f64.to_bits() & ((1u64 << 52) - 1));
  let m_odd_0_3 = (m_0_3 >> m_0_3.trailing_zeros()) as i64;
  assert_ne!(m_odd_0_3 % 3, 0);
  check_cases(
    &step_0_3,
    &[cfg_val!(0), cfg_val!(3), cfg_val!(-3), cfg_val!(m_odd_0_3), cfg_val!(-m_odd_0_3), cfg_val!(0.9), cfg_val!(-0.9)],
    &[
      (cfg_val!(1), "1 is not a multiple of 0.3"),
      (cfg_val!(m_odd_0_3 + 1), "is not a multiple of 0.3"),
      (cfg_val!(i64::MIN), "is not a multiple of 0.3"),
      (cfg_val!(i64::MAX), "is not a multiple of 0.3"),
    ],
  );
  assert_compiled_parity(&step_0_3, &[cfg_val!(0), cfg_val!(3), cfg_val!(m_odd_0_3), cfg_val!(m_odd_0_3 + 1), cfg_val!(i64::MIN), cfg_val!(i64::MAX)]);

  for (step, ok_ints, bad_ints) in [
    (0.7, &[0_i64, 7, -7, 14][..], &[1_i64, -1, 3, 10][..]),
    (0.15, &[0, 3, -3, 6], &[1, -1, 2, 5]),
    (0.75, &[0, 3, -3, 9], &[1, -1, 2, 4]),
    (1.0 / 3.0, &[0], &[1, -1, 3]),
    (std::f64::consts::PI, &[0], &[1, -1, 3]),
    (1.234_567_890_123_456e-5, &[0], &[1, -1, 2]),
  ] {
    let s = SchemaType::number().multiple_of_f64(step);
    let ok: Vec<ConfigValue> = ok_ints.iter().copied().map(ConfigValue::Int).collect();
    let bad: Vec<(ConfigValue, String)> = bad_ints.iter().copied().map(|n| (ConfigValue::Int(n), format!("{n} is not a multiple of {step}"))).collect();
    let bad_refs: Vec<(ConfigValue, &str)> = bad.iter().map(|(v, m)| (v.clone(), m.as_str())).collect();
    check_cases(&s, &ok, &bad_refs);
    let all: Vec<ConfigValue> = ok.into_iter().chain(bad.into_iter().map(|(v, _)| v)).collect();
    assert_compiled_parity(&s, &all);
  }

  // 4. Subnormal steps and overflow of f / step -> infinity
  let sub1 = SchemaType::number().multiple_of_f64(f64::from_bits(1));
  check_cases(&sub1, &[cfg_val!(0), cfg_val!(1), cfg_val!(i64::MIN), cfg_val!(i64::MAX), cfg_val!(f64::MAX), cfg_val!(-f64::MAX)], &[]);
  assert_compiled_parity(&sub1, &[cfg_val!(0), cfg_val!(i64::MIN), cfg_val!(f64::MAX)]);

  // f64::from_bits(3) = 1.5e-323: m_odd = 3, p_dec = 3 -> Div(3)
  let sub3 = SchemaType::number().multiple_of_f64(f64::from_bits(3));
  check_cases(
    &sub3,
    &[cfg_val!(0), cfg_val!(3), cfg_val!(-3), cfg_val!(9), cfg_val!(f64::from_bits(6))],
    &[(cfg_val!(1), "is not a multiple of"), (cfg_val!(-2), "is not a multiple of"), (cfg_val!(i64::MAX), "is not a multiple of")],
  );
  assert_compiled_parity(&sub3, &[cfg_val!(0), cfg_val!(3), cfg_val!(1), cfg_val!(i64::MAX), cfg_val!(f64::from_bits(6))]);

  let half_min_pos = SchemaType::number().multiple_of_f64(f64::MIN_POSITIVE / 2.0);
  check_cases(&half_min_pos, &[cfg_val!(0), cfg_val!(1), cfg_val!(i64::MIN), cfg_val!(i64::MAX), cfg_val!(f64::MIN_POSITIVE)], &[]);
  assert_compiled_parity(&half_min_pos, &[cfg_val!(0), cfg_val!(i64::MIN), cfg_val!(f64::MIN_POSITIVE)]);

  // 5. Bounds + multiple_of + Integer + > 2^53 precision
  let bounded = SchemaType::number_exclusive_range(Some(-10.0), Some(10.0)).multiple_of_f64(0.05);
  check_cases(
    &bounded,
    &[cfg_val!(0), cfg_val!(5), cfg_val!(-5), cfg_val!(0.05), cfg_val!(-9.95)],
    &[(cfg_val!(-10), "must be greater than -10"), (cfg_val!(10), "must be less than 10"), (cfg_val!(0.02), "not a multiple of 0.05")],
  );
  assert_compiled_parity(&bounded, &[cfg_val!(-10), cfg_val!(-9.95), cfg_val!(0), cfg_val!(0.02), cfg_val!(10)]);

  let big_bound = SchemaType::number_range(Some(0.0), Some(9_007_199_254_740_994.0)).multiple_of_f64(1.5);
  check_cases(
    &big_bound,
    &[cfg_val!(0), cfg_val!(9_007_199_254_740_993_i64)],
    &[(cfg_val!(9_007_199_254_740_994_i64), "not a multiple of 1.5"), (cfg_val!(9_007_199_254_740_995_i64), "above the maximum")],
  );
  assert_compiled_parity(&big_bound, &[cfg_val!(9_007_199_254_740_993_i64), cfg_val!(9_007_199_254_740_994_i64), cfg_val!(9_007_199_254_740_995_i64)]);

  let int_num = SchemaType::from(SchemaKind::Integer { min: None, max: None, exclusive_min: None, exclusive_max: None, multiple_of: Some(1) });
  check_cases(&int_num, &[cfg_val!(0), cfg_val!(5), cfg_val!(5.0)], &[(cfg_val!(0.5), "expected integer, got 0.5")]);
  assert_compiled_parity(&int_num, &[cfg_val!(0), cfg_val!(5), cfg_val!(5.0), cfg_val!(0.5)]);

  // 6. Invalid multiple_of steps fail fatally with InvalidSchema before non-fatal value/bound checks
  for bad_step in [0.0, -0.0, -0.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
    let s = SchemaType::number_range(Some(0.0), Some(10.0)).multiple_of_f64(bad_step);
    for val in [cfg_val!(5), cfg_val!(5.0), cfg_val!(-1), cfg_val!(f64::NAN), cfg_val!("not a number")] {
      let err = s.validate(&val).expect_err("expected fatal InvalidSchema");
      assert_eq!(err.code, SchemaErrorCode::InvalidSchema, "expected InvalidSchema for {val:?}, got {err:?}");
      assert!(err.message.contains("invalid multipleOf"), "expected invalid multipleOf, got {err}");
    }
    assert_compiled_parity(&s, &[cfg_val!(5), cfg_val!(5.0), cfg_val!(-1), cfg_val!(f64::NAN), cfg_val!("not a number")]);
  }

  // 7. 4-field object with 0.01, 0.1, 0.05
  let obj = SchemaType::object()
    .required_field("a", SchemaType::number().multiple_of_f64(0.01))
    .required_field("b", SchemaType::number().multiple_of_f64(0.1))
    .required_field("c", SchemaType::number().multiple_of_f64(0.05))
    .required_field("d", SchemaType::number().multiple_of_f64(0.3))
    .build();
  let ok_int = cfg_val!({ "a" => 100, "b" => -20, "c" => 50, "d" => -9 });
  let ok_flt = cfg_val!({ "a" => 1.25, "b" => -2.3, "c" => 0.75, "d" => 0.9 });
  let bad_d = cfg_val!({ "a" => 100, "b" => 20, "c" => 50, "d" => 1 });
  check_cases(&obj, &[ok_int.clone(), ok_flt.clone()], &[(bad_d.clone(), "1 is not a multiple of 0.3")]);
  assert_compiled_parity(&obj, &[ok_int, ok_flt, bad_d]);
}

#[test]
fn dependent_and_conditional_schema_defaults_revalidated_during_resolve() {
  // 1. Outer field constraints (bounds, type, format) on fields injected by dependent_schemas
  let bad_bounds = SchemaType::object()
    .optional_field("a", s_int())
    .optional_field("b", s_ir(Some(10), None))
    .dependent_schema("a", SchemaType::object().lenient().field_with_default("b", s_int(), cfg_val!(3)).build())
    .build();
  assert_err_path_contains(bad_bounds.resolve(&cfg_val!({ "a" => 1 })), "$.b", "3 is below the minimum 10");
  let ok_override = cfg_val!({ "a" => 1, "b" => 20 });
  assert_eq!(bad_bounds.resolve(&ok_override).unwrap(), ok_override);
  assert_compiled_parity(&bad_bounds, &[cfg_val!({}), cfg_val!({ "a" => 1 }), ok_override]);

  let bad_fmt = SchemaType::object()
    .optional_field("a", s_int())
    .optional_field("email", s_str().with_format(StringFormat::Email))
    .dependent_schema("a", SchemaType::object().lenient().field_with_default("email", s_str(), cfg_val!("not-an-email")).build())
    .build();
  assert_err_path_contains(bad_fmt.resolve(&cfg_val!({ "a" => 1 })), "$.email", "format \"email\"");
  assert_compiled_parity(&bad_fmt, &[cfg_val!({ "a" => 1 }), cfg_val!({ "a" => 1, "email" => "a@b.co" })]);

  let ok_bounds = SchemaType::object()
    .optional_field("a", s_int())
    .optional_field("b", s_ir(Some(10), None))
    .dependent_schema("a", SchemaType::object().lenient().field_with_default("b", s_int(), cfg_val!(15)).build())
    .build();
  let res_bounds = ok_bounds.resolve(&cfg_val!({ "a" => 1 })).unwrap();
  assert_eq!(res_bounds, cfg_val!({ "a" => 1, "b" => 15 }));
  assert!(ok_bounds.validate(&res_bounds).is_ok());
  assert_compiled_parity(&ok_bounds, &[cfg_val!({ "a" => 1 }), res_bounds]);

  // 2. Outer strict mode & additionalProperties (catchall) on newly injected fields
  let strict_outer = SchemaType::object().optional_field("a", s_int()).dependent_schema("a", SchemaType::object().lenient().field_with_default("extra", s_int(), cfg_val!(1)).build()).build();
  assert_err_path_contains(strict_outer.resolve(&cfg_val!({ "a" => 1 })), "$", "unknown field \"extra\"");
  assert_compiled_parity(&strict_outer, &[cfg_val!({}), cfg_val!({ "a" => 1 })]);

  let catchall_bad =
    SchemaType::object().optional_field("a", s_int()).catchall(s_str()).dependent_schema("a", SchemaType::object().lenient().field_with_default("extra", s_int(), cfg_val!(1)).build()).build();
  assert_err_path_contains(catchall_bad.resolve(&cfg_val!({ "a" => 1 })), "$.extra", "expected string, got number");
  assert_compiled_parity(&catchall_bad, &[cfg_val!({ "a" => 1 }), cfg_val!({ "a" => 1, "extra" => "ok" })]);

  let catchall_ok = SchemaType::object()
    .optional_field("a", s_int())
    .catchall(s_str().min_len(2))
    .dependent_schema("a", SchemaType::object().lenient().field_with_default("extra", s_str(), cfg_val!("ok")).build())
    .build();
  let res_catchall = catchall_ok.resolve(&cfg_val!({ "a" => 1 })).unwrap();
  assert_eq!(res_catchall, cfg_val!({ "a" => 1, "extra" => "ok" }));
  assert!(catchall_ok.validate(&res_catchall).is_ok());
  assert_compiled_parity(&catchall_ok, &[cfg_val!({ "a" => 1 }), res_catchall]);

  // 3. dependent_required triggered by newly injected fields & satisfied by dependent_schema defaults
  let dep_req_trig = SchemaType::object()
    .lenient()
    .optional_field("a", s_int())
    .dependent_required("b", ["c"])
    .dependent_schema("a", SchemaType::object().lenient().field_with_default("b", s_int(), cfg_val!(2)).build())
    .build();
  assert_err_path_contains(dep_req_trig.resolve(&cfg_val!({ "a" => 1 })), "$", "missing required field \"c\" (required by \"b\")");
  let res_dep_req = dep_req_trig.resolve(&cfg_val!({ "a" => 1, "c" => 3 })).unwrap();
  assert_eq!(res_dep_req, cfg_val!({ "a" => 1, "c" => 3, "b" => 2 }));
  assert!(dep_req_trig.validate(&res_dep_req).is_ok());
  assert_compiled_parity(&dep_req_trig, &[cfg_val!({ "a" => 1 }), cfg_val!({ "a" => 1, "c" => 3 }), res_dep_req]);

  let dep_req_sat = SchemaType::object()
    .optional_field("a", s_int())
    .optional_field("b", s_int())
    .dependent_required("a", ["b"])
    .dependent_schema("a", SchemaType::object().lenient().field_with_default("b", s_int(), cfg_val!(42)).build())
    .build();
  let res_sat = dep_req_sat.resolve(&cfg_val!({ "a" => 1 })).unwrap();
  assert_eq!(res_sat, cfg_val!({ "a" => 1, "b" => 42 }));
  assert!(dep_req_sat.validate(&res_sat).is_ok());
  assert_compiled_parity(&dep_req_sat, &[cfg_val!({ "a" => 1 }), res_sat]);

  // 4. Peer & chained dependent_schemas: earlier branch violation, Not violation, reverse-order chain, & step budget
  let peer_bounds = SchemaType::object()
    .lenient()
    .dependent_schemas([
      ("a", SchemaType::object().lenient().optional_field("x", s_ir(Some(10), None)).build()),
      ("b", SchemaType::object().lenient().field_with_default("x", s_int(), cfg_val!(3)).build()),
    ])
    .build();
  assert_err_path_contains(peer_bounds.resolve(&cfg_val!({ "a" => 1, "b" => 1 })), "$.x", "3 is below the minimum 10");
  let res_peer_ok = peer_bounds.resolve(&cfg_val!({ "a" => 1, "b" => 1, "x" => 20 })).unwrap();
  assert!(peer_bounds.validate(&res_peer_ok).is_ok());
  assert_compiled_parity(&peer_bounds, &[cfg_val!({ "a" => 1, "b" => 1 }), res_peer_ok]);

  let peer_not = SchemaType::object()
    .lenient()
    .dependent_schemas([
      ("a", SchemaType::not(SchemaType::object().lenient().required_field("x", SchemaType::literal(cfg_val!(42))).build())),
      ("b", SchemaType::object().lenient().field_with_default("x", s_int(), cfg_val!(42)).build()),
    ])
    .build();
  assert_err_path_contains(peer_not.resolve(&cfg_val!({ "a" => 1, "b" => 1 })), "$", "value matched negated schema");
  let res_not_ok = peer_not.resolve(&cfg_val!({ "a" => 1, "b" => 1, "x" => 7 })).unwrap();
  assert!(peer_not.validate(&res_not_ok).is_ok());
  assert_compiled_parity(&peer_not, &[cfg_val!({ "a" => 1, "b" => 1 }), cfg_val!({ "a" => 1 }), res_not_ok]);

  // Reverse alphabetical chain: "c" injects "b" -> triggers "b" which injects "a" -> triggers "a" which injects "z"
  let chain_ok = SchemaType::object()
    .lenient()
    .dependent_schemas([
      ("a", SchemaType::object().lenient().field_with_default("z", s_int(), cfg_val!(4)).build()),
      ("b", SchemaType::object().lenient().field_with_default("a", s_int(), cfg_val!(2)).build()),
      ("c", SchemaType::object().lenient().field_with_default("b", s_int(), cfg_val!(3)).build()),
    ])
    .build();
  let res_chain = chain_ok.resolve(&cfg_val!({ "c" => 1 })).unwrap();
  assert_eq!(res_chain, cfg_val!({ "c" => 1, "b" => 3, "a" => 2, "z" => 4 }));
  assert!(chain_ok.validate(&res_chain).is_ok());
  assert_compiled_parity(&chain_ok, &[cfg_val!({ "c" => 1 }), res_chain]);

  // Reverse chain ending in unsatisfied earlier requirement
  let chain_bad = SchemaType::object()
    .lenient()
    .dependent_schemas([
      ("a", SchemaType::object().lenient().required_field("missing_leaf", s_int()).build()),
      ("b", SchemaType::object().lenient().field_with_default("a", s_int(), cfg_val!(2)).build()),
    ])
    .build();
  assert_err_path_contains(chain_bad.resolve(&cfg_val!({ "b" => 1 })), "$", "missing required field \"missing_leaf\"");
  assert_compiled_parity(&chain_bad, &[cfg_val!({ "b" => 1 })]);

  // Step budget bounds long reverse-ordered dependent_schemas chains
  let mut long_chain = SchemaType::object().lenient();
  for i in 0..200usize {
    let trig = format!("k{:03}", i + 1);
    let next = format!("k{:03}", i);
    long_chain = long_chain.dependent_schema(trig, SchemaType::object().lenient().field_with_default(&next, s_int(), cfg_val!(i as i64)).build());
  }
  let long_chain = long_chain.build();
  assert_err_contains(long_chain.resolve(&cfg_val!({ "k200" => 200 })), "step budget exceeded");
  assert_compiled_parity(&long_chain, &[cfg_val!({ "k200" => 200 })]);

  // 5. Union probing respects dependent_schemas revalidation failure and falls through to valid variant
  let u_plain = SchemaType::union([strict_outer.clone(), SchemaType::object().required_field("a", s_int()).build()]);
  let in_a = cfg_val!({ "a" => 1 });
  let res_u_plain = u_plain.resolve(&in_a).unwrap();
  assert_eq!(res_u_plain, in_a);
  assert!(u_plain.validate(&res_u_plain).is_ok());
  assert_compiled_parity(&u_plain, std::slice::from_ref(&in_a));

  let u_dep = SchemaType::union([
    strict_outer,
    SchemaType::object().optional_field("a", s_int()).lenient().dependent_schema("a", SchemaType::object().lenient().field_with_default("extra", s_int(), cfg_val!(9)).build()).build(),
  ]);
  let res_u_dep = u_dep.resolve(&in_a).unwrap();
  assert_eq!(res_u_dep, cfg_val!({ "a" => 1, "extra" => 9 }));
  assert!(u_dep.validate(&res_u_dep).is_ok());
  assert_compiled_parity(&u_dep, &[in_a, res_u_dep]);

  // 6. Conditional (if/then/else): else default flips `if` to true -> must satisfy `then`
  let cond_flip_bad = SchemaType::conditional(
    SchemaType::object().lenient().required_field("mode", SchemaType::literal("tls")).build(),
    Some(SchemaType::object().lenient().required_field("cert", s_str()).build()),
    Some(SchemaType::object().lenient().field_with_default("mode", s_str(), cfg_val!("tls")).build()),
  );
  assert_err_contains(cond_flip_bad.resolve(&cfg_val!({})), "missing required field \"cert\"");
  let cond_flip_ok = SchemaType::conditional(
    SchemaType::object().lenient().required_field("mode", SchemaType::literal("tls")).build(),
    Some(SchemaType::object().lenient().required_field("mode", SchemaType::literal("tls")).build()),
    Some(SchemaType::object().lenient().field_with_default("mode", s_str(), cfg_val!("tls")).build()),
  );
  let res_cond = cond_flip_ok.resolve(&cfg_val!({})).unwrap();
  assert_eq!(res_cond, cfg_val!({ "mode" => "tls" }));
  assert!(cond_flip_ok.validate(&res_cond).is_ok());
  assert_compiled_parity(&cond_flip_bad, &[cfg_val!({})]);
  assert_compiled_parity(&cond_flip_ok, &[cfg_val!({}), res_cond]);
}

#[test]
fn format_lut_boundaries_swar_json_pointer_and_fast_rule_parity() {
  // Email: all RFC special local chars, fused `..`, length boundaries (64 vs 65), dot requirement, non-ASCII
  let email = SchemaType::string_format(StringFormat::Email);
  let valid_emails = ["a@b.c", "a!#$%&'*+-/=?^_`{|}~.z@example.com", &format!("{}@example.com", "a".repeat(64)), "user.name+tag@sub-1.example-2.io"];
  let invalid_emails = [
    "",
    "@example.com",
    ".a@example.com",
    "a.@example.com",
    "a..b@example.com",
    "a...b@example.com",
    &format!("{}@example.com", "a".repeat(65)),
    "a@localhost",
    "a@-bad.com",
    "a@bad-.com",
    "a@b..c",
    "a@b.c.",
    "a b@example.com",
    "a\u{0080}@example.com",
    "é@example.com",
  ];
  for s in valid_emails {
    assert!(email.validate(&cfg_val!(s)).is_ok(), "expected valid email: {s}");
    assert_compiled_parity(&email, &[cfg_val!(s)]);
  }
  for s in invalid_emails {
    assert_err_contains(email.validate(&cfg_val!(s)), "does not match format \"email\"");
    assert_compiled_parity(&email, &[cfg_val!(s)]);
  }

  // Hostname: 63/64 label len, 253/254 total len, hyphen placement, single-label allowed
  let host = SchemaType::string_format(StringFormat::Hostname);
  let l63 = "a".repeat(63);
  let l64 = "a".repeat(64);
  let h253 = format!("{l63}.{l63}.{l63}.{}", "a".repeat(61));
  let h254 = format!("{h253}a");
  assert_eq!(h253.len(), 253);
  assert_eq!(h254.len(), 254);
  for s in ["localhost", "a-1.b-2.example", &l63, &h253] {
    assert!(host.validate(&cfg_val!(s)).is_ok(), "expected valid hostname: {s}");
  }
  for s in ["", ".", "-a", "a-", "a.-b", "a-.b", "a..b", "a.b.", &l64, &h254, "a_b.com", "a\u{00e9}.com"] {
    assert_err_contains(host.validate(&cfg_val!(s)), "does not match format \"hostname\"");
  }

  // URI & URI-Reference: RFC 3986 chars, %XX hex boundaries, scheme validation, empty hier-part
  let uri = SchemaType::string_format(StringFormat::Uri);
  let uri_ref = SchemaType::string_format(StringFormat::UriReference);
  for s in ["https://[::1]/a-b._~:@!$&'()*+,;=%00%af%AF?q=/a?b#f=/a?b", "custom+1.2-3:path", "http:", "mailto:", "urn:"] {
    assert!(uri.validate(&cfg_val!(s)).is_ok(), "expected valid uri: {s}");
    assert!(uri_ref.validate(&cfg_val!(s)).is_ok(), "expected valid uri-ref: {s}");
  }
  for s in ["1bad:foo", "http://bad space", "http://a%2", "http://a%", "http://a%zz", "http://a\u{0080}"] {
    assert_err_contains(uri.validate(&cfg_val!(s)), "does not match format \"uri\"");
  }
  for s in ["", "/relative/path?x=1&y=%20#frag", "http:", "a/b:c"] {
    assert!(uri_ref.validate(&cfg_val!(s)).is_ok(), "expected valid uri-ref: {s}");
  }
  for s in ["1bad:foo", "a b", "/bad%2", "/bad%zz", "/bad\u{00ff}"] {
    assert_err_contains(uri_ref.validate(&cfg_val!(s)), "does not match format \"uri-reference\"");
  }

  // JsonPointer: 8-byte SWAR chunk boundaries (offsets 0..24) + escapes + invalid escapes
  let jp = SchemaType::string_format(StringFormat::JsonPointer);
  for pad in 0..20usize {
    let clean = format!("/{}", "a".repeat(pad));
    let esc0 = format!("/{}~0/{}~1end", "b".repeat(pad), "c".repeat(pad));
    let bad_esc = format!("/{}~2tail", "d".repeat(pad));
    let bad_end = format!("/{}~", "e".repeat(pad));
    assert!(jp.validate(&cfg_val!(clean.as_str())).is_ok(), "clean pad={pad}");
    assert!(jp.validate(&cfg_val!(esc0.as_str())).is_ok(), "esc pad={pad}");
    assert_err_contains(jp.validate(&cfg_val!(bad_esc.as_str())), "does not match format \"json-pointer\"");
    assert_err_contains(jp.validate(&cfg_val!(bad_end.as_str())), "does not match format \"json-pointer\"");
  }
  assert!(jp.validate(&cfg_val!("")).is_ok());
  assert_err_contains(jp.validate(&cfg_val!("no-leading-slash")), "does not match format \"json-pointer\"");

  // UUID: segment boundary non-hex and dash checks
  let uuid = SchemaType::string_format(StringFormat::Uuid);
  let base_uuid = "550e8400-e29b-41d4-a716-446655440000";
  assert!(uuid.validate(&cfg_val!(base_uuid)).is_ok());
  assert!(uuid.validate(&cfg_val!("550E8400-E29B-41D4-A716-446655440000")).is_ok());
  for pos in [0, 7, 9, 12, 14, 17, 19, 22, 24, 35] {
    let mut bytes = base_uuid.as_bytes().to_vec();
    bytes[pos] = b'g';
    let s = String::from_utf8(bytes).unwrap();
    assert_err_contains(uuid.validate(&cfg_val!(s.as_str())), "does not match format \"uuid\"");
  }
  for pos in [8, 13, 18, 23] {
    let mut bytes = base_uuid.as_bytes().to_vec();
    bytes[pos] = b'0';
    let s = String::from_utf8(bytes).unwrap();
    assert_err_contains(uuid.validate(&cfg_val!(s.as_str())), "does not match format \"uuid\"");
  }

  // Combined StringRule (format + min_len + affixes) parity
  let combo = SchemaType::string_format(StringFormat::Email).min_len(6).starts_with("a").ends_with(".com");
  assert_compiled_parity(&combo, &[cfg_val!("a@b.com"), cfg_val!("a@b.c"), cfg_val!("b@a.com"), cfg_val!("a..b@c.com")]);
  assert!(combo.validate(&cfg_val!("a@b.com")).is_ok());
  assert_err_contains(combo.validate(&cfg_val!("a@b.c")), "shorter than 6");
}

#[test]
fn eval_object_fast_prefix_resume_word_boundaries_errors_and_budgets() {
  for n in [16usize, 64, 96, 256] {
    let schema = (0..n).fold(SchemaType::object(), |b, i| b.required_field(&format!("f{i:03}"), s_ir(Some(0), Some(1000)))).build();
    let compiled = schema.compile();
    let entries: Vec<(String, ConfigValue)> = (0..n).map(|i| (format!("f{i:03}"), cfg_val!(i as i64))).collect();

    // 1. Tail swap (prefix = n - 2) and word-boundary swap (prefix = 64 when n > 64)
    for swap_at in [0usize, n / 2, n - 2].into_iter().chain((n > 65).then_some(64)) {
      let mut e = entries.clone();
      e.swap(swap_at, swap_at + 1);
      let v = ConfigValue::object(e);
      assert!(compiled.validate(&v).is_ok(), "n={n} swap_at={swap_at}");
      assert_compiled_parity(&schema, &[v]);
    }

    // 2. Prefix error (j < prefix) vs post-prefix error (j >= prefix)
    let mut pre_err = entries.clone();
    pre_err.swap(n - 2, n - 1);
    pre_err[1].1 = cfg_val!(-5);
    assert_err_path_contains(compiled.validate(&ConfigValue::object(pre_err)), "$.f001", "below the minimum 0");

    let mut post_err = entries.clone();
    post_err.swap(n - 2, n - 1);
    post_err[n - 1].1 = cfg_val!(9999);
    assert_err_path_contains(compiled.validate(&ConfigValue::object(post_err)), &format!("$.f{:03}", n - 2), "above the maximum 1000");

    // 3. Unknown key replacing a required key at prefix > 0 must report missing required field before unknown field
    let mut unk = entries.clone();
    unk[n - 2].0 = "unknown_extra".into();
    let v_unk = ConfigValue::object(unk);
    assert_err_path_contains(compiled.validate(&v_unk), "$", &format!("missing required field \"f{:03}\"", n - 2));
    assert_compiled_parity(&schema, &[v_unk]);
  }

  // 4. Optional field replaced by unknown field at prefix > 0 reports unknown field
  let opt_schema = (0..16).fold(SchemaType::object(), |b, i| if i == 14 { b.optional_field(&format!("f{i:03}"), s_int()) } else { b.required_field(&format!("f{i:03}"), s_int()) }).build();
  let mut opt_entries: Vec<(String, ConfigValue)> = (0..16).map(|i| (format!("f{i:03}"), cfg_val!(i as i64))).collect();
  opt_entries[14].0 = "bogus".into();
  let opt_v = ConfigValue::object(opt_entries);
  assert_err_path_contains(opt_schema.compile().validate(&opt_v), "$", "unknown field \"bogus\"");
  assert_compiled_parity(&opt_schema, &[opt_v]);
}

#[test]
fn uri_and_uri_reference_rfc3986_structural_validation() {
  let uri = SchemaType::string_format(StringFormat::Uri);
  let uri_ref = SchemaType::string_format(StringFormat::UriReference);

  let valid_uris = [
    // Empty hier-part & scheme-only variants
    "mailto:", "urn:", "http:", "a:", "mailto:?subject=hello", "urn:#frag", "foo:?q=1#f", // Authority: userinfo, reg-name, IPv4, empty/numeric ports
    "file:///etc/hosts", "http://", "http://example.com", "http://example.com:", "http://example.com:/path", "http://example.com:8080/path", "http://:8080/path", "http://@example.com/path",
    "http://user:pass@example.com:8080/path", "http://user%20name:p%3Ass@example.com/a%2Fb", "http://127.0.0.1:3000/api", "http://sub-1.example.com/a/b//c",
    // Authority: IPv6 and IPvFuture IP-literals
    "http://[::1]/path", "http://[::1]:8080/path", "http://[::1]:/path", "http://[2001:db8::1]/", "http://[::ffff:192.0.2.128]:443/v1", "http://user:pass@[2001:db8:0:0:0:0:2:1]:8443/x",
    "http://[v1.fe80::a+en1]/path", "http://[V1aF.a-b._~:!$&'()*+,;=]:9000/path", // Queries and fragments containing '/' and '?'
    "https://example.com/p?a=1?b=2/c#frag?x=1/y", "urn:isbn:0451450523", "custom+scheme-1.0:opaque/part:with@chars",
  ];

  let invalid_both = [
    // Duplicate '#' fragment
    "http://example.com#a#b", "http://example.com/path?q=1#a#b", "mailto:#a#b", // Unbalanced brackets or brackets outside host IP-literal
    "http://[::1/path", "http://::1]/path", "http://[::1]]/path", "http://[[::1]]/path", "http://example.com/a[b", "http://example.com/a]b", "http://example.com/a[b]c", "http://example.com?a=[1]",
    "http://example.com#a[b]", "http://u[s]@example.com/", "http://ex[ample.com/", "http://example.com]/", // Invalid IP-literals
    "http://[]/", "http://[not-an-ip]/", "http://[2001:db8::1::2]/", "http://[1:2:3:4:5:6:7:8:9]/", "http://[fe80::1%25eth0]/", "http://[v.abc]/", "http://[v1.]/", "http://[v1]/",
    "http://[v1.a%20b]/", "http://[v1.a@b]/", "http://[v1g.abc]/", // Non-numeric ports and trailing garbage after IP-literal
    "http://example.com:abc/path", "http://example.com:80a/path", "http://example.com:-1/path", "http://example.com:80:90/path", "http://[::1]:abc/path", "http://[::1]:80:90/path",
    "http://[::1]extra/path",  // Multiple '@' in authority
    "http://a@b@example.com/", // Bad percent-escapes across components
    "http://user%2@example.com/", "http://user%2g@example.com/", "http://exa%2mple.com/", "http://example.com/bad%2", "http://example.com/bad%ZZ", "http://example.com/?q=%2",
    "http://example.com/#%GG", "http%3a://example.com/",
  ];

  let valid_rel_refs = [
    "", "/", "///path", "//example.com:8080/path?x=1#f", "//example.com:/path", "//[::1]:8080/path", "//[v1.fe80::a+en1]/path", "relative/path:with:colons", "a%3Ab", "foo?a:b?c/d", "foo#a:b?c/d",
    "?q=1?2#frag?3", "#frag",
  ];

  let invalid_rel_refs =
    ["//example.com:abc/path", "//[::1]:abc/path", "//[::1/path", "//[]/path", "/path#a#b", "/path/a[b", "/path/a]b", "?q=1#a#b", "#a#b", "#a[b]", "foo[bar]", "1abc:foo", ":missing"];

  let mut uri_samples = Vec::new();
  let mut ref_samples = Vec::new();

  for s in valid_uris {
    assert!(uri.validate(&cfg_val!(s)).is_ok(), "expected valid URI: {s}");
    assert!(uri_ref.validate(&cfg_val!(s)).is_ok(), "expected valid URI-Reference: {s}");
    uri_samples.push(cfg_val!(s));
    ref_samples.push(cfg_val!(s));
  }
  for s in invalid_both {
    assert_err_contains(uri.validate(&cfg_val!(s)), "does not match format \"uri\"");
    assert_err_contains(uri_ref.validate(&cfg_val!(s)), "does not match format \"uri-reference\"");
    uri_samples.push(cfg_val!(s));
    ref_samples.push(cfg_val!(s));
  }
  for s in valid_rel_refs {
    assert_err_contains(uri.validate(&cfg_val!(s)), "does not match format \"uri\"");
    assert!(uri_ref.validate(&cfg_val!(s)).is_ok(), "expected valid URI-Reference: {s}");
    uri_samples.push(cfg_val!(s));
    ref_samples.push(cfg_val!(s));
  }
  for s in invalid_rel_refs {
    assert_err_contains(uri.validate(&cfg_val!(s)), "does not match format \"uri\"");
    assert_err_contains(uri_ref.validate(&cfg_val!(s)), "does not match format \"uri-reference\"");
    uri_samples.push(cfg_val!(s));
    ref_samples.push(cfg_val!(s));
  }

  assert_compiled_parity(&uri, &uri_samples);
  assert_compiled_parity(&uri_ref, &ref_samples);
}

#[test]
fn structured_error_codes_and_path_segments() {
  let nested_schema = SchemaType::object()
    .required_field(
      "items",
      SchemaType::array(
        SchemaType::object()
          .required_field("port", s_ir(Some(1), Some(65535)))
          .required_field("name", SchemaType::string().min_len(2).max_len(8).starts_with("a").ends_with("z").contains("m"))
          .optional_field("when", SchemaType::string_format(StringFormat::Date))
          .build(),
      )
      .min_items(1)
      .max_items(3)
      .unique_items(true)
      .build(),
    )
    .dependent_required("items", ["owner"])
    .optional_field("owner", s_str())
    .build();

  let bad_port = cfg_val!({ "owner" => "ops", "items" => [{ "port" => 0, "name" => "amz" }] });
  let err = nested_schema.validate(&bad_port).unwrap_err();
  assert_eq!(err.code, SchemaErrorCode::Minimum);
  assert_eq!(err.code.as_str(), "minimum");
  assert_eq!(err.code.to_string(), "minimum");
  assert_eq!(err.path, "$.items[0].port");
  assert_eq!(err.segments, vec![PathSegment::Key("items".into()), PathSegment::Index(0), PathSegment::Key("port".into())]);
  assert_eq!(bad_port.get_path(&err.segments), Some(&cfg_val!(0)));
  assert_eq!(err.to_string(), format!("{}: {}", err.path, err.message));
  let rt: SchemaError = postcard::from_bytes(&postcard::to_allocvec(&err).unwrap()).unwrap();
  assert_eq!(rt, err);

  let cases: Vec<(SchemaType, ConfigValue, SchemaErrorCode, Vec<PathSegment>)> = vec![
    (SchemaType::boolean(), cfg_val!(1), SchemaErrorCode::TypeMismatch, vec![]),
    (SchemaType::number(), cfg_val!(f64::NAN), SchemaErrorCode::NonFiniteNumber, vec![]),
    (s_int(), cfg_val!(1.5), SchemaErrorCode::NotInteger, vec![]),
    (s_ir(Some(10), Some(20)), cfg_val!(5), SchemaErrorCode::Minimum, vec![]),
    (s_ir(Some(10), Some(20)), cfg_val!(25), SchemaErrorCode::Maximum, vec![]),
    (s_int().multiple_of_i64(5), cfg_val!(7), SchemaErrorCode::MultipleOf, vec![]),
    (s_int().multiple_of_i64(0), cfg_val!(7), SchemaErrorCode::InvalidSchema, vec![]),
    (SchemaType::string().min_len(3), cfg_val!("ab"), SchemaErrorCode::MinLength, vec![]),
    (SchemaType::string().max_len(3), cfg_val!("abcd"), SchemaErrorCode::MaxLength, vec![]),
    (SchemaType::string_format(StringFormat::Email), cfg_val!("nope"), SchemaErrorCode::Format, vec![]),
    (SchemaType::string().starts_with("pre_"), cfg_val!("abc"), SchemaErrorCode::StartsWith, vec![]),
    (SchemaType::string().ends_with("_suf"), cfg_val!("abc"), SchemaErrorCode::EndsWith, vec![]),
    (SchemaType::string().contains("mid"), cfg_val!("abc"), SchemaErrorCode::StringContains, vec![]),
    (SchemaType::literal("exact"), cfg_val!("other"), SchemaErrorCode::ConstMismatch, vec![]),
    (SchemaType::one_of(["a", "b"]), cfg_val!("c"), SchemaErrorCode::EnumMismatch, vec![]),
    (SchemaType::enum_values([cfg_val!(1), cfg_val!(2)]), cfg_val!(3), SchemaErrorCode::EnumMismatch, vec![]),
    (SchemaType::array(s_int()).min_items(2).build(), cfg_val!([1]), SchemaErrorCode::MinItems, vec![]),
    (SchemaType::array(s_int()).max_items(1).build(), cfg_val!([1, 2]), SchemaErrorCode::MaxItems, vec![]),
    (SchemaType::array(s_int()).unique_items(true).build(), cfg_val!([1, 2, 1]), SchemaErrorCode::UniqueItems, vec![PathSegment::Index(2)]),
    (SchemaType::array(s_int()).contains(SchemaType::literal(9)).build(), cfg_val!([1, 2]), SchemaErrorCode::Contains, vec![]),
    (SchemaType::object().lenient().min_properties(2).build(), cfg_val!({ "a" => 1 }), SchemaErrorCode::MinProperties, vec![]),
    (SchemaType::object().lenient().max_properties(1).build(), cfg_val!({ "a" => 1, "b" => 2 }), SchemaErrorCode::MaxProperties, vec![]),
    (SchemaType::object().required_field("req", s_int()).build(), cfg_val!({}), SchemaErrorCode::MissingRequired, vec![]),
    (SchemaType::object().optional_field("a", s_int()).build(), cfg_val!({ "extra" => 1 }), SchemaErrorCode::UnknownField, vec![]),
    (SchemaType::object().optional_field("a", s_int()).optional_field("b", s_int()).dependent_required("a", ["b"]).build(), cfg_val!({ "a" => 1 }), SchemaErrorCode::DependentRequired, vec![]),
    (SchemaType::union([s_int(), SchemaType::boolean()]), cfg_val!("x"), SchemaErrorCode::UnionNoMatch, vec![]),
    (SchemaType::from(SchemaKind::OneOf { variants: vec![s_int(), s_ir(Some(0), Some(10))] }), cfg_val!(5), SchemaErrorCode::OneOfAmbiguous, vec![]),
    (SchemaType::not(s_int()), cfg_val!(5), SchemaErrorCode::NotMatched, vec![]),
    (SchemaType::ref_def("missing"), cfg_val!(1), SchemaErrorCode::UnresolvedRef, vec![]),
  ];

  for (schema, val, expected_code, expected_segs) in cases {
    let e1 = schema.validate(&val).unwrap_err();
    let e2 = schema.compile().validate(&val).unwrap_err();
    assert_eq!(e1, e2, "compiled parity mismatch for {expected_code:?}");
    assert_eq!(e1.code, expected_code, "wrong code for {e1}");
    assert_eq!(e1.segments, expected_segs, "wrong segments for {e1}");
  }

  let (deep_s, deep_v) = wrap_obj(s_int(), cfg_val!(1), MAX_SCHEMA_DEPTH + 2);
  assert_eq!(deep_s.validate(&deep_v).unwrap_err().code, SchemaErrorCode::MaxDepthExceeded);

  let mut huge = SchemaType::object();
  for i in 0..=MAX_SCHEMA_NODES {
    huge = huge.optional_field(&format!("f{i:04}"), s_int());
  }
  assert_eq!(huge.build().validate(&cfg_val!({})).unwrap_err().code, SchemaErrorCode::MaxNodesExceeded);
}

#[test]
fn rfc3339_leap_second_validation_for_date_time_and_time() {
  let dt = SchemaType::string_format(StringFormat::DateTime);
  let tm = SchemaType::string_format(StringFormat::Time);

  let valid_times =
    ["23:59:60Z", "23:59:60z", "23:59:60.5Z", "23:59:60.123456+00:00", "23:59:60-00:00", "15:59:60-08:00", "18:29:60-05:30", "00:59:60+01:00", "01:29:60+01:30", "23:59:59Z", "12:34:59+02:00"];
  let invalid_times = [
    "12:00:60Z", "23:58:60Z", "22:59:60Z", "00:00:60Z", "00:59:60Z", "23:59:60+01:00", "23:59:60-01:00", "23:59:60+00:01", "23:59:60-00:01", "15:59:60-07:00", "00:59:60+02:00", "23:59:61Z",
    "23:59:60.Z",
  ];

  let mut dt_cases = Vec::new();
  let mut tm_cases = Vec::new();

  for t in valid_times {
    let tv = cfg_val!(t);
    let dtv = cfg_val!(format!("2024-06-30T{t}"));
    assert!(tm.validate(&tv).is_ok(), "expected valid time: {t}");
    assert!(dt.validate(&dtv).is_ok(), "expected valid date-time: 2024-06-30T{t}");
    tm_cases.push(tv);
    dt_cases.push(dtv);
  }
  for t in invalid_times {
    let tv = cfg_val!(t);
    let dtv = cfg_val!(format!("2024-06-30T{t}"));
    let te = tm.validate(&tv).unwrap_err();
    let dte = dt.validate(&dtv).unwrap_err();
    assert_eq!(te.code, SchemaErrorCode::Format, "expected format error for time: {t}");
    assert_eq!(dte.code, SchemaErrorCode::Format, "expected format error for date-time: 2024-06-30T{t}");
    tm_cases.push(tv);
    dt_cases.push(dtv);
  }

  assert_compiled_parity(&tm, &tm_cases);
  assert_compiled_parity(&dt, &dt_cases);
}

#[test]
fn bitmask_256_property_spill_boundaries() {
  for n in [255usize, 256, 257, 321] {
    let mut b = SchemaType::object();
    let mut full_entries = Vec::with_capacity(n);
    for i in 0..n {
      let k = format!("f{i:03}");
      if i == n - 1 {
        b = b.field_with_default(&k, s_int(), cfg_val!(999_i64));
      } else {
        b = b.required_field(&k, s_int());
      }
      full_entries.push((k, cfg_val!(i as i64)));
    }
    let schema = b.build();
    let compiled = schema.compile();

    // 1. In-order full object (hits eval_object_fast)
    let full = ConfigValue::object(full_entries.clone());
    assert!(compiled.validate(&full).is_ok());
    assert_eq!(compiled.resolve(&full).unwrap(), full);

    // 2. Prefix resume right at the end (swapping last two keys crosses word 3 -> word 4 at n=257)
    let mut tail_swap = full_entries.clone();
    tail_swap.swap(n - 2, n - 1);
    let v_swap = ConfigValue::object(tail_swap);
    assert!(compiled.validate(&v_swap).is_ok());

    // 3. Default injection at the last field (index 254, 255, 256, 320)
    let mut missing_last = full_entries.clone();
    missing_last.pop();
    let v_def = ConfigValue::object(missing_last);
    assert!(compiled.validate(&v_def).is_ok());
    let resolved = compiled.resolve(&v_def).unwrap();
    assert_eq!(resolved.get(&format!("f{:03}", n - 1)), Some(&cfg_val!(999_i64)));

    // 4. Missing required field at n - 2 (index 253, 254, 255, 319)
    let mut missing_req = full_entries.clone();
    missing_req.remove(n - 2);
    let v_miss = ConfigValue::object(missing_req);
    let err = compiled.validate(&v_miss).unwrap_err();
    assert_eq!(err.code, SchemaErrorCode::MissingRequired);
    assert!(err.message.contains(&format!("f{:03}", n - 2)));

    // 5. Type error at the last field preserves exact PathSegment
    let mut bad_last = full_entries.clone();
    bad_last[n - 1].1 = cfg_val!("bad");
    let v_bad = ConfigValue::object(bad_last);
    let bad_err = compiled.validate(&v_bad).unwrap_err();
    assert_eq!(bad_err.code, SchemaErrorCode::TypeMismatch);
    assert_eq!(bad_err.segments, vec![PathSegment::Key(format!("f{:03}", n - 1))]);

    assert_compiled_parity(&schema, &[full, v_swap, v_def, v_miss, v_bad]);
  }

  // Cross-word dependent_required between bit 255 (word 3) and bit 256 (word 4)
  let mut dep_b = SchemaType::object();
  let mut dep_entries = Vec::with_capacity(257);
  for i in 0..257usize {
    let k = format!("f{i:03}");
    dep_b = dep_b.optional_field(&k, s_int());
    dep_entries.push((k, cfg_val!(i as i64)));
  }
  let dep_s = dep_b.dependent_required("f255", ["f256"]).build();
  let ok_v = ConfigValue::object(dep_entries.clone());
  dep_entries.pop();
  let missing_dep_v = ConfigValue::object(dep_entries);
  assert!(dep_s.validate(&ok_v).is_ok());
  let dep_err = dep_s.validate(&missing_dep_v).unwrap_err();
  assert_eq!(dep_err.code, SchemaErrorCode::DependentRequired);
  assert!(dep_err.message.contains("f256"));
  assert_compiled_parity(&dep_s, &[ok_v, missing_dep_v]);
}

#[test]
fn step_budget_enforcement_and_unique_scratch_recovery() {
  // 1. Array just above MAX_EVAL_STEPS (16,384)
  let arr_s = SchemaType::array(s_int()).build();
  let over_arr = ConfigValue::Array(vec![cfg_val!(1); 16_385]);
  let err = arr_s.validate(&over_arr).unwrap_err();
  assert_eq!(err.code, SchemaErrorCode::StepBudgetExceeded);
  assert_compiled_parity(&arr_s, &[over_arr]);

  // 2. Map above MAX_EVAL_STEPS
  let map_s = SchemaType::map(s_int());
  let over_map = ConfigValue::object((0..16_385).map(|i| (format!("k{i:05}"), cfg_val!(i as i64))).collect::<Vec<_>>());
  let map_err = map_s.validate(&over_map).unwrap_err();
  assert_eq!(map_err.code, SchemaErrorCode::StepBudgetExceeded);
  assert_compiled_parity(&map_s, &[over_map]);

  // 3. unique_items > 8 elements (scratch table path) + budget exhaustion + recovery
  let uniq_s = SchemaType::array(s_int()).unique_items(true).build();
  let uniq_c = uniq_s.compile();
  let ok_64 = ConfigValue::Array((0..64_i64).map(ConfigValue::Int).collect());
  assert!(uniq_c.validate(&ok_64).is_ok());

  let mut dup_64: Vec<ConfigValue> = (0..64_i64).map(ConfigValue::Int).collect();
  dup_64[63] = ConfigValue::Int(17);
  let dup_err = uniq_c.validate(&ConfigValue::Array(dup_64)).unwrap_err();
  assert_eq!(dup_err.code, SchemaErrorCode::UniqueItems);
  assert_eq!(dup_err.segments, vec![PathSegment::Index(63)]);

  // Exhaust step budget inside check_unique (> 8 elements)
  let over_uniq = ConfigValue::Array((0..9_000_i64).map(ConfigValue::Int).collect());
  let uniq_budget_err = uniq_c.validate(&over_uniq).unwrap_err();
  assert_eq!(uniq_budget_err.code, SchemaErrorCode::StepBudgetExceeded);

  // Subsequent calls reuse the thread-local scratch table cleanly
  let ok_256 = ConfigValue::Array((0..256_i64).map(ConfigValue::Int).collect());
  assert!(uniq_c.validate(&ok_256).is_ok());
  let mut dup_256: Vec<ConfigValue> = (0..256_i64).map(ConfigValue::Int).collect();
  dup_256[200] = ConfigValue::Int(0);
  let dup_256_err = uniq_c.validate(&ConfigValue::Array(dup_256)).unwrap_err();
  assert_eq!(dup_256_err.code, SchemaErrorCode::UniqueItems);
  assert_eq!(dup_256_err.segments, vec![PathSegment::Index(200)]);
}

#[test]
fn tagged_union_two_field_step_accounting() {
  let u2 = SchemaType::union(vec![
    SchemaType::object().field("kind", SchemaType::one_of(["a"]), true).field("v", s_int(), true).build(),
    SchemaType::object().field("kind", SchemaType::one_of(["b"]), true).field("v", SchemaType::string(), true).build(),
  ]);
  let arr2 = SchemaType::array(u2).build();
  let item2 = cfg_val!({ "kind" => "a", "v" => 1 });
  // Each element costs 1 (array) + 1 (union) + 2 (2-field object) = 4 steps; 4_096 * 4 = 16_384.
  let ok2 = ConfigValue::Array(vec![item2.clone(); 4_096]);
  assert!(arr2.validate(&ok2).is_ok());
  let over2 = ConfigValue::Array(vec![item2; 4_097]);
  let err2 = arr2.validate(&over2).unwrap_err();
  assert_eq!(err2.code, SchemaErrorCode::StepBudgetExceeded);
  assert_compiled_parity(&arr2, &[ok2, over2]);

  let u3 = SchemaType::union(vec![
    SchemaType::object().field("kind", SchemaType::one_of(["a"]), true).field("x", s_int(), true).field("y", s_int(), true).build(),
    SchemaType::object().field("kind", SchemaType::one_of(["b"]), true).field("x", SchemaType::string(), true).field("y", SchemaType::string(), true).build(),
  ]);
  let arr3 = SchemaType::array(u3).build();
  let item3 = cfg_val!({ "kind" => "a", "x" => 1, "y" => 2 });
  // Each element costs 1 (array) + 1 (union) + 3 (3-field object) = 5 steps; 3_276 * 5 = 16_380.
  let ok3 = ConfigValue::Array(vec![item3.clone(); 3_276]);
  assert!(arr3.validate(&ok3).is_ok());
  let over3 = ConfigValue::Array(vec![item3; 3_277]);
  let err3 = arr3.validate(&over3).unwrap_err();
  assert_eq!(err3.code, SchemaErrorCode::StepBudgetExceeded);
  assert_compiled_parity(&arr3, &[ok3, over3]);
}

#[test]
fn one_of_schemas_builder() {
  let overlapping = SchemaType::one_of_schemas([s_ir(Some(0), Some(10)), s_ir(Some(5), Some(15))]);
  assert_eq!(overlapping, SchemaType::from(SchemaKind::OneOf { variants: vec![s_ir(Some(0), Some(10)), s_ir(Some(5), Some(15))] }));
  assert_eq!(overlapping.name(), "oneOf");
  check_cases(&overlapping, &[cfg_val!(2), cfg_val!(12)], &[(cfg_val!(7), "more than one"), (cfg_val!(-1), "no union variant matched"), (cfg_val!("x"), "no union variant matched")]);
  assert_eq!(overlapping.validate(&cfg_val!(7)).unwrap_err().code, SchemaErrorCode::OneOfAmbiguous);
  assert_compiled_parity(&overlapping, &[cfg_val!(-1), cfg_val!(2), cfg_val!(7), cfg_val!(12), cfg_val!(20), cfg_val!("x")]);

  let tagged = SchemaType::one_of_schemas(vec![
    SchemaType::object().required_field("kind", SchemaType::one_of(["a"])).field_with_default("v", s_int(), cfg_val!(1)).build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["b"])).required_field("s", s_str()).build(),
  ]);
  assert_eq!(tagged.resolve(&cfg_val!({ "kind" => "a" })).unwrap(), cfg_val!({ "kind" => "a", "v" => 1 }));
  assert!(tagged.validate(&cfg_val!({ "kind" => "b", "s" => "ok" })).is_ok());
  assert_err_contains(tagged.validate(&cfg_val!({ "kind" => "c" })), "no union variant matched");
  assert_compiled_parity(&tagged, &[cfg_val!({ "kind" => "a" }), cfg_val!({ "kind" => "b", "s" => "ok" }), cfg_val!({ "kind" => "c" })]);
}

#[test]
fn schema_meta_builders_transforms_and_postcard_roundtrip() {
  use cordis_spec::SchemaMeta;

  // 1. Primitive constructors remain const fn with zero meta allocated.
  static CONST_BOOL: SchemaType = SchemaType::boolean();
  static CONST_STR: SchemaType = SchemaType::string();
  static CONST_INT: SchemaType = SchemaType::integer();
  assert!(CONST_BOOL.meta().is_none() && CONST_STR.meta().is_none() && CONST_INT.meta().is_none());

  // 2. Chainable metadata builders on SchemaType.
  let annotated = SchemaType::string()
    .min_len(1)
    .title("Username")
    .describe("Primary account handle")
    .with_default_annotation(cfg_val!("guest"))
    .with_example(cfg_val!("alice"))
    .with_examples([cfg_val!("bob"), cfg_val!("charlie")])
    .deprecated()
    .read_only()
    .write_only();
  let meta = annotated.meta().expect("meta must be attached");
  assert_eq!(meta.title.as_deref(), Some("Username"));
  assert_eq!(meta.description.as_deref(), Some("Primary account handle"));
  assert_eq!(meta.default, Some(cfg_val!("guest")));
  assert_eq!(meta.examples, Some(vec![cfg_val!("alice"), cfg_val!("bob"), cfg_val!("charlie")]));
  assert_eq!(meta.deprecated, Some(true));
  assert_eq!(meta.read_only, Some(true));
  assert_eq!(meta.write_only, Some(true));

  // Empty SchemaMeta normalizes to None and compares equal to unannotated schema.
  assert_eq!(SchemaType::boolean().with_meta(SchemaMeta::default()), SchemaType::boolean());
  assert!(SchemaType::boolean().with_meta(SchemaMeta::default()).meta().is_none());

  // Clone, PartialEq, Debug preserve and distinguish meta.
  let cloned = annotated.clone();
  assert_eq!(cloned, annotated);
  assert_ne!(annotated, SchemaType::string().min_len(1));
  let dbg = format!("{annotated:?}");
  assert!(dbg.contains("SchemaType") && dbg.contains("Username"), "Debug must include meta: {dbg}");

  // 3. ObjectBuilder convenience helpers populate last field's SchemaMeta while keeping Field::default/description intact.
  let obj = SchemaType::object()
    .required_field("secret", SchemaType::string())
    .with_title("API Secret")
    .with_description("Field-level description")
    .with_example(cfg_val!("sk_live_123"))
    .write_only()
    .field_with_default("legacy_flag", SchemaType::boolean(), cfg_val!(false))
    .deprecated()
    .read_only()
    .build()
    .title("Root Config")
    .describe("Top-level object");
  assert_eq!(obj.meta().and_then(|m| m.title.as_deref()), Some("Root Config"));
  if let SchemaKind::Object { fields, .. } = obj.kind() {
    let sec = &fields["secret"];
    assert_eq!(sec.description.as_deref(), Some("Field-level description"));
    assert_eq!(sec.schema.meta().and_then(|m| m.title.as_deref()), Some("API Secret"));
    assert_eq!(sec.schema.meta().and_then(|m| m.write_only), Some(true));
    assert_eq!(sec.schema.meta().and_then(|m| m.examples.as_ref()), Some(&vec![cfg_val!("sk_live_123")]));
    let leg = &fields["legacy_flag"];
    assert_eq!(leg.default, Some(cfg_val!(false)));
    assert_eq!(leg.schema.meta().and_then(|m| m.deprecated), Some(true));
    assert_eq!(leg.schema.meta().and_then(|m| m.read_only), Some(true));
  } else {
    panic!("expected Object");
  }

  // 4. Structural transforms preserve meta.
  assert_eq!(obj.clone().with_def("id", SchemaType::string().title("ID")).meta(), obj.meta());
  assert_eq!(obj.clone().extend([("extra", Field::new(SchemaType::integer(), false))]).meta(), obj.meta());
  assert_eq!(obj.clone().merge(SchemaType::object().optional_field("other", SchemaType::boolean()).build()).meta(), obj.meta());
  assert_eq!(obj.clone().pick(["secret"]).meta(), obj.meta());
  assert_eq!(obj.clone().omit(["legacy_flag"]).meta(), obj.meta());
  assert_eq!(obj.clone().partial().meta(), obj.meta());
  assert_eq!(obj.clone().required().meta(), obj.meta());

  // 5. Validation & resolve parity are unaffected by SchemaMeta (SchemaMeta::default does not alter resolve).
  let s_with_meta_def = SchemaType::object().optional_field("x", SchemaType::integer().with_default_annotation(cfg_val!(42))).build();
  assert_eq!(s_with_meta_def.resolve(&cfg_val!({})).unwrap(), cfg_val!({}));
  assert_compiled_parity(&obj, &[cfg_val!({ "secret" => "abc" }), cfg_val!({})]);

  // 6. Postcard roundtrip preserves both annotated and unannotated schemas and enforces MAX_SCHEMA_DEPTH.
  assert_postcard_rt(&annotated);
  assert_postcard_rt(&obj);
  assert_postcard_rt(&SchemaType::boolean());
  let deep_meta = (0..=MAX_SCHEMA_DEPTH).fold(SchemaType::boolean().title("leaf"), |acc, i| SchemaType::array(acc).build().title(format!("level-{i}")));
  assert_eq!(postcard::to_allocvec(&deep_meta), Err(postcard::Error::SerdeSerCustom));
}

#[test]
fn object_strip_mode_resolution_validation_bounds_deps_and_postcard() {
  use std::borrow::Cow;

  // 1. Basic strip: validate accepts unknown keys non-mutatingly; resolve drops them in O(n).
  let s = SchemaType::object().required_field("a", s_int()).optional_field("b", s_str()).strip().build();
  let with_extra = cfg_val!({ "extra0" => 99, "a" => 1, "extra1" => true, "b" => "hi", "extra2" => null });
  assert!(s.validate(&with_extra).is_ok());
  let resolved = s.resolve(&with_extra).unwrap();
  assert_eq!(resolved, cfg_val!({ "a" => 1, "b" => "hi" }));
  assert_compiled_parity(&s, &[with_extra.clone(), cfg_val!({ "a" => 1 }), cfg_val!({ "a" => 1, "b" => "ok" })]);

  // Exact-match input with no unknown keys stays zero-copy via resolve_cow.
  let exact = cfg_val!({ "a" => 1, "b" => "ok" });
  assert!(matches!(s.resolve_cow(&exact).unwrap(), Cow::Borrowed(_)));
  assert!(matches!(s.resolve_cow(&with_extra).unwrap(), Cow::Owned(_)));

  // Stripping all keys produces an empty object.
  let opt_strip = SchemaType::object().optional_field("a", s_int()).strip().build();
  assert_eq!(opt_strip.resolve(&cfg_val!({ "u1" => 1, "u2" => 2 })).unwrap(), cfg_val!({}));

  // 2. Strip combined with defaults, nested strip objects, nested defaults before & after unknown keys.
  let inner = SchemaType::object().required_field("x", s_int()).field_with_default("y", s_int(), cfg_val!(10)).strip().build();
  let outer = SchemaType::object().required_field("first", inner.clone()).required_field("second", inner).field_with_default("def", s_str(), cfg_val!("d")).strip().build();
  let nested_in = cfg_val!({
    "first" => { "x" => 1, "drop_inner" => true },
    "drop_mid" => 42,
    "second" => { "drop_before" => 0, "x" => 2 }
  });
  assert!(outer.validate(&nested_in).is_ok());
  let nested_out = outer.resolve(&nested_in).unwrap();
  assert_eq!(nested_out, cfg_val!({ "first" => { "x" => 1, "y" => 10 }, "second" => { "x" => 2, "y" => 10 }, "def" => "d" }));
  assert_compiled_parity(&outer, &[nested_in]);

  // 3. Strip inside arrays and unions (ancestors propagate has_defaults).
  let arr_strip = SchemaType::array(SchemaType::object().required_field("k", s_int()).strip().build()).build();
  let arr_in = cfg_val!([{ "k" => 1, "u" => 2 }, { "k" => 3 }]);
  assert_eq!(arr_strip.resolve(&arr_in).unwrap(), cfg_val!([{ "k" => 1 }, { "k" => 3 }]));
  assert_compiled_parity(&arr_strip, &[arr_in]);

  let union_strip = SchemaType::union([
    SchemaType::object().required_field("kind", SchemaType::one_of(["a"])).required_field("v", s_int()).strip().build(),
    SchemaType::object().required_field("kind", SchemaType::one_of(["b"])).required_field("v", s_str()).strip().build(),
  ]);
  let u_in = cfg_val!({ "kind" => "b", "v" => "ok", "noise" => 123 });
  assert!(union_strip.validate(&u_in).is_ok());
  assert_eq!(union_strip.resolve(&u_in).unwrap(), cfg_val!({ "kind" => "b", "v" => "ok" }));
  assert_compiled_parity(&union_strip, &[u_in]);

  // 4. min_properties and max_properties evaluated post-strip during resolve.
  let bounded = SchemaType::object().optional_field("a", s_int()).optional_field("b", s_int()).min_properties(1).max_properties(2).strip().build();
  // 3 input keys -> 1 key after strip -> satisfies max_properties(2) and min_properties(1).
  assert_eq!(bounded.resolve(&cfg_val!({ "a" => 1, "u1" => 2, "u2" => 3 })).unwrap(), cfg_val!({ "a" => 1 }));
  // 2 input keys -> 0 keys after strip -> fails min_properties(1).
  assert_err_contains(bounded.resolve(&cfg_val!({ "u1" => 1, "u2" => 2 })), "fewer than 1 properties");
  // validate() checks pre-strip bounds (3 > max_properties(2)).
  assert_err_contains(bounded.validate(&cfg_val!({ "a" => 1, "u1" => 2, "u2" => 3 })), "more than 2 properties");

  // 5. merge() preserves right-hand ObjectAdditional::Strip.
  let merged = SchemaType::object().required_field("a", s_int()).strict().build().merge(SchemaType::object().optional_field("b", s_int()).strip().build());
  assert!(matches!(merged.kind(), SchemaKind::Object { additional: ObjectAdditional::Strip, .. }));
  assert_eq!(merged.resolve(&cfg_val!({ "a" => 1, "extra" => 2 })).unwrap(), cfg_val!({ "a" => 1 }));

  // 6. dependent_required and dependent_schemas evaluated against post-strip object.
  let dep_strip = SchemaType::object()
    .optional_field("a", s_int())
    .optional_field("b", s_int())
    .dependent_required("ghost", ["b"])
    .dependent_schema("ghost", SchemaType::object().lenient().required_field("b", s_int()).build())
    .strip()
    .build();
  // "ghost" is stripped during resolve, so neither dependent_required nor dependent_schema fires.
  assert_eq!(dep_strip.resolve(&cfg_val!({ "a" => 1, "ghost" => true })).unwrap(), cfg_val!({ "a" => 1 }));
  // validate() does not strip, so "ghost" triggers dependent_required("ghost", ["b"]).
  assert_err_contains(dep_strip.validate(&cfg_val!({ "a" => 1, "ghost" => true })), "missing required field \"b\"");

  // 7. Large (>8 entries) object SlotTable rebuilds cleanly after stripping.
  let mut big_b = SchemaType::object().strip();
  let mut big_entries = Vec::new();
  for i in 0..16_i64 {
    let k = format!("k{i:02}");
    big_b = big_b.required_field(&k, s_int());
    big_entries.push((k, cfg_val!(i)));
    if i % 3 == 0 {
      big_entries.push((format!("extra_{i:02}"), cfg_val!(i * 100)));
    }
  }
  let big_s = big_b.build();
  let big_res = big_s.resolve(&ConfigValue::object(big_entries)).unwrap();
  assert_eq!(big_res.as_object().unwrap().len(), 16);
  for i in 0..16_i64 {
    assert_eq!(big_res.get(&format!("k{i:02}")), Some(&cfg_val!(i)));
    assert_eq!(big_res.get(&format!("extra_{i:02}")), None);
  }

  // 8. Postcard roundtrip for Strip and discriminant preservation for Closed/Open/Schema.
  assert_postcard_rt(&s);
  assert_eq!(postcard::to_allocvec(&ObjectAdditional::Closed).unwrap(), vec![0]);
  assert_eq!(postcard::to_allocvec(&ObjectAdditional::Open).unwrap(), vec![1]);
  assert_eq!(postcard::to_allocvec(&ObjectAdditional::Strip).unwrap(), vec![3]);
}

#[test]
fn zero_copy_resolve_cow_resolve_owned_and_precompiled_deps_and_tags() {
  use std::borrow::Cow;

  // 1. resolve_cow and resolve_owned: zero-copy when no defaults apply.
  let no_def_s = SchemaType::object().required_field("name", s_str()).required_field("tags", SchemaType::array(s_str()).build()).build();
  let no_def_c = no_def_s.compile();
  let val = cfg_val!({ "name" => "alpha", "tags" => ["x", "y"] });
  let cow = no_def_c.resolve_cow(&val).unwrap();
  assert!(matches!(cow, Cow::Borrowed(_)));
  assert!(std::ptr::eq(cow.as_ref(), &val));
  assert!(matches!(no_def_s.resolve_cow(&val).unwrap(), Cow::Borrowed(_)));

  // Verify resolve_owned moves through without reallocating String/Array buffers.
  let owned_str = String::from("zero_copy_string_payload");
  let str_ptr = owned_str.as_ptr();
  let out_str = SchemaType::string().resolve_owned(ConfigValue::String(owned_str)).unwrap();
  assert_eq!(out_str.as_str().unwrap().as_ptr(), str_ptr);

  // When schema has defaults but all fields are already supplied, resolve_cow still borrows.
  let with_def_s = SchemaType::object().required_field("a", s_int()).field_with_default("b", s_int(), cfg_val!(2)).build();
  let full = cfg_val!({ "a" => 1, "b" => 5 });
  assert!(matches!(with_def_s.resolve_cow(&full).unwrap(), Cow::Borrowed(_)));
  assert_eq!(with_def_s.resolve_owned(full.clone()).unwrap(), full);
  let partial = cfg_val!({ "a" => 1 });
  let resolved_cow = with_def_s.resolve_cow(&partial).unwrap();
  assert!(matches!(resolved_cow, Cow::Owned(_)));
  assert_eq!(resolved_cow.into_owned(), cfg_val!({ "a" => 1, "b" => 2 }));
  assert_eq!(with_def_s.resolve_owned(partial).unwrap(), cfg_val!({ "a" => 1, "b" => 2 }));

  // 2. Dependent schema mutating an existing nested object is revalidated against outer constraints.
  let nested_dep = SchemaType::object()
    .optional_field("a", s_int())
    .optional_field("cfg", SchemaType::object().optional_field("x", s_int()).optional_field("y", s_int()).max_properties(1).build())
    .dependent_schema("a", SchemaType::object().lenient().optional_field("cfg", SchemaType::object().lenient().field_with_default("y", s_int(), cfg_val!(2)).build()).build())
    .build();
  assert_err_path_contains(nested_dep.resolve(&cfg_val!({ "a" => 1, "cfg" => { "x" => 1 } })), "$.cfg", "more than 1 properties");
  assert_compiled_parity(&nested_dep, &[cfg_val!({ "a" => 1, "cfg" => { "x" => 1 } }), cfg_val!({ "a" => 1, "cfg" => {} })]);

  // 2b. Dependent schema stripping a declared field and inserting defaults rebuilds `seen` bitmask:
  // same-length replacement (`next.len() == prev.len()`) and net-growth (`next.len() > prev.len()`).
  let dep_strip_replace = SchemaType::object()
    .optional_field("a", s_int())
    .optional_field("b", s_int())
    .optional_field("c", s_int())
    .optional_field("e", s_int())
    .dependent_required("b", ["never"])
    .dependent_schemas([
      ("a", SchemaType::object().optional_field("a", s_int()).field_with_default("c", s_int(), cfg_val!(3)).strip().build()),
      ("b", SchemaType::object().lenient().required_field("never", s_int()).build()),
      ("c", SchemaType::object().lenient().field_with_default("e", s_int(), cfg_val!(5)).build()),
    ])
    .build();
  let res_replace = dep_strip_replace.resolve(&cfg_val!({ "a" => 1, "b" => 2 })).unwrap();
  assert_eq!(res_replace, cfg_val!({ "a" => 1, "c" => 3, "e" => 5 }));
  assert!(dep_strip_replace.validate(&res_replace).is_ok());
  assert_compiled_parity(&dep_strip_replace, &[cfg_val!({ "a" => 1, "b" => 2 }), res_replace]);

  let dep_strip_grow = SchemaType::object()
    .optional_field("a", s_int())
    .optional_field("b", s_int())
    .optional_field("c", s_int())
    .optional_field("d", s_int())
    .optional_field("e", s_int())
    .optional_field("f", s_int())
    .dependent_required("b", ["never"])
    .dependent_schemas([
      ("a", SchemaType::object().optional_field("a", s_int()).field_with_default("c", s_int(), cfg_val!(3)).field_with_default("d", s_int(), cfg_val!(4)).strip().build()),
      ("b", SchemaType::object().lenient().required_field("never", s_int()).build()),
      ("c", SchemaType::object().lenient().field_with_default("e", s_int(), cfg_val!(5)).build()),
      ("d", SchemaType::object().lenient().field_with_default("f", s_int(), cfg_val!(6)).build()),
    ])
    .build();
  let res_grow = dep_strip_grow.resolve(&cfg_val!({ "a" => 1, "b" => 2 })).unwrap();
  assert_eq!(res_grow, cfg_val!({ "a" => 1, "c" => 3, "d" => 4, "e" => 5, "f" => 6 }));
  assert!(dep_strip_grow.validate(&res_grow).is_ok());
  assert_compiled_parity(&dep_strip_grow, &[cfg_val!({ "a" => 1, "b" => 2 }), res_grow]);

  // 3. Unified tagged-union fast path for 1, 2, 3, 4, and 10 fields (including reordered keys and errors).
  for n_fields in [1usize, 2, 3, 4, 10] {
    let variants: Vec<SchemaType> = (0..12)
      .map(|vi| {
        let mut b = SchemaType::object().required_field("tag", SchemaType::one_of([format!("t{vi:02}")]));
        for fi in 1..n_fields {
          b = b.required_field(&format!("f{fi:02}"), s_ir(Some(0), Some(100)));
        }
        b.build()
      })
      .collect();
    let u = SchemaType::union(variants);
    let mut entries: Vec<(String, ConfigValue)> = (1..n_fields).rev().map(|fi| (format!("f{fi:02}"), cfg_val!(fi as i64))).collect();
    entries.insert(entries.len() / 2, ("tag".into(), cfg_val!("t09")));
    let ok_v = ConfigValue::object(entries.clone());
    assert!(u.validate(&ok_v).is_ok());
    assert_compiled_parity(&u, std::slice::from_ref(&ok_v));
    if n_fields > 1 {
      let mut bad_val = entries.clone();
      bad_val[0].1 = cfg_val!(999);
      if bad_val[0].0 == "tag" {
        bad_val[1].1 = cfg_val!(999);
      }
      assert!(u.validate(&ConfigValue::object(bad_val)).is_err());
      let mut bad_key = entries;
      if bad_key[0].0 == "tag" {
        bad_key[1].0 = "unknown_key".into();
      } else {
        bad_key[0].0 = "unknown_key".into();
      }
      assert!(u.validate(&ConfigValue::object(bad_key)).is_err());
    }
  }
}

#[test]
fn dependent_schema_strip_and_default_rebuilds_seen_bitmask() {
  // 1. Same-length replacement: "a" strips "b" and inserts default "c" (len 2 -> 2).
  //    "b" must stop triggering dependent_schemas & dependent_required, while "c" must trigger "d".
  let same_len = SchemaType::object()
    .optional_field("a", s_int())
    .optional_field("b", s_int())
    .optional_field("c", s_int())
    .optional_field("d", s_int())
    .dependent_required("b", ["must_not_trigger"])
    .dependent_schemas([
      ("a", SchemaType::object().optional_field("a", s_int()).field_with_default("c", s_int(), cfg_val!(3)).strip().build()),
      ("b", SchemaType::object().lenient().required_field("must_not_trigger", s_int()).build()),
      ("c", SchemaType::object().lenient().field_with_default("d", s_int(), cfg_val!(4)).build()),
    ])
    .build();
  let in_ab = cfg_val!({ "a" => 1, "b" => 2 });
  let res_same = same_len.resolve(&in_ab).unwrap();
  assert_eq!(res_same, cfg_val!({ "a" => 1, "c" => 3, "d" => 4 }));
  assert!(same_len.validate(&res_same).is_ok());
  assert_compiled_parity(&same_len, &[in_ab.clone(), res_same]);

  // 2. Growing length with stripped prefix key: "a" strips "b" and inserts "c" + "d" (len 2 -> 3).
  //    "c" sits at index 1 (< prev_len = 2) and must trigger "e"; "d" must trigger "f"; "b" must not fire.
  let grow_len = SchemaType::object()
    .optional_field("a", s_int())
    .optional_field("b", s_int())
    .optional_field("c", s_int())
    .optional_field("d", s_int())
    .optional_field("e", s_int())
    .optional_field("f", s_int())
    .dependent_required("b", ["must_not_trigger"])
    .dependent_schemas([
      ("a", SchemaType::object().optional_field("a", s_int()).field_with_default("c", s_int(), cfg_val!(3)).field_with_default("d", s_int(), cfg_val!(4)).strip().build()),
      ("b", SchemaType::object().lenient().required_field("must_not_trigger", s_int()).build()),
      ("c", SchemaType::object().lenient().field_with_default("e", s_int(), cfg_val!(5)).build()),
      ("d", SchemaType::object().lenient().field_with_default("f", s_int(), cfg_val!(6)).build()),
    ])
    .build();
  let res_grow = grow_len.resolve(&in_ab).unwrap();
  assert_eq!(res_grow, cfg_val!({ "a" => 1, "c" => 3, "d" => 4, "e" => 5, "f" => 6 }));
  assert!(grow_len.validate(&res_grow).is_ok());
  let in_a_only = cfg_val!({ "a" => 1 });
  let res_append = grow_len.resolve(&in_a_only).unwrap();
  assert_eq!(res_append, cfg_val!({ "a" => 1, "c" => 3, "d" => 4, "e" => 5, "f" => 6 }));
  assert_compiled_parity(&grow_len, &[in_ab.clone(), in_a_only, res_grow]);

  // 3. Newly inserted default placed before prev_len triggers dependent_required error when requirement is missing.
  let longer_dep_req = SchemaType::object()
    .optional_field("a", s_int())
    .optional_field("b", s_int())
    .optional_field("c", s_int())
    .optional_field("d", s_int())
    .optional_field("must_exist", s_int())
    .dependent_required("c", ["must_exist"])
    .dependent_schema("a", SchemaType::object().optional_field("a", s_int()).field_with_default("c", s_int(), cfg_val!(3)).field_with_default("d", s_int(), cfg_val!(4)).strip().build())
    .build();
  assert_err_path_contains(longer_dep_req.resolve(&in_ab), "$", "missing required field \"must_exist\" (required by \"c\")");
  assert_compiled_parity(&longer_dep_req, &[in_ab]);
}

#[test]
fn string_trim_and_case_normalization_constraints_composition_and_serde() {
  // 1. Basic trim, to_lowercase, to_uppercase, combined, and case override
  let s_trim = SchemaType::string().trim();
  let s_lower = SchemaType::string().to_lowercase();
  let s_upper = SchemaType::string().to_uppercase();
  let s_both_lower = SchemaType::string().trim().to_lowercase();
  let s_both_upper = SchemaType::string().trim().to_uppercase();
  let s_override = SchemaType::string().to_lowercase().to_uppercase();

  assert_eq!(s_trim.resolve(&cfg_val!("  hello \t\n ")).unwrap(), cfg_val!("hello"));
  assert_eq!(s_lower.resolve(&cfg_val!("HeLLo")).unwrap(), cfg_val!("hello"));
  assert_eq!(s_upper.resolve(&cfg_val!("HeLLo")).unwrap(), cfg_val!("HELLO"));
  assert_eq!(s_both_lower.resolve(&cfg_val!("  HeLLo  ")).unwrap(), cfg_val!("hello"));
  assert_eq!(s_both_upper.resolve(&cfg_val!("  HeLLo  ")).unwrap(), cfg_val!("HELLO"));
  assert_eq!(s_override.resolve(&cfg_val!("AbC")).unwrap(), cfg_val!("ABC"));

  // Non-string schemas ignore trim/case mutators cleanly
  let s_int_noop = SchemaType::integer().trim().to_lowercase().to_uppercase();
  assert_eq!(s_int_noop.resolve(&cfg_val!(42)).unwrap(), cfg_val!(42));

  // Verify SchemaKind::String fields directly and StringCase re-export
  assert!(matches!(s_both_lower.kind(), SchemaKind::String { trim: true, case: Some(StringCase::Lower), .. }));
  assert!(matches!(s_override.kind(), SchemaKind::String { trim: false, case: Some(StringCase::Upper), .. }));

  // 2. Unicode case folding and length checks after normalization
  let s_uni_upper = SchemaType::string().trim().to_uppercase().min_len(2).max_len(2);
  let sharp_s = cfg_val!("  ß  ");
  assert!(s_uni_upper.validate(&sharp_s).is_ok());
  assert_eq!(s_uni_upper.resolve(&sharp_s).unwrap(), cfg_val!("SS"));
  let s_uni_lower = SchemaType::string().trim().to_lowercase();
  assert_eq!(s_uni_lower.resolve(&cfg_val!("  ÄÖÜ  ")).unwrap(), cfg_val!("äöü"));
  assert_eq!(s_uni_lower.resolve(&cfg_val!("  ΟΔΟΣ  ")).unwrap(), cfg_val!("οδος"));
  assert_eq!(s_uni_lower.resolve(&cfg_val!("  İ  ")).unwrap(), cfg_val!("i\u{307}"));

  // 3. Constraint ordering: trim -> case -> min_len/max_len/format/affixes/one_of
  let s_non_empty = SchemaType::string().trim().non_empty();
  for ws in [cfg_val!(""), cfg_val!("   "), cfg_val!("\t\n ")] {
    assert_eq!(s_non_empty.validate(&ws).unwrap_err().code, SchemaErrorCode::MinLength);
    assert_eq!(s_non_empty.resolve(&ws).unwrap_err().code, SchemaErrorCode::MinLength);
  }
  assert_eq!(s_non_empty.resolve(&cfg_val!("  x  ")).unwrap(), cfg_val!("x"));

  let s_email = SchemaType::string_format(StringFormat::Email).trim().to_lowercase().min_len(5).max_len(17).starts_with("alice").ends_with("@example.com").contains("@");
  let dirty_email = cfg_val!("  Alice@Example.COM  ");
  let bad_email = cfg_val!("  Bob@Other.ORG  ");
  assert!(s_email.validate(&dirty_email).is_ok());
  assert_eq!(s_email.resolve(&dirty_email).unwrap(), cfg_val!("alice@example.com"));
  assert_eq!(s_email.validate(&bad_email).unwrap_err().code, SchemaErrorCode::StartsWith);
  assert_eq!(s_email.resolve(&bad_email).unwrap_err().code, SchemaErrorCode::StartsWith);
  assert_compiled_parity(&s_email, &[dirty_email.clone(), cfg_val!("alice@example.com"), bad_email, cfg_val!("   "), cfg_val!(123)]);

  let s_enum = SchemaType::one_of(["red", "green", "blue"]).trim().to_lowercase();
  assert!(s_enum.validate(&cfg_val!("  GREEN  ")).is_ok());
  assert_eq!(s_enum.resolve(&cfg_val!("  GREEN  ")).unwrap(), cfg_val!("green"));
  assert_eq!(s_enum.validate(&cfg_val!("  YELLOW  ")).unwrap_err().code, SchemaErrorCode::EnumMismatch);
  assert_eq!(s_enum.resolve(&cfg_val!("  YELLOW  ")).unwrap_err().code, SchemaErrorCode::EnumMismatch);
  assert_compiled_parity(&s_enum, &[cfg_val!("  RED "), cfg_val!("blue"), cfg_val!("yellow")]);

  // 4. Zero-allocation resolve_cow on clean inputs (ASCII + Unicode) and Cow::Owned on dirty inputs
  let clean_ascii = cfg_val!("hello");
  let clean_uni = cfg_val!("äöü");
  let dirty_ascii = cfg_val!("  Hello  ");
  assert!(matches!(s_both_lower.resolve_cow(&clean_ascii).unwrap(), Cow::Borrowed(v) if std::ptr::eq(v, &clean_ascii)));
  assert!(matches!(s_both_lower.resolve_cow(&clean_uni).unwrap(), Cow::Borrowed(v) if std::ptr::eq(v, &clean_uni)));
  assert!(matches!(s_both_lower.resolve_cow(&dirty_ascii).unwrap(), Cow::Owned(v) if v == cfg_val!("hello")));
  assert_eq!(s_both_lower.resolve_owned(dirty_ascii).unwrap(), cfg_val!("hello"));
  assert_eq!(s_both_lower.resolve_owned(clean_ascii).unwrap(), cfg_val!("hello"));

  // 5. Nested objects (including compile-time default normalization), maps, and arrays (with unique_items)
  let s_obj = SchemaType::object()
    .required_field("name", SchemaType::string().trim().min_len(2))
    .field_with_default("env", SchemaType::one_of(["DEV", "PROD"]).trim().to_uppercase(), cfg_val!("  prod  "))
    .optional_field("tags", SchemaType::array(SchemaType::string().trim().to_lowercase()).unique_items(true).build())
    .build();
  let obj_in = cfg_val!({ "name" => "  Cordis  ", "tags" => [" Rust ", "WASM"] });
  assert!(s_obj.validate(&obj_in).is_ok());
  assert_eq!(s_obj.resolve(&obj_in).unwrap(), cfg_val!({ "name" => "Cordis", "tags" => ["rust", "wasm"], "env" => "PROD" }));
  let dup_tags = cfg_val!({ "name" => "Cordis", "tags" => [" foo ", "FOO"] });
  assert_eq!(s_obj.resolve(&dup_tags).unwrap_err().code, SchemaErrorCode::UniqueItems);
  assert_compiled_parity(&s_obj, &[obj_in, dup_tags, cfg_val!({ "name" => "   " })]);

  // 6. Union where discriminator field normalizes (tag_of must not bypass normalization)
  let s_union = SchemaType::union([
    SchemaType::object().required_field("type", SchemaType::one_of(["alpha"]).trim().to_lowercase()).required_field("v", s_int()).build(),
    SchemaType::object().required_field("type", SchemaType::one_of(["beta"]).trim().to_lowercase()).required_field("v", SchemaType::string().trim()).build(),
  ]);
  let u_a = cfg_val!({ "type" => " ALPHA ", "v" => 7 });
  let u_b = cfg_val!({ "type" => " Beta ", "v" => "  ok  " });
  let u_bad = cfg_val!({ "type" => " gamma ", "v" => 1 });
  assert!(s_union.validate(&u_a).is_ok());
  assert_eq!(s_union.resolve(&u_a).unwrap(), cfg_val!({ "type" => "alpha", "v" => 7 }));
  assert!(s_union.validate(&u_b).is_ok());
  assert_eq!(s_union.resolve(&u_b).unwrap(), cfg_val!({ "type" => "beta", "v" => "ok" }));
  assert!(s_union.validate(&u_bad).is_err());
  assert!(s_union.resolve(&u_bad).is_err());
  assert_compiled_parity(&s_union, &[u_a, u_b, u_bad]);

  // 7. AllOf combining normalization transforms
  let s_all_of = SchemaType::all_of([SchemaType::string().trim(), SchemaType::string().to_lowercase(), SchemaType::string().starts_with("hi")]);
  assert_eq!(s_all_of.resolve(&cfg_val!("  HI THERE  ")).unwrap(), cfg_val!("hi there"));
  assert_eq!(s_all_of.resolve(&cfg_val!("  BYE  ")).unwrap_err().code, SchemaErrorCode::StartsWith);
  assert_compiled_parity(&s_all_of, &[cfg_val!("  HI THERE  "), cfg_val!("hi"), cfg_val!("  BYE  ")]);

  // 8. dependent_schemas string mutation triggers parent field re-validation
  let s_dep = SchemaType::object()
    .optional_field("strict_mode", SchemaType::boolean())
    .required_field("code", SchemaType::string().min_len(3))
    .dependent_schema("strict_mode", SchemaType::object().lenient().required_field("code", SchemaType::string().trim().to_uppercase()).build())
    .build();
  let dep_ok = cfg_val!({ "strict_mode" => true, "code" => "  abc  " });
  let dep_too_short = cfg_val!({ "strict_mode" => true, "code" => "  a  " });
  assert_eq!(s_dep.resolve(&dep_ok).unwrap(), cfg_val!({ "strict_mode" => true, "code" => "ABC" }));
  assert_eq!(s_dep.resolve(&dep_too_short).unwrap_err().code, SchemaErrorCode::MinLength);
  assert_compiled_parity(&s_dep, &[dep_ok, dep_too_short]);

  // 9. Cache invalidation when mutating via builders & postcard round-trips
  let mut cached = SchemaType::string();
  assert_eq!(cached.resolve(&cfg_val!("  AbC  ")).unwrap(), cfg_val!("  AbC  "));
  cached = cached.trim().to_lowercase();
  assert_eq!(cached.resolve(&cfg_val!("  AbC  ")).unwrap(), cfg_val!("abc"));

  for schema in [&s_trim, &s_lower, &s_upper, &s_both_lower, &s_both_upper, &s_email, &s_enum, &s_obj, &s_union, &s_dep] {
    assert_postcard_rt(schema);
  }
}

#[test]
fn validate_propagates_string_transforms_without_applying_defaults() {
  // 1. AllOf propagates trimmed/case-folded strings during validate()
  let s_all_of = SchemaType::all_of([SchemaType::string().trim(), SchemaType::string().to_lowercase(), SchemaType::string().starts_with("hi")]);
  assert!(s_all_of.validate(&cfg_val!("  HI THERE  ")).is_ok());
  assert_eq!(s_all_of.resolve(&cfg_val!("  HI THERE  ")).unwrap(), cfg_val!("hi there"));
  assert_eq!(s_all_of.validate(&cfg_val!("  BYE  ")).unwrap_err().code, SchemaErrorCode::StartsWith);
  assert_eq!(s_all_of.resolve(&cfg_val!("  BYE  ")).unwrap_err().code, SchemaErrorCode::StartsWith);

  // 2. Array unique_items & contains observe transformed strings during validate()
  let s_uniq = SchemaType::array(SchemaType::string().trim().to_lowercase()).unique_items(true).build();
  assert_eq!(s_uniq.validate(&cfg_val!(["  AbC ", "abc"])).unwrap_err().code, SchemaErrorCode::UniqueItems);
  assert_eq!(s_uniq.resolve(&cfg_val!(["  AbC ", "abc"])).unwrap_err().code, SchemaErrorCode::UniqueItems);
  assert!(s_uniq.validate(&cfg_val!(["  AbC ", "def"])).is_ok());
  assert_eq!(s_uniq.resolve(&cfg_val!(["  AbC ", "def"])).unwrap(), cfg_val!(["abc", "def"]));

  let s_contains = SchemaType::array(SchemaType::string().trim().to_lowercase()).contains(SchemaType::literal("target")).build();
  assert!(s_contains.validate(&cfg_val!(["other", "  TARGET  "])).is_ok());
  assert_eq!(s_contains.resolve(&cfg_val!(["other", "  TARGET  "])).unwrap(), cfg_val!(["other", "target"]));
  assert_eq!(s_contains.validate(&cfg_val!(["other"])).unwrap_err().code, SchemaErrorCode::Contains);

  // 3. Tuple unique_items observes transformed strings during validate()
  let s_tuple = SchemaType::tuple([SchemaType::string().trim(), SchemaType::string().to_lowercase()]).unique_items(true).build();
  assert_eq!(s_tuple.validate(&cfg_val!([" foo ", "FOO"])).unwrap_err().code, SchemaErrorCode::UniqueItems);
  assert_eq!(s_tuple.resolve(&cfg_val!([" foo ", "FOO"])).unwrap_err().code, SchemaErrorCode::UniqueItems);
  assert!(s_tuple.validate(&cfg_val!([" foo ", "BAR"])).is_ok());

  // 4. Conditional re-evaluates if_schema on transformed output during validate()
  let s_cond = SchemaType::conditional(SchemaType::string().starts_with("a"), Some(SchemaType::string().starts_with("ab")), Some(SchemaType::string().trim().to_lowercase()));
  // "  A_BAD " fails `if` (starts with space), enters `else` -> transforms to "a_bad", re-evaluates `if` -> matches `if`, checks `then` (starts_with "ab") -> fails!
  assert_eq!(s_cond.validate(&cfg_val!("  A_BAD ")).unwrap_err().code, SchemaErrorCode::StartsWith);
  assert_eq!(s_cond.resolve(&cfg_val!("  A_BAD ")).unwrap_err().code, SchemaErrorCode::StartsWith);
  assert!(s_cond.validate(&cfg_val!("  AB_OK ")).is_ok());
  assert_eq!(s_cond.resolve(&cfg_val!("  AB_OK ")).unwrap(), cfg_val!("ab_ok"));

  // 5. dependent_schemas propagates transforms and re-validates parent constraints during validate()
  let s_dep = SchemaType::object()
    .optional_field("strict_mode", SchemaType::boolean())
    .required_field("code", SchemaType::string().min_len(3))
    .dependent_schema("strict_mode", SchemaType::object().lenient().required_field("code", SchemaType::string().trim().to_uppercase()).build())
    .build();
  let dep_ok = cfg_val!({ "strict_mode" => true, "code" => "  abc  " });
  let dep_too_short = cfg_val!({ "strict_mode" => true, "code" => "  a  " });
  assert!(s_dep.validate(&dep_ok).is_ok());
  assert_eq!(s_dep.validate(&dep_too_short).unwrap_err().code, SchemaErrorCode::MinLength);
  assert_eq!(s_dep.resolve(&dep_too_short).unwrap_err().code, SchemaErrorCode::MinLength);

  // 6. Not observes transformed AllOf during validate()
  let s_not = SchemaType::not(SchemaType::all_of([SchemaType::string().trim().to_lowercase(), SchemaType::literal("secret")]));
  assert_eq!(s_not.validate(&cfg_val!("  SECRET  ")).unwrap_err().code, SchemaErrorCode::NotMatched);
  assert_eq!(s_not.resolve(&cfg_val!("  SECRET  ")).unwrap_err().code, SchemaErrorCode::NotMatched);
  assert!(s_not.validate(&cfg_val!("  public  ")).is_ok());

  // 7. Recursive $defs with string transforms propagate FLAG_TRANSFORM to ancestors
  let s_rec = SchemaType::defs(
    [(
      "node",
      SchemaType::object()
        .required_field("tags", SchemaType::array(SchemaType::string().trim().to_lowercase()).unique_items(true).build())
        .optional_field("child", SchemaType::ref_def("node"))
        .build(),
    )],
    SchemaType::ref_def("node"),
  );
  let dup_nested = cfg_val!({ "tags" => ["a"], "child" => { "tags" => ["  B ", "b"] } });
  assert_eq!(s_rec.validate(&dup_nested).unwrap_err().code, SchemaErrorCode::UniqueItems);
  assert_eq!(s_rec.resolve(&dup_nested).unwrap_err().code, SchemaErrorCode::UniqueItems);

  // 8. validate() still does NOT inject object defaults or strip fields even when transforms are present
  let s_obj_def =
    SchemaType::object().required_field("name", SchemaType::string().trim().to_lowercase()).field("role", SchemaType::string(), true).with_default(cfg_val!("guest")).strip().min_properties(2).build();
  // Missing required field with default: validate() rejects, resolve() succeeds
  let missing_req = cfg_val!({ "name" => "  Alice  " });
  assert_eq!(s_obj_def.validate(&missing_req).unwrap_err().code, SchemaErrorCode::MinProperties);
  assert_eq!(s_obj_def.resolve(&missing_req).unwrap(), cfg_val!({ "name" => "alice", "role" => "guest" }));
  // Extra field under strip mode with min_properties(2) and missing required field:
  let extra_only = cfg_val!({ "name" => "  Alice  ", "extra" => 1 });
  assert_eq!(s_obj_def.validate(&extra_only).unwrap_err().code, SchemaErrorCode::MissingRequired);
  assert_eq!(s_obj_def.resolve(&extra_only).unwrap(), cfg_val!({ "name" => "alice", "role" => "guest" }));
}

#[test]
fn eval_str_rule_max_len_before_case_folding_and_unicode_expansion() {
  // 1. Oversized 10 MiB uppercase ASCII string rejects immediately with MaxLength
  let s_lower_max = SchemaType::string().to_lowercase().max_len(16);
  let huge = ConfigValue::String("A".repeat(10 * 1024 * 1024));
  assert_eq!(s_lower_max.validate(&huge).unwrap_err().code, SchemaErrorCode::MaxLength);
  assert_eq!(s_lower_max.resolve(&huge).unwrap_err().code, SchemaErrorCode::MaxLength);

  // 2. Multi-byte UTF-8 boundary: byte len > max_len but <= max_len * 4
  let s_utf8 = SchemaType::string().to_lowercase().min_len(2).max_len(4);
  let ok_4 = ConfigValue::String("É".repeat(4)); // 8 bytes, 4 chars
  let bad_5 = ConfigValue::String("É".repeat(5)); // 10 bytes, 5 chars
  let bad_1 = ConfigValue::String("É".to_owned()); // 2 bytes, 1 char
  assert!(s_utf8.validate(&ok_4).is_ok());
  assert_eq!(s_utf8.resolve(&ok_4).unwrap(), ConfigValue::String("é".repeat(4)));
  assert_eq!(s_utf8.validate(&bad_5).unwrap_err().code, SchemaErrorCode::MaxLength);
  assert_eq!(s_utf8.resolve(&bad_5).unwrap_err().code, SchemaErrorCode::MaxLength);
  assert_eq!(s_utf8.validate(&bad_1).unwrap_err().code, SchemaErrorCode::MinLength);
  assert_eq!(s_utf8.resolve(&bad_1).unwrap_err().code, SchemaErrorCode::MinLength);

  // 3. Unicode expansion: 'ß'.to_uppercase() -> "SS" (2 chars)
  let s_expand_max1 = SchemaType::string().to_uppercase().max_len(1);
  assert_eq!(s_expand_max1.validate(&cfg_val!("ß")).unwrap_err().code, SchemaErrorCode::MaxLength);
  assert_eq!(s_expand_max1.resolve(&cfg_val!("ß")).unwrap_err().code, SchemaErrorCode::MaxLength);

  let s_expand_min2 = SchemaType::string().to_uppercase().min_len(2).max_len(2);
  assert!(s_expand_min2.validate(&cfg_val!("ß")).is_ok());
  assert_eq!(s_expand_min2.resolve(&cfg_val!("ß")).unwrap(), cfg_val!("SS"));

  let s_expand_min3 = SchemaType::string().to_uppercase().min_len(3);
  assert_eq!(s_expand_min3.validate(&cfg_val!("ß")).unwrap_err().code, SchemaErrorCode::MinLength);
  assert_eq!(s_expand_min3.resolve(&cfg_val!("ß")).unwrap_err().code, SchemaErrorCode::MinLength);

  // 4. Trim + case + length bounds parity
  let s_trim_case = SchemaType::string().trim().to_uppercase().min_len(2).max_len(4);
  assert!(s_trim_case.validate(&cfg_val!("   ab   ")).is_ok());
  assert_eq!(s_trim_case.resolve(&cfg_val!("   ab   ")).unwrap(), cfg_val!("AB"));
  assert_eq!(s_trim_case.validate(&cfg_val!("   abcde   ")).unwrap_err().code, SchemaErrorCode::MaxLength);
  assert_eq!(s_trim_case.resolve(&cfg_val!("   abcde   ")).unwrap_err().code, SchemaErrorCode::MaxLength);
}

#[test]
fn schema_refine_and_super_refine_hooks() {
  // 1. Cross-field port range validation with refine
  let port_range =
    SchemaType::object().required_field("min_port", SchemaType::integer_range(Some(1), Some(65535))).required_field("max_port", SchemaType::integer_range(Some(1), Some(65535))).build().refine(
      |v| match (v.get("min_port").and_then(ConfigValue::as_i64), v.get("max_port").and_then(ConfigValue::as_i64)) {
        (Some(lo), Some(hi)) => lo <= hi,
        _ => false,
      },
      "min_port must not exceed max_port",
    );
  assert!(port_range.validate(&cfg_val!({ "min_port" => 80, "max_port" => 443 })).is_ok());
  let err = port_range.validate(&cfg_val!({ "min_port" => 8080, "max_port" => 80 })).unwrap_err();
  assert_eq!(err.code, SchemaErrorCode::Custom);
  assert_eq!(err.code.as_str(), "custom");
  assert_eq!(err.path, "$");
  assert!(err.segments.is_empty());
  assert_eq!(err.message, "min_port must not exceed max_port");
  // Structural validation runs before refine
  let struct_err = port_range.validate(&cfg_val!({ "min_port" => "bad", "max_port" => 80 })).unwrap_err();
  assert_eq!(struct_err.code, SchemaErrorCode::TypeMismatch);

  // 2. super_refine and refine_at with nested relative path targeting
  let auth_schema = SchemaType::object()
    .required_field(
      "server",
      SchemaType::object()
        .required_field("password", SchemaType::string().min_len(4))
        .required_field("confirm_password", SchemaType::string().min_len(4))
        .required_field("ports", SchemaType::array(SchemaType::integer()).build())
        .build()
        .super_refine(|v, ctx| {
          if v.get("password") != v.get("confirm_password") {
            ctx.add_issue_at_key("confirm_password", "passwords must match");
            assert!(ctx.has_issues());
          }
        })
        .refine_at(
          |v| v.get("ports").and_then(ConfigValue::as_array).is_some_and(|a| a.get(1).and_then(ConfigValue::as_i64) != Some(0)),
          [PathSegment::Key("ports".into()), PathSegment::Index(1)],
          "secondary port cannot be 0",
        ),
    )
    .build();

  let bad_pw = cfg_val!({ "server" => { "password" => "secret", "confirm_password" => "other", "ports" => [80, 443] } });
  let err_pw = auth_schema.validate(&bad_pw).unwrap_err();
  assert_eq!(err_pw.code, SchemaErrorCode::Custom);
  assert_eq!(err_pw.path, "$.server.confirm_password");
  assert_eq!(err_pw.segments, vec![PathSegment::Key("server".into()), PathSegment::Key("confirm_password".into())]);
  assert_eq!(err_pw.message, "passwords must match");

  let bad_port = cfg_val!({ "server" => { "password" => "secret", "confirm_password" => "secret", "ports" => [80, 0] } });
  let err_port = auth_schema.validate(&bad_port).unwrap_err();
  assert_eq!(err_port.code, SchemaErrorCode::Custom);
  assert_eq!(err_port.path, "$.server.ports[1]");
  assert_eq!(err_port.segments, vec![PathSegment::Key("server".into()), PathSegment::Key("ports".into()), PathSegment::Index(1)]);
  assert_eq!(err_port.message, "secondary port cannot be 0");

  // 3. Refinements receive resolved defaults in resolve/resolve_cow/resolve_owned and transformed strings in validate/resolve
  let with_defaults_and_trim = SchemaType::object()
    .required_field("host", SchemaType::string().trim().to_lowercase())
    .field_with_default("port", SchemaType::integer(), cfg_val!(8080))
    .build()
    .refine(|v| v.get("host").and_then(ConfigValue::as_str) == Some("localhost") && v.get("port").and_then(ConfigValue::as_i64) == Some(8080), "must be localhost:8080");
  let input = cfg_val!({ "host" => "  LOCALHOST  " });
  // validate() does not inject default port, so port is None -> fails refine
  assert_eq!(with_defaults_and_trim.validate(&input).unwrap_err().code, SchemaErrorCode::Custom);
  // resolve / resolve_cow / resolve_owned inject default 8080 and transform host -> passes refine
  let expected = cfg_val!({ "host" => "localhost", "port" => 8080 });
  assert_eq!(with_defaults_and_trim.resolve(&input).unwrap(), expected);
  assert_eq!(with_defaults_and_trim.resolve_cow(&input).unwrap().into_owned(), expected);
  assert_eq!(with_defaults_and_trim.resolve_owned(input).unwrap(), expected);

  // 4. Chained refinements execute in registration order
  let chained = SchemaType::integer().refine(|v| v.as_i64().is_some_and(|n| n > 0), "first: positive").refine(|v| v.as_i64().is_some_and(|n| n % 2 == 0), "second: even");
  assert_eq!(chained.validate(&cfg_val!(-3)).unwrap_err().message, "first: positive");
  assert_eq!(chained.validate(&cfg_val!(3)).unwrap_err().message, "second: even");
  assert!(chained.validate(&cfg_val!(4)).is_ok());

  // 5. Union & OneOf backtracking with refined object variants (including tagged-like schemas)
  let refined_union = SchemaType::union([
    SchemaType::object()
      .required_field("kind", SchemaType::literal("range"))
      .required_field("n", SchemaType::integer())
      .build()
      .refine(|v| v.get("n").and_then(ConfigValue::as_i64).is_some_and(|n| n < 10), "must be < 10"),
    SchemaType::object()
      .required_field("kind", SchemaType::literal("range"))
      .required_field("n", SchemaType::integer())
      .build()
      .refine(|v| v.get("n").and_then(ConfigValue::as_i64).is_some_and(|n| n >= 10), "must be >= 10"),
  ]);
  assert!(refined_union.validate(&cfg_val!({ "kind" => "range", "n" => 5 })).is_ok());
  assert!(refined_union.validate(&cfg_val!({ "kind" => "range", "n" => 20 })).is_ok());

  // Tagged-union candidate where a variant has a refinement must NOT bypass the refinement
  let tagged_refined = SchemaType::union([
    SchemaType::object()
      .required_field("kind", SchemaType::literal("a"))
      .required_field("n", SchemaType::integer())
      .build()
      .refine(|v| v.get("n").and_then(ConfigValue::as_i64).is_some_and(|n| n > 0), "a.n must be positive"),
    SchemaType::object().required_field("kind", SchemaType::literal("b")).required_field("n", SchemaType::integer()).build(),
  ]);
  assert!(tagged_refined.validate(&cfg_val!({ "kind" => "a", "n" => 1 })).is_ok());
  assert_eq!(tagged_refined.validate(&cfg_val!({ "kind" => "a", "n" => -1 })).unwrap_err().code, SchemaErrorCode::UnionNoMatch);

  // 6. Optional bypasses refinement on Null
  let opt_refined = SchemaType::integer().refine(|v| v.as_i64().is_some_and(|n| n > 0), "positive").optional();
  assert!(opt_refined.validate(&ConfigValue::Null).is_ok());
  assert_eq!(opt_refined.validate(&cfg_val!(0)).unwrap_err().code, SchemaErrorCode::Custom);

  // 7. Step budget enforcement across many refined array items
  let budget_schema = SchemaType::array(SchemaType::integer().refine(|_| true, "ok")).build();
  let big_arr = ConfigValue::Array(vec![cfg_val!(1); 10_000]);
  assert_eq!(budget_schema.validate(&big_arr).unwrap_err().code, SchemaErrorCode::StepBudgetExceeded);

  // 8. Clone, PartialEq, and Serialize rejection (root and nested)
  let cloned = port_range.clone();
  assert_eq!(port_range, cloned);
  assert_ne!(
    port_range,
    SchemaType::object().required_field("min_port", SchemaType::integer_range(Some(1), Some(65535))).required_field("max_port", SchemaType::integer_range(Some(1), Some(65535))).build()
  );
  assert_eq!(postcard::to_allocvec(&port_range), Err(postcard::Error::SerdeSerCustom));
  assert_eq!(postcard::to_allocvec(&auth_schema), Err(postcard::Error::SerdeSerCustom));
  assert!(format!("{port_range:?}").contains("refinements"));
}

#[test]
fn wave4a_declarative_scalar_coercion() {
  // 1. Boolean coercion (constructor and fluent .coerce())
  let cb = SchemaType::coerce_boolean();
  assert!(cb.is_coercing());
  assert_eq!(cb, SchemaType::boolean().coerce());
  for (input, expected) in [("true", true), ("TRUE", true), (" True ", true), ("1", true), (" 1 ", true), ("false", false), ("FALSE", false), (" 0 ", false)] {
    assert!(cb.validate(&cfg_val!(input)).is_ok(), "validate failed for {input:?}");
    assert_eq!(cb.resolve(&cfg_val!(input)).unwrap(), ConfigValue::Bool(expected));
  }
  assert_eq!(cb.resolve(&cfg_val!(true)).unwrap(), ConfigValue::Bool(true));
  for bad in [cfg_val!("maybe"), cfg_val!("2"), cfg_val!(""), cfg_val!(1), ConfigValue::Null, cfg_val!([true])] {
    assert_eq!(cb.validate(&bad).unwrap_err().code, SchemaErrorCode::TypeMismatch, "expected TypeMismatch for {bad:?}");
  }

  // 2. Integer coercion with bounds & multiple_of applied after coercion
  let ci = SchemaType::integer_range(Some(1), Some(65535)).multiple_of_i64(2).coerce();
  assert!(ci.is_coercing());
  assert_eq!(ci.resolve(&cfg_val!("8080")).unwrap(), ConfigValue::Int(8080));
  assert_eq!(ci.resolve(&cfg_val!(" 442 ")).unwrap(), ConfigValue::Int(442));
  assert!(ci.validate(&cfg_val!("8080")).is_ok());
  assert_eq!(ci.validate(&cfg_val!("0")).unwrap_err().code, SchemaErrorCode::Minimum);
  assert_eq!(ci.validate(&cfg_val!("70000")).unwrap_err().code, SchemaErrorCode::Maximum);
  assert_eq!(ci.validate(&cfg_val!("8081")).unwrap_err().code, SchemaErrorCode::MultipleOf);
  for bad in [cfg_val!("abc"), cfg_val!("3.14"), cfg_val!("NaN"), cfg_val!("Infinity"), ConfigValue::Null, cfg_val!({})] {
    assert_eq!(ci.validate(&bad).unwrap_err().code, SchemaErrorCode::TypeMismatch);
  }
  assert_eq!(SchemaType::coerce_integer().resolve(&cfg_val!("-42")).unwrap(), ConfigValue::Int(-42));

  // 3. Number coercion with bounds & non-finite rejection
  let cn = SchemaType::number_range(Some(0.0), Some(100.0)).coerce();
  assert_eq!(cn.resolve(&cfg_val!("3.5")).unwrap(), ConfigValue::Float(3.5));
  assert_eq!(cn.resolve(&cfg_val!(" 42 ")).unwrap(), ConfigValue::Float(42.0));
  assert_eq!(cn.validate(&cfg_val!("-0.5")).unwrap_err().code, SchemaErrorCode::Minimum);
  assert_eq!(cn.validate(&cfg_val!("100.5")).unwrap_err().code, SchemaErrorCode::Maximum);
  for non_fin in ["NaN", "Infinity", "-Infinity", "inf", "-inf"] {
    assert_eq!(cn.validate(&cfg_val!(non_fin)).unwrap_err().code, SchemaErrorCode::NonFiniteNumber, "expected NonFiniteNumber for {non_fin}");
  }
  assert_eq!(cn.validate(&cfg_val!("not-a-number")).unwrap_err().code, SchemaErrorCode::TypeMismatch);
  assert_eq!(SchemaType::coerce_number().resolve(&cfg_val!("-1.25")).unwrap(), ConfigValue::Float(-1.25));

  // 4. String coercion with length/case/one_of applied after coercion
  let cs = SchemaType::coerce_string().min_len(2).max_len(6).to_uppercase();
  assert_eq!(cs.resolve(&cfg_val!(42)).unwrap(), ConfigValue::String("42".into()));
  assert_eq!(cs.resolve(&cfg_val!(true)).unwrap(), ConfigValue::String("TRUE".into()));
  assert_eq!(cs.resolve(&cfg_val!(2.5)).unwrap(), ConfigValue::String("2.5".into()));
  assert_eq!(cs.resolve(&cfg_val!("ab")).unwrap(), ConfigValue::String("AB".into()));
  assert_eq!(cs.validate(&cfg_val!(7)).unwrap_err().code, SchemaErrorCode::MinLength);
  assert_eq!(cs.validate(&cfg_val!(1234567)).unwrap_err().code, SchemaErrorCode::MaxLength);
  assert_eq!(cs.validate(&ConfigValue::Float(f64::NAN)).unwrap_err().code, SchemaErrorCode::NonFiniteNumber);
  for bad in [ConfigValue::Null, cfg_val!([1]), cfg_val!({ "a" => 1 })] {
    assert_eq!(cs.validate(&bad).unwrap_err().code, SchemaErrorCode::TypeMismatch);
  }

  // 5. Nested object with coerced fields + strict sibling fields + refinement seeing coerced value
  let env_schema = SchemaType::object()
    .required_field("port", SchemaType::integer_range(Some(1), Some(65535)).coerce().refine(|v| v.as_i64() != Some(22), "port 22 forbidden"))
    .required_field("debug", SchemaType::coerce_boolean())
    .required_field("timeout", SchemaType::number_range(Some(0.1), Some(60.0)).coerce())
    .required_field("api_version", SchemaType::integer())
    .build();
  let raw_env = cfg_val!({ "port" => "8080", "debug" => "true", "timeout" => "2.5", "api_version" => 2 });
  assert!(env_schema.validate(&raw_env).is_ok());
  assert_eq!(env_schema.resolve(&raw_env).unwrap(), cfg_val!({ "port" => 8080, "debug" => true, "timeout" => 2.5, "api_version" => 2 }));
  // Strict sibling field rejects string
  let bad_strict = cfg_val!({ "port" => "8080", "debug" => "true", "timeout" => "2.5", "api_version" => "2" });
  assert_eq!(env_schema.validate(&bad_strict).unwrap_err().code, SchemaErrorCode::TypeMismatch);
  // Refinement sees coerced Int(22)
  let bad_ref = cfg_val!({ "port" => "22", "debug" => "false", "timeout" => "1.0", "api_version" => 2 });
  assert_eq!(env_schema.validate(&bad_ref).unwrap_err().code, SchemaErrorCode::Custom);

  // 6. Union with coerced variant
  let u = SchemaType::union([SchemaType::coerce_integer(), SchemaType::boolean()]);
  assert_eq!(u.resolve(&cfg_val!("123")).unwrap(), ConfigValue::Int(123));
  assert_eq!(u.resolve(&cfg_val!(false)).unwrap(), ConfigValue::Bool(false));

  // 7. Postcard round-trip & compiled parity
  let ser_obj = SchemaType::object()
    .required_field("port", SchemaType::integer_range(Some(1), Some(65535)).coerce())
    .required_field("debug", SchemaType::coerce_boolean())
    .required_field("api_version", SchemaType::integer())
    .build();
  for s in [&cb, &ci, &cn, &cs, &SchemaType::integer(), &ser_obj, &u] {
    assert_postcard_rt(s);
  }
  assert!(!SchemaType::boolean().is_coercing());
  assert!(format!("{cb:?}").contains("coerce"));
}

#[test]
fn object_merge_preserves_refinements_from_both_schemas() {
  let base = SchemaType::object()
    .required_field("host", SchemaType::string().non_empty())
    .required_field("port", SchemaType::integer_range(Some(1), Some(65535)))
    .build()
    .refine(|v| !(v.get("host").and_then(ConfigValue::as_str) == Some("localhost") && v.get("port").and_then(ConfigValue::as_i64) == Some(80)), "localhost cannot bind port 80");

  let range = SchemaType::object()
    .required_field("min", SchemaType::integer())
    .required_field("max", SchemaType::integer())
    .build()
    .refine(
      |v| match (v.get("min").and_then(ConfigValue::as_i64), v.get("max").and_then(ConfigValue::as_i64)) {
        (Some(lo), Some(hi)) => lo <= hi,
        _ => false,
      },
      "min must be <= max",
    )
    .refine_at(|v| v.get("max").and_then(ConfigValue::as_i64).is_some_and(|hi| hi <= 100), [PathSegment::Key("max".into())], "max must be <= 100")
    .super_refine(|v, ctx| {
      if v.get("min").and_then(ConfigValue::as_i64) == Some(0) && v.get("max").and_then(ConfigValue::as_i64) == Some(0) {
        ctx.add_issue_at_key("min", "range cannot be [0, 0]");
      }
    });

  let merged = base.merge(range);

  // Valid value satisfies both left and right refinements
  let ok = cfg_val!({ "host" => "example.com", "port" => 80, "min" => 1, "max" => 10 });
  assert!(merged.validate(&ok).is_ok());
  assert_eq!(merged.resolve(&ok).unwrap(), ok);

  // Left-hand refinement still enforced
  let bad_left = cfg_val!({ "host" => "localhost", "port" => 80, "min" => 1, "max" => 10 });
  let err_left = merged.validate(&bad_left).unwrap_err();
  assert_eq!(err_left.code, SchemaErrorCode::Custom);
  assert_eq!(err_left.message, "localhost cannot bind port 80");
  assert_eq!(merged.resolve(&bad_left).unwrap_err().message, "localhost cannot bind port 80");

  // Right-hand refine (min <= max) enforced
  let bad_range = cfg_val!({ "host" => "example.com", "port" => 8080, "min" => 20, "max" => 10 });
  let err_range = merged.validate(&bad_range).unwrap_err();
  assert_eq!(err_range.code, SchemaErrorCode::Custom);
  assert_eq!(err_range.message, "min must be <= max");
  assert_eq!(merged.resolve(&bad_range).unwrap_err().message, "min must be <= max");

  // Right-hand refine_at enforced with relative path
  let bad_max = cfg_val!({ "host" => "example.com", "port" => 8080, "min" => 1, "max" => 200 });
  let err_max = merged.validate(&bad_max).unwrap_err();
  assert_eq!(err_max.code, SchemaErrorCode::Custom);
  assert_eq!(err_max.path, "$.max");
  assert_eq!(err_max.message, "max must be <= 100");

  // Right-hand super_refine enforced
  let bad_zero = cfg_val!({ "host" => "example.com", "port" => 8080, "min" => 0, "max" => 0 });
  let err_zero = merged.validate(&bad_zero).unwrap_err();
  assert_eq!(err_zero.code, SchemaErrorCode::Custom);
  assert_eq!(err_zero.path, "$.min");
  assert_eq!(err_zero.message, "range cannot be [0, 0]");
}

#[test]
fn conditional_branch_switch_applies_transforms_and_defaults_idempotently() {
  // 1. Transform on else-branch causes value to match if-schema; then-branch transform must apply on pass 1.
  let cond_str = SchemaType::conditional(SchemaType::literal("admin"), Some(SchemaType::string().to_uppercase()), Some(SchemaType::string().trim()));
  let pass1 = cond_str.resolve(&cfg_val!("  admin  ")).unwrap();
  assert_eq!(pass1, cfg_val!("ADMIN"));
  let pass2 = cond_str.resolve(&pass1).unwrap();
  assert_eq!(pass2, cfg_val!("ADMIN"));
  assert!(cond_str.validate(&cfg_val!("  admin  ")).is_ok());

  // Non-matching value stays on else-branch and trims cleanly
  assert_eq!(cond_str.resolve(&cfg_val!("  user  ")).unwrap(), cfg_val!("user"));

  // 2. Branch switch into an object schema with defaults must inject those defaults on pass 1.
  let cond_obj = SchemaType::conditional(
    SchemaType::object().required_field("role", SchemaType::literal("admin")).lenient().build(),
    Some(SchemaType::object().required_field("role", SchemaType::string()).field_with_default("level", SchemaType::integer(), cfg_val!(10)).lenient().build()),
    Some(SchemaType::object().required_field("role", SchemaType::string().trim()).lenient().build()),
  );
  let obj_pass1 = cond_obj.resolve(&cfg_val!({ "role" => "  admin  " })).unwrap();
  assert_eq!(obj_pass1, cfg_val!({ "role" => "admin", "level" => 10 }));
  let obj_pass2 = cond_obj.resolve(&obj_pass1).unwrap();
  assert_eq!(obj_pass2, obj_pass1);

  // 3. Oscillating conditional terminates cleanly without infinite recursion/loop.
  let osc = SchemaType::conditional(SchemaType::literal("admin"), Some(SchemaType::string().to_uppercase()), Some(SchemaType::string().to_lowercase()));
  assert!(osc.validate(&cfg_val!("admin")).is_ok());
  let osc_out = osc.resolve(&cfg_val!("admin")).unwrap();
  assert_eq!(osc_out, cfg_val!("admin"));
}

#[test]
fn custom_transform_try_transform_and_pipe_combinators() {
  // 1. .transform() + .pipe(): parse trimmed string into bounded integer.
  let parse_port = SchemaType::string()
    .trim()
    .try_transform(|v, ctx| match v {
      ConfigValue::String(s) => match s.parse::<i64>() {
        Ok(n) => Some(ConfigValue::Int(n)),
        Err(_) => {
          ctx.add_issue(format!("invalid port string: {s:?}"));
          None
        }
      },
      _ => None,
    })
    .pipe(SchemaType::integer_range(Some(1), Some(65535)));

  assert_eq!(parse_port.resolve(&cfg_val!("  8080  ")).unwrap(), cfg_val!(8080));
  assert!(parse_port.validate(&cfg_val!("  8080  ")).is_ok());

  let err_bad = parse_port.resolve(&cfg_val!("not-a-port")).unwrap_err();
  assert_eq!(err_bad.code, SchemaErrorCode::Custom);
  assert!(err_bad.message.contains("invalid port string"));
  assert_eq!(parse_port.validate(&cfg_val!("not-a-port")).unwrap_err().code, SchemaErrorCode::Custom);

  let err_range = parse_port.resolve(&cfg_val!("70000")).unwrap_err();
  assert_eq!(err_range.code, SchemaErrorCode::Maximum);
  assert_eq!(parse_port.validate(&cfg_val!("70000")).unwrap_err().code, SchemaErrorCode::Maximum);

  // 2. Interleaved .refine().transform().refine() executes in exact registration order.
  let ordered = SchemaType::string()
    .refine(|v| v.as_str().is_some_and(|s| s.starts_with("id:")), "must start with id:")
    .transform(|v| match v {
      ConfigValue::String(s) => ConfigValue::Int(s.trim_start_matches("id:").len() as i64),
      other => other,
    })
    .refine(|v| v.as_i64().is_some_and(|n| n >= 3), "suffix too short");

  assert_eq!(ordered.resolve(&cfg_val!("id:abc")).unwrap(), cfg_val!(3));
  assert!(ordered.validate(&cfg_val!("id:abc")).is_ok());
  assert!(ordered.validate(&cfg_val!("bad:abc")).unwrap_err().message.contains("must start with id:"));
  assert!(ordered.validate(&cfg_val!("id:ab")).unwrap_err().message.contains("suffix too short"));

  // 3. try_transform returning None without explicit issue produces a Custom error; custom path is preserved.
  let silent_none = SchemaType::integer().try_transform(|_, _| None);
  assert_eq!(silent_none.resolve(&cfg_val!(1)).unwrap_err().code, SchemaErrorCode::Custom);

  let pathed = SchemaType::object().required_field("a", SchemaType::integer()).build().try_transform(|_, ctx| {
    ctx.add_issue_at_key("a", "bad field a");
    None
  });
  let perr = pathed.resolve(&cfg_val!({ "a" => 1 })).unwrap_err();
  assert_eq!(perr.path, "$.a");
  assert_eq!(perr.message, "bad field a");

  // 4. Pipe inside Object, Array, Optional, Union, and object .merge() preserving transforms.
  let obj = SchemaType::object()
    .required_field("port", parse_port.clone())
    .optional_field(
      "tag",
      SchemaType::string().transform(|v| match v {
        ConfigValue::String(s) => ConfigValue::String(format!("v-{s}")),
        o => o,
      }),
    )
    .build();
  let resolved = obj.resolve(&cfg_val!({ "port" => "443", "tag" => "prod" })).unwrap();
  assert_eq!(resolved, cfg_val!({ "port" => 443, "tag" => "v-prod" }));

  let merged = SchemaType::object().required_field("x", SchemaType::integer()).build().merge(SchemaType::object().required_field("y", SchemaType::integer()).build().transform(|mut v| {
    if let Some(o) = v.as_object_mut() {
      o.insert("sum", ConfigValue::Int(o.get("x").and_then(ConfigValue::as_i64).unwrap_or(0) + o.get("y").and_then(ConfigValue::as_i64).unwrap_or(0)));
    }
    v
  }));
  let mres = merged.resolve(&cfg_val!({ "x" => 2, "y" => 3 })).unwrap();
  assert_eq!(mres, cfg_val!({ "x" => 2, "y" => 3, "sum" => 5 }));

  // 5. Clone, PartialEq, Debug, and serde behavior.
  let cloned = parse_port.clone();
  assert_eq!(parse_port, cloned);
  assert!(format!("{ordered:?}").contains("refinements"));
  assert!(format!("{ordered:?}").contains("transforms"));
  assert!(postcard::to_allocvec(&ordered).is_err(), "schemas with runtime transforms must reject serialization");

  // Pure .pipe() without runtime hooks roundtrips via postcard cleanly.
  let pure_pipe = SchemaType::string().trim().pipe(SchemaType::string().min_len(2).to_uppercase());
  let bytes = postcard::to_allocvec(&pure_pipe).unwrap();
  let decoded: SchemaType = postcard::from_bytes(&bytes).unwrap();
  assert_eq!(decoded, pure_pipe);
  assert_eq!(decoded.resolve(&cfg_val!("  hi  ")).unwrap(), cfg_val!("HI"));
  assert!(decoded.validate(&cfg_val!("  a  ")).is_err());
}

#[test]
fn all_of_kind_mask_preserves_pre_transform_kinds_in_union_and_one_of() {
  // 1. AllOf([coerce_integer(), integer_range(0, 100)]) inside Union:
  //    string "42" must not be filtered out by the downstream integer kind mask.
  let union_coerced = SchemaType::union([SchemaType::all_of([SchemaType::coerce_integer(), SchemaType::integer_range(Some(0), Some(100))]), SchemaType::boolean()]);
  assert!(union_coerced.validate(&cfg_val!("42")).is_ok());
  assert_eq!(union_coerced.resolve(&cfg_val!("42")).unwrap(), cfg_val!(42));
  assert_eq!(union_coerced.resolve_cow(&cfg_val!("42")).unwrap().into_owned(), cfg_val!(42));
  assert_eq!(union_coerced.resolve_owned(cfg_val!("42")).unwrap(), cfg_val!(42));
  assert!(union_coerced.validate(&cfg_val!(42)).is_ok());
  assert_eq!(union_coerced.resolve(&cfg_val!(42)).unwrap(), cfg_val!(42));
  assert!(union_coerced.validate(&cfg_val!(true)).is_ok());
  assert_eq!(union_coerced.resolve(&cfg_val!("999")).unwrap_err().code, SchemaErrorCode::UnionNoMatch);
  assert_eq!(union_coerced.validate(&cfg_val!("abc")).unwrap_err().code, SchemaErrorCode::UnionNoMatch);

  // 2. Same coercion pipeline inside OneOf alongside a disjoint string variant.
  let one_of_coerced = SchemaType::one_of_schemas([SchemaType::all_of([SchemaType::coerce_integer(), SchemaType::integer_range(Some(0), Some(100))]), SchemaType::string().starts_with("str:")]);
  assert!(one_of_coerced.validate(&cfg_val!("42")).is_ok());
  assert_eq!(one_of_coerced.resolve(&cfg_val!("42")).unwrap(), cfg_val!(42));
  assert_eq!(one_of_coerced.resolve(&cfg_val!("str:hello")).unwrap(), cfg_val!("str:hello"));
  assert_eq!(one_of_coerced.resolve(&cfg_val!(42)).unwrap(), cfg_val!(42));
  assert_eq!(one_of_coerced.validate(&cfg_val!("150")).unwrap_err().code, SchemaErrorCode::UnionNoMatch);

  // 3. Boolean coercion pipeline inside Union.
  let union_bool = SchemaType::union([SchemaType::all_of([SchemaType::coerce_boolean(), SchemaType::literal(true)]), SchemaType::integer()]);
  assert!(union_bool.validate(&cfg_val!("true")).is_ok());
  assert_eq!(union_bool.resolve(&cfg_val!("true")).unwrap(), cfg_val!(true));
  assert_eq!(union_bool.validate(&cfg_val!("false")).unwrap_err().code, SchemaErrorCode::UnionNoMatch);
  assert_eq!(union_bool.resolve(&cfg_val!(7)).unwrap(), cfg_val!(7));

  // 4. AllOf with a runtime Transform changing kind (String -> Int) inside Union and OneOf.
  let parse_int = SchemaType::string().try_transform(|v, _| match v {
    ConfigValue::String(s) => s.trim().parse::<i64>().ok().map(ConfigValue::Int),
    _ => None,
  });
  let union_transform = SchemaType::union([SchemaType::all_of([parse_int.clone(), SchemaType::integer_range(Some(10), Some(50))]), SchemaType::boolean()]);
  assert!(union_transform.validate(&cfg_val!("25")).is_ok());
  assert_eq!(union_transform.resolve(&cfg_val!("25")).unwrap(), cfg_val!(25));
  assert_eq!(union_transform.validate(&cfg_val!("5")).unwrap_err().code, SchemaErrorCode::UnionNoMatch);

  let one_of_transform = SchemaType::one_of_schemas([SchemaType::all_of([parse_int, SchemaType::integer_range(Some(10), Some(50))]), SchemaType::string().starts_with("tag:")]);
  assert!(one_of_transform.validate(&cfg_val!("25")).is_ok());
  assert_eq!(one_of_transform.resolve(&cfg_val!("25")).unwrap(), cfg_val!(25));
  assert_eq!(one_of_transform.resolve(&cfg_val!("tag:ok")).unwrap(), cfg_val!("tag:ok"));

  // 5. AllOf with Coerce behind a $defs/$ref inside Union.
  let ref_coerced = SchemaType::defs(
    [("coerced_int", SchemaType::coerce_integer())],
    SchemaType::union([SchemaType::all_of([SchemaType::ref_def("coerced_int"), SchemaType::integer_range(Some(1), Some(100))]), SchemaType::boolean()]),
  );
  assert!(ref_coerced.validate(&cfg_val!("42")).is_ok());
  assert_eq!(ref_coerced.resolve(&cfg_val!("42")).unwrap(), cfg_val!(42));

  // 6. Downstream fatal error after Coerce in AllOf still propagates through Union.
  let fatal_after_coerce = SchemaType::union([SchemaType::all_of([SchemaType::coerce_integer(), SchemaType::ref_def("missing")]), SchemaType::boolean()]);
  assert_eq!(fatal_after_coerce.validate(&cfg_val!("42")).unwrap_err().code, SchemaErrorCode::UnresolvedRef);
  assert_eq!(fatal_after_coerce.resolve(&cfg_val!("42")).unwrap_err().code, SchemaErrorCode::UnresolvedRef);
}

#[test]
fn dependent_schemas_revalidates_mutated_primitives() {
  // 1. Int mutated out of parent range (same ConfigValue::Int variant) must be rejected.
  let int_dep = SchemaType::object()
    .required_field("flag", SchemaType::boolean())
    .required_field("count", s_ir(Some(0), Some(10)))
    .dependent_schema("flag", SchemaType::object().lenient().optional_field("count", s_int().transform(|v| ConfigValue::Int(v.as_i64().unwrap() + 100))).build())
    .build();
  let int_in = cfg_val!({ "flag" => true, "count" => 5 });
  assert_err_path_contains(int_dep.validate(&int_in), "$.count", "above the maximum");
  assert_err_path_contains(int_dep.resolve(&int_in), "$.count", "above the maximum");
  assert_compiled_parity(&int_dep, &[int_in]);

  // Int mutated within parent range succeeds and returns mutated value.
  let int_ok_dep = SchemaType::object()
    .required_field("flag", SchemaType::boolean())
    .required_field("count", s_ir(Some(0), Some(10)))
    .dependent_schema("flag", SchemaType::object().lenient().optional_field("count", s_int().transform(|v| ConfigValue::Int(v.as_i64().unwrap() + 3))).build())
    .build();
  let int_ok_in = cfg_val!({ "flag" => true, "count" => 5 });
  assert!(int_ok_dep.validate(&int_ok_in).is_ok());
  assert_eq!(int_ok_dep.resolve(&int_ok_in).unwrap(), cfg_val!({ "flag" => true, "count" => 8 }));
  assert_compiled_parity(&int_ok_dep, &[int_ok_in]);

  // 2. Float mutated out of parent range or to NaN (same ConfigValue::Float variant) must be rejected.
  let float_dep = SchemaType::object()
    .required_field("flag", SchemaType::boolean())
    .required_field("ratio", SchemaType::number_range(Some(0.0), Some(1.0)))
    .dependent_schema("flag", SchemaType::object().lenient().optional_field("ratio", SchemaType::number().transform(|v| ConfigValue::Float(v.as_f64().unwrap() * 10.0))).build())
    .build();
  let float_in = cfg_val!({ "flag" => true, "ratio" => 0.5 });
  assert_err_path_contains(float_dep.validate(&float_in), "$.ratio", "above the maximum");
  assert_err_path_contains(float_dep.resolve(&float_in), "$.ratio", "above the maximum");
  assert_compiled_parity(&float_dep, &[float_in]);

  let nan_dep = SchemaType::object()
    .required_field("flag", SchemaType::boolean())
    .required_field("ratio", SchemaType::number_range(Some(0.0), Some(1.0)))
    .dependent_schema("flag", SchemaType::object().lenient().optional_field("ratio", SchemaType::number().transform(|_| ConfigValue::Float(f64::NAN))).build())
    .build();
  let nan_in = cfg_val!({ "flag" => true, "ratio" => 0.5 });
  assert_eq!(nan_dep.validate(&nan_in).unwrap_err().code, SchemaErrorCode::NonFiniteNumber);
  assert_eq!(nan_dep.resolve(&nan_in).unwrap_err().code, SchemaErrorCode::NonFiniteNumber);

  // 3. Bool mutated to violate parent literal(true) (same ConfigValue::Bool variant) must be rejected.
  let bool_dep = SchemaType::object()
    .required_field("flag", SchemaType::boolean())
    .required_field("enabled", SchemaType::literal(true))
    .dependent_schema("flag", SchemaType::object().lenient().optional_field("enabled", SchemaType::boolean().transform(|v| ConfigValue::Bool(!v.as_bool().unwrap()))).build())
    .build();
  let bool_in = cfg_val!({ "flag" => true, "enabled" => true });
  assert_eq!(bool_dep.validate(&bool_in).unwrap_err().code, SchemaErrorCode::ConstMismatch);
  assert_eq!(bool_dep.resolve(&bool_in).unwrap_err().code, SchemaErrorCode::ConstMismatch);
  assert_compiled_parity(&bool_dep, &[bool_in]);

  // 4. String mutated outside parent enum constraint must be rejected.
  let str_dep = SchemaType::object()
    .required_field("flag", SchemaType::boolean())
    .required_field("role", SchemaType::one_of(["admin", "user"]))
    .dependent_schema("flag", SchemaType::object().lenient().optional_field("role", s_str().transform(|_| cfg_val!("guest"))).build())
    .build();
  let str_in = cfg_val!({ "flag" => true, "role" => "user" });
  assert_eq!(str_dep.validate(&str_in).unwrap_err().code, SchemaErrorCode::EnumMismatch);
  assert_eq!(str_dep.resolve(&str_in).unwrap_err().code, SchemaErrorCode::EnumMismatch);
  assert_compiled_parity(&str_dep, &[str_in]);

  // 5. Dependent schema transforming root object into a non-object must be rejected.
  let root_dep = SchemaType::object().required_field("flag", SchemaType::boolean()).dependent_schema("flag", SchemaType::object().lenient().build().transform(|_| cfg_val!(42))).build();
  let root_in = cfg_val!({ "flag" => true });
  assert_eq!(root_dep.validate(&root_in).unwrap_err().code, SchemaErrorCode::TypeMismatch);
  assert_eq!(root_dep.resolve(&root_in).unwrap_err().code, SchemaErrorCode::TypeMismatch);
}

#[test]
fn all_of_transformed_and_defaulted_branches() {
  let parse_int = SchemaType::string().try_transform(|v, _| match v {
    ConfigValue::String(s) => s.trim().parse::<i64>().ok().map(ConfigValue::Int),
    _ => None,
  });

  // 1. Earlier branch transforms String -> Int, later branch transforms Int -> Int + 1.
  let chain_tf = SchemaType::all_of([parse_int.clone(), s_ir(Some(0), Some(100)).transform(|v| ConfigValue::Int(v.as_i64().unwrap() + 1))]);
  assert!(chain_tf.validate(&cfg_val!("42")).is_ok());
  assert_eq!(chain_tf.resolve(&cfg_val!("42")).unwrap(), cfg_val!(43));
  assert_eq!(chain_tf.validate(&cfg_val!("150")).unwrap_err().code, SchemaErrorCode::Maximum);
  assert_eq!(chain_tf.resolve(&cfg_val!("bad")).unwrap_err().code, SchemaErrorCode::Custom);
  assert_compiled_parity(&chain_tf, &[cfg_val!("42"), cfg_val!("150"), cfg_val!("bad")]);

  // 2. Earlier branch transforms object field String -> Int, later branch injects default.
  let obj_tf_then_def =
    SchemaType::all_of([SchemaType::object().required_field("n", parse_int).lenient().build(), SchemaType::object().field_with_default("b", s_int(), cfg_val!(7)).lenient().build()]);
  let obj_in = cfg_val!({ "n" => "42" });
  assert!(obj_tf_then_def.validate(&obj_in).is_ok());
  assert_eq!(obj_tf_then_def.resolve(&obj_in).unwrap(), cfg_val!({ "n" => 42, "b" => 7 }));
  assert_compiled_parity(&obj_tf_then_def, &[obj_in]);

  // 3. Earlier branch validates prefix & strips it, later branch uppercases.
  let strip_then_upper = SchemaType::all_of([s_str().starts_with("pre_").transform(|v| ConfigValue::String(v.as_str().unwrap().strip_prefix("pre_").unwrap().to_owned())), s_str().to_uppercase()]);
  assert!(strip_then_upper.validate(&cfg_val!("pre_abc")).is_ok());
  assert_eq!(strip_then_upper.resolve(&cfg_val!("pre_abc")).unwrap(), cfg_val!("ABC"));
  assert_eq!(strip_then_upper.validate(&cfg_val!("nope")).unwrap_err().code, SchemaErrorCode::StartsWith);
  assert_compiled_parity(&strip_then_upper, &[cfg_val!("pre_abc"), cfg_val!("nope")]);

  // 4. Earlier branch constrains value, later branch coerces (integer_range before coerce_integer).
  let range_before_coerce = SchemaType::all_of([s_ir(Some(0), Some(100)), SchemaType::coerce_integer()]);
  assert!(range_before_coerce.validate(&cfg_val!("42")).is_ok());
  assert_eq!(range_before_coerce.resolve(&cfg_val!("42")).unwrap(), cfg_val!(42));
  assert_eq!(range_before_coerce.validate(&cfg_val!("150")).unwrap_err().code, SchemaErrorCode::Maximum);
  assert_eq!(range_before_coerce.resolve(&cfg_val!(150)).unwrap_err().code, SchemaErrorCode::Maximum);
  assert_eq!(range_before_coerce.validate(&cfg_val!("abc")).unwrap_err().code, SchemaErrorCode::TypeMismatch);
  assert_compiled_parity(&range_before_coerce, &[cfg_val!("42"), cfg_val!(42), cfg_val!("150"), cfg_val!(150), cfg_val!("abc")]);

  // 5. AllOf([constraint, coerce]) inside Union and OneOf preserves pre-transform kind mask.
  let union_late_coerce = SchemaType::union([range_before_coerce.clone(), SchemaType::boolean()]);
  assert!(union_late_coerce.validate(&cfg_val!("42")).is_ok());
  assert_eq!(union_late_coerce.resolve(&cfg_val!("42")).unwrap(), cfg_val!(42));
  assert_eq!(union_late_coerce.resolve(&cfg_val!(true)).unwrap(), cfg_val!(true));
  assert_eq!(union_late_coerce.validate(&cfg_val!("150")).unwrap_err().code, SchemaErrorCode::UnionNoMatch);
  assert_compiled_parity(&union_late_coerce, &[cfg_val!("42"), cfg_val!(true), cfg_val!("150")]);

  // 6. Earlier branch checks starts_with, later branch trims & lowercases.
  let affix_before_norm = SchemaType::all_of([s_str().starts_with("hi"), s_str().trim().to_lowercase()]);
  assert!(affix_before_norm.validate(&cfg_val!("  HI THERE  ")).is_ok());
  assert_eq!(affix_before_norm.resolve(&cfg_val!("  HI THERE  ")).unwrap(), cfg_val!("hi there"));
  assert_eq!(affix_before_norm.validate(&cfg_val!("  BYE  ")).unwrap_err().code, SchemaErrorCode::StartsWith);
  assert_compiled_parity(&affix_before_norm, &[cfg_val!("  HI THERE  "), cfg_val!("  BYE  ")]);

  // 7. Earlier branch requires field `b`, later branch provides default for `b`.
  let req_before_default =
    SchemaType::all_of([SchemaType::object().required_field("a", s_int()).required_field("b", s_int()).build(), SchemaType::object().field_with_default("b", s_int(), cfg_val!(42)).lenient().build()]);
  let partial = cfg_val!({ "a" => 1 });
  assert_eq!(req_before_default.validate(&partial).unwrap_err().code, SchemaErrorCode::MissingRequired);
  assert_eq!(req_before_default.resolve(&partial).unwrap(), cfg_val!({ "a" => 1, "b" => 42 }));
  assert_compiled_parity(&req_before_default, &[partial, cfg_val!({ "a" => 1, "b" => 9 })]);

  // 8. Deferred earlier branch that also injects a default respects strictness of later branch.
  let deferred_def_lenient = SchemaType::all_of([
    SchemaType::object().required_field("a", s_int()).field_with_default("b", s_int(), cfg_val!(1)).lenient().build(),
    SchemaType::object().field_with_default("a", s_int(), cfg_val!(2)).lenient().build(),
  ]);
  assert_eq!(deferred_def_lenient.resolve(&cfg_val!({})).unwrap(), cfg_val!({ "a" => 2, "b" => 1 }));

  let deferred_def_strict = SchemaType::all_of([
    SchemaType::object().required_field("a", s_int()).field_with_default("b", s_int(), cfg_val!(1)).lenient().build(),
    SchemaType::object().field_with_default("a", s_int(), cfg_val!(2)).build(),
  ]);
  assert_eq!(deferred_def_strict.resolve(&cfg_val!({})).unwrap_err().code, SchemaErrorCode::UnknownField);

  // 9. Non-transformed earlier branch still rejects violating later transform.
  let non_tf_violated = SchemaType::all_of([s_str().trim(), s_str().ends_with("HI"), s_str().to_lowercase()]);
  assert_eq!(non_tf_violated.validate(&cfg_val!("  HI  ")).unwrap_err().code, SchemaErrorCode::EndsWith);
  assert_eq!(non_tf_violated.resolve(&cfg_val!("  HI  ")).unwrap_err().code, SchemaErrorCode::EndsWith);
}

#[test]
fn validation_fallback_combinator() {
  // 1. Primitive fallback: valid values pass through zero-copy; invalid values recover fallback.
  let port = s_ir(Some(1), Some(65535)).fallback(8080_i64);
  assert_eq!(port.fallback_value(), Some(&cfg_val!(8080)));
  let valid_port = cfg_val!(3000);
  assert!(port.validate(&valid_port).is_ok());
  assert!(matches!(port.resolve_cow(&valid_port).unwrap(), Cow::Borrowed(v) if v == &cfg_val!(3000)));
  for bad in [cfg_val!("bad"), cfg_val!(-5), cfg_val!(70000), cfg_val!(null), cfg_val!(true)] {
    assert!(port.validate(&bad).is_ok(), "expected fallback validate ok for {bad:?}");
    assert_eq!(port.resolve(&bad).unwrap(), cfg_val!(8080));
    assert!(matches!(port.resolve_cow(&bad).unwrap(), Cow::Owned(v) if v == cfg_val!(8080)));
    assert_eq!(port.resolve_owned(bad).unwrap(), cfg_val!(8080));
  }
  assert_compiled_parity(&port, &[cfg_val!(3000), cfg_val!("bad"), cfg_val!(-5), cfg_val!(null)]);

  // 2. Per-field recovery inside Objects (both SchemaType::fallback and ObjectBuilder::with_fallback).
  let cfg_schema = SchemaType::object()
    .required_field("host", s_str().non_empty())
    .field_with_default("port", s_ir(Some(1), Some(65535)), cfg_val!(8080))
    .with_fallback(8080_i64)
    .optional_field("retries", s_ir(Some(0), Some(5)).fallback(2_i64))
    .build();
  let bad_port_good_host = cfg_val!({ "host" => "localhost", "port" => "oops", "retries" => 99 });
  assert!(cfg_schema.validate(&bad_port_good_host).is_ok());
  assert_eq!(cfg_schema.resolve(&bad_port_good_host).unwrap(), cfg_val!({ "host" => "localhost", "port" => 8080, "retries" => 2 }));
  // Missing field with both default and fallback gets default on resolve.
  let missing_port = cfg_val!({ "host" => "localhost" });
  assert_eq!(cfg_schema.resolve(&missing_port).unwrap(), cfg_val!({ "host" => "localhost", "port" => 8080 }));
  // Invalid non-fallback sibling field still fails with exact path and code.
  let bad_host = cfg_val!({ "host" => "", "port" => "oops" });
  assert_eq!(cfg_schema.validate(&bad_host).unwrap_err().code, SchemaErrorCode::MinLength);
  assert_err_path_contains(cfg_schema.resolve(&bad_host), "$.host", "shorter than 1");
  assert_compiled_parity(&cfg_schema, &[bad_port_good_host, missing_port, bad_host]);

  // 3. Composition with coerce, trim, refine, pipe, Array(unique_items), and Union.
  let coerced_fb = SchemaType::coerce_integer().fallback(42_i64);
  assert_eq!(coerced_fb.resolve(&cfg_val!("10")).unwrap(), cfg_val!(10));
  assert_eq!(coerced_fb.resolve(&cfg_val!("abc")).unwrap(), cfg_val!(42));

  let trimmed_fb = s_str().trim().non_empty().fallback("anon");
  assert_eq!(trimmed_fb.resolve(&cfg_val!("  ok  ")).unwrap(), cfg_val!("ok"));
  assert_eq!(trimmed_fb.resolve(&cfg_val!("   ")).unwrap(), cfg_val!("anon"));

  let refined_fb = s_ir(Some(1), Some(10)).refine(|v| v.as_i64().is_some_and(|n| n % 2 == 0), "must be even").fallback(2_i64);
  assert_eq!(refined_fb.resolve(&cfg_val!(4)).unwrap(), cfg_val!(4));
  assert_eq!(refined_fb.resolve(&cfg_val!(3)).unwrap(), cfg_val!(2));
  assert_eq!(refined_fb.resolve(&cfg_val!("x")).unwrap(), cfg_val!(2));

  let piped_fb = s_ir(Some(1), Some(10)).fallback(5_i64).pipe(s_ir(Some(1), Some(10)));
  assert!(piped_fb.validate(&cfg_val!("bad")).is_ok());
  assert_eq!(piped_fb.resolve(&cfg_val!("bad")).unwrap(), cfg_val!(5));

  let unique_fb_arr = SchemaType::array(s_int().fallback(0_i64)).unique_items(true).build();
  assert_eq!(unique_fb_arr.resolve(&cfg_val!(["a", 1])).unwrap(), cfg_val!([0, 1]));
  assert_eq!(unique_fb_arr.validate(&cfg_val!(["a", "b"])).unwrap_err().code, SchemaErrorCode::UniqueItems);
  assert_eq!(unique_fb_arr.resolve(&cfg_val!(["a", "b"])).unwrap_err().code, SchemaErrorCode::UniqueItems);

  // Union with fallback variant matches any kind via kind mask = 63.
  let union_fb = SchemaType::union([SchemaType::boolean(), s_int().fallback(0_i64)]);
  assert_eq!(union_fb.resolve(&cfg_val!(true)).unwrap(), cfg_val!(true));
  assert_eq!(union_fb.resolve(&cfg_val!("anything")).unwrap(), cfg_val!(0));
  assert_compiled_parity(&union_fb, &[cfg_val!(true), cfg_val!(7), cfg_val!("anything")]);

  // Tagged-like union where tag field has fallback must not bypass fallback via tagged fast-path.
  let pseudo_tagged = SchemaType::union([
    SchemaType::object().required_field("kind", SchemaType::literal("a").fallback("a")).required_field("x", s_int()).build(),
    SchemaType::object().required_field("kind", SchemaType::literal("b")).required_field("y", s_str()).build(),
  ]);
  assert_eq!(pseudo_tagged.resolve(&cfg_val!({ "kind" => "wrong", "x" => 1 })).unwrap(), cfg_val!({ "kind" => "a", "x" => 1 }));

  // 4. Fatal errors (UnresolvedRef, MaxDepthExceeded) MUST NOT be swallowed by fallback.
  let unresolved_fb = SchemaType::ref_def("missing").fallback(0_i64);
  assert_eq!(unresolved_fb.validate(&cfg_val!(1)).unwrap_err().code, SchemaErrorCode::UnresolvedRef);
  assert_eq!(unresolved_fb.resolve(&cfg_val!(1)).unwrap_err().code, SchemaErrorCode::UnresolvedRef);

  let (deep_s, deep_v) = wrap_arr(s_int(), cfg_val!(1), MAX_SCHEMA_DEPTH + 1);
  let deep_fb = deep_s.fallback(0_i64);
  assert_eq!(deep_fb.validate(&deep_v).unwrap_err().code, SchemaErrorCode::MaxDepthExceeded);
  assert_eq!(deep_fb.resolve(&deep_v).unwrap_err().code, SchemaErrorCode::MaxDepthExceeded);

  // 5. Postcard round-trip, Clone, PartialEq, Debug, and with_defs preservation.
  assert_postcard_rt(&port);
  assert_postcard_rt(&cfg_schema);
  assert_eq!(port.clone(), port);
  assert_ne!(port, s_ir(Some(1), Some(65535)));
  assert!(format!("{port:?}").contains("fallback"));
  let defs_fb = SchemaType::ref_def("n").with_def("n", s_int()).fallback(9_i64);
  assert_eq!(defs_fb.resolve(&cfg_val!("bad")).unwrap(), cfg_val!(9));
}

#[test]
fn all_of_conjunction_soundness_revalidates_transformed_variants() {
  let parse_int = SchemaType::string().try_transform(|v, _| match v {
    ConfigValue::String(s) => s.trim().parse::<i64>().ok().map(ConfigValue::Int),
    _ => None,
  });

  // 1a. Counterexample 1 (resolve): strict object with `.trim()` field rejects unknown field injected by later default.
  let strict_trim_default =
    SchemaType::all_of([SchemaType::object().required_field("a", s_str().trim()).build(), SchemaType::object().field_with_default("b", s_int(), cfg_val!(42)).lenient().build()]);
  let in_trim = cfg_val!({ "a" => "  hi  " });
  assert_eq!(strict_trim_default.resolve(&in_trim).unwrap_err().code, SchemaErrorCode::UnknownField);
  assert_compiled_parity(&strict_trim_default, std::slice::from_ref(&in_trim));

  // 1b. Counterexample 1 (validate & resolve): strict object with `.trim()` field rejects unknown field injected by later transform/fallback.
  let inject_b = SchemaType::object().lenient().build().transform(|v| {
    let mut obj = v.as_object_ref().unwrap().clone();
    obj.insert("b".to_owned(), cfg_val!(42));
    ConfigValue::Object(obj)
  });
  let strict_trim_inject = SchemaType::all_of([SchemaType::object().required_field("a", s_str().trim()).build(), inject_b.clone()]);
  assert_eq!(strict_trim_inject.validate(&in_trim).unwrap_err().code, SchemaErrorCode::UnknownField);
  assert_eq!(strict_trim_inject.resolve(&in_trim).unwrap_err().code, SchemaErrorCode::UnknownField);
  assert_compiled_parity(&strict_trim_inject, std::slice::from_ref(&in_trim));

  let strict_trim_fallback = SchemaType::all_of([
    SchemaType::object().required_field("a", s_str().trim()).build(),
    SchemaType::object().required_field("b", s_int()).lenient().build().fallback(cfg_val!({ "a" => "hi", "b" => 42 })),
  ]);
  assert_eq!(strict_trim_fallback.validate(&in_trim).unwrap_err().code, SchemaErrorCode::UnknownField);
  assert_eq!(strict_trim_fallback.resolve(&in_trim).unwrap_err().code, SchemaErrorCode::UnknownField);
  assert_compiled_parity(&strict_trim_fallback, &[in_trim]);

  // 1c. Strict object with custom-transform field also rejects unknown field injected by later variant.
  let strict_custom_tf = SchemaType::all_of([SchemaType::object().required_field("a", parse_int.clone()).build(), inject_b]);
  let in_num_obj = cfg_val!({ "a" => "42" });
  assert_eq!(strict_custom_tf.validate(&in_num_obj).unwrap_err().code, SchemaErrorCode::UnknownField);
  assert_eq!(strict_custom_tf.resolve(&in_num_obj).unwrap_err().code, SchemaErrorCode::UnknownField);
  assert_compiled_parity(&strict_custom_tf, &[in_num_obj]);

  // 2. Counterexample 2 (validate & resolve): `.trim().min_len(5)` rejects 1-char `fallback` output from later variant.
  let trim_min_then_fallback = SchemaType::all_of([s_str().trim().min_len(5), s_str().starts_with("ok:").fallback("x")]);
  let in_hello = cfg_val!("  hello  ");
  assert_eq!(trim_min_then_fallback.validate(&in_hello).unwrap_err().code, SchemaErrorCode::MinLength);
  assert_eq!(trim_min_then_fallback.resolve(&in_hello).unwrap_err().code, SchemaErrorCode::MinLength);
  assert_eq!(trim_min_then_fallback.resolve(&cfg_val!("  ok:hello  ")).unwrap(), cfg_val!("ok:hello"));
  assert_compiled_parity(&trim_min_then_fallback, &[in_hello, cfg_val!("  ok:hello  ")]);

  // 3. Counterexample 3 (validate & resolve): deferred variant mutation must not bypass V1's `.starts_with("ok:")` when V1 has FLAG_TRANSFORM.
  let deferred_vs_v1_transform = SchemaType::all_of([s_str().starts_with("ok:").transform(|v| ConfigValue::String(v.as_str().unwrap().to_uppercase())), s_str().trim().starts_with("ok:")]);
  let in_ok = cfg_val!("  ok:hello  ");
  assert_eq!(deferred_vs_v1_transform.validate(&in_ok).unwrap_err().code, SchemaErrorCode::StartsWith);
  assert_eq!(deferred_vs_v1_transform.resolve(&in_ok).unwrap_err().code, SchemaErrorCode::StartsWith);
  assert_compiled_parity(&deferred_vs_v1_transform, std::slice::from_ref(&in_ok));

  let deferred_pipe_vs_v1 = SchemaType::all_of([SchemaType::pipe(s_str().starts_with("ok:"), s_str().to_uppercase()), s_str().trim().starts_with("ok:")]);
  assert_eq!(deferred_pipe_vs_v1.validate(&in_ok).unwrap_err().code, SchemaErrorCode::StartsWith);
  assert_eq!(deferred_pipe_vs_v1.resolve(&in_ok).unwrap_err().code, SchemaErrorCode::StartsWith);
  assert_compiled_parity(&deferred_pipe_vs_v1, std::slice::from_ref(&in_ok));

  // 4. Post-transform refine and Pipe target constraints are revalidated after later mutations.
  let post_refine_violated =
    SchemaType::all_of([parse_int.clone().refine(|v| v.as_i64().is_some_and(|n| n <= 100), "must be <= 100"), s_int().transform(|v| ConfigValue::Int(v.as_i64().unwrap() + 100))]);
  assert_eq!(post_refine_violated.validate(&cfg_val!("42")).unwrap_err().code, SchemaErrorCode::Custom);
  assert_eq!(post_refine_violated.resolve(&cfg_val!("42")).unwrap_err().code, SchemaErrorCode::Custom);
  assert_compiled_parity(&post_refine_violated, &[cfg_val!("42"), cfg_val!("0")]);

  let pipe_target_violated = SchemaType::all_of([SchemaType::pipe(parse_int.clone(), s_ir(Some(0), Some(100))), s_int().transform(|v| ConfigValue::Int(v.as_i64().unwrap() + 200))]);
  assert_eq!(pipe_target_violated.validate(&cfg_val!("42")).unwrap_err().code, SchemaErrorCode::Maximum);
  assert_eq!(pipe_target_violated.resolve(&cfg_val!("42")).unwrap_err().code, SchemaErrorCode::Maximum);
  assert_compiled_parity(&pipe_target_violated, &[cfg_val!("42")]);

  // 5. Legitimate idempotent & non-idempotent AllOf transforms continue to pass.
  let idempotent_chain = SchemaType::all_of([s_str().trim().min_len(3), s_str().to_lowercase(), s_str().starts_with("ok:")]);
  assert!(idempotent_chain.validate(&cfg_val!("  OK:hi  ")).is_ok());
  assert_eq!(idempotent_chain.resolve(&cfg_val!("  OK:hi  ")).unwrap(), cfg_val!("ok:hi"));
  assert_compiled_parity(&idempotent_chain, &[cfg_val!("  OK:hi  "), cfg_val!("  OK  ")]);

  let deferred_pipe_ok = SchemaType::all_of([SchemaType::pipe(s_str().starts_with("ok:"), s_str().to_uppercase()), s_str().trim()]);
  assert!(deferred_pipe_ok.validate(&in_ok).is_ok());
  assert_eq!(deferred_pipe_ok.resolve(&in_ok).unwrap(), cfg_val!("OK:HELLO"));
  assert_compiled_parity(&deferred_pipe_ok, &[in_ok]);

  let non_idem_ok = SchemaType::all_of([parse_int, s_ir(Some(0), Some(100)).transform(|v| ConfigValue::Int(v.as_i64().unwrap() + 1))]);
  assert!(non_idem_ok.validate(&cfg_val!("42")).is_ok());
  assert_eq!(non_idem_ok.resolve(&cfg_val!("42")).unwrap(), cfg_val!(43));
  assert_compiled_parity(&non_idem_ok, &[cfg_val!("42")]);
}

#[test]
fn dependent_schema_revalidation_uses_reval_node_for_transformed_fields() {
  let parse_pos_int = SchemaType::string()
    .try_transform(|v, _| match v {
      ConfigValue::String(s) => s.trim().parse::<i64>().ok().map(ConfigValue::Int),
      _ => None,
    })
    .refine(|v| v.as_i64().is_some_and(|n| n >= 0), "must be >= 0");

  // 1. Type-changing field transform + `.strip()` + mutating `dependent_schema` (full reval branch via stripped key).
  let strip_dep = SchemaType::object()
    .required_field("a", parse_pos_int.clone())
    .optional_field("b", s_int())
    .lenient()
    .dependent_schema("a", SchemaType::object().optional_field("a", s_int()).field_with_default("b", s_int(), cfg_val!(1)).strip().build())
    .build();
  let in_strip = cfg_val!({ "a" => "42", "extra" => true });
  assert!(strip_dep.validate(&in_strip).is_ok());
  assert_eq!(strip_dep.resolve(&in_strip).unwrap(), cfg_val!({ "a" => 42, "b" => 1 }));
  assert_compiled_parity(&strip_dep, &[in_strip]);

  // 2. Non-idempotent field transform + key-reordering `dependent_schema` (full reval branch via key reorder).
  let non_idem_field = s_ir(Some(0), Some(5)).transform(|v| ConfigValue::Int(v.as_i64().unwrap() + 10)).refine(|v| v.as_i64().is_some_and(|n| n <= 20), "must be <= 20");
  let reorder_dep = SchemaType::object()
    .required_field("a", non_idem_field.clone())
    .required_field("trig", SchemaType::boolean())
    .dependent_schema(
      "trig",
      SchemaType::object().lenient().build().transform(|v| {
        let obj = v.as_object_ref().unwrap();
        let mut reordered = cordis_spec::value::ConfigObject::new();
        for (k, val) in obj.as_slice().iter().rev() {
          reordered.insert(k.clone(), val.clone());
        }
        ConfigValue::Object(reordered)
      }),
    )
    .build();
  let in_reorder = cfg_val!({ "a" => 3, "trig" => true });
  assert!(reorder_dep.validate(&in_reorder).is_ok());
  assert_eq!(reorder_dep.resolve(&in_reorder).unwrap(), cfg_val!({ "trig" => true, "a" => 13 }));
  assert_compiled_parity(&reorder_dep, &[in_reorder]);

  // 3. Incremental revalidation branch: overwriting a transformed field accepts valid post-transform values
  // and rejects values violating post-transform refinements.
  let overwrite_valid = SchemaType::object()
    .required_field("a", parse_pos_int.clone())
    .dependent_schema(
      "a",
      SchemaType::object().lenient().build().transform(|v| {
        let mut obj = v.as_object_ref().unwrap().clone();
        obj.insert("a".to_owned(), cfg_val!(99));
        ConfigValue::Object(obj)
      }),
    )
    .build();
  let in_a = cfg_val!({ "a" => "42" });
  assert!(overwrite_valid.validate(&in_a).is_ok());
  assert_eq!(overwrite_valid.resolve(&in_a).unwrap(), cfg_val!({ "a" => 99 }));
  assert_compiled_parity(&overwrite_valid, std::slice::from_ref(&in_a));

  let overwrite_invalid = SchemaType::object()
    .required_field("a", parse_pos_int.clone())
    .dependent_schema(
      "a",
      SchemaType::object().lenient().build().transform(|v| {
        let mut obj = v.as_object_ref().unwrap().clone();
        obj.insert("a".to_owned(), cfg_val!(-5));
        ConfigValue::Object(obj)
      }),
    )
    .build();
  let err = overwrite_invalid.resolve(&in_a).unwrap_err();
  assert_eq!(err.code, SchemaErrorCode::Custom);
  assert_eq!(err.path, "$.a");
  assert_compiled_parity(&overwrite_invalid, std::slice::from_ref(&in_a));

  // 4. Full revalidation still enforces required fields, unknown fields, dep_reqs, and property count bounds.
  let remove_req = SchemaType::object()
    .required_field("a", parse_pos_int.clone())
    .required_field("b", s_int())
    .dependent_schema(
      "a",
      SchemaType::object().lenient().build().transform(|v| {
        let mut obj = v.as_object_ref().unwrap().clone();
        obj.remove("b");
        ConfigValue::Object(obj)
      }),
    )
    .build();
  let in_ab = cfg_val!({ "a" => "42", "b" => 1 });
  assert_eq!(remove_req.resolve(&in_ab).unwrap_err().code, SchemaErrorCode::MissingRequired);
  assert_compiled_parity(&remove_req, &[in_ab]);

  let add_unknown = SchemaType::object()
    .required_field("a", parse_pos_int.clone())
    .dependent_schema(
      "a",
      SchemaType::object().lenient().build().transform(|v| {
        let mut obj = v.as_object_ref().unwrap().clone();
        obj.insert("rogue".to_owned(), cfg_val!(1));
        ConfigValue::Object(obj)
      }),
    )
    .build();
  assert_eq!(add_unknown.resolve(&in_a).unwrap_err().code, SchemaErrorCode::UnknownField);
  assert_compiled_parity(&add_unknown, std::slice::from_ref(&in_a));

  let bad_addl = SchemaType::object()
    .required_field("a", parse_pos_int.clone())
    .catchall(s_int())
    .dependent_schema(
      "a",
      SchemaType::object().lenient().build().transform(|v| {
        let mut obj = v.as_object_ref().unwrap().clone();
        obj.insert("extra".to_owned(), cfg_val!("not-an-int"));
        ConfigValue::Object(obj)
      }),
    )
    .build();
  let err = bad_addl.resolve(&in_a).unwrap_err();
  assert_eq!(err.code, SchemaErrorCode::TypeMismatch);
  assert_eq!(err.path, "$.extra");
  assert_compiled_parity(&bad_addl, std::slice::from_ref(&in_a));

  let dep_req_violated = SchemaType::object()
    .required_field("a", parse_pos_int)
    .optional_field("b", s_int())
    .optional_field("c", s_int())
    .dependent_required("b", ["c"])
    .max_properties(3)
    .dependent_schema(
      "a",
      SchemaType::object().lenient().build().transform(|v| {
        let mut obj = v.as_object_ref().unwrap().clone();
        obj.insert("b".to_owned(), cfg_val!(1));
        ConfigValue::Object(obj)
      }),
    )
    .build();
  assert_eq!(dep_req_violated.resolve(&in_a).unwrap_err().code, SchemaErrorCode::DependentRequired);
  assert_compiled_parity(&dep_req_violated, &[in_a]);
}

#[test]
fn all_of_one_of_revalidation_enforces_exclusivity() {
  let variant_tf = s_ir(Some(0), Some(10)).transform(|v| ConfigValue::Int(v.as_i64().unwrap() + 10)).refine(|v| v.as_i64().is_some_and(|n| n <= 22), "must be <= 22");
  let variant_hi = s_ir(Some(20), Some(23));
  let bump = s_int().transform(|v| ConfigValue::Int(v.as_i64().unwrap() + 5));

  // AllOf with transforming OneOf:
  // - input 1  -> 11 -> 16: matches only variant 0 (<= 22)           => Ok(16)
  // - input 6  -> 16 -> 21: matches variant 0 (<= 22) AND variant 1  => OneOfAmbiguous
  // - input 10 -> 20 -> 25: matches neither variant                  => UnionNoMatch
  let all_one_of = SchemaType::all_of([SchemaType::one_of_schemas([variant_tf.clone(), variant_hi.clone()]), bump.clone()]);

  let in_one_match = cfg_val!(1);
  assert!(all_one_of.validate(&in_one_match).is_ok());
  assert_eq!(all_one_of.resolve(&in_one_match).unwrap(), cfg_val!(16));

  let in_two_matches = cfg_val!(6);
  assert_eq!(all_one_of.validate(&in_two_matches).unwrap_err().code, SchemaErrorCode::OneOfAmbiguous);
  assert_eq!(all_one_of.resolve(&in_two_matches).unwrap_err().code, SchemaErrorCode::OneOfAmbiguous);

  let in_zero_matches = cfg_val!(10);
  assert_eq!(all_one_of.validate(&in_zero_matches).unwrap_err().code, SchemaErrorCode::UnionNoMatch);
  assert_eq!(all_one_of.resolve(&in_zero_matches).unwrap_err().code, SchemaErrorCode::UnionNoMatch);

  assert_compiled_parity(&all_one_of, &[in_one_match.clone(), in_two_matches.clone(), in_zero_matches.clone()]);

  // Non-exclusive AnyOf with the same variants still allows matching 2 variants.
  let all_any_of = SchemaType::all_of([SchemaType::union([variant_tf, variant_hi]), bump]);
  assert!(all_any_of.validate(&in_two_matches).is_ok());
  assert_eq!(all_any_of.resolve(&in_two_matches).unwrap(), cfg_val!(21));
  assert_eq!(all_any_of.resolve(&in_zero_matches).unwrap_err().code, SchemaErrorCode::UnionNoMatch);
  assert_compiled_parity(&all_any_of, &[in_one_match, in_two_matches, in_zero_matches]);
}

#[test]
fn defs_object_defaults_preserve_raw_at_deeper_ref_sites_and_depth_limit() {
  // Type-changing default transform: String("42") -> Int(42).
  let parse_default = s_str().transform(|v| ConfigValue::Int(v.as_str().unwrap().parse::<i64>().unwrap()));
  // Non-idempotent default transform: Int(n) -> Int(n + 10).
  let bump_default = s_int().transform(|v| ConfigValue::Int(v.as_i64().unwrap() + 10));

  let def_obj = SchemaType::object().field_with_default("parsed", parse_default, cfg_val!("42")).field_with_default("bumped", bump_default, cfg_val!(1)).build();
  let deep_root = SchemaType::object()
    .required_field("shallow", SchemaType::ref_def("item"))
    .required_field("nested", SchemaType::object().required_field("inner", SchemaType::object().required_field("leaf", SchemaType::ref_def("item")).build()).build())
    .build();
  let schema = SchemaType::defs([("item", def_obj)], deep_root);

  let input = cfg_val!({ "shallow" => {}, "nested" => { "inner" => { "leaf" => {} } } });
  let expected = cfg_val!({
    "shallow" => { "parsed" => 42, "bumped" => 11 },
    "nested" => { "inner" => { "leaf" => { "parsed" => 42, "bumped" => 11 } } }
  });
  assert_eq!(schema.resolve(&input).unwrap(), expected);
  assert_compiled_parity(&schema, &[input]);

  // Referenced default that genuinely exceeds MAX_SCHEMA_DEPTH must return MaxDepthExceeded.
  let leaf_def = SchemaType::object().field_with_default("v", s_int(), cfg_val!(7)).build();
  let (wrapped, mut val) = wrap_obj(SchemaType::ref_def("leaf"), cfg_val!({}), MAX_SCHEMA_DEPTH - 2);
  let deep_limit = SchemaType::defs([("leaf", leaf_def)], wrapped);
  assert_eq!(deep_limit.resolve(&val).unwrap_err().code, SchemaErrorCode::MaxDepthExceeded);
  assert_compiled_parity(&deep_limit, std::slice::from_ref(&val));

  // Just inside the depth limit succeeds cleanly.
  let (ok_wrapped, ok_val) = wrap_obj(SchemaType::ref_def("leaf"), cfg_val!({}), MAX_SCHEMA_DEPTH - 5);
  let ok_schema = SchemaType::defs([("leaf", SchemaType::object().field_with_default("v", s_int(), cfg_val!(7)).build())], ok_wrapped);
  assert!(ok_schema.resolve(&ok_val).is_ok());
  val = ok_val;
  assert_compiled_parity(&ok_schema, &[val]);
}

#[test]
fn all_of_revalidation_carries_transforms_and_validates_fallback_inner() {
  // Coerce in earlier AllOf variant must carry coerced value after later transform mutates it.
  let all_coerce = SchemaType::all_of([s_int().coerce(), s_int().transform(|v| ConfigValue::String((v.as_i64().unwrap() + 1).to_string()))]);
  let in_41 = cfg_val!(41);
  assert!(all_coerce.validate(&in_41).is_ok());
  assert_eq!(all_coerce.resolve(&in_41).unwrap(), cfg_val!(42));
  assert_compiled_parity(&all_coerce, &[in_41]);

  // StringRule (trim) in earlier AllOf variant must carry trimmed value after later transform pads it.
  let all_trim = SchemaType::all_of([s_str().trim().min_len(1), s_str().transform(|v| ConfigValue::String(format!("  {}  ", v.as_str().unwrap())))]);
  let in_hi = cfg_val!("hi");
  assert!(all_trim.validate(&in_hi).is_ok());
  assert_eq!(all_trim.resolve(&in_hi).unwrap(), cfg_val!("hi"));
  assert_compiled_parity(&all_trim, &[in_hi]);

  // Fallback in earlier AllOf variant must replace out-of-range value produced by later transform.
  let all_fb = SchemaType::all_of([s_ir(Some(0), Some(10)).fallback(cfg_val!(5)), s_int().transform(|v| ConfigValue::Int(v.as_i64().unwrap() + 20))]);
  let in_1 = cfg_val!(1);
  assert!(all_fb.validate(&in_1).is_ok());
  assert_eq!(all_fb.resolve(&in_1).unwrap(), cfg_val!(5));
  assert_compiled_parity(&all_fb, std::slice::from_ref(&in_1));

  // Fallback wrapping a custom Transform + post-transform Refine must still reject via reval_node.
  let fb_with_refine = s_ir(Some(0), Some(10)).transform(|v| ConfigValue::Int(v.as_i64().unwrap() + 1)).refine(|v| v.as_i64().is_some_and(|n| n <= 15), "must be <= 15").fallback(cfg_val!(5));
  let all_fb_refine = SchemaType::all_of([fb_with_refine, s_int().transform(|v| ConfigValue::Int(v.as_i64().unwrap() + 20))]);
  assert_err_contains(all_fb_refine.validate(&in_1), "must be <= 15");
  assert_err_contains(all_fb_refine.resolve(&in_1), "must be <= 15");
  assert_compiled_parity(&all_fb_refine, &[in_1]);

  // Mutually mutating non-custom transforms terminate cleanly with StepBudgetExceeded.
  let osc = SchemaType::all_of([s_int().coerce(), s_str().coerce()]);
  let in_5 = cfg_val!("5");
  assert_eq!(osc.resolve(&in_5).unwrap_err().code, SchemaErrorCode::StepBudgetExceeded);
  assert_eq!(osc.validate(&in_5).unwrap_err().code, SchemaErrorCode::StepBudgetExceeded);
  assert_compiled_parity(&osc, &[in_5]);
}

#[test]
fn conditional_ping_pong_runs_custom_transforms_once_and_carries_non_custom_transforms() {
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };

  // 1. Non-idempotent ping-pong transforms execute exactly once each in both resolve and validate.
  let then_calls = Arc::new(AtomicUsize::new(0));
  let else_calls = Arc::new(AtomicUsize::new(0));
  let tc = Arc::clone(&then_calls);
  let ec = Arc::clone(&else_calls);
  let ping_pong_non_idem = SchemaType::conditional(
    s_ir(None, Some(10)),
    Some(s_int().transform(move |v| {
      tc.fetch_add(1, Ordering::SeqCst);
      ConfigValue::Int(v.as_i64().unwrap() + 20)
    })),
    Some(s_int().transform(move |v| {
      ec.fetch_add(1, Ordering::SeqCst);
      ConfigValue::Int(v.as_i64().unwrap() - 20)
    })),
  );
  let in_5 = cfg_val!(5);
  assert_eq!(ping_pong_non_idem.resolve(&in_5).unwrap(), cfg_val!(5));
  assert_eq!(then_calls.swap(0, Ordering::SeqCst), 1);
  assert_eq!(else_calls.swap(0, Ordering::SeqCst), 1);
  assert!(ping_pong_non_idem.validate(&in_5).is_ok());
  assert_eq!(then_calls.swap(0, Ordering::SeqCst), 1);
  assert_eq!(else_calls.swap(0, Ordering::SeqCst), 1);

  // 2. Type-changing ping-pong transforms execute once without false TypeMismatch.
  let type_then_calls = Arc::new(AtomicUsize::new(0));
  let ttc = Arc::clone(&type_then_calls);
  let ping_pong_type = SchemaType::conditional(
    s_str(),
    Some(s_str().transform(move |v| {
      ttc.fetch_add(1, Ordering::SeqCst);
      ConfigValue::Int(v.as_str().unwrap().parse::<i64>().unwrap())
    })),
    Some(s_int().transform(|v| ConfigValue::String(format!("n={}", v.as_i64().unwrap())))),
  );
  let in_str = cfg_val!("42");
  assert_eq!(ping_pong_type.resolve(&in_str).unwrap(), cfg_val!("n=42"));
  assert_eq!(type_then_calls.swap(0, Ordering::SeqCst), 1);
  assert!(ping_pong_type.validate(&in_str).is_ok());
  assert_eq!(type_then_calls.swap(0, Ordering::SeqCst), 1);

  // 3. Post-transform Refine on final_branch still rejects invalid ping-ponged values.
  let reject_calls = Arc::new(AtomicUsize::new(0));
  let rc = Arc::clone(&reject_calls);
  let ping_pong_reject = SchemaType::conditional(
    s_ir(None, Some(10)),
    Some(
      s_int()
        .transform(move |v| {
          rc.fetch_add(1, Ordering::SeqCst);
          ConfigValue::Int(v.as_i64().unwrap() + 20)
        })
        .refine(|v| v.as_i64().is_some_and(|n| n >= 10), "must be >= 10"),
    ),
    Some(s_int().transform(|v| ConfigValue::Int(v.as_i64().unwrap() - 20))),
  );
  assert_err_contains(ping_pong_reject.resolve(&in_5), "must be >= 10");
  assert_eq!(reject_calls.swap(0, Ordering::SeqCst), 1);
  assert_err_contains(ping_pong_reject.validate(&in_5), "must be >= 10");
  assert_eq!(reject_calls.swap(0, Ordering::SeqCst), 1);
  assert_compiled_parity(&ping_pong_reject, &[in_5]);

  // 4. Structural constraint on final_branch still rejects invalid values after ping-pong.
  let ping_pong_structural = SchemaType::conditional(s_str().starts_with("a"), Some(s_str().min_len(4).to_uppercase()), Some(s_str().transform(|_| cfg_val!("a"))));
  let in_abcd = cfg_val!("abcd");
  assert_eq!(ping_pong_structural.resolve(&in_abcd).unwrap_err().code, SchemaErrorCode::MinLength);
  assert_eq!(ping_pong_structural.validate(&in_abcd).unwrap_err().code, SchemaErrorCode::MinLength);
  assert_compiled_parity(&ping_pong_structural, &[in_abcd]);
}

#[test]
fn null_schema_nullable_builders_serde_and_union_dispatch() {
  let null_schema = SchemaType::null();
  assert_eq!(null_schema.name(), "null");
  assert_eq!(null_schema.kind(), &SchemaKind::Null);
  assert!(!null_schema.is_coercing());

  // 1. Standalone SchemaType::null() accepts only Null and returns TypeMismatch for all other kinds.
  let all_kinds = [cfg_val!(null), cfg_val!(false), cfg_val!(0), cfg_val!(1.5), cfg_val!("null"), cfg_val!([]), cfg_val!({})];
  check_cases(
    &null_schema,
    &[cfg_val!(null)],
    &[
      (cfg_val!(false), "expected null, got boolean"),
      (cfg_val!(0), "expected null, got number"),
      (cfg_val!(1.5), "expected null, got number"),
      (cfg_val!("null"), "expected null, got string"),
      (cfg_val!([]), "expected null, got array"),
      (cfg_val!({}), "expected null, got object"),
    ],
  );
  for non_null in &all_kinds[1..] {
    assert_eq!(null_schema.validate(non_null).unwrap_err().code, SchemaErrorCode::TypeMismatch);
  }
  assert_eq!(null_schema.resolve(&cfg_val!(null)).unwrap(), cfg_val!(null));
  assert_compiled_parity(&null_schema, &all_kinds);

  // 2. `.coerce()` on SchemaType::null() is a no-op and human-readable `"Null"` deserializes to SchemaType::null().
  let coerced_null = SchemaType::null().coerce();
  assert!(!coerced_null.is_coercing());
  assert_eq!(coerced_null.validate(&cfg_val!("null")).unwrap_err().code, SchemaErrorCode::TypeMismatch);
  let from_str_null: SchemaType = serde::Deserialize::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new("Null")).expect("deserialize Null unit variant");
  assert_eq!(from_str_null, SchemaType::null());

  // 3. SchemaType::nullable() builds union([self, null()]) with O(1) kind-bitmask dispatch.
  let nullable_str = SchemaType::string().nullable();
  assert_eq!(nullable_str, SchemaType::union([SchemaType::string(), SchemaType::null()]));
  check_cases(
    &nullable_str,
    &[cfg_val!(null), cfg_val!("hello")],
    &[(cfg_val!(true), "no union variant matched"), (cfg_val!(42), "no union variant matched"), (cfg_val!([]), "no union variant matched"), (cfg_val!({}), "no union variant matched")],
  );
  assert_compiled_parity(&nullable_str, &all_kinds);

  // Required nullable field accepts explicit null, rejects omitted key, and caches Null defaults cleanly.
  let obj_schema = SchemaType::object()
    .required_field("nick", SchemaType::string().nullable())
    .field_with_default("marker", SchemaType::null(), cfg_val!(null))
    .field_with_default("note", SchemaType::string().nullable(), cfg_val!(null))
    .build();
  let resolved_null = obj_schema.resolve(&cfg_val!({ "nick" => null })).unwrap();
  assert_eq!(resolved_null.get("nick"), Some(&cfg_val!(null)));
  assert_eq!(resolved_null.get("marker"), Some(&cfg_val!(null)));
  assert_eq!(resolved_null.get("note"), Some(&cfg_val!(null)));
  assert_eq!(obj_schema.validate(&cfg_val!({})).unwrap_err().code, SchemaErrorCode::MissingRequired);
  assert_compiled_parity(&obj_schema, &[cfg_val!({ "nick" => null }), cfg_val!({ "nick" => "ada" }), cfg_val!({ "nick" => 7 }), cfg_val!({})]);

  // 4. Multi-kind O(1) union and oneOf dispatch with Null.
  let multi_union = SchemaType::union([SchemaType::null(), SchemaType::boolean(), SchemaType::integer(), SchemaType::string()]);
  check_cases(&multi_union, &[cfg_val!(null), cfg_val!(true), cfg_val!(7), cfg_val!("ok")], &[(cfg_val!([]), "no union variant matched"), (cfg_val!({}), "no union variant matched")]);
  assert_compiled_parity(&multi_union, &all_kinds);

  let one_of_null_str = SchemaType::one_of_schemas([SchemaType::null(), SchemaType::string()]);
  assert!(one_of_null_str.validate(&cfg_val!(null)).is_ok());
  assert!(one_of_null_str.validate(&cfg_val!("ok")).is_ok());
  assert!(one_of_null_str.validate(&cfg_val!(1)).is_err());
  let one_of_ambiguous = SchemaType::one_of_schemas([SchemaType::null(), SchemaType::literal(cfg_val!(null))]);
  assert_eq!(one_of_ambiguous.validate(&cfg_val!(null)).unwrap_err().code, SchemaErrorCode::OneOfAmbiguous);
  assert_compiled_parity(&one_of_ambiguous, &all_kinds);

  // 5. Edge cases: nullable-on-nullable, nullable-on-optional, optional-on-nullable, null-on-nullable.
  for nested in [SchemaType::null().nullable(), SchemaType::string().nullable().nullable(), SchemaType::string().optional().nullable(), SchemaType::string().nullable().optional()] {
    assert!(nested.validate(&cfg_val!(null)).is_ok());
    assert_eq!(nested.resolve(&cfg_val!(null)).unwrap(), cfg_val!(null));
    assert_compiled_parity(&nested, &all_kinds);
  }

  // 6. Existing Optional and Const(Null) semantics are preserved.
  let opt_str = SchemaType::string().optional();
  assert!(opt_str.validate(&cfg_val!(null)).is_ok());
  assert!(opt_str.validate(&cfg_val!("ok")).is_ok());
  assert_eq!(opt_str.validate(&cfg_val!(1)).unwrap_err().code, SchemaErrorCode::TypeMismatch);
  let const_null = SchemaType::literal(cfg_val!(null));
  assert!(const_null.validate(&cfg_val!(null)).is_ok());
  assert_eq!(const_null.validate(&cfg_val!("x")).unwrap_err().code, SchemaErrorCode::ConstMismatch);

  // 7. Postcard roundtrips.
  let annotated_null = SchemaType::null().title("Empty").describe("Explicit null value");
  for schema in [&null_schema, &nullable_str, &annotated_null] {
    assert_postcard_rt(schema);
  }
}
