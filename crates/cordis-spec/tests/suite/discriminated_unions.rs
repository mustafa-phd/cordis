use cordis_spec::{ConfigValue, PathSegment, SchemaErrorCode, SchemaType};

#[test]
fn discriminated_union_o1_dispatch_and_branch_specific_errors() {
  // Build a 32-variant discriminated union to exercise O(1) SlotTable dispatch.
  let mut variants = Vec::with_capacity(32);
  for i in 0..32 {
    let tag = format!("v{i}");
    variants.push(SchemaType::object().required_field("kind", SchemaType::literal(tag)).required_field("port", SchemaType::integer_range(Some(1), Some(65535))).build());
  }
  let schema = SchemaType::discriminated_union("kind", variants);
  assert_eq!(schema.name(), "discriminatedUnion");

  // Valid payloads across first, middle, and last variants.
  for i in [0, 15, 31] {
    let val = cfg_val!({ "kind": format!("v{i}"), "port": 8080i64 });
    assert!(schema.validate(&val).is_ok());
    assert_eq!(schema.resolve(&val).unwrap(), val);
  }

  // Non-object -> TypeMismatch at $.
  let err = schema.validate(&ConfigValue::from("not-an-object")).unwrap_err();
  assert_eq!(err.code, SchemaErrorCode::TypeMismatch);
  assert_eq!(err.path, "$");

  // Missing discriminator -> MissingRequired at $.kind.
  let err = schema.validate(&cfg_val!({ "port": 8080i64 })).unwrap_err();
  assert_eq!(err.code, SchemaErrorCode::MissingRequired);
  assert_eq!(err.path, "$.kind");
  assert_eq!(err.segments, vec![PathSegment::Key("kind".to_owned())]);

  // Non-string discriminator -> InvalidDiscriminator at $.kind.
  let err = schema.validate(&cfg_val!({ "kind": 123i64, "port": 8080i64 })).unwrap_err();
  assert_eq!(err.code, SchemaErrorCode::InvalidDiscriminator);
  assert_eq!(err.path, "$.kind");
  assert!(err.message.contains("\"v0\""));

  // Unknown discriminator -> InvalidDiscriminator at $.kind.
  let err = schema.validate(&cfg_val!({ "kind": "unknown_tag", "port": 8080i64 })).unwrap_err();
  assert_eq!(err.code, SchemaErrorCode::InvalidDiscriminator);
  assert_eq!(err.path, "$.kind");
  assert!(err.message.contains("unknown_tag"));
  assert!(err.message.contains("\"v0\""));

  // Matched branch validation failure -> exact branch-specific error (NOT UnionNoMatch!).
  let err = schema.validate(&cfg_val!({ "kind": "v17", "port": 0i64 })).unwrap_err();
  assert_eq!(err.code, SchemaErrorCode::Minimum);
  assert_eq!(err.path, "$.port");
  assert_eq!(err.segments, vec![PathSegment::Key("port".to_owned())]);

  // Matched branch unknown field -> exact UnknownField error (NOT UnionNoMatch!).
  let err = schema.validate(&cfg_val!({ "kind": "v3", "port": 80i64, "extra": true })).unwrap_err();
  assert_eq!(err.code, SchemaErrorCode::UnknownField);
  assert_eq!(err.path, "$");
}

#[test]
fn discriminated_union_resolve_features_and_serde_roundtrip() {
  let http = SchemaType::object()
    .required_field("type", SchemaType::literal("http"))
    .required_field("host", SchemaType::string().trim().to_lowercase())
    .field_with_default("port", SchemaType::coerce_integer(), ConfigValue::from(80i64))
    .strip()
    .build()
    .super_refine(|v, ctx| {
      if let Some(h) = v.get("host").and_then(ConfigValue::as_str)
        && h == "forbidden.local"
      {
        ctx.add_issue_at([PathSegment::Key("host".to_owned())], "host is forbidden");
      }
    });

  let unix = SchemaType::object()
    .required_field("type", SchemaType::one_of(["unix"]))
    .required_field("path", SchemaType::string().min_len(1))
    .build()
    .fallback(cfg_val!({ "type": "unix", "path": "/tmp/default.sock" }));

  let schema = SchemaType::discriminated_union("type", vec![http, unix]);

  // Resolution applies trim, lowercase, coercion, default, and strips extra fields.
  let resolved = schema.resolve(&cfg_val!({ "type": "http", "host": "  EXAMPLE.COM  ", "port": "8080", "junk": 1i64 })).unwrap();
  assert_eq!(resolved, cfg_val!({ "type": "http", "host": "example.com", "port": 8080i64 }));

  // Default injection when omitted.
  let resolved_def = schema.resolve(&cfg_val!({ "type": "http", "host": "api.test" })).unwrap();
  assert_eq!(resolved_def, cfg_val!({ "type": "http", "host": "api.test", "port": 80i64 }));

  // Refinement failure on matched branch reports exact custom error at $.host.
  let err = schema.resolve(&cfg_val!({ "type": "http", "host": "FORBIDDEN.LOCAL" })).unwrap_err();
  assert_eq!(err.code, SchemaErrorCode::Custom);
  assert_eq!(err.path, "$.host");
  assert_eq!(err.message, "host is forbidden");

  // Variant fallback triggers when matched branch fails validation.
  let resolved_fb = schema.resolve(&cfg_val!({ "type": "unix", "path": "" })).unwrap();
  assert_eq!(resolved_fb, cfg_val!({ "type": "unix", "path": "/tmp/default.sock" }));

  // Serde roundtrip (postcard) on pure declarative discriminated union.
  let serializable = SchemaType::discriminated_union(
    "kind",
    vec![
      SchemaType::object().required_field("kind", SchemaType::literal("a")).required_field("x", SchemaType::integer()).build(),
      SchemaType::object().required_field("kind", SchemaType::literal("b")).required_field("y", SchemaType::string()).build(),
    ],
  );
  let bytes = postcard::to_allocvec(&serializable).unwrap();
  let from_bin: SchemaType = postcard::from_bytes(&bytes).unwrap();
  assert_eq!(from_bin, serializable);
  assert!(from_bin.validate(&cfg_val!({ "kind": "a", "x": 7i64 })).is_ok());
  assert_eq!(from_bin.validate(&cfg_val!({ "kind": "b", "y": 99i64 })).unwrap_err().path, "$.y");
}

#[test]
fn discriminated_union_invalid_schema_detection() {
  let cases = vec![
    // Empty discriminator
    SchemaType::discriminated_union("", vec![SchemaType::object().required_field("k", SchemaType::literal("a")).build()]),
    // Empty variants
    SchemaType::discriminated_union("k", vec![]),
    // Non-object variant
    SchemaType::discriminated_union("k", vec![SchemaType::string()]),
    // Missing discriminator field in variant
    SchemaType::discriminated_union("k", vec![SchemaType::object().required_field("other", SchemaType::literal("a")).build()]),
    // Non-literal discriminator field
    SchemaType::discriminated_union("k", vec![SchemaType::object().required_field("k", SchemaType::string()).build()]),
    // Duplicate discriminator values
    SchemaType::discriminated_union(
      "k",
      vec![SchemaType::object().required_field("k", SchemaType::literal("dup")).build(), SchemaType::object().required_field("k", SchemaType::literal("dup")).build()],
    ),
  ];

  for schema in cases {
    let err = schema.validate(&cfg_val!({ "k": "a" })).unwrap_err();
    assert_eq!(err.code, SchemaErrorCode::InvalidSchema);
    let err_res = schema.resolve(&cfg_val!({ "k": "a" })).unwrap_err();
    assert_eq!(err_res.code, SchemaErrorCode::InvalidSchema);
  }
}

#[test]
fn invalid_schema_propagates_as_fatal_across_combinators() {
  let invalid_disc = SchemaType::discriminated_union(
    "kind",
    vec![SchemaType::object().required_field("kind", SchemaType::literal("dup")).build(), SchemaType::object().required_field("kind", SchemaType::literal("dup")).build()],
  );
  let empty_disc = SchemaType::discriminated_union("kind", vec![]);

  let assert_invalid = |schema: &SchemaType, val: &ConfigValue, expected_path: &str, expected_msg: &str| {
    let check = |err: cordis_spec::SchemaError| {
      assert_eq!(err.code, SchemaErrorCode::InvalidSchema, "unexpected error code: {err:?}");
      assert_eq!(err.path, expected_path, "unexpected path: {err:?}");
      assert!(err.message.contains(expected_msg), "expected {expected_msg:?} in {err:?}");
    };
    check(schema.validate(val).unwrap_err());
    check(schema.resolve(val).unwrap_err());
    check(schema.resolve_cow(val).unwrap_err());
    check(schema.resolve_owned(val.clone()).unwrap_err());
    let compiled = schema.compile();
    check(compiled.validate(val).unwrap_err());
    check(compiled.resolve(val).unwrap_err());
    check(compiled.resolve_cow(val).unwrap_err());
    check(compiled.resolve_owned(val.clone()).unwrap_err());
  };

  let dup_msg = "duplicate discriminator value \"dup\"";
  let empty_msg = "must have at least one variant";

  // 1. Not: must NOT swallow InvalidSchema as a negated mismatch.
  let not_invalid = SchemaType::not(invalid_disc.clone());
  assert_invalid(&not_invalid, &cfg_val!(42i64), "$", dup_msg);
  assert_invalid(&not_invalid, &cfg_val!({ "kind": "dup" }), "$", dup_msg);
  // Path preservation when Not(InvalidSchema) is nested inside an object field.
  let nested_not = SchemaType::object().required_field("inner", not_invalid).build();
  assert_invalid(&nested_not, &cfg_val!({ "inner": 42i64 }), "$.inner", dup_msg);

  // 2. Union: InvalidSchema must carry MASK_FATAL so unique_by_kind / kind-mask never skips it.
  // 2a. InvalidSchema before a matching primitive variant.
  let union_first = SchemaType::union([invalid_disc.clone(), SchemaType::integer()]);
  assert_invalid(&union_first, &cfg_val!(42i64), "$", dup_msg);
  // 2b. InvalidSchema after a non-matching variant.
  let union_after_miss = SchemaType::union([SchemaType::string(), invalid_disc.clone()]);
  assert_invalid(&union_after_miss, &cfg_val!(42i64), "$", dup_msg);
  // 2c. InvalidSchema nested inside an object variant alongside non-object variants (propagated MASK_FATAL).
  let union_nested = SchemaType::union([SchemaType::string(), SchemaType::object().required_field("cfg", empty_disc.clone()).build()]);
  assert_invalid(&union_nested, &cfg_val!({ "cfg": "anything" }), "$", empty_msg);
  // 2d. InvalidSchema nested inside an auto-detected tagged union variant.
  let tagged_union = SchemaType::union([
    SchemaType::object().required_field("tag", SchemaType::literal("bad")).required_field("payload", empty_disc.clone()).build(),
    SchemaType::object().required_field("tag", SchemaType::literal("ok")).required_field("payload", SchemaType::integer()).build(),
  ]);
  assert_invalid(&tagged_union, &cfg_val!({ "tag": "bad", "payload": 1i64 }), "$", empty_msg);
  assert!(tagged_union.validate(&cfg_val!({ "tag": "ok", "payload": 1i64 })).is_ok());

  // 3. OneOf: must evaluate InvalidSchema even when another variant already matched (MASK_FATAL prevents skipping).
  let one_of_first = SchemaType::one_of_schemas([invalid_disc.clone(), SchemaType::integer()]);
  assert_invalid(&one_of_first, &cfg_val!(42i64), "$", dup_msg);
  let one_of_second = SchemaType::one_of_schemas([SchemaType::integer(), invalid_disc.clone()]);
  assert_invalid(&one_of_second, &cfg_val!(42i64), "$", dup_msg);
  assert_invalid(&one_of_second, &cfg_val!("not-int"), "$", dup_msg);

  // 4. Conditional: InvalidSchema in if_schema, then_schema, or else_schema must propagate.
  let cond_if = SchemaType::conditional(invalid_disc.clone(), Some(SchemaType::integer()), Some(SchemaType::string()));
  assert_invalid(&cond_if, &cfg_val!("would-match-else"), "$", dup_msg);
  let cond_then = SchemaType::conditional(SchemaType::integer(), Some(empty_disc.clone()), Some(SchemaType::string()));
  assert_invalid(&cond_then, &cfg_val!(7i64), "$", empty_msg);
  assert!(cond_then.validate(&cfg_val!("else-ok")).is_ok());
  let cond_else = SchemaType::conditional(SchemaType::integer(), Some(SchemaType::integer()), Some(empty_disc.clone()));
  assert_invalid(&cond_else, &cfg_val!("takes-else"), "$", empty_msg);
  assert!(cond_else.validate(&cfg_val!(7i64)).is_ok());

  // 5. Fallback: must NOT swallow InvalidSchema and return the fallback value.
  let fb_invalid = invalid_disc.fallback(cfg_val!({ "kind": "safe" }));
  assert_invalid(&fb_invalid, &cfg_val!(42i64), "$", dup_msg);
  let nested_fb = SchemaType::object().required_field("item", empty_disc.fallback(cfg_val!("fallback"))).build();
  assert_invalid(&nested_fb, &cfg_val!({ "item": 1i64 }), "$.item", empty_msg);
}
