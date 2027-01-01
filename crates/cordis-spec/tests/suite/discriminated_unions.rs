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
