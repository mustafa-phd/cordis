use std::collections::{BTreeMap, HashMap};

use cordis_spec::schema::*;
use cordis_spec::value::ConfigValue;
use cordis_spec::{decode_wire, encode_wire};

#[test]
fn validates_primitives_and_null() {
    assert!(SchemaType::Any.validate(&ConfigValue::Null).is_ok());
    assert!(SchemaType::Any.validate(&ConfigValue::Opaque(7)).is_ok());

    assert!(SchemaType::Null.validate(&ConfigValue::Null).is_ok());
    let err = SchemaType::Null
        .validate(&ConfigValue::Bool(true))
        .unwrap_err();
    assert_eq!(err.path, "$");
    assert_eq!(err.message, "expected null, got boolean");

    assert!(
        SchemaType::Boolean
            .validate(&ConfigValue::Bool(false))
            .is_ok()
    );
    let err = SchemaType::Boolean
        .validate(&ConfigValue::String("true".into()))
        .unwrap_err();
    assert_eq!(err.path, "$");
    assert_eq!(err.message, "expected boolean, got string");
}

#[test]
fn validates_number_bounds_integer_and_finite() {
    let int_schema = SchemaType::Number {
        min: Some(0.0),
        max: Some(100.0),
        integer: true,
    };
    assert!(int_schema.validate(&ConfigValue::Int(0)).is_ok());
    assert!(int_schema.validate(&ConfigValue::Int(100)).is_ok());
    assert!(int_schema.validate(&ConfigValue::Float(42.0)).is_ok());

    let err = int_schema.validate(&ConfigValue::Int(-1)).unwrap_err();
    assert_eq!(err.path, "$");
    assert!(err.message.contains("below the minimum"));

    let err = int_schema.validate(&ConfigValue::Int(101)).unwrap_err();
    assert!(err.message.contains("above the maximum"));

    let err = int_schema.validate(&ConfigValue::Float(1.5)).unwrap_err();
    assert!(err.message.contains("expected integer"));

    let err = int_schema
        .validate(&ConfigValue::Float(f64::NAN))
        .unwrap_err();
    assert!(err.message.contains("finite"));

    let err = int_schema
        .validate(&ConfigValue::Float(f64::INFINITY))
        .unwrap_err();
    assert!(err.message.contains("finite"));
}

#[test]
fn validates_string_constraints() {
    let s_schema = SchemaType::String {
        min_len: Some(2),
        max_len: Some(5),
        one_of: Some(vec!["dev".into(), "prod".into()]),
    };
    assert!(
        s_schema
            .validate(&ConfigValue::String("dev".into()))
            .is_ok()
    );
    assert!(
        s_schema
            .validate(&ConfigValue::String("prod".into()))
            .is_ok()
    );

    let err = s_schema
        .validate(&ConfigValue::String("a".into()))
        .unwrap_err();
    assert!(err.message.contains("shorter than 2"));

    let err = s_schema
        .validate(&ConfigValue::String("staging".into()))
        .unwrap_err();
    assert!(err.message.contains("longer than 5"));

    let err = s_schema
        .validate(&ConfigValue::String("test".into()))
        .unwrap_err();
    assert!(err.message.contains("must be one of"));
}

#[test]
fn validates_array_and_element_paths() {
    let arr_schema = SchemaType::Array {
        items: Box::new(SchemaType::String {
            min_len: Some(1),
            max_len: None,
            one_of: None,
        }),
        max_items: Some(2),
    };
    assert!(
        arr_schema
            .validate(&ConfigValue::Array(vec![
                ConfigValue::String("a".into()),
                ConfigValue::String("b".into()),
            ]))
            .is_ok()
    );

    let err = arr_schema
        .validate(&ConfigValue::Array(vec![
            ConfigValue::String("a".into()),
            ConfigValue::Int(123),
        ]))
        .unwrap_err();
    assert_eq!(err.path, "$[1]");
    assert_eq!(err.message, "expected string, got number");

    let err = arr_schema
        .validate(&ConfigValue::Array(vec![
            ConfigValue::String("a".into()),
            ConfigValue::String("b".into()),
            ConfigValue::String("c".into()),
        ]))
        .unwrap_err();
    assert_eq!(err.path, "$");
    assert!(err.message.contains("more than 2 items"));
}

#[test]
fn validates_nested_object_strict_and_lenient_paths() {
    let retry_schema = SchemaType::object()
        .documented(
            "backoffFactor",
            SchemaType::Number {
                min: Some(1.0),
                max: None,
                integer: false,
            },
            false,
            "Exponential backoff multiplier",
        )
        .build();
    let root_schema = SchemaType::object()
        .field("timeout", u64::schema(), true)
        .field(
            "retry",
            SchemaType::Optional {
                inner: Box::new(retry_schema),
            },
            false,
        )
        .build();

    let valid = ConfigValue::object(vec![
        ("timeout".into(), ConfigValue::Int(3000)),
        (
            "retry".into(),
            ConfigValue::object(vec![("backoffFactor".into(), ConfigValue::Float(2.0))]),
        ),
    ]);
    assert!(root_schema.validate(&valid).is_ok());

    // Null optional passes
    let null_retry = ConfigValue::object(vec![
        ("timeout".into(), ConfigValue::Int(100)),
        ("retry".into(), ConfigValue::Null),
    ]);
    assert!(root_schema.validate(&null_retry).is_ok());

    // Deep path diagnostic
    let bad_backoff = ConfigValue::object(vec![
        ("timeout".into(), ConfigValue::Int(3000)),
        (
            "retry".into(),
            ConfigValue::object(vec![("backoffFactor".into(), ConfigValue::Float(0.5))]),
        ),
    ]);
    let err = root_schema.validate(&bad_backoff).unwrap_err();
    assert_eq!(err.path, "$.retry.backoffFactor");
    assert_eq!(
        err.to_string(),
        "$.retry.backoffFactor: 0.5 is below the minimum 1"
    );

    // Missing required field
    let missing_req = ConfigValue::object(vec![]);
    let err = root_schema.validate(&missing_req).unwrap_err();
    assert_eq!(err.path, "$");
    assert!(err.message.contains("missing required field \"timeout\""));

    // Unknown field rejected in strict mode
    let unknown_field = ConfigValue::object(vec![
        ("timeout".into(), ConfigValue::Int(100)),
        ("extra".into(), ConfigValue::Bool(true)),
    ]);
    let err = root_schema.validate(&unknown_field).unwrap_err();
    assert_eq!(err.path, "$");
    assert!(err.message.contains("unknown field \"extra\""));

    // Unknown field accepted in lenient mode
    let lenient = SchemaType::object()
        .field("timeout", u64::schema(), false)
        .lenient()
        .build();
    assert!(lenient.validate(&unknown_field).is_ok());
}

#[test]
fn validates_union_and_optional() {
    let union = SchemaType::Union {
        variants: vec![
            SchemaType::Boolean,
            SchemaType::String {
                min_len: None,
                max_len: None,
                one_of: None,
            },
        ],
    };
    assert!(union.validate(&ConfigValue::Bool(true)).is_ok());
    assert!(union.validate(&ConfigValue::String("auto".into())).is_ok());
    let err = union.validate(&ConfigValue::Int(42)).unwrap_err();
    assert_eq!(err.path, "$");
    assert!(err.message.starts_with("no union variant matched a number"));
    assert!(err.message.contains("expected boolean, got number"));
    assert!(err.message.contains("expected string, got number"));

    let opt = Option::<bool>::schema();
    assert!(opt.validate(&ConfigValue::Null).is_ok());
    assert!(opt.validate(&ConfigValue::Bool(false)).is_ok());
    assert!(opt.validate(&ConfigValue::Int(1)).is_err());
}

#[test]
fn schema_type_round_trips_through_postcard() {
    let schema = SchemaType::object()
        .documented(
            "mode",
            SchemaType::String {
                min_len: Some(1),
                max_len: Some(16),
                one_of: Some(vec!["dev".into(), "prod".into()]),
            },
            true,
            "Runtime mode",
        )
        .field(
            "retry",
            SchemaType::Optional {
                inner: Box::new(
                    SchemaType::object()
                        .field("maxRetries", u32::schema(), false)
                        .field(
                            "backoffFactor",
                            SchemaType::Number {
                                min: Some(1.0),
                                max: None,
                                integer: false,
                            },
                            false,
                        )
                        .field(
                            "tags",
                            SchemaType::Array {
                                items: Box::new(String::schema()),
                                max_items: Some(8),
                            },
                            false,
                        )
                        .lenient()
                        .build(),
                ),
            },
            false,
        )
        .field(
            "flag",
            SchemaType::Union {
                variants: vec![SchemaType::Null, SchemaType::Boolean, SchemaType::Any],
            },
            false,
        )
        .field("headers", BTreeMap::<String, String>::schema(), false)
        .build();

    let bytes = encode_wire(&schema).expect("encode schema with postcard");
    let decoded: SchemaType = decode_wire(&bytes).expect("decode schema with postcard");
    assert_eq!(decoded, schema);
}

#[test]
fn validate_all_collects_multiple_errors_across_objects_arrays_and_maps() {
    let schema = SchemaType::object()
        .field("host", String::schema(), true)
        .field("port", u16::schema(), true)
        .field(
            "tags",
            SchemaType::Array {
                items: Box::new(String::schema()),
                max_items: Some(2),
            },
            false,
        )
        .field("headers", HashMap::<String, String>::schema(), false)
        .build();

    let invalid = ConfigValue::object(vec![
        ("port".into(), ConfigValue::Int(-5)),
        (
            "tags".into(),
            ConfigValue::Array(vec![
                ConfigValue::String("ok".into()),
                ConfigValue::Int(1),
                ConfigValue::Bool(false),
            ]),
        ),
        (
            "headers".into(),
            ConfigValue::object(vec![
                ("X-Ok".into(), ConfigValue::String("yes".into())),
                ("X-Bad".into(), ConfigValue::Int(42)),
            ]),
        ),
        ("hosst".into(), ConfigValue::String("typo".into())),
        ("unknown_key".into(), ConfigValue::Bool(true)),
    ]);

    let errs = schema.validate_all(&invalid).unwrap_err();
    assert!(errs.len() >= 6, "expected all errors, got: {errs:?}");
    assert!(
        errs.iter()
            .any(|e| e.path == "$" && e.message.contains("missing required field \"host\""))
    );
    assert!(
        errs.iter()
            .any(|e| e.path == "$.port" && e.message.contains("below the minimum"))
    );
    assert!(
        errs.iter()
            .any(|e| e.path == "$.tags" && e.message.contains("more than 2 items"))
    );
    assert!(errs.iter().any(|e| e.path == "$.tags[1]"));
    assert!(errs.iter().any(|e| e.path == "$.tags[2]"));
    assert!(
        errs.iter()
            .any(|e| e.path == "$.headers.X-Bad" && e.message == "expected string, got number")
    );
    assert!(errs.iter().any(|e| e.path == "$"
        && e.message.contains("unknown field \"hosst\"")
        && e.message.contains("did you mean \"host\"?")));
    assert!(
        errs.iter()
            .any(|e| e.path == "$" && e.message == "unknown field \"unknown_key\"")
    );

    // validate() remains backward-compatible and returns the first collected error.
    let first = schema.validate(&invalid).unwrap_err();
    assert_eq!(first, errs[0]);
}

#[test]
fn suggests_did_you_mean_for_one_of_and_strict_fields() {
    let env_schema = SchemaType::String {
        min_len: None,
        max_len: None,
        one_of: Some(vec!["development".into(), "production".into()]),
    };
    let err = env_schema
        .validate(&ConfigValue::String("producton".into()))
        .unwrap_err();
    assert!(err.message.contains("did you mean \"production\"?"));

    let far = env_schema
        .validate(&ConfigValue::String("zzzzzz".into()))
        .unwrap_err();
    assert!(!far.message.contains("did you mean"));
}

#[test]
fn validates_btreemap_and_hashmap_values_with_map_schema() {
    let port_map = BTreeMap::<String, u16>::schema();
    assert!(matches!(port_map, SchemaType::Map { .. }));
    assert!(
        port_map
            .validate(&ConfigValue::object(vec![
                ("http".into(), ConfigValue::Int(80)),
                ("https".into(), ConfigValue::Int(443)),
            ]))
            .is_ok()
    );

    let errs = port_map
        .validate_all(&ConfigValue::object(vec![
            ("http".into(), ConfigValue::Int(80)),
            ("bad_str".into(), ConfigValue::String("8080".into())),
            ("too_big".into(), ConfigValue::Int(70000)),
        ]))
        .unwrap_err();
    assert_eq!(errs.len(), 2);
    assert_eq!(errs[0].path, "$.bad_str");
    assert_eq!(errs[0].message, "expected number, got string");
    assert_eq!(errs[1].path, "$.too_big");
    assert!(errs[1].message.contains("above the maximum"));

    let str_map = HashMap::<String, String>::schema();
    let err = str_map
        .validate(&ConfigValue::object(vec![(
            "Authorization".into(),
            ConfigValue::Bool(true),
        )]))
        .unwrap_err();
    assert_eq!(err.path, "$.Authorization");
    assert_eq!(err.message, "expected string, got boolean");

    let non_obj = str_map.validate(&ConfigValue::Array(vec![])).unwrap_err();
    assert_eq!(non_obj.path, "$");
    assert_eq!(non_obj.message, "expected map, got array");
}

#[test]
fn union_reports_per_variant_failure_reasons() {
    let union = SchemaType::Union {
        variants: vec![
            SchemaType::object()
                .field("url", String::schema(), true)
                .build(),
            SchemaType::Number {
                min: Some(1.0),
                max: None,
                integer: true,
            },
        ],
    };
    let err = union
        .validate(&ConfigValue::object(vec![(
            "url".into(),
            ConfigValue::Int(7),
        )]))
        .unwrap_err();
    assert!(err.message.contains("$.url: expected string, got number"));
    assert!(err.message.contains("expected number, got object"));
}

#[test]
fn enforces_max_schema_depth_without_stack_overflow() {
    let mut schema = SchemaType::Boolean;
    let mut value = ConfigValue::Bool(true);
    for _ in 0..=MAX_SCHEMA_DEPTH {
        schema = SchemaType::Array {
            items: Box::new(schema),
            max_items: None,
        };
        value = ConfigValue::Array(vec![value]);
    }
    let err = schema.validate(&value).unwrap_err();
    assert!(
        err.message.contains("nesting depth exceeded"),
        "unexpected error: {err:?}"
    );
}

#[test]
fn handles_huge_unknown_field_without_excessive_alloc() {
    let schema = SchemaType::object()
        .field("host", String::schema(), false)
        .build();
    let huge_key = "x".repeat(65_536);
    let value = ConfigValue::object(vec![(huge_key.clone(), ConfigValue::Int(1))]);
    let err = schema.validate(&value).unwrap_err();
    assert!(err.message.contains("unknown field"));
    assert!(!err.message.contains("did you mean"));
}

#[test]
fn format_did_you_mean_sorts_deduplicates_and_handles_boundaries_and_non_ascii() {
    // Sorts by ascending edit distance then lexicographically, deduplicating and skipping self.
    assert_eq!(
        format_did_you_mean("cat", ["cat", "bar", "car", "bat", "car", "cart", "zzzzzz"]),
        " (did you mean \"bat\" or \"car\" or \"cart\" or \"bar\"?)"
    );

    // Early-exit boundary at MAX_SUGGESTION_DISTANCE = 2 (distance 2 included, distance 3 excluded).
    assert_eq!(
        format_did_you_mean("abcxy", ["abcde"]),
        " (did you mean \"abcde\"?)"
    );
    assert_eq!(format_did_you_mean("abxyz", ["abcde"]), "");

    // Non-ASCII inputs.
    assert_eq!(
        format_did_you_mean("café", ["cafe", "tea"]),
        " (did you mean \"cafe\"?)"
    );
    assert_eq!(
        format_did_you_mean("日本語", ["日本", "英語"]),
        " (did you mean \"日本\" or \"英語\"?)"
    );
}

#[test]
fn path_stack_overflows_inline_buffer_and_materializes_deep_path() {
    let depth = INLINE_PATH_FRAMES + 5;
    let mut schema = SchemaType::Boolean;
    let mut valid = ConfigValue::Bool(true);
    let mut invalid = ConfigValue::Int(42);
    for level in (0..depth).rev() {
        if level % 2 == 0 {
            schema = SchemaType::object().field("n", schema, true).build();
            valid = ConfigValue::object(vec![("n".into(), valid)]);
            invalid = ConfigValue::object(vec![("n".into(), invalid)]);
        } else {
            schema = SchemaType::Array {
                items: Box::new(schema),
                max_items: None,
            };
            valid = ConfigValue::Array(vec![valid]);
            invalid = ConfigValue::Array(vec![invalid]);
        }
    }
    assert!(schema.validate(&valid).is_ok());
    let err = schema.validate(&invalid).unwrap_err();
    let mut expected_path = "$".to_string();
    for level in 0..depth {
        if level % 2 == 0 {
            expected_path.push_str(".n");
        } else {
            expected_path.push_str("[0]");
        }
    }
    assert_eq!(err.path, expected_path);
    assert_eq!(err.message, "expected boolean, got number");
}

#[test]
fn apply_defaults_materializes_nested_objects_arrays_maps_and_optionals() {
    let endpoint_schema = SchemaType::object()
        .field_with_default(
            "host",
            String::schema(),
            true,
            ConfigValue::String("127.0.0.1".into()),
        )
        .documented_with_default(
            "port",
            u16::schema(),
            false,
            "Listening port",
            ConfigValue::Int(8080),
        )
        .build();

    let root_schema = SchemaType::object()
        .field_with_default(
            "primary",
            endpoint_schema.clone(),
            false,
            ConfigValue::object(vec![]),
        )
        .field(
            "replicas",
            SchemaType::Array {
                items: Box::new(endpoint_schema.clone()),
                max_items: None,
            },
            false,
        )
        .field(
            "services",
            SchemaType::Map {
                values: Box::new(endpoint_schema.clone()),
            },
            false,
        )
        .field(
            "fallback",
            SchemaType::Optional {
                inner: Box::new(endpoint_schema),
            },
            false,
        )
        .build();

    let input = ConfigValue::object(vec![
        (
            "replicas".into(),
            ConfigValue::Array(vec![
                ConfigValue::object(vec![(
                    "host".into(),
                    ConfigValue::String("10.0.0.2".into()),
                )]),
                ConfigValue::object(vec![]),
            ]),
        ),
        (
            "services".into(),
            ConfigValue::object(vec![
                (
                    "api".into(),
                    ConfigValue::object(vec![("port".into(), ConfigValue::Int(9000))]),
                ),
                ("admin".into(), ConfigValue::object(vec![])),
            ]),
        ),
        (
            "fallback".into(),
            ConfigValue::object(vec![(
                "host".into(),
                ConfigValue::String("10.0.0.9".into()),
            )]),
        ),
    ]);

    let out = root_schema.apply_defaults(&input);
    assert!(root_schema.validate(&out).is_ok());

    // Primary defaulted to {} and then recursively received host & port defaults.
    assert_eq!(
        out.get("primary").and_then(|v| v.get("host")),
        Some(&ConfigValue::String("127.0.0.1".into()))
    );
    assert_eq!(
        out.get("primary").and_then(|v| v.get("port")),
        Some(&ConfigValue::Int(8080))
    );

    // Array elements received defaults without overwriting explicit fields.
    let replicas = out.get("replicas").and_then(ConfigValue::as_array).unwrap();
    assert_eq!(
        replicas[0].get("host"),
        Some(&ConfigValue::String("10.0.0.2".into()))
    );
    assert_eq!(replicas[0].get("port"), Some(&ConfigValue::Int(8080)));
    assert_eq!(
        replicas[1].get("host"),
        Some(&ConfigValue::String("127.0.0.1".into()))
    );
    assert_eq!(replicas[1].get("port"), Some(&ConfigValue::Int(8080)));

    // Map entries received defaults without overwriting explicit fields.
    let services = out.get("services").unwrap();
    assert_eq!(
        services.get("api").and_then(|v| v.get("host")),
        Some(&ConfigValue::String("127.0.0.1".into()))
    );
    assert_eq!(
        services.get("api").and_then(|v| v.get("port")),
        Some(&ConfigValue::Int(9000))
    );
    assert_eq!(
        services.get("admin").and_then(|v| v.get("host")),
        Some(&ConfigValue::String("127.0.0.1".into()))
    );
    assert_eq!(
        services.get("admin").and_then(|v| v.get("port")),
        Some(&ConfigValue::Int(8080))
    );

    // Non-null optional received nested defaults.
    assert_eq!(
        out.get("fallback").and_then(|v| v.get("host")),
        Some(&ConfigValue::String("10.0.0.9".into()))
    );
    assert_eq!(
        out.get("fallback").and_then(|v| v.get("port")),
        Some(&ConfigValue::Int(8080))
    );

    // Original input was not mutated by apply_defaults.
    assert!(input.get("primary").is_none());
}

#[test]
fn apply_defaults_preserves_explicit_values_and_explicit_null() {
    let schema = SchemaType::object()
        .field_with_default(
            "label",
            SchemaType::Optional {
                inner: Box::new(String::schema()),
            },
            false,
            ConfigValue::String("default-label".into()),
        )
        .field_with_default("enabled", bool::schema(), false, ConfigValue::Bool(true))
        .field_with_default("retries", u32::schema(), false, ConfigValue::Int(3))
        .build();

    let mut value = ConfigValue::object(vec![
        ("label".into(), ConfigValue::Null),
        ("enabled".into(), ConfigValue::Bool(false)),
    ]);

    schema.apply_defaults_in_place(&mut value);
    assert_eq!(value.get("label"), Some(&ConfigValue::Null));
    assert_eq!(value.get("enabled"), Some(&ConfigValue::Bool(false)));
    assert_eq!(value.get("retries"), Some(&ConfigValue::Int(3)));
    assert!(schema.validate(&value).is_ok());
}

#[test]
fn apply_defaults_and_json_schema_respect_max_schema_depth() {
    let mut schema = SchemaType::object()
        .field_with_default("leaf", bool::schema(), false, ConfigValue::Bool(true))
        .build();
    let mut value = ConfigValue::object(vec![]);
    for _ in 0..=MAX_SCHEMA_DEPTH {
        schema = SchemaType::Array {
            items: Box::new(schema),
            max_items: None,
        };
        value = ConfigValue::Array(vec![value]);
    }

    // Must terminate without stack overflow; deepest leaf beyond MAX_SCHEMA_DEPTH is untouched.
    let materialized = schema.apply_defaults(&value);
    let mut cursor = &materialized;
    for _ in 0..=MAX_SCHEMA_DEPTH {
        cursor = &cursor.as_array().unwrap()[0];
    }
    assert!(cursor.get("leaf").is_none());

    // JSON Schema export must also terminate cleanly at MAX_SCHEMA_DEPTH.
    let json_schema = schema.to_json_schema();
    assert_eq!(
        json_schema.get("$schema"),
        Some(&ConfigValue::String(JSON_SCHEMA_DRAFT_2020_12.into()))
    );
    let mut node = &json_schema;
    for _ in 0..MAX_SCHEMA_DEPTH {
        node = node.get("items").unwrap();
    }
    assert_eq!(node, &ConfigValue::object(vec![]));
}

#[test]
fn field_defaults_round_trip_through_postcard() {
    let schema = SchemaType::object()
        .field_with_default("port", u16::schema(), false, ConfigValue::Int(3000))
        .documented_with_default(
            "host",
            String::schema(),
            true,
            "Bind address",
            ConfigValue::String("0.0.0.0".into()),
        )
        .field("token", String::schema(), false)
        .build();

    let bytes = encode_wire(&schema).expect("encode schema with defaults");
    let decoded: SchemaType = decode_wire(&bytes).expect("decode schema with defaults");
    assert_eq!(decoded, schema);
}

#[test]
fn exports_json_schema_draft_2020_12_for_all_variants() {
    let schema = SchemaType::object()
        .field("anyField", SchemaType::Any, false)
        .field("nullField", SchemaType::Null, false)
        .field_with_default(
            "boolField",
            SchemaType::Boolean,
            true,
            ConfigValue::Bool(true),
        )
        .documented_with_default(
            "intField",
            SchemaType::Number {
                min: Some(1.0),
                max: Some(10.0),
                integer: true,
            },
            true,
            "An integer count",
            ConfigValue::Int(5),
        )
        .field(
            "floatField",
            SchemaType::Number {
                min: Some(0.5),
                max: None,
                integer: false,
            },
            false,
        )
        .field(
            "strField",
            SchemaType::String {
                min_len: Some(2),
                max_len: Some(8),
                one_of: Some(vec!["dev".into(), "prod".into()]),
            },
            false,
        )
        .field(
            "arrField",
            SchemaType::Array {
                items: Box::new(SchemaType::Boolean),
                max_items: Some(4),
            },
            false,
        )
        .field(
            "mapField",
            SchemaType::Map {
                values: Box::new(String::schema()),
            },
            false,
        )
        .field(
            "optField",
            SchemaType::Optional {
                inner: Box::new(String::schema()),
            },
            false,
        )
        .field(
            "unionField",
            SchemaType::Union {
                variants: vec![SchemaType::Boolean, String::schema()],
            },
            false,
        )
        .field(
            "lenientObj",
            SchemaType::object()
                .field("x", SchemaType::Boolean, false)
                .lenient()
                .build(),
            false,
        )
        .build();

    let exported = schema.to_json_schema();
    assert_eq!(
        exported.get("$schema"),
        Some(&ConfigValue::String(JSON_SCHEMA_DRAFT_2020_12.into()))
    );
    assert_eq!(
        exported.get("type"),
        Some(&ConfigValue::String("object".into()))
    );
    assert_eq!(
        exported.get("additionalProperties"),
        Some(&ConfigValue::Bool(false))
    );
    assert_eq!(
        exported.get("required"),
        Some(&ConfigValue::Array(vec![
            ConfigValue::String("boolField".into()),
            ConfigValue::String("intField".into()),
        ]))
    );

    let props = exported.get("properties").unwrap();
    assert_eq!(props.get("anyField"), Some(&ConfigValue::object(vec![])));
    assert_eq!(
        props.get("nullField").and_then(|v| v.get("type")),
        Some(&ConfigValue::String("null".into()))
    );
    assert_eq!(
        props.get("boolField"),
        Some(&ConfigValue::object(vec![
            ("type".into(), ConfigValue::String("boolean".into())),
            ("default".into(), ConfigValue::Bool(true)),
        ]))
    );
    assert_eq!(
        props.get("intField"),
        Some(&ConfigValue::object(vec![
            ("type".into(), ConfigValue::String("integer".into())),
            ("minimum".into(), ConfigValue::Float(1.0)),
            ("maximum".into(), ConfigValue::Float(10.0)),
            (
                "description".into(),
                ConfigValue::String("An integer count".into())
            ),
            ("default".into(), ConfigValue::Int(5)),
        ]))
    );
    assert_eq!(
        props.get("floatField"),
        Some(&ConfigValue::object(vec![
            ("type".into(), ConfigValue::String("number".into())),
            ("minimum".into(), ConfigValue::Float(0.5)),
        ]))
    );
    assert_eq!(
        props.get("strField"),
        Some(&ConfigValue::object(vec![
            ("type".into(), ConfigValue::String("string".into())),
            ("minLength".into(), ConfigValue::Int(2)),
            ("maxLength".into(), ConfigValue::Int(8)),
            (
                "enum".into(),
                ConfigValue::Array(vec![
                    ConfigValue::String("dev".into()),
                    ConfigValue::String("prod".into()),
                ]),
            ),
        ]))
    );
    assert_eq!(
        props.get("arrField"),
        Some(&ConfigValue::object(vec![
            ("type".into(), ConfigValue::String("array".into())),
            (
                "items".into(),
                ConfigValue::object(vec![("type".into(), ConfigValue::String("boolean".into()))]),
            ),
            ("maxItems".into(), ConfigValue::Int(4)),
        ]))
    );
    assert_eq!(
        props.get("mapField"),
        Some(&ConfigValue::object(vec![
            ("type".into(), ConfigValue::String("object".into())),
            (
                "additionalProperties".into(),
                ConfigValue::object(vec![("type".into(), ConfigValue::String("string".into()))]),
            ),
        ]))
    );
    assert_eq!(
        props.get("optField"),
        Some(&ConfigValue::object(vec![(
            "anyOf".into(),
            ConfigValue::Array(vec![
                ConfigValue::object(vec![("type".into(), ConfigValue::String("string".into()))]),
                ConfigValue::object(vec![("type".into(), ConfigValue::String("null".into()))]),
            ]),
        )]))
    );
    assert_eq!(
        props.get("unionField"),
        Some(&ConfigValue::object(vec![(
            "anyOf".into(),
            ConfigValue::Array(vec![
                ConfigValue::object(vec![("type".into(), ConfigValue::String("boolean".into()))]),
                ConfigValue::object(vec![("type".into(), ConfigValue::String("string".into()))]),
            ]),
        )]))
    );
    assert_eq!(
        props
            .get("lenientObj")
            .and_then(|v| v.get("additionalProperties")),
        Some(&ConfigValue::Bool(true))
    );

    let rendered = schema.to_json_schema_string();
    assert!(rendered.contains("\"$schema\": \"https://json-schema.org/draft/2020-12/schema\""));
    assert!(rendered.contains("\"description\": \"An integer count\""));
    assert!(rendered.contains("\"default\": 5"));
}
