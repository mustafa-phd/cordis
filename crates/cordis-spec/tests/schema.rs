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
        .field(
            "backoffFactor",
            SchemaType::Number {
                min: Some(1.0),
                max: None,
                integer: false,
            },
            false,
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
        .field(
            "mode",
            SchemaType::String {
                min_len: Some(1),
                max_len: Some(16),
                one_of: Some(vec!["dev".into(), "prod".into()]),
            },
            true,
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
fn path_materializes_deep_nested_object_and_array_path() {
    let depth = 21;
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
fn validates_numeric_bound_edge_cases_and_lazy_diagnostics() {
    let exact = SchemaType::Number {
        min: Some(42.0),
        max: Some(42.0),
        integer: true,
    };
    assert!(exact.validate(&ConfigValue::Int(42)).is_ok());
    assert!(exact.validate(&ConfigValue::Float(42.0)).is_ok());
    assert_eq!(
        exact.validate(&ConfigValue::Int(41)).unwrap_err().message,
        "41 is below the minimum 42"
    );
    assert_eq!(
        exact.validate(&ConfigValue::Int(43)).unwrap_err().message,
        "43 is above the maximum 42"
    );

    let zero_int = SchemaType::Number {
        min: Some(0.0),
        max: Some(0.0),
        integer: true,
    };
    assert!(zero_int.validate(&ConfigValue::Float(-0.0)).is_ok());
    assert!(
        zero_int
            .validate(&ConfigValue::Float(f64::NEG_INFINITY))
            .unwrap_err()
            .message
            .contains("finite")
    );

    assert!(i64::schema().validate(&ConfigValue::Int(i64::MIN)).is_ok());
    assert!(i64::schema().validate(&ConfigValue::Int(i64::MAX)).is_ok());
    let u64_err = u64::schema()
        .validate(&ConfigValue::Int(i64::MIN))
        .unwrap_err();
    assert!(u64_err.message.contains(&i64::MIN.to_string()));
    assert!(u64_err.message.contains("below the minimum"));

    // validate_all collects integer and bound violations together on floats.
    let multi = SchemaType::Number {
        min: Some(2.0),
        max: Some(1.0),
        integer: true,
    };
    let errs = multi.validate_all(&ConfigValue::Float(1.5)).unwrap_err();
    assert_eq!(errs.len(), 3);
    assert_eq!(errs[0].message, "expected integer, got 1.5");
    assert_eq!(errs[1].message, "1.5 is below the minimum 2");
    assert_eq!(errs[2].message, "1.5 is above the maximum 1");

    // Bulk numeric validation on valid ints & floats.
    let bulk_schema = SchemaType::Array {
        items: Box::new(SchemaType::Number {
            min: Some(-1000.0),
            max: Some(1000.0),
            integer: false,
        }),
        max_items: None,
    };
    let bulk = ConfigValue::Array(
        (0..2000)
            .map(|i| {
                if i % 2 == 0 {
                    ConfigValue::Int(i - 1000)
                } else {
                    ConfigValue::Float((i - 1000) as f64 + 0.5)
                }
            })
            .collect(),
    );
    assert!(bulk_schema.validate(&bulk).is_ok());
}
