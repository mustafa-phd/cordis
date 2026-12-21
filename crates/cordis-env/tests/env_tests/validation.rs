use std::collections::{BTreeMap, HashMap};

use cordis_env::{
    EnvCoercedValue, EnvConfig, EnvError, EnvFieldSchema, EnvSchema, EnvValidationIssue,
    EnvValueSource, EnvValueType, MemoryFileReader, load_env_with_config,
    validate_env_with_sources,
};

#[test]
fn schema_validation_coerces_types_and_applies_defaults() {
    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "PORT=9090\nRATIO=0.75\nDEBUG=yes\nLOG_LEVEL=info\n");

    let schema = EnvSchema {
        fields: BTreeMap::from([
            (
                "PORT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "RATIO".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Float,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "DEBUG".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Bool,
                    required: false,
                    ..Default::default()
                },
            ),
            (
                "LOG_LEVEL".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::String,
                    required: true,
                    allowed_values: vec!["error".into(), "warn".into(), "info".into()],
                    ..Default::default()
                },
            ),
            (
                "HOST".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::String,
                    required: true,
                    default: Some("127.0.0.1".into()),
                    ..Default::default()
                },
            ),
        ]),
    };

    let cfg = EnvConfig {
        schema: Some(schema),
        ..Default::default()
    };

    let loaded = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap();
    assert_eq!(loaded.env.get("HOST"), Some("127.0.0.1"));
    assert_eq!(loaded.typed.get("PORT"), Some(&EnvCoercedValue::Int(9090)));
    assert_eq!(
        loaded.typed.get("RATIO"),
        Some(&EnvCoercedValue::Float(0.75))
    );
    assert_eq!(
        loaded.typed.get("DEBUG"),
        Some(&EnvCoercedValue::Bool(true))
    );
    assert_eq!(
        loaded.typed.get("LOG_LEVEL"),
        Some(&EnvCoercedValue::String("info".into()))
    );
    assert_eq!(
        loaded.typed.get("HOST"),
        Some(&EnvCoercedValue::String("127.0.0.1".into()))
    );
}

#[test]
fn schema_validation_aggregates_errors_and_redacts_secrets() {
    let mut reader = MemoryFileReader::new();
    reader.insert(
        ".env",
        "PORT=not-an-int\nAPI_TOKEN=super-secret-token-value\nCUSTOM_FLAG=bad-secret\nMODE=invalid\n",
    );

    let schema = EnvSchema {
        fields: BTreeMap::from([
            (
                "DATABASE_URL".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::String,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "PORT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "API_TOKEN".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "CUSTOM_FLAG".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Bool,
                    required: true,
                    secret: true,
                    ..Default::default()
                },
            ),
            (
                "MODE".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::String,
                    required: true,
                    allowed_values: vec!["dev".into(), "prod".into()],
                    ..Default::default()
                },
            ),
        ]),
    };

    let cfg = EnvConfig {
        schema: Some(schema),
        ..Default::default()
    };

    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, EnvError::Validation(ref issues) if issues.len() == 5));
    assert!(msg.contains("DATABASE_URL (env.DATABASE_URL)"));
    assert!(msg.contains("PORT (env.PORT)"));
    assert!(msg.contains("API_TOKEN (env.API_TOKEN)"));
    assert!(msg.contains("CUSTOM_FLAG (env.CUSTOM_FLAG)"));
    assert!(msg.contains("MODE (env.MODE)"));
    // Secret values must NEVER appear in error output.
    assert!(!msg.contains("super-secret-token-value"));
    assert!(!msg.contains("bad-secret"));
    assert!(msg.contains("[REDACTED]"));
}

#[test]
fn validation_provenance_tracks_cascade_overrides_process_env_and_defaults() {
    let mut reader = MemoryFileReader::new();
    reader
        .insert(
            ".env",
            "# base file\nPORT=3000\nRETRY_LIMIT=bad-base\nAPI_SECRET=not-a-number-secret\n",
        )
        .insert(".env.local", "\n# override on line 3\nPORT=not-an-int\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("RETRY_LIMIT".into(), "still-not-an-int".into());

    let schema = EnvSchema {
        fields: BTreeMap::from([
            (
                "PORT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "RETRY_LIMIT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "API_SECRET".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    secret: true,
                    ..Default::default()
                },
            ),
            (
                "BAD_DEFAULT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    default: Some("oops".into()),
                    ..Default::default()
                },
            ),
            (
                "MISSING_REQ".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::String,
                    required: true,
                    ..Default::default()
                },
            ),
        ]),
    };

    let cfg = EnvConfig {
        schema: Some(schema),
        ..Default::default()
    };

    let err = load_env_with_config(&reader, &process_env, &cfg).unwrap_err();
    let msg = err.to_string();

    let EnvError::Validation(issues) = err else {
        panic!("expected Validation error, got {err:?}");
    };
    let by_key: HashMap<&str, &EnvValidationIssue> =
        issues.iter().map(|i| (i.key.as_str(), i)).collect();

    assert_eq!(
        by_key["PORT"].source,
        Some(EnvValueSource::File {
            file: "./.env.local".into(),
            line: 3,
        })
    );
    assert_eq!(
        by_key["RETRY_LIMIT"].source,
        Some(EnvValueSource::ProcessEnv)
    );
    assert_eq!(
        by_key["API_SECRET"].source,
        Some(EnvValueSource::File {
            file: "./.env".into(),
            line: 4,
        })
    );
    assert_eq!(
        by_key["BAD_DEFAULT"].source,
        Some(EnvValueSource::SchemaDefault)
    );
    assert_eq!(by_key["MISSING_REQ"].source, None);

    assert!(msg.contains("PORT (env.PORT) [./.env.local:3]"));
    assert!(msg.contains("RETRY_LIMIT (env.RETRY_LIMIT) [process_env]"));
    assert!(msg.contains("API_SECRET (env.API_SECRET) [./.env:4]: invalid int value [REDACTED]"));
    assert!(msg.contains("BAD_DEFAULT (env.BAD_DEFAULT) [schema default]"));
    assert!(msg.contains("MISSING_REQ (env.MISSING_REQ): missing required environment variable"));
    assert!(!msg.contains("not-a-number-secret"));
}

#[test]
fn validate_env_with_sources_attaches_explicit_provenance() {
    let mut env = BTreeMap::from([("PORT".into(), "bad".into())]);
    let schema = EnvSchema {
        fields: BTreeMap::from([(
            "PORT".into(),
            EnvFieldSchema {
                value_type: EnvValueType::Int,
                required: true,
                ..Default::default()
            },
        )]),
    };
    let sources = HashMap::from([(
        "PORT".into(),
        EnvValueSource::File {
            file: "custom.env".into(),
            line: 12,
        },
    )]);

    let issues = validate_env_with_sources(&mut env, &schema, &sources).unwrap_err();
    assert_eq!(issues.len(), 1);
    assert_eq!(
        issues[0].source,
        Some(EnvValueSource::File {
            file: "custom.env".into(),
            line: 12,
        })
    );
}
