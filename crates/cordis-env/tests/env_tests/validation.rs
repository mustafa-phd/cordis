use std::collections::{BTreeMap, HashMap};

use cordis_env::{
    EnvCoercedValue, EnvConfig, EnvError, EnvFieldSchema, EnvMap, EnvSchema, EnvValidationIssue,
    EnvValueSource, EnvValueType, LoadEnvRequest, LoadedEnv, MemoryFileReader, SecretString,
    from_loaded, from_map, load_env_bytes, load_env_with_config, validate_env_with_sources,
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

#[test]
fn env_map_debug_redacts_sensitive_keys_and_preserves_postcard_round_trip() {
    let raw = BTreeMap::from([
        ("HOST".into(), "127.0.0.1".into()),
        ("PORT".into(), "8080".into()),
        ("API_TOKEN".into(), "tok-super-secret-123".into()),
        ("DB_PASSWORD".into(), "pw-top-secret-456".into()),
    ]);
    let env_map = EnvMap::new(raw);

    assert!(env_map.is_secret_key("API_TOKEN"));
    assert!(env_map.is_secret_key("DB_PASSWORD"));
    assert!(!env_map.is_secret_key("HOST"));

    let dbg = format!("{env_map:?}");
    assert!(
        dbg.contains("\"HOST\": \"127.0.0.1\""),
        "unexpected debug: {dbg}"
    );
    assert!(
        dbg.contains("\"PORT\": \"8080\""),
        "unexpected debug: {dbg}"
    );
    assert!(
        dbg.contains("\"API_TOKEN\": \"[REDACTED]\""),
        "unexpected debug: {dbg}"
    );
    assert!(
        dbg.contains("\"DB_PASSWORD\": \"[REDACTED]\""),
        "unexpected debug: {dbg}"
    );
    assert!(
        !dbg.contains("tok-super-secret-123"),
        "secret leaked: {dbg}"
    );
    assert!(!dbg.contains("pw-top-secret-456"), "secret leaked: {dbg}");

    let bytes = env_map.to_postcard().expect("encode EnvMap");
    let decoded = EnvMap::from_postcard(&bytes).expect("decode EnvMap");
    assert_eq!(decoded, env_map);
    assert!(decoded.is_secret_key("API_TOKEN"));
    assert!(decoded.is_secret_key("DB_PASSWORD"));
    assert!(!decoded.is_secret_key("HOST"));

    let decoded_dbg = format!("{decoded:?}");
    assert!(decoded_dbg.contains("\"HOST\": \"127.0.0.1\""));
    assert!(decoded_dbg.contains("\"API_TOKEN\": \"[REDACTED]\""));
    assert!(decoded_dbg.contains("\"DB_PASSWORD\": \"[REDACTED]\""));
    assert!(!decoded_dbg.contains("tok-super-secret-123"));
    assert!(!decoded_dbg.contains("pw-top-secret-456"));
}

#[test]
fn loaded_env_debug_redacts_sensitive_and_schema_secret_fields() {
    let mut reader = MemoryFileReader::new();
    reader.insert(
        ".env",
        "HOST=127.0.0.1\nPORT=9090\nAPI_TOKEN=tok-live-secret\nCUSTOM_PIN=987654\n",
    );

    let schema = EnvSchema {
        fields: BTreeMap::from([
            (
                "HOST".into(),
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
                    value_type: EnvValueType::String,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "CUSTOM_PIN".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    secret: true,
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
    assert!(loaded.env.is_secret_key("API_TOKEN"));
    assert!(loaded.env.is_secret_key("CUSTOM_PIN"));
    assert!(!loaded.env.is_secret_key("HOST"));
    assert!(!loaded.env.is_secret_key("PORT"));

    let dbg = format!("{loaded:?}");
    assert!(dbg.contains("127.0.0.1"), "non-secret HOST missing: {dbg}");
    assert!(dbg.contains("9090"), "non-secret PORT missing: {dbg}");
    assert!(dbg.contains("[REDACTED]"), "redaction missing: {dbg}");
    assert!(!dbg.contains("tok-live-secret"), "API_TOKEN leaked: {dbg}");
    assert!(
        !dbg.contains("987654"),
        "schema secret CUSTOM_PIN leaked: {dbg}"
    );
}

#[test]
fn secret_string_redacts_debug_and_display_deserializes_and_drops() {
    #[derive(Debug, serde::Deserialize)]
    struct ConfigWithSecret {
        token: SecretString,
    }

    assert!(
        std::mem::needs_drop::<SecretString>(),
        "SecretString must implement Drop for zeroization"
    );

    let secret = SecretString::new("s3cr3t-v@lue");
    assert_eq!(secret.expose_secret(), "s3cr3t-v@lue");
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert_eq!(format!("{secret}"), "[REDACTED]");

    let bytes = postcard::to_allocvec(&"s3cr3t-v@lue").expect("encode raw secret string");
    let decoded: SecretString = postcard::from_bytes(&bytes).expect("decode SecretString");
    assert_eq!(decoded, secret);
    assert_eq!(decoded.expose_secret(), "s3cr3t-v@lue");
    assert_eq!(format!("{decoded:?}"), "[REDACTED]");
    assert_eq!(format!("{decoded}"), "[REDACTED]");

    let cfg: ConfigWithSecret =
        sonic_rs::from_str(r#"{"token":"s3cr3t-v@lue"}"#).expect("deserialize ConfigWithSecret");
    assert_eq!(cfg.token.expose_secret(), "s3cr3t-v@lue");
    assert!(!format!("{cfg:?}").contains("s3cr3t-v@lue"));
    assert!(format!("{cfg:?}").contains("[REDACTED]"));

    drop(secret);
    drop(decoded);
    drop(cfg);
}

#[test]
fn schema_validation_coerces_duration_and_byte_size_with_defaults_provenance_and_redaction() {
    use std::time::Duration;

    use cordis_env::ByteSize;

    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "HTTP_TIMEOUT=1m30s\nMAX_UPLOAD=16MB\n");

    let schema = EnvSchema {
        fields: BTreeMap::from([
            (
                "HTTP_TIMEOUT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Duration,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "MAX_UPLOAD".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::ByteSize,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "IDLE_TIMEOUT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Duration,
                    required: true,
                    default: Some("500ms".into()),
                    ..Default::default()
                },
            ),
            (
                "CACHE_LIMIT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::ByteSize,
                    required: true,
                    default: Some("4KiB".into()),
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
    assert_eq!(
        loaded.typed.get("HTTP_TIMEOUT"),
        Some(&EnvCoercedValue::Duration(Duration::from_secs(90)))
    );
    assert_eq!(
        loaded.typed.get("MAX_UPLOAD"),
        Some(&EnvCoercedValue::ByteSize(ByteSize(16 * 1024 * 1024)))
    );
    assert_eq!(
        loaded.typed.get("IDLE_TIMEOUT"),
        Some(&EnvCoercedValue::Duration(Duration::from_millis(500)))
    );
    assert_eq!(
        loaded.typed.get("CACHE_LIMIT"),
        Some(&EnvCoercedValue::ByteSize(ByteSize(4 * 1024)))
    );
    assert_eq!(
        loaded.sources.get("IDLE_TIMEOUT"),
        Some(&EnvValueSource::SchemaDefault)
    );
    assert_eq!(
        loaded.sources.get("CACHE_LIMIT"),
        Some(&EnvValueSource::SchemaDefault)
    );

    // Invalid Duration and ByteSize values report provenance and redact secrets.
    let mut bad_reader = MemoryFileReader::new();
    bad_reader.insert(
        ".env",
        "HTTP_TIMEOUT=10w\nSECRET_TTL=99secretunit\nMAX_UPLOAD=-5mb\nAPI_TOKEN_LIMIT=5topsecret\n",
    );
    let bad_schema = EnvSchema {
        fields: BTreeMap::from([
            (
                "HTTP_TIMEOUT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Duration,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "SECRET_TTL".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Duration,
                    required: true,
                    secret: true,
                    ..Default::default()
                },
            ),
            (
                "MAX_UPLOAD".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::ByteSize,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "API_TOKEN_LIMIT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::ByteSize,
                    required: true,
                    ..Default::default()
                },
            ),
        ]),
    };

    let err = load_env_with_config(
        &bad_reader,
        &BTreeMap::new(),
        &EnvConfig {
            schema: Some(bad_schema),
            ..Default::default()
        },
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, EnvError::Validation(ref issues) if issues.len() == 4));
    assert!(msg.contains("[./.env:1]"), "missing line 1: {msg}");
    assert!(msg.contains("[./.env:2]"), "missing line 2: {msg}");
    assert!(msg.contains("[./.env:3]"), "missing line 3: {msg}");
    assert!(msg.contains("[./.env:4]"), "missing line 4: {msg}");
    assert!(msg.contains("[REDACTED]"), "missing redaction: {msg}");
    assert!(!msg.contains("99secretunit"), "secret ttl leaked: {msg}");
    assert!(!msg.contains("5topsecret"), "secret limit leaked: {msg}");
}

#[test]
fn schema_secret_keys_survive_postcard_round_trip_and_redact_config_errors() {
    #[derive(Debug, serde::Deserialize)]
    struct SecretPinConfig {
        #[allow(dead_code)]
        custom_pin: u32,
    }

    let env_file = "HOST=127.0.0.1\nCUSTOM_PIN=bad-pin-987654\nBACKUP_CODE=135791\n";
    let schema = EnvSchema {
        fields: BTreeMap::from([
            (
                "HOST".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::String,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "CUSTOM_PIN".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::String,
                    required: true,
                    secret: true,
                    ..Default::default()
                },
            ),
            (
                "BACKUP_CODE".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    secret: true,
                    ..Default::default()
                },
            ),
        ]),
    };
    let cfg = EnvConfig {
        schema: Some(schema),
        ..Default::default()
    };

    let mut reader = MemoryFileReader::new();
    reader.insert(".env", env_file);
    let loaded = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap();

    // Direct EnvMap postcard round-trip preserves schema secret keys and deterministic bytes.
    let env_bytes = loaded.env.to_postcard().expect("encode EnvMap");
    let decoded_env = EnvMap::from_postcard(&env_bytes).expect("decode EnvMap");
    assert_eq!(decoded_env, loaded.env);
    assert_eq!(
        decoded_env,
        EnvMap::new(loaded.env.as_map().clone()),
        "PartialEq on EnvMap should compare only values"
    );
    assert_eq!(
        decoded_env.to_postcard().expect("re-encode EnvMap"),
        env_bytes,
        "EnvMap postcard encoding should be deterministic"
    );
    assert!(decoded_env.is_secret_key("CUSTOM_PIN"));
    assert!(decoded_env.is_secret_key("BACKUP_CODE"));
    assert!(!decoded_env.is_secret_key("HOST"));

    let env_dbg = format!("{decoded_env:?}");
    assert!(env_dbg.contains("\"HOST\": \"127.0.0.1\""));
    assert!(env_dbg.contains("\"CUSTOM_PIN\": \"[REDACTED]\""));
    assert!(env_dbg.contains("\"BACKUP_CODE\": \"[REDACTED]\""));
    assert!(!env_dbg.contains("bad-pin-987654"));
    assert!(!env_dbg.contains("135791"));

    // Wire load_env_bytes round-trip preserves schema secret keys in LoadedEnv.
    let req_bytes = postcard::to_allocvec(&LoadEnvRequest {
        config: cfg,
        process_env: BTreeMap::new(),
        files: BTreeMap::from([("./.env".into(), env_file.into())]),
    })
    .unwrap();
    let wire_bytes = load_env_bytes(&req_bytes).unwrap();
    let wire_loaded: Result<LoadedEnv, EnvError> = postcard::from_bytes(&wire_bytes).unwrap();
    let wire_loaded = wire_loaded.expect("load_env_bytes should succeed");

    assert_eq!(wire_loaded.env.to_postcard().unwrap(), env_bytes);
    assert!(wire_loaded.env.is_secret_key("CUSTOM_PIN"));
    assert!(wire_loaded.env.is_secret_key("BACKUP_CODE"));
    assert!(!wire_loaded.env.is_secret_key("HOST"));

    let wire_dbg = format!("{wire_loaded:?}");
    assert!(wire_dbg.contains("127.0.0.1"));
    assert!(wire_dbg.contains("[REDACTED]"));
    assert!(!wire_dbg.contains("bad-pin-987654"));
    assert!(!wire_dbg.contains("135791"));

    // Typed config parse errors from both from_map and from_loaded remain redacted.
    let map_err = from_map::<SecretPinConfig>(&decoded_env, "")
        .unwrap_err()
        .to_string();
    assert!(map_err.contains("CUSTOM_PIN"), "missing key: {map_err}");
    assert!(
        map_err.contains("[REDACTED]"),
        "missing redaction: {map_err}"
    );
    assert!(
        !map_err.contains("bad-pin-987654"),
        "CUSTOM_PIN leaked in from_map error: {map_err}"
    );

    let loaded_err = from_loaded::<SecretPinConfig>(&wire_loaded, "")
        .unwrap_err()
        .to_string();
    assert!(
        loaded_err.contains("CUSTOM_PIN"),
        "missing key: {loaded_err}"
    );
    assert!(
        loaded_err.contains("[REDACTED]"),
        "missing redaction: {loaded_err}"
    );
    assert!(
        !loaded_err.contains("bad-pin-987654"),
        "CUSTOM_PIN leaked in from_loaded error: {loaded_err}"
    );
}
