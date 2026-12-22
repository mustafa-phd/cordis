use std::collections::BTreeMap;

use cordis_env::{
    EnvCoercedValue, EnvConfig, EnvError, EnvFieldSchema, EnvMap, EnvParseDiagnosticKind,
    EnvSchema, EnvValidationIssue, EnvValueType, ExpandEnvRequest, LoadEnvRequest, LoadedEnv,
    ParseDotenvRequest, ParsedDotenv, ResolveEnvFilesRequest, ValidateEnvRequest,
    ValidateEnvResponse, expand_env_bytes, from_loaded, from_map, load_env_bytes,
    parse_dotenv_bytes, parse_dotenv_with_diagnostics_bytes, render_dotenv_example_bytes,
    resolve_env_files_bytes, validate_env_bytes,
};

#[test]
fn postcard_round_trip_for_env_config_and_map() {
    let cfg = EnvConfig {
        populate: true,
        mode: Some("production".into()),
        env_dir: Some("./deploy".into()),
        env_file_path: vec![".env.custom".into()],
        schema: Some(EnvSchema {
            fields: BTreeMap::from([(
                "PORT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    default: Some("8080".into()),
                    allowed_values: vec![],
                    secret: false,
                    ..Default::default()
                },
            )]),
        }),
        env_prefix: vec!["PUBLIC_".into()],
    };
    let cfg_bytes = postcard::to_allocvec(&cfg).unwrap();
    let cfg_back: EnvConfig = postcard::from_bytes(&cfg_bytes).unwrap();
    assert_eq!(cfg_back, cfg);

    let mut map = BTreeMap::new();
    map.insert("FOO".into(), "bar".into());
    let env_map = EnvMap::new(map);
    let bytes = env_map.to_postcard().unwrap();
    let decoded = EnvMap::from_postcard(&bytes).unwrap();
    assert_eq!(decoded, env_map);
}

#[test]
fn env_error_postcard_round_trip() {
    let errors = [
        EnvError::NotFound("/tmp/.env".into()),
        EnvError::PermissionDenied("/tmp/.env.local: permission denied".into()),
        EnvError::Io("/tmp/.env: invalid utf-8".into()),
    ];
    for err in errors {
        let bytes = postcard::to_allocvec(&err).unwrap();
        let decoded: EnvError = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, err);
    }
}

#[test]
fn postcard_wire_entrypoints_round_trip() {
    let parsed_bytes =
        parse_dotenv_bytes(&postcard::to_allocvec(&"A=1\nB=${A}_2\n".to_string()).unwrap())
            .unwrap();
    let parsed: Vec<(String, String)> = postcard::from_bytes(&parsed_bytes).unwrap();
    assert_eq!(
        parsed,
        vec![("A".into(), "1".into()), ("B".into(), "${A}_2".into())]
    );

    let expanded_bytes = expand_env_bytes(
        &postcard::to_allocvec(&ExpandEnvRequest {
            entries: parsed,
            process_env: BTreeMap::new(),
        })
        .unwrap(),
    )
    .unwrap();
    let expanded: BTreeMap<String, String> = postcard::from_bytes(&expanded_bytes).unwrap();
    assert_eq!(expanded.get("B").map(String::as_str), Some("1_2"));

    let cfg = EnvConfig {
        mode: Some("production".into()),
        schema: Some(EnvSchema {
            fields: BTreeMap::from([(
                "PORT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    ..Default::default()
                },
            )]),
        }),
        ..Default::default()
    };

    let files_bytes = resolve_env_files_bytes(
        &postcard::to_allocvec(&ResolveEnvFilesRequest {
            config: cfg.clone(),
            process_env: BTreeMap::new(),
        })
        .unwrap(),
    )
    .unwrap();
    let files: Vec<String> = postcard::from_bytes(&files_bytes).unwrap();
    assert_eq!(files[2], "./.env.production");

    let loaded_bytes = load_env_bytes(
        &postcard::to_allocvec(&LoadEnvRequest {
            config: cfg.clone(),
            process_env: BTreeMap::new(),
            files: BTreeMap::from([("./.env.production".into(), "PORT=443\n".into())]),
        })
        .unwrap(),
    )
    .unwrap();
    let loaded: Result<LoadedEnv, EnvError> = postcard::from_bytes(&loaded_bytes).unwrap();
    let loaded = loaded.unwrap();
    assert_eq!(loaded.typed.get("PORT"), Some(&EnvCoercedValue::Int(443)));

    let validate_bytes = validate_env_bytes(
        &postcard::to_allocvec(&ValidateEnvRequest {
            env: BTreeMap::from([("PORT".into(), "8080".into())]),
            schema: cfg.schema.unwrap(),
        })
        .unwrap(),
    )
    .unwrap();
    let validated: Result<ValidateEnvResponse, Vec<EnvValidationIssue>> =
        postcard::from_bytes(&validate_bytes).unwrap();
    assert_eq!(
        validated.unwrap().typed.get("PORT"),
        Some(&EnvCoercedValue::Int(8080))
    );
}

#[test]
fn postcard_wire_parse_diagnostics_and_load_with_prefix_round_trip() {
    let req = ParseDotenvRequest {
        source: "OK=1\nBROKEN\nUNCLOSED=\"abc".into(),
        file: Some("./.env.test".into()),
    };
    let resp_bytes =
        parse_dotenv_with_diagnostics_bytes(&postcard::to_allocvec(&req).unwrap()).unwrap();
    let parsed: ParsedDotenv = postcard::from_bytes(&resp_bytes).unwrap();
    assert_eq!(parsed.entries.len(), 2);
    assert_eq!(parsed.entries[0].key, "OK");
    assert_eq!(parsed.entries[0].line, 1);
    assert_eq!(parsed.entries[1].key, "UNCLOSED");
    assert_eq!(parsed.entries[1].line, 3);
    assert_eq!(parsed.diagnostics.len(), 2);
    assert_eq!(
        parsed.diagnostics[0].kind,
        EnvParseDiagnosticKind::MissingSeparator
    );
    assert_eq!(parsed.diagnostics[0].line, 2);
    assert_eq!(
        parsed.diagnostics[1].kind,
        EnvParseDiagnosticKind::UnclosedQuote
    );
    assert_eq!(parsed.diagnostics[1].line, 3);

    let load_req = LoadEnvRequest {
        config: EnvConfig {
            env_prefix: vec!["PUBLIC_".into()],
            ..Default::default()
        },
        process_env: BTreeMap::new(),
        files: BTreeMap::from([(
            "./.env".into(),
            "SECRET=hidden\nPUBLIC_VAL=${SECRET}_ok\nNO_SEP\n".into(),
        )]),
    };
    let loaded_bytes = load_env_bytes(&postcard::to_allocvec(&load_req).unwrap()).unwrap();
    let loaded: Result<LoadedEnv, EnvError> = postcard::from_bytes(&loaded_bytes).unwrap();
    let loaded = loaded.unwrap();
    assert_eq!(loaded.env.get("PUBLIC_VAL"), Some("hidden_ok"));
    assert_eq!(loaded.env.get("SECRET"), None);
    assert_eq!(loaded.diagnostics.len(), 1);
    assert_eq!(loaded.diagnostics[0].line, 3);
}

#[test]
fn postcard_wire_explicit_env_file_errors_and_resolve_round_trip() {
    let missing_cfg = EnvConfig {
        env_file_path: vec!["config/missing.env".into()],
        ..Default::default()
    };

    // resolve_env_files_bytes preserves its Vec<String> wire format.
    let files_bytes = resolve_env_files_bytes(
        &postcard::to_allocvec(&ResolveEnvFilesRequest {
            config: missing_cfg.clone(),
            process_env: BTreeMap::new(),
        })
        .unwrap(),
    )
    .unwrap();
    let files: Vec<String> = postcard::from_bytes(&files_bytes).unwrap();
    assert_eq!(files, vec!["config/missing.env".to_string()]);

    // load_env_bytes propagates EnvError::NotFound for missing explicit files.
    let missing_bytes = load_env_bytes(
        &postcard::to_allocvec(&LoadEnvRequest {
            config: missing_cfg,
            process_env: BTreeMap::new(),
            files: BTreeMap::new(),
        })
        .unwrap(),
    )
    .unwrap();
    let missing_res: Result<LoadedEnv, EnvError> = postcard::from_bytes(&missing_bytes).unwrap();
    assert_eq!(
        missing_res,
        Err(EnvError::NotFound("config/missing.env".into()))
    );

    // load_env_bytes propagates EnvError::Config for whitespace-only explicit paths.
    let blank_bytes = load_env_bytes(
        &postcard::to_allocvec(&LoadEnvRequest {
            config: EnvConfig {
                env_file_path: vec!["   ".into()],
                ..Default::default()
            },
            process_env: BTreeMap::new(),
            files: BTreeMap::new(),
        })
        .unwrap(),
    )
    .unwrap();
    let blank_res: Result<LoadedEnv, EnvError> = postcard::from_bytes(&blank_bytes).unwrap();
    assert!(matches!(blank_res, Err(EnvError::Config(_))));
}

#[test]
fn postcard_wire_duration_and_byte_size_round_trip() {
    use std::time::Duration;

    use cordis_env::ByteSize;

    let schema = EnvSchema {
        fields: BTreeMap::from([
            (
                "REQUEST_TIMEOUT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Duration,
                    required: true,
                    ..Default::default()
                },
            ),
            (
                "MAX_PAYLOAD".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::ByteSize,
                    required: true,
                    default: Some("8MiB".into()),
                    ..Default::default()
                },
            ),
        ]),
    };

    let validate_bytes = validate_env_bytes(
        &postcard::to_allocvec(&ValidateEnvRequest {
            env: BTreeMap::from([("REQUEST_TIMEOUT".into(), "2m15s".into())]),
            schema: schema.clone(),
        })
        .unwrap(),
    )
    .unwrap();
    let validated: Result<ValidateEnvResponse, Vec<EnvValidationIssue>> =
        postcard::from_bytes(&validate_bytes).unwrap();
    let response = validated.expect("validate_env_bytes should succeed");
    assert_eq!(
        response.typed.get("REQUEST_TIMEOUT"),
        Some(&EnvCoercedValue::Duration(Duration::from_secs(135)))
    );
    assert_eq!(
        response.typed.get("MAX_PAYLOAD"),
        Some(&EnvCoercedValue::ByteSize(ByteSize(8 * 1024 * 1024)))
    );

    let loaded_bytes = load_env_bytes(
        &postcard::to_allocvec(&LoadEnvRequest {
            config: EnvConfig {
                schema: Some(schema),
                ..Default::default()
            },
            process_env: BTreeMap::new(),
            files: BTreeMap::from([(
                "./.env".into(),
                "REQUEST_TIMEOUT=750ms\nMAX_PAYLOAD=16MB\n".into(),
            )]),
        })
        .unwrap(),
    )
    .unwrap();
    let loaded: Result<LoadedEnv, EnvError> = postcard::from_bytes(&loaded_bytes).unwrap();
    let loaded = loaded.expect("load_env_bytes should succeed");
    assert_eq!(
        loaded.typed.get("REQUEST_TIMEOUT"),
        Some(&EnvCoercedValue::Duration(Duration::from_millis(750)))
    );
    assert_eq!(
        loaded.typed.get("MAX_PAYLOAD"),
        Some(&EnvCoercedValue::ByteSize(ByteSize(16 * 1024 * 1024)))
    );
}

#[test]
fn postcard_wire_preserves_schema_secret_keys_and_deterministic_bytes() {
    #[derive(Debug, serde::Deserialize)]
    struct PinConfig {
        #[allow(dead_code)]
        custom_pin: u32,
    }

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
                "ALT_CODE".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    secret: true,
                    ..Default::default()
                },
            ),
        ]),
    };

    let req = LoadEnvRequest {
        config: EnvConfig {
            schema: Some(schema),
            ..Default::default()
        },
        process_env: BTreeMap::new(),
        files: BTreeMap::from([(
            "./.env".into(),
            "HOST=127.0.0.1\nCUSTOM_PIN=not-a-pin-987654\nALT_CODE=424242\n".into(),
        )]),
    };
    let req_bytes = postcard::to_allocvec(&req).unwrap();

    let loaded_bytes_a = load_env_bytes(&req_bytes).unwrap();
    let loaded_bytes_b = load_env_bytes(&req_bytes).unwrap();
    assert_eq!(
        loaded_bytes_a, loaded_bytes_b,
        "load_env_bytes output should be deterministic"
    );

    let loaded: Result<LoadedEnv, EnvError> = postcard::from_bytes(&loaded_bytes_a).unwrap();
    let loaded = loaded.expect("load_env_bytes should succeed");

    assert!(loaded.env.is_secret_key("CUSTOM_PIN"));
    assert!(loaded.env.is_secret_key("ALT_CODE"));
    assert!(!loaded.env.is_secret_key("HOST"));

    let loaded_dbg = format!("{loaded:?}");
    assert!(
        loaded_dbg.contains("127.0.0.1"),
        "non-secret HOST missing: {loaded_dbg}"
    );
    assert!(
        loaded_dbg.contains("[REDACTED]"),
        "redaction missing: {loaded_dbg}"
    );
    assert!(
        !loaded_dbg.contains("not-a-pin-987654"),
        "CUSTOM_PIN leaked in LoadedEnv Debug: {loaded_dbg}"
    );
    assert!(
        !loaded_dbg.contains("424242"),
        "ALT_CODE leaked in LoadedEnv Debug: {loaded_dbg}"
    );

    let env_bytes_a = loaded.env.to_postcard().unwrap();
    let decoded_env = EnvMap::from_postcard(&env_bytes_a).unwrap();
    let env_bytes_b = decoded_env.to_postcard().unwrap();
    assert_eq!(
        env_bytes_a, env_bytes_b,
        "EnvMap::to_postcard output should be deterministic"
    );
    assert_eq!(decoded_env, loaded.env);
    assert!(decoded_env.is_secret_key("CUSTOM_PIN"));
    assert!(decoded_env.is_secret_key("ALT_CODE"));
    assert!(!decoded_env.is_secret_key("HOST"));

    let env_dbg = format!("{decoded_env:?}");
    assert!(
        env_dbg.contains("\"HOST\": \"127.0.0.1\""),
        "non-secret HOST missing: {env_dbg}"
    );
    assert!(
        env_dbg.contains("\"CUSTOM_PIN\": \"[REDACTED]\""),
        "CUSTOM_PIN redaction missing: {env_dbg}"
    );
    assert!(
        env_dbg.contains("\"ALT_CODE\": \"[REDACTED]\""),
        "ALT_CODE redaction missing: {env_dbg}"
    );
    assert!(
        !env_dbg.contains("not-a-pin-987654"),
        "CUSTOM_PIN leaked in EnvMap Debug: {env_dbg}"
    );
    assert!(
        !env_dbg.contains("424242"),
        "ALT_CODE leaked in EnvMap Debug: {env_dbg}"
    );

    let map_err = from_map::<PinConfig>(&decoded_env, "")
        .expect_err("invalid u32 CUSTOM_PIN should fail in from_map")
        .to_string();
    assert!(
        map_err.contains("CUSTOM_PIN") && map_err.contains("[REDACTED]"),
        "expected redacted CUSTOM_PIN error from from_map: {map_err}"
    );
    assert!(
        !map_err.contains("not-a-pin-987654"),
        "CUSTOM_PIN leaked in from_map error: {map_err}"
    );

    let loaded_err = from_loaded::<PinConfig>(&loaded, "")
        .expect_err("invalid u32 CUSTOM_PIN should fail in from_loaded")
        .to_string();
    assert!(
        loaded_err.contains("CUSTOM_PIN") && loaded_err.contains("[REDACTED]"),
        "expected redacted CUSTOM_PIN error from from_loaded: {loaded_err}"
    );
    assert!(
        !loaded_err.contains("not-a-pin-987654"),
        "CUSTOM_PIN leaked in from_loaded error: {loaded_err}"
    );
}

#[test]
fn render_dotenv_example_bytes_round_trip() {
    let schema = EnvSchema {
        fields: BTreeMap::from([
            (
                "API_SECRET".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::String,
                    required: true,
                    default: Some("do-not-leak".into()),
                    example: Some("also-do-not-leak".into()),
                    description: Some("API signing secret".into()),
                    ..Default::default()
                },
            ),
            (
                "PORT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    default: Some("8080".into()),
                    example: Some("3000".into()),
                    description: Some("Server port".into()),
                    ..Default::default()
                },
            ),
        ]),
    };

    let request_bytes = postcard::to_allocvec(&schema).unwrap();
    let response_bytes = render_dotenv_example_bytes(&request_bytes).unwrap();
    let rendered: String = postcard::from_bytes(&response_bytes).unwrap();

    assert_eq!(rendered, schema.render_dotenv_example());
    assert!(rendered.contains("PORT=3000\n"));
    assert!(rendered.contains("API_SECRET=\n"));
    assert!(!rendered.contains("do-not-leak"));
}

#[test]
fn render_dotenv_example_bytes_empty_schema() {
    let request_bytes = postcard::to_allocvec(&EnvSchema::default()).unwrap();
    let response_bytes = render_dotenv_example_bytes(&request_bytes).unwrap();
    let rendered: String = postcard::from_bytes(&response_bytes).unwrap();
    assert_eq!(rendered, "");
}

#[test]
fn render_dotenv_example_bytes_invalid_payload_returns_error() {
    assert!(render_dotenv_example_bytes(&[0xff, 0xff]).is_err());
}
