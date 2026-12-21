use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use cordis_env::{
    EnvCoercedValue, EnvConfig, EnvError, EnvFieldSchema, EnvMap, EnvParseDiagnostic,
    EnvParseDiagnosticKind, EnvSchema, EnvValidationIssue, EnvValueSource, EnvValueType,
    ExpandEnvRequest, FileReader, LoadEnvRequest, LoadedEnv, MemoryFileReader, ParseDotenvRequest,
    ParsedDotenv, ParsedEnvEntry, PopulateGuard, ResolveEnvFilesRequest, ValidateEnvRequest,
    ValidateEnvResponse, expand_env_bytes, load_env_bytes, load_env_with_config,
    load_env_with_reader, parse_dotenv, parse_dotenv_bytes, parse_dotenv_with_diagnostics,
    parse_dotenv_with_diagnostics_bytes, resolve_env_files, resolve_env_files_bytes,
    validate_env_bytes, validate_env_with_sources,
};

// Serialize tests that mutate process-wide std::env.
static ENV_MUTEX: Mutex<()> = Mutex::new(());

#[test]
fn loads_files_in_priority_order() {
    let mut reader = MemoryFileReader::new();
    reader
        .insert(
            ".env",
            "CORDIS_ENV_A=env\nCORDIS_ENV_B=env\nCORDIS_ENV_C=env\n",
        )
        .insert(".env.local", "CORDIS_ENV_B=local\nCORDIS_ENV_C=local\n")
        .insert(".env.development.local", "CORDIS_ENV_C=mode-local\n");

    let process_env = BTreeMap::new();
    let loaded = load_env_with_reader(&reader, &process_env).expect("should load env");
    assert_eq!(loaded.env.get("CORDIS_ENV_A"), Some("env"));
    assert_eq!(loaded.env.get("CORDIS_ENV_B"), Some("local"));
    assert_eq!(loaded.env.get("CORDIS_ENV_C"), Some("mode-local"));
}

#[test]
fn loads_mode_specific_env_between_local_and_mode_local() {
    let mut reader = MemoryFileReader::new();
    reader
        .insert(".env", "A=1\nB=1\nC=1\nD=1\n")
        .insert(".env.local", "B=2\nC=2\nD=2\n")
        .insert(".env.production", "C=3\nD=3\n")
        .insert(".env.production.local", "D=4\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("NODE_ENV".into(), "production".into());

    let loaded = load_env_with_reader(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("A"), Some("1"));
    assert_eq!(loaded.env.get("B"), Some("2"));
    assert_eq!(loaded.env.get("C"), Some("3"));
    assert_eq!(loaded.env.get("D"), Some("4"));
}

#[test]
fn process_env_takes_precedence_over_files() {
    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "CORDIS_ENV_A=env\nCORDIS_ENV_B=env\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_ENV_A".into(), "process".into());

    let loaded = load_env_with_reader(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("CORDIS_ENV_A"), Some("process"));
    assert_eq!(loaded.env.get("CORDIS_ENV_B"), Some("env"));
}

#[test]
fn empty_process_env_takes_precedence_over_files() {
    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "CORDIS_ENV_A=env\nCORDIS_ENV_B=env\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_ENV_A".into(), String::new());

    let loaded = load_env_with_reader(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("CORDIS_ENV_A"), Some(""));
    assert_eq!(loaded.env.get("CORDIS_ENV_B"), Some("env"));
}

#[test]
fn expands_reference_to_variable_declared_before() {
    let mut reader = MemoryFileReader::new();
    reader.insert(
        ".env",
        "CORDIS_ENV_Z_HOST=localhost\nCORDIS_ENV_A_URL=http://${CORDIS_ENV_Z_HOST}/\n",
    );

    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
    assert_eq!(
        loaded.env.get("CORDIS_ENV_A_URL"),
        Some("http://localhost/")
    );
}

#[test]
fn expands_reference_to_process_env_variable() {
    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "CORDIS_ENV_URL=http://${CORDIS_ENV_HOST}/\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_ENV_HOST".into(), "localhost".into());

    let loaded = load_env_with_reader(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("CORDIS_ENV_URL"), Some("http://localhost/"));
}

#[test]
fn reloads_updated_files_on_restart() {
    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "CORDIS_ENV_A=old\nCORDIS_ENV_B=old\n");

    let first = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
    assert_eq!(first.env.get("CORDIS_ENV_A"), Some("old"));
    assert_eq!(first.env.get("CORDIS_ENV_B"), Some("old"));

    reader.write(".env", "CORDIS_ENV_A=new\n");
    let second = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
    assert_eq!(second.env.get("CORDIS_ENV_A"), Some("new"));
    assert_eq!(second.env.get("CORDIS_ENV_B"), None);
}

#[test]
fn fails_on_error_other_than_not_found() {
    struct DeniedReader;
    impl FileReader for DeniedReader {
        fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
            if path == "./.env.local" {
                Err(EnvError::PermissionDenied(format!("cannot read {path}")))
            } else {
                Err(EnvError::NotFound(path.to_string()))
            }
        }
    }

    let err = load_env_with_reader(&DeniedReader, &BTreeMap::new()).unwrap_err();
    assert!(matches!(err, EnvError::PermissionDenied(_)));
}

#[test]
#[allow(unsafe_code)]
fn populate_assigns_and_restores_on_drop() {
    let _lock = ENV_MUTEX.lock().unwrap();
    // SAFETY: Serialized by `ENV_MUTEX` with test-unique variable names.
    unsafe {
        std::env::remove_var("CORDIS_RUST_ENV_A");
        std::env::set_var("CORDIS_RUST_ENV_B", "process");
    }

    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "CORDIS_RUST_ENV_A=env\nCORDIS_RUST_ENV_B=env\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_RUST_ENV_B".into(), "process".into());

    let loaded = load_env_with_reader(&reader, &process_env).unwrap();
    let guard = PopulateGuard::apply(&loaded);
    assert_eq!(
        std::env::var("CORDIS_RUST_ENV_A").ok().as_deref(),
        Some("env")
    );
    assert_eq!(
        std::env::var("CORDIS_RUST_ENV_B").ok().as_deref(),
        Some("process")
    );

    guard.dispose();
    assert!(std::env::var("CORDIS_RUST_ENV_A").is_err());
    assert_eq!(
        std::env::var("CORDIS_RUST_ENV_B").ok().as_deref(),
        Some("process")
    );

    // SAFETY: Serialized by `ENV_MUTEX`; cleaning up test variable.
    unsafe {
        std::env::remove_var("CORDIS_RUST_ENV_B");
    }
}

#[test]
#[allow(unsafe_code)]
fn populate_keeps_variable_changed_by_others() {
    let _lock = ENV_MUTEX.lock().unwrap();
    // SAFETY: Serialized by `ENV_MUTEX` with test-unique variable name.
    unsafe {
        std::env::remove_var("CORDIS_RUST_ENV_OTHER");
    }

    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "CORDIS_RUST_ENV_OTHER=env\n");

    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
    let guard = PopulateGuard::apply(&loaded);
    assert_eq!(
        std::env::var("CORDIS_RUST_ENV_OTHER").ok().as_deref(),
        Some("env")
    );

    // SAFETY: Serialized by `ENV_MUTEX`.
    unsafe {
        std::env::set_var("CORDIS_RUST_ENV_OTHER", "other");
    }
    guard.dispose();
    assert_eq!(
        std::env::var("CORDIS_RUST_ENV_OTHER").ok().as_deref(),
        Some("other")
    );

    // SAFETY: Serialized by `ENV_MUTEX`; cleaning up test variable.
    unsafe {
        std::env::remove_var("CORDIS_RUST_ENV_OTHER");
    }
}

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
fn env_expansion_matches_shared_json_parity_fixture() {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureCase {
        name: String,
        files: BTreeMap<String, String>,
        process_env: BTreeMap<String, String>,
        expected: BTreeMap<String, String>,
    }

    let raw = include_str!("fixtures/env_expansion_parity.json");
    let cases: Vec<FixtureCase> = serde_json::from_str(raw).unwrap();
    for case in cases {
        let mut reader = MemoryFileReader::new();
        for (path, content) in case.files {
            reader.insert(path, content);
        }
        let loaded = load_env_with_reader(&reader, &case.process_env).unwrap();
        assert_eq!(
            loaded.env.as_map(),
            &case.expected,
            "mismatch in parity case: {}",
            case.name
        );
    }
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

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn fs_file_reader_io_error_includes_resolved_path() {
    use cordis_env::FsFileReader;

    let unique = format!(
        "cordis-env-io-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).unwrap();
    let env_path = dir.join(".env");
    // Invalid UTF-8 triggers an Io error on std::fs::read_to_string across all platforms.
    std::fs::write(&env_path, [0xff, 0xfe]).unwrap();

    let reader = FsFileReader::new(&dir);
    let direct_err = reader.read_to_string("./.env").unwrap_err();
    let cascade_err = load_env_with_reader(&reader, &BTreeMap::new()).unwrap_err();

    let _ = std::fs::remove_dir_all(&dir);

    let expected_path = dir.join("./.env").display().to_string();
    assert!(matches!(direct_err, EnvError::Io(_)), "got: {direct_err:?}");
    assert!(
        direct_err.to_string().contains(&expected_path),
        "expected path {expected_path:?} in: {direct_err}"
    );
    assert!(
        matches!(cascade_err, EnvError::Io(_)),
        "got: {cascade_err:?}"
    );
    assert!(
        cascade_err.to_string().contains(&expected_path),
        "expected path {expected_path:?} in: {cascade_err}"
    );
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
#[test]
fn fs_file_reader_permission_denied_includes_resolved_path() {
    use cordis_env::FsFileReader;
    use std::os::unix::fs::PermissionsExt;

    let unique = format!(
        "cordis-env-perm-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).unwrap();
    let env_local = dir.join(".env.local");
    std::fs::write(&env_local, "SECRET=1\n").unwrap();
    std::fs::set_permissions(&env_local, std::fs::Permissions::from_mode(0o000)).unwrap();

    let reader = FsFileReader::new(&dir);
    let direct_res = reader.read_to_string("./.env.local");
    let cascade_res = load_env_with_reader(&reader, &BTreeMap::new());

    let _ = std::fs::set_permissions(&env_local, std::fs::Permissions::from_mode(0o644));
    let _ = std::fs::remove_dir_all(&dir);

    // Root users bypass 0o000 permissions on Unix; only assert when the OS denies access.
    if let Err(direct_err) = direct_res {
        let expected_path = dir.join("./.env.local").display().to_string();
        assert!(
            matches!(direct_err, EnvError::PermissionDenied(_)),
            "got: {direct_err:?}"
        );
        assert!(
            direct_err.to_string().contains(&expected_path),
            "expected path {expected_path:?} in: {direct_err}"
        );

        let cascade_err = cascade_res.unwrap_err();
        assert!(
            matches!(cascade_err, EnvError::PermissionDenied(_)),
            "got: {cascade_err:?}"
        );
        assert!(
            cascade_err.to_string().contains(&expected_path),
            "expected path {expected_path:?} in: {cascade_err}"
        );
    }
}

#[test]
fn mode_and_env_dir_override_default_cascade() {
    let mut reader = MemoryFileReader::new();
    reader
        .insert("deploy/.env", "A=base\nB=base\n")
        .insert("deploy/.env.staging", "B=staging\n")
        .insert("deploy/.env.staging.local", "C=local\n");

    let cfg = EnvConfig {
        mode: Some("staging".into()),
        env_dir: Some("./deploy".into()),
        ..Default::default()
    };

    let files = resolve_env_files(&cfg, &BTreeMap::new());
    assert_eq!(
        files,
        vec![
            "./deploy/.env",
            "./deploy/.env.local",
            "./deploy/.env.staging",
            "./deploy/.env.staging.local",
        ]
    );

    let loaded = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap();
    assert_eq!(loaded.env.get("A"), Some("base"));
    assert_eq!(loaded.env.get("B"), Some("staging"));
    assert_eq!(loaded.env.get("C"), Some("local"));
}

#[test]
fn explicit_env_file_path_replaces_default_cascade() {
    let mut reader = MemoryFileReader::new();
    reader
        .insert(".env", "IGNORED=1\n")
        .insert("config/base.env", "HOST=localhost\nPORT=3000\n")
        .insert("config/override.env", "PORT=8080\n");

    let cfg = EnvConfig {
        env_file_path: vec!["config/base.env".into(), "config/override.env".into()],
        ..Default::default()
    };

    let loaded = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap();
    assert_eq!(loaded.env.get("IGNORED"), None);
    assert_eq!(loaded.env.get("HOST"), Some("localhost"));
    assert_eq!(loaded.env.get("PORT"), Some("8080"));
}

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
fn parse_dotenv_with_diagnostics_tracks_lines_and_reports_syntax_issues() {
    let src = "\
# comment on line 1
VALID=1
MISSING_SEP_LINE
=empty_key
BAD$KEY=secret_value
DUP=first
DUP=second
MULTILINE=\"line1\nline2\"
AFTER_MULTI=ok
";
    let parsed = parse_dotenv_with_diagnostics(src, Some("./.env"));

    assert_eq!(
        parsed.entries,
        vec![
            ParsedEnvEntry {
                key: "VALID".into(),
                value: "1".into(),
                line: 2,
            },
            ParsedEnvEntry {
                key: "DUP".into(),
                value: "second".into(),
                line: 7,
            },
            ParsedEnvEntry {
                key: "MULTILINE".into(),
                value: "line1\nline2".into(),
                line: 8,
            },
            ParsedEnvEntry {
                key: "AFTER_MULTI".into(),
                value: "ok".into(),
                line: 10,
            },
        ]
    );

    assert_eq!(parsed.diagnostics.len(), 3);
    assert_eq!(
        parsed.diagnostics[0],
        EnvParseDiagnostic {
            file: Some("./.env".into()),
            line: 3,
            kind: EnvParseDiagnosticKind::MissingSeparator,
            message: "missing '=' or ':' separator".into(),
        }
    );
    assert_eq!(parsed.diagnostics[1].line, 4);
    assert_eq!(
        parsed.diagnostics[1].kind,
        EnvParseDiagnosticKind::InvalidKey
    );
    assert_eq!(parsed.diagnostics[2].line, 5);
    assert_eq!(
        parsed.diagnostics[2].kind,
        EnvParseDiagnosticKind::InvalidKey
    );
    // Diagnostic message must not leak the value on an invalid-key line.
    assert!(!parsed.diagnostics[2].message.contains("secret_value"));

    // Thin wrapper preserves exact (key, value) output.
    assert_eq!(
        parse_dotenv(src),
        parsed
            .entries
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect::<Vec<_>>()
    );
}

#[test]
fn parse_dotenv_with_diagnostics_reports_unclosed_quotes_at_opening_line_without_duplicates() {
    for (quote, name) in [('"', "double"), ('\'', "single"), ('`', "backtick")] {
        let src = format!("A=1\r\nA={quote}line one\r\nline two without closing quote",);
        let parsed = parse_dotenv_with_diagnostics(&src, Some(".env"));
        assert_eq!(
            parsed.entries.len(),
            1,
            "unclosed {name} quote must not duplicate existing key on EOF"
        );
        assert_eq!(parsed.entries[0].key, "A");
        assert_eq!(parsed.entries[0].line, 2);
        assert_eq!(
            parsed.entries[0].value,
            "line one\nline two without closing quote"
        );
        assert_eq!(parsed.diagnostics.len(), 1);
        assert_eq!(parsed.diagnostics[0].file.as_deref(), Some(".env"));
        assert_eq!(parsed.diagnostics[0].line, 2);
        assert_eq!(
            parsed.diagnostics[0].kind,
            EnvParseDiagnosticKind::UnclosedQuote
        );
        assert!(parsed.diagnostics[0].message.contains(quote));
    }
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
fn env_prefix_filters_secrets_after_expansion_and_ignores_empty_prefixes() {
    let mut reader = MemoryFileReader::new();
    reader.insert(
        ".env",
        "\
INTERNAL_HOST=api.internal
DATABASE_SECRET=super-secret-db-password
PUBLIC_API_URL=https://${INTERNAL_HOST}/v1
PUB_TAG=beta
VITE_APP_NAME=cordis
MALFORMED_LINE_WITHOUT_EQUALS
",
    );

    let mut process_env = BTreeMap::new();
    process_env.insert("AWS_SECRET_ACCESS_KEY".into(), "aws-secret".into());
    process_env.insert("VITE_MODE".into(), "sandbox".into());

    // Empty prefix in list must be ignored so it cannot bypass filtering.
    let cfg = EnvConfig {
        env_prefix: vec!["".into(), "PUBLIC_".into(), "PUB_".into(), "VITE_".into()],
        ..Default::default()
    };

    let loaded = load_env_with_config(&reader, &process_env, &cfg).unwrap();

    // Prefixed keys are exposed, including values expanded from unprefixed internal keys.
    assert_eq!(
        loaded.env.get("PUBLIC_API_URL"),
        Some("https://api.internal/v1")
    );
    assert_eq!(loaded.env.get("PUB_TAG"), Some("beta"));
    assert_eq!(loaded.env.get("VITE_APP_NAME"), Some("cordis"));
    assert_eq!(loaded.env.get("VITE_MODE"), Some("sandbox"));

    // Unprefixed secrets from both files and process_env are blocked.
    assert_eq!(loaded.env.get("INTERNAL_HOST"), None);
    assert_eq!(loaded.env.get("DATABASE_SECRET"), None);
    assert_eq!(loaded.env.get("AWS_SECRET_ACCESS_KEY"), None);

    // file_keys is also filtered to matching prefixes.
    assert_eq!(
        loaded.file_keys,
        vec![
            "PUBLIC_API_URL".to_string(),
            "PUB_TAG".to_string(),
            "VITE_APP_NAME".to_string(),
        ]
    );

    // Parse diagnostics are still collected from the loaded file.
    assert_eq!(loaded.diagnostics.len(), 1);
    assert_eq!(loaded.diagnostics[0].line, 6);
    assert_eq!(
        loaded.diagnostics[0].kind,
        EnvParseDiagnosticKind::MissingSeparator
    );

    // A non-empty env_prefix list containing only "" must expose nothing (no bypass).
    let empty_only_cfg = EnvConfig {
        env_prefix: vec!["".into()],
        ..Default::default()
    };
    let empty_only_loaded = load_env_with_config(&reader, &process_env, &empty_only_cfg).unwrap();
    assert!(empty_only_loaded.env.is_empty());
    assert!(empty_only_loaded.file_keys.is_empty());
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
fn missing_explicit_env_file_path_returns_not_found() {
    let reader = MemoryFileReader::new();
    let cfg = EnvConfig {
        env_file_path: vec![".env.staging".into()],
        ..Default::default()
    };

    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
    assert_eq!(err, EnvError::NotFound(".env.staging".into()));
    assert!(err.to_string().contains(".env.staging"));

    let dir_cfg = EnvConfig {
        env_dir: Some("./deploy".into()),
        env_file_path: vec!["missing.env".into()],
        ..Default::default()
    };
    let dir_err = load_env_with_config(&reader, &BTreeMap::new(), &dir_cfg).unwrap_err();
    assert_eq!(dir_err, EnvError::NotFound("./deploy/missing.env".into()));
}

#[test]
fn multiple_explicit_env_file_paths_fail_when_any_is_missing() {
    let mut reader = MemoryFileReader::new();
    reader.insert("config/base.env", "HOST=localhost\n");

    let cfg_second_missing = EnvConfig {
        env_file_path: vec!["config/base.env".into(), "config/missing.env".into()],
        ..Default::default()
    };
    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg_second_missing).unwrap_err();
    assert_eq!(err, EnvError::NotFound("config/missing.env".into()));

    let cfg_first_missing = EnvConfig {
        env_file_path: vec!["config/missing.env".into(), "config/base.env".into()],
        ..Default::default()
    };
    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg_first_missing).unwrap_err();
    assert_eq!(err, EnvError::NotFound("config/missing.env".into()));
}

#[test]
fn whitespace_only_explicit_env_file_path_returns_config_error() {
    let reader = MemoryFileReader::new();
    let cfg = EnvConfig {
        env_file_path: vec!["".into(), "   ".into(), "\t\n".into()],
        ..Default::default()
    };

    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
    assert!(
        matches!(err, EnvError::Config(ref msg) if !msg.is_empty()),
        "expected EnvError::Config, got: {err:?}"
    );
}

#[test]
fn missing_default_cascade_files_succeed_cleanly() {
    let reader = MemoryFileReader::new();
    let mut process_env = BTreeMap::new();
    process_env.insert("NODE_ENV".into(), "production".into());
    process_env.insert("APP_PORT".into(), "8080".into());

    let loaded = load_env_with_config(&reader, &process_env, &EnvConfig::default()).unwrap();
    assert_eq!(loaded.env.get("NODE_ENV"), Some("production"));
    assert_eq!(loaded.env.get("APP_PORT"), Some("8080"));
    assert!(loaded.file_keys.is_empty());
    assert!(loaded.diagnostics.is_empty());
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

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn fs_file_reader_missing_explicit_env_file_returns_not_found_with_path() {
    use cordis_env::FsFileReader;

    let unique = format!(
        "cordis-env-missing-explicit-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).unwrap();

    let reader = FsFileReader::new(&dir);
    let cfg = EnvConfig {
        env_file_path: vec![".env.does-not-exist".into()],
        ..Default::default()
    };
    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
    let _ = std::fs::remove_dir_all(&dir);

    let expected_path = dir.join(".env.does-not-exist").display().to_string();
    assert_eq!(err, EnvError::NotFound(expected_path));
}
