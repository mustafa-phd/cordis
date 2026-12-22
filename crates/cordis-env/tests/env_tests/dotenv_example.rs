use std::collections::BTreeMap;

use cordis_env::{EnvFieldSchema, EnvSchema, EnvValueType, parse_dotenv_with_diagnostics};

#[test]
fn render_dotenv_example_empty_schema_returns_empty_string() {
    let schema = EnvSchema::default();
    assert_eq!(schema.render_dotenv_example(), "");
}

#[test]
fn render_dotenv_example_deterministic_order_descriptions_and_metadata() {
    let schema = EnvSchema {
        fields: BTreeMap::from([
            (
                "PORT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    default: Some("8080".into()),
                    description: Some("HTTP server listen port".into()),
                    ..Default::default()
                },
            ),
            (
                "APP_ENV".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::String,
                    required: false,
                    default: Some("development".into()),
                    allowed_values: vec![
                        "development".into(),
                        "staging".into(),
                        "production".into(),
                    ],
                    description: Some("Runtime deployment environment".into()),
                    ..Default::default()
                },
            ),
            (
                "MAX_UPLOAD".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::ByteSize,
                    required: false,
                    example: Some("16MiB".into()),
                    ..Default::default()
                },
            ),
        ]),
    };

    let rendered = schema.render_dotenv_example();
    let expected = concat!(
        "# Runtime deployment environment\n",
        "# Type: string (optional) | Allowed: development, staging, production\n",
        "APP_ENV=development\n",
        "\n",
        "# Type: byte_size (optional)\n",
        "MAX_UPLOAD=16MiB\n",
        "\n",
        "# HTTP server listen port\n",
        "# Type: int (required)\n",
        "PORT=8080\n",
    );
    assert_eq!(rendered, expected);

    let parsed = parse_dotenv_with_diagnostics(&rendered, Some(".env.example"));
    assert!(parsed.diagnostics.is_empty());
    assert_eq!(
        parsed
            .entries
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect::<Vec<_>>(),
        vec![
            ("APP_ENV".into(), "development".into()),
            ("MAX_UPLOAD".into(), "16MiB".into()),
            ("PORT".into(), "8080".into()),
        ]
    );
}

#[test]
fn render_dotenv_example_sanitizes_multiline_descriptions() {
    let schema = EnvSchema {
        fields: BTreeMap::from([(
            "HOST".into(),
            EnvFieldSchema {
                value_type: EnvValueType::String,
                required: true,
                default: Some("127.0.0.1".into()),
                description: Some(
                    "Primary bind address\nINJECTED_LF=evil\r\nINJECTED_CRLF=evil\rINJECTED_CR=evil\n\nSecond paragraph"
                        .into(),
                ),
                ..Default::default()
            },
        )]),
    };

    let rendered = schema.render_dotenv_example();
    let expected = concat!(
        "# Primary bind address\n",
        "# INJECTED_LF=evil\n",
        "# INJECTED_CRLF=evil\n",
        "# INJECTED_CR=evil\n",
        "#\n",
        "# Second paragraph\n",
        "# Type: string (required)\n",
        "HOST=127.0.0.1\n",
    );
    assert_eq!(rendered, expected);

    let parsed = parse_dotenv_with_diagnostics(&rendered, Some(".env.example"));
    assert!(parsed.diagnostics.is_empty());
    assert_eq!(parsed.entries.len(), 1);
    assert_eq!(parsed.entries[0].key, "HOST");
    assert_eq!(parsed.entries[0].value, "127.0.0.1");
}

#[test]
fn render_dotenv_example_redacts_secret_and_sensitive_keys() {
    let schema = EnvSchema {
        fields: BTreeMap::from([
            (
                "API_TOKEN".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::String,
                    required: true,
                    default: Some("super-secret-default-token".into()),
                    example: Some("super-secret-example-token".into()),
                    secret: false,
                    description: Some("Bearer token for upstream API".into()),
                    ..Default::default()
                },
            ),
            (
                "CUSTOM_PIN".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Int,
                    required: true,
                    default: Some("987654".into()),
                    example: Some("123456".into()),
                    secret: true,
                    description: Some("Hardware security PIN".into()),
                    ..Default::default()
                },
            ),
            (
                "DATABASE_PASSWORD".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::String,
                    required: true,
                    default: Some("hunter2".into()),
                    ..Default::default()
                },
            ),
        ]),
    };

    let rendered = schema.render_dotenv_example();
    assert!(!rendered.contains("super-secret-default-token"));
    assert!(!rendered.contains("super-secret-example-token"));
    assert!(!rendered.contains("987654"));
    assert!(!rendered.contains("123456"));
    assert!(!rendered.contains("hunter2"));

    let expected = concat!(
        "# Bearer token for upstream API\n",
        "# Type: string (required, secret)\n",
        "API_TOKEN=\n",
        "\n",
        "# Hardware security PIN\n",
        "# Type: int (required, secret)\n",
        "CUSTOM_PIN=\n",
        "\n",
        "# Type: string (required, secret)\n",
        "DATABASE_PASSWORD=\n",
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_dotenv_example_prefers_example_over_default_and_handles_empty() {
    let schema = EnvSchema {
        fields: BTreeMap::from([
            (
                "A_EXAMPLE_WINS".into(),
                EnvFieldSchema {
                    default: Some("default-val".into()),
                    example: Some("example-val".into()),
                    ..Default::default()
                },
            ),
            (
                "B_DEFAULT_FALLBACK".into(),
                EnvFieldSchema {
                    default: Some("default-only".into()),
                    example: None,
                    ..Default::default()
                },
            ),
            ("C_EMPTY".into(), EnvFieldSchema::default()),
        ]),
    };

    let rendered = schema.render_dotenv_example();
    assert!(rendered.contains("A_EXAMPLE_WINS=example-val\n"));
    assert!(rendered.contains("B_DEFAULT_FALLBACK=default-only\n"));
    assert!(rendered.contains("C_EMPTY=\n"));
}

#[test]
fn render_dotenv_example_quotes_special_values_and_round_trips() {
    let schema = EnvSchema {
        fields: BTreeMap::from([
            (
                "GREETING".into(),
                EnvFieldSchema {
                    example: Some("hello world".into()),
                    ..Default::default()
                },
            ),
            (
                "HASH_VAL".into(),
                EnvFieldSchema {
                    example: Some("value # with comment".into()),
                    ..Default::default()
                },
            ),
            (
                "QUOTED_VAL".into(),
                EnvFieldSchema {
                    example: Some("say \"hi\" and 'bye' \\ path".into()),
                    ..Default::default()
                },
            ),
            (
                "MULTILINE_VAL".into(),
                EnvFieldSchema {
                    example: Some("line1\nline2\tindented\rnext".into()),
                    ..Default::default()
                },
            ),
            (
                "PLAIN_URL".into(),
                EnvFieldSchema {
                    example: Some("https://example.com:8443/api/v1".into()),
                    ..Default::default()
                },
            ),
        ]),
    };

    let rendered = schema.render_dotenv_example();
    assert!(rendered.contains("GREETING=\"hello world\"\n"));
    assert!(rendered.contains("HASH_VAL=\"value # with comment\"\n"));
    assert!(rendered.contains("QUOTED_VAL=\"say \\\"hi\\\" and 'bye' \\\\ path\"\n"));
    assert!(rendered.contains("MULTILINE_VAL=\"line1\\nline2\\tindented\\rnext\"\n"));
    assert!(rendered.contains("PLAIN_URL=https://example.com:8443/api/v1\n"));

    let parsed = parse_dotenv_with_diagnostics(&rendered, Some(".env.example"));
    assert!(parsed.diagnostics.is_empty());
    let map: BTreeMap<String, String> = parsed
        .entries
        .into_iter()
        .map(|e| (e.key, e.value))
        .collect();
    assert_eq!(map.get("GREETING").map(String::as_str), Some("hello world"));
    assert_eq!(
        map.get("HASH_VAL").map(String::as_str),
        Some("value # with comment")
    );
    assert_eq!(
        map.get("QUOTED_VAL").map(String::as_str),
        Some("say \"hi\" and 'bye' \\ path")
    );
    assert_eq!(
        map.get("MULTILINE_VAL").map(String::as_str),
        Some("line1\nline2\tindented\rnext")
    );
    assert_eq!(
        map.get("PLAIN_URL").map(String::as_str),
        Some("https://example.com:8443/api/v1")
    );
}

#[test]
fn env_field_schema_postcard_round_trip_with_description_and_example() {
    let schema = EnvSchema {
        fields: BTreeMap::from([(
            "TIMEOUT".into(),
            EnvFieldSchema {
                value_type: EnvValueType::Duration,
                required: true,
                default: Some("30s".into()),
                allowed_values: vec!["10s".into(), "30s".into()],
                secret: false,
                description: Some("Request timeout duration".into()),
                example: Some("10s".into()),
            },
        )]),
    };

    let bytes = postcard::to_allocvec(&schema).unwrap();
    let decoded: EnvSchema = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, schema);
}
