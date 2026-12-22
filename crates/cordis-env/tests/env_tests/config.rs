use std::collections::{BTreeMap, HashMap};

use serde::Deserialize;

use cordis_env::config::*;
use cordis_env::loader::{
    EnvError, EnvMap, EnvValueSource, LoadedEnv, MemoryFileReader, SecretString,
    load_env_with_reader,
};

fn default_retries() -> u32 {
    3
}

#[derive(Debug, PartialEq, Deserialize)]
struct ServiceConfig {
    host: String,
    port: u16,
    debug: bool,
    ratio: f64,
    offset: i32,
    #[serde(default = "default_retries")]
    retries: u32,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
}

#[test]
fn from_pairs_parses_scalars_options_defaults_and_ignores_unknown_keys() {
    let cfg: ServiceConfig = from_pairs([
        ("host", "127.0.0.1"),
        ("port", "8080"),
        ("debug", "true"),
        ("ratio", "2.5"),
        ("offset", "-12"),
        ("label", "primary"),
        ("unknown_extra", "ignored"),
    ])
    .expect("deserialize from pairs");

    assert_eq!(
        cfg,
        ServiceConfig {
            host: "127.0.0.1".into(),
            port: 8080,
            debug: true,
            ratio: 2.5,
            offset: -12,
            retries: 3,
            label: Some("primary".into()),
            limit: None,
        }
    );
}

#[test]
fn from_pairs_reports_parse_errors() {
    let err = from_pairs::<ServiceConfig, _>([
        ("host", "localhost"),
        ("port", "not-a-number"),
        ("debug", "true"),
        ("ratio", "1.0"),
        ("offset", "0"),
    ])
    .unwrap_err();
    assert!(matches!(err, EnvError::Config(ref msg) if msg.contains("u16")));

    let err = from_pairs::<ServiceConfig, _>([
        ("host", "localhost"),
        ("port", "8080"),
        ("debug", "maybe"),
        ("ratio", "1.0"),
        ("offset", "0"),
    ])
    .unwrap_err();
    assert!(matches!(err, EnvError::Config(ref msg) if msg.contains("bool")));

    let err = from_pairs::<ServiceConfig, _>([
        ("host", "localhost"),
        ("port", "8080"),
        ("debug", "false"),
        ("ratio", "xyz"),
        ("offset", "0"),
    ])
    .unwrap_err();
    assert!(matches!(err, EnvError::Config(ref msg) if msg.contains("f64")));
}

#[test]
fn from_map_works_with_env_map_and_loaded_env() {
    let mut raw = BTreeMap::new();
    raw.insert("APP_HOST".into(), "0.0.0.0".into());
    raw.insert("APP_PORT".into(), "9090".into());
    raw.insert("APP_DEBUG".into(), "1".into());
    raw.insert("APP_RATIO".into(), "1.25".into());
    raw.insert("APP_OFFSET".into(), "7".into());
    raw.insert("APP_RETRIES".into(), "5".into());
    raw.insert("APP_LIMIT".into(), "100".into());
    raw.insert("OTHER_KEY".into(), "ignored".into());

    let env_map = EnvMap::new(raw);
    let from_env_map: ServiceConfig = from_map(&env_map, "APP_").expect("deserialize from EnvMap");
    assert_eq!(from_env_map.host, "0.0.0.0");
    assert_eq!(from_env_map.port, 9090);
    assert!(from_env_map.debug);
    assert_eq!(from_env_map.retries, 5);
    assert_eq!(from_env_map.limit, Some(100));

    let mut reader = MemoryFileReader::new();
    reader.insert(
        ".env",
        "APP_HOST=10.0.0.1\nAPP_PORT=4000\nAPP_DEBUG=off\nAPP_RATIO=0.5\nAPP_OFFSET=-3\n",
    );
    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
    let from_loaded: ServiceConfig = from_map(&loaded, "APP_").expect("deserialize from LoadedEnv");
    assert_eq!(from_loaded.host, "10.0.0.1");
    assert_eq!(from_loaded.port, 4000);
    assert!(!from_loaded.debug);
    assert_eq!(from_loaded.ratio, 0.5);
    assert_eq!(from_loaded.offset, -3);
    assert_eq!(from_loaded.retries, 3);
    assert_eq!(from_loaded.label, None);
}

#[test]
fn from_map_reads_prefixed_variables_without_mutating_process_env() {
    const PREFIX: &str = "CORDIS_ENV_TEST_TYPED_";
    let mut map = BTreeMap::new();
    map.insert(format!("{PREFIX}HOST"), "env.local".to_string());
    map.insert(format!("{PREFIX}PORT"), "7070".to_string());
    map.insert(format!("{PREFIX}DEBUG"), "yes".to_string());
    map.insert(format!("{PREFIX}RATIO"), "3.5".to_string());
    map.insert(format!("{PREFIX}OFFSET"), "42".to_string());
    let env_map = EnvMap::new(map);

    let cfg: ServiceConfig = from_map(&env_map, PREFIX).expect("deserialize from env map");
    assert_eq!(cfg.host, "env.local");
    assert_eq!(cfg.port, 7070);
    assert!(cfg.debug);
    assert_eq!(cfg.ratio, 3.5);
    assert_eq!(cfg.offset, 42);
    assert_eq!(cfg.retries, 3);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn from_env_returns_error_when_required_prefixed_vars_absent() {
    let err = from_env::<ServiceConfig>("CORDIS_ENV_NONEXISTENT_PREFIX_9F8E7D_").unwrap_err();
    assert!(matches!(err, EnvError::Config(_)));
}

#[test]
fn from_loaded_reports_file_line_and_process_env_provenance() {
    let mut reader = MemoryFileReader::new();
    reader.insert(
        ".env",
        "APP_HOST=10.0.0.1\nAPP_PORT=not-a-port\nAPP_DEBUG=true\nAPP_RATIO=1.0\nAPP_OFFSET=0\n",
    );
    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
    assert_eq!(
        loaded.sources.get("APP_PORT"),
        Some(&EnvValueSource::File {
            file: "./.env".into(),
            line: 2,
        })
    );

    let err = from_loaded::<ServiceConfig>(&loaded, "APP_").unwrap_err();
    let EnvError::Config(msg) = err else {
        panic!("expected EnvError::Config, got {err:?}");
    };
    assert!(msg.contains("APP_PORT"), "missing key in: {msg}");
    assert!(msg.contains("[./.env:2]"), "missing file:line in: {msg}");
    assert!(msg.contains("u16"), "missing type in: {msg}");

    // Process env override reports [process_env].
    let mut process_env = BTreeMap::new();
    process_env.insert("APP_PORT".into(), "8080".into());
    process_env.insert("APP_DEBUG".into(), "maybe".into());
    let loaded_with_proc = load_env_with_reader(&reader, &process_env).unwrap();
    assert_eq!(
        loaded_with_proc.sources.get("APP_DEBUG"),
        Some(&EnvValueSource::ProcessEnv)
    );
    let err = from_loaded::<ServiceConfig>(&loaded_with_proc, "APP_").unwrap_err();
    let EnvError::Config(msg) = err else {
        panic!("expected EnvError::Config, got {err:?}");
    };
    assert!(msg.contains("APP_DEBUG"), "missing key in: {msg}");
    assert!(
        msg.contains("[process_env]"),
        "missing process_env in: {msg}"
    );
    assert!(msg.contains("bool"), "missing type in: {msg}");
}

#[test]
fn from_loaded_and_from_map_redact_sensitive_keys() {
    #[derive(Debug, Deserialize)]
    struct SecretConfig {
        #[serde(rename = "api_token")]
        _api_token: u32,
    }

    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "APP_API_TOKEN=super-secret-value-999\n");
    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();

    let err = from_loaded::<SecretConfig>(&loaded, "APP_").unwrap_err();
    let EnvError::Config(msg) = err else {
        panic!("expected EnvError::Config, got {err:?}");
    };
    assert!(msg.contains("APP_API_TOKEN"), "missing key in: {msg}");
    assert!(msg.contains("[./.env:1]"), "missing file:line in: {msg}");
    assert!(msg.contains("[REDACTED]"), "missing redaction in: {msg}");
    assert!(
        !msg.contains("super-secret-value-999"),
        "secret leaked in error: {msg}"
    );

    let err = from_map::<SecretConfig>(&loaded.env, "APP_").unwrap_err();
    let EnvError::Config(msg) = err else {
        panic!("expected EnvError::Config, got {err:?}");
    };
    assert!(msg.contains("APP_API_TOKEN"), "missing key in: {msg}");
    assert!(
        msg.contains("[process_env]"),
        "missing process_env in: {msg}"
    );
    assert!(msg.contains("[REDACTED]"), "missing redaction in: {msg}");
    assert!(
        !msg.contains("super-secret-value-999"),
        "secret leaked in error: {msg}"
    );
}

#[test]
fn loaded_env_sources_round_trip_through_postcard() {
    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "APP_HOST=127.0.0.1\nAPP_PORT=8080\n");
    let mut process_env = BTreeMap::new();
    process_env.insert("APP_DEBUG".into(), "true".into());

    let loaded = load_env_with_reader(&reader, &process_env).unwrap();
    let bytes = postcard::to_allocvec(&loaded).expect("encode LoadedEnv");
    let decoded: LoadedEnv = postcard::from_bytes(&bytes).expect("decode LoadedEnv");
    assert_eq!(decoded, loaded);
    assert_eq!(
        decoded.sources.get("APP_HOST"),
        Some(&EnvValueSource::File {
            file: "./.env".into(),
            line: 1,
        })
    );
    assert_eq!(
        decoded.sources.get("APP_DEBUG"),
        Some(&EnvValueSource::ProcessEnv)
    );
}

#[test]
fn nested_structs_and_optional_nested_structs() {
    #[derive(Debug, PartialEq, Deserialize)]
    struct TlsConfig {
        enabled: bool,
        #[serde(default = "default_retries")]
        min_version: u32,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct DbConfig {
        host: String,
        port: u16,
        tls: TlsConfig,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct CacheConfig {
        url: String,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct AppConfig {
        name: String,
        db: DbConfig,
        #[serde(default)]
        cache: Option<CacheConfig>,
        #[serde(default)]
        metrics: Option<CacheConfig>,
    }

    let mut reader = MemoryFileReader::new();
    reader.insert(
        ".env",
        concat!(
            "APP__NAME=cordis\n",
            "APP__DB__HOST=db.internal\n",
            "APP__DB__PORT=5432\n",
            "APP__DB__TLS__ENABLED=true\n",
            "APP__CACHE__URL=redis://localhost:6379\n",
            "APP__IGNORED__SUB__KEY=value\n",
        ),
    );
    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();

    let cfg: AppConfig = from_loaded(&loaded, "APP__").expect("deserialize nested structs");
    assert_eq!(
        cfg,
        AppConfig {
            name: "cordis".into(),
            db: DbConfig {
                host: "db.internal".into(),
                port: 5432,
                tls: TlsConfig {
                    enabled: true,
                    min_version: 3,
                },
            },
            cache: Some(CacheConfig {
                url: "redis://localhost:6379".into(),
            }),
            metrics: None,
        }
    );
}

#[test]
fn hashmap_fields_deserialize_nested_entries() {
    #[derive(Debug, PartialEq, Deserialize)]
    struct MapConfig {
        headers: HashMap<String, String>,
        limits: HashMap<String, u32>,
    }

    let cfg: MapConfig = from_pairs([
        ("headers__authorization", "bearer-xyz"),
        ("headers__x_custom", "hello"),
        ("limits__requests", "100"),
        ("limits__burst", "25"),
    ])
    .expect("deserialize HashMap fields");

    assert_eq!(
        cfg.headers,
        HashMap::from([
            ("authorization".to_string(), "bearer-xyz".to_string()),
            ("x_custom".to_string(), "hello".to_string()),
        ])
    );
    assert_eq!(
        cfg.limits,
        HashMap::from([("requests".to_string(), 100), ("burst".to_string(), 25),])
    );
}

#[test]
fn delimited_vec_tuples_and_escaped_delimiters() {
    #[derive(Debug, PartialEq, Deserialize)]
    struct Endpoint(String, u16);

    #[derive(Debug, PartialEq, Deserialize)]
    struct CollectionConfig {
        ports: Vec<u16>,
        tags: Vec<String>,
        empty: Vec<String>,
        whitespace_only: Vec<u32>,
        pair: (String, u16),
        endpoint: Endpoint,
    }

    let cfg: CollectionConfig = from_pairs([
        ("ports", " 80 , 443, 8080 "),
        (
            "tags",
            r"alpha, beta\,gamma , delta\\, eps\\\,zeta, plain\x",
        ),
        ("empty", ""),
        ("whitespace_only", "   \t  "),
        ("pair", "localhost, 3000"),
        ("endpoint", "api.example.com, 8443"),
    ])
    .expect("deserialize delimited collections");

    assert_eq!(cfg.ports, vec![80, 443, 8080]);
    assert_eq!(
        cfg.tags,
        vec![
            "alpha".to_string(),
            "beta,gamma".to_string(),
            r"delta\".to_string(),
            r"eps\,zeta".to_string(),
            r"plain\x".to_string(),
        ]
    );
    assert!(cfg.empty.is_empty());
    assert!(cfg.whitespace_only.is_empty());
    assert_eq!(cfg.pair, ("localhost".to_string(), 3000));
    assert_eq!(cfg.endpoint, Endpoint("api.example.com".to_string(), 8443));
}

#[test]
fn newtype_wrappers_and_unit_enums() {
    #[derive(Debug, PartialEq, Deserialize)]
    struct Port(u16);

    #[derive(Debug, PartialEq, Deserialize)]
    struct Host(String);

    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum LogLevel {
        Debug,
        Info,
        Warn,
        Error,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct WrapperConfig {
        host: Host,
        port: Port,
        log_level: LogLevel,
        levels: Vec<LogLevel>,
        extra_ports: Vec<Port>,
    }

    let cfg: WrapperConfig = from_pairs([
        ("host", "127.0.0.1"),
        ("port", "8080"),
        ("log_level", " warn "),
        ("levels", "debug, info, error"),
        ("extra_ports", "9000, 9001"),
    ])
    .expect("deserialize newtypes and unit enums");

    assert_eq!(
        cfg,
        WrapperConfig {
            host: Host("127.0.0.1".into()),
            port: Port(8080),
            log_level: LogLevel::Warn,
            levels: vec![LogLevel::Debug, LogLevel::Info, LogLevel::Error],
            extra_ports: vec![Port(9000), Port(9001)],
        }
    );

    let mut reader = MemoryFileReader::new();
    reader.insert(
        ".env",
        "APP__HOST=localhost\nAPP__PORT=8080\nAPP__LOG_LEVEL=verbose\nAPP__LEVELS=\nAPP__EXTRA_PORTS=\n",
    );
    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
    let err = from_loaded::<WrapperConfig>(&loaded, "APP__").unwrap_err();
    let EnvError::Config(msg) = err else {
        panic!("expected EnvError::Config, got {err:?}");
    };
    assert!(msg.contains("APP__LOG_LEVEL"), "missing key in: {msg}");
    assert!(msg.contains("[./.env:3]"), "missing file:line in: {msg}");
    assert!(msg.contains("debug"), "missing variants in: {msg}");
}

#[test]
fn custom_separators_and_disabled_nested_splitting() {
    #[derive(Debug, PartialEq, Deserialize)]
    struct Inner {
        items: Vec<String>,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct CustomConfig {
        inner: Inner,
    }

    let options = EnvDeserializeOptions {
        nested_separator: ".".to_string(),
        list_delimiter: ';',
        ..EnvDeserializeOptions::default()
    };
    let mut raw = BTreeMap::new();
    raw.insert("APP.INNER.ITEMS".into(), r"one; two\;three; four".into());
    let env_map = EnvMap::new(raw);

    let cfg: CustomConfig =
        from_map_with_options(&env_map, "APP.", &options).expect("custom separator/delimiter");
    assert_eq!(
        cfg.inner.items,
        vec![
            "one".to_string(),
            "two;three".to_string(),
            "four".to_string()
        ]
    );

    // Empty nested_separator keeps keys with "__" completely flat.
    #[derive(Debug, PartialEq, Deserialize)]
    struct FlatKeyConfig {
        #[serde(rename = "db__host")]
        db_host: String,
    }

    let flat_options = EnvDeserializeOptions {
        nested_separator: String::new(),
        list_delimiter: ',',
        ..EnvDeserializeOptions::default()
    };
    let flat: FlatKeyConfig = from_pairs_with_options([("db__host", "flat.local")], &flat_options)
        .expect("flat key with empty nested_separator");
    assert_eq!(flat.db_host, "flat.local");
}

#[test]
fn leaf_vs_map_key_conflicts_return_config_error_with_provenance() {
    #[derive(Debug, Deserialize)]
    struct DbConfig {
        #[serde(default)]
        _host: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    struct ConflictConfig {
        #[serde(default)]
        _db: Option<DbConfig>,
    }

    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "APP__DB=x\nAPP__DB__HOST=y\n");
    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();

    let err = from_loaded::<ConflictConfig>(&loaded, "APP__").unwrap_err();
    let EnvError::Config(msg) = err else {
        panic!("expected EnvError::Config, got {err:?}");
    };
    assert!(msg.contains("APP__DB"), "missing leaf key in: {msg}");
    assert!(msg.contains("[./.env:1]"), "missing leaf source in: {msg}");
    assert!(msg.contains("APP__DB__HOST"), "missing child key in: {msg}");
    assert!(msg.contains("[./.env:2]"), "missing child source in: {msg}");

    // Reverse order (nested child inserted before leaf) also fails cleanly.
    let err = from_pairs::<ConflictConfig, _>([("db__host", "y"), ("db", "x")]).unwrap_err();
    let EnvError::Config(msg) = err else {
        panic!("expected EnvError::Config, got {err:?}");
    };
    assert!(msg.contains("db"), "missing leaf key in: {msg}");
    assert!(msg.contains("db__host"), "missing child key in: {msg}");
}

#[test]
fn nested_errors_preserve_file_line_provenance_and_redact_nested_secrets() {
    #[derive(Debug, Deserialize)]
    struct NestedDb {
        #[serde(rename = "port")]
        _port: u16,
        #[serde(rename = "ports")]
        _ports: Vec<u16>,
    }

    #[derive(Debug, Deserialize)]
    struct NestedApp {
        #[serde(rename = "db")]
        _db: NestedDb,
    }

    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "APP__DB__PORT=not-a-port\nAPP__DB__PORTS=80, 443\n");
    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
    let err = from_loaded::<NestedApp>(&loaded, "APP__").unwrap_err();
    let EnvError::Config(msg) = err else {
        panic!("expected EnvError::Config, got {err:?}");
    };
    assert!(msg.contains("APP__DB__PORT"), "missing key in: {msg}");
    assert!(msg.contains("[./.env:1]"), "missing file:line in: {msg}");
    assert!(msg.contains("u16"), "missing type in: {msg}");

    // List element parse error preserves [file:line] provenance.
    let mut reader2 = MemoryFileReader::new();
    reader2.insert(".env", "APP__DB__PORT=5432\nAPP__DB__PORTS=80, bad, 443\n");
    let loaded2 = load_env_with_reader(&reader2, &BTreeMap::new()).unwrap();
    let err = from_loaded::<NestedApp>(&loaded2, "APP__").unwrap_err();
    let EnvError::Config(msg) = err else {
        panic!("expected EnvError::Config, got {err:?}");
    };
    assert!(msg.contains("APP__DB__PORTS"), "missing key in: {msg}");
    assert!(msg.contains("[./.env:2]"), "missing file:line in: {msg}");
    assert!(msg.contains("`bad`"), "missing element value in: {msg}");

    // Nested secret key redaction.
    #[derive(Debug, Deserialize)]
    struct SecretDb {
        #[serde(rename = "password")]
        _password: u32,
    }

    #[derive(Debug, Deserialize)]
    struct SecretNestedApp {
        #[serde(rename = "db")]
        _db: SecretDb,
    }

    let mut secret_reader = MemoryFileReader::new();
    secret_reader.insert(".env", "APP__DB__PASSWORD=top-secret-password-42\n");
    let secret_loaded = load_env_with_reader(&secret_reader, &BTreeMap::new()).unwrap();
    let err = from_loaded::<SecretNestedApp>(&secret_loaded, "APP__").unwrap_err();
    let EnvError::Config(msg) = err else {
        panic!("expected EnvError::Config, got {err:?}");
    };
    assert!(msg.contains("APP__DB__PASSWORD"), "missing key in: {msg}");
    assert!(msg.contains("[./.env:1]"), "missing file:line in: {msg}");
    assert!(msg.contains("[REDACTED]"), "missing redaction in: {msg}");
    assert!(
        !msg.contains("top-secret-password-42"),
        "nested secret leaked in error: {msg}"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn from_env_with_options_returns_error_when_required_vars_absent() {
    let options = EnvDeserializeOptions::default();
    let err = from_env_with_options::<ServiceConfig>(
        "CORDIS_ENV_NONEXISTENT_PREFIX_OPTIONS_9F8E7D_",
        &options,
    )
    .unwrap_err();
    assert!(matches!(err, EnvError::Config(_)));
}

#[test]
fn secret_string_deserializes_via_typed_config_and_redacts_debug_output() {
    #[derive(Debug, PartialEq, Deserialize)]
    struct AuthConfig {
        host: String,
        api_token: SecretString,
        #[serde(default)]
        signing_key: Option<SecretString>,
    }

    let from_pairs_cfg: AuthConfig = from_pairs([
        ("host", "api.cordis.local"),
        ("api_token", "tok-pairs-secret-111"),
        ("signing_key", "key-pairs-secret-222"),
    ])
    .expect("deserialize SecretString from pairs");
    assert_eq!(from_pairs_cfg.host, "api.cordis.local");
    assert_eq!(
        from_pairs_cfg.api_token.expose_secret(),
        "tok-pairs-secret-111"
    );
    assert_eq!(
        from_pairs_cfg
            .signing_key
            .as_ref()
            .map(SecretString::expose_secret),
        Some("key-pairs-secret-222")
    );

    let pairs_dbg = format!("{from_pairs_cfg:?}");
    assert!(pairs_dbg.contains("api.cordis.local"));
    assert!(pairs_dbg.contains("[REDACTED]"));
    assert!(!pairs_dbg.contains("tok-pairs-secret-111"));
    assert!(!pairs_dbg.contains("key-pairs-secret-222"));

    let mut reader = MemoryFileReader::new();
    reader.insert(
        ".env",
        "APP_HOST=auth.cordis.local\nAPP_API_TOKEN=tok-loaded-secret-333\n",
    );
    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();

    let from_map_cfg: AuthConfig =
        from_map(&loaded.env, "APP_").expect("deserialize SecretString from EnvMap");
    let from_loaded_cfg: AuthConfig =
        from_loaded(&loaded, "APP_").expect("deserialize SecretString from LoadedEnv");
    assert_eq!(from_map_cfg, from_loaded_cfg);
    assert_eq!(from_loaded_cfg.host, "auth.cordis.local");
    assert_eq!(
        from_loaded_cfg.api_token.expose_secret(),
        "tok-loaded-secret-333"
    );
    assert_eq!(from_loaded_cfg.signing_key, None);
    assert_eq!(format!("{}", from_loaded_cfg.api_token), "[REDACTED]");
    assert_eq!(format!("{:?}", from_loaded_cfg.api_token), "[REDACTED]");

    let loaded_cfg_dbg = format!("{from_loaded_cfg:?}");
    assert!(loaded_cfg_dbg.contains("auth.cordis.local"));
    assert!(loaded_cfg_dbg.contains("[REDACTED]"));
    assert!(!loaded_cfg_dbg.contains("tok-loaded-secret-333"));
}

#[test]
fn deserializes_duration_and_byte_size_across_pairs_map_and_loaded() {
    use std::time::Duration;

    use cordis_env::units::ByteSize;

    #[derive(Debug, PartialEq, Deserialize)]
    struct HttpLimitsConfig {
        timeout: Duration,
        #[serde(default)]
        idle_timeout: Option<Duration>,
        #[serde(default)]
        retry_delays: Vec<Duration>,
        max_body: ByteSize,
        #[serde(default)]
        cache_limit: Option<ByteSize>,
        #[serde(default)]
        chunk_sizes: Vec<ByteSize>,
    }

    let pairs_cfg: HttpLimitsConfig = from_pairs([
        ("timeout", "1m30s"),
        ("idle_timeout", "250ms"),
        ("retry_delays", "100ms, 500ms, 2s"),
        ("max_body", "16MB"),
        ("cache_limit", "4KiB"),
        ("chunk_sizes", "512b, 1kb, 2mib"),
    ])
    .expect("from_pairs with Duration and ByteSize");

    assert_eq!(pairs_cfg.timeout, Duration::from_secs(90));
    assert_eq!(pairs_cfg.idle_timeout, Some(Duration::from_millis(250)));
    assert_eq!(
        pairs_cfg.retry_delays,
        vec![
            Duration::from_millis(100),
            Duration::from_millis(500),
            Duration::from_secs(2),
        ]
    );
    assert_eq!(pairs_cfg.max_body, ByteSize(16 * 1024 * 1024));
    assert_eq!(pairs_cfg.cache_limit, Some(ByteSize(4 * 1024)));
    assert_eq!(
        pairs_cfg.chunk_sizes,
        vec![ByteSize(512), ByteSize(1024), ByteSize(2 * 1024 * 1024)]
    );

    let mut reader = MemoryFileReader::new();
    reader.insert(
        ".env",
        "SVC_TIMEOUT=30s\nSVC_MAX_BODY=64MiB\nSVC_RETRY_DELAYS=1s,5s\nSVC_CHUNK_SIZES=1024,4KB\n",
    );
    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
    let from_map_cfg: HttpLimitsConfig = from_map(&loaded.env, "SVC_").expect("from_map");
    let from_loaded_cfg: HttpLimitsConfig = from_loaded(&loaded, "SVC_").expect("from_loaded");
    assert_eq!(from_map_cfg, from_loaded_cfg);
    assert_eq!(from_loaded_cfg.timeout, Duration::from_secs(30));
    assert_eq!(from_loaded_cfg.idle_timeout, None);
    assert_eq!(from_loaded_cfg.max_body, ByteSize(64 * 1024 * 1024));
    assert_eq!(from_loaded_cfg.cache_limit, None);
}

#[test]
fn duration_and_byte_size_errors_preserve_provenance_redaction_and_struct_strictness() {
    use std::time::Duration;

    use cordis_env::units::ByteSize;

    #[derive(Debug, Deserialize)]
    struct TimeoutCfg {
        _timeout: Duration,
    }

    #[derive(Debug, Deserialize)]
    struct SizeCfg {
        _limit: ByteSize,
    }

    #[derive(Debug, Deserialize)]
    struct SecretUnitCfg {
        #[serde(rename = "auth_timeout")]
        _auth_timeout: Duration,
        #[serde(rename = "secret_limit")]
        _secret_limit: ByteSize,
    }

    #[derive(Debug, Deserialize)]
    struct OtherStruct {
        _secs: u64,
        _nanos: u32,
    }

    #[derive(Debug, Deserialize)]
    struct StrictStructCfg {
        _other: OtherStruct,
    }

    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "APP__TIMEOUT=10w\nAPP__LIMIT=5pb\n");
    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();

    let err = from_loaded::<TimeoutCfg>(&loaded, "APP_").unwrap_err();
    let EnvError::Config(msg) = err else {
        panic!("expected Config error");
    };
    assert!(msg.contains("APP__TIMEOUT") && msg.contains("[./.env:1]"));
    assert!(msg.contains("Duration"));

    let err = from_loaded::<SizeCfg>(&loaded, "APP_").unwrap_err();
    let EnvError::Config(msg) = err else {
        panic!("expected Config error");
    };
    assert!(msg.contains("APP__LIMIT") && msg.contains("[./.env:2]"));
    assert!(msg.contains("ByteSize"));

    // Sensitive keys must never leak raw values or unknown-unit tails.
    let mut secret_reader = MemoryFileReader::new();
    secret_reader.insert(
        ".env",
        "APP_AUTH_TIMEOUT=10supersecretunit\nAPP_SECRET_LIMIT=10s3cr3tsize\n",
    );
    let secret_loaded = load_env_with_reader(&secret_reader, &BTreeMap::new()).unwrap();
    let err = from_loaded::<SecretUnitCfg>(&secret_loaded, "APP_").unwrap_err();
    let EnvError::Config(msg) = err else {
        panic!("expected Config error");
    };
    assert!(msg.contains("[REDACTED]"), "missing redaction: {msg}");
    assert!(!msg.contains("supersecretunit"), "secret leaked: {msg}");
    assert!(!msg.contains("s3cr3tsize"), "secret leaked: {msg}");

    // Non-Duration structs must remain strictly rejected from scalars.
    let err = from_pairs::<StrictStructCfg, _>([("_other", "30s")]).unwrap_err();
    assert!(matches!(err, EnvError::Config(ref m) if m.contains("OtherStruct")));
}

#[test]
fn empty_env_values_deserialize_as_none_for_options_by_default_and_support_opt_out() {
    use std::time::Duration;

    use cordis_env::units::ByteSize;

    #[derive(Debug, PartialEq, Deserialize)]
    struct NestedOptional {
        port: Option<u16>,
        enabled: Option<bool>,
        timeout: Option<Duration>,
        label: Option<String>,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct EmptyValueConfig {
        port: Option<u16>,
        debug: Option<bool>,
        timeout: Option<Duration>,
        max_body: Option<ByteSize>,
        label: Option<String>,
        whitespace_label: Option<String>,
        required_name: String,
        nested: NestedOptional,
    }

    let mut reader = MemoryFileReader::new();
    reader.insert(
        ".env",
        concat!(
            "APP__PORT=\n",
            "APP__DEBUG=\n",
            "APP__TIMEOUT=\n",
            "APP__MAX_BODY=\n",
            "APP__LABEL=\n",
            "APP__WHITESPACE_LABEL=\"   \"\n",
            "APP__REQUIRED_NAME=\n",
            "APP__NESTED__PORT=\n",
            "APP__NESTED__ENABLED=\n",
            "APP__NESTED__TIMEOUT=\n",
            "APP__NESTED__LABEL=\n",
        ),
    );
    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();

    let expected = EmptyValueConfig {
        port: None,
        debug: None,
        timeout: None,
        max_body: None,
        label: None,
        whitespace_label: Some("   ".to_string()),
        required_name: String::new(),
        nested: NestedOptional {
            port: None,
            enabled: None,
            timeout: None,
            label: None,
        },
    };

    let from_loaded_cfg: EmptyValueConfig =
        from_loaded(&loaded, "APP__").expect("empty .env values should map to None");
    assert_eq!(from_loaded_cfg, expected);

    let from_map_cfg: EmptyValueConfig =
        from_map(&loaded.env, "APP__").expect("from_map should also treat empty values as None");
    assert_eq!(from_map_cfg, expected);

    let from_pairs_cfg: EmptyValueConfig = from_pairs([
        ("port", ""),
        ("debug", ""),
        ("timeout", ""),
        ("max_body", ""),
        ("label", ""),
        ("whitespace_label", "   "),
        ("required_name", ""),
        ("nested__port", ""),
        ("nested__enabled", ""),
        ("nested__timeout", ""),
        ("nested__label", ""),
    ])
    .expect("from_pairs should treat empty values as None");
    assert_eq!(from_pairs_cfg, expected);

    // Whitespace-only values are not treated as empty, so non-string Option<T> still fails parsing.
    #[derive(Debug, Deserialize)]
    struct OptionalPort {
        #[serde(rename = "port")]
        _port: Option<u16>,
    }

    let err = from_pairs::<OptionalPort, _>([("port", "   ")]).unwrap_err();
    assert!(matches!(err, EnvError::Config(ref msg) if msg.contains("u16")));

    // Opting out via empty_as_none: false preserves Some("") for Option<String>
    // and fails parsing empty values into non-string Option<T>.
    #[derive(Debug, PartialEq, Deserialize)]
    struct OptionalLabel {
        label: Option<String>,
        nested: NestedOptionalLabel,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct NestedOptionalLabel {
        label: Option<String>,
    }

    let opt_out = EnvDeserializeOptions {
        empty_as_none: false,
        ..EnvDeserializeOptions::default()
    };

    let preserved: OptionalLabel =
        from_loaded_with_options(&loaded, "APP__", &opt_out).expect("opt out preserves Some(\"\")");
    assert_eq!(
        preserved,
        OptionalLabel {
            label: Some(String::new()),
            nested: NestedOptionalLabel {
                label: Some(String::new()),
            },
        }
    );

    let err = from_loaded_with_options::<OptionalPort>(&loaded, "APP__", &opt_out).unwrap_err();
    assert!(
        matches!(err, EnvError::Config(ref msg) if msg.contains("APP__PORT") && msg.contains("u16"))
    );
}
