use cordis_cli::{NativeRuntime, WorkerConfig};
use cordis_logger::LoggerService;

use crate::harness::{TempWorkspace, build_static_rpc_calling_wasm};

#[test]
fn parse_server_config_supports_all_23_fields_in_snake_and_camel_case_including_pq_tls() {
    let ws = TempWorkspace::new("server-cfg-all23");
    let cert_rel = "certs/server.pem";
    let key_rel = "certs/server.key";
    let ca_rel = "certs/client-ca.pem";
    std::fs::create_dir_all(ws.path().join("certs")).unwrap();
    std::fs::write(
        ws.path().join(cert_rel),
        b"-----BEGIN CERTIFICATE-----\nCERT\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join(key_rel),
        b"-----BEGIN PRIVATE KEY-----\nKEY\n",
    )
    .unwrap();
    std::fs::write(ws.path().join(ca_rel), b"-----BEGIN CERTIFICATE-----\nCA\n").unwrap();

    // 1. snake_case with TLS file paths resolved relative to base_dir.
    let snake_yaml = r#"
host: "0.0.0.0"
port: 8443
max_port: 8500
public_url: "https://api.example.com"
body_limit: 2097152
force_close_connections: "force"
return_503_on_closing: false
close_timeout_ms: 5000
workers: 4
compression:
  enabled: true
  threshold: 512
  encodings: ["br", "gzip"]
  mime_types: ["text/*", "application/json"]
request_id_header: "x-trace-id"
max_payload: 524288
heartbeat_interval_ms: 15000
heartbeat_timeout_ms: 5000
keep_alive_ms: 20000
client_request_timeout_ms: 8000
request_timeout_ms: 45000
max_connections: 2048
max_header_bytes: 32768
security_headers:
  enabled: true
  x_content_type_options: "nosniff"
  x_frame_options: "SAMEORIGIN"
  referrer_policy: "strict-origin"
  custom:
    x-custom-sec: "1"
health:
  enabled: true
  liveness_path: "/live"
  readiness_path: "/ready"
  indicator_timeout_ms: 1500
error_format: "problem_details"
tls:
  cert_path: "certs/server.pem"
  key_path: "certs/server.key"
  client_ca_paths: ["certs/client-ca.pem"]
  require_client_cert: true
  alpn_protocols: ["h2", "http/1.1"]
  require_pq_kex: true
"#;
    let parsed_snake = cordis_config_core::parse_yaml(snake_yaml);
    assert!(parsed_snake.errors.is_empty(), "{:?}", parsed_snake.errors);
    let cfg = cordis_cli::builtin_registry::parse_server_config_value(
        &parsed_snake.value,
        Some(ws.path()),
    )
    .expect("snake_case server config should parse");

    assert_eq!(cfg.host, "0.0.0.0");
    assert_eq!(cfg.port, 8443);
    assert_eq!(cfg.max_port, Some(8500));
    assert_eq!(cfg.public_url.as_deref(), Some("https://api.example.com"));
    assert_eq!(cfg.body_limit, cordis_server::BodyLimit::Bytes(2_097_152));
    assert_eq!(
        cfg.force_close_connections,
        cordis_server::ForceCloseConnections::Force
    );
    assert!(!cfg.return_503_on_closing);
    assert_eq!(cfg.close_timeout_ms, Some(5000));
    assert_eq!(cfg.workers, Some(4));
    assert!(cfg.compression.enabled);
    assert_eq!(cfg.compression.threshold, 512);
    assert_eq!(
        cfg.compression.encodings,
        vec![
            cordis_server::CompressionEncoding::Br,
            cordis_server::CompressionEncoding::Gzip,
        ]
    );
    assert_eq!(
        cfg.compression.mime_types,
        Some(vec!["text/*".to_owned(), "application/json".to_owned()])
    );
    assert_eq!(cfg.request_id_header.as_deref(), Some("x-trace-id"));
    assert_eq!(cfg.max_payload, 524_288);
    assert_eq!(cfg.heartbeat_interval_ms, Some(15_000));
    assert_eq!(cfg.heartbeat_timeout_ms, Some(5_000));
    assert_eq!(cfg.keep_alive_ms, 20_000);
    assert_eq!(cfg.client_request_timeout_ms, 8_000);
    assert_eq!(cfg.request_timeout_ms, 45_000);
    assert_eq!(cfg.max_connections, 2048);
    assert_eq!(cfg.max_header_bytes, 32_768);
    assert!(cfg.security_headers.enabled);
    assert_eq!(
        cfg.security_headers.x_frame_options.as_deref(),
        Some("SAMEORIGIN")
    );
    assert_eq!(
        cfg.security_headers.referrer_policy.as_deref(),
        Some("strict-origin")
    );
    assert_eq!(
        cfg.security_headers.custom,
        vec![("x-custom-sec".to_owned(), "1".to_owned())]
    );
    assert_eq!(cfg.health.liveness_path, "/live");
    assert_eq!(cfg.health.readiness_path, "/ready");
    assert_eq!(cfg.health.indicator_timeout_ms, 1500);
    assert_eq!(cfg.error_format, cordis_server::ErrorFormat::ProblemDetails);
    let tls = cfg.tls.expect("tls should be populated");
    assert!(tls.require_pq_kex);
    assert!(tls.require_client_cert);
    assert_eq!(
        tls.cert_chain_pem.as_deref(),
        Some(b"-----BEGIN CERTIFICATE-----\nCERT\n".as_slice())
    );
    assert_eq!(
        tls.private_key_pem.as_deref(),
        Some(b"-----BEGIN PRIVATE KEY-----\nKEY\n".as_slice())
    );
    assert_eq!(tls.client_ca_pem.len(), 1);
    assert_eq!(
        tls.alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );

    // 2. camelCase with inline PEM and DER materials.
    let camel_yaml = r#"
host: "127.0.0.1"
port: 9443
maxPort: 9450
publicUrl: "https://camel.example.com"
bodyLimit: "unlimited"
forceCloseConnections: false
return503OnClosing: true
closeTimeoutMs: 2500
workers: 2
compression:
  enabled: false
  threshold: 2048
  encodings: ["deflate"]
  mimeTypes: ["application/octet-stream"]
requestIdHeader: false
maxPayload: 65536
heartbeatIntervalMs: 10000
heartbeatTimeoutMs: 3000
keepAliveMs: 12000
clientRequestTimeoutMs: 4000
requestTimeoutMs: 15000
maxConnections: 512
maxHeaderBytes: 8192
securityHeaders:
  enabled: true
  xContentTypeOptions: false
  xFrameOptions: "DENY"
  referrerPolicy: null
  custom:
    - ["x-a", "b"]
health:
  enabled: false
  livenessPath: "/h"
  readinessPath: "/r"
  indicatorTimeoutMs: 900
errorFormat: "rfc9457"
tls:
  certChainPem: "INLINE-CERT"
  privateKeyPem: "INLINE-KEY"
  clientCaPem: ["INLINE-CA"]
  requireClientCert: false
  alpnProtocols: ["http/1.1"]
  requirePqKex: true
"#;
    let parsed_camel = cordis_config_core::parse_yaml(camel_yaml);
    assert!(parsed_camel.errors.is_empty(), "{:?}", parsed_camel.errors);
    let cfg_camel =
        cordis_cli::builtin_registry::parse_server_config_value(&parsed_camel.value, None)
            .expect("camelCase server config should parse");
    assert_eq!(cfg_camel.port, 9443);
    assert_eq!(cfg_camel.max_port, Some(9450));
    assert_eq!(cfg_camel.body_limit, cordis_server::BodyLimit::Unlimited);
    assert_eq!(
        cfg_camel.force_close_connections,
        cordis_server::ForceCloseConnections::Wait
    );
    assert!(!cfg_camel.compression.enabled);
    assert_eq!(cfg_camel.request_id_header, None);
    assert_eq!(cfg_camel.security_headers.x_content_type_options, None);
    assert_eq!(cfg_camel.security_headers.referrer_policy, None);
    assert!(!cfg_camel.health.enabled);
    assert_eq!(
        cfg_camel.error_format,
        cordis_server::ErrorFormat::ProblemDetails
    );
    let tls_camel = cfg_camel.tls.expect("camel tls should be populated");
    assert!(tls_camel.require_pq_kex);
    assert_eq!(
        tls_camel.cert_chain_pem.as_deref(),
        Some(b"INLINE-CERT".as_slice())
    );
    assert_eq!(
        tls_camel.private_key_pem.as_deref(),
        Some(b"INLINE-KEY".as_slice())
    );
}

#[test]
fn parse_http_config_supports_headers_redirect_retry_and_validation() {
    let yaml = r#"
base_url: "https://api.example.com"
headers:
  x-single: "one"
  x-multi: ["a", "b"]
  x-drop: null
timeout: 5000
connect_timeout: 2000
headers_timeout: 3000
body_timeout: 4000
redirect: "manual"
max_redirects: 5
keep_alive: true
proxy_agent: "http://127.0.0.1:8080"
no_proxy: ["localhost", ".internal"]
retry:
  max_retries: 3
  delay: 100
  max_delay: 2000
  backoff_factor: 2.0
  jitter: false
  methods: ["GET", "HEAD"]
  status_codes: [502, 503]
"#;
    let parsed = cordis_config_core::parse_yaml(yaml);
    assert!(parsed.errors.is_empty(), "{:?}", parsed.errors);
    let cfg = cordis_cli::builtin_registry::parse_http_config_value(&parsed.value)
        .expect("valid http config should parse");
    assert_eq!(cfg.base_url.as_deref(), Some("https://api.example.com"));
    assert_eq!(cfg.redirect, Some(cordis_http::RedirectMode::Manual));
    assert_eq!(cfg.max_redirects, Some(5));
    let retry = cfg.retry.expect("retry config should be set");
    assert_eq!(retry.max_retries, Some(3));
    assert_eq!(retry.delay, Some(100));
    assert_eq!(retry.max_delay, Some(2000));
    assert_eq!(retry.jitter, Some(false));
    assert_eq!(retry.status_codes, Some(vec![502, 503]));

    // Invalid retry.backoff_factor (< 1.0) must fail validate_http_config.
    let bad_yaml = "retry:\n  backoffFactor: 0.5\n";
    let bad_parsed = cordis_config_core::parse_yaml(bad_yaml);
    let err = cordis_cli::builtin_registry::parse_http_config_value(&bad_parsed.value)
        .expect_err("backoffFactor < 1.0 must fail validate_http_config");
    assert!(
        err.to_string().contains("@cordisjs/http"),
        "expected @cordisjs/http validation error, got: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_env_map_and_per_plugin_env_isolation_without_process_mutation() {
    use cordis_wasm_host::encode_postcard;
    use std::collections::BTreeMap;

    let ws = TempWorkspace::new("explicit-env-isolation");
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();

    let key_a = "CORDIS_EXPLICIT_MAP_SECRET_A";
    let key_b = "CORDIS_EXPLICIT_MAP_SECRET_B";
    assert!(
        std::env::var(key_a).is_err(),
        "test precondition: {key_a} must not exist in process env"
    );

    let plugin_a_wasm = ws.path().join("plugin_a.wasm");
    let req_a = cordis_wasm_host::EnvGetRequest {
        key: key_a.to_owned(),
    };
    std::fs::write(
        &plugin_a_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_ENV,
            "get",
            &encode_postcard(&req_a).unwrap(),
        ),
    )
    .unwrap();

    let manifest_a = cordis_wasm_host::WasmPluginManifest::new("plugin-a")
        .with_inject(vec!["env".to_owned()])
        .with_allowed_env(vec![key_a.to_owned()]);
    std::fs::write(
        ws.path().join("plugin_a.manifest.json"),
        serde_json::to_string(&manifest_a).unwrap(),
    )
    .unwrap();

    let manifest_b = cordis_wasm_host::WasmPluginManifest::new("plugin-b")
        .with_inject(vec!["env".to_owned()])
        .with_allowed_env(vec![key_b.to_owned()]);
    std::fs::write(
        ws.path().join("plugin_b.manifest.json"),
        serde_json::to_string(&manifest_b).unwrap(),
    )
    .unwrap();

    let mut env_map = BTreeMap::new();
    env_map.insert(key_a.to_owned(), "alpha-value".to_owned());
    env_map.insert(key_b.to_owned(), "beta-value".to_owned());

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("env-isolation");

    // Plugin A reads key_a from explicit env_map without mutating std::env.
    let cfg_a = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./plugin_a.wasm".to_owned()],
        wasm_manifests: vec!["./plugin_a.manifest.json".to_owned()],
        wasm_inject: vec!["env".to_owned()],
        env_allow: vec![key_a.to_owned(), key_b.to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let rt_a = NativeRuntime::boot_with_options(&cfg_a, &logger, Some(&env_map), &[])
        .await
        .expect("plugin A should read key_a from explicit env_map");
    let resp_a: cordis_wasm_host::EnvGetResponse = rt_a.preloaded_plugins()[0]
        .observer
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(resp_a.value.as_deref(), Some("alpha-value"));
    assert!(
        std::env::var(key_a).is_err(),
        "NativeRuntime::boot_with_options must never mutate global process env"
    );
    rt_a.shutdown(None).await;

    // Sibling plugin B (only allowed key_b) requesting key_a must be denied despite host env_allow.
    let cfg_b = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./plugin_a.wasm".to_owned()],
        wasm_manifests: vec!["./plugin_b.manifest.json".to_owned()],
        wasm_inject: vec!["env".to_owned()],
        env_allow: vec![key_a.to_owned(), key_b.to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let err_b = match NativeRuntime::boot_with_options(&cfg_b, &logger, Some(&env_map), &[]).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("plugin B must not be permitted to read key_a");
        }
        Err(err) => err,
    };
    assert!(
        err_b.to_string().contains("allowed_env"),
        "expected per-plugin allowed_env denial for sibling plugin, got: {err_b}"
    );
}

#[tokio::test]
async fn native_runtime_mode_overlays_watch_create_edit_and_delete() {
    let ws = TempWorkspace::new("mode-overlay-watch");
    let config_path = ws.path().join("cordis.yml");
    let overlay_path = ws.path().join("cordis.staging.yml");
    std::fs::write(
        &config_path,
        "- id: srv\n  name: \"@cordisjs/http\"\n  config:\n    timeout: 1000\n",
    )
    .unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        mode: Some("staging".to_owned()),
        watch: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot(&config, &logger)
        .await
        .expect("runtime should boot with mode");
    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .and_then(|c| c.get("timeout")),
        Some(&cordis_config_core::ConfigValue::Int(1000))
    );
    runtime.verify_ledgers().unwrap();

    // 1. Create overlay file on disk -> watcher reconciles automatically.
    std::fs::write(&overlay_path, "- id: srv\n  config:\n    timeout: 2500\n").unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        runtime.next_watch_event(&logger),
    )
    .await
    .expect("create overlay should trigger watch event");
    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .and_then(|c| c.get("timeout")),
        Some(&cordis_config_core::ConfigValue::Int(2500))
    );
    runtime.verify_ledgers().unwrap();

    // 2. Edit overlay file -> watcher reconciles automatically.
    std::fs::write(&overlay_path, "- id: srv\n  config:\n    timeout: 4000\n").unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        runtime.next_watch_event(&logger),
    )
    .await
    .expect("edit overlay should trigger watch event");
    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .and_then(|c| c.get("timeout")),
        Some(&cordis_config_core::ConfigValue::Int(4000))
    );

    // 3. Delete overlay file -> watcher reconciles back to base value.
    std::fs::remove_file(&overlay_path).unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        runtime.next_watch_event(&logger),
    )
    .await
    .expect("delete overlay should trigger watch event");
    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .and_then(|c| c.get("timeout")),
        Some(&cordis_config_core::ConfigValue::Int(1000))
    );
    runtime.verify_ledgers().unwrap();

    runtime.shutdown(None).await;
}
