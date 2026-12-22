use std::collections::BTreeMap;

use cordis_cli::{CheckDiagnosticKind, check_yaml_content};

const VALID_HEX_64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn check_yaml_accepts_all_declarative_wasm_manifest_fields_snake_and_camel_case() {
    let yaml = format!(
        r#"
- id: full-snake
  name: ./plugins/snake.wasm
  inject:
    - logger
    - http
  events:
    - "app:ready"
  allowed_events: "app:tick"
  allowed_outbound_hosts:
    - "api.example.com"
  allowed_env:
    - "APP_MODE"
  allowed_kv_stores:
    - "sessions"
  allowed_variables:
    - "region"
  fs_root: "./sandbox"
  profile: standard
  limits:
    max_memory_bytes: 16777216
    max_payload_bytes: 65536
    max_stdio_line_bytes: 512
    max_stdio_buffer_bytes: 4096
    max_subscriptions: 16
    max_event_hops: 8
    max_routes_per_plugin: 12
    max_head_hooks_per_plugin: 4
    max_active_timers: 10
    min_timer_interval_ms: 50
    event_queue_capacity: 64
    max_concurrent_instances: 2
    max_table_elements: 1024
    max_instances: 4
    max_tables: 4
    max_memories: 2
    init_fuel: 1000000
    initial_fuel: 500000
    dispose_fuel: 100000
    epoch_deadline: 10
  wasi:
    stdio_mode: bounded_logger
    allow_stdout: true
    allow_stderr: true
    allow_wall_clock: false
    allow_monotonic_clock: true
    env:
      LOG_FORMAT: json
    args:
      - "--strict"
    max_stdio_line_bytes: 512
    max_stdio_buffer_bytes: 2048
  blake3: "{VALID_HEX_64}"
  sha256: "{VALID_HEX_64}"
  signature:
    algorithm: "ml-dsa-65"
    public_key: "deadbeef"
    signature: "cafebabe"
  config_schema:
    strict: true
    fields:
      endpoint:
        type: string
        required: true
  config:
    endpoint: "https://api.example.com"

- id: full-camel
  name: ./plugins/camel.wasm
  inject: "logger"
  allowedOutboundHosts: "cdn.example.com"
  allowedEnv: "NODE_ENV"
  allowedKvStores: "cache"
  allowedVariables: "tenant"
  fsRoot: "./camel-sandbox"
  expected_blake3: "{VALID_HEX_64}"
  expected_sha256: "{VALID_HEX_64}"
  signature:
    algorithm: "ml-dsa-65"
    publicKey: "deadbeef"
    signature: "cafebabe"
  configSchema:
    strict: true
    fields:
      retries:
        type: integer
        required: true
  config:
    retries: 3
"#
    );

    let report = check_yaml_content("cordis.yml", &yaml, &BTreeMap::new(), &[]);
    assert!(
        report.is_ok(),
        "expected all declarative WASM manifest fields to pass check, got: {:?}",
        report.diagnostics
    );
}

#[test]
fn check_yaml_rejects_removed_fs_allow_and_fs_deny_fields() {
    let yaml = r#"
- id: legacy
  name: ./plugins/legacy.wasm
  fs_allow:
    - "./data"
  fs_deny:
    - "./secrets"
"#;

    let report = check_yaml_content("cordis.yml", yaml, &BTreeMap::new(), &[]);
    assert!(!report.is_ok(), "fs_allow and fs_deny must be rejected");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.kind == CheckDiagnosticKind::Schema && d.message.contains("fs_allow")),
        "expected Schema error for unknown `fs_allow`, got: {:?}",
        report.diagnostics
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.kind == CheckDiagnosticKind::Schema && d.message.contains("fs_deny")),
        "expected Schema error for unknown `fs_deny`, got: {:?}",
        report.diagnostics
    );
}

#[test]
fn check_yaml_validates_camel_case_config_schema() {
    let yaml = r#"
- id: camel-cfg
  name: ./plugins/camel.wasm
  configSchema:
    fields:
      api_key:
        type: string
        required: true
  config: {}
"#;

    let report = check_yaml_content("cordis.yml", yaml, &BTreeMap::new(), &[]);
    assert!(
        !report.is_ok(),
        "missing required config field declared in configSchema must fail"
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.kind == CheckDiagnosticKind::Schema && d.message.contains("api_key")),
        "expected Schema error mentioning `api_key`, got: {:?}",
        report.diagnostics
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn check_yaml_rejects_invalid_wasm_policies_without_config_schema() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "invalid limits (zero init_fuel)",
            r#"
- id: bad-limits
  name: ./plugins/bad.wasm
  limits:
    init_fuel: 0
"#,
            "init_fuel",
        ),
        (
            "invalid wasi (line > buffer)",
            r#"
- id: bad-wasi
  name: ./plugins/bad.wasm
  wasi:
    max_stdio_line_bytes: 4096
    max_stdio_buffer_bytes: 512
"#,
            "max_stdio",
        ),
        (
            "invalid fs_root (blank)",
            r#"
- id: bad-fs-root
  name: ./plugins/bad.wasm
  fs_root: "   "
"#,
            "fs_root",
        ),
        (
            "invalid blake3 (wrong length)",
            r#"
- id: bad-blake3
  name: ./plugins/bad.wasm
  blake3: "not-a-valid-blake3"
"#,
            "blake3",
        ),
        (
            "invalid sha256 (wrong length)",
            r#"
- id: bad-sha256
  name: ./plugins/bad.wasm
  sha256: "1234"
"#,
            "sha256",
        ),
        (
            "invalid signature (non-hex public_key)",
            r#"
- id: bad-sig
  name: ./plugins/bad.wasm
  signature:
    algorithm: "ml-dsa-65"
    public_key: "zzzz"
    signature: "deadbeef"
"#,
            "signature",
        ),
    ];

    for (label, yaml, expected_substr) in cases {
        let report = check_yaml_content("cordis.yml", yaml, &BTreeMap::new(), &[]);
        assert!(
            !report.is_ok(),
            "case `{label}` must fail cordis check even without config_schema"
        );
        let schema_diags: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.kind == CheckDiagnosticKind::Schema)
            .collect();
        assert!(
            schema_diags
                .iter()
                .any(|d| d.message.starts_with("$[0]: ") && d.message.contains(expected_substr)),
            "case `{label}`: expected Schema diagnostic starting with `$[0]: ` containing `{expected_substr}`, got: {schema_diags:?}"
        );
        assert!(
            !schema_diags
                .iter()
                .any(|d| d.message.starts_with("$[0].config_schema:")),
            "case `{label}`: manifest errors must be reported under `$[0]`, not `$[0].config_schema`: {schema_diags:?}"
        );
    }
}
