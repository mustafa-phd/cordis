#[cfg(all(feature = "ssr-bridge", feature = "template-bridge"))]
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Arc;

use cordis_package_wasm::abi::{
    VariableGetRequest, VariableGetResponse, decode_postcard, encode_postcard,
};
use cordis_package_wasm::{
    DEFAULT_VARIABLES_ENV_PREFIX, VariablesStore, WasmConfigEntry, WasmConfigFieldSchema,
    WasmConfigFieldType, WasmConfigSchema, WasmConfigValue, WasmPluginManifest,
    WasmRpcCallerContext, variables_rpc_service,
};
use cordis_spec::ConfigValue;

#[test]
fn variables_store_env_prefix_loading_and_precedence() {
    assert_eq!(DEFAULT_VARIABLES_ENV_PREFIX, "CORDIS_VAR_");

    let env_pairs = vec![
        ("CORDIS_VAR_API_URL", "https://api.example.test"),
        ("CORDIS_VAR_REGION", "us-west-2"),
        ("CORDIS_VAR_", "ignored-empty-suffix"),
        ("UNRELATED_KEY", "should-be-ignored"),
        ("cordis_var_lower", "case-sensitive-ignored"),
    ];

    let store = VariablesStore::from_iter_env_prefix(DEFAULT_VARIABLES_ENV_PREFIX, env_pairs)
        .with_provider(|_plugin, key| (key == "PROVIDER_ONLY").then(|| "from-provider".to_owned()));
    assert_eq!(
        store.get(None, "api_url").as_deref(),
        Some("https://api.example.test")
    );
    assert_eq!(store.get(None, "region").as_deref(), Some("us-west-2"));
    assert_eq!(store.get(None, ""), None);
    assert_eq!(store.get(None, "UNRELATED_KEY"), None);
    assert_eq!(store.get(None, "lower"), None);

    // Precedence: per-plugin override > global (env-loaded) > dynamic provider.
    store.set_for_plugin("plugin-a", "region", "eu-central-1");
    store.set_for_plugin("plugin-a", "PROVIDER_ONLY", "plugin-override");

    assert_eq!(
        store.get(Some("plugin-a"), "region").as_deref(),
        Some("eu-central-1")
    );
    assert_eq!(
        store.get(Some("plugin-b"), "region").as_deref(),
        Some("us-west-2")
    );
    assert_eq!(
        store.get(Some("plugin-a"), "PROVIDER_ONLY").as_deref(),
        Some("plugin-override")
    );
    assert_eq!(
        store.get(Some("plugin-b"), "PROVIDER_ONLY").as_deref(),
        Some("from-provider")
    );

    // `load_env_prefix` with an unmatched prefix loads 0 entries without clobbering existing keys.
    assert_eq!(
        store.load_env_prefix("CORDIS_TEST_NONEXISTENT_PREFIX_9999_"),
        0
    );
    assert_eq!(
        store.get(None, "api_url").as_deref(),
        Some("https://api.example.test")
    );
}

#[tokio::test]
async fn variables_store_secrets_redacted_in_debug_and_snapshot_but_returned_to_authorized_rpc() {
    let store = VariablesStore::new().with_secret("API_TOKEN", "super-secret-token-value");
    store.set("PUBLIC_HOST", "example.test");
    store.set_for_plugin("billing", "STRIPE_KEY", "sk_live_very_secret");
    store.mark_secret("STRIPE_KEY");
    store.set_secret("DB_PASS", "hunter2");

    assert!(store.is_secret("API_TOKEN"));
    assert!(store.is_secret("STRIPE_KEY"));
    assert!(store.is_secret("DB_PASS"));
    assert!(!store.is_secret("PUBLIC_HOST"));

    // Debug output must redact every secret value while showing non-secrets.
    let debug_str = format!("{store:?}");
    assert!(debug_str.contains("example.test"));
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("super-secret-token-value"));
    assert!(!debug_str.contains("sk_live_very_secret"));
    assert!(!debug_str.contains("hunter2"));

    // `redacted_snapshot` returns `[REDACTED]` for secrets and plaintext for non-secrets.
    let global_snap = store.redacted_snapshot(None);
    assert_eq!(
        global_snap.get("PUBLIC_HOST").map(String::as_str),
        Some("example.test")
    );
    assert_eq!(
        global_snap.get("API_TOKEN").map(String::as_str),
        Some("[REDACTED]")
    );
    assert_eq!(
        global_snap.get("DB_PASS").map(String::as_str),
        Some("[REDACTED]")
    );

    let billing_snap = store.redacted_snapshot(Some("billing"));
    assert_eq!(
        billing_snap.get("STRIPE_KEY").map(String::as_str),
        Some("[REDACTED]")
    );

    // Authorized RPC caller receives the real unredacted secret value.
    let svc = variables_rpc_service(store);
    let allowed_caller = WasmRpcCallerContext::host()
        .with_plugin_name("billing")
        .with_allowed_variables(Arc::new(HashSet::from([
            "API_TOKEN".to_owned(),
            "STRIPE_KEY".to_owned(),
        ])));
    let req_bytes = encode_postcard(&VariableGetRequest {
        key: "API_TOKEN".to_owned(),
    })
    .unwrap();
    let resp_bytes = svc
        .call_with_context(&allowed_caller, "get", req_bytes)
        .await
        .expect("authorized caller should read secret");
    let resp: VariableGetResponse = decode_postcard(&resp_bytes).unwrap();
    assert_eq!(resp.value.as_deref(), Some("super-secret-token-value"));

    // Unauthorized caller is denied.
    let denied_caller = WasmRpcCallerContext::host()
        .with_plugin_name("billing")
        .with_allowed_variables(Arc::new(HashSet::from(["PUBLIC_HOST".to_owned()])));
    let req_bytes = encode_postcard(&VariableGetRequest {
        key: "API_TOKEN".to_owned(),
    })
    .unwrap();
    let err = svc
        .call_with_context(&denied_caller, "get", req_bytes)
        .await
        .expect_err("unauthorized caller must be denied");
    assert!(err.contains("API_TOKEN"));
}

#[test]
fn config_field_schema_secret_and_default_roundtrip_and_validation() {
    let mut schema = WasmConfigSchema::new().with_strict(true);
    schema.fields.insert(
        "api_key".to_owned(),
        WasmConfigFieldSchema::required(WasmConfigFieldType::String).with_secret(true),
    );
    schema.fields.insert(
        "timeout_ms".to_owned(),
        WasmConfigFieldSchema::required(WasmConfigFieldType::Int)
            .with_default(ConfigValue::Int(5000)),
    );
    schema.fields.insert(
        "endpoint".to_owned(),
        WasmConfigFieldSchema::optional(WasmConfigFieldType::String)
            .with_default(ConfigValue::String("https://default.test".to_owned())),
    );

    schema.validate().expect("valid schema with defaults");

    // Standalone postcard round-trip preserves `secret` and `default`.
    let encoded_schema = encode_postcard(&schema).expect("encode schema");
    let decoded_schema: WasmConfigSchema = decode_postcard(&encoded_schema).expect("decode schema");
    assert_eq!(decoded_schema, schema);
    assert!(decoded_schema.fields["api_key"].secret);
    assert_eq!(
        decoded_schema.fields["timeout_ms"].default,
        Some(ConfigValue::Int(5000))
    );

    // Embedded in WasmPluginManifest postcard round-trip preserves `secret` and `default`.
    let manifest = WasmPluginManifest::new("secret-cfg-plugin").with_config_schema(schema.clone());
    let encoded_manifest = encode_postcard(&manifest).expect("encode manifest");
    let decoded_manifest: WasmPluginManifest =
        decode_postcard(&encoded_manifest).expect("decode manifest");
    assert_eq!(decoded_manifest, manifest);

    // Required field with a default (`timeout_ms`) is satisfied even when omitted in config.
    let mut map = cordis_spec::ConfigObject::new();
    map.insert(
        "api_key".to_owned(),
        ConfigValue::String("sk-123".to_owned()),
    );
    schema
        .validate_config_value("secret-cfg-plugin", Some(&ConfigValue::Object(map)))
        .expect("default satisfies required timeout_ms in validate_config_value");

    // Same for typed WIT v0.2 config entries.
    let entries = vec![WasmConfigEntry {
        key: "api_key".to_owned(),
        value: WasmConfigValue::String("sk-123".to_owned()),
        nodes: Vec::new(),
    }];
    schema
        .validate_config_entries("secret-cfg-plugin", &entries)
        .expect("default satisfies required timeout_ms in validate_config_entries");

    // Required field WITHOUT default (`api_key`) still fails when omitted.
    assert!(
        schema
            .validate_config_value(
                "secret-cfg-plugin",
                Some(&ConfigValue::Object(cordis_spec::ConfigObject::new()))
            )
            .is_err()
    );
    assert!(
        schema
            .validate_config_entries("secret-cfg-plugin", &[])
            .is_err()
    );

    // Invalid default type is rejected by `WasmConfigSchema::validate`.
    let mut bad_schema = WasmConfigSchema::new();
    bad_schema.fields.insert(
        "port".to_owned(),
        WasmConfigFieldSchema::required(WasmConfigFieldType::Int)
            .with_default(ConfigValue::String("not-an-int".to_owned())),
    );
    let err = bad_schema
        .validate()
        .expect_err("mismatched default type must be rejected");
    assert!(err.to_string().contains("port"));
}

#[cfg(all(feature = "ssr-bridge", feature = "template-bridge"))]
#[tokio::test]
async fn ssr_bridge_typed_zero_roundtrip_render_template_and_max_output() {
    use cordis_package_wasm::{SsrBridge, config_entries_to_template_map_bounded};
    use cordis_template::{TemplateService, TemplateValue};

    let templates = Arc::new(TemplateService::new());
    templates
        .register_template("greeting", "<h1>Hello {props.name} ({props.count})</h1>")
        .expect("register greeting template");
    templates
        .register_template("large", "<p>{props.body}</p>")
        .expect("register large template");

    let bridge = SsrBridge::new()
        .with_max_output_bytes(64)
        .with_template_service(templates);

    // Direct zero-roundtrip typed dispatch via `render_template_typed`.
    let mut props = HashMap::new();
    props.insert("name".to_owned(), TemplateValue::String("Ada".to_owned()));
    props.insert("count".to_owned(), TemplateValue::Int(7));

    let resp = bridge
        .render_template_typed("greeting".to_owned(), props, 4096)
        .await
        .expect("typed render should succeed");
    assert_eq!(resp.html, "<h1>Hello Ada (7)</h1>");

    // `MAX_OUTPUT` limit is enforced on direct typed render.
    let mut big_props = HashMap::new();
    big_props.insert("body".to_owned(), TemplateValue::String("x".repeat(200)));
    let err = bridge
        .render_template_typed("large".to_owned(), big_props, 4096)
        .await
        .expect_err("oversized template output must fail MAX_OUTPUT");
    assert!(err.contains("MAX_OUTPUT"));

    // Fragment markup sanitization strips dangerous tags and enforces MAX_OUTPUT.
    let sanitized = bridge
        .sanitize_fragment_markup("<div>ok<script>alert(1)</script></div>")
        .expect("sanitize fragment");
    assert!(!sanitized.contains("<script"));
    assert!(sanitized.contains("ok"));
    assert!(bridge.sanitize_fragment_markup(&"a".repeat(128)).is_err());

    // Unified bounded converter enforces payload budget.
    let entries = vec![WasmConfigEntry {
        key: "k".to_owned(),
        value: WasmConfigValue::String("v".repeat(128)),
        nodes: Vec::new(),
    }];
    assert!(config_entries_to_template_map_bounded(&entries, 8, 32).is_err());
    let ok_map = config_entries_to_template_map_bounded(&entries, 8, 512)
        .expect("within budget should succeed");
    assert_eq!(ok_map.len(), 1);
}
