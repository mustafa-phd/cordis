#![forbid(unsafe_code)]

use cordis_include::decl_wasm_manifest_schema;
use cordis_spec::{ConfigValue, SchemaType};

const ALL_EXPECTED_MANIFEST_FIELDS: &[&str] = &[
    "inject",
    "events",
    "allowed_events",
    "allowed_outbound_hosts",
    "allowedOutboundHosts",
    "allowed_env",
    "allowedEnv",
    "allowed_kv_stores",
    "allowedKvStores",
    "allowed_variables",
    "allowedVariables",
    "fs_root",
    "fsRoot",
    "profile",
    "limits",
    "wasi",
    "config_schema",
    "configSchema",
    "blake3",
    "expected_blake3",
    "sha256",
    "expected_sha256",
    "signature",
];

#[test]
fn decl_wasm_manifest_schema_is_strict_static_and_complete() {
    let schema = decl_wasm_manifest_schema();
    // Static OnceLock returns the exact same pointer on repeated calls.
    assert!(std::ptr::eq(schema, decl_wasm_manifest_schema()));

    let SchemaType::Object { fields, strict } = schema else {
        panic!("expected SchemaType::Object");
    };
    assert!(
        *strict,
        "decl_wasm_manifest_schema must enforce strict mode (additionalProperties: false)"
    );

    for key in ALL_EXPECTED_MANIFEST_FIELDS {
        assert!(
            fields.contains_key(*key),
            "expected field `{key}` in decl_wasm_manifest_schema()"
        );
    }
    assert!(
        !fields.contains_key("fs_allow"),
        "unused `fs_allow` must not be present"
    );
    assert!(
        !fields.contains_key("fs_deny"),
        "unused `fs_deny` must not be present"
    );
}

#[test]
fn decl_wasm_manifest_schema_validates_valid_manifests_and_rejects_unknown_fields() {
    let schema = decl_wasm_manifest_schema();

    let valid = ConfigValue::object(vec![
        (
            "inject".to_owned(),
            ConfigValue::Array(vec![ConfigValue::String("logger".to_owned())]),
        ),
        (
            "events".to_owned(),
            ConfigValue::String("app:ready".to_owned()),
        ),
        (
            "allowedOutboundHosts".to_owned(),
            ConfigValue::Array(vec![ConfigValue::String("example.com".to_owned())]),
        ),
        (
            "allowed_env".to_owned(),
            ConfigValue::Array(vec![ConfigValue::String("APP_ENV".to_owned())]),
        ),
        (
            "allowedKvStores".to_owned(),
            ConfigValue::String("cache".to_owned()),
        ),
        (
            "allowed_variables".to_owned(),
            ConfigValue::String("region".to_owned()),
        ),
        (
            "fsRoot".to_owned(),
            ConfigValue::String("./data".to_owned()),
        ),
        (
            "profile".to_owned(),
            ConfigValue::String("polyglot".to_owned()),
        ),
        (
            "limits".to_owned(),
            ConfigValue::object(vec![
                ("max_memory_bytes".to_owned(), ConfigValue::Int(16_777_216)),
                ("init_fuel".to_owned(), ConfigValue::Int(1_000_000)),
            ]),
        ),
        (
            "wasi".to_owned(),
            ConfigValue::object(vec![
                (
                    "stdio_mode".to_owned(),
                    ConfigValue::String("bounded_logger".to_owned()),
                ),
                ("allow_stdout".to_owned(), ConfigValue::Bool(true)),
                (
                    "env".to_owned(),
                    ConfigValue::object(vec![(
                        "KEY".to_owned(),
                        ConfigValue::String("VAL".to_owned()),
                    )]),
                ),
                (
                    "args".to_owned(),
                    ConfigValue::Array(vec![ConfigValue::String("--flag".to_owned())]),
                ),
            ]),
        ),
        (
            "configSchema".to_owned(),
            ConfigValue::object(vec![("strict".to_owned(), ConfigValue::Bool(true))]),
        ),
        (
            "expected_blake3".to_owned(),
            ConfigValue::String("0".repeat(64)),
        ),
        (
            "expected_sha256".to_owned(),
            ConfigValue::String("a".repeat(64)),
        ),
        (
            "signature".to_owned(),
            ConfigValue::object(vec![
                (
                    "algorithm".to_owned(),
                    ConfigValue::String("ml-dsa-65".to_owned()),
                ),
                (
                    "publicKey".to_owned(),
                    ConfigValue::String("deadbeef".to_owned()),
                ),
                (
                    "signature".to_owned(),
                    ConfigValue::String("cafebabe".to_owned()),
                ),
            ]),
        ),
    ]);
    assert!(
        schema.validate(&valid).is_ok(),
        "valid manifest must pass schema validation: {:?}",
        schema.validate(&valid)
    );

    let unknown = ConfigValue::object(vec![(
        "fs_allow".to_owned(),
        ConfigValue::String("./data".to_owned()),
    )]);
    assert!(
        schema.validate(&unknown).is_err(),
        "unknown field `fs_allow` must be rejected"
    );
}
