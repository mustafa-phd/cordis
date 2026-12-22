use std::sync::OnceLock;

use cordis_spec::SchemaType;

fn s_str() -> SchemaType {
    SchemaType::String {
        min_len: None,
        max_len: None,
        one_of: None,
    }
}

fn s_uint() -> SchemaType {
    SchemaType::Number {
        min: Some(0.0),
        max: None,
        integer: true,
    }
}

fn s_opt(inner: SchemaType) -> SchemaType {
    SchemaType::Optional {
        inner: Box::new(inner),
    }
}

fn s_str_or_list() -> SchemaType {
    SchemaType::Union {
        variants: vec![
            s_str(),
            SchemaType::Array {
                items: Box::new(s_str()),
                max_items: None,
            },
        ],
    }
}

fn schema_limits() -> SchemaType {
    let mut b = SchemaType::object().field(
        "max_event_hops",
        s_opt(SchemaType::Number {
            min: Some(0.0),
            max: Some(255.0),
            integer: true,
        }),
        false,
    );
    for key in [
        "max_memory_bytes",
        "max_payload_bytes",
        "max_stdio_line_bytes",
        "max_stdio_buffer_bytes",
        "max_subscriptions",
        "max_routes_per_plugin",
        "max_head_hooks_per_plugin",
        "max_active_timers",
        "min_timer_interval_ms",
        "event_queue_capacity",
        "max_concurrent_instances",
        "max_table_elements",
        "max_instances",
        "max_tables",
        "max_memories",
        "init_fuel",
        "initial_fuel",
        "dispose_fuel",
        "epoch_deadline",
    ] {
        b = b.field(key, s_opt(s_uint()), false);
    }
    b.build()
}

fn schema_wasi() -> SchemaType {
    let mut b = SchemaType::object()
        .field(
            "stdio_mode",
            s_opt(SchemaType::String {
                min_len: None,
                max_len: None,
                one_of: Some(vec!["drop".to_owned(), "bounded_logger".to_owned()]),
            }),
            false,
        )
        .field(
            "env",
            s_opt(SchemaType::Map {
                values: Box::new(s_str()),
            }),
            false,
        )
        .field(
            "args",
            s_opt(SchemaType::Array {
                items: Box::new(s_str()),
                max_items: None,
            }),
            false,
        );
    for key in [
        "allow_stdout",
        "allow_stderr",
        "allow_wall_clock",
        "allow_monotonic_clock",
    ] {
        b = b.field(key, s_opt(SchemaType::Boolean), false);
    }
    for key in ["max_stdio_line_bytes", "max_stdio_buffer_bytes"] {
        b = b.field(key, s_opt(s_uint()), false);
    }
    b.build()
}

/// Returns the static, target-independent [`SchemaType`] defining all declarative
/// `.wasm` manifest fields accepted by `parse_decl_wasm_manifest()`.
pub fn decl_wasm_manifest_schema() -> &'static SchemaType {
    static SCHEMA: OnceLock<SchemaType> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        let sig = SchemaType::object()
            .field("algorithm", s_str(), true)
            .field("public_key", s_opt(s_str()), false)
            .field("publicKey", s_opt(s_str()), false)
            .field("signature", s_str(), true)
            .build();
        let inject = SchemaType::Union {
            variants: vec![
                s_str(),
                SchemaType::Array {
                    items: Box::new(s_str()),
                    max_items: None,
                },
                SchemaType::object().lenient().build(),
            ],
        };
        let mut b = SchemaType::object()
            .field("inject", s_opt(inject), false)
            .field("limits", s_opt(schema_limits()), false)
            .field("wasi", s_opt(schema_wasi()), false)
            .field("signature", s_opt(sig), false);
        for key in [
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
        ] {
            b = b.field(key, s_opt(s_str_or_list()), false);
        }
        for key in [
            "fs_root",
            "fsRoot",
            "profile",
            "blake3",
            "expected_blake3",
            "sha256",
            "expected_sha256",
        ] {
            b = b.field(key, s_opt(s_str()), false);
        }
        for key in ["config_schema", "configSchema"] {
            b = b.field(key, s_opt(SchemaType::object().lenient().build()), false);
        }
        b.build()
    })
}
