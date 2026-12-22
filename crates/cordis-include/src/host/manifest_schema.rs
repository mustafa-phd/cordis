use std::sync::OnceLock;

use cordis_spec::SchemaType;

fn schema_string() -> SchemaType {
    SchemaType::String {
        min_len: None,
        max_len: None,
        one_of: None,
    }
}

fn schema_non_neg_int() -> SchemaType {
    SchemaType::Number {
        min: Some(0.0),
        max: None,
        integer: true,
    }
}

fn schema_optional(inner: SchemaType) -> SchemaType {
    SchemaType::Optional {
        inner: Box::new(inner),
    }
}

fn schema_string_or_list() -> SchemaType {
    SchemaType::Union {
        variants: vec![
            schema_string(),
            SchemaType::Array {
                items: Box::new(schema_string()),
                max_items: None,
            },
        ],
    }
}

fn schema_inject() -> SchemaType {
    SchemaType::Union {
        variants: vec![
            schema_string(),
            SchemaType::Array {
                items: Box::new(schema_string()),
                max_items: None,
            },
            SchemaType::object().lenient().build(),
        ],
    }
}

fn schema_limits() -> SchemaType {
    SchemaType::object()
        .field(
            "max_memory_bytes",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field(
            "max_payload_bytes",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field(
            "max_stdio_line_bytes",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field(
            "max_stdio_buffer_bytes",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field(
            "max_subscriptions",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field(
            "max_event_hops",
            schema_optional(SchemaType::Number {
                min: Some(0.0),
                max: Some(255.0),
                integer: true,
            }),
            false,
        )
        .field(
            "max_routes_per_plugin",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field(
            "max_head_hooks_per_plugin",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field(
            "max_active_timers",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field(
            "min_timer_interval_ms",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field(
            "event_queue_capacity",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field(
            "max_concurrent_instances",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field(
            "max_table_elements",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field(
            "max_instances",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field("max_tables", schema_optional(schema_non_neg_int()), false)
        .field("max_memories", schema_optional(schema_non_neg_int()), false)
        .field("init_fuel", schema_optional(schema_non_neg_int()), false)
        .field("initial_fuel", schema_optional(schema_non_neg_int()), false)
        .field("dispose_fuel", schema_optional(schema_non_neg_int()), false)
        .field(
            "epoch_deadline",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .build()
}

fn schema_wasi() -> SchemaType {
    SchemaType::object()
        .field(
            "stdio_mode",
            schema_optional(SchemaType::String {
                min_len: None,
                max_len: None,
                one_of: Some(vec!["drop".to_owned(), "bounded_logger".to_owned()]),
            }),
            false,
        )
        .field("allow_stdout", schema_optional(SchemaType::Boolean), false)
        .field("allow_stderr", schema_optional(SchemaType::Boolean), false)
        .field(
            "allow_wall_clock",
            schema_optional(SchemaType::Boolean),
            false,
        )
        .field(
            "allow_monotonic_clock",
            schema_optional(SchemaType::Boolean),
            false,
        )
        .field(
            "env",
            schema_optional(SchemaType::Map {
                values: Box::new(schema_string()),
            }),
            false,
        )
        .field(
            "args",
            schema_optional(SchemaType::Array {
                items: Box::new(schema_string()),
                max_items: None,
            }),
            false,
        )
        .field(
            "max_stdio_line_bytes",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .field(
            "max_stdio_buffer_bytes",
            schema_optional(schema_non_neg_int()),
            false,
        )
        .build()
}

fn schema_signature() -> SchemaType {
    SchemaType::object()
        .field("algorithm", schema_string(), true)
        .field("public_key", schema_optional(schema_string()), false)
        .field("publicKey", schema_optional(schema_string()), false)
        .field("signature", schema_string(), true)
        .build()
}

/// Returns the static, target-independent [`SchemaType`] defining all declarative
/// `.wasm` manifest fields accepted by `parse_decl_wasm_manifest()`.
///
/// Backed by a [`OnceLock`] for O(1) lookup after first initialization and safe to
/// call on both native and `wasm32` targets.
pub fn decl_wasm_manifest_schema() -> &'static SchemaType {
    static SCHEMA: OnceLock<SchemaType> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        SchemaType::object()
            .field("inject", schema_optional(schema_inject()), false)
            .field("events", schema_optional(schema_string_or_list()), false)
            .field(
                "allowed_events",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field(
                "allowed_outbound_hosts",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field(
                "allowedOutboundHosts",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field(
                "allowed_env",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field(
                "allowedEnv",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field(
                "allowed_kv_stores",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field(
                "allowedKvStores",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field(
                "allowed_variables",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field(
                "allowedVariables",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field("fs_root", schema_optional(schema_string()), false)
            .field("fsRoot", schema_optional(schema_string()), false)
            .field("profile", schema_optional(schema_string()), false)
            .field("limits", schema_optional(schema_limits()), false)
            .field("wasi", schema_optional(schema_wasi()), false)
            .field(
                "config_schema",
                schema_optional(SchemaType::object().lenient().build()),
                false,
            )
            .field(
                "configSchema",
                schema_optional(SchemaType::object().lenient().build()),
                false,
            )
            .field("blake3", schema_optional(schema_string()), false)
            .field("expected_blake3", schema_optional(schema_string()), false)
            .field("sha256", schema_optional(schema_string()), false)
            .field("expected_sha256", schema_optional(schema_string()), false)
            .field("signature", schema_optional(schema_signature()), false)
            .build()
    })
}
