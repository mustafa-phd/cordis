use std::collections::HashMap;
use std::sync::OnceLock;

use cordis_spec::{ConfigValue, GROUP_NAME, SchemaType, dump_json};

use crate::config::validate_wasm_plugin_path;

use super::check::{CheckDiagnostic, CheckDiagnosticKind};

// ---------------------------------------------------------------------------
// Static O(1) Schema Registry & Root Entry Validation
// ---------------------------------------------------------------------------

pub(super) fn unwrap_raw_config_value(value: &ConfigValue) -> &ConfigValue {
    match value {
        ConfigValue::RawValue(inner) => inner.as_ref(),
        other => other,
    }
}

fn schema_string() -> SchemaType {
    SchemaType::String {
        min_len: None,
        max_len: None,
        one_of: None,
    }
}

fn schema_non_empty_string() -> SchemaType {
    SchemaType::String {
        min_len: Some(1),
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

fn root_entry_schema() -> &'static SchemaType {
    static SCHEMA: OnceLock<SchemaType> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        SchemaType::object()
            .field("id", schema_optional(schema_string()), false)
            .field("name", schema_non_empty_string(), true)
            .field("disabled", schema_optional(SchemaType::Boolean), false)
            .field("config", SchemaType::Any, false)
            .field(
                "config_schema",
                schema_optional(SchemaType::object().lenient().build()),
                false,
            )
            .field("when", SchemaType::Any, false)
            // Declarative WASM manifest fields accepted by cordis-include
            .field("inject", schema_optional(schema_string_or_list()), false)
            .field(
                "limits",
                schema_optional(SchemaType::object().lenient().build()),
                false,
            )
            .field("fs_allow", schema_optional(schema_string_or_list()), false)
            .field("fs_deny", schema_optional(schema_string_or_list()), false)
            .field("sha256", schema_optional(schema_string()), false)
            .field("blake3", schema_optional(schema_string()), false)
            .field(
                "signature",
                schema_optional(SchemaType::object().lenient().build()),
                false,
            )
            // Declarative build fields accepted by `cordis build` / `cordis dev`
            .field("source", schema_optional(schema_string()), false)
            .field("output", schema_optional(schema_string()), false)
            .field("artifact", schema_optional(schema_string()), false)
            .field("watch", schema_optional(schema_string_or_list()), false)
            .field("build", schema_optional(schema_string_or_list()), false)
            .build()
    })
}

fn builtin_schema_registry() -> &'static HashMap<&'static str, SchemaType> {
    static REGISTRY: OnceLock<HashMap<&'static str, SchemaType>> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut map = HashMap::with_capacity(9);

        // `@cordisjs/server`
        let server_schema = SchemaType::object()
            .field("host", schema_optional(schema_string()), false)
            .field("port", schema_optional(schema_non_neg_int()), false)
            .field("max_port", schema_optional(schema_non_neg_int()), false)
            .field("maxPort", schema_optional(schema_non_neg_int()), false)
            .field("public_url", schema_optional(schema_string()), false)
            .field("publicUrl", schema_optional(schema_string()), false)
            .field("selfUrl", schema_optional(schema_string()), false)
            .field("body_limit", SchemaType::Any, false)
            .field("bodyLimit", SchemaType::Any, false)
            .field("force_close_connections", SchemaType::Any, false)
            .field("forceCloseConnections", SchemaType::Any, false)
            .field(
                "return_503_on_closing",
                schema_optional(SchemaType::Boolean),
                false,
            )
            .field(
                "return503OnClosing",
                schema_optional(SchemaType::Boolean),
                false,
            )
            .field(
                "close_timeout_ms",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "closeTimeoutMs",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field("workers", schema_optional(schema_non_neg_int()), false)
            .field("compression", SchemaType::Any, false)
            .field("request_id_header", schema_optional(schema_string()), false)
            .field("requestIdHeader", schema_optional(schema_string()), false)
            .field("max_payload", schema_optional(schema_non_neg_int()), false)
            .field("maxPayload", schema_optional(schema_non_neg_int()), false)
            .field(
                "heartbeat_interval_ms",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "heartbeatIntervalMs",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "heartbeat_timeout_ms",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "heartbeatTimeoutMs",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "keep_alive_ms",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field("keepAliveMs", schema_optional(schema_non_neg_int()), false)
            .field(
                "client_request_timeout_ms",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "clientRequestTimeoutMs",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "request_timeout_ms",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "requestTimeoutMs",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "max_connections",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "maxConnections",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "max_header_bytes",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "maxHeaderBytes",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field("security_headers", SchemaType::Any, false)
            .field("securityHeaders", SchemaType::Any, false)
            .field("health", SchemaType::Any, false)
            .field("error_format", schema_optional(schema_string()), false)
            .field("errorFormat", schema_optional(schema_string()), false)
            .field("tls", SchemaType::Any, false)
            .build();
        map.insert("@cordisjs/server", server_schema);

        // `@cordisjs/http`
        let http_schema = SchemaType::object()
            .field("base_url", schema_optional(schema_string()), false)
            .field("baseUrl", schema_optional(schema_string()), false)
            .field(
                "headers",
                schema_optional(SchemaType::object().lenient().build()),
                false,
            )
            .field("timeout", schema_optional(schema_non_neg_int()), false)
            .field(
                "connect_timeout",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "connectTimeout",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "headers_timeout",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "headersTimeout",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field("body_timeout", schema_optional(schema_non_neg_int()), false)
            .field("bodyTimeout", schema_optional(schema_non_neg_int()), false)
            .field(
                "redirect",
                schema_optional(SchemaType::String {
                    min_len: None,
                    max_len: None,
                    one_of: Some(vec![
                        "follow".to_string(),
                        "manual".to_string(),
                        "error".to_string(),
                    ]),
                }),
                false,
            )
            .field(
                "max_redirects",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field("maxRedirects", schema_optional(schema_non_neg_int()), false)
            .field("keep_alive", schema_optional(SchemaType::Boolean), false)
            .field("keepAlive", schema_optional(SchemaType::Boolean), false)
            .field("proxy_agent", schema_optional(schema_string()), false)
            .field("proxyAgent", schema_optional(schema_string()), false)
            .field("no_proxy", schema_optional(schema_string_or_list()), false)
            .field("noProxy", schema_optional(schema_string_or_list()), false)
            .field("retry", SchemaType::Any, false)
            .build();
        map.insert("@cordisjs/http", http_schema);

        // `@cordisjs/env`
        let env_schema = SchemaType::object()
            .field("populate", schema_optional(SchemaType::Boolean), false)
            .field("mode", schema_optional(schema_string()), false)
            .field("env_dir", schema_optional(schema_string()), false)
            .field("envDir", schema_optional(schema_string()), false)
            .field(
                "env_file_path",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field(
                "envFilePath",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field(
                "env_prefix",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field("envPrefix", schema_optional(schema_string_or_list()), false)
            .build();
        map.insert("@cordisjs/env", env_schema);

        // `@cordisjs/logger`
        let logger_schema = SchemaType::object()
            .field("name", schema_optional(schema_string()), false)
            .field("namespace", schema_optional(schema_string()), false)
            .field(
                "level",
                schema_optional(SchemaType::Union {
                    variants: vec![
                        schema_string(),
                        SchemaType::Number {
                            min: Some(0.0),
                            max: Some(3.0),
                            integer: true,
                        },
                    ],
                }),
                false,
            )
            .build();
        map.insert("@cordisjs/logger", logger_schema);

        // `@cordisjs/timer`
        let timer_schema = SchemaType::object().build();
        map.insert("@cordisjs/timer", timer_schema);

        // `@cordisjs/fs`
        let fs_schema = SchemaType::object()
            .field("root", schema_optional(schema_string()), false)
            .field("base_url", schema_optional(schema_string()), false)
            .field("baseUrl", schema_optional(schema_string()), false)
            .field("readonly", schema_optional(SchemaType::Boolean), false)
            .build();
        map.insert("@cordisjs/fs", fs_schema);

        // `@cordisjs/ssr`
        let ssr_schema = SchemaType::object().build();
        map.insert("@cordisjs/ssr", ssr_schema);

        // `@cordisjs/template`
        let template_schema = SchemaType::object().build();
        map.insert("@cordisjs/template", template_schema);

        // `@cordisjs/hmr`
        let hmr_schema = SchemaType::object()
            .field("debounce_ms", schema_optional(schema_non_neg_int()), false)
            .field("debounceMs", schema_optional(schema_non_neg_int()), false)
            .field("debounce", schema_optional(schema_non_neg_int()), false)
            .build();
        map.insert("@cordisjs/hmr", hmr_schema);

        // `@cordisjs/package-manager`
        let pm_schema = SchemaType::object()
            .field("timeout_ms", schema_optional(schema_non_neg_int()), false)
            .field("timeoutMs", schema_optional(schema_non_neg_int()), false)
            .field("timeout", schema_optional(schema_non_neg_int()), false)
            .field("root", schema_optional(schema_string()), false)
            .field("cwd", schema_optional(schema_string()), false)
            .build();
        map.insert("@cordisjs/package-manager", pm_schema);

        map
    })
}

/// Looks up the static [`SchemaType`] for a built-in `@cordisjs/*` plugin in O(1).
pub fn builtin_plugin_schema(name: &str) -> Option<&'static SchemaType> {
    builtin_schema_registry().get(name)
}

const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

fn builtin_service_names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = builtin_schema_registry().keys().copied().collect();
    names.sort_unstable();
    names
}

fn strip_schema_keyword(value: ConfigValue) -> Vec<(String, ConfigValue)> {
    match value {
        ConfigValue::Object(obj) => obj
            .into_entries()
            .into_iter()
            .filter(|(k, _)| k != "$schema")
            .collect(),
        _ => Vec::new(),
    }
}

/// Exports a Draft 2020-12 JSON Schema for `cordis.yml` or for a specific built-in
/// `@cordisjs/*` service.
///
/// - When `service` is `Some(name)`, looks up the built-in service schema in O(1) via
///   [`builtin_plugin_schema`] and returns its Draft 2020-12 JSON Schema string, or an
///   error listing all valid built-in service names.
/// - When `service` is `None`, composes a deterministic Draft 2020-12 root schema for
///   `cordis.yml` covering top-level entry fields from `root_entry_schema()` and
///   conditional `allOf` (`if`/`then`) rules for `@cordisjs/group` and every built-in
///   `@cordisjs/*` service sorted alphabetically by service name.
pub fn export_config_json_schema(service: Option<&str>) -> Result<String, String> {
    if let Some(raw_name) = service {
        let name = raw_name.trim();
        return match builtin_plugin_schema(name) {
            Some(schema) => Ok(schema.to_json_schema_string()),
            None => {
                let valid = builtin_service_names().join(", ");
                Err(format!(
                    "unknown built-in service \"{name}\" (valid built-in services: {valid})"
                ))
            }
        };
    }

    let mut item_entries = strip_schema_keyword(root_entry_schema().to_json_schema());

    let service_names = builtin_service_names();
    let mut all_of = Vec::with_capacity(service_names.len() + 1);

    // Conditional rule for `$group` nested entry arrays.
    let group_branch = ConfigValue::object(vec![
        (
            "if".to_owned(),
            ConfigValue::object(vec![
                (
                    "properties".to_owned(),
                    ConfigValue::object(vec![(
                        "name".to_owned(),
                        ConfigValue::object(vec![(
                            "const".to_owned(),
                            ConfigValue::String(GROUP_NAME.to_owned()),
                        )]),
                    )]),
                ),
                (
                    "required".to_owned(),
                    ConfigValue::Array(vec![ConfigValue::String("name".to_owned())]),
                ),
            ]),
        ),
        (
            "then".to_owned(),
            ConfigValue::object(vec![(
                "properties".to_owned(),
                ConfigValue::object(vec![(
                    "config".to_owned(),
                    ConfigValue::object(vec![(
                        "$ref".to_owned(),
                        ConfigValue::String("#".to_owned()),
                    )]),
                )]),
            )]),
        ),
    ]);
    all_of.push(group_branch);

    // Deterministic conditional rules for every built-in `@cordisjs/*` service.
    for service_name in service_names {
        let Some(plugin_schema) = builtin_plugin_schema(service_name) else {
            continue;
        };
        let subschema = ConfigValue::object(strip_schema_keyword(plugin_schema.to_json_schema()));
        let null_schema = ConfigValue::object(vec![(
            "type".to_owned(),
            ConfigValue::String("null".to_owned()),
        )]);
        let branch = ConfigValue::object(vec![
            (
                "if".to_owned(),
                ConfigValue::object(vec![
                    (
                        "properties".to_owned(),
                        ConfigValue::object(vec![(
                            "name".to_owned(),
                            ConfigValue::object(vec![(
                                "const".to_owned(),
                                ConfigValue::String(service_name.to_owned()),
                            )]),
                        )]),
                    ),
                    (
                        "required".to_owned(),
                        ConfigValue::Array(vec![ConfigValue::String("name".to_owned())]),
                    ),
                ]),
            ),
            (
                "then".to_owned(),
                ConfigValue::object(vec![(
                    "properties".to_owned(),
                    ConfigValue::object(vec![(
                        "config".to_owned(),
                        ConfigValue::object(vec![(
                            "anyOf".to_owned(),
                            ConfigValue::Array(vec![subschema, null_schema]),
                        )]),
                    )]),
                )]),
            ),
        ]);
        all_of.push(branch);
    }

    item_entries.push(("allOf".to_owned(), ConfigValue::Array(all_of)));

    let root_doc = ConfigValue::object(vec![
        (
            "$schema".to_owned(),
            ConfigValue::String(JSON_SCHEMA_DRAFT_2020_12.to_owned()),
        ),
        (
            "title".to_owned(),
            ConfigValue::String("Cordis Configuration".to_owned()),
        ),
        (
            "description".to_owned(),
            ConfigValue::String(
                "Draft 2020-12 JSON Schema for cordis.yml plugin and service entries.".to_owned(),
            ),
        ),
        ("type".to_owned(), ConfigValue::String("array".to_owned())),
        ("items".to_owned(), ConfigValue::object(item_entries)),
    ]);

    Ok(dump_json(&root_doc))
}

#[cfg(target_arch = "wasm32")]
fn validate_inline_wasm_config_schema_wasm32(
    entry_path: &str,
    specifier: &str,
    entry: &ConfigValue,
    diagnostics: &mut Vec<CheckDiagnostic>,
) {
    let Some(schema_val) = entry.get("config_schema").map(unwrap_raw_config_value) else {
        return;
    };
    if matches!(schema_val, ConfigValue::Null) {
        return;
    }
    let Some(entries) = schema_val.as_object() else {
        diagnostics.push(CheckDiagnostic {
            kind: CheckDiagnosticKind::Schema,
            message: format!(
                "{entry_path}.config_schema: wasm plugin `{specifier}` `config_schema` must be an object"
            ),
            line: None,
            column: None,
        });
        return;
    };

    let mut strict = true;
    let mut fields_source = entries;
    let has_fields_key = entries.iter().any(|(k, _)| k == "fields");
    for (k, v) in entries {
        if k == "strict" {
            match unwrap_raw_config_value(v) {
                ConfigValue::Bool(b) => strict = *b,
                ConfigValue::Null => {}
                other => {
                    diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::Schema,
                        message: format!(
                            "{entry_path}.config_schema.strict: expected boolean, got {}",
                            other.kind()
                        ),
                        line: None,
                        column: None,
                    });
                    return;
                }
            }
        } else if has_fields_key && k == "fields" {
            match unwrap_raw_config_value(v).as_object() {
                Some(inner) => fields_source = inner,
                None => {
                    diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::Schema,
                        message: format!("{entry_path}.config_schema.fields: expected an object"),
                        line: None,
                        column: None,
                    });
                    return;
                }
            }
        }
    }

    let mut builder = if strict {
        SchemaType::object()
    } else {
        SchemaType::object().lenient()
    };
    for (field_name, field_spec) in fields_source {
        if !has_fields_key && field_name == "strict" {
            continue;
        }
        let (ty_str, required) = match unwrap_raw_config_value(field_spec) {
            ConfigValue::String(s) => (s.as_str(), false),
            ConfigValue::Object(_) => {
                let Some(t) = field_spec
                    .get("type")
                    .and_then(|v| unwrap_raw_config_value(v).as_str())
                else {
                    diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::Schema,
                        message: format!(
                            "{entry_path}.config_schema.{field_name}: requires a `type` string"
                        ),
                        line: None,
                        column: None,
                    });
                    return;
                };
                let req = field_spec
                    .get("required")
                    .and_then(|v| match unwrap_raw_config_value(v) {
                        ConfigValue::Bool(b) => Some(*b),
                        _ => None,
                    })
                    .unwrap_or(false);
                (t, req)
            }
            other => {
                diagnostics.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::Schema,
                    message: format!(
                        "{entry_path}.config_schema.{field_name}: expected type string or object, got {}",
                        other.kind()
                    ),
                    line: None,
                    column: None,
                });
                return;
            }
        };
        let field_schema = match ty_str {
            "string" => schema_string(),
            "boolean" | "bool" => SchemaType::Boolean,
            "integer" | "int" => SchemaType::Number {
                min: None,
                max: None,
                integer: true,
            },
            "number" | "float" => SchemaType::Number {
                min: None,
                max: None,
                integer: false,
            },
            "array" => SchemaType::Array {
                items: Box::new(SchemaType::Any),
                max_items: None,
            },
            "object" => SchemaType::object().lenient().build(),
            "any" => SchemaType::Any,
            unknown => {
                diagnostics.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::Schema,
                    message: format!(
                        "{entry_path}.config_schema.{field_name}: unknown type \"{unknown}\""
                    ),
                    line: None,
                    column: None,
                });
                return;
            }
        };
        let final_schema = if required {
            field_schema
        } else {
            schema_optional(field_schema)
        };
        builder = builder.field(field_name, final_schema, required);
    }

    let obj_schema = builder.build();
    let cfg_val = entry
        .get("config")
        .map(unwrap_raw_config_value)
        .filter(|v| !matches!(v, ConfigValue::Null));
    let empty_obj = ConfigValue::Object(Default::default());
    let target = cfg_val.unwrap_or(&empty_obj);
    if let Err(errors) = obj_schema.validate_all_at(target, &format!("{entry_path}.config")) {
        for err in errors {
            diagnostics.push(CheckDiagnostic {
                kind: CheckDiagnosticKind::Schema,
                message: err.to_string(),
                line: None,
                column: None,
            });
        }
    }
}

pub(super) fn validate_root_entries(
    items: &[ConfigValue],
    prefix: &str,
    diagnostics: &mut Vec<CheckDiagnostic>,
) {
    let entry_schema = root_entry_schema();
    for (idx, item) in items.iter().enumerate() {
        let entry_path = format!("{prefix}[{idx}]");
        let raw_item = unwrap_raw_config_value(item);

        // Validate root entry object shape (`id`, `name`, `disabled`, `config`, `config_schema`, etc.).
        if let Err(errors) = entry_schema.validate_all_at(raw_item, &entry_path) {
            for err in errors {
                diagnostics.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::Schema,
                    message: err.to_string(),
                    line: None,
                    column: None,
                });
            }
        }

        let Some(name) = raw_item.spec_name() else {
            continue;
        };

        if name == GROUP_NAME {
            if let Some(cfg) = raw_item.get("config").map(unwrap_raw_config_value)
                && let ConfigValue::Array(nested) = cfg
            {
                validate_root_entries(nested, &format!("{entry_path}.config"), diagnostics);
            }
            continue;
        }

        // Coordinate cleanly with existing `ServiceConfig` validation for `@cordisjs/server`
        // and `@cordisjs/http` so there are no duplicate or conflicting errors.
        if !matches!(name, "@cordisjs/server" | "@cordisjs/http")
            && let Some(plugin_schema) = builtin_plugin_schema(name)
            && let Some(cfg) = raw_item.get("config").map(unwrap_raw_config_value)
            && !matches!(cfg, ConfigValue::Null)
            && let Err(errors) = plugin_schema.validate_all_at(cfg, &format!("{entry_path}.config"))
        {
            for err in errors {
                diagnostics.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::Schema,
                    message: format!("{name}: {err}"),
                    line: None,
                    column: None,
                });
            }
        }

        // Validate declarative `.wasm` plugin entries with inline `config_schema`.
        if validate_wasm_plugin_path(name).is_ok() && raw_item.get("config_schema").is_some() {
            #[cfg(not(target_arch = "wasm32"))]
            {
                match cordis_include::parse_decl_wasm_manifest(raw_item) {
                    Ok(manifest) => {
                        if let Some(ref wasm_schema) = manifest.config_schema
                            && let Err(err) = cordis_include::validate_decl_wasm_config(
                                name,
                                raw_item.get("config"),
                                wasm_schema,
                            )
                        {
                            diagnostics.push(CheckDiagnostic {
                                kind: CheckDiagnosticKind::Schema,
                                message: format!("{entry_path}.config: {err}"),
                                line: None,
                                column: None,
                            });
                        }
                    }
                    Err(err) => {
                        diagnostics.push(CheckDiagnostic {
                            kind: CheckDiagnosticKind::Schema,
                            message: format!("{entry_path}.config_schema: {err}"),
                            line: None,
                            column: None,
                        });
                    }
                }
            }
            #[cfg(target_arch = "wasm32")]
            {
                validate_inline_wasm_config_schema_wasm32(&entry_path, name, raw_item, diagnostics);
            }
        }
    }
}
