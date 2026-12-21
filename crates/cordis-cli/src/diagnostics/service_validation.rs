use cordis_config_core::{ConfigValue, GROUP_NAME};

use super::check::{CheckDiagnostic, CheckDiagnosticKind};

/// Strips an optional `:instance` suffix from a plugin map key (e.g. `@cordisjs/server:main`).
pub(super) fn strip_plugin_instance_suffix(key: &str) -> &str {
    key.split_once(':').map_or(key, |(base, _)| base).trim()
}

fn validate_single_service_config(
    specifier: &str,
    config: &ConfigValue,
    #[cfg(not(target_arch = "wasm32"))] base_dir: Option<&std::path::Path>,
    diagnostics: &mut Vec<CheckDiagnostic>,
) {
    match specifier {
        "@cordisjs/server" => {
            #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
            {
                if let Err(err) =
                    crate::builtin_registry::parse_server_config_value(config, base_dir)
                {
                    diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::ServiceConfig,
                        message: err.to_string(),
                        line: None,
                        column: None,
                    });
                }
            }
            #[cfg(not(all(feature = "server", not(target_arch = "wasm32"))))]
            {
                #[cfg(not(target_arch = "wasm32"))]
                let _ = base_dir;
                validate_server_keys_fallback(config, diagnostics);
            }
        }
        "@cordisjs/http" => {
            #[cfg(all(feature = "http", not(target_arch = "wasm32")))]
            {
                if let Err(err) = crate::builtin_registry::parse_http_config_value(config) {
                    diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::ServiceConfig,
                        message: err.to_string(),
                        line: None,
                        column: None,
                    });
                }
            }
            #[cfg(not(all(feature = "http", not(target_arch = "wasm32"))))]
            {
                validate_http_keys_fallback(config, diagnostics);
            }
        }
        _ => {}
    }
}

#[cfg(not(all(feature = "server", not(target_arch = "wasm32"))))]
fn validate_server_keys_fallback(config: &ConfigValue, diagnostics: &mut Vec<CheckDiagnostic>) {
    let raw = match config {
        ConfigValue::RawValue(inner) => inner.as_ref(),
        other => other,
    };
    if matches!(raw, ConfigValue::Null) {
        return;
    }
    let Some(entries) = raw.as_object() else {
        diagnostics.push(CheckDiagnostic {
            kind: CheckDiagnosticKind::ServiceConfig,
            message: "@cordisjs/server config must be a mapping object".to_string(),
            line: None,
            column: None,
        });
        return;
    };
    for (k, _) in entries {
        match k.as_str() {
            "host"
            | "port"
            | "max_port"
            | "maxPort"
            | "public_url"
            | "publicUrl"
            | "selfUrl"
            | "body_limit"
            | "bodyLimit"
            | "force_close_connections"
            | "forceCloseConnections"
            | "return_503_on_closing"
            | "return503OnClosing"
            | "close_timeout_ms"
            | "closeTimeoutMs"
            | "workers"
            | "compression"
            | "request_id_header"
            | "requestIdHeader"
            | "max_payload"
            | "maxPayload"
            | "heartbeat_interval_ms"
            | "heartbeatIntervalMs"
            | "heartbeat_timeout_ms"
            | "heartbeatTimeoutMs"
            | "keep_alive_ms"
            | "keepAliveMs"
            | "client_request_timeout_ms"
            | "clientRequestTimeoutMs"
            | "request_timeout_ms"
            | "requestTimeoutMs"
            | "max_connections"
            | "maxConnections"
            | "max_header_bytes"
            | "maxHeaderBytes"
            | "security_headers"
            | "securityHeaders"
            | "health"
            | "error_format"
            | "errorFormat"
            | "tls" => {}
            unknown => diagnostics.push(CheckDiagnostic {
                kind: CheckDiagnosticKind::ServiceConfig,
                message: format!("@cordisjs/server: unknown configuration key `{unknown}`"),
                line: None,
                column: None,
            }),
        }
    }
}

#[cfg(not(all(feature = "http", not(target_arch = "wasm32"))))]
fn validate_http_keys_fallback(config: &ConfigValue, diagnostics: &mut Vec<CheckDiagnostic>) {
    let raw = match config {
        ConfigValue::RawValue(inner) => inner.as_ref(),
        other => other,
    };
    if matches!(raw, ConfigValue::Null) {
        return;
    }
    let Some(entries) = raw.as_object() else {
        diagnostics.push(CheckDiagnostic {
            kind: CheckDiagnosticKind::ServiceConfig,
            message: "@cordisjs/http config must be a mapping object".to_string(),
            line: None,
            column: None,
        });
        return;
    };
    for (k, _) in entries {
        match k.as_str() {
            "base_url" | "baseUrl" | "headers" | "timeout" | "connect_timeout"
            | "connectTimeout" | "headers_timeout" | "headersTimeout" | "body_timeout"
            | "bodyTimeout" | "redirect" | "max_redirects" | "maxRedirects" | "keep_alive"
            | "keepAlive" | "proxy_agent" | "proxyAgent" | "no_proxy" | "noProxy" | "retry" => {}
            unknown => diagnostics.push(CheckDiagnostic {
                kind: CheckDiagnosticKind::ServiceConfig,
                message: format!("@cordisjs/http: unknown configuration key `{unknown}`"),
                line: None,
                column: None,
            }),
        }
    }
}

pub(super) fn validate_builtin_service_configs(
    value: &ConfigValue,
    #[cfg(not(target_arch = "wasm32"))] base_dir: Option<&std::path::Path>,
    diagnostics: &mut Vec<CheckDiagnostic>,
) {
    match value {
        ConfigValue::RawValue(inner) => {
            validate_builtin_service_configs(
                inner,
                #[cfg(not(target_arch = "wasm32"))]
                base_dir,
                diagnostics,
            );
        }
        ConfigValue::Array(items) => {
            for item in items {
                validate_builtin_service_configs(
                    item,
                    #[cfg(not(target_arch = "wasm32"))]
                    base_dir,
                    diagnostics,
                );
            }
        }
        ConfigValue::Object(entries) => {
            if let Some(name) = value.spec_name() {
                if name == GROUP_NAME {
                    if let Some(cfg) = value.get("config") {
                        validate_builtin_service_configs(
                            cfg,
                            #[cfg(not(target_arch = "wasm32"))]
                            base_dir,
                            diagnostics,
                        );
                    }
                    return;
                }
                if matches!(name, "@cordisjs/server" | "@cordisjs/http")
                    && let Some(cfg) = value.get("config")
                {
                    validate_single_service_config(
                        name,
                        cfg,
                        #[cfg(not(target_arch = "wasm32"))]
                        base_dir,
                        diagnostics,
                    );
                }
            }

            for (key, val) in entries {
                if key == "plugins" {
                    match val {
                        ConfigValue::Array(_) | ConfigValue::RawValue(_) => {
                            validate_builtin_service_configs(
                                val,
                                #[cfg(not(target_arch = "wasm32"))]
                                base_dir,
                                diagnostics,
                            );
                        }
                        ConfigValue::Object(plugin_map) => {
                            for (plugin_key, plugin_val) in plugin_map {
                                let base = strip_plugin_instance_suffix(plugin_key);
                                if matches!(base, "@cordisjs/server" | "@cordisjs/http") {
                                    validate_single_service_config(
                                        base,
                                        plugin_val,
                                        #[cfg(not(target_arch = "wasm32"))]
                                        base_dir,
                                        diagnostics,
                                    );
                                } else {
                                    validate_builtin_service_configs(
                                        plugin_val,
                                        #[cfg(not(target_arch = "wasm32"))]
                                        base_dir,
                                        diagnostics,
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }
}
