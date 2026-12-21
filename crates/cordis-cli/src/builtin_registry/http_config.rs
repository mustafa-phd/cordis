use std::path::PathBuf;
use std::sync::Arc;

use cordis_config_core::ConfigValue;
use cordis_core::{Component, CoreError, EffectOutput};
use cordis_http::{Http, HttpConfig, RedirectMode, RetryConfig, validate_http_config};
use cordis_include::ComponentMap;
use cordis_wasm_host::SERVICE_HTTP;

use super::config_parsers::{
    parse_bool_strict, parse_string_list_strict, parse_string_strict, parse_u16_strict,
    parse_u64_strict, parse_usize_strict, unwrap_decl_config, unwrap_raw_value,
};
use super::wasm_bridges::{LateBindingHttpBridge, build_cli_http_rpc_service};

fn parse_retry_config(value: &ConfigValue, field: &str) -> Result<Option<RetryConfig>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Null | ConfigValue::Bool(false) => Ok(None),
        ConfigValue::Object(entries) => {
            let mut retry = RetryConfig::default();
            for (k, v) in entries {
                let sub = format!("{field}.{k}");
                match k.as_str() {
                    "max_retries" | "maxRetries" => {
                        let raw = parse_u64_strict(v, &sub)?;
                        retry.max_retries =
                            Some(u32::try_from(raw).map_err(|_| {
                                CoreError::custom(format!("{sub}: value exceeds u32"))
                            })?);
                    }
                    "delay" => retry.delay = Some(parse_u64_strict(v, &sub)?),
                    "max_delay" | "maxDelay" => retry.max_delay = Some(parse_u64_strict(v, &sub)?),
                    "backoff_factor" | "backoffFactor" => {
                        let factor = match unwrap_raw_value(v) {
                            ConfigValue::Float(f) if f.is_finite() && *f > 0.0 => *f,
                            ConfigValue::Int(n) if *n > 0 => *n as f64,
                            _ => {
                                return Err(CoreError::custom(format!(
                                    "{sub}: expected a positive finite number"
                                )));
                            }
                        };
                        retry.backoff_factor = Some(factor);
                    }
                    "jitter" => retry.jitter = Some(parse_bool_strict(v, &sub)?),
                    "methods" => retry.methods = Some(parse_string_list_strict(v, &sub)?),
                    "status_codes" | "statusCodes" => match unwrap_raw_value(v) {
                        ConfigValue::Array(items) => {
                            let mut codes = Vec::with_capacity(items.len());
                            for (idx, item) in items.iter().enumerate() {
                                codes.push(parse_u16_strict(item, &format!("{sub}[{idx}]"))?);
                            }
                            retry.status_codes = Some(codes);
                        }
                        _ => {
                            return Err(CoreError::custom(format!(
                                "{sub}: expected an array of HTTP status codes"
                            )));
                        }
                    },
                    unknown => {
                        return Err(CoreError::custom(format!(
                            "{field}: unknown configuration key `{unknown}`"
                        )));
                    }
                }
            }
            Ok(Some(retry))
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a retry configuration object, null, or false"
        ))),
    }
}

/// Parses and validates a raw `@cordisjs/http` configuration object supporting all
/// [`HttpConfig`] fields in both `snake_case` and `camelCase`.
pub fn parse_http_config_value(raw: &ConfigValue) -> Result<HttpConfig, CoreError> {
    let mut cfg = HttpConfig::default();
    let raw = unwrap_raw_value(raw);
    if matches!(raw, ConfigValue::Null) {
        return Ok(cfg);
    }
    let Some(entries) = raw.as_object() else {
        return Err(CoreError::custom(
            "@cordisjs/http config must be a mapping object",
        ));
    };

    for (k, v) in entries {
        match k.as_str() {
            "base_url" | "baseUrl" => {
                cfg.base_url = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_string_strict(v, k)?)
                };
            }
            "headers" => match unwrap_raw_value(v) {
                ConfigValue::Null => {}
                ConfigValue::Object(hdrs) => {
                    for (hk, hv) in hdrs {
                        match unwrap_raw_value(hv) {
                            ConfigValue::Null => cfg.headers.insert(hk.clone(), None),
                            ConfigValue::String(s) => {
                                cfg.headers.insert(hk.clone(), Some(s.clone()))
                            }
                            ConfigValue::Array(vals) => {
                                for (idx, item) in vals.iter().enumerate() {
                                    let s =
                                        parse_string_strict(item, &format!("headers.{hk}[{idx}]"))?;
                                    cfg.headers.push_append(hk.clone(), s);
                                }
                            }
                            _ => {
                                return Err(CoreError::custom(format!(
                                    "headers.{hk}: expected a string, array of strings, or null"
                                )));
                            }
                        }
                    }
                }
                _ => {
                    return Err(CoreError::custom(
                        "headers: expected an object mapping header names to values",
                    ));
                }
            },
            "timeout" => {
                cfg.timeout = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "connect_timeout" | "connectTimeout" => {
                cfg.connect_timeout = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "headers_timeout" | "headersTimeout" => {
                cfg.headers_timeout = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "body_timeout" | "bodyTimeout" => {
                cfg.body_timeout = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "redirect" => {
                cfg.redirect = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    let s = parse_string_strict(v, k)?;
                    let trimmed = s.trim();
                    let mode = if trimmed.eq_ignore_ascii_case("follow") {
                        RedirectMode::Follow
                    } else if trimmed.eq_ignore_ascii_case("manual") {
                        RedirectMode::Manual
                    } else if trimmed.eq_ignore_ascii_case("error") {
                        RedirectMode::Error
                    } else {
                        return Err(CoreError::custom(
                            "redirect: expected one of \"follow\", \"manual\", or \"error\"",
                        ));
                    };
                    Some(mode)
                };
            }
            "max_redirects" | "maxRedirects" => {
                cfg.max_redirects = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_usize_strict(v, k)?)
                };
            }
            "keep_alive" | "keepAlive" => {
                cfg.keep_alive = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_bool_strict(v, k)?)
                };
            }
            "proxy_agent" | "proxyAgent" => {
                cfg.proxy_agent = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_string_strict(v, k)?)
                };
            }
            "no_proxy" | "noProxy" => {
                cfg.no_proxy = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_string_list_strict(v, k)?)
                };
            }
            "retry" => cfg.retry = parse_retry_config(v, k)?,
            unknown => {
                return Err(CoreError::custom(format!(
                    "@cordisjs/http: unknown configuration key `{unknown}`"
                )));
            }
        }
    }

    validate_http_config(&cfg)
        .map_err(|err| CoreError::custom(format!("@cordisjs/http invalid config: {err}")))?;
    Ok(cfg)
}

pub(super) fn register_http_component(
    map: &ComponentMap,
    _base_dir: Option<PathBuf>,
    allow_loopback_http: bool,
    http_bridge: LateBindingHttpBridge,
) {
    let comp = Component::with_config::<ConfigValue, _>(move |ctx, decl| {
        let cfg = match unwrap_decl_config(&decl) {
            Some(raw) => parse_http_config_value(raw)?,
            None => HttpConfig::default(),
        };
        let http = Http::register(&ctx, cfg)?;
        let active_rpc = Arc::new(build_cli_http_rpc_service(
            Arc::new(http),
            allow_loopback_http,
        ));
        let generation = http_bridge.set_active(active_rpc);
        if ctx
            .get_named::<cordis_wasm_host::WasmRpcService>(SERVICE_HTTP)
            .is_none()
            && let Err(err) =
                ctx.provide_named(SERVICE_HTTP, Arc::new(http_bridge.as_rpc_service()))
        {
            http_bridge.clear_active_if(generation);
            return Err(err);
        }
        let bridge_for_dispose = http_bridge.clone();
        Ok(EffectOutput::sync(move || {
            bridge_for_dispose.clear_active_if(generation);
            Ok(())
        }))
    })
    .with_name("@cordisjs/http");
    map.register("@cordisjs/http", comp);
}
