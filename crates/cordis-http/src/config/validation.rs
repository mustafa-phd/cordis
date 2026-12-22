use std::fmt;

use cordis_spec::{ConfigValue, SchemaError, SchemaType};
use serde::{Deserialize, Serialize};

use super::types::{HttpConfig, RedirectMode, RetryConfig};

/// Schema validation error for [`HttpConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigValidationError {
    pub field: String,
    pub message: String,
}

impl fmt::Display for ConfigValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid config field `{}`: {}", self.field, self.message)
    }
}

impl std::error::Error for ConfigValidationError {}

/// Validates an [`HttpConfig`] against the static/instance schema constraints.
pub fn validate_http_config(config: &HttpConfig) -> Result<(), ConfigValidationError> {
    if let Some(ref retry) = config.retry
        && let Some(factor) = retry.backoff_factor
        && (!factor.is_finite() || factor < 1.0)
    {
        return Err(ConfigValidationError {
            field: "retry.backoffFactor".to_owned(),
            message: "backoffFactor must be a finite number >= 1".to_owned(),
        });
    }
    if let Some(ref no_proxy) = config.no_proxy {
        for entry in no_proxy {
            if entry.is_empty() {
                return Err(ConfigValidationError {
                    field: "noProxy".to_owned(),
                    message: "noProxy entries must be non-empty strings".to_owned(),
                });
            }
        }
    }
    if let Some(ref tls) = config.tls {
        for pem in &tls.custom_ca_certs_pem {
            if pem.is_empty() {
                return Err(ConfigValidationError {
                    field: "tls".to_owned(),
                    message: "custom CA PEM entry must not be empty".to_owned(),
                });
            }
        }
        for der in &tls.custom_ca_certs_der {
            if der.is_empty() {
                return Err(ConfigValidationError {
                    field: "tls".to_owned(),
                    message: "custom CA DER entry must not be empty".to_owned(),
                });
            }
        }
        if let Some(ref identity) = tls.client_identity {
            match identity {
                crate::tls::ClientIdentity::Pem {
                    cert_chain_pem,
                    private_key_pem,
                } => {
                    if cert_chain_pem.is_empty() {
                        return Err(ConfigValidationError {
                            field: "tls.clientIdentity".to_owned(),
                            message: "client PEM certificate chain must not be empty".to_owned(),
                        });
                    }
                    if private_key_pem.is_empty() {
                        return Err(ConfigValidationError {
                            field: "tls.clientIdentity".to_owned(),
                            message: "client PEM private key must not be empty".to_owned(),
                        });
                    }
                }
                crate::tls::ClientIdentity::PemBundle { pem } => {
                    if pem.is_empty() {
                        return Err(ConfigValidationError {
                            field: "tls.clientIdentity".to_owned(),
                            message: "client PEM bundle must not be empty".to_owned(),
                        });
                    }
                }
                crate::tls::ClientIdentity::Der {
                    cert_chain_der,
                    private_key_der,
                } => {
                    if cert_chain_der.is_empty() {
                        return Err(ConfigValidationError {
                            field: "tls.clientIdentity".to_owned(),
                            message: "client DER certificate chain must not be empty".to_owned(),
                        });
                    }
                    if cert_chain_der.iter().any(Vec::is_empty) {
                        return Err(ConfigValidationError {
                            field: "tls.clientIdentity".to_owned(),
                            message: "client DER certificate entry must not be empty".to_owned(),
                        });
                    }
                    if private_key_der.is_empty() {
                        return Err(ConfigValidationError {
                            field: "tls.clientIdentity".to_owned(),
                            message: "client DER private key must not be empty".to_owned(),
                        });
                    }
                }
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        crate::tls::build_rustls_client_config(tls, vec![b"http/1.1".to_vec()]).map_err(|e| {
            ConfigValidationError {
                field: "tls".to_owned(),
                message: e.to_string(),
            }
        })?;
    }
    Ok(())
}

/// Returns the declarative [`SchemaType`] describing [`HttpConfig`] (matching
/// `Http.Config` and `ctx.std.http.Config` schemas).
pub fn http_config_schema(allow_base_url: bool) -> SchemaType {
    let string_schema = || SchemaType::String {
        min_len: None,
        max_len: None,
        one_of: None,
    };
    let non_empty_string_schema = || SchemaType::String {
        min_len: Some(1),
        max_len: None,
        one_of: None,
    };
    let natural_u64_schema = || SchemaType::Number {
        min: Some(0.0),
        max: Some(u64::MAX as f64),
        integer: true,
    };

    let retry_schema = SchemaType::object()
        .field(
            "maxRetries",
            SchemaType::Number {
                min: Some(0.0),
                max: Some(u32::MAX as f64),
                integer: true,
            },
            false,
        )
        .field("delay", natural_u64_schema(), false)
        .field("maxDelay", natural_u64_schema(), false)
        .field(
            "backoffFactor",
            SchemaType::Number {
                min: Some(1.0),
                max: None,
                integer: false,
            },
            false,
        )
        .field("jitter", SchemaType::Boolean, false)
        .field(
            "methods",
            SchemaType::Array {
                items: Box::new(string_schema()),
                max_items: None,
            },
            false,
        )
        .field(
            "statusCodes",
            SchemaType::Array {
                items: Box::new(SchemaType::Number {
                    min: Some(0.0),
                    max: Some(u16::MAX as f64),
                    integer: true,
                }),
                max_items: None,
            },
            false,
        )
        .lenient()
        .build();

    let mut builder = SchemaType::object();
    if allow_base_url {
        builder = builder.field("baseUrl", string_schema(), false);
    }
    builder
        .field(
            "headers",
            SchemaType::Map {
                values: Box::new(string_schema()),
            },
            false,
        )
        .field("timeout", natural_u64_schema(), false)
        .field("connectTimeout", natural_u64_schema(), false)
        .field("headersTimeout", natural_u64_schema(), false)
        .field("bodyTimeout", natural_u64_schema(), false)
        .field(
            "redirect",
            SchemaType::String {
                min_len: None,
                max_len: None,
                one_of: Some(vec![
                    "follow".to_owned(),
                    "manual".to_owned(),
                    "error".to_owned(),
                ]),
            },
            false,
        )
        .field(
            "maxRedirects",
            SchemaType::Number {
                min: Some(0.0),
                max: Some(usize::MAX as f64),
                integer: true,
            },
            false,
        )
        .field(
            "maxBodyBytes",
            SchemaType::Number {
                min: Some(0.0),
                max: Some(usize::MAX as f64),
                integer: true,
            },
            false,
        )
        .field(
            "maxSseEventBytes",
            SchemaType::Number {
                min: Some(0.0),
                max: Some(usize::MAX as f64),
                integer: true,
            },
            false,
        )
        .field("autoDecompress", SchemaType::Boolean, false)
        .field(
            "maxDecompressionRatio",
            SchemaType::Number {
                min: Some(0.0),
                max: Some(usize::MAX as f64),
                integer: true,
            },
            false,
        )
        .field("keepAlive", SchemaType::Boolean, false)
        .field("proxyAgent", string_schema(), false)
        .field(
            "noProxy",
            SchemaType::Array {
                items: Box::new(non_empty_string_schema()),
                max_items: None,
            },
            false,
        )
        .field(
            "retry",
            SchemaType::Optional {
                inner: Box::new(retry_schema),
            },
            false,
        )
        .lenient()
        .build()
}

fn schema_error_to_config_error(err: SchemaError) -> ConfigValidationError {
    let field = if err.path == "$" {
        "<root>".to_owned()
    } else {
        err.path.strip_prefix("$.").unwrap_or(&err.path).to_owned()
    };
    ConfigValidationError {
        field,
        message: err.message,
    }
}

/// Validates raw config values (matching `Http.Config` and `ctx.std.http.Config` schemas)
/// against [`http_config_schema`] and materializes an [`HttpConfig`].
pub fn validate_raw_config_json(
    value: &ConfigValue,
    allow_base_url: bool,
) -> Result<HttpConfig, ConfigValidationError> {
    http_config_schema(allow_base_url)
        .validate(value)
        .map_err(schema_error_to_config_error)?;

    let mut cfg = HttpConfig::default();

    if allow_base_url && let Some(s) = value.get("baseUrl").and_then(ConfigValue::as_str) {
        cfg.base_url = Some(s.to_owned());
    }

    if let Some(entries) = value.get("headers").and_then(ConfigValue::as_object) {
        for (k, val) in entries {
            if let Some(s) = val.as_str() {
                cfg.headers.insert(k.clone(), Some(s.to_owned()));
            }
        }
    }

    if let Some(v) = value.get("timeout") {
        cfg.timeout = Some(parse_natural_u64(v, "timeout")?);
    }

    if let Some(v) = value.get("connectTimeout") {
        cfg.connect_timeout = Some(parse_natural_u64(v, "connectTimeout")?);
    }

    if let Some(v) = value.get("headersTimeout") {
        cfg.headers_timeout = Some(parse_natural_u64(v, "headersTimeout")?);
    }

    if let Some(v) = value.get("bodyTimeout") {
        cfg.body_timeout = Some(parse_natural_u64(v, "bodyTimeout")?);
    }

    if let Some(v) = value.get("redirect") {
        let mode = match v.as_str() {
            Some("follow") => RedirectMode::Follow,
            Some("manual") => RedirectMode::Manual,
            Some("error") => RedirectMode::Error,
            _ => {
                return Err(ConfigValidationError {
                    field: "redirect".to_owned(),
                    message: "expected one of \"follow\", \"manual\", \"error\"".to_owned(),
                });
            }
        };
        cfg.redirect = Some(mode);
    }

    if let Some(v) = value.get("maxRedirects") {
        let raw = parse_natural_u64(v, "maxRedirects")?;
        let max_redirects = usize::try_from(raw).map_err(|_| ConfigValidationError {
            field: "maxRedirects".to_owned(),
            message: "maxRedirects exceeds supported range".to_owned(),
        })?;
        cfg.max_redirects = Some(max_redirects);
    }

    if let Some(v) = value.get("maxBodyBytes") {
        let raw = parse_natural_u64(v, "maxBodyBytes")?;
        let max_body_bytes = usize::try_from(raw).map_err(|_| ConfigValidationError {
            field: "maxBodyBytes".to_owned(),
            message: "maxBodyBytes exceeds supported range".to_owned(),
        })?;
        cfg.max_body_bytes = Some(max_body_bytes);
    }

    if let Some(v) = value.get("maxSseEventBytes") {
        let raw = parse_natural_u64(v, "maxSseEventBytes")?;
        let max_sse_event_bytes = usize::try_from(raw).map_err(|_| ConfigValidationError {
            field: "maxSseEventBytes".to_owned(),
            message: "maxSseEventBytes exceeds supported range".to_owned(),
        })?;
        cfg.max_sse_event_bytes = Some(max_sse_event_bytes);
    }

    if let Some(ConfigValue::Bool(b)) = value.get("autoDecompress") {
        cfg.auto_decompress = Some(*b);
    }

    if let Some(v) = value.get("maxDecompressionRatio") {
        let raw = parse_natural_u64(v, "maxDecompressionRatio")?;
        let max_ratio = usize::try_from(raw).map_err(|_| ConfigValidationError {
            field: "maxDecompressionRatio".to_owned(),
            message: "maxDecompressionRatio exceeds supported range".to_owned(),
        })?;
        cfg.max_decompression_ratio = Some(max_ratio);
    }

    if let Some(ConfigValue::Bool(b)) = value.get("keepAlive") {
        cfg.keep_alive = Some(*b);
    }

    if let Some(s) = value.get("proxyAgent").and_then(ConfigValue::as_str) {
        cfg.proxy_agent = Some(s.to_owned());
    }

    if let Some(arr) = value.get("noProxy").and_then(ConfigValue::as_array) {
        let out = arr
            .iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect();
        cfg.no_proxy = Some(out);
        cfg.precompile_no_proxy();
    }

    if let Some(v) = value.get("retry")
        && !matches!(v, ConfigValue::Null)
    {
        let mut retry = RetryConfig::default();
        if let Some(mr) = v.get("maxRetries") {
            retry.max_retries = Some(parse_natural_u64(mr, "retry.maxRetries")? as u32);
        }
        if let Some(d) = v.get("delay") {
            retry.delay = Some(parse_natural_u64(d, "retry.delay")?);
        }
        if let Some(md) = v.get("maxDelay") {
            retry.max_delay = Some(parse_natural_u64(md, "retry.maxDelay")?);
        }
        if let Some(bf) = v.get("backoffFactor") {
            retry.backoff_factor = Some(parse_finite_f64(bf, "retry.backoffFactor")?);
        }
        if let Some(ConfigValue::Bool(j)) = v.get("jitter") {
            retry.jitter = Some(*j);
        }
        if let Some(arr) = v.get("methods").and_then(ConfigValue::as_array) {
            retry.methods = Some(
                arr.iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect(),
            );
        }
        if let Some(arr) = v.get("statusCodes").and_then(ConfigValue::as_array) {
            let mut codes = Vec::with_capacity(arr.len());
            for item in arr {
                codes.push(parse_natural_u64(item, "retry.statusCodes")? as u16);
            }
            retry.status_codes = Some(codes);
        }
        cfg.retry = Some(retry);
    }

    validate_http_config(&cfg)?;
    Ok(cfg)
}

fn parse_natural_u64(v: &ConfigValue, field: &str) -> Result<u64, ConfigValidationError> {
    match v {
        ConfigValue::Int(i) if *i >= 0 => Ok(*i as u64),
        ConfigValue::Float(f)
            if f.is_finite() && *f >= 0.0 && f.fract() == 0.0 && *f <= u64::MAX as f64 =>
        {
            Ok(*f as u64)
        }
        _ => Err(ConfigValidationError {
            field: field.to_owned(),
            message: "expected non-negative integer".to_owned(),
        }),
    }
}

fn parse_finite_f64(v: &ConfigValue, field: &str) -> Result<f64, ConfigValidationError> {
    match v {
        ConfigValue::Int(i) => Ok(*i as f64),
        ConfigValue::Float(f) if f.is_finite() => Ok(*f),
        _ => Err(ConfigValidationError {
            field: field.to_owned(),
            message: "expected finite number".to_owned(),
        }),
    }
}
