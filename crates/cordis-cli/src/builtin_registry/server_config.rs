use std::path::{Path, PathBuf};

use cordis_config_core::ConfigValue;
use cordis_core::CoreError;
use cordis_server::{
    BodyLimit, CompressionConfig, CompressionEncoding, ErrorFormat, ForceCloseConnections,
    HealthProbeConfig, SecurityHeadersConfig, ServerConfig, ServerTlsConfig,
};

use super::config_parsers::{
    parse_bool_strict, parse_string_list_strict, parse_string_strict, parse_u16_strict,
    parse_u64_strict, parse_usize_strict, unwrap_decl_config, unwrap_raw_value,
};

fn parse_byte_vec_strict(value: &ConfigValue, field: &str) -> Result<Vec<u8>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let byte = parse_u64_strict(item, &format!("{field}[{idx}]"))?;
                let b = u8::try_from(byte).map_err(|_| {
                    CoreError::custom(format!("{field}[{idx}]: expected byte value (0..=255)"))
                })?;
                out.push(b);
            }
            Ok(out)
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected an array of bytes (0..=255)"
        ))),
    }
}

fn parse_pem_bytes_strict(value: &ConfigValue, field: &str) -> Result<Vec<u8>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::String(s) => Ok(s.as_bytes().to_vec()),
        ConfigValue::Array(_) => parse_byte_vec_strict(value, field),
        _ => Err(CoreError::custom(format!(
            "{field}: expected a PEM string or byte array"
        ))),
    }
}

fn resolve_tls_file_path(raw_path: &str, base_dir: Option<&Path>) -> PathBuf {
    let p = Path::new(raw_path);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(p)
    } else {
        p.to_path_buf()
    }
}

fn read_tls_material_file(
    raw_path: &str,
    base_dir: Option<&Path>,
    field: &str,
) -> Result<Vec<u8>, CoreError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(CoreError::custom(format!(
            "{field}: file path must not be empty"
        )));
    }
    let resolved = resolve_tls_file_path(trimmed, base_dir);
    std::fs::read(&resolved).map_err(|err| {
        CoreError::custom(format!(
            "{field}: failed to read TLS material from `{}`: {err}",
            resolved.display()
        ))
    })
}

fn parse_body_limit(value: &ConfigValue, field: &str) -> Result<BodyLimit, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Null => Ok(BodyLimit::Unlimited),
        ConfigValue::Int(_) | ConfigValue::Float(_) => {
            Ok(BodyLimit::from_bytes(parse_usize_strict(value, field)?))
        }
        ConfigValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.eq_ignore_ascii_case("unlimited")
                || trimmed.eq_ignore_ascii_case("none")
                || trimmed.eq_ignore_ascii_case("infinity")
            {
                Ok(BodyLimit::Unlimited)
            } else {
                Err(CoreError::custom(format!(
                    "{field}: expected a non-negative byte count or \"unlimited\""
                )))
            }
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a non-negative byte count, null, or \"unlimited\""
        ))),
    }
}

fn parse_force_close_connections(
    value: &ConfigValue,
    field: &str,
) -> Result<ForceCloseConnections, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Bool(true) => Ok(ForceCloseConnections::Force),
        ConfigValue::Bool(false) => Ok(ForceCloseConnections::Wait),
        ConfigValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.eq_ignore_ascii_case("idle") {
                Ok(ForceCloseConnections::Idle)
            } else if trimmed.eq_ignore_ascii_case("force") {
                Ok(ForceCloseConnections::Force)
            } else if trimmed.eq_ignore_ascii_case("wait") {
                Ok(ForceCloseConnections::Wait)
            } else {
                Err(CoreError::custom(format!(
                    "{field}: expected \"idle\", \"force\", \"wait\", or boolean"
                )))
            }
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected \"idle\", \"force\", \"wait\", or boolean"
        ))),
    }
}

fn parse_compression_config(
    value: &ConfigValue,
    field: &str,
) -> Result<CompressionConfig, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Bool(true) => Ok(CompressionConfig::default()),
        ConfigValue::Bool(false) => Ok(CompressionConfig::disabled()),
        ConfigValue::Object(entries) => {
            let mut cfg = CompressionConfig::default();
            for (k, v) in entries {
                match k.as_str() {
                    "enabled" => cfg.enabled = parse_bool_strict(v, &format!("{field}.{k}"))?,
                    "threshold" => cfg.threshold = parse_usize_strict(v, &format!("{field}.{k}"))?,
                    "encodings" => {
                        let raw_list = parse_string_list_strict(v, &format!("{field}.{k}"))?;
                        let mut encs = Vec::with_capacity(raw_list.len());
                        for token in raw_list {
                            let enc = CompressionEncoding::parse(token.trim()).ok_or_else(|| {
                                CoreError::custom(format!(
                                    "{field}.{k}: unsupported encoding `{token}` (expected br, gzip, or deflate)"
                                ))
                            })?;
                            encs.push(enc);
                        }
                        cfg.encodings = encs;
                    }
                    "mime_types" | "mimeTypes" => {
                        cfg.mime_types = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                            None
                        } else {
                            Some(parse_string_list_strict(v, &format!("{field}.{k}"))?)
                        };
                    }
                    unknown => {
                        return Err(CoreError::custom(format!(
                            "{field}: unknown configuration key `{unknown}`"
                        )));
                    }
                }
            }
            Ok(cfg)
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a boolean or configuration object"
        ))),
    }
}

fn parse_security_headers_config(
    value: &ConfigValue,
    field: &str,
) -> Result<SecurityHeadersConfig, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Bool(true) => Ok(SecurityHeadersConfig::default()),
        ConfigValue::Bool(false) => Ok(SecurityHeadersConfig::disabled()),
        ConfigValue::Object(entries) => {
            let mut cfg = SecurityHeadersConfig::default();
            for (k, v) in entries {
                match k.as_str() {
                    "enabled" => cfg.enabled = parse_bool_strict(v, &format!("{field}.{k}"))?,
                    "x_content_type_options" | "xContentTypeOptions" => {
                        cfg.x_content_type_options =
                            parse_optional_header_string(v, &format!("{field}.{k}"))?;
                    }
                    "x_frame_options" | "xFrameOptions" => {
                        cfg.x_frame_options =
                            parse_optional_header_string(v, &format!("{field}.{k}"))?;
                    }
                    "referrer_policy" | "referrerPolicy" => {
                        cfg.referrer_policy =
                            parse_optional_header_string(v, &format!("{field}.{k}"))?;
                    }
                    "custom" => match unwrap_raw_value(v) {
                        ConfigValue::Null => cfg.custom.clear(),
                        ConfigValue::Object(map) => {
                            let mut custom = Vec::with_capacity(map.len());
                            for (hk, hv) in map {
                                custom.push((
                                    hk.clone(),
                                    parse_string_strict(hv, &format!("{field}.custom.{hk}"))?,
                                ));
                            }
                            cfg.custom = custom;
                        }
                        ConfigValue::Array(items) => {
                            let mut custom = Vec::with_capacity(items.len());
                            for (idx, item) in items.iter().enumerate() {
                                match unwrap_raw_value(item) {
                                    ConfigValue::Array(pair) if pair.len() == 2 => {
                                        let name = parse_string_strict(
                                            &pair[0],
                                            &format!("{field}.custom[{idx}][0]"),
                                        )?;
                                        let val = parse_string_strict(
                                            &pair[1],
                                            &format!("{field}.custom[{idx}][1]"),
                                        )?;
                                        custom.push((name, val));
                                    }
                                    _ => {
                                        return Err(CoreError::custom(format!(
                                            "{field}.custom[{idx}]: expected [name, value] string pair"
                                        )));
                                    }
                                }
                            }
                            cfg.custom = custom;
                        }
                        _ => {
                            return Err(CoreError::custom(format!(
                                "{field}.custom: expected an object or array of [name, value] pairs"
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
            Ok(cfg)
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a boolean or configuration object"
        ))),
    }
}

fn parse_optional_header_string(
    value: &ConfigValue,
    field: &str,
) -> Result<Option<String>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Null | ConfigValue::Bool(false) => Ok(None),
        ConfigValue::String(s) => {
            if s.is_empty() {
                Ok(None)
            } else {
                Ok(Some(s.clone()))
            }
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a string, null, or false"
        ))),
    }
}

fn parse_health_probe_config(
    value: &ConfigValue,
    field: &str,
) -> Result<HealthProbeConfig, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Bool(true) => Ok(HealthProbeConfig::default()),
        ConfigValue::Bool(false) => Ok(HealthProbeConfig::disabled()),
        ConfigValue::Object(entries) => {
            let mut cfg = HealthProbeConfig::default();
            for (k, v) in entries {
                match k.as_str() {
                    "enabled" => cfg.enabled = parse_bool_strict(v, &format!("{field}.{k}"))?,
                    "liveness_path" | "livenessPath" => {
                        cfg.liveness_path = parse_string_strict(v, &format!("{field}.{k}"))?;
                    }
                    "readiness_path" | "readinessPath" => {
                        cfg.readiness_path = parse_string_strict(v, &format!("{field}.{k}"))?;
                    }
                    "indicator_timeout_ms" | "indicatorTimeoutMs" => {
                        cfg.indicator_timeout_ms = parse_u64_strict(v, &format!("{field}.{k}"))?;
                    }
                    unknown => {
                        return Err(CoreError::custom(format!(
                            "{field}: unknown configuration key `{unknown}`"
                        )));
                    }
                }
            }
            Ok(cfg)
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a boolean or configuration object"
        ))),
    }
}

fn parse_error_format(value: &ConfigValue, field: &str) -> Result<ErrorFormat, CoreError> {
    let raw = parse_string_strict(value, field)?;
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("legacy") {
        Ok(ErrorFormat::Legacy)
    } else if trimmed.eq_ignore_ascii_case("problem_details")
        || trimmed.eq_ignore_ascii_case("problem-details")
        || trimmed.eq_ignore_ascii_case("problemdetails")
        || trimmed.eq_ignore_ascii_case("rfc9457")
    {
        Ok(ErrorFormat::ProblemDetails)
    } else {
        Err(CoreError::custom(format!(
            "{field}: expected \"legacy\" or \"problem_details\""
        )))
    }
}

fn parse_server_tls_config(
    value: &ConfigValue,
    base_dir: Option<&Path>,
    field: &str,
) -> Result<Option<ServerTlsConfig>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Null | ConfigValue::Bool(false) => Ok(None),
        ConfigValue::Object(entries) => {
            let mut tls = ServerTlsConfig::default();
            for (k, v) in entries {
                let sub = format!("{field}.{k}");
                match k.as_str() {
                    "cert_path" | "certPath" | "cert_chain_path" | "certChainPath"
                    | "cert_file" | "certFile" => {
                        let path = parse_string_strict(v, &sub)?;
                        tls.cert_chain_pem = Some(read_tls_material_file(&path, base_dir, &sub)?);
                    }
                    "key_path" | "keyPath" | "private_key_path" | "privateKeyPath" | "key_file"
                    | "keyFile" => {
                        let path = parse_string_strict(v, &sub)?;
                        tls.private_key_pem = Some(read_tls_material_file(&path, base_dir, &sub)?);
                    }
                    "cert_der_paths"
                    | "certDerPaths"
                    | "cert_chain_der_paths"
                    | "certChainDerPaths" => {
                        let paths = parse_string_list_strict(v, &sub)?;
                        for (idx, path) in paths.iter().enumerate() {
                            tls.cert_chain_der.push(read_tls_material_file(
                                path,
                                base_dir,
                                &format!("{sub}[{idx}]"),
                            )?);
                        }
                    }
                    "key_der_path"
                    | "keyDerPath"
                    | "private_key_der_path"
                    | "privateKeyDerPath" => {
                        let path = parse_string_strict(v, &sub)?;
                        tls.private_key_der = Some(read_tls_material_file(&path, base_dir, &sub)?);
                    }
                    "client_ca_paths" | "clientCaPaths" | "client_ca_path" | "clientCaPath" => {
                        let paths = parse_string_list_strict(v, &sub)?;
                        for (idx, path) in paths.iter().enumerate() {
                            tls.client_ca_pem.push(read_tls_material_file(
                                path,
                                base_dir,
                                &format!("{sub}[{idx}]"),
                            )?);
                        }
                    }
                    "client_ca_der_paths" | "clientCaDerPaths" => {
                        let paths = parse_string_list_strict(v, &sub)?;
                        for (idx, path) in paths.iter().enumerate() {
                            tls.client_ca_der.push(read_tls_material_file(
                                path,
                                base_dir,
                                &format!("{sub}[{idx}]"),
                            )?);
                        }
                    }
                    "cert_chain_pem" | "certChainPem" | "cert_pem" | "certPem" => {
                        tls.cert_chain_pem = Some(parse_pem_bytes_strict(v, &sub)?);
                    }
                    "private_key_pem" | "privateKeyPem" | "key_pem" | "keyPem" => {
                        // Never include private key content in error messages.
                        let bytes = match unwrap_raw_value(v) {
                            ConfigValue::String(s) => s.as_bytes().to_vec(),
                            ConfigValue::Array(_) => parse_byte_vec_strict(v, &sub)?,
                            _ => {
                                return Err(CoreError::custom(format!(
                                    "{sub}: expected a PEM string or byte array"
                                )));
                            }
                        };
                        tls.private_key_pem = Some(bytes);
                    }
                    "cert_chain_der" | "certChainDer" => match unwrap_raw_value(v) {
                        ConfigValue::Array(items) => {
                            for (idx, item) in items.iter().enumerate() {
                                tls.cert_chain_der
                                    .push(parse_byte_vec_strict(item, &format!("{sub}[{idx}]"))?);
                            }
                        }
                        _ => {
                            return Err(CoreError::custom(format!(
                                "{sub}: expected an array of DER byte arrays"
                            )));
                        }
                    },
                    "private_key_der" | "privateKeyDer" => {
                        tls.private_key_der = Some(parse_byte_vec_strict(v, &sub)?);
                    }
                    "client_ca_pem" | "clientCaPem" => match unwrap_raw_value(v) {
                        ConfigValue::String(s) => tls.client_ca_pem.push(s.as_bytes().to_vec()),
                        ConfigValue::Array(items) => {
                            for (idx, item) in items.iter().enumerate() {
                                tls.client_ca_pem
                                    .push(parse_pem_bytes_strict(item, &format!("{sub}[{idx}]"))?);
                            }
                        }
                        _ => {
                            return Err(CoreError::custom(format!(
                                "{sub}: expected a PEM string or array of PEM entries"
                            )));
                        }
                    },
                    "client_ca_der" | "clientCaDer" => match unwrap_raw_value(v) {
                        ConfigValue::Array(items) => {
                            for (idx, item) in items.iter().enumerate() {
                                tls.client_ca_der
                                    .push(parse_byte_vec_strict(item, &format!("{sub}[{idx}]"))?);
                            }
                        }
                        _ => {
                            return Err(CoreError::custom(format!(
                                "{sub}: expected an array of DER byte arrays"
                            )));
                        }
                    },
                    "require_client_cert" | "requireClientCert" => {
                        tls.require_client_cert = parse_bool_strict(v, &sub)?;
                    }
                    "alpn_protocols" | "alpnProtocols" | "alpn" => {
                        let protos = parse_string_list_strict(v, &sub)?;
                        tls.alpn_protocols = protos.into_iter().map(String::into_bytes).collect();
                    }
                    "require_pq_kex" | "requirePqKex" => {
                        tls.require_pq_kex = parse_bool_strict(v, &sub)?;
                    }
                    unknown => {
                        return Err(CoreError::custom(format!(
                            "{field}: unknown configuration key `{unknown}`"
                        )));
                    }
                }
            }

            let has_cert = tls.cert_chain_pem.as_ref().is_some_and(|b| !b.is_empty())
                || !tls.cert_chain_der.is_empty();
            let has_key = tls.private_key_pem.as_ref().is_some_and(|b| !b.is_empty())
                || tls.private_key_der.as_ref().is_some_and(|b| !b.is_empty());
            if !has_cert || !has_key {
                return Err(CoreError::custom(format!(
                    "{field}: TLS configuration requires both a certificate chain and a private key"
                )));
            }
            if tls.require_client_cert
                && tls.client_ca_pem.is_empty()
                && tls.client_ca_der.is_empty()
            {
                return Err(CoreError::custom(format!(
                    "{field}: require_client_cert requires at least one client CA certificate"
                )));
            }

            Ok(Some(tls))
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a TLS configuration object, null, or false"
        ))),
    }
}

/// Parses a raw `@cordisjs/server` configuration object supporting all 23 [`ServerConfig`] fields
/// in both `snake_case` and `camelCase`, resolving relative TLS file paths against `base_dir`.
pub fn parse_server_config_value(
    raw: &ConfigValue,
    base_dir: Option<&Path>,
) -> Result<ServerConfig, CoreError> {
    let mut cfg = ServerConfig::default();
    let raw = unwrap_raw_value(raw);
    if matches!(raw, ConfigValue::Null) {
        return Ok(cfg);
    }
    let Some(entries) = raw.as_object() else {
        return Err(CoreError::custom(
            "@cordisjs/server config must be a mapping object",
        ));
    };

    for (k, v) in entries {
        match k.as_str() {
            "host" => cfg.host = parse_string_strict(v, k)?,
            "port" => cfg.port = parse_u16_strict(v, k)?,
            "max_port" | "maxPort" => {
                cfg.max_port = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u16_strict(v, k)?)
                };
            }
            "public_url" | "publicUrl" | "selfUrl" => {
                cfg.public_url = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_string_strict(v, k)?)
                };
            }
            "body_limit" | "bodyLimit" => cfg.body_limit = parse_body_limit(v, k)?,
            "force_close_connections" | "forceCloseConnections" => {
                cfg.force_close_connections = parse_force_close_connections(v, k)?;
            }
            "return_503_on_closing" | "return503OnClosing" => {
                cfg.return_503_on_closing = parse_bool_strict(v, k)?;
            }
            "close_timeout_ms" | "closeTimeoutMs" => {
                cfg.close_timeout_ms = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "workers" => {
                cfg.workers = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_usize_strict(v, k)?)
                };
            }
            "compression" => cfg.compression = parse_compression_config(v, k)?,
            "request_id_header" | "requestIdHeader" => {
                cfg.request_id_header = parse_optional_header_string(v, k)?;
            }
            "max_payload" | "maxPayload" => cfg.max_payload = parse_usize_strict(v, k)?,
            "heartbeat_interval_ms" | "heartbeatIntervalMs" => {
                cfg.heartbeat_interval_ms = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "heartbeat_timeout_ms" | "heartbeatTimeoutMs" => {
                cfg.heartbeat_timeout_ms = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "keep_alive_ms" | "keepAliveMs" => cfg.keep_alive_ms = parse_u64_strict(v, k)?,
            "client_request_timeout_ms" | "clientRequestTimeoutMs" => {
                cfg.client_request_timeout_ms = parse_u64_strict(v, k)?;
            }
            "request_timeout_ms" | "requestTimeoutMs" => {
                cfg.request_timeout_ms = parse_u64_strict(v, k)?;
            }
            "max_connections" | "maxConnections" => {
                cfg.max_connections = parse_usize_strict(v, k)?;
            }
            "max_header_bytes" | "maxHeaderBytes" => {
                cfg.max_header_bytes = parse_usize_strict(v, k)?;
            }
            "security_headers" | "securityHeaders" => {
                cfg.security_headers = parse_security_headers_config(v, k)?;
            }
            "health" => cfg.health = parse_health_probe_config(v, k)?,
            "error_format" | "errorFormat" => cfg.error_format = parse_error_format(v, k)?,
            "tls" => cfg.tls = parse_server_tls_config(v, base_dir, k)?,
            unknown => {
                return Err(CoreError::custom(format!(
                    "@cordisjs/server: unknown configuration key `{unknown}`"
                )));
            }
        }
    }

    Ok(cfg)
}

pub(super) fn parse_server_config(
    decl: &ConfigValue,
    base_dir: Option<&Path>,
) -> Result<ServerConfig, CoreError> {
    let Some(raw) = unwrap_decl_config(decl) else {
        return Ok(ServerConfig::default());
    };
    parse_server_config_value(raw, base_dir)
}
