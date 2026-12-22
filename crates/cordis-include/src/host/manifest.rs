use std::collections::HashSet;

use cordis_core::CoreError;
use cordis_spec::ConfigValue;
use cordis_wasm_host::{
    WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmManifestLimits,
    WasmManifestSignature, WasmPluginManifest, WasmResourceProfile, WasmWasiPolicy,
    WasmWasiStdioMode, decode_hex_bytes,
};

use super::decl::parse_decl_inject;
use super::types::unwrap_raw;

/// Parses a declarative `.wasm` config entry into a validated [`WasmPluginManifest`].
///
/// Recognizes `inject`, `events` (or `allowed_events`), `allowed_outbound_hosts`
/// (or `allowedOutboundHosts`), `allowed_env` (or `allowedEnv`), `allowed_kv_stores`
/// (or `allowedKvStores`), `allowed_variables` (or `allowedVariables`),
/// `fs_root` (or `fsRoot`), `limits`, `wasi`, `config_schema` (or `configSchema`),
/// `blake3` (or `expected_blake3`), `sha256` (or `expected_sha256`), and `signature`.
pub fn parse_decl_wasm_manifest(decl: &ConfigValue) -> Result<WasmPluginManifest, CoreError> {
    let decl = unwrap_raw(decl);
    let specifier = decl
        .get("name")
        .and_then(ConfigValue::as_str)
        .unwrap_or_default();
    let logical_name = decl
        .get("id")
        .and_then(ConfigValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(specifier);

    let inject = parse_decl_inject(decl);
    let mut manifest = WasmPluginManifest::new(logical_name).with_inject(inject.names());

    if let Some(events_raw) = decl.get("events").or_else(|| decl.get("allowed_events")) {
        parse_decl_string_set(
            specifier,
            "events",
            events_raw,
            &mut manifest.allowed_events,
        )?;
    }

    if let Some(outbound_raw) = decl
        .get("allowed_outbound_hosts")
        .or_else(|| decl.get("allowedOutboundHosts"))
    {
        parse_decl_string_set(
            specifier,
            "allowed_outbound_hosts",
            outbound_raw,
            &mut manifest.allowed_outbound_hosts,
        )?;
    }

    if let Some(env_raw) = decl.get("allowed_env").or_else(|| decl.get("allowedEnv")) {
        parse_decl_string_set(specifier, "allowed_env", env_raw, &mut manifest.allowed_env)?;
    }

    if let Some(kv_raw) = decl
        .get("allowed_kv_stores")
        .or_else(|| decl.get("allowedKvStores"))
    {
        parse_decl_string_set(
            specifier,
            "allowed_kv_stores",
            kv_raw,
            &mut manifest.allowed_kv_stores,
        )?;
    }

    if let Some(vars_raw) = decl
        .get("allowed_variables")
        .or_else(|| decl.get("allowedVariables"))
    {
        parse_decl_string_set(
            specifier,
            "allowed_variables",
            vars_raw,
            &mut manifest.allowed_variables,
        )?;
    }

    if let Some(fs_root_raw) = decl.get("fs_root").or_else(|| decl.get("fsRoot")) {
        let fs_root_val = unwrap_raw(fs_root_raw);
        match fs_root_val {
            ConfigValue::Null => {}
            ConfigValue::String(root) => {
                let trimmed = root.trim();
                if trimmed.is_empty() {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `fs_root` cannot be empty"
                    )));
                }
                manifest.fs_root = Some(trimmed.to_owned());
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `fs_root` must be a string path"
                )));
            }
        }
    }

    if let Some(profile_raw) = decl.get("profile") {
        let profile_val = unwrap_raw(profile_raw);
        match profile_val {
            ConfigValue::Null => {}
            ConfigValue::String(profile_str) => {
                let profile = WasmResourceProfile::parse(profile_str).ok_or_else(|| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: unknown resource profile `{profile_str}` (expected `minimal`, `standard`, or `polyglot`)"
                    ))
                })?;
                manifest.profile = Some(profile);
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `profile` must be a string (`minimal`, `standard`, or `polyglot`)"
                )));
            }
        }
    }

    if let Some(limits_raw) = decl.get("limits") {
        let limits_val = unwrap_raw(limits_raw);
        match limits_val {
            ConfigValue::Null => {}
            ConfigValue::Object(entries) => {
                manifest.limits = Some(parse_decl_manifest_limits(specifier, entries.as_slice())?);
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `limits` must be an object"
                )));
            }
        }
    }

    if let Some(wasi_raw) = decl.get("wasi") {
        let wasi_val = unwrap_raw(wasi_raw);
        match wasi_val {
            ConfigValue::Null => {}
            ConfigValue::Object(entries) => {
                manifest.wasi = Some(parse_decl_wasi_policy(specifier, entries.as_slice())?);
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `wasi` must be an object"
                )));
            }
        }
    }

    if let Some(schema_raw) = decl
        .get("config_schema")
        .or_else(|| decl.get("configSchema"))
    {
        let schema_val = unwrap_raw(schema_raw);
        match schema_val {
            ConfigValue::Null => {}
            ConfigValue::Object(entries) => {
                manifest.config_schema =
                    Some(parse_decl_config_schema(specifier, entries.as_slice())?);
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `config_schema` must be an object"
                )));
            }
        }
    }

    if let Some(blake3_raw) = decl.get("blake3").or_else(|| decl.get("expected_blake3")) {
        let blake3_val = unwrap_raw(blake3_raw);
        match blake3_val {
            ConfigValue::Null => {}
            ConfigValue::String(hex) => {
                manifest.expected_blake3 = Some(hex.trim().to_ascii_lowercase());
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `blake3` must be a 64-character hex string"
                )));
            }
        }
    }

    if let Some(sha_raw) = decl.get("sha256").or_else(|| decl.get("expected_sha256")) {
        let sha_val = unwrap_raw(sha_raw);
        match sha_val {
            ConfigValue::Null => {}
            ConfigValue::String(hex) => {
                manifest.expected_sha256 = Some(hex.trim().to_ascii_lowercase());
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `sha256` must be a 64-character hex string"
                )));
            }
        }
    }

    if let Some(sig_raw) = decl.get("signature") {
        let sig_val = unwrap_raw(sig_raw);
        match sig_val {
            ConfigValue::Null => {}
            ConfigValue::Object(_) => {
                let algorithm = sig_val
                    .get("algorithm")
                    .and_then(|v| unwrap_raw(v).as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CoreError::custom(format!(
                            "wasm plugin `{specifier}`: `signature.algorithm` must be a non-empty string"
                        ))
                    })?
                    .to_owned();
                let public_key_hex = sig_val
                    .get("public_key")
                    .or_else(|| sig_val.get("publicKey"))
                    .and_then(|v| unwrap_raw(v).as_str())
                    .ok_or_else(|| {
                        CoreError::custom(format!(
                            "wasm plugin `{specifier}`: `signature.public_key` must be a hex string"
                        ))
                    })?;
                let signature_hex = sig_val
                    .get("signature")
                    .and_then(|v| unwrap_raw(v).as_str())
                    .ok_or_else(|| {
                        CoreError::custom(format!(
                            "wasm plugin `{specifier}`: `signature.signature` must be a hex string"
                        ))
                    })?;
                let public_key = decode_hex_bytes(public_key_hex).map_err(|err| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: invalid `signature.public_key`: {err}"
                    ))
                })?;
                let signature = decode_hex_bytes(signature_hex).map_err(|err| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: invalid `signature.signature`: {err}"
                    ))
                })?;
                manifest.signature = Some(WasmManifestSignature {
                    algorithm,
                    public_key,
                    signature,
                });
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `signature` must be an object"
                )));
            }
        }
    }

    manifest
        .validate()
        .map_err(|err| CoreError::custom(format!("wasm plugin `{specifier}`: {err}")))?;
    Ok(manifest)
}

fn parse_decl_string_set(
    specifier: &str,
    field_name: &str,
    raw: &ConfigValue,
    target: &mut HashSet<String>,
) -> Result<(), CoreError> {
    match unwrap_raw(raw) {
        ConfigValue::Null => Ok(()),
        ConfigValue::String(entry) => {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `{field_name}` entries must be non-empty strings"
                )));
            }
            target.insert(trimmed.to_owned());
            Ok(())
        }
        ConfigValue::Array(items) => {
            for item in items {
                let Some(entry) = unwrap_raw(item).as_str() else {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `{field_name}` entries must be non-empty strings"
                    )));
                };
                let trimmed = entry.trim();
                if trimmed.is_empty() {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `{field_name}` entries must be non-empty strings"
                    )));
                }
                target.insert(trimmed.to_owned());
            }
            Ok(())
        }
        _ => Err(CoreError::custom(format!(
            "wasm plugin `{specifier}`: `{field_name}` must be a string or list of strings"
        ))),
    }
}

fn parse_non_negative_u64(
    specifier: &str,
    field_path: &str,
    val: &ConfigValue,
) -> Result<u64, CoreError> {
    match unwrap_raw(val) {
        ConfigValue::Int(n) if *n >= 0 => Ok(*n as u64),
        ConfigValue::Int(n) => Err(CoreError::custom(format!(
            "wasm plugin `{specifier}`: `{field_path}` must be non-negative, got {n}"
        ))),
        other => Err(CoreError::custom(format!(
            "wasm plugin `{specifier}`: `{field_path}` must be an integer, got {}",
            other.kind()
        ))),
    }
}

fn parse_non_negative_usize(
    specifier: &str,
    field_path: &str,
    val: &ConfigValue,
) -> Result<usize, CoreError> {
    let n = parse_non_negative_u64(specifier, field_path, val)?;
    usize::try_from(n).map_err(|_| {
        CoreError::custom(format!(
            "wasm plugin `{specifier}`: `{field_path}` out of range"
        ))
    })
}

fn parse_decl_manifest_limits(
    specifier: &str,
    entries: &[(String, ConfigValue)],
) -> Result<WasmManifestLimits, CoreError> {
    let mut limits = WasmManifestLimits::default();
    for (key, val) in entries {
        if matches!(unwrap_raw(val), ConfigValue::Null) {
            continue;
        }
        let n = parse_non_negative_u64(specifier, &format!("limits.{key}"), val)?;
        match key.as_str() {
            "max_memory_bytes" => {
                limits.max_memory_bytes = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_memory_bytes` out of range"
                    ))
                })?);
            }
            "max_payload_bytes" => {
                limits.max_payload_bytes = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_payload_bytes` out of range"
                    ))
                })?);
            }
            "max_stdio_line_bytes" => {
                limits.max_stdio_line_bytes = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_stdio_line_bytes` out of range"
                    ))
                })?);
            }
            "max_stdio_buffer_bytes" => {
                limits.max_stdio_buffer_bytes = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_stdio_buffer_bytes` out of range"
                    ))
                })?);
            }
            "max_subscriptions" => {
                limits.max_subscriptions = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_subscriptions` out of range"
                    ))
                })?);
            }
            "max_event_hops" => {
                limits.max_event_hops = Some(u8::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_event_hops` out of range (max 255)"
                    ))
                })?);
            }
            "max_routes_per_plugin" => {
                limits.max_routes_per_plugin = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_routes_per_plugin` out of range"
                    ))
                })?);
            }
            "max_head_hooks_per_plugin" => {
                limits.max_head_hooks_per_plugin = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_head_hooks_per_plugin` out of range"
                    ))
                })?);
            }
            "max_active_timers" => {
                limits.max_active_timers = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_active_timers` out of range"
                    ))
                })?);
            }
            "min_timer_interval_ms" => {
                limits.min_timer_interval_ms = Some(n);
            }
            "event_queue_capacity" => {
                limits.event_queue_capacity = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.event_queue_capacity` out of range"
                    ))
                })?);
            }
            "max_concurrent_instances" => {
                limits.max_concurrent_instances = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_concurrent_instances` out of range"
                    ))
                })?);
            }
            "max_table_elements" => {
                limits.max_table_elements = Some(u32::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_table_elements` out of range"
                    ))
                })?);
            }
            "max_instances" => {
                limits.max_instances = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_instances` out of range"
                    ))
                })?);
            }
            "max_tables" => {
                limits.max_tables = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_tables` out of range"
                    ))
                })?);
            }
            "max_memories" => {
                limits.max_memories = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_memories` out of range"
                    ))
                })?);
            }
            "init_fuel" => {
                limits.init_fuel = Some(n);
            }
            "initial_fuel" => {
                limits.initial_fuel = Some(n);
            }
            "dispose_fuel" => {
                limits.dispose_fuel = Some(n);
            }
            "epoch_deadline" => {
                limits.epoch_deadline = Some(n);
            }
            unknown => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: unknown limit field `limits.{unknown}`"
                )));
            }
        }
    }
    limits
        .validate()
        .map_err(|err| CoreError::custom(format!("wasm plugin `{specifier}`: {err}")))?;
    Ok(limits)
}

fn parse_decl_wasi_policy(
    specifier: &str,
    entries: &[(String, ConfigValue)],
) -> Result<WasmWasiPolicy, CoreError> {
    let mut policy = WasmWasiPolicy::default();
    for (key, raw_val) in entries {
        let val = unwrap_raw(raw_val);
        match key.as_str() {
            "stdio_mode" => match val {
                ConfigValue::Null => {}
                ConfigValue::String(mode) => match mode.as_str() {
                    "drop" => policy.stdio_mode = WasmWasiStdioMode::Drop,
                    "bounded_logger" => policy.stdio_mode = WasmWasiStdioMode::BoundedLogger,
                    other => {
                        return Err(CoreError::custom(format!(
                            "wasm plugin `{specifier}`: unknown `wasi.stdio_mode` {other:?} (expected \"drop\" or \"bounded_logger\")"
                        )));
                    }
                },
                other => {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `wasi.stdio_mode` must be a string, got {}",
                        other.kind()
                    )));
                }
            },
            "allow_stdout" => match val {
                ConfigValue::Null => {}
                ConfigValue::Bool(b) => policy.allow_stdout = *b,
                other => {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `wasi.allow_stdout` must be a boolean, got {}",
                        other.kind()
                    )));
                }
            },
            "allow_stderr" => match val {
                ConfigValue::Null => {}
                ConfigValue::Bool(b) => policy.allow_stderr = *b,
                other => {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `wasi.allow_stderr` must be a boolean, got {}",
                        other.kind()
                    )));
                }
            },
            "allow_wall_clock" => match val {
                ConfigValue::Null => {}
                ConfigValue::Bool(b) => policy.allow_wall_clock = *b,
                other => {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `wasi.allow_wall_clock` must be a boolean, got {}",
                        other.kind()
                    )));
                }
            },
            "allow_monotonic_clock" => match val {
                ConfigValue::Null => {}
                ConfigValue::Bool(b) => policy.allow_monotonic_clock = *b,
                other => {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `wasi.allow_monotonic_clock` must be a boolean, got {}",
                        other.kind()
                    )));
                }
            },
            "env" => match val {
                ConfigValue::Null => {}
                ConfigValue::Object(env_entries) => {
                    for (env_key, env_raw_val) in env_entries.as_slice() {
                        match unwrap_raw(env_raw_val) {
                            ConfigValue::String(s) => {
                                policy.env.insert(env_key.clone(), s.clone());
                            }
                            other => {
                                return Err(CoreError::custom(format!(
                                    "wasm plugin `{specifier}`: `wasi.env.{env_key}` must be a string, got {}",
                                    other.kind()
                                )));
                            }
                        }
                    }
                }
                other => {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `wasi.env` must be an object, got {}",
                        other.kind()
                    )));
                }
            },
            "args" => match val {
                ConfigValue::Null => {}
                ConfigValue::Array(items) => {
                    for item in items {
                        match unwrap_raw(item) {
                            ConfigValue::String(s) => policy.args.push(s.clone()),
                            other => {
                                return Err(CoreError::custom(format!(
                                    "wasm plugin `{specifier}`: `wasi.args` entries must be strings, got {}",
                                    other.kind()
                                )));
                            }
                        }
                    }
                }
                other => {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `wasi.args` must be a list of strings, got {}",
                        other.kind()
                    )));
                }
            },
            "max_stdio_line_bytes" => {
                if !matches!(val, ConfigValue::Null) {
                    policy.max_stdio_line_bytes = Some(parse_non_negative_usize(
                        specifier,
                        "wasi.max_stdio_line_bytes",
                        val,
                    )?);
                }
            }
            "max_stdio_buffer_bytes" => {
                if !matches!(val, ConfigValue::Null) {
                    policy.max_stdio_buffer_bytes = Some(parse_non_negative_usize(
                        specifier,
                        "wasi.max_stdio_buffer_bytes",
                        val,
                    )?);
                }
            }
            unknown => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: unknown WASI policy field `wasi.{unknown}`"
                )));
            }
        }
    }
    policy
        .validate()
        .map_err(|err| CoreError::custom(format!("wasm plugin `{specifier}`: {err}")))?;
    Ok(policy)
}

fn parse_decl_field_schema(
    specifier: &str,
    field_name: &str,
    val: &ConfigValue,
) -> Result<WasmConfigFieldSchema, CoreError> {
    match unwrap_raw(val) {
        ConfigValue::String(ty) => {
            let field_type = WasmConfigFieldType::parse(ty).ok_or_else(|| {
                CoreError::custom(format!(
                    "wasm plugin `{specifier}`: unknown config_schema type {ty:?} for field `{field_name}`"
                ))
            })?;
            Ok(WasmConfigFieldSchema::optional(field_type))
        }
        ConfigValue::Object(_) => {
            let ty_str = val
                .get("type")
                .and_then(|v| unwrap_raw(v).as_str())
                .ok_or_else(|| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: config_schema field `{field_name}` requires a `type` string"
                    ))
                })?;
            let field_type = WasmConfigFieldType::parse(ty_str).ok_or_else(|| {
                CoreError::custom(format!(
                    "wasm plugin `{specifier}`: unknown config_schema type {ty_str:?} for field `{field_name}`"
                ))
            })?;
            let required = match val.get("required").map(unwrap_raw) {
                None | Some(ConfigValue::Null) => false,
                Some(ConfigValue::Bool(b)) => *b,
                Some(other) => {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: config_schema field `{field_name}.required` must be a boolean, got {}",
                        other.kind()
                    )));
                }
            };
            Ok(WasmConfigFieldSchema {
                field_type,
                required,
            })
        }
        other => Err(CoreError::custom(format!(
            "wasm plugin `{specifier}`: config_schema field `{field_name}` must be a type string or object, got {}",
            other.kind()
        ))),
    }
}

fn parse_decl_config_schema(
    specifier: &str,
    entries: &[(String, ConfigValue)],
) -> Result<WasmConfigSchema, CoreError> {
    let mut schema = WasmConfigSchema::new();
    let has_fields_key = entries.iter().any(|(k, _)| k == "fields");

    for (key, val) in entries {
        if key == "strict" {
            match unwrap_raw(val) {
                ConfigValue::Bool(b) => schema.strict = *b,
                ConfigValue::Null => {}
                other => {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `config_schema.strict` must be a boolean, got {}",
                        other.kind()
                    )));
                }
            }
            continue;
        }
        if has_fields_key {
            if key == "fields" {
                let ConfigValue::Object(field_entries) = unwrap_raw(val) else {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `config_schema.fields` must be an object"
                    )));
                };
                for (field_name, field_spec) in field_entries.as_slice() {
                    let parsed = parse_decl_field_schema(specifier, field_name, field_spec)?;
                    schema.fields.insert(field_name.clone(), parsed);
                }
            } else {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: unknown key `config_schema.{key}`"
                )));
            }
        } else {
            let parsed = parse_decl_field_schema(specifier, key, val)?;
            schema.fields.insert(key.clone(), parsed);
        }
    }

    schema
        .validate()
        .map_err(|err| CoreError::custom(format!("wasm plugin `{specifier}`: {err}")))?;
    Ok(schema)
}

/// Validates a declarative `.wasm` plugin's `config` value against its [`WasmConfigSchema`]
/// BEFORE `postcard::to_allocvec` encoding and before plugin instantiation.
pub fn validate_decl_wasm_config(
    specifier: &str,
    config: Option<&ConfigValue>,
    schema: &WasmConfigSchema,
) -> Result<(), CoreError> {
    let unwrapped = config.map(unwrap_raw);
    match unwrapped {
        None | Some(ConfigValue::Null) => {
            for (field, spec) in &schema.fields {
                if spec.required {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: missing required config field `{field}` (expected {})",
                        spec.field_type.as_str()
                    )));
                }
            }
            Ok(())
        }
        Some(ConfigValue::Object(entries)) => {
            // Check required fields in O(1) via ConfigObject::get / slice lookup.
            for (field, spec) in &schema.fields {
                if spec.required {
                    match entries.get(field) {
                        None | Some(ConfigValue::Null) => {
                            return Err(CoreError::custom(format!(
                                "wasm plugin `{specifier}`: missing required config field `{field}` (expected {})",
                                spec.field_type.as_str()
                            )));
                        }
                        Some(_) => {}
                    }
                }
            }
            for (key, val) in entries.as_slice() {
                let val = unwrap_raw(val);
                if let Some(spec) = schema.fields.get(key) {
                    if matches!(val, ConfigValue::Null) {
                        if spec.required {
                            return Err(CoreError::custom(format!(
                                "wasm plugin `{specifier}`: required config field `{key}` cannot be null"
                            )));
                        }
                        continue;
                    }
                    if !matches_field_type(val, spec.field_type) {
                        return Err(CoreError::custom(format!(
                            "wasm plugin `{specifier}`: config field `{key}` expected {}, got {}",
                            spec.field_type.as_str(),
                            val.kind()
                        )));
                    }
                } else if schema.strict {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: unknown config field `{key}` rejected by strict config_schema"
                    )));
                }
            }
            Ok(())
        }
        Some(other) => Err(CoreError::custom(format!(
            "wasm plugin `{specifier}`: config must be an object when `config_schema` is declared, got {}",
            other.kind()
        ))),
    }
}

fn matches_field_type(value: &ConfigValue, expected: WasmConfigFieldType) -> bool {
    match expected {
        WasmConfigFieldType::String => matches!(value, ConfigValue::String(_)),
        WasmConfigFieldType::Int => matches!(value, ConfigValue::Int(_)),
        WasmConfigFieldType::Float => {
            matches!(value, ConfigValue::Float(_) | ConfigValue::Int(_))
        }
        WasmConfigFieldType::Number => {
            matches!(value, ConfigValue::Int(_) | ConfigValue::Float(_))
        }
        WasmConfigFieldType::Bool => matches!(value, ConfigValue::Bool(_)),
        WasmConfigFieldType::Array => matches!(value, ConfigValue::Array(_)),
        WasmConfigFieldType::Object => matches!(value, ConfigValue::Object(_)),
        WasmConfigFieldType::Any => true,
    }
}
