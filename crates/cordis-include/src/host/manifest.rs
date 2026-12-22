use std::collections::HashSet;
use std::path::{Path, PathBuf};

use cordis_core::CoreError;
use cordis_package_wasm::manifest::{
    DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, load_wasm_sidecar_manifest_confined,
};
use cordis_package_wasm::{
    WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmHostError,
    WasmManifestLimits, WasmManifestSignature, WasmPluginManifest, WasmResourceProfile,
    WasmWasiPolicy, WasmWasiStdioMode, decode_hex_bytes,
};
use cordis_spec::ConfigValue;

use super::decl::parse_decl_inject;
use super::types::unwrap_raw;

struct InlineDeclManifest {
    specifier: String,
    logical_name: String,
    inject: Option<HashSet<String>>,
    allowed_events: Option<HashSet<String>>,
    allowed_outbound_hosts: Option<HashSet<String>>,
    allowed_env: Option<HashSet<String>>,
    allowed_kv_stores: Option<HashSet<String>>,
    allowed_variables: Option<HashSet<String>>,
    fs_root: Option<String>,
    profile: Option<WasmResourceProfile>,
    limits: Option<WasmManifestLimits>,
    wasi: Option<WasmWasiPolicy>,
    config_schema: Option<WasmConfigSchema>,
    expected_blake3: Option<String>,
    expected_sha256: Option<String>,
    signature: Option<WasmManifestSignature>,
}

fn err(specifier: &str, msg: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("wasm plugin `{specifier}`: {msg}"))
}

fn get_non_null<'a>(decl: &'a ConfigValue, k1: &str, k2: Option<&str>) -> Option<&'a ConfigValue> {
    decl.get(k1)
        .or_else(|| k2.and_then(|k| decl.get(k)))
        .map(unwrap_raw)
        .filter(|v| !matches!(v, ConfigValue::Null))
}

fn parse_opt_string_set(
    decl: &ConfigValue,
    specifier: &str,
    k1: &str,
    k2: &str,
    label: &str,
) -> Result<Option<HashSet<String>>, CoreError> {
    let Some(raw) = get_non_null(decl, k1, Some(k2)) else {
        return Ok(None);
    };
    let mut set = HashSet::new();
    match raw {
        ConfigValue::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return Err(err(
                    specifier,
                    format!("`{label}` entries must be non-empty strings"),
                ));
            }
            set.insert(t.to_owned());
        }
        ConfigValue::Array(items) => {
            for item in items {
                let t = unwrap_raw(item)
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        err(
                            specifier,
                            format!("`{label}` entries must be non-empty strings"),
                        )
                    })?;
                set.insert(t.to_owned());
            }
        }
        _ => {
            return Err(err(
                specifier,
                format!("`{label}` must be a string or list of strings"),
            ));
        }
    }
    Ok(Some(set))
}

fn parse_opt_hex(
    decl: &ConfigValue,
    specifier: &str,
    k1: &str,
    k2: &str,
) -> Result<Option<String>, CoreError> {
    match get_non_null(decl, k1, Some(k2)) {
        None => Ok(None),
        Some(ConfigValue::String(hex)) => Ok(Some(hex.trim().to_ascii_lowercase())),
        Some(_) => Err(err(
            specifier,
            format!("`{k1}` must be a 64-character hex string"),
        )),
    }
}

fn parse_decl_inline_fields(decl: &ConfigValue) -> Result<InlineDeclManifest, CoreError> {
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

    let inject = get_non_null(decl, "inject", None)
        .map(|_| parse_decl_inject(decl).names().iter().cloned().collect());
    let allowed_events =
        parse_opt_string_set(decl, specifier, "events", "allowed_events", "events")?;
    let allowed_outbound_hosts = parse_opt_string_set(
        decl,
        specifier,
        "allowed_outbound_hosts",
        "allowedOutboundHosts",
        "allowed_outbound_hosts",
    )?;
    let allowed_env =
        parse_opt_string_set(decl, specifier, "allowed_env", "allowedEnv", "allowed_env")?;
    let allowed_kv_stores = parse_opt_string_set(
        decl,
        specifier,
        "allowed_kv_stores",
        "allowedKvStores",
        "allowed_kv_stores",
    )?;
    let allowed_variables = parse_opt_string_set(
        decl,
        specifier,
        "allowed_variables",
        "allowedVariables",
        "allowed_variables",
    )?;

    let fs_root = match get_non_null(decl, "fs_root", Some("fsRoot")) {
        None => None,
        Some(ConfigValue::String(root)) => {
            let t = root.trim();
            if t.is_empty() {
                return Err(err(specifier, "`fs_root` cannot be empty"));
            }
            Some(t.to_owned())
        }
        Some(_) => return Err(err(specifier, "`fs_root` must be a string path")),
    };

    let profile = match get_non_null(decl, "profile", None) {
        None => None,
        Some(ConfigValue::String(s)) => Some(WasmResourceProfile::parse(s).ok_or_else(|| {
            err(
                specifier,
                format!(
                    "unknown resource profile `{s}` (expected `minimal`, `standard`, or `polyglot`)"
                ),
            )
        })?),
        Some(_) => {
            return Err(err(
                specifier,
                "`profile` must be a string (`minimal`, `standard`, or `polyglot`)",
            ));
        }
    };

    let limits = match get_non_null(decl, "limits", None) {
        None => None,
        Some(ConfigValue::Object(entries)) => {
            Some(parse_decl_manifest_limits(specifier, entries.as_slice())?)
        }
        Some(_) => return Err(err(specifier, "`limits` must be an object")),
    };

    let wasi = match get_non_null(decl, "wasi", None) {
        None => None,
        Some(ConfigValue::Object(entries)) => {
            Some(parse_decl_wasi_policy(specifier, entries.as_slice())?)
        }
        Some(_) => return Err(err(specifier, "`wasi` must be an object")),
    };

    let config_schema = match get_non_null(decl, "config_schema", Some("configSchema")) {
        None => None,
        Some(ConfigValue::Object(entries)) => {
            Some(parse_decl_config_schema(specifier, entries.as_slice())?)
        }
        Some(_) => return Err(err(specifier, "`config_schema` must be an object")),
    };

    let expected_blake3 = parse_opt_hex(decl, specifier, "blake3", "expected_blake3")?;
    let expected_sha256 = parse_opt_hex(decl, specifier, "sha256", "expected_sha256")?;

    let signature = match get_non_null(decl, "signature", None) {
        None => None,
        Some(sig_val @ ConfigValue::Object(_)) => {
            let algorithm = sig_val
                .get("algorithm")
                .and_then(|v| unwrap_raw(v).as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    err(
                        specifier,
                        "`signature.algorithm` must be a non-empty string",
                    )
                })?
                .to_owned();
            let pk_hex = sig_val
                .get("public_key")
                .or_else(|| sig_val.get("publicKey"))
                .and_then(|v| unwrap_raw(v).as_str())
                .ok_or_else(|| err(specifier, "`signature.public_key` must be a hex string"))?;
            let sig_hex = sig_val
                .get("signature")
                .and_then(|v| unwrap_raw(v).as_str())
                .ok_or_else(|| err(specifier, "`signature.signature` must be a hex string"))?;
            let public_key = decode_hex_bytes(pk_hex)
                .map_err(|e| err(specifier, format!("invalid `signature.public_key`: {e}")))?;
            let sig_bytes = decode_hex_bytes(sig_hex)
                .map_err(|e| err(specifier, format!("invalid `signature.signature`: {e}")))?;
            Some(WasmManifestSignature {
                algorithm,
                public_key,
                signature: sig_bytes,
            })
        }
        Some(_) => return Err(err(specifier, "`signature` must be an object")),
    };

    Ok(InlineDeclManifest {
        specifier: specifier.to_owned(),
        logical_name: logical_name.to_owned(),
        inject,
        allowed_events,
        allowed_outbound_hosts,
        allowed_env,
        allowed_kv_stores,
        allowed_variables,
        fs_root,
        profile,
        limits,
        wasi,
        config_schema,
        expected_blake3,
        expected_sha256,
        signature,
    })
}

fn reject_signed_override(specifier: &str, field: &str, sidecar_path: &Path) -> CoreError {
    err(
        specifier,
        format!(
            "inline field `{field}` cannot alter signed sidecar manifest {}",
            sidecar_path.display()
        ),
    )
}

/// Resolves a declarative `.wasm` manifest by merging an optional loaded postcard sidecar
/// manifest with inline YAML fields.
pub(crate) fn resolve_decl_wasm_manifest_with_sidecar(
    decl: &ConfigValue,
    sidecar: Option<(PathBuf, WasmPluginManifest)>,
) -> Result<WasmPluginManifest, CoreError> {
    let inline = parse_decl_inline_fields(decl)?;
    let spec = inline.specifier.as_str();

    let manifest = match sidecar {
        None => WasmPluginManifest {
            name: inline.logical_name,
            inject: inline.inject.unwrap_or_default(),
            allowed_events: inline.allowed_events.unwrap_or_default(),
            allowed_outbound_hosts: inline.allowed_outbound_hosts.unwrap_or_default(),
            allowed_env: inline.allowed_env.unwrap_or_default(),
            allowed_kv_stores: inline.allowed_kv_stores.unwrap_or_default(),
            allowed_variables: inline.allowed_variables.unwrap_or_default(),
            fs_root: inline.fs_root,
            profile: inline.profile,
            limits: inline.limits,
            wasi: inline.wasi,
            config_schema: inline.config_schema,
            expected_sha256: inline.expected_sha256,
            expected_blake3: inline.expected_blake3,
            signature: inline.signature,
        },
        Some((path, mut m)) if m.signature.is_some() => {
            macro_rules! check_set {
                ($($f:ident),+ $(,)?) => { $(
                    if let Some(val) = inline.$f && val != m.$f {
                        return Err(reject_signed_override(spec, stringify!($f), &path));
                    }
                )+ };
            }
            macro_rules! check_opt {
                ($($f:ident),+ $(,)?) => { $(
                    if let Some(val) = inline.$f && m.$f.as_ref() != Some(&val) {
                        return Err(reject_signed_override(spec, stringify!($f), &path));
                    }
                )+ };
            }
            macro_rules! check_pin {
                ($($f:ident),+ $(,)?) => { $(
                    if let Some(val) = inline.$f {
                        if let Some(ref existing) = m.$f {
                            if existing != &val {
                                return Err(reject_signed_override(spec, stringify!($f), &path));
                            }
                        } else {
                            m.$f = Some(val);
                        }
                    }
                )+ };
            }
            check_set!(
                inject,
                allowed_events,
                allowed_outbound_hosts,
                allowed_env,
                allowed_kv_stores,
                allowed_variables
            );
            check_opt!(fs_root, profile, limits, wasi, config_schema, signature);
            check_pin!(expected_blake3, expected_sha256);
            if m.name.trim().is_empty() {
                m.name = inline.logical_name;
            }
            m
        }
        Some((_, mut m)) => {
            if m.name.trim().is_empty() {
                m.name = inline.logical_name;
            }
            macro_rules! override_set {
                ($($f:ident),+ $(,)?) => { $(if let Some(v) = inline.$f { m.$f = v; })+ };
            }
            macro_rules! override_opt {
                ($($f:ident),+ $(,)?) => { $(if let Some(v) = inline.$f { m.$f = Some(v); })+ };
            }
            override_set!(
                inject,
                allowed_events,
                allowed_outbound_hosts,
                allowed_env,
                allowed_kv_stores,
                allowed_variables
            );
            override_opt!(
                fs_root,
                profile,
                limits,
                wasi,
                config_schema,
                expected_blake3,
                expected_sha256,
                signature
            );
            m
        }
    };

    manifest.validate().map_err(|e| err(spec, e))?;
    Ok(manifest)
}

/// Discovers any adjacent postcard sidecar manifest for `wasm_path` and resolves it
/// with inline YAML fields in `decl`.
pub(crate) fn resolve_decl_wasm_manifest(
    decl: &ConfigValue,
    wasm_path: &Path,
    base_dir: Option<&Path>,
) -> Result<WasmPluginManifest, CoreError> {
    let sidecar = load_wasm_sidecar_manifest_confined(
        wasm_path,
        base_dir,
        DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
    )
    .map_err(|e| err(&wasm_path.display().to_string(), e))?;
    resolve_decl_wasm_manifest_with_sidecar(decl, sidecar)
}

/// Parses a declarative `.wasm` config entry into a validated [`WasmPluginManifest`].
pub fn parse_decl_wasm_manifest(decl: &ConfigValue) -> Result<WasmPluginManifest, CoreError> {
    resolve_decl_wasm_manifest_with_sidecar(decl, None)
}

fn parse_u64(specifier: &str, field: &str, val: &ConfigValue) -> Result<u64, CoreError> {
    match unwrap_raw(val) {
        ConfigValue::Int(n) if *n >= 0 => Ok(*n as u64),
        ConfigValue::Int(n) => Err(err(
            specifier,
            format!("`{field}` must be non-negative, got {n}"),
        )),
        other => Err(err(
            specifier,
            format!("`{field}` must be an integer, got {}", other.kind()),
        )),
    }
}

fn parse_usize(specifier: &str, field: &str, val: &ConfigValue) -> Result<usize, CoreError> {
    let n = parse_u64(specifier, field, val)?;
    usize::try_from(n).map_err(|_| err(specifier, format!("`{field}` out of range")))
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
        let field = format!("limits.{key}");
        let n = parse_u64(specifier, &field, val)?;
        macro_rules! set_conv {
            ($target:expr, $ty:ty, $suffix:expr) => {
                $target =
                    Some(<$ty>::try_from(n).map_err(|_| {
                        err(specifier, format!("`{field}` out of range{}", $suffix))
                    })?)
            };
        }
        match key.as_str() {
            "max_memory_bytes" => set_conv!(limits.max_memory_bytes, usize, ""),
            "max_payload_bytes" => set_conv!(limits.max_payload_bytes, usize, ""),
            "max_stdio_line_bytes" => set_conv!(limits.max_stdio_line_bytes, usize, ""),
            "max_stdio_buffer_bytes" => set_conv!(limits.max_stdio_buffer_bytes, usize, ""),
            "max_subscriptions" => set_conv!(limits.max_subscriptions, usize, ""),
            "max_event_hops" => set_conv!(limits.max_event_hops, u8, " (max 255)"),
            "max_routes_per_plugin" => set_conv!(limits.max_routes_per_plugin, usize, ""),
            "max_head_hooks_per_plugin" => set_conv!(limits.max_head_hooks_per_plugin, usize, ""),
            "max_active_timers" => set_conv!(limits.max_active_timers, usize, ""),
            "event_queue_capacity" => set_conv!(limits.event_queue_capacity, usize, ""),
            "max_concurrent_instances" => set_conv!(limits.max_concurrent_instances, usize, ""),
            "max_table_elements" => set_conv!(limits.max_table_elements, u32, ""),
            "max_instances" => set_conv!(limits.max_instances, usize, ""),
            "max_tables" => set_conv!(limits.max_tables, usize, ""),
            "max_memories" => set_conv!(limits.max_memories, usize, ""),
            "min_timer_interval_ms" => limits.min_timer_interval_ms = Some(n),
            "init_fuel" => limits.init_fuel = Some(n),
            "initial_fuel" => limits.initial_fuel = Some(n),
            "dispose_fuel" => limits.dispose_fuel = Some(n),
            "epoch_deadline" => limits.epoch_deadline = Some(n),
            unknown => {
                return Err(err(
                    specifier,
                    format!("unknown limit field `limits.{unknown}`"),
                ));
            }
        }
    }
    limits.validate().map_err(|e| err(specifier, e))?;
    Ok(limits)
}

fn parse_decl_wasi_policy(
    specifier: &str,
    entries: &[(String, ConfigValue)],
) -> Result<WasmWasiPolicy, CoreError> {
    let mut policy = WasmWasiPolicy::default();
    let parse_bool = |field: &str, val: &ConfigValue, dst: &mut bool| match val {
        ConfigValue::Null => Ok(()),
        ConfigValue::Bool(b) => {
            *dst = *b;
            Ok(())
        }
        other => Err(err(
            specifier,
            format!("`{field}` must be a boolean, got {}", other.kind()),
        )),
    };
    for (key, raw_val) in entries {
        let val = unwrap_raw(raw_val);
        match key.as_str() {
            "stdio_mode" => match val {
                ConfigValue::Null => {}
                ConfigValue::String(m) => {
                    policy.stdio_mode = match m.as_str() {
                        "drop" => WasmWasiStdioMode::Drop,
                        "bounded_logger" => WasmWasiStdioMode::BoundedLogger,
                        other => {
                            return Err(err(
                                specifier,
                                format!(
                                    "unknown `wasi.stdio_mode` {other:?} (expected \"drop\" or \"bounded_logger\")"
                                ),
                            ));
                        }
                    };
                }
                other => {
                    return Err(err(
                        specifier,
                        format!("`wasi.stdio_mode` must be a string, got {}", other.kind()),
                    ));
                }
            },
            "allow_stdout" => parse_bool("wasi.allow_stdout", val, &mut policy.allow_stdout)?,
            "allow_stderr" => parse_bool("wasi.allow_stderr", val, &mut policy.allow_stderr)?,
            "allow_wall_clock" => {
                parse_bool("wasi.allow_wall_clock", val, &mut policy.allow_wall_clock)?;
            }
            "allow_monotonic_clock" => parse_bool(
                "wasi.allow_monotonic_clock",
                val,
                &mut policy.allow_monotonic_clock,
            )?,
            "env" => match val {
                ConfigValue::Null => {}
                ConfigValue::Object(env_entries) => {
                    for (k, v) in env_entries.as_slice() {
                        match unwrap_raw(v) {
                            ConfigValue::String(s) => {
                                policy.env.insert(k.clone(), s.clone());
                            }
                            other => {
                                return Err(err(
                                    specifier,
                                    format!(
                                        "`wasi.env.{k}` must be a string, got {}",
                                        other.kind()
                                    ),
                                ));
                            }
                        }
                    }
                }
                other => {
                    return Err(err(
                        specifier,
                        format!("`wasi.env` must be an object, got {}", other.kind()),
                    ));
                }
            },
            "args" => match val {
                ConfigValue::Null => {}
                ConfigValue::Array(items) => {
                    for item in items {
                        match unwrap_raw(item) {
                            ConfigValue::String(s) => policy.args.push(s.clone()),
                            other => {
                                return Err(err(
                                    specifier,
                                    format!(
                                        "`wasi.args` entries must be strings, got {}",
                                        other.kind()
                                    ),
                                ));
                            }
                        }
                    }
                }
                other => {
                    return Err(err(
                        specifier,
                        format!(
                            "`wasi.args` must be a list of strings, got {}",
                            other.kind()
                        ),
                    ));
                }
            },
            "max_stdio_line_bytes" if !matches!(val, ConfigValue::Null) => {
                policy.max_stdio_line_bytes =
                    Some(parse_usize(specifier, "wasi.max_stdio_line_bytes", val)?);
            }
            "max_stdio_buffer_bytes" if !matches!(val, ConfigValue::Null) => {
                policy.max_stdio_buffer_bytes =
                    Some(parse_usize(specifier, "wasi.max_stdio_buffer_bytes", val)?);
            }
            "max_stdio_line_bytes" | "max_stdio_buffer_bytes" => {}
            unknown => {
                return Err(err(
                    specifier,
                    format!("unknown WASI policy field `wasi.{unknown}`"),
                ));
            }
        }
    }
    policy.validate().map_err(|e| err(specifier, e))?;
    Ok(policy)
}

fn parse_decl_field_schema(
    specifier: &str,
    field: &str,
    val: &ConfigValue,
) -> Result<WasmConfigFieldSchema, CoreError> {
    let parse_ty = |ty: &str| {
        WasmConfigFieldType::parse(ty).ok_or_else(|| {
            err(
                specifier,
                format!("unknown config_schema type {ty:?} for field `{field}`"),
            )
        })
    };
    match unwrap_raw(val) {
        ConfigValue::String(ty) => Ok(WasmConfigFieldSchema::optional(parse_ty(ty)?)),
        ConfigValue::Object(_) => {
            let ty_str = val
                .get("type")
                .and_then(|v| unwrap_raw(v).as_str())
                .ok_or_else(|| {
                    err(
                        specifier,
                        format!("config_schema field `{field}` requires a `type` string"),
                    )
                })?;
            let required = match val.get("required").map(unwrap_raw) {
                None | Some(ConfigValue::Null) => false,
                Some(ConfigValue::Bool(b)) => *b,
                Some(other) => {
                    return Err(err(
                        specifier,
                        format!(
                            "config_schema field `{field}.required` must be a boolean, got {}",
                            other.kind()
                        ),
                    ));
                }
            };
            Ok(WasmConfigFieldSchema {
                field_type: parse_ty(ty_str)?,
                required,
            })
        }
        other => Err(err(
            specifier,
            format!(
                "config_schema field `{field}` must be a type string or object, got {}",
                other.kind()
            ),
        )),
    }
}

fn parse_decl_config_schema(
    specifier: &str,
    entries: &[(String, ConfigValue)],
) -> Result<WasmConfigSchema, CoreError> {
    let mut schema = WasmConfigSchema::new();
    let has_fields = entries.iter().any(|(k, _)| k == "fields");
    for (key, val) in entries {
        if key == "strict" {
            match unwrap_raw(val) {
                ConfigValue::Bool(b) => schema.strict = *b,
                ConfigValue::Null => {}
                other => {
                    return Err(err(
                        specifier,
                        format!(
                            "`config_schema.strict` must be a boolean, got {}",
                            other.kind()
                        ),
                    ));
                }
            }
        } else if has_fields {
            if key != "fields" {
                return Err(err(specifier, format!("unknown key `config_schema.{key}`")));
            }
            let ConfigValue::Object(field_entries) = unwrap_raw(val) else {
                return Err(err(specifier, "`config_schema.fields` must be an object"));
            };
            for (name, spec) in field_entries.as_slice() {
                schema.fields.insert(
                    name.clone(),
                    parse_decl_field_schema(specifier, name, spec)?,
                );
            }
        } else {
            schema
                .fields
                .insert(key.clone(), parse_decl_field_schema(specifier, key, val)?);
        }
    }
    schema.validate().map_err(|e| err(specifier, e))?;
    Ok(schema)
}

/// Validates a declarative `.wasm` plugin's `config` value against its [`WasmConfigSchema`].
pub fn validate_decl_wasm_config(
    specifier: &str,
    config: Option<&ConfigValue>,
    schema: &WasmConfigSchema,
) -> Result<(), CoreError> {
    schema
        .validate_config_value(specifier, config)
        .map_err(|e| match e {
            WasmHostError::InvalidManifest(msg) => CoreError::custom(msg),
            other => CoreError::from(other),
        })
}
