use std::sync::OnceLock;

use cordis_spec::{ObjectBuilder, SchemaType};

fn add_opt(mut b: ObjectBuilder, keys: &str, ty: impl Fn() -> SchemaType) -> ObjectBuilder {
    for k in keys.split_whitespace() {
        b = b.field(
            k,
            SchemaType::Optional {
                inner: Box::new(ty()),
            },
            false,
        );
    }
    b
}

/// Static, target-independent [`SchemaType`] for declarative `.wasm` manifest fields.
pub fn decl_wasm_manifest_schema() -> &'static SchemaType {
    static SCHEMA: OnceLock<SchemaType> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        let s = || SchemaType::String { min_len: None, max_len: None, one_of: None };
        let u = || SchemaType::Number { min: Some(0.0), max: None, integer: true };
        let opt = |t| SchemaType::Optional { inner: Box::new(t) };
        let arr = || SchemaType::Array { items: Box::new(s()), max_items: None };
        let u8t = SchemaType::Number { min: Some(0.0), max: Some(255.0), integer: true };
        let limits = add_opt(
            SchemaType::object().field("max_event_hops", opt(u8t), false),
            "max_memory_bytes max_payload_bytes max_stdio_line_bytes max_stdio_buffer_bytes max_subscriptions max_routes_per_plugin max_head_hooks_per_plugin max_active_timers min_timer_interval_ms event_queue_capacity max_concurrent_instances max_table_elements max_instances max_tables max_memories init_fuel initial_fuel dispose_fuel epoch_deadline",
            u,
        ).build();
        let stdio = SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["drop".into(), "bounded_logger".into()]) };
        let wasi = add_opt(
            add_opt(
                SchemaType::object()
                    .field("stdio_mode", opt(stdio), false)
                    .field("env", opt(SchemaType::Map { values: Box::new(s()) }), false)
                    .field("args", opt(arr()), false),
                "allow_stdout allow_stderr allow_wall_clock allow_monotonic_clock",
                || SchemaType::Boolean,
            ),
            "max_stdio_line_bytes max_stdio_buffer_bytes",
            u,
        ).build();
        let sig = SchemaType::object()
            .field("algorithm", s(), true)
            .field("public_key", opt(s()), false)
            .field("publicKey", opt(s()), false)
            .field("signature", s(), true)
            .build();
        let b = SchemaType::object()
            .field("inject", opt(SchemaType::Union { variants: vec![s(), arr(), SchemaType::object().lenient().build()] }), false)
            .field("limits", opt(limits), false)
            .field("wasi", opt(wasi), false)
            .field("signature", opt(sig), false);
        let b = add_opt(b, "events allowed_events allowed_outbound_hosts allowedOutboundHosts allowed_env allowedEnv allowed_kv_stores allowedKvStores allowed_variables allowedVariables", || SchemaType::Union { variants: vec![s(), arr()] });
        let b = add_opt(b, "fs_root fsRoot profile blake3 expected_blake3 sha256 expected_sha256", s);
        add_opt(b, "config_schema configSchema", || SchemaType::object().lenient().build()).build()
    })
}

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
mod native {
    use std::collections::{HashMap, HashSet};
    use std::path::PathBuf;

    use cordis_core::CoreError;
    use cordis_package_wasm::{
        WasmConfigEntry, WasmConfigField, WasmConfigFieldSchema, WasmConfigFieldType,
        WasmConfigSchema, WasmConfigValue, WasmManifestLimits, WasmManifestSignature,
        WasmPluginManifest, WasmResourceProfile, WasmWasiPolicy, WasmWasiStdioMode,
        decode_hex_bytes, parse_blake3_hex, parse_sha256_hex,
    };
    use cordis_spec::ConfigValue;

    use crate::host::{decl_name, unwrap_raw};

    fn merr(s: &str, m: impl std::fmt::Display) -> CoreError {
        CoreError::custom(format!("invalid wasm manifest for `{s}`: {m}"))
    }
    fn field<'a>(d: &'a ConfigValue, k1: &str, k2: Option<&str>) -> Option<&'a ConfigValue> {
        d.get(k1)
            .or_else(|| k2.and_then(|k| d.get(k)))
            .map(unwrap_raw)
            .filter(|v| !matches!(v, ConfigValue::Null))
    }
    fn need_str<'a>(s: &str, m: &str, v: &'a ConfigValue) -> Result<&'a str, CoreError> {
        unwrap_raw(v).as_str().ok_or_else(|| merr(s, m))
    }
    fn parse_u64(s: &str, f: &str, v: &ConfigValue) -> Result<u64, CoreError> {
        match unwrap_raw(v) {
            ConfigValue::Int(n) if *n >= 0 => Ok(*n as u64),
            o => Err(merr(
                s,
                format!("`{f}` must be non-negative int, got {}", o.kind()),
            )),
        }
    }

    fn parse_str_set(
        s: &str,
        name: &str,
        val: Option<&ConfigValue>,
    ) -> Result<Option<HashSet<String>>, CoreError> {
        let Some(v) = val else { return Ok(None) };
        let mut set = HashSet::new();
        let mut add = |x: &str| {
            if !x.trim().is_empty() {
                set.insert(x.trim().to_owned());
            }
        };
        match v {
            ConfigValue::String(x) => add(x),
            ConfigValue::Array(items) => {
                for it in items {
                    add(need_str(
                        s,
                        &format!("`{name}` entries must be strings"),
                        it,
                    )?);
                }
            }
            ConfigValue::Object(entries) if name == "inject" => {
                for (k, r) in entries {
                    if !matches!(unwrap_raw(r), ConfigValue::Bool(false) | ConfigValue::Null) {
                        add(k);
                    }
                }
            }
            o => {
                return Err(merr(
                    s,
                    format!("`{name}` must be string/array, got {}", o.kind()),
                ));
            }
        }
        Ok(Some(set))
    }

    fn parse_limits(s: &str, val: &ConfigValue) -> Result<WasmManifestLimits, CoreError> {
        let ConfigValue::Object(entries) = unwrap_raw(val) else {
            return Err(merr(s, "`limits` must be object"));
        };
        let mut l = WasmManifestLimits::default();
        for (k, v) in entries {
            if matches!(unwrap_raw(v), ConfigValue::Null) {
                continue;
            }
            let n = parse_u64(s, k, v)?;
            let u = n as usize;
            match k.as_str() {
                "max_memory_bytes" => l.max_memory_bytes = Some(u),
                "max_payload_bytes" => l.max_payload_bytes = Some(u),
                "max_stdio_line_bytes" => l.max_stdio_line_bytes = Some(u),
                "max_stdio_buffer_bytes" => l.max_stdio_buffer_bytes = Some(u),
                "max_subscriptions" => l.max_subscriptions = Some(u),
                "max_routes_per_plugin" => l.max_routes_per_plugin = Some(u),
                "max_head_hooks_per_plugin" => l.max_head_hooks_per_plugin = Some(u),
                "max_active_timers" => l.max_active_timers = Some(u),
                "event_queue_capacity" => l.event_queue_capacity = Some(u),
                "max_concurrent_instances" => l.max_concurrent_instances = Some(u),
                "max_instances" => l.max_instances = Some(u),
                "max_tables" => l.max_tables = Some(u),
                "max_memories" => l.max_memories = Some(u),
                "min_timer_interval_ms" => l.min_timer_interval_ms = Some(n),
                "init_fuel" => l.init_fuel = Some(n),
                "initial_fuel" => l.initial_fuel = Some(n),
                "dispose_fuel" => l.dispose_fuel = Some(n),
                "epoch_deadline" => l.epoch_deadline = Some(n),
                "max_event_hops" => {
                    l.max_event_hops =
                        Some(u8::try_from(n).map_err(|_| merr(s, "`max_event_hops` > 255"))?)
                }
                "max_table_elements" => {
                    l.max_table_elements = Some(
                        u32::try_from(n).map_err(|_| merr(s, "`max_table_elements` overflow"))?,
                    )
                }
                o => return Err(merr(s, format!("unknown limits field `{o}`"))),
            }
        }
        Ok(l)
    }

    fn parse_wasi(s: &str, val: &ConfigValue) -> Result<WasmWasiPolicy, CoreError> {
        let ConfigValue::Object(entries) = unwrap_raw(val) else {
            return Err(merr(s, "`wasi` must be object"));
        };
        let mut p = WasmWasiPolicy::default();
        for (k, raw) in entries {
            let v = unwrap_raw(raw);
            if matches!(v, ConfigValue::Null) {
                continue;
            }
            match (k.as_str(), v) {
                ("allow_stdout", ConfigValue::Bool(b)) => p.allow_stdout = *b,
                ("allow_stderr", ConfigValue::Bool(b)) => p.allow_stderr = *b,
                ("allow_wall_clock", ConfigValue::Bool(b)) => p.allow_wall_clock = *b,
                ("allow_monotonic_clock", ConfigValue::Bool(b)) => p.allow_monotonic_clock = *b,
                ("stdio_mode", ConfigValue::String(x)) if x == "drop" => {
                    p.stdio_mode = WasmWasiStdioMode::Drop
                }
                ("stdio_mode", ConfigValue::String(x)) if x == "bounded_logger" => {
                    p.stdio_mode = WasmWasiStdioMode::BoundedLogger
                }
                ("max_stdio_line_bytes", _) => {
                    p.max_stdio_line_bytes = Some(parse_u64(s, k, v)? as usize)
                }
                ("max_stdio_buffer_bytes", _) => {
                    p.max_stdio_buffer_bytes = Some(parse_u64(s, k, v)? as usize)
                }
                ("env", ConfigValue::Object(m)) => {
                    for (ek, ev) in m {
                        p.env.insert(
                            ek.clone(),
                            need_str(s, "`wasi.env` values must be strings", ev)?.to_owned(),
                        );
                    }
                }
                ("args", ConfigValue::Array(items)) => {
                    for it in items {
                        p.args.push(
                            need_str(s, "`wasi.args` entries must be strings", it)?.to_owned(),
                        );
                    }
                }
                (o, _) => return Err(merr(s, format!("invalid wasi field `{o}`"))),
            }
        }
        Ok(p)
    }

    fn parse_config_schema(s: &str, val: &ConfigValue) -> Result<WasmConfigSchema, CoreError> {
        let ConfigValue::Object(entries) = unwrap_raw(val) else {
            return Err(merr(s, "`config_schema` must be object"));
        };
        let (src, strict) = match entries.get("fields").map(unwrap_raw) {
            Some(ConfigValue::Object(f)) => (
                f,
                matches!(
                    entries.get("strict").map(unwrap_raw),
                    Some(ConfigValue::Bool(true))
                ),
            ),
            _ => (entries, false),
        };
        let ftype = |ty: &str| match ty.trim().to_ascii_lowercase().as_str() {
            "string" | "str" => Ok(WasmConfigFieldType::String),
            "int" | "integer" => Ok(WasmConfigFieldType::Int),
            "float" | "number" => Ok(WasmConfigFieldType::Float),
            "bool" | "boolean" => Ok(WasmConfigFieldType::Bool),
            "array" | "list" => Ok(WasmConfigFieldType::Array),
            "object" | "map" => Ok(WasmConfigFieldType::Object),
            "any" => Ok(WasmConfigFieldType::Any),
            o => Err(merr(s, format!("unknown config_schema type `{o}`"))),
        };
        let mut fields = HashMap::new();
        for (fname, fspec) in src {
            let fs = match unwrap_raw(fspec) {
                ConfigValue::String(ty) => WasmConfigFieldSchema::optional(ftype(ty)?),
                ConfigValue::Object(o) => {
                    let ty = o
                        .get("type")
                        .and_then(|v| unwrap_raw(v).as_str())
                        .ok_or_else(|| merr(s, format!("config_schema.{fname} needs `type`")))?;
                    WasmConfigFieldSchema {
                        field_type: ftype(ty)?,
                        required: matches!(
                            o.get("required").map(unwrap_raw),
                            Some(ConfigValue::Bool(true))
                        ),
                    }
                }
                _ => return Err(merr(s, format!("invalid config_schema.{fname}"))),
            };
            fields.insert(fname.clone(), fs);
        }
        Ok(WasmConfigSchema { fields, strict })
    }

    fn parse_sig(s: &str, val: &ConfigValue) -> Result<WasmManifestSignature, CoreError> {
        let ConfigValue::Object(o) = unwrap_raw(val) else {
            return Err(merr(s, "`signature` must be object"));
        };
        let gs = |k, a: Option<&str>| {
            o.get(k)
                .or_else(|| a.and_then(|al| o.get(al)))
                .and_then(|v| unwrap_raw(v).as_str())
                .ok_or_else(|| merr(s, format!("`signature.{k}` required")))
        };
        Ok(WasmManifestSignature {
            algorithm: gs("algorithm", None)?.to_owned(),
            public_key: decode_hex_bytes(gs("public_key", Some("publicKey"))?)
                .map_err(|e| merr(s, format!("signature.public_key: {e}")))?,
            signature: decode_hex_bytes(gs("signature", None)?)
                .map_err(|e| merr(s, format!("signature.signature: {e}")))?,
        })
    }

    fn parse_hex<T, E: std::fmt::Display>(
        s: &str,
        lbl: &str,
        v: &ConfigValue,
        f: impl Fn(&str) -> Result<T, E>,
    ) -> Result<String, CoreError> {
        let x = need_str(s, &format!("`{lbl}` must be hex string"), v)?;
        f(x).map_err(|e| merr(s, e))?;
        Ok(x.trim().to_ascii_lowercase())
    }

    pub fn parse_decl_wasm_manifest(decl: &ConfigValue) -> Result<WasmPluginManifest, CoreError> {
        resolve_decl_wasm_manifest_with_sidecar(decl, None)
    }

    pub(crate) fn resolve_decl_wasm_manifest_with_sidecar(
        decl: &ConfigValue,
        sidecar: Option<(PathBuf, WasmPluginManifest)>,
    ) -> Result<WasmPluginManifest, CoreError> {
        let spec = decl_name(decl);
        let logical = decl
            .spec_id()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&spec)
            .to_owned();
        let (mut m, signed, sc_path) = match sidecar {
            Some((p, m)) => {
                let s = m.signature.is_some();
                (m, s, Some(p))
            }
            None => (WasmPluginManifest::new(logical.clone()), false, None),
        };
        let deny = |k: &str| {
            let p = sc_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            merr(
                &spec,
                format!("inline `{k}` cannot alter signed sidecar {p}"),
            )
        };
        for (k, a, dst) in [
            ("inject", None, &mut m.inject),
            ("events", Some("allowed_events"), &mut m.allowed_events),
            (
                "allowed_outbound_hosts",
                Some("allowedOutboundHosts"),
                &mut m.allowed_outbound_hosts,
            ),
            ("allowed_env", Some("allowedEnv"), &mut m.allowed_env),
            (
                "allowed_kv_stores",
                Some("allowedKvStores"),
                &mut m.allowed_kv_stores,
            ),
            (
                "allowed_variables",
                Some("allowedVariables"),
                &mut m.allowed_variables,
            ),
        ] {
            if let Some(v) = parse_str_set(&spec, k, field(decl, k, a))? {
                if signed && v != *dst {
                    return Err(deny(k));
                }
                if !signed {
                    *dst = v;
                }
            }
        }
        macro_rules! opt {
            ($k:expr, $a:expr, $dst:expr, $fill:expr, $parse:expr) => {
                if let Some(raw) = field(decl, $k, $a) {
                    let v = ($parse)(raw)?;
                    if signed && $dst.as_ref() != Some(&v) && !($fill && $dst.is_none()) {
                        return Err(deny($k));
                    }
                    $dst = Some(v);
                }
            };
        }
        opt!("fs_root", Some("fsRoot"), m.fs_root, false, |v| {
            need_str(&spec, "`fs_root` must be string", v).map(str::to_owned)
        });
        opt!("profile", None, m.profile, false, |v| {
            let p = need_str(&spec, "`profile` must be string", v)?;
            WasmResourceProfile::parse(p).ok_or_else(|| merr(&spec, "invalid `profile`"))
        });
        opt!("limits", None, m.limits, false, |v| parse_limits(&spec, v));
        opt!("wasi", None, m.wasi, false, |v| parse_wasi(&spec, v));
        opt!(
            "config_schema",
            Some("configSchema"),
            m.config_schema,
            false,
            |v| { parse_config_schema(&spec, v) }
        );
        opt!("signature", None, m.signature, false, |v| parse_sig(
            &spec, v
        ));
        opt!(
            "blake3",
            Some("expected_blake3"),
            m.expected_blake3,
            true,
            |v| { parse_hex(&spec, "blake3", v, parse_blake3_hex) }
        );
        opt!(
            "sha256",
            Some("expected_sha256"),
            m.expected_sha256,
            true,
            |v| { parse_hex(&spec, "sha256", v, parse_sha256_hex) }
        );
        if m.name.trim().is_empty() {
            m.name = logical;
        }
        m.validate().map_err(|e| merr(&spec, e))?;
        Ok(m)
    }

    pub fn lower_config_value_to_entries(
        value: &ConfigValue,
    ) -> Result<Vec<WasmConfigEntry>, CoreError> {
        let ConfigValue::Object(entries) = unwrap_raw(value) else {
            return Ok(Vec::new());
        };
        entries
            .iter()
            .map(|(k, v)| {
                let mut nodes = Vec::new();
                let value = lower_val(v, 0, &mut nodes)?;
                Ok(WasmConfigEntry {
                    key: k.clone(),
                    value,
                    nodes,
                })
            })
            .collect()
    }

    fn lower_val(
        val: &ConfigValue,
        depth: usize,
        nodes: &mut Vec<WasmConfigValue>,
    ) -> Result<WasmConfigValue, CoreError> {
        if depth > 32 || nodes.len() >= 2_048 {
            return Err(CoreError::custom("WASM config exceeds depth or node limit"));
        }
        match unwrap_raw(val) {
            ConfigValue::Null => Ok(WasmConfigValue::Null),
            ConfigValue::Bool(b) => Ok(WasmConfigValue::Bool(*b)),
            ConfigValue::Int(i) => Ok(WasmConfigValue::Int(*i)),
            ConfigValue::Float(f) => Ok(WasmConfigValue::Float(*f)),
            ConfigValue::String(s) => Ok(WasmConfigValue::String(s.clone())),
            ConfigValue::Array(items) => {
                let mut idxs = Vec::with_capacity(items.len());
                for it in items {
                    let v = lower_val(it, depth + 1, nodes)?;
                    idxs.push(nodes.len() as u32);
                    nodes.push(v);
                }
                Ok(WasmConfigValue::Array(idxs))
            }
            ConfigValue::Object(entries) => {
                let mut fields = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    let lv = lower_val(v, depth + 1, nodes)?;
                    let node = nodes.len() as u32;
                    nodes.push(lv);
                    fields.push(WasmConfigField {
                        key: k.clone(),
                        node,
                    });
                }
                Ok(WasmConfigValue::Object(fields))
            }
            o => Err(CoreError::custom(format!(
                "unsupported WASM config kind: {}",
                o.kind()
            ))),
        }
    }

    pub fn validate_decl_wasm_config(
        spec: &str,
        cfg: Option<&ConfigValue>,
        schema: &WasmConfigSchema,
    ) -> Result<(), CoreError> {
        let entries = match cfg {
            Some(v) if !matches!(unwrap_raw(v), ConfigValue::Null) => {
                lower_config_value_to_entries(v)?
            }
            _ => Vec::new(),
        };
        schema
            .validate_config_entries(spec, &entries)
            .map_err(|e| merr(spec, e))
    }
}

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub(crate) use native::resolve_decl_wasm_manifest_with_sidecar;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub use native::{
    lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config,
};
