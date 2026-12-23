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
        let sig = add_opt(SchemaType::object().field("algorithm", s(), true).field("signature", s(), true), "public_key publicKey", s).build();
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
        WasmConfigEntry, WasmConfigField, WasmConfigSchema, WasmConfigValue, WasmManifestLimits,
        WasmManifestSignature, WasmPluginManifest, WasmResourceProfile, WasmWasiPolicy,
        parse_blake3_hex, parse_sha256_hex,
    };
    use cordis_spec::ConfigValue;
    use serde::Deserialize;

    use crate::include::host::{decl_name, unwrap_raw};

    fn merr(s: &str, m: impl std::fmt::Display) -> CoreError {
        CoreError::custom(format!("invalid wasm manifest for `{s}`: {m}"))
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringSetInput {
        Single(String),
        List(Vec<String>),
    }

    impl StringSetInput {
        fn into_set(self) -> HashSet<String> {
            let mut set = HashSet::new();
            let mut add = |s: &str| {
                let t = s.trim();
                if !t.is_empty() {
                    set.insert(t.to_owned());
                }
            };
            match self {
                Self::Single(s) => add(&s),
                Self::List(items) => {
                    for s in items {
                        add(&s);
                    }
                }
            }
            set
        }
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum InjectInput {
        Single(String),
        List(Vec<String>),
        Map(HashMap<String, serde_json::Value>),
    }

    impl InjectInput {
        fn into_set(self) -> HashSet<String> {
            let mut set = HashSet::new();
            let mut add = |s: &str| {
                let t = s.trim();
                if !t.is_empty() {
                    set.insert(t.to_owned());
                }
            };
            match self {
                Self::Single(s) => add(&s),
                Self::List(items) => {
                    for s in items {
                        add(&s);
                    }
                }
                Self::Map(entries) => {
                    for (k, v) in entries {
                        if !matches!(v, serde_json::Value::Bool(false) | serde_json::Value::Null) {
                            add(&k);
                        }
                    }
                }
            }
            set
        }
    }

    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct DeclManifestOverlay {
        inject: Option<InjectInput>,
        #[serde(alias = "allowed_events")]
        events: Option<StringSetInput>,
        #[serde(alias = "allowedOutboundHosts")]
        allowed_outbound_hosts: Option<StringSetInput>,
        #[serde(alias = "allowedEnv")]
        allowed_env: Option<StringSetInput>,
        #[serde(alias = "allowedKvStores")]
        allowed_kv_stores: Option<StringSetInput>,
        #[serde(alias = "allowedVariables")]
        allowed_variables: Option<StringSetInput>,
        #[serde(alias = "fsRoot")]
        fs_root: Option<String>,
        profile: Option<WasmResourceProfile>,
        limits: Option<WasmManifestLimits>,
        wasi: Option<WasmWasiPolicy>,
        #[serde(alias = "configSchema")]
        config_schema: Option<WasmConfigSchema>,
        signature: Option<WasmManifestSignature>,
        #[serde(alias = "expected_blake3")]
        blake3: Option<String>,
        #[serde(alias = "expected_sha256")]
        sha256: Option<String>,
    }

    fn decl_to_json(entries: &[(String, ConfigValue)]) -> serde_json::Value {
        let mut map = serde_json::Map::with_capacity(entries.len());
        for (k, v) in entries {
            let strip = matches!(k.as_str(), "limits" | "wasi");
            map.insert(k.clone(), config_value_to_json(v, strip));
        }
        serde_json::Value::Object(map)
    }

    fn config_value_to_json(val: &ConfigValue, strip_nulls: bool) -> serde_json::Value {
        match unwrap_raw(val) {
            ConfigValue::Null => serde_json::Value::Null,
            ConfigValue::Bool(b) => serde_json::Value::Bool(*b),
            ConfigValue::Int(i) => serde_json::Value::Number((*i).into()),
            ConfigValue::Float(f) => serde_json::Number::from_f64(*f)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
            ConfigValue::String(s) => serde_json::Value::String(s.clone()),
            ConfigValue::Array(items) => serde_json::Value::Array(
                items
                    .iter()
                    .map(|it| config_value_to_json(it, false))
                    .collect(),
            ),
            ConfigValue::Object(entries) => {
                let mut map = serde_json::Map::with_capacity(entries.len());
                for (k, v) in entries {
                    let inner = unwrap_raw(v);
                    if strip_nulls && matches!(inner, ConfigValue::Null) {
                        continue;
                    }
                    map.insert(k.clone(), config_value_to_json(inner, false));
                }
                serde_json::Value::Object(map)
            }
            ConfigValue::JsExpr(e) => {
                let mut map = serde_json::Map::with_capacity(1);
                map.insert("__jsExpr".to_owned(), serde_json::Value::String(e.clone()));
                serde_json::Value::Object(map)
            }
            ConfigValue::Opaque(id) => serde_json::Value::Number((*id).into()),
            ConfigValue::RawValue(_) => unreachable!("unwrap_raw removes all RawValue wrappers"),
        }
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
        let overlay: DeclManifestOverlay = match unwrap_raw(decl) {
            ConfigValue::Object(entries) => {
                let json = decl_to_json(entries);
                serde_json::from_value(json).map_err(|e| merr(&spec, e))?
            }
            _ => DeclManifestOverlay::default(),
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
        let set =
            |k, v: Option<HashSet<String>>, dst: &mut HashSet<String>| -> Result<(), CoreError> {
                if let Some(v) = v {
                    if signed && v != *dst {
                        return Err(deny(k));
                    }
                    if !signed {
                        *dst = v;
                    }
                }
                Ok(())
            };
        set(
            "inject",
            overlay.inject.map(InjectInput::into_set),
            &mut m.inject,
        )?;
        set(
            "events",
            overlay.events.map(StringSetInput::into_set),
            &mut m.allowed_events,
        )?;
        set(
            "allowed_outbound_hosts",
            overlay.allowed_outbound_hosts.map(StringSetInput::into_set),
            &mut m.allowed_outbound_hosts,
        )?;
        set(
            "allowed_env",
            overlay.allowed_env.map(StringSetInput::into_set),
            &mut m.allowed_env,
        )?;
        set(
            "allowed_kv_stores",
            overlay.allowed_kv_stores.map(StringSetInput::into_set),
            &mut m.allowed_kv_stores,
        )?;
        set(
            "allowed_variables",
            overlay.allowed_variables.map(StringSetInput::into_set),
            &mut m.allowed_variables,
        )?;
        macro_rules! opt {
            ($k:expr, $val:expr => $dst:expr; $fill:expr) => {
                if let Some(v) = $val {
                    if signed && $dst.as_ref() != Some(&v) && !($fill && $dst.is_none()) {
                        return Err(deny($k));
                    }
                    $dst = Some(v);
                }
            };
        }
        opt!("fs_root", overlay.fs_root => m.fs_root; false);
        opt!("profile", overlay.profile => m.profile; false);
        opt!("limits", overlay.limits => m.limits; false);
        opt!("wasi", overlay.wasi => m.wasi; false);
        opt!("config_schema", overlay.config_schema => m.config_schema; false);
        opt!("signature", overlay.signature => m.signature; false);
        if let Some(raw) = overlay.blake3 {
            parse_blake3_hex(&raw).map_err(|e| merr(&spec, e))?;
            let norm = raw.trim().to_ascii_lowercase();
            opt!("blake3", Some(norm) => m.expected_blake3; true);
        }
        if let Some(raw) = overlay.sha256 {
            parse_sha256_hex(&raw).map_err(|e| merr(&spec, e))?;
            let norm = raw.trim().to_ascii_lowercase();
            opt!("sha256", Some(norm) => m.expected_sha256; true);
        }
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
        let push = |v, ns: &mut Vec<WasmConfigValue>| -> Result<u32, CoreError> {
            let lv = lower_val(v, depth + 1, ns)?;
            let idx = ns.len() as u32;
            ns.push(lv);
            Ok(idx)
        };
        match unwrap_raw(val) {
            ConfigValue::Null => Ok(WasmConfigValue::Null),
            ConfigValue::Bool(b) => Ok(WasmConfigValue::Bool(*b)),
            ConfigValue::Int(i) => Ok(WasmConfigValue::Int(*i)),
            ConfigValue::Float(f) => Ok(WasmConfigValue::Float(*f)),
            ConfigValue::String(s) => Ok(WasmConfigValue::String(s.clone())),
            ConfigValue::Array(items) => Ok(WasmConfigValue::Array(
                items
                    .iter()
                    .map(|it| push(it, nodes))
                    .collect::<Result<_, _>>()?,
            )),
            ConfigValue::Object(entries) => Ok(WasmConfigValue::Object(
                entries
                    .iter()
                    .map(|(k, v)| {
                        Ok(WasmConfigField {
                            key: k.clone(),
                            node: push(v, nodes)?,
                        })
                    })
                    .collect::<Result<_, CoreError>>()?,
            )),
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
