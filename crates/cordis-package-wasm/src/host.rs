mod state;
mod support;

use crate::abi::{
    ConflictPolicy, NamedTimerInfo, NamedTimerKind, SsrHeadElement, WasmPluginAbiVersion,
    encode_postcard,
};
use crate::manifest::{WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema};
use std::collections::HashMap;
use wasmtime::component::InstancePre;

wasmtime::component::bindgen!({
    path: "wit/cordis-plugin.wit",
    world: "plugin",
    imports: { default: async },
    exports: { default: async },
});

pub(crate) mod v2 {
    wasmtime::component::bindgen!({
        path: "wit/v0_2_0/cordis-plugin.wit",
        world: "plugin",
        imports: { default: async },
        exports: { default: async },
    });

    pub(crate) mod config_schema_bindings {
        wasmtime::component::bindgen!({
            path: "wit/v0_2_0/cordis-plugin.wit",
            world: "plugin-with-schema",
            imports: { default: async },
            exports: { default: async },
            with: {
                "cordis:plugin/types@0.2.0": super::cordis::plugin::types,
                "cordis:plugin/service@0.2.0": super::cordis::plugin::service,
                "cordis:plugin/events@0.2.0": super::cordis::plugin::events,
                "cordis:plugin/fs@0.2.0": super::cordis::plugin::fs,
                "cordis:plugin/http@0.2.0": super::cordis::plugin::http,
                "cordis:plugin/timer@0.2.0": super::cordis::plugin::timer,
                "cordis:plugin/logger@0.2.0": super::cordis::plugin::logger,
                "cordis:plugin/env@0.2.0": super::cordis::plugin::env,
                "cordis:plugin/server@0.2.0": super::cordis::plugin::server,
                "cordis:plugin/ssr@0.2.0": super::cordis::plugin::ssr,
                "cordis:plugin/package-manager@0.2.0": super::cordis::plugin::package_manager,
                "cordis:plugin/kv@0.2.0": super::cordis::plugin::kv,
                "cordis:plugin/variables@0.2.0": super::cordis::plugin::variables,
            },
        });
    }
}

pub(crate) enum VersionedPluginPre {
    V0_1_0(PluginPre<WasmStoreState>),
    V0_2_0(v2::PluginPre<WasmStoreState>),
}

impl VersionedPluginPre {
    #[inline]
    pub(crate) fn abi_version(&self) -> WasmPluginAbiVersion {
        match self {
            Self::V0_1_0(_) => WasmPluginAbiVersion::V0_1_0,
            Self::V0_2_0(_) => WasmPluginAbiVersion::V0_2_0,
        }
    }

    #[inline]
    pub(crate) fn instance_pre(&self) -> &InstancePre<WasmStoreState> {
        match self {
            Self::V0_1_0(pre) => pre.instance_pre(),
            Self::V0_2_0(pre) => pre.instance_pre(),
        }
    }
}

pub(crate) enum VersionedPlugin {
    V0_1_0(Plugin),
    V0_2_0(v2::Plugin),
}

pub(crate) const MAX_CONFIG_TREE_DEPTH: usize = 64;
pub(crate) const MAX_CONFIG_TREE_NODES: usize = 16_384;
pub(crate) const WIT_CONFIG_SCHEMA_FIELD_OVERHEAD_BYTES: usize = 2;

struct ConversionBudget {
    nodes_used: usize,
    max_nodes: usize,
    bytes_used: usize,
    max_bytes: usize,
}

impl ConversionBudget {
    const fn new(max_nodes: usize, max_bytes: usize) -> Self {
        Self {
            nodes_used: 0,
            max_nodes,
            bytes_used: 0,
            max_bytes,
        }
    }

    fn check_nodes(&self, add: usize) -> Result<usize, String> {
        let next = self.nodes_used.saturating_add(add);
        if next > self.max_nodes {
            return Err(format!(
                "SSR props expanded node count exceeds maximum allowed ({})",
                self.max_nodes
            ));
        }
        Ok(next)
    }

    fn charge_nodes(&mut self, add: usize) -> Result<(), String> {
        self.nodes_used = self.check_nodes(add)?;
        Ok(())
    }

    fn check_bytes(&self, add: usize) -> Result<usize, String> {
        let next = self.bytes_used.saturating_add(add);
        if next > self.max_bytes {
            return Err(format!(
                "SSR props expanded payload ({next} bytes) exceeds maximum allowed ({} bytes)",
                self.max_bytes
            ));
        }
        Ok(next)
    }

    fn charge_bytes(&mut self, add: usize) -> Result<(), String> {
        self.bytes_used = self.check_bytes(add)?;
        Ok(())
    }
}

#[cfg(not(feature = "template-bridge"))]
#[derive(serde::Serialize)]
enum TemplatePropValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    List(Vec<TemplatePropValue>),
    Map(HashMap<String, TemplatePropValue>),
}

#[cfg(feature = "template-bridge")]
type TemplatePropValue = cordis_template::TemplateValue;

fn estimate_wit_config_value_bytes(value: &wit_v2::types::ConfigValue) -> usize {
    match value {
        wit_v2::types::ConfigValue::NullVal | wit_v2::types::ConfigValue::BoolVal(_) => 1,
        wit_v2::types::ConfigValue::IntVal(_) | wit_v2::types::ConfigValue::FloatVal(_) => 8,
        wit_v2::types::ConfigValue::StringVal(s) => s.len().saturating_add(4),
        wit_v2::types::ConfigValue::ArrayVal(indices) => {
            indices.len().saturating_mul(4).saturating_add(4)
        }
        wit_v2::types::ConfigValue::ObjectVal(fields) => fields.iter().fold(4usize, |acc, f| {
            acc.saturating_add(f.key.len()).saturating_add(8)
        }),
    }
}

pub(crate) fn estimate_wit_config_entries_bytes(entries: &[wit_v2::types::ConfigEntry]) -> usize {
    entries.iter().fold(0usize, |acc, entry| {
        let entry_bytes = entry.nodes.iter().fold(
            entry
                .key
                .len()
                .saturating_add(estimate_wit_config_value_bytes(&entry.value))
                .saturating_add(8),
            |n_acc, node| n_acc.saturating_add(estimate_wit_config_value_bytes(node)),
        );
        acc.saturating_add(entry_bytes)
    })
}

fn convert_wit_config_node(
    value: &wit_v2::types::ConfigValue,
    nodes: &[wit_v2::types::ConfigValue],
    depth: usize,
    active: &mut [bool],
    budget: &mut ConversionBudget,
) -> Result<TemplatePropValue, String> {
    budget.charge_nodes(1)?;
    match value {
        wit_v2::types::ConfigValue::NullVal => {
            budget.charge_bytes(1)?;
            Ok(TemplatePropValue::Null)
        }
        wit_v2::types::ConfigValue::BoolVal(b) => {
            budget.charge_bytes(1)?;
            Ok(TemplatePropValue::Bool(*b))
        }
        wit_v2::types::ConfigValue::IntVal(i) => {
            budget.charge_bytes(8)?;
            Ok(TemplatePropValue::Int(*i))
        }
        wit_v2::types::ConfigValue::FloatVal(f) => {
            budget.charge_bytes(8)?;
            Ok(TemplatePropValue::Float(*f))
        }
        wit_v2::types::ConfigValue::StringVal(s) => {
            budget.charge_bytes(s.len().saturating_add(1))?;
            Ok(TemplatePropValue::String(s.clone()))
        }
        wit_v2::types::ConfigValue::ArrayVal(indices) => {
            if depth >= MAX_CONFIG_TREE_DEPTH {
                return Err(format!(
                    "SSR props nesting depth exceeds maximum allowed ({MAX_CONFIG_TREE_DEPTH})"
                ));
            }
            budget.charge_bytes(1)?;
            budget.check_nodes(indices.len())?;
            budget.check_bytes(indices.len())?;
            let mut list = Vec::with_capacity(indices.len());
            for &idx in indices {
                let i = idx as usize;
                let child = nodes.get(i).ok_or_else(|| {
                    format!(
                        "SSR props array node index {idx} out of bounds (len {})",
                        nodes.len()
                    )
                })?;
                if active[i] {
                    return Err(format!("SSR props cycle detected at node index {idx}"));
                }
                active[i] = true;
                let converted = convert_wit_config_node(child, nodes, depth + 1, active, budget);
                active[i] = false;
                list.push(converted?);
            }
            Ok(TemplatePropValue::List(list))
        }
        wit_v2::types::ConfigValue::ObjectVal(fields) => {
            if depth >= MAX_CONFIG_TREE_DEPTH {
                return Err(format!(
                    "SSR props nesting depth exceeds maximum allowed ({MAX_CONFIG_TREE_DEPTH})"
                ));
            }
            budget.charge_bytes(1)?;
            budget.check_nodes(fields.len())?;
            budget.check_bytes(fields.len())?;
            let mut map = HashMap::with_capacity(fields.len());
            for field in fields {
                budget.charge_bytes(field.key.len().saturating_add(1))?;
                let i = field.node as usize;
                let child = nodes.get(i).ok_or_else(|| {
                    format!(
                        "SSR props object field `{}` node index {} out of bounds (len {})",
                        field.key,
                        field.node,
                        nodes.len()
                    )
                })?;
                if active[i] {
                    return Err(format!(
                        "SSR props cycle detected at node index {}",
                        field.node
                    ));
                }
                active[i] = true;
                let converted = convert_wit_config_node(child, nodes, depth + 1, active, budget);
                active[i] = false;
                map.insert(field.key.clone(), converted?);
            }
            Ok(TemplatePropValue::Map(map))
        }
    }
}

#[doc(hidden)]
pub fn wit_config_entries_to_template_props_bytes(
    entries: &[wit_v2::types::ConfigEntry],
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let mut budget = ConversionBudget::new(MAX_CONFIG_TREE_NODES, max_bytes);
    budget.check_nodes(entries.len())?;
    budget.check_bytes(entries.len())?;
    let mut map: HashMap<String, TemplatePropValue> = HashMap::with_capacity(entries.len());
    for entry in entries {
        budget.charge_bytes(entry.key.len().saturating_add(1))?;
        let mut active = if entry.nodes.is_empty() {
            Vec::new()
        } else {
            vec![false; entry.nodes.len()]
        };
        let val = convert_wit_config_node(&entry.value, &entry.nodes, 0, &mut active, &mut budget)?;
        map.insert(entry.key.clone(), val);
    }
    let encoded = encode_postcard(&map).map_err(|err| err.to_string())?;
    if encoded.len() > max_bytes {
        return Err(format!(
            "SSR props encoded payload ({} bytes) exceeds maximum allowed ({max_bytes} bytes)",
            encoded.len()
        ));
    }
    Ok(encoded)
}

#[doc(hidden)]
pub fn estimate_wit_config_schema_bytes(schema: &wit_v2_schema::ConfigSchema) -> usize {
    schema.fields.iter().fold(0usize, |acc, f| {
        acc.saturating_add(WIT_CONFIG_SCHEMA_FIELD_OVERHEAD_BYTES)
            .saturating_add(f.name.len())
    })
}

fn convert_wit_config_field_type(ft: wit_v2_schema::ConfigFieldType) -> WasmConfigFieldType {
    match ft {
        wit_v2_schema::ConfigFieldType::StringType => WasmConfigFieldType::String,
        wit_v2_schema::ConfigFieldType::IntType => WasmConfigFieldType::Int,
        wit_v2_schema::ConfigFieldType::FloatType => WasmConfigFieldType::Float,
        wit_v2_schema::ConfigFieldType::NumberType => WasmConfigFieldType::Number,
        wit_v2_schema::ConfigFieldType::BoolType => WasmConfigFieldType::Bool,
        wit_v2_schema::ConfigFieldType::ArrayType => WasmConfigFieldType::Array,
        wit_v2_schema::ConfigFieldType::ObjectType => WasmConfigFieldType::Object,
        wit_v2_schema::ConfigFieldType::AnyType => WasmConfigFieldType::Any,
    }
}

#[doc(hidden)]
pub fn from_wit_config_schema(schema: wit_v2_schema::ConfigSchema) -> WasmConfigSchema {
    if let Some(invalid) = schema.fields.iter().find(|f| f.name.trim().is_empty()) {
        let mut fields = HashMap::with_capacity(1);
        fields.insert(
            invalid.name.clone(),
            WasmConfigFieldSchema {
                field_type: convert_wit_config_field_type(invalid.field_type),
                required: invalid.required,
            },
        );
        return WasmConfigSchema {
            fields,
            strict: schema.strict,
        };
    }
    let mut fields = HashMap::with_capacity(schema.fields.len());
    for f in schema.fields {
        fields.insert(
            f.name,
            WasmConfigFieldSchema {
                field_type: convert_wit_config_field_type(f.field_type),
                required: f.required,
            },
        );
    }
    WasmConfigSchema {
        fields,
        strict: schema.strict,
    }
}

pub(crate) fn to_wit_page_info(path: &str, title: &str) -> wit_v2::ssr::PageInfo {
    wit_v2::ssr::PageInfo {
        path: path.to_owned(),
        title: title.to_owned(),
    }
}

#[inline]
pub(crate) fn wit_head_element_byte_len(el: &wit_v2::ssr::HeadElement) -> usize {
    match el {
        wit_v2::ssr::HeadElement::Meta(m) => m.name.len().saturating_add(m.content.len()),
        wit_v2::ssr::HeadElement::Link(l) => l.rel.len().saturating_add(l.href.len()),
        wit_v2::ssr::HeadElement::Style(css) => css.len(),
    }
}

pub(crate) fn from_wit_head_element(el: wit_v2::ssr::HeadElement) -> SsrHeadElement {
    match el {
        wit_v2::ssr::HeadElement::Meta(m) => SsrHeadElement::Meta {
            name: m.name,
            content: m.content,
        },
        wit_v2::ssr::HeadElement::Link(l) => SsrHeadElement::Link {
            rel: l.rel,
            href: l.href,
        },
        wit_v2::ssr::HeadElement::Style(css) => SsrHeadElement::Style(css),
    }
}

pub(crate) fn from_wit_conflict_policy(policy: wit_v2::timer::ConflictPolicy) -> ConflictPolicy {
    match policy {
        wit_v2::timer::ConflictPolicy::Reject => ConflictPolicy::Reject,
        wit_v2::timer::ConflictPolicy::Replace => ConflictPolicy::Replace,
    }
}

pub(crate) fn from_wit_named_timer_kind(kind: wit_v2::timer::NamedTimerKind) -> NamedTimerKind {
    match kind {
        wit_v2::timer::NamedTimerKind::Timeout(delay_ms) => NamedTimerKind::Timeout { delay_ms },
        wit_v2::timer::NamedTimerKind::Interval(delay_ms) => NamedTimerKind::Interval { delay_ms },
        wit_v2::timer::NamedTimerKind::Cron(c) => NamedTimerKind::Cron {
            expression: c.expression,
            utc_offset_secs: c.utc_offset_secs,
        },
    }
}

pub(crate) fn to_wit_named_timer_info(info: NamedTimerInfo) -> wit_v2::timer::NamedTimerInfo {
    let kind = match info.kind {
        NamedTimerKind::Timeout { delay_ms } => wit_v2::timer::NamedTimerKind::Timeout(delay_ms),
        NamedTimerKind::Interval { delay_ms } => wit_v2::timer::NamedTimerKind::Interval(delay_ms),
        NamedTimerKind::Cron {
            expression,
            utc_offset_secs,
        } => wit_v2::timer::NamedTimerKind::Cron(wit_v2::timer::CronSchedule {
            expression,
            utc_offset_secs,
        }),
    };
    wit_v2::timer::NamedTimerInfo {
        name: info.name,
        timer_id: info.timer_id,
        kind,
        next_run_utc_ms: info.next_run_utc_ms,
        paused: info.paused,
        last_run_utc_ms: info.last_run_utc_ms,
        run_count: info.run_count,
        skipped_count: info.skipped_count,
        running: info.running,
    }
}

pub use state::WasmStoreState;
pub(crate) use state::{
    from_wit_http_response, to_wit_config_entries, to_wit_http_request, to_wit_watch_event,
};
pub(crate) use support::WasmRpcOutput;
pub use support::{
    CapabilitySource, OutboundHostMatcher, WasmCapabilitySet, WasmEvent, WasmFsScope,
    WasmRpcCallerContext, WasmRpcContextHandler, WasmRpcHandler, WasmRpcService,
    format_capability_denial, format_capability_denial_with_source,
};
#[doc(hidden)]
pub use support::{PluginResourceRegistry, SharedWasmEvent, WasmEventRouter};
#[doc(hidden)]
pub use v2::config_schema_bindings::exports::cordis::plugin::config_schema as wit_v2_schema;
#[doc(hidden)]
pub use v2::cordis::plugin as wit_v2;
