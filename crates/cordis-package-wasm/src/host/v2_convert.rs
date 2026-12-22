use super::v2::config_schema_bindings::exports::cordis::plugin::config_schema as wit_v2_schema;
use super::v2::cordis::plugin as wit_v2;
use crate::abi::{ConflictPolicy, NamedTimerInfo, NamedTimerKind, SsrHeadElement, encode_postcard};
use crate::manifest::{WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema};
use std::collections::HashMap;

/// Maximum nesting depth permitted when converting flat-table `list<config-entry>` props into
/// structured template prop trees.
pub(crate) const MAX_CONFIG_TREE_DEPTH: usize = 64;

/// Maximum total expanded nodes permitted across all entries when converting flat-table
/// `list<config-entry>` props into structured template prop trees.
pub(crate) const MAX_CONFIG_TREE_NODES: usize = 16_384;

/// Fixed per-field byte overhead (1-byte `field_type` + 1-byte `required`) counted by
/// [`estimate_wit_config_schema_bytes`] so empty-named `ConfigField` items never estimate to 0
/// bytes.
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

    #[inline]
    fn charge_nodes(&mut self, count: usize) -> Result<(), String> {
        let next = self.nodes_used.saturating_add(count);
        if next > self.max_nodes {
            return Err(format!(
                "SSR props expanded node count exceeds maximum allowed ({})",
                self.max_nodes
            ));
        }
        self.nodes_used = next;
        Ok(())
    }

    #[inline]
    fn check_additional_nodes(&self, count: usize) -> Result<(), String> {
        if self.nodes_used.saturating_add(count) > self.max_nodes {
            return Err(format!(
                "SSR props expanded node count exceeds maximum allowed ({})",
                self.max_nodes
            ));
        }
        Ok(())
    }

    #[inline]
    fn charge_bytes(&mut self, bytes: usize) -> Result<(), String> {
        let next = self.bytes_used.saturating_add(bytes);
        if next > self.max_bytes {
            return Err(format!(
                "SSR props expanded payload ({next} bytes) exceeds maximum allowed ({} bytes)",
                self.max_bytes
            ));
        }
        self.bytes_used = next;
        Ok(())
    }

    #[inline]
    fn check_additional_bytes(&self, bytes: usize) -> Result<(), String> {
        let next = self.bytes_used.saturating_add(bytes);
        if next > self.max_bytes {
            return Err(format!(
                "SSR props expanded payload ({next} bytes) exceeds maximum allowed ({} bytes)",
                self.max_bytes
            ));
        }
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
        wit_v2::types::ConfigValue::NullVal => 1,
        wit_v2::types::ConfigValue::BoolVal(_) => 1,
        wit_v2::types::ConfigValue::IntVal(_) | wit_v2::types::ConfigValue::FloatVal(_) => 8,
        wit_v2::types::ConfigValue::StringVal(s) => s.len().saturating_add(4),
        wit_v2::types::ConfigValue::ArrayVal(indices) => {
            indices.len().saturating_mul(4).saturating_add(4)
        }
        wit_v2::types::ConfigValue::ObjectVal(fields) => {
            fields.iter().fold(4usize, |acc, field| {
                acc.saturating_add(field.key.len()).saturating_add(8)
            })
        }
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
            budget.check_additional_nodes(indices.len())?;
            budget.check_additional_bytes(indices.len())?;
            let mut list = Vec::with_capacity(indices.len());
            for &idx in indices {
                let idx_usize = idx as usize;
                let child = nodes.get(idx_usize).ok_or_else(|| {
                    format!(
                        "SSR props array node index {idx} out of bounds (len {})",
                        nodes.len()
                    )
                })?;
                if active[idx_usize] {
                    return Err(format!("SSR props cycle detected at node index {idx}"));
                }
                active[idx_usize] = true;
                let converted = convert_wit_config_node(child, nodes, depth + 1, active, budget);
                active[idx_usize] = false;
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
            budget.check_additional_nodes(fields.len())?;
            budget.check_additional_bytes(fields.len())?;
            let mut map = HashMap::with_capacity(fields.len());
            for field in fields {
                budget.charge_bytes(field.key.len().saturating_add(1))?;
                let idx_usize = field.node as usize;
                let child = nodes.get(idx_usize).ok_or_else(|| {
                    format!(
                        "SSR props object field `{}` node index {} out of bounds (len {})",
                        field.key,
                        field.node,
                        nodes.len()
                    )
                })?;
                if active[idx_usize] {
                    return Err(format!(
                        "SSR props cycle detected at node index {}",
                        field.node
                    ));
                }
                active[idx_usize] = true;
                let converted = convert_wit_config_node(child, nodes, depth + 1, active, budget);
                active[idx_usize] = false;
                map.insert(field.key.clone(), converted?);
            }
            Ok(TemplatePropValue::Map(map))
        }
    }
}

/// Converts `0.2.0` WIT `list<config-entry>` props into a `HashMap<String, TemplateValue>` (with
/// bounded depth, active-path cycle detection, shared node/byte budgets, and O(1) node table
/// indexing) and encodes it for the internal `SERVICE_SSR` RPC bridge. Empty `entries` encode to
/// empty bytes.
#[doc(hidden)]
pub fn wit_config_entries_to_template_props_bytes(
    entries: &[wit_v2::types::ConfigEntry],
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let mut budget = ConversionBudget::new(MAX_CONFIG_TREE_NODES, max_bytes);
    budget.check_additional_nodes(entries.len())?;
    budget.check_additional_bytes(entries.len())?;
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
    schema.fields.iter().fold(0usize, |acc, field| {
        acc.saturating_add(WIT_CONFIG_SCHEMA_FIELD_OVERHEAD_BYTES)
            .saturating_add(field.name.len())
    })
}

fn convert_wit_config_field_type(
    field_type: wit_v2_schema::ConfigFieldType,
) -> WasmConfigFieldType {
    match field_type {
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
    // Reject empty or whitespace-only field name floods before calling HashMap::with_capacity.
    if let Some(invalid) = schema
        .fields
        .iter()
        .find(|field| field.name.trim().is_empty())
    {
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
    for field in schema.fields {
        let field_type = convert_wit_config_field_type(field.field_type);
        fields.insert(
            field.name,
            WasmConfigFieldSchema {
                field_type,
                required: field.required,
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
