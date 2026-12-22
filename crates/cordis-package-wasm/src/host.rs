use crate::abi::{
    AgentInfoResponse, CancelTimerRequest, CancelTimerResponse, ConflictPolicy, EnvGetRequest,
    EnvGetResponse, EnvListResponse, FsWatchEvent, FsWatchEventKind, GetNamedTimerResponse,
    GetPackageRequest, GetPackageResponse, HttpRequestEnvelope, HttpResponseEnvelope,
    HttpRpcRequest, HttpRpcResponse, KvCompareAndSwapRequest, KvCompareAndSwapResponse,
    KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetRequest,
    KvGetResponse, KvGetWithVersionRequest, KvGetWithVersionResponse, KvIncrementRequest,
    KvIncrementResponse, KvListKeysPrefixRequest, KvListKeysRequest, KvListKeysResponse,
    KvSetRequest, KvSetWithTtlRequest, ListNamedTimersResponse, ListPackagesResponse, LogRpcLevel,
    LogRpcRequest, NamedTimerInfo, NamedTimerKind, NamedTimerRequest, PackageInfo,
    PauseNamedTimerResponse, RegisterHeadHookRequest, RegisterHeadHookResponse,
    RegisterRouteRequest, RegisterRouteResponse, RegisterSlotProviderRequest,
    RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse,
    RenderTemplateRequest, RenderTemplateResponse, ResolvePackageRequest, ResolvePackageResponse,
    ResumeNamedTimerResponse, SERVICE_ENV, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER,
    SERVICE_PACKAGE_MANAGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES,
    ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse,
    SlotProviderSource, SsrFragmentBody, SsrHeadElement, UnregisterHeadHookRequest,
    UnregisterHeadHookResponse, UnregisterRouteRequest, UnregisterRouteResponse,
    UnregisterSlotProviderRequest, UnregisterSlotProviderResponse, VariableGetRequest,
    VariableGetResponse, VariableListKeysResponse, WasmConfigEntry, WasmConfigField,
    WasmConfigValue, WasmEventEnvelope, WasmPluginAbiVersion, decode_postcard, encode_postcard,
};
#[cfg(feature = "ssr-bridge")]
use crate::bridges::SsrBridge;
use crate::bridges::{KvStore, ServerRouteRegistry, VariablesStore};
use crate::error::WasmHostError;
use crate::limits::{StoreDropGuard, StoreDropTracker, WasmResourceLimits};
use crate::loader::{WasmPluginHandleSlot, WasmPluginObserver};
use crate::manifest::{
    WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmPluginManifest,
    WasmWasiPolicy,
};
use cordis_core::{Context, CoreError, Disposable, EventKey, EventOptions, Inject, SyncMode};
use cordis_fs::{
    DirEntry, Fs, MkdirOptions, RemoveOptions, StatOptions, WatchEvent, WatchEventKind,
    WatchOptions, Watcher, WriteOptions, WriteSource, assert_location, resolve_path,
};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::AsyncWrite;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OnceCell, mpsc};
use url::Url;
use wasmtime::StoreLimits;
use wasmtime::component::InstancePre;
use wasmtime_wasi::cli::{IsTerminal, StdoutStream};
use wasmtime_wasi::clocks::{HostMonotonicClock, HostWallClock};
use wasmtime_wasi::p2::OutputStream;
use wasmtime_wasi::p2::pipe::{AsyncWriteStream, SinkOutputStream};

// ---------------------------------------------------------------------------
// WIT Bindgen Worlds & Versioned Plugin Wrappers
// ---------------------------------------------------------------------------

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

#[doc(hidden)]
pub use v2::config_schema_bindings::exports::cordis::plugin::config_schema as wit_v2_schema;
#[doc(hidden)]
pub use v2::cordis::plugin as wit_v2;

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

// ---------------------------------------------------------------------------
// Flat Config Tree Conversion & WIT Type Helpers
// ---------------------------------------------------------------------------

pub(crate) const MAX_CONFIG_TREE_DEPTH: usize = 64;
pub(crate) const MAX_CONFIG_TREE_NODES: usize = 16_384;
pub(crate) const WIT_CONFIG_SCHEMA_FIELD_OVERHEAD_BYTES: usize = 2;

pub(crate) struct ConversionBudget {
    nodes_used: usize,
    max_nodes: usize,
    bytes_used: usize,
    max_bytes: usize,
    label: &'static str,
}

impl ConversionBudget {
    pub(crate) const fn new(max_nodes: usize, max_bytes: usize, label: &'static str) -> Self {
        Self {
            nodes_used: 0,
            max_nodes,
            bytes_used: 0,
            max_bytes,
            label,
        }
    }

    fn check_nodes(&self, add: usize) -> Result<usize, String> {
        let next = self.nodes_used.saturating_add(add);
        if next > self.max_nodes {
            return Err(format!(
                "{} expanded node count exceeds maximum allowed ({})",
                self.label, self.max_nodes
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
                "{} expanded payload ({next} bytes) exceeds maximum allowed ({} bytes)",
                self.label, self.max_bytes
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
pub(crate) enum TemplatePropValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    List(Vec<TemplatePropValue>),
    Map(HashMap<String, TemplatePropValue>),
}

#[cfg(feature = "template-bridge")]
pub(crate) type TemplatePropValue = cordis_template::TemplateValue;

pub(crate) enum FlatConfigKind<'a, F> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(&'a str),
    Array(&'a [u32]),
    Object(&'a [F]),
}

pub(crate) trait FlatConfigField {
    fn key(&self) -> &str;
    fn node(&self) -> u32;
}

pub(crate) trait FlatConfigValue {
    type Field: FlatConfigField;
    fn view(&self) -> FlatConfigKind<'_, Self::Field>;
}

pub(crate) trait FlatConfigEntry {
    type Value: FlatConfigValue;
    fn key(&self) -> &str;
    fn value(&self) -> &Self::Value;
    fn nodes(&self) -> &[Self::Value];
}

impl FlatConfigField for wit_v2::types::ConfigField {
    fn key(&self) -> &str {
        &self.key
    }
    fn node(&self) -> u32 {
        self.node
    }
}

impl FlatConfigValue for wit_v2::types::ConfigValue {
    type Field = wit_v2::types::ConfigField;
    fn view(&self) -> FlatConfigKind<'_, Self::Field> {
        match self {
            Self::NullVal => FlatConfigKind::Null,
            Self::BoolVal(b) => FlatConfigKind::Bool(*b),
            Self::IntVal(i) => FlatConfigKind::Int(*i),
            Self::FloatVal(f) => FlatConfigKind::Float(*f),
            Self::StringVal(s) => FlatConfigKind::String(s),
            Self::ArrayVal(a) => FlatConfigKind::Array(a),
            Self::ObjectVal(o) => FlatConfigKind::Object(o),
        }
    }
}

impl FlatConfigEntry for wit_v2::types::ConfigEntry {
    type Value = wit_v2::types::ConfigValue;
    fn key(&self) -> &str {
        &self.key
    }
    fn value(&self) -> &Self::Value {
        &self.value
    }
    fn nodes(&self) -> &[Self::Value] {
        &self.nodes
    }
}

impl FlatConfigField for WasmConfigField {
    fn key(&self) -> &str {
        &self.key
    }
    fn node(&self) -> u32 {
        self.node
    }
}

impl FlatConfigValue for WasmConfigValue {
    type Field = WasmConfigField;
    fn view(&self) -> FlatConfigKind<'_, Self::Field> {
        match self {
            Self::Null => FlatConfigKind::Null,
            Self::Bool(b) => FlatConfigKind::Bool(*b),
            Self::Int(i) => FlatConfigKind::Int(*i),
            Self::Float(f) => FlatConfigKind::Float(*f),
            Self::String(s) => FlatConfigKind::String(s),
            Self::Array(a) => FlatConfigKind::Array(a),
            Self::Object(o) => FlatConfigKind::Object(o),
        }
    }
}

impl FlatConfigEntry for WasmConfigEntry {
    type Value = WasmConfigValue;
    fn key(&self) -> &str {
        &self.key
    }
    fn value(&self) -> &Self::Value {
        &self.value
    }
    fn nodes(&self) -> &[Self::Value] {
        &self.nodes
    }
}

fn estimate_wit_config_value_bytes(value: &wit_v2::types::ConfigValue) -> usize {
    match value {
        wit_v2::types::ConfigValue::NullVal | wit_v2::types::ConfigValue::BoolVal(_) => 1,
        wit_v2::types::ConfigValue::IntVal(_) | wit_v2::types::ConfigValue::FloatVal(_) => 8,
        wit_v2::types::ConfigValue::StringVal(s) => s.len().saturating_add(4),
        wit_v2::types::ConfigValue::ArrayVal(idx) => idx.len().saturating_mul(4).saturating_add(4),
        wit_v2::types::ConfigValue::ObjectVal(fields) => fields.iter().fold(4usize, |acc, f| {
            acc.saturating_add(f.key.len()).saturating_add(8)
        }),
    }
}

pub(crate) fn estimate_wit_config_entries_bytes(entries: &[wit_v2::types::ConfigEntry]) -> usize {
    entries.iter().fold(0usize, |acc, entry| {
        let base = entry
            .key
            .len()
            .saturating_add(estimate_wit_config_value_bytes(&entry.value))
            .saturating_add(8);
        let entry_bytes = entry.nodes.iter().fold(base, |n, node| {
            n.saturating_add(estimate_wit_config_value_bytes(node))
        });
        acc.saturating_add(entry_bytes)
    })
}

fn visit_flat_child<V: FlatConfigValue>(
    idx: u32,
    ctx_desc: &str,
    nodes: &[V],
    depth: usize,
    active: &mut [bool],
    budget: &mut ConversionBudget,
) -> Result<TemplatePropValue, String> {
    let i = idx as usize;
    let child = nodes.get(i).ok_or_else(|| {
        format!(
            "{} {ctx_desc} node index {idx} out of bounds (len {})",
            budget.label,
            nodes.len()
        )
    })?;
    if active[i] {
        return Err(format!(
            "{} cycle detected at node index {idx}",
            budget.label
        ));
    }
    active[i] = true;
    let res = convert_flat_node(child, nodes, depth + 1, active, budget);
    active[i] = false;
    res
}

fn convert_flat_node<V: FlatConfigValue>(
    value: &V,
    nodes: &[V],
    depth: usize,
    active: &mut [bool],
    budget: &mut ConversionBudget,
) -> Result<TemplatePropValue, String> {
    budget.charge_nodes(1)?;
    match value.view() {
        FlatConfigKind::Null => {
            budget.charge_bytes(1)?;
            Ok(TemplatePropValue::Null)
        }
        FlatConfigKind::Bool(b) => {
            budget.charge_bytes(1)?;
            Ok(TemplatePropValue::Bool(b))
        }
        FlatConfigKind::Int(i) => {
            budget.charge_bytes(8)?;
            Ok(TemplatePropValue::Int(i))
        }
        FlatConfigKind::Float(f) => {
            budget.charge_bytes(8)?;
            Ok(TemplatePropValue::Float(f))
        }
        FlatConfigKind::String(s) => {
            budget.charge_bytes(s.len().saturating_add(1))?;
            Ok(TemplatePropValue::String(s.to_owned()))
        }
        FlatConfigKind::Array(indices) => {
            if depth >= MAX_CONFIG_TREE_DEPTH {
                return Err(format!(
                    "{} nesting depth exceeds maximum allowed ({MAX_CONFIG_TREE_DEPTH})",
                    budget.label
                ));
            }
            budget.charge_bytes(1)?;
            budget.check_nodes(indices.len())?;
            budget.check_bytes(indices.len())?;
            let mut list = Vec::with_capacity(indices.len());
            for &idx in indices {
                list.push(visit_flat_child(
                    idx, "array", nodes, depth, active, budget,
                )?);
            }
            Ok(TemplatePropValue::List(list))
        }
        FlatConfigKind::Object(fields) => {
            if depth >= MAX_CONFIG_TREE_DEPTH {
                return Err(format!(
                    "{} nesting depth exceeds maximum allowed ({MAX_CONFIG_TREE_DEPTH})",
                    budget.label
                ));
            }
            budget.charge_bytes(1)?;
            budget.check_nodes(fields.len())?;
            budget.check_bytes(fields.len())?;
            let mut map = HashMap::with_capacity(fields.len());
            for field in fields {
                let key = field.key();
                budget.charge_bytes(key.len().saturating_add(1))?;
                let desc = format!("object field `{key}`");
                let converted =
                    visit_flat_child(field.node(), &desc, nodes, depth, active, budget)?;
                map.insert(key.to_owned(), converted);
            }
            Ok(TemplatePropValue::Map(map))
        }
    }
}

pub(crate) fn convert_flat_entries<E: FlatConfigEntry>(
    entries: &[E],
    max_nodes: usize,
    max_bytes: usize,
    label: &'static str,
) -> Result<HashMap<String, TemplatePropValue>, String> {
    if entries.is_empty() {
        return Ok(HashMap::new());
    }
    let mut budget = ConversionBudget::new(max_nodes, max_bytes, label);
    budget.check_nodes(entries.len())?;
    budget.check_bytes(entries.len())?;
    let mut map = HashMap::with_capacity(entries.len());
    for entry in entries {
        budget.charge_bytes(entry.key().len().saturating_add(1))?;
        let nodes = entry.nodes();
        let mut active = if nodes.is_empty() {
            Vec::new()
        } else {
            vec![false; nodes.len()]
        };
        let val = convert_flat_node(entry.value(), nodes, 0, &mut active, &mut budget)?;
        map.insert(entry.key().to_owned(), val);
    }
    Ok(map)
}

#[cfg(feature = "template-bridge")]
pub(crate) fn wit_config_entries_to_template_map(
    entries: &[wit_v2::types::ConfigEntry],
    max_bytes: usize,
) -> Result<HashMap<String, cordis_template::TemplateValue>, String> {
    convert_flat_entries(entries, MAX_CONFIG_TREE_NODES, max_bytes, "SSR props")
}

#[doc(hidden)]
pub fn wit_config_entries_to_template_props_bytes(
    entries: &[wit_v2::types::ConfigEntry],
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let map = convert_flat_entries(entries, MAX_CONFIG_TREE_NODES, max_bytes, "SSR props")?;
    let encoded = encode_postcard(&map).map_err(|e| e.to_string())?;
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
    let mk_field = |f: &wit_v2_schema::ConfigFieldSchema| WasmConfigFieldSchema {
        field_type: convert_wit_config_field_type(f.field_type),
        required: f.required,
        secret: false,
        default: None,
    };
    if let Some(invalid) = schema.fields.iter().find(|f| f.name.trim().is_empty()) {
        let mut fields = HashMap::with_capacity(1);
        fields.insert(invalid.name.clone(), mk_field(invalid));
        return WasmConfigSchema {
            fields,
            strict: schema.strict,
        };
    }
    let fields = schema
        .fields
        .into_iter()
        .map(|f| {
            let entry = mk_field(&f);
            (f.name, entry)
        })
        .collect();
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

// ---------------------------------------------------------------------------
// Events (WasmEvent, SharedWasmEvent, WasmEventRouter)
// ---------------------------------------------------------------------------

pub struct WasmEvent;

impl EventKey for WasmEvent {
    const NAME: &'static str = "wasm:event";
    type Mode = SyncMode;
    type Payload = WasmEventEnvelope;
    type Output = ();
}

#[derive(Clone)]
#[doc(hidden)]
pub struct SharedWasmEvent {
    #[doc(hidden)]
    pub event_name: Arc<str>,
    #[doc(hidden)]
    pub payload: Arc<[u8]>,
    #[doc(hidden)]
    pub hops: u8,
    pub(crate) fs_watch_event: Option<FsWatchEvent>,
}

impl SharedWasmEvent {
    pub(crate) fn fs_watch(event_name: Arc<str>, event: FsWatchEvent) -> Self {
        Self {
            event_name,
            payload: Arc::from([]),
            hops: 1,
            fs_watch_event: Some(event),
        }
    }
}

static ROUTER_INIT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
const WASM_EVENT_ROUTER_SERVICE: &str = "__cordis_package_wasm::event_router";

thread_local! {
    static ACTIVE_WASM_EMIT_HOPS: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

struct HopsGuard {
    prev: u8,
}

impl HopsGuard {
    fn enter(hops: u8) -> Self {
        Self {
            prev: ACTIVE_WASM_EMIT_HOPS.with(|c| c.replace(hops)),
        }
    }
}

impl Drop for HopsGuard {
    fn drop(&mut self) {
        ACTIVE_WASM_EMIT_HOPS.with(|c| c.set(self.prev));
    }
}

fn current_wasm_emit_hops() -> u8 {
    ACTIVE_WASM_EMIT_HOPS.with(std::cell::Cell::get)
}

struct TopicSubscriber {
    ref_count: usize,
    event_tx: mpsc::Sender<SharedWasmEvent>,
    observer: Option<WasmPluginObserver>,
}

#[derive(Default)]
struct TopicBucket {
    subscribers: HashMap<u64, TopicSubscriber>,
    raw_listener: Option<Disposable>,
}

#[doc(hidden)]
pub struct WasmEventRouter {
    topics: RwLock<HashMap<Arc<str>, TopicBucket>>,
    shared_listener: Mutex<Option<Disposable>>,
}

impl WasmEventRouter {
    #[doc(hidden)]
    pub fn for_context(ctx: &Context) -> Result<Arc<Self>, String> {
        let root = ctx.root();
        if let Some(existing) = root.get_named::<Self>(WASM_EVENT_ROUTER_SERVICE) {
            return Ok(existing.into_inner());
        }
        let _guard = ROUTER_INIT_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = root.get_named::<Self>(WASM_EVENT_ROUTER_SERVICE) {
            return Ok(existing.into_inner());
        }
        let router = Arc::new(Self {
            topics: RwLock::new(HashMap::new()),
            shared_listener: Mutex::new(None),
        });
        let _ = root
            .provide_named(WASM_EVENT_ROUTER_SERVICE, Arc::clone(&router))
            .map_err(|e| e.to_string())?;
        Ok(router)
    }

    fn ensure_listener(self: &Arc<Self>, root: &Context) -> Result<(), String> {
        let mut slot = self
            .shared_listener
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if slot.is_some() {
            return Ok(());
        }
        let weak = Arc::downgrade(self);
        let disposable = root
            .events()
            .on::<WasmEvent, _>(
                move |env| {
                    if let Some(router) = weak.upgrade() {
                        router.dispatch_to_topic(
                            &env.event_name,
                            Arc::from(env.payload.as_slice()),
                            env.hops,
                        );
                    }
                    Ok::<(), CoreError>(())
                },
                EventOptions::default(),
            )
            .map_err(|e| e.to_string())?;
        *slot = Some(disposable);
        Ok(())
    }

    fn dispatch_to_topic(&self, topic: &str, payload: Arc<[u8]>, hops: u8) {
        let (topic_for_observers, dropped) = {
            let topics = self.topics.read().unwrap_or_else(PoisonError::into_inner);
            let Some((topic_key, bucket)) = topics.get_key_value(topic) else {
                return;
            };
            if bucket.subscribers.is_empty() {
                return;
            }
            let shared = SharedWasmEvent {
                event_name: Arc::clone(topic_key),
                payload,
                hops,
                fs_watch_event: None,
            };
            let mut dropped = Vec::new();
            for sub in bucket.subscribers.values() {
                if matches!(
                    sub.event_tx.try_send(shared.clone()),
                    Err(TrySendError::Full(_) | TrySendError::Closed(_))
                ) && let Some(obs) = &sub.observer
                {
                    dropped.push(obs.clone());
                }
            }
            (Arc::clone(topic_key), dropped)
        };
        for obs in dropped {
            obs.record_dropped_event(&topic_for_observers);
        }
    }

    #[doc(hidden)]
    pub fn subscribe(
        self: &Arc<Self>,
        root: &Context,
        fiber_id: u64,
        topic: &str,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
    ) -> Result<(), String> {
        self.ensure_listener(root)?;
        let (needs_raw_listener, topic_arc) = {
            let mut topics = self.topics.write().unwrap_or_else(PoisonError::into_inner);
            let topic_arc = match topics.get_key_value(topic) {
                Some((k, _)) => Arc::clone(k),
                None => {
                    let key: Arc<str> = Arc::from(topic);
                    topics.insert(Arc::clone(&key), TopicBucket::default());
                    key
                }
            };
            let bucket = topics.get_mut(topic).expect("topic exists");
            match bucket.subscribers.get_mut(&fiber_id) {
                Some(existing) => existing.ref_count += 1,
                None => {
                    bucket.subscribers.insert(
                        fiber_id,
                        TopicSubscriber {
                            ref_count: 1,
                            event_tx,
                            observer,
                        },
                    );
                }
            }
            (bucket.raw_listener.is_none(), topic_arc)
        };

        if needs_raw_listener {
            let weak = Arc::downgrade(self);
            let disposable = root
                .events()
                .on_raw(
                    topic,
                    move |payload| {
                        if let Some(router) = weak.upgrade() {
                            router.dispatch_to_topic(&topic_arc, payload, current_wasm_emit_hops());
                        }
                        Ok(())
                    },
                    EventOptions::global(),
                )
                .map_err(|e| e.to_string())?;
            let redundant = {
                let mut topics = self.topics.write().unwrap_or_else(PoisonError::into_inner);
                if let Some(bucket) = topics.get_mut(topic)
                    && bucket.raw_listener.is_none()
                {
                    bucket.raw_listener = Some(disposable);
                    None
                } else {
                    Some(disposable)
                }
            };
            if let Some(extra) = redundant {
                let _ = extra.dispose_sync();
            }
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn unsubscribe(&self, fiber_id: u64, topic: &str) {
        let (detach_raw, detach_shared) = {
            let mut topics = self.topics.write().unwrap_or_else(PoisonError::into_inner);
            let remove_bucket = if let Some(bucket) = topics.get_mut(topic) {
                if let Some(sub) = bucket.subscribers.get_mut(&fiber_id) {
                    sub.ref_count = sub.ref_count.saturating_sub(1);
                    if sub.ref_count == 0 {
                        bucket.subscribers.remove(&fiber_id);
                    }
                }
                bucket.subscribers.is_empty()
            } else {
                false
            };
            let detach_raw = remove_bucket
                .then(|| topics.remove(topic).and_then(|mut b| b.raw_listener.take()))
                .flatten();
            let detach_shared = topics
                .is_empty()
                .then(|| {
                    self.shared_listener
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .take()
                })
                .flatten();
            (detach_raw, detach_shared)
        };
        if let Some(d) = detach_raw {
            let _ = d.dispose_sync();
        }
        if let Some(d) = detach_shared {
            let _ = d.dispose_sync();
        }
    }

    #[doc(hidden)]
    pub fn topic_count(&self) -> usize {
        self.topics
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl Drop for WasmEventRouter {
    fn drop(&mut self) {
        let raw_listeners: Vec<Disposable> = self
            .topics
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .filter_map(|(_, mut b)| b.raw_listener.take())
            .collect();
        for d in raw_listeners {
            let _ = d.dispose_sync();
        }
        if let Some(d) = self
            .shared_listener
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = d.dispose_sync();
        }
    }
}

// ---------------------------------------------------------------------------
// Filesystem Scope (WasmFsScope)
// ---------------------------------------------------------------------------

const MAX_SYMLINK_HOPS: usize = 40;

enum OwnedComponent {
    Prefix(OsString),
    RootDir,
    CurDir,
    ParentDir,
    Normal(OsString),
}

impl From<Component<'_>> for OwnedComponent {
    fn from(c: Component<'_>) -> Self {
        match c {
            Component::Prefix(p) => Self::Prefix(p.as_os_str().to_os_string()),
            Component::RootDir => Self::RootDir,
            Component::CurDir => Self::CurDir,
            Component::ParentDir => Self::ParentDir,
            Component::Normal(s) => Self::Normal(s.to_os_string()),
        }
    }
}

fn url_is_within_boundary(boundary: &Url, target: &Url) -> bool {
    let root_str = boundary.as_str();
    let target_str = target.as_str();
    if root_str.ends_with('/') {
        target_str == root_str.trim_end_matches('/') || target_str.starts_with(root_str)
    } else {
        target_str == root_str
            || (target_str.starts_with(root_str)
                && target_str.as_bytes().get(root_str.len()) == Some(&b'/'))
    }
}

fn validate_file_sub_scope_path(
    canon_parent: &Path,
    rel_child: &Path,
    sub_root: &str,
) -> Result<(), WasmHostError> {
    let mut current = canon_parent.to_path_buf();
    let mut pending: VecDeque<OwnedComponent> =
        rel_child.components().map(OwnedComponent::from).collect();
    let mut hops = 0usize;
    while let Some(c) = pending.pop_front() {
        match c {
            OwnedComponent::CurDir => {}
            OwnedComponent::ParentDir => {
                current.pop();
            }
            OwnedComponent::RootDir => {
                current.clear();
                current.push(Path::new(std::path::MAIN_SEPARATOR_STR));
            }
            OwnedComponent::Prefix(p) => current = PathBuf::from(p),
            OwnedComponent::Normal(seg) => {
                current.push(seg);
                match std::fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(WasmHostError::CapabilityDenied(format!(
                                "access denied: fs_root {sub_root:?} exceeded maximum symlink depth"
                            )));
                        }
                        let target = std::fs::read_link(&current).map_err(|e| {
                            WasmHostError::CapabilityDenied(format!(
                                "access denied: failed to inspect symlink for fs_root {sub_root:?}: {e}"
                            ))
                        })?;
                        if target.is_absolute() {
                            current.clear();
                        } else {
                            current.pop();
                        }
                        for next in target.components().rev() {
                            pending.push_front(OwnedComponent::from(next));
                        }
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(WasmHostError::CapabilityDenied(format!(
                            "access denied: failed to validate fs_root {sub_root:?}: {e}"
                        )));
                    }
                }
            }
        }
    }
    if !current.starts_with(canon_parent) {
        return Err(WasmHostError::CapabilityDenied(format!(
            "access denied: fs_root {sub_root:?} symlink escapes workspace root"
        )));
    }
    Ok(())
}

#[derive(Clone)]
pub struct WasmFsScope {
    fs: Fs,
    root_url: Url,
    canonical_root: Arc<OnceCell<Url>>,
    parent_boundary: Option<Arc<Url>>,
}

impl WasmFsScope {
    pub fn new(fs: Fs, root_url: Url) -> Result<Self, WasmHostError> {
        Self::new_with_boundary(fs, root_url, None)
    }

    fn new_with_boundary(
        fs: Fs,
        root_url: Url,
        parent_boundary: Option<Arc<Url>>,
    ) -> Result<Self, WasmHostError> {
        assert_location(&root_url).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
        let mut normalized = root_url.as_str().to_owned();
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        let root_url =
            Url::parse(&normalized).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
        Ok(Self {
            fs,
            root_url,
            canonical_root: Arc::new(OnceCell::new()),
            parent_boundary,
        })
    }

    pub fn resolve_sandboxed(&self, virtual_path: &str) -> Result<Url, String> {
        let trimmed = virtual_path.trim_start_matches('/');
        let resolved = resolve_path(trimmed, Some(&self.root_url))
            .map_err(|e| format!("invalid virtual path {virtual_path:?}: {e}"))?;
        assert_location(&resolved)
            .map_err(|e| format!("invalid virtual location {virtual_path:?}: {e}"))?;
        if !resolved.as_str().starts_with(self.root_url.as_str()) {
            return Err(format!(
                "access denied: virtual path {virtual_path:?} escapes sandbox root"
            ));
        }
        Ok(resolved)
    }

    pub async fn resolve_canonical(&self, virtual_path: &str) -> Result<Url, String> {
        let lexical_target = self.resolve_sandboxed(virtual_path)?;
        let canonical_root = self.canonical_root_url().await.map_err(|_| {
            format!("access denied: virtual path {virtual_path:?} escapes sandbox root")
        })?;
        let canonical_target = self.fs.realpath(lexical_target).await.map_err(|e| {
            format!(
                "access denied: failed to resolve virtual path {virtual_path:?}: {}",
                e.code
            )
        })?;
        if !url_is_within_boundary(canonical_root, &canonical_target)
            || self
                .parent_boundary
                .as_ref()
                .is_some_and(|b| !url_is_within_boundary(b, &canonical_target))
        {
            return Err(format!(
                "access denied: virtual path {virtual_path:?} escapes sandbox root"
            ));
        }
        Ok(canonical_target)
    }

    pub async fn canonical_root_url(&self) -> Result<&Url, String> {
        self.canonical_root
            .get_or_try_init(|| async {
                let resolved = self
                    .fs
                    .realpath(self.root_url.clone())
                    .await
                    .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?;
                if self
                    .parent_boundary
                    .as_ref()
                    .is_some_and(|b| !url_is_within_boundary(b, &resolved))
                {
                    return Err(
                        "access denied: sandbox root escapes parent workspace boundary".to_owned(),
                    );
                }
                Ok(resolved)
            })
            .await
    }

    pub async fn is_canonical_root(&self, url: &Url) -> Result<bool, String> {
        let root = self.canonical_root_url().await?;
        Ok(url.as_str().trim_end_matches('/') == root.as_str().trim_end_matches('/'))
    }

    pub fn to_virtual_path(canonical_root: &Url, url: &Url) -> String {
        let root_trimmed = canonical_root.as_str().trim_end_matches('/');
        url.as_str()
            .strip_prefix(root_trimmed)
            .map(|r| r.trim_start_matches('/').to_owned())
            .unwrap_or_default()
    }

    pub fn fs(&self) -> &Fs {
        &self.fs
    }
    pub fn root_url(&self) -> &Url {
        &self.root_url
    }

    pub fn sub_scope(&self, sub_root: &str) -> Result<Self, WasmHostError> {
        let deny = |msg: String| WasmHostError::CapabilityDenied(msg);
        let trimmed = sub_root.trim();
        if trimmed.is_empty() {
            return Err(WasmHostError::InvalidManifest(
                "manifest fs_root cannot be empty".to_owned(),
            ));
        }
        if trimmed == "." || trimmed == "./" {
            return Ok(self.clone());
        }
        if trimmed.contains("://") {
            return Err(deny(format!(
                "fs_root {sub_root:?} cannot specify a URL scheme; must be relative to workspace root"
            )));
        }
        if trimmed.starts_with('/') || trimmed.starts_with('\\') {
            return Err(deny(format!(
                "fs_root {sub_root:?} cannot be an absolute path; must be relative to workspace root"
            )));
        }
        if trimmed.contains('\0')
            || trimmed.split(['/', '\\']).any(|s| s == "..")
            || (trimmed.len() >= 2
                && trimmed.as_bytes()[0].is_ascii_alphabetic()
                && trimmed.as_bytes()[1] == b':')
        {
            return Err(deny(format!(
                "fs_root {sub_root:?} contains forbidden path traversal, prefix, or NUL byte"
            )));
        }
        let resolved = resolve_path(trimmed, Some(&self.root_url))
            .map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
        assert_location(&resolved)
            .map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
        if !resolved.as_str().starts_with(self.root_url.as_str()) {
            return Err(deny(format!(
                "access denied: fs_root {sub_root:?} escapes workspace root"
            )));
        }
        let parent_boundary = if self.root_url.scheme() == "file" {
            let parent_path = self.root_url.to_file_path().map_err(|()| {
                deny(format!(
                    "access denied: invalid workspace file path for fs_root {sub_root:?}"
                ))
            })?;
            let child_path = resolved.to_file_path().map_err(|()| {
                deny(format!(
                    "access denied: invalid target file path for fs_root {sub_root:?}"
                ))
            })?;
            let canon_parent = std::fs::canonicalize(&parent_path).map_err(|e| {
                deny(format!("access denied: failed to canonicalize workspace root for fs_root {sub_root:?}: {e}"))
            })?;
            let canon_parent_url = Url::from_directory_path(&canon_parent).map_err(|()| {
                deny(format!("access denied: failed to encode canonical workspace root for fs_root {sub_root:?}"))
            })?;
            if self
                .parent_boundary
                .as_ref()
                .is_some_and(|b| !url_is_within_boundary(b, &canon_parent_url))
            {
                return Err(deny(format!(
                    "access denied: workspace root escapes parent boundary for fs_root {sub_root:?}"
                )));
            }
            let rel_child = child_path.strip_prefix(&parent_path).map_err(|_| {
                deny(format!(
                    "access denied: fs_root {sub_root:?} escapes workspace root"
                ))
            })?;
            validate_file_sub_scope_path(&canon_parent, rel_child, sub_root)?;
            Some(
                self.parent_boundary
                    .clone()
                    .unwrap_or_else(|| Arc::new(canon_parent_url)),
            )
        } else {
            self.parent_boundary.clone()
        };
        Self::new_with_boundary(self.fs.clone(), resolved, parent_boundary)
    }
}

// ---------------------------------------------------------------------------
// Capability Matcher & Formatting
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CapabilitySource {
    #[default]
    Loader,
    Manifest,
}

pub fn format_capability_denial(
    plugin_name: Option<&str>,
    target_kind: &str,
    target: &str,
    manifest_field: &str,
) -> String {
    format_capability_denial_with_source(
        plugin_name,
        target_kind,
        target,
        manifest_field,
        CapabilitySource::Manifest,
    )
}

pub fn format_capability_denial_with_source(
    plugin_name: Option<&str>,
    target_kind: &str,
    target: &str,
    capability_field: &str,
    source: CapabilitySource,
) -> String {
    let hint = match source {
        CapabilitySource::Manifest => format!("add to manifest `{capability_field}`"),
        CapabilitySource::Loader => match capability_field {
            "allowed_events" => "grant via `WasmPluginLoader::with_allowed_events`".to_owned(),
            "allowed_outbound_hosts" => {
                "grant via `WasmPluginLoader::with_allowed_outbound_hosts`".to_owned()
            }
            "allowed_env" => "grant via `WasmPluginLoader::with_allowed_env`".to_owned(),
            "allowed_kv_stores" => {
                "grant via `WasmPluginLoader::with_allowed_kv_stores`".to_owned()
            }
            "allowed_variables" => {
                "grant via `WasmPluginLoader::with_allowed_variables`".to_owned()
            }
            "fs_root" => "configure via `WasmPluginLoader::with_fs_scope`".to_owned(),
            "inject" => "add to `Inject` passed to `WasmPluginLoader::into_component`".to_owned(),
            other => format!("configure `{other}` on `WasmPluginLoader`"),
        },
    };
    match plugin_name.filter(|s| !s.trim().is_empty()) {
        Some(name) => format!(
            "capability denied for plugin \"{name}\": {target_kind} \"{target}\" is not permitted ({hint})"
        ),
        None => format!("capability denied: {target_kind} \"{target}\" is not permitted ({hint})"),
    }
}

type SchemePortRule = (Option<String>, Option<u16>);

#[derive(Debug, Default, Clone)]
struct SuffixTrieNode {
    children: HashMap<String, SuffixTrieNode>,
    rules: Vec<SchemePortRule>,
}

impl SuffixTrieNode {
    fn merge(&mut self, other: Self) {
        self.rules.extend(other.rules);
        for (label, child) in other.children {
            match self.children.entry(label) {
                std::collections::hash_map::Entry::Occupied(mut o) => o.get_mut().merge(child),
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(child);
                }
            }
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct OutboundHostMatcher {
    exact: HashMap<String, Vec<SchemePortRule>>,
    wildcard_root: SuffixTrieNode,
    rule_count: usize,
}

fn bad_host_pattern(raw: &str, detail: &str) -> WasmHostError {
    WasmHostError::InvalidManifest(format!(
        "invalid allowed_outbound_hosts pattern {raw:?}: {detail}"
    ))
}

impl OutboundHostMatcher {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn compile<'a, I: IntoIterator<Item = &'a str>>(
        patterns: I,
    ) -> Result<Self, WasmHostError> {
        let mut matcher = Self::default();
        for raw in patterns {
            matcher.insert_pattern(raw)?;
        }
        Ok(matcher)
    }

    fn insert_pattern(&mut self, raw: &str) -> Result<(), WasmHostError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(bad_host_pattern(
                raw,
                "must be non-empty without whitespace",
            ));
        }
        let (scheme, rest) = if let Some((s, after)) = trimmed.split_once("://") {
            let lower = s.to_ascii_lowercase();
            if lower != "http" && lower != "https" {
                return Err(bad_host_pattern(raw, &format!("unsupported scheme {s:?}")));
            }
            (Some(lower), after)
        } else {
            (None, trimmed)
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains(['/', '?', '#']) {
            return Err(bad_host_pattern(
                raw,
                "must contain only scheme, host, and optional port",
            ));
        }
        if authority.contains('@') {
            return Err(bad_host_pattern(raw, "userinfo is not allowed"));
        }
        let (host_part, explicit_port) = split_host_and_port(authority, raw)?;
        let port = match (explicit_port, scheme.as_deref()) {
            (Some(p), _) => Some(p),
            (None, Some("http")) => Some(80),
            (None, Some("https")) => Some(443),
            (None, _) => None,
        };
        let host_lower = host_part.trim_end_matches('.').to_ascii_lowercase();
        if host_lower.is_empty() {
            return Err(bad_host_pattern(raw, "host cannot be empty"));
        }
        if let Some(suffix) = host_lower.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') {
                return Err(WasmHostError::InvalidManifest(format!(
                    "invalid allowed_outbound_hosts wildcard pattern {raw:?}"
                )));
            }
            let labels: Vec<&str> = suffix.split('.').collect();
            if labels.iter().any(|l| l.is_empty()) {
                return Err(WasmHostError::InvalidManifest(format!(
                    "invalid allowed_outbound_hosts wildcard pattern {raw:?}: empty DNS label"
                )));
            }
            let mut node = &mut self.wildcard_root;
            for label in labels.into_iter().rev() {
                node = node.children.entry(label.to_owned()).or_default();
            }
            node.rules.push((scheme, port));
        } else {
            if host_lower.contains('*') {
                return Err(bad_host_pattern(
                    raw,
                    "wildcard only allowed as leading '*.'",
                ));
            }
            self.exact
                .entry(host_lower)
                .or_default()
                .push((scheme, port));
        }
        self.rule_count += 1;
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.rule_count == 0
    }

    pub(crate) fn merge(&mut self, other: Self) {
        if other.rule_count == 0 {
            return;
        }
        for (host, rules) in other.exact {
            self.exact.entry(host).or_default().extend(rules);
        }
        self.wildcard_root.merge(other.wildcard_root);
        self.rule_count = self.rule_count.saturating_add(other.rule_count);
    }

    pub fn is_allowed(&self, url: &Url) -> bool {
        if self.rule_count == 0 {
            return false;
        }
        let scheme = url.scheme();
        let Some(trimmed) = url
            .host_str()
            .map(|h| h.trim_end_matches('.'))
            .filter(|h| !h.is_empty())
        else {
            return false;
        };
        let host_cow: std::borrow::Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase())
        {
            std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(trimmed)
        };
        let host = host_cow.as_ref();
        let port = url.port_or_known_default();
        let matches = |rules: &[SchemePortRule]| {
            rules.iter().any(|(rs, rp)| {
                rs.as_deref().is_none_or(|s| s == scheme) && rp.is_none_or(|p| Some(p) == port)
            })
        };
        if self.exact.get(host).is_some_and(|r| matches(r)) {
            return true;
        }
        if self.wildcard_root.children.is_empty() {
            return false;
        }
        let mut node = &self.wildcard_root;
        let mut labels = host.rsplit('.').peekable();
        while let Some(label) = labels.next() {
            if labels.peek().is_none() {
                break;
            }
            let Some(next) = node.children.get(label) else {
                break;
            };
            node = next;
            if matches(&node.rules) {
                return true;
            }
        }
        false
    }
}

fn split_host_and_port<'a>(
    authority: &'a str,
    raw: &str,
) -> Result<(&'a str, Option<u16>), WasmHostError> {
    let parse_port = |port_str: &str| {
        port_str.parse::<u16>().map_err(|_| {
            WasmHostError::InvalidManifest(format!(
                "invalid port {port_str:?} in allowed_outbound_hosts pattern {raw:?}"
            ))
        })
    };
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, rest)) = after_bracket.split_once(']') else {
            return Err(WasmHostError::InvalidManifest(format!(
                "invalid IPv6 host in allowed_outbound_hosts pattern {raw:?}"
            )));
        };
        let host = &authority[..ipv6.len() + 2];
        if rest.is_empty() {
            return Ok((host, None));
        }
        let port_str = rest.strip_prefix(':').ok_or_else(|| {
            WasmHostError::InvalidManifest(format!(
                "invalid port syntax in allowed_outbound_hosts pattern {raw:?}"
            ))
        })?;
        return Ok((host, Some(parse_port(port_str)?)));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        Ok((host, Some(parse_port(port_str)?)))
    } else {
        Ok((authority, None))
    }
}

#[derive(Debug, Clone)]
pub struct WasmCapabilitySet {
    pub(crate) allowed_events: Arc<HashSet<String>>,
    pub(crate) allowed_outbound_hosts: Arc<OutboundHostMatcher>,
    pub(crate) allowed_env: Arc<HashSet<String>>,
    pub(crate) allowed_kv_stores: Arc<HashSet<String>>,
    pub(crate) allowed_variables: Arc<HashSet<String>>,
}

impl Default for WasmCapabilitySet {
    fn default() -> Self {
        Self {
            allowed_events: Arc::new(HashSet::new()),
            allowed_outbound_hosts: Arc::new(OutboundHostMatcher::empty()),
            allowed_env: Arc::new(HashSet::new()),
            allowed_kv_stores: Arc::new(HashSet::new()),
            allowed_variables: Arc::new(HashSet::new()),
        }
    }
}

impl WasmCapabilitySet {
    pub fn deny_all() -> Self {
        Self::default()
    }

    pub fn from_manifest(manifest: &WasmPluginManifest) -> Result<Self, WasmHostError> {
        let allowed_outbound_hosts = Arc::new(OutboundHostMatcher::compile(
            manifest.allowed_outbound_hosts.iter().map(String::as_str),
        )?);
        Ok(Self {
            allowed_events: Arc::new(manifest.allowed_events.clone()),
            allowed_outbound_hosts,
            allowed_env: Arc::new(manifest.allowed_env.clone()),
            allowed_kv_stores: Arc::new(manifest.allowed_kv_stores.clone()),
            allowed_variables: Arc::new(manifest.allowed_variables.clone()),
        })
    }

    fn extend_set(
        target: &mut Arc<HashSet<String>>,
        items: impl IntoIterator<Item = impl Into<String>>,
    ) {
        let mut allowed = (**target).clone();
        allowed.extend(items.into_iter().map(Into::into));
        *target = Arc::new(allowed);
    }

    pub fn with_allowed_events<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        topics: I,
    ) -> Self {
        Self::extend_set(&mut self.allowed_events, topics);
        self
    }

    pub fn with_allowed_outbound_hosts<I: IntoIterator<Item = S>, S: AsRef<str>>(
        mut self,
        hosts: I,
    ) -> Result<Self, WasmHostError> {
        let patterns: Vec<S> = hosts.into_iter().collect();
        let compiled = OutboundHostMatcher::compile(patterns.iter().map(AsRef::as_ref))?;
        if self.allowed_outbound_hosts.is_empty() {
            self.allowed_outbound_hosts = Arc::new(compiled);
        } else {
            let mut merged = (*self.allowed_outbound_hosts).clone();
            merged.merge(compiled);
            self.allowed_outbound_hosts = Arc::new(merged);
        }
        Ok(self)
    }

    pub fn with_allowed_env<I: IntoIterator<Item = S>, S: Into<String>>(mut self, keys: I) -> Self {
        Self::extend_set(&mut self.allowed_env, keys);
        self
    }

    pub fn with_allowed_kv_stores<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        stores: I,
    ) -> Self {
        Self::extend_set(&mut self.allowed_kv_stores, stores);
        self
    }

    pub fn with_allowed_variables<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        keys: I,
    ) -> Self {
        Self::extend_set(&mut self.allowed_variables, keys);
        self
    }

    pub fn allowed_events(&self) -> &HashSet<String> {
        &self.allowed_events
    }
    pub fn allowed_outbound_hosts(&self) -> &OutboundHostMatcher {
        &self.allowed_outbound_hosts
    }
    pub fn allowed_env(&self) -> &HashSet<String> {
        &self.allowed_env
    }
    pub fn allowed_kv_stores(&self) -> &HashSet<String> {
        &self.allowed_kv_stores
    }
    pub fn allowed_variables(&self) -> &HashSet<String> {
        &self.allowed_variables
    }
}

// ---------------------------------------------------------------------------
// Fiber Resource Registry (PluginResourceRegistry)
// ---------------------------------------------------------------------------

struct FiberSubscriptionEntry {
    topic: String,
    router: Arc<WasmEventRouter>,
    seen_slots: HashSet<u64>,
}

struct FiberWatchEntry {
    key: (String, String),
    watcher: Arc<Watcher>,
    seen_slots: HashSet<u64>,
}

#[derive(Default)]
struct PluginResourceRegistryInner {
    closed: bool,
    subs_by_id: HashMap<u64, FiberSubscriptionEntry>,
    subs_by_topic: HashMap<String, u64>,
    watches_by_id: HashMap<u64, FiberWatchEntry>,
    watches_by_key: HashMap<(String, String), u64>,
    service_listener: Option<Disposable>,
}

const UNCACHED_SERVICE_EPOCH: u64 = u64::MAX;

fn map_watch_kind(kind: WatchEventKind) -> FsWatchEventKind {
    match kind {
        WatchEventKind::Create => FsWatchEventKind::Create,
        WatchEventKind::Modify => FsWatchEventKind::Modify,
        WatchEventKind::Remove => FsWatchEventKind::Remove,
        WatchEventKind::Any => FsWatchEventKind::Any,
        WatchEventKind::CreateDir => FsWatchEventKind::CreateDir,
        WatchEventKind::RemoveDir => FsWatchEventKind::RemoveDir,
    }
}

#[doc(hidden)]
pub struct PluginResourceRegistry {
    fiber_id: u64,
    max_subscriptions: usize,
    next_slot_id: AtomicU64,
    next_sub_id: AtomicU64,
    next_watch_id: AtomicU64,
    service_epoch: Arc<AtomicU64>,
    inner: Mutex<PluginResourceRegistryInner>,
}

impl PluginResourceRegistry {
    #[doc(hidden)]
    pub fn new(ctx: &Context, max_subscriptions: usize) -> Arc<Self> {
        let service_epoch = Arc::new(AtomicU64::new(0));
        let epoch_for_listener = Arc::clone(&service_epoch);
        let service_listener = ctx
            .services()
            .on_service(move |_| {
                let _ =
                    epoch_for_listener.try_update(Ordering::Release, Ordering::Acquire, |cur| {
                        if cur == UNCACHED_SERVICE_EPOCH {
                            None
                        } else if cur >= UNCACHED_SERVICE_EPOCH - 1 {
                            Some(UNCACHED_SERVICE_EPOCH)
                        } else {
                            Some(cur + 1)
                        }
                    });
                Ok(())
            })
            .ok();
        if service_listener.is_none() {
            service_epoch.store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
        }
        Arc::new(Self {
            fiber_id: ctx.fiber().id(),
            max_subscriptions,
            next_slot_id: AtomicU64::new(1),
            next_sub_id: AtomicU64::new(1),
            next_watch_id: AtomicU64::new(1),
            service_epoch,
            inner: Mutex::new(PluginResourceRegistryInner {
                service_listener,
                ..Default::default()
            }),
        })
    }

    #[inline]
    #[doc(hidden)]
    pub fn service_epoch(&self) -> u64 {
        self.service_epoch.load(Ordering::Acquire)
    }

    #[doc(hidden)]
    pub fn alloc_slot_id(&self) -> u64 {
        self.next_slot_id.fetch_add(1, Ordering::Relaxed)
    }

    fn try_dedup_sub(
        guard: &mut PluginResourceRegistryInner,
        topic: &str,
        slot_id: u64,
        max: usize,
    ) -> Result<Option<u64>, String> {
        if guard.closed {
            return Err("plugin resource registry is closed".to_owned());
        }
        if let Some(&id) = guard.subs_by_topic.get(topic)
            && let Some(e) = guard.subs_by_id.get_mut(&id)
            && e.seen_slots.insert(slot_id)
        {
            return Ok(Some(id));
        }
        if guard.subs_by_id.len() >= max {
            return Err(format!(
                "subscription limit exceeded: max {max} subscriptions allowed"
            ));
        }
        Ok(None)
    }

    #[doc(hidden)]
    pub fn subscribe(
        &self,
        slot_id: u64,
        root: &Context,
        topic: String,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
    ) -> Result<u64, String> {
        {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(id) =
                Self::try_dedup_sub(&mut guard, &topic, slot_id, self.max_subscriptions)?
            {
                return Ok(id);
            }
        }
        let router = WasmEventRouter::for_context(root)?;
        router.subscribe(root, self.fiber_id, &topic, event_tx, observer)?;
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match Self::try_dedup_sub(&mut guard, &topic, slot_id, self.max_subscriptions) {
            Ok(Some(id)) => {
                drop(guard);
                router.unsubscribe(self.fiber_id, &topic);
                return Ok(id);
            }
            Err(err) => {
                drop(guard);
                router.unsubscribe(self.fiber_id, &topic);
                return Err(err);
            }
            Ok(None) => {}
        }
        let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        guard.subs_by_topic.entry(topic.clone()).or_insert(id);
        guard.subs_by_id.insert(
            id,
            FiberSubscriptionEntry {
                topic,
                router,
                seen_slots: HashSet::from([slot_id]),
            },
        );
        Ok(id)
    }

    #[doc(hidden)]
    pub fn unsubscribe(&self, subscription_id: u64) -> Result<(), String> {
        let entry = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = guard.subs_by_id.remove(&subscription_id) else {
                return Err(format!("unknown subscription id {subscription_id}"));
            };
            if guard.subs_by_topic.get(&entry.topic) == Some(&subscription_id) {
                guard.subs_by_topic.remove(&entry.topic);
            }
            entry
        };
        entry.router.unsubscribe(self.fiber_id, &entry.topic);
        Ok(())
    }

    fn try_dedup_watch(
        guard: &mut PluginResourceRegistryInner,
        key: &(String, String),
        slot_id: u64,
        max: usize,
    ) -> Result<Option<u64>, String> {
        if guard.closed {
            return Err("plugin resource registry is closed".to_owned());
        }
        if let Some(&id) = guard.watches_by_key.get(key)
            && let Some(e) = guard.watches_by_id.get_mut(&id)
            && e.seen_slots.insert(slot_id)
        {
            return Ok(Some(id));
        }
        if guard.watches_by_id.len() >= max {
            return Err(format!(
                "watch limit exceeded: max {max} active watches allowed"
            ));
        }
        Ok(None)
    }

    async fn watch_with_handler<F>(
        &self,
        slot_id: u64,
        scope: &WasmFsScope,
        virtual_path: &str,
        event_name: String,
        attach_handler: F,
    ) -> Result<u64, String>
    where
        F: FnOnce(&Arc<Watcher>, Url, String),
    {
        let url = scope.resolve_canonical(virtual_path).await?;
        let canonical_root = scope.canonical_root_url().await?.clone();
        let key = (url.as_str().to_owned(), event_name.clone());
        {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(id) =
                Self::try_dedup_watch(&mut guard, &key, slot_id, self.max_subscriptions)?
            {
                return Ok(id);
            }
        }
        let watcher = scope
            .fs()
            .watch(url, WatchOptions::default())
            .map_err(|e| e.to_string())?;
        attach_handler(&watcher, canonical_root, event_name);
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match Self::try_dedup_watch(&mut guard, &key, slot_id, self.max_subscriptions) {
            Ok(Some(id)) => {
                drop(guard);
                watcher.dispose();
                return Ok(id);
            }
            Err(err) => {
                drop(guard);
                watcher.dispose();
                return Err(err);
            }
            Ok(None) => {}
        }
        let watch_id = self.next_watch_id.fetch_add(1, Ordering::Relaxed);
        guard.watches_by_key.entry(key.clone()).or_insert(watch_id);
        guard.watches_by_id.insert(
            watch_id,
            FiberWatchEntry {
                key,
                watcher,
                seen_slots: HashSet::from([slot_id]),
            },
        );
        Ok(watch_id)
    }

    #[doc(hidden)]
    pub async fn watch(
        &self,
        slot_id: u64,
        ctx: &Context,
        scope: &WasmFsScope,
        virtual_path: &str,
        event_name: String,
        max_payload_bytes: usize,
    ) -> Result<u64, String> {
        let ctx_for_emit = ctx.clone();
        self.watch_with_handler(
            slot_id,
            scope,
            virtual_path,
            event_name,
            move |watcher, canonical_root, event_name| {
                let _unsub = watcher.on_event(move |event: WatchEvent| {
                    if ctx_for_emit.events().listener_count(&event_name) == 0 {
                        return;
                    }
                    let wire = FsWatchEvent {
                        path: WasmFsScope::to_virtual_path(&canonical_root, &event.url),
                        kind: map_watch_kind(event.kind),
                    };
                    if let Ok(payload) = encode_postcard(&wire)
                        && payload.len() <= max_payload_bytes
                    {
                        let _hops_guard = HopsGuard::enter(1);
                        let _ = ctx_for_emit
                            .events()
                            .emit_raw(&event_name, Arc::from(payload));
                    }
                });
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn watch_v2(
        &self,
        slot_id: u64,
        scope: &WasmFsScope,
        virtual_path: &str,
        event_name: String,
        max_payload_bytes: usize,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
    ) -> Result<u64, String> {
        self.watch_with_handler(
            slot_id,
            scope,
            virtual_path,
            event_name,
            move |watcher, canonical_root, event_name| {
                let event_name_arc: Arc<str> = Arc::from(event_name.as_str());
                let _unsub = watcher.on_event(move |event: WatchEvent| {
                    let rel_path = WasmFsScope::to_virtual_path(&canonical_root, &event.url);
                    if rel_path.len() > max_payload_bytes {
                        return;
                    }
                    let wire = FsWatchEvent {
                        path: rel_path,
                        kind: map_watch_kind(event.kind),
                    };
                    let shared = SharedWasmEvent::fs_watch(Arc::clone(&event_name_arc), wire);
                    if event_tx.try_send(shared).is_err()
                        && let Some(obs) = &observer
                    {
                        obs.record_dropped_event(&event_name_arc);
                    }
                });
            },
        )
        .await
    }

    #[doc(hidden)]
    pub fn unwatch(&self, watch_id: u64) -> Result<(), String> {
        let entry = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = guard.watches_by_id.remove(&watch_id) else {
                return Err(format!("unknown watch id {watch_id}"));
            };
            if guard.watches_by_key.get(&entry.key) == Some(&watch_id) {
                guard.watches_by_key.remove(&entry.key);
            }
            entry
        };
        entry.watcher.dispose();
        Ok(())
    }

    #[doc(hidden)]
    pub fn close(&self) {
        self.service_epoch
            .store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed = true;
    }

    #[doc(hidden)]
    pub fn drain_all(&self) {
        self.service_epoch
            .store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
        let (subs, watches, service_listener) = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.closed = true;
            guard.subs_by_topic.clear();
            guard.watches_by_key.clear();
            (
                guard.subs_by_id.drain().map(|(_, v)| v).collect::<Vec<_>>(),
                guard
                    .watches_by_id
                    .drain()
                    .map(|(_, v)| v)
                    .collect::<Vec<_>>(),
                guard.service_listener.take(),
            )
        };
        if let Some(l) = service_listener {
            let _ = l.dispose_sync();
        }
        for s in subs {
            s.router.unsubscribe(self.fiber_id, &s.topic);
        }
        for w in watches {
            w.watcher.dispose();
        }
    }

    #[doc(hidden)]
    pub fn subscription_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .subs_by_id
            .len()
    }

    #[doc(hidden)]
    pub fn watch_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .watches_by_id
            .len()
    }
}

impl Drop for PluginResourceRegistry {
    fn drop(&mut self) {
        self.drain_all();
    }
}

// ---------------------------------------------------------------------------
// RPC Service & Caller Context
// ---------------------------------------------------------------------------

pub type WasmRpcHandler = Arc<
    dyn Fn(&str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static,
>;
pub type WasmRpcContextHandler = Arc<
    dyn Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>>
        + Send
        + Sync
        + 'static,
>;

#[derive(Clone)]
pub struct WasmRpcCallerContext {
    owner_id: Option<u64>,
    plugin_name: Option<Arc<str>>,
    ctx: Option<Context>,
    plugin_handle: Option<WasmPluginHandleSlot>,
    capability_source: CapabilitySource,
    allowed_events: Option<Arc<HashSet<String>>>,
    allowed_outbound_hosts: Option<Arc<OutboundHostMatcher>>,
    allowed_env: Option<Arc<HashSet<String>>>,
    allowed_kv_stores: Option<Arc<HashSet<String>>>,
    allowed_variables: Option<Arc<HashSet<String>>>,
    max_payload_bytes: usize,
    active_event_hops: Arc<AtomicU8>,
    max_event_hops: u8,
    max_routes_per_plugin: usize,
    max_head_hooks_per_plugin: usize,
    max_active_timers: usize,
    min_timer_interval_ms: u64,
}

impl WasmRpcCallerContext {
    pub fn host() -> Self {
        Self {
            owner_id: None,
            plugin_name: None,
            ctx: None,
            plugin_handle: None,
            capability_source: CapabilitySource::Loader,
            allowed_events: None,
            allowed_outbound_hosts: None,
            allowed_env: None,
            allowed_kv_stores: None,
            allowed_variables: None,
            max_payload_bytes: crate::limits::DEFAULT_MAX_PAYLOAD_BYTES,
            active_event_hops: Arc::new(AtomicU8::new(0)),
            max_event_hops: crate::limits::DEFAULT_MAX_EVENT_HOPS,
            max_routes_per_plugin: crate::limits::DEFAULT_MAX_ROUTES_PER_PLUGIN,
            max_head_hooks_per_plugin: crate::limits::DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN,
            max_active_timers: crate::limits::DEFAULT_MAX_ACTIVE_TIMERS,
            min_timer_interval_ms: crate::limits::DEFAULT_MIN_TIMER_INTERVAL_MS,
        }
    }

    pub fn for_plugin(
        owner_id: u64,
        allowed_events: Arc<HashSet<String>>,
        limits: &WasmResourceLimits,
    ) -> Self {
        Self {
            owner_id: Some(owner_id),
            allowed_events: Some(allowed_events),
            allowed_outbound_hosts: Some(Arc::new(OutboundHostMatcher::empty())),
            allowed_env: Some(Arc::new(HashSet::new())),
            allowed_kv_stores: Some(Arc::new(HashSet::new())),
            allowed_variables: Some(Arc::new(HashSet::new())),
            max_payload_bytes: limits.max_payload_bytes,
            max_event_hops: limits.max_event_hops,
            max_routes_per_plugin: limits.max_routes_per_plugin,
            max_head_hooks_per_plugin: limits.max_head_hooks_per_plugin,
            max_active_timers: limits.max_active_timers,
            min_timer_interval_ms: limits.min_timer_interval_ms,
            ..Self::host()
        }
    }

    pub fn with_plugin_name(mut self, name: impl Into<Arc<str>>) -> Self {
        self.plugin_name = Some(name.into());
        self
    }
    pub fn with_capability_source(mut self, source: CapabilitySource) -> Self {
        self.capability_source = source;
        self
    }
    pub fn with_allowed_outbound_hosts(mut self, matcher: Arc<OutboundHostMatcher>) -> Self {
        self.allowed_outbound_hosts = Some(matcher);
        self
    }
    pub fn with_allowed_env(mut self, keys: Arc<HashSet<String>>) -> Self {
        self.allowed_env = Some(keys);
        self
    }
    pub fn with_allowed_kv_stores(mut self, stores: Arc<HashSet<String>>) -> Self {
        self.allowed_kv_stores = Some(stores);
        self
    }
    pub fn with_allowed_variables(mut self, keys: Arc<HashSet<String>>) -> Self {
        self.allowed_variables = Some(keys);
        self
    }
    pub fn with_context(mut self, ctx: Context) -> Self {
        self.ctx = Some(ctx);
        self
    }
    pub fn with_plugin_handle(mut self, slot: WasmPluginHandleSlot) -> Self {
        self.plugin_handle = Some(slot);
        self
    }
    pub fn with_active_event_hops(mut self, hops: u8) -> Self {
        self.active_event_hops = Arc::new(AtomicU8::new(hops));
        self
    }
    pub(crate) fn set_active_event_hops(&self, hops: u8) {
        self.active_event_hops.store(hops, Ordering::Release);
    }

    pub fn owner_id(&self) -> Option<u64> {
        self.owner_id
    }
    pub fn plugin_name(&self) -> Option<&str> {
        self.plugin_name.as_deref()
    }
    pub fn capability_source(&self) -> CapabilitySource {
        self.capability_source
    }
    pub fn is_host(&self) -> bool {
        self.owner_id.is_none()
    }
    pub fn ctx(&self) -> Option<&Context> {
        self.ctx.as_ref()
    }
    pub fn plugin_handle(&self) -> Option<&WasmPluginHandleSlot> {
        self.plugin_handle.as_ref()
    }
    pub fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }
    pub fn active_event_hops(&self) -> u8 {
        self.active_event_hops.load(Ordering::Acquire)
    }
    pub fn max_event_hops(&self) -> u8 {
        self.max_event_hops
    }
    pub fn max_routes_per_plugin(&self) -> usize {
        self.max_routes_per_plugin
    }
    pub fn max_head_hooks_per_plugin(&self) -> usize {
        self.max_head_hooks_per_plugin
    }
    pub fn max_active_timers(&self) -> usize {
        self.max_active_timers
    }
    pub fn min_timer_interval_ms(&self) -> u64 {
        self.min_timer_interval_ms
    }
    pub fn allowed_variables(&self) -> Option<&HashSet<String>> {
        self.allowed_variables.as_deref()
    }

    fn deny(&self, kind: &str, target: &str, field: &str) -> String {
        format_capability_denial_with_source(
            self.plugin_name(),
            kind,
            target,
            field,
            self.capability_source,
        )
    }

    pub fn check_event_capability(&self, event_name: &str) -> Result<(), String> {
        if self
            .allowed_events
            .as_ref()
            .is_some_and(|a| !a.contains(event_name))
        {
            return Err(self.deny("event", event_name, "allowed_events"));
        }
        Ok(())
    }

    pub fn check_outbound_host(&self, url: &Url) -> Result<(), String> {
        if self
            .allowed_outbound_hosts
            .as_ref()
            .is_some_and(|m| !m.is_allowed(url))
        {
            let target = match (url.host_str(), url.port_or_known_default()) {
                (Some(h), Some(p)) => format!("{}://{h}:{p}", url.scheme()),
                (Some(h), None) => format!("{}://{h}", url.scheme()),
                _ => url.as_str().to_owned(),
            };
            return Err(self.deny("outbound host", &target, "allowed_outbound_hosts"));
        }
        Ok(())
    }

    pub fn is_env_key_allowed(&self, key: &str) -> bool {
        self.allowed_env.as_ref().is_none_or(|a| a.contains(key))
    }

    pub fn check_env_key(&self, key: &str) -> Result<(), String> {
        if !self.is_env_key_allowed(key) {
            return Err(self.deny("env key", key, "allowed_env"));
        }
        Ok(())
    }

    pub fn check_kv_store(&self, store_name: &str) -> Result<(), String> {
        if self
            .allowed_kv_stores
            .as_ref()
            .is_some_and(|a| !a.contains(store_name))
        {
            return Err(self.deny("kv store", store_name, "allowed_kv_stores"));
        }
        Ok(())
    }

    pub fn is_variable_allowed(&self, key: &str) -> bool {
        self.allowed_variables
            .as_ref()
            .is_none_or(|a| a.contains(key))
    }

    pub fn check_variable(&self, key: &str) -> Result<(), String> {
        if !self.is_variable_allowed(key) {
            return Err(self.deny("variable", key, "allowed_variables"));
        }
        Ok(())
    }

    pub fn next_event_hops(&self, event_name: &str) -> Result<u8, String> {
        self.active_event_hops()
            .checked_add(1)
            .filter(|&hops| hops <= self.max_event_hops)
            .ok_or_else(|| {
                format!(
                    "event hop limit exceeded: max {} hops allowed for \"{event_name}\"",
                    self.max_event_hops
                )
            })
    }
}

pub(crate) enum WasmRpcOutput {
    Ready(Result<Vec<u8>, String>),
    Future(BoxFuture<'static, Result<Vec<u8>, String>>),
}

#[derive(Clone, Copy)]
pub(crate) enum WasmRpcCallerRef<'a> {
    Borrowed(&'a WasmRpcCallerContext),
    Shared(&'a Arc<WasmRpcCallerContext>),
}

impl<'a> WasmRpcCallerRef<'a> {
    pub(crate) fn as_ref(self) -> &'a WasmRpcCallerContext {
        match self {
            Self::Borrowed(c) => c,
            Self::Shared(c) => c.as_ref(),
        }
    }

    #[cfg(any(feature = "http-bridge", feature = "ssr-bridge"))]
    pub(crate) fn to_arc(self) -> Arc<WasmRpcCallerContext> {
        match self {
            Self::Borrowed(c) => Arc::new(c.clone()),
            Self::Shared(c) => Arc::clone(c),
        }
    }
}

type WasmRpcDispatchHandler =
    Arc<dyn Fn(WasmRpcCallerRef<'_>, &str, Vec<u8>) -> WasmRpcOutput + Send + Sync + 'static>;
type TypedHttpHandler = Arc<
    dyn Fn(
            Arc<WasmRpcCallerContext>,
            HttpRpcRequest,
        ) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
        + Send
        + Sync
        + 'static,
>;
type TypedLoggerHandler = Arc<dyn Fn(&WasmRpcCallerContext, LogRpcRequest) + Send + Sync + 'static>;
type CallerStrFn<R> =
    Arc<dyn Fn(&WasmRpcCallerContext, &str) -> Result<R, String> + Send + Sync + 'static>;
type CallerNullaryFn<R> =
    Arc<dyn Fn(&WasmRpcCallerContext) -> Result<R, String> + Send + Sync + 'static>;

#[derive(Clone)]
pub(crate) struct TypedEnvBridge {
    pub(crate) get: CallerStrFn<Option<String>>,
    pub(crate) list: CallerNullaryFn<Vec<String>>,
}

#[cfg(feature = "package-manager-bridge")]
type AsyncNullaryFn<R> =
    Arc<dyn Fn() -> BoxFuture<'static, Result<R, String>> + Send + Sync + 'static>;
#[cfg(feature = "package-manager-bridge")]
type AsyncUnaryFn<A, R> =
    Arc<dyn Fn(A) -> BoxFuture<'static, Result<R, String>> + Send + Sync + 'static>;
#[cfg(feature = "package-manager-bridge")]
type AsyncBinaryFn<A, B, R> =
    Arc<dyn Fn(A, B) -> BoxFuture<'static, Result<R, String>> + Send + Sync + 'static>;

#[cfg(feature = "package-manager-bridge")]
#[derive(Clone)]
pub(crate) struct TypedPackageManagerBridge {
    pub(crate) get: AsyncUnaryFn<String, Option<PackageInfo>>,
    pub(crate) list: AsyncNullaryFn<Vec<PackageInfo>>,
    pub(crate) resolve: AsyncBinaryFn<String, Option<String>, Option<String>>,
    pub(crate) agent: AsyncNullaryFn<AgentInfoResponse>,
}

#[derive(Clone)]
pub(crate) enum TypedBridge {
    Http(TypedHttpHandler),
    Kv(KvStore),
    Variables(VariablesStore),
    Logger(TypedLoggerHandler),
    Env(TypedEnvBridge),
    Server(ServerRouteRegistry),
    #[cfg(feature = "ssr-bridge")]
    Ssr(SsrBridge),
    Timer(crate::bridges::TimerBridgeCore),
    #[cfg(feature = "package-manager-bridge")]
    PackageManager(TypedPackageManagerBridge),
}

#[derive(Clone)]
pub struct WasmRpcService {
    name: String,
    handler: WasmRpcDispatchHandler,
    typed_bridge: Option<TypedBridge>,
}

impl WasmRpcService {
    pub fn new<
        F: Fn(&str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static,
    >(
        name: impl Into<String>,
        handler: F,
    ) -> Self {
        let h = Arc::new(handler);
        Self::new_dispatch(name, move |_, m, p| WasmRpcOutput::Future(h(m, p)))
    }

    pub fn new_with_context<
        F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>>
            + Send
            + Sync
            + 'static,
    >(
        name: impl Into<String>,
        handler: F,
    ) -> Self {
        let h = Arc::new(handler);
        Self::new_dispatch(name, move |c, m, p| {
            WasmRpcOutput::Future(h(c.as_ref(), m, p))
        })
    }

    pub fn new_sync<F: Fn(&str, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static>(
        name: impl Into<String>,
        handler: F,
    ) -> Self {
        let h = Arc::new(handler);
        Self::new_dispatch(name, move |_, m, p| WasmRpcOutput::Ready(h(m, p)))
    }

    pub fn new_sync_with_context<
        F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static,
    >(
        name: impl Into<String>,
        handler: F,
    ) -> Self {
        let h = Arc::new(handler);
        Self::new_dispatch(name, move |c, m, p| {
            WasmRpcOutput::Ready(h(c.as_ref(), m, p))
        })
    }

    pub(crate) fn new_dispatch<
        F: Fn(WasmRpcCallerRef<'_>, &str, Vec<u8>) -> WasmRpcOutput + Send + Sync + 'static,
    >(
        name: impl Into<String>,
        handler: F,
    ) -> Self {
        Self {
            name: name.into(),
            handler: Arc::new(handler),
            typed_bridge: None,
        }
    }

    #[inline]
    pub(crate) fn typed_bridge(&self) -> Option<&TypedBridge> {
        self.typed_bridge.as_ref()
    }

    pub(crate) fn with_typed_http<
        F: Fn(
                Arc<WasmRpcCallerContext>,
                HttpRpcRequest,
            ) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
            + Send
            + Sync
            + 'static,
    >(
        mut self,
        handler: F,
    ) -> Self {
        self.typed_bridge = Some(TypedBridge::Http(Arc::new(handler)));
        self
    }

    pub(crate) fn with_typed_kv(mut self, store: KvStore) -> Self {
        self.typed_bridge = Some(TypedBridge::Kv(store));
        self
    }
    pub(crate) fn with_typed_variables(mut self, store: VariablesStore) -> Self {
        self.typed_bridge = Some(TypedBridge::Variables(store));
        self
    }
    pub(crate) fn with_typed_logger<
        F: Fn(&WasmRpcCallerContext, LogRpcRequest) + Send + Sync + 'static,
    >(
        mut self,
        handler: F,
    ) -> Self {
        self.typed_bridge = Some(TypedBridge::Logger(Arc::new(handler)));
        self
    }

    pub(crate) fn with_typed_env<G, L>(mut self, get: G, list: L) -> Self
    where
        G: Fn(&WasmRpcCallerContext, &str) -> Result<Option<String>, String>
            + Send
            + Sync
            + 'static,
        L: Fn(&WasmRpcCallerContext) -> Result<Vec<String>, String> + Send + Sync + 'static,
    {
        self.typed_bridge = Some(TypedBridge::Env(TypedEnvBridge {
            get: Arc::new(get),
            list: Arc::new(list),
        }));
        self
    }

    pub(crate) fn with_typed_server(mut self, registry: ServerRouteRegistry) -> Self {
        self.typed_bridge = Some(TypedBridge::Server(registry));
        self
    }

    #[cfg(feature = "ssr-bridge")]
    pub(crate) fn with_typed_ssr(mut self, bridge: SsrBridge) -> Self {
        self.typed_bridge = Some(TypedBridge::Ssr(bridge));
        self
    }

    pub(crate) fn with_typed_timer(mut self, core: crate::bridges::TimerBridgeCore) -> Self {
        self.typed_bridge = Some(TypedBridge::Timer(core));
        self
    }

    #[cfg(feature = "package-manager-bridge")]
    pub(crate) fn with_typed_package_manager(
        mut self,
        get: impl Fn(String) -> BoxFuture<'static, Result<Option<PackageInfo>, String>>
        + Send
        + Sync
        + 'static,
        list: impl Fn() -> BoxFuture<'static, Result<Vec<PackageInfo>, String>> + Send + Sync + 'static,
        resolve: impl Fn(String, Option<String>) -> BoxFuture<'static, Result<Option<String>, String>>
        + Send
        + Sync
        + 'static,
        agent: impl Fn() -> BoxFuture<'static, Result<AgentInfoResponse, String>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.typed_bridge = Some(TypedBridge::PackageManager(TypedPackageManagerBridge {
            get: Arc::new(get),
            list: Arc::new(list),
            resolve: Arc::new(resolve),
            agent: Arc::new(agent),
        }));
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub async fn call(&self, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
        static HOST_CALLER: OnceLock<Arc<WasmRpcCallerContext>> = OnceLock::new();
        let host = HOST_CALLER.get_or_init(|| Arc::new(WasmRpcCallerContext::host()));
        self.call_with_arc_context(host, method, payload).await
    }

    pub async fn call_with_context(
        &self,
        caller: &WasmRpcCallerContext,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        match (self.handler)(WasmRpcCallerRef::Borrowed(caller), method, payload) {
            WasmRpcOutput::Ready(res) => res,
            WasmRpcOutput::Future(fut) => fut.await,
        }
    }

    #[doc(hidden)]
    pub async fn call_with_arc_context(
        &self,
        caller: &Arc<WasmRpcCallerContext>,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        match (self.handler)(WasmRpcCallerRef::Shared(caller), method, payload) {
            WasmRpcOutput::Ready(res) => res,
            WasmRpcOutput::Future(fut) => fut.await,
        }
    }
}

// ---------------------------------------------------------------------------
// WASI Clocks, Bounded Stdio & WasmStoreState
// ---------------------------------------------------------------------------

const STDIO_WRITE_BUDGET: usize = 64 * 1024;

struct DeniedWallClock;
impl HostWallClock for DeniedWallClock {
    fn resolution(&self) -> Duration {
        Duration::from_secs(1)
    }
    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

struct DeniedMonotonicClock;
impl HostMonotonicClock for DeniedMonotonicClock {
    fn resolution(&self) -> u64 {
        1_000_000_000
    }
    fn now(&self) -> u64 {
        0
    }
}

#[derive(Default)]
struct BoundedStdioBuffer {
    bytes: Vec<u8>,
    current_line_len: usize,
}

#[derive(Clone)]
struct BoundedStdioStream {
    buffer: Arc<Mutex<BoundedStdioBuffer>>,
    max_line_bytes: usize,
    max_buffer_bytes: usize,
    non_empty: Arc<AtomicBool>,
}

impl BoundedStdioStream {
    fn new(max_line_bytes: usize, max_buffer_bytes: usize) -> Self {
        Self {
            buffer: Arc::new(Mutex::new(BoundedStdioBuffer::default())),
            max_line_bytes: max_line_bytes.min(max_buffer_bytes),
            max_buffer_bytes,
            non_empty: Arc::new(AtomicBool::new(false)),
        }
    }

    fn disabled() -> Self {
        Self::new(0, 0)
    }

    #[inline]
    fn is_non_empty(&self) -> bool {
        self.non_empty.load(Ordering::Acquire)
    }

    fn write_bytes(&self, bytes: &[u8]) {
        if self.max_buffer_bytes == 0 || self.max_line_bytes == 0 || bytes.is_empty() {
            return;
        }
        let mut guard = self.buffer.lock().unwrap_or_else(PoisonError::into_inner);
        let mut cursor = bytes;
        while !cursor.is_empty() && guard.bytes.len() < self.max_buffer_bytes {
            let (segment, has_newline, rest) = match cursor.iter().position(|&b| b == b'\n') {
                Some(pos) => (&cursor[..pos], true, &cursor[pos + 1..]),
                None => (cursor, false, &[][..]),
            };
            if !segment.is_empty() {
                let take = segment
                    .len()
                    .min(self.max_line_bytes.saturating_sub(guard.current_line_len))
                    .min(self.max_buffer_bytes.saturating_sub(guard.bytes.len()));
                if take > 0 {
                    guard.bytes.extend_from_slice(&segment[..take]);
                    guard.current_line_len = guard.current_line_len.saturating_add(take);
                    self.non_empty.store(true, Ordering::Release);
                }
            }
            if has_newline {
                if guard.bytes.len() < self.max_buffer_bytes {
                    guard.bytes.push(b'\n');
                    self.non_empty.store(true, Ordering::Release);
                }
                guard.current_line_len = 0;
            }
            cursor = rest;
        }
    }

    fn drain_bytes(&self) -> Vec<u8> {
        if !self.is_non_empty() {
            return Vec::new();
        }
        let mut guard = self.buffer.lock().unwrap_or_else(PoisonError::into_inner);
        self.non_empty.store(false, Ordering::Release);
        guard.current_line_len = 0;
        std::mem::take(&mut guard.bytes)
    }
}

impl IsTerminal for BoundedStdioStream {
    fn is_terminal(&self) -> bool {
        false
    }
}

impl AsyncWrite for BoundedStdioStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_bytes(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl StdoutStream for BoundedStdioStream {
    fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
        Box::new(self.clone())
    }
    fn p2_stream(&self) -> Box<dyn OutputStream> {
        if self.max_buffer_bytes == 0 || self.max_line_bytes == 0 {
            Box::new(SinkOutputStream)
        } else {
            Box::new(AsyncWriteStream::new(
                STDIO_WRITE_BUDGET,
                Pin::from(self.async_stream()),
            ))
        }
    }
}

pub struct WasmStoreState {
    pub(crate) limits: StoreLimits,
    wasi_ctx: wasmtime_wasi::WasiCtx,
    wasi_table: wasmtime_wasi::ResourceTable,
    stdout_stream: BoundedStdioStream,
    stderr_stream: BoundedStdioStream,
    max_stdio_line_bytes: usize,
    max_stdio_buffer_bytes: usize,
    logger: Option<Arc<LoggerService>>,
    plugin_name: Arc<str>,
    ctx: Context,
    inject: Inject,
    fs_scope: Option<WasmFsScope>,
    capability_source: CapabilitySource,
    allowed_events: Arc<HashSet<String>>,
    max_payload_bytes: usize,
    max_event_hops: u8,
    #[doc(hidden)]
    pub caller_context: Arc<WasmRpcCallerContext>,
    event_tx: mpsc::Sender<SharedWasmEvent>,
    observer: Option<WasmPluginObserver>,
    slot_id: u64,
    resources: Arc<PluginResourceRegistry>,
    service_cache: HashMap<String, Arc<WasmRpcService>>,
    service_cache_epoch: u64,
    _drop_guard: Option<StoreDropGuard>,
}

impl wasmtime_wasi::WasiView for WasmStoreState {
    fn ctx(&mut self) -> wasmtime_wasi::WasiCtxView<'_> {
        wasmtime_wasi::WasiCtxView {
            ctx: &mut self.wasi_ctx,
            table: &mut self.wasi_table,
        }
    }
}

impl Drop for WasmStoreState {
    fn drop(&mut self) {
        self.flush_stdio();
    }
}

impl WasmStoreState {
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn new(
        plugin_name: Arc<str>,
        ctx: Context,
        inject: Inject,
        limits: &WasmResourceLimits,
        wasi_policy: &WasmWasiPolicy,
        fs_scope: Option<WasmFsScope>,
        allowed_events: Arc<HashSet<String>>,
        allowed_outbound_hosts: Option<Arc<OutboundHostMatcher>>,
        allowed_env: Option<Arc<HashSet<String>>>,
        allowed_kv_stores: Option<Arc<HashSet<String>>>,
        allowed_variables: Option<Arc<HashSet<String>>>,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
        handle_slot: Option<WasmPluginHandleSlot>,
        resources: Arc<PluginResourceRegistry>,
        drop_tracker: Option<&Arc<StoreDropTracker>>,
        logger: Option<Arc<LoggerService>>,
    ) -> Self {
        Self::new_with_source(
            plugin_name,
            ctx,
            inject,
            limits,
            wasi_policy,
            fs_scope,
            CapabilitySource::Loader,
            allowed_events,
            allowed_outbound_hosts,
            allowed_env,
            allowed_kv_stores,
            allowed_variables,
            event_tx,
            observer,
            handle_slot,
            resources,
            drop_tracker,
            logger,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_capabilities(
        plugin_name: Arc<str>,
        ctx: Context,
        inject: Inject,
        limits: &WasmResourceLimits,
        wasi_policy: &WasmWasiPolicy,
        fs_scope: Option<WasmFsScope>,
        capabilities: &WasmCapabilitySet,
        capability_source: CapabilitySource,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
        handle_slot: Option<WasmPluginHandleSlot>,
        resources: Arc<PluginResourceRegistry>,
        drop_tracker: Option<&Arc<StoreDropTracker>>,
        logger: Option<Arc<LoggerService>>,
    ) -> Self {
        Self::new_with_source(
            plugin_name,
            ctx,
            inject,
            limits,
            wasi_policy,
            fs_scope,
            capability_source,
            Arc::clone(&capabilities.allowed_events),
            Some(Arc::clone(&capabilities.allowed_outbound_hosts)),
            Some(Arc::clone(&capabilities.allowed_env)),
            Some(Arc::clone(&capabilities.allowed_kv_stores)),
            Some(Arc::clone(&capabilities.allowed_variables)),
            event_tx,
            observer,
            handle_slot,
            resources,
            drop_tracker,
            logger,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_source(
        plugin_name: Arc<str>,
        ctx: Context,
        inject: Inject,
        limits: &WasmResourceLimits,
        wasi_policy: &WasmWasiPolicy,
        fs_scope: Option<WasmFsScope>,
        capability_source: CapabilitySource,
        allowed_events: Arc<HashSet<String>>,
        allowed_outbound_hosts: Option<Arc<OutboundHostMatcher>>,
        allowed_env: Option<Arc<HashSet<String>>>,
        allowed_kv_stores: Option<Arc<HashSet<String>>>,
        allowed_variables: Option<Arc<HashSet<String>>>,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
        handle_slot: Option<WasmPluginHandleSlot>,
        resources: Arc<PluginResourceRegistry>,
        drop_tracker: Option<&Arc<StoreDropTracker>>,
        logger: Option<Arc<LoggerService>>,
    ) -> Self {
        let slot_id = resources.alloc_slot_id();
        let max_stdio_buffer_bytes = wasi_policy
            .max_stdio_buffer_bytes
            .unwrap_or(limits.effective_max_stdio_buffer_bytes())
            .min(limits.effective_max_stdio_buffer_bytes());
        let max_stdio_line_bytes = wasi_policy
            .max_stdio_line_bytes
            .unwrap_or(limits.effective_max_stdio_line_bytes())
            .min(limits.effective_max_stdio_line_bytes())
            .min(max_stdio_buffer_bytes);
        let mk_stream = |allow: bool| {
            if allow {
                BoundedStdioStream::new(max_stdio_line_bytes, max_stdio_buffer_bytes)
            } else {
                BoundedStdioStream::disabled()
            }
        };
        let stdout_stream = mk_stream(wasi_policy.effective_allow_stdout());
        let stderr_stream = mk_stream(wasi_policy.effective_allow_stderr());

        let mut wasi_builder = wasmtime_wasi::WasiCtxBuilder::new();
        wasi_builder
            .stdout(stdout_stream.clone())
            .stderr(stderr_stream.clone());
        if !wasi_policy.args.is_empty() {
            wasi_builder.args(&wasi_policy.args);
        }
        if !wasi_policy.env.is_empty() {
            let mut sorted_env: Vec<(&str, &str)> = wasi_policy
                .env
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            sorted_env.sort_unstable_by_key(|(k, _)| *k);
            wasi_builder.envs(&sorted_env);
        }
        if !wasi_policy.allow_wall_clock {
            wasi_builder.wall_clock(DeniedWallClock);
        }
        if !wasi_policy.allow_monotonic_clock {
            wasi_builder.monotonic_clock(DeniedMonotonicClock);
        }

        let caller_context = Arc::new(WasmRpcCallerContext {
            owner_id: Some(ctx.fiber().id()),
            plugin_name: Some(Arc::clone(&plugin_name)),
            ctx: Some(ctx.clone()),
            plugin_handle: handle_slot,
            capability_source,
            allowed_events: Some(Arc::clone(&allowed_events)),
            allowed_outbound_hosts,
            allowed_env,
            allowed_kv_stores,
            allowed_variables,
            max_payload_bytes: limits.max_payload_bytes,
            active_event_hops: Arc::new(AtomicU8::new(0)),
            max_event_hops: limits.max_event_hops,
            max_routes_per_plugin: limits.max_routes_per_plugin,
            max_head_hooks_per_plugin: limits.max_head_hooks_per_plugin,
            max_active_timers: limits.max_active_timers,
            min_timer_interval_ms: limits.min_timer_interval_ms,
        });
        Self {
            limits: limits.build_store_limits(),
            wasi_ctx: wasi_builder.build(),
            wasi_table: wasmtime_wasi::ResourceTable::new(),
            stdout_stream,
            stderr_stream,
            max_stdio_line_bytes,
            max_stdio_buffer_bytes,
            logger,
            plugin_name,
            ctx,
            inject,
            fs_scope,
            capability_source,
            allowed_events,
            max_payload_bytes: limits.max_payload_bytes,
            max_event_hops: limits.max_event_hops,
            caller_context,
            event_tx,
            observer,
            slot_id,
            service_cache_epoch: resources.service_epoch(),
            service_cache: HashMap::new(),
            resources,
            _drop_guard: drop_tracker.map(StoreDropTracker::guard),
        }
    }

    #[doc(hidden)]
    pub fn set_active_event_hops(&mut self, hops: u8) {
        self.caller_context.set_active_event_hops(hops);
    }

    pub fn ctx(&self) -> &Context {
        &self.ctx
    }
    pub fn inject(&self) -> &Inject {
        &self.inject
    }

    fn resolve_logger(&self) -> Option<Arc<LoggerService>> {
        self.logger.clone().or_else(|| {
            self.ctx
                .get_named::<LoggerService>(SERVICE_LOGGER)
                .map(|s| s.into_inner())
        })
    }

    fn emit_stdio_lines(
        logger: &LoggerService,
        plugin_name: &str,
        stream_name: &str,
        kind: LoggerType,
        level: u8,
        bytes: &[u8],
        max_line_bytes: usize,
    ) {
        if bytes.is_empty() || max_line_bytes == 0 {
            return;
        }
        let bindings = BTreeMap::from([
            (
                "plugin".to_owned(),
                LogValue::String(plugin_name.to_owned()),
            ),
            (
                "stream".to_owned(),
                LogValue::String(stream_name.to_owned()),
            ),
        ]);
        let mut start = 0usize;
        while start < bytes.len() {
            let (line_end, next_start) = match bytes[start..].iter().position(|&b| b == b'\n') {
                Some(rel) => (start + rel, start + rel + 1),
                None => (bytes.len(), bytes.len()),
            };
            let slice = bytes[start..line_end]
                .strip_suffix(b"\r")
                .unwrap_or(&bytes[start..line_end]);
            let lossy = String::from_utf8_lossy(slice);
            let bounded = &lossy[..lossy.floor_char_boundary(max_line_bytes)];
            logger.log_with_bindings(
                kind,
                level,
                vec![LogValue::String(bounded.to_owned())],
                plugin_name,
                None,
                None,
                &bindings,
            );
            start = next_start;
        }
    }

    fn flush_stdio_inner(&mut self, take_excerpt: bool) -> Option<String> {
        if !self.stdout_stream.is_non_empty() && !self.stderr_stream.is_non_empty() {
            return None;
        }
        let stdout_bytes = self.stdout_stream.drain_bytes();
        let stderr_bytes = self.stderr_stream.drain_bytes();
        let excerpt = if take_excerpt && !stderr_bytes.is_empty() && self.max_stdio_buffer_bytes > 0
        {
            let lossy = String::from_utf8_lossy(&stderr_bytes);
            let trimmed = lossy.trim();
            if trimmed.is_empty() {
                None
            } else {
                let bounded =
                    trimmed[..trimmed.floor_char_boundary(self.max_stdio_buffer_bytes)].trim_end();
                (!bounded.is_empty()).then(|| bounded.to_owned())
            }
        } else {
            None
        };
        if (!stdout_bytes.is_empty() || !stderr_bytes.is_empty())
            && let Some(logger) = self.resolve_logger()
        {
            Self::emit_stdio_lines(
                &logger,
                &self.plugin_name,
                "stdout",
                LoggerType::Info,
                LoggerLevel::Info.as_u8(),
                &stdout_bytes,
                self.max_stdio_line_bytes,
            );
            Self::emit_stdio_lines(
                &logger,
                &self.plugin_name,
                "stderr",
                LoggerType::Error,
                LoggerLevel::Error.as_u8(),
                &stderr_bytes,
                self.max_stdio_line_bytes,
            );
        }
        excerpt
    }

    pub(crate) fn flush_stdio(&mut self) {
        let _ = self.flush_stdio_inner(false);
    }
    pub(crate) fn flush_stdio_and_take_stderr_excerpt(&mut self) -> Option<String> {
        self.flush_stdio_inner(true)
    }

    fn check_payload_size(&self, len: usize) -> Result<(), String> {
        if len > self.max_payload_bytes {
            return Err(format!(
                "payload size {len} exceeds maximum allowed {} bytes",
                self.max_payload_bytes
            ));
        }
        Ok(())
    }

    fn check_event_capability(&self, event_name: &str) -> Result<(), String> {
        if !self.allowed_events.contains(event_name) {
            return Err(format_capability_denial_with_source(
                Some(&self.plugin_name),
                "event",
                event_name,
                "allowed_events",
                self.capability_source,
            ));
        }
        Ok(())
    }

    fn require_fs_scope(&self, target_path: &str) -> Result<&WasmFsScope, String> {
        self.fs_scope.as_ref().ok_or_else(|| {
            format_capability_denial_with_source(
                Some(&self.plugin_name),
                "filesystem path",
                target_path,
                "fs_root",
                self.capability_source,
            )
        })
    }

    fn sync_service_cache_epoch(&mut self) -> bool {
        let current = self.resources.service_epoch();
        if current == UNCACHED_SERVICE_EPOCH {
            self.service_cache.clear();
            self.service_cache_epoch = UNCACHED_SERVICE_EPOCH;
            return false;
        }
        if self.service_cache_epoch != current {
            self.service_cache.clear();
            self.service_cache_epoch = current;
        }
        true
    }

    fn resolve_service(&mut self, service_name: &str) -> Result<Arc<WasmRpcService>, String> {
        if !self.inject.contains(service_name) {
            return Err(format_capability_denial_with_source(
                Some(&self.plugin_name),
                "service",
                service_name,
                "inject",
                self.capability_source,
            ));
        }
        let cache_active = self.sync_service_cache_epoch();
        if cache_active && let Some(cached) = self.service_cache.get(service_name) {
            return Ok(Arc::clone(cached));
        }
        let epoch = self.service_cache_epoch;
        let svc = self
            .ctx
            .service_named::<WasmRpcService>(service_name)
            .map_err(|e| format!("service \"{service_name}\" unavailable: {e}"))?
            .into_inner();
        if cache_active && self.resources.service_epoch() == epoch {
            self.service_cache
                .insert(service_name.to_owned(), Arc::clone(&svc));
        }
        Ok(svc)
    }

    fn check_and_resolve(
        &mut self,
        payload_bytes: usize,
        service_name: &str,
    ) -> Result<Arc<WasmRpcService>, String> {
        self.check_payload_size(payload_bytes)?;
        self.resolve_service(service_name)
    }

    async fn call_service_impl(
        &mut self,
        service_name: String,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        if !self.inject.contains(&service_name) {
            return Err(format_capability_denial_with_source(
                Some(&self.plugin_name),
                "service",
                &service_name,
                "inject",
                self.capability_source,
            ));
        }
        let service = self.check_and_resolve(payload.len(), &service_name)?;
        let response = service
            .call_with_arc_context(&self.caller_context, method, payload)
            .await?;
        self.check_payload_size(response.len())?;
        Ok(response)
    }

    fn has_service_impl(&mut self, service_name: String) -> bool {
        if !self.inject.contains(&service_name) {
            return false;
        }
        let cache_active = self.sync_service_cache_epoch();
        if cache_active && self.service_cache.contains_key(&service_name) {
            return true;
        }
        let epoch = self.service_cache_epoch;
        if let Ok(scoped) = self.ctx.service_named::<WasmRpcService>(&service_name) {
            if cache_active && self.resources.service_epoch() == epoch {
                self.service_cache.insert(service_name, scoped.into_inner());
            }
            return true;
        }
        self.ctx
            .get_named::<WasmRpcService>(&service_name)
            .is_some()
    }

    fn emit_event_impl(&mut self, event_name: String, payload: Vec<u8>) -> Result<(), String> {
        self.check_event_capability(&event_name)?;
        self.check_payload_size(payload.len())?;
        let next_hops = self
            .caller_context
            .active_event_hops()
            .checked_add(1)
            .filter(|&h| h <= self.max_event_hops)
            .ok_or_else(|| {
                format!(
                    "event hop limit exceeded: max {} hops allowed for \"{event_name}\"",
                    self.max_event_hops
                )
            })?;
        let _hops_guard = HopsGuard::enter(next_hops);
        self.ctx
            .events()
            .emit_raw(&event_name, Arc::from(payload))
            .map_err(|e| e.to_string())
    }

    fn subscribe_event_impl(&mut self, event_name: String) -> Result<u64, String> {
        self.check_event_capability(&event_name)?;
        let root = self.ctx.root();
        self.resources.subscribe(
            self.slot_id,
            &root,
            event_name,
            self.event_tx.clone(),
            self.observer.clone(),
        )
    }

    async fn resolve_fs(&mut self, virtual_path: &str) -> Result<(WasmFsScope, Url), String> {
        let scope = self.require_fs_scope(virtual_path)?.clone();
        let url = scope.resolve_canonical(virtual_path).await?;
        Ok((scope, url))
    }

    async fn fs_read_file_impl(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        let (scope, url) = self.resolve_fs(&virtual_path).await?;
        let stats = scope
            .fs()
            .stat(url.clone(), StatOptions::default())
            .await
            .map_err(|e| e.to_string())?;
        let size_hint = usize::try_from(stats.size).map_err(|_| {
            format!(
                "payload size {} exceeds maximum allowed {} bytes",
                stats.size, self.max_payload_bytes
            )
        })?;
        self.check_payload_size(size_hint)?;
        let file = scope.fs().file(url).map_err(|e| e.to_string())?;
        let mut stream = file.stream(None).map_err(|e| e.to_string())?;
        let mut buf = Vec::with_capacity(size_hint.min(self.max_payload_bytes));
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            let next_len = buf.len().checked_add(chunk.len()).ok_or_else(|| {
                format!(
                    "payload size exceeds maximum allowed {} bytes",
                    self.max_payload_bytes
                )
            })?;
            self.check_payload_size(next_len)?;
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }

    async fn fs_write_file_impl(
        &mut self,
        virtual_path: String,
        data: Vec<u8>,
    ) -> Result<(), String> {
        let scope = self.require_fs_scope(&virtual_path)?;
        self.check_payload_size(data.len())?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        scope
            .fs()
            .file(url)
            .map_err(|e| e.to_string())?
            .write(WriteSource::Bytes(data), WriteOptions::default())
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    async fn fs_stat_raw_impl(&mut self, virtual_path: String) -> Result<cordis_fs::Stats, String> {
        let (scope, url) = self.resolve_fs(&virtual_path).await?;
        scope
            .fs()
            .stat(url, StatOptions::default())
            .await
            .map_err(|e| e.to_string())
    }

    async fn fs_read_dir_raw_impl(
        &mut self,
        virtual_path: String,
    ) -> Result<Vec<DirEntry>, String> {
        let (scope, url) = self.resolve_fs(&virtual_path).await?;
        let entries = scope.fs().readdir(url).await.map_err(|e| e.to_string())?;
        self.check_payload_size(entries.len().saturating_mul(2))?;
        let mut raw_entries = Vec::with_capacity(entries.len());
        let mut cumulative = 0usize;
        for entry in entries {
            let name = entry.name();
            cumulative = cumulative
                .checked_add(name.len().saturating_add(2))
                .ok_or_else(|| {
                    format!(
                        "payload size exceeds maximum allowed {} bytes",
                        self.max_payload_bytes
                    )
                })?;
            self.check_payload_size(cumulative)?;
            raw_entries.push(DirEntry {
                name,
                entry_type: entry.entry_type(),
            });
        }
        Ok(raw_entries)
    }

    async fn fs_mkdir_impl(&mut self, virtual_path: String, recursive: bool) -> Result<(), String> {
        let (scope, url) = self.resolve_fs(&virtual_path).await?;
        scope
            .fs()
            .mkdir(url, MkdirOptions { recursive })
            .await
            .map_err(|e| e.to_string())
    }

    async fn fs_remove_impl(
        &mut self,
        virtual_path: String,
        recursive: bool,
        force: bool,
    ) -> Result<(), String> {
        let (scope, url) = self.resolve_fs(&virtual_path).await?;
        if scope.is_canonical_root(&url).await? {
            return Err("access denied: cannot remove sandbox root".to_owned());
        }
        scope
            .fs()
            .remove(url, RemoveOptions { recursive, force })
            .await
            .map_err(|e| e.to_string())
    }

    async fn fs_rename_impl(&mut self, from_path: String, to_path: String) -> Result<(), String> {
        let (scope, from_url) = self.resolve_fs(&from_path).await?;
        if scope.is_canonical_root(&from_url).await? {
            return Err("access denied: cannot rename sandbox root".to_owned());
        }
        let to_url = scope.resolve_canonical(&to_path).await?;
        if scope.is_canonical_root(&to_url).await? {
            return Err("access denied: cannot overwrite sandbox root".to_owned());
        }
        scope
            .fs()
            .rename(from_url, to_url)
            .await
            .map_err(|e| e.to_string())
    }

    async fn call_resolved_typed_bridge<Req: Serialize, Resp: DeserializeOwned>(
        &mut self,
        service: &WasmRpcService,
        method: &'static str,
        req: &Req,
    ) -> Result<Resp, String> {
        let payload = encode_postcard(req).map_err(|e| e.to_string())?;
        self.check_payload_size(payload.len())?;
        let response_bytes = service
            .call_with_arc_context(&self.caller_context, method, payload)
            .await?;
        self.check_payload_size(response_bytes.len())?;
        decode_postcard(&response_bytes).map_err(|e| e.to_string())
    }
}

// ---------------------------------------------------------------------------
// WIT v0.1.0 & v0.2.0 Shared Conversion Helpers
// ---------------------------------------------------------------------------

fn convert_entry_type(et: cordis_fs::EntryType) -> wit_v2::fs::EntryType {
    match et {
        cordis_fs::EntryType::File => wit_v2::fs::EntryType::File,
        cordis_fs::EntryType::Directory => wit_v2::fs::EntryType::Directory,
        cordis_fs::EntryType::Symlink => wit_v2::fs::EntryType::Symlink,
        cordis_fs::EntryType::Other => wit_v2::fs::EntryType::Other,
    }
}

fn to_wit_config_value(value: &WasmConfigValue) -> wit_v2::types::ConfigValue {
    match value {
        WasmConfigValue::Null => wit_v2::types::ConfigValue::NullVal,
        WasmConfigValue::Bool(b) => wit_v2::types::ConfigValue::BoolVal(*b),
        WasmConfigValue::Int(i) => wit_v2::types::ConfigValue::IntVal(*i),
        WasmConfigValue::Float(f) => wit_v2::types::ConfigValue::FloatVal(*f),
        WasmConfigValue::String(s) => wit_v2::types::ConfigValue::StringVal(s.clone()),
        WasmConfigValue::Array(indices) => wit_v2::types::ConfigValue::ArrayVal(indices.clone()),
        WasmConfigValue::Object(fields) => wit_v2::types::ConfigValue::ObjectVal(
            fields
                .iter()
                .map(|WasmConfigField { key, node }| wit_v2::types::ConfigField {
                    key: key.clone(),
                    node: *node,
                })
                .collect(),
        ),
    }
}

pub(crate) fn to_wit_config_entries(
    entries: &[WasmConfigEntry],
) -> Vec<wit_v2::types::ConfigEntry> {
    entries
        .iter()
        .map(|e| wit_v2::types::ConfigEntry {
            key: e.key.clone(),
            value: to_wit_config_value(&e.value),
            nodes: e.nodes.iter().map(to_wit_config_value).collect(),
        })
        .collect()
}

pub(crate) fn to_wit_http_request(req: &HttpRequestEnvelope) -> wit_v2::types::HttpRequestEnvelope {
    let map_kv = |(k, v): (&String, &String)| wit_v2::types::KeyValue {
        key: k.clone(),
        value: v.clone(),
    };
    wit_v2::types::HttpRequestEnvelope {
        method: req.method.clone(),
        url: req.url.clone(),
        path: req.path.clone(),
        query: req.query.iter().map(|(k, v)| map_kv((k, v))).collect(),
        headers: req
            .headers
            .iter()
            .map(|(n, v)| wit_v2::types::Header {
                name: n.clone(),
                value: v.clone(),
            })
            .collect(),
        params: req.params.iter().map(map_kv).collect(),
        body: req.body.clone(),
    }
}

pub(crate) fn from_wit_http_response(
    resp: wit_v2::types::HttpResponseEnvelope,
) -> HttpResponseEnvelope {
    HttpResponseEnvelope {
        status: resp.status,
        status_text: resp.status_text,
        headers: resp
            .headers
            .into_iter()
            .map(|h| (h.name, h.value))
            .collect(),
        body: resp.body,
    }
}

pub(crate) fn to_wit_watch_event(event: &FsWatchEvent) -> wit_v2::fs::WatchEvent {
    let kind = match event.kind {
        FsWatchEventKind::Create => wit_v2::fs::WatchEventKind::Create,
        FsWatchEventKind::Modify => wit_v2::fs::WatchEventKind::Modify,
        FsWatchEventKind::Remove => wit_v2::fs::WatchEventKind::Remove,
        FsWatchEventKind::Any => wit_v2::fs::WatchEventKind::Any,
        FsWatchEventKind::CreateDir => wit_v2::fs::WatchEventKind::CreateDir,
        FsWatchEventKind::RemoveDir => wit_v2::fs::WatchEventKind::RemoveDir,
    };
    wit_v2::fs::WatchEvent {
        path: event.path.clone(),
        kind,
    }
}

fn to_wit_package_info(p: PackageInfo) -> wit_v2::package_manager::PackageInfo {
    wit_v2::package_manager::PackageInfo {
        name: p.name,
        version: p.version,
        resolution: p.resolution,
        local: p.local,
        realpath: p.realpath,
    }
}

fn estimate_string_list_bytes(items: &[String]) -> usize {
    items
        .iter()
        .fold(0usize, |acc, s| acc.saturating_add(s.len()))
}

fn estimate_named_timer_info_bytes(info: &NamedTimerInfo) -> usize {
    let kind_bytes = match &info.kind {
        NamedTimerKind::Timeout { .. } | NamedTimerKind::Interval { .. } => 8,
        NamedTimerKind::Cron { expression, .. } => expression.len().saturating_add(4),
    };
    info.name
        .len()
        .saturating_add(kind_bytes)
        .saturating_add(32)
}

#[cfg(feature = "package-manager-bridge")]
fn estimate_package_info_bytes(pkg: &PackageInfo) -> usize {
    pkg.name
        .len()
        .saturating_add(pkg.version.as_deref().map_or(0, str::len))
        .saturating_add(pkg.resolution.len())
        .saturating_add(pkg.realpath.len())
        .saturating_add(1)
}

#[cfg(feature = "ssr-bridge")]
fn estimate_render_fragment_response_bytes(resp: &RenderFragmentResponse) -> usize {
    let head_bytes = resp.head.iter().fold(0usize, |acc, el| {
        acc.saturating_add(match el {
            SsrHeadElement::Meta { name, content } => name.len().saturating_add(content.len()),
            SsrHeadElement::Link { rel, href } => rel.len().saturating_add(href.len()),
            SsrHeadElement::Style(css) => css.len(),
        })
    });
    let body_bytes = match &resp.body {
        SsrFragmentBody::Text(t) | SsrFragmentBody::Markup(t) | SsrFragmentBody::Error(t) => {
            t.len()
        }
    };
    head_bytes.saturating_add(body_bytes)
}

// ---------------------------------------------------------------------------
// WIT v0.1.0 & v0.2.0 Host Trait Implementations
// ---------------------------------------------------------------------------

macro_rules! impl_core_wit_hosts {
    ($svc:path, $ev:path) => {
        impl $svc for WasmStoreState {
            async fn call(
                &mut self,
                service_name: String,
                method: String,
                payload: Vec<u8>,
            ) -> Result<Vec<u8>, String> {
                self.call_service_impl(service_name, &method, payload).await
            }
            async fn has_service(&mut self, service_name: String) -> bool {
                self.has_service_impl(service_name)
            }
        }

        impl $ev for WasmStoreState {
            async fn emit(&mut self, event_name: String, payload: Vec<u8>) -> Result<(), String> {
                self.emit_event_impl(event_name, payload)
            }
            async fn subscribe(&mut self, event_name: String) -> Result<u64, String> {
                self.subscribe_event_impl(event_name)
            }
            async fn unsubscribe(&mut self, subscription_id: u64) -> Result<(), String> {
                self.resources.unsubscribe(subscription_id)
            }
        }
    };
}

impl_core_wit_hosts!(cordis::plugin::service::Host, cordis::plugin::events::Host);
impl_core_wit_hosts!(wit_v2::service::Host, wit_v2::events::Host);

impl cordis::plugin::fs::Host for WasmStoreState {
    async fn read_file(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        self.fs_read_file_impl(virtual_path).await
    }
    async fn write_file(&mut self, virtual_path: String, data: Vec<u8>) -> Result<(), String> {
        self.fs_write_file_impl(virtual_path, data).await
    }
    async fn stat(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        let stats = self.fs_stat_raw_impl(virtual_path).await?;
        encode_postcard(&stats).map_err(|e| e.to_string())
    }
    async fn read_dir(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        let raw = self.fs_read_dir_raw_impl(virtual_path).await?;
        let encoded = encode_postcard(&raw).map_err(|e| e.to_string())?;
        self.check_payload_size(encoded.len())?;
        Ok(encoded)
    }
    async fn mkdir(&mut self, virtual_path: String, recursive: bool) -> Result<(), String> {
        self.fs_mkdir_impl(virtual_path, recursive).await
    }
    async fn remove(
        &mut self,
        virtual_path: String,
        recursive: bool,
        force: bool,
    ) -> Result<(), String> {
        self.fs_remove_impl(virtual_path, recursive, force).await
    }
    async fn rename(&mut self, from_path: String, to_path: String) -> Result<(), String> {
        self.fs_rename_impl(from_path, to_path).await
    }
    async fn watch(&mut self, virtual_path: String, event_name: String) -> Result<u64, String> {
        let scope = self.require_fs_scope(&virtual_path)?.clone();
        self.check_event_capability(&event_name)?;
        self.resources
            .watch(
                self.slot_id,
                &self.ctx,
                &scope,
                &virtual_path,
                event_name,
                self.max_payload_bytes,
            )
            .await
    }
    async fn unwatch(&mut self, watch_id: u64) -> Result<(), String> {
        self.resources.unwatch(watch_id)
    }
}

impl wit_v2::types::Host for WasmStoreState {}

impl wit_v2::fs::Host for WasmStoreState {
    async fn read_file(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        self.fs_read_file_impl(virtual_path).await
    }
    async fn write_file(&mut self, virtual_path: String, data: Vec<u8>) -> Result<(), String> {
        self.fs_write_file_impl(virtual_path, data).await
    }
    async fn stat(&mut self, virtual_path: String) -> Result<wit_v2::fs::Stats, String> {
        let s = self.fs_stat_raw_impl(virtual_path).await?;
        Ok(wit_v2::fs::Stats {
            entry_type: convert_entry_type(s.entry_type),
            size: s.size,
            mtime_ms: s.mtime_ms,
            mode: s.mode,
            ino: s.ino,
            dev: s.dev,
            version: s.version,
        })
    }
    async fn read_dir(
        &mut self,
        virtual_path: String,
    ) -> Result<Vec<wit_v2::fs::DirEntry>, String> {
        Ok(self
            .fs_read_dir_raw_impl(virtual_path)
            .await?
            .into_iter()
            .map(|e| wit_v2::fs::DirEntry {
                name: e.name,
                entry_type: convert_entry_type(e.entry_type),
            })
            .collect())
    }
    async fn mkdir(&mut self, virtual_path: String, recursive: bool) -> Result<(), String> {
        self.fs_mkdir_impl(virtual_path, recursive).await
    }
    async fn remove(
        &mut self,
        virtual_path: String,
        recursive: bool,
        force: bool,
    ) -> Result<(), String> {
        self.fs_remove_impl(virtual_path, recursive, force).await
    }
    async fn rename(&mut self, from_path: String, to_path: String) -> Result<(), String> {
        self.fs_rename_impl(from_path, to_path).await
    }
    async fn watch(&mut self, virtual_path: String, event_name: String) -> Result<u64, String> {
        let scope = self.require_fs_scope(&virtual_path)?.clone();
        self.check_event_capability(&event_name)?;
        self.resources
            .watch_v2(
                self.slot_id,
                &scope,
                &virtual_path,
                event_name,
                self.max_payload_bytes,
                self.event_tx.clone(),
                self.observer.clone(),
            )
            .await
    }
    async fn unwatch(&mut self, watch_id: u64) -> Result<(), String> {
        self.resources.unwatch(watch_id)
    }
}

impl wit_v2::http::Host for WasmStoreState {
    async fn request(
        &mut self,
        req: wit_v2::http::HttpRequest,
    ) -> Result<wit_v2::http::HttpResponse, String> {
        let est = req
            .method
            .len()
            .saturating_add(req.url.len())
            .saturating_add(req.body.len())
            .saturating_add(req.headers.iter().fold(0usize, |a, h| {
                a.saturating_add(h.name.len()).saturating_add(h.value.len())
            }));
        let service = self.check_and_resolve(est, SERVICE_HTTP)?;
        let rpc_req = HttpRpcRequest {
            method: req.method,
            url: req.url,
            headers: req.headers.into_iter().map(|h| (h.name, h.value)).collect(),
            body: req.body,
            timeout_ms: req.timeout_ms,
        };
        let resp: HttpRpcResponse =
            if let Some(TypedBridge::Http(handler)) = service.typed_bridge() {
                let resp = handler(Arc::clone(&self.caller_context), rpc_req).await?;
                let resp_bytes = resp.body.len().saturating_add(
                    resp.headers.iter().fold(0usize, |a, (k, v)| {
                        a.saturating_add(k.len()).saturating_add(v.len())
                    }),
                );
                self.check_payload_size(resp_bytes)?;
                resp
            } else {
                self.call_resolved_typed_bridge(&service, "request", &rpc_req)
                    .await?
            };
        Ok(wit_v2::http::HttpResponse {
            status: resp.status,
            headers: resp
                .headers
                .into_iter()
                .map(|(name, value)| wit_v2::types::Header { name, value })
                .collect(),
            body: resp.body,
        })
    }
}

macro_rules! wit_dispatch {
    ($self:ident, $svc:expr, $est:expr, $variant:path => |$b:ident| $typed:expr, $method:literal, $req:expr => $resp:ty, $map:expr) => {{
        let service = $self.check_and_resolve($est, $svc)?;
        if let Some($variant($b)) = service.typed_bridge() {
            return $typed;
        }
        let resp: $resp = $self
            .call_resolved_typed_bridge(&service, $method, &$req)
            .await?;
        Ok(($map)(resp))
    }};
    ($self:ident, $svc:expr, $variant:path => |$b:ident| $typed:expr, $method:literal, $req:expr => $resp:ty, $map:expr) => {{
        let service = $self.resolve_service($svc)?;
        if let Some($variant($b)) = service.typed_bridge() {
            return $typed;
        }
        let resp: $resp = $self
            .call_resolved_typed_bridge(&service, $method, &$req)
            .await?;
        Ok(($map)(resp))
    }};
}

impl wit_v2::timer::Host for WasmStoreState {
    async fn schedule(&mut self, req: wit_v2::timer::ScheduleTimerRequest) -> Result<u64, String> {
        let est = req
            .event_name
            .len()
            .saturating_add(req.payload.len())
            .saturating_add(9);
        let r = ScheduleTimerRequest {
            delay_ms: req.delay_ms,
            event_name: req.event_name,
            payload: req.payload,
            repeat: req.repeat,
        };
        wit_dispatch!(self, SERVICE_TIMER, est, TypedBridge::Timer => |b| b.schedule(&self.caller_context, r), "schedule", r => ScheduleTimerResponse, |r: ScheduleTimerResponse| r.timer_id)
    }

    async fn cancel(&mut self, timer_id: u64) -> Result<bool, String> {
        wit_dispatch!(self, SERVICE_TIMER, 8, TypedBridge::Timer => |b| b.cancel(&self.caller_context, timer_id), "cancel", CancelTimerRequest { timer_id } => CancelTimerResponse, |r: CancelTimerResponse| r.cancelled)
    }

    async fn schedule_cron(
        &mut self,
        req: wit_v2::timer::ScheduleCronRequest,
    ) -> Result<u64, String> {
        let est = req
            .expression
            .len()
            .saturating_add(req.event_name.len())
            .saturating_add(req.payload.len())
            .saturating_add(4);
        let r = ScheduleCronRequest {
            expression: req.expression,
            utc_offset_secs: req.utc_offset_secs,
            event_name: req.event_name,
            payload: req.payload,
        };
        wit_dispatch!(self, SERVICE_TIMER, est, TypedBridge::Timer => |b| b.schedule_cron(&self.caller_context, r), "schedule_cron", r => ScheduleTimerResponse, |r: ScheduleTimerResponse| r.timer_id)
    }

    async fn schedule_named(
        &mut self,
        req: wit_v2::timer::ScheduleNamedTimerRequest,
    ) -> Result<u64, String> {
        let kb = match &req.kind {
            wit_v2::timer::NamedTimerKind::Timeout(_)
            | wit_v2::timer::NamedTimerKind::Interval(_) => 8,
            wit_v2::timer::NamedTimerKind::Cron(c) => c.expression.len().saturating_add(4),
        };
        let est = req
            .name
            .len()
            .saturating_add(kb)
            .saturating_add(req.event_name.len())
            .saturating_add(req.payload.len())
            .saturating_add(1);
        let r = ScheduleNamedTimerRequest {
            name: req.name,
            kind: from_wit_named_timer_kind(req.kind),
            policy: from_wit_conflict_policy(req.policy),
            event_name: req.event_name,
            payload: req.payload,
        };
        wit_dispatch!(self, SERVICE_TIMER, est, TypedBridge::Timer => |b| b.schedule_named(&self.caller_context, r), "schedule_named", r => ScheduleTimerResponse, |r: ScheduleTimerResponse| r.timer_id)
    }

    async fn pause_named(&mut self, name: String) -> Result<bool, String> {
        wit_dispatch!(self, SERVICE_TIMER, name.len(), TypedBridge::Timer => |b| b.toggle_named(&self.caller_context, &name, true), "pause_named", NamedTimerRequest { name } => PauseNamedTimerResponse, |r: PauseNamedTimerResponse| r.paused)
    }

    async fn resume_named(&mut self, name: String) -> Result<bool, String> {
        wit_dispatch!(self, SERVICE_TIMER, name.len(), TypedBridge::Timer => |b| b.toggle_named(&self.caller_context, &name, false), "resume_named", NamedTimerRequest { name } => ResumeNamedTimerResponse, |r: ResumeNamedTimerResponse| r.resumed)
    }

    async fn cancel_named(&mut self, name: String) -> Result<bool, String> {
        wit_dispatch!(self, SERVICE_TIMER, name.len(), TypedBridge::Timer => |b| b.cancel_named(&self.caller_context, &name), "cancel_named", NamedTimerRequest { name } => CancelTimerResponse, |r: CancelTimerResponse| r.cancelled)
    }

    async fn get_named(
        &mut self,
        name: String,
    ) -> Result<Option<wit_v2::timer::NamedTimerInfo>, String> {
        wit_dispatch!(self, SERVICE_TIMER, name.len(), TypedBridge::Timer => |b| {
            let info = b.get_named(&self.caller_context, name)?;
            if let Some(ref i) = info { self.check_payload_size(estimate_named_timer_info_bytes(i))?; }
            Ok(info.map(to_wit_named_timer_info))
        }, "get_named", NamedTimerRequest { name } => GetNamedTimerResponse, |r: GetNamedTimerResponse| r.info.map(to_wit_named_timer_info))
    }

    async fn list_named(&mut self) -> Result<Vec<wit_v2::timer::NamedTimerInfo>, String> {
        wit_dispatch!(self, SERVICE_TIMER, TypedBridge::Timer => |b| {
            let timers = b.list_named(&self.caller_context)?;
            self.check_payload_size(timers.iter().fold(0usize, |a, i| a.saturating_add(estimate_named_timer_info_bytes(i))))?;
            Ok(timers.into_iter().map(to_wit_named_timer_info).collect())
        }, "list_named", () => ListNamedTimersResponse, |r: ListNamedTimersResponse| r.timers.into_iter().map(to_wit_named_timer_info).collect())
    }
}

impl wit_v2::logger::Host for WasmStoreState {
    async fn log(&mut self, entry: wit_v2::logger::LogEntry) -> Result<(), String> {
        let est = entry
            .target
            .len()
            .saturating_add(entry.message.len())
            .saturating_add(entry.fields.iter().fold(0usize, |a, kv| {
                a.saturating_add(kv.key.len())
                    .saturating_add(kv.value.len())
            }));
        let r = LogRpcRequest {
            level: match entry.level {
                wit_v2::logger::LogLevel::Error => LogRpcLevel::Error,
                wit_v2::logger::LogLevel::Warn => LogRpcLevel::Warn,
                wit_v2::logger::LogLevel::Info => LogRpcLevel::Info,
                wit_v2::logger::LogLevel::Debug => LogRpcLevel::Debug,
            },
            target: entry.target,
            message: entry.message,
            fields: entry
                .fields
                .into_iter()
                .map(|kv| (kv.key, kv.value))
                .collect(),
        };
        wit_dispatch!(self, SERVICE_LOGGER, est, TypedBridge::Logger => |h| { h(&self.caller_context, r); Ok(()) }, "log", r => (), |()| ())
    }
}

impl wit_v2::env::Host for WasmStoreState {
    async fn get(&mut self, key: String) -> Result<Option<String>, String> {
        wit_dispatch!(self, SERVICE_ENV, key.len(), TypedBridge::Env => |b| {
            let v = (b.get)(&self.caller_context, &key)?;
            if let Some(ref s) = v { self.check_payload_size(s.len())?; }
            Ok(v)
        }, "get", EnvGetRequest { key } => EnvGetResponse, |r: EnvGetResponse| r.value)
    }

    async fn list_keys(&mut self) -> Result<Vec<String>, String> {
        wit_dispatch!(self, SERVICE_ENV, TypedBridge::Env => |b| {
            let keys = (b.list)(&self.caller_context)?;
            self.check_payload_size(estimate_string_list_bytes(&keys))?;
            Ok(keys)
        }, "list", () => EnvListResponse, |r: EnvListResponse| r.keys)
    }
}

impl wit_v2::server::Host for WasmStoreState {
    async fn register_route(
        &mut self,
        method: String,
        path: String,
        event_name: String,
    ) -> Result<u64, String> {
        let est = method
            .len()
            .saturating_add(path.len())
            .saturating_add(event_name.len());
        wit_dispatch!(self, SERVICE_SERVER, est, TypedBridge::Server => |reg| reg.register_validated_for_caller(&self.caller_context, method, path, event_name), "register_route", RegisterRouteRequest { method, path, event_name } => RegisterRouteResponse, |r: RegisterRouteResponse| r.route_id)
    }

    async fn unregister_route(&mut self, route_id: u64) -> Result<bool, String> {
        wit_dispatch!(self, SERVICE_SERVER, 8, TypedBridge::Server => |reg| reg.unregister_for_caller(&self.caller_context, route_id), "unregister_route", UnregisterRouteRequest { route_id } => UnregisterRouteResponse, |r: UnregisterRouteResponse| r.removed)
    }
}

impl wit_v2::ssr::Host for WasmStoreState {
    async fn render_fragment(
        &mut self,
        req: wit_v2::ssr::RenderFragmentRequest,
    ) -> Result<wit_v2::ssr::RenderFragmentResponse, String> {
        let est = req
            .fragment
            .len()
            .saturating_add(req.path.len())
            .saturating_add(estimate_wit_config_entries_bytes(&req.props));
        let max_payload = self.caller_context.max_payload_bytes();
        let service = self.check_and_resolve(est, SERVICE_SSR)?;
        let resp: RenderFragmentResponse = 'dispatch: {
            #[cfg(all(feature = "ssr-bridge", feature = "template-bridge"))]
            if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
                let props_map = wit_config_entries_to_template_map(&req.props, max_payload)?;
                let resp = bridge
                    .render_fragment_typed(req.fragment, req.path, props_map, max_payload)
                    .await?;
                self.check_payload_size(estimate_render_fragment_response_bytes(&resp))?;
                break 'dispatch resp;
            }
            let props_bytes = wit_config_entries_to_template_props_bytes(&req.props, max_payload)?;
            self.check_payload_size(
                req.fragment
                    .len()
                    .saturating_add(req.path.len())
                    .saturating_add(props_bytes.len()),
            )?;
            let rpc_req = RenderFragmentRequest {
                fragment: req.fragment,
                path: req.path,
                props: props_bytes,
            };
            #[cfg(all(feature = "ssr-bridge", not(feature = "template-bridge")))]
            if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
                let resp = bridge.render_fragment_typed(rpc_req).await?;
                self.check_payload_size(estimate_render_fragment_response_bytes(&resp))?;
                break 'dispatch resp;
            }
            self.call_resolved_typed_bridge(&service, "render_fragment", &rpc_req)
                .await?
        };
        Ok(wit_v2::ssr::RenderFragmentResponse {
            head: resp
                .head
                .into_iter()
                .map(|el| match el {
                    SsrHeadElement::Meta { name, content } => {
                        wit_v2::ssr::HeadElement::Meta(wit_v2::ssr::MetaElement { name, content })
                    }
                    SsrHeadElement::Link { rel, href } => {
                        wit_v2::ssr::HeadElement::Link(wit_v2::ssr::LinkElement { rel, href })
                    }
                    SsrHeadElement::Style(css) => wit_v2::ssr::HeadElement::Style(css),
                })
                .collect(),
            body: match resp.body {
                SsrFragmentBody::Text(t) => wit_v2::ssr::FragmentBody::Text(t),
                SsrFragmentBody::Markup(m) => wit_v2::ssr::FragmentBody::Markup(m),
                SsrFragmentBody::Error(e) => wit_v2::ssr::FragmentBody::Error(e),
            },
        })
    }

    async fn register_head_hook(
        &mut self,
        event_name: String,
        priority: i32,
    ) -> Result<u64, String> {
        let service = self.check_and_resolve(event_name.len().saturating_add(4), SERVICE_SSR)?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(b)) = service.typed_bridge() {
            return b.register_head_hook_for_caller(&self.caller_context, event_name, priority);
        }
        let resp: RegisterHeadHookResponse = self
            .call_resolved_typed_bridge(
                &service,
                "register_head_hook",
                &RegisterHeadHookRequest {
                    event_name,
                    priority,
                },
            )
            .await?;
        Ok(resp.hook_id)
    }

    async fn unregister_head_hook(&mut self, hook_id: u64) -> Result<bool, String> {
        let service = self.check_and_resolve(8, SERVICE_SSR)?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(b)) = service.typed_bridge() {
            return b.unregister_head_hook_for_caller(&self.caller_context, hook_id);
        }
        let resp: UnregisterHeadHookResponse = self
            .call_resolved_typed_bridge(
                &service,
                "unregister_head_hook",
                &UnregisterHeadHookRequest { hook_id },
            )
            .await?;
        Ok(resp.removed)
    }

    async fn render_template(
        &mut self,
        req: wit_v2::ssr::RenderTemplateRequest,
    ) -> Result<wit_v2::ssr::RenderTemplateResponse, String> {
        let est = req
            .template_id
            .len()
            .saturating_add(estimate_wit_config_entries_bytes(&req.props));
        let max_payload = self.caller_context.max_payload_bytes();
        let service = self.check_and_resolve(est, SERVICE_SSR)?;
        let resp: RenderTemplateResponse = 'dispatch: {
            #[cfg(all(feature = "ssr-bridge", feature = "template-bridge"))]
            if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
                let props_map = wit_config_entries_to_template_map(&req.props, max_payload)?;
                let resp = bridge
                    .render_template_typed(req.template_id, props_map, max_payload)
                    .await?;
                self.check_payload_size(resp.html.len())?;
                break 'dispatch resp;
            }
            let props_bytes = wit_config_entries_to_template_props_bytes(&req.props, max_payload)?;
            self.check_payload_size(req.template_id.len().saturating_add(props_bytes.len()))?;
            let rpc_req = RenderTemplateRequest {
                template_id: req.template_id,
                props: props_bytes,
            };
            #[cfg(all(feature = "ssr-bridge", not(feature = "template-bridge")))]
            if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
                let resp = bridge.render_template_typed(rpc_req).await?;
                self.check_payload_size(resp.html.len())?;
                break 'dispatch resp;
            }
            self.call_resolved_typed_bridge(&service, "render_template", &rpc_req)
                .await?
        };
        Ok(wit_v2::ssr::RenderTemplateResponse { html: resp.html })
    }

    async fn register_slot_provider(
        &mut self,
        slot_name: String,
        source: wit_v2::ssr::SlotProviderSource,
        priority: i32,
    ) -> Result<u64, String> {
        let (src_len, rpc_source) = match source {
            wit_v2::ssr::SlotProviderSource::Text(t) => (t.len(), SlotProviderSource::Text(t)),
            wit_v2::ssr::SlotProviderSource::Event(e) => (e.len(), SlotProviderSource::Event(e)),
        };
        let service = self.check_and_resolve(
            slot_name.len().saturating_add(src_len).saturating_add(4),
            SERVICE_SSR,
        )?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(b)) = service.typed_bridge() {
            return b.register_slot_provider_for_caller(
                &self.caller_context,
                slot_name,
                rpc_source,
                priority,
            );
        }
        let resp: RegisterSlotProviderResponse = self
            .call_resolved_typed_bridge(
                &service,
                "register_slot_provider",
                &RegisterSlotProviderRequest {
                    slot_name,
                    source: rpc_source,
                    priority,
                },
            )
            .await?;
        Ok(resp.slot_id)
    }

    async fn unregister_slot_provider(&mut self, slot_id: u64) -> Result<bool, String> {
        let service = self.check_and_resolve(8, SERVICE_SSR)?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(b)) = service.typed_bridge() {
            return b.unregister_slot_provider_for_caller(&self.caller_context, slot_id);
        }
        let resp: UnregisterSlotProviderResponse = self
            .call_resolved_typed_bridge(
                &service,
                "unregister_slot_provider",
                &UnregisterSlotProviderRequest { slot_id },
            )
            .await?;
        Ok(resp.removed)
    }
}

impl wit_v2::package_manager::Host for WasmStoreState {
    async fn get(
        &mut self,
        name: String,
    ) -> Result<Option<wit_v2::package_manager::PackageInfo>, String> {
        let service = self.check_and_resolve(name.len(), SERVICE_PACKAGE_MANAGER)?;
        #[cfg(feature = "package-manager-bridge")]
        if let Some(TypedBridge::PackageManager(b)) = service.typed_bridge() {
            let pkg = (b.get)(name).await?;
            if let Some(ref p) = pkg {
                self.check_payload_size(estimate_package_info_bytes(p))?;
            }
            return Ok(pkg.map(to_wit_package_info));
        }
        let resp: GetPackageResponse = self
            .call_resolved_typed_bridge(&service, "get", &GetPackageRequest { name })
            .await?;
        Ok(resp.package.map(to_wit_package_info))
    }

    async fn list_packages(&mut self) -> Result<Vec<wit_v2::package_manager::PackageInfo>, String> {
        let service = self.resolve_service(SERVICE_PACKAGE_MANAGER)?;
        #[cfg(feature = "package-manager-bridge")]
        if let Some(TypedBridge::PackageManager(b)) = service.typed_bridge() {
            let pkgs = (b.list)().await?;
            self.check_payload_size(pkgs.iter().fold(0usize, |a, p| {
                a.saturating_add(estimate_package_info_bytes(p))
            }))?;
            return Ok(pkgs.into_iter().map(to_wit_package_info).collect());
        }
        let resp: ListPackagesResponse = self
            .call_resolved_typed_bridge(&service, "list", &())
            .await?;
        Ok(resp.packages.into_iter().map(to_wit_package_info).collect())
    }

    async fn resolve(
        &mut self,
        specifier: String,
        from_dir: Option<String>,
    ) -> Result<Option<String>, String> {
        let est = specifier
            .len()
            .saturating_add(from_dir.as_ref().map_or(0, String::len));
        let service = self.check_and_resolve(est, SERVICE_PACKAGE_MANAGER)?;
        #[cfg(feature = "package-manager-bridge")]
        if let Some(TypedBridge::PackageManager(b)) = service.typed_bridge() {
            let r = (b.resolve)(specifier, from_dir).await?;
            if let Some(ref p) = r {
                self.check_payload_size(p.len())?;
            }
            return Ok(r);
        }
        let resp: ResolvePackageResponse = self
            .call_resolved_typed_bridge(
                &service,
                "resolve",
                &ResolvePackageRequest {
                    specifier,
                    from_dir,
                },
            )
            .await?;
        Ok(resp.resolved_path)
    }

    async fn agent(&mut self) -> Result<wit_v2::package_manager::AgentInfo, String> {
        let service = self.resolve_service(SERVICE_PACKAGE_MANAGER)?;
        #[cfg(feature = "package-manager-bridge")]
        if let Some(TypedBridge::PackageManager(b)) = service.typed_bridge() {
            let r = (b.agent)().await?;
            self.check_payload_size(
                r.name
                    .len()
                    .saturating_add(r.version.as_ref().map_or(0, String::len)),
            )?;
            return Ok(wit_v2::package_manager::AgentInfo {
                name: r.name,
                version: r.version,
            });
        }
        let resp: AgentInfoResponse = self
            .call_resolved_typed_bridge(&service, "agent", &())
            .await?;
        Ok(wit_v2::package_manager::AgentInfo {
            name: resp.name,
            version: resp.version,
        })
    }
}

impl wit_v2::kv::Host for WasmStoreState {
    async fn get(&mut self, store: String, key: String) -> Result<Option<Vec<u8>>, String> {
        wit_dispatch!(self, SERVICE_KV, store.len().saturating_add(key.len()), TypedBridge::Kv => |kv| {
            self.caller_context.check_kv_store(&store)?;
            let v = kv.get(&store, &key);
            if let Some(ref b) = v { self.check_payload_size(b.len())?; }
            Ok(v)
        }, "get", KvGetRequest { store, key } => KvGetResponse, |r: KvGetResponse| r.value)
    }

    async fn set(&mut self, store: String, key: String, value: Vec<u8>) -> Result<(), String> {
        let est = store
            .len()
            .saturating_add(key.len())
            .saturating_add(value.len());
        wit_dispatch!(self, SERVICE_KV, est, TypedBridge::Kv => |kv| {
            self.caller_context.check_kv_store(&store)?;
            kv.set(&store, key, value)
        }, "set", KvSetRequest { store, key, value } => (), |()| ())
    }

    async fn set_with_ttl(
        &mut self,
        store: String,
        key: String,
        value: Vec<u8>,
        ttl_ms: u64,
    ) -> Result<(), String> {
        let est = store
            .len()
            .saturating_add(key.len())
            .saturating_add(value.len())
            .saturating_add(8);
        wit_dispatch!(self, SERVICE_KV, est, TypedBridge::Kv => |kv| {
            self.caller_context.check_kv_store(&store)?;
            kv.set_with_ttl(&store, key, value, ttl_ms)
        }, "set_with_ttl", KvSetWithTtlRequest { store, key, value, ttl_ms } => (), |()| ())
    }

    async fn delete(&mut self, store: String, key: String) -> Result<bool, String> {
        wit_dispatch!(self, SERVICE_KV, store.len().saturating_add(key.len()), TypedBridge::Kv => |kv| {
            self.caller_context.check_kv_store(&store)?;
            Ok(kv.delete(&store, &key))
        }, "delete", KvDeleteRequest { store, key } => KvDeleteResponse, |r: KvDeleteResponse| r.deleted)
    }

    async fn exists(&mut self, store: String, key: String) -> Result<bool, String> {
        wit_dispatch!(self, SERVICE_KV, store.len().saturating_add(key.len()), TypedBridge::Kv => |kv| {
            self.caller_context.check_kv_store(&store)?;
            Ok(kv.exists(&store, &key))
        }, "exists", KvExistsRequest { store, key } => KvExistsResponse, |r: KvExistsResponse| r.exists)
    }

    async fn list_keys(&mut self, store: String) -> Result<Vec<String>, String> {
        wit_dispatch!(self, SERVICE_KV, store.len(), TypedBridge::Kv => |kv| {
            self.caller_context.check_kv_store(&store)?;
            let keys = kv.list_keys(&store, None);
            self.check_payload_size(estimate_string_list_bytes(&keys))?;
            Ok(keys)
        }, "list_keys", KvListKeysRequest { store } => KvListKeysResponse, |r: KvListKeysResponse| r.keys)
    }

    async fn list_keys_prefix(
        &mut self,
        store: String,
        prefix: String,
    ) -> Result<Vec<String>, String> {
        wit_dispatch!(self, SERVICE_KV, store.len().saturating_add(prefix.len()), TypedBridge::Kv => |kv| {
            self.caller_context.check_kv_store(&store)?;
            let keys = kv.list_keys(&store, Some(prefix.as_str()));
            self.check_payload_size(estimate_string_list_bytes(&keys))?;
            Ok(keys)
        }, "list_keys_prefix", KvListKeysPrefixRequest { store, prefix } => KvListKeysResponse, |r: KvListKeysResponse| r.keys)
    }

    async fn increment(
        &mut self,
        store: String,
        key: String,
        delta: i64,
        ttl_ms: Option<u64>,
    ) -> Result<i64, String> {
        let est = store.len().saturating_add(key.len()).saturating_add(16);
        wit_dispatch!(self, SERVICE_KV, est, TypedBridge::Kv => |kv| {
            self.caller_context.check_kv_store(&store)?;
            kv.increment(&store, key, delta, ttl_ms)
        }, "increment", KvIncrementRequest { store, key, delta, ttl_ms } => KvIncrementResponse, |r: KvIncrementResponse| r.value)
    }

    async fn get_with_version(
        &mut self,
        store: String,
        key: String,
    ) -> Result<Option<wit_v2::kv::VersionedValue>, String> {
        let map = |e: crate::abi::KvVersionedValue| wit_v2::kv::VersionedValue {
            value: e.value,
            version: e.version,
        };
        wit_dispatch!(self, SERVICE_KV, store.len().saturating_add(key.len()), TypedBridge::Kv => |kv| {
            self.caller_context.check_kv_store(&store)?;
            let entry = kv.get_with_version(&store, &key);
            if let Some(ref e) = entry { self.check_payload_size(e.value.len().saturating_add(8))?; }
            Ok(entry.map(map))
        }, "get_with_version", KvGetWithVersionRequest { store, key } => KvGetWithVersionResponse, |r: KvGetWithVersionResponse| r.entry.map(map))
    }

    async fn compare_and_swap(
        &mut self,
        store: String,
        key: String,
        expected_version: Option<u64>,
        value: Vec<u8>,
        ttl_ms: Option<u64>,
    ) -> Result<wit_v2::kv::CasResult, String> {
        let est = store
            .len()
            .saturating_add(key.len())
            .saturating_add(value.len())
            .saturating_add(16);
        wit_dispatch!(self, SERVICE_KV, est, TypedBridge::Kv => |kv| {
            self.caller_context.check_kv_store(&store)?;
            let r = kv.compare_and_swap(&store, key, expected_version, value, ttl_ms)?;
            Ok(wit_v2::kv::CasResult { swapped: r.swapped, version: r.version })
        }, "compare_and_swap", KvCompareAndSwapRequest { store, key, expected_version, value, ttl_ms } => KvCompareAndSwapResponse, |r: KvCompareAndSwapResponse| wit_v2::kv::CasResult { swapped: r.swapped, version: r.version })
    }
}

impl wit_v2::variables::Host for WasmStoreState {
    async fn get(&mut self, key: String) -> Result<Option<String>, String> {
        wit_dispatch!(self, SERVICE_VARIABLES, key.len(), TypedBridge::Variables => |store| {
            self.caller_context.check_variable(&key)?;
            let v = store.get(self.caller_context.plugin_name(), &key);
            if let Some(ref s) = v { self.check_payload_size(s.len())?; }
            Ok(v)
        }, "get", VariableGetRequest { key } => VariableGetResponse, |r: VariableGetResponse| r.value)
    }

    async fn list_keys(&mut self) -> Result<Vec<String>, String> {
        wit_dispatch!(self, SERVICE_VARIABLES, TypedBridge::Variables => |store| {
            let keys = match self.caller_context.allowed_variables() {
                Some(allowed) => store.keys_for_plugin_allowed(self.caller_context.plugin_name(), allowed),
                None => store.keys_for_plugin(self.caller_context.plugin_name()),
            };
            self.check_payload_size(estimate_string_list_bytes(&keys))?;
            Ok(keys)
        }, "list_keys", () => VariableListKeysResponse, |r: VariableListKeysResponse| r.keys)
    }
}
