use crate::abi::*;
#[cfg(feature = "ssr-bridge")]
use crate::bridges::SsrBridge;
use crate::bridges::{KvStore, ServerRouteRegistry, TimerBridgeCore, VariablesStore};
use crate::error::WasmHostError;
use crate::limits::{
    DEFAULT_MAX_ACTIVE_TIMERS, DEFAULT_MAX_EVENT_HOPS, DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN,
    DEFAULT_MAX_PAYLOAD_BYTES, DEFAULT_MAX_ROUTES_PER_PLUGIN, DEFAULT_MIN_TIMER_INTERVAL_MS,
    StoreDropGuard, StoreDropTracker, WasmResourceLimits,
};
use crate::loader::{WasmPluginHandleSlot, WasmPluginObserver};
use crate::manifest::{
    WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmPluginManifest,
    WasmWasiPolicy,
};
use cordis_core::lock::{lock, read, write};
use cordis_core::{Context, CoreError, Disposable, EventKey, EventOptions, Inject, SyncMode};
use cordis_fs::{
    DirEntry, Fs, MkdirOptions, RemoveOptions, StatOptions, WatchEvent, WatchEventKind,
    WatchOptions, Watcher, WriteOptions, WriteSource, assert_location, resolve_path,
};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use serde::{Serialize, de::DeserializeOwned};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::AsyncWrite;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OnceCell, mpsc};
use url::Url;
use wasmtime::StoreLimits;
use wasmtime_wasi::cli::{IsTerminal, StdoutStream};
use wasmtime_wasi::clocks::{HostMonotonicClock, HostWallClock};
use wasmtime_wasi::p2::OutputStream;
use wasmtime_wasi::p2::pipe::{AsyncWriteStream, SinkOutputStream};

pub(crate) mod v2 {
    wasmtime::component::bindgen!({
        path: "wit/v0_2_0/cordis-plugin.wit", world: "plugin",
        imports: { default: async }, exports: { default: async },
    });
    pub(crate) mod config_schema_bindings {
        wasmtime::component::bindgen!({
            path: "wit/v0_2_0/cordis-plugin.wit", world: "plugin-with-schema",
            imports: { default: async }, exports: { default: async },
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
        let n = self.nodes_used.saturating_add(add);
        (n <= self.max_nodes).then_some(n).ok_or_else(|| {
            format!(
                "{} expanded node count exceeds maximum allowed ({})",
                self.label, self.max_nodes
            )
        })
    }
    fn charge_nodes(&mut self, add: usize) -> Result<(), String> {
        self.nodes_used = self.check_nodes(add)?;
        Ok(())
    }
    fn check_bytes(&self, add: usize) -> Result<usize, String> {
        let n = self.bytes_used.saturating_add(add);
        (n <= self.max_bytes).then_some(n).ok_or_else(|| {
            format!(
                "{} expanded payload ({n} bytes) exceeds maximum allowed ({} bytes)",
                self.label, self.max_bytes
            )
        })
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
macro_rules! impl_flat_config {
    ($field:ty, $val:ty, $entry:ty, $null:ident, $b:ident, $i:ident, $f:ident, $s:ident, $a:ident, $o:ident) => {
        impl FlatConfigField for $field {
            fn key(&self) -> &str {
                &self.key
            }
            fn node(&self) -> u32 {
                self.node
            }
        }
        impl FlatConfigValue for $val {
            type Field = $field;
            fn view(&self) -> FlatConfigKind<'_, Self::Field> {
                match self {
                    Self::$null => FlatConfigKind::Null,
                    Self::$b(v) => FlatConfigKind::Bool(*v),
                    Self::$i(v) => FlatConfigKind::Int(*v),
                    Self::$f(v) => FlatConfigKind::Float(*v),
                    Self::$s(v) => FlatConfigKind::String(v),
                    Self::$a(v) => FlatConfigKind::Array(v),
                    Self::$o(v) => FlatConfigKind::Object(v),
                }
            }
        }
        impl FlatConfigEntry for $entry {
            type Value = $val;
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
    };
}
impl_flat_config!(
    wit_v2::types::ConfigField,
    wit_v2::types::ConfigValue,
    wit_v2::types::ConfigEntry,
    NullVal,
    BoolVal,
    IntVal,
    FloatVal,
    StringVal,
    ArrayVal,
    ObjectVal
);
impl_flat_config!(
    WasmConfigField,
    WasmConfigValue,
    WasmConfigEntry,
    Null,
    Bool,
    Int,
    Float,
    String,
    Array,
    Object
);

fn estimate_wit_config_value_bytes(v: &wit_v2::types::ConfigValue) -> usize {
    use wit_v2::types::ConfigValue as V;
    match v {
        V::NullVal | V::BoolVal(_) => 1,
        V::IntVal(_) | V::FloatVal(_) => 8,
        V::StringVal(s) => s.len().saturating_add(4),
        V::ArrayVal(i) => i.len().saturating_mul(4).saturating_add(4),
        V::ObjectVal(fs) => fs.iter().fold(4usize, |a, f| {
            a.saturating_add(f.key.len()).saturating_add(8)
        }),
    }
}
pub(crate) fn estimate_wit_config_entries_bytes(entries: &[wit_v2::types::ConfigEntry]) -> usize {
    entries.iter().fold(0usize, |acc, e| {
        acc.saturating_add(
            e.nodes.iter().fold(
                e.key
                    .len()
                    .saturating_add(estimate_wit_config_value_bytes(&e.value))
                    .saturating_add(8),
                |n, node| n.saturating_add(estimate_wit_config_value_bytes(node)),
            ),
        )
    })
}
fn visit_flat_child<V: FlatConfigValue>(
    idx: u32,
    desc: &str,
    nodes: &[V],
    depth: usize,
    active: &mut [bool],
    budget: &mut ConversionBudget,
) -> Result<TemplatePropValue, String> {
    let i = idx as usize;
    let child = nodes.get(i).ok_or_else(|| {
        format!(
            "{} {desc} node index {idx} out of bounds (len {})",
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
                map.insert(
                    key.to_owned(),
                    visit_flat_child(
                        field.node(),
                        &format!("object field `{key}`"),
                        nodes,
                        depth,
                        active,
                        budget,
                    )?,
                );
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
        let mut active = vec![false; nodes.len()];
        map.insert(
            entry.key().to_owned(),
            convert_flat_node(entry.value(), nodes, 0, &mut active, &mut budget)?,
        );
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
    let encoded = encode_postcard(&convert_flat_entries(
        entries,
        MAX_CONFIG_TREE_NODES,
        max_bytes,
        "SSR props",
    )?)
    .map_err(|e| e.to_string())?;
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
    schema.fields.iter().fold(0usize, |a, f| {
        a.saturating_add(WIT_CONFIG_SCHEMA_FIELD_OVERHEAD_BYTES)
            .saturating_add(f.name.len())
    })
}
#[doc(hidden)]
pub fn from_wit_config_schema(schema: wit_v2_schema::ConfigSchema) -> WasmConfigSchema {
    use wit_v2_schema::ConfigFieldType as FT;
    let mk = |f: &wit_v2_schema::ConfigFieldSchema| WasmConfigFieldSchema {
        field_type: match f.field_type {
            FT::StringType => WasmConfigFieldType::String,
            FT::IntType => WasmConfigFieldType::Int,
            FT::FloatType => WasmConfigFieldType::Float,
            FT::NumberType => WasmConfigFieldType::Number,
            FT::BoolType => WasmConfigFieldType::Bool,
            FT::ArrayType => WasmConfigFieldType::Array,
            FT::ObjectType => WasmConfigFieldType::Object,
            FT::AnyType => WasmConfigFieldType::Any,
        },
        required: f.required,
        secret: false,
        default: None,
    };
    if let Some(inv) = schema.fields.iter().find(|f| f.name.trim().is_empty()) {
        return WasmConfigSchema {
            fields: HashMap::from([(inv.name.clone(), mk(inv))]),
            strict: schema.strict,
        };
    }
    WasmConfigSchema {
        fields: schema
            .fields
            .into_iter()
            .map(|f| {
                let e = mk(&f);
                (f.name, e)
            })
            .collect(),
        strict: schema.strict,
    }
}
pub(crate) fn to_wit_page_info(path: &str, title: &str) -> wit_v2::ssr::PageInfo {
    wit_v2::ssr::PageInfo {
        path: path.to_owned(),
        title: title.to_owned(),
    }
}
pub(crate) fn wit_head_element_byte_len(el: &wit_v2::ssr::HeadElement) -> usize {
    match el {
        wit_v2::ssr::HeadElement::Meta(m) => m.name.len().saturating_add(m.content.len()),
        wit_v2::ssr::HeadElement::Link(l) => l.rel.len().saturating_add(l.href.len()),
        wit_v2::ssr::HeadElement::Style(c) => c.len(),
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
        wit_v2::ssr::HeadElement::Style(c) => SsrHeadElement::Style(c),
    }
}
fn to_wit_named_timer_info(i: NamedTimerInfo) -> wit_v2::timer::NamedTimerInfo {
    let kind = match i.kind {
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
        name: i.name,
        timer_id: i.timer_id,
        kind,
        next_run_utc_ms: i.next_run_utc_ms,
        paused: i.paused,
        last_run_utc_ms: i.last_run_utc_ms,
        run_count: i.run_count,
        skipped_count: i.skipped_count,
        running: i.running,
    }
}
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
struct HopsGuard(u8);
impl HopsGuard {
    fn enter(hops: u8) -> Self {
        Self(ACTIVE_WASM_EMIT_HOPS.with(|c| c.replace(hops)))
    }
}
impl Drop for HopsGuard {
    fn drop(&mut self) {
        ACTIVE_WASM_EMIT_HOPS.with(|c| c.set(self.0));
    }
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
        if let Some(e) = root.get_named::<Self>(WASM_EVENT_ROUTER_SERVICE) {
            return Ok(e.into_inner());
        }
        let _g = lock(ROUTER_INIT_LOCK.get_or_init(|| Mutex::new(())));
        if let Some(e) = root.get_named::<Self>(WASM_EVENT_ROUTER_SERVICE) {
            return Ok(e.into_inner());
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
        let mut slot = lock(&self.shared_listener);
        if slot.is_some() {
            return Ok(());
        }
        let weak = Arc::downgrade(self);
        let d = root
            .events()
            .on::<WasmEvent, _>(
                move |env| {
                    if let Some(r) = weak.upgrade() {
                        r.dispatch_to_topic(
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
        *slot = Some(d);
        Ok(())
    }
    fn dispatch_to_topic(&self, topic: &str, payload: Arc<[u8]>, hops: u8) {
        let (topic_key, dropped) = {
            let topics = read(&self.topics);
            let Some((k, bucket)) = topics.get_key_value(topic) else {
                return;
            };
            if bucket.subscribers.is_empty() {
                return;
            }
            let shared = SharedWasmEvent {
                event_name: Arc::clone(k),
                payload,
                hops,
                fs_watch_event: None,
            };
            let dropped: Vec<_> = bucket
                .subscribers
                .values()
                .filter_map(|sub| {
                    matches!(
                        sub.event_tx.try_send(shared.clone()),
                        Err(TrySendError::Full(_) | TrySendError::Closed(_))
                    )
                    .then(|| sub.observer.clone())
                    .flatten()
                })
                .collect();
            (Arc::clone(k), dropped)
        };
        for obs in dropped {
            obs.record_dropped_event(&topic_key);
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
        let (needs_raw, topic_arc) = {
            let mut topics = write(&self.topics);
            let topic_arc = match topics.get_key_value(topic) {
                Some((k, _)) => Arc::clone(k),
                None => {
                    let k: Arc<str> = Arc::from(topic);
                    topics.insert(Arc::clone(&k), TopicBucket::default());
                    k
                }
            };
            let bucket = topics.get_mut(topic).expect("topic exists");
            match bucket.subscribers.get_mut(&fiber_id) {
                Some(e) => e.ref_count += 1,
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
        if needs_raw {
            let weak = Arc::downgrade(self);
            let d = root
                .events()
                .on_raw(
                    topic,
                    move |payload| {
                        if let Some(r) = weak.upgrade() {
                            r.dispatch_to_topic(
                                &topic_arc,
                                payload,
                                ACTIVE_WASM_EMIT_HOPS.with(std::cell::Cell::get),
                            );
                        }
                        Ok(())
                    },
                    EventOptions::global(),
                )
                .map_err(|e| e.to_string())?;
            let extra = {
                let mut topics = write(&self.topics);
                if let Some(b) = topics.get_mut(topic)
                    && b.raw_listener.is_none()
                {
                    b.raw_listener = Some(d);
                    None
                } else {
                    Some(d)
                }
            };
            if let Some(e) = extra {
                let _ = e.dispose_sync();
            }
        }
        Ok(())
    }
    #[doc(hidden)]
    pub fn unsubscribe(&self, fiber_id: u64, topic: &str) {
        let (raw, shared) = {
            let mut topics = write(&self.topics);
            let empty = if let Some(b) = topics.get_mut(topic) {
                if let Some(sub) = b.subscribers.get_mut(&fiber_id) {
                    sub.ref_count = sub.ref_count.saturating_sub(1);
                    if sub.ref_count == 0 {
                        b.subscribers.remove(&fiber_id);
                    }
                }
                b.subscribers.is_empty()
            } else {
                false
            };
            let raw = empty
                .then(|| topics.remove(topic).and_then(|mut b| b.raw_listener.take()))
                .flatten();
            let shared = topics
                .is_empty()
                .then(|| lock(&self.shared_listener).take())
                .flatten();
            (raw, shared)
        };
        if let Some(d) = raw {
            let _ = d.dispose_sync();
        }
        if let Some(d) = shared {
            let _ = d.dispose_sync();
        }
    }
    #[doc(hidden)]
    pub fn topic_count(&self) -> usize {
        read(&self.topics).len()
    }
}
impl Drop for WasmEventRouter {
    fn drop(&mut self) {
        let raw: Vec<_> = write(&self.topics)
            .drain()
            .filter_map(|(_, mut b)| b.raw_listener.take())
            .collect();
        for d in raw {
            let _ = d.dispose_sync();
        }
        if let Some(d) = lock(&self.shared_listener).take() {
            let _ = d.dispose_sync();
        }
    }
}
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
    let (r, t) = (boundary.as_str(), target.as_str());
    if r.ends_with('/') {
        t == r.trim_end_matches('/') || t.starts_with(r)
    } else {
        t == r || (t.starts_with(r) && t.as_bytes().get(r.len()) == Some(&b'/'))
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
                        let target = std::fs::read_link(&current).map_err(|e| WasmHostError::CapabilityDenied(format!("access denied: failed to inspect symlink for fs_root {sub_root:?}: {e}")))?;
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
        let mut norm = root_url.as_str().to_owned();
        if !norm.ends_with('/') {
            norm.push('/');
        }
        let root_url =
            Url::parse(&norm).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
        Ok(Self {
            fs,
            root_url,
            canonical_root: Arc::new(OnceCell::new()),
            parent_boundary,
        })
    }
    pub fn resolve_sandboxed(&self, vp: &str) -> Result<Url, String> {
        let resolved = resolve_path(vp.trim_start_matches('/'), Some(&self.root_url))
            .map_err(|e| format!("invalid virtual path {vp:?}: {e}"))?;
        assert_location(&resolved).map_err(|e| format!("invalid virtual location {vp:?}: {e}"))?;
        if !resolved.as_str().starts_with(self.root_url.as_str()) {
            return Err(format!(
                "access denied: virtual path {vp:?} escapes sandbox root"
            ));
        }
        Ok(resolved)
    }
    pub async fn resolve_canonical(&self, vp: &str) -> Result<Url, String> {
        let lexical = self.resolve_sandboxed(vp)?;
        let canon_root = self
            .canonical_root_url()
            .await
            .map_err(|_| format!("access denied: virtual path {vp:?} escapes sandbox root"))?;
        let canon_target = self.fs.realpath(lexical).await.map_err(|e| {
            format!(
                "access denied: failed to resolve virtual path {vp:?}: {}",
                e.code
            )
        })?;
        if !url_is_within_boundary(canon_root, &canon_target)
            || self
                .parent_boundary
                .as_ref()
                .is_some_and(|b| !url_is_within_boundary(b, &canon_target))
        {
            return Err(format!(
                "access denied: virtual path {vp:?} escapes sandbox root"
            ));
        }
        Ok(canon_target)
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
        Ok(url.as_str().trim_end_matches('/')
            == self
                .canonical_root_url()
                .await?
                .as_str()
                .trim_end_matches('/'))
    }
    pub fn to_virtual_path(canon_root: &Url, url: &Url) -> String {
        url.as_str()
            .strip_prefix(canon_root.as_str().trim_end_matches('/'))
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
        let deny = WasmHostError::CapabilityDenied;
        let t = sub_root.trim();
        if t.is_empty() {
            return Err(WasmHostError::InvalidManifest(
                "manifest fs_root cannot be empty".into(),
            ));
        }
        if t == "." || t == "./" {
            return Ok(self.clone());
        }
        if t.contains("://") {
            return Err(deny(format!(
                "fs_root {sub_root:?} cannot specify a URL scheme; must be relative to workspace root"
            )));
        }
        if t.starts_with('/') || t.starts_with('\\') {
            return Err(deny(format!(
                "fs_root {sub_root:?} cannot be an absolute path; must be relative to workspace root"
            )));
        }
        if t.contains('\0')
            || t.split(['/', '\\']).any(|s| s == "..")
            || (t.len() >= 2 && t.as_bytes()[0].is_ascii_alphabetic() && t.as_bytes()[1] == b':')
        {
            return Err(deny(format!(
                "fs_root {sub_root:?} contains forbidden path traversal, prefix, or NUL byte"
            )));
        }
        let resolved = resolve_path(t, Some(&self.root_url))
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
            let canon_parent = std::fs::canonicalize(&parent_path).map_err(|e| deny(format!("access denied: failed to canonicalize workspace root for fs_root {sub_root:?}: {e}")))?;
            let canon_url = Url::from_directory_path(&canon_parent).map_err(|()| deny(format!("access denied: failed to encode canonical workspace root for fs_root {sub_root:?}")))?;
            if self
                .parent_boundary
                .as_ref()
                .is_some_and(|b| !url_is_within_boundary(b, &canon_url))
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
                    .unwrap_or_else(|| Arc::new(canon_url)),
            )
        } else {
            self.parent_boundary.clone()
        };
        Self::new_with_boundary(self.fs.clone(), resolved, parent_boundary)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CapabilitySource {
    #[default]
    Loader,
    Manifest,
}
pub fn format_capability_denial(
    plugin: Option<&str>,
    kind: &str,
    target: &str,
    field: &str,
) -> String {
    format_capability_denial_with_source(plugin, kind, target, field, CapabilitySource::Manifest)
}
pub fn format_capability_denial_with_source(
    plugin: Option<&str>,
    kind: &str,
    target: &str,
    field: &str,
    source: CapabilitySource,
) -> String {
    let hint = match source {
        CapabilitySource::Manifest => format!("add to manifest `{field}`"),
        CapabilitySource::Loader => match field {
            "allowed_events"
            | "allowed_outbound_hosts"
            | "allowed_env"
            | "allowed_kv_stores"
            | "allowed_variables" => format!("grant via `WasmPluginLoader::with_{field}`"),
            "fs_root" => "configure via `WasmPluginLoader::with_fs_scope`".into(),
            "inject" => "add to `Inject` passed to `WasmPluginLoader::into_component`".into(),
            o => format!("configure `{o}` on `WasmPluginLoader`"),
        },
    };
    match plugin.filter(|s| !s.trim().is_empty()) {
        Some(n) => format!(
            "capability denied for plugin \"{n}\": {kind} \"{target}\" is not permitted ({hint})"
        ),
        None => format!("capability denied: {kind} \"{target}\" is not permitted ({hint})"),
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
        for (l, c) in other.children {
            self.children
                .entry(l)
                .and_modify(|e| e.merge(c.clone()))
                .or_insert(c);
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
fn split_host_and_port<'a>(
    auth: &'a str,
    raw: &str,
) -> Result<(&'a str, Option<u16>), WasmHostError> {
    let pp = |s: &str| {
        s.parse::<u16>().map_err(|_| {
            WasmHostError::InvalidManifest(format!(
                "invalid port {s:?} in allowed_outbound_hosts pattern {raw:?}"
            ))
        })
    };
    if let Some(after) = auth.strip_prefix('[') {
        let (ipv6, rest) = after.split_once(']').ok_or_else(|| {
            WasmHostError::InvalidManifest(format!(
                "invalid IPv6 host in allowed_outbound_hosts pattern {raw:?}"
            ))
        })?;
        let host = &auth[..ipv6.len() + 2];
        if rest.is_empty() {
            return Ok((host, None));
        }
        let p = rest.strip_prefix(':').ok_or_else(|| {
            WasmHostError::InvalidManifest(format!(
                "invalid port syntax in allowed_outbound_hosts pattern {raw:?}"
            ))
        })?;
        return Ok((host, Some(pp(p)?)));
    }
    match auth.rsplit_once(':') {
        Some((h, p)) => Ok((h, Some(pp(p)?))),
        None => Ok((auth, None)),
    }
}
impl OutboundHostMatcher {
    pub fn empty() -> Self {
        Self::default()
    }
    pub fn compile<'a, I: IntoIterator<Item = &'a str>>(
        patterns: I,
    ) -> Result<Self, WasmHostError> {
        let mut m = Self::default();
        for r in patterns {
            m.insert_pattern(r)?;
        }
        Ok(m)
    }
    fn insert_pattern(&mut self, raw: &str) -> Result<(), WasmHostError> {
        let t = raw.trim();
        if t.is_empty() || t.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(bad_host_pattern(
                raw,
                "must be non-empty without whitespace",
            ));
        }
        let (scheme, rest) = if let Some((s, a)) = t.split_once("://") {
            let l = s.to_ascii_lowercase();
            if l != "http" && l != "https" {
                return Err(bad_host_pattern(raw, &format!("unsupported scheme {s:?}")));
            }
            (Some(l), a)
        } else {
            (None, t)
        };
        let auth = rest.strip_suffix('/').unwrap_or(rest);
        if auth.contains(['/', '?', '#']) {
            return Err(bad_host_pattern(
                raw,
                "must contain only scheme, host, and optional port",
            ));
        }
        if auth.contains('@') {
            return Err(bad_host_pattern(raw, "userinfo is not allowed"));
        }
        let (hp, ep) = split_host_and_port(auth, raw)?;
        let port = match (ep, scheme.as_deref()) {
            (Some(p), _) => Some(p),
            (None, Some("http")) => Some(80),
            (None, Some("https")) => Some(443),
            _ => None,
        };
        let hl = hp.trim_end_matches('.').to_ascii_lowercase();
        if hl.is_empty() {
            return Err(bad_host_pattern(raw, "host cannot be empty"));
        }
        if let Some(suf) = hl.strip_prefix("*.") {
            if suf.is_empty() || suf.contains('*') {
                return Err(WasmHostError::InvalidManifest(format!(
                    "invalid allowed_outbound_hosts wildcard pattern {raw:?}"
                )));
            }
            let labels: Vec<&str> = suf.split('.').collect();
            if labels.iter().any(|l| l.is_empty()) {
                return Err(WasmHostError::InvalidManifest(format!(
                    "invalid allowed_outbound_hosts wildcard pattern {raw:?}: empty DNS label"
                )));
            }
            let mut node = &mut self.wildcard_root;
            for l in labels.into_iter().rev() {
                node = node.children.entry(l.to_owned()).or_default();
            }
            node.rules.push((scheme, port));
        } else {
            if hl.contains('*') {
                return Err(bad_host_pattern(
                    raw,
                    "wildcard only allowed as leading '*.'",
                ));
            }
            self.exact.entry(hl).or_default().push((scheme, port));
        }
        self.rule_count += 1;
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.rule_count == 0
    }
    pub(crate) fn merge(&mut self, o: Self) {
        if o.rule_count == 0 {
            return;
        }
        for (h, r) in o.exact {
            self.exact.entry(h).or_default().extend(r);
        }
        self.wildcard_root.merge(o.wildcard_root);
        self.rule_count = self.rule_count.saturating_add(o.rule_count);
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
        let hc: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            Cow::Borrowed(trimmed)
        };
        let (host, port) = (hc.as_ref(), url.port_or_known_default());
        let ok = |rs: &[SchemePortRule]| {
            rs.iter().any(|(s, p)| {
                s.as_deref().is_none_or(|x| x == scheme) && p.is_none_or(|x| Some(x) == port)
            })
        };
        if self.exact.get(host).is_some_and(|r| ok(r)) {
            return true;
        }
        if self.wildcard_root.children.is_empty() {
            return false;
        }
        let (mut node, mut labels) = (&self.wildcard_root, host.rsplit('.').peekable());
        while let Some(l) = labels.next() {
            if labels.peek().is_none() {
                break;
            }
            let Some(next) = node.children.get(l) else {
                break;
            };
            node = next;
            if ok(&node.rules) {
                return true;
            }
        }
        false
    }
}
#[derive(Debug, Clone, Default)]
pub struct WasmCapabilitySet {
    pub(crate) allowed_events: Arc<HashSet<String>>,
    pub(crate) allowed_outbound_hosts: Arc<OutboundHostMatcher>,
    pub(crate) allowed_env: Arc<HashSet<String>>,
    pub(crate) allowed_kv_stores: Arc<HashSet<String>>,
    pub(crate) allowed_variables: Arc<HashSet<String>>,
}
impl WasmCapabilitySet {
    pub fn deny_all() -> Self {
        Self::default()
    }
    pub fn from_manifest(m: &WasmPluginManifest) -> Result<Self, WasmHostError> {
        Ok(Self {
            allowed_events: Arc::new(m.allowed_events.clone()),
            allowed_outbound_hosts: Arc::new(OutboundHostMatcher::compile(
                m.allowed_outbound_hosts.iter().map(String::as_str),
            )?),
            allowed_env: Arc::new(m.allowed_env.clone()),
            allowed_kv_stores: Arc::new(m.allowed_kv_stores.clone()),
            allowed_variables: Arc::new(m.allowed_variables.clone()),
        })
    }
    pub fn with_allowed_events<I: IntoIterator<Item = S>, S: Into<String>>(mut self, i: I) -> Self {
        let mut s = (*self.allowed_events).clone();
        s.extend(i.into_iter().map(Into::into));
        self.allowed_events = Arc::new(s);
        self
    }
    pub fn allowed_events(&self) -> &HashSet<String> {
        &self.allowed_events
    }
    pub fn with_allowed_env<I: IntoIterator<Item = S>, S: Into<String>>(mut self, i: I) -> Self {
        let mut s = (*self.allowed_env).clone();
        s.extend(i.into_iter().map(Into::into));
        self.allowed_env = Arc::new(s);
        self
    }
    pub fn allowed_env(&self) -> &HashSet<String> {
        &self.allowed_env
    }
    pub fn with_allowed_kv_stores<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        i: I,
    ) -> Self {
        let mut s = (*self.allowed_kv_stores).clone();
        s.extend(i.into_iter().map(Into::into));
        self.allowed_kv_stores = Arc::new(s);
        self
    }
    pub fn allowed_kv_stores(&self) -> &HashSet<String> {
        &self.allowed_kv_stores
    }
    pub fn with_allowed_variables<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        i: I,
    ) -> Self {
        let mut s = (*self.allowed_variables).clone();
        s.extend(i.into_iter().map(Into::into));
        self.allowed_variables = Arc::new(s);
        self
    }
    pub fn allowed_variables(&self) -> &HashSet<String> {
        &self.allowed_variables
    }
    pub fn with_allowed_outbound_hosts<I: IntoIterator<Item = S>, S: AsRef<str>>(
        mut self,
        hosts: I,
    ) -> Result<Self, WasmHostError> {
        let pats: Vec<S> = hosts.into_iter().collect();
        let c = OutboundHostMatcher::compile(pats.iter().map(AsRef::as_ref))?;
        if self.allowed_outbound_hosts.is_empty() {
            self.allowed_outbound_hosts = Arc::new(c);
        } else {
            let mut m = (*self.allowed_outbound_hosts).clone();
            m.merge(c);
            self.allowed_outbound_hosts = Arc::new(m);
        }
        Ok(self)
    }
    pub fn allowed_outbound_hosts(&self) -> &OutboundHostMatcher {
        &self.allowed_outbound_hosts
    }
}
struct FiberSubEntry {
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
struct RegistryInner {
    closed: bool,
    subs_by_id: HashMap<u64, FiberSubEntry>,
    subs_by_topic: HashMap<String, u64>,
    watches_by_id: HashMap<u64, FiberWatchEntry>,
    watches_by_key: HashMap<(String, String), u64>,
    service_listener: Option<Disposable>,
}
const UNCACHED_SERVICE_EPOCH: u64 = u64::MAX;
fn map_watch_kind(k: WatchEventKind) -> FsWatchEventKind {
    match k {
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
    inner: Mutex<RegistryInner>,
}
impl PluginResourceRegistry {
    #[doc(hidden)]
    pub fn new(ctx: &Context, max_subscriptions: usize) -> Arc<Self> {
        let se = Arc::new(AtomicU64::new(0));
        let ep = Arc::clone(&se);
        let sl = ctx
            .services()
            .on_service(move |_| {
                let _ = ep.try_update(Ordering::Release, Ordering::Acquire, |c| {
                    if c == UNCACHED_SERVICE_EPOCH {
                        None
                    } else if c >= UNCACHED_SERVICE_EPOCH - 1 {
                        Some(UNCACHED_SERVICE_EPOCH)
                    } else {
                        Some(c + 1)
                    }
                });
                Ok(())
            })
            .ok();
        if sl.is_none() {
            se.store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
        }
        Arc::new(Self {
            fiber_id: ctx.fiber().id(),
            max_subscriptions,
            next_slot_id: AtomicU64::new(1),
            next_sub_id: AtomicU64::new(1),
            next_watch_id: AtomicU64::new(1),
            service_epoch: se,
            inner: Mutex::new(RegistryInner {
                service_listener: sl,
                ..Default::default()
            }),
        })
    }
    #[doc(hidden)]
    pub fn service_epoch(&self) -> u64 {
        self.service_epoch.load(Ordering::Acquire)
    }
    #[doc(hidden)]
    pub fn alloc_slot_id(&self) -> u64 {
        self.next_slot_id.fetch_add(1, Ordering::Relaxed)
    }
    fn try_dedup_sub(
        g: &mut RegistryInner,
        topic: &str,
        slot: u64,
        max: usize,
    ) -> Result<Option<u64>, String> {
        if g.closed {
            return Err("plugin resource registry is closed".into());
        }
        if let Some(&id) = g.subs_by_topic.get(topic)
            && let Some(e) = g.subs_by_id.get_mut(&id)
            && e.seen_slots.insert(slot)
        {
            return Ok(Some(id));
        }
        if g.subs_by_id.len() >= max {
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
        if let Some(id) = Self::try_dedup_sub(
            &mut lock(&self.inner),
            &topic,
            slot_id,
            self.max_subscriptions,
        )? {
            return Ok(id);
        }
        let router = WasmEventRouter::for_context(root)?;
        router.subscribe(root, self.fiber_id, &topic, event_tx, observer)?;
        let mut g = lock(&self.inner);
        match Self::try_dedup_sub(&mut g, &topic, slot_id, self.max_subscriptions) {
            Ok(Some(id)) => {
                drop(g);
                router.unsubscribe(self.fiber_id, &topic);
                return Ok(id);
            }
            Err(e) => {
                drop(g);
                router.unsubscribe(self.fiber_id, &topic);
                return Err(e);
            }
            Ok(None) => {}
        }
        let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        g.subs_by_topic.entry(topic.clone()).or_insert(id);
        g.subs_by_id.insert(
            id,
            FiberSubEntry {
                topic,
                router,
                seen_slots: HashSet::from([slot_id]),
            },
        );
        Ok(id)
    }
    #[doc(hidden)]
    pub fn unsubscribe(&self, id: u64) -> Result<(), String> {
        let entry = {
            let mut g = lock(&self.inner);
            let e = g
                .subs_by_id
                .remove(&id)
                .ok_or_else(|| format!("unknown subscription id {id}"))?;
            if g.subs_by_topic.get(&e.topic) == Some(&id) {
                g.subs_by_topic.remove(&e.topic);
            }
            e
        };
        entry.router.unsubscribe(self.fiber_id, &entry.topic);
        Ok(())
    }
    fn try_dedup_watch(
        g: &mut RegistryInner,
        key: &(String, String),
        slot: u64,
        max: usize,
    ) -> Result<Option<u64>, String> {
        if g.closed {
            return Err("plugin resource registry is closed".into());
        }
        if let Some(&id) = g.watches_by_key.get(key)
            && let Some(e) = g.watches_by_id.get_mut(&id)
            && e.seen_slots.insert(slot)
        {
            return Ok(Some(id));
        }
        if g.watches_by_id.len() >= max {
            return Err(format!(
                "watch limit exceeded: max {max} active watches allowed"
            ));
        }
        Ok(None)
    }
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub async fn watch_v2(
        &self,
        slot_id: u64,
        scope: &WasmFsScope,
        vp: &str,
        event_name: String,
        max_payload_bytes: usize,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
    ) -> Result<u64, String> {
        let url = scope.resolve_canonical(vp).await?;
        let canon_root = scope.canonical_root_url().await?.clone();
        let key = (url.as_str().to_owned(), event_name.clone());
        if let Some(id) = Self::try_dedup_watch(
            &mut lock(&self.inner),
            &key,
            slot_id,
            self.max_subscriptions,
        )? {
            return Ok(id);
        }
        let watcher = scope
            .fs()
            .watch(url, WatchOptions::default())
            .map_err(|e| e.to_string())?;
        let ev_arc: Arc<str> = Arc::from(event_name.as_str());
        let _unsub = watcher.on_event(move |ev: WatchEvent| {
            let path = WasmFsScope::to_virtual_path(&canon_root, &ev.url);
            if path.len() > max_payload_bytes {
                return;
            }
            let shared = SharedWasmEvent::fs_watch(
                Arc::clone(&ev_arc),
                FsWatchEvent {
                    path,
                    kind: map_watch_kind(ev.kind),
                },
            );
            if event_tx.try_send(shared).is_err()
                && let Some(obs) = &observer
            {
                obs.record_dropped_event(&ev_arc);
            }
        });
        let mut g = lock(&self.inner);
        match Self::try_dedup_watch(&mut g, &key, slot_id, self.max_subscriptions) {
            Ok(Some(id)) => {
                drop(g);
                watcher.dispose();
                return Ok(id);
            }
            Err(e) => {
                drop(g);
                watcher.dispose();
                return Err(e);
            }
            Ok(None) => {}
        }
        let id = self.next_watch_id.fetch_add(1, Ordering::Relaxed);
        g.watches_by_key.entry(key.clone()).or_insert(id);
        g.watches_by_id.insert(
            id,
            FiberWatchEntry {
                key,
                watcher,
                seen_slots: HashSet::from([slot_id]),
            },
        );
        Ok(id)
    }
    #[doc(hidden)]
    pub fn unwatch(&self, id: u64) -> Result<(), String> {
        let e = {
            let mut g = lock(&self.inner);
            let e = g
                .watches_by_id
                .remove(&id)
                .ok_or_else(|| format!("unknown watch id {id}"))?;
            if g.watches_by_key.get(&e.key) == Some(&id) {
                g.watches_by_key.remove(&e.key);
            }
            e
        };
        e.watcher.dispose();
        Ok(())
    }
    #[doc(hidden)]
    pub fn close(&self) {
        self.service_epoch
            .store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
        lock(&self.inner).closed = true;
    }
    #[doc(hidden)]
    pub fn drain_all(&self) {
        self.service_epoch
            .store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
        let (subs, watches, listener) = {
            let mut g = lock(&self.inner);
            g.closed = true;
            g.subs_by_topic.clear();
            g.watches_by_key.clear();
            (
                g.subs_by_id.drain().map(|(_, v)| v).collect::<Vec<_>>(),
                g.watches_by_id.drain().map(|(_, v)| v).collect::<Vec<_>>(),
                g.service_listener.take(),
            )
        };
        if let Some(l) = listener {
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
        lock(&self.inner).subs_by_id.len()
    }
    #[doc(hidden)]
    pub fn watch_count(&self) -> usize {
        lock(&self.inner).watches_by_id.len()
    }
}
impl Drop for PluginResourceRegistry {
    fn drop(&mut self) {
        self.drain_all();
    }
}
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
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            active_event_hops: Arc::new(AtomicU8::new(0)),
            max_event_hops: DEFAULT_MAX_EVENT_HOPS,
            max_routes_per_plugin: DEFAULT_MAX_ROUTES_PER_PLUGIN,
            max_head_hooks_per_plugin: DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN,
            max_active_timers: DEFAULT_MAX_ACTIVE_TIMERS,
            min_timer_interval_ms: DEFAULT_MIN_TIMER_INTERVAL_MS,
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
    pub fn with_plugin_name(mut self, n: impl Into<Arc<str>>) -> Self {
        self.plugin_name = Some(n.into());
        self
    }
    pub fn with_capability_source(mut self, s: CapabilitySource) -> Self {
        self.capability_source = s;
        self
    }
    pub fn with_active_event_hops(mut self, h: u8) -> Self {
        self.active_event_hops = Arc::new(AtomicU8::new(h));
        self
    }
    pub(crate) fn set_active_event_hops(&self, h: u8) {
        self.active_event_hops.store(h, Ordering::Release);
    }
    pub fn with_allowed_outbound_hosts(mut self, v: Arc<OutboundHostMatcher>) -> Self {
        self.allowed_outbound_hosts = Some(v);
        self
    }
    pub fn with_allowed_env(mut self, v: Arc<HashSet<String>>) -> Self {
        self.allowed_env = Some(v);
        self
    }
    pub fn with_allowed_kv_stores(mut self, v: Arc<HashSet<String>>) -> Self {
        self.allowed_kv_stores = Some(v);
        self
    }
    pub fn with_allowed_variables(mut self, v: Arc<HashSet<String>>) -> Self {
        self.allowed_variables = Some(v);
        self
    }
    pub fn with_context(mut self, v: Context) -> Self {
        self.ctx = Some(v);
        self
    }
    pub fn with_plugin_handle(mut self, v: WasmPluginHandleSlot) -> Self {
        self.plugin_handle = Some(v);
        self
    }
    pub fn owner_id(&self) -> Option<u64> {
        self.owner_id
    }
    pub fn capability_source(&self) -> CapabilitySource {
        self.capability_source
    }
    pub fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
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
    pub fn plugin_name(&self) -> Option<&str> {
        self.plugin_name.as_deref()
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
    pub fn active_event_hops(&self) -> u8 {
        self.active_event_hops.load(Ordering::Acquire)
    }
    pub fn allowed_variables(&self) -> Option<&HashSet<String>> {
        self.allowed_variables.as_deref()
    }
    fn deny(&self, k: &str, t: &str, f: &str) -> String {
        format_capability_denial_with_source(self.plugin_name(), k, t, f, self.capability_source)
    }
    pub fn check_event_capability(&self, ev: &str) -> Result<(), String> {
        if self
            .allowed_events
            .as_ref()
            .is_some_and(|a| !a.contains(ev))
        {
            return Err(self.deny("event", ev, "allowed_events"));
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
    pub fn is_env_key_allowed(&self, k: &str) -> bool {
        self.allowed_env.as_ref().is_none_or(|a| a.contains(k))
    }
    pub fn check_env_key(&self, k: &str) -> Result<(), String> {
        if !self.is_env_key_allowed(k) {
            return Err(self.deny("env key", k, "allowed_env"));
        }
        Ok(())
    }
    pub fn check_kv_store(&self, s: &str) -> Result<(), String> {
        if self
            .allowed_kv_stores
            .as_ref()
            .is_some_and(|a| !a.contains(s))
        {
            return Err(self.deny("kv store", s, "allowed_kv_stores"));
        }
        Ok(())
    }
    pub fn is_variable_allowed(&self, k: &str) -> bool {
        self.allowed_variables
            .as_ref()
            .is_none_or(|a| a.contains(k))
    }
    pub fn check_variable(&self, k: &str) -> Result<(), String> {
        if !self.is_variable_allowed(k) {
            return Err(self.deny("variable", k, "allowed_variables"));
        }
        Ok(())
    }
    pub fn next_event_hops(&self, ev: &str) -> Result<u8, String> {
        self.active_event_hops()
            .checked_add(1)
            .filter(|&h| h <= self.max_event_hops)
            .ok_or_else(|| {
                format!(
                    "event hop limit exceeded: max {} hops allowed for \"{ev}\"",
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
    Timer(TimerBridgeCore),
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
        n: impl Into<String>,
        h: F,
    ) -> Self {
        let h = Arc::new(h);
        Self::new_dispatch(n, move |_, m, p| WasmRpcOutput::Future(h(m, p)))
    }
    pub fn new_with_context<
        F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>>
            + Send
            + Sync
            + 'static,
    >(
        n: impl Into<String>,
        h: F,
    ) -> Self {
        let h = Arc::new(h);
        Self::new_dispatch(n, move |c, m, p| WasmRpcOutput::Future(h(c.as_ref(), m, p)))
    }
    pub fn new_sync<F: Fn(&str, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static>(
        n: impl Into<String>,
        h: F,
    ) -> Self {
        let h = Arc::new(h);
        Self::new_dispatch(n, move |_, m, p| WasmRpcOutput::Ready(h(m, p)))
    }
    pub fn new_sync_with_context<
        F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static,
    >(
        n: impl Into<String>,
        h: F,
    ) -> Self {
        let h = Arc::new(h);
        Self::new_dispatch(n, move |c, m, p| WasmRpcOutput::Ready(h(c.as_ref(), m, p)))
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
        h: F,
    ) -> Self {
        self.typed_bridge = Some(TypedBridge::Http(Arc::new(h)));
        self
    }
    pub(crate) fn with_typed_kv(mut self, s: KvStore) -> Self {
        self.typed_bridge = Some(TypedBridge::Kv(s));
        self
    }
    pub(crate) fn with_typed_variables(mut self, s: VariablesStore) -> Self {
        self.typed_bridge = Some(TypedBridge::Variables(s));
        self
    }
    pub(crate) fn with_typed_logger<
        F: Fn(&WasmRpcCallerContext, LogRpcRequest) + Send + Sync + 'static,
    >(
        mut self,
        h: F,
    ) -> Self {
        self.typed_bridge = Some(TypedBridge::Logger(Arc::new(h)));
        self
    }
    pub(crate) fn with_typed_env<
        G: Fn(&WasmRpcCallerContext, &str) -> Result<Option<String>, String> + Send + Sync + 'static,
        L: Fn(&WasmRpcCallerContext) -> Result<Vec<String>, String> + Send + Sync + 'static,
    >(
        mut self,
        get: G,
        list: L,
    ) -> Self {
        self.typed_bridge = Some(TypedBridge::Env(TypedEnvBridge {
            get: Arc::new(get),
            list: Arc::new(list),
        }));
        self
    }
    pub(crate) fn with_typed_server(mut self, r: ServerRouteRegistry) -> Self {
        self.typed_bridge = Some(TypedBridge::Server(r));
        self
    }
    #[cfg(feature = "ssr-bridge")]
    pub(crate) fn with_typed_ssr(mut self, b: SsrBridge) -> Self {
        self.typed_bridge = Some(TypedBridge::Ssr(b));
        self
    }
    pub(crate) fn with_typed_timer(mut self, c: TimerBridgeCore) -> Self {
        self.typed_bridge = Some(TypedBridge::Timer(c));
        self
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub async fn call(&self, m: &str, p: Vec<u8>) -> Result<Vec<u8>, String> {
        static HOST: OnceLock<Arc<WasmRpcCallerContext>> = OnceLock::new();
        self.call_with_arc_context(
            HOST.get_or_init(|| Arc::new(WasmRpcCallerContext::host())),
            m,
            p,
        )
        .await
    }
    pub async fn call_with_context(
        &self,
        c: &WasmRpcCallerContext,
        m: &str,
        p: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        match (self.handler)(WasmRpcCallerRef::Borrowed(c), m, p) {
            WasmRpcOutput::Ready(r) => r,
            WasmRpcOutput::Future(f) => f.await,
        }
    }
    #[doc(hidden)]
    pub async fn call_with_arc_context(
        &self,
        c: &Arc<WasmRpcCallerContext>,
        m: &str,
        p: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        match (self.handler)(WasmRpcCallerRef::Shared(c), m, p) {
            WasmRpcOutput::Ready(r) => r,
            WasmRpcOutput::Future(f) => f.await,
        }
    }
}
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
    fn is_non_empty(&self) -> bool {
        self.non_empty.load(Ordering::Acquire)
    }
    fn write_bytes(&self, bytes: &[u8]) {
        if self.max_buffer_bytes == 0 || self.max_line_bytes == 0 || bytes.is_empty() {
            return;
        }
        let mut g = lock(&self.buffer);
        let mut cursor = bytes;
        while !cursor.is_empty() && g.bytes.len() < self.max_buffer_bytes {
            let (seg, nl, rest) = match cursor.iter().position(|&b| b == b'\n') {
                Some(p) => (&cursor[..p], true, &cursor[p + 1..]),
                None => (cursor, false, &[][..]),
            };
            if !seg.is_empty() {
                let take = seg
                    .len()
                    .min(self.max_line_bytes.saturating_sub(g.current_line_len))
                    .min(self.max_buffer_bytes.saturating_sub(g.bytes.len()));
                if take > 0 {
                    g.bytes.extend_from_slice(&seg[..take]);
                    g.current_line_len = g.current_line_len.saturating_add(take);
                    self.non_empty.store(true, Ordering::Release);
                }
            }
            if nl {
                if g.bytes.len() < self.max_buffer_bytes {
                    g.bytes.push(b'\n');
                    self.non_empty.store(true, Ordering::Release);
                }
                g.current_line_len = 0;
            }
            cursor = rest;
        }
    }
    fn drain_bytes(&self) -> Vec<u8> {
        if !self.is_non_empty() {
            return Vec::new();
        }
        let mut g = lock(&self.buffer);
        self.non_empty.store(false, Ordering::Release);
        g.current_line_len = 0;
        std::mem::take(&mut g.bytes)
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
        _: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_bytes(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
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
        cap: &WasmCapabilitySet,
        source: CapabilitySource,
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
            source,
            Arc::clone(&cap.allowed_events),
            Some(Arc::clone(&cap.allowed_outbound_hosts)),
            Some(Arc::clone(&cap.allowed_env)),
            Some(Arc::clone(&cap.allowed_kv_stores)),
            Some(Arc::clone(&cap.allowed_variables)),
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
        wp: &WasmWasiPolicy,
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
        let max_buf = wp
            .max_stdio_buffer_bytes
            .unwrap_or(limits.effective_max_stdio_buffer_bytes())
            .min(limits.effective_max_stdio_buffer_bytes());
        let max_line = wp
            .max_stdio_line_bytes
            .unwrap_or(limits.effective_max_stdio_line_bytes())
            .min(limits.effective_max_stdio_line_bytes())
            .min(max_buf);
        let mk = |a: bool| {
            if a {
                BoundedStdioStream::new(max_line, max_buf)
            } else {
                BoundedStdioStream::disabled()
            }
        };
        let (stdout_stream, stderr_stream) = (
            mk(wp.effective_allow_stdout()),
            mk(wp.effective_allow_stderr()),
        );
        let mut wb = wasmtime_wasi::WasiCtxBuilder::new();
        wb.stdout(stdout_stream.clone())
            .stderr(stderr_stream.clone());
        if !wp.args.is_empty() {
            wb.args(&wp.args);
        }
        if !wp.env.is_empty() {
            let mut env: Vec<(&str, &str)> = wp
                .env
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            env.sort_unstable_by_key(|(k, _)| *k);
            wb.envs(&env);
        }
        if !wp.allow_wall_clock {
            wb.wall_clock(DeniedWallClock);
        }
        if !wp.allow_monotonic_clock {
            wb.monotonic_clock(DeniedMonotonicClock);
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
            wasi_ctx: wb.build(),
            wasi_table: wasmtime_wasi::ResourceTable::new(),
            stdout_stream,
            stderr_stream,
            max_stdio_line_bytes: max_line,
            max_stdio_buffer_bytes: max_buf,
            logger,
            plugin_name,
            ctx,
            inject,
            fs_scope,
            capability_source,
            allowed_events,
            max_payload_bytes: limits.max_payload_bytes,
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
    pub fn set_active_event_hops(&mut self, h: u8) {
        self.caller_context.set_active_event_hops(h);
    }
    pub fn ctx(&self) -> &Context {
        &self.ctx
    }
    pub fn inject(&self) -> &Inject {
        &self.inject
    }
    fn emit_stdio_lines(
        logger: &LoggerService,
        plugin: &str,
        stream: &str,
        kind: LoggerType,
        level: u8,
        bytes: &[u8],
        max_line: usize,
    ) {
        if bytes.is_empty() || max_line == 0 {
            return;
        }
        let bindings = BTreeMap::from([
            ("plugin".into(), LogValue::String(plugin.into())),
            ("stream".into(), LogValue::String(stream.into())),
        ]);
        let mut start = 0usize;
        while start < bytes.len() {
            let (end, next) = match bytes[start..].iter().position(|&b| b == b'\n') {
                Some(r) => (start + r, start + r + 1),
                None => (bytes.len(), bytes.len()),
            };
            let slice = bytes[start..end]
                .strip_suffix(b"\r")
                .unwrap_or(&bytes[start..end]);
            let lossy = String::from_utf8_lossy(slice);
            logger.log_with_bindings(
                kind,
                level,
                vec![LogValue::String(
                    lossy[..lossy.floor_char_boundary(max_line)].to_owned(),
                )],
                plugin,
                None,
                None,
                &bindings,
            );
            start = next;
        }
    }
    fn flush_stdio_inner(&mut self, take_excerpt: bool) -> Option<String> {
        if !self.stdout_stream.is_non_empty() && !self.stderr_stream.is_non_empty() {
            return None;
        }
        let (out, err) = (
            self.stdout_stream.drain_bytes(),
            self.stderr_stream.drain_bytes(),
        );
        let excerpt = (take_excerpt && !err.is_empty() && self.max_stdio_buffer_bytes > 0)
            .then(|| {
                let l = String::from_utf8_lossy(&err);
                let t = l.trim();
                let b = t[..t.floor_char_boundary(self.max_stdio_buffer_bytes)].trim_end();
                (!b.is_empty()).then(|| b.to_owned())
            })
            .flatten();
        if (!out.is_empty() || !err.is_empty())
            && let Some(logger) = self.logger.clone().or_else(|| {
                self.ctx
                    .get_named::<LoggerService>(SERVICE_LOGGER)
                    .map(|s| s.into_inner())
            })
        {
            Self::emit_stdio_lines(
                &logger,
                &self.plugin_name,
                "stdout",
                LoggerType::Info,
                LoggerLevel::Info.as_u8(),
                &out,
                self.max_stdio_line_bytes,
            );
            Self::emit_stdio_lines(
                &logger,
                &self.plugin_name,
                "stderr",
                LoggerType::Error,
                LoggerLevel::Error.as_u8(),
                &err,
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
        (len <= self.max_payload_bytes)
            .then_some(())
            .ok_or_else(|| {
                format!(
                    "payload size {len} exceeds maximum allowed {} bytes",
                    self.max_payload_bytes
                )
            })
    }
    fn check_event_capability(&self, ev: &str) -> Result<(), String> {
        self.allowed_events
            .contains(ev)
            .then_some(())
            .ok_or_else(|| {
                format_capability_denial_with_source(
                    Some(&self.plugin_name),
                    "event",
                    ev,
                    "allowed_events",
                    self.capability_source,
                )
            })
    }
    fn require_fs_scope(&self, p: &str) -> Result<&WasmFsScope, String> {
        self.fs_scope.as_ref().ok_or_else(|| {
            format_capability_denial_with_source(
                Some(&self.plugin_name),
                "filesystem path",
                p,
                "fs_root",
                self.capability_source,
            )
        })
    }
    fn sync_service_cache_epoch(&mut self) -> bool {
        let cur = self.resources.service_epoch();
        if cur == UNCACHED_SERVICE_EPOCH {
            self.service_cache.clear();
            self.service_cache_epoch = cur;
            return false;
        }
        if self.service_cache_epoch != cur {
            self.service_cache.clear();
            self.service_cache_epoch = cur;
        }
        true
    }
    fn resolve_service(&mut self, name: &str) -> Result<Arc<WasmRpcService>, String> {
        if !self.inject.contains(name) {
            return Err(format_capability_denial_with_source(
                Some(&self.plugin_name),
                "service",
                name,
                "inject",
                self.capability_source,
            ));
        }
        let active = self.sync_service_cache_epoch();
        if active && let Some(c) = self.service_cache.get(name) {
            return Ok(Arc::clone(c));
        }
        let epoch = self.service_cache_epoch;
        let svc = self
            .ctx
            .service_named::<WasmRpcService>(name)
            .map_err(|e| format!("service \"{name}\" unavailable: {e}"))?
            .into_inner();
        if active && self.resources.service_epoch() == epoch {
            self.service_cache.insert(name.to_owned(), Arc::clone(&svc));
        }
        Ok(svc)
    }
    fn check_and_resolve(
        &mut self,
        bytes: usize,
        name: &str,
    ) -> Result<Arc<WasmRpcService>, String> {
        self.check_payload_size(bytes)?;
        self.resolve_service(name)
    }
    async fn resolve_fs(&mut self, vp: &str) -> Result<(WasmFsScope, Url), String> {
        let scope = self.require_fs_scope(vp)?.clone();
        let url = scope.resolve_canonical(vp).await?;
        Ok((scope, url))
    }
    async fn call_resolved_typed_bridge<Req: Serialize, Resp: DeserializeOwned>(
        &mut self,
        service: &WasmRpcService,
        method: &'static str,
        req: &Req,
    ) -> Result<Resp, String> {
        let payload = encode_postcard(req).map_err(|e| e.to_string())?;
        self.check_payload_size(payload.len())?;
        let resp_bytes = service
            .call_with_arc_context(&self.caller_context, method, payload)
            .await?;
        self.check_payload_size(resp_bytes.len())?;
        decode_postcard(&resp_bytes).map_err(|e| e.to_string())
    }
}
fn convert_entry_type(et: cordis_fs::EntryType) -> wit_v2::fs::EntryType {
    match et {
        cordis_fs::EntryType::File => wit_v2::fs::EntryType::File,
        cordis_fs::EntryType::Directory => wit_v2::fs::EntryType::Directory,
        cordis_fs::EntryType::Symlink => wit_v2::fs::EntryType::Symlink,
        cordis_fs::EntryType::Other => wit_v2::fs::EntryType::Other,
    }
}
fn to_wit_config_value(v: &WasmConfigValue) -> wit_v2::types::ConfigValue {
    use wit_v2::types::ConfigValue as W;
    match v {
        WasmConfigValue::Null => W::NullVal,
        WasmConfigValue::Bool(b) => W::BoolVal(*b),
        WasmConfigValue::Int(i) => W::IntVal(*i),
        WasmConfigValue::Float(f) => W::FloatVal(*f),
        WasmConfigValue::String(s) => W::StringVal(s.clone()),
        WasmConfigValue::Array(a) => W::ArrayVal(a.clone()),
        WasmConfigValue::Object(fs) => W::ObjectVal(
            fs.iter()
                .map(|f| wit_v2::types::ConfigField {
                    key: f.key.clone(),
                    node: f.node,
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
    let kv = |(k, v): (&String, &String)| wit_v2::types::KeyValue {
        key: k.clone(),
        value: v.clone(),
    };
    wit_v2::types::HttpRequestEnvelope {
        method: req.method.clone(),
        url: req.url.clone(),
        path: req.path.clone(),
        query: req.query.iter().map(|(k, v)| kv((k, v))).collect(),
        headers: req
            .headers
            .iter()
            .map(|(n, v)| wit_v2::types::Header {
                name: n.clone(),
                value: v.clone(),
            })
            .collect(),
        params: req.params.iter().map(kv).collect(),
        body: req.body.clone(),
    }
}
pub(crate) fn from_wit_http_response(
    r: wit_v2::types::HttpResponseEnvelope,
) -> HttpResponseEnvelope {
    HttpResponseEnvelope {
        status: r.status,
        status_text: r.status_text,
        headers: r.headers.into_iter().map(|h| (h.name, h.value)).collect(),
        body: r.body,
    }
}
pub(crate) fn to_wit_watch_event(e: &FsWatchEvent) -> wit_v2::fs::WatchEvent {
    let kind = match e.kind {
        FsWatchEventKind::Create => wit_v2::fs::WatchEventKind::Create,
        FsWatchEventKind::Modify => wit_v2::fs::WatchEventKind::Modify,
        FsWatchEventKind::Remove => wit_v2::fs::WatchEventKind::Remove,
        FsWatchEventKind::Any => wit_v2::fs::WatchEventKind::Any,
        FsWatchEventKind::CreateDir => wit_v2::fs::WatchEventKind::CreateDir,
        FsWatchEventKind::RemoveDir => wit_v2::fs::WatchEventKind::RemoveDir,
    };
    wit_v2::fs::WatchEvent {
        path: e.path.clone(),
        kind,
    }
}
fn estimate_string_list_bytes(items: &[String]) -> usize {
    items.iter().fold(0usize, |a, s| a.saturating_add(s.len()))
}
fn estimate_named_timer_info_bytes(i: &NamedTimerInfo) -> usize {
    i.name
        .len()
        .saturating_add(match &i.kind {
            NamedTimerKind::Timeout { .. } | NamedTimerKind::Interval { .. } => 8,
            NamedTimerKind::Cron { expression, .. } => expression.len().saturating_add(4),
        })
        .saturating_add(32)
}
#[cfg(feature = "ssr-bridge")]
fn estimate_render_fragment_response_bytes(r: &RenderFragmentResponse) -> usize {
    r.head
        .iter()
        .fold(0usize, |a, el| {
            a.saturating_add(match el {
                SsrHeadElement::Meta { name, content } => name.len().saturating_add(content.len()),
                SsrHeadElement::Link { rel, href } => rel.len().saturating_add(href.len()),
                SsrHeadElement::Style(c) => c.len(),
            })
        })
        .saturating_add(match &r.body {
            SsrFragmentBody::Text(t) | SsrFragmentBody::Markup(t) | SsrFragmentBody::Error(t) => {
                t.len()
            }
        })
}
thread_local! { static ACTIVE_WASM_EMIT_HOPS: std::cell::Cell<u8> = const { std::cell::Cell::new(0) }; }
macro_rules! wit_dispatch {
    (
        $self:ident,
        $svc:expr,
        $est:expr,
        $variant:path => |$b:ident| $typed:expr,
        $method:literal,
        $req:expr => $resp:ty,
        $map:expr
    ) => {{
        let service = $self.check_and_resolve($est, $svc)?;
        if let Some($variant($b)) = service.typed_bridge() {
            return $typed;
        }
        let resp: $resp = $self
            .call_resolved_typed_bridge(&service, $method, &$req)
            .await?;
        Ok(($map)(resp))
    }};
    (
        $self:ident,
        $svc:expr,
        $variant:path => |$b:ident| $typed:expr,
        $method:literal,
        $req:expr => $resp:ty,
        $map:expr
    ) => {{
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

impl wit_v2::types::Host for WasmStoreState {}
impl wit_v2::service::Host for WasmStoreState {
    async fn call(
        &mut self,
        service_name: String,
        method: String,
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
        let resp = service
            .call_with_arc_context(&self.caller_context, &method, payload)
            .await?;
        self.check_payload_size(resp.len())?;
        Ok(resp)
    }
    async fn has_service(&mut self, service_name: String) -> bool {
        if !self.inject.contains(&service_name) {
            return false;
        }
        let active = self.sync_service_cache_epoch();
        if active && self.service_cache.contains_key(&service_name) {
            return true;
        }
        let epoch = self.service_cache_epoch;
        if let Ok(scoped) = self.ctx.service_named::<WasmRpcService>(&service_name) {
            if active && self.resources.service_epoch() == epoch {
                self.service_cache.insert(service_name, scoped.into_inner());
            }
            return true;
        }
        self.ctx
            .get_named::<WasmRpcService>(&service_name)
            .is_some()
    }
}
impl wit_v2::events::Host for WasmStoreState {
    async fn emit(&mut self, event_name: String, payload: Vec<u8>) -> Result<(), String> {
        self.check_event_capability(&event_name)?;
        self.check_payload_size(payload.len())?;
        let _guard = HopsGuard::enter(self.caller_context.next_event_hops(&event_name)?);
        self.ctx
            .events()
            .emit_raw(&event_name, Arc::from(payload))
            .map_err(|e| e.to_string())
    }
    async fn subscribe(&mut self, event_name: String) -> Result<u64, String> {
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
    async fn unsubscribe(&mut self, id: u64) -> Result<(), String> {
        self.resources.unsubscribe(id)
    }
}
impl wit_v2::fs::Host for WasmStoreState {
    async fn read_file(&mut self, vp: String) -> Result<Vec<u8>, String> {
        let (scope, url) = self.resolve_fs(&vp).await?;
        let stats = scope
            .fs()
            .stat(url.clone(), StatOptions::default())
            .await
            .map_err(|e| e.to_string())?;
        let hint = usize::try_from(stats.size).map_err(|_| {
            format!(
                "payload size {} exceeds maximum allowed {} bytes",
                stats.size, self.max_payload_bytes
            )
        })?;
        self.check_payload_size(hint)?;
        let mut stream = scope
            .fs()
            .file(url)
            .map_err(|e| e.to_string())?
            .stream(None)
            .map_err(|e| e.to_string())?;
        let mut buf = Vec::with_capacity(hint.min(self.max_payload_bytes));
        while let Some(c) = stream.next().await {
            let c = c.map_err(|e| e.to_string())?;
            let next = buf.len().checked_add(c.len()).ok_or_else(|| {
                format!(
                    "payload size exceeds maximum allowed {} bytes",
                    self.max_payload_bytes
                )
            })?;
            self.check_payload_size(next)?;
            buf.extend_from_slice(&c);
        }
        Ok(buf)
    }
    async fn write_file(&mut self, vp: String, data: Vec<u8>) -> Result<(), String> {
        let scope = self.require_fs_scope(&vp)?;
        self.check_payload_size(data.len())?;
        let url = scope.resolve_canonical(&vp).await?;
        scope
            .fs()
            .file(url)
            .map_err(|e| e.to_string())?
            .write(WriteSource::Bytes(data), WriteOptions::default())
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
    async fn stat(&mut self, vp: String) -> Result<wit_v2::fs::Stats, String> {
        let (scope, url) = self.resolve_fs(&vp).await?;
        let s = scope
            .fs()
            .stat(url, StatOptions::default())
            .await
            .map_err(|e| e.to_string())?;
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
    async fn read_dir(&mut self, vp: String) -> Result<Vec<wit_v2::fs::DirEntry>, String> {
        let (scope, url) = self.resolve_fs(&vp).await?;
        let entries = scope.fs().readdir(url).await.map_err(|e| e.to_string())?;
        self.check_payload_size(entries.len().saturating_mul(2))?;
        let (mut out, mut total) = (Vec::with_capacity(entries.len()), 0usize);
        for entry in entries {
            let DirEntry { name, entry_type } = DirEntry {
                name: entry.name(),
                entry_type: entry.entry_type(),
            };
            total = total
                .checked_add(name.len().saturating_add(2))
                .ok_or_else(|| {
                    format!(
                        "payload size exceeds maximum allowed {} bytes",
                        self.max_payload_bytes
                    )
                })?;
            self.check_payload_size(total)?;
            out.push(wit_v2::fs::DirEntry {
                name,
                entry_type: convert_entry_type(entry_type),
            });
        }
        Ok(out)
    }
    async fn mkdir(&mut self, vp: String, recursive: bool) -> Result<(), String> {
        let (scope, url) = self.resolve_fs(&vp).await?;
        scope
            .fs()
            .mkdir(url, MkdirOptions { recursive })
            .await
            .map_err(|e| e.to_string())
    }
    async fn remove(&mut self, vp: String, recursive: bool, force: bool) -> Result<(), String> {
        let (scope, url) = self.resolve_fs(&vp).await?;
        if scope.is_canonical_root(&url).await? {
            return Err("access denied: cannot remove sandbox root".into());
        }
        scope
            .fs()
            .remove(url, RemoveOptions { recursive, force })
            .await
            .map_err(|e| e.to_string())
    }
    async fn rename(&mut self, from: String, to: String) -> Result<(), String> {
        let (scope, from_url) = self.resolve_fs(&from).await?;
        if scope.is_canonical_root(&from_url).await? {
            return Err("access denied: cannot rename sandbox root".into());
        }
        let to_url = scope.resolve_canonical(&to).await?;
        if scope.is_canonical_root(&to_url).await? {
            return Err("access denied: cannot overwrite sandbox root".into());
        }
        scope
            .fs()
            .rename(from_url, to_url)
            .await
            .map_err(|e| e.to_string())
    }
    async fn watch(&mut self, vp: String, ev: String) -> Result<u64, String> {
        let scope = self.require_fs_scope(&vp)?.clone();
        self.check_event_capability(&ev)?;
        self.resources
            .watch_v2(
                self.slot_id,
                &scope,
                &vp,
                ev,
                self.max_payload_bytes,
                self.event_tx.clone(),
                self.observer.clone(),
            )
            .await
    }
    async fn unwatch(&mut self, id: u64) -> Result<(), String> {
        self.resources.unwatch(id)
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
        let resp: HttpRpcResponse = if let Some(TypedBridge::Http(h)) = service.typed_bridge() {
            let r = h(Arc::clone(&self.caller_context), rpc_req).await?;
            self.check_payload_size(r.body.len().saturating_add(
                r.headers.iter().fold(0usize, |a, (k, v)| {
                    a.saturating_add(k.len()).saturating_add(v.len())
                }),
            ))?;
            r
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
        wit_dispatch!(
            self,
            SERVICE_TIMER,
            est,
            TypedBridge::Timer => |b| b.schedule(&self.caller_context, r),
            "schedule",
            r => ScheduleTimerResponse,
            |r: ScheduleTimerResponse| r.timer_id
        )
    }
    async fn cancel(&mut self, timer_id: u64) -> Result<bool, String> {
        wit_dispatch!(
            self,
            SERVICE_TIMER,
            8,
            TypedBridge::Timer => |b| b.cancel(&self.caller_context, timer_id),
            "cancel",
            CancelTimerRequest { timer_id } => CancelTimerResponse,
            |r: CancelTimerResponse| r.cancelled
        )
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
        wit_dispatch!(
            self,
            SERVICE_TIMER,
            est,
            TypedBridge::Timer => |b| b.schedule_cron(&self.caller_context, r),
            "schedule_cron",
            r => ScheduleTimerResponse,
            |r: ScheduleTimerResponse| r.timer_id
        )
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
        let kind = match req.kind {
            wit_v2::timer::NamedTimerKind::Timeout(delay_ms) => {
                NamedTimerKind::Timeout { delay_ms }
            }
            wit_v2::timer::NamedTimerKind::Interval(delay_ms) => {
                NamedTimerKind::Interval { delay_ms }
            }
            wit_v2::timer::NamedTimerKind::Cron(c) => NamedTimerKind::Cron {
                expression: c.expression,
                utc_offset_secs: c.utc_offset_secs,
            },
        };
        let policy = match req.policy {
            wit_v2::timer::ConflictPolicy::Reject => ConflictPolicy::Reject,
            wit_v2::timer::ConflictPolicy::Replace => ConflictPolicy::Replace,
        };
        let r = ScheduleNamedTimerRequest {
            name: req.name,
            kind,
            policy,
            event_name: req.event_name,
            payload: req.payload,
        };
        wit_dispatch!(
            self,
            SERVICE_TIMER,
            est,
            TypedBridge::Timer => |b| b.schedule_named(&self.caller_context, r),
            "schedule_named",
            r => ScheduleTimerResponse,
            |r: ScheduleTimerResponse| r.timer_id
        )
    }
    async fn pause_named(&mut self, name: String) -> Result<bool, String> {
        wit_dispatch!(
            self,
            SERVICE_TIMER,
            name.len(),
            TypedBridge::Timer => |b| b.toggle_named(&self.caller_context, &name, true),
            "pause_named",
            NamedTimerRequest { name } => PauseNamedTimerResponse,
            |r: PauseNamedTimerResponse| r.paused
        )
    }
    async fn resume_named(&mut self, name: String) -> Result<bool, String> {
        wit_dispatch!(
            self,
            SERVICE_TIMER,
            name.len(),
            TypedBridge::Timer => |b| b.toggle_named(&self.caller_context, &name, false),
            "resume_named",
            NamedTimerRequest { name } => ResumeNamedTimerResponse,
            |r: ResumeNamedTimerResponse| r.resumed
        )
    }
    async fn cancel_named(&mut self, name: String) -> Result<bool, String> {
        wit_dispatch!(
            self,
            SERVICE_TIMER,
            name.len(),
            TypedBridge::Timer => |b| b.cancel_named(&self.caller_context, &name),
            "cancel_named",
            NamedTimerRequest { name } => CancelTimerResponse,
            |r: CancelTimerResponse| r.cancelled
        )
    }
    async fn get_named(
        &mut self,
        name: String,
    ) -> Result<Option<wit_v2::timer::NamedTimerInfo>, String> {
        wit_dispatch!(
            self,
            SERVICE_TIMER,
            name.len(),
            TypedBridge::Timer => |b| {
                let info = b.get_named(&self.caller_context, name)?;
                if let Some(ref i) = info {
                    self.check_payload_size(estimate_named_timer_info_bytes(i))?;
                }
                Ok(info.map(to_wit_named_timer_info))
            },
            "get_named",
            NamedTimerRequest { name } => GetNamedTimerResponse,
            |r: GetNamedTimerResponse| r.info.map(to_wit_named_timer_info)
        )
    }
    async fn list_named(&mut self) -> Result<Vec<wit_v2::timer::NamedTimerInfo>, String> {
        wit_dispatch!(
            self,
            SERVICE_TIMER,
            TypedBridge::Timer => |b| {
                let ts = b.list_named(&self.caller_context)?;
                self.check_payload_size(
                    ts.iter()
                        .fold(0usize, |a, i| a.saturating_add(estimate_named_timer_info_bytes(i))),
                )?;
                Ok(ts.into_iter().map(to_wit_named_timer_info).collect())
            },
            "list_named",
            () => ListNamedTimersResponse,
            |r: ListNamedTimersResponse| r.timers.into_iter().map(to_wit_named_timer_info).collect()
        )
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
        wit_dispatch!(
            self,
            SERVICE_LOGGER,
            est,
            TypedBridge::Logger => |h| {
                h(&self.caller_context, r);
                Ok(())
            },
            "log",
            r => (),
            |()| ()
        )
    }
}
impl wit_v2::env::Host for WasmStoreState {
    async fn get(&mut self, key: String) -> Result<Option<String>, String> {
        wit_dispatch!(
            self,
            SERVICE_ENV,
            key.len(),
            TypedBridge::Env => |b| {
                let v = (b.get)(&self.caller_context, &key)?;
                if let Some(ref s) = v {
                    self.check_payload_size(s.len())?;
                }
                Ok(v)
            },
            "get",
            EnvGetRequest { key } => EnvGetResponse,
            |r: EnvGetResponse| r.value
        )
    }
    async fn list_keys(&mut self) -> Result<Vec<String>, String> {
        wit_dispatch!(
            self,
            SERVICE_ENV,
            TypedBridge::Env => |b| {
                let keys = (b.list)(&self.caller_context)?;
                self.check_payload_size(estimate_string_list_bytes(&keys))?;
                Ok(keys)
            },
            "list",
            () => EnvListResponse,
            |r: EnvListResponse| r.keys
        )
    }
}
impl wit_v2::server::Host for WasmStoreState {
    async fn register_route(
        &mut self,
        method: String,
        path: String,
        event_name: String,
    ) -> Result<u64, String> {
        wit_dispatch!(
            self,
            SERVICE_SERVER,
            method
                .len()
                .saturating_add(path.len())
                .saturating_add(event_name.len()),
            TypedBridge::Server => |reg| {
                reg.register_validated_for_caller(&self.caller_context, method, path, event_name)
            },
            "register_route",
            RegisterRouteRequest { method, path, event_name } => RegisterRouteResponse,
            |r: RegisterRouteResponse| r.route_id
        )
    }
    async fn unregister_route(&mut self, route_id: u64) -> Result<bool, String> {
        wit_dispatch!(
            self,
            SERVICE_SERVER,
            8,
            TypedBridge::Server => |reg| reg.unregister_for_caller(&self.caller_context, route_id),
            "unregister_route",
            UnregisterRouteRequest { route_id } => UnregisterRouteResponse,
            |r: UnregisterRouteResponse| r.removed
        )
    }
}
impl wit_v2::ssr::Host for WasmStoreState {
    async fn render_fragment(
        &mut self,
        req: wit_v2::ssr::RenderFragmentRequest,
    ) -> Result<wit_v2::ssr::RenderFragmentResponse, String> {
        let max = self.caller_context.max_payload_bytes();
        let service = self.check_and_resolve(
            req.fragment
                .len()
                .saturating_add(req.path.len())
                .saturating_add(estimate_wit_config_entries_bytes(&req.props)),
            SERVICE_SSR,
        )?;
        #[allow(unused_labels)]
        let resp: RenderFragmentResponse = 'd: {
            #[cfg(all(feature = "ssr-bridge", feature = "template-bridge"))]
            if let Some(TypedBridge::Ssr(b)) = service.typed_bridge() {
                let r = b
                    .render_fragment_typed(
                        req.fragment,
                        req.path,
                        wit_config_entries_to_template_map(&req.props, max)?,
                        max,
                    )
                    .await?;
                self.check_payload_size(estimate_render_fragment_response_bytes(&r))?;
                break 'd r;
            }
            let props = wit_config_entries_to_template_props_bytes(&req.props, max)?;
            self.check_payload_size(
                req.fragment
                    .len()
                    .saturating_add(req.path.len())
                    .saturating_add(props.len()),
            )?;
            let rpc = RenderFragmentRequest {
                fragment: req.fragment,
                path: req.path,
                props,
            };
            #[cfg(all(feature = "ssr-bridge", not(feature = "template-bridge")))]
            if let Some(TypedBridge::Ssr(b)) = service.typed_bridge() {
                let r = b.render_fragment_typed(rpc).await?;
                self.check_payload_size(estimate_render_fragment_response_bytes(&r))?;
                break 'd r;
            }
            self.call_resolved_typed_bridge(&service, "render_fragment", &rpc)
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
                    SsrHeadElement::Style(c) => wit_v2::ssr::HeadElement::Style(c),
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
        let r: RegisterHeadHookResponse = self
            .call_resolved_typed_bridge(
                &service,
                "register_head_hook",
                &RegisterHeadHookRequest {
                    event_name,
                    priority,
                },
            )
            .await?;
        Ok(r.hook_id)
    }
    async fn unregister_head_hook(&mut self, hook_id: u64) -> Result<bool, String> {
        let service = self.check_and_resolve(8, SERVICE_SSR)?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(b)) = service.typed_bridge() {
            return b.unregister_head_hook_for_caller(&self.caller_context, hook_id);
        }
        let r: UnregisterHeadHookResponse = self
            .call_resolved_typed_bridge(
                &service,
                "unregister_head_hook",
                &UnregisterHeadHookRequest { hook_id },
            )
            .await?;
        Ok(r.removed)
    }
    async fn render_template(
        &mut self,
        req: wit_v2::ssr::RenderTemplateRequest,
    ) -> Result<wit_v2::ssr::RenderTemplateResponse, String> {
        let max = self.caller_context.max_payload_bytes();
        let service = self.check_and_resolve(
            req.template_id
                .len()
                .saturating_add(estimate_wit_config_entries_bytes(&req.props)),
            SERVICE_SSR,
        )?;
        #[allow(unused_labels)]
        let resp: RenderTemplateResponse = 'd: {
            #[cfg(all(feature = "ssr-bridge", feature = "template-bridge"))]
            if let Some(TypedBridge::Ssr(b)) = service.typed_bridge() {
                let r = b
                    .render_template_typed(
                        req.template_id,
                        wit_config_entries_to_template_map(&req.props, max)?,
                        max,
                    )
                    .await?;
                self.check_payload_size(r.html.len())?;
                break 'd r;
            }
            let props = wit_config_entries_to_template_props_bytes(&req.props, max)?;
            self.check_payload_size(req.template_id.len().saturating_add(props.len()))?;
            let rpc = RenderTemplateRequest {
                template_id: req.template_id,
                props,
            };
            #[cfg(all(feature = "ssr-bridge", not(feature = "template-bridge")))]
            if let Some(TypedBridge::Ssr(b)) = service.typed_bridge() {
                let r = b.render_template_typed(rpc).await?;
                self.check_payload_size(r.html.len())?;
                break 'd r;
            }
            self.call_resolved_typed_bridge(&service, "render_template", &rpc)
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
        let (len, rpc_src) = match source {
            wit_v2::ssr::SlotProviderSource::Text(t) => (t.len(), SlotProviderSource::Text(t)),
            wit_v2::ssr::SlotProviderSource::Event(e) => (e.len(), SlotProviderSource::Event(e)),
        };
        let service = self.check_and_resolve(
            slot_name.len().saturating_add(len).saturating_add(4),
            SERVICE_SSR,
        )?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(b)) = service.typed_bridge() {
            return b.register_slot_provider_for_caller(
                &self.caller_context,
                slot_name,
                rpc_src,
                priority,
            );
        }
        let r: RegisterSlotProviderResponse = self
            .call_resolved_typed_bridge(
                &service,
                "register_slot_provider",
                &RegisterSlotProviderRequest {
                    slot_name,
                    source: rpc_src,
                    priority,
                },
            )
            .await?;
        Ok(r.slot_id)
    }
    async fn unregister_slot_provider(&mut self, slot_id: u64) -> Result<bool, String> {
        let service = self.check_and_resolve(8, SERVICE_SSR)?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(b)) = service.typed_bridge() {
            return b.unregister_slot_provider_for_caller(&self.caller_context, slot_id);
        }
        let r: UnregisterSlotProviderResponse = self
            .call_resolved_typed_bridge(
                &service,
                "unregister_slot_provider",
                &UnregisterSlotProviderRequest { slot_id },
            )
            .await?;
        Ok(r.removed)
    }
}
impl wit_v2::kv::Host for WasmStoreState {
    async fn get(&mut self, store: String, key: String) -> Result<Option<Vec<u8>>, String> {
        wit_dispatch!(
            self,
            SERVICE_KV,
            store.len().saturating_add(key.len()),
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                let v = kv.get(&store, &key);
                if let Some(ref b) = v {
                    self.check_payload_size(b.len())?;
                }
                Ok(v)
            },
            "get",
            KvGetRequest { store, key } => KvGetResponse,
            |r: KvGetResponse| r.value
        )
    }
    async fn set(&mut self, store: String, key: String, value: Vec<u8>) -> Result<(), String> {
        wit_dispatch!(
            self,
            SERVICE_KV,
            store
                .len()
                .saturating_add(key.len())
                .saturating_add(value.len()),
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                kv.set(&store, key, value)
            },
            "set",
            KvSetRequest { store, key, value } => (),
            |()| ()
        )
    }
    async fn set_with_ttl(
        &mut self,
        store: String,
        key: String,
        value: Vec<u8>,
        ttl_ms: u64,
    ) -> Result<(), String> {
        wit_dispatch!(
            self,
            SERVICE_KV,
            store
                .len()
                .saturating_add(key.len())
                .saturating_add(value.len())
                .saturating_add(8),
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                kv.set_with_ttl(&store, key, value, ttl_ms)
            },
            "set_with_ttl",
            KvSetWithTtlRequest { store, key, value, ttl_ms } => (),
            |()| ()
        )
    }
    async fn delete(&mut self, store: String, key: String) -> Result<bool, String> {
        wit_dispatch!(
            self,
            SERVICE_KV,
            store.len().saturating_add(key.len()),
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                Ok(kv.delete(&store, &key))
            },
            "delete",
            KvDeleteRequest { store, key } => KvDeleteResponse,
            |r: KvDeleteResponse| r.deleted
        )
    }
    async fn exists(&mut self, store: String, key: String) -> Result<bool, String> {
        wit_dispatch!(
            self,
            SERVICE_KV,
            store.len().saturating_add(key.len()),
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                Ok(kv.exists(&store, &key))
            },
            "exists",
            KvExistsRequest { store, key } => KvExistsResponse,
            |r: KvExistsResponse| r.exists
        )
    }
    async fn list_keys(&mut self, store: String) -> Result<Vec<String>, String> {
        wit_dispatch!(
            self,
            SERVICE_KV,
            store.len(),
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                let keys = kv.list_keys(&store, None);
                self.check_payload_size(estimate_string_list_bytes(&keys))?;
                Ok(keys)
            },
            "list_keys",
            KvListKeysRequest { store } => KvListKeysResponse,
            |r: KvListKeysResponse| r.keys
        )
    }
    async fn list_keys_prefix(
        &mut self,
        store: String,
        prefix: String,
    ) -> Result<Vec<String>, String> {
        wit_dispatch!(
            self,
            SERVICE_KV,
            store.len().saturating_add(prefix.len()),
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                let keys = kv.list_keys(&store, Some(prefix.as_str()));
                self.check_payload_size(estimate_string_list_bytes(&keys))?;
                Ok(keys)
            },
            "list_keys_prefix",
            KvListKeysPrefixRequest { store, prefix } => KvListKeysResponse,
            |r: KvListKeysResponse| r.keys
        )
    }
    async fn list_keys_page(
        &mut self,
        store: String,
        prefix: Option<String>,
        cursor: Option<String>,
        limit: Option<u32>,
    ) -> Result<wit_v2::kv::ListKeysPageResult, String> {
        let map = |r: KvListKeysPageResponse| wit_v2::kv::ListKeysPageResult {
            keys: r.keys,
            list_complete: r.list_complete,
            cursor: r.cursor,
        };
        wit_dispatch!(
            self,
            SERVICE_KV,
            store
                .len()
                .saturating_add(prefix.as_ref().map_or(0, String::len))
                .saturating_add(cursor.as_ref().map_or(0, String::len))
                .saturating_add(4),
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                let page = kv.list_keys_page_with_budget(
                    &store,
                    prefix.as_deref(),
                    cursor.as_deref(),
                    limit.map(|l| l as usize),
                    self.max_payload_bytes,
                )?;
                self.check_payload_size(
                    estimate_string_list_bytes(&page.keys)
                        .saturating_add(page.cursor.as_ref().map_or(0, String::len))
                        .saturating_add(2),
                )?;
                Ok(map(page))
            },
            "list_keys_page",
            KvListKeysPageRequest { store, prefix, cursor, limit } => KvListKeysPageResponse,
            map
        )
    }
    async fn get_many(
        &mut self,
        store: String,
        keys: Vec<String>,
    ) -> Result<Vec<Option<Vec<u8>>>, String> {
        wit_dispatch!(
            self,
            SERVICE_KV,
            store.len().saturating_add(estimate_string_list_bytes(&keys)),
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                let values = kv.get_many(&store, &keys)?;
                let resp_bytes = values.iter().fold(0usize, |acc, v| {
                    acc.saturating_add(v.as_ref().map_or(1, |b| b.len().saturating_add(1)))
                });
                self.check_payload_size(resp_bytes)?;
                Ok(values)
            },
            "get_many",
            KvGetManyRequest { store, keys } => KvGetManyResponse,
            |r: KvGetManyResponse| r.values
        )
    }
    async fn set_many(
        &mut self,
        store: String,
        entries: Vec<wit_v2::kv::SetManyEntry>,
    ) -> Result<(), String> {
        let req_bytes = store
            .len()
            .saturating_add(entries.iter().fold(0usize, |acc, e| {
                acc.saturating_add(e.key.len())
                    .saturating_add(e.value.len())
                    .saturating_add(9)
            }));
        let entries: Vec<KvSetManyEntry> = entries
            .into_iter()
            .map(|e| KvSetManyEntry {
                key: e.key,
                value: e.value,
                ttl_ms: e.ttl_ms,
            })
            .collect();
        wit_dispatch!(
            self,
            SERVICE_KV,
            req_bytes,
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                kv.set_many(&store, entries)
            },
            "set_many",
            KvSetManyRequest { store, entries } => (),
            |()| ()
        )
    }
    async fn delete_many(&mut self, store: String, keys: Vec<String>) -> Result<Vec<bool>, String> {
        wit_dispatch!(
            self,
            SERVICE_KV,
            store.len().saturating_add(estimate_string_list_bytes(&keys)),
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                let deleted = kv.delete_many(&store, &keys)?;
                self.check_payload_size(deleted.len())?;
                Ok(deleted)
            },
            "delete_many",
            KvDeleteManyRequest { store, keys } => KvDeleteManyResponse,
            |r: KvDeleteManyResponse| r.deleted
        )
    }
    async fn increment(
        &mut self,
        store: String,
        key: String,
        delta: i64,
        ttl_ms: Option<u64>,
    ) -> Result<i64, String> {
        wit_dispatch!(
            self,
            SERVICE_KV,
            store.len().saturating_add(key.len()).saturating_add(16),
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                kv.increment(&store, key, delta, ttl_ms)
            },
            "increment",
            KvIncrementRequest { store, key, delta, ttl_ms } => KvIncrementResponse,
            |r: KvIncrementResponse| r.value
        )
    }
    async fn get_with_version(
        &mut self,
        store: String,
        key: String,
    ) -> Result<Option<wit_v2::kv::VersionedValue>, String> {
        let map = |e: KvVersionedValue| wit_v2::kv::VersionedValue {
            value: e.value,
            version: e.version,
        };
        wit_dispatch!(
            self,
            SERVICE_KV,
            store.len().saturating_add(key.len()),
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                let e = kv.get_with_version(&store, &key);
                if let Some(ref v) = e {
                    self.check_payload_size(v.value.len().saturating_add(8))?;
                }
                Ok(e.map(map))
            },
            "get_with_version",
            KvGetWithVersionRequest { store, key } => KvGetWithVersionResponse,
            |r: KvGetWithVersionResponse| r.entry.map(map)
        )
    }
    async fn compare_and_swap(
        &mut self,
        store: String,
        key: String,
        expected_version: Option<u64>,
        value: Vec<u8>,
        ttl_ms: Option<u64>,
    ) -> Result<wit_v2::kv::CasResult, String> {
        wit_dispatch!(
            self,
            SERVICE_KV,
            store
                .len()
                .saturating_add(key.len())
                .saturating_add(value.len())
                .saturating_add(16),
            TypedBridge::Kv => |kv| {
                self.caller_context.check_kv_store(&store)?;
                let r = kv.compare_and_swap(&store, key, expected_version, value, ttl_ms)?;
                Ok(wit_v2::kv::CasResult {
                    swapped: r.swapped,
                    version: r.version,
                })
            },
            "compare_and_swap",
            KvCompareAndSwapRequest { store, key, expected_version, value, ttl_ms } => KvCompareAndSwapResponse,
            |r: KvCompareAndSwapResponse| wit_v2::kv::CasResult {
                swapped: r.swapped,
                version: r.version,
            }
        )
    }
}
impl wit_v2::variables::Host for WasmStoreState {
    async fn get(&mut self, key: String) -> Result<Option<String>, String> {
        wit_dispatch!(
            self,
            SERVICE_VARIABLES,
            key.len(),
            TypedBridge::Variables => |s| {
                self.caller_context.check_variable(&key)?;
                let v = s.get(self.caller_context.plugin_name(), &key);
                if let Some(ref b) = v {
                    self.check_payload_size(b.len())?;
                }
                Ok(v)
            },
            "get",
            VariableGetRequest { key } => VariableGetResponse,
            |r: VariableGetResponse| r.value
        )
    }
    async fn list_keys(&mut self) -> Result<Vec<String>, String> {
        wit_dispatch!(
            self,
            SERVICE_VARIABLES,
            TypedBridge::Variables => |s| {
                let keys = match self.caller_context.allowed_variables() {
                    Some(a) => s.keys_for_plugin_allowed(self.caller_context.plugin_name(), a),
                    None => s.keys_for_plugin(self.caller_context.plugin_name()),
                };
                self.check_payload_size(estimate_string_list_bytes(&keys))?;
                Ok(keys)
            },
            "list_keys",
            () => VariableListKeysResponse,
            |r: VariableListKeysResponse| r.keys
        )
    }
}
