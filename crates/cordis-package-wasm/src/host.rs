use crate::abi::{WasmEventEnvelope, WasmLogLevel, WasmLogSink, is_reserved_service_name};
use crate::error::WasmHostError;
use crate::limits::WasmResourceLimits;
use crate::loader::{WasmPluginHandleSlot, WasmPluginObserver, active_plugin_fiber_depth, with_active_plugin_fiber};
use crate::manifest::{WasmPluginManifest, WasmWasiPolicy};
use cordis_core::lock::{lock, read, write};
use cordis_core::{Context, CoreError, Disposable, EventKey, EventOptions, Inject, SyncMode};
use futures_util::future::BoxFuture;
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::thread::LocalKey;
use std::time::Duration;
use tokio::io::AsyncWrite;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use url::Url;
use wasmtime::StoreLimits;
use wasmtime_wasi::cli::{IsTerminal, StdoutStream};
use wasmtime_wasi::clocks::{HostMonotonicClock, HostWallClock};
use wasmtime_wasi::p2::OutputStream;
use wasmtime_wasi::p2::pipe::{AsyncWriteStream, SinkOutputStream};

pub(crate) mod bindings {
  wasmtime::component::bindgen!({
    path: "wit/plugin.wit",
    world: "plugin",
    imports: { default: async },
    exports: { default: async },
  });
}

pub struct WasmEvent;
impl EventKey for WasmEvent {
  const NAME: &'static str = "wasm:event";
  type Mode = SyncMode;
  type Payload = WasmEventEnvelope;
  type Output = ();
}

#[derive(Clone)]
pub(crate) struct SharedWasmEvent {
  pub(crate) topic: Arc<str>,
  pub(crate) payload: Arc<[u8]>,
  pub(crate) hops: u8,
}

thread_local! {
  static ACTIVE_WASM_EMIT_HOPS: Cell<u8> = const { Cell::new(0) };
  static IN_WIRE_PUBLISH: Cell<bool> = const { Cell::new(false) };
}

struct TlsGuard<T: 'static> {
  key: &'static LocalKey<Cell<T>>,
  prev: Option<T>,
}

impl<T: 'static> TlsGuard<T> {
  fn enter(key: &'static LocalKey<Cell<T>>, value: T) -> Self {
    Self { key, prev: Some(key.with(|c| c.replace(value))) }
  }
}

impl<T: 'static> Drop for TlsGuard<T> {
  fn drop(&mut self) {
    if let Some(prev) = self.prev.take() {
      self.key.with(|c| c.set(prev));
    }
  }
}

static WIRE_INIT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
const WASM_WIRE_SERVICE: &str = "__cordis_package_wasm::wire";

struct ActiveListener {
  disposable: Disposable,
  active: Arc<AtomicBool>,
}

impl ActiveListener {
  fn new(disposable: Disposable, active: Arc<AtomicBool>) -> Self {
    Self { disposable, active }
  }

  fn activate(&self) {
    self.active.store(true, Ordering::Release);
  }

  fn deactivate(self) -> Disposable {
    self.active.store(false, Ordering::Release);
    self.disposable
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
  raw_listener: Option<ActiveListener>,
}

#[derive(Default)]
struct TopicsState {
  map: HashMap<Arc<str>, TopicBucket>,
  shared_listener: Option<ActiveListener>,
}

struct OwnedService {
  owner_id: u64,
  rpc: Arc<WasmRpcService>,
}

/// O(1) binary `postcard` byte-bus connecting WASM plugins and host services on a `Context`.
pub struct Wire {
  topics: RwLock<TopicsState>,
  services: RwLock<HashMap<String, OwnedService>>,
  service_epoch: AtomicU64,
}

impl Wire {
  pub fn for_context(ctx: &Context) -> Result<Arc<Self>, String> {
    let root = ctx.root();
    if let Some(existing) = root.get_named::<Self>(WASM_WIRE_SERVICE) {
      return Ok(existing.into_inner());
    }
    let _guard = lock(WIRE_INIT_LOCK.get_or_init(|| Mutex::new(())));
    if let Some(existing) = root.get_named::<Self>(WASM_WIRE_SERVICE) {
      return Ok(existing.into_inner());
    }
    let wire = Arc::new(Self { topics: RwLock::new(TopicsState::default()), services: RwLock::new(HashMap::new()), service_epoch: AtomicU64::new(0) });
    let _ = root.provide_named(WASM_WIRE_SERVICE, Arc::clone(&wire)).map_err(|e| e.to_string())?;
    Ok(wire)
  }

  fn register_shared_listener(self: &Arc<Self>, root: &Context) -> Result<ActiveListener, String> {
    let weak = Arc::downgrade(self);
    let active = Arc::new(AtomicBool::new(false));
    let active_cb = Arc::clone(&active);
    let disposable = root
      .events()
      .on::<WasmEvent, _>(
        move |env| {
          if active_cb.load(Ordering::Acquire)
            && !IN_WIRE_PUBLISH.with(Cell::get)
            && let Some(wire) = weak.upgrade()
          {
            let _ = wire.dispatch_to_topic_with(&env.event_name, env.hops, || Arc::from(env.payload.as_slice()));
          }
          Ok::<(), CoreError>(())
        },
        EventOptions::default(),
      )
      .map_err(|e| e.to_string())?;
    Ok(ActiveListener::new(disposable, active))
  }

  fn dispatch_bucket(topic_key: &Arc<str>, bucket: &TopicBucket, payload: Arc<[u8]>, hops: u8) -> (u32, Vec<WasmPluginObserver>) {
    let shared = SharedWasmEvent { topic: Arc::clone(topic_key), payload, hops };
    let mut reached = 0u32;
    let mut dropped = Vec::new();
    for sub in bucket.subscribers.values() {
      match sub.event_tx.try_send(shared.clone()) {
        Ok(()) => reached = reached.saturating_add(1),
        Err(TrySendError::Full(_) | TrySendError::Closed(_)) => {
          if let Some(obs) = &sub.observer {
            dropped.push(obs.clone());
          }
        }
      }
    }
    (reached, dropped)
  }

  fn dispatch_to_topic(&self, topic: &str, payload: Arc<[u8]>, hops: u8) -> u32 {
    self.dispatch_to_topic_with(topic, hops, || payload)
  }

  fn dispatch_to_topic_with(&self, topic: &str, hops: u8, make_payload: impl FnOnce() -> Arc<[u8]>) -> u32 {
    let (reached, dropped_info) = {
      let topics = read(&self.topics);
      let Some((k, bucket)) = topics.map.get_key_value(topic) else {
        return 0;
      };
      if bucket.subscribers.is_empty() {
        return 0;
      }
      let (reached, dropped) = Self::dispatch_bucket(k, bucket, make_payload(), hops);
      (reached, (!dropped.is_empty()).then(|| (Arc::clone(k), dropped)))
    };
    if let Some((topic_key, dropped)) = dropped_info {
      for obs in dropped {
        obs.record_dropped_event(&topic_key);
      }
    }
    reached
  }

  fn subscribe(self: &Arc<Self>, root: &Context, fiber_id: u64, topic: &str, event_tx: mpsc::Sender<SharedWasmEvent>, observer: Option<WasmPluginObserver>) -> Result<(), String> {
    let (needs_shared, needs_raw, topic_arc) = {
      let mut topics = write(&self.topics);
      let topic_arc = match topics.map.get_key_value(topic) {
        Some((k, _)) => Arc::clone(k),
        None => {
          let k: Arc<str> = Arc::from(topic);
          topics.map.insert(Arc::clone(&k), TopicBucket::default());
          k
        }
      };
      let bucket = topics.map.get_mut(topic).expect("topic exists");
      match bucket.subscribers.get_mut(&fiber_id) {
        Some(entry) => entry.ref_count += 1,
        None => {
          bucket.subscribers.insert(fiber_id, TopicSubscriber { ref_count: 1, event_tx, observer });
        }
      }
      let needs_raw = bucket.raw_listener.is_none();
      (topics.shared_listener.is_none(), needs_raw, topic_arc)
    };
    if needs_shared {
      let listener = match self.register_shared_listener(root) {
        Ok(listener) => listener,
        Err(err) => {
          self.unsubscribe(fiber_id, topic);
          return Err(err);
        }
      };
      let extra = {
        let mut topics = write(&self.topics);
        if !topics.map.is_empty() && topics.shared_listener.is_none() {
          listener.activate();
          topics.shared_listener = Some(listener);
          None
        } else {
          Some(listener.deactivate())
        }
      };
      if let Some(d) = extra {
        let _ = d.dispose_sync();
      }
    }
    if needs_raw {
      let weak = Arc::downgrade(self);
      let active = Arc::new(AtomicBool::new(false));
      let active_cb = Arc::clone(&active);
      let disposable = match root
        .events()
        .on_raw(
          topic,
          move |payload| {
            if active_cb.load(Ordering::Acquire)
              && !IN_WIRE_PUBLISH.with(Cell::get)
              && let Some(wire) = weak.upgrade()
            {
              let _ = wire.dispatch_to_topic(&topic_arc, payload, ACTIVE_WASM_EMIT_HOPS.with(Cell::get));
            }
            Ok(())
          },
          EventOptions::default(),
        )
        .map_err(|e| e.to_string())
      {
        Ok(disposable) => ActiveListener::new(disposable, active),
        Err(err) => {
          self.unsubscribe(fiber_id, topic);
          return Err(err);
        }
      };
      let extra = {
        let mut topics = write(&self.topics);
        if let Some(bucket) = topics.map.get_mut(topic)
          && bucket.raw_listener.is_none()
        {
          disposable.activate();
          bucket.raw_listener = Some(disposable);
          None
        } else {
          Some(disposable.deactivate())
        }
      };
      if let Some(d) = extra {
        let _ = d.dispose_sync();
      }
    }
    Ok(())
  }

  fn unsubscribe(&self, fiber_id: u64, topic: &str) {
    let (raw, shared) = {
      let mut topics = write(&self.topics);
      let empty = if let Some(bucket) = topics.map.get_mut(topic) {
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
      let raw = empty.then(|| topics.map.remove(topic).and_then(|mut b| b.raw_listener.take().map(ActiveListener::deactivate))).flatten();
      let shared = topics.map.is_empty().then(|| topics.shared_listener.take().map(ActiveListener::deactivate)).flatten();
      (raw, shared)
    };
    if let Some(d) = raw {
      let _ = d.dispose_sync();
    }
    if let Some(d) = shared {
      let _ = d.dispose_sync();
    }
  }

  pub fn publish(&self, root: &Context, topic: &str, payload: Vec<u8>, hops: u8) -> Result<u32, String> {
    let events = root.events();
    let (reached, dropped_info, ext_wasm, ext_raw, shared_for_raw, payload_for_wasm) = {
      let topics = read(&self.topics);
      let own_shared = usize::from(topics.shared_listener.is_some());
      let entry = topics.map.get_key_value(topic);
      let (has_local_subs, own_raw) = match entry {
        Some((_, bucket)) => (!bucket.subscribers.is_empty(), usize::from(bucket.raw_listener.is_some())),
        None => (false, 0),
      };
      let ext_wasm = events.listener_count_of::<WasmEvent>() > own_shared;
      let ext_raw = events.listener_count(topic) > own_raw;
      if !has_local_subs && !ext_wasm && !ext_raw {
        return Ok(0);
      }
      if let Some((k, bucket)) = entry.filter(|(_, b)| !b.subscribers.is_empty()) {
        let (shared, payload_for_wasm) = if ext_wasm { (Arc::from(payload.as_slice()), Some(payload)) } else { (Arc::from(payload), None) };
        let shared_for_raw = ext_raw.then(|| Arc::clone(&shared));
        let (reached, dropped) = Self::dispatch_bucket(k, bucket, shared, hops);
        let dropped_info = (!dropped.is_empty()).then(|| (Arc::clone(k), dropped));
        (reached, dropped_info, ext_wasm, ext_raw, shared_for_raw, payload_for_wasm)
      } else {
        (0, None, ext_wasm, ext_raw, None, Some(payload))
      }
    };
    if let Some((topic_key, dropped)) = dropped_info {
      for obs in dropped {
        obs.record_dropped_event(&topic_key);
      }
    }
    if ext_wasm || ext_raw {
      let _hops_guard = TlsGuard::enter(&ACTIVE_WASM_EMIT_HOPS, hops);
      let _pub_guard = TlsGuard::enter(&IN_WIRE_PUBLISH, true);
      let shared_for_raw = match (shared_for_raw, ext_wasm, ext_raw, payload_for_wasm) {
        (shared, true, _, Some(payload)) => {
          let shared = shared.or_else(|| ext_raw.then(|| Arc::from(payload.as_slice())));
          let env = WasmEventEnvelope { event_name: topic.to_owned(), payload, hops };
          events.emit::<WasmEvent>(&env).map_err(|e| e.to_string())?;
          shared
        }
        (None, false, true, Some(payload)) => Some(Arc::from(payload)),
        (shared, _, _, _) => shared,
      };
      if let Some(shared) = shared_for_raw {
        let _ = events.emit_raw(topic, shared);
      }
    }
    Ok(reached)
  }

  pub fn service_epoch(&self) -> u64 {
    self.service_epoch.load(Ordering::Acquire)
  }

  pub fn try_serve(&self, owner_id: u64, service: impl Into<String>, rpc: Arc<WasmRpcService>) -> Result<(), String> {
    let mut services = write(&self.services);
    match services.entry(service.into()) {
      Entry::Vacant(slot) => {
        slot.insert(OwnedService { owner_id, rpc });
        self.service_epoch.fetch_add(1, Ordering::Release);
        Ok(())
      }
      Entry::Occupied(existing) => Err(format!("service \"{}\" is already registered", existing.key())),
    }
  }

  pub fn unserve_owned(&self, owner_id: u64, service: &str) -> bool {
    let mut services = write(&self.services);
    if services.get(service).is_some_and(|entry| entry.owner_id == owner_id) {
      services.remove(service);
      self.service_epoch.fetch_add(1, Ordering::Release);
      true
    } else {
      false
    }
  }

  pub fn get_service(&self, service: &str) -> Option<Arc<WasmRpcService>> {
    read(&self.services).get(service).map(|entry| Arc::clone(&entry.rpc))
  }

  pub fn topic_count(&self) -> usize {
    read(&self.topics).map.len()
  }

  pub fn service_count(&self) -> usize {
    read(&self.services).len()
  }
}

impl Drop for Wire {
  fn drop(&mut self) {
    let (raw, shared) = {
      let mut topics = write(&self.topics);
      let raw: Vec<_> = topics.map.drain().filter_map(|(_, mut b)| b.raw_listener.take().map(ActiveListener::deactivate)).collect();
      let shared = topics.shared_listener.take().map(ActiveListener::deactivate);
      (raw, shared)
    };
    for d in raw {
      let _ = d.dispose_sync();
    }
    if let Some(d) = shared {
      let _ = d.dispose_sync();
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CapabilitySource {
  #[default]
  Loader,
  Manifest,
}

pub fn format_capability_denial(plugin: Option<&str>, kind: &str, target: &str, field: &str) -> String {
  format_capability_denial_with_source(plugin, kind, target, field, CapabilitySource::Manifest)
}

const MAX_HOST_IDENT_BYTES: usize = 256;

pub fn format_capability_denial_with_source(plugin: Option<&str>, kind: &str, target: &str, field: &str, source: CapabilitySource) -> String {
  let target = if target.len() > MAX_HOST_IDENT_BYTES { &target[..target.floor_char_boundary(MAX_HOST_IDENT_BYTES)] } else { target };
  let hint = match source {
    CapabilitySource::Manifest => format!("add to manifest `{field}`"),
    CapabilitySource::Loader => match field {
      "allowed_events" | "allowed_outbound_hosts" | "allowed_env" | "allowed_kv_stores" | "allowed_variables" | "allowed_provides" => format!("grant via `WasmPluginLoader::with_{field}`"),
      "fs_root" => "configure via `WasmPluginLoader::with_fs_root`".into(),
      "inject" => "add to `Inject` passed to `WasmPluginLoader::into_component`".into(),
      other => format!("configure `{other}` on `WasmPluginLoader`"),
    },
  };
  match plugin.filter(|s| !s.trim().is_empty()) {
    Some(name) => format!("capability denied for plugin \"{name}\": {kind} \"{target}\" is not permitted ({hint})"),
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
    for (label, child) in other.children {
      self.children.entry(label).and_modify(|e| e.merge(child.clone())).or_insert(child);
    }
  }
}

#[derive(Debug, Default, Clone)]
pub struct OutboundHostMatcher {
  exact: HashMap<String, Vec<SchemePortRule>>,
  wildcard_root: SuffixTrieNode,
  rule_count: usize,
  ceiling: Option<Arc<OutboundHostMatcher>>,
}

fn bad_host_pattern(raw: &str, detail: &str) -> WasmHostError {
  WasmHostError::InvalidManifest(format!("invalid allowed_outbound_hosts pattern {raw:?}: {detail}"))
}

fn split_host_and_port<'a>(auth: &'a str, raw: &str) -> Result<(&'a str, Option<u16>), WasmHostError> {
  let parse_port = |s: &str| s.parse::<u16>().map_err(|_| WasmHostError::InvalidManifest(format!("invalid port {s:?} in allowed_outbound_hosts pattern {raw:?}")));
  if let Some(after) = auth.strip_prefix('[') {
    let (ipv6, rest) = after.split_once(']').ok_or_else(|| WasmHostError::InvalidManifest(format!("invalid IPv6 host in allowed_outbound_hosts pattern {raw:?}")))?;
    let host = &auth[..ipv6.len() + 2];
    if rest.is_empty() {
      return Ok((host, None));
    }
    let port = rest.strip_prefix(':').ok_or_else(|| WasmHostError::InvalidManifest(format!("invalid port syntax in allowed_outbound_hosts pattern {raw:?}")))?;
    return Ok((host, Some(parse_port(port)?)));
  }
  match auth.rsplit_once(':') {
    Some((h, p)) => Ok((h, Some(parse_port(p)?))),
    None => Ok((auth, None)),
  }
}

impl OutboundHostMatcher {
  pub fn empty() -> Self {
    Self::default()
  }

  pub fn compile<'a, I: IntoIterator<Item = &'a str>>(patterns: I) -> Result<Self, WasmHostError> {
    let mut matcher = Self::default();
    for raw in patterns {
      matcher.insert_pattern(raw)?;
    }
    Ok(matcher)
  }

  fn insert_pattern(&mut self, raw: &str) -> Result<(), WasmHostError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
      return Err(bad_host_pattern(raw, "must be non-empty without whitespace"));
    }
    let (scheme, rest) = if let Some((s, a)) = trimmed.split_once("://") {
      let lower = s.to_ascii_lowercase();
      if lower != "http" && lower != "https" {
        return Err(bad_host_pattern(raw, &format!("unsupported scheme {s:?}")));
      }
      (Some(lower), a)
    } else {
      (None, trimmed)
    };
    let auth = rest.strip_suffix('/').unwrap_or(rest);
    if auth.contains(['/', '?', '#']) {
      return Err(bad_host_pattern(raw, "must contain only scheme, host, and optional port"));
    }
    if auth.contains('@') {
      return Err(bad_host_pattern(raw, "userinfo is not allowed"));
    }
    let (host_part, explicit_port) = split_host_and_port(auth, raw)?;
    let port = match (explicit_port, scheme.as_deref()) {
      (Some(p), _) => Some(p),
      (None, Some("http")) => Some(80),
      (None, Some("https")) => Some(443),
      _ => None,
    };
    let host_lower = host_part.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
      return Err(bad_host_pattern(raw, "host cannot be empty"));
    }
    if let Some(suffix) = host_lower.strip_prefix("*.") {
      if suffix.is_empty() || suffix.contains('*') {
        return Err(WasmHostError::InvalidManifest(format!("invalid allowed_outbound_hosts wildcard pattern {raw:?}")));
      }
      let labels: Vec<&str> = suffix.split('.').collect();
      if labels.iter().any(|l| l.is_empty()) {
        return Err(WasmHostError::InvalidManifest(format!("invalid allowed_outbound_hosts wildcard pattern {raw:?}: empty DNS label")));
      }
      let mut node = &mut self.wildcard_root;
      for label in labels.into_iter().rev() {
        node = node.children.entry(label.to_owned()).or_default();
      }
      node.rules.push((scheme, port));
    } else {
      if host_lower.contains('*') {
        return Err(bad_host_pattern(raw, "wildcard only allowed as leading '*.'"));
      }
      self.exact.entry(host_lower).or_default().push((scheme, port));
    }
    self.rule_count += 1;
    Ok(())
  }

  pub fn is_empty(&self) -> bool {
    self.rule_count == 0 || self.ceiling.as_ref().is_some_and(|c| c.is_empty())
  }

  pub fn clamp_to(&self, ceiling: &Self) -> Self {
    if self.is_empty() || ceiling.is_empty() {
      return Self::empty();
    }
    let mut out = self.clone();
    out.ceiling = Some(Arc::new(match &self.ceiling {
      Some(prev) => prev.clamp_to(ceiling),
      None => ceiling.clone(),
    }));
    out
  }

  fn merge(&mut self, other: Self) {
    if other.rule_count == 0 {
      return;
    }
    for (host, rules) in other.exact {
      self.exact.entry(host).or_default().extend(rules);
    }
    self.wildcard_root.merge(other.wildcard_root);
    self.rule_count = self.rule_count.saturating_add(other.rule_count);
  }

  fn matches_local(&self, scheme: &str, host: &str, port: Option<u16>) -> bool {
    let matches = |rules: &[SchemePortRule]| rules.iter().any(|(s, p)| s.as_deref().is_none_or(|x| x == scheme) && p.is_none_or(|x| Some(x) == port));
    if self.exact.get(host).is_some_and(|r| matches(r)) {
      return true;
    }
    if self.wildcard_root.children.is_empty() {
      return false;
    }
    let (mut node, mut labels) = (&self.wildcard_root, host.rsplit('.').peekable());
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

  fn is_allowed_parts(&self, scheme: &str, host: &str, port: Option<u16>) -> bool {
    self.rule_count > 0 && self.matches_local(scheme, host, port) && self.ceiling.as_ref().is_none_or(|c| c.is_allowed_parts(scheme, host, port))
  }

  pub fn is_allowed(&self, url: &Url) -> bool {
    if self.is_empty() {
      return false;
    }
    let scheme = url.scheme();
    let Some(trimmed) = url.host_str().map(|h| h.trim_end_matches('.')).filter(|h| !h.is_empty()) else {
      return false;
    };
    let host_cow: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(trimmed.to_ascii_lowercase()) } else { Cow::Borrowed(trimmed) };
    self.is_allowed_parts(scheme, host_cow.as_ref(), url.port_or_known_default())
  }
}

#[derive(Debug, Clone, Default)]
pub struct WasmCapabilitySet {
  allowed_events: Arc<HashSet<String>>,
  allowed_outbound_hosts: Arc<OutboundHostMatcher>,
  allowed_env: Arc<HashSet<String>>,
  allowed_kv_stores: Arc<HashSet<String>>,
  allowed_variables: Arc<HashSet<String>>,
  allowed_provides: Arc<HashSet<String>>,
}

macro_rules! cap_set_accessors {
  ($($with_fn:ident, $get_fn:ident => $field:ident);+ $(;)?) => {
    $(
      pub fn $with_fn<I: IntoIterator<Item = S>, S: Into<String>>(mut self, i: I) -> Self {
        let mut s = (*self.$field).clone();
        s.extend(i.into_iter().map(Into::into));
        self.$field = Arc::new(s);
        self
      }
      pub fn $get_fn(&self) -> &HashSet<String> {
        &self.$field
      }
    )+
  };
}

impl WasmCapabilitySet {
  pub fn deny_all() -> Self {
    Self::default()
  }

  pub fn from_manifest(m: &WasmPluginManifest) -> Result<Self, WasmHostError> {
    Ok(Self {
      allowed_events: Arc::new(m.allowed_events.clone()),
      allowed_outbound_hosts: Arc::new(OutboundHostMatcher::compile(m.allowed_outbound_hosts.iter().map(String::as_str))?),
      allowed_env: Arc::new(m.allowed_env.clone()),
      allowed_kv_stores: Arc::new(m.allowed_kv_stores.clone()),
      allowed_variables: Arc::new(m.allowed_variables.clone()),
      allowed_provides: Arc::new(m.allowed_provides.clone()),
    })
  }

  cap_set_accessors! {
    with_allowed_events, allowed_events => allowed_events;
    with_allowed_env, allowed_env => allowed_env;
    with_allowed_kv_stores, allowed_kv_stores => allowed_kv_stores;
    with_allowed_variables, allowed_variables => allowed_variables;
    with_allowed_provides, allowed_provides => allowed_provides;
  }

  pub fn with_allowed_outbound_hosts<I: IntoIterator<Item = S>, S: AsRef<str>>(mut self, hosts: I) -> Result<Self, WasmHostError> {
    let pats: Vec<S> = hosts.into_iter().collect();
    let compiled = OutboundHostMatcher::compile(pats.iter().map(AsRef::as_ref))?;
    if self.allowed_outbound_hosts.is_empty() {
      self.allowed_outbound_hosts = Arc::new(compiled);
    } else {
      let mut merged = (*self.allowed_outbound_hosts).clone();
      merged.merge(compiled);
      self.allowed_outbound_hosts = Arc::new(merged);
    }
    Ok(self)
  }
  pub fn allowed_outbound_hosts(&self) -> &OutboundHostMatcher {
    &self.allowed_outbound_hosts
  }

  pub fn clamp_to(&self, ceiling: &Self) -> Self {
    fn intersect(a: &Arc<HashSet<String>>, b: &Arc<HashSet<String>>) -> Arc<HashSet<String>> {
      if a.is_empty() || b.is_empty() {
        return Arc::new(HashSet::new());
      }
      let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
      Arc::new(small.iter().filter(|k| large.contains(*k)).cloned().collect())
    }
    Self {
      allowed_events: intersect(&self.allowed_events, &ceiling.allowed_events),
      allowed_outbound_hosts: Arc::new(self.allowed_outbound_hosts.clamp_to(&ceiling.allowed_outbound_hosts)),
      allowed_env: intersect(&self.allowed_env, &ceiling.allowed_env),
      allowed_kv_stores: intersect(&self.allowed_kv_stores, &ceiling.allowed_kv_stores),
      allowed_variables: intersect(&self.allowed_variables, &ceiling.allowed_variables),
      allowed_provides: intersect(&self.allowed_provides, &ceiling.allowed_provides),
    }
  }
}

struct FiberSubEntry {
  topic: String,
  wire: Arc<Wire>,
  seen_slots: HashSet<u64>,
}

struct FiberServiceEntry {
  name: String,
  wire: Arc<Wire>,
  ctx_disposable: Disposable,
}

#[derive(Default)]
struct RegistryInner {
  closed: bool,
  subs_by_topic: HashMap<String, FiberSubEntry>,
  provided_services: HashMap<String, FiberServiceEntry>,
  service_listener: Option<Disposable>,
}

const UNCACHED_SERVICE_EPOCH: u64 = u64::MAX;

pub(crate) struct PluginResourceRegistry {
  fiber_id: u64,
  max_subscriptions: usize,
  max_provided_services: usize,
  next_slot_id: AtomicU64,
  service_epoch: Arc<AtomicU64>,
  inner: Mutex<RegistryInner>,
}

impl PluginResourceRegistry {
  pub(crate) fn new(ctx: &Context, max_subscriptions: usize, max_provided_services: usize) -> Arc<Self> {
    let service_epoch = Arc::new(AtomicU64::new(0));
    let ep = Arc::clone(&service_epoch);
    let listener = ctx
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
    if listener.is_none() {
      service_epoch.store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
    }
    Arc::new(Self {
      fiber_id: ctx.fiber().id(),
      max_subscriptions,
      max_provided_services,
      next_slot_id: AtomicU64::new(1),
      service_epoch,
      inner: Mutex::new(RegistryInner { service_listener: listener, ..Default::default() }),
    })
  }

  pub(crate) fn fiber_id(&self) -> u64 {
    self.fiber_id
  }

  fn service_epoch(&self) -> u64 {
    self.service_epoch.load(Ordering::Acquire)
  }

  fn alloc_slot_id(&self) -> u64 {
    self.next_slot_id.fetch_add(1, Ordering::Relaxed)
  }

  fn subscribe(&self, slot_id: u64, root: &Context, topic: String, event_tx: mpsc::Sender<SharedWasmEvent>, observer: Option<WasmPluginObserver>) -> Result<(), String> {
    {
      let mut g = lock(&self.inner);
      if g.closed {
        return Err("plugin resource registry is closed".into());
      }
      if let Some(entry) = g.subs_by_topic.get_mut(&topic) {
        entry.seen_slots.insert(slot_id);
        return Ok(());
      }
      if g.subs_by_topic.len() >= self.max_subscriptions {
        return Err(format!("subscription limit exceeded: max {} subscriptions allowed", self.max_subscriptions));
      }
    }
    let wire = Wire::for_context(root)?;
    wire.subscribe(root, self.fiber_id, &topic, event_tx, observer)?;
    let mut g = lock(&self.inner);
    if g.closed {
      drop(g);
      wire.unsubscribe(self.fiber_id, &topic);
      return Err("plugin resource registry is closed".into());
    }
    if let Some(entry) = g.subs_by_topic.get_mut(&topic) {
      entry.seen_slots.insert(slot_id);
      drop(g);
      wire.unsubscribe(self.fiber_id, &topic);
      return Ok(());
    }
    if g.subs_by_topic.len() >= self.max_subscriptions {
      drop(g);
      wire.unsubscribe(self.fiber_id, &topic);
      return Err(format!("subscription limit exceeded: max {} subscriptions allowed", self.max_subscriptions));
    }
    g.subs_by_topic.insert(topic.clone(), FiberSubEntry { topic, wire, seen_slots: HashSet::from([slot_id]) });
    Ok(())
  }

  fn provide(&self, ctx: &Context, service: String, rpc: Arc<WasmRpcService>) -> Result<(), String> {
    {
      let g = lock(&self.inner);
      if g.closed {
        return Err("plugin resource registry is closed".into());
      }
      if g.provided_services.contains_key(&service) {
        return Ok(());
      }
      if g.provided_services.len() >= self.max_provided_services {
        return Err(format!("provided service limit exceeded: max {} provided services allowed", self.max_provided_services));
      }
    }
    let wire = Wire::for_context(ctx)?;
    let ctx_disposable = ctx.provide_named(&service, Arc::clone(&rpc)).map_err(|e| format!("service \"{service}\" is already registered: {e}"))?;
    if let Err(err) = wire.try_serve(self.fiber_id, service.clone(), rpc) {
      let _ = ctx_disposable.dispose_sync();
      return Err(err);
    }
    let mut g = lock(&self.inner);
    if g.closed {
      drop(g);
      wire.unserve_owned(self.fiber_id, &service);
      let _ = ctx_disposable.dispose_sync();
      return Err("plugin resource registry is closed".into());
    }
    if g.provided_services.contains_key(&service) {
      drop(g);
      let _ = ctx_disposable.dispose_sync();
      return Ok(());
    }
    if g.provided_services.len() >= self.max_provided_services {
      drop(g);
      wire.unserve_owned(self.fiber_id, &service);
      let _ = ctx_disposable.dispose_sync();
      return Err(format!("provided service limit exceeded: max {} provided services allowed", self.max_provided_services));
    }
    g.provided_services.insert(service.clone(), FiberServiceEntry { name: service, wire, ctx_disposable });
    Ok(())
  }

  pub(crate) fn close(&self) {
    self.service_epoch.store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
    lock(&self.inner).closed = true;
  }

  pub(crate) fn drain_all(&self) {
    self.service_epoch.store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
    let (subs, svcs, listener) = {
      let mut g = lock(&self.inner);
      g.closed = true;
      (g.subs_by_topic.drain().map(|(_, v)| v).collect::<Vec<_>>(), g.provided_services.drain().map(|(_, v)| v).collect::<Vec<_>>(), g.service_listener.take())
    };
    if let Some(l) = listener {
      let _ = l.dispose_sync();
    }
    for sub in subs {
      sub.wire.unsubscribe(self.fiber_id, &sub.topic);
    }
    for svc in svcs {
      svc.wire.unserve_owned(self.fiber_id, &svc.name);
      let _ = svc.ctx_disposable.dispose_sync();
    }
  }
}

impl Drop for PluginResourceRegistry {
  fn drop(&mut self) {
    self.drain_all();
  }
}

pub type WasmRpcHandler = Arc<dyn Fn(&str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>;
pub type WasmRpcContextHandler = Arc<dyn Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>;

#[derive(Clone)]
pub struct WasmRpcCallerContext {
  owner_id: Option<u64>,
  plugin_name: Option<Arc<str>>,
  ctx: Option<Context>,
  plugin_handle: Option<WasmPluginHandleSlot>,
  capability_source: CapabilitySource,
  fs_root: Option<String>,
  capabilities: Option<WasmCapabilitySet>,
  limits: Arc<WasmResourceLimits>,
  active_event_hops: Arc<AtomicU8>,
}

impl WasmRpcCallerContext {
  pub fn host() -> Self {
    Self {
      owner_id: None,
      plugin_name: None,
      ctx: None,
      plugin_handle: None,
      capability_source: CapabilitySource::Loader,
      fs_root: None,
      capabilities: None,
      limits: Arc::new(WasmResourceLimits::default()),
      active_event_hops: Arc::new(AtomicU8::new(0)),
    }
  }

  pub fn for_plugin(owner_id: u64, allowed_events: Arc<HashSet<String>>, limits: &WasmResourceLimits) -> Self {
    Self { owner_id: Some(owner_id), capabilities: Some(WasmCapabilitySet { allowed_events, ..WasmCapabilitySet::deny_all() }), limits: Arc::new(limits.clone()), ..Self::host() }
  }

  pub fn with_plugin_name(mut self, n: impl Into<Arc<str>>) -> Self {
    self.plugin_name = Some(n.into());
    self
  }
  pub fn with_capability_source(mut self, s: CapabilitySource) -> Self {
    self.capability_source = s;
    self
  }
  pub fn with_fs_root(mut self, r: Option<String>) -> Self {
    self.fs_root = r;
    self
  }
  fn set_active_event_hops(&self, h: u8) {
    self.active_event_hops.store(h, Ordering::Release);
  }
  pub fn with_allowed_outbound_hosts(mut self, v: Arc<OutboundHostMatcher>) -> Self {
    self.capabilities.get_or_insert_with(WasmCapabilitySet::deny_all).allowed_outbound_hosts = v;
    self
  }
  pub fn with_allowed_env(mut self, v: Arc<HashSet<String>>) -> Self {
    self.capabilities.get_or_insert_with(WasmCapabilitySet::deny_all).allowed_env = v;
    self
  }
  pub fn with_allowed_kv_stores(mut self, v: Arc<HashSet<String>>) -> Self {
    self.capabilities.get_or_insert_with(WasmCapabilitySet::deny_all).allowed_kv_stores = v;
    self
  }
  pub fn with_allowed_variables(mut self, v: Arc<HashSet<String>>) -> Self {
    self.capabilities.get_or_insert_with(WasmCapabilitySet::deny_all).allowed_variables = v;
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
  pub fn fs_root(&self) -> Option<&str> {
    self.fs_root.as_deref()
  }
  pub fn max_payload_bytes(&self) -> usize {
    self.limits.max_payload_bytes
  }
  pub fn max_event_hops(&self) -> u8 {
    self.limits.max_event_hops
  }
  pub fn max_routes_per_plugin(&self) -> usize {
    self.limits.max_routes_per_plugin
  }
  pub fn max_head_hooks_per_plugin(&self) -> usize {
    self.limits.max_head_hooks_per_plugin
  }
  pub fn max_active_timers(&self) -> usize {
    self.limits.max_active_timers
  }
  pub fn min_timer_interval_ms(&self) -> u64 {
    self.limits.min_timer_interval_ms
  }
  pub fn max_outbound_http_timeout_ms(&self) -> u64 {
    self.limits.max_outbound_http_timeout_ms
  }
  pub fn max_open_http_streams(&self) -> usize {
    self.limits.max_open_http_streams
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
    self.capabilities.as_ref().map(|c| c.allowed_variables())
  }

  fn deny(&self, k: &str, t: &str, f: &str) -> String {
    format_capability_denial_with_source(self.plugin_name(), k, t, f, self.capability_source)
  }

  fn check_set(&self, kind: &str, target: &str, field: &str, get: impl FnOnce(&WasmCapabilitySet) -> &HashSet<String>) -> Result<(), String> {
    if self.capabilities.as_ref().is_some_and(|c| !get(c).contains(target)) {
      return Err(self.deny(kind, target, field));
    }
    Ok(())
  }

  pub fn check_event_capability(&self, ev: &str) -> Result<(), String> {
    self.check_set("event", ev, "allowed_events", WasmCapabilitySet::allowed_events)
  }

  pub fn check_outbound_host(&self, url: &Url) -> Result<(), String> {
    if self.capabilities.as_ref().is_some_and(|c| !c.allowed_outbound_hosts().is_allowed(url)) {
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
    self.capabilities.as_ref().is_none_or(|c| c.allowed_env().contains(k))
  }
  pub fn check_env_key(&self, k: &str) -> Result<(), String> {
    self.check_set("env key", k, "allowed_env", WasmCapabilitySet::allowed_env)
  }

  pub fn check_kv_store(&self, s: &str) -> Result<(), String> {
    self.check_set("kv store", s, "allowed_kv_stores", WasmCapabilitySet::allowed_kv_stores)
  }

  pub fn is_variable_allowed(&self, k: &str) -> bool {
    self.capabilities.as_ref().is_none_or(|c| c.allowed_variables().contains(k))
  }
  pub fn check_variable(&self, k: &str) -> Result<(), String> {
    self.check_set("variable", k, "allowed_variables", WasmCapabilitySet::allowed_variables)
  }

  fn check_provide_capability(&self, service: &str) -> Result<(), String> {
    self.check_set("provided service", service, "allowed_provides", WasmCapabilitySet::allowed_provides)?;
    if is_reserved_service_name(service) {
      return Err(format!("cannot provide reserved host service \"{service}\""));
    }
    Ok(())
  }

  pub fn next_event_hops(&self, ev: &str) -> Result<u8, String> {
    self.active_event_hops().checked_add(1).filter(|&h| h <= self.max_event_hops()).ok_or_else(|| format!("event hop limit exceeded: max {} hops allowed for \"{ev}\"", self.max_event_hops()))
  }
}

enum WasmRpcOutput {
  Ready(Result<Vec<u8>, String>),
  Future(BoxFuture<'static, Result<Vec<u8>, String>>),
}

type WasmRpcDispatchHandler = Arc<dyn Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> WasmRpcOutput + Send + Sync + 'static>;

#[derive(Clone)]
pub struct WasmRpcService {
  name: String,
  handler: WasmRpcDispatchHandler,
}

impl WasmRpcService {
  pub fn new<F: Fn(&str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    let h = Arc::new(h);
    Self { name: n.into(), handler: Arc::new(move |_, m, p| WasmRpcOutput::Future(h(m, p))) }
  }

  pub fn new_with_context<F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    let h = Arc::new(h);
    Self { name: n.into(), handler: Arc::new(move |c, m, p| WasmRpcOutput::Future(h(c, m, p))) }
  }

  pub fn new_sync<F: Fn(&str, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    let h = Arc::new(h);
    Self { name: n.into(), handler: Arc::new(move |_, m, p| WasmRpcOutput::Ready(h(m, p))) }
  }

  pub fn new_sync_with_context<F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    let h = Arc::new(h);
    Self { name: n.into(), handler: Arc::new(move |c, m, p| WasmRpcOutput::Ready(h(c, m, p))) }
  }

  pub fn name(&self) -> &str {
    &self.name
  }

  pub async fn call(&self, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
    static HOST: OnceLock<WasmRpcCallerContext> = OnceLock::new();
    self.call_with_context(HOST.get_or_init(WasmRpcCallerContext::host), method, payload).await
  }

  pub async fn call_with_context(&self, caller: &WasmRpcCallerContext, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
    match (self.handler)(caller, method, payload) {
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
    Self { buffer: Arc::new(Mutex::new(BoundedStdioBuffer::default())), max_line_bytes: max_line_bytes.min(max_buffer_bytes), max_buffer_bytes, non_empty: Arc::new(AtomicBool::new(false)) }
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
        let take = seg.len().min(self.max_line_bytes.saturating_sub(g.current_line_len)).min(self.max_buffer_bytes.saturating_sub(g.bytes.len()));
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
  fn poll_write(self: Pin<&mut Self>, _: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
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
    if self.max_buffer_bytes == 0 || self.max_line_bytes == 0 { Box::new(SinkOutputStream) } else { Box::new(AsyncWriteStream::new(STDIO_WRITE_BUDGET, Pin::from(self.async_stream()))) }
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
  log_sink: Option<WasmLogSink>,
  ctx: Context,
  root_ctx: Context,
  wire: Option<Arc<Wire>>,
  inject: Inject,
  caller_context: Arc<WasmRpcCallerContext>,
  event_tx: mpsc::Sender<SharedWasmEvent>,
  observer: Option<WasmPluginObserver>,
  slot_id: u64,
  resources: Arc<PluginResourceRegistry>,
  service_cache: HashMap<String, Arc<WasmRpcService>>,
  service_cache_epoch: (u64, u64),
}

impl wasmtime_wasi::WasiView for WasmStoreState {
  fn ctx(&mut self) -> wasmtime_wasi::WasiCtxView<'_> {
    wasmtime_wasi::WasiCtxView { ctx: &mut self.wasi_ctx, table: &mut self.wasi_table }
  }
}

impl Drop for WasmStoreState {
  fn drop(&mut self) {
    self.flush_stdio();
  }
}

impl WasmStoreState {
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn new_with_capabilities(
    plugin_name: Arc<str>, ctx: Context, inject: Inject, limits: &WasmResourceLimits, wp: &WasmWasiPolicy, fs_root: Option<String>, cap: &WasmCapabilitySet, capability_source: CapabilitySource,
    event_tx: mpsc::Sender<SharedWasmEvent>, observer: Option<WasmPluginObserver>, handle_slot: Option<WasmPluginHandleSlot>, resources: Arc<PluginResourceRegistry>, log_sink: Option<WasmLogSink>,
  ) -> Self {
    let slot_id = resources.alloc_slot_id();
    let max_buf = wp.max_stdio_buffer_bytes.unwrap_or(limits.effective_max_stdio_buffer_bytes()).min(limits.effective_max_stdio_buffer_bytes());
    let max_line = wp.max_stdio_line_bytes.unwrap_or(limits.effective_max_stdio_line_bytes()).min(limits.effective_max_stdio_line_bytes()).min(max_buf);
    let mk = |allow: bool| if allow { BoundedStdioStream::new(max_line, max_buf) } else { BoundedStdioStream::disabled() };
    let (stdout_stream, stderr_stream) = (mk(wp.effective_allow_stdout()), mk(wp.effective_allow_stderr()));
    let mut wb = wasmtime_wasi::WasiCtxBuilder::new();
    wb.stdout(stdout_stream.clone()).stderr(stderr_stream.clone());
    if !wp.args.is_empty() {
      wb.args(&wp.args);
    }
    if !wp.env.is_empty() {
      let mut env: Vec<(&str, &str)> = wp.env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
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
      plugin_name: Some(plugin_name),
      ctx: Some(ctx.clone()),
      plugin_handle: handle_slot,
      capability_source,
      fs_root,
      capabilities: Some(cap.clone()),
      limits: Arc::new(limits.clone()),
      active_event_hops: Arc::new(AtomicU8::new(0)),
    });
    let root_ctx = ctx.root();
    let wire = Wire::for_context(&root_ctx).ok();
    let service_cache_epoch = (resources.service_epoch(), wire.as_ref().map_or(0, |w| w.service_epoch()));
    Self {
      limits: limits.build_store_limits(),
      wasi_ctx: wb.build(),
      wasi_table: wasmtime_wasi::ResourceTable::new(),
      stdout_stream,
      stderr_stream,
      max_stdio_line_bytes: max_line,
      max_stdio_buffer_bytes: max_buf,
      log_sink,
      ctx,
      root_ctx,
      wire,
      inject,
      caller_context,
      event_tx,
      observer,
      slot_id,
      service_cache_epoch,
      service_cache: HashMap::new(),
      resources,
    }
  }

  fn plugin_name(&self) -> &str {
    self.caller_context.plugin_name().unwrap_or("")
  }

  pub(crate) fn set_active_event_hops(&mut self, h: u8) {
    self.caller_context.set_active_event_hops(h);
  }

  pub fn ctx(&self) -> &Context {
    &self.ctx
  }

  pub fn inject(&self) -> &Inject {
    &self.inject
  }

  fn emit_stdio_lines(sink: &WasmLogSink, plugin: &str, level: WasmLogLevel, bytes: &[u8], max_line: usize) {
    if bytes.is_empty() || max_line == 0 {
      return;
    }
    let mut start = 0usize;
    while start < bytes.len() {
      let (end, next) = match bytes[start..].iter().position(|&b| b == b'\n') {
        Some(r) => (start + r, start + r + 1),
        None => (bytes.len(), bytes.len()),
      };
      let slice = bytes[start..end].strip_suffix(b"\r").unwrap_or(&bytes[start..end]);
      let lossy = String::from_utf8_lossy(slice);
      sink(plugin, level, &lossy[..lossy.floor_char_boundary(max_line)]);
      start = next;
    }
  }

  fn flush_stdio_inner(&mut self, take_excerpt: bool) -> Option<String> {
    if !self.stdout_stream.is_non_empty() && !self.stderr_stream.is_non_empty() {
      return None;
    }
    let (out, err) = (self.stdout_stream.drain_bytes(), self.stderr_stream.drain_bytes());
    let excerpt = (take_excerpt && !err.is_empty() && self.max_stdio_buffer_bytes > 0)
      .then(|| {
        let lossy = String::from_utf8_lossy(&err);
        let trimmed = lossy.trim();
        let bounded = trimmed[..trimmed.floor_char_boundary(self.max_stdio_buffer_bytes)].trim_end();
        (!bounded.is_empty()).then(|| bounded.to_owned())
      })
      .flatten();
    if let Some(sink) = &self.log_sink {
      let name = self.plugin_name();
      Self::emit_stdio_lines(sink, name, WasmLogLevel::Info, &out, self.max_stdio_line_bytes);
      Self::emit_stdio_lines(sink, name, WasmLogLevel::Error, &err, self.max_stdio_line_bytes);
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
    let max = self.caller_context.max_payload_bytes();
    (len <= max).then_some(()).ok_or_else(|| format!("payload size {len} exceeds maximum allowed {max} bytes"))
  }

  fn check_ident_len(&self, kind: &str, value: &str) -> Result<(), String> {
    let max = MAX_HOST_IDENT_BYTES.min(self.caller_context.max_payload_bytes());
    (value.len() <= max).then_some(()).ok_or_else(|| format!("{kind} length {} exceeds maximum allowed {max} bytes", value.len()))
  }

  fn check_service_capability(&self, service: &str) -> Result<(), String> {
    if self.inject.contains(service) { Ok(()) } else { Err(self.caller_context.deny("service", service, "inject")) }
  }

  fn cached_wire(&mut self) -> Option<Arc<Wire>> {
    if self.wire.is_none() {
      self.wire = Wire::for_context(&self.root_ctx).ok();
    }
    self.wire.clone()
  }

  fn sync_service_cache_epoch(&mut self) -> bool {
    let ctx_epoch = self.resources.service_epoch();
    if ctx_epoch == UNCACHED_SERVICE_EPOCH {
      self.service_cache.clear();
      self.service_cache_epoch = (ctx_epoch, 0);
      return false;
    }
    let wire_epoch = self.cached_wire().as_ref().map_or(0, |w| w.service_epoch());
    let cur = (ctx_epoch, wire_epoch);
    if self.service_cache_epoch != cur {
      self.service_cache.clear();
      self.service_cache_epoch = cur;
    }
    true
  }

  fn resolve_rpc_service(&mut self, service: &str) -> Result<Arc<WasmRpcService>, String> {
    let cacheable = self.sync_service_cache_epoch();
    if cacheable && let Some(cached) = self.service_cache.get(service) {
      return Ok(Arc::clone(cached));
    }
    if let Some(svc) = self.ctx.get_named::<WasmRpcService>(service) {
      let arc = svc.into_inner();
      if cacheable {
        self.service_cache.insert(service.to_owned(), Arc::clone(&arc));
      }
      return Ok(arc);
    }
    if let Some(wire) = self.cached_wire()
      && let Some(svc) = wire.get_service(service)
    {
      if cacheable {
        self.service_cache.insert(service.to_owned(), Arc::clone(&svc));
      }
      return Ok(svc);
    }
    Err(format!("service \"{service}\" is not registered"))
  }
}

impl bindings::cordis::plugin::host::Host for WasmStoreState {
  async fn log(&mut self, level: bindings::cordis::plugin::host::Level, message: String) {
    use bindings::cordis::plugin::host::Level as L;
    let mapped = match level {
      L::Trace => WasmLogLevel::Trace,
      L::Debug => WasmLogLevel::Debug,
      L::Info => WasmLogLevel::Info,
      L::Warn => WasmLogLevel::Warn,
      L::Error => WasmLogLevel::Error,
    };
    if let Some(sink) = &self.log_sink {
      let max_bytes = self.max_stdio_line_bytes.min(self.caller_context.max_payload_bytes());
      let bounded = &message[..message.floor_char_boundary(max_bytes)];
      sink(self.plugin_name(), mapped, bounded);
    }
  }

  async fn subscribe(&mut self, topic: String) -> Result<(), String> {
    self.check_ident_len("event topic", &topic)?;
    self.caller_context.check_event_capability(&topic)?;
    self.resources.subscribe(self.slot_id, &self.root_ctx, topic, self.event_tx.clone(), self.observer.clone())
  }

  async fn emit(&mut self, topic: String, payload: Vec<u8>) -> u32 {
    if let Err(err) = self.check_ident_len("event topic", &topic).and_then(|()| self.caller_context.check_event_capability(&topic)).and_then(|()| self.check_payload_size(payload.len())) {
      if let Some(sink) = &self.log_sink {
        sink(self.plugin_name(), WasmLogLevel::Warn, &err);
      }
      return 0;
    }
    let next_hops = match self.caller_context.next_event_hops(&topic) {
      Ok(h) => h,
      Err(err) => {
        if let Some(sink) = &self.log_sink {
          sink(self.plugin_name(), WasmLogLevel::Warn, &err);
        }
        return 0;
      }
    };
    let Some(wire) = self.cached_wire() else {
      return 0;
    };
    wire.publish(&self.root_ctx, &topic, payload, next_hops).unwrap_or(0)
  }

  async fn provide(&mut self, service: String) -> Result<(), String> {
    self.check_ident_len("service name", &service)?;
    if service.trim().is_empty() {
      return Err("service name cannot be empty".into());
    }
    self.caller_context.check_provide_capability(&service)?;
    let Some(handle_slot) = self.caller_context.plugin_handle().cloned() else {
      return Err("cannot provide a service outside a running plugin fiber".into());
    };
    let service_name = service.clone();
    let rpc = Arc::new(WasmRpcService::new(service.clone(), move |method, payload| {
      let slot = handle_slot.clone();
      let svc = service_name.clone();
      let m = method.to_owned();
      Box::pin(async move {
        let Some(handle) = slot.get() else {
          return Err(format!("plugin providing service \"{svc}\" is not ready or has been disposed"));
        };
        handle.call_service(&svc, &m, payload).await.map_err(|e| e.to_string())
      })
    }));
    self.resources.provide(&self.ctx, service, rpc)
  }

  async fn call(&mut self, service: String, method: String, payload: Vec<u8>) -> Result<Vec<u8>, String> {
    self.check_ident_len("service name", &service)?;
    self.check_ident_len("rpc method name", &method)?;
    self.check_service_capability(&service)?;
    self.check_payload_size(payload.len())?;
    let svc = self.resolve_rpc_service(&service)?;
    let fiber_id = self.resources.fiber_id();
    let in_active_call = active_plugin_fiber_depth(fiber_id) > 0;
    let call_fut = async {
      if in_active_call {
        svc.call_with_context(&self.caller_context, &method, payload).await
      } else {
        with_active_plugin_fiber(fiber_id, svc.call_with_context(&self.caller_context, &method, payload)).await
      }
    };
    let response = match self.caller_context.limits.max_call_duration {
      Some(dur) => {
        let budget = if in_active_call { dur.saturating_add(Duration::from_millis(10)) } else { dur };
        tokio::time::timeout(budget, call_fut).await.map_err(|_| format!("rpc call \"{service}.{method}\" timed out after {}ms", dur.as_millis()))??
      }
      None => call_fut.await?,
    };
    self.check_payload_size(response.len())?;
    Ok(response)
  }
}
