mod rpc;

pub use rpc::ssr_rpc_service;

use crate::WasmPluginHandleSlot;
use crate::wire::services::{
  SERVICE_SSR,
  ssr::{FragmentBody as SsrFragmentBody, HeadElement as SsrHeadElement, HtmlNode as SsrHtmlNode, SlotProviderSource},
};
use cordis_core::lock::{lock, read, write};
use cordis_integrity::fxhash::FxHashMap;
use cordis_ssr::{Html, IntoHtml, RenderOptions, escape_text, render_to_string_with_options};
use std::{
  collections::BTreeSet,
  sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  sync::{Arc, Mutex, RwLock},
};

pub const MAX_GLOBAL_HEAD_HOOKS: usize = 512;
pub const MAX_GLOBAL_SLOT_PROVIDERS: usize = 512;
pub const MAX_GLOBAL_TEMPLATE_HELPERS: usize = 512;
pub const MAX_COLLECTED_HEAD_ELEMENTS: usize = 256;
pub const MAX_COLLECTED_HEAD_BYTES: usize = 256 * 1024;
pub const MAX_RENDERED_SLOT_BYTES: usize = 256 * 1024;
pub const MAX_SLOT_HTML_DEPTH: usize = 32;
pub const MAX_SLOT_HTML_NODES: usize = 1024;
#[cfg(feature = "bridge-template")]
pub(super) const MAX_HELPER_NAME_LEN: usize = 128;
#[cfg(feature = "bridge-template")]
pub(super) const HELPER_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

tokio::task_local! {
  pub(super) static IN_SSR_RENDER: bool;
}

pub(super) fn in_ssr_render() -> bool {
  IN_SSR_RENDER.try_with(|&active| active).unwrap_or(false)
}

#[cfg(feature = "bridge-template")]
thread_local! {
  static IN_TEMPLATE_HELPER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
  pub(super) static BLOCKING_RENDER_CTX: std::cell::RefCell<Option<Option<crate::runtime::ActivePluginStack>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(feature = "bridge-template")]
pub(super) struct BlockingRenderGuard {
  prev: Option<Option<crate::runtime::ActivePluginStack>>,
}

#[cfg(feature = "bridge-template")]
impl BlockingRenderGuard {
  pub(super) fn enter(stack: Option<crate::runtime::ActivePluginStack>) -> Self {
    let prev = BLOCKING_RENDER_CTX.with(|cell| cell.borrow_mut().replace(stack));
    Self { prev }
  }
}

#[cfg(feature = "bridge-template")]
impl Drop for BlockingRenderGuard {
  fn drop(&mut self) {
    BLOCKING_RENDER_CTX.with(|cell| *cell.borrow_mut() = self.prev.take());
  }
}

#[cfg(feature = "bridge-template")]
pub(super) struct HelperReentryGuard;

#[cfg(feature = "bridge-template")]
impl HelperReentryGuard {
  pub(super) fn enter() -> Result<Self, String> {
    if in_ssr_render() || IN_TEMPLATE_HELPER.with(|f| f.replace(true)) {
      return Err("re-entrant template helper call is forbidden".to_owned());
    }
    Ok(Self)
  }
}

#[cfg(feature = "bridge-template")]
impl Drop for HelperReentryGuard {
  fn drop(&mut self) {
    IN_TEMPLATE_HELPER.with(|f| f.set(false));
  }
}

fn validate_slot_nodes(nodes: &[SsrHtmlNode], max_depth: usize, max_nodes: usize) -> Result<(), String> {
  let mut stack: Vec<(&SsrHtmlNode, usize)> = nodes.iter().map(|n| (n, 1usize)).collect();
  let mut count = 0usize;
  while let Some((node, depth)) = stack.pop() {
    count = count.saturating_add(1);
    if count > max_nodes {
      return Err(format!("slot HTML node count exceeds maximum ({max_nodes})"));
    }
    if depth > max_depth {
      return Err(format!("slot HTML nesting depth exceeds maximum ({max_depth})"));
    }
    if let SsrHtmlNode::Element { children, .. } = node {
      stack.extend(children.iter().map(|c| (c, depth + 1)));
    }
  }
  Ok(())
}

fn render_validated_slot_nodes(nodes: Vec<SsrHtmlNode>, max_bytes: usize) -> Option<String> {
  validate_slot_nodes(&nodes, MAX_SLOT_HTML_DEPTH, MAX_SLOT_HTML_NODES).ok()?;
  let html = Html::Fragment(nodes.into_iter().map(IntoHtml::into_html).collect());
  let opts = RenderOptions { max_output_bytes: Some(max_bytes), ..RenderOptions::default() };
  futures_util::FutureExt::now_or_never(render_to_string_with_options(html, &opts))?.ok()
}

pub(super) enum SlotRawBody {
  Text(String),
  Nodes(Vec<SsrHtmlNode>),
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
  if s.len() <= max_bytes { s } else { &s[..s.floor_char_boundary(max_bytes)] }
}

fn truncate_string(mut s: String, max_bytes: usize) -> String {
  if s.len() > max_bytes {
    s.truncate(s.floor_char_boundary(max_bytes));
  }
  s
}

fn escape_text_bounded(raw: &str, max_bytes: usize) -> String {
  let escaped = escape_text(raw);
  if escaped.len() <= max_bytes {
    return escaped.into_owned();
  }
  let (mut out, mut buf) = (String::with_capacity(max_bytes), [0u8; 4]);
  for ch in raw.chars() {
    let piece = escape_text(ch.encode_utf8(&mut buf));
    if out.len().saturating_add(piece.len()) > max_bytes {
      break;
    }
    out.push_str(&piece);
  }
  out
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum StoredSlotSource {
  Text(Arc<str>),
  Event(Arc<str>),
  FragmentEvent(Arc<str>),
}

impl From<SlotProviderSource> for StoredSlotSource {
  fn from(src: SlotProviderSource) -> Self {
    match src {
      SlotProviderSource::Text(s) => Self::Text(Arc::from(s)),
      SlotProviderSource::Event(s) => Self::Event(Arc::from(s)),
      SlotProviderSource::FragmentEvent(s) => Self::FragmentEvent(Arc::from(s)),
    }
  }
}

pub const DEFAULT_HEAD_HOOK_CONCURRENCY: usize = 16;
type HeadHookSnap = (Arc<str>, WasmPluginHandleSlot, bool);
type SlotProviderSnap = (StoredSlotSource, Option<WasmPluginHandleSlot>);
type HeadSnapshot = Arc<[HeadHookSnap]>;
type SlotSnapshotMap = FxHashMap<Arc<str>, Arc<[SlotProviderSnap]>>;
type HeadHookDedupKey = (Option<u64>, i32, Arc<str>);
type SlotProviderDedupKey = (Option<u64>, i32, Arc<str>, StoredSlotSource);
#[cfg(feature = "bridge-template")]
type TemplateHelperScopeKey = (usize, Option<Arc<str>>, Arc<str>);
#[cfg(feature = "bridge-template")]
type TemplateHelperDedupKey = (Option<u64>, TemplateHelperScopeKey, Arc<str>);

#[cfg(feature = "bridge-template")]
pub(super) fn template_service_id(svc: &cordis_core::Scoped<cordis_template::TemplateService>) -> usize {
  std::ptr::from_ref::<cordis_template::TemplateService>(&**svc).addr()
}

pub(super) struct HeadHookEntry {
  pub(super) priority: i32,
  pub(super) event_name: Arc<str>,
  pub(super) handle_slot: Option<WasmPluginHandleSlot>,
  pub(super) trusted: bool,
}

pub(super) struct SlotProviderEntry {
  pub(super) priority: i32,
  pub(super) slot_name: Arc<str>,
  pub(super) source: StoredSlotSource,
  pub(super) handle_slot: Option<WasmPluginHandleSlot>,
}

#[cfg(feature = "bridge-template")]
pub(super) struct TemplateHelperEntry {
  pub(super) namespace: Option<Arc<str>>,
  pub(super) helper_name: Arc<str>,
  pub(super) event_name: Arc<str>,
  pub(super) template_service: cordis_core::Scoped<cordis_template::TemplateService>,
}

pub(super) struct SsrInner {
  pub(super) head_hooks: super::OwnedBridgeTable<HeadHookEntry>,
  pub(super) head_hook_dedup: FxHashMap<HeadHookDedupKey, u64>,
  head_order: BTreeSet<(i32, u64)>,
  pub(super) slot_providers: super::OwnedBridgeTable<SlotProviderEntry>,
  pub(super) slot_provider_dedup: FxHashMap<SlotProviderDedupKey, u64>,
  slots_by_name: FxHashMap<Arc<str>, BTreeSet<(i32, u64)>>,
  #[cfg(feature = "bridge-template")]
  pub(super) template_helpers: super::OwnedBridgeTable<TemplateHelperEntry>,
  #[cfg(feature = "bridge-template")]
  pub(super) template_helper_dedup: FxHashMap<TemplateHelperDedupKey, u64>,
  #[cfg(feature = "bridge-template")]
  pub(super) template_helpers_by_name: FxHashMap<TemplateHelperScopeKey, u64>,
  pub(super) max_global_head_hooks: usize,
  pub(super) max_global_slot_providers: usize,
  pub(super) max_global_template_helpers: usize,
}

pub(super) struct SsrState {
  pub(super) inner: Mutex<SsrInner>,
  head_snapshot: RwLock<HeadSnapshot>,
  head_dirty: AtomicBool,
  slots_snapshot: RwLock<SlotSnapshotMap>,
  pub(super) max_rendered_slot_bytes: AtomicUsize,
  head_hook_concurrency: AtomicUsize,
  pub(super) next_id: AtomicU64,
  head_hook_count: AtomicUsize,
  slot_provider_count: AtomicUsize,
  template_helper_count: AtomicUsize,
}

impl super::table::BridgeLock for SsrState {
  type State = SsrInner;
  fn with_write<R>(&self, f: impl FnOnce(&mut SsrInner) -> R) -> R {
    f(&mut lock(&self.inner))
  }
}

#[derive(Clone)]
pub struct SsrBridge {
  pub(super) state: Arc<SsrState>,
}

impl SsrInner {
  fn new() -> Self {
    Self {
      head_hooks: super::OwnedBridgeTable::default(),
      head_hook_dedup: FxHashMap::default(),
      head_order: BTreeSet::new(),
      slot_providers: super::OwnedBridgeTable::default(),
      slot_provider_dedup: FxHashMap::default(),
      slots_by_name: FxHashMap::default(),
      #[cfg(feature = "bridge-template")]
      template_helpers: super::OwnedBridgeTable::default(),
      #[cfg(feature = "bridge-template")]
      template_helper_dedup: FxHashMap::default(),
      #[cfg(feature = "bridge-template")]
      template_helpers_by_name: FxHashMap::default(),
      max_global_head_hooks: MAX_GLOBAL_HEAD_HOOKS,
      max_global_slot_providers: MAX_GLOBAL_SLOT_PROVIDERS,
      max_global_template_helpers: MAX_GLOBAL_TEMPLATE_HELPERS,
    }
  }
  fn publish_head_snapshot(&self, state: &SsrState) -> HeadSnapshot {
    let head_hooks: HeadSnapshot = self
      .head_order
      .iter()
      .filter_map(|&(_, id)| {
        let h = self.head_hooks.get(id)?;
        h.handle_slot.clone().map(|s| (Arc::clone(&h.event_name), s, h.trusted))
      })
      .collect();
    *write(&state.head_snapshot) = Arc::clone(&head_hooks);
    state.head_dirty.store(false, Ordering::Release);
    head_hooks
  }
  fn update_slot_snapshot(&self, state: &SsrState, slot_name: &Arc<str>) {
    let mut snap = write(&state.slots_snapshot);
    if let Some(order) = self.slots_by_name.get(slot_name) {
      let providers: Arc<[SlotProviderSnap]> = order.iter().filter_map(|&(_, id)| self.slot_providers.get(id).map(|p| (p.source.clone(), p.handle_slot.clone()))).collect();
      snap.insert(Arc::clone(slot_name), providers);
    } else {
      snap.remove(slot_name);
    }
  }
  pub(super) fn insert_head_hook(&mut self, state: &SsrState, id: u64, owner: Option<u64>, entry: HeadHookEntry) {
    self.head_hook_dedup.entry((owner, entry.priority, Arc::clone(&entry.event_name))).or_insert(id);
    self.head_order.insert((entry.priority, id));
    self.head_hooks.insert(id, owner, entry);
    state.head_hook_count.store(self.head_hooks.len(), Ordering::Release);
    state.head_dirty.store(true, Ordering::Release);
  }
  pub(super) fn remove_head_hook(&mut self, state: &SsrState, id: u64) -> Option<super::OwnedBridgeEntry<HeadHookEntry>> {
    let entry = self.head_hooks.remove(id)?;
    let key = (entry.owner, entry.value.priority, Arc::clone(&entry.value.event_name));
    if self.head_hook_dedup.get(&key) == Some(&id) {
      self.head_hook_dedup.remove(&key);
    }
    self.head_order.remove(&(entry.value.priority, id));
    state.head_hook_count.store(self.head_hooks.len(), Ordering::Release);
    state.head_dirty.store(true, Ordering::Release);
    Some(entry)
  }
  pub(super) fn insert_slot_provider(&mut self, state: &SsrState, id: u64, owner: Option<u64>, entry: SlotProviderEntry) {
    let slot_name = Arc::clone(&entry.slot_name);
    self.slot_provider_dedup.entry((owner, entry.priority, Arc::clone(&slot_name), entry.source.clone())).or_insert(id);
    self.slots_by_name.entry(Arc::clone(&slot_name)).or_default().insert((entry.priority, id));
    self.slot_providers.insert(id, owner, entry);
    state.slot_provider_count.store(self.slot_providers.len(), Ordering::Release);
    self.update_slot_snapshot(state, &slot_name);
  }
  pub(super) fn remove_slot_provider(&mut self, state: &SsrState, id: u64) -> Option<super::OwnedBridgeEntry<SlotProviderEntry>> {
    let entry = self.slot_providers.remove(id)?;
    let key = (entry.owner, entry.value.priority, Arc::clone(&entry.value.slot_name), entry.value.source.clone());
    if self.slot_provider_dedup.get(&key) == Some(&id) {
      self.slot_provider_dedup.remove(&key);
    }
    if let Some(set) = self.slots_by_name.get_mut(&entry.value.slot_name) {
      set.remove(&(entry.value.priority, id));
      if set.is_empty() {
        self.slots_by_name.remove(&entry.value.slot_name);
      }
    }
    state.slot_provider_count.store(self.slot_providers.len(), Ordering::Release);
    self.update_slot_snapshot(state, &entry.value.slot_name);
    Some(entry)
  }
  #[cfg(feature = "bridge-template")]
  pub(super) fn insert_template_helper(&mut self, state: &SsrState, id: u64, owner: Option<u64>, entry: TemplateHelperEntry) {
    let scope_key = (template_service_id(&entry.template_service), entry.namespace.clone(), Arc::clone(&entry.helper_name));
    self.template_helper_dedup.entry((owner, scope_key.clone(), Arc::clone(&entry.event_name))).or_insert(id);
    self.template_helpers_by_name.insert(scope_key, id);
    self.template_helpers.insert(id, owner, entry);
    state.template_helper_count.store(self.template_helpers.len(), Ordering::Release);
  }
  #[cfg(feature = "bridge-template")]
  pub(super) fn remove_template_helper(&mut self, state: &SsrState, id: u64) -> Option<super::OwnedBridgeEntry<TemplateHelperEntry>> {
    let entry = self.template_helpers.remove(id)?;
    let scope_key = (template_service_id(&entry.value.template_service), entry.value.namespace.clone(), Arc::clone(&entry.value.helper_name));
    let key = (entry.owner, scope_key.clone(), Arc::clone(&entry.value.event_name));
    if self.template_helper_dedup.get(&key) == Some(&id) {
      self.template_helper_dedup.remove(&key);
    }
    if self.template_helpers_by_name.get(&scope_key) == Some(&id) {
      self.template_helpers_by_name.remove(&scope_key);
    }
    let _ = match entry.value.namespace.as_deref() {
      Some(ns) => entry.value.template_service.unregister_scoped_host_fn(ns, &entry.value.helper_name),
      None => entry.value.template_service.unregister_host_fn(&entry.value.helper_name),
    };
    state.template_helper_count.store(self.template_helpers.len(), Ordering::Release);
    Some(entry)
  }
}

impl Default for SsrBridge {
  fn default() -> Self {
    Self::new()
  }
}

macro_rules! ssr_bridge_limits {
  ($($setter:ident => $max_field:ident, $getter:ident => $count_field:ident);+ $(;)?) => {
    impl SsrBridge {
      $(
        pub fn $setter(self, max: usize) -> Self {
          lock(&self.state.inner).$max_field = max;
          self
        }
        pub fn $getter(&self) -> usize {
          self.state.$count_field.load(Ordering::Acquire)
        }
      )+
    }
  };
}

ssr_bridge_limits! {
  with_max_global_head_hooks => max_global_head_hooks, head_hook_count => head_hook_count;
  with_max_global_slot_providers => max_global_slot_providers, slot_provider_count => slot_provider_count;
  with_max_global_template_helpers => max_global_template_helpers, template_helper_count => template_helper_count;
}

impl SsrBridge {
  pub fn new() -> Self {
    Self {
      state: Arc::new(SsrState {
        inner: Mutex::new(SsrInner::new()),
        head_snapshot: RwLock::new(Arc::from([])),
        head_dirty: AtomicBool::new(false),
        slots_snapshot: RwLock::new(FxHashMap::default()),
        max_rendered_slot_bytes: AtomicUsize::new(MAX_RENDERED_SLOT_BYTES),
        head_hook_concurrency: AtomicUsize::new(DEFAULT_HEAD_HOOK_CONCURRENCY),
        next_id: AtomicU64::new(1),
        head_hook_count: AtomicUsize::new(0),
        slot_provider_count: AtomicUsize::new(0),
        template_helper_count: AtomicUsize::new(0),
      }),
    }
  }
  fn load_head_snapshot(&self) -> HeadSnapshot {
    if !self.state.head_dirty.load(Ordering::Acquire) {
      return Arc::clone(&read(&self.state.head_snapshot));
    }
    let g = lock(&self.state.inner);
    if self.state.head_dirty.load(Ordering::Acquire) { g.publish_head_snapshot(&self.state) } else { Arc::clone(&read(&self.state.head_snapshot)) }
  }
  pub fn with_max_rendered_slot_bytes(self, max: usize) -> Self {
    self.state.max_rendered_slot_bytes.store(max, Ordering::Release);
    self
  }
  pub fn with_head_hook_concurrency(self, concurrency: usize) -> Self {
    self.state.head_hook_concurrency.store(concurrency.max(1), Ordering::Release);
    self
  }
  pub fn has_slot_provider(&self, slot_name: &str) -> bool {
    read(&self.state.slots_snapshot).get(slot_name).is_some_and(|providers| !providers.is_empty())
  }
  pub fn render_head_elements(elements: &[SsrHeadElement]) -> String {
    cordis_ssr::render_head_elements(elements)
  }
  pub async fn collect_head_elements_with_errors(&self, path: &str, title: &str) -> (Vec<SsrHeadElement>, Vec<HeadHookError>) {
    use futures_util::StreamExt as _;
    if in_ssr_render() {
      return (Vec::new(), vec![HeadHookError { event_name: String::new(), message: "re-entrant SSR head hook collection is forbidden".to_owned() }]);
    }
    let head_hooks = self.load_head_snapshot();
    if head_hooks.is_empty() {
      return (Vec::new(), Vec::new());
    }
    let payload = match crate::encode_postcard(&(path, title)) {
      Ok(p) => p,
      Err(err) => return (Vec::new(), vec![HeadHookError { event_name: String::new(), message: format!("head hook request encode error: {err}") }]),
    };
    let (max_elements, max_bytes, concurrency) = (MAX_COLLECTED_HEAD_ELEMENTS, MAX_COLLECTED_HEAD_BYTES, self.state.head_hook_concurrency.load(Ordering::Acquire).max(1));
    let (mut out, mut errs, mut total_bytes) = (Vec::new(), Vec::new(), 0usize);
    let payload: Arc<[u8]> = payload.into();
    let active: Vec<(Arc<str>, crate::WasmPluginHandle, bool)> = head_hooks.iter().filter_map(|(ev, slot, trusted)| slot.get().map(|handle| (Arc::clone(ev), handle, *trusted))).collect();
    IN_SSR_RENDER
      .scope(true, async {
        let mut stream = futures_util::stream::iter(active)
          .map(|(ev, handle, trusted)| {
            let payload = Arc::clone(&payload);
            async move {
              let res = handle.call_service_bytes(SERVICE_SSR, &ev, &payload).await.and_then(|bytes| crate::decode_postcard::<Vec<SsrHeadElement>>(&bytes));
              (ev, trusted, res)
            }
          })
          .buffered(concurrency);
        let mut limit_reached = false;
        while let Some((ev, trusted, res)) = stream.next().await {
          match res {
            Ok(els) if !limit_reached => {
              for el in els {
                if !trusted && !cordis_ssr::is_safe_head_element(&el) {
                  continue;
                }
                if out.len() >= max_elements {
                  limit_reached = true;
                  break;
                }
                let next_bytes = total_bytes.saturating_add(el.byte_len());
                if next_bytes > max_bytes {
                  limit_reached = true;
                  break;
                }
                total_bytes = next_bytes;
                out.push(el);
              }
            }
            Ok(_) => {}
            Err(err) => errs.push(HeadHookError { event_name: ev.to_string(), message: err.to_string() }),
          }
        }
      })
      .await;
    (out, errs)
  }
  pub async fn collect_head_elements(&self, path: &str, title: &str) -> Vec<SsrHeadElement> {
    self.collect_head_elements_with_errors(path, title).await.0
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadHookError {
  pub event_name: String,
  pub message: String,
}
impl std::fmt::Display for HeadHookError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    if self.event_name.is_empty() { f.write_str(&self.message) } else { write!(f, "head hook `{}` failed: {}", self.event_name, self.message) }
  }
}
impl std::error::Error for HeadHookError {}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotRenderError {
  Reentrant,
  Encode(String),
  Invocation(String),
  Decode(String),
  LimitExceeded(String),
  Provider(String),
  Render(String),
}
impl std::fmt::Display for SlotRenderError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Reentrant => f.write_str("re-entrant SSR slot render is forbidden"),
      Self::Encode(msg) => write!(f, "slot props encode error: {msg}"),
      Self::Invocation(msg) => write!(f, "slot provider invocation failed: {msg}"),
      Self::Decode(msg) => write!(f, "slot provider decode error: {msg}"),
      Self::LimitExceeded(msg) => write!(f, "slot provider limit exceeded: {msg}"),
      Self::Provider(msg) => f.write_str(msg),
      Self::Render(msg) => write!(f, "slot render error: {msg}"),
    }
  }
}
impl std::error::Error for SlotRenderError {}
impl SsrBridge {
  fn decode_fragment_body(bytes: &[u8], max_slot_bytes: usize) -> Result<(SlotRawBody, usize), SlotRenderError> {
    match crate::decode_postcard::<SsrFragmentBody>(bytes) {
      Ok(SsrFragmentBody::Text(text)) => Ok((SlotRawBody::Text(truncate_string(text, max_slot_bytes)), max_slot_bytes)),
      Ok(SsrFragmentBody::Nodes(nodes)) => {
        validate_slot_nodes(&nodes, MAX_SLOT_HTML_DEPTH, MAX_SLOT_HTML_NODES).map(|()| (SlotRawBody::Nodes(nodes), max_slot_bytes)).map_err(SlotRenderError::LimitExceeded)
      }
      Ok(SsrFragmentBody::Error(err)) => Err(SlotRenderError::Provider(truncate_string(err, max_slot_bytes))),
      Err(err) => Err(SlotRenderError::Decode(err.to_string())),
    }
  }
  pub(super) async fn render_slot_raw(&self, slot_name: &str, props: &[u8]) -> Result<Option<(SlotRawBody, usize)>, SlotRenderError> {
    if in_ssr_render() {
      return Err(SlotRenderError::Reentrant);
    }
    let Some(providers) = read(&self.state.slots_snapshot).get(slot_name).cloned() else {
      return Ok(None);
    };
    let max_slot_bytes = self.state.max_rendered_slot_bytes.load(Ordering::Acquire);
    let req_payload = crate::encode_postcard(&(slot_name, props)).map_err(|e| SlotRenderError::Encode(e.to_string()))?;
    let mut first_err: Option<SlotRenderError> = None;
    for (source, slot) in providers.iter() {
      match source {
        StoredSlotSource::Text(text) => return Ok(Some((SlotRawBody::Text(truncate_utf8(text, max_slot_bytes).to_owned()), max_slot_bytes))),
        StoredSlotSource::Event(event_name) | StoredSlotSource::FragmentEvent(event_name) => {
          let Some(handle) = slot.as_ref().and_then(WasmPluginHandleSlot::get) else {
            continue;
          };
          let bytes = match IN_SSR_RENDER.scope(true, handle.call_service_bytes(SERVICE_SSR, event_name, &req_payload)).await {
            Ok(b) => b,
            Err(e) => {
              first_err.get_or_insert_with(|| SlotRenderError::Invocation(e.to_string()));
              continue;
            }
          };
          if matches!(source, StoredSlotSource::Event(_))
            && let Ok(text) = crate::decode_postcard::<String>(&bytes)
          {
            return Ok(Some((SlotRawBody::Text(truncate_string(text, max_slot_bytes)), max_slot_bytes)));
          }
          match Self::decode_fragment_body(&bytes, max_slot_bytes) {
            Ok(body) => return Ok(Some(body)),
            Err(err) => {
              first_err.get_or_insert(err);
            }
          }
        }
      }
    }
    match first_err {
      Some(err) => Err(err),
      None => Ok(None),
    }
  }
  pub async fn try_render_slot(&self, slot_name: &str, props: &[u8]) -> Result<Option<String>, SlotRenderError> {
    match self.render_slot_raw(slot_name, props).await? {
      None => Ok(None),
      Some((SlotRawBody::Text(text), max_bytes)) => Ok(Some(escape_text_bounded(&text, max_bytes))),
      Some((SlotRawBody::Nodes(nodes), max_bytes)) => {
        render_validated_slot_nodes(nodes, max_bytes).map(Some).ok_or_else(|| SlotRenderError::Render("slot HTML render exceeded size or depth limit".to_owned()))
      }
    }
  }
  pub async fn render_slot(&self, slot_name: &str, props: &[u8]) -> Option<String> {
    self.try_render_slot(slot_name, props).await.ok().flatten()
  }
}
