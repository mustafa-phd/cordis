use crate::wire::services::ssr::{
  FragmentBody as SsrFragmentBody, HeadElement as SsrHeadElement, HtmlNode as SsrHtmlNode, RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest,
  RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse, RenderTemplateRequest, SlotProviderSource, UnregisterHeadHookRequest, UnregisterHeadHookResponse,
  UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
};
#[cfg(feature = "bridge-template")]
use crate::wire::services::ssr::{RegisterTemplateHelperRequest, RegisterTemplateHelperResponse, RenderTemplateResponse, UnregisterTemplateHelperResponse};
use crate::{WasmPluginHandleSlot, WasmRpcService};
use crate::{bridges::encode_rpc_bounded, wire::services::SERVICE_SSR};
use cordis_core::lock::{lock, read, write};
use cordis_ssr::{Html, IntoHtml, RenderOptions, escape_text, render_to_string_with_options};
use std::{
  collections::{BTreeSet, HashMap},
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
const MAX_HELPER_NAME_LEN: usize = 128;
#[cfg(feature = "bridge-template")]
const HELPER_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
tokio::task_local! {
  static IN_SSR_RENDER: bool;
}
fn in_ssr_render() -> bool {
  IN_SSR_RENDER.try_with(|&active| active).unwrap_or(false)
}
#[cfg(feature = "bridge-template")]
thread_local! {
  static IN_TEMPLATE_HELPER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
  static BLOCKING_RENDER_CTX: std::cell::RefCell<Option<Option<crate::runtime::ActivePluginStack>>> = const { std::cell::RefCell::new(None) };
}
#[cfg(feature = "bridge-template")]
struct BlockingRenderGuard {
  prev: Option<Option<crate::runtime::ActivePluginStack>>,
}
#[cfg(feature = "bridge-template")]
impl BlockingRenderGuard {
  fn enter(stack: Option<crate::runtime::ActivePluginStack>) -> Self {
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
struct HelperReentryGuard;
#[cfg(feature = "bridge-template")]
impl HelperReentryGuard {
  fn enter() -> Result<Self, String> {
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
enum SlotRawBody {
  Text(String),
  Nodes(Vec<SsrHtmlNode>),
  Error(String),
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
enum StoredSlotSource {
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
type SlotSnapshotMap = HashMap<Arc<str>, Arc<[SlotProviderSnap]>>;
type HeadHookDedupKey = (Option<u64>, i32, Arc<str>);
type SlotProviderDedupKey = (Option<u64>, i32, Arc<str>, StoredSlotSource);
#[cfg(feature = "bridge-template")]
type TemplateHelperScopeKey = (usize, Option<Arc<str>>, Arc<str>);
#[cfg(feature = "bridge-template")]
type TemplateHelperDedupKey = (Option<u64>, TemplateHelperScopeKey, Arc<str>);
#[cfg(feature = "bridge-template")]
fn template_service_id(svc: &cordis_core::Scoped<cordis_template::TemplateService>) -> usize {
  std::ptr::from_ref::<cordis_template::TemplateService>(&**svc).addr()
}
struct HeadHookEntry {
  priority: i32,
  event_name: Arc<str>,
  handle_slot: Option<WasmPluginHandleSlot>,
  trusted: bool,
}
struct SlotProviderEntry {
  priority: i32,
  slot_name: Arc<str>,
  source: StoredSlotSource,
  handle_slot: Option<WasmPluginHandleSlot>,
}
#[cfg(feature = "bridge-template")]
struct TemplateHelperEntry {
  namespace: Option<Arc<str>>,
  helper_name: Arc<str>,
  event_name: Arc<str>,
  template_service: cordis_core::Scoped<cordis_template::TemplateService>,
}
struct SsrInner {
  head_hooks: super::OwnedBridgeTable<HeadHookEntry>,
  head_hook_dedup: HashMap<HeadHookDedupKey, u64>,
  head_order: BTreeSet<(i32, u64)>,
  slot_providers: super::OwnedBridgeTable<SlotProviderEntry>,
  slot_provider_dedup: HashMap<SlotProviderDedupKey, u64>,
  slots_by_name: HashMap<Arc<str>, BTreeSet<(i32, u64)>>,
  #[cfg(feature = "bridge-template")]
  template_helpers: super::OwnedBridgeTable<TemplateHelperEntry>,
  #[cfg(feature = "bridge-template")]
  template_helper_dedup: HashMap<TemplateHelperDedupKey, u64>,
  #[cfg(feature = "bridge-template")]
  template_helpers_by_name: HashMap<TemplateHelperScopeKey, u64>,
  max_global_head_hooks: usize,
  max_global_slot_providers: usize,
  max_global_template_helpers: usize,
}
struct SsrState {
  inner: Mutex<SsrInner>,
  head_snapshot: RwLock<HeadSnapshot>,
  head_dirty: AtomicBool,
  slots_snapshot: RwLock<SlotSnapshotMap>,
  max_rendered_slot_bytes: AtomicUsize,
  head_hook_concurrency: AtomicUsize,
  next_id: AtomicU64,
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
  state: Arc<SsrState>,
}
impl SsrInner {
  fn new() -> Self {
    Self {
      head_hooks: super::OwnedBridgeTable::default(),
      head_hook_dedup: HashMap::new(),
      head_order: BTreeSet::new(),
      slot_providers: super::OwnedBridgeTable::default(),
      slot_provider_dedup: HashMap::new(),
      slots_by_name: HashMap::new(),
      #[cfg(feature = "bridge-template")]
      template_helpers: super::OwnedBridgeTable::default(),
      #[cfg(feature = "bridge-template")]
      template_helper_dedup: HashMap::new(),
      #[cfg(feature = "bridge-template")]
      template_helpers_by_name: HashMap::new(),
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
  fn insert_head_hook(&mut self, state: &SsrState, id: u64, owner: Option<u64>, entry: HeadHookEntry) {
    self.head_hook_dedup.entry((owner, entry.priority, Arc::clone(&entry.event_name))).or_insert(id);
    self.head_order.insert((entry.priority, id));
    self.head_hooks.insert(id, owner, entry);
    state.head_hook_count.store(self.head_hooks.len(), Ordering::Release);
    state.head_dirty.store(true, Ordering::Release);
  }
  fn remove_head_hook(&mut self, state: &SsrState, id: u64) -> Option<super::OwnedBridgeEntry<HeadHookEntry>> {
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
  fn insert_slot_provider(&mut self, state: &SsrState, id: u64, owner: Option<u64>, entry: SlotProviderEntry) {
    let slot_name = Arc::clone(&entry.slot_name);
    self.slot_provider_dedup.entry((owner, entry.priority, Arc::clone(&slot_name), entry.source.clone())).or_insert(id);
    self.slots_by_name.entry(Arc::clone(&slot_name)).or_default().insert((entry.priority, id));
    self.slot_providers.insert(id, owner, entry);
    state.slot_provider_count.store(self.slot_providers.len(), Ordering::Release);
    self.update_slot_snapshot(state, &slot_name);
  }
  fn remove_slot_provider(&mut self, state: &SsrState, id: u64) -> Option<super::OwnedBridgeEntry<SlotProviderEntry>> {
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
  fn insert_template_helper(&mut self, state: &SsrState, id: u64, owner: Option<u64>, entry: TemplateHelperEntry) {
    let scope_key = (template_service_id(&entry.template_service), entry.namespace.clone(), Arc::clone(&entry.helper_name));
    self.template_helper_dedup.entry((owner, scope_key.clone(), Arc::clone(&entry.event_name))).or_insert(id);
    self.template_helpers_by_name.insert(scope_key, id);
    self.template_helpers.insert(id, owner, entry);
    state.template_helper_count.store(self.template_helpers.len(), Ordering::Release);
  }
  #[cfg(feature = "bridge-template")]
  fn remove_template_helper(&mut self, state: &SsrState, id: u64) -> Option<super::OwnedBridgeEntry<TemplateHelperEntry>> {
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
impl SsrBridge {
  pub fn new() -> Self {
    Self {
      state: Arc::new(SsrState {
        inner: Mutex::new(SsrInner::new()),
        head_snapshot: RwLock::new(Arc::from([])),
        head_dirty: AtomicBool::new(false),
        slots_snapshot: RwLock::new(HashMap::new()),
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
  pub fn with_max_global_head_hooks(self, max: usize) -> Self {
    lock(&self.state.inner).max_global_head_hooks = max;
    self
  }
  pub fn with_max_global_slot_providers(self, max: usize) -> Self {
    lock(&self.state.inner).max_global_slot_providers = max;
    self
  }
  pub fn with_max_global_template_helpers(self, max: usize) -> Self {
    lock(&self.state.inner).max_global_template_helpers = max;
    self
  }
  pub fn with_max_rendered_slot_bytes(self, max: usize) -> Self {
    self.state.max_rendered_slot_bytes.store(max, Ordering::Release);
    self
  }
  pub fn with_head_hook_concurrency(self, concurrency: usize) -> Self {
    self.state.head_hook_concurrency.store(concurrency.max(1), Ordering::Release);
    self
  }
  pub fn head_hook_count(&self) -> usize {
    self.state.head_hook_count.load(Ordering::Acquire)
  }
  pub fn slot_provider_count(&self) -> usize {
    self.state.slot_provider_count.load(Ordering::Acquire)
  }
  pub fn template_helper_count(&self) -> usize {
    self.state.template_helper_count.load(Ordering::Acquire)
  }
  pub fn has_slot_provider(&self, slot_name: &str) -> bool {
    read(&self.state.slots_snapshot).get(slot_name).is_some_and(|providers| !providers.is_empty())
  }
  pub fn to_ssr_head_element(el: &SsrHeadElement) -> cordis_ssr::HeadElement {
    el.clone()
  }
  pub fn render_head_elements(elements: &[SsrHeadElement]) -> String {
    cordis_ssr::render_head_elements(elements)
  }
  pub async fn collect_head_elements(&self, path: &str, title: &str) -> Vec<SsrHeadElement> {
    use futures_util::StreamExt as _;
    if in_ssr_render() {
      return Vec::new();
    }
    let head_hooks = self.load_head_snapshot();
    if head_hooks.is_empty() {
      return Vec::new();
    }
    let Ok(payload) = crate::encode_postcard(&(path, title)) else {
      return Vec::new();
    };
    let (max_elements, max_bytes, concurrency) = (MAX_COLLECTED_HEAD_ELEMENTS, MAX_COLLECTED_HEAD_BYTES, self.state.head_hook_concurrency.load(Ordering::Acquire).max(1));
    let (mut out, mut total_bytes) = (Vec::new(), 0usize);
    let payload: Arc<[u8]> = payload.into();
    let active: Vec<(Arc<str>, crate::WasmPluginHandle, bool)> = head_hooks.iter().filter_map(|(ev, slot, trusted)| slot.get().map(|handle| (Arc::clone(ev), handle, *trusted))).collect();
    IN_SSR_RENDER
      .scope(true, async {
        let mut stream = futures_util::stream::iter(active)
          .map(|(ev, handle, trusted)| {
            let payload = Arc::clone(&payload);
            async move {
              let res = handle.call_service_bytes(SERVICE_SSR, &ev, &payload).await.and_then(|bytes| crate::decode_postcard::<Vec<SsrHeadElement>>(&bytes));
              (trusted, res)
            }
          })
          .buffered(concurrency);
        'outer: while let Some((trusted, res)) = stream.next().await {
          if out.len() >= max_elements || total_bytes >= max_bytes {
            break;
          }
          if let Ok(els) = res {
            for el in els {
              if !trusted && !cordis_ssr::is_safe_head_element(&el) {
                continue;
              }
              if out.len() >= max_elements {
                break 'outer;
              }
              let next_bytes = total_bytes.saturating_add(el.byte_len());
              if next_bytes > max_bytes {
                break 'outer;
              }
              total_bytes = next_bytes;
              out.push(el);
            }
          }
        }
      })
      .await;
    out
  }
  fn decode_fragment_body(bytes: &[u8], max_slot_bytes: usize) -> Option<(SlotRawBody, usize)> {
    match crate::decode_postcard::<SsrFragmentBody>(bytes) {
      Ok(SsrFragmentBody::Text(text)) => Some((SlotRawBody::Text(truncate_string(text, max_slot_bytes)), max_slot_bytes)),
      Ok(SsrFragmentBody::Nodes(nodes)) => validate_slot_nodes(&nodes, MAX_SLOT_HTML_DEPTH, MAX_SLOT_HTML_NODES).ok().map(|()| (SlotRawBody::Nodes(nodes), max_slot_bytes)),
      Ok(SsrFragmentBody::Error(err)) => Some((SlotRawBody::Error(truncate_string(err, max_slot_bytes)), max_slot_bytes)),
      Err(_) => None,
    }
  }
  async fn render_slot_raw(&self, slot_name: &str, props: &[u8]) -> Option<(SlotRawBody, usize)> {
    if in_ssr_render() {
      return None;
    }
    let providers = read(&self.state.slots_snapshot).get(slot_name).cloned()?;
    let max_slot_bytes = self.state.max_rendered_slot_bytes.load(Ordering::Acquire);
    let req_payload = crate::encode_postcard(&(slot_name, props)).ok()?;
    for (source, slot) in providers.iter() {
      match source {
        StoredSlotSource::Text(text) => return Some((SlotRawBody::Text(truncate_utf8(text, max_slot_bytes).to_owned()), max_slot_bytes)),
        StoredSlotSource::Event(event_name) | StoredSlotSource::FragmentEvent(event_name) => {
          let Some(handle) = slot.as_ref().and_then(|s| s.get()) else {
            continue;
          };
          let Ok(bytes) = IN_SSR_RENDER.scope(true, handle.call_service_bytes(SERVICE_SSR, event_name, &req_payload)).await else {
            continue;
          };
          if matches!(source, StoredSlotSource::Event(_))
            && let Ok(text) = crate::decode_postcard::<String>(&bytes)
          {
            return Some((SlotRawBody::Text(truncate_string(text, max_slot_bytes)), max_slot_bytes));
          }
          if let Some(decoded) = Self::decode_fragment_body(&bytes, max_slot_bytes) {
            return Some(decoded);
          }
        }
      }
    }
    None
  }
  pub async fn render_slot(&self, slot_name: &str, props: &[u8]) -> Option<String> {
    match self.render_slot_raw(slot_name, props).await? {
      (SlotRawBody::Text(text), max_bytes) => Some(escape_text_bounded(&text, max_bytes)),
      (SlotRawBody::Nodes(nodes), max_bytes) => render_validated_slot_nodes(nodes, max_bytes),
      (SlotRawBody::Error(_), _) => None,
    }
  }
}
fn check_ssr_quota<T>(table: &super::OwnedBridgeTable<T>, owner: Option<u64>, global_max: usize, plugin_max: usize, kind: &str) -> Result<(), String> {
  if table.len() >= global_max {
    return Err(format!("global {kind} limit exceeded (max {global_max})"));
  }
  if table.count(owner) >= plugin_max {
    return Err(format!("{kind} limit exceeded (max {plugin_max})"));
  }
  Ok(())
}
struct SsrEntryOps<T, Resp> {
  plugin_max: usize,
  label: &'static str,
  kind: &'static str,
  table_ref: fn(&mut SsrInner) -> &mut super::OwnedBridgeTable<T>,
  global_max: fn(&SsrInner) -> usize,
  insert: fn(&mut SsrInner, &SsrState, u64, Option<u64>, T),
  remove: fn(&mut SsrInner, &SsrState, u64) -> Option<super::OwnedBridgeEntry<T>>,
  build_resp: fn(u64) -> Resp,
}
fn register_ssr_entry<T: 'static, Resp: serde::Serialize>(
  bridge: &SsrBridge, caller: &crate::WasmRpcCallerContext, max_bytes: usize, ops: SsrEntryOps<T, Resp>, find_dedup: impl FnOnce(&SsrInner) -> Option<u64>,
  build_entry: impl FnOnce(&SsrInner) -> Result<T, String>,
) -> Result<Vec<u8>, String> {
  let (id, encoded) = {
    let mut g = lock(&bridge.state.inner);
    if caller.is_reapply()
      && let Some(existing_id) = find_dedup(&g)
    {
      drop(g);
      return encode_rpc_bounded(&(ops.build_resp)(existing_id), max_bytes);
    }
    let gmax = (ops.global_max)(&g);
    check_ssr_quota((ops.table_ref)(&mut g), caller.owner_id(), gmax, ops.plugin_max, ops.kind)?;
    let id = bridge.state.next_id.fetch_add(1, Ordering::Relaxed);
    let encoded = encode_rpc_bounded(&(ops.build_resp)(id), max_bytes)?;
    let entry = build_entry(&g)?;
    (ops.insert)(&mut g, &bridge.state, id, caller.owner_id(), entry);
    (id, encoded)
  };
  let cleanup_state = Arc::clone(&bridge.state);
  let remove = ops.remove;
  super::register_bridge_cleanup(
    super::BridgeCleanupTarget { ctx: caller.ctx(), state: &bridge.state, id, label: ops.label, kind: ops.kind },
    ops.table_ref,
    move |g, id| remove(g, &cleanup_state, id),
    |_| {},
  )?;
  Ok(encoded)
}
#[cfg(feature = "bridge-template")]
fn validate_helper_name(name: &str) -> Result<(), String> {
  let bytes = name.as_bytes();
  let valid = !bytes.is_empty()
    && bytes.len() <= MAX_HELPER_NAME_LEN
    && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
    && bytes[1..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    && !matches!(name, "true" | "false" | "null" | "props");
  if valid { Ok(()) } else { Err(format!("invalid template helper name `{name}`")) }
}
#[cfg(feature = "bridge-template")]
fn validate_helper_event_name(name: &str) -> Result<(), String> {
  let valid = !name.is_empty() && name.len() <= MAX_HELPER_NAME_LEN && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':'));
  if valid { Ok(()) } else { Err(format!("invalid template helper event `{name}`")) }
}
#[cfg(feature = "bridge-template")]
fn require_template_helper_access(caller: &crate::WasmRpcCallerContext) -> Result<(cordis_core::Scoped<cordis_template::TemplateService>, Option<Arc<str>>), String> {
  caller.check_inject_capability(cordis_template::TEMPLATE_SERVICE_NAME)?;
  let svc = caller.ctx().and_then(|c| c.get_service::<cordis_template::TemplateService>()).ok_or_else(|| "template service is not registered".to_owned())?;
  if caller.is_host() {
    return Ok((svc, None));
  }
  let ns = svc.resolve_intercept().namespace.as_deref().and_then(cordis_template::TemplateService::normalize_namespace).ok_or_else(|| "TEMPLATE_NOT_FOUND".to_owned())?;
  Ok((svc, Some(Arc::from(ns))))
}
#[cfg(feature = "bridge-template")]
fn register_template_helper_entry(bridge: &SsrBridge, caller: &crate::WasmRpcCallerContext, max_bytes: usize, req: RegisterTemplateHelperRequest) -> Result<Vec<u8>, String> {
  validate_helper_name(&req.helper_name)?;
  validate_helper_event_name(&req.event_name)?;
  let (svc, namespace) = require_template_helper_access(caller)?;
  let handle_slot = caller.plugin_handle().cloned().ok_or_else(|| "template helper requires a WASM plugin handle".to_owned())?;
  let (helper_name, event_name) = (Arc::<str>::from(req.helper_name), Arc::<str>::from(req.event_name));
  let scope_key = (template_service_id(&svc), namespace.clone(), Arc::clone(&helper_name));
  register_ssr_entry(
    bridge,
    caller,
    max_bytes,
    SsrEntryOps {
      plugin_max: caller.max_template_helpers_per_plugin(),
      label: "ssr:template-helper",
      kind: "template helper",
      table_ref: |g| &mut g.template_helpers,
      global_max: |g| g.max_global_template_helpers,
      insert: SsrInner::insert_template_helper,
      remove: SsrInner::remove_template_helper,
      build_resp: |helper_id| RegisterTemplateHelperResponse { helper_id },
    },
    |g| g.template_helper_dedup.get(&(caller.owner_id(), scope_key.clone(), Arc::clone(&event_name))).copied(),
    |g| {
      if g.template_helpers_by_name.contains_key(&scope_key) {
        return Err(format!("template helper `{helper_name}` is already registered"));
      }
      let rt_handle = tokio::runtime::Handle::current();
      let rt_thread_id = (rt_handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread).then(|| std::thread::current().id());
      let (ev_call, payload_limit) = (Arc::clone(&event_name), max_bytes.min(cordis_integrity::codec::DEFAULT_MAX_POSTCARD_BYTES));
      let handler = move |req_bytes: &[u8]| {
        if req_bytes.len() > payload_limit {
          return Err(format!("template helper request payload ({} bytes) exceeds maximum allowed ({payload_limit} bytes)", req_bytes.len()));
        }
        let _guard = HelperReentryGuard::enter()?;
        let handle = handle_slot.get().ok_or_else(|| "template helper plugin is no longer loaded".to_owned())?;
        let ev = Arc::clone(&ev_call);
        let tl_stack = BLOCKING_RENDER_CTX.with(|cell| cell.borrow().as_ref().and_then(Clone::clone));
        let inherited_stack = crate::runtime::current_active_plugin_stack().or(tl_stack);
        let outcome = match tokio::runtime::Handle::try_current() {
          Ok(cur) => {
            if rt_handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread && Some(std::thread::current().id()) == rt_thread_id {
              return Err("template helper cannot block on a current-thread Tokio runtime".to_owned());
            }
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            let req_owned = req_bytes.to_vec();
            drop(rt_handle.spawn(async move {
              let res = tokio::time::timeout(
                HELPER_CALL_TIMEOUT,
                crate::runtime::with_inherited_plugin_stack(inherited_stack, IN_SSR_RENDER.scope(true, handle.call_service_bytes(SERVICE_SSR, &ev, &req_owned))),
              )
              .await;
              let _ = tx.send(res);
            }));
            let recv_res = if cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread { tokio::task::block_in_place(|| rx.recv()) } else { rx.recv() };
            recv_res.map_err(|_| "template helper execution task cancelled".to_owned())?
          }
          Err(_) => rt_handle.block_on(tokio::time::timeout(
            HELPER_CALL_TIMEOUT,
            crate::runtime::with_inherited_plugin_stack(inherited_stack, IN_SSR_RENDER.scope(true, handle.call_service_bytes(SERVICE_SSR, &ev, req_bytes))),
          )),
        };
        let resp = outcome.map_err(|_| "template helper call timed out".to_owned())?.map_err(|e| e.to_string())?;
        if resp.len() > payload_limit {
          return Err(format!("template helper response payload ({} bytes) exceeds maximum allowed ({payload_limit} bytes)", resp.len()));
        }
        Ok(resp)
      };
      match namespace.as_deref() {
        Some(ns) => svc.try_register_scoped_postcard_host_fn(ns, helper_name.as_ref(), payload_limit, handler)?,
        None => svc.try_register_postcard_host_fn(helper_name.as_ref(), payload_limit, handler)?,
      }
      Ok(TemplateHelperEntry { namespace: namespace.clone(), helper_name: Arc::clone(&helper_name), event_name: Arc::clone(&event_name), template_service: svc })
    },
  )
}
#[cfg(feature = "bridge-template")]
fn redact_props_decode_err(err: cordis_integrity::codec::PostcardDecodeError) -> &'static str {
  match err {
    cordis_integrity::codec::PostcardDecodeError::Postcard(_) => "template props decode error",
    cordis_integrity::codec::PostcardDecodeError::TrailingBytes { .. } => "template props trailing bytes rejected",
    cordis_integrity::codec::PostcardDecodeError::PayloadTooLarge { .. } => "template props payload too large",
    cordis_integrity::codec::PostcardDecodeError::DepthExceeded { .. } => "template props nesting depth exceeded",
  }
}
pub fn ssr_rpc_service(bridge: SsrBridge) -> WasmRpcService {
  WasmRpcService::new_with_context(SERVICE_SSR, move |caller, method, payload| {
    let (bridge, caller, method) = (bridge.clone(), caller.clone(), method.to_owned());
    Box::pin(async move {
      let max_bytes = caller.max_payload_bytes();
      rpc_dispatch! {
        "ssr", method.as_str(), payload, max_bytes;
        "register_head_hook" (req: RegisterHeadHookRequest) => {
          let event_name: Arc<str> = Arc::from(req.event_name);
          register_ssr_entry(
            &bridge,
            &caller,
            max_bytes,
            SsrEntryOps {
              plugin_max: caller.max_head_hooks_per_plugin(),
              label: "ssr:head-hook",
              kind: "head hook",
              table_ref: |g| &mut g.head_hooks,
              global_max: |g| g.max_global_head_hooks,
              insert: SsrInner::insert_head_hook,
              remove: SsrInner::remove_head_hook,
              build_resp: |hook_id| RegisterHeadHookResponse { hook_id },
            },
            |g| g.head_hook_dedup.get(&(caller.owner_id(), req.priority, Arc::clone(&event_name))).copied(),
            |_| Ok(HeadHookEntry { priority: req.priority, event_name: Arc::clone(&event_name), handle_slot: caller.plugin_handle().cloned(), trusted: caller.is_trusted() }),
          )
        },
        "unregister_head_hook" (req: UnregisterHeadHookRequest) -> {
          let state = Arc::clone(&bridge.state);
          Ok::<_, String>(UnregisterHeadHookResponse {
            removed: super::remove_owned_entry(&bridge.state, req.hook_id, &caller, |g| &g.head_hooks, move |g, id| SsrInner::remove_head_hook(g, &state, id), |_| {}),
          })
        },
        "register_slot_provider" (req: RegisterSlotProviderRequest) => {
          let max_slot_bytes = bridge.state.max_rendered_slot_bytes.load(Ordering::Acquire).min(max_bytes);
          if let SlotProviderSource::Text(ref text) = req.source && text.len() > max_slot_bytes {
            return Err(format!("slot provider text payload ({} bytes) exceeds maximum allowed ({max_slot_bytes} bytes)", text.len()));
          }
          let (slot_name, source) = (Arc::<str>::from(req.slot_name), StoredSlotSource::from(req.source));
          register_ssr_entry(
            &bridge,
            &caller,
            max_bytes,
            SsrEntryOps {
              plugin_max: caller.max_slot_providers_per_plugin(),
              label: "ssr:slot-provider",
              kind: "slot provider",
              table_ref: |g| &mut g.slot_providers,
              global_max: |g| g.max_global_slot_providers,
              insert: SsrInner::insert_slot_provider,
              remove: SsrInner::remove_slot_provider,
              build_resp: |slot_id| RegisterSlotProviderResponse { slot_id },
            },
            |g| g.slot_provider_dedup.get(&(caller.owner_id(), req.priority, Arc::clone(&slot_name), source.clone())).copied(),
            |_| Ok(SlotProviderEntry { priority: req.priority, slot_name: Arc::clone(&slot_name), source: source.clone(), handle_slot: caller.plugin_handle().cloned() }),
          )
        },
        "unregister_slot_provider" (req: UnregisterSlotProviderRequest) -> {
          let state = Arc::clone(&bridge.state);
          Ok::<_, String>(UnregisterSlotProviderResponse {
            removed: super::remove_owned_entry(&bridge.state, req.slot_id, &caller, |g| &g.slot_providers, move |g, id| SsrInner::remove_slot_provider(g, &state, id), |_| {}),
          })
        },
        "register_template_helper" (req: crate::wire::services::ssr::RegisterTemplateHelperRequest) => {
          #[cfg(feature = "bridge-template")]
          { register_template_helper_entry(&bridge, &caller, max_bytes, req) }
          #[cfg(not(feature = "bridge-template"))]
          { let _ = req; Err("template helpers are not enabled in this build".into()) }
        },
        "unregister_template_helper" (req: crate::wire::services::ssr::UnregisterTemplateHelperRequest) => {
          #[cfg(feature = "bridge-template")]
          {
            let _ = require_template_helper_access(&caller)?;
            let state = Arc::clone(&bridge.state);
            let removed = super::remove_owned_entry(
              &bridge.state,
              req.helper_id,
              &caller,
              |g| &g.template_helpers,
              move |g, id| SsrInner::remove_template_helper(g, &state, id),
              |_| {},
            );
            encode_rpc_bounded(&UnregisterTemplateHelperResponse { removed }, max_bytes)
          }
          #[cfg(not(feature = "bridge-template"))]
          { let _ = req; Err("template helpers are not enabled in this build".into()) }
        },
        "render_fragment" (req: RenderFragmentRequest) => {
          if in_ssr_render() { return Err("re-entrant SSR render_fragment call is forbidden".to_owned()); }
          let (slot_res, head) = futures_util::future::join(bridge.render_slot_raw(&req.fragment, &req.props), bridge.collect_head_elements(&req.path, &req.fragment)).await;
          let body = match slot_res {
            None => SsrFragmentBody::Text(req.path.clone()),
            Some((SlotRawBody::Text(text), _)) => SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text(text)]),
            Some((SlotRawBody::Nodes(nodes), _)) => SsrFragmentBody::Nodes(nodes),
            Some((SlotRawBody::Error(err), _)) => SsrFragmentBody::Error(err),
          };
          encode_rpc_bounded(&RenderFragmentResponse { head, body }, max_bytes)
        },
        "render_template" (req: RenderTemplateRequest) => {
          if in_ssr_render() { return Err("re-entrant SSR render_template call is forbidden".to_owned()); }
          #[cfg(feature = "bridge-template")]
          {
            caller.check_inject_capability(cordis_template::TEMPLATE_SERVICE_NAME)?;
            let svc = caller.ctx().and_then(|c| c.get_service::<cordis_template::TemplateService>()).ok_or_else(|| "template service is not registered".to_owned())?;
            if !caller.is_host() && svc.resolve_intercept().namespace.is_none() { return Err("TEMPLATE_NOT_FOUND".to_owned()); }
            let props_limit = max_bytes.min(cordis_integrity::codec::DEFAULT_MAX_POSTCARD_BYTES);
            let props = if req.props.is_empty() {
              HashMap::new()
            } else {
              cordis_integrity::codec::decode_postcard_with_limits::<HashMap<String, cordis_template::TemplateValue>>(&req.props, props_limit, crate::wire::codec::DEFAULT_MAX_WIRE_DEPTH)
                .map_err(|e| redact_props_decode_err(e).to_owned())?
            };
            struct CancelOnDrop(Arc<AtomicBool>);
            impl Drop for CancelOnDrop { fn drop(&mut self) { self.0.store(true, Ordering::Release) } }
            let render_timeout = svc.render_timeout().unwrap_or(std::time::Duration::from_secs(5));
            let permit = svc.acquire_render_permit().await.map_err(|e| e.redacted_message().to_owned())?;
            let cancel = Arc::new(AtomicBool::new(false));
            let _cancel_guard = CancelOnDrop(Arc::clone(&cancel));
            let caller_stack = crate::runtime::current_active_plugin_stack();
            let tpl_req = cordis_template::TemplateRequest { path: req.template_id, props };
            let rendered = tokio::time::timeout(
              render_timeout,
              cordis_template::TemplateService::render_scoped_with_permit_and_cancel_with_scope(&svc, caller.ctx(), tpl_req, permit, Arc::clone(&cancel), move || {
                BlockingRenderGuard::enter(caller_stack)
              }),
            )
              .await
              .map_err(|_| cordis_template::VmErrorKind::Cancelled.redacted_label().to_owned())?
              .map_err(|e| e.redacted_message().to_owned())?;
            encode_rpc_bounded(&RenderTemplateResponse { html: rendered.html, nonce: rendered.nonce }, max_bytes)
          }
          #[cfg(not(feature = "bridge-template"))]
          { let _ = req; Err("template rendering is not enabled in this build".into()) }
        }
      }
    })
  })
}
