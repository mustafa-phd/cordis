#[cfg(feature = "bridge-template")]
use crate::wire::services::ssr::RenderTemplateResponse;
use crate::wire::services::ssr::{
  FragmentBody as SsrFragmentBody, HeadElement as SsrHeadElement, HtmlNode as SsrHtmlNode, RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest,
  RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse, RenderTemplateRequest, SlotProviderSource, UnregisterHeadHookRequest, UnregisterHeadHookResponse,
  UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
};
use crate::{WasmPluginHandleSlot, WasmRpcService};
use crate::{bridges::encode_rpc_bounded, wire::services::SERVICE_SSR};
use cordis_core::lock::{lock, read, write};
use cordis_ssr::escape_text;
use std::{
  collections::{BTreeSet, HashMap},
  sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  sync::{Arc, Mutex, RwLock},
};
consts! {
  pub const MAX_GLOBAL_HEAD_HOOKS: usize = 512; pub const MAX_GLOBAL_SLOT_PROVIDERS: usize = 512; pub const MAX_COLLECTED_HEAD_ELEMENTS: usize = 256;
  pub const MAX_COLLECTED_HEAD_BYTES: usize = 256 * 1024; pub const MAX_RENDERED_SLOT_BYTES: usize = 256 * 1024;
}
tokio::task_local! {
  static IN_SSR_RENDER: bool;
}
methods! { fn in_ssr_render() -> bool => IN_SSR_RENDER.try_with(|&active| active).unwrap_or(false); }
methods! { fn truncate_utf8(s: &str, max_bytes: usize) -> &str => if s.len() <= max_bytes { s } else { &s[..s.floor_char_boundary(max_bytes)] }; }
fn escape_text_bounded(raw: &str, max_bytes: usize) -> String {
  let escaped = escape_text(raw);
  bail_if!(escaped.len() <= max_bytes, escaped.into_owned());
  let mut out = String::with_capacity(max_bytes);
  let mut buf = [0u8; 4];
  for ch in raw.chars() {
    let piece = escape_text(ch.encode_utf8(&mut buf));
    when!(out.len().saturating_add(piece.len()) > max_bytes => break);
    out.push_str(&piece);
  }
  out
}
#[derive(Clone, PartialEq, Eq, Hash)]
enum StoredSlotSource {
  Text(Arc<str>),
  Event(Arc<str>),
}
impl From<SlotProviderSource> for StoredSlotSource {
  fn from(src: SlotProviderSource) -> Self {
    match src {
      SlotProviderSource::Text(s) => Self::Text(Arc::from(s)),
      SlotProviderSource::Event(s) => Self::Event(Arc::from(s)),
    }
  }
}
def_struct! { struct HeadHookEntry { priority: i32, event_name: Arc<str>, handle_slot: Option<WasmPluginHandleSlot>, trusted: bool, } }
def_struct! { struct SlotProviderEntry { priority: i32, slot_name: Arc<str>, source: StoredSlotSource, handle_slot: Option<WasmPluginHandleSlot>, } }
pub const DEFAULT_HEAD_HOOK_CONCURRENCY: usize = 16;
type HeadHookSnap = (Arc<str>, WasmPluginHandleSlot, bool);
type SlotProviderSnap = (StoredSlotSource, Option<WasmPluginHandleSlot>);
type HeadSnapshot = Arc<[HeadHookSnap]>;
type SlotSnapshotMap = HashMap<Arc<str>, Arc<[SlotProviderSnap]>>;
type HeadHookDedupKey = (Option<u64>, i32, Arc<str>);
type SlotProviderDedupKey = (Option<u64>, i32, Arc<str>, StoredSlotSource);
def_struct! {
  struct SsrInner {
    head_hooks: super::OwnedBridgeTable<HeadHookEntry>, head_hook_dedup: HashMap<HeadHookDedupKey, u64>, head_order: BTreeSet<(i32, u64)>,
    slot_providers: super::OwnedBridgeTable<SlotProviderEntry>, slot_provider_dedup: HashMap<SlotProviderDedupKey, u64>, slots_by_name: HashMap<Arc<str>, BTreeSet<(i32, u64)>>,
    max_global_head_hooks: usize, max_global_slot_providers: usize, head_snapshot: Arc<RwLock<HeadSnapshot>>, head_dirty: Arc<AtomicBool>, slots_snapshot: Arc<RwLock<SlotSnapshotMap>>,
    head_hook_count: Arc<AtomicUsize>, slot_provider_count: Arc<AtomicUsize>,
  }
}
impl SsrInner {
  fn new(
    head_snapshot: Arc<RwLock<HeadSnapshot>>, head_dirty: Arc<AtomicBool>, slots_snapshot: Arc<RwLock<SlotSnapshotMap>>, head_hook_count: Arc<AtomicUsize>, slot_provider_count: Arc<AtomicUsize>,
  ) -> Self {
    Self {
      head_hooks: super::OwnedBridgeTable::default(),
      head_hook_dedup: HashMap::new(),
      head_order: BTreeSet::new(),
      slot_providers: super::OwnedBridgeTable::default(),
      slot_provider_dedup: HashMap::new(),
      slots_by_name: HashMap::new(),
      max_global_head_hooks: MAX_GLOBAL_HEAD_HOOKS,
      max_global_slot_providers: MAX_GLOBAL_SLOT_PROVIDERS,
      head_snapshot,
      head_dirty,
      slots_snapshot,
      head_hook_count,
      slot_provider_count,
    }
  }
  fn publish_head_snapshot(&self) -> HeadSnapshot {
    let head_hooks: HeadSnapshot = self
      .head_order
      .iter()
      .filter_map(|&(_, id)| {
        let h = self.head_hooks.get(id)?;
        h.handle_slot.clone().map(|s| (Arc::clone(&h.event_name), s, h.trusted))
      })
      .collect();
    *write(&self.head_snapshot) = Arc::clone(&head_hooks);
    self.head_dirty.store(false, Ordering::Release);
    head_hooks
  }
  fn update_slot_snapshot(&self, slot_name: &Arc<str>) {
    let mut snap = write(&self.slots_snapshot);
    if let Some(order) = self.slots_by_name.get(slot_name) {
      let providers: Arc<[SlotProviderSnap]> = order
        .iter()
        .filter_map(|&(_, id)| {
          let p = self.slot_providers.get(id)?;
          Some((p.source.clone(), p.handle_slot.clone()))
        })
        .collect();
      snap.insert(Arc::clone(slot_name), providers);
    } else {
      snap.remove(slot_name);
    }
  }
  fn insert_head_hook(&mut self, id: u64, owner: Option<u64>, entry: HeadHookEntry) {
    self.head_hook_dedup.entry((owner, entry.priority, Arc::clone(&entry.event_name))).or_insert(id);
    self.head_order.insert((entry.priority, id));
    self.head_hooks.insert(id, owner, entry);
    self.head_hook_count.store(self.head_hooks.len(), Ordering::Release);
    self.head_dirty.store(true, Ordering::Release);
  }
  fn remove_head_hook(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<HeadHookEntry>> {
    let entry = self.head_hooks.remove(id)?;
    let key = (entry.owner, entry.value.priority, Arc::clone(&entry.value.event_name));
    when!(self.head_hook_dedup.get(&key) == Some(&id) => self.head_hook_dedup.remove(&key));
    self.head_order.remove(&(entry.value.priority, id));
    self.head_hook_count.store(self.head_hooks.len(), Ordering::Release);
    self.head_dirty.store(true, Ordering::Release);
    Some(entry)
  }
  fn insert_slot_provider(&mut self, id: u64, owner: Option<u64>, entry: SlotProviderEntry) {
    let slot_name = Arc::clone(&entry.slot_name);
    self.slot_provider_dedup.entry((owner, entry.priority, Arc::clone(&slot_name), entry.source.clone())).or_insert(id);
    self.slots_by_name.entry(Arc::clone(&slot_name)).or_default().insert((entry.priority, id));
    self.slot_providers.insert(id, owner, entry);
    self.slot_provider_count.store(self.slot_providers.len(), Ordering::Release);
    self.update_slot_snapshot(&slot_name);
  }
  fn remove_slot_provider(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<SlotProviderEntry>> {
    let entry = self.slot_providers.remove(id)?;
    let key = (entry.owner, entry.value.priority, Arc::clone(&entry.value.slot_name), entry.value.source.clone());
    when!(self.slot_provider_dedup.get(&key) == Some(&id) => self.slot_provider_dedup.remove(&key));
    if let Some(set) = self.slots_by_name.get_mut(&entry.value.slot_name) {
      set.remove(&(entry.value.priority, id));
      when!(set.is_empty() => self.slots_by_name.remove(&entry.value.slot_name));
    }
    self.slot_provider_count.store(self.slot_providers.len(), Ordering::Release);
    self.update_slot_snapshot(&entry.value.slot_name);
    Some(entry)
  }
}
def_struct! {
  #[derive(Clone)] pub struct SsrBridge {
    inner: Arc<Mutex<SsrInner>>, head_snapshot: Arc<RwLock<HeadSnapshot>>, head_dirty: Arc<AtomicBool>, slots_snapshot: Arc<RwLock<SlotSnapshotMap>>, max_rendered_slot_bytes: Arc<AtomicUsize>,
    head_hook_concurrency: Arc<AtomicUsize>, next_id: Arc<AtomicU64>, head_hook_count: Arc<AtomicUsize>, slot_provider_count: Arc<AtomicUsize>,
  }
}
impl_default!(SsrBridge => Self::new());
impl SsrBridge {
  pub fn new() -> Self {
    let head_snapshot: Arc<RwLock<HeadSnapshot>> = Arc::new(RwLock::new(Arc::from([])));
    let head_dirty = Arc::new(AtomicBool::new(false));
    let slots_snapshot: Arc<RwLock<SlotSnapshotMap>> = Arc::new(RwLock::new(HashMap::new()));
    let head_hook_count = Arc::new(AtomicUsize::new(0));
    let slot_provider_count = Arc::new(AtomicUsize::new(0));
    Self {
      inner: Arc::new(Mutex::new(SsrInner::new(Arc::clone(&head_snapshot), Arc::clone(&head_dirty), Arc::clone(&slots_snapshot), Arc::clone(&head_hook_count), Arc::clone(&slot_provider_count)))),
      head_snapshot,
      head_dirty,
      slots_snapshot,
      max_rendered_slot_bytes: Arc::new(AtomicUsize::new(MAX_RENDERED_SLOT_BYTES)),
      head_hook_concurrency: Arc::new(AtomicUsize::new(DEFAULT_HEAD_HOOK_CONCURRENCY)),
      next_id: Arc::new(AtomicU64::new(1)),
      head_hook_count,
      slot_provider_count,
    }
  }
  fn load_head_snapshot(&self) -> HeadSnapshot {
    bail_if!(!self.head_dirty.load(Ordering::Acquire), Arc::clone(&read(&self.head_snapshot)));
    let g = lock(&self.inner);
    if self.head_dirty.load(Ordering::Acquire) { g.publish_head_snapshot() } else { Arc::clone(&read(&self.head_snapshot)) }
  }
  methods! { pub fn with_max_global_head_hooks(self, max: usize) -> Self => { lock(&self.inner).max_global_head_hooks = max; self }; }
  methods! { pub fn with_max_global_slot_providers(self, max: usize) -> Self => { lock(&self.inner).max_global_slot_providers = max; self }; }
  methods! { pub fn with_max_rendered_slot_bytes(self, max: usize) -> Self => { self.max_rendered_slot_bytes.store(max, Ordering::Release); self }; }
  methods! { pub fn with_head_hook_concurrency(self, concurrency: usize) -> Self => { self.head_hook_concurrency.store(concurrency.max(1), Ordering::Release); self }; }
  methods! {
    pub fn head_hook_count(&self) -> usize => self.head_hook_count.load(Ordering::Acquire);
    pub fn slot_provider_count(&self) -> usize => self.slot_provider_count.load(Ordering::Acquire);
    pub fn has_slot_provider(&self, slot_name: &str) -> bool => read(&self.slots_snapshot).get(slot_name).is_some_and(|providers| !providers.is_empty());
  }
  methods! { pub fn to_ssr_head_element(el: &SsrHeadElement) -> cordis_ssr::HeadElement => el.clone(); }
  methods! { pub fn render_head_elements(elements: &[SsrHeadElement]) -> String => cordis_ssr::render_head_elements(elements); }
  pub async fn collect_head_elements(&self, path: &str, title: &str) -> Vec<SsrHeadElement> {
    use futures_util::StreamExt as _;
    bail_if!(in_ssr_render(), Vec::new());
    let head_hooks = self.load_head_snapshot();
    bail_if!(head_hooks.is_empty(), Vec::new());
    let_or!(Ok(payload) = crate::encode_postcard(&(path, title)) => return Vec::new());
    let (max_elements, max_bytes, concurrency) = (MAX_COLLECTED_HEAD_ELEMENTS, MAX_COLLECTED_HEAD_BYTES, self.head_hook_concurrency.load(Ordering::Acquire).max(1));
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
          when!(out.len() >= max_elements || total_bytes >= max_bytes => break);
          if let Ok(els) = res {
            for el in els {
              when!(!trusted && !cordis_ssr::is_safe_head_element(&el) => continue);
              when!(out.len() >= max_elements => break 'outer);
              let next_bytes = total_bytes.saturating_add(el.byte_len());
              when!(next_bytes > max_bytes => break 'outer);
              total_bytes = next_bytes;
              out.push(el);
            }
          }
        }
      })
      .await;
    out
  }
  async fn render_slot_raw(&self, slot_name: &str, props: &[u8]) -> Option<(String, usize)> {
    bail_if!(in_ssr_render(), None);
    let providers = read(&self.slots_snapshot).get(slot_name).cloned()?;
    let max_slot_bytes = self.max_rendered_slot_bytes.load(Ordering::Acquire);
    for (source, slot) in providers.iter() {
      match source {
        StoredSlotSource::Text(text) => return Some((truncate_utf8(text, max_slot_bytes).to_owned(), max_slot_bytes)),
        StoredSlotSource::Event(event_name) => {
          let_or!(Some(handle) = slot.as_ref().and_then(|s| s.get()) => continue);
          if let Ok(mut text) = IN_SSR_RENDER.scope(true, handle.call_service_typed::<(&str, &[u8]), String>(SERVICE_SSR, event_name, &(slot_name, props))).await {
            if text.len() > max_slot_bytes {
              let end = text.floor_char_boundary(max_slot_bytes);
              text.truncate(end);
            }
            return Some((text, max_slot_bytes));
          }
        }
      }
    }
    None
  }
  pub async fn render_slot(&self, slot_name: &str, props: &[u8]) -> Option<String> {
    self.render_slot_raw(slot_name, props).await.map(|(text, max_bytes)| escape_text_bounded(&text, max_bytes))
  }
}
fn check_ssr_quota<T>(table: &super::OwnedBridgeTable<T>, owner: Option<u64>, global_max: usize, plugin_max: usize, kind: &str) -> Result<(), String> {
  bail_if!(table.len() >= global_max, Err(format!("global {kind} limit exceeded (max {global_max})")));
  bail_if!(table.count(owner) >= plugin_max, Err(format!("{kind} limit exceeded (max {plugin_max})")));
  Ok(())
}
#[allow(clippy::too_many_arguments)]
fn register_ssr_entry<T: 'static, Resp: serde::Serialize>(
  bridge: &SsrBridge, caller: &crate::WasmRpcCallerContext, max_bytes: usize, label: &'static str, kind: &'static str, entry: T, find_dedup: impl FnOnce(&SsrInner, &T) -> Option<u64>,
  table_ref: impl Fn(&mut SsrInner) -> &mut super::OwnedBridgeTable<T>, global_max: impl FnOnce(&SsrInner) -> usize, insert: fn(&mut SsrInner, u64, Option<u64>, T),
  remove: fn(&mut SsrInner, u64) -> Option<super::OwnedBridgeEntry<T>>, build_resp: impl Fn(u64) -> Resp,
) -> Result<Vec<u8>, String> {
  let (id, encoded) = {
    let mut g = lock(&bridge.inner);
    if caller.is_reapply()
      && let Some(existing_id) = find_dedup(&g, &entry)
    {
      drop(g);
      return encode_rpc_bounded(&build_resp(existing_id), max_bytes);
    }
    let gmax = global_max(&g);
    check_ssr_quota(table_ref(&mut g), caller.owner_id(), gmax, caller.max_head_hooks_per_plugin(), kind)?;
    let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
    let encoded = encode_rpc_bounded(&build_resp(id), max_bytes)?;
    insert(&mut g, id, caller.owner_id(), entry);
    (id, encoded)
  };
  super::register_bridge_cleanup(super::BridgeCleanupTarget { ctx: caller.ctx(), state: &bridge.inner, id, label, kind }, table_ref, remove, |_| {})?;
  Ok(encoded)
}
#[cfg(feature = "bridge-template")]
fn redact_props_decode_err(err: cordis_integrity::codec::PostcardDecodeError) -> &'static str {
  use cordis_integrity::codec::PostcardDecodeError;
  match err {
    PostcardDecodeError::Postcard(_) => "template props decode error",
    PostcardDecodeError::TrailingBytes { .. } => "template props trailing bytes rejected",
    PostcardDecodeError::PayloadTooLarge { .. } => "template props payload too large",
    PostcardDecodeError::DepthExceeded { .. } => "template props nesting depth exceeded",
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
          let entry = HeadHookEntry { priority: req.priority, event_name: Arc::from(req.event_name), handle_slot: caller.plugin_handle().cloned(), trusted: caller.is_trusted() };
          register_ssr_entry(
            &bridge,
            &caller,
            max_bytes,
            "ssr:head-hook",
            "head hook",
            entry,
            |g, e| g.head_hook_dedup.get(&(caller.owner_id(), e.priority, Arc::clone(&e.event_name))).copied(),
            |g| &mut g.head_hooks,
            |g| g.max_global_head_hooks,
            SsrInner::insert_head_hook,
            SsrInner::remove_head_hook,
            |hook_id| RegisterHeadHookResponse { hook_id },
          )
        },
        "unregister_head_hook" (req: UnregisterHeadHookRequest) -> {
          let removed = super::remove_owned_entry(&bridge.inner, req.hook_id, &caller, |g| &g.head_hooks, SsrInner::remove_head_hook, |_| {});
          Ok::<_, String>(UnregisterHeadHookResponse { removed })
        },
        "register_slot_provider" (req: RegisterSlotProviderRequest) => {
          let max_slot_bytes = bridge.max_rendered_slot_bytes.load(Ordering::Acquire).min(max_bytes);
          if let SlotProviderSource::Text(ref text) = req.source
            && text.len() > max_slot_bytes
          {
            return Err(format!("slot provider text payload ({} bytes) exceeds maximum allowed ({max_slot_bytes} bytes)", text.len()));
          }
          let entry = SlotProviderEntry { priority: req.priority, slot_name: Arc::from(req.slot_name), source: StoredSlotSource::from(req.source), handle_slot: caller.plugin_handle().cloned() };
          register_ssr_entry(
            &bridge,
            &caller,
            max_bytes,
            "ssr:slot-provider",
            "slot provider",
            entry,
            |g, e| g.slot_provider_dedup.get(&(caller.owner_id(), e.priority, Arc::clone(&e.slot_name), e.source.clone())).copied(),
            |g| &mut g.slot_providers,
            |g| g.max_global_slot_providers,
            SsrInner::insert_slot_provider,
            SsrInner::remove_slot_provider,
            |slot_id| RegisterSlotProviderResponse { slot_id },
          )
        },
        "unregister_slot_provider" (req: UnregisterSlotProviderRequest) -> {
          let removed = super::remove_owned_entry(&bridge.inner, req.slot_id, &caller, |g| &g.slot_providers, SsrInner::remove_slot_provider, |_| {});
          Ok::<_, String>(UnregisterSlotProviderResponse { removed })
        },
        "render_fragment" (req: RenderFragmentRequest) => {
          bail_if!(in_ssr_render(), Err("re-entrant SSR render_fragment call is forbidden".to_owned()));
          let (slot_res, head) = futures_util::future::join(bridge.render_slot_raw(&req.fragment, &req.props), bridge.collect_head_elements(&req.path, &req.fragment)).await;
          let body = match slot_res {
            Some((text, _)) => SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text(text)]),
            None => SsrFragmentBody::Text(req.path.clone()),
          };
          encode_rpc_bounded(&RenderFragmentResponse { head, body }, max_bytes)
        },
        "render_template" (req: RenderTemplateRequest) => {
          #[cfg(feature = "bridge-template")]
          {
            caller.check_inject_capability(cordis_template::TEMPLATE_SERVICE_NAME)?;
            let svc = caller.ctx().and_then(|c| c.get_service::<cordis_template::TemplateService>()).ok_or_else(|| "template service is not registered".to_owned())?;
            bail_if!(!caller.is_host() && svc.resolve_intercept().namespace.is_none(), Err("TEMPLATE_NOT_FOUND".to_owned()));
            struct CancelOnDrop(Arc<AtomicBool>);
            impl Drop for CancelOnDrop {
              fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
              }
            }
            const DEFAULT_TEMPLATE_RENDER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
            let (render_timeout, permit, cancel) = (
              svc.render_timeout().unwrap_or(DEFAULT_TEMPLATE_RENDER_TIMEOUT),
              svc.acquire_render_permit().await.map_err(|e| e.redacted_message().to_owned())?,
              Arc::new(AtomicBool::new(false)),
            );
            let _cancel_guard = CancelOnDrop(Arc::clone(&cancel));
            let blocking = tokio::task::spawn_blocking(move || {
              let props = if req.props.is_empty() {
                HashMap::new()
              } else {
                cordis_integrity::codec::decode_postcard_bounded::<HashMap<String, cordis_template::TemplateValue>>(&req.props).map_err(|e| redact_props_decode_err(e).to_owned())?
              };
              cordis_template::TemplateService::call_with_permit_and_cancel(&svc, cordis_template::TemplateRequest { path: req.template_id, props }, permit, Arc::clone(&cancel))
                .map(|resp| resp.html)
                .map_err(|e| e.redacted_message().to_owned())
            });
            let html = tokio::time::timeout(render_timeout, blocking)
              .await
              .map_err(|_| cordis_template::VmErrorKind::Cancelled.redacted_label().to_owned())?
              .map_err(|_| "template render task failed".to_owned())??;
            encode_rpc_bounded(&RenderTemplateResponse { html }, max_bytes)
          }
          #[cfg(not(feature = "bridge-template"))]
          {
            let _ = req;
            Err("template rendering is not enabled in this build".into())
          }
        }
      }
    })
  })
}
