use crate::bridges::encode_rpc_bounded;
use crate::wire::services::SERVICE_SSR;
#[cfg(feature = "bridge-template")]
use crate::wire::services::ssr::RenderTemplateResponse;
use crate::wire::services::ssr::{
  FragmentBody as SsrFragmentBody, HeadElement as SsrHeadElement, HtmlNode as SsrHtmlNode, RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest,
  RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse, RenderTemplateRequest, SlotProviderSource, UnregisterHeadHookRequest, UnregisterHeadHookResponse,
  UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
};
use crate::{WasmPluginHandleSlot, WasmRpcService};
use cordis_core::lock::{lock, read, write};
use cordis_ssr::escape_text;
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub const MAX_GLOBAL_HEAD_HOOKS: usize = 512;
pub const MAX_GLOBAL_SLOT_PROVIDERS: usize = 512;
pub const MAX_COLLECTED_HEAD_ELEMENTS: usize = 256;
pub const MAX_COLLECTED_HEAD_BYTES: usize = 256 * 1024;
pub const MAX_RENDERED_SLOT_BYTES: usize = 256 * 1024;

tokio::task_local! {
  static IN_SSR_RENDER: bool;
}

fn in_ssr_render() -> bool {
  IN_SSR_RENDER.try_with(|&active| active).unwrap_or(false)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
  if s.len() <= max_bytes { s } else { &s[..s.floor_char_boundary(max_bytes)] }
}

fn escape_text_bounded(raw: &str, max_bytes: usize) -> String {
  let escaped = escape_text(raw);
  if escaped.len() <= max_bytes {
    return escaped.into_owned();
  }
  let mut out = String::with_capacity(max_bytes);
  let mut buf = [0u8; 4];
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
}

impl From<SlotProviderSource> for StoredSlotSource {
  fn from(src: SlotProviderSource) -> Self {
    match src {
      SlotProviderSource::Text(s) => Self::Text(Arc::from(s)),
      SlotProviderSource::Event(s) => Self::Event(Arc::from(s)),
    }
  }
}

fn has_control_chars(s: &str) -> bool {
  s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn has_dangerous_url_scheme(s: &str) -> bool {
  let trimmed = s.trim_start();
  let prefix = trimmed.as_bytes();
  let starts_ci = |lit: &[u8]| prefix.len() >= lit.len() && prefix[..lit.len()].eq_ignore_ascii_case(lit);
  starts_ci(b"javascript:") || starts_ci(b"data:") || starts_ci(b"vbscript:")
}

fn is_same_origin_relative_href(href: &str) -> bool {
  let h = href.trim();
  h.starts_with('/') && !h.starts_with("//") && !h.contains("://") && !h.contains('\\') && !has_control_chars(h) && !has_dangerous_url_scheme(h)
}

fn is_safe_untrusted_head_element(el: &SsrHeadElement) -> bool {
  match el {
    SsrHeadElement::Style(_) | SsrHeadElement::HttpEquiv { .. } | SsrHeadElement::Charset(_) => false,
    SsrHeadElement::Meta { name, content } => {
      if has_control_chars(name) || has_control_chars(content) || has_dangerous_url_scheme(content) {
        return false;
      }
      let n = name.trim();
      if n.is_empty() || !n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')) {
        return false;
      }
      !["referrer", "content-security-policy", "csp", "refresh", "x-ua-compatible", "http-equiv"].iter().any(|blocked| n.eq_ignore_ascii_case(blocked))
    }
    SsrHeadElement::PropertyMeta { property, content } => {
      if has_control_chars(property) || has_control_chars(content) || has_dangerous_url_scheme(content) {
        return false;
      }
      let p = property.trim();
      let allowed_prefix = ["og:", "article:", "music:", "video:", "book:", "profile:"].iter().any(|pre| p.len() > pre.len() && p.as_bytes()[..pre.len()].eq_ignore_ascii_case(pre.as_bytes()));
      allowed_prefix && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
    }
    SsrHeadElement::Link { rel, href } => {
      if has_control_chars(rel) || !is_same_origin_relative_href(href) {
        return false;
      }
      let r = rel.trim();
      ["stylesheet", "icon", "canonical", "manifest", "alternate", "prev", "next", "author"].iter().any(|allowed| r.eq_ignore_ascii_case(allowed))
    }
    SsrHeadElement::Preload { href, as_type, crossorigin } => {
      let a = as_type.trim();
      crossorigin.is_none() && is_same_origin_relative_href(href) && !has_control_chars(as_type) && ["style", "image", "font", "audio", "video"].iter().any(|allowed| a.eq_ignore_ascii_case(allowed))
    }
  }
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

pub const DEFAULT_HEAD_HOOK_CONCURRENCY: usize = 16;

type HeadHookSnap = (Arc<str>, WasmPluginHandleSlot, bool);
type SlotProviderSnap = (StoredSlotSource, Option<WasmPluginHandleSlot>);
type HeadSnapshot = Arc<[HeadHookSnap]>;
type SlotSnapshotMap = HashMap<Arc<str>, Arc<[SlotProviderSnap]>>;

type HeadHookDedupKey = (Option<u64>, i32, Arc<str>);
type SlotProviderDedupKey = (Option<u64>, i32, Arc<str>, StoredSlotSource);

struct SsrInner {
  head_hooks: super::OwnedBridgeTable<HeadHookEntry>,
  head_hook_dedup: HashMap<HeadHookDedupKey, u64>,
  head_order: BTreeSet<(i32, u64)>,
  slot_providers: super::OwnedBridgeTable<SlotProviderEntry>,
  slot_provider_dedup: HashMap<SlotProviderDedupKey, u64>,
  slots_by_name: HashMap<Arc<str>, BTreeSet<(i32, u64)>>,
  max_global_head_hooks: usize,
  max_global_slot_providers: usize,
  head_snapshot: Arc<RwLock<HeadSnapshot>>,
  head_dirty: Arc<AtomicBool>,
  slots_snapshot: Arc<RwLock<SlotSnapshotMap>>,
}

impl SsrInner {
  fn new(head_snapshot: Arc<RwLock<HeadSnapshot>>, head_dirty: Arc<AtomicBool>, slots_snapshot: Arc<RwLock<SlotSnapshotMap>>) -> Self {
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
    self.head_dirty.store(true, Ordering::Release);
  }

  fn remove_head_hook(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<HeadHookEntry>> {
    let entry = self.head_hooks.remove(id)?;
    let key = (entry.owner, entry.value.priority, Arc::clone(&entry.value.event_name));
    if self.head_hook_dedup.get(&key) == Some(&id) {
      self.head_hook_dedup.remove(&key);
    }
    self.head_order.remove(&(entry.value.priority, id));
    self.head_dirty.store(true, Ordering::Release);
    Some(entry)
  }

  fn insert_slot_provider(&mut self, id: u64, owner: Option<u64>, entry: SlotProviderEntry) {
    let slot_name = Arc::clone(&entry.slot_name);
    self.slot_provider_dedup.entry((owner, entry.priority, Arc::clone(&slot_name), entry.source.clone())).or_insert(id);
    self.slots_by_name.entry(Arc::clone(&slot_name)).or_default().insert((entry.priority, id));
    self.slot_providers.insert(id, owner, entry);
    self.update_slot_snapshot(&slot_name);
  }

  fn remove_slot_provider(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<SlotProviderEntry>> {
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
    self.update_slot_snapshot(&entry.value.slot_name);
    Some(entry)
  }
}

#[derive(Clone)]
pub struct SsrBridge {
  inner: Arc<Mutex<SsrInner>>,
  head_snapshot: Arc<RwLock<HeadSnapshot>>,
  head_dirty: Arc<AtomicBool>,
  slots_snapshot: Arc<RwLock<SlotSnapshotMap>>,
  max_rendered_slot_bytes: Arc<AtomicUsize>,
  head_hook_concurrency: Arc<AtomicUsize>,
  next_id: Arc<AtomicU64>,
}

impl Default for SsrBridge {
  fn default() -> Self {
    Self::new()
  }
}

impl SsrBridge {
  pub fn new() -> Self {
    let head_snapshot: Arc<RwLock<HeadSnapshot>> = Arc::new(RwLock::new(Arc::from([])));
    let head_dirty = Arc::new(AtomicBool::new(false));
    let slots_snapshot: Arc<RwLock<SlotSnapshotMap>> = Arc::new(RwLock::new(HashMap::new()));
    Self {
      inner: Arc::new(Mutex::new(SsrInner::new(Arc::clone(&head_snapshot), Arc::clone(&head_dirty), Arc::clone(&slots_snapshot)))),
      head_snapshot,
      head_dirty,
      slots_snapshot,
      max_rendered_slot_bytes: Arc::new(AtomicUsize::new(MAX_RENDERED_SLOT_BYTES)),
      head_hook_concurrency: Arc::new(AtomicUsize::new(DEFAULT_HEAD_HOOK_CONCURRENCY)),
      next_id: Arc::new(AtomicU64::new(1)),
    }
  }

  fn load_head_snapshot(&self) -> HeadSnapshot {
    if !self.head_dirty.load(Ordering::Acquire) {
      return Arc::clone(&read(&self.head_snapshot));
    }
    let g = lock(&self.inner);
    if self.head_dirty.load(Ordering::Acquire) { g.publish_head_snapshot() } else { Arc::clone(&read(&self.head_snapshot)) }
  }

  pub fn with_max_global_head_hooks(self, max: usize) -> Self {
    lock(&self.inner).max_global_head_hooks = max;
    self
  }

  pub fn with_max_global_slot_providers(self, max: usize) -> Self {
    lock(&self.inner).max_global_slot_providers = max;
    self
  }

  pub fn with_max_rendered_slot_bytes(self, max: usize) -> Self {
    self.max_rendered_slot_bytes.store(max, Ordering::Release);
    self
  }

  pub fn with_head_hook_concurrency(self, concurrency: usize) -> Self {
    self.head_hook_concurrency.store(concurrency.max(1), Ordering::Release);
    self
  }

  pub fn head_hook_count(&self) -> usize {
    lock(&self.inner).head_hooks.len()
  }

  pub fn slot_provider_count(&self) -> usize {
    lock(&self.inner).slot_providers.len()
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
    let (max_elements, max_bytes, concurrency) = (MAX_COLLECTED_HEAD_ELEMENTS, MAX_COLLECTED_HEAD_BYTES, self.head_hook_concurrency.load(Ordering::Acquire).max(1));
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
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
              if !trusted && !is_safe_untrusted_head_element(&el) {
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

  async fn render_slot_raw(&self, slot_name: &str, props: &[u8]) -> Option<(String, usize)> {
    if in_ssr_render() {
      return None;
    }
    let providers = read(&self.slots_snapshot).get(slot_name).cloned()?;
    let max_slot_bytes = self.max_rendered_slot_bytes.load(Ordering::Acquire);
    for (source, slot) in providers.iter() {
      match source {
        StoredSlotSource::Text(text) => return Some((truncate_utf8(text, max_slot_bytes).to_owned(), max_slot_bytes)),
        StoredSlotSource::Event(event_name) => {
          let Some(handle) = slot.as_ref().and_then(|s| s.get()) else {
            continue;
          };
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
  if table.len() >= global_max {
    return Err(format!("global {kind} limit exceeded (max {global_max})"));
  }
  if table.count(owner) >= plugin_max {
    return Err(format!("{kind} limit exceeded (max {plugin_max})"));
  }
  Ok(())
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
    let bridge = bridge.clone();
    let caller = caller.clone();
    let method = method.to_owned();
    Box::pin(async move {
      let max_bytes = caller.max_payload_bytes();
      rpc_dispatch! {
        "ssr", method.as_str(), payload, max_bytes;
        "register_head_hook" (req: RegisterHeadHookRequest) => {
          let event_name: Arc<str> = Arc::from(req.event_name);
          let id = {
            let mut g = lock(&bridge.inner);
            if caller.is_reapply() {
              let key = (caller.owner_id(), req.priority, Arc::clone(&event_name));
              if let Some(&existing_id) = g.head_hook_dedup.get(&key) {
                drop(g);
                return encode_rpc_bounded(&RegisterHeadHookResponse { hook_id: existing_id }, max_bytes);
              }
            }
            let global_max = g.max_global_head_hooks;
            check_ssr_quota(&g.head_hooks, caller.owner_id(), global_max, caller.max_head_hooks_per_plugin(), "head hook")?;
            let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
            let encoded = encode_rpc_bounded(&RegisterHeadHookResponse { hook_id: id }, max_bytes)?;
            g.insert_head_hook(id, caller.owner_id(), HeadHookEntry { priority: req.priority, event_name, handle_slot: caller.plugin_handle().cloned(), trusted: caller.is_trusted() });
            (id, encoded)
          };
          let (id, encoded) = id;
          super::register_bridge_cleanup(
            super::BridgeCleanupTarget { ctx: caller.ctx(), state: &bridge.inner, id, label: "ssr:head-hook", kind: "head hook" },
            |g| &mut g.head_hooks,
            SsrInner::remove_head_hook,
            |_| {},
          )?;
          Ok(encoded)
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
          let slot_name: Arc<str> = Arc::from(req.slot_name);
          let source = StoredSlotSource::from(req.source);
          let id = {
            let mut g = lock(&bridge.inner);
            if caller.is_reapply() {
              let key = (caller.owner_id(), req.priority, Arc::clone(&slot_name), source.clone());
              if let Some(&existing_id) = g.slot_provider_dedup.get(&key) {
                drop(g);
                return encode_rpc_bounded(&RegisterSlotProviderResponse { slot_id: existing_id }, max_bytes);
              }
            }
            let global_max = g.max_global_slot_providers;
            check_ssr_quota(&g.slot_providers, caller.owner_id(), global_max, caller.max_head_hooks_per_plugin(), "slot provider")?;
            let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
            let encoded = encode_rpc_bounded(&RegisterSlotProviderResponse { slot_id: id }, max_bytes)?;
            g.insert_slot_provider(id, caller.owner_id(), SlotProviderEntry { priority: req.priority, slot_name, source, handle_slot: caller.plugin_handle().cloned() });
            (id, encoded)
          };
          let (id, encoded) = id;
          super::register_bridge_cleanup(
            super::BridgeCleanupTarget { ctx: caller.ctx(), state: &bridge.inner, id, label: "ssr:slot-provider", kind: "slot provider" },
            |g| &mut g.slot_providers,
            SsrInner::remove_slot_provider,
            |_| {},
          )?;
          Ok(encoded)
        },
        "unregister_slot_provider" (req: UnregisterSlotProviderRequest) -> {
          let removed = super::remove_owned_entry(&bridge.inner, req.slot_id, &caller, |g| &g.slot_providers, SsrInner::remove_slot_provider, |_| {});
          Ok::<_, String>(UnregisterSlotProviderResponse { removed })
        },
        "render_fragment" (req: RenderFragmentRequest) => {
          if in_ssr_render() {
            return Err("re-entrant SSR render_fragment call is forbidden".to_owned());
          }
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
            if !caller.is_host() && svc.resolve_intercept().namespace.is_none() {
              return Err("TEMPLATE_NOT_FOUND".to_owned());
            }
            struct CancelOnDrop(Arc<AtomicBool>);
            impl Drop for CancelOnDrop {
              fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
              }
            }
            let render_timeout = svc.render_timeout();
            let permit = svc.acquire_render_permit().await.map_err(|e| e.redacted_message().to_owned())?;
            let cancel = Arc::new(AtomicBool::new(false));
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
            let html = match render_timeout {
              Some(dur) => tokio::time::timeout(dur, blocking)
                .await
                .map_err(|_| cordis_template::VmErrorKind::Cancelled.redacted_label().to_owned())?
                .map_err(|_| "template render task failed".to_owned())??,
              None => blocking.await.map_err(|_| "template render task failed".to_owned())??,
            };
            encode_rpc_bounded(&RenderTemplateResponse { html }, max_bytes)
          }
          #[cfg(not(feature = "bridge-template"))]
          {
            let _ = req;
            Err("template rendering is not enabled in this build".into())
          }
        },
      }
    })
  })
}
