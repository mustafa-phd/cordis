use super::{MixedContextRoute, async_ctx_route, build_mixed_context_routed_service, sync_route};
#[cfg(feature = "template-bridge")]
use crate::abi::WasmConfigValue;
use crate::abi::{
    RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest,
    RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse,
    RenderTemplateRequest, RenderTemplateResponse, SERVICE_SSR, SlotProviderSource,
    SsrFragmentBody, SsrHeadElement, UnregisterHeadHookRequest, UnregisterHeadHookResponse,
    UnregisterSlotProviderRequest, UnregisterSlotProviderResponse, WasmConfigEntry,
    WasmPluginAbiVersion, decode_postcard,
};
use crate::host::{WasmRpcCallerContext, WasmRpcService};
use crate::limits::DEFAULT_MAX_GLOBAL_HEAD_HOOKS;
use crate::loader::WasmPluginHandleSlot;
use cordis_core::EffectOutput;
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

pub const DEFAULT_MAX_HEAD_ELEMENTS_PER_HOOK: usize = 64;
pub const DEFAULT_MAX_GLOBAL_HEAD_ELEMENTS: usize = 256;
pub const DEFAULT_MAX_HEAD_BYTES_PER_HOOK: usize = 16 * 1024;
pub const DEFAULT_MAX_TOTAL_HEAD_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN: usize = 64;
pub const DEFAULT_MAX_GLOBAL_SLOT_PROVIDERS: usize = 1024;
const DEFAULT_MAX_CONCURRENT_HEAD_HOOKS: usize = 16;
const DEFAULT_MAX_CONCURRENT_SLOT_PROVIDERS: usize = 16;

#[cfg(feature = "template-bridge")]
pub const MAX_TEMPLATE_CONFIG_DEPTH: usize = 64;
#[cfg(feature = "template-bridge")]
pub const DEFAULT_MAX_TEMPLATE_CONFIG_NODES: usize = 16_384;
#[cfg(feature = "template-bridge")]
pub const DEFAULT_MAX_TEMPLATE_CONFIG_BYTES: usize = crate::limits::DEFAULT_MAX_PAYLOAD_BYTES;

pub type SsrFragmentRenderer = Arc<
    dyn Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
        + Send
        + Sync
        + 'static,
>;

pub type SsrTemplateRenderer = Arc<
    dyn Fn(RenderTemplateRequest) -> BoxFuture<'static, Result<RenderTemplateResponse, String>>
        + Send
        + Sync
        + 'static,
>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredHeadHook {
    pub hook_id: u64,
    pub owner_id: Option<u64>,
    pub event_name: String,
    pub priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredSlotProvider {
    pub slot_id: u64,
    pub owner_id: Option<u64>,
    pub slot_name: String,
    pub source: SlotProviderSource,
    pub priority: i32,
}

#[derive(Clone)]
#[doc(hidden)]
pub enum SlotSnapshotSource {
    StaticEscaped(Arc<str>),
    DynamicEvent {
        event_name: Arc<str>,
        handle_slot: Option<WasmPluginHandleSlot>,
    },
}

#[derive(Clone)]
#[doc(hidden)]
pub struct SlotSnapshotEntry {
    provider: RegisteredSlotProvider,
    #[doc(hidden)]
    pub source: SlotSnapshotSource,
}

type SortedHeadHooksSnapshot = Arc<[(RegisteredHeadHook, Option<WasmPluginHandleSlot>)]>;
type SortedSlotSnapshot = Arc<[SlotSnapshotEntry]>;

struct SsrHooksInner {
    by_id: HashMap<u64, RegisteredHeadHook>,
    handles: HashMap<u64, WasmPluginHandleSlot>,
    by_owner: HashMap<u64, HashSet<u64>>,
    hooked_owners: HashSet<u64>,
    sorted_snapshot: SortedHeadHooksSnapshot,
}

impl Default for SsrHooksInner {
    fn default() -> Self {
        Self {
            by_id: HashMap::new(),
            handles: HashMap::new(),
            by_owner: HashMap::new(),
            hooked_owners: HashSet::new(),
            sorted_snapshot: Arc::from([]),
        }
    }
}

impl SsrHooksInner {
    fn rebuild_snapshot(&mut self) {
        let mut entries: Vec<_> = self
            .by_id
            .values()
            .map(|h| (h.clone(), self.handles.get(&h.hook_id).cloned()))
            .collect();
        entries.sort_by_key(|(h, _)| (h.priority, h.hook_id));
        self.sorted_snapshot = Arc::from(entries);
    }
}

#[derive(Default)]
struct SsrSlotsInner {
    by_id: HashMap<u64, RegisteredSlotProvider>,
    handles: HashMap<u64, WasmPluginHandleSlot>,
    escaped_text: HashMap<u64, Arc<str>>,
    by_slot: HashMap<String, HashSet<u64>>,
    by_owner: HashMap<u64, HashSet<u64>>,
    sorted_snapshots: HashMap<String, SortedSlotSnapshot>,
}

impl SsrSlotsInner {
    fn rebuild_slot_snapshot(&mut self, slot_name: &str) {
        let Some(ids) = self.by_slot.get(slot_name).filter(|s| !s.is_empty()) else {
            self.sorted_snapshots.remove(slot_name);
            return;
        };
        let mut entries: Vec<_> = ids
            .iter()
            .filter_map(|id| {
                let provider = self.by_id.get(id)?.clone();
                let source = match &provider.source {
                    SlotProviderSource::Text(_) => {
                        SlotSnapshotSource::StaticEscaped(self.escaped_text.get(id).cloned()?)
                    }
                    SlotProviderSource::Event(event_name) => SlotSnapshotSource::DynamicEvent {
                        event_name: Arc::from(event_name.as_str()),
                        handle_slot: self.handles.get(id).cloned(),
                    },
                };
                Some(SlotSnapshotEntry { provider, source })
            })
            .collect();
        entries.sort_by_key(|e| (e.provider.priority, e.provider.slot_id));
        self.sorted_snapshots
            .insert(slot_name.to_owned(), Arc::from(entries));
    }
}

#[inline]
fn head_element_byte_len(element: &cordis_ssr::HeadElement) -> usize {
    match element {
        cordis_ssr::HeadElement::Meta { name, content } => name.len().saturating_add(content.len()),
        cordis_ssr::HeadElement::Link { rel, href } => rel.len().saturating_add(href.len()),
        cordis_ssr::HeadElement::Style(css) => css.len(),
    }
}

/// Escapes untrusted WASM guest text using [`cordis_ssr::escape_text`] and enforces
/// `max_output_bytes` on both raw input and escaped output.
pub fn sanitize_guest_output(raw: &str, max_output_bytes: usize) -> Result<String, String> {
    if raw.len() > max_output_bytes {
        return Err(format!(
            "guest output exceeds MAX_OUTPUT limit ({} > {max_output_bytes} bytes)",
            raw.len()
        ));
    }
    let escaped = cordis_ssr::escape_text(raw);
    if escaped.len() > max_output_bytes {
        return Err(format!(
            "escaped guest output exceeds MAX_OUTPUT limit ({} > {max_output_bytes} bytes)",
            escaped.len()
        ));
    }
    Ok(escaped.into_owned())
}

/// Thread-safe SSR fragment, template, `<head>` hook, and layout slot bridge.
#[derive(Clone)]
pub struct SsrBridge {
    next_id: Arc<AtomicU64>,
    max_head_hooks_per_plugin: Option<usize>,
    max_global_head_hooks: usize,
    max_head_elements_per_hook: usize,
    max_global_head_elements: usize,
    max_head_bytes_per_hook: usize,
    max_total_head_bytes: usize,
    max_slot_providers_per_plugin: usize,
    max_global_slot_providers: usize,
    max_output_bytes: usize,
    renderers: Arc<RwLock<HashMap<String, SsrFragmentRenderer>>>,
    default_renderer: Arc<RwLock<Option<SsrFragmentRenderer>>>,
    template_renderer: Arc<RwLock<Option<SsrTemplateRenderer>>>,
    hooks: Arc<RwLock<SsrHooksInner>>,
    slots: Arc<RwLock<SsrSlotsInner>>,
}

impl Default for SsrBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl SsrBridge {
    pub fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_head_hooks_per_plugin: None,
            max_global_head_hooks: DEFAULT_MAX_GLOBAL_HEAD_HOOKS,
            max_head_elements_per_hook: DEFAULT_MAX_HEAD_ELEMENTS_PER_HOOK,
            max_global_head_elements: DEFAULT_MAX_GLOBAL_HEAD_ELEMENTS,
            max_head_bytes_per_hook: DEFAULT_MAX_HEAD_BYTES_PER_HOOK,
            max_total_head_bytes: DEFAULT_MAX_TOTAL_HEAD_BYTES,
            max_slot_providers_per_plugin: DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN,
            max_global_slot_providers: DEFAULT_MAX_GLOBAL_SLOT_PROVIDERS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            renderers: Arc::new(RwLock::new(HashMap::new())),
            default_renderer: Arc::new(RwLock::new(None)),
            template_renderer: Arc::new(RwLock::new(None)),
            hooks: Arc::new(RwLock::new(SsrHooksInner::default())),
            slots: Arc::new(RwLock::new(SsrSlotsInner::default())),
        }
    }

    pub fn with_limits(max_head_hooks_per_plugin: usize, max_global_head_hooks: usize) -> Self {
        let mut s = Self::new();
        s.max_head_hooks_per_plugin = Some(max_head_hooks_per_plugin);
        s.max_global_head_hooks = max_global_head_hooks;
        s
    }

    pub fn with_head_element_limits(mut self, per_hook: usize, global: usize) -> Self {
        self.max_head_elements_per_hook = per_hook;
        self.max_global_head_elements = global;
        self
    }

    pub fn with_head_byte_limits(mut self, per_hook: usize, total: usize) -> Self {
        self.max_head_bytes_per_hook = per_hook;
        self.max_total_head_bytes = total;
        self
    }

    pub fn with_head_output_limits(
        mut self,
        elems_per_hook: usize,
        elems_global: usize,
        bytes_per_hook: usize,
        bytes_total: usize,
    ) -> Self {
        self.max_head_elements_per_hook = elems_per_hook;
        self.max_global_head_elements = elems_global;
        self.max_head_bytes_per_hook = bytes_per_hook;
        self.max_total_head_bytes = bytes_total;
        self
    }

    pub fn with_slot_limits(mut self, per_plugin: usize, global: usize) -> Self {
        self.max_slot_providers_per_plugin = per_plugin;
        self.max_global_slot_providers = global;
        self
    }

    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }

    pub fn max_head_elements_per_hook(&self) -> usize {
        self.max_head_elements_per_hook
    }
    pub fn max_global_head_elements(&self) -> usize {
        self.max_global_head_elements
    }
    pub fn max_head_bytes_per_hook(&self) -> usize {
        self.max_head_bytes_per_hook
    }
    pub fn max_total_head_bytes(&self) -> usize {
        self.max_total_head_bytes
    }
    pub fn max_output_bytes(&self) -> usize {
        self.max_output_bytes
    }

    pub fn register_fragment<F>(&self, name: impl Into<String>, renderer: F)
    where
        F: Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        self.renderers
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(name.into(), Arc::new(renderer));
    }

    pub fn with_fragment<F>(self, name: impl Into<String>, renderer: F) -> Self
    where
        F: Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        self.register_fragment(name, renderer);
        self
    }

    pub fn set_default_renderer<F>(&self, renderer: F)
    where
        F: Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        *self
            .default_renderer
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(renderer));
    }

    pub fn with_default_renderer<F>(self, renderer: F) -> Self
    where
        F: Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        self.set_default_renderer(renderer);
        self
    }

    pub fn set_template_renderer<F>(&self, renderer: F)
    where
        F: Fn(RenderTemplateRequest) -> BoxFuture<'static, Result<RenderTemplateResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        *self
            .template_renderer
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(renderer));
    }

    pub fn clear_template_renderer(&self) {
        *self
            .template_renderer
            .write()
            .unwrap_or_else(|p| p.into_inner()) = None;
    }

    pub fn with_template_renderer<F>(self, renderer: F) -> Self
    where
        F: Fn(RenderTemplateRequest) -> BoxFuture<'static, Result<RenderTemplateResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        self.set_template_renderer(renderer);
        self
    }

    #[cfg(feature = "template-bridge")]
    pub fn set_template_service(&self, service: Arc<cordis_template::TemplateService>) {
        self.set_template_renderer(move |req| {
            let service = Arc::clone(&service);
            Box::pin(async move {
                let props = if req.props.is_empty() {
                    HashMap::new()
                } else {
                    cordis_template::TemplateValue::from_postcard_map(&req.props)
                        .map_err(|e| e.to_string())?
                };
                let rendered = service
                    .render(&req.template_id, &props)
                    .map_err(|e| e.to_string())?;
                Ok(RenderTemplateResponse {
                    html: rendered.html,
                })
            })
        });
    }

    #[cfg(feature = "template-bridge")]
    pub fn with_template_service(self, service: Arc<cordis_template::TemplateService>) -> Self {
        self.set_template_service(service);
        self
    }

    pub fn to_ssr_head_element(element: &SsrHeadElement) -> cordis_ssr::HeadElement {
        match element {
            SsrHeadElement::Meta { name, content } => cordis_ssr::HeadElement::Meta {
                name: name.clone(),
                content: content.clone(),
            },
            SsrHeadElement::Link { rel, href } => cordis_ssr::HeadElement::Link {
                rel: rel.clone(),
                href: cordis_ssr::sanitize_url_attr(href).into_owned(),
            },
            SsrHeadElement::Style(css) => cordis_ssr::HeadElement::Style(css.clone()),
        }
    }

    pub fn to_ssr_fragment_body(body: &SsrFragmentBody) -> cordis_ssr::FragmentBody {
        match body {
            SsrFragmentBody::Text(t) => cordis_ssr::FragmentBody::Text(t.clone()),
            SsrFragmentBody::Markup(m) => {
                cordis_ssr::FragmentBody::Markup(cordis_ssr::sanitize_html_fragment(m))
            }
            SsrFragmentBody::Error(e) => cordis_ssr::FragmentBody::Error(e.clone()),
        }
    }

    pub fn sanitize_fragment_markup(&self, markup: &str) -> Result<String, String> {
        if markup.len() > self.max_output_bytes {
            return Err(format!(
                "rendered fragment markup exceeds MAX_OUTPUT limit ({} > {} bytes)",
                markup.len(),
                self.max_output_bytes
            ));
        }
        let sanitized = cordis_ssr::sanitize_html_fragment(markup);
        if sanitized.len() > self.max_output_bytes {
            return Err(format!(
                "sanitized fragment markup exceeds MAX_OUTPUT limit ({} > {} bytes)",
                sanitized.len(),
                self.max_output_bytes
            ));
        }
        Ok(sanitized)
    }

    pub fn to_bounded_ssr_fragment_body(
        &self,
        body: &SsrFragmentBody,
    ) -> Result<cordis_ssr::FragmentBody, String> {
        match body {
            SsrFragmentBody::Text(t) => Ok(cordis_ssr::FragmentBody::Text(t.clone())),
            SsrFragmentBody::Markup(m) => Ok(cordis_ssr::FragmentBody::Markup(
                self.sanitize_fragment_markup(m)?,
            )),
            SsrFragmentBody::Error(e) => Ok(cordis_ssr::FragmentBody::Error(e.clone())),
        }
    }

    fn ensure_owner_teardown(&self, caller: &WasmRpcCallerContext) -> Result<(), String> {
        let (Some(owner_id), Some(ctx)) = (caller.owner_id(), caller.ctx()) else {
            return Ok(());
        };
        if !self
            .hooks
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .hooked_owners
            .insert(owner_id)
        {
            return Ok(());
        }
        let bridge = self.clone();
        if let Err(err) = ctx.effect(
            move || {
                let bridge = bridge.clone();
                Ok(EffectOutput::sync(move || {
                    bridge.unregister_owner(owner_id);
                    Ok(())
                }))
            },
            Some("wasm:ssr:head-hooks"),
        ) {
            self.hooks
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .hooked_owners
                .remove(&owner_id);
            return Err(format!(
                "failed to bind ssr head-hook cleanup to plugin fiber: {err}"
            ));
        }
        Ok(())
    }

    pub fn unregister_owner(&self, owner_id: u64) -> usize {
        let mut removed = 0usize;
        {
            let mut guard = self.hooks.write().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.remove(&owner_id);
            if let Some(ids) = guard.by_owner.remove(&owner_id) {
                let mut count = 0usize;
                for id in ids {
                    guard.handles.remove(&id);
                    if guard.by_id.remove(&id).is_some() {
                        count += 1;
                    }
                }
                if count > 0 {
                    guard.rebuild_snapshot();
                    removed += count;
                }
            }
        }
        {
            let mut guard = self.slots.write().unwrap_or_else(|p| p.into_inner());
            if let Some(ids) = guard.by_owner.remove(&owner_id) {
                let mut affected = HashSet::new();
                for id in ids {
                    guard.handles.remove(&id);
                    guard.escaped_text.remove(&id);
                    if let Some(entry) = guard.by_id.remove(&id) {
                        removed += 1;
                        if let Some(set) = guard.by_slot.get_mut(&entry.slot_name) {
                            set.remove(&id);
                            if set.is_empty() {
                                guard.by_slot.remove(&entry.slot_name);
                            }
                        }
                        affected.insert(entry.slot_name);
                    }
                }
                for slot_name in affected {
                    guard.rebuild_slot_snapshot(&slot_name);
                }
            }
        }
        removed
    }

    pub fn hooks(&self) -> Vec<RegisteredHeadHook> {
        let snap = self.sorted_hooks_snapshot();
        snap.iter().map(|(h, _)| h.clone()).collect()
    }

    pub fn hook_count(&self) -> usize {
        self.hooks
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_id
            .len()
    }

    pub fn owner_hook_count(&self, owner_id: u64) -> usize {
        self.hooks
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_owner
            .get(&owner_id)
            .map_or(0, HashSet::len)
    }

    #[doc(hidden)]
    pub fn sorted_hooks_snapshot(&self) -> SortedHeadHooksSnapshot {
        Arc::clone(
            &self
                .hooks
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .sorted_snapshot,
        )
    }

    pub async fn collect_head_elements(
        &self,
        page: &cordis_ssr::PageInfo,
    ) -> Vec<cordis_ssr::HeadElement> {
        let snapshot = self.sorted_hooks_snapshot();
        if snapshot.is_empty()
            || self.max_head_elements_per_hook == 0
            || self.max_global_head_elements == 0
            || self.max_head_bytes_per_hook == 0
            || self.max_total_head_bytes == 0
        {
            return Vec::new();
        }
        let max_bytes = self.max_head_bytes_per_hook;
        let max_elems = self.max_head_elements_per_hook;
        let mut per_hook = futures_util::stream::iter((0..snapshot.len()).map(|idx| {
            let (hook, slot) = &snapshot[idx];
            async move {
                let handle = slot.as_ref().and_then(WasmPluginHandleSlot::get)?;
                let mut decoded = handle
                    .call_ssr_head_bounded(&hook.event_name, &page.path, &page.title, max_bytes)
                    .await
                    .ok()?;
                decoded.truncate(max_elems);
                Some(decoded)
            }
        }))
        .buffered(DEFAULT_MAX_CONCURRENT_HEAD_HOOKS);

        let mut raw = Vec::new();
        let mut total_bytes = 0usize;
        while let Some(maybe_elements) = per_hook.next().await {
            if raw.len() >= self.max_global_head_elements
                || total_bytes >= self.max_total_head_bytes
            {
                break;
            }
            if let Some(wire_elements) = maybe_elements {
                let (mut hook_elems, mut hook_bytes) = (0usize, 0usize);
                for wire_el in &wire_elements {
                    if raw.len() >= self.max_global_head_elements
                        || hook_elems >= self.max_head_elements_per_hook
                        || total_bytes >= self.max_total_head_bytes
                    {
                        break;
                    }
                    let el = Self::to_ssr_head_element(wire_el);
                    let el_bytes = head_element_byte_len(&el);
                    if hook_bytes.saturating_add(el_bytes) > self.max_head_bytes_per_hook {
                        break;
                    }
                    if total_bytes.saturating_add(el_bytes) > self.max_total_head_bytes {
                        continue;
                    }
                    hook_bytes = hook_bytes.saturating_add(el_bytes);
                    total_bytes = total_bytes.saturating_add(el_bytes);
                    hook_elems += 1;
                    raw.push(el);
                }
            }
        }
        cordis_ssr::dedupe_head_elements(raw)
    }

    #[doc(hidden)]
    pub fn register_head_hook_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        event_name: String,
        priority: i32,
    ) -> Result<u64, String> {
        if event_name.trim().is_empty() {
            return Err("ssr head hook event_name must be non-empty".to_owned());
        }
        self.ensure_owner_teardown(caller)?;
        let owner_id = caller.owner_id();
        let mut guard = self.hooks.write().unwrap_or_else(|p| p.into_inner());
        if guard.by_id.len() >= self.max_global_head_hooks {
            return Err(format!(
                "ssr head hook limit exceeded: global max {} head hooks reached",
                self.max_global_head_hooks
            ));
        }
        if let Some(oid) = owner_id {
            let cap = self
                .max_head_hooks_per_plugin
                .map_or(caller.max_head_hooks_per_plugin(), |c| {
                    c.min(caller.max_head_hooks_per_plugin())
                });
            if guard.by_owner.get(&oid).map_or(0, HashSet::len) >= cap {
                return Err(format!(
                    "ssr head hook limit exceeded: max {cap} head hooks allowed per plugin"
                ));
            }
        }
        let hook_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        guard.by_id.insert(
            hook_id,
            RegisteredHeadHook {
                hook_id,
                owner_id,
                event_name,
                priority,
            },
        );
        if let Some(slot) = caller.plugin_handle() {
            guard.handles.insert(hook_id, slot.clone());
        }
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(hook_id);
        }
        guard.rebuild_snapshot();
        Ok(hook_id)
    }

    #[doc(hidden)]
    pub fn unregister_head_hook_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        hook_id: u64,
    ) -> Result<bool, String> {
        let mut guard = self.hooks.write().unwrap_or_else(|p| p.into_inner());
        let Some(existing) = guard.by_id.get(&hook_id) else {
            return Ok(false);
        };
        if caller.owner_id().is_some() && existing.owner_id != caller.owner_id() {
            return Err(format!(
                "permission denied: ssr head hook {hook_id} is owned by another plugin"
            ));
        }
        let removed = guard.by_id.remove(&hook_id).expect("hook present");
        guard.handles.remove(&hook_id);
        if let Some(oid) = removed.owner_id
            && let Some(set) = guard.by_owner.get_mut(&oid)
        {
            set.remove(&hook_id);
            if set.is_empty() {
                guard.by_owner.remove(&oid);
            }
        }
        guard.rebuild_snapshot();
        Ok(true)
    }

    pub fn slot_provider_count(&self) -> usize {
        self.slots
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_id
            .len()
    }

    pub fn owner_slot_provider_count(&self, owner_id: u64) -> usize {
        self.slots
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_owner
            .get(&owner_id)
            .map_or(0, HashSet::len)
    }

    pub fn slot_providers(&self, slot_name: &str) -> Vec<RegisteredSlotProvider> {
        let Some(snap) = self.sorted_slot_snapshot(slot_name) else {
            return Vec::new();
        };
        snap.iter().map(|e| e.provider.clone()).collect()
    }

    #[doc(hidden)]
    pub fn sorted_slot_snapshot(&self, slot_name: &str) -> Option<SortedSlotSnapshot> {
        self.slots
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .sorted_snapshots
            .get(slot_name)
            .cloned()
    }

    #[doc(hidden)]
    pub fn has_any_slot_snapshots(&self) -> bool {
        !self
            .slots
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .sorted_snapshots
            .is_empty()
    }

    pub async fn render_slot(&self, slot_name: &str, payload: &[u8]) -> Result<String, String> {
        self.render_slot_inner(slot_name, &[], payload).await
    }

    #[cfg(feature = "template-bridge")]
    pub fn bind_async_slot(
        &self,
        ctx: cordis_template::RenderContext,
        slot_name: impl Into<String>,
        payload: Vec<u8>,
    ) -> cordis_template::RenderContext {
        let bridge = self.clone();
        let slot_name = slot_name.into();
        let slot_for_task = slot_name.clone();
        let payload = Arc::new(payload);
        ctx.with_async_slot(slot_name, move || {
            let (bridge, slot, payload) =
                (bridge.clone(), slot_for_task.clone(), Arc::clone(&payload));
            async move {
                bridge
                    .render_slot(&slot, &payload)
                    .await
                    .map_err(cordis_template::TemplateError::Render)
            }
        })
    }

    pub async fn render_slot_with_props(
        &self,
        slot_name: &str,
        props: &[WasmConfigEntry],
    ) -> Result<String, String> {
        let legacy = if props.is_empty() {
            Vec::new()
        } else {
            crate::abi::encode_postcard(props).map_err(|e| e.to_string())?
        };
        self.render_slot_inner(slot_name, props, &legacy).await
    }

    async fn render_slot_inner(
        &self,
        slot_name: &str,
        props: &[WasmConfigEntry],
        legacy_payload: &[u8],
    ) -> Result<String, String> {
        let Some(snapshot) = self
            .sorted_slot_snapshot(slot_name)
            .filter(|s| !s.is_empty())
        else {
            return Ok(String::new());
        };
        let has_dynamic = snapshot
            .iter()
            .any(|e| matches!(e.source, SlotSnapshotSource::DynamicEvent { .. }));
        if !has_dynamic {
            let mut total_len = 0usize;
            for e in snapshot.iter() {
                if let SlotSnapshotSource::StaticEscaped(s) = &e.source {
                    total_len = total_len.saturating_add(s.len());
                    if total_len > self.max_output_bytes {
                        return Err(format!(
                            "combined slot \"{slot_name}\" output exceeds MAX_OUTPUT limit ({total_len} > {} bytes)",
                            self.max_output_bytes
                        ));
                    }
                }
            }
            let mut combined = String::with_capacity(total_len);
            for e in snapshot.iter() {
                if let SlotSnapshotSource::StaticEscaped(s) = &e.source {
                    combined.push_str(s);
                }
            }
            return Ok(combined);
        }

        let max_output = self.max_output_bytes;
        let max_wire = max_output.saturating_add(10);
        let mut dynamic = futures_util::stream::iter((0..snapshot.len()).filter_map(|idx| {
            let SlotSnapshotSource::DynamicEvent {
                event_name,
                handle_slot,
            } = &snapshot[idx].source
            else {
                return None;
            };
            let (event_name, handle_slot) = (Arc::clone(event_name), handle_slot.clone());
            Some(async move {
                let handle = handle_slot.as_ref().and_then(WasmPluginHandleSlot::get)?;
                let raw: String = if handle.abi_version() == WasmPluginAbiVersion::V0_1_0 {
                    let bytes = handle
                        .call_event_bytes(&event_name, legacy_payload)
                        .await
                        .ok()?;
                    if bytes.len() > max_wire {
                        return None;
                    }
                    decode_postcard(&bytes).ok()?
                } else {
                    handle
                        .call_ssr_slot_with_legacy_payload(
                            &event_name,
                            slot_name,
                            props,
                            legacy_payload,
                        )
                        .await
                        .ok()?
                };
                sanitize_guest_output(&raw, max_output).ok()
            })
        }))
        .buffered(DEFAULT_MAX_CONCURRENT_SLOT_PROVIDERS);

        let mut combined = String::new();
        for entry in snapshot.iter() {
            let owned: String;
            let chunk: &str = match &entry.source {
                SlotSnapshotSource::StaticEscaped(s) => s.as_ref(),
                SlotSnapshotSource::DynamicEvent { .. } => {
                    let Some(Some(s)) = dynamic.next().await else {
                        continue;
                    };
                    owned = s;
                    &owned
                }
            };
            if combined.len().saturating_add(chunk.len()) > self.max_output_bytes {
                return Err(format!(
                    "combined slot \"{slot_name}\" output exceeds MAX_OUTPUT limit ({} > {} bytes)",
                    combined.len().saturating_add(chunk.len()),
                    self.max_output_bytes
                ));
            }
            combined.push_str(chunk);
        }
        Ok(combined)
    }

    #[doc(hidden)]
    pub fn register_slot_provider_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        slot_name: String,
        source: SlotProviderSource,
        priority: i32,
    ) -> Result<u64, String> {
        if slot_name.trim().is_empty() {
            return Err("ssr slot_name must be non-empty".to_owned());
        }
        let escaped_static = match &source {
            SlotProviderSource::Text(text) => Some(Arc::from(sanitize_guest_output(
                text,
                self.max_output_bytes,
            )?)),
            SlotProviderSource::Event(ev) => {
                if ev.trim().is_empty() {
                    return Err("ssr slot provider event_name must be non-empty".to_owned());
                }
                None
            }
        };
        self.ensure_owner_teardown(caller)?;
        let owner_id = caller.owner_id();
        let mut guard = self.slots.write().unwrap_or_else(|p| p.into_inner());
        if guard.by_id.len() >= self.max_global_slot_providers {
            return Err(format!(
                "ssr slot provider limit exceeded: global max {} slot providers reached",
                self.max_global_slot_providers
            ));
        }
        if let Some(oid) = owner_id
            && guard.by_owner.get(&oid).map_or(0, HashSet::len)
                >= self.max_slot_providers_per_plugin
        {
            return Err(format!(
                "ssr slot provider limit exceeded: max {} slot providers allowed per plugin",
                self.max_slot_providers_per_plugin
            ));
        }
        let slot_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        guard
            .by_slot
            .entry(slot_name.clone())
            .or_default()
            .insert(slot_id);
        guard.by_id.insert(
            slot_id,
            RegisteredSlotProvider {
                slot_id,
                owner_id,
                slot_name: slot_name.clone(),
                source,
                priority,
            },
        );
        if let Some(escaped) = escaped_static {
            guard.escaped_text.insert(slot_id, escaped);
        }
        if let Some(slot) = caller.plugin_handle() {
            guard.handles.insert(slot_id, slot.clone());
        }
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(slot_id);
        }
        guard.rebuild_slot_snapshot(&slot_name);
        Ok(slot_id)
    }

    #[doc(hidden)]
    pub fn unregister_slot_provider_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        slot_id: u64,
    ) -> Result<bool, String> {
        let mut guard = self.slots.write().unwrap_or_else(|p| p.into_inner());
        let Some(existing) = guard.by_id.get(&slot_id) else {
            return Ok(false);
        };
        if caller.owner_id().is_some() && existing.owner_id != caller.owner_id() {
            return Err(format!(
                "permission denied: ssr slot provider {slot_id} is owned by another plugin"
            ));
        }
        let removed = guard.by_id.remove(&slot_id).expect("slot provider present");
        guard.handles.remove(&slot_id);
        guard.escaped_text.remove(&slot_id);
        if let Some(set) = guard.by_slot.get_mut(&removed.slot_name) {
            set.remove(&slot_id);
            if set.is_empty() {
                guard.by_slot.remove(&removed.slot_name);
            }
        }
        if let Some(oid) = removed.owner_id
            && let Some(set) = guard.by_owner.get_mut(&oid)
        {
            set.remove(&slot_id);
            if set.is_empty() {
                guard.by_owner.remove(&oid);
            }
        }
        guard.rebuild_slot_snapshot(&removed.slot_name);
        Ok(true)
    }

    pub(crate) fn render_fragment_typed(
        &self,
        req: RenderFragmentRequest,
    ) -> BoxFuture<'static, Result<RenderFragmentResponse, String>> {
        let bridge = self.clone();
        Box::pin(async move {
            let renderer = bridge
                .renderers
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(&req.fragment)
                .cloned()
                .or_else(|| {
                    bridge
                        .default_renderer
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone()
                })
                .ok_or_else(|| format!("unknown SSR fragment \"{}\"", req.fragment))?;
            let mut resp = renderer(req).await?;
            if let SsrFragmentBody::Markup(ref mut markup) = resp.body {
                *markup = bridge.sanitize_fragment_markup(markup)?;
            }
            Ok(resp)
        })
    }

    pub(crate) fn render_template_typed(
        &self,
        req: RenderTemplateRequest,
    ) -> BoxFuture<'static, Result<RenderTemplateResponse, String>> {
        let bridge = self.clone();
        Box::pin(async move {
            if req.template_id.trim().is_empty() {
                return Err("ssr template_id must be non-empty".to_owned());
            }
            let renderer = bridge
                .template_renderer
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
                .ok_or_else(|| "no host template renderer registered on SsrBridge".to_owned())?;
            let resp = renderer(req).await?;
            if resp.html.len() > bridge.max_output_bytes {
                return Err(format!(
                    "rendered template exceeds MAX_OUTPUT limit ({} > {} bytes)",
                    resp.html.len(),
                    bridge.max_output_bytes
                ));
            }
            Ok(resp)
        })
    }
}

impl cordis_ssr::AsyncRenderHeadHook for SsrBridge {
    fn render_head_async<'a>(
        &'a self,
        info: &'a cordis_ssr::PageInfo,
    ) -> BoxFuture<'a, Vec<cordis_ssr::Html>> {
        Box::pin(async move {
            self.collect_head_elements(info)
                .await
                .into_iter()
                .map(cordis_ssr::HeadElement::into_html)
                .collect()
        })
    }
}

/// Creates a pre-wired `ssr` [`WasmRpcService`] bridge backed by [`SsrBridge`].
pub fn ssr_rpc_service(bridge: SsrBridge) -> WasmRpcService {
    let (b1, b2, b3, b4, b5, b6) = (
        bridge.clone(),
        bridge.clone(),
        bridge.clone(),
        bridge.clone(),
        bridge.clone(),
        bridge.clone(),
    );
    let routes = HashMap::from([
        (
            "render_fragment",
            MixedContextRoute::Async(async_ctx_route(move |_c, req: RenderFragmentRequest| {
                b1.render_fragment_typed(req)
            })),
        ),
        (
            "register_head_hook",
            MixedContextRoute::Sync(sync_route(move |c, req: RegisterHeadHookRequest| {
                Ok(RegisterHeadHookResponse {
                    hook_id: b2.register_head_hook_for_caller(c, req.event_name, req.priority)?,
                })
            })),
        ),
        (
            "unregister_head_hook",
            MixedContextRoute::Sync(sync_route(move |c, req: UnregisterHeadHookRequest| {
                Ok(UnregisterHeadHookResponse {
                    removed: b3.unregister_head_hook_for_caller(c, req.hook_id)?,
                })
            })),
        ),
        (
            "render_template",
            MixedContextRoute::Async(async_ctx_route(move |_c, req: RenderTemplateRequest| {
                b4.render_template_typed(req)
            })),
        ),
        (
            "register_slot_provider",
            MixedContextRoute::Sync(sync_route(move |c, req: RegisterSlotProviderRequest| {
                Ok(RegisterSlotProviderResponse {
                    slot_id: b5.register_slot_provider_for_caller(
                        c,
                        req.slot_name,
                        req.source,
                        req.priority,
                    )?,
                })
            })),
        ),
        (
            "unregister_slot_provider",
            MixedContextRoute::Sync(sync_route(move |c, req: UnregisterSlotProviderRequest| {
                Ok(UnregisterSlotProviderResponse {
                    removed: b6.unregister_slot_provider_for_caller(c, req.slot_id)?,
                })
            })),
        ),
    ]);
    build_mixed_context_routed_service(SERVICE_SSR, routes).with_typed_ssr(bridge)
}

// ---------------------------------------------------------------------------
// Bounded Template Config Conversion
// ---------------------------------------------------------------------------

#[cfg(feature = "template-bridge")]
struct TemplateBudget {
    nodes: usize,
    max_nodes: usize,
    bytes: usize,
    max_bytes: usize,
}

#[cfg(feature = "template-bridge")]
impl TemplateBudget {
    fn check_nodes(&self, add: usize) -> Result<usize, String> {
        let next = self.nodes.saturating_add(add);
        if next > self.max_nodes {
            return Err(format!(
                "template props expanded node count exceeds maximum ({})",
                self.max_nodes
            ));
        }
        Ok(next)
    }

    fn check_bytes(&self, add: usize) -> Result<usize, String> {
        let next = self.bytes.saturating_add(add);
        if next > self.max_bytes {
            return Err(format!(
                "template props expanded payload ({next} bytes) exceeds maximum ({} bytes)",
                self.max_bytes
            ));
        }
        Ok(next)
    }

    fn charge_nodes(&mut self, add: usize) -> Result<(), String> {
        self.nodes = self.check_nodes(add)?;
        Ok(())
    }

    fn charge_bytes(&mut self, add: usize) -> Result<(), String> {
        self.bytes = self.check_bytes(add)?;
        Ok(())
    }
}

#[cfg(feature = "template-bridge")]
fn convert_config_node(
    value: &WasmConfigValue,
    nodes: &[WasmConfigValue],
    depth: usize,
    active: &mut [bool],
    budget: &mut TemplateBudget,
) -> Result<cordis_template::TemplateValue, String> {
    budget.charge_nodes(1)?;
    match value {
        WasmConfigValue::Null => {
            budget.charge_bytes(1)?;
            Ok(cordis_template::TemplateValue::Null)
        }
        WasmConfigValue::Bool(b) => {
            budget.charge_bytes(1)?;
            Ok(cordis_template::TemplateValue::Bool(*b))
        }
        WasmConfigValue::Int(i) => {
            budget.charge_bytes(8)?;
            Ok(cordis_template::TemplateValue::Int(*i))
        }
        WasmConfigValue::Float(f) => {
            budget.charge_bytes(8)?;
            Ok(cordis_template::TemplateValue::Float(*f))
        }
        WasmConfigValue::String(s) => {
            budget.charge_bytes(s.len().saturating_add(1))?;
            Ok(cordis_template::TemplateValue::String(s.clone()))
        }
        WasmConfigValue::Array(indices) => {
            if depth >= MAX_TEMPLATE_CONFIG_DEPTH {
                return Err(format!(
                    "template props nesting depth exceeds maximum ({MAX_TEMPLATE_CONFIG_DEPTH})"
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
                        "template props array node index {idx} out of bounds (len {})",
                        nodes.len()
                    )
                })?;
                if active[i] {
                    return Err(format!("template props cycle detected at node index {idx}"));
                }
                active[i] = true;
                let res = convert_config_node(child, nodes, depth + 1, active, budget);
                active[i] = false;
                list.push(res?);
            }
            Ok(cordis_template::TemplateValue::List(list))
        }
        WasmConfigValue::Object(fields) => {
            if depth >= MAX_TEMPLATE_CONFIG_DEPTH {
                return Err(format!(
                    "template props nesting depth exceeds maximum ({MAX_TEMPLATE_CONFIG_DEPTH})"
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
                        "template props object field `{}` node index {} out of bounds (len {})",
                        field.key,
                        field.node,
                        nodes.len()
                    )
                })?;
                if active[i] {
                    return Err(format!(
                        "template props cycle detected at node index {}",
                        field.node
                    ));
                }
                active[i] = true;
                let res = convert_config_node(child, nodes, depth + 1, active, budget);
                active[i] = false;
                map.insert(field.key.clone(), res?);
            }
            Ok(cordis_template::TemplateValue::Map(map))
        }
    }
}

#[cfg(feature = "template-bridge")]
pub fn config_entries_to_template_map_bounded(
    entries: &[WasmConfigEntry],
    max_nodes: usize,
    max_bytes: usize,
) -> Result<HashMap<String, cordis_template::TemplateValue>, String> {
    if entries.is_empty() {
        return Ok(HashMap::new());
    }
    let mut budget = TemplateBudget {
        nodes: 0,
        max_nodes,
        bytes: 0,
        max_bytes,
    };
    budget.check_nodes(entries.len())?;
    budget.check_bytes(entries.len())?;
    let mut map = HashMap::with_capacity(entries.len());
    for entry in entries {
        budget.charge_bytes(entry.key.len().saturating_add(1))?;
        let mut active = vec![false; entry.nodes.len()];
        let val = convert_config_node(&entry.value, &entry.nodes, 0, &mut active, &mut budget)?;
        map.insert(entry.key.clone(), val);
    }
    Ok(map)
}

#[cfg(feature = "template-bridge")]
pub fn config_entries_to_template_map(
    entries: &[WasmConfigEntry],
) -> Result<HashMap<String, cordis_template::TemplateValue>, String> {
    config_entries_to_template_map_bounded(
        entries,
        DEFAULT_MAX_TEMPLATE_CONFIG_NODES,
        DEFAULT_MAX_TEMPLATE_CONFIG_BYTES,
    )
}
