use super::routing::{MixedContextRoute, build_mixed_context_routed_service};
use super::ssr_hooks::{
    DEFAULT_MAX_GLOBAL_HEAD_ELEMENTS, DEFAULT_MAX_HEAD_BYTES_PER_HOOK,
    DEFAULT_MAX_HEAD_ELEMENTS_PER_HOOK, DEFAULT_MAX_TOTAL_HEAD_BYTES, SsrHooksInner,
};
use super::ssr_slots::{
    DEFAULT_MAX_GLOBAL_SLOT_PROVIDERS, DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN, SsrSlotsInner,
};
use crate::abi::{
    RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest,
    RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse,
    RenderTemplateRequest, RenderTemplateResponse, SERVICE_SSR, SsrFragmentBody, SsrHeadElement,
    UnregisterHeadHookRequest, UnregisterHeadHookResponse, UnregisterSlotProviderRequest,
    UnregisterSlotProviderResponse, decode_postcard, encode_postcard,
};
use crate::host::{WasmRpcCallerContext, WasmRpcService};
use crate::limits::DEFAULT_MAX_GLOBAL_HEAD_HOOKS;
use cordis_core::EffectOutput;
use futures_util::future::BoxFuture;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};

/// Async fragment renderer callback registered on [`SsrBridge`].
pub type SsrFragmentRenderer = Arc<
    dyn Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
        + Send
        + Sync
        + 'static,
>;

/// Async template renderer callback registered on [`SsrBridge`] for `ssr::render_template`.
pub type SsrTemplateRenderer = Arc<
    dyn Fn(RenderTemplateRequest) -> BoxFuture<'static, Result<RenderTemplateResponse, String>>
        + Send
        + Sync
        + 'static,
>;

/// Thread-safe SSR fragment, template, `<head>` hook, and layout slot bridge shared
/// between [`ssr_rpc_service`] and the host's [`cordis_ssr`] renderer.
#[derive(Clone)]
pub struct SsrBridge {
    pub(super) next_id: Arc<AtomicU64>,
    pub(super) max_head_hooks_per_plugin: Option<usize>,
    pub(super) max_global_head_hooks: usize,
    pub(super) max_head_elements_per_hook: usize,
    pub(super) max_global_head_elements: usize,
    pub(super) max_head_bytes_per_hook: usize,
    pub(super) max_total_head_bytes: usize,
    pub(super) max_slot_providers_per_plugin: usize,
    pub(super) max_global_slot_providers: usize,
    pub(super) max_output_bytes: usize,
    pub(super) renderers: Arc<RwLock<HashMap<String, SsrFragmentRenderer>>>,
    pub(super) default_renderer: Arc<RwLock<Option<SsrFragmentRenderer>>>,
    pub(super) template_renderer: Arc<RwLock<Option<SsrTemplateRenderer>>>,
    pub(super) hooks: Arc<RwLock<SsrHooksInner>>,
    pub(super) slots: Arc<RwLock<SsrSlotsInner>>,
}

impl Default for SsrBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl SsrBridge {
    /// Creates an empty [`SsrBridge`] with default `<head>` hook, slot provider, and output caps.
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

    /// Creates an empty [`SsrBridge`] with explicit per-plugin and global `<head>` hook caps.
    pub fn with_limits(max_head_hooks_per_plugin: usize, max_global_head_hooks: usize) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_head_hooks_per_plugin: Some(max_head_hooks_per_plugin),
            max_global_head_hooks,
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

    /// Registers an async renderer for a named SSR fragment (O(1) lookup).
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

    /// Builder-style helper for registering a named SSR fragment renderer.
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

    /// Sets a fallback renderer invoked when no named fragment renderer matches.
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

    /// Builder-style helper for setting a fallback SSR fragment renderer.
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

    /// Converts a wire [`SsrHeadElement`] into a [`cordis_ssr::HeadElement`].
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

    /// Converts a wire [`SsrFragmentBody`] into a [`cordis_ssr::FragmentBody`],
    /// sanitizing [`SsrFragmentBody::Markup`] with [`cordis_ssr::sanitize_html_fragment`].
    pub fn to_ssr_fragment_body(body: &SsrFragmentBody) -> cordis_ssr::FragmentBody {
        match body {
            SsrFragmentBody::Text(text) => cordis_ssr::FragmentBody::Text(text.clone()),
            SsrFragmentBody::Markup(markup) => {
                cordis_ssr::FragmentBody::Markup(cordis_ssr::sanitize_html_fragment(markup))
            }
            SsrFragmentBody::Error(err) => cordis_ssr::FragmentBody::Error(err.clone()),
        }
    }

    /// Sanitizes untrusted guest fragment markup via [`cordis_ssr::sanitize_html_fragment`]
    /// and enforces `self.max_output_bytes` on both raw input and sanitized output.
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

    /// Converts a wire [`SsrFragmentBody`] into a [`cordis_ssr::FragmentBody`],
    /// sanitizing [`SsrFragmentBody::Markup`] and enforcing `self.max_output_bytes`.
    pub fn to_bounded_ssr_fragment_body(
        &self,
        body: &SsrFragmentBody,
    ) -> Result<cordis_ssr::FragmentBody, String> {
        match body {
            SsrFragmentBody::Text(text) => Ok(cordis_ssr::FragmentBody::Text(text.clone())),
            SsrFragmentBody::Markup(markup) => Ok(cordis_ssr::FragmentBody::Markup(
                self.sanitize_fragment_markup(markup)?,
            )),
            SsrFragmentBody::Error(err) => Ok(cordis_ssr::FragmentBody::Error(err.clone())),
        }
    }

    pub(super) fn ensure_owner_teardown(
        &self,
        caller: &WasmRpcCallerContext,
    ) -> Result<(), String> {
        let (Some(owner_id), Some(ctx)) = (caller.owner_id(), caller.ctx()) else {
            return Ok(());
        };
        let needs_hook = {
            let mut guard = self.hooks.write().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.insert(owner_id)
        };
        if !needs_hook {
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

    /// Removes all `<head>` hooks and layout slot providers owned by `owner_id` in O(1)
    /// amortized time per owned entry, returning the total number of removed registrations.
    pub fn unregister_owner(&self, owner_id: u64) -> usize {
        let mut removed = 0usize;
        {
            let mut guard = self.hooks.write().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.remove(&owner_id);
            if let Some(ids) = guard.by_owner.remove(&owner_id) {
                let mut removed_hooks = 0usize;
                for id in ids {
                    guard.handles.remove(&id);
                    if guard.by_id.remove(&id).is_some() {
                        removed_hooks += 1;
                    }
                }
                if removed_hooks > 0 {
                    guard.rebuild_snapshot();
                    removed += removed_hooks;
                }
            }
        }
        {
            let mut guard = self.slots.write().unwrap_or_else(|p| p.into_inner());
            if let Some(ids) = guard.by_owner.remove(&owner_id) {
                let mut affected_slots = HashSet::new();
                for id in ids {
                    guard.handles.remove(&id);
                    guard.escaped_text.remove(&id);
                    if let Some(entry) = guard.by_id.remove(&id) {
                        removed += 1;
                        let empty = if let Some(set) = guard.by_slot.get_mut(&entry.slot_name) {
                            set.remove(&id);
                            set.is_empty()
                        } else {
                            false
                        };
                        if empty {
                            guard.by_slot.remove(&entry.slot_name);
                        }
                        affected_slots.insert(entry.slot_name);
                    }
                }
                for slot_name in affected_slots {
                    guard.rebuild_slot_snapshot(&slot_name);
                }
            }
        }
        removed
    }

    pub(crate) fn render_fragment_typed(
        &self,
        req: RenderFragmentRequest,
    ) -> BoxFuture<'static, Result<RenderFragmentResponse, String>> {
        let bridge = self.clone();
        Box::pin(async move {
            let renderer = {
                let map = bridge.renderers.read().unwrap_or_else(|p| p.into_inner());
                map.get(&req.fragment).cloned()
            }
            .or_else(|| {
                bridge
                    .default_renderer
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
            });
            let Some(renderer) = renderer else {
                return Err(format!("unknown SSR fragment \"{}\"", req.fragment));
            };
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
                .clone();
            let Some(renderer) = renderer else {
                return Err("no host template renderer registered on SsrBridge".to_owned());
            };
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

/// Creates a pre-wired `ssr` [`WasmRpcService`] bridge backed by [`SsrBridge`].
///
/// Supported methods:
/// - `"render_fragment"`: [`RenderFragmentRequest`] -> [`RenderFragmentResponse`]
/// - `"register_head_hook"`: [`RegisterHeadHookRequest`] -> [`RegisterHeadHookResponse`]
/// - `"unregister_head_hook"`: [`UnregisterHeadHookRequest`] -> [`UnregisterHeadHookResponse`]
/// - `"render_template"`: [`RenderTemplateRequest`] -> [`RenderTemplateResponse`]
/// - `"register_slot_provider"`: [`RegisterSlotProviderRequest`] -> [`RegisterSlotProviderResponse`]
/// - `"unregister_slot_provider"`: [`UnregisterSlotProviderRequest`] -> [`UnregisterSlotProviderResponse`]
pub fn ssr_rpc_service(bridge: SsrBridge) -> WasmRpcService {
    let mut routes: HashMap<&'static str, MixedContextRoute> = HashMap::with_capacity(6);

    {
        let bridge = bridge.clone();
        routes.insert(
            "render_fragment",
            MixedContextRoute::Async(Arc::new(move |_caller, payload| {
                let bridge = bridge.clone();
                Box::pin(async move {
                    let req: RenderFragmentRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let resp = bridge.render_fragment_typed(req).await?;
                    encode_postcard(&resp).map_err(|err| err.to_string())
                })
            })),
        );
    }

    {
        let bridge = bridge.clone();
        routes.insert(
            "register_head_hook",
            MixedContextRoute::Sync(Arc::new(move |caller, payload| {
                let req: RegisterHeadHookRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let hook_id =
                    bridge.register_head_hook_for_caller(caller, req.event_name, req.priority)?;
                encode_postcard(&RegisterHeadHookResponse { hook_id })
                    .map_err(|err| err.to_string())
            })),
        );
    }

    {
        let bridge = bridge.clone();
        routes.insert(
            "unregister_head_hook",
            MixedContextRoute::Sync(Arc::new(move |caller, payload| {
                let req: UnregisterHeadHookRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let removed = bridge.unregister_head_hook_for_caller(caller, req.hook_id)?;
                encode_postcard(&UnregisterHeadHookResponse { removed })
                    .map_err(|err| err.to_string())
            })),
        );
    }

    {
        let bridge = bridge.clone();
        routes.insert(
            "render_template",
            MixedContextRoute::Async(Arc::new(move |_caller, payload| {
                let bridge = bridge.clone();
                Box::pin(async move {
                    let req: RenderTemplateRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let resp = bridge.render_template_typed(req).await?;
                    encode_postcard(&resp).map_err(|err| err.to_string())
                })
            })),
        );
    }

    {
        let bridge = bridge.clone();
        routes.insert(
            "register_slot_provider",
            MixedContextRoute::Sync(Arc::new(move |caller, payload| {
                let req: RegisterSlotProviderRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let slot_id = bridge.register_slot_provider_for_caller(
                    caller,
                    req.slot_name,
                    req.source,
                    req.priority,
                )?;
                encode_postcard(&RegisterSlotProviderResponse { slot_id })
                    .map_err(|err| err.to_string())
            })),
        );
    }

    {
        let bridge = bridge.clone();
        routes.insert(
            "unregister_slot_provider",
            MixedContextRoute::Sync(Arc::new(move |caller, payload| {
                let req: UnregisterSlotProviderRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let removed = bridge.unregister_slot_provider_for_caller(caller, req.slot_id)?;
                encode_postcard(&UnregisterSlotProviderResponse { removed })
                    .map_err(|err| err.to_string())
            })),
        );
    }

    build_mixed_context_routed_service(SERVICE_SSR, routes).with_typed_ssr(bridge)
}
