use super::ssr::SsrBridge;
use crate::abi::{
    RenderTemplateRequest, RenderTemplateResponse, SlotProviderSource, decode_postcard,
};
use crate::host::WasmRpcCallerContext;
use crate::loader::WasmPluginHandleSlot;
use futures_util::future::BoxFuture;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// Default maximum byte length permitted for untrusted WASM guest template/slot output (64 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Default maximum layout slot providers a single WASM plugin may register concurrently.
pub const DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN: usize = 64;

/// Default global maximum layout slot providers across all plugins in an [`SsrBridge`].
pub const DEFAULT_MAX_GLOBAL_SLOT_PROVIDERS: usize = 1024;

/// Escapes untrusted WASM guest text using [`cordis_ssr::escape_text`] and enforces
/// a strict `max_output_bytes` byte cap on both the raw input and escaped output.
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

/// A named layout slot provider registered by a WASM plugin through the `ssr` RPC bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredSlotProvider {
    /// Unique host-assigned slot provider ID.
    pub slot_id: u64,
    /// Owning plugin fiber ID (`None` for trusted host registrations).
    pub owner_id: Option<u64>,
    /// Target named layout slot (e.g. `"sidebar"`, `"footer"`).
    pub slot_name: String,
    /// Untrusted guest text or dynamic event name (always escaped on host).
    pub source: SlotProviderSource,
    /// Ordering priority within the slot (lower values render earlier).
    pub priority: i32,
}

#[derive(Default)]
pub(super) struct SsrSlotsInner {
    pub(super) by_id: HashMap<u64, RegisteredSlotProvider>,
    pub(super) handles: HashMap<u64, WasmPluginHandleSlot>,
    pub(super) by_slot: HashMap<String, HashSet<u64>>,
    pub(super) by_owner: HashMap<u64, HashSet<u64>>,
}

impl SsrBridge {
    /// Configures per-plugin and global layout slot provider registration quotas.
    pub fn with_slot_limits(
        mut self,
        max_slot_providers_per_plugin: usize,
        max_global_slot_providers: usize,
    ) -> Self {
        self.max_slot_providers_per_plugin = max_slot_providers_per_plugin;
        self.max_global_slot_providers = max_global_slot_providers;
        self
    }

    /// Configures the maximum byte cap (`MAX_OUTPUT`) enforced on template and guest slot output.
    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }

    /// Returns the configured `MAX_OUTPUT` byte cap.
    pub fn max_output_bytes(&self) -> usize {
        self.max_output_bytes
    }

    /// Sets the host template renderer invoked by `ssr::render_template`.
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

    /// Builder-style helper for setting the host template renderer.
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

    /// Wires `ssr::render_template` directly to a host [`cordis_template::TemplateService`].
    ///
    /// Decodes `postcard`-encoded `HashMap<String, TemplateValue>` props (empty bytes default
    /// to an empty map) and renders the compiled template on the host.
    #[cfg(feature = "template-bridge")]
    pub fn with_template_service(self, service: Arc<cordis_template::TemplateService>) -> Self {
        self.set_template_renderer(move |req| {
            let service = Arc::clone(&service);
            Box::pin(async move {
                let props: HashMap<String, cordis_template::TemplateValue> = if req.props.is_empty()
                {
                    HashMap::new()
                } else {
                    decode_postcard(&req.props).map_err(|err| err.to_string())?
                };
                let rendered = service
                    .render(&req.template_id, &props)
                    .map_err(|err| err.to_string())?;
                Ok(RenderTemplateResponse {
                    html: rendered.html,
                })
            })
        });
        self
    }

    /// Returns the total number of registered layout slot providers in O(1) time.
    pub fn slot_provider_count(&self) -> usize {
        self.slots
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_id
            .len()
    }

    /// Returns the number of layout slot providers currently owned by `owner_id` in O(1) time.
    pub fn owner_slot_provider_count(&self, owner_id: u64) -> usize {
        self.slots
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_owner
            .get(&owner_id)
            .map_or(0, HashSet::len)
    }

    /// Looks up all registered providers for `slot_name` in O(1) hash lookup time,
    /// returned in deterministic `(priority, slot_id)` order.
    pub fn slot_providers(&self, slot_name: &str) -> Vec<RegisteredSlotProvider> {
        let guard = self.slots.read().unwrap_or_else(|p| p.into_inner());
        let Some(ids) = guard.by_slot.get(slot_name) else {
            return Vec::new();
        };
        let mut providers: Vec<RegisteredSlotProvider> = ids
            .iter()
            .filter_map(|id| guard.by_id.get(id).cloned())
            .collect();
        providers.sort_by_key(|p| (p.priority, p.slot_id));
        providers
    }

    /// Renders all guest providers registered for `slot_name` in deterministic `(priority, slot_id)`
    /// order. All guest output is treated as untrusted, HTML-escaped with [`cordis_ssr::escape_text`],
    /// and bounded by `self.max_output_bytes`.
    pub async fn render_slot(&self, slot_name: &str, payload: &[u8]) -> Result<String, String> {
        let entries: Vec<(RegisteredSlotProvider, Option<WasmPluginHandleSlot>)> = {
            let guard = self.slots.read().unwrap_or_else(|p| p.into_inner());
            let Some(ids) = guard.by_slot.get(slot_name) else {
                return Ok(String::new());
            };
            let mut list: Vec<(RegisteredSlotProvider, Option<WasmPluginHandleSlot>)> = ids
                .iter()
                .filter_map(|id| {
                    guard
                        .by_id
                        .get(id)
                        .cloned()
                        .map(|p| (p, guard.handles.get(id).cloned()))
                })
                .collect();
            list.sort_by_key(|(p, _)| (p.priority, p.slot_id));
            list
        };

        let mut combined = String::new();
        for (provider, handle_slot) in entries {
            let raw_text = match &provider.source {
                SlotProviderSource::Text(text) => text.clone(),
                SlotProviderSource::Event(event_name) => {
                    let Some(handle) = handle_slot.as_ref().and_then(WasmPluginHandleSlot::get)
                    else {
                        continue;
                    };
                    let resp_bytes = handle
                        .call_event_bytes(event_name, payload)
                        .await
                        .map_err(|err| err.to_string())?;
                    decode_postcard::<String>(&resp_bytes).map_err(|err| err.to_string())?
                }
            };
            let escaped = sanitize_guest_output(&raw_text, self.max_output_bytes)?;
            if combined.len().saturating_add(escaped.len()) > self.max_output_bytes {
                return Err(format!(
                    "combined slot \"{slot_name}\" output exceeds MAX_OUTPUT limit ({} > {} bytes)",
                    combined.len().saturating_add(escaped.len()),
                    self.max_output_bytes
                ));
            }
            combined.push_str(&escaped);
        }
        Ok(combined)
    }

    pub(super) fn register_slot_provider_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        slot_name: String,
        source: SlotProviderSource,
        priority: i32,
    ) -> Result<u64, String> {
        if slot_name.trim().is_empty() {
            return Err("ssr slot_name must be non-empty".to_owned());
        }
        match &source {
            SlotProviderSource::Text(text) => {
                // Validate untrusted guest text against MAX_OUTPUT immediately at registration.
                sanitize_guest_output(text, self.max_output_bytes)?;
            }
            SlotProviderSource::Event(event_name) => {
                if event_name.trim().is_empty() {
                    return Err("ssr slot provider event_name must be non-empty".to_owned());
                }
            }
        }
        self.ensure_owner_teardown(caller)?;
        let owner_id = caller.owner_id();
        let mut guard = self.slots.write().unwrap_or_else(|p| p.into_inner());
        if guard.by_id.len() >= self.max_global_slot_providers {
            return Err(format!(
                "ssr slot provider limit exceeded: global max {} slot providers reached",
                self.max_global_slot_providers
            ));
        }
        if let Some(oid) = owner_id {
            let owned = guard.by_owner.get(&oid).map_or(0, HashSet::len);
            if owned >= self.max_slot_providers_per_plugin {
                return Err(format!(
                    "ssr slot provider limit exceeded: max {} slot providers allowed per plugin",
                    self.max_slot_providers_per_plugin
                ));
            }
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
                slot_name,
                source,
                priority,
            },
        );
        if let Some(slot) = caller.plugin_handle() {
            guard.handles.insert(slot_id, slot.clone());
        }
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(slot_id);
        }
        Ok(slot_id)
    }

    pub(super) fn unregister_slot_provider_for_caller(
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
        let slot_empty = if let Some(set) = guard.by_slot.get_mut(&removed.slot_name) {
            set.remove(&slot_id);
            set.is_empty()
        } else {
            false
        };
        if slot_empty {
            guard.by_slot.remove(&removed.slot_name);
        }
        if let Some(oid) = removed.owner_id {
            let owner_empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                set.remove(&slot_id);
                set.is_empty()
            } else {
                false
            };
            if owner_empty {
                guard.by_owner.remove(&oid);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{
        RegisterSlotProviderRequest, RegisterSlotProviderResponse, UnregisterSlotProviderRequest,
        UnregisterSlotProviderResponse, encode_postcard,
    };
    use crate::bridges::ssr::ssr_rpc_service;
    use crate::limits::WasmResourceLimits;
    use cordis_core::{Context, EffectOutput};
    use std::sync::Mutex;

    #[tokio::test]
    async fn ssr_bridge_render_template_and_slot_providers_enforce_escaping_caps_and_cleanup() {
        let bridge = SsrBridge::new()
            .with_slot_limits(2, 3)
            .with_max_output_bytes(64)
            .with_template_renderer(|req| {
                Box::pin(async move {
                    let name: String = decode_postcard(&req.props).map_err(|e| e.to_string())?;
                    Ok(RenderTemplateResponse {
                        html: format!(
                            "<p>{}:{}</p>",
                            req.template_id,
                            cordis_ssr::escape_text(&name)
                        ),
                    })
                })
            });
        let svc = ssr_rpc_service(bridge.clone());

        let limits = WasmResourceLimits::default();
        let root_ctx = Context::new();
        let captured_ctx: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
        let captured_clone = Arc::clone(&captured_ctx);
        let plugin1_fiber = root_ctx
            .use_component(
                cordis_core::Component::new(move |ctx: Context| {
                    *captured_clone.lock().unwrap() = Some(ctx);
                    Ok(EffectOutput::None)
                })
                .with_name("plugin-1-fiber"),
            )
            .unwrap();
        plugin1_fiber.await_active().await.unwrap();
        let plugin1_ctx = captured_ctx.lock().unwrap().clone().unwrap();
        let p1 = WasmRpcCallerContext::for_plugin(101, Arc::new(HashSet::new()), &limits)
            .with_plugin_name("plugin-1")
            .with_context(plugin1_ctx);
        let p2 = WasmRpcCallerContext::for_plugin(202, Arc::new(HashSet::new()), &limits)
            .with_plugin_name("plugin-2");

        // 1. render_template RPC over postcard succeeds within MAX_OUTPUT
        let render_req = encode_postcard(&RenderTemplateRequest {
            template_id: "card".to_owned(),
            props: encode_postcard(&"<b>hi</b>").unwrap(),
        })
        .unwrap();
        let render_bytes = svc
            .call_with_context(&p1, "render_template", render_req)
            .await
            .unwrap();
        let render_resp: RenderTemplateResponse = decode_postcard(&render_bytes).unwrap();
        assert_eq!(render_resp.html, "<p>card:&lt;b&gt;hi&lt;/b&gt;</p>");

        // Oversized template output (> 64 bytes) is rejected cleanly.
        let big_req = encode_postcard(&RenderTemplateRequest {
            template_id: "card".to_owned(),
            props: encode_postcard(&"x".repeat(100)).unwrap(),
        })
        .unwrap();
        let big_err = svc
            .call_with_context(&p1, "render_template", big_req)
            .await
            .unwrap_err();
        assert!(big_err.contains("MAX_OUTPUT"), "{big_err}");

        // 2. register_slot_provider enforces escaping, MAX_OUTPUT (including escaped expansion), and quotas
        let reg_slot = |caller: &WasmRpcCallerContext, slot: &str, text: &str, priority: i32| {
            let svc = svc.clone();
            let caller = caller.clone();
            let req = encode_postcard(&RegisterSlotProviderRequest {
                slot_name: slot.to_owned(),
                source: SlotProviderSource::Text(text.to_owned()),
                priority,
            })
            .unwrap();
            async move {
                svc.call_with_context(&caller, "register_slot_provider", req)
                    .await
                    .map(|b| {
                        decode_postcard::<RegisterSlotProviderResponse>(&b)
                            .unwrap()
                            .slot_id
                    })
            }
        };

        // Raw <script> payload is accepted within 64 bytes and escaped on render.
        let s1 = reg_slot(&p1, "sidebar", "<script>x</script>", 10)
            .await
            .unwrap();
        let s2 = reg_slot(&p1, "sidebar", "alpha", 1).await.unwrap();
        assert_eq!(bridge.owner_slot_provider_count(101), 2);

        // Escaped output expansion exceeding 64 bytes (`"<"` -> `"&lt;"`, 20 * 4 = 80 > 64) is rejected.
        let expand_err = reg_slot(&p2, "sidebar", &"<".repeat(20), 0)
            .await
            .unwrap_err();
        assert!(expand_err.contains("MAX_OUTPUT"), "{expand_err}");

        // Per-plugin quota (2) rejects 3rd slot for plugin-1.
        let quota_err = reg_slot(&p1, "footer", "overflow", 0).await.unwrap_err();
        assert!(
            quota_err.contains("max 2 slot providers allowed per plugin"),
            "{quota_err}"
        );

        // Plugin-2 can register 1 slot (reaching global max 3).
        let s3 = reg_slot(&p2, "sidebar", "beta", 5).await.unwrap();
        assert_eq!(bridge.slot_provider_count(), 3);
        let global_err = reg_slot(&p2, "footer", "nope", 0).await.unwrap_err();
        assert!(
            global_err.contains("global max 3 slot providers reached"),
            "{global_err}"
        );

        // render_slot renders in (priority, slot_id) order and escapes untrusted guest markup.
        let rendered_sidebar = bridge.render_slot("sidebar", &[]).await.unwrap();
        assert_eq!(rendered_sidebar, "alphabeta&lt;script&gt;x&lt;/script&gt;");

        // Cross-plugin unregister is denied.
        let deny_req = encode_postcard(&UnregisterSlotProviderRequest { slot_id: s1 }).unwrap();
        let deny_err = svc
            .call_with_context(&p2, "unregister_slot_provider", deny_req)
            .await
            .unwrap_err();
        assert!(deny_err.contains("permission denied"), "{deny_err}");

        // Owner can unregister its own slot.
        let unreg_req = encode_postcard(&UnregisterSlotProviderRequest { slot_id: s2 }).unwrap();
        let unreg_bytes = svc
            .call_with_context(&p1, "unregister_slot_provider", unreg_req)
            .await
            .unwrap();
        assert!(
            decode_postcard::<UnregisterSlotProviderResponse>(&unreg_bytes)
                .unwrap()
                .removed
        );
        assert_eq!(bridge.owner_slot_provider_count(101), 1);

        // Disposing plugin-1's fiber/context triggers ctx.effect -> unregister_owner(101) automatically!
        plugin1_fiber.dispose().await.unwrap();
        assert_eq!(bridge.owner_slot_provider_count(101), 0);
        assert_eq!(bridge.slot_provider_count(), 1);
        assert_eq!(bridge.render_slot("sidebar", &[]).await.unwrap(), "beta");

        // Explicit unregister_owner(202) removes plugin-2's remaining slot in O(1).
        assert_eq!(bridge.unregister_owner(202), 1);
        assert_eq!(bridge.slot_provider_count(), 0);
        assert!(bridge.slot_providers("sidebar").is_empty());
        let _ = s3;
    }

    #[cfg(feature = "template-bridge")]
    #[tokio::test]
    async fn ssr_bridge_with_template_service_renders_compiled_template_over_postcard() {
        let templates = Arc::new(cordis_template::TemplateService::new());
        templates
            .register_template("widgets/greeting.astro", "<div>Hi {props.user}!</div>")
            .expect("register template");

        let bridge = SsrBridge::new().with_template_service(templates);
        let svc = ssr_rpc_service(bridge);

        let mut props = HashMap::new();
        props.insert(
            "user".to_owned(),
            cordis_template::TemplateValue::String("<Ada>".to_owned()),
        );
        let req = encode_postcard(&RenderTemplateRequest {
            template_id: "widgets/greeting.astro".to_owned(),
            props: encode_postcard(&props).unwrap(),
        })
        .unwrap();
        let resp_bytes = svc
            .call_with_context(&WasmRpcCallerContext::host(), "render_template", req)
            .await
            .unwrap();
        let resp: RenderTemplateResponse = decode_postcard(&resp_bytes).unwrap();
        assert_eq!(resp.html, "<div>Hi &lt;Ada&gt;!</div>");
    }
}
