use super::ssr::SsrBridge;
use crate::abi::{
    RenderTemplateRequest, RenderTemplateResponse, SlotProviderSource, decode_postcard,
};
use crate::host::WasmRpcCallerContext;
use crate::loader::WasmPluginHandleSlot;
use futures_util::StreamExt;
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

const DEFAULT_MAX_CONCURRENT_SLOT_PROVIDERS: usize = 16;

#[derive(Clone)]
pub(super) enum SlotSnapshotSource {
    /// Pre-escaped static text validated against `max_output_bytes` at registration.
    StaticEscaped(Arc<str>),
    /// Dynamic guest event name paired with its deferred plugin handle slot.
    DynamicEvent {
        event_name: Arc<str>,
        handle_slot: Option<WasmPluginHandleSlot>,
    },
}

#[derive(Clone)]
pub(super) struct SlotSnapshotEntry {
    pub(super) provider: RegisteredSlotProvider,
    pub(super) source: SlotSnapshotSource,
}

type SortedSlotSnapshot = Arc<[SlotSnapshotEntry]>;

#[derive(Default)]
pub(super) struct SsrSlotsInner {
    pub(super) by_id: HashMap<u64, RegisteredSlotProvider>,
    pub(super) handles: HashMap<u64, WasmPluginHandleSlot>,
    pub(super) escaped_text: HashMap<u64, Arc<str>>,
    pub(super) by_slot: HashMap<String, HashSet<u64>>,
    pub(super) by_owner: HashMap<u64, HashSet<u64>>,
    pub(super) sorted_snapshots: HashMap<String, SortedSlotSnapshot>,
}

impl SsrSlotsInner {
    pub(super) fn rebuild_slot_snapshot(&mut self, slot_name: &str) {
        let Some(ids) = self.by_slot.get(slot_name) else {
            self.sorted_snapshots.remove(slot_name);
            return;
        };
        if ids.is_empty() {
            self.sorted_snapshots.remove(slot_name);
            return;
        }
        let mut entries: Vec<SlotSnapshotEntry> = ids
            .iter()
            .filter_map(|id| {
                let provider = self.by_id.get(id)?.clone();
                let source = match &provider.source {
                    SlotProviderSource::Text(_) => {
                        let escaped = self.escaped_text.get(id).cloned()?;
                        SlotSnapshotSource::StaticEscaped(escaped)
                    }
                    SlotProviderSource::Event(event_name) => SlotSnapshotSource::DynamicEvent {
                        event_name: Arc::from(event_name.as_str()),
                        handle_slot: self.handles.get(id).cloned(),
                    },
                };
                Some(SlotSnapshotEntry { provider, source })
            })
            .collect();
        entries.sort_by_key(|entry| (entry.provider.priority, entry.provider.slot_id));
        self.sorted_snapshots
            .insert(slot_name.to_owned(), Arc::from(entries));
    }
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
    /// returned in deterministic `(priority, slot_id)` order from the cached snapshot.
    pub fn slot_providers(&self, slot_name: &str) -> Vec<RegisteredSlotProvider> {
        let snapshot = {
            let guard = self.slots.read().unwrap_or_else(|p| p.into_inner());
            let Some(snapshot) = guard.sorted_snapshots.get(slot_name) else {
                return Vec::new();
            };
            Arc::clone(snapshot)
        };
        snapshot
            .iter()
            .map(|entry| entry.provider.clone())
            .collect()
    }

    /// Renders all guest providers registered for `slot_name` in deterministic `(priority, slot_id)`
    /// order. Static text providers use pre-escaped snapshots cached at registration, while dynamic
    /// event providers execute concurrently (bounded by `DEFAULT_MAX_CONCURRENT_SLOT_PROVIDERS`).
    /// All guest output is HTML-escaped with [`cordis_ssr::escape_text`] and bounded by
    /// `self.max_output_bytes`.
    pub async fn render_slot(&self, slot_name: &str, payload: &[u8]) -> Result<String, String> {
        let snapshot: SortedSlotSnapshot = {
            let guard = self.slots.read().unwrap_or_else(|p| p.into_inner());
            let Some(snapshot) = guard.sorted_snapshots.get(slot_name) else {
                return Ok(String::new());
            };
            Arc::clone(snapshot)
        };
        if snapshot.is_empty() {
            return Ok(String::new());
        }

        let has_dynamic = snapshot
            .iter()
            .any(|entry| matches!(entry.source, SlotSnapshotSource::DynamicEvent { .. }));
        if !has_dynamic {
            let mut total_len = 0usize;
            for entry in snapshot.iter() {
                if let SlotSnapshotSource::StaticEscaped(escaped) = &entry.source {
                    total_len = total_len.saturating_add(escaped.len());
                    if total_len > self.max_output_bytes {
                        return Err(format!(
                            "combined slot \"{slot_name}\" output exceeds MAX_OUTPUT limit ({total_len} > {} bytes)",
                            self.max_output_bytes
                        ));
                    }
                }
            }
            let mut combined = String::with_capacity(total_len);
            for entry in snapshot.iter() {
                if let SlotSnapshotSource::StaticEscaped(escaped) = &entry.source {
                    combined.push_str(escaped);
                }
            }
            return Ok(combined);
        }

        let max_output_bytes = self.max_output_bytes;
        let mut dynamic_results = futures_util::stream::iter(snapshot.iter().filter_map(|entry| {
            let SlotSnapshotSource::DynamicEvent {
                event_name,
                handle_slot,
            } = &entry.source
            else {
                return None;
            };
            let event_name = Arc::clone(event_name);
            let handle_slot = handle_slot.clone();
            Some(async move {
                let Some(handle) = handle_slot.as_ref().and_then(WasmPluginHandleSlot::get) else {
                    return Ok(None);
                };
                let resp_bytes = handle
                    .call_event_bytes(&event_name, payload)
                    .await
                    .map_err(|err| err.to_string())?;
                let raw_text =
                    decode_postcard::<String>(&resp_bytes).map_err(|err| err.to_string())?;
                let escaped = sanitize_guest_output(&raw_text, max_output_bytes)?;
                Ok::<Option<String>, String>(Some(escaped))
            })
        }))
        .buffered(DEFAULT_MAX_CONCURRENT_SLOT_PROVIDERS);

        let mut combined = String::new();
        for entry in snapshot.iter() {
            let owned: String;
            let chunk: &str = match &entry.source {
                SlotSnapshotSource::StaticEscaped(escaped) => escaped.as_ref(),
                SlotSnapshotSource::DynamicEvent { .. } => {
                    let Some(result) = dynamic_results.next().await else {
                        continue;
                    };
                    let Some(escaped) = result? else {
                        continue;
                    };
                    owned = escaped;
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
        let escaped_static: Option<Arc<str>> = match &source {
            SlotProviderSource::Text(text) => {
                // Validate and escape untrusted guest text once at registration.
                Some(Arc::from(sanitize_guest_output(
                    text,
                    self.max_output_bytes,
                )?))
            }
            SlotProviderSource::Event(event_name) => {
                if event_name.trim().is_empty() {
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
        guard.escaped_text.remove(&slot_id);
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
        guard.rebuild_slot_snapshot(&removed.slot_name);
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

    fn escape_wat_bytes(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 3);
        for &b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "\\{b:02x}");
        }
        out
    }

    /// Builds a WASM plugin whose `on-event` delegates to `service#call(svc, event_name, payload)`.
    fn slot_rpc_plugin_wasm(service_name: &str) -> Vec<u8> {
        let svc_hex = escape_wat_bytes(service_name.as_bytes());
        let svc_len = service_name.len();
        let wat = format!(
            r#"
(component
  (import "cordis:plugin/service@0.1.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $svc "call" (func $svc_call))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))
    (data (i32.const 64) "{svc_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (call $svc_call
        (i32.const 64) (i32.const {svc_len})
        (local.get $ev_ptr) (local.get $ev_len)
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "svc_call" (func $core_svc_call))
    ))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
        );
        wat::parse_str(&wat).expect("valid slot rpc plugin WAT")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ssr_slot_caches_sorted_pre_escaped_snapshots_dispatches_concurrently_and_invalidates()
    {
        use crate::host::WasmRpcService;
        use crate::loader::{WasmPluginLoader, WasmPluginObserver};
        use crate::signature::WasmTrustPolicy;
        use cordis_core::{FiberOptions, FiberSnapshot, Inject};
        use std::time::Duration;

        let ctx = Context::new();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        {
            let barrier = Arc::clone(&barrier);
            ctx.provide_named(
                "slot_backend",
                Arc::new(WasmRpcService::new(
                    "slot_backend",
                    move |method, payload| {
                        let barrier = Arc::clone(&barrier);
                        let method = method.to_owned();
                        Box::pin(async move {
                            let tag = String::from_utf8(payload).unwrap_or_default();
                            // Both dynamic slot providers MUST reach this barrier concurrently.
                            barrier.wait().await;
                            let text = match method.as_str() {
                                "slot:early" => format!("<early:{tag}>"),
                                "slot:late" => format!("<late:{tag}>"),
                                other => return Err(format!("unexpected slot event {other}")),
                            };
                            encode_postcard(&text).map_err(|e| e.to_string())
                        })
                    },
                )),
            )
            .unwrap();
        }

        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let wasm_bytes = slot_rpc_plugin_wasm("slot_backend");
        let compiled_a = loader
            .compile_bytes_async("slot-plugin-a", wasm_bytes.clone())
            .await
            .unwrap();
        let compiled_b = loader
            .compile_bytes_async("slot-plugin-b", wasm_bytes)
            .await
            .unwrap();

        let obs_a = WasmPluginObserver::new();
        let obs_b = WasmPluginObserver::new();
        let comp_a = loader.into_component_with_observer(
            compiled_a,
            Inject::from_names(["slot_backend"]),
            Some(obs_a.clone()),
        );
        let comp_b = loader.into_component_with_observer(
            compiled_b,
            Inject::from_names(["slot_backend"]),
            Some(obs_b.clone()),
        );

        let fiber_a = ctx
            .components()
            .use_component_with(comp_a, Arc::new(()), FiberOptions::default())
            .unwrap();
        let fiber_b = ctx
            .components()
            .use_component_with(comp_b, Arc::new(()), FiberOptions::default())
            .unwrap();
        assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
        assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

        let bridge = SsrBridge::new().with_max_output_bytes(128);
        let slot_a = WasmPluginHandleSlot::new();
        let slot_b = WasmPluginHandleSlot::new();

        let caller_a = WasmRpcCallerContext::for_plugin(
            101,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_handle(slot_a.clone());
        let caller_b = WasmRpcCallerContext::for_plugin(
            202,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_handle(slot_b.clone());

        // Register out of priority order: late (20), static middle (10), early (5).
        let id_late = bridge
            .register_slot_provider_for_caller(
                &caller_b,
                "sidebar".to_owned(),
                SlotProviderSource::Event("slot:late".to_owned()),
                20,
            )
            .unwrap();
        let id_static = bridge
            .register_slot_provider_for_caller(
                &caller_a,
                "sidebar".to_owned(),
                SlotProviderSource::Text("<mid>".to_owned()),
                10,
            )
            .unwrap();
        let id_early = bridge
            .register_slot_provider_for_caller(
                &caller_a,
                "sidebar".to_owned(),
                SlotProviderSource::Event("slot:early".to_owned()),
                5,
            )
            .unwrap();
        // Also register an unrelated slot owned by caller_b to verify selective invalidation.
        let id_footer = bridge
            .register_slot_provider_for_caller(
                &caller_b,
                "footer".to_owned(),
                SlotProviderSource::Text("<b>foot</b>".to_owned()),
                0,
            )
            .unwrap();

        // Populate handles AFTER registration (deferred handle resolution).
        slot_a.set(obs_a.latest_handle().unwrap());
        slot_b.set(obs_b.latest_handle().unwrap());

        // Verify cached snapshot pointer stability across reads and pre-escaped static text.
        let sidebar_snap_1 = Arc::clone(
            bridge
                .slots
                .read()
                .unwrap()
                .sorted_snapshots
                .get("sidebar")
                .unwrap(),
        );
        let footer_snap_1 = Arc::clone(
            bridge
                .slots
                .read()
                .unwrap()
                .sorted_snapshots
                .get("footer")
                .unwrap(),
        );
        match &sidebar_snap_1[1].source {
            SlotSnapshotSource::StaticEscaped(escaped) => {
                assert_eq!(escaped.as_ref(), "&lt;mid&gt;")
            }
            SlotSnapshotSource::DynamicEvent { .. } => panic!("expected static pre-escaped entry"),
        }

        // slot_providers() reads from cached snapshot and preserves raw source.
        let providers = bridge.slot_providers("sidebar");
        let sidebar_snap_2 = Arc::clone(
            bridge
                .slots
                .read()
                .unwrap()
                .sorted_snapshots
                .get("sidebar")
                .unwrap(),
        );
        assert!(Arc::ptr_eq(&sidebar_snap_1, &sidebar_snap_2));
        assert_eq!(
            providers.iter().map(|p| p.slot_id).collect::<Vec<_>>(),
            vec![id_early, id_static, id_late]
        );
        assert_eq!(
            providers[1].source,
            SlotProviderSource::Text("<mid>".to_owned())
        );

        // Concurrent dynamic dispatch (proven by 2-party barrier) + deterministic (priority, slot_id) order.
        let rendered = tokio::time::timeout(
            Duration::from_secs(5),
            bridge.render_slot("sidebar", b"req"),
        )
        .await
        .expect("dynamic slot providers must execute concurrently to pass 2-party barrier")
        .unwrap();
        assert_eq!(rendered, "&lt;early:req&gt;&lt;mid&gt;&lt;late:req&gt;");

        // Unregistering a single provider rebuilds only the affected slot's snapshot.
        assert!(
            bridge
                .unregister_slot_provider_for_caller(&caller_a, id_early)
                .unwrap()
        );
        let sidebar_snap_3 = Arc::clone(
            bridge
                .slots
                .read()
                .unwrap()
                .sorted_snapshots
                .get("sidebar")
                .unwrap(),
        );
        let footer_snap_2 = Arc::clone(
            bridge
                .slots
                .read()
                .unwrap()
                .sorted_snapshots
                .get("footer")
                .unwrap(),
        );
        assert!(!Arc::ptr_eq(&sidebar_snap_2, &sidebar_snap_3));
        assert!(Arc::ptr_eq(&footer_snap_1, &footer_snap_2));
        assert_eq!(
            bridge
                .slot_providers("sidebar")
                .iter()
                .map(|p| p.slot_id)
                .collect::<Vec<_>>(),
            vec![id_static, id_late]
        );

        // Owner teardown for owner 101 removes its remaining sidebar provider without touching footer.
        assert_eq!(bridge.unregister_owner(101), 1);
        let footer_snap_3 = Arc::clone(
            bridge
                .slots
                .read()
                .unwrap()
                .sorted_snapshots
                .get("footer")
                .unwrap(),
        );
        assert!(Arc::ptr_eq(&footer_snap_1, &footer_snap_3));
        assert_eq!(
            bridge
                .slot_providers("sidebar")
                .iter()
                .map(|p| p.slot_id)
                .collect::<Vec<_>>(),
            vec![id_late]
        );

        // Static-only slot renders from pre-escaped snapshot and enforces combined MAX_OUTPUT.
        assert_eq!(
            bridge.render_slot("footer", &[]).await.unwrap(),
            "&lt;b&gt;foot&lt;/b&gt;"
        );
        let _ = id_footer;

        // Owner teardown for owner 202 removes both sidebar and footer snapshots completely.
        assert_eq!(bridge.unregister_owner(202), 2);
        assert!(bridge.slots.read().unwrap().sorted_snapshots.is_empty());
        assert!(bridge.slot_providers("sidebar").is_empty());
        assert!(bridge.slot_providers("footer").is_empty());
        assert_eq!(bridge.render_slot("sidebar", &[]).await.unwrap(), "");

        fiber_a.dispose().await.unwrap();
        fiber_b.dispose().await.unwrap();
        assert!(obs_a.drop_tracker().all_dropped());
        assert!(obs_b.drop_tracker().all_dropped());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ssr_slot_returns_first_error_in_deterministic_order_and_enforces_output_caps() {
        use crate::host::WasmRpcService;
        use crate::loader::{WasmPluginLoader, WasmPluginObserver};
        use crate::signature::WasmTrustPolicy;
        use cordis_core::{FiberOptions, FiberSnapshot, Inject};
        use std::time::Duration;

        let ctx = Context::new();
        let late_failed = Arc::new(tokio::sync::Notify::new());
        {
            let late_failed = Arc::clone(&late_failed);
            ctx.provide_named(
                "slot_err_backend",
                Arc::new(WasmRpcService::new(
                    "slot_err_backend",
                    move |method, _payload| {
                        let late_failed = Arc::clone(&late_failed);
                        let method = method.to_owned();
                        Box::pin(async move {
                            match method.as_str() {
                                "err:late" => {
                                    // Finish and fail FIRST, then unblock err:early.
                                    late_failed.notify_one();
                                    Err("late-priority-failure".to_owned())
                                }
                                "err:early" => {
                                    // Wait until err:late has already failed, proving concurrent
                                    // execution while still returning the earlier priority error.
                                    late_failed.notified().await;
                                    Err("early-priority-failure".to_owned())
                                }
                                "cap:oversized" => {
                                    encode_postcard(&"x".repeat(40)).map_err(|e| e.to_string())
                                }
                                "cap:chunk" => {
                                    encode_postcard(&"a".repeat(20)).map_err(|e| e.to_string())
                                }
                                other => Err(format!("unexpected event {other}")),
                            }
                        })
                    },
                )),
            )
            .unwrap();
        }

        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let wasm_bytes = slot_rpc_plugin_wasm("slot_err_backend");
        let compiled_a = loader
            .compile_bytes_async("err-plugin-a", wasm_bytes.clone())
            .await
            .unwrap();
        let compiled_b = loader
            .compile_bytes_async("err-plugin-b", wasm_bytes)
            .await
            .unwrap();

        let obs_a = WasmPluginObserver::new();
        let obs_b = WasmPluginObserver::new();
        let comp_a = loader.into_component_with_observer(
            compiled_a,
            Inject::from_names(["slot_err_backend"]),
            Some(obs_a.clone()),
        );
        let comp_b = loader.into_component_with_observer(
            compiled_b,
            Inject::from_names(["slot_err_backend"]),
            Some(obs_b.clone()),
        );

        let fiber_a = ctx
            .components()
            .use_component_with(comp_a, Arc::new(()), FiberOptions::default())
            .unwrap();
        let fiber_b = ctx
            .components()
            .use_component_with(comp_b, Arc::new(()), FiberOptions::default())
            .unwrap();
        assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
        assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

        let bridge = SsrBridge::new().with_max_output_bytes(32);
        let slot_a = WasmPluginHandleSlot::new();
        let slot_b = WasmPluginHandleSlot::new();
        slot_a.set(obs_a.latest_handle().unwrap());
        slot_b.set(obs_b.latest_handle().unwrap());

        let caller_a = WasmRpcCallerContext::for_plugin(
            301,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_handle(slot_a);
        let caller_b = WasmRpcCallerContext::for_plugin(
            302,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_handle(slot_b);

        // 1. Deterministic first-error order: err:late fails first, but err:early has lower priority (1 < 10).
        bridge
            .register_slot_provider_for_caller(
                &caller_b,
                "err_slot".to_owned(),
                SlotProviderSource::Event("err:late".to_owned()),
                10,
            )
            .unwrap();
        bridge
            .register_slot_provider_for_caller(
                &caller_a,
                "err_slot".to_owned(),
                SlotProviderSource::Event("err:early".to_owned()),
                1,
            )
            .unwrap();

        let err = tokio::time::timeout(Duration::from_secs(5), bridge.render_slot("err_slot", &[]))
            .await
            .expect("concurrent error dispatch must not deadlock")
            .unwrap_err();
        assert!(
            err.contains("early-priority-failure"),
            "expected earlier priority error, got: {err}"
        );

        // 2. Single dynamic response exceeding max_output_bytes (40 > 32) is rejected.
        bridge
            .register_slot_provider_for_caller(
                &caller_a,
                "oversized_dyn".to_owned(),
                SlotProviderSource::Event("cap:oversized".to_owned()),
                0,
            )
            .unwrap();
        let oversized_err = bridge.render_slot("oversized_dyn", &[]).await.unwrap_err();
        assert!(oversized_err.contains("MAX_OUTPUT"), "{oversized_err}");

        // 3. Combined dynamic output exceeding max_output_bytes (20 + 20 = 40 > 32) is rejected.
        bridge
            .register_slot_provider_for_caller(
                &caller_a,
                "combined_dyn".to_owned(),
                SlotProviderSource::Event("cap:chunk".to_owned()),
                1,
            )
            .unwrap();
        bridge
            .register_slot_provider_for_caller(
                &caller_b,
                "combined_dyn".to_owned(),
                SlotProviderSource::Event("cap:chunk".to_owned()),
                2,
            )
            .unwrap();
        let combined_dyn_err = bridge.render_slot("combined_dyn", &[]).await.unwrap_err();
        assert!(
            combined_dyn_err.contains("combined slot \"combined_dyn\" output exceeds MAX_OUTPUT"),
            "{combined_dyn_err}"
        );

        // 4. Combined static-only output exceeding max_output_bytes (20 + 20 = 40 > 32) is rejected.
        bridge
            .register_slot_provider_for_caller(
                &caller_a,
                "combined_static".to_owned(),
                SlotProviderSource::Text("s".repeat(20)),
                1,
            )
            .unwrap();
        bridge
            .register_slot_provider_for_caller(
                &caller_b,
                "combined_static".to_owned(),
                SlotProviderSource::Text("s".repeat(20)),
                2,
            )
            .unwrap();
        let combined_static_err = bridge
            .render_slot("combined_static", &[])
            .await
            .unwrap_err();
        assert!(
            combined_static_err
                .contains("combined slot \"combined_static\" output exceeds MAX_OUTPUT"),
            "{combined_static_err}"
        );

        fiber_a.dispose().await.unwrap();
        fiber_b.dispose().await.unwrap();
        assert!(obs_a.drop_tracker().all_dropped());
        assert!(obs_b.drop_tracker().all_dropped());
    }
}
