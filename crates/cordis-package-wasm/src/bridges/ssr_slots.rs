use super::ssr::SsrBridge;
#[cfg(feature = "template-bridge")]
use crate::abi::WasmConfigValue;
use crate::abi::{
    RenderTemplateRequest, RenderTemplateResponse, SlotProviderSource, WasmConfigEntry,
    WasmPluginAbiVersion, decode_postcard,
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

/// Maximum nesting depth permitted when converting [`WasmConfigEntry`] trees to
/// [`cordis_template::TemplateValue`].
#[cfg(feature = "template-bridge")]
pub const MAX_TEMPLATE_CONFIG_DEPTH: usize = 64;

/// Default maximum total expanded nodes permitted when converting [`WasmConfigEntry`] trees via
/// [`config_entries_to_template_map`].
#[cfg(feature = "template-bridge")]
pub const DEFAULT_MAX_TEMPLATE_CONFIG_NODES: usize = 16_384;

/// Default maximum expanded byte budget permitted when converting [`WasmConfigEntry`] trees via
/// [`config_entries_to_template_map`] (1 MiB).
#[cfg(feature = "template-bridge")]
pub const DEFAULT_MAX_TEMPLATE_CONFIG_BYTES: usize = crate::limits::DEFAULT_MAX_PAYLOAD_BYTES;

#[cfg(feature = "template-bridge")]
struct TemplateConversionBudget {
    nodes_used: usize,
    max_nodes: usize,
    bytes_used: usize,
    max_bytes: usize,
}

#[cfg(feature = "template-bridge")]
impl TemplateConversionBudget {
    const fn new(max_nodes: usize, max_bytes: usize) -> Self {
        Self {
            nodes_used: 0,
            max_nodes,
            bytes_used: 0,
            max_bytes,
        }
    }

    #[inline]
    fn charge_nodes(&mut self, count: usize) -> Result<(), String> {
        let next = self.nodes_used.saturating_add(count);
        if next > self.max_nodes {
            return Err(format!(
                "template props expanded node count exceeds maximum ({})",
                self.max_nodes
            ));
        }
        self.nodes_used = next;
        Ok(())
    }

    #[inline]
    fn check_additional_nodes(&self, count: usize) -> Result<(), String> {
        if self.nodes_used.saturating_add(count) > self.max_nodes {
            return Err(format!(
                "template props expanded node count exceeds maximum ({})",
                self.max_nodes
            ));
        }
        Ok(())
    }

    #[inline]
    fn charge_bytes(&mut self, bytes: usize) -> Result<(), String> {
        let next = self.bytes_used.saturating_add(bytes);
        if next > self.max_bytes {
            return Err(format!(
                "template props expanded payload ({next} bytes) exceeds maximum ({} bytes)",
                self.max_bytes
            ));
        }
        self.bytes_used = next;
        Ok(())
    }

    #[inline]
    fn check_additional_bytes(&self, bytes: usize) -> Result<(), String> {
        let next = self.bytes_used.saturating_add(bytes);
        if next > self.max_bytes {
            return Err(format!(
                "template props expanded payload ({next} bytes) exceeds maximum ({} bytes)",
                self.max_bytes
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "template-bridge")]
fn convert_wasm_config_node(
    value: &WasmConfigValue,
    nodes: &[WasmConfigValue],
    depth: usize,
    active: &mut [bool],
    budget: &mut TemplateConversionBudget,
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
            budget.check_additional_nodes(indices.len())?;
            budget.check_additional_bytes(indices.len())?;
            let mut list = Vec::with_capacity(indices.len());
            for &idx in indices {
                let idx_usize = idx as usize;
                let child = nodes.get(idx_usize).ok_or_else(|| {
                    format!(
                        "template props array node index {idx} out of bounds (len {})",
                        nodes.len()
                    )
                })?;
                if active[idx_usize] {
                    return Err(format!("template props cycle detected at node index {idx}"));
                }
                active[idx_usize] = true;
                let converted = convert_wasm_config_node(child, nodes, depth + 1, active, budget);
                active[idx_usize] = false;
                list.push(converted?);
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
            budget.check_additional_nodes(fields.len())?;
            budget.check_additional_bytes(fields.len())?;
            let mut map = HashMap::with_capacity(fields.len());
            for field in fields {
                budget.charge_bytes(field.key.len().saturating_add(1))?;
                let idx_usize = field.node as usize;
                let child = nodes.get(idx_usize).ok_or_else(|| {
                    format!(
                        "template props object field `{}` node index {} out of bounds (len {})",
                        field.key,
                        field.node,
                        nodes.len()
                    )
                })?;
                if active[idx_usize] {
                    return Err(format!(
                        "template props cycle detected at node index {}",
                        field.node
                    ));
                }
                active[idx_usize] = true;
                let converted = convert_wasm_config_node(child, nodes, depth + 1, active, budget);
                active[idx_usize] = false;
                map.insert(field.key.clone(), converted?);
            }
            Ok(cordis_template::TemplateValue::Map(map))
        }
    }
}

/// Converts typed `0.2.0` [`WasmConfigEntry`] props directly into a
/// `HashMap<String, cordis_template::TemplateValue>` with bounded depth, O(1) active-path cycle
/// detection, and custom shared expanded node and byte budgets.
#[cfg(feature = "template-bridge")]
pub fn config_entries_to_template_map_bounded(
    entries: &[WasmConfigEntry],
    max_nodes: usize,
    max_bytes: usize,
) -> Result<HashMap<String, cordis_template::TemplateValue>, String> {
    if entries.is_empty() {
        return Ok(HashMap::new());
    }
    let mut budget = TemplateConversionBudget::new(max_nodes, max_bytes);
    budget.check_additional_nodes(entries.len())?;
    budget.check_additional_bytes(entries.len())?;
    let mut map = HashMap::with_capacity(entries.len());
    for entry in entries {
        budget.charge_bytes(entry.key.len().saturating_add(1))?;
        let mut active = if entry.nodes.is_empty() {
            Vec::new()
        } else {
            vec![false; entry.nodes.len()]
        };
        let value =
            convert_wasm_config_node(&entry.value, &entry.nodes, 0, &mut active, &mut budget)?;
        map.insert(entry.key.clone(), value);
    }
    Ok(map)
}

/// Converts typed `0.2.0` [`WasmConfigEntry`] props directly into a
/// `HashMap<String, cordis_template::TemplateValue>` with bounded depth, O(1) active-path cycle
/// detection, O(1) node indexing, and default expanded node and byte caps.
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
#[doc(hidden)]
pub enum SlotSnapshotSource {
    /// Pre-escaped static text validated against `max_output_bytes` at registration.
    StaticEscaped(Arc<str>),
    /// Dynamic guest event name paired with its deferred plugin handle slot.
    DynamicEvent {
        event_name: Arc<str>,
        handle_slot: Option<WasmPluginHandleSlot>,
    },
}

#[derive(Clone)]
#[doc(hidden)]
pub struct SlotSnapshotEntry {
    pub(super) provider: RegisteredSlotProvider,
    #[doc(hidden)]
    pub source: SlotSnapshotSource,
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

    /// Clears the host template renderer invoked by `ssr::render_template`.
    pub fn clear_template_renderer(&self) {
        *self
            .template_renderer
            .write()
            .unwrap_or_else(|p| p.into_inner()) = None;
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
    /// Decodes `postcard`-encoded `HashMap<String, TemplateValue>` props with bounded nesting
    /// depth and trailing-byte rejection (empty bytes default to an empty map) and renders the
    /// compiled template on the host.
    #[cfg(feature = "template-bridge")]
    pub fn set_template_service(&self, service: Arc<cordis_template::TemplateService>) {
        self.set_template_renderer(move |req| {
            let service = Arc::clone(&service);
            Box::pin(async move {
                let props: HashMap<String, cordis_template::TemplateValue> = if req.props.is_empty()
                {
                    HashMap::new()
                } else {
                    cordis_template::TemplateValue::from_postcard_map(&req.props)
                        .map_err(|err| err.to_string())?
                };
                let rendered = service
                    .render(&req.template_id, &props)
                    .map_err(|err| err.to_string())?;
                Ok(RenderTemplateResponse {
                    html: rendered.html,
                })
            })
        });
    }

    /// Builder-style helper that wires `ssr::render_template` directly to a host
    /// [`cordis_template::TemplateService`].
    #[cfg(feature = "template-bridge")]
    pub fn with_template_service(self, service: Arc<cordis_template::TemplateService>) -> Self {
        self.set_template_service(service);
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
        self.render_slot_inner(slot_name, &[], payload).await
    }

    /// Binds a named WASM layout slot backed by [`Self::render_slot`] into a
    /// [`cordis_template::RenderContext`] via [`cordis_template::RenderContext::with_async_slot`].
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
            let bridge = bridge.clone();
            let slot_for_task = slot_for_task.clone();
            let payload = Arc::clone(&payload);
            async move {
                bridge
                    .render_slot(&slot_for_task, &payload)
                    .await
                    .map_err(cordis_template::TemplateError::Render)
            }
        })
    }

    /// Renders all guest providers registered for `slot_name` passing typed `0.2.0`
    /// [`WasmConfigEntry`] props to `cordis:plugin@0.2.0` `lifecycle.on-ssr-slot` providers (and
    /// falling back to `postcard`-encoded `props` for `0.1.0` providers). All guest output is
    /// HTML-escaped with [`cordis_ssr::escape_text`] and bounded by `self.max_output_bytes`.
    pub async fn render_slot_with_props(
        &self,
        slot_name: &str,
        props: &[WasmConfigEntry],
    ) -> Result<String, String> {
        let legacy_payload = if props.is_empty() {
            Vec::new()
        } else {
            crate::abi::encode_postcard(props).map_err(|err| err.to_string())?
        };
        self.render_slot_inner(slot_name, props, &legacy_payload)
            .await
    }

    async fn render_slot_inner(
        &self,
        slot_name: &str,
        props: &[WasmConfigEntry],
        legacy_payload: &[u8],
    ) -> Result<String, String> {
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
        // Maximum postcard wire size for a String whose UTF-8 body is <= max_output_bytes
        // (varint length prefix is at most 10 bytes for a 64-bit usize).
        let max_wire_bytes = max_output_bytes.saturating_add(10);
        let mut dynamic_results =
            futures_util::stream::iter((0..snapshot.len()).filter_map(|idx| {
                let entry = &snapshot[idx];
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
                    let handle = handle_slot.as_ref().and_then(WasmPluginHandleSlot::get)?;
                    let raw_text: String = if handle.abi_version() == WasmPluginAbiVersion::V0_1_0 {
                        let resp_bytes = handle
                            .call_event_bytes(&event_name, legacy_payload)
                            .await
                            .ok()?;
                        if resp_bytes.len() > max_wire_bytes {
                            return None;
                        }
                        decode_postcard(&resp_bytes).ok()?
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
                    sanitize_guest_output(&raw_text, max_output_bytes).ok()
                })
            }))
            .buffered(DEFAULT_MAX_CONCURRENT_SLOT_PROVIDERS);

        let mut combined = String::new();
        for entry in snapshot.iter() {
            let owned: String;
            let chunk: &str = match &entry.source {
                SlotSnapshotSource::StaticEscaped(escaped) => escaped.as_ref(),
                SlotSnapshotSource::DynamicEvent { .. } => {
                    let Some(Some(escaped)) = dynamic_results.next().await else {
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

    #[doc(hidden)]
    pub fn sorted_slot_snapshot(&self, slot_name: &str) -> Option<Arc<[SlotSnapshotEntry]>> {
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
