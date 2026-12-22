use super::ssr::SsrBridge;
use crate::abi::{SsrHeadElement, decode_postcard, encode_postcard};
use crate::host::WasmRpcCallerContext;
use crate::loader::WasmPluginHandleSlot;
use futures_util::StreamExt;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// A `<head>` rendering hook registered by a WASM plugin through the `ssr` RPC bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredHeadHook {
    /// Unique host-assigned hook ID.
    pub hook_id: u64,
    /// Owning plugin fiber ID (`None` for trusted host registrations).
    pub owner_id: Option<u64>,
    /// Guest event name invoked via `lifecycle.on-event`.
    pub event_name: String,
    /// Ordering priority (lower values execute earlier).
    pub priority: i32,
}

const DEFAULT_MAX_CONCURRENT_HEAD_HOOKS: usize = 16;

type SortedHeadHooksSnapshot = Arc<[(RegisteredHeadHook, Option<WasmPluginHandleSlot>)]>;

pub(super) struct SsrHooksInner {
    pub(super) by_id: HashMap<u64, RegisteredHeadHook>,
    pub(super) handles: HashMap<u64, WasmPluginHandleSlot>,
    pub(super) by_owner: HashMap<u64, HashSet<u64>>,
    pub(super) hooked_owners: HashSet<u64>,
    pub(super) sorted_snapshot: SortedHeadHooksSnapshot,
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
    pub(super) fn rebuild_snapshot(&mut self) {
        let mut entries: Vec<(RegisteredHeadHook, Option<WasmPluginHandleSlot>)> = self
            .by_id
            .values()
            .map(|hook| (hook.clone(), self.handles.get(&hook.hook_id).cloned()))
            .collect();
        entries.sort_by_key(|(h, _)| (h.priority, h.hook_id));
        self.sorted_snapshot = Arc::from(entries);
    }
}

impl SsrBridge {
    /// Returns all currently registered `<head>` hooks ordered by `(priority, hook_id)`.
    pub fn hooks(&self) -> Vec<RegisteredHeadHook> {
        let snapshot = {
            let guard = self.hooks.read().unwrap_or_else(|p| p.into_inner());
            Arc::clone(&guard.sorted_snapshot)
        };
        snapshot.iter().map(|(hook, _)| hook.clone()).collect()
    }

    /// Returns the number of currently registered `<head>` hooks.
    pub fn hook_count(&self) -> usize {
        self.hooks
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_id
            .len()
    }

    /// Returns the number of `<head>` hooks currently owned by `owner_id` in O(1) time.
    pub fn owner_hook_count(&self, owner_id: u64) -> usize {
        self.hooks
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_owner
            .get(&owner_id)
            .map_or(0, HashSet::len)
    }

    /// Invokes all registered guest `<head>` hooks concurrently (bounded by
    /// `DEFAULT_MAX_CONCURRENT_HEAD_HOOKS`), collects their escaped
    /// [`cordis_ssr::HeadElement`] contributions in deterministic `(priority, hook_id)` order,
    /// and applies canonical O(1) head deduplication via [`cordis_ssr::dedupe_head_elements`].
    pub async fn collect_head_elements(
        &self,
        page: &cordis_ssr::PageInfo,
    ) -> Vec<cordis_ssr::HeadElement> {
        let snapshot = {
            let guard = self.hooks.read().unwrap_or_else(|p| p.into_inner());
            Arc::clone(&guard.sorted_snapshot)
        };
        if snapshot.is_empty() {
            return Vec::new();
        }

        let payload = match encode_postcard(&(&page.path, &page.title)) {
            Ok(bytes) => bytes,
            Err(_) => return Vec::new(),
        };
        let payload_ref = payload.as_slice();

        let mut per_hook = futures_util::stream::iter(snapshot.iter().map(|(hook, slot)| async {
            let handle = slot.as_ref().and_then(WasmPluginHandleSlot::get)?;
            let resp_bytes = handle
                .call_event_bytes(&hook.event_name, payload_ref)
                .await
                .ok()?;
            decode_postcard::<Vec<SsrHeadElement>>(&resp_bytes).ok()
        }))
        .buffered(DEFAULT_MAX_CONCURRENT_HEAD_HOOKS);

        let mut raw_elements = Vec::new();
        while let Some(maybe_elements) = per_hook.next().await {
            if let Some(wire_elements) = maybe_elements {
                raw_elements.extend(wire_elements.iter().map(Self::to_ssr_head_element));
            }
        }
        cordis_ssr::dedupe_head_elements(raw_elements)
    }

    #[doc(hidden)]
    pub fn sorted_hooks_snapshot(
        &self,
    ) -> Arc<[(RegisteredHeadHook, Option<WasmPluginHandleSlot>)]> {
        let guard = self.hooks.read().unwrap_or_else(|p| p.into_inner());
        Arc::clone(&guard.sorted_snapshot)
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
            let effective_cap = self
                .max_head_hooks_per_plugin
                .map_or(caller.max_head_hooks_per_plugin(), |cap| {
                    cap.min(caller.max_head_hooks_per_plugin())
                });
            let owned = guard.by_owner.get(&oid).map_or(0, HashSet::len);
            if owned >= effective_cap {
                return Err(format!(
                    "ssr head hook limit exceeded: max {effective_cap} head hooks allowed per plugin"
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
        if let Some(oid) = removed.owner_id {
            let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                set.remove(&hook_id);
                set.is_empty()
            } else {
                false
            };
            if empty {
                guard.by_owner.remove(&oid);
            }
        }
        guard.rebuild_snapshot();
        Ok(true)
    }
}
