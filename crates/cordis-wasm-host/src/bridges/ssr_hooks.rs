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

    pub(super) fn register_head_hook_for_caller(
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

    pub(super) fn unregister_head_hook_for_caller(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{
        RegisterHeadHookRequest, RegisterHeadHookResponse, UnregisterHeadHookRequest,
        UnregisterHeadHookResponse,
    };
    use crate::bridges::ssr::ssr_rpc_service;
    use crate::host::WasmRpcService;
    use crate::limits::WasmResourceLimits;
    use cordis_core::Context;
    use std::time::Duration;

    #[tokio::test]
    async fn ssr_bridge_enforces_per_plugin_and_global_head_hook_quotas() {
        let bridge = SsrBridge::with_limits(2, 3);
        let svc = ssr_rpc_service(bridge.clone());

        let limits = WasmResourceLimits::default();
        let p1 = WasmRpcCallerContext::for_plugin(10, Arc::new(HashSet::new()), &limits)
            .with_plugin_name("plugin-1");
        let p2 = WasmRpcCallerContext::for_plugin(20, Arc::new(HashSet::new()), &limits)
            .with_plugin_name("plugin-2");

        let reg = |caller: &WasmRpcCallerContext, ev: &str| {
            let svc = svc.clone();
            let caller = caller.clone();
            let req = encode_postcard(&RegisterHeadHookRequest {
                event_name: ev.to_owned(),
                priority: 0,
            })
            .unwrap();
            async move {
                svc.call_with_context(&caller, "register_head_hook", req)
                    .await
                    .map(|b| {
                        decode_postcard::<RegisterHeadHookResponse>(&b)
                            .unwrap()
                            .hook_id
                    })
            }
        };

        let h1 = reg(&p1, "head:1").await.unwrap();
        let _h2 = reg(&p1, "head:2").await.unwrap();
        assert_eq!(bridge.owner_hook_count(10), 2);

        // Per-plugin cap (2) rejects 3rd hook for plugin-1.
        let err = reg(&p1, "head:3").await.unwrap_err();
        assert!(err.contains("max 2 head hooks allowed per plugin"), "{err}");

        // Plugin-2 can register 1 hook (bringing global total to 3).
        let _h3 = reg(&p2, "head:p2:1").await.unwrap();
        assert_eq!(bridge.hook_count(), 3);

        // Global cap (3) rejects plugin-2's 2nd hook.
        let err = reg(&p2, "head:p2:2").await.unwrap_err();
        assert!(err.contains("global max 3 head hooks reached"), "{err}");

        // Unregistering frees slot for plugin-1.
        let unreg_req = encode_postcard(&UnregisterHeadHookRequest { hook_id: h1 }).unwrap();
        let unreg_res = svc
            .call_with_context(&p1, "unregister_head_hook", unreg_req)
            .await
            .unwrap();
        assert!(
            decode_postcard::<UnregisterHeadHookResponse>(&unreg_res)
                .unwrap()
                .removed
        );
        assert_eq!(bridge.owner_hook_count(10), 1);
        assert!(reg(&p1, "head:4").await.is_ok());

        // Owner teardown reclaims all hooks for plugin-1.
        assert_eq!(bridge.unregister_owner(10), 2);
        assert_eq!(bridge.owner_hook_count(10), 0);
        assert_eq!(bridge.hook_count(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ssr_bridge_caches_sorted_snapshot_dispatches_concurrently_and_dedupes() {
        use crate::loader::{WasmPluginLoader, WasmPluginObserver};
        use crate::signature::WasmTrustPolicy;
        use cordis_core::{FiberOptions, FiberSnapshot, Inject};

        fn escape_wat_bytes(bytes: &[u8]) -> String {
            let mut out = String::with_capacity(bytes.len() * 3);
            for &b in bytes {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "\\{b:02x}");
            }
            out
        }

        /// Builds a WASM plugin whose `on-event` delegates to `service#call(svc, event_name, payload)`.
        fn head_hook_rpc_plugin_wasm(service_name: &str) -> Vec<u8> {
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
            wat::parse_str(&wat).expect("valid head hook rpc plugin WAT")
        }

        let ctx = Context::new();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        {
            let barrier = Arc::clone(&barrier);
            ctx.provide_named(
                "head_backend",
                Arc::new(WasmRpcService::new(
                    "head_backend",
                    move |method, payload| {
                        let barrier = Arc::clone(&barrier);
                        let method = method.to_owned();
                        Box::pin(async move {
                            let (path, _title): (String, String) =
                                decode_postcard(&payload).map_err(|e| e.to_string())?;
                            // Both plugins MUST reach this barrier concurrently for the test to pass.
                            barrier.wait().await;
                            let elements = match method.as_str() {
                                "head:low" => vec![
                                    SsrHeadElement::Meta {
                                        name: "description".to_owned(),
                                        content: format!("early:{path}"),
                                    },
                                    SsrHeadElement::Link {
                                        rel: "stylesheet".to_owned(),
                                        href: "/shared.css".to_owned(),
                                    },
                                    SsrHeadElement::Link {
                                        rel: "canonical".to_owned(),
                                        href: "/early".to_owned(),
                                    },
                                ],
                                "head:high" => vec![
                                    SsrHeadElement::Meta {
                                        name: "DESCRIPTION".to_owned(),
                                        content: format!("late:{path}"),
                                    },
                                    SsrHeadElement::Link {
                                        rel: "stylesheet".to_owned(),
                                        href: "/shared.css".to_owned(),
                                    },
                                    SsrHeadElement::Link {
                                        rel: "canonical".to_owned(),
                                        href: "/late".to_owned(),
                                    },
                                    SsrHeadElement::Style("body{margin:0}".to_owned()),
                                ],
                                other => return Err(format!("unexpected hook event {other}")),
                            };
                            encode_postcard(&elements).map_err(|e| e.to_string())
                        })
                    },
                )),
            )
            .unwrap();
        }

        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let wasm_bytes = head_hook_rpc_plugin_wasm("head_backend");
        let compiled_a = loader
            .compile_bytes_async("plugin-a", wasm_bytes.clone())
            .await
            .unwrap();
        let compiled_b = loader
            .compile_bytes_async("plugin-b", wasm_bytes)
            .await
            .unwrap();

        let obs_a = WasmPluginObserver::new();
        let obs_b = WasmPluginObserver::new();
        let comp_a = loader.into_component_with_observer(
            compiled_a,
            Inject::from_names(["head_backend"]),
            Some(obs_a.clone()),
        );
        let comp_b = loader.into_component_with_observer(
            compiled_b,
            Inject::from_names(["head_backend"]),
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

        let bridge = SsrBridge::new();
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

        // Register higher priority (20) BEFORE lower priority (5) to verify snapshot sorting.
        let id_high = bridge
            .register_head_hook_for_caller(&caller_b, "head:high".to_owned(), 20)
            .unwrap();
        let id_low = bridge
            .register_head_hook_for_caller(&caller_a, "head:low".to_owned(), 5)
            .unwrap();

        // Populate handles AFTER hook registration (deferred handle resolution).
        slot_a.set(obs_a.latest_handle().unwrap());
        slot_b.set(obs_b.latest_handle().unwrap());

        // Snapshot is cached as the exact same Arc across reads without mutations.
        let snap1 = Arc::clone(&bridge.hooks.read().unwrap().sorted_snapshot);
        let ordered = bridge.hooks();
        let snap2 = Arc::clone(&bridge.hooks.read().unwrap().sorted_snapshot);
        assert!(Arc::ptr_eq(&snap1, &snap2));
        assert_eq!(
            ordered.iter().map(|h| h.hook_id).collect::<Vec<_>>(),
            vec![id_low, id_high]
        );

        // Concurrent dispatch (proven by 2-party barrier) + priority-ordered deduplication.
        let collected = tokio::time::timeout(
            Duration::from_secs(5),
            bridge.collect_head_elements(&cordis_ssr::PageInfo::new("/docs", "Docs")),
        )
        .await
        .expect("head hooks must execute concurrently to pass 2-party barrier");

        assert_eq!(
            collected,
            vec![
                cordis_ssr::HeadElement::Meta {
                    name: "DESCRIPTION".to_owned(),
                    content: "late:/docs".to_owned(),
                },
                cordis_ssr::HeadElement::Link {
                    rel: "stylesheet".to_owned(),
                    href: "/shared.css".to_owned(),
                },
                cordis_ssr::HeadElement::Link {
                    rel: "canonical".to_owned(),
                    href: "/late".to_owned(),
                },
                cordis_ssr::HeadElement::Style("body{margin:0}".to_owned()),
            ]
        );

        // Unregister one hook -> snapshot rebuilt with remaining hook only.
        assert!(
            bridge
                .unregister_head_hook_for_caller(&caller_a, id_low)
                .unwrap()
        );
        let snap3 = Arc::clone(&bridge.hooks.read().unwrap().sorted_snapshot);
        assert!(!Arc::ptr_eq(&snap2, &snap3));
        assert_eq!(
            bridge.hooks().iter().map(|h| h.hook_id).collect::<Vec<_>>(),
            vec![id_high]
        );

        // Owner teardown -> snapshot rebuilt empty.
        assert_eq!(bridge.unregister_owner(202), 1);
        assert!(bridge.hooks().is_empty());
        assert!(bridge.hooks.read().unwrap().sorted_snapshot.is_empty());

        fiber_a.dispose().await.unwrap();
        fiber_b.dispose().await.unwrap();
        assert!(obs_a.drop_tracker().all_dropped());
        assert!(obs_b.drop_tracker().all_dropped());
    }

    #[test]
    fn to_ssr_head_element_sanitizes_malicious_link_href_and_preserves_safe_links() {
        assert_eq!(
            SsrBridge::to_ssr_head_element(&SsrHeadElement::Link {
                rel: "stylesheet".to_owned(),
                href: "javascript:alert(1)".to_owned(),
            }),
            cordis_ssr::HeadElement::Link {
                rel: "stylesheet".to_owned(),
                href: "about:blank".to_owned(),
            }
        );
        assert_eq!(
            SsrBridge::to_ssr_head_element(&SsrHeadElement::Link {
                rel: "canonical".to_owned(),
                href: "vbscript:msgbox(1)".to_owned(),
            }),
            cordis_ssr::HeadElement::Link {
                rel: "canonical".to_owned(),
                href: "about:blank".to_owned(),
            }
        );
        assert_eq!(
            SsrBridge::to_ssr_head_element(&SsrHeadElement::Link {
                rel: "stylesheet".to_owned(),
                href: "data:text/css,body{}".to_owned(),
            }),
            cordis_ssr::HeadElement::Link {
                rel: "stylesheet".to_owned(),
                href: "about:blank".to_owned(),
            }
        );
        assert_eq!(
            SsrBridge::to_ssr_head_element(&SsrHeadElement::Link {
                rel: "stylesheet".to_owned(),
                href: "https://cdn.example.com/site.css".to_owned(),
            }),
            cordis_ssr::HeadElement::Link {
                rel: "stylesheet".to_owned(),
                href: "https://cdn.example.com/site.css".to_owned(),
            }
        );
        assert_eq!(
            SsrBridge::to_ssr_head_element(&SsrHeadElement::Link {
                rel: "stylesheet".to_owned(),
                href: "/assets/app.css".to_owned(),
            }),
            cordis_ssr::HeadElement::Link {
                rel: "stylesheet".to_owned(),
                href: "/assets/app.css".to_owned(),
            }
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn collect_head_elements_sanitizes_malicious_hrefs_before_dedupe() {
        use crate::loader::{WasmPluginLoader, WasmPluginObserver};
        use crate::signature::WasmTrustPolicy;
        use cordis_core::{FiberOptions, FiberSnapshot, Inject};

        let wat = r#"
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
    (data (i32.const 64) "head_xss")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (call $svc_call
        (i32.const 64) (i32.const 8)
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
"#;
        let wasm_bytes = wat::parse_str(wat).expect("valid WAT");

        let ctx = Context::new();
        ctx.provide_named(
            "head_xss",
            Arc::new(WasmRpcService::new("head_xss", move |_method, _payload| {
                Box::pin(async move {
                    let elements = vec![
                        SsrHeadElement::Link {
                            rel: "stylesheet".to_owned(),
                            href: "javascript:alert(1)".to_owned(),
                        },
                        SsrHeadElement::Link {
                            rel: "stylesheet".to_owned(),
                            href: "data:text/css,body{color:red}".to_owned(),
                        },
                        SsrHeadElement::Link {
                            rel: "stylesheet".to_owned(),
                            href: "https://cdn.example.com/app.css".to_owned(),
                        },
                        SsrHeadElement::Link {
                            rel: "stylesheet".to_owned(),
                            href: "/local.css".to_owned(),
                        },
                        SsrHeadElement::Link {
                            rel: "stylesheet".to_owned(),
                            href: "/local.css".to_owned(),
                        },
                        SsrHeadElement::Link {
                            rel: "canonical".to_owned(),
                            href: "vbscript:msgbox(1)".to_owned(),
                        },
                    ];
                    encode_postcard(&elements).map_err(|e| e.to_string())
                })
            })),
        )
        .unwrap();

        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let compiled = loader
            .compile_bytes_async("plugin-xss", wasm_bytes)
            .await
            .unwrap();
        let obs = WasmPluginObserver::new();
        let comp = loader.into_component_with_observer(
            compiled,
            Inject::from_names(["head_xss"]),
            Some(obs.clone()),
        );
        let fiber = ctx
            .components()
            .use_component_with(comp, Arc::new(()), FiberOptions::default())
            .unwrap();
        assert_eq!(fiber.settle().await, FiberSnapshot::Active);

        let bridge = SsrBridge::new();
        let slot = WasmPluginHandleSlot::new();
        slot.set(obs.latest_handle().unwrap());
        let caller = WasmRpcCallerContext::for_plugin(
            303,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_handle(slot);
        bridge
            .register_head_hook_for_caller(&caller, "head:xss".to_owned(), 1)
            .unwrap();

        let collected = bridge
            .collect_head_elements(&cordis_ssr::PageInfo::new("/xss", "XSS"))
            .await;

        assert_eq!(
            collected,
            vec![
                // Both javascript: and data: stylesheets sanitized to "about:blank" and deduped to 1.
                cordis_ssr::HeadElement::Link {
                    rel: "stylesheet".to_owned(),
                    href: "about:blank".to_owned(),
                },
                cordis_ssr::HeadElement::Link {
                    rel: "stylesheet".to_owned(),
                    href: "https://cdn.example.com/app.css".to_owned(),
                },
                // Duplicate relative stylesheet deduplicated cleanly.
                cordis_ssr::HeadElement::Link {
                    rel: "stylesheet".to_owned(),
                    href: "/local.css".to_owned(),
                },
                cordis_ssr::HeadElement::Link {
                    rel: "canonical".to_owned(),
                    href: "about:blank".to_owned(),
                },
            ]
        );

        fiber.dispose().await.unwrap();
        assert!(obs.drop_tracker().all_dropped());
    }
}
