use cordis_core::Context;
use cordis_package_wasm::abi::{
    RegisterHeadHookRequest, RegisterHeadHookResponse, UnregisterHeadHookRequest,
    UnregisterHeadHookResponse,
};
use cordis_package_wasm::abi::{SsrHeadElement, decode_postcard, encode_postcard};
use cordis_package_wasm::bridges::SsrBridge;
use cordis_package_wasm::bridges::ssr_rpc_service;
use cordis_package_wasm::host::WasmRpcCallerContext;
use cordis_package_wasm::host::WasmRpcService;
use cordis_package_wasm::limits::WasmResourceLimits;
use cordis_package_wasm::loader::WasmPluginHandleSlot;
use std::collections::HashSet;
use std::sync::Arc;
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
    use cordis_core::{FiberOptions, FiberSnapshot, Inject};
    use cordis_package_wasm::loader::{WasmPluginLoader, WasmPluginObserver};
    use cordis_package_wasm::signature::WasmTrustPolicy;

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
    let snap1 = bridge.sorted_hooks_snapshot();
    let ordered = bridge.hooks();
    let snap2 = bridge.sorted_hooks_snapshot();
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
    let snap3 = bridge.sorted_hooks_snapshot();
    assert!(!Arc::ptr_eq(&snap2, &snap3));
    assert_eq!(
        bridge.hooks().iter().map(|h| h.hook_id).collect::<Vec<_>>(),
        vec![id_high]
    );

    // Owner teardown -> snapshot rebuilt empty.
    assert_eq!(bridge.unregister_owner(202), 1);
    assert!(bridge.hooks().is_empty());
    assert!(bridge.sorted_hooks_snapshot().is_empty());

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
    use cordis_core::{FiberOptions, FiberSnapshot, Inject};
    use cordis_package_wasm::loader::{WasmPluginLoader, WasmPluginObserver};
    use cordis_package_wasm::signature::WasmTrustPolicy;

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

#[tokio::test]
async fn ssr_bridge_sanitizes_fragment_markup_and_enforces_max_output_bytes() {
    use cordis_package_wasm::abi::{
        RenderFragmentRequest, RenderFragmentResponse, SsrFragmentBody,
    };

    let malicious = SsrFragmentBody::Markup(
        r#"<section data-path="/ok" onclick="alert(1)"><script>evil()</script><a href="javascript:alert(2)">go</a></section></template>"#
            .to_owned(),
    );
    assert_eq!(
        SsrBridge::to_ssr_fragment_body(&malicious),
        cordis_ssr::FragmentBody::Markup(
            r#"<section data-path="/ok"><a href="about:blank">go</a></section>"#.to_owned()
        )
    );

    let bridge = SsrBridge::new()
        .with_max_output_bytes(64)
        .with_fragment("safe-card", |_req| {
            Box::pin(async {
                Ok(RenderFragmentResponse {
                    head: Vec::new(),
                    body: SsrFragmentBody::Markup(
                        r#"<p onclick="x()">hi</p><script>bad()</script>"#.to_owned(),
                    ),
                })
            })
        })
        .with_fragment("oversized-card", |_req| {
            Box::pin(async {
                Ok(RenderFragmentResponse {
                    head: Vec::new(),
                    body: SsrFragmentBody::Markup(format!("<p>{}</p>", "a".repeat(128))),
                })
            })
        });
    let svc = ssr_rpc_service(bridge.clone());
    let caller = WasmRpcCallerContext::host();

    let ok_req = encode_postcard(&RenderFragmentRequest {
        fragment: "safe-card".to_owned(),
        path: "/home".to_owned(),
        props: Vec::new(),
    })
    .unwrap();
    let ok_bytes = svc
        .call_with_context(&caller, "render_fragment", ok_req)
        .await
        .unwrap();
    let ok_resp: RenderFragmentResponse = decode_postcard(&ok_bytes).unwrap();
    assert_eq!(
        ok_resp.body,
        SsrFragmentBody::Markup("<p>hi</p>".to_owned())
    );

    // Oversized fragment markup (> 64 bytes) is rejected by render_fragment and to_bounded_ssr_fragment_body.
    let big_req = encode_postcard(&RenderFragmentRequest {
        fragment: "oversized-card".to_owned(),
        path: "/home".to_owned(),
        props: Vec::new(),
    })
    .unwrap();
    let err = svc
        .call_with_context(&caller, "render_fragment", big_req)
        .await
        .unwrap_err();
    assert!(err.contains("MAX_OUTPUT"), "{err}");

    let bounded_err = bridge
        .to_bounded_ssr_fragment_body(&SsrFragmentBody::Markup("x".repeat(65)))
        .unwrap_err();
    assert!(bounded_err.contains("MAX_OUTPUT"), "{bounded_err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn collect_head_elements_enforces_pre_decode_wire_cap_and_element_byte_quotas() {
    use cordis_core::{FiberOptions, FiberSnapshot, Inject};
    use cordis_package_wasm::loader::{WasmPluginLoader, WasmPluginObserver};
    use cordis_package_wasm::signature::WasmTrustPolicy;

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
(data (i32.const 64) "head_cap")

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
        "head_cap",
        Arc::new(WasmRpcService::new("head_cap", move |method, _payload| {
            let method = method.to_owned();
            Box::pin(async move {
                let elements = match method.as_str() {
                    // Priority 1: returns 3 elements (will be truncated to 2 by per-hook limit).
                    "head:p1" => vec![
                        SsrHeadElement::Meta {
                            name: "k1".to_owned(),
                            content: "v1".to_owned(),
                        },
                        SsrHeadElement::Meta {
                            name: "k2".to_owned(),
                            content: "v2".to_owned(),
                        },
                        SsrHeadElement::Meta {
                            name: "k3".to_owned(),
                            content: "v3".to_owned(),
                        },
                    ],
                    // Priority 2: returns oversized wire payload (> 64 bytes), rejected before decode.
                    "head:oversized" => vec![SsrHeadElement::Style("a".repeat(200))],
                    // Priority 3: returns 2 elements; only 1 fits in global cap of 3.
                    "head:p3" => vec![
                        SsrHeadElement::Meta {
                            name: "k4".to_owned(),
                            content: "v4".to_owned(),
                        },
                        SsrHeadElement::Meta {
                            name: "k5".to_owned(),
                            content: "v5".to_owned(),
                        },
                    ],
                    other => return Err(format!("unexpected hook {other}")),
                };
                encode_postcard(&elements).map_err(|e| e.to_string())
            })
        })),
    )
    .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader
        .compile_bytes_async("plugin-head-cap", wasm_bytes)
        .await
        .unwrap();
    let obs = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        compiled,
        Inject::from_names(["head_cap"]),
        Some(obs.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(comp, Arc::new(()), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let bridge = SsrBridge::new()
        .with_head_element_limits(2, 3)
        .with_head_byte_limits(64, 128);
    assert_eq!(bridge.max_head_elements_per_hook(), 2);
    assert_eq!(bridge.max_global_head_elements(), 3);
    assert_eq!(bridge.max_head_bytes_per_hook(), 64);
    assert_eq!(bridge.max_total_head_bytes(), 128);

    let slot = WasmPluginHandleSlot::new();
    slot.set(obs.latest_handle().unwrap());
    let caller = WasmRpcCallerContext::for_plugin(
        404,
        Arc::new(HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_handle(slot);

    bridge
        .register_head_hook_for_caller(&caller, "head:p3".to_owned(), 30)
        .unwrap();
    bridge
        .register_head_hook_for_caller(&caller, "head:oversized".to_owned(), 20)
        .unwrap();
    bridge
        .register_head_hook_for_caller(&caller, "head:p1".to_owned(), 10)
        .unwrap();

    let collected = bridge
        .collect_head_elements(&cordis_ssr::PageInfo::new("/cap", "Cap"))
        .await;
    assert_eq!(
        collected,
        vec![
            cordis_ssr::HeadElement::Meta {
                name: "k1".to_owned(),
                content: "v1".to_owned(),
            },
            cordis_ssr::HeadElement::Meta {
                name: "k2".to_owned(),
                content: "v2".to_owned(),
            },
            cordis_ssr::HeadElement::Meta {
                name: "k4".to_owned(),
                content: "v4".to_owned(),
            },
        ]
    );

    // Aggregate byte cap (max_total_head_bytes = 6) keeps only the first 4-byte element (k1+v1 = 4 <= 6).
    let byte_capped_bridge = bridge.clone().with_head_output_limits(10, 10, 64, 6);
    let byte_capped = byte_capped_bridge
        .collect_head_elements(&cordis_ssr::PageInfo::new("/cap", "Cap"))
        .await;
    assert_eq!(
        byte_capped,
        vec![cordis_ssr::HeadElement::Meta {
            name: "k1".to_owned(),
            content: "v1".to_owned(),
        }]
    );

    fiber.dispose().await.unwrap();
    assert!(obs.drop_tracker().all_dropped());
}
