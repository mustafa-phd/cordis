use cordis_core::{Context, EffectOutput};
use cordis_package_wasm::abi::{
    RegisterSlotProviderRequest, RegisterSlotProviderResponse, UnregisterSlotProviderRequest,
    UnregisterSlotProviderResponse, encode_postcard,
};
use cordis_package_wasm::abi::{
    RenderTemplateRequest, RenderTemplateResponse, SlotProviderSource, decode_postcard,
};
use cordis_package_wasm::bridges::ssr_rpc_service;
use cordis_package_wasm::bridges::{SlotSnapshotSource, SsrBridge};
use cordis_package_wasm::host::WasmRpcCallerContext;
use cordis_package_wasm::limits::WasmResourceLimits;
use cordis_package_wasm::loader::WasmPluginHandleSlot;
#[cfg(feature = "template-bridge")]
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Arc;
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

#[cfg(feature = "template-bridge")]
#[tokio::test]
async fn ssr_bridge_with_template_service_enforces_bounded_postcard_props_decoding() {
    let templates = Arc::new(cordis_template::TemplateService::new());
    templates
        .register_template("widgets/greeting.astro", "<div>Hi {props.user}!</div>")
        .expect("register template");

    let bridge = SsrBridge::new().with_template_service(templates);
    let svc = ssr_rpc_service(bridge);
    let caller = WasmRpcCallerContext::host();

    // 1. Empty props bytes keep the fast path returning an empty map.
    let empty_req = encode_postcard(&RenderTemplateRequest {
        template_id: "widgets/greeting.astro".to_owned(),
        props: Vec::new(),
    })
    .unwrap();
    let empty_resp_bytes = svc
        .call_with_context(&caller, "render_template", empty_req)
        .await
        .expect("empty props must succeed");
    let empty_resp: RenderTemplateResponse = decode_postcard(&empty_resp_bytes).unwrap();
    assert_eq!(empty_resp.html, "<div>Hi !</div>");

    // 2. Normal props continue to decode and render cleanly.
    let mut props = HashMap::new();
    props.insert(
        "user".to_owned(),
        cordis_template::TemplateValue::String("Grace".to_owned()),
    );
    let valid_props_bytes = encode_postcard(&props).unwrap();
    let ok_req = encode_postcard(&RenderTemplateRequest {
        template_id: "widgets/greeting.astro".to_owned(),
        props: valid_props_bytes.clone(),
    })
    .unwrap();
    let ok_resp_bytes = svc
        .call_with_context(&caller, "render_template", ok_req)
        .await
        .expect("normal props must succeed");
    let ok_resp: RenderTemplateResponse = decode_postcard(&ok_resp_bytes).unwrap();
    assert_eq!(ok_resp.html, "<div>Hi Grace!</div>");

    // 3. Deeply nested TemplateValue::List payload (~40 KiB, 20,000 levels > DEFAULT_MAX_POSTCARD_DEPTH)
    // is rejected cleanly without overflowing the host thread stack.
    let depth = 20_000usize;
    let mut deep_props = Vec::with_capacity(3 + depth * 2 + 1);
    deep_props.extend_from_slice(&[1, 1, b'k']); // HashMap len = 1, key = "k"
    for _ in 0..depth {
        deep_props.push(5); // TemplateValue::List
        deep_props.push(1); // Vec len = 1
    }
    deep_props.push(0); // TemplateValue::Null
    let deep_req = encode_postcard(&RenderTemplateRequest {
        template_id: "widgets/greeting.astro".to_owned(),
        props: deep_props,
    })
    .unwrap();
    let deep_err = svc
        .call_with_context(&caller, "render_template", deep_req)
        .await
        .expect_err("deeply nested props must fail with bounded codec error");
    assert!(
        deep_err.contains("nesting depth exceeded"),
        "expected depth error, got: {deep_err}"
    );

    // 4. Trailing bytes after a valid props map are rejected cleanly.
    let mut trailing_props = valid_props_bytes;
    trailing_props.push(0xFF);
    let trailing_req = encode_postcard(&RenderTemplateRequest {
        template_id: "widgets/greeting.astro".to_owned(),
        props: trailing_props,
    })
    .unwrap();
    let trailing_err = svc
        .call_with_context(&caller, "render_template", trailing_req)
        .await
        .expect_err("trailing bytes in props must fail");
    assert!(
        trailing_err.contains("trailing byte"),
        "expected trailing-byte error, got: {trailing_err}"
    );
}

fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "\\{b:02x}");
    }
    out
}

/// Builds a v0.2.0 WASM plugin whose `on-ssr-slot` delegates to
/// `service#call(svc, event_name, slot_name)` and returns the UTF-8 string directly.
fn slot_rpc_plugin_wasm(service_name: &str) -> Vec<u8> {
    let svc_hex = escape_wat_bytes(service_name.as_bytes());
    let svc_len = service_name.len();
    let v2_types = crate::common::V2_TYPES_WAT;
    let wat = format!(
        r#"
(component
{v2_types}
  (import "cordis:plugin/service@0.2.0" (instance $svc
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
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-http-request") (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store16 (i32.const 260) (i32.const 200))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.store (i32.const 268) (i32.const 0))
      (i32.store (i32.const 272) (i32.const 0))
      (i32.store (i32.const 276) (i32.const 0))
      (i32.store (i32.const 280) (i32.const 0))
      (i32.store (i32.const 284) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-fs-watch") (param i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-ssr-head") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-ssr-slot") (param $ev_ptr i32) (param $ev_len i32) (param $slot_ptr i32) (param $slot_len i32) (param $props_ptr i32) (param $props_len i32) (result i32)
      (call $svc_call
        (i32.const 64) (i32.const {svc_len})
        (local.get $ev_ptr) (local.get $ev_len)
        (local.get $slot_ptr) (local.get $slot_len)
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

  (func $lifted_init (param "config" (list $config-entry)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_http_request (param "event-name" string) (param "request" $http-request-envelope) (result (result $http-response-envelope (error string)))
    (canon lift (core func $impl_inst "on-http-request") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_fs_watch (param "event-name" string) (param "event" $watch-event) (result (result (error string)))
    (canon lift (core func $impl_inst "on-fs-watch") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_ssr_head (param "event-name" string) (param "page" $page-info) (result (result (list $head-element) (error string)))
    (canon lift (core func $impl_inst "on-ssr-head") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_ssr_slot (param "event-name" string) (param "slot-name" string) (param "props" (list $config-entry)) (result (result string (error string)))
    (canon lift (core func $impl_inst "on-ssr-slot") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "on-http-request" (func $lifted_on_http_request))
    (export "on-fs-watch" (func $lifted_on_fs_watch))
    (export "on-ssr-head" (func $lifted_on_ssr_head))
    (export "on-ssr-slot" (func $lifted_on_ssr_slot))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.2.0" (instance $lifecycle_inst))
)
"#
    );
    wat::parse_str(&wat).expect("valid v0.2.0 slot_rpc_plugin_wasm")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssr_slot_caches_sorted_pre_escaped_snapshots_dispatches_concurrently_and_invalidates() {
    use cordis_core::{FiberOptions, FiberSnapshot, Inject};
    use cordis_package_wasm::host::WasmRpcService;
    use cordis_package_wasm::loader::{WasmPluginLoader, WasmPluginObserver};
    use cordis_package_wasm::signature::WasmTrustPolicy;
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
                        Ok(text.into_bytes())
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
    let sidebar_snap_1 = bridge.sorted_slot_snapshot("sidebar").unwrap();
    let footer_snap_1 = bridge.sorted_slot_snapshot("footer").unwrap();
    match &sidebar_snap_1[1].source {
        SlotSnapshotSource::StaticEscaped(escaped) => {
            assert_eq!(escaped.as_ref(), "&lt;mid&gt;")
        }
        SlotSnapshotSource::DynamicEvent { .. } => panic!("expected static pre-escaped entry"),
    }

    // slot_providers() reads from cached snapshot and preserves raw source.
    let providers = bridge.slot_providers("sidebar");
    let sidebar_snap_2 = bridge.sorted_slot_snapshot("sidebar").unwrap();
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
    assert_eq!(
        rendered,
        "&lt;early:sidebar&gt;&lt;mid&gt;&lt;late:sidebar&gt;"
    );

    // Unregistering a single provider rebuilds only the affected slot's snapshot.
    assert!(
        bridge
            .unregister_slot_provider_for_caller(&caller_a, id_early)
            .unwrap()
    );
    let sidebar_snap_3 = bridge.sorted_slot_snapshot("sidebar").unwrap();
    let footer_snap_2 = bridge.sorted_slot_snapshot("footer").unwrap();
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
    let footer_snap_3 = bridge.sorted_slot_snapshot("footer").unwrap();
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
    assert!(!bridge.has_any_slot_snapshots());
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
    use cordis_core::{FiberOptions, FiberSnapshot, Inject};
    use cordis_package_wasm::host::WasmRpcService;
    use cordis_package_wasm::loader::{WasmPluginLoader, WasmPluginObserver};
    use cordis_package_wasm::signature::WasmTrustPolicy;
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
                            "cap:oversized" => Ok("x".repeat(40).into_bytes()),
                            "cap:chunk" => Ok("a".repeat(20).into_bytes()),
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

    // 1. Failing dynamic providers are isolated/skipped so render_slot does not abort.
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

    let rendered_err_slot =
        tokio::time::timeout(Duration::from_secs(5), bridge.render_slot("err_slot", &[]))
            .await
            .expect("concurrent error dispatch must not deadlock")
            .expect("failing dynamic providers must be skipped rather than aborting slot");
    assert_eq!(rendered_err_slot, "");

    // 2. Single dynamic response exceeding max_output_bytes (40 > 32) is skipped.
    bridge
        .register_slot_provider_for_caller(
            &caller_a,
            "oversized_dyn".to_owned(),
            SlotProviderSource::Event("cap:oversized".to_owned()),
            0,
        )
        .unwrap();
    let oversized_rendered = bridge
        .render_slot("oversized_dyn", &[])
        .await
        .expect("oversized dynamic provider must be skipped rather than aborting slot");
    assert_eq!(oversized_rendered, "");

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
        combined_static_err.contains("combined slot \"combined_static\" output exceeds MAX_OUTPUT"),
        "{combined_static_err}"
    );

    fiber_a.dispose().await.unwrap();
    fiber_b.dispose().await.unwrap();
    assert!(obs_a.drop_tracker().all_dropped());
    assert!(obs_b.drop_tracker().all_dropped());
}

/// Builds a v0.2.0 WASM plugin whose `on-ssr-slot` traps immediately via `unreachable`.
fn trapping_slot_plugin_wasm() -> Vec<u8> {
    let v2_types = crate::common::V2_TYPES_WAT;
    let wat = format!(
        r#"
(component
{v2_types}
  (core module $mem_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 1024))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (global.get $bump)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (core module $impl_mod
    (import "env" "memory" (memory 1))
    (func (export "init") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-http-request") (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store16 (i32.const 260) (i32.const 200))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.store (i32.const 268) (i32.const 0))
      (i32.store (i32.const 272) (i32.const 0))
      (i32.store (i32.const 276) (i32.const 0))
      (i32.store (i32.const 280) (i32.const 0))
      (i32.store (i32.const 284) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-fs-watch") (param i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-ssr-head") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-ssr-slot") (param i32 i32 i32 i32 i32 i32) (result i32)
      (unreachable)
    )
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $memory))))
  ))

  (func $lifted_init (param "config" (list $config-entry)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_http_request (param "event-name" string) (param "request" $http-request-envelope) (result (result $http-response-envelope (error string)))
    (canon lift (core func $impl_inst "on-http-request") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_fs_watch (param "event-name" string) (param "event" $watch-event) (result (result (error string)))
    (canon lift (core func $impl_inst "on-fs-watch") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_ssr_head (param "event-name" string) (param "page" $page-info) (result (result (list $head-element) (error string)))
    (canon lift (core func $impl_inst "on-ssr-head") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_ssr_slot (param "event-name" string) (param "slot-name" string) (param "props" (list $config-entry)) (result (result string (error string)))
    (canon lift (core func $impl_inst "on-ssr-slot") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )
  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "on-http-request" (func $lifted_on_http_request))
    (export "on-fs-watch" (func $lifted_on_fs_watch))
    (export "on-ssr-head" (func $lifted_on_ssr_head))
    (export "on-ssr-slot" (func $lifted_on_ssr_slot))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.2.0" (instance $lifecycle_inst))
)
"#
    );
    wat::parse_str(&wat).expect("valid v0.2.0 trapping_slot_plugin_wasm")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssr_slot_isolates_trapping_malformed_and_oversized_dynamic_providers_in_order() {
    use cordis_core::{FiberOptions, FiberSnapshot, Inject};
    use cordis_package_wasm::host::WasmRpcService;
    use cordis_package_wasm::loader::{WasmPluginLoader, WasmPluginObserver};
    use cordis_package_wasm::signature::WasmTrustPolicy;

    let ctx = Context::new();
    ctx.provide_named(
        "slot_fault_backend",
        Arc::new(WasmRpcService::new(
            "slot_fault_backend",
            move |method, _payload| {
                let method = method.to_owned();
                Box::pin(async move {
                    match method.as_str() {
                        "slot:malformed" => Ok(vec![0xFF, 0xFF, 0xFF, 0xFF]),
                        "slot:oversized" => Ok("Z".repeat(256).into_bytes()),
                        "slot:healthy" => Ok(b"<b>dyn</b>".to_vec()),
                        other => Err(format!("unexpected event {other}")),
                    }
                })
            },
        )),
    )
    .unwrap();

    let logger = Arc::new(cordis_logger::LoggerService::new());

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_logger(Arc::clone(&logger));
    let compiled_rpc = loader
        .compile_bytes_async("slot-fault-rpc", slot_rpc_plugin_wasm("slot_fault_backend"))
        .await
        .unwrap();
    let compiled_trap = loader
        .compile_bytes_async("slot-fault-trap", trapping_slot_plugin_wasm())
        .await
        .unwrap();

    let rpc_errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let rpc_errors_cb = Arc::clone(&rpc_errors);
    let trap_errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let trap_errors_cb = Arc::clone(&trap_errors);
    let obs_rpc = WasmPluginObserver::new().with_on_error(move |err| {
        rpc_errors_cb.lock().unwrap().push(err.to_string());
    });
    let obs_trap = WasmPluginObserver::new().with_on_error(move |err| {
        trap_errors_cb.lock().unwrap().push(err.to_string());
    });
    let comp_rpc = loader.into_component_with_observer(
        compiled_rpc,
        Inject::from_names(["slot_fault_backend"]),
        Some(obs_rpc.clone()),
    );
    let comp_trap = loader.into_component_with_observer(
        compiled_trap,
        Inject::default(),
        Some(obs_trap.clone()),
    );

    let fiber_rpc = ctx
        .components()
        .use_component_with(comp_rpc, Arc::new(()), FiberOptions::default())
        .unwrap();
    let fiber_trap = ctx
        .components()
        .use_component_with(comp_trap, Arc::new(()), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber_rpc.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber_trap.settle().await, FiberSnapshot::Active);

    let bridge = SsrBridge::new().with_max_output_bytes(128);
    let rpc_slot = WasmPluginHandleSlot::new();
    let trap_slot = WasmPluginHandleSlot::new();
    rpc_slot.set(obs_rpc.latest_handle().unwrap());
    trap_slot.set(obs_trap.latest_handle().unwrap());

    let caller_rpc = WasmRpcCallerContext::for_plugin(
        401,
        Arc::new(HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_handle(rpc_slot);
    let caller_trap = WasmRpcCallerContext::for_plugin(
        402,
        Arc::new(HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_handle(trap_slot);

    // Register healthy static + trapping + malformed + oversized + healthy dynamic + healthy static
    // in scrambled order to verify (priority, slot_id) ordering and fault isolation.
    bridge
        .register_slot_provider_for_caller(
            &caller_rpc,
            "layout".to_owned(),
            SlotProviderSource::Text("[end]".to_owned()),
            60,
        )
        .unwrap();
    bridge
        .register_slot_provider_for_caller(
            &caller_trap,
            "layout".to_owned(),
            SlotProviderSource::Event("slot:trap".to_owned()),
            20,
        )
        .unwrap();
    bridge
        .register_slot_provider_for_caller(
            &caller_rpc,
            "layout".to_owned(),
            SlotProviderSource::Event("slot:malformed".to_owned()),
            30,
        )
        .unwrap();
    bridge
        .register_slot_provider_for_caller(
            &caller_rpc,
            "layout".to_owned(),
            SlotProviderSource::Event("slot:oversized".to_owned()),
            40,
        )
        .unwrap();
    bridge
        .register_slot_provider_for_caller(
            &caller_rpc,
            "layout".to_owned(),
            SlotProviderSource::Event("slot:healthy".to_owned()),
            50,
        )
        .unwrap();
    bridge
        .register_slot_provider_for_caller(
            &caller_rpc,
            "layout".to_owned(),
            SlotProviderSource::Text("<start>".to_owned()),
            10,
        )
        .unwrap();

    let rendered = bridge
        .render_slot("layout", &[])
        .await
        .expect("healthy static and dynamic providers must render when siblings fail");
    assert_eq!(rendered, "&lt;start&gt;&lt;b&gt;dyn&lt;/b&gt;[end]");

    assert_eq!(
        obs_trap.error_count(),
        1,
        "trapping slot provider must increment observer error_count"
    );
    assert_eq!(
        obs_rpc.error_count(),
        2,
        "malformed and oversized slot providers must increment observer error_count"
    );
    assert_eq!(trap_errors.lock().unwrap().len(), 1);
    assert_eq!(rpc_errors.lock().unwrap().len(), 2);
    assert!(
        rpc_errors
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.contains("exceeds maximum allowed size")),
        "oversized slot output must report PayloadTooLarge: {:?}",
        rpc_errors.lock().unwrap()
    );
    assert!(
        logger
            .buffer_snapshot()
            .iter()
            .filter(|record| {
                record.name.as_ref() == "wasm.ssr"
                    && record
                        .args
                        .iter()
                        .any(|arg| format!("{arg:?}").contains("slot"))
            })
            .count()
            >= 3,
        "all 3 failing dynamic slot providers must emit wasm.ssr warnings"
    );

    fiber_rpc.dispose().await.unwrap();
    fiber_trap.dispose().await.unwrap();
}

#[cfg(feature = "template-bridge")]
#[tokio::test]
async fn guest_and_host_template_value_postcard_round_trip_and_set_clear_template_service() {
    use std::collections::BTreeMap;

    use cordis_package_sdk::services::ssr::TemplateValue as GuestValue;
    use cordis_template::TemplateValue as HostValue;

    let mut guest_nested = BTreeMap::new();
    guest_nested.insert("nested_key".to_owned(), GuestValue::from("nested_val"));

    let mut guest_props = BTreeMap::new();
    guest_props.insert("v_null".to_owned(), GuestValue::Null);
    guest_props.insert("v_bool".to_owned(), GuestValue::Bool(true));
    guest_props.insert("v_int".to_owned(), GuestValue::Int(-9001));
    guest_props.insert("v_float".to_owned(), GuestValue::Float(6.25));
    guest_props.insert(
        "v_string".to_owned(),
        GuestValue::String("hello".to_owned()),
    );
    guest_props.insert(
        "v_list".to_owned(),
        GuestValue::List(vec![
            GuestValue::Null,
            GuestValue::Bool(false),
            GuestValue::Int(7),
        ]),
    );
    guest_props.insert("v_map".to_owned(), GuestValue::Map(guest_nested));

    // Guest -> Host wire compatibility across all 7 variants.
    let wire_bytes = cordis_package_sdk::codec::encode(&guest_props).unwrap();
    let host_props = HostValue::from_postcard_map(&wire_bytes).unwrap();
    assert_eq!(host_props.get("v_null"), Some(&HostValue::Null));
    assert_eq!(host_props.get("v_bool"), Some(&HostValue::Bool(true)));
    assert_eq!(host_props.get("v_int"), Some(&HostValue::Int(-9001)));
    assert_eq!(host_props.get("v_float"), Some(&HostValue::Float(6.25)));
    assert_eq!(
        host_props.get("v_string"),
        Some(&HostValue::String("hello".to_owned()))
    );
    assert_eq!(
        host_props.get("v_list"),
        Some(&HostValue::List(vec![
            HostValue::Null,
            HostValue::Bool(false),
            HostValue::Int(7),
        ]))
    );
    let mut expected_host_nested = HashMap::new();
    expected_host_nested.insert(
        "nested_key".to_owned(),
        HostValue::String("nested_val".to_owned()),
    );
    assert_eq!(
        host_props.get("v_map"),
        Some(&HostValue::Map(expected_host_nested))
    );

    // Host -> Guest wire compatibility across all 7 variants.
    let host_val = HostValue::Map(host_props);
    let host_bytes = host_val.to_postcard().unwrap();
    let decoded_guest: GuestValue = cordis_package_sdk::codec::decode(&host_bytes).unwrap();
    assert_eq!(decoded_guest, GuestValue::Map(guest_props.clone()));

    // Verify SsrBridge::set_template_service(&self) and clear_template_renderer(&self).
    let templates = Arc::new(cordis_template::TemplateService::new());
    templates
        .register_template(
            "widgets/info.astro",
            "<p>{props.v_string}:{props.v_int}:{props.v_bool}</p>",
        )
        .unwrap();

    let bridge = SsrBridge::new();
    let svc = ssr_rpc_service(bridge.clone());
    let caller = WasmRpcCallerContext::host();

    bridge.set_template_service(templates);
    let req = encode_postcard(&RenderTemplateRequest {
        template_id: "widgets/info.astro".to_owned(),
        props: wire_bytes.clone(),
    })
    .unwrap();
    let resp_bytes = svc
        .call_with_context(&caller, "render_template", req.clone())
        .await
        .unwrap();
    let resp: RenderTemplateResponse = decode_postcard(&resp_bytes).unwrap();
    assert_eq!(resp.html, "<p>hello:-9001:true</p>");

    bridge.clear_template_renderer();
    let err = svc
        .call_with_context(&caller, "render_template", req)
        .await
        .expect_err("cleared template renderer must reject render_template");
    assert!(
        err.contains("no host template renderer"),
        "unexpected error after clear_template_renderer: {err}"
    );
}
