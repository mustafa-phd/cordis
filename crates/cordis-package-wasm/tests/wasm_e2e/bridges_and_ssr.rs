use super::harness::*;
use std::sync::Arc;

use cordis_core::{Context, EventOptions, FiberOptions, FiberSnapshot, Inject};
use cordis_package_wasm::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmTrustPolicy, decode_postcard,
    encode_postcard,
};

#[cfg(all(feature = "http-bridge", feature = "ssr-bridge"))]
#[tokio::test]
async fn e2e_wasm32_wasip2_builtin_http_and_ssr_bridges() {
    use cordis_http::{Http, HttpConfig, HttpFetchEvent, HttpResponse};
    use cordis_package_wasm::{
        HttpRpcResponse, RenderFragmentResponse, SsrBridge, SsrFragmentBody, SsrHeadElement,
        WasmResourceLimits, http_client_rpc_service, ssr_rpc_service,
    };
    use cordis_ssr::{HeadElement as SsrNativeHeadElement, PageInfo};

    let ctx = Context::new();

    // 1. Live `cordis-http::Http` bridge with deterministic in-process `http/fetch` cascade hook.
    let http_client = Arc::new(Http::register(&ctx, HttpConfig::default()).unwrap());
    ctx.events()
        .on_cascade_async::<HttpFetchEvent, _>(
            |payload, _next| {
                let url = payload.url.to_string();
                Box::pin(async move {
                    if url.ends_with("/oversized") {
                        Ok(Ok(HttpResponse::new(200, "OK", vec![b'x'; 2048])))
                    } else {
                        Ok(Ok(HttpResponse::new(200, "OK", format!("fetched:{url}"))
                            .with_header("x-bridge", "cordis-http")))
                    }
                })
            },
            EventOptions {
                prepend: true,
                ..EventOptions::default()
            },
        )
        .unwrap();
    ctx.provide_named("http", Arc::new(http_client_rpc_service(http_client)))
        .unwrap();

    // 2. Live `SsrBridge` + `ssr_rpc_service`.
    let ssr_bridge = SsrBridge::new().with_fragment("greeting-card", |req| {
        Box::pin(async move {
            let props: std::collections::BTreeMap<
                String,
                cordis_package_sdk::services::ssr::TemplateValue,
            > = decode_postcard(&req.props).map_err(|e| e.to_string())?;
            let label = match props.get("title") {
                Some(cordis_package_sdk::services::ssr::TemplateValue::String(s)) => s.clone(),
                _ => return Err("missing title prop".to_owned()),
            };
            Ok(RenderFragmentResponse {
                head: vec![SsrHeadElement::Style(".card{color:blue}".to_owned())],
                body: SsrFragmentBody::Markup(format!(
                    "<section data-path=\"{}\">{label}</section>",
                    req.path
                )),
            })
        })
    });
    ctx.provide_named("ssr", Arc::new(ssr_rpc_service(ssr_bridge.clone())))
        .unwrap();

    let Some(wasm_path) = compiled_e2e_guest_wasm() else {
        return;
    };
    let limits = WasmResourceLimits {
        max_payload_bytes: 1024,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(e2e_allowed_events())
        .with_allowed_outbound_hosts(["https://93.184.216.34"])
        .unwrap();
    let compiled = loader.compile_file_async(&wasm_path).await.unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled.clone(),
        Inject::from(["http", "ssr"]),
        Some(observer.clone()),
    );

    let cfg = WasmPluginConfig::from_entries(vec![cordis_package_wasm::WasmConfigEntry::scalar(
        "register_ssr_hook",
        cordis_package_wasm::WasmConfigValue::Bool(true),
    )]);
    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().expect("plugin handle");

    // Verify `cordis-http` bridge + max_payload_bytes enforcement.
    let http_resp: HttpRpcResponse = decode_postcard(
        &handle
            .call_event(
                "cmd:http_get",
                encode_postcard(&"https://93.184.216.34/hello".to_owned()).unwrap(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(http_resp.status, 200);
    assert_eq!(http_resp.body, b"fetched:https://93.184.216.34/hello");
    assert!(
        http_resp
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-bridge") && v == "cordis-http")
    );

    let too_big_err = handle
        .call_event(
            "cmd:http_get",
            encode_postcard(&"https://93.184.216.34/oversized".to_owned()).unwrap(),
        )
        .await
        .expect_err("oversized HTTP response must be rejected");
    assert!(
        too_big_err.to_string().contains("max_payload_bytes"),
        "unexpected error: {too_big_err}"
    );

    // Verify `ssr` fragment rendering + `<head>` hook invocation & teardown.
    let ssr_resp: RenderFragmentResponse = decode_postcard(
        &handle
            .call_event(
                "cmd:ssr_render",
                encode_postcard(&(
                    "greeting-card".to_owned(),
                    "/home".to_owned(),
                    "Hello SSR".to_owned(),
                ))
                .unwrap(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        ssr_resp.body,
        SsrFragmentBody::Markup("<section data-path=\"/home\">Hello SSR</section>".to_owned())
    );
    assert_eq!(ssr_bridge.hook_count(), 1);
    let head_els = ssr_bridge
        .collect_head_elements(&PageInfo::new("/dashboard", "Dash"))
        .await;
    assert_eq!(
        head_els,
        vec![SsrNativeHeadElement::Meta {
            name: "x-guest-path".to_owned(),
            content: "/dashboard".to_owned(),
        }]
    );

    // Register a second plugin instance on the same SsrBridge to verify multi-plugin
    // concurrent head hook collection and canonical deduplication of `x-guest-path`.
    let observer_second = WasmPluginObserver::new();
    let component_second = loader.into_component_with_observer(
        compiled.clone(),
        Inject::from_names([
            cordis_package_wasm::SERVICE_HTTP,
            cordis_package_wasm::SERVICE_SSR,
        ]),
        Some(observer_second.clone()),
    );
    let cfg_second =
        WasmPluginConfig::from_entries(vec![cordis_package_wasm::WasmConfigEntry::scalar(
            "register_ssr_hook",
            cordis_package_wasm::WasmConfigValue::Bool(true),
        )]);
    let fiber_second = ctx
        .components()
        .use_component_with(
            component_second,
            Arc::new(cfg_second),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_second.settle().await, FiberSnapshot::Active);
    assert_eq!(ssr_bridge.hook_count(), 2);

    let deduped_head_els = ssr_bridge
        .collect_head_elements(&PageInfo::new("/multi", "Multi"))
        .await;
    assert_eq!(
        deduped_head_els,
        vec![SsrNativeHeadElement::Meta {
            name: "x-guest-path".to_owned(),
            content: "/multi".to_owned(),
        }]
    );
    fiber_second.dispose().await.unwrap();
    assert!(observer_second.drop_tracker().all_dropped());
    assert_eq!(ssr_bridge.hook_count(), 1);

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
    assert_eq!(ssr_bridge.hook_count(), 0);
}

#[cfg(feature = "ssr-bridge")]
#[tokio::test]
async fn e2e_wasm32_wasip2_ssr_multi_plugin_head_collection_and_dedupe() {
    use cordis_package_wasm::{SsrBridge, ssr_rpc_service};
    use cordis_ssr::{HeadElement as SsrNativeHeadElement, PageInfo};

    let ctx = Context::new();
    let ssr_bridge = SsrBridge::new();
    ctx.provide_named("ssr", Arc::new(ssr_rpc_service(ssr_bridge.clone())))
        .unwrap();

    let Some(wasm_path) = compiled_e2e_guest_wasm() else {
        return;
    };
    let loader = shared_e2e_loader();
    let compiled = loader.compile_file_async(&wasm_path).await.unwrap();

    let cfg: Arc<dyn std::any::Any + Send + Sync> = Arc::new(WasmPluginConfig::from_entries(vec![
        cordis_package_wasm::WasmConfigEntry::scalar(
            "register_ssr_hook",
            cordis_package_wasm::WasmConfigValue::Bool(true),
        ),
    ]));

    let observer_a = WasmPluginObserver::new();
    let component_a = loader.into_component_with_observer(
        compiled.clone(),
        Inject::from(["ssr"]),
        Some(observer_a.clone()),
    );
    let fiber_a = ctx
        .components()
        .use_component_with(component_a, Arc::clone(&cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);

    let observer_b = WasmPluginObserver::new();
    let component_b = loader.into_component_with_observer(
        compiled,
        Inject::from(["ssr"]),
        Some(observer_b.clone()),
    );
    let fiber_b = ctx
        .components()
        .use_component_with(component_b, cfg, FiberOptions::default())
        .unwrap();
    assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

    assert_eq!(ssr_bridge.hook_count(), 2);
    assert_eq!(ssr_bridge.hooks().len(), 2);

    let head_els = ssr_bridge
        .collect_head_elements(&PageInfo::new("/multi", "Multi"))
        .await;
    assert_eq!(
        head_els,
        vec![SsrNativeHeadElement::Meta {
            name: "x-guest-path".to_owned(),
            content: "/multi".to_owned(),
        }]
    );

    fiber_b.dispose().await.unwrap();
    assert!(observer_b.drop_tracker().all_dropped());
    assert_eq!(ssr_bridge.hook_count(), 1);

    let remaining_els = ssr_bridge
        .collect_head_elements(&PageInfo::new("/single", "Single"))
        .await;
    assert_eq!(
        remaining_els,
        vec![SsrNativeHeadElement::Meta {
            name: "x-guest-path".to_owned(),
            content: "/single".to_owned(),
        }]
    );

    fiber_a.dispose().await.unwrap();
    assert!(observer_a.drop_tracker().all_dropped());
    assert_eq!(ssr_bridge.hook_count(), 0);
}
