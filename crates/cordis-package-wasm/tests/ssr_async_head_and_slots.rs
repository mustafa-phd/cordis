#![cfg(feature = "ssr-bridge")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_package_wasm::{
    SsrBridge, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits,
    WasmTrustPolicy, ssr_rpc_service,
};
use cordis_ssr::{PageInfo, RenderHead, h, render_stream};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct E2eConfig {
    mount_init_route: bool,
    init_route_path: String,
    register_ssr_hook: bool,
}

static BUILD_LOCK: Mutex<()> = Mutex::new(());
static E2E_WASM_PATH: OnceLock<PathBuf> = OnceLock::new();

fn has_wasm32_wasip2_target() -> bool {
    if let Ok(output) = Command::new("rustc").args(["--print", "sysroot"]).output()
        && output.status.success()
    {
        let sysroot = String::from_utf8_lossy(&output.stdout);
        let target_dir = Path::new(sysroot.trim())
            .join("lib")
            .join("rustlib")
            .join("wasm32-wasip2");
        if target_dir.is_dir() {
            return true;
        }
    }
    false
}

fn compiled_e2e_guest_wasm() -> Option<PathBuf> {
    if !has_wasm32_wasip2_target() {
        eprintln!(
            "[ssr_async_head_and_slots] skipping WASM guest test: target `wasm32-wasip2` is not installed"
        );
        return None;
    }
    if let Some(path) = E2E_WASM_PATH.get() {
        return Some(path.clone());
    }
    let _guard = BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(path) = E2E_WASM_PATH.get() {
        return Some(path.clone());
    }

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let guest_manifest = manifest_dir
        .join("tests")
        .join("e2e_guest")
        .join("Cargo.toml");
    let target_dir = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("target")
        .join("e2e-guest-target");

    let status = Command::new("cargo")
        .arg("build")
        .arg("--release")
        .arg("--locked")
        .arg("--manifest-path")
        .arg(&guest_manifest)
        .arg("--target")
        .arg("wasm32-wasip2")
        .arg("--target-dir")
        .arg(&target_dir)
        .status()
        .expect("spawn cargo build for e2e_guest");
    assert!(status.success(), "building e2e_guest failed");

    let wasm_path = target_dir
        .join("wasm32-wasip2")
        .join("release")
        .join("cordis_wasm_e2e_guest.wasm");
    assert!(
        wasm_path.is_file(),
        "compiled e2e_guest wasm missing at {}",
        wasm_path.display()
    );
    let _ = E2E_WASM_PATH.set(wasm_path.clone());
    Some(wasm_path)
}

#[tokio::test]
async fn wasm_guest_head_hook_renders_in_streamed_html5_document_via_render_head() {
    let Some(wasm_path) = compiled_e2e_guest_wasm() else {
        return;
    };

    let ctx = Context::new();
    let ssr_bridge = SsrBridge::new();
    ctx.provide_named("ssr", Arc::new(ssr_rpc_service(ssr_bridge.clone())))
        .expect("provide ssr rpc service");

    let loader = WasmPluginLoader::new(WasmResourceLimits::default())
        .expect("create wasm loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events([
            "http:init_item",
            "http:dynamic_post",
            "cmd:mount_dynamic",
            "cmd:unmount_route",
            "cmd:http_get",
            "cmd:ssr_render",
            "ssr:head",
            "cmd:pm_query",
            "cmd:fs_workflow",
            "cmd:fs_watch",
            "cmd:fs_unwatch",
            "fs:watch",
            "cmd:take_watch_events",
            "cmd:fs_escape",
        ]);
    let compiled = loader
        .compile_file_async(&wasm_path)
        .await
        .expect("compile e2e_guest wasm");
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from(["ssr"]),
        Some(observer.clone()),
    );

    let cfg = WasmPluginConfig::from_value(&E2eConfig {
        mount_init_route: false,
        init_route_path: String::new(),
        register_ssr_hook: true,
    })
    .expect("encode config");
    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .expect("mount wasm plugin");
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(ssr_bridge.hook_count(), 1);

    // Register native sync hooks before and after SsrBridge to verify ordering + deduplication.
    let mut head = RenderHead::new();
    head.register_fn(|_| {
        vec![
            h("meta")
                .attr("name", "x-guest-path")
                .attr("content", "native-placeholder"),
            h("meta").attr("name", "x-before").attr("content", "1"),
        ]
    })
    .register_async(ssr_bridge.clone())
    .register_fn(|_| vec![h("meta").attr("name", "x-after").attr("content", "2")]);

    let page = PageInfo::new("/wasm/seo?q=1&b=2", "WASM <Head> Page");
    let doc = head
        .document_async("en", &page, h("body").child(h("main").text("Hello WASM")))
        .await;

    let mut stream = render_stream(doc);
    let mut rendered = String::new();
    while let Some(chunk) = stream.next().await {
        rendered.push_str(&chunk.expect("stream chunk"));
    }

    assert!(rendered.starts_with("<!doctype html><html lang=\"en\"><head>"));
    assert!(rendered.contains("<title>WASM &lt;Head&gt; Page</title>"));
    // Guest hook overrides the earlier native placeholder via O(1) HeadCollector deduplication.
    assert!(!rendered.contains("native-placeholder"));
    let pos_guest = rendered
        .find("<meta name=\"x-guest-path\" content=\"/wasm/seo?q=1&amp;b=2\">")
        .expect("guest meta element rendered in head");
    let pos_before = rendered
        .find("<meta name=\"x-before\" content=\"1\">")
        .expect("before meta present");
    let pos_after = rendered
        .find("<meta name=\"x-after\" content=\"2\">")
        .expect("after meta present");
    let pos_head_close = rendered.find("</head>").expect("</head> present");
    assert!(pos_guest < pos_before);
    assert!(pos_before < pos_after);
    assert!(pos_after < pos_head_close);
    assert!(rendered.contains("<main>Hello WASM</main>"));

    // Synchronous RenderHead::document stays backwards compatible with zero async execution.
    let sync_doc = head.document("en", &page, h("body").child(h("p").text("sync")));
    let sync_rendered = cordis_ssr::render_to_string(sync_doc).await;
    assert!(sync_rendered.contains("native-placeholder"));

    fiber.dispose().await.expect("dispose wasm plugin");
    assert_eq!(ssr_bridge.hook_count(), 0);
}

#[cfg(feature = "template-bridge")]
#[tokio::test]
async fn ssr_bridge_bind_async_slot_streams_escaped_wasm_slot_into_template() {
    use std::collections::HashMap;

    use cordis_package_wasm::{SlotProviderSource, WasmRpcCallerContext};
    use cordis_ssr::RenderOptions;
    use cordis_template::{RenderContext, TemplateCompiler, render_via_ssr_document_stream_async};

    let ssr_bridge = SsrBridge::new();
    let caller = WasmRpcCallerContext::host();
    ssr_bridge
        .register_slot_provider_for_caller(
            &caller,
            "sidebar".to_owned(),
            SlotProviderSource::Text("Plugin <Widget> & Info".to_owned()),
            10,
        )
        .expect("register slot provider");

    let compiler = TemplateCompiler::new();
    let tpl = compiler
        .compile("<main><slot name=\"sidebar\"><span>Loading sidebar...</span></slot></main>")
        .expect("compile layout template");

    let render_ctx = ssr_bridge.bind_async_slot(
        RenderContext::new().with_options(RenderOptions::default().with_nonce("wasm-slot-nonce")),
        "sidebar",
        Vec::new(),
    );

    let mut head = RenderHead::new();
    head.register_async(ssr_bridge.clone());

    let page = PageInfo::new("/slots", "Slots Page");
    let mut stream = render_via_ssr_document_stream_async(
        &tpl,
        &HashMap::new(),
        &render_ctx,
        "en",
        &page,
        &head,
    )
    .await
    .expect("document stream");

    let mut html = String::new();
    while let Some(chunk) = stream.next().await {
        html.push_str(&chunk.expect("chunk"));
    }

    assert!(html.contains("<script nonce=\"wasm-slot-nonce\">"));
    assert!(html.contains("Plugin &lt;Widget&gt; &amp; Info"));
    assert!(!html.contains("<Widget>"));
}
