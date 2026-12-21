use std::sync::Arc;

use cordis_config_core::ConfigValue;
use cordis_core::Context;
use cordis_fs::Fs;
#[cfg(feature = "template")]
use cordis_template::TemplateService;
use cordis_wasm_host::{ServerRouteRegistry, WasmPluginLoader};

use super::*;
use cordis_logger::LoggerService;

fn test_service_context() -> BuiltinServiceContext {
    let logger_service = LoggerService::new();
    BuiltinServiceContext {
        fs: Fs::new(),
        loader: WasmPluginLoader::with_defaults().expect("create wasm plugin loader"),
        logger: logger_service.logger("builtin-registry-test"),
        base_dir: None,
        server_route_registry: ServerRouteRegistry::new(),
        env_map: None,
        allow_loopback_http: false,
        #[cfg(feature = "http")]
        http_bridge: LateBindingHttpBridge::new(),
    }
}

#[tokio::test]
async fn builtin_registry_registers_fs_component_with_scoping_and_readonly() {
    use cordis_config_core::ConfigObject;
    use cordis_fs::{MemoryFs, MkdirOptions, PathInput, WriteOptions};

    let mem = Arc::new(MemoryFs::new());
    let fs = Fs::with_base_url("memory:///").expect("memory base url");
    let _mount = fs.mount("memory:", mem).expect("mount memory fs");
    fs.mkdir(PathInput::from("sandbox"), MkdirOptions { recursive: true })
        .await
        .expect("create sandbox dir");
    fs.file(PathInput::from("sandbox/allowed.txt"))
        .unwrap()
        .write("ok", WriteOptions::default())
        .await
        .expect("seed sandbox/allowed.txt");
    fs.file(PathInput::from("secret.txt"))
        .unwrap()
        .write("hidden", WriteOptions::default())
        .await
        .expect("seed secret.txt");

    let mut svc_ctx = test_service_context();
    svc_ctx.fs = fs;
    let components = build_builtin_components(svc_ctx);
    let comp = components
        .get("@cordisjs/fs")
        .expect("@cordisjs/fs must be registered");

    let mut cfg_obj = ConfigObject::new();
    cfg_obj.insert("root".to_owned(), ConfigValue::String("sandbox".to_owned()));
    cfg_obj.insert("readonly".to_owned(), ConfigValue::Bool(true));
    let mut decl = ConfigObject::new();
    decl.insert("config".to_owned(), ConfigValue::Object(cfg_obj));

    let ctx = Context::new();
    let fiber = ctx
        .use_component_with(
            comp,
            Arc::new(ConfigValue::Object(decl)),
            cordis_core::FiberOptions::default(),
        )
        .expect("create @cordisjs/fs fiber");
    fiber
        .await_active()
        .await
        .expect("@cordisjs/fs must mount cleanly");

    let scoped = ctx.get_service::<Fs>().expect("std:fs must be provided");
    let view = Fs::from_scoped(&scoped).expect("resolve scoped Fs view");

    assert_eq!(
        view.file(PathInput::from("allowed.txt"))
            .unwrap()
            .text(None)
            .await
            .expect("reading inside root must succeed"),
        "ok"
    );
    assert!(
        view.file(PathInput::from("memory:///secret.txt"))
            .unwrap()
            .text(None)
            .await
            .is_err(),
        "reading outside root must be denied"
    );
    assert!(
        view.file(PathInput::from("out.txt"))
            .unwrap()
            .write("nope", WriteOptions::default())
            .await
            .is_err(),
        "writing in readonly mode must be denied"
    );
}

#[tokio::test]
async fn builtin_fs_component_rejects_unknown_config_keys() {
    use cordis_config_core::ConfigObject;

    let components = build_builtin_components(test_service_context());
    let comp = components
        .get("@cordisjs/fs")
        .expect("@cordisjs/fs must be registered");

    let mut cfg_obj = ConfigObject::new();
    cfg_obj.insert("unknown_opt".to_owned(), ConfigValue::Bool(true));
    let mut decl = ConfigObject::new();
    decl.insert("config".to_owned(), ConfigValue::Object(cfg_obj));

    let ctx = Context::new();
    let fiber = ctx
        .use_component_with(
            comp,
            Arc::new(ConfigValue::Object(decl)),
            cordis_core::FiberOptions::default(),
        )
        .expect("create @cordisjs/fs fiber");
    let err = fiber
        .await_active()
        .await
        .expect_err("@cordisjs/fs must reject unknown keys");
    assert!(
        err.to_string().contains("unknown configuration key"),
        "unexpected error: {err}"
    );
}

#[cfg(feature = "http")]
#[tokio::test]
async fn late_binding_http_bridge_swaps_and_restores_by_generation() {
    use cordis_wasm_host::{SERVICE_HTTP, WasmRpcService};

    let bridge = LateBindingHttpBridge::new();
    let rpc = bridge.as_rpc_service();

    // Without active or fallback target, calls return an error.
    let err = rpc
        .call("request", Vec::new())
        .await
        .expect_err("empty bridge must error");
    assert!(err.contains("not currently active"));

    // Install fallback.
    let fallback = Arc::new(WasmRpcService::new_sync(SERVICE_HTTP, |_m, _p| {
        Ok(b"fallback".to_vec())
    }));
    bridge.set_fallback(fallback);
    assert_eq!(rpc.call("request", Vec::new()).await.unwrap(), b"fallback");

    // Install active #1 and #2 (overlapping reload).
    let active1 = Arc::new(WasmRpcService::new_sync(SERVICE_HTTP, |_m, _p| {
        Ok(b"active1".to_vec())
    }));
    let gen1 = bridge.set_active(active1);
    assert_eq!(rpc.call("request", Vec::new()).await.unwrap(), b"active1");

    let active2 = Arc::new(WasmRpcService::new_sync(SERVICE_HTTP, |_m, _p| {
        Ok(b"active2".to_vec())
    }));
    let gen2 = bridge.set_active(active2);
    assert_eq!(rpc.call("request", Vec::new()).await.unwrap(), b"active2");

    // Stale dispose of gen1 must NOT clobber gen2.
    assert!(!bridge.clear_active_if(gen1));
    assert_eq!(rpc.call("request", Vec::new()).await.unwrap(), b"active2");

    // Disposing gen2 restores fallback cleanly.
    assert!(bridge.clear_active_if(gen2));
    assert_eq!(rpc.call("request", Vec::new()).await.unwrap(), b"fallback");
}

#[cfg(feature = "template")]
#[tokio::test]
async fn builtin_registry_registers_template_service_when_feature_enabled() {
    let components = build_builtin_components(test_service_context());
    let comp = components
        .get("@cordisjs/template")
        .expect("@cordisjs/template must be registered");
    let ctx = Context::new();
    let fiber = ctx
        .use_component_with(
            comp,
            Arc::new(ConfigValue::Null),
            cordis_core::FiberOptions::default(),
        )
        .expect("create @cordisjs/template fiber");
    fiber
        .await_active()
        .await
        .expect("@cordisjs/template must mount cleanly");
    assert!(
        ctx.get_service::<TemplateService>().is_some(),
        "TemplateService must be provided by type"
    );
    assert!(
        ctx.get_named::<TemplateService>(cordis_template::TEMPLATE_SERVICE_NAME)
            .is_some(),
        "std:template must be provided by name"
    );
}

#[cfg(not(feature = "template"))]
#[tokio::test]
async fn builtin_registry_registers_feature_disabled_stub_when_template_feature_off() {
    let components = build_builtin_components(test_service_context());
    let comp = components
        .get("@cordisjs/template")
        .expect("@cordisjs/template stub must be registered");
    let ctx = Context::new();
    let fiber = ctx
        .use_component_with(
            comp,
            Arc::new(ConfigValue::Null),
            cordis_core::FiberOptions::default(),
        )
        .expect("create @cordisjs/template stub fiber");
    let err = fiber
        .await_active()
        .await
        .err()
        .expect("@cordisjs/template stub must return FEATURE_DISABLED error");
    let msg = err.to_string();
    assert!(
        msg.contains("FEATURE_DISABLED")
            && msg.contains("@cordisjs/template")
            && msg.contains("template"),
        "unexpected error message: {msg}"
    );
}
