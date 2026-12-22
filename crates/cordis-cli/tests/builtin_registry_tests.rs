use std::sync::Arc;

use cordis_core::Context;
use cordis_fs::Fs;
use cordis_package_wasm::{ServerRouteRegistry, WasmPluginLoader};
use cordis_spec::ConfigValue;
#[cfg(feature = "template")]
use cordis_template::TemplateService;

use cordis_cli::builtin_registry::*;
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
        fs_root_override: None,
        logger_root_override: None,
    }
}

#[tokio::test]
async fn builtin_registry_registers_fs_component_with_scoping_and_readonly() {
    use cordis_fs::{MemoryFs, MkdirOptions, PathInput, WriteOptions};
    use cordis_spec::ConfigObject;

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
    use cordis_spec::ConfigObject;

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
    use cordis_package_wasm::{SERVICE_HTTP, WasmRpcService};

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

#[tokio::test]
async fn root_fs_override_replaces_restores_and_rejects_duplicates() {
    use cordis_fs::{MemoryFs, MkdirOptions, PathInput, WriteOptions};
    use cordis_spec::ConfigObject;

    let mem = Arc::new(MemoryFs::new());
    let default_fs = Fs::with_base_url("memory:///").expect("memory base url");
    let _mount = default_fs.mount("memory:", mem).expect("mount memory fs");
    default_fs
        .mkdir(PathInput::from("sandbox"), MkdirOptions { recursive: true })
        .await
        .expect("create sandbox dir");
    default_fs
        .file(PathInput::from("sandbox/hello.txt"))
        .unwrap()
        .write("ok", WriteOptions::default())
        .await
        .expect("seed sandbox/hello.txt");
    default_fs
        .file(PathInput::from("secret.txt"))
        .unwrap()
        .write("hidden", WriteOptions::default())
        .await
        .expect("seed secret.txt");

    let mut svc_ctx = test_service_context();
    svc_ctx.fs = default_fs.clone();
    svc_ctx.fs_root_override = Some(BuiltinServiceContext::new_root_override_slot());
    let components = build_builtin_components(svc_ctx);
    let comp = components
        .get("@cordisjs/fs")
        .expect("@cordisjs/fs must be registered");

    let ctx = Context::new();
    ctx.provide(Arc::new(default_fs.clone()))
        .expect("provide default root std:fs");

    let mut cfg_obj = ConfigObject::new();
    cfg_obj.insert("root".to_owned(), ConfigValue::String("sandbox".to_owned()));
    cfg_obj.insert("readonly".to_owned(), ConfigValue::Bool(true));
    let mut decl = ConfigObject::new();
    decl.insert("config".to_owned(), ConfigValue::Object(cfg_obj));
    let decl: Arc<dyn std::any::Any + Send + Sync> = Arc::new(ConfigValue::Object(decl));

    // 1. First top-level @cordisjs/fs overrides root std:fs in O(1).
    let fiber1 = ctx
        .use_component_with(
            comp.clone(),
            Arc::clone(&decl),
            cordis_core::FiberOptions::default(),
        )
        .expect("spawn first @cordisjs/fs fiber");
    fiber1
        .await_active()
        .await
        .expect("first @cordisjs/fs must mount cleanly");

    let overridden = Fs::from_scoped(&ctx.get_service::<Fs>().expect("std:fs")).unwrap();
    assert_eq!(
        overridden
            .file(PathInput::from("hello.txt"))
            .unwrap()
            .text(None)
            .await
            .expect("reading inside sandbox must succeed"),
        "ok"
    );
    assert!(
        overridden
            .file(PathInput::from("memory:///secret.txt"))
            .unwrap()
            .text(None)
            .await
            .is_err(),
        "reading outside sandbox must be denied"
    );
    assert!(
        overridden
            .file(PathInput::from("write.txt"))
            .unwrap()
            .write("nope", WriteOptions::default())
            .await
            .is_err(),
        "writing in readonly sandbox must be denied"
    );

    // 2. Duplicate top-level @cordisjs/fs must fail closed.
    let fiber_dup = ctx
        .use_component_with(
            comp.clone(),
            Arc::clone(&decl),
            cordis_core::FiberOptions::default(),
        )
        .expect("spawn duplicate @cordisjs/fs fiber");
    let dup_err = fiber_dup
        .await_active()
        .await
        .expect_err("duplicate top-level @cordisjs/fs must fail closed");
    assert!(
        dup_err.to_string().contains("duplicate top-level"),
        "unexpected duplicate error: {dup_err}"
    );

    // 3. Disposing first fiber restores default unrestricted root std:fs and frees the slot.
    fiber1.dispose().await.expect("dispose first @cordisjs/fs");
    let restored = Fs::from_scoped(&ctx.get_service::<Fs>().expect("restored std:fs")).unwrap();
    assert_eq!(
        restored
            .file(PathInput::from("secret.txt"))
            .unwrap()
            .text(None)
            .await
            .expect("restored default root std:fs must read secret.txt"),
        "hidden"
    );

    // 4. After disposal, a fresh @cordisjs/fs can claim the slot again.
    let fiber2 = ctx
        .use_component_with(comp, decl, cordis_core::FiberOptions::default())
        .expect("spawn re-claimed @cordisjs/fs fiber");
    fiber2
        .await_active()
        .await
        .expect("re-claimed @cordisjs/fs must mount cleanly");
    fiber2.dispose().await.expect("dispose second @cordisjs/fs");
}

#[tokio::test]
async fn root_logger_override_replaces_restores_and_rejects_duplicates() {
    use cordis_logger::Logger;
    use cordis_spec::ConfigObject;

    let mut svc_ctx = test_service_context();
    svc_ctx.logger_root_override = Some(BuiltinServiceContext::new_root_override_slot());
    let default_logger = svc_ctx.logger.clone();
    let components = build_builtin_components(svc_ctx);
    let comp = components
        .get("@cordisjs/logger")
        .expect("@cordisjs/logger must be registered");

    let ctx = Context::new();
    ctx.provide_named("std:logger", Arc::new(default_logger.clone()))
        .expect("provide default root std:logger");

    let mut cfg_obj = ConfigObject::new();
    cfg_obj.insert(
        "namespace".to_owned(),
        ConfigValue::String("custom-ns".to_owned()),
    );
    let mut decl = ConfigObject::new();
    decl.insert("config".to_owned(), ConfigValue::Object(cfg_obj));
    let decl: Arc<dyn std::any::Any + Send + Sync> = Arc::new(ConfigValue::Object(decl));

    // 1. Top-level @cordisjs/logger overrides root std:logger namespace.
    let fiber1 = ctx
        .use_component_with(
            comp.clone(),
            Arc::clone(&decl),
            cordis_core::FiberOptions::default(),
        )
        .expect("spawn @cordisjs/logger fiber");
    fiber1
        .await_active()
        .await
        .expect("@cordisjs/logger must mount cleanly");
    let active_logger = ctx
        .get_named::<Logger>("std:logger")
        .expect("std:logger must be present");
    assert_eq!(active_logger.name, "custom-ns");

    // 2. Duplicate top-level @cordisjs/logger fails closed.
    let fiber_dup = ctx
        .use_component_with(comp, decl, cordis_core::FiberOptions::default())
        .expect("spawn duplicate @cordisjs/logger fiber");
    let dup_err = fiber_dup
        .await_active()
        .await
        .expect_err("duplicate top-level @cordisjs/logger must fail closed");
    assert!(
        dup_err.to_string().contains("duplicate top-level"),
        "unexpected duplicate error: {dup_err}"
    );

    // 3. Disposing restores default root logger name.
    fiber1.dispose().await.expect("dispose @cordisjs/logger");
    let restored = ctx
        .get_named::<Logger>("std:logger")
        .expect("std:logger must remain present after dispose");
    assert_eq!(restored.name, default_logger.name);
}

#[tokio::test]
async fn isolated_realm_provisions_fs_and_logger_without_mutating_root() {
    use cordis_fs::{MemoryFs, MkdirOptions, PathInput, WriteOptions};
    use cordis_logger::Logger;
    use cordis_spec::ConfigObject;

    let mem = Arc::new(MemoryFs::new());
    let default_fs = Fs::with_base_url("memory:///").expect("memory base url");
    let _mount = default_fs.mount("memory:", mem).expect("mount memory fs");
    default_fs
        .mkdir(PathInput::from("iso"), MkdirOptions { recursive: true })
        .await
        .expect("create iso dir");
    default_fs
        .file(PathInput::from("iso/item.txt"))
        .unwrap()
        .write("iso-val", WriteOptions::default())
        .await
        .expect("seed iso/item.txt");
    default_fs
        .file(PathInput::from("root.txt"))
        .unwrap()
        .write("root-val", WriteOptions::default())
        .await
        .expect("seed root.txt");

    // Deliberately pass None for override slots to prove isolated realms use ctx.provide directly
    // and never touch root override slots.
    let mut svc_ctx = test_service_context();
    svc_ctx.fs = default_fs.clone();
    let default_logger = svc_ctx.logger.clone();
    let components = build_builtin_components(svc_ctx);

    let root_ctx = Context::new();
    root_ctx
        .provide(Arc::new(default_fs.clone()))
        .expect("provide root std:fs");
    root_ctx
        .provide_named("std:logger", Arc::new(default_logger.clone()))
        .expect("provide root std:logger");

    // Mount @cordisjs/fs in an isolated realm.
    let iso_fs_ctx = root_ctx.isolate::<Fs>(None);
    let mut fs_cfg = ConfigObject::new();
    fs_cfg.insert("root".to_owned(), ConfigValue::String("iso".to_owned()));
    fs_cfg.insert("readonly".to_owned(), ConfigValue::Bool(true));
    let mut fs_decl = ConfigObject::new();
    fs_decl.insert("config".to_owned(), ConfigValue::Object(fs_cfg));
    let fs_fiber = iso_fs_ctx
        .use_component_with(
            components.get("@cordisjs/fs").unwrap(),
            Arc::new(ConfigValue::Object(fs_decl)),
            cordis_core::FiberOptions::default(),
        )
        .expect("spawn isolated @cordisjs/fs");
    fs_fiber
        .await_active()
        .await
        .expect("isolated @cordisjs/fs must mount cleanly");

    let iso_view = Fs::from_scoped(&iso_fs_ctx.get_service::<Fs>().expect("iso std:fs")).unwrap();
    assert_eq!(
        iso_view
            .file(PathInput::from("item.txt"))
            .unwrap()
            .text(None)
            .await
            .unwrap(),
        "iso-val"
    );
    assert!(
        iso_view
            .file(PathInput::from("memory:///root.txt"))
            .unwrap()
            .text(None)
            .await
            .is_err(),
        "isolated fs must not read outside iso root"
    );

    // Root std:fs must remain unrestricted.
    let root_view = Fs::from_scoped(&root_ctx.get_service::<Fs>().expect("root std:fs")).unwrap();
    assert_eq!(
        root_view
            .file(PathInput::from("root.txt"))
            .unwrap()
            .text(None)
            .await
            .unwrap(),
        "root-val"
    );

    // Mount @cordisjs/logger in an isolated realm.
    let iso_logger_ctx = root_ctx.isolate_named("std:logger", None);
    let mut logger_cfg = ConfigObject::new();
    logger_cfg.insert(
        "name".to_owned(),
        ConfigValue::String("isolated-logger".to_owned()),
    );
    let mut logger_decl = ConfigObject::new();
    logger_decl.insert("config".to_owned(), ConfigValue::Object(logger_cfg));
    let logger_fiber = iso_logger_ctx
        .use_component_with(
            components.get("@cordisjs/logger").unwrap(),
            Arc::new(ConfigValue::Object(logger_decl)),
            cordis_core::FiberOptions::default(),
        )
        .expect("spawn isolated @cordisjs/logger");
    logger_fiber
        .await_active()
        .await
        .expect("isolated @cordisjs/logger must mount cleanly");

    assert_eq!(
        iso_logger_ctx
            .get_named::<Logger>("std:logger")
            .expect("iso std:logger")
            .name,
        "isolated-logger"
    );
    assert_eq!(
        root_ctx
            .get_named::<Logger>("std:logger")
            .expect("root std:logger")
            .name,
        default_logger.name
    );
}

#[tokio::test]
async fn root_override_fails_closed_when_slot_is_absent() {
    let svc_ctx = test_service_context();
    let default_fs = svc_ctx.fs.clone();
    let default_logger = svc_ctx.logger.clone();
    let components = build_builtin_components(svc_ctx);

    let ctx = Context::new();
    ctx.provide(Arc::new(default_fs)).expect("provide root fs");
    ctx.provide_named("std:logger", Arc::new(default_logger))
        .expect("provide root logger");

    let fs_fiber = ctx
        .use_component_with(
            components.get("@cordisjs/fs").unwrap(),
            Arc::new(ConfigValue::Null),
            cordis_core::FiberOptions::default(),
        )
        .expect("spawn @cordisjs/fs");
    let fs_err = fs_fiber
        .await_active()
        .await
        .expect_err("root @cordisjs/fs without override slot must fail closed");
    assert!(
        fs_err.to_string().contains("without an override slot"),
        "unexpected error: {fs_err}"
    );

    let logger_fiber = ctx
        .use_component_with(
            components.get("@cordisjs/logger").unwrap(),
            Arc::new(ConfigValue::Null),
            cordis_core::FiberOptions::default(),
        )
        .expect("spawn @cordisjs/logger");
    let logger_err = logger_fiber
        .await_active()
        .await
        .expect_err("root @cordisjs/logger without override slot must fail closed");
    assert!(
        logger_err.to_string().contains("without an override slot"),
        "unexpected error: {logger_err}"
    );
}

#[cfg(all(feature = "ssr", feature = "template"))]
#[tokio::test]
async fn ssr_and_template_wire_order_independently_and_clear_on_template_dispose() {
    use std::collections::HashMap;

    use cordis_package_wasm::{
        RenderTemplateRequest, RenderTemplateResponse, SERVICE_SSR, WasmRpcService,
        decode_postcard, encode_postcard,
    };
    use cordis_template::TemplateValue;

    async fn render_via_rpc(
        ctx: &Context,
        template_id: &str,
        props: &HashMap<String, TemplateValue>,
    ) -> Result<RenderTemplateResponse, String> {
        let svc = ctx
            .get_named::<WasmRpcService>(SERVICE_SSR)
            .expect("SERVICE_SSR must be registered");
        let props_bytes = encode_postcard(props).expect("encode template props");
        let req = encode_postcard(&RenderTemplateRequest {
            template_id: template_id.to_owned(),
            props: props_bytes,
        })
        .expect("encode RenderTemplateRequest");
        let resp_bytes = svc.call("render_template", req).await?;
        Ok(decode_postcard(&resp_bytes).expect("decode RenderTemplateResponse"))
    }

    let mut props = HashMap::new();
    props.insert("name".to_owned(), TemplateValue::from("Cordis"));

    // Order 1: @cordisjs/ssr starts BEFORE @cordisjs/template.
    {
        let components = build_builtin_components(test_service_context());
        let ctx = Context::new();
        let ssr_fiber = ctx
            .use_component_with(
                components.get("@cordisjs/ssr").unwrap(),
                Arc::new(ConfigValue::Null),
                cordis_core::FiberOptions::default(),
            )
            .unwrap();
        ssr_fiber.await_active().await.unwrap();

        // Before @cordisjs/template starts, render_template has no renderer.
        let before_err = render_via_rpc(&ctx, "pages/hello.astro", &props)
            .await
            .expect_err("render_template before @cordisjs/template must fail");
        assert!(
            before_err.contains("no host template renderer"),
            "unexpected error: {before_err}"
        );

        let tpl_fiber = ctx
            .use_component_with(
                components.get("@cordisjs/template").unwrap(),
                Arc::new(ConfigValue::Null),
                cordis_core::FiberOptions::default(),
            )
            .unwrap();
        tpl_fiber.await_active().await.unwrap();

        let tpl_svc = ctx
            .get_service::<TemplateService>()
            .expect("TemplateService must be provided");
        tpl_svc
            .register_template("pages/hello.astro", "<h1>Hello {props.name}</h1>")
            .unwrap();

        let rendered = render_via_rpc(&ctx, "pages/hello.astro", &props)
            .await
            .expect("render_template must succeed after @cordisjs/template starts");
        assert_eq!(rendered.html, "<h1>Hello Cordis</h1>");

        // Disposing @cordisjs/template must clear the renderer on SsrBridge.
        tpl_fiber.dispose().await.unwrap();
        let after_err = render_via_rpc(&ctx, "pages/hello.astro", &props)
            .await
            .expect_err("render_template after @cordisjs/template dispose must fail");
        assert!(
            after_err.contains("no host template renderer"),
            "unexpected error: {after_err}"
        );
        ssr_fiber.dispose().await.unwrap();
    }

    // Order 2: @cordisjs/template starts BEFORE @cordisjs/ssr.
    {
        let components = build_builtin_components(test_service_context());
        let ctx = Context::new();
        let tpl_fiber = ctx
            .use_component_with(
                components.get("@cordisjs/template").unwrap(),
                Arc::new(ConfigValue::Null),
                cordis_core::FiberOptions::default(),
            )
            .unwrap();
        tpl_fiber.await_active().await.unwrap();

        let tpl_svc = ctx
            .get_service::<TemplateService>()
            .expect("TemplateService must be provided");
        tpl_svc
            .register_template("pages/hello.astro", "<p>Hi {props.name}!</p>")
            .unwrap();

        let ssr_fiber = ctx
            .use_component_with(
                components.get("@cordisjs/ssr").unwrap(),
                Arc::new(ConfigValue::Null),
                cordis_core::FiberOptions::default(),
            )
            .unwrap();
        ssr_fiber.await_active().await.unwrap();

        let rendered = render_via_rpc(&ctx, "pages/hello.astro", &props)
            .await
            .expect("render_template must succeed when @cordisjs/template starts first");
        assert_eq!(rendered.html, "<p>Hi Cordis!</p>");

        // Disposing @cordisjs/template must still clear the renderer on SsrBridge
        // even though @cordisjs/ssr started after @cordisjs/template.
        tpl_fiber.dispose().await.unwrap();
        let after_err = render_via_rpc(&ctx, "pages/hello.astro", &props)
            .await
            .expect_err("render_template after @cordisjs/template dispose must fail");
        assert!(
            after_err.contains("no host template renderer"),
            "unexpected error: {after_err}"
        );
        ssr_fiber.dispose().await.unwrap();
    }
}

#[cfg(feature = "template")]
#[tokio::test]
async fn template_component_parses_valid_config_and_applies_limits_render_options_and_public_key() {
    use std::collections::HashMap;

    use cordis_core::integrity::MlDsa65Keypair;
    use cordis_spec::ConfigObject;
    use cordis_template::{SignedTemplateBundle, TemplateCompiler};

    let keypair = MlDsa65Keypair::generate().unwrap();
    let pk_bytes = keypair.public_key().to_bytes();
    let mut pk_hex = String::with_capacity(2 + pk_bytes.len() * 2);
    pk_hex.push_str("0x");
    for byte in pk_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut pk_hex, "{byte:02x}");
    }

    let mut limits_obj = ConfigObject::new();
    limits_obj.insert("max_fuel".to_owned(), ConfigValue::Int(4));
    limits_obj.insert("max_depth".to_owned(), ConfigValue::Int(16));
    limits_obj.insert("max_loop_iterations".to_owned(), ConfigValue::Int(8));
    limits_obj.insert("max_allocations".to_owned(), ConfigValue::Int(2048));

    let mut render_opts = ConfigObject::new();
    render_opts.insert(
        "nonce".to_owned(),
        ConfigValue::String("csp-nonce-42".to_owned()),
    );
    render_opts.insert(
        "error_mode".to_owned(),
        ConfigValue::String("strict".to_owned()),
    );
    render_opts.insert("boundary_timeout_ms".to_owned(), ConfigValue::Int(2500));
    render_opts.insert("render_timeout_ms".to_owned(), ConfigValue::Null);

    let mut cfg_obj = ConfigObject::new();
    cfg_obj.insert("limits".to_owned(), ConfigValue::Object(limits_obj));
    cfg_obj.insert(
        "render_options".to_owned(),
        ConfigValue::Object(render_opts),
    );
    cfg_obj.insert("public_key".to_owned(), ConfigValue::String(pk_hex));

    let mut decl = ConfigObject::new();
    decl.insert("config".to_owned(), ConfigValue::Object(cfg_obj));

    let components = build_builtin_components(test_service_context());
    let ctx = Context::new();
    let fiber = ctx
        .use_component_with(
            components.get("@cordisjs/template").unwrap(),
            Arc::new(ConfigValue::Object(decl)),
            cordis_core::FiberOptions::default(),
        )
        .unwrap();
    fiber
        .await_active()
        .await
        .expect("valid @cordisjs/template config must mount");

    let svc = ctx
        .get_service::<TemplateService>()
        .expect("TemplateService must be provided");

    // 1. Verify configured VmLimits (`max_fuel: 4`) is enforced during frontmatter execution.
    svc.register_template(
        "pages/heavy.astro",
        "---\nlet a = 1;\nlet b = 2;\nlet c = a + b;\nlet d = c + a;\n---\n<p>{d}</p>",
    )
    .unwrap();
    let fuel_err = svc
        .render("pages/heavy.astro", &HashMap::new())
        .expect_err("configured max_fuel=4 must exhaust on multi-step frontmatter");
    assert!(
        fuel_err.to_string().to_ascii_lowercase().contains("fuel"),
        "expected fuel exhaustion error, got: {fuel_err}"
    );

    // 2. Verify configured `public_key` verifies a real ML-DSA-65 signed template bundle.
    let compiled = TemplateCompiler::new().compile("<p>verified</p>").unwrap();
    let bundle = SignedTemplateBundle::sign("pages/signed.astro", &compiled, &keypair).unwrap();
    svc.load_signed_bundle(&bundle)
        .expect("configured ML-DSA-65 public_key must accept matching signed bundle");
    let rendered = svc.render("pages/signed.astro", &HashMap::new()).unwrap();
    assert_eq!(rendered.html, "<p>verified</p>");

    fiber.dispose().await.unwrap();
}

#[cfg(feature = "template")]
#[tokio::test]
async fn template_component_rejects_invalid_config_values() {
    use cordis_spec::ConfigObject;

    let components = build_builtin_components(test_service_context());
    let comp = components
        .get("@cordisjs/template")
        .expect("@cordisjs/template must be registered");

    let wrap_decl = |config: ConfigValue| -> Arc<ConfigValue> {
        let mut decl = ConfigObject::new();
        decl.insert("config".to_owned(), config);
        Arc::new(ConfigValue::Object(decl))
    };

    let cases: Vec<(&str, ConfigValue, &str)> = vec![
        ("non-object config", ConfigValue::Int(7), "mapping object"),
        (
            "unknown top-level key",
            {
                let mut o = ConfigObject::new();
                o.insert("bogus".to_owned(), ConfigValue::Bool(true));
                ConfigValue::Object(o)
            },
            "unknown configuration key",
        ),
        (
            "negative max_fuel",
            {
                let mut l = ConfigObject::new();
                l.insert("max_fuel".to_owned(), ConfigValue::Int(-1));
                let mut o = ConfigObject::new();
                o.insert("limits".to_owned(), ConfigValue::Object(l));
                ConfigValue::Object(o)
            },
            "non-negative integer",
        ),
        (
            "unknown limits key",
            {
                let mut l = ConfigObject::new();
                l.insert("unknown_limit".to_owned(), ConfigValue::Int(10));
                let mut o = ConfigObject::new();
                o.insert("limits".to_owned(), ConfigValue::Object(l));
                ConfigValue::Object(o)
            },
            "unknown configuration key",
        ),
        (
            "invalid render_options.error_mode",
            {
                let mut ro = ConfigObject::new();
                ro.insert(
                    "error_mode".to_owned(),
                    ConfigValue::String("panic".to_owned()),
                );
                let mut o = ConfigObject::new();
                o.insert("render_options".to_owned(), ConfigValue::Object(ro));
                ConfigValue::Object(o)
            },
            "fallback",
        ),
        (
            "invalid public_key hex",
            {
                let mut o = ConfigObject::new();
                o.insert(
                    "public_key".to_owned(),
                    ConfigValue::String("not-hex!".to_owned()),
                );
                ConfigValue::Object(o)
            },
            "hexadecimal",
        ),
        (
            "invalid public_key length",
            {
                let mut o = ConfigObject::new();
                o.insert(
                    "public_key".to_owned(),
                    ConfigValue::String("0xdeadbeef".to_owned()),
                );
                ConfigValue::Object(o)
            },
            "invalid ML-DSA-65 public key",
        ),
    ];

    for (label, cfg, expected_substr) in cases {
        let ctx = Context::new();
        let fiber = ctx
            .use_component_with(
                comp.clone(),
                wrap_decl(cfg),
                cordis_core::FiberOptions::default(),
            )
            .unwrap();
        let err = fiber
            .await_active()
            .await
            .expect_err(&format!("invalid config case `{label}` must fail"));
        assert!(
            err.to_string().contains(expected_substr),
            "case `{label}` expected `{expected_substr}`, got: {err}"
        );
    }
}
