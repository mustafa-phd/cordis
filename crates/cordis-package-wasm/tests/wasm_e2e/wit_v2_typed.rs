use std::sync::Arc;

use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_package_wasm::{
    SERVICE_TIMER, WasmConfigEntry, WasmConfigFieldType, WasmConfigValue, WasmPluginAbiVersion,
    WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits, WasmTrustPolicy,
    timer_rpc_service,
};

use super::harness::{compiled_e2e_guest_v2_strict_schema_wasm, compiled_e2e_guest_v2_wasm};

#[tokio::test]
async fn v0_2_0_typed_config_schema_export_and_strict_validation() {
    let Some(v2_strict_path) = compiled_e2e_guest_v2_strict_schema_wasm() else {
        return;
    };

    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader
        .compile_file(&v2_strict_path)
        .expect("compile v2 strict schema guest");
    assert_eq!(compiled.abi_version(), WasmPluginAbiVersion::V0_2_0);

    // 1. Typed `config-schema` export is probed without postcard.
    let schema = loader
        .inspect_guest_schema(&compiled)
        .await
        .expect("inspect v2 strict schema")
        .expect("v2 strict schema present");
    assert!(schema.strict, "strict flag must round-trip from WIT");
    assert_eq!(schema.fields.len(), 2);
    let api_key = schema.fields.get("api_key").expect("api_key field");
    assert_eq!(api_key.field_type, WasmConfigFieldType::String);
    assert!(api_key.required);
    let retries = schema.fields.get("retries").expect("retries field");
    assert_eq!(retries.field_type, WasmConfigFieldType::Int);
    assert!(!retries.required);

    let ctx = Context::new();

    // 2. Missing required field fails fast during instantiation.
    let missing_comp = loader.into_component(compiled.clone(), Inject::empty());
    let missing_fiber = ctx
        .components()
        .use_component_with(
            missing_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_ne!(
        missing_fiber.settle().await,
        FiberSnapshot::Active,
        "missing required `api_key` must fail schema validation"
    );

    // 3. Mistyped field (`retries` as String instead of Int) fails fast.
    let mistyped_comp = loader.into_component(compiled.clone(), Inject::empty());
    let mistyped_cfg = WasmPluginConfig::from_entries(vec![
        WasmConfigEntry::scalar("api_key", WasmConfigValue::String("secret".to_owned())),
        WasmConfigEntry::scalar("retries", WasmConfigValue::String("not-an-int".to_owned())),
    ]);
    let mistyped_fiber = ctx
        .components()
        .use_component_with(
            mistyped_comp,
            Arc::new(mistyped_cfg),
            FiberOptions::default(),
        )
        .unwrap();
    assert_ne!(
        mistyped_fiber.settle().await,
        FiberSnapshot::Active,
        "mistyped `retries` must fail schema validation"
    );

    // 4. Unknown field in strict mode fails fast.
    let unknown_comp = loader.into_component(compiled.clone(), Inject::empty());
    let unknown_cfg = WasmPluginConfig::from_entries(vec![
        WasmConfigEntry::scalar("api_key", WasmConfigValue::String("secret".to_owned())),
        WasmConfigEntry::scalar("extra", WasmConfigValue::Bool(true)),
    ]);
    let unknown_fiber = ctx
        .components()
        .use_component_with(unknown_comp, Arc::new(unknown_cfg), FiberOptions::default())
        .unwrap();
    assert_ne!(
        unknown_fiber.settle().await,
        FiberSnapshot::Active,
        "unknown field `extra` must fail strict schema validation"
    );

    // 5. Valid config passes typed schema validation and activates cleanly.
    let ok_observer = WasmPluginObserver::new();
    let ok_comp =
        loader.into_component_with_observer(compiled, Inject::empty(), Some(ok_observer.clone()));
    let ok_cfg = WasmPluginConfig::from_entries(vec![
        WasmConfigEntry::scalar("api_key", WasmConfigValue::String("secret-123".to_owned())),
        WasmConfigEntry::scalar("retries", WasmConfigValue::Int(5)),
    ]);
    let ok_fiber = ctx
        .components()
        .use_component_with(ok_comp, Arc::new(ok_cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(ok_fiber.settle().await, FiberSnapshot::Active);
    let handle = ok_observer.latest_handle().expect("valid v2 handle");
    assert_eq!(
        String::from_utf8(handle.init_output_bytes().to_vec()).unwrap(),
        "api_key=secret-123;retries=5"
    );
    ok_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn v0_2_0_typed_timer_cron_named_pause_resume_cancel_and_quota() {
    let Some(v2_path) = compiled_e2e_guest_v2_wasm() else {
        return;
    };

    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["timer:tick"]);
    let compiled = loader.compile_file(&v2_path).expect("compile v2");

    let ctx = Context::new();
    ctx.provide_named(SERVICE_TIMER, Arc::new(timer_rpc_service(ctx.clone())))
        .unwrap();

    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_TIMER]),
        Some(observer.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().expect("v2 handle");

    // Exercise all 7 new 0.2.0 timer methods end-to-end against `timer_rpc_service`.
    let summary = String::from_utf8(
        handle
            .call_event("cmd:timer_workflow", Vec::new())
            .await
            .expect("v2 timer workflow"),
    )
    .unwrap();
    assert!(
        summary.contains("reject_err=true")
            && summary.contains("paused=true")
            && summary.contains("info_paused=true")
            && summary.contains("resumed=true")
            && summary.contains("listed_ok=true")
            && summary.contains("cancelled_named=true")
            && summary.contains("gone=true")
            && summary.contains("cancelled_cron=true"),
        "unexpected timer workflow summary: {summary}"
    );
    fiber.dispose().await.unwrap();

    // Verify per-plugin active timer quota enforcement on `schedule-named`.
    let quota_limits = WasmResourceLimits {
        max_active_timers: 1,
        ..WasmResourceLimits::default()
    };
    let quota_loader = WasmPluginLoader::new(quota_limits)
        .expect("quota loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["timer:tick"]);
    let quota_compiled = quota_loader.compile_file(&v2_path).expect("compile v2");
    let quota_observer = WasmPluginObserver::new();
    let quota_comp = quota_loader.into_component_with_observer(
        quota_compiled,
        Inject::from([SERVICE_TIMER]),
        Some(quota_observer.clone()),
    );
    let quota_fiber = ctx
        .components()
        .use_component_with(
            quota_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(quota_fiber.settle().await, FiberSnapshot::Active);
    let quota_handle = quota_observer.latest_handle().expect("quota handle");

    quota_handle
        .call_event("cmd:timer_named_reject", b"slot-1".to_vec())
        .await
        .expect("first named timer within quota");
    let quota_err = quota_handle
        .call_event("cmd:timer_named_reject", b"slot-2".to_vec())
        .await
        .expect_err("second named timer must exceed max_active_timers=1");
    let quota_msg = quota_err.to_string();
    assert!(
        quota_msg.contains("limit") || quota_msg.contains("quota") || quota_msg.contains("max"),
        "expected timer quota error, got: {quota_msg}"
    );

    quota_fiber.dispose().await.unwrap();
}

#[cfg(feature = "ssr-bridge")]
#[tokio::test]
async fn v0_2_0_typed_ssr_head_slot_and_nested_template_props() {
    use cordis_package_wasm::{SERVICE_SSR, SsrBridge, ssr_rpc_service};
    use cordis_ssr::{HeadElement as SsrNativeHeadElement, PageInfo};

    let Some(v2_path) = compiled_e2e_guest_v2_wasm() else {
        return;
    };

    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_file(&v2_path).expect("compile v2");

    let ctx = Context::new();
    let ssr_bridge = {
        #[cfg(feature = "template-bridge")]
        {
            let tpl = Arc::new(cordis_template::TemplateService::new());
            tpl.register_template("user-card", "<div>{props.user.name}:{props.active}</div>")
                .expect("register template");
            SsrBridge::new().with_template_service(tpl)
        }
        #[cfg(not(feature = "template-bridge"))]
        {
            SsrBridge::new()
        }
    };
    ctx.provide_named(SERVICE_SSR, Arc::new(ssr_rpc_service(ssr_bridge.clone())))
        .unwrap();

    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_SSR]),
        Some(observer.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().expect("v2 ssr handle");

    // 1. Typed `on-ssr-head` callback invoked via `SsrBridge::collect_head_elements`.
    handle
        .call_event("cmd:ssr_register_head_hook", Vec::new())
        .await
        .expect("register head hook");
    let head_els = ssr_bridge
        .collect_head_elements(&PageInfo::new("/docs", "Guide"))
        .await;
    assert_eq!(
        head_els,
        vec![
            SsrNativeHeadElement::Meta {
                name: "x-v2-hook".to_owned(),
                content: "ssr:v2_head:/docs:Guide".to_owned(),
            },
            SsrNativeHeadElement::Link {
                rel: "canonical".to_owned(),
                href: "https://example.test/docs".to_owned(),
            },
            SsrNativeHeadElement::Style(".v2-head{display:block}".to_owned()),
        ]
    );

    // 2. Typed `on-ssr-slot` callback with `list<config-entry>` props + mandatory HTML escaping.
    handle
        .call_event("cmd:ssr_register_slot_provider", Vec::new())
        .await
        .expect("register slot provider");
    let rendered_slot = ssr_bridge
        .render_slot_with_props(
            "sidebar",
            &[WasmConfigEntry::scalar(
                "theme",
                WasmConfigValue::String("dark".to_owned()),
            )],
        )
        .await
        .expect("render slot with props");
    assert_eq!(
        rendered_slot,
        "&lt;b&gt;slot:ssr:v2_slot:sidebar:theme=dark&lt;/b&gt;"
    );

    // 3. Nested `list<config-entry>` props passed to `ssr.render-template` -> `TemplateService`.
    #[cfg(feature = "template-bridge")]
    {
        let rendered_html = String::from_utf8(
            handle
                .call_event("cmd:ssr_render_nested_template", Vec::new())
                .await
                .expect("render nested template"),
        )
        .unwrap();
        assert_eq!(rendered_html, "<div>Ada:true</div>");
    }

    fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn v0_2_0_direct_embedder_into_component_with_manifest_enforces_manifest_config_schema() {
    use cordis_package_wasm::{WasmConfigSchema, WasmPluginManifest};

    let Some(v2_path) = compiled_e2e_guest_v2_wasm() else {
        return;
    };

    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_file(&v2_path).expect("compile v2 guest");
    assert_eq!(compiled.abi_version(), WasmPluginAbiVersion::V0_2_0);

    let manifest = WasmPluginManifest::new("v2-manifest-schema").with_config_schema(
        WasmConfigSchema::new()
            .with_strict(true)
            .with_field("api_key", WasmConfigFieldType::String, true)
            .with_field("retries", WasmConfigFieldType::Int, false),
    );

    let ctx = Context::new();

    // Missing required field fails fast before Wasmtime instantiation.
    let missing_comp = loader
        .into_component_with_manifest(compiled.clone(), &manifest, None)
        .unwrap();
    let missing_fiber = ctx
        .components()
        .use_component_with(
            missing_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_ne!(
        missing_fiber.settle().await,
        FiberSnapshot::Active,
        "missing required field must fail manifest config_schema"
    );

    // Mistyped field fails fast.
    let mistyped_comp = loader
        .into_component_with_manifest(compiled.clone(), &manifest, None)
        .unwrap();
    let mistyped_cfg = WasmPluginConfig::from_entries(vec![
        WasmConfigEntry::scalar("api_key", WasmConfigValue::String("ok".to_owned())),
        WasmConfigEntry::scalar("retries", WasmConfigValue::Bool(true)),
    ]);
    let mistyped_fiber = ctx
        .components()
        .use_component_with(
            mistyped_comp,
            Arc::new(mistyped_cfg),
            FiberOptions::default(),
        )
        .unwrap();
    assert_ne!(
        mistyped_fiber.settle().await,
        FiberSnapshot::Active,
        "mistyped field must fail manifest config_schema"
    );

    // Unknown key rejected in strict mode.
    let unknown_comp = loader
        .into_component_with_manifest(compiled.clone(), &manifest, None)
        .unwrap();
    let unknown_cfg = WasmPluginConfig::from_entries(vec![
        WasmConfigEntry::scalar("api_key", WasmConfigValue::String("ok".to_owned())),
        WasmConfigEntry::scalar("extra", WasmConfigValue::Int(1)),
    ]);
    let unknown_fiber = ctx
        .components()
        .use_component_with(unknown_comp, Arc::new(unknown_cfg), FiberOptions::default())
        .unwrap();
    assert_ne!(
        unknown_fiber.settle().await,
        FiberSnapshot::Active,
        "unknown field must fail strict manifest config_schema"
    );

    // Duplicate key rejected.
    let dup_comp = loader
        .into_component_with_manifest(compiled.clone(), &manifest, None)
        .unwrap();
    let dup_cfg = WasmPluginConfig::from_entries(vec![
        WasmConfigEntry::scalar("api_key", WasmConfigValue::String("a".to_owned())),
        WasmConfigEntry::scalar("api_key", WasmConfigValue::String("b".to_owned())),
    ]);
    let dup_fiber = ctx
        .components()
        .use_component_with(dup_comp, Arc::new(dup_cfg), FiberOptions::default())
        .unwrap();
    assert_ne!(
        dup_fiber.settle().await,
        FiberSnapshot::Active,
        "duplicate key must fail manifest config_schema"
    );

    // Valid typed config passes manifest config_schema and activates cleanly.
    let ok_observer = WasmPluginObserver::new();
    let ok_comp = loader
        .into_component_with_manifest(compiled, &manifest, Some(ok_observer.clone()))
        .unwrap();
    let ok_cfg = WasmPluginConfig::from_entries(vec![
        WasmConfigEntry::scalar("api_key", WasmConfigValue::String("secret-xyz".to_owned())),
        WasmConfigEntry::scalar("retries", WasmConfigValue::Int(2)),
    ]);
    let ok_fiber = ctx
        .components()
        .use_component_with(ok_comp, Arc::new(ok_cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(ok_fiber.settle().await, FiberSnapshot::Active);
    assert!(ok_observer.latest_handle().is_some());
    ok_fiber.dispose().await.unwrap();
}
