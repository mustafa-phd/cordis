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

const ZERO_CAP_V2_WAT: &str = r#"
(component
  (type $header' (record (field "name" string) (field "value" string)))
  (export $header "header" (type $header'))
  (type $key-value' (record (field "key" string) (field "value" string)))
  (export $key-value "key-value" (type $key-value'))
  (type $config-field' (record (field "key" string) (field "node" u32)))
  (export $config-field "config-field" (type $config-field'))
  (type $config-value' (variant
    (case "null-val")
    (case "bool-val" bool)
    (case "int-val" s64)
    (case "float-val" f64)
    (case "string-val" string)
    (case "array-val" (list u32))
    (case "object-val" (list $config-field))
  ))
  (export $config-value "config-value" (type $config-value'))
  (type $config-entry' (record (field "key" string) (field "value" $config-value) (field "nodes" (list $config-value))))
  (export $config-entry "config-entry" (type $config-entry'))
  (type $http-request-envelope' (record
    (field "method" string)
    (field "url" string)
    (field "path" string)
    (field "query" (list $key-value))
    (field "headers" (list $header))
    (field "params" (list $key-value))
    (field "body" (list u8))
  ))
  (export $http-request-envelope "http-request-envelope" (type $http-request-envelope'))
  (type $http-response-envelope' (record
    (field "status" u16)
    (field "status-text" string)
    (field "headers" (list $header))
    (field "body" (list u8))
  ))
  (export $http-response-envelope "http-response-envelope" (type $http-response-envelope'))
  (type $watch-event-kind' (enum "create" "modify" "remove" "any" "create-dir" "remove-dir"))
  (export $watch-event-kind "watch-event-kind" (type $watch-event-kind'))
  (type $watch-event' (record (field "path" string) (field "kind" $watch-event-kind)))
  (export $watch-event "watch-event" (type $watch-event'))
  (type $page-info' (record (field "path" string) (field "title" string)))
  (export $page-info "page-info" (type $page-info'))
  (type $meta-element' (record (field "name" string) (field "content" string)))
  (export $meta-element "meta-element" (type $meta-element'))
  (type $link-element' (record (field "rel" string) (field "href" string)))
  (export $link-element "link-element" (type $link-element'))
  (type $head-element' (variant
    (case "meta" $meta-element)
    (case "link" $link-element)
    (case "style" string)
  ))
  (export $head-element "head-element" (type $head-element'))

  (core module $mem_mod
    (memory (export "memory") 1)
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

  (core module $impl_mod
    (import "env" "memory" (memory 1))
    (data (i32.const 512) "abcd")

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
    ;; Returns empty list when event-name length is 0, else 1 Style("abcd") element (4 bytes).
    (func (export "on-ssr-head") (param $ev_ptr i32) (param $ev_len i32) (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (if (i32.eqz (local.get $ev_len))
        (then
          (i32.store (i32.const 260) (i32.const 0))
          (i32.store (i32.const 264) (i32.const 0))
        )
        (else
          ;; Variant head-element::style("abcd") at offset 320 (tag=2, ptr=512, len=4).
          (i32.store8 (i32.const 320) (i32.const 2))
          (i32.store (i32.const 324) (i32.const 512))
          (i32.store (i32.const 328) (i32.const 4))
          (i32.store (i32.const 260) (i32.const 320))
          (i32.store (i32.const 264) (i32.const 1))
        )
      )
      (i32.const 256)
    )
    ;; Returns empty string when event-name length is 0, else "abcd" (4 bytes).
    (func (export "on-ssr-slot") (param $ev_ptr i32) (param $ev_len i32) (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (if (i32.eqz (local.get $ev_len))
        (then
          (i32.store (i32.const 260) (i32.const 0))
          (i32.store (i32.const 264) (i32.const 0))
        )
        (else
          (i32.store (i32.const 260) (i32.const 512))
          (i32.store (i32.const 264) (i32.const 4))
        )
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
"#;

#[tokio::test]
async fn v0_2_0_ssr_head_enforces_max_bytes_bounds() {
    use cordis_package_wasm::{SsrHeadElement, WasmHostError, WasmLifecycleStage};

    let Some(v2_path) = compiled_e2e_guest_v2_wasm() else {
        return;
    };

    let ctx = Context::new();

    // 1. Exact boundary (48 bytes == max_bytes) accepted; oversized (259 bytes > 48) rejected fast.
    let exact_loader = WasmPluginLoader::new(WasmResourceLimits {
        max_payload_bytes: 48,
        ..WasmResourceLimits::default()
    })
    .expect("exact loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let exact_compiled = exact_loader.compile_file(&v2_path).expect("compile v2");
    assert_eq!(exact_compiled.abi_version(), WasmPluginAbiVersion::V0_2_0);

    let exact_obs = WasmPluginObserver::new();
    let exact_comp = exact_loader.into_component_with_observer(
        exact_compiled,
        Inject::empty(),
        Some(exact_obs.clone()),
    );
    let exact_fiber = ctx
        .components()
        .use_component_with(
            exact_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(exact_fiber.settle().await, FiberSnapshot::Active);
    let exact_handle = exact_obs.latest_handle().expect("exact v2 handle");

    let accepted = exact_handle
        .call_ssr_head("ssr:v2_head_exact", "/exact", "Exact")
        .await
        .expect("boundary-sized head elements equal to max_bytes must be accepted");
    assert_eq!(
        accepted,
        vec![
            SsrHeadElement::Meta {
                name: "k1".to_owned(),
                content: "v1".to_owned(),
            },
            SsrHeadElement::Link {
                rel: "canonical".to_owned(),
                href: "https://ex.test/a".to_owned(),
            },
            SsrHeadElement::Style("body{margin:0;p:1}".to_owned()),
        ]
    );

    let oversized_err = exact_handle
        .call_ssr_head("ssr:v2_head_oversized", "/big", "Big")
        .await
        .expect_err("oversized head elements must be rejected");
    let oversized_display = oversized_err.to_string();
    assert!(
        oversized_display.contains("259 bytes") && oversized_display.contains("48 bytes"),
        "expected byte counts in Display output, got: {oversized_display}"
    );
    match oversized_err {
        WasmHostError::Plugin { context, source } => {
            assert_eq!(context.stage, WasmLifecycleStage::Decode);
            assert_eq!(context.event_name.as_deref(), Some("ssr:v2_head_oversized"));
            assert!(
                matches!(
                    source.as_ref(),
                    WasmHostError::PayloadTooLarge {
                        actual_bytes: 259,
                        max_bytes: 48
                    }
                ),
                "expected PayloadTooLarge(259, 48), got: {source:?}"
            );
        }
        other => panic!("expected contextualized PayloadTooLarge, got: {other:?}"),
    }
    exact_fiber.dispose().await.unwrap();

    // 2. One byte under boundary (48 > 47) rejected with PayloadTooLarge at Decode stage.
    let tight_loader = WasmPluginLoader::new(WasmResourceLimits {
        max_payload_bytes: 47,
        ..WasmResourceLimits::default()
    })
    .expect("tight loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let tight_compiled = tight_loader.compile_file(&v2_path).expect("compile v2");
    let tight_obs = WasmPluginObserver::new();
    let tight_comp = tight_loader.into_component_with_observer(
        tight_compiled,
        Inject::empty(),
        Some(tight_obs.clone()),
    );
    let tight_fiber = ctx
        .components()
        .use_component_with(
            tight_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(tight_fiber.settle().await, FiberSnapshot::Active);
    let tight_handle = tight_obs.latest_handle().expect("tight v2 handle");

    let tight_err = tight_handle
        .call_ssr_head("ssr:v2_head_exact", "/tight", "Tight")
        .await
        .expect_err("48-byte head elements must exceed 47-byte limit");
    match tight_err {
        WasmHostError::Plugin { context, source } => {
            assert_eq!(context.stage, WasmLifecycleStage::Decode);
            assert_eq!(context.event_name.as_deref(), Some("ssr:v2_head_exact"));
            assert!(
                matches!(
                    source.as_ref(),
                    WasmHostError::PayloadTooLarge {
                        actual_bytes: 48,
                        max_bytes: 47
                    }
                ),
                "expected PayloadTooLarge(48, 47), got: {source:?}"
            );
        }
        other => panic!("expected contextualized PayloadTooLarge, got: {other:?}"),
    }
    tight_fiber.dispose().await.unwrap();

    // 3. max_bytes == 0 still returns Ok(Vec::new()) for an empty list, but fails fast on non-empty.
    // Use a minimal schema-less v0.2.0 WAT component so instantiation succeeds with max_payload_bytes == 0.
    let zero_wasm = wat::parse_str(ZERO_CAP_V2_WAT).expect("valid v0.2.0 WAT");
    let zero_loader = WasmPluginLoader::new(WasmResourceLimits {
        max_payload_bytes: 0,
        ..WasmResourceLimits::default()
    })
    .expect("zero loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let zero_compiled = zero_loader
        .compile_bytes_async("v2-zero-cap", zero_wasm)
        .await
        .expect("compile zero-cap v2");
    assert_eq!(zero_compiled.abi_version(), WasmPluginAbiVersion::V0_2_0);
    let zero_obs = WasmPluginObserver::new();
    let zero_comp = zero_loader.into_component_with_observer(
        zero_compiled,
        Inject::empty(),
        Some(zero_obs.clone()),
    );
    let zero_fiber = ctx
        .components()
        .use_component_with(
            zero_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(zero_fiber.settle().await, FiberSnapshot::Active);
    let zero_handle = zero_obs.latest_handle().expect("zero v2 handle");

    let empty = zero_handle
        .call_ssr_head("", "/empty", "Empty")
        .await
        .expect("empty head element list must succeed when max_bytes == 0");
    assert!(empty.is_empty());

    let zero_err = zero_handle
        .call_ssr_head("ssr:v2_head_nonempty", "/nonempty", "NonEmpty")
        .await
        .expect_err("non-empty head elements must fail fast when max_bytes == 0");
    match zero_err {
        WasmHostError::Plugin { context, source } => {
            assert_eq!(context.stage, WasmLifecycleStage::Decode);
            assert_eq!(context.event_name.as_deref(), Some("ssr:v2_head_nonempty"));
            assert!(
                matches!(
                    source.as_ref(),
                    WasmHostError::PayloadTooLarge {
                        actual_bytes: 4,
                        max_bytes: 0
                    }
                ),
                "expected fail-fast PayloadTooLarge(4, 0), got: {source:?}"
            );
        }
        other => panic!("expected contextualized PayloadTooLarge, got: {other:?}"),
    }
    zero_fiber.dispose().await.unwrap();
}

#[cfg(feature = "ssr-bridge")]
#[tokio::test]
async fn v0_2_0_ssr_bridge_collect_head_elements_mixed_valid_and_oversized() {
    use cordis_package_wasm::{SERVICE_SSR, SsrBridge, ssr_rpc_service};
    use cordis_ssr::{HeadElement as SsrNativeHeadElement, PageInfo};

    let Some(v2_path) = compiled_e2e_guest_v2_wasm() else {
        return;
    };

    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_file(&v2_path).expect("compile v2");
    assert_eq!(compiled.abi_version(), WasmPluginAbiVersion::V0_2_0);

    let ctx = Context::new();
    let ssr_bridge = SsrBridge::new().with_head_byte_limits(64, 256);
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

    handle
        .call_event("cmd:ssr_register_mixed_head_hooks", Vec::new())
        .await
        .expect("register mixed v2 head hooks");

    let collected = ssr_bridge
        .collect_head_elements(&PageInfo::new("/mixed", "Mixed"))
        .await;
    assert_eq!(
        collected,
        vec![
            SsrNativeHeadElement::Meta {
                name: "p1".to_owned(),
                content: "ok1".to_owned(),
            },
            SsrNativeHeadElement::Meta {
                name: "p3".to_owned(),
                content: "ok3".to_owned(),
            },
        ]
    );

    fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn v0_2_0_ssr_slot_enforces_max_payload_bytes_bounds() {
    use cordis_package_wasm::{WasmHostError, WasmLifecycleStage};

    let Some(v2_path) = compiled_e2e_guest_v2_wasm() else {
        return;
    };

    let ctx = Context::new();

    // 1. Exact boundary (48 bytes == max_payload_bytes) accepted; oversized (256 bytes > 48) rejected.
    let exact_loader = WasmPluginLoader::new(WasmResourceLimits {
        max_payload_bytes: 48,
        ..WasmResourceLimits::default()
    })
    .expect("exact loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let exact_compiled = exact_loader.compile_file(&v2_path).expect("compile v2");
    assert_eq!(exact_compiled.abi_version(), WasmPluginAbiVersion::V0_2_0);

    let exact_obs = WasmPluginObserver::new();
    let exact_comp = exact_loader.into_component_with_observer(
        exact_compiled,
        Inject::empty(),
        Some(exact_obs.clone()),
    );
    let exact_fiber = ctx
        .components()
        .use_component_with(
            exact_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(exact_fiber.settle().await, FiberSnapshot::Active);
    let exact_handle = exact_obs.latest_handle().expect("exact v2 handle");

    let accepted = exact_handle
        .call_ssr_slot("ssr:v2_slot_exact", "sidebar", &[])
        .await
        .expect("boundary-sized slot payload equal to max_payload_bytes must be accepted");
    assert_eq!(accepted.len(), 48);
    assert_eq!(accepted, "<b>exact-v2-slot-payload-0123456789abcdef012</b>");

    let oversized_err = exact_handle
        .call_ssr_slot("ssr:v2_slot_oversized", "sidebar", &[])
        .await
        .expect_err("oversized slot payload must be rejected");
    let oversized_display = oversized_err.to_string();
    assert!(
        oversized_display.contains("256 bytes") && oversized_display.contains("48 bytes"),
        "expected byte counts in Display output, got: {oversized_display}"
    );
    match oversized_err {
        WasmHostError::Plugin { context, source } => {
            assert_eq!(context.stage, WasmLifecycleStage::Decode);
            assert_eq!(context.event_name.as_deref(), Some("ssr:v2_slot_oversized"));
            assert!(
                matches!(
                    source.as_ref(),
                    WasmHostError::PayloadTooLarge {
                        actual_bytes: 256,
                        max_bytes: 48
                    }
                ),
                "expected PayloadTooLarge(256, 48), got: {source:?}"
            );
        }
        other => panic!("expected contextualized PayloadTooLarge, got: {other:?}"),
    }

    // Instance remains healthy and reusable after rejecting an oversized slot response.
    let reused = exact_handle
        .call_ssr_slot("ssr:v2_slot_exact", "sidebar", &[])
        .await
        .expect("in-budget slot call after oversized rejection must succeed");
    assert_eq!(reused, "<b>exact-v2-slot-payload-0123456789abcdef012</b>");
    exact_fiber.dispose().await.unwrap();

    // 2. One byte under boundary (48 > 47) rejected with PayloadTooLarge at Decode stage.
    let tight_loader = WasmPluginLoader::new(WasmResourceLimits {
        max_payload_bytes: 47,
        ..WasmResourceLimits::default()
    })
    .expect("tight loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let tight_compiled = tight_loader.compile_file(&v2_path).expect("compile v2");
    let tight_obs = WasmPluginObserver::new();
    let tight_comp = tight_loader.into_component_with_observer(
        tight_compiled,
        Inject::empty(),
        Some(tight_obs.clone()),
    );
    let tight_fiber = ctx
        .components()
        .use_component_with(
            tight_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(tight_fiber.settle().await, FiberSnapshot::Active);
    let tight_handle = tight_obs.latest_handle().expect("tight v2 handle");

    let tight_err = tight_handle
        .call_ssr_slot("ssr:v2_slot_exact", "sidebar", &[])
        .await
        .expect_err("48-byte slot payload must exceed 47-byte limit");
    match tight_err {
        WasmHostError::Plugin { context, source } => {
            assert_eq!(context.stage, WasmLifecycleStage::Decode);
            assert_eq!(context.event_name.as_deref(), Some("ssr:v2_slot_exact"));
            assert!(
                matches!(
                    source.as_ref(),
                    WasmHostError::PayloadTooLarge {
                        actual_bytes: 48,
                        max_bytes: 47
                    }
                ),
                "expected PayloadTooLarge(48, 47), got: {source:?}"
            );
        }
        other => panic!("expected contextualized PayloadTooLarge, got: {other:?}"),
    }
    tight_fiber.dispose().await.unwrap();

    // 3. max_payload_bytes == 0 accepts empty string but rejects non-empty slot response.
    let zero_wasm = wat::parse_str(ZERO_CAP_V2_WAT).expect("valid v0.2.0 WAT");
    let zero_loader = WasmPluginLoader::new(WasmResourceLimits {
        max_payload_bytes: 0,
        ..WasmResourceLimits::default()
    })
    .expect("zero loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let zero_compiled = zero_loader
        .compile_bytes_async("v2-zero-slot-cap", zero_wasm)
        .await
        .expect("compile zero-cap v2");
    assert_eq!(zero_compiled.abi_version(), WasmPluginAbiVersion::V0_2_0);
    let zero_obs = WasmPluginObserver::new();
    let zero_comp = zero_loader.into_component_with_observer(
        zero_compiled,
        Inject::empty(),
        Some(zero_obs.clone()),
    );
    let zero_fiber = ctx
        .components()
        .use_component_with(
            zero_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(zero_fiber.settle().await, FiberSnapshot::Active);
    let zero_handle = zero_obs.latest_handle().expect("zero v2 handle");

    let empty = zero_handle
        .call_ssr_slot("", "sidebar", &[])
        .await
        .expect("empty slot string must succeed when max_payload_bytes == 0");
    assert!(empty.is_empty());

    let zero_err = zero_handle
        .call_ssr_slot("ssr:v2_slot_nonempty", "sidebar", &[])
        .await
        .expect_err("non-empty slot string must fail when max_payload_bytes == 0");
    match zero_err {
        WasmHostError::Plugin { context, source } => {
            assert_eq!(context.stage, WasmLifecycleStage::Decode);
            assert_eq!(context.event_name.as_deref(), Some("ssr:v2_slot_nonempty"));
            assert!(
                matches!(
                    source.as_ref(),
                    WasmHostError::PayloadTooLarge {
                        actual_bytes: 4,
                        max_bytes: 0
                    }
                ),
                "expected PayloadTooLarge(4, 0), got: {source:?}"
            );
        }
        other => panic!("expected contextualized PayloadTooLarge, got: {other:?}"),
    }
    zero_fiber.dispose().await.unwrap();
}

#[cfg(feature = "ssr-bridge")]
#[tokio::test]
async fn v0_2_0_ssr_bridge_render_slot_enforces_max_payload_bytes() {
    use cordis_package_wasm::{SERVICE_SSR, SsrBridge, ssr_rpc_service};

    let Some(v2_path) = compiled_e2e_guest_v2_wasm() else {
        return;
    };

    let loader = WasmPluginLoader::new(WasmResourceLimits {
        max_payload_bytes: 48,
        ..WasmResourceLimits::default()
    })
    .expect("loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_file(&v2_path).expect("compile v2");
    assert_eq!(compiled.abi_version(), WasmPluginAbiVersion::V0_2_0);

    let ctx = Context::new();
    let ssr_bridge = SsrBridge::new();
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

    handle
        .call_event("cmd:ssr_register_bounded_slot_providers", Vec::new())
        .await
        .expect("register bounded v2 slot providers");

    let rendered_ok = ssr_bridge
        .render_slot_with_props("slot_ok", &[])
        .await
        .expect("in-budget v2 slot must render");
    assert_eq!(
        rendered_ok,
        "&lt;b&gt;exact-v2-slot-payload-0123456789abcdef012&lt;/b&gt;"
    );

    let rendered_err = ssr_bridge
        .render_slot_with_props("slot_big", &[])
        .await
        .expect_err("oversized v2 slot must be rejected by max_payload_bytes");
    assert!(
        rendered_err.contains("256 bytes") && rendered_err.contains("48 bytes"),
        "expected PayloadTooLarge details from SsrBridge, got: {rendered_err}"
    );

    fiber.dispose().await.unwrap();
}
