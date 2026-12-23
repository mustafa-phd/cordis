use super::common;
use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_package_wasm::{
    EnvGetRequest, EnvGetResponse, HttpRpcRequest, HttpRpcResponse, KvGetRequest, KvGetResponse,
    KvStore, SERVICE_ENV, SERVICE_HTTP, SERVICE_KV, SERVICE_VARIABLES, VariableGetRequest,
    VariableGetResponse, VariablesStore, WasmHostError, WasmPluginConfig, WasmPluginLoader,
    WasmPluginManifest, WasmPluginObserver, WasmRpcService, WasmTrustPolicy, decode_postcard,
    encode_postcard, env_rpc_service_from_map, kv_rpc_service, variables_rpc_service,
};
use std::collections::HashMap;
use std::sync::Arc;
use url::Url;

fn outbound_checked_http_service() -> WasmRpcService {
    WasmRpcService::new_sync_with_context(SERVICE_HTTP, |caller, method, payload| {
        if method != "request" {
            return Err(format!("unknown method {method}"));
        }
        let req: HttpRpcRequest = decode_postcard(&payload).map_err(|err| err.to_string())?;
        let url = Url::parse(&req.url).map_err(|err| err.to_string())?;
        caller.check_outbound_host(&url)?;
        encode_postcard(&HttpRpcResponse {
            status: 200,
            headers: vec![],
            body: format!("ok:{}", req.url).into_bytes(),
        })
        .map_err(|err| err.to_string())
    })
}

async fn run_expect_failed(
    ctx: &Context,
    component: cordis_core::Component,
    cfg: WasmPluginConfig,
) -> String {
    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    let snapshot = fiber.settle().await;
    assert_eq!(fiber.state(), FiberState::Failed);
    match snapshot {
        FiberSnapshot::Failed { reason } => reason,
        other => panic!("expected Failed snapshot, got {other:?}"),
    }
}

#[tokio::test]
async fn default_loader_into_component_denies_all_five_bridges_with_loader_builder_hints() {
    let ctx = Context::new();

    // Register all four RPC bridges: http, env, kv, variables.
    ctx.provide_named(SERVICE_HTTP, Arc::new(outbound_checked_http_service()))
        .unwrap();
    let env_map = HashMap::from([("PUBLIC_KEY".to_owned(), "val".to_owned())]);
    ctx.provide_named(
        SERVICE_ENV,
        Arc::new(env_rpc_service_from_map(["PUBLIC_KEY"], env_map)),
    )
    .unwrap();
    let kv_store = KvStore::new();
    kv_store
        .set("app-cache", "k1".to_owned(), b"v1".to_vec())
        .unwrap();
    ctx.provide_named(SERVICE_KV, Arc::new(kv_rpc_service(kv_store)))
        .unwrap();
    let vars_store = VariablesStore::new().with_var("region", "us-west-2");
    ctx.provide_named(
        SERVICE_VARIABLES,
        Arc::new(variables_rpc_service(vars_store)),
    )
    .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // 1. Outbound HTTP denied by default on `into_component`.
    let http_payload = encode_postcard(&HttpRpcRequest {
        method: "GET".to_owned(),
        url: "https://api.example.com/data".to_owned(),
        headers: vec![],
        body: vec![],
        timeout_ms: None,
    })
    .unwrap();
    let http_wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_HTTP,
        "request",
        &http_payload,
        None,
    );
    let http_compiled = loader.compile_bytes("default-http", &http_wasm).unwrap();
    let http_comp = loader.into_component(http_compiled, Inject::from([SERVICE_HTTP]));
    let reason = run_expect_failed(&ctx, http_comp, WasmPluginConfig::empty()).await;
    assert!(
        reason.contains("capability denied")
            && reason.contains("WasmPluginLoader::with_allowed_outbound_hosts")
            && !reason.contains("add to manifest"),
        "unexpected http denial: {reason}"
    );

    // 2. Env denied by default on `into_component_with_observer`.
    let env_payload = encode_postcard(&EnvGetRequest {
        key: "PUBLIC_KEY".to_owned(),
    })
    .unwrap();
    let env_wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_ENV,
        "get",
        &env_payload,
        None,
    );
    let env_compiled = loader.compile_bytes("default-env", &env_wasm).unwrap();
    let env_comp =
        loader.into_component_with_observer(env_compiled, Inject::from([SERVICE_ENV]), None);
    let reason = run_expect_failed(&ctx, env_comp, WasmPluginConfig::empty()).await;
    assert!(
        reason.contains("capability denied")
            && reason.contains("WasmPluginLoader::with_allowed_env")
            && !reason.contains("add to manifest"),
        "unexpected env denial: {reason}"
    );

    // 3. KV store denied by default on `into_component`.
    let kv_payload = encode_postcard(&KvGetRequest {
        store: "app-cache".to_owned(),
        key: "k1".to_owned(),
    })
    .unwrap();
    let kv_wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_KV,
        "get",
        &kv_payload,
        None,
    );
    let kv_compiled = loader.compile_bytes("default-kv", &kv_wasm).unwrap();
    let kv_comp = loader.into_component(kv_compiled, Inject::from([SERVICE_KV]));
    let reason = run_expect_failed(&ctx, kv_comp, WasmPluginConfig::empty()).await;
    assert!(
        reason.contains("capability denied")
            && reason.contains("WasmPluginLoader::with_allowed_kv_stores")
            && !reason.contains("add to manifest"),
        "unexpected kv denial: {reason}"
    );

    // 4. Variables denied by default on `into_component`.
    let var_payload = encode_postcard(&VariableGetRequest {
        key: "region".to_owned(),
    })
    .unwrap();
    let var_wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_VARIABLES,
        "get",
        &var_payload,
        None,
    );
    let var_compiled = loader.compile_bytes("default-var", &var_wasm).unwrap();
    let var_comp = loader.into_component(var_compiled, Inject::from([SERVICE_VARIABLES]));
    let reason = run_expect_failed(&ctx, var_comp, WasmPluginConfig::empty()).await;
    assert!(
        reason.contains("capability denied")
            && reason.contains("WasmPluginLoader::with_allowed_variables")
            && !reason.contains("add to manifest"),
        "unexpected variable denial: {reason}"
    );

    // 5. Event emission denied by default on `into_component`.
    let ev_wasm = common::build_event_emit_plugin_wasm("topic:blocked");
    let ev_compiled = loader.compile_bytes("default-ev", &ev_wasm).unwrap();
    let ev_comp = loader.into_component(ev_compiled, Inject::empty());
    let reason = run_expect_failed(&ctx, ev_comp, WasmPluginConfig::default()).await;
    assert!(
        reason.contains("capability denied")
            && reason.contains("WasmPluginLoader::with_allowed_events")
            && !reason.contains("add to manifest"),
        "unexpected event denial: {reason}"
    );
}

#[tokio::test]
async fn loader_builders_grant_only_configured_targets_and_manifest_ignores_loader_grants() {
    let ctx = Context::new();

    ctx.provide_named(SERVICE_HTTP, Arc::new(outbound_checked_http_service()))
        .unwrap();
    let env_map = HashMap::from([
        ("ALLOWED_KEY".to_owned(), "ok".to_owned()),
        ("OTHER_KEY".to_owned(), "no".to_owned()),
    ]);
    ctx.provide_named(
        SERVICE_ENV,
        Arc::new(env_rpc_service_from_map(
            ["ALLOWED_KEY", "OTHER_KEY"],
            env_map,
        )),
    )
    .unwrap();
    let kv_store = KvStore::new();
    kv_store
        .set("allowed-store", "k".to_owned(), b"kv-ok".to_vec())
        .unwrap();
    kv_store
        .set("other-store", "k".to_owned(), b"kv-no".to_vec())
        .unwrap();
    ctx.provide_named(SERVICE_KV, Arc::new(kv_rpc_service(kv_store)))
        .unwrap();
    let vars_store = VariablesStore::new()
        .with_var("allowed_var", "var-ok")
        .with_var("other_var", "var-no");
    ctx.provide_named(
        SERVICE_VARIABLES,
        Arc::new(variables_rpc_service(vars_store)),
    )
    .unwrap();

    // Invalid outbound host pattern is rejected eagerly on the loader builder.
    let bad_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_allowed_outbound_hosts(["http://bad host/path"]);
    assert!(matches!(bad_loader, Err(WasmHostError::InvalidManifest(_))));

    // Chain all five capability builders on WasmPluginLoader.
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_outbound_hosts(["https://api.example.com"])
        .unwrap()
        .with_allowed_env(["ALLOWED_KEY"])
        .with_allowed_kv_stores(["allowed-store"])
        .with_allowed_variables(["allowed_var"])
        .with_allowed_events(["topic:allowed"]);

    // 1. HTTP: allowed host succeeds, other host fails with Loader hint.
    let ok_http_payload = encode_postcard(&HttpRpcRequest {
        method: "GET".to_owned(),
        url: "https://api.example.com/ok".to_owned(),
        headers: vec![],
        body: vec![],
        timeout_ms: None,
    })
    .unwrap();
    let http_wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_HTTP,
        "request",
        &ok_http_payload,
        None,
    );
    let http_compiled = loader.compile_bytes("cfg-http", &http_wasm).unwrap();
    let http_obs = WasmPluginObserver::new();
    let http_comp = loader.into_component_with_observer(
        http_compiled,
        Inject::from([SERVICE_HTTP]),
        Some(http_obs.clone()),
    );
    let f = ctx
        .components()
        .use_component_with(
            http_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(f.settle().await, FiberSnapshot::Active);
    let resp: HttpRpcResponse = http_obs
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(resp.body, b"ok:https://api.example.com/ok");
    f.dispose().await.unwrap();

    let bad_http_payload = encode_postcard(&HttpRpcRequest {
        method: "GET".to_owned(),
        url: "https://other.example.com/nope".to_owned(),
        headers: vec![],
        body: vec![],
        timeout_ms: None,
    })
    .unwrap();
    let bad_http_wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_HTTP,
        "request",
        &bad_http_payload,
        None,
    );
    let bad_http_compiled = loader
        .compile_bytes("cfg-http-bad", &bad_http_wasm)
        .unwrap();
    let denied_http_comp = loader.into_component(bad_http_compiled, Inject::from([SERVICE_HTTP]));
    let reason = run_expect_failed(&ctx, denied_http_comp, WasmPluginConfig::empty()).await;
    assert!(
        reason.contains("WasmPluginLoader::with_allowed_outbound_hosts")
            && !reason.contains("add to manifest"),
        "{reason}"
    );

    // 2. Env: allowed key succeeds, other key fails with Loader hint.
    let ok_env_payload = encode_postcard(&EnvGetRequest {
        key: "ALLOWED_KEY".to_owned(),
    })
    .unwrap();
    let env_wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_ENV,
        "get",
        &ok_env_payload,
        None,
    );
    let env_compiled = loader.compile_bytes("cfg-env", &env_wasm).unwrap();
    let env_obs = WasmPluginObserver::new();
    let env_comp = loader.into_component_with_observer(
        env_compiled,
        Inject::from([SERVICE_ENV]),
        Some(env_obs.clone()),
    );
    let f = ctx
        .components()
        .use_component_with(
            env_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(f.settle().await, FiberSnapshot::Active);
    let resp: EnvGetResponse = env_obs
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(resp.value.as_deref(), Some("ok"));
    f.dispose().await.unwrap();

    let bad_env_payload = encode_postcard(&EnvGetRequest {
        key: "OTHER_KEY".to_owned(),
    })
    .unwrap();
    let bad_env_wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_ENV,
        "get",
        &bad_env_payload,
        None,
    );
    let bad_env_compiled = loader.compile_bytes("cfg-env-bad", &bad_env_wasm).unwrap();
    let denied_env_comp = loader.into_component(bad_env_compiled, Inject::from([SERVICE_ENV]));
    let reason = run_expect_failed(&ctx, denied_env_comp, WasmPluginConfig::empty()).await;
    assert!(
        reason.contains("WasmPluginLoader::with_allowed_env")
            && !reason.contains("add to manifest"),
        "{reason}"
    );

    // 3. KV: allowed store succeeds, other store fails with Loader hint.
    let ok_kv_payload = encode_postcard(&KvGetRequest {
        store: "allowed-store".to_owned(),
        key: "k".to_owned(),
    })
    .unwrap();
    let kv_wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_KV,
        "get",
        &ok_kv_payload,
        None,
    );
    let kv_compiled = loader.compile_bytes("cfg-kv", &kv_wasm).unwrap();
    let kv_obs = WasmPluginObserver::new();
    let kv_comp = loader.into_component_with_observer(
        kv_compiled.clone(),
        Inject::from([SERVICE_KV]),
        Some(kv_obs.clone()),
    );
    let f = ctx
        .components()
        .use_component_with(
            kv_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(f.settle().await, FiberSnapshot::Active);
    let resp: KvGetResponse = kv_obs
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(resp.value.as_deref(), Some(b"kv-ok".as_slice()));
    f.dispose().await.unwrap();

    let bad_kv_payload = encode_postcard(&KvGetRequest {
        store: "other-store".to_owned(),
        key: "k".to_owned(),
    })
    .unwrap();
    let bad_kv_wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_KV,
        "get",
        &bad_kv_payload,
        None,
    );
    let bad_kv_compiled = loader.compile_bytes("cfg-kv-bad", &bad_kv_wasm).unwrap();
    let denied_kv_comp = loader.into_component(bad_kv_compiled, Inject::from([SERVICE_KV]));
    let reason = run_expect_failed(&ctx, denied_kv_comp, WasmPluginConfig::empty()).await;
    assert!(
        reason.contains("WasmPluginLoader::with_allowed_kv_stores")
            && !reason.contains("add to manifest"),
        "{reason}"
    );

    // 4. Variables: allowed var succeeds, other var fails with Loader hint.
    let ok_var_payload = encode_postcard(&VariableGetRequest {
        key: "allowed_var".to_owned(),
    })
    .unwrap();
    let var_wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_VARIABLES,
        "get",
        &ok_var_payload,
        None,
    );
    let var_compiled = loader.compile_bytes("cfg-var", &var_wasm).unwrap();
    let var_obs = WasmPluginObserver::new();
    let var_comp = loader.into_component_with_observer(
        var_compiled,
        Inject::from([SERVICE_VARIABLES]),
        Some(var_obs.clone()),
    );
    let f = ctx
        .components()
        .use_component_with(
            var_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(f.settle().await, FiberSnapshot::Active);
    let resp: VariableGetResponse = var_obs
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(resp.value.as_deref(), Some("var-ok"));
    f.dispose().await.unwrap();

    let bad_var_payload = encode_postcard(&VariableGetRequest {
        key: "other_var".to_owned(),
    })
    .unwrap();
    let bad_var_wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_VARIABLES,
        "get",
        &bad_var_payload,
        None,
    );
    let bad_var_compiled = loader.compile_bytes("cfg-var-bad", &bad_var_wasm).unwrap();
    let denied_var_comp =
        loader.into_component(bad_var_compiled, Inject::from([SERVICE_VARIABLES]));
    let reason = run_expect_failed(&ctx, denied_var_comp, WasmPluginConfig::empty()).await;
    assert!(
        reason.contains("WasmPluginLoader::with_allowed_variables")
            && !reason.contains("add to manifest"),
        "{reason}"
    );

    // 5. Events: allowed topic succeeds, other topic fails with Loader hint.
    let ok_ev_wasm = common::build_event_emit_plugin_wasm("topic:allowed");
    let ok_ev_compiled = loader.compile_bytes("cfg-ev-ok", &ok_ev_wasm).unwrap();
    let ok_ev_comp = loader.into_component(ok_ev_compiled, Inject::empty());
    let f = ctx
        .components()
        .use_component_with(
            ok_ev_comp,
            Arc::new(WasmPluginConfig::default()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(f.settle().await, FiberSnapshot::Active);
    f.dispose().await.unwrap();

    let bad_ev_wasm = common::build_event_emit_plugin_wasm("topic:other");
    let bad_ev_compiled = loader.compile_bytes("cfg-ev-bad", &bad_ev_wasm).unwrap();
    let bad_ev_comp = loader.into_component(bad_ev_compiled, Inject::empty());
    let reason = run_expect_failed(&ctx, bad_ev_comp, WasmPluginConfig::default()).await;
    assert!(
        reason.contains("WasmPluginLoader::with_allowed_events")
            && !reason.contains("add to manifest"),
        "{reason}"
    );

    // 6. Manifest mount ignores loader-level `allowed-store` grant and names manifest field.
    let manifest = WasmPluginManifest::new("manifest-kv").with_inject([SERVICE_KV]);
    let manifest_comp = loader
        .into_component_with_manifest(kv_compiled, &manifest, None)
        .unwrap();
    let manifest_reason = run_expect_failed(
        &ctx,
        manifest_comp,
        WasmPluginConfig::from_value(&KvGetRequest {
            store: "allowed-store".to_owned(),
            key: "k".to_owned(),
        })
        .unwrap(),
    )
    .await;
    assert!(
        manifest_reason.contains("add to manifest `allowed_kv_stores`")
            && !manifest_reason.contains("WasmPluginLoader::"),
        "expected manifest field hint and isolation from loader grants, got: {manifest_reason}"
    );
}
