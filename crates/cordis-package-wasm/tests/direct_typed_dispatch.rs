#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicUsize, Ordering},
};

use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_package_wasm::{
    EnvGetRequest, EnvGetResponse, EnvListResponse, KvGetRequest, KvGetResponse, KvSetRequest,
    KvStore, SERVICE_ENV, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_TIMER,
    SERVICE_VARIABLES, ServerRouteRegistry, VariableGetRequest, VariableGetResponse,
    VariablesStore, WasmPluginAbiVersion, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver,
    WasmResourceLimits, WasmRpcService, WasmTrustPolicy, decode_postcard, encode_postcard,
    env_rpc_service_from_map, kv_rpc_service, logger_rpc_service_with_sink, server_rpc_service,
    timer_rpc_service, variables_rpc_service,
};

#[cfg(feature = "ntex")]
use cordis_package_wasm::{WasmHttpBridge, WasmPluginHandleSlot};

static BUILD_LOCK: Mutex<()> = Mutex::new(());
static HAS_WASM32_WASIP2: OnceLock<bool> = OnceLock::new();
static E2E_V1_WASM_PATH: OnceLock<PathBuf> = OnceLock::new();
static E2E_V2_WASM_PATH: OnceLock<PathBuf> = OnceLock::new();

fn has_wasm32_wasip2_target() -> bool {
    *HAS_WASM32_WASIP2.get_or_init(|| {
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
    })
}

fn compiled_guest_wasm(v2: bool) -> Option<PathBuf> {
    if !has_wasm32_wasip2_target() {
        return None;
    }
    let cache = if v2 {
        &E2E_V2_WASM_PATH
    } else {
        &E2E_V1_WASM_PATH
    };
    if let Some(path) = cache.get() {
        return Some(path.clone());
    }
    let _guard = BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(path) = cache.get() {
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
        .join(if v2 {
            "e2e-guest-v2-target"
        } else {
            "e2e-guest-target"
        });
    let wasm_path = target_dir
        .join("wasm32-wasip2")
        .join("release")
        .join("cordis_wasm_e2e_guest.wasm");

    if !wasm_path.exists() {
        let mut cmd = Command::new("cargo");
        cmd.arg("build")
            .arg("--release")
            .arg("--locked")
            .arg("--manifest-path")
            .arg(&guest_manifest)
            .arg("--target")
            .arg("wasm32-wasip2")
            .arg("--target-dir")
            .arg(&target_dir);
        if v2 {
            cmd.arg("--features").arg("v2");
        }
        let status = cmd.status().expect("spawn cargo build for e2e_guest");
        assert!(status.success(), "failed to build e2e_guest: {status}");
    }

    assert!(wasm_path.exists());
    let _ = cache.set(wasm_path.clone());
    Some(wasm_path)
}

#[tokio::test]
async fn v0_2_0_direct_typed_bridges_and_capability_enforcement() {
    let Some(v2_path) = compiled_guest_wasm(true) else {
        return;
    };

    let ctx = Context::new();

    // Wire built-in bridges (each attaches its `TypedBridge` variant).
    let kv_store = KvStore::new();
    ctx.provide_named(SERVICE_KV, Arc::new(kv_rpc_service(kv_store.clone())))
        .unwrap();

    let vars_store = VariablesStore::new();
    vars_store.set("public_var", "hello-var");
    vars_store.set("secret_var", "top-secret");
    ctx.provide_named(
        SERVICE_VARIABLES,
        Arc::new(variables_rpc_service(vars_store.clone())),
    )
    .unwrap();

    let mut env_map = HashMap::new();
    env_map.insert("APP_MODE".to_owned(), "direct-typed".to_owned());
    env_map.insert("SECRET_TOKEN".to_owned(), "shh".to_owned());
    ctx.provide_named(
        SERVICE_ENV,
        Arc::new(env_rpc_service_from_map(
            ["APP_MODE", "SECRET_TOKEN"],
            env_map,
        )),
    )
    .unwrap();

    let logged: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let logged_ref = Arc::clone(&logged);
    ctx.provide_named(
        SERVICE_LOGGER,
        Arc::new(logger_rpc_service_with_sink(move |entry| {
            logged_ref
                .lock()
                .unwrap()
                .push((entry.target, entry.message));
        })),
    )
    .unwrap();

    let routes = ServerRouteRegistry::new();
    ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(routes.clone())))
        .unwrap();

    ctx.provide_named(SERVICE_TIMER, Arc::new(timer_rpc_service(ctx.clone())))
        .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_kv_stores(["default"])
        .with_allowed_env(["APP_MODE"])
        .with_allowed_variables(["public_var"])
        .with_allowed_events(["timer:tick"]);
    let compiled = loader.compile_file(&v2_path).expect("compile v2");
    assert_eq!(compiled.abi_version(), WasmPluginAbiVersion::V0_2_0);

    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        compiled.clone(),
        Inject::from([
            SERVICE_KV,
            SERVICE_VARIABLES,
            SERVICE_ENV,
            SERVICE_LOGGER,
            SERVICE_SERVER,
            SERVICE_TIMER,
        ]),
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

    // 1. KV direct typed set + get
    handle
        .call_event("cmd:kv_set", b"typed-value".to_vec())
        .await
        .expect("kv set");
    let got_kv = handle
        .call_event("cmd:kv_get", Vec::new())
        .await
        .expect("kv get");
    assert_eq!(got_kv, b"typed-value");

    // 2. Variables direct typed get (allowed vs denied)
    let got_var = handle
        .call_event("cmd:variables_get", b"public_var".to_vec())
        .await
        .expect("allowed variable");
    assert_eq!(got_var, b"hello-var");

    let denied_var = handle
        .call_event("cmd:variables_get", b"secret_var".to_vec())
        .await
        .expect_err("secret_var must be denied by capability set");
    assert!(
        denied_var.to_string().contains("secret_var"),
        "expected capability denial mentioning secret_var, got: {denied_var}"
    );

    // 3. Env direct typed get + list (allowed vs denied)
    let got_env = handle
        .call_event("cmd:env_get", b"APP_MODE".to_vec())
        .await
        .expect("allowed env");
    assert_eq!(got_env, b"direct-typed");

    let listed_env = String::from_utf8(
        handle
            .call_event("cmd:env_list", Vec::new())
            .await
            .expect("env list"),
    )
    .unwrap();
    assert_eq!(listed_env, "APP_MODE");

    let denied_env = handle
        .call_event("cmd:env_get", b"SECRET_TOKEN".to_vec())
        .await
        .expect_err("SECRET_TOKEN must be denied");
    assert!(
        denied_env.to_string().contains("SECRET_TOKEN"),
        "expected capability denial mentioning SECRET_TOKEN, got: {denied_env}"
    );

    // 4. Logger direct typed log
    let log_res = handle
        .call_event("cmd:logger", b"hello-direct-log".to_vec())
        .await
        .expect("logger");
    assert_eq!(log_res, b"logged");
    {
        let entries = logged.lock().unwrap();
        assert!(
            entries
                .iter()
                .any(|(target, msg)| target == "cordis_wasm_e2e_guest" && msg == "hello-direct-log"),
            "expected attributed logged entry, got: {entries:?}"
        );
    }

    // 5. Server direct typed register_route
    let route_id_bytes = handle
        .call_event("cmd:server_register", b"/direct/items/:id".to_vec())
        .await
        .expect("server register_route");
    let route_id: u64 = std::str::from_utf8(&route_id_bytes)
        .unwrap()
        .parse()
        .unwrap();
    assert!(route_id > 0);
    let registered = routes
        .lookup("GET", "/direct/items/:id")
        .expect("registered route");
    assert_eq!(registered.route_id, route_id);

    // 6. Timer direct typed schedule
    let timer_id_bytes = handle
        .call_event("cmd:timer_schedule", b"tick-payload".to_vec())
        .await
        .expect("timer schedule");
    let timer_id: u64 = std::str::from_utf8(&timer_id_bytes)
        .unwrap()
        .parse()
        .unwrap();
    assert!(timer_id > 0);

    fiber.dispose().await.unwrap();

    // 7. Inject denial when SERVICE_KV is omitted from Inject
    let no_inject_obs = WasmPluginObserver::new();
    let no_inject_comp = loader.into_component_with_observer(
        compiled.clone(),
        Inject::empty(),
        Some(no_inject_obs.clone()),
    );
    let no_inject_fiber = ctx
        .components()
        .use_component_with(
            no_inject_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(no_inject_fiber.settle().await, FiberSnapshot::Active);
    let no_inject_handle = no_inject_obs.latest_handle().unwrap();
    let inject_err = no_inject_handle
        .call_event("cmd:kv_get", Vec::new())
        .await
        .expect_err("missing Inject must deny direct typed bridge");
    assert!(
        inject_err
            .to_string()
            .contains("service \"kv\" is not permitted"),
        "expected inject denial, got: {inject_err}"
    );
    no_inject_fiber.dispose().await.unwrap();

    // 8. Payload size limit enforcement on direct typed request & response
    let tight_limits = WasmResourceLimits {
        max_payload_bytes: 32,
        ..WasmResourceLimits::default()
    };
    let tight_loader = WasmPluginLoader::new(tight_limits)
        .expect("tight loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_kv_stores(["default"]);
    let tight_compiled = tight_loader.compile_file(&v2_path).expect("compile v2");
    let tight_obs = WasmPluginObserver::new();
    let tight_comp = tight_loader.into_component_with_observer(
        tight_compiled,
        Inject::from([SERVICE_KV]),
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
    let tight_handle = tight_obs.latest_handle().unwrap();

    // Oversized request payload
    let req_err = tight_handle
        .call_event("cmd:kv_set", vec![b'x'; 64])
        .await
        .expect_err("oversized kv_set must fail");
    assert!(
        req_err.to_string().contains("exceeds maximum allowed"),
        "expected payload size error, got: {req_err}"
    );

    // Oversized response payload (store large value directly on host, then read via guest)
    kv_store
        .set("default", "greeting".to_owned(), vec![b'y'; 64])
        .unwrap();
    let resp_err = tight_handle
        .call_event("cmd:kv_get", Vec::new())
        .await
        .expect_err("oversized kv_get response must fail");
    assert!(
        resp_err.to_string().contains("exceeds maximum allowed"),
        "expected response payload size error, got: {resp_err}"
    );

    tight_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn v0_2_0_custom_rpc_service_fallback_and_epoch_cache_invalidation() {
    let Some(v2_path) = compiled_guest_wasm(true) else {
        return;
    };

    let ctx = Context::new();

    // Register custom `WasmRpcService::new_sync` services (no `TypedBridge` attached) with counters.
    let kv_rpc_hits = Arc::new(AtomicUsize::new(0));
    let kv_rpc_store: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));

    let kv_hits_ref = Arc::clone(&kv_rpc_hits);
    let kv_store_ref = Arc::clone(&kv_rpc_store);
    let custom_kv = WasmRpcService::new_sync(SERVICE_KV, move |method, payload| match method {
        "set" => {
            kv_hits_ref.fetch_add(1, Ordering::SeqCst);
            let req: KvSetRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            *kv_store_ref.lock().unwrap() = Some(req.value);
            encode_postcard(&()).map_err(|e| e.to_string())
        }
        "get" => {
            kv_hits_ref.fetch_add(1, Ordering::SeqCst);
            let _req: KvGetRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let value = kv_store_ref.lock().unwrap().clone();
            encode_postcard(&KvGetResponse { value }).map_err(|e| e.to_string())
        }
        other => Err(format!("unexpected custom kv method: {other}")),
    });
    let kv_guard = ctx.provide_named(SERVICE_KV, Arc::new(custom_kv)).unwrap();

    let var_rpc_hits = Arc::new(AtomicUsize::new(0));
    let var_hits = Arc::clone(&var_rpc_hits);
    let custom_vars =
        WasmRpcService::new_sync(SERVICE_VARIABLES, move |method, payload| match method {
            "get" => {
                var_hits.fetch_add(1, Ordering::SeqCst);
                let req: VariableGetRequest =
                    decode_postcard(&payload).map_err(|e| e.to_string())?;
                let value = (req.key == "custom_k").then(|| "from-custom-rpc".to_owned());
                encode_postcard(&VariableGetResponse { value }).map_err(|e| e.to_string())
            }
            other => Err(format!("unexpected custom variables method: {other}")),
        });
    ctx.provide_named(SERVICE_VARIABLES, Arc::new(custom_vars))
        .unwrap();

    let env_rpc_hits = Arc::new(AtomicUsize::new(0));
    let env_hits = Arc::clone(&env_rpc_hits);
    let custom_env = WasmRpcService::new_sync(SERVICE_ENV, move |method, payload| match method {
        "get" => {
            env_hits.fetch_add(1, Ordering::SeqCst);
            let req: EnvGetRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let value = (req.key == "CUSTOM_ENV").then(|| "rpc-env-val".to_owned());
            encode_postcard(&EnvGetResponse { value }).map_err(|e| e.to_string())
        }
        "list" => {
            env_hits.fetch_add(1, Ordering::SeqCst);
            encode_postcard(&EnvListResponse {
                keys: vec!["CUSTOM_ENV".to_owned()],
            })
            .map_err(|e| e.to_string())
        }
        other => Err(format!("unexpected custom env method: {other}")),
    });
    ctx.provide_named(SERVICE_ENV, Arc::new(custom_env))
        .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_kv_stores(["default"])
        .with_allowed_env(["CUSTOM_ENV"])
        .with_allowed_variables(["custom_k"]);
    let compiled = loader.compile_file(&v2_path).expect("compile v2");

    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_VARIABLES, SERVICE_ENV]).optional_name(SERVICE_KV),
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

    // Custom RPC services must work seamlessly via binary postcard fallback.
    handle
        .call_event("cmd:kv_set", b"via-custom-rpc".to_vec())
        .await
        .expect("custom kv set");
    let kv_val = handle
        .call_event("cmd:kv_get", Vec::new())
        .await
        .expect("custom kv get");
    assert_eq!(kv_val, b"via-custom-rpc");
    assert_eq!(kv_rpc_hits.load(Ordering::SeqCst), 2);

    let var_val = handle
        .call_event("cmd:variables_get", b"custom_k".to_vec())
        .await
        .expect("custom variables get");
    assert_eq!(var_val, b"from-custom-rpc");
    assert_eq!(var_rpc_hits.load(Ordering::SeqCst), 1);

    let env_val = handle
        .call_event("cmd:env_get", b"CUSTOM_ENV".to_vec())
        .await
        .expect("custom env get");
    assert_eq!(env_val, b"rpc-env-val");
    let env_keys = handle
        .call_event("cmd:env_list", Vec::new())
        .await
        .expect("custom env list");
    assert_eq!(env_keys, b"CUSTOM_ENV");
    assert_eq!(env_rpc_hits.load(Ordering::SeqCst), 2);

    // Replace custom KV service with built-in direct typed `kv_rpc_service`:
    // service cache must invalidate via registry epoch and switch to direct typed dispatch.
    kv_guard.dispose().await.unwrap();
    let direct_store = KvStore::new();
    direct_store
        .set("default", "greeting".to_owned(), b"from-direct-kv".to_vec())
        .unwrap();
    ctx.provide_named(SERVICE_KV, Arc::new(kv_rpc_service(direct_store)))
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle_after = observer.latest_handle().expect("restarted v2 handle");

    let after_swap = handle_after
        .call_event("cmd:kv_get", Vec::new())
        .await
        .expect("kv get after service swap");
    assert_eq!(after_swap, b"from-direct-kv");
    assert_eq!(
        kv_rpc_hits.load(Ordering::SeqCst),
        2,
        "custom RPC handler must not be called after swapping to direct typed kv_rpc_service"
    );

    fiber.dispose().await.unwrap();
}

#[cfg(feature = "ntex")]
#[tokio::test]
async fn wasm_http_bridge_typed_route_dispatch_for_v2_and_v1_and_slot() {
    use cordis_server::{InjectRequest, RouteOptions, Server, ServerConfig};

    let (Some(v2_path), Some(v1_path)) = (compiled_guest_wasm(true), compiled_guest_wasm(false))
    else {
        return;
    };

    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");
    let bridge = WasmHttpBridge::new(server.clone());

    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events([
            "http:v2_item",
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

    // Load v0.2.0 plugin
    let v2_compiled = loader.compile_file(&v2_path).expect("compile v2");
    let v2_obs = WasmPluginObserver::new();
    let v2_comp =
        loader.into_component_with_observer(v2_compiled, Inject::empty(), Some(v2_obs.clone()));
    let v2_fiber = ctx
        .components()
        .use_component_with(
            v2_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(v2_fiber.settle().await, FiberSnapshot::Active);
    let v2_handle = v2_obs.latest_handle().expect("v2 handle");

    // Load v0.1.0 plugin
    #[derive(serde::Serialize)]
    struct V1Cfg {
        mount_init_route: bool,
        init_route_path: String,
        register_ssr_hook: bool,
    }
    let v1_compiled = loader.compile_file(&v1_path).expect("compile v1");
    let v1_obs = WasmPluginObserver::new();
    let v1_comp =
        loader.into_component_with_observer(v1_compiled, Inject::empty(), Some(v1_obs.clone()));
    let v1_cfg = WasmPluginConfig::from_value(&V1Cfg {
        mount_init_route: false,
        init_route_path: String::new(),
        register_ssr_hook: false,
    })
    .unwrap();
    let v1_fiber = ctx
        .components()
        .use_component_with(v1_comp, Arc::new(v1_cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(v1_fiber.settle().await, FiberSnapshot::Active);
    let v1_handle = v1_obs.latest_handle().expect("v1 handle");

    // 1. Register v0.2.0 route via `register_route_with_event` (direct typed path, zero postcard)
    let _v2_guard = bridge
        .register_route_with_event(
            &ctx,
            "POST",
            "/v2/items/:id",
            "http:v2_item",
            v2_handle.clone(),
            RouteOptions::new(),
        )
        .expect("register v2 route");

    let v2_resp = server
        .inject(InjectRequest::post("/v2/items/42").body(b"hello-v2".to_vec()))
        .await;
    assert_eq!(v2_resp.status(), 200);
    assert_eq!(
        v2_resp.headers().get("x-cordis-abi").as_deref(),
        Some("0.2.0")
    );
    assert_eq!(
        std::str::from_utf8(v2_resp.body()).unwrap(),
        "v2:http:v2_item:POST /v2/items/42 id=42 body=hello-v2"
    );

    // 2. Register v0.1.0 route via `register_route_with_event` (backward-compatible postcard path)
    let _v1_guard = bridge
        .register_route_with_event(
            &ctx,
            "GET",
            "/v1/items/:id",
            "http:init_item",
            v1_handle.clone(),
            RouteOptions::new(),
        )
        .expect("register v1 route");

    let v1_resp = server.inject(InjectRequest::get("/v1/items/77")).await;
    assert_eq!(v1_resp.status(), 200);
    assert_eq!(
        v1_resp.headers().get("x-wasm-e2e").as_deref(),
        Some("init-route")
    );
    assert_eq!(std::str::from_utf8(v1_resp.body()).unwrap(), "item:77");

    // 3. Register hot-swappable slot route via `register_route_from_slot`
    let slot = WasmPluginHandleSlot::new();
    let _slot_guard = bridge
        .register_route_from_slot(
            &ctx,
            "GET",
            "/slot/items/:id",
            "http:v2_item",
            slot.clone(),
            RouteOptions::new(),
        )
        .expect("register slot route");

    let unloaded_resp = server.inject(InjectRequest::get("/slot/items/9")).await;
    assert_eq!(unloaded_resp.status(), 500);

    slot.set(v2_handle.clone());
    let loaded_resp = server.inject(InjectRequest::get("/slot/items/9")).await;
    assert_eq!(loaded_resp.status(), 200);
    assert_eq!(
        loaded_resp.headers().get("x-cordis-abi").as_deref(),
        Some("0.2.0")
    );
    assert_eq!(
        std::str::from_utf8(loaded_resp.body()).unwrap(),
        "v2:http:v2_item:GET /slot/items/9 id=9 body="
    );

    // 4. Legacy `WasmHttpBridge::handler` + `server.register_wasm_route` remains functional
    let legacy_handler = bridge.handler("http:v2_item", v2_handle);
    let _legacy_guard = server
        .register_wasm_route(
            &ctx,
            "GET",
            "/legacy/v2/:id",
            legacy_handler,
            RouteOptions::new(),
        )
        .expect("register legacy handler");

    let legacy_resp = server.inject(InjectRequest::get("/legacy/v2/11")).await;
    assert_eq!(legacy_resp.status(), 200);
    assert_eq!(
        legacy_resp.headers().get("x-cordis-abi").as_deref(),
        Some("0.2.0")
    );
    assert_eq!(
        std::str::from_utf8(legacy_resp.body()).unwrap(),
        "v2:http:v2_item:GET /legacy/v2/11 id=11 body="
    );

    v1_fiber.dispose().await.unwrap();
    v2_fiber.dispose().await.unwrap();
}
