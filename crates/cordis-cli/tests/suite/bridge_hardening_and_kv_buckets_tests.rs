use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use cordis_cli::WorkerConfig;
use cordis_cli::runtime::config::normalize_config_keys;
use cordis_cli::runtime::include::{ComponentMap, ConfigValue, Include, IncludeConfig, IncludeError, parse_decl_wasm_manifest};
use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
use cordis_cli::wasm_bridges::{KvStore, WasmFsScope, fs_rpc_service_with_max_dir_entries, kv_rpc_service};
use cordis_core::Context;
use cordis_fs::{Fs, FsProvider, LocalFs};
use cordis_package_sdk::fs::ReadDirRequest as FsReadDirRequest;
use cordis_package_sdk::fs::ReadDirResponse as FsReadDirResponse;
use cordis_package_sdk::services::kv::KvIncrementRequest;
use cordis_package_sdk::services::kv::KvIncrementResponse;
use cordis_package_sdk::services::kv::KvListKeysPrefixRequest;
use cordis_package_sdk::services::kv::KvListKeysResponse;
use cordis_package_sdk::services::kv::KvSetRequest;
use cordis_package_wasm::{WasmPluginLoader, WasmPluginManifest, WasmResourceLimits, WasmRpcCallerContext, WasmTrustPolicy, decode_postcard, encode_postcard, sign_wasm_artifact};
use url::Url;

use crate::common::TempDir;

#[cfg(feature = "server")]
#[tokio::test]
async fn server_rpc_route_prefix_isolation_blocks_reserved_traversal_and_unscoped_paths() {
  use cordis_cli::wasm_bridges::{ServerRouteRegistry, server_rpc_service};
  use cordis_package_sdk::services::server::RegisterRouteRequest;
  use cordis_package_sdk::services::server::RegisterRouteResponse;
  use cordis_package_sdk::services::server::UnregisterRouteRequest;

  let limits = WasmResourceLimits { max_routes_per_plugin: 4, ..WasmResourceLimits::default() };
  let plugin = WasmRpcCallerContext::for_plugin(10, Arc::new(HashSet::new()), &limits);
  let host = WasmRpcCallerContext::host();

  // 1. Default registry blocks reserved /hmr (case-insensitive) and malformed/traversal paths for plugins.
  let reg = ServerRouteRegistry::new();
  let rpc = server_rpc_service(reg.clone());

  for bad_path in ["/hmr", "/hmr/events", "/hmr/client.js", "/HMR/reload", "/api/../hmr", "/api/%2e%2e/hmr", "api/no-leading-slash", "/api?q=1", "/api#frag", "/api\0null", ""] {
    let req = RegisterRouteRequest { method: "GET".into(), path: bad_path.into(), event_name: "on_req".into() };
    let err = rpc.call_with_context(&plugin, "register_route", encode_postcard(&req).unwrap()).await.expect_err(&format!("expected plugin path {bad_path:?} to be rejected"));
    assert!(err.contains("reserved") || err.contains("invalid") || err.contains("traversal") || err.contains("percent-encoded"), "unexpected error for {bad_path:?}: {err}");
  }

  // Host callers remain exempt from plugin route prefix restrictions.
  let host_req = RegisterRouteRequest { method: "GET".into(), path: "/hmr/custom".into(), event_name: "on_hmr".into() };
  let host_raw = rpc.call_with_context(&host, "register_route", encode_postcard(&host_req).unwrap()).await.expect("host caller allowed");
  let host_resp: RegisterRouteResponse = decode_postcard(&host_raw).unwrap();
  assert!(host_resp.route_id > 0);
  rpc.call_with_context(&host, "unregister_route", encode_postcard(&UnregisterRouteRequest { route_id: host_resp.route_id }).unwrap()).await.expect("unregister host route");

  // 2. Explicit allowed_prefixes enforces segment-boundary isolation.
  let scoped = ServerRouteRegistry::new().with_allowed_route_prefixes(["/plugins/"]).with_reserved_route_prefixes(["/hmr", "/internal"]);
  let scoped_rpc = server_rpc_service(scoped.clone());

  // Allowed exact prefix and subpath.
  for good in ["/plugins", "/plugins/hello", "/plugins/v1/status"] {
    let req = RegisterRouteRequest { method: "GET".into(), path: good.into(), event_name: "on_req".into() };
    let raw = scoped_rpc.call_with_context(&plugin, "register_route", encode_postcard(&req).unwrap()).await.unwrap_or_else(|e| panic!("expected {good:?} to be allowed: {e}"));
    let resp: RegisterRouteResponse = decode_postcard(&raw).unwrap();
    scoped_rpc.call_with_context(&plugin, "unregister_route", encode_postcard(&UnregisterRouteRequest { route_id: resp.route_id }).unwrap()).await.expect("cleanup route");
  }

  // Rejected: sibling prefix without segment boundary, outside prefix, reserved prefix.
  for denied in ["/plugins-evil/foo", "/other", "/internal/health", "/hmr/events"] {
    let req = RegisterRouteRequest { method: "GET".into(), path: denied.into(), event_name: "on_req".into() };
    let err = scoped_rpc.call_with_context(&plugin, "register_route", encode_postcard(&req).unwrap()).await.unwrap_err();
    assert!(err.contains("reserved") || err.contains("allowed route prefixes"), "unexpected error for {denied:?}: {err}");
  }

  // 3. Fiber disposal cleans up routes via OwnedBridgeTable and frees quota.
  let child_ctx = Context::new();
  let limits_one = WasmResourceLimits { max_routes_per_plugin: 1, ..WasmResourceLimits::default() };
  let fcaller = WasmRpcCallerContext::for_plugin(77, Arc::new(HashSet::new()), &limits_one).with_context(child_ctx.clone());

  let req = RegisterRouteRequest { method: "GET".into(), path: "/plugins/owned".into(), event_name: "on_req".into() };
  scoped_rpc.call_with_context(&fcaller, "register_route", encode_postcard(&req).unwrap()).await.expect("register owned route");
  assert_eq!(scoped.route_count(), 1);

  // Quota of 1 blocks a second registration while fiber is active.
  let req2 = RegisterRouteRequest { method: "GET".into(), path: "/plugins/second".into(), event_name: "on_req".into() };
  let quota_err = scoped_rpc.call_with_context(&fcaller, "register_route", encode_postcard(&req2).unwrap()).await.expect_err("quota exceeded");
  assert!(quota_err.contains("route limit exceeded"), "got: {quota_err}");

  // Disposing the fiber automatically removes the route and decrements owner count.
  child_ctx.fiber().dispose().await.expect("dispose child fiber");
  assert_eq!(scoped.route_count(), 0);
}

#[cfg(feature = "http")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_stream_upload_enforces_cumulative_byte_limit_and_releases_slot() {
  use crate::common::spawn_test_http_server;
  use cordis_cli::wasm_bridges::{WasmHttpPolicy, http_client_rpc_service_with_upload_limit};
  use cordis_http::{Http, HttpConfig};
  use cordis_package_sdk::services::http::HttpStreamRequestOpenRequest;
  use cordis_package_sdk::services::http::HttpStreamRequestOpenResponse;
  use cordis_package_sdk::services::http::HttpStreamWriteRequest;
  use cordis_package_sdk::services::http::HttpStreamWriteResponse;
  use cordis_package_wasm::OutboundHostMatcher;
  use tokio::io::AsyncReadExt;

  let (addr, server_task) = spawn_test_http_server(|mut sock| async move {
    let mut buf = [0u8; 4096];
    while let Ok(n) = sock.read(&mut buf).await {
      if n == 0 {
        break;
      }
    }
  })
  .await;

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register Http"));
  let policy = WasmHttpPolicy { block_private_ips: false, allow_loopback: true, max_redirects: 0, default_timeout_ms: 5_000, max_timeout_ms: 5_000 };
  // Cap cumulative upload bytes at 1024 bytes.
  let rpc = http_client_rpc_service_with_upload_limit(http, policy, 1024);

  let host_rule = format!("http://{addr}");
  let matcher = Arc::new(OutboundHostMatcher::compile([host_rule.as_str()]).unwrap());
  let limits = WasmResourceLimits { max_open_http_streams: 1, max_payload_bytes: 512, ..WasmResourceLimits::default() };
  let caller = WasmRpcCallerContext::for_plugin(42, Arc::new(HashSet::new()), &limits).with_allowed_outbound_hosts(matcher);

  let open_req = HttpStreamRequestOpenRequest { method: "POST".into(), url: format!("http://{addr}/upload"), headers: Vec::new(), timeout_ms: Some(5_000) };
  let open_raw = rpc.call_with_context(&caller, "stream_request_open", encode_postcard(&open_req).unwrap()).await.expect("open upload stream");
  let open_resp: HttpStreamRequestOpenResponse = decode_postcard(&open_raw).unwrap();

  // Two 400-byte chunks (800 <= 1024) succeed.
  for _ in 0..2 {
    let write_req = HttpStreamWriteRequest { stream_id: open_resp.stream_id, chunk: vec![b'a'; 400] };
    let raw = rpc.call_with_context(&caller, "stream_write", encode_postcard(&write_req).unwrap()).await.expect("chunk within cumulative limit");
    let resp: HttpStreamWriteResponse = decode_postcard(&raw).unwrap();
    assert_eq!(resp.written, 400);
  }

  // Third 300-byte chunk pushes cumulative total to 1100 > 1024 -> rejected & stream aborted.
  let over_req = HttpStreamWriteRequest { stream_id: open_resp.stream_id, chunk: vec![b'b'; 300] };
  let err = rpc.call_with_context(&caller, "stream_write", encode_postcard(&over_req).unwrap()).await.expect_err("cumulative upload limit must reject");
  assert!(err.contains("exceeds maximum cumulative upload size"), "got: {err}");

  // Stream was removed and owner slot freed: subsequent write sees unknown stream_id, and a new stream can open immediately.
  let stale_err = rpc
    .call_with_context(&caller, "stream_write", encode_postcard(&HttpStreamWriteRequest { stream_id: open_resp.stream_id, chunk: vec![1] }).unwrap())
    .await
    .expect_err("aborted stream must be gone");
  assert!(stale_err.contains("not found or already closed"), "got: {stale_err}");

  let open_raw2 = rpc.call_with_context(&caller, "stream_request_open", encode_postcard(&open_req).unwrap()).await.expect("quota slot must be released after abort");
  let open_resp2: HttpStreamRequestOpenResponse = decode_postcard(&open_raw2).unwrap();
  assert_ne!(open_resp2.stream_id, open_resp.stream_id);

  server_task.abort();
}

#[tokio::test]
async fn fs_read_dir_enforces_entry_count_and_payload_byte_caps() {
  let tmp = TempDir::new("fs-readdir-cap");
  let sub = tmp.path().join("sub");
  std::fs::create_dir_all(&sub).unwrap();
  for i in 0..10 {
    std::fs::write(sub.join(format!("entry_{i:02}.txt")), b"x").unwrap();
  }

  let root_url = Url::from_directory_path(tmp.path()).unwrap();
  let fs = Fs::with_base_url(root_url.clone()).unwrap();
  let _guard = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let scope = WasmFsScope::new(fs, root_url).expect("create WasmFsScope");

  // 1. Entry count cap of 5 rejects directory with 10 entries.
  let rpc_5 = fs_rpc_service_with_max_dir_entries(scope.clone(), 5);
  let wide_caller =
    WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits { max_payload_bytes: 64 * 1024, ..WasmResourceLimits::default() }).with_fs_root(Some("sub".into()));
  let req = encode_postcard(&FsReadDirRequest { path: "/".into() }).unwrap();
  let err_count = rpc_5.call_with_context(&wide_caller, "read_dir", req.clone()).await.expect_err("must reject > 5 entries");
  assert!(err_count.contains("exceeds maximum allowed (5 entries)"), "got: {err_count}");

  // 2. Payload byte cap rejects when total entry name bytes exceed caller.max_payload_bytes().
  let rpc_10 = fs_rpc_service_with_max_dir_entries(scope, 10);
  let tight_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits { max_payload_bytes: 32, ..WasmResourceLimits::default() }).with_fs_root(Some("sub".into()));
  let err_bytes = rpc_10.call_with_context(&tight_caller, "read_dir", req.clone()).await.expect_err("must reject over payload bytes");
  assert!(err_bytes.contains("exceeds maximum allowed"), "got: {err_bytes}");

  // 3. Within both caps succeeds and returns all 10 entries.
  let ok_raw = rpc_10.call_with_context(&wide_caller, "read_dir", req).await.expect("within caps");
  let ok_resp: FsReadDirResponse = decode_postcard(&ok_raw).unwrap();
  assert_eq!(ok_resp.entries.len(), 10);
}

#[tokio::test]
async fn wasm_fs_scope_invalid_url_and_native_runtime_boot_propagates_error() {
  let tmp = TempDir::new("fs-scope-err");
  let root_url = Url::from_directory_path(tmp.path()).unwrap();
  let fs = Fs::with_base_url(root_url).unwrap();

  // Direct WasmFsScope::new rejects invalid locations (e.g. query/fragment in root URL).
  let bad_url = Url::parse("file:///tmp/invalid?query=1").unwrap();
  assert!(WasmFsScope::new(fs, bad_url).is_err());

  // NativeRuntime::boot_with_env propagates invalid base_url/root errors.
  let cfg_path = tmp.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();
  let mut cfg = WorkerConfig { base_url: Some("not-a-valid-root:///%%%".into()), path: cfg_path.to_string_lossy().into_owned(), ..WorkerConfig::default() };
  cfg.env.no_env = true;
  let svc = build_logger(&cfg).expect("build_logger");
  let penv = BTreeMap::new();
  assert!(NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.is_err());
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_indexed_head_and_slot_ordering_quotas_and_fiber_cleanup() {
  use cordis_cli::wasm_bridges::{SsrBridge, ssr_rpc_service};
  use cordis_package_sdk::services::ssr::RegisterHeadHookRequest;
  use cordis_package_sdk::services::ssr::RegisterSlotProviderRequest;
  use cordis_package_sdk::services::ssr::SlotProviderSource;

  let bridge = SsrBridge::new();
  let rpc = ssr_rpc_service(bridge.clone());

  let fiber1 = Context::new();
  let fiber2 = Context::new();

  let limits = WasmResourceLimits { max_head_hooks_per_plugin: 2, ..WasmResourceLimits::default() };
  let p1 = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_context(fiber1.clone());
  let p2 = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_context(fiber2.clone());

  // Register head hooks out of priority order: p1(20), p2(5), p1(5).
  rpc.call_with_context(&p1, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { event_name: "h1".into(), priority: 20 }).unwrap()).await.unwrap();
  rpc.call_with_context(&p2, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { event_name: "h2".into(), priority: 5 }).unwrap()).await.unwrap();
  rpc.call_with_context(&p1, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { event_name: "h3".into(), priority: 5 }).unwrap()).await.unwrap();

  // O(1) quota check: p1 already has 2 head hooks, so a 3rd must fail.
  let quota_err = rpc.call_with_context(&p1, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { event_name: "h4".into(), priority: 1 }).unwrap()).await.expect_err("quota exceeded");
  assert!(quota_err.contains("head hook limit exceeded"), "got: {quota_err}");

  // Register slot providers across "sidebar" and "footer" out of priority order.
  rpc
    .call_with_context(
      &p1,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("sb_late".into()), priority: 10 }).unwrap(),
    )
    .await
    .unwrap();
  rpc
    .call_with_context(
      &p2,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("sb_early".into()), priority: 1 }).unwrap(),
    )
    .await
    .unwrap();
  rpc
    .call_with_context(
      &p2,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { slot_name: "footer".into(), source: SlotProviderSource::Text("ft_only".into()), priority: 0 }).unwrap(),
    )
    .await
    .unwrap();

  // Indexed lookup renders lowest-priority provider for each slot_name independently.
  assert_eq!(bridge.render_slot("sidebar", &[]).await.as_deref(), Some("sb_early"));
  assert_eq!(bridge.render_slot("footer", &[]).await.as_deref(), Some("ft_only"));
  assert_eq!(bridge.head_hook_count(), 3);
  assert_eq!(bridge.slot_provider_count(), 3);

  // Disposing fiber1 removes all of p1's head hooks and slot providers cleanly.
  fiber1.fiber().dispose().await.expect("dispose fiber1");
  assert_eq!(bridge.head_hook_count(), 1);
  assert_eq!(bridge.slot_provider_count(), 2);
  assert_eq!(bridge.render_slot("sidebar", &[]).await.as_deref(), Some("sb_early"));
  assert_eq!(bridge.render_slot("footer", &[]).await.as_deref(), Some("ft_only"));

  // Disposing fiber2 cleans up the remaining entries.
  fiber2.fiber().dispose().await.expect("dispose fiber2");
  assert_eq!(bridge.head_hook_count(), 0);
  assert_eq!(bridge.slot_provider_count(), 0);
  assert!(bridge.render_slot("sidebar", &[]).await.is_none());
}

#[test]
fn config_direct_deserializer_handles_camel_case_and_nested_values() {
  // Exercise direct ConfigValue deserialization through parse_decl_wasm_manifest (limits uses camelCase->snake_case + null skipping)
  // and verify public normalize_config_keys remains functional.
  let decl = ConfigValue::object(vec![
    ("id".into(), ConfigValue::String("direct-de".into())),
    ("name".into(), ConfigValue::String("./direct.wasm".into())),
    (
      "limits".into(),
      ConfigValue::object(vec![
        ("maxMemoryBytes".into(), ConfigValue::Int(2_097_152)),
        ("maxPayloadBytes".into(), ConfigValue::Int(8192)),
        ("maxActiveTimers".into(), ConfigValue::Int(4)),
        ("maxInstances".into(), ConfigValue::Null),
      ]),
    ),
    ("wasi".into(), ConfigValue::object(vec![("env".into(), ConfigValue::object(vec![("APP_MODE".into(), ConfigValue::String("prod".into()))]))])),
  ]);

  let manifest = parse_decl_wasm_manifest(&decl).expect("direct ConfigValue deserialization of manifest");
  let limits = manifest.limits.expect("limits");
  assert_eq!(limits.max_memory_bytes, Some(2_097_152));
  assert_eq!(limits.max_payload_bytes, Some(8192));
  assert_eq!(limits.max_active_timers, Some(4));
  assert_eq!(limits.max_instances, None);
  // WASI env keys must NOT be camelCase-lowercased.
  let wasi = manifest.wasi.expect("wasi");
  assert_eq!(wasi.env.get("APP_MODE").map(String::as_str), Some("prod"));

  // Public normalize_config_keys remains available and functional.
  let norm = normalize_config_keys(&decl);
  assert!(norm.as_object().is_some_and(|m| m.iter().any(|(k, _)| k == "limits")));
}

#[tokio::test]
async fn include_accepts_typed_wasm_manifests_and_enforces_signed_sidecar_immutability() {
  let tmp = TempDir::new("typed-manifest");
  let wasm_bytes = crate::common::build_static_plugin_wasm(&[], b"ok");
  let wasm_path = tmp.path().join("demo.wasm");
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();
  std::fs::write(tmp.path().join("cordis.yml"), "- id: p1\n  name: ./demo.wasm\n").unwrap();

  let root_url = Url::from_directory_path(tmp.path()).unwrap();
  let fs = Fs::with_base_url(root_url).unwrap();
  let _guard = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_module_root(tmp.path());

  // 1. Direct typed WasmPluginManifest via IncludeConfig::with_wasm_manifests boots cleanly without JSON round-trip.
  let mut manifest = WasmPluginManifest::new("demo");
  manifest.inject.insert("logger".into());
  manifest.allowed_events.insert("app:hello".into());

  let mut typed_manifests = HashMap::new();
  typed_manifests.insert("./demo.wasm".into(), manifest);

  let ctx = Context::new();
  let inc_cfg = IncludeConfig { path: "cordis.yml".into(), ..Default::default() }.with_wasm_manifests(typed_manifests);
  let inc = Include::start_with_wasm_loader(ctx, fs.clone(), inc_cfg, ComponentMap::new(), loader).await.expect("typed manifest must load");
  inc.settle().await.expect("settle typed manifest plugin");
  assert_eq!(inc.wasm_plugins().all().len(), 1);
  inc.dispose().await.expect("dispose");

  // 2. Signed sidecar immutability is still enforced even when preloaded/inline fields attempt to override it.
  let mut signed_sidecar = WasmPluginManifest::new("demo");
  signed_sidecar.allowed_events.insert("safe:event".into());
  let kp = cordis_integrity::MlDsa65Keypair::generate().unwrap();
  signed_sidecar.signature = Some(sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some(signed_sidecar.name.clone()), Some(&signed_sidecar)).unwrap());
  std::fs::write(tmp.path().join("demo.wasm.postcard"), postcard::to_allocvec(&signed_sidecar).unwrap()).unwrap();
  std::fs::write(tmp.path().join("cordis.yml"), "- id: p1\n  name: ./demo.wasm\n  events:\n    - evil:event\n").unwrap();

  let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("tampering signed sidecar must fail");
  assert!(matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")), "got: {err:?}");
}

#[cfg(feature = "hmr")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hmr_sse_stream_encodes_reload_events_with_wire_envelope() {
  use cordis_cli::builder::hmr::{HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl, WasmHmr};
  use ntex::http::body::{Body, ResponseBody};
  use ntex::util::Bytes;
  use ntex::web::test::TestRequest;

  let ctx = Context::new();
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let hmr = WasmHmr::with_defaults(ctx, loader);
  let ctrl = HmrHttpControl::new(hmr.clone());
  let token = ctrl.auth_token().to_owned();

  let req_js = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", "127.0.0.1:3000").to_http_request();
  let resp_js = ctrl.handle_ntex_request(&req_js, Bytes::new()).await;
  assert_eq!(resp_js.status(), 200);
  let cookie_token = resp_js.headers().get("set-cookie").unwrap().to_str().unwrap().split(';').next().unwrap().trim().strip_prefix(&format!("{HMR_SESSION_COOKIE_NAME}=")).unwrap().to_owned();
  assert_ne!(cookie_token, token);

  let req = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("cookie", format!("{HMR_SESSION_COOKIE_NAME}={cookie_token}")).to_http_request();
  let mut resp = ctrl.handle_ntex_request(&req, Bytes::new()).await;
  assert_eq!(resp.status(), 200);

  let _ = hmr.publish_custom_event("ui:refresh", "v2").expect("publish custom event");

  let body = resp.take_body();
  let mut stream = match body {
    ResponseBody::Body(Body::Message(b)) | ResponseBody::Other(Body::Message(b)) => b,
    other => panic!("expected streaming SSE body, got {other:?}"),
  };

  let mut collected = String::new();
  for _ in 0..2 {
    let chunk = tokio::time::timeout(Duration::from_secs(2), async {
      let mut pinned = std::pin::Pin::new(&mut stream);
      std::future::poll_fn(|cx| pinned.as_mut().poll_next_chunk(cx)).await
    })
    .await
    .expect("SSE chunk timeout")
    .expect("SSE stream ended")
    .expect("SSE chunk ok");
    collected.push_str(std::str::from_utf8(&chunk).expect("utf-8 SSE"));
  }

  assert!(collected.contains("event: connected\n"), "missing connected event: {collected}");
  assert!(collected.contains("\"type\":\"connected\""), "missing connected payload: {collected}");
  assert!(collected.contains("event: custom\n"), "missing custom event: {collected}");
  assert!(collected.contains("\"event\":\"ui:refresh\""), "missing custom event field: {collected}");
  assert!(collected.contains("\"payload\":\"v2\""), "missing custom payload field: {collected}");
  assert!(collected.contains("\"seq\":"), "missing seq field: {collected}");
  hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kv_store_per_bucket_concurrency_lazy_ttl_and_cross_store_quota_purge() {
  // 1. Multi-threaded concurrent reads/writes across independent store buckets.
  let store = KvStore::new();
  for s in 0..8 {
    let sname = format!("store_{s}");
    for k in 0..32 {
      store.set(sname.clone(), format!("k_{k:02}"), format!("v_{s}_{k}").into_bytes(), None).unwrap();
    }
  }

  let mut handles = Vec::new();
  for t in 0..8 {
    let st = store.clone();
    handles.push(std::thread::spawn(move || {
      let sname = format!("store_{t}");
      for _ in 0..200 {
        let keys = st.list_keys(&sname, Some("k_1"));
        assert_eq!(keys.len(), 10);
        assert!(keys.windows(2).all(|w| w[0] < w[1]), "keys must stay strictly sorted");
        let val = st.get(&sname, "k_00").expect("present");
        assert_eq!(val, format!("v_{t}_0").into_bytes());
        assert!(st.exists(&sname, "k_31"));
      }
      // Also mutate own bucket concurrently with other buckets' reads.
      st.set(sname.clone(), "k_extra".into(), b"ok".to_vec(), None).unwrap();
      assert_eq!(st.get(&sname, "k_extra").as_deref(), Some(b"ok".as_slice()));
    }));
  }
  for h in handles {
    h.join().expect("worker thread must not panic");
  }

  // 2. Lazy TTL=0 expiry and increment TTL preservation.
  let ttl_store = KvStore::new();
  ttl_store.set("ttl".into(), "zero".into(), b"gone".to_vec(), Some(0)).unwrap();
  assert!(ttl_store.get("ttl", "zero").is_none());
  assert!(!ttl_store.exists("ttl", "zero"));
  assert!(ttl_store.list_keys("ttl", None).is_empty());

  ttl_store.set("ttl".into(), "counter".into(), b"10".to_vec(), Some(80)).unwrap();
  assert_eq!(ttl_store.increment("ttl".into(), "counter".into(), 5, None).unwrap(), 15);
  assert_eq!(ttl_store.get("ttl", "counter").as_deref(), Some(b"15".as_slice()));
  ttl_store.advance_clock(Duration::from_millis(110));
  assert!(ttl_store.get("ttl", "counter").is_none(), "increment must preserve existing TTL");
  // Incrementing an expired key treats it as fresh (0 + delta).
  assert_eq!(ttl_store.increment("ttl".into(), "counter".into(), 3, None).unwrap(), 3);

  // 3. Global quota cross-store purge fallback:
  // Fill store_a up to global key quota (2 keys) with a short TTL, advance virtual clock past expiry, then write to store_b.
  let quota_store = KvStore::new().with_max_keys_per_store(2).with_max_total_keys(2).with_max_bytes_per_store(1024).with_max_total_bytes(1024);
  quota_store.set("store_a".into(), "a1".into(), b"1".to_vec(), Some(25)).unwrap();
  quota_store.set("store_a".into(), "a2".into(), b"2".to_vec(), Some(25)).unwrap();
  // Immediately, store_b is blocked by global key quota (2).
  let full_err = quota_store.set("store_b".into(), "b1".into(), b"3".to_vec(), None).expect_err("global quota must block");
  assert!(full_err.contains("global key limit exceeded"), "got: {full_err}");

  // After store_a's TTL expires, store_b's write triggers cross-store purge fallback and succeeds.
  quota_store.advance_clock(Duration::from_millis(50));
  quota_store.set("store_b".into(), "b1".into(), b"3".to_vec(), None).expect("cross-store purge fallback must reclaim expired keys");
  assert_eq!(quota_store.get("store_b", "b1").as_deref(), Some(b"3".as_slice()));

  // 4. RPC integration check for list_keys_prefix & increment over kv_rpc_service.
  let rpc = kv_rpc_service(quota_store);
  let allowed: Arc<HashSet<String>> = Arc::new(["store_b".to_string()].into_iter().collect());
  let caller = WasmRpcCallerContext::for_plugin(9, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_allowed_kv_stores(allowed);

  rpc.call_with_context(&caller, "set", encode_postcard(&KvSetRequest { store: "store_b".into(), key: "b2".into(), value: b"10".to_vec() }).unwrap()).await.unwrap();
  let inc_raw = rpc.call_with_context(&caller, "increment", encode_postcard(&KvIncrementRequest { store: "store_b".into(), key: "b2".into(), delta: 7, ttl_ms: None }).unwrap()).await.unwrap();
  let inc_resp: KvIncrementResponse = decode_postcard(&inc_raw).unwrap();
  assert_eq!(inc_resp.value, 17);

  let pref_raw = rpc.call_with_context(&caller, "list_keys_prefix", encode_postcard(&KvListKeysPrefixRequest { store: "store_b".into(), prefix: "b".into() }).unwrap()).await.unwrap();
  let pref_resp: KvListKeysResponse = decode_postcard(&pref_raw).unwrap();
  assert_eq!(pref_resp.keys, vec!["b1", "b2"]);
}
