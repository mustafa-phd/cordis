use std::collections::HashSet;
use std::sync::Arc;

use cordis_cli::wasm_bridges::{KvStore, kv_rpc_service};
use cordis_package_wasm::{KvListKeysPrefixRequest, KvListKeysRequest, KvListKeysResponse, WasmResourceLimits, WasmRpcCallerContext, decode_postcard, encode_postcard};

#[tokio::test]
async fn kv_list_keys_and_prefix_enforce_caller_max_payload_bytes() {
  let store = KvStore::new();
  store.set("cache".into(), "alpha:1".into(), b"v1".to_vec(), None); // 7 bytes
  store.set("cache".into(), "alpha:2".into(), b"v2".to_vec(), None); // 7 bytes (alpha total = 14)
  store.set("cache".into(), "beta:1".into(), b"v3".to_vec(), None); // 6 bytes (all total = 20)

  // Direct KvStore::list_keys_bounded checks.
  assert_eq!(store.list_keys_bounded("cache", None, 20).expect("exact 20-byte budget succeeds"), vec!["alpha:1", "alpha:2", "beta:1"]);
  let err = store.list_keys_bounded("cache", None, 19).expect_err("19-byte budget must reject 20 bytes of keys");
  assert!(err.contains("exceeds maximum allowed"), "unexpected error: {err}");
  assert_eq!(store.list_keys_bounded("cache", Some("beta:"), 6).expect("prefix within 6-byte budget succeeds"), vec!["beta:1"]);

  // RPC service enforces caller.max_payload_bytes() on both list_keys and list_keys_prefix.
  let rpc = kv_rpc_service(store);
  let allowed_kv: Arc<HashSet<String>> = Arc::new(["cache".to_string()].into_iter().collect());

  let tight_limits = WasmResourceLimits { max_payload_bytes: 10, ..WasmResourceLimits::default() };
  let tight_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &tight_limits).with_allowed_kv_stores(Arc::clone(&allowed_kv));

  // Full list_keys (20 bytes) exceeds 10-byte limit.
  let list_req = encode_postcard(&KvListKeysRequest { store: "cache".into() }).unwrap();
  let list_err = rpc.call_with_context(&tight_caller, "list_keys", list_req.clone()).await.expect_err("list_keys must fail over budget");
  assert!(list_err.contains("exceeds maximum allowed"), "got: {list_err}");

  // Prefix "alpha:" (14 bytes) exceeds 10-byte limit.
  let alpha_req = encode_postcard(&KvListKeysPrefixRequest { store: "cache".into(), prefix: "alpha:".into() }).unwrap();
  let alpha_err = rpc.call_with_context(&tight_caller, "list_keys_prefix", alpha_req).await.expect_err("list_keys_prefix must fail over budget");
  assert!(alpha_err.contains("exceeds maximum allowed"), "got: {alpha_err}");

  // Prefix "beta:" (6 bytes) fits within 10-byte limit.
  let beta_req = encode_postcard(&KvListKeysPrefixRequest { store: "cache".into(), prefix: "beta:".into() }).unwrap();
  let beta_raw = rpc.call_with_context(&tight_caller, "list_keys_prefix", beta_req).await.expect("beta prefix fits within 10-byte budget");
  let beta_resp: KvListKeysResponse = decode_postcard(&beta_raw).unwrap();
  assert_eq!(beta_resp.keys, vec!["beta:1"]);

  // Generous 64-byte limit allows full list_keys.
  let generous_limits = WasmResourceLimits { max_payload_bytes: 64, ..WasmResourceLimits::default() };
  let generous_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &generous_limits).with_allowed_kv_stores(allowed_kv);
  let all_raw = rpc.call_with_context(&generous_caller, "list_keys", list_req).await.expect("full list_keys fits within 64-byte budget");
  let all_resp: KvListKeysResponse = decode_postcard(&all_raw).unwrap();
  assert_eq!(all_resp.keys, vec!["alpha:1", "alpha:2", "beta:1"]);
}

#[cfg(feature = "http")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_bridge_clamps_zero_timeout_and_enforces_wall_clock_timeout() {
  use std::time::{Duration, Instant};

  use cordis_cli::wasm_bridges::{WasmHttpPolicy, http_client_rpc_service_with_policy};
  use cordis_core::Context;
  use cordis_http::{Http, HttpConfig};
  use cordis_package_wasm::{HttpRpcRequest, HttpRpcResponse};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  // 1. Stalled TCP server that accepts a connection and never sends a response.
  let stall_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stalled listener");
  let stall_addr = stall_listener.local_addr().unwrap();
  let stall_task = tokio::spawn(async move {
    while let Ok((mut sock, _)) = stall_listener.accept().await {
      tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
      });
    }
  });

  // 2. Fast HTTP/1.1 server that immediately responds 200 OK.
  let ok_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fast listener");
  let ok_addr = ok_listener.local_addr().unwrap();
  let ok_task = tokio::spawn(async move {
    if let Ok((mut sock, _)) = ok_listener.accept().await {
      let mut buf = [0u8; 512];
      let _ = sock.read(&mut buf).await;
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
      let _ = sock.shutdown().await;
    }
  });

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register Http client"));
  let policy = WasmHttpPolicy {
    block_private_ips: false,
    allow_loopback: true,
    max_redirects: 0,
    default_timeout_ms: 0, // must clamp to >= 1ms
    max_timeout_ms: 500,
  };
  let rpc = http_client_rpc_service_with_policy(http, policy);
  let caller = WasmRpcCallerContext::host();

  // Request with timeout_ms: Some(0) must clamp to 1ms and time out against stalled server (not hang forever).
  let req_zero = HttpRpcRequest { method: "GET".into(), url: format!("http://{stall_addr}/stall"), headers: Vec::new(), body: Vec::new(), timeout_ms: Some(0) };
  let t0 = Instant::now();
  let err_zero = rpc.call_with_context(&caller, "request", encode_postcard(&req_zero).unwrap()).await.expect_err("stalled server with timeout_ms=0 must time out");
  assert!(err_zero.contains("timed out"), "expected timeout error, got: {err_zero}");
  assert!(t0.elapsed() < Duration::from_secs(2), "timeout_ms=0 should clamp to 1ms, not hang; elapsed={:?}", t0.elapsed());

  // Request with timeout_ms: Some(80) must also enforce wall-clock timeout.
  let req_80 = HttpRpcRequest { method: "GET".into(), url: format!("http://{stall_addr}/stall80"), headers: Vec::new(), body: Vec::new(), timeout_ms: Some(80) };
  let t1 = Instant::now();
  let err_80 = rpc.call_with_context(&caller, "request", encode_postcard(&req_80).unwrap()).await.expect_err("stalled server with timeout_ms=80 must time out");
  assert!(err_80.contains("timed out after 80ms"), "expected 80ms timeout error, got: {err_80}");
  assert!(t1.elapsed() < Duration::from_secs(2), "80ms timeout took too long: {:?}", t1.elapsed());

  // Fast server succeeds within timeout.
  let req_ok = HttpRpcRequest { method: "GET".into(), url: format!("http://{ok_addr}/ok"), headers: Vec::new(), body: Vec::new(), timeout_ms: Some(500) };
  let raw_ok = rpc.call_with_context(&caller, "request", encode_postcard(&req_ok).unwrap()).await.expect("fast server must succeed");
  let resp_ok: HttpRpcResponse = decode_postcard(&raw_ok).unwrap();
  assert_eq!(resp_ok.status, 200);
  assert_eq!(resp_ok.body, b"ok");

  stall_task.abort();
  ok_task.abort();
}

#[cfg(feature = "ssr")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssr_plugin_wires_render_head_async_hook_to_ssr_bridge() {
  use std::collections::BTreeMap;
  use std::sync::atomic::{AtomicU64, Ordering};

  use cordis_cli::config::WorkerConfig;
  use cordis_cli::worker::{NativeRuntime, build_logger};

  static CTR: AtomicU64 = AtomicU64::new(0);
  let dir = std::env::temp_dir().join(format!("cordis-cli-ssr-wiring-{}-{}", std::process::id(), CTR.fetch_add(1, Ordering::Relaxed)));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).unwrap();

  let cfg_path = dir.join("cordis.yml");
  std::fs::write(&cfg_path, "- id: ssr\n  name: \"@cordisjs/ssr\"\n").unwrap();

  let mut cfg = WorkerConfig { base_url: Some(dir.to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), ..WorkerConfig::default() };
  cfg.env.no_env = true;

  let svc = build_logger(&cfg).expect("build_logger");
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot runtime with @cordisjs/ssr");

  let render_head = rt.ctx().service_named::<cordis_ssr::RenderHead>("std:ssr").expect("@cordisjs/ssr must provide std:ssr RenderHead");
  let bridge = rt.ctx().service_named::<cordis_cli::wasm_bridges::SsrBridge>("std:ssr-bridge").expect("@cordisjs/ssr must provide std:ssr-bridge SsrBridge");
  assert_eq!(bridge.head_hook_count(), 0);

  // RenderHead should have the async SsrBridge collector hook registered (no panic, returns empty when no WASM head hooks registered).
  let page = cordis_ssr::PageInfo::new("/docs", "Docs");
  let collected = render_head.collect_async(&page).await;
  assert!(collected.is_empty());

  rt.shutdown(None).await;
  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn kv_bridge_rejects_overflow_ttl_and_preserves_zero_ttl() {
  use cordis_package_wasm::{KvGetRequest, KvGetResponse, KvSetWithTtlRequest};

  let store = KvStore::new();
  // Direct KvStore::set must never panic even on u64::MAX.
  store.set("cache".into(), "direct-max".into(), b"v".to_vec(), Some(u64::MAX));
  assert_eq!(store.get("cache", "direct-max"), Some(b"v".to_vec()));

  let rpc = kv_rpc_service(store);
  let allowed_kv: Arc<HashSet<String>> = Arc::new(["cache".to_string()].into_iter().collect());
  let limits = WasmResourceLimits::default();
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_allowed_kv_stores(allowed_kv);

  // u64::MAX ttl_ms must be rejected cleanly.
  let max_req = encode_postcard(&KvSetWithTtlRequest { store: "cache".into(), key: "k-max".into(), value: b"v".to_vec(), ttl_ms: u64::MAX }).unwrap();
  let err = rpc.call_with_context(&caller, "set_with_ttl", max_req).await.expect_err("u64::MAX ttl_ms must be rejected");
  assert!(err.contains("exceeds maximum allowed"), "unexpected error: {err}");

  // ttl_ms == 0 must be accepted and expire immediately.
  let zero_req = encode_postcard(&KvSetWithTtlRequest { store: "cache".into(), key: "k-zero".into(), value: b"v".to_vec(), ttl_ms: 0 }).unwrap();
  rpc.call_with_context(&caller, "set_with_ttl", zero_req).await.expect("ttl_ms == 0 must succeed");
  let get_req = encode_postcard(&KvGetRequest { store: "cache".into(), key: "k-zero".into() }).unwrap();
  let raw = rpc.call_with_context(&caller, "get", get_req).await.expect("get after zero ttl");
  let resp: KvGetResponse = decode_postcard(&raw).unwrap();
  assert_eq!(resp.value, None);
}

#[cfg(feature = "ssr")]
#[test]
fn ssr_bridge_render_head_elements_sanitizes_style_and_link_href() {
  use cordis_cli::wasm_bridges::SsrBridge;
  use cordis_package_wasm::SsrHeadElement;

  let style_html = SsrBridge::render_head_elements(&[
    SsrHeadElement::Style("body{color:red}</STYLE><meta data-canary=\"escaped\">".to_owned()),
    SsrHeadElement::Style("p{}</Style><script>alert(1)</script>".to_owned()),
  ]);
  assert!(!style_html.contains("</STYLE><meta"), "uppercase </STYLE> must be escaped: {style_html}");
  assert!(!style_html.contains("</Style><script"), "mixed-case </Style> must be escaped: {style_html}");
  assert!(style_html.contains("<\\/STYLE>"), "expected escaped closing style tag: {style_html}");
  assert!(style_html.contains("<\\/Style>"), "expected escaped mixed-case closing style tag: {style_html}");

  let unsafe_links = SsrBridge::render_head_elements(&[
    SsrHeadElement::Link { rel: "stylesheet".to_owned(), href: "javascript:void(0)".to_owned() },
    SsrHeadElement::Link { rel: "stylesheet".to_owned(), href: "  \tJaVaScRiPt:alert(1)".to_owned() },
    SsrHeadElement::Link { rel: "stylesheet".to_owned(), href: "data:text/css,body{}".to_owned() },
    SsrHeadElement::Link { rel: "stylesheet".to_owned(), href: "//evil.example/a.css".to_owned() },
  ]);
  assert!(!unsafe_links.contains("javascript:"), "javascript: href must be blocked: {unsafe_links}");
  assert!(!unsafe_links.contains("JaVaScRiPt:"), "mixed-case javascript: href must be blocked: {unsafe_links}");
  assert!(!unsafe_links.contains("data:text/css"), "data: href must be blocked: {unsafe_links}");
  assert!(!unsafe_links.contains("//evil.example"), "protocol-relative href must be blocked: {unsafe_links}");
  assert_eq!(unsafe_links.matches("href=\"about:blank\"").count(), 4, "all unsafe links should normalize to about:blank: {unsafe_links}");

  let safe_html = SsrBridge::render_head_elements(&[
    SsrHeadElement::Meta { name: "desc\"x".to_owned(), content: "a & b <c>".to_owned() },
    SsrHeadElement::Link { rel: "stylesheet".to_owned(), href: "/assets/app.css".to_owned() },
    SsrHeadElement::Link { rel: "canonical".to_owned(), href: "https://example.com/docs".to_owned() },
    SsrHeadElement::Link { rel: "alternate".to_owned(), href: "http://example.com/feed".to_owned() },
  ]);
  assert!(safe_html.contains("<meta name=\"desc&quot;x\" content=\"a &amp; b &lt;c&gt;\">"), "unexpected meta: {safe_html}");
  assert!(safe_html.contains("href=\"/assets/app.css\""), "relative URL must be preserved: {safe_html}");
  assert!(safe_html.contains("href=\"https://example.com/docs\""), "https URL must be preserved: {safe_html}");
  assert!(safe_html.contains("href=\"http://example.com/feed\""), "http URL must be preserved: {safe_html}");
}

#[cfg(feature = "timer")]
#[tokio::test]
async fn timer_bridge_enforces_named_owner_isolation_quotas_and_delay_bounds() {
  use std::time::Duration;

  use cordis_cli::wasm_bridges::timer_rpc_service;
  use cordis_core::Context;
  use cordis_package_wasm::{
    CancelTimerResponse, ConflictPolicy, GetNamedTimerResponse, ListNamedTimersResponse, NamedTimerKind, NamedTimerRequest, PauseNamedTimerResponse, ResumeNamedTimerResponse, ScheduleCronRequest,
    ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse,
  };

  let ctx = Context::new();
  let svc = timer_rpc_service(ctx.clone());
  let allowed: Arc<HashSet<String>> = Arc::new(["app/tick".to_string()].into_iter().collect());
  let limits = WasmResourceLimits { max_active_timers: 1, min_timer_interval_ms: 10, ..WasmResourceLimits::default() };

  let plugin_a = WasmRpcCallerContext::for_plugin(1, Arc::clone(&allowed), &limits);
  let plugin_b = WasmRpcCallerContext::for_plugin(2, Arc::clone(&allowed), &limits);
  let host = WasmRpcCallerContext::host();

  // Delay bounds: u64::MAX rejected on schedule and schedule_named (Timeout & Interval), min_timer_interval_ms preserved.
  let bad_sched = encode_postcard(&ScheduleTimerRequest { delay_ms: u64::MAX, repeat: false, event_name: "app/tick".into(), payload: vec![] }).unwrap();
  assert!(svc.call_with_context(&plugin_a, "schedule", bad_sched).await.is_err());

  let bad_named_to = encode_postcard(&ScheduleNamedTimerRequest {
    name: "bad-to".into(),
    kind: NamedTimerKind::Timeout { delay_ms: u64::MAX },
    policy: ConflictPolicy::Reject,
    event_name: "app/tick".into(),
    payload: vec![],
  })
  .unwrap();
  assert!(svc.call_with_context(&plugin_a, "schedule_named", bad_named_to).await.is_err());

  let bad_named_iv = encode_postcard(&ScheduleNamedTimerRequest {
    name: "bad-iv".into(),
    kind: NamedTimerKind::Interval { delay_ms: u64::MAX },
    policy: ConflictPolicy::Reject,
    event_name: "app/tick".into(),
    payload: vec![],
  })
  .unwrap();
  assert!(svc.call_with_context(&plugin_a, "schedule_named", bad_named_iv).await.is_err());

  // __anon_cron_ prefix rejected for non-host callers.
  let reserved_req = encode_postcard(&ScheduleNamedTimerRequest {
    name: "__anon_cron_99".into(),
    kind: NamedTimerKind::Interval { delay_ms: 1_000 },
    policy: ConflictPolicy::Replace,
    event_name: "app/tick".into(),
    payload: vec![],
  })
  .unwrap();
  assert!(svc.call_with_context(&plugin_a, "schedule_named", reserved_req).await.is_err());

  // Host anonymous cron should NOT appear in list_named for either plugin or host.
  let cron_req = encode_postcard(&ScheduleCronRequest { expression: "0 * * * * *".into(), utc_offset_secs: 0, event_name: "app/tick".into(), payload: vec![] }).unwrap();
  let cron_raw = svc.call_with_context(&host, "schedule_cron", cron_req).await.expect("host schedule_cron");
  let cron_resp: ScheduleTimerResponse = decode_postcard(&cron_raw).unwrap();
  assert!(cron_resp.timer_id > 0);

  // Plugin A schedules its named timer (hits quota = 1).
  let req_a = encode_postcard(&ScheduleNamedTimerRequest {
    name: "plugin-a-job".into(),
    kind: NamedTimerKind::Interval { delay_ms: 5_000 },
    policy: ConflictPolicy::Reject,
    event_name: "app/tick".into(),
    payload: vec![],
  })
  .unwrap();
  let raw_a = svc.call_with_context(&plugin_a, "schedule_named", req_a).await.expect("plugin A schedules named timer");
  let resp_a: ScheduleTimerResponse = decode_postcard(&raw_a).unwrap();
  assert!(resp_a.timer_id > 0);

  // Plugin A cannot schedule a second distinct timer (quota = 1).
  let req_a2 = encode_postcard(&ScheduleNamedTimerRequest {
    name: "plugin-a-job-2".into(),
    kind: NamedTimerKind::Interval { delay_ms: 5_000 },
    policy: ConflictPolicy::Reject,
    event_name: "app/tick".into(),
    payload: vec![],
  })
  .unwrap();
  assert!(svc.call_with_context(&plugin_a, "schedule_named", req_a2).await.is_err());

  // Plugin A CAN replace its own timer while at quota = 1.
  let req_a_replace = encode_postcard(&ScheduleNamedTimerRequest {
    name: "plugin-a-job".into(),
    kind: NamedTimerKind::Interval { delay_ms: 6_000 },
    policy: ConflictPolicy::Replace,
    event_name: "app/tick".into(),
    payload: vec![],
  })
  .unwrap();
  let raw_a_rep = svc.call_with_context(&plugin_a, "schedule_named", req_a_replace).await.expect("self-replace at quota limit must succeed");
  let resp_a_rep: ScheduleTimerResponse = decode_postcard(&raw_a_rep).unwrap();
  assert_ne!(resp_a_rep.timer_id, resp_a.timer_id);

  // Plugin B cannot see, get, pause, resume, replace, or cancel Plugin A's timer.
  let list_b_raw = svc.call_with_context(&plugin_b, "list_named", vec![]).await.unwrap();
  let list_b: ListNamedTimersResponse = decode_postcard(&list_b_raw).unwrap();
  assert!(list_b.timers.is_empty(), "plugin B must not see plugin A's timer: {:?}", list_b.timers);

  let lookup_a = encode_postcard(&NamedTimerRequest { name: "plugin-a-job".into() }).unwrap();
  let get_b: GetNamedTimerResponse = decode_postcard(&svc.call_with_context(&plugin_b, "get_named", lookup_a.clone()).await.unwrap()).unwrap();
  assert!(get_b.info.is_none());

  let pause_b: PauseNamedTimerResponse = decode_postcard(&svc.call_with_context(&plugin_b, "pause_named", lookup_a.clone()).await.unwrap()).unwrap();
  assert!(!pause_b.paused);

  let resume_b: ResumeNamedTimerResponse = decode_postcard(&svc.call_with_context(&plugin_b, "resume_named", lookup_a.clone()).await.unwrap()).unwrap();
  assert!(!resume_b.resumed);

  let steal_req = encode_postcard(&ScheduleNamedTimerRequest {
    name: "plugin-a-job".into(),
    kind: NamedTimerKind::Interval { delay_ms: 5_000 },
    policy: ConflictPolicy::Replace,
    event_name: "app/tick".into(),
    payload: vec![],
  })
  .unwrap();
  assert!(svc.call_with_context(&plugin_b, "schedule_named", steal_req).await.is_err());

  let cancel_b: CancelTimerResponse = decode_postcard(&svc.call_with_context(&plugin_b, "cancel_named", lookup_a.clone()).await.unwrap()).unwrap();
  assert!(!cancel_b.cancelled);

  // Host sees plugin-a-job (and NOT __anon_cron_*).
  let list_host: ListNamedTimersResponse = decode_postcard(&svc.call_with_context(&host, "list_named", vec![]).await.unwrap()).unwrap();
  assert_eq!(list_host.timers.len(), 1);
  assert_eq!(list_host.timers[0].name, "plugin-a-job");

  // Plugin A pauses, resumes, and cancels its own timer, recovering quota.
  let pause_a: PauseNamedTimerResponse = decode_postcard(&svc.call_with_context(&plugin_a, "pause_named", lookup_a.clone()).await.unwrap()).unwrap();
  assert!(pause_a.paused);
  let resume_a: ResumeNamedTimerResponse = decode_postcard(&svc.call_with_context(&plugin_a, "resume_named", lookup_a.clone()).await.unwrap()).unwrap();
  assert!(resume_a.resumed);
  let cancel_a: CancelTimerResponse = decode_postcard(&svc.call_with_context(&plugin_a, "cancel_named", lookup_a).await.unwrap()).unwrap();
  assert!(cancel_a.cancelled);

  // One-shot NamedTimerKind::Timeout at min_timer_interval_ms fires and releases quota.
  let oneshot_req = encode_postcard(&ScheduleNamedTimerRequest {
    name: "oneshot".into(),
    kind: NamedTimerKind::Timeout { delay_ms: 10 },
    policy: ConflictPolicy::Reject,
    event_name: "app/tick".into(),
    payload: vec![],
  })
  .unwrap();
  svc.call_with_context(&plugin_a, "schedule_named", oneshot_req).await.expect("schedule oneshot after cancel");
  let drained = tokio::time::timeout(Duration::from_secs(2), async {
    loop {
      let list: ListNamedTimersResponse = decode_postcard(&svc.call_with_context(&plugin_a, "list_named", vec![]).await.unwrap()).unwrap();
      if list.timers.is_empty() {
        return true;
      }
      tokio::time::sleep(Duration::from_millis(5)).await;
    }
  })
  .await
  .unwrap_or(false);
  assert!(drained, "oneshot timer must fire and release quota within timeout");

  // Quota recovered after oneshot fired: scheduling a new timer succeeds.
  let after_oneshot = encode_postcard(&ScheduleNamedTimerRequest {
    name: "after-oneshot".into(),
    kind: NamedTimerKind::Interval { delay_ms: 5_000 },
    policy: ConflictPolicy::Reject,
    event_name: "app/tick".into(),
    payload: vec![],
  })
  .unwrap();
  svc.call_with_context(&plugin_a, "schedule_named", after_oneshot).await.expect("quota must recover after oneshot completion");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn fs_bridge_confines_symlinks_caches_sub_scopes_and_supports_lazy_root_and_mem_mount() {
  use std::sync::atomic::{AtomicU64, Ordering};

  use cordis_cli::wasm_bridges::{WasmFsScope, fs_rpc_service};
  use cordis_fs::{Fs, FsProvider, LocalFs, MemoryFs};
  use cordis_package_wasm::{FsMkdirRequest, FsReadFileRequest, FsReadFileResponse, FsRenameRequest, FsStatRequest, FsWriteFileRequest};
  use url::Url;

  static CTR: AtomicU64 = AtomicU64::new(0);
  let id = CTR.fetch_add(1, Ordering::Relaxed);
  let base = std::env::temp_dir().join(format!("cordis-fs-bridge-hardening-{}-{id}", std::process::id()));
  let ws_dir = base.join("ws");
  let sandbox_dir = ws_dir.join("sandbox");
  let outside_dir = base.join("outside");
  let _ = std::fs::remove_dir_all(&base);
  std::fs::create_dir_all(&sandbox_dir).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();
  std::fs::write(sandbox_dir.join("inside.txt"), b"INSIDE_CANARY").unwrap();

  let ws_url = Url::from_directory_path(&ws_dir).unwrap();
  let fs = Fs::with_base_url(ws_url.clone()).unwrap();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();

  let base_scope = WasmFsScope::new(fs, ws_url).unwrap();
  let rpc = fs_rpc_service(base_scope.clone());

  let limits = WasmResourceLimits::default();
  let plugin = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_fs_root(Some("sandbox".into()));

  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(&outside_dir, sandbox_dir.join("escape_link")).unwrap();
    std::os::unix::fs::symlink(outside_dir.join("leaf_target.txt"), sandbox_dir.join("leaf_link")).unwrap();

    // 1. write_file through symlinked dir must be denied.
    let wf = encode_postcard(&FsWriteFileRequest { path: "escape_link/canary.txt".into(), data: b"ESCAPED".to_vec() }).unwrap();
    assert!(rpc.call_with_context(&plugin, "write_file", wf).await.is_err());
    assert!(!outside_dir.join("canary.txt").exists());

    // 2. write_file targeting dangling symlink leaf pointing outside must be denied.
    let wf_leaf = encode_postcard(&FsWriteFileRequest { path: "leaf_link".into(), data: b"ESCAPED".to_vec() }).unwrap();
    assert!(rpc.call_with_context(&plugin, "write_file", wf_leaf).await.is_err());
    assert!(!outside_dir.join("leaf_target.txt").exists());

    // 3. mkdir (recursive) through symlinked dir must be denied.
    let mk = encode_postcard(&FsMkdirRequest { path: "escape_link/a/b/canary_dir".into(), recursive: true }).unwrap();
    assert!(rpc.call_with_context(&plugin, "mkdir", mk).await.is_err());
    assert!(!outside_dir.join("a").exists());

    // 4. rename destination through symlinked dir must be denied.
    let rn = encode_postcard(&FsRenameRequest { from: "inside.txt".into(), to: "escape_link/renamed.txt".into() }).unwrap();
    assert!(rpc.call_with_context(&plugin, "rename", rn).await.is_err());
    assert!(!outside_dir.join("renamed.txt").exists());
    assert!(sandbox_dir.join("inside.txt").exists());
  }

  // 5. Normal nested mkdir, write_file, stat, read_file, rename inside sandbox succeed and hit cached sub-scope.
  rpc.call_with_context(&plugin, "mkdir", encode_postcard(&FsMkdirRequest { path: "nested/dir".into(), recursive: true }).unwrap()).await.expect("nested mkdir");
  rpc.call_with_context(&plugin, "write_file", encode_postcard(&FsWriteFileRequest { path: "nested/dir/hello.txt".into(), data: b"hello".to_vec() }).unwrap()).await.expect("nested write_file");
  rpc.call_with_context(&plugin, "rename", encode_postcard(&FsRenameRequest { from: "nested/dir/hello.txt".into(), to: "nested/dir/world.txt".into() }).unwrap()).await.expect("nested rename");
  let read_raw = rpc.call_with_context(&plugin, "read_file", encode_postcard(&FsReadFileRequest { path: "nested/dir/world.txt".into() }).unwrap()).await.expect("read renamed file");
  let read_resp: FsReadFileResponse = decode_postcard(&read_raw).unwrap();
  assert_eq!(read_resp.data, b"hello");

  // Repeated stat calls reuse cached sub-scope cleanly on current_thread runtime.
  for _ in 0..5 {
    rpc.call_with_context(&plugin, "stat", encode_postcard(&FsStatRequest { path: "nested/dir/world.txt".into() }).unwrap()).await.expect("cached stat");
  }

  // Direct sub_scope_async also pre-populates canonical root and resolves canonically.
  let sub = base_scope.sub_scope_async("sandbox").await.expect("sub_scope_async");
  assert!(sub.canonical_root_url().await.is_ok());

  // 6. Lazy fs_root creation when fs_root does not yet exist on disk.
  let lazy_plugin = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_fs_root(Some("lazy_root".into()));
  assert!(!ws_dir.join("lazy_root").exists());
  rpc.call_with_context(&lazy_plugin, "mkdir", encode_postcard(&FsMkdirRequest { path: "sub".into(), recursive: true }).unwrap()).await.expect("lazy mkdir creates fs_root");
  rpc.call_with_context(&lazy_plugin, "write_file", encode_postcard(&FsWriteFileRequest { path: "sub/data.txt".into(), data: b"lazy-ok".to_vec() }).unwrap()).await.expect("lazy write");
  let lazy_raw = rpc.call_with_context(&lazy_plugin, "read_file", encode_postcard(&FsReadFileRequest { path: "sub/data.txt".into() }).unwrap()).await.expect("lazy read");
  let lazy_resp: FsReadFileResponse = decode_postcard(&lazy_raw).unwrap();
  assert_eq!(lazy_resp.data, b"lazy-ok");

  // 7. Non-file: (mem:) mount continues to work cleanly.
  let mem_url = Url::parse("mem:///workspace/").unwrap();
  let mem_fs = Fs::with_base_url(mem_url.clone()).unwrap();
  let _mem_mount = mem_fs.mount("mem:", Arc::new(MemoryFs::new()) as Arc<dyn FsProvider>).unwrap();
  let mem_scope = WasmFsScope::new(mem_fs, mem_url).unwrap();
  let mem_rpc = fs_rpc_service(mem_scope);
  let mem_caller = WasmRpcCallerContext::for_plugin(3, Arc::new(HashSet::new()), &limits).with_fs_root(Some("mem_sub".into()));
  mem_rpc.call_with_context(&mem_caller, "mkdir", encode_postcard(&FsMkdirRequest { path: "dir".into(), recursive: true }).unwrap()).await.expect("mem mkdir");
  mem_rpc.call_with_context(&mem_caller, "write_file", encode_postcard(&FsWriteFileRequest { path: "dir/f.txt".into(), data: b"mem-ok".to_vec() }).unwrap()).await.expect("mem write");
  let mem_raw = mem_rpc.call_with_context(&mem_caller, "read_file", encode_postcard(&FsReadFileRequest { path: "dir/f.txt".into() }).unwrap()).await.expect("mem read");
  let mem_resp: FsReadFileResponse = decode_postcard(&mem_raw).unwrap();
  assert_eq!(mem_resp.data, b"mem-ok");

  let _ = std::fs::remove_dir_all(&base);
}

#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hmr_watch_dir_attaches_template_watcher_publishes_reload_and_disposes() {
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::time::Duration;

  use cordis_cli::hmr::{HmrConfig, ReloadEvent, WasmHmr};
  use cordis_core::Context;
  use cordis_fs::{Fs, FsProvider, LocalFs};
  use cordis_package_wasm::{WasmPluginLoader, WasmResourceLimits};
  use cordis_template::TemplateService;
  use url::Url;

  static CTR: AtomicU64 = AtomicU64::new(0);
  let dir = std::env::temp_dir().join(format!("cordis-hmr-tpl-{}-{}", std::process::id(), CTR.fetch_add(1, Ordering::Relaxed)));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).unwrap();
  let tpl_path = dir.join("page.cordis");
  std::fs::write(&tpl_path, "<h1>v1</h1>").unwrap();

  let ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::new());
  tpl_svc.register_template(&tpl_path, "<h1>v1</h1>").expect("register template");
  assert!(tpl_svc.get_by_path(&tpl_path).is_some());
  ctx.provide(Arc::clone(&tpl_svc)).expect("provide TemplateService");

  let loader = WasmPluginLoader::new(WasmResourceLimits::default()).expect("loader");
  let hmr = WasmHmr::new(ctx.clone(), loader, HmrConfig { debounce: Duration::from_millis(20), ..Default::default() });
  let mut rx = hmr.subscribe();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let dir_url = Url::from_directory_path(&dir).unwrap();
  let _watcher = hmr.watch_dir(&fs, dir_url).expect("watch_dir");

  tokio::time::sleep(Duration::from_millis(60)).await;
  std::fs::write(&tpl_path, "<h1>v2</h1>").unwrap();

  let got_reload = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      match rx.recv().await {
        Ok(env) => {
          if let ReloadEvent::FullReload { reason } = env.event
            && reason.contains("template invalidated")
          {
            return true;
          }
        }
        Err(_) => return false,
      }
    }
  })
  .await
  .unwrap_or(false);
  assert!(got_reload, "modifying a cached .cordis template must publish FullReload HMR event");
  assert!(tpl_svc.get_by_path(&tpl_path).is_none(), "TemplateWatcher must invalidate modified template from cache");

  // Disposing WasmHmr must dispose the attached TemplateWatcher too.
  hmr.dispose();
  tpl_svc.register_template(&tpl_path, "<h1>v3</h1>").expect("re-register template");
  tokio::time::sleep(Duration::from_millis(50)).await;
  std::fs::write(&tpl_path, "<h1>v4</h1>").unwrap();
  tokio::time::sleep(Duration::from_millis(120)).await;
  assert!(tpl_svc.get_by_path(&tpl_path).is_some(), "disposed TemplateWatcher must no longer invalidate cache");

  let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "template")]
#[test]
fn parse_template_config_value_applies_max_artifacts() {
  use cordis_cli::parse_template_config_value;
  use cordis_spec::ConfigValue;

  let cfg = parse_template_config_value(&ConfigValue::object(vec![("max_artifacts".into(), ConfigValue::Int(42)), ("maxFuel".into(), ConfigValue::Int(999))])).expect("parse template config");
  assert_eq!(cfg.max_artifacts, 42);
  assert_eq!(cfg.limits.max_fuel, 999);

  let camel = parse_template_config_value(&ConfigValue::object(vec![("maxArtifacts".into(), ConfigValue::Int(7))])).expect("parse camelCase maxArtifacts");
  assert_eq!(camel.max_artifacts, 7);
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_quota_priority_disposal_dead_handle_fallback_and_missing_template_service() {
  use cordis_cli::wasm_bridges::{SsrBridge, ssr_rpc_service};
  use cordis_core::Context;
  use cordis_package_wasm::{
    RegisterHeadHookRequest, RegisterSlotProviderRequest, RenderFragmentRequest, RenderFragmentResponse, RenderTemplateRequest, SlotProviderSource, SsrFragmentBody, WasmPluginHandleSlot,
  };

  let bridge = SsrBridge::new();
  let rpc = ssr_rpc_service(bridge.clone());

  // 1. Missing TemplateService returns explicit error instead of allocating a new one.
  #[cfg(feature = "template")]
  {
    let empty_ctx = Context::new();
    let caller_no_tpl = WasmRpcCallerContext::host().with_context(empty_ctx);
    let tpl_req = encode_postcard(&RenderTemplateRequest { template_id: "missing.cordis".into(), props: vec![] }).unwrap();
    let err = rpc.call_with_context(&caller_no_tpl, "render_template", tpl_req).await.expect_err("must fail when TemplateService is not registered");
    assert!(err.contains("not registered"), "expected explicit missing-service error, got: {err}");
  }

  // 2. Per-plugin quota enforced on register_slot_provider.
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: 1, ..WasmResourceLimits::default() };
  let plugin_a = WasmRpcCallerContext::for_plugin(10, Arc::new(HashSet::new()), &limits);
  let slot1 = encode_postcard(&RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("first".into()), priority: 20 }).unwrap();
  rpc.call_with_context(&plugin_a, "register_slot_provider", slot1).await.expect("first slot provider within quota");
  let slot2 = encode_postcard(&RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("second".into()), priority: 10 }).unwrap();
  let quota_err = rpc.call_with_context(&plugin_a, "register_slot_provider", slot2).await.expect_err("second slot provider must exceed quota");
  assert!(quota_err.contains("slot provider limit exceeded"), "got: {quota_err}");

  // 3. Priority ordering (lower priority wins) + skipping dead Event handle slot.
  let plugin_b = WasmRpcCallerContext::for_plugin(11, Arc::new(HashSet::new()), &limits).with_plugin_handle(WasmPluginHandleSlot::new());
  let dead_event_slot = encode_postcard(&RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Event("dead_ev".into()), priority: -10 }).unwrap();
  rpc.call_with_context(&plugin_b, "register_slot_provider", dead_event_slot).await.expect("register dead event slot");

  let plugin_c = WasmRpcCallerContext::for_plugin(12, Arc::new(HashSet::new()), &limits);
  let high_prio_text = encode_postcard(&RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("<b>winner</b>".into()), priority: 5 }).unwrap();
  rpc.call_with_context(&plugin_c, "register_slot_provider", high_prio_text).await.expect("register higher priority text slot");

  // Dead event provider (priority -10) is skipped, priority 5 wins over priority 20, and output is escaped.
  let rendered = bridge.render_slot("sidebar", &[]).await.expect("slot must render");
  assert_eq!(rendered, "&lt;b&gt;winner&lt;/b&gt;");

  // 4. render_fragment fallback returns raw unescaped path so downstream cordis-ssr escapes once.
  let frag_req = encode_postcard(&RenderFragmentRequest { path: "/docs?a=1&b=<tag>".into(), fragment: "unknown-slot".into(), props: vec![] }).unwrap();
  let frag_raw = rpc.call_with_context(&WasmRpcCallerContext::host(), "render_fragment", frag_req).await.expect("render_fragment");
  let frag_resp: RenderFragmentResponse = decode_postcard(&frag_raw).unwrap();
  assert_eq!(frag_resp.body, SsrFragmentBody::Text("/docs?a=1&b=<tag>".into()));

  // 5. Fiber disposal cleanup removes head hooks and slot providers automatically on plugin unload.
  let child_ctx = Context::new();
  let plugin_d = WasmRpcCallerContext::for_plugin(13, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_context(child_ctx.clone());
  let before_hooks = bridge.head_hook_count();
  let before_slots = bridge.slot_provider_count();
  rpc.call_with_context(&plugin_d, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { event_name: "head:meta".into(), priority: 1 }).unwrap()).await.expect("register head hook");
  rpc
    .call_with_context(
      &plugin_d,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { slot_name: "footer".into(), source: SlotProviderSource::Text("bye".into()), priority: 1 }).unwrap(),
    )
    .await
    .expect("register footer slot");
  assert_eq!(bridge.head_hook_count(), before_hooks + 1);
  assert_eq!(bridge.slot_provider_count(), before_slots + 1);

  child_ctx.fiber().dispose().await.expect("dispose plugin fiber");
  assert_eq!(bridge.head_hook_count(), before_hooks, "head hook must be cleaned up on fiber dispose");
  assert_eq!(bridge.slot_provider_count(), before_slots, "slot provider must be cleaned up on fiber dispose");
}

#[tokio::test]
async fn fs_bridge_bounded_read_rejects_oversized_file_and_guards_root_rename() {
  use cordis_cli::wasm_bridges::{WasmFsScope, fs_rpc_service};
  use cordis_fs::{Fs, FsProvider, MemoryFs};
  use cordis_package_wasm::{FsReadFileRequest, FsRenameRequest, FsWriteFileRequest};
  use url::Url;

  let mem_url = Url::parse("mem:///").unwrap();
  let fs = Fs::with_base_url(mem_url.clone()).unwrap();
  let _mount = fs.mount("mem:", Arc::new(MemoryFs::new()) as Arc<dyn FsProvider>).unwrap();
  let scope = WasmFsScope::new(fs, mem_url).unwrap();
  let rpc = fs_rpc_service(scope);

  let host = WasmRpcCallerContext::host();
  rpc.call_with_context(&host, "write_file", encode_postcard(&FsWriteFileRequest { path: "big.bin".into(), data: vec![b'x'; 256] }).unwrap()).await.expect("host write");

  let tight_limits = WasmResourceLimits { max_payload_bytes: 64, ..WasmResourceLimits::default() };
  let plugin = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &tight_limits).with_fs_root(Some(".".into()));
  let err = rpc.call_with_context(&plugin, "read_file", encode_postcard(&FsReadFileRequest { path: "big.bin".into() }).unwrap()).await.expect_err("oversized read must fail");
  assert!(err.contains("exceeds maximum allowed payload size"), "got: {err}");

  let rename_root_err =
    rpc.call_with_context(&plugin, "rename", encode_postcard(&FsRenameRequest { from: ".".into(), to: "moved".into() }).unwrap()).await.expect_err("renaming sandbox root must fail");
  assert!(rename_root_err.contains("cannot rename sandbox root"), "got: {rename_root_err}");
}

#[cfg(feature = "timer")]
#[tokio::test]
async fn timer_bridge_cleans_up_timers_on_plugin_fiber_unload() {
  use cordis_cli::wasm_bridges::timer_rpc_service;
  use cordis_core::Context;
  use cordis_package_wasm::{ConflictPolicy, ListNamedTimersResponse, NamedTimerKind, ScheduleNamedTimerRequest, ScheduleTimerRequest};

  let root = Context::new();
  let svc = timer_rpc_service(root.clone());
  let child = Context::new();
  let allowed: Arc<HashSet<String>> = Arc::new(["app/tick".to_string()].into_iter().collect());
  let limits = WasmResourceLimits { max_active_timers: 2, min_timer_interval_ms: 10, ..WasmResourceLimits::default() };
  let plugin = WasmRpcCallerContext::for_plugin(7, allowed, &limits).with_context(child.clone());

  let anon = encode_postcard(&ScheduleTimerRequest { delay_ms: 60_000, repeat: true, event_name: "app/tick".into(), payload: vec![] }).unwrap();
  svc.call_with_context(&plugin, "schedule", anon).await.expect("schedule anon");
  let named = encode_postcard(&ScheduleNamedTimerRequest {
    name: "unload-job".into(),
    kind: NamedTimerKind::Interval { delay_ms: 60_000 },
    policy: ConflictPolicy::Reject,
    event_name: "app/tick".into(),
    payload: vec![],
  })
  .unwrap();
  svc.call_with_context(&plugin, "schedule_named", named).await.expect("schedule named");

  // At quota = 2, another timer fails.
  let over = encode_postcard(&ScheduleTimerRequest { delay_ms: 60_000, repeat: false, event_name: "app/tick".into(), payload: vec![] }).unwrap();
  assert!(svc.call_with_context(&plugin, "schedule", over).await.is_err());

  // Disposing plugin fiber cleans up both timers and restores quota.
  child.fiber().dispose().await.expect("dispose child fiber");
  let list_raw = svc.call_with_context(&WasmRpcCallerContext::host(), "list_named", vec![]).await.unwrap();
  let list: ListNamedTimersResponse = decode_postcard(&list_raw).unwrap();
  assert!(list.timers.is_empty(), "named timer must be cleaned up on fiber unload: {:?}", list.timers);

  let plugin_fresh = WasmRpcCallerContext::for_plugin(7, Arc::new(["app/tick".to_string()].into_iter().collect()), &limits);
  let after = encode_postcard(&ScheduleTimerRequest { delay_ms: 60_000, repeat: false, event_name: "app/tick".into(), payload: vec![] }).unwrap();
  svc.call_with_context(&plugin_fresh, "schedule", after).await.expect("quota must be restored after unload");

  root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn kv_increment_atomic_signed_updates_ttl_overflow_and_capabilities() {
  use cordis_package_wasm::{KvGetRequest, KvGetResponse, KvIncrementRequest, KvIncrementResponse, KvSetRequest};

  let store = KvStore::new();
  let rpc = kv_rpc_service(store);
  let allowed_kv: Arc<HashSet<String>> = Arc::new(["counters".to_string()].into_iter().collect());
  let limits = WasmResourceLimits::default();
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_allowed_kv_stores(allowed_kv);

  // 1. Disallowed store is rejected.
  let denied = encode_postcard(&KvIncrementRequest { store: "secret".into(), key: "hits".into(), delta: 1, ttl_ms: None }).unwrap();
  assert!(rpc.call_with_context(&caller, "increment", denied).await.is_err());

  // 2. Missing key starts at 0 and supports positive & negative signed deltas.
  let inc1: KvIncrementResponse = decode_postcard(
    &rpc.call_with_context(&caller, "increment", encode_postcard(&KvIncrementRequest { store: "counters".into(), key: "hits".into(), delta: 5, ttl_ms: None }).unwrap()).await.unwrap(),
  )
  .unwrap();
  assert_eq!(inc1.value, 5);
  let inc2: KvIncrementResponse = decode_postcard(
    &rpc.call_with_context(&caller, "increment", encode_postcard(&KvIncrementRequest { store: "counters".into(), key: "hits".into(), delta: -8, ttl_ms: None }).unwrap()).await.unwrap(),
  )
  .unwrap();
  assert_eq!(inc2.value, -3);

  // 3. Overflow rejected cleanly without corrupting stored value.
  let ovf = encode_postcard(&KvIncrementRequest { store: "counters".into(), key: "hits".into(), delta: i64::MIN, ttl_ms: None }).unwrap();
  assert!(rpc.call_with_context(&caller, "increment", ovf).await.is_err());

  // 4. Non-integer existing value rejected cleanly.
  rpc.call_with_context(&caller, "set", encode_postcard(&KvSetRequest { store: "counters".into(), key: "bad".into(), value: b"not-a-number".to_vec() }).unwrap()).await.unwrap();
  let bad_inc = encode_postcard(&KvIncrementRequest { store: "counters".into(), key: "bad".into(), delta: 1, ttl_ms: None }).unwrap();
  assert!(rpc.call_with_context(&caller, "increment", bad_inc).await.is_err());

  // 5. Optional TTL: u64::MAX rejected; 0 expires immediately.
  let bad_ttl = encode_postcard(&KvIncrementRequest { store: "counters".into(), key: "ttl-k".into(), delta: 1, ttl_ms: Some(u64::MAX) }).unwrap();
  assert!(rpc.call_with_context(&caller, "increment", bad_ttl).await.is_err());
  let zero_ttl: KvIncrementResponse = decode_postcard(
    &rpc.call_with_context(&caller, "increment", encode_postcard(&KvIncrementRequest { store: "counters".into(), key: "ttl-k".into(), delta: 1, ttl_ms: Some(0) }).unwrap()).await.unwrap(),
  )
  .unwrap();
  assert_eq!(zero_ttl.value, 1);
  let get_after: KvGetResponse =
    decode_postcard(&rpc.call_with_context(&caller, "get", encode_postcard(&KvGetRequest { store: "counters".into(), key: "ttl-k".into() }).unwrap()).await.unwrap()).unwrap();
  assert_eq!(get_after.value, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cordis_env_reads_dotenv_and_lists_manifest_allowed_keys_when_env_allow_is_empty() {
  use std::collections::BTreeMap;
  use std::sync::atomic::{AtomicU64, Ordering};

  use cordis_cli::config::WorkerConfig;
  use cordis_cli::worker::{NativeRuntime, build_logger};
  use cordis_package_wasm::{EnvGetRequest, EnvGetResponse, EnvListResponse, SERVICE_ENV, WasmRpcService};

  static CTR: AtomicU64 = AtomicU64::new(0);
  let dir = std::env::temp_dir().join(format!("cordis-env-live-{}-{}", std::process::id(), CTR.fetch_add(1, Ordering::Relaxed)));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).unwrap();
  std::fs::write(dir.join(".env"), "DOTENV_ONLY_KEY=from-dotenv\nSECRET_KEY=hidden\n").unwrap();
  let cfg_path = dir.join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();

  // Case 1: Empty --env-allow still backs cordis:env with live_env (.env) and lists manifest-allowed keys.
  let cfg = WorkerConfig { base_url: Some(dir.to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), ..WorkerConfig::default() };
  let logger_svc = build_logger(&cfg).expect("build_logger");
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot_with_env(&cfg, &logger_svc.logger("cordis"), Some(&penv)).await.expect("boot runtime");
  let env_svc = rt.ctx().service_named::<WasmRpcService>(SERVICE_ENV).expect("cordis:env service");

  let manifest_allowed: Arc<HashSet<String>> = Arc::new(["DOTENV_ONLY_KEY".to_string()].into_iter().collect());
  let plugin = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_allowed_env(manifest_allowed);

  let get_raw = env_svc.call_with_context(&plugin, "get", encode_postcard(&EnvGetRequest { key: "DOTENV_ONLY_KEY".into() }).unwrap()).await.expect("get dotenv key");
  let get_resp: EnvGetResponse = decode_postcard(&get_raw).unwrap();
  assert_eq!(get_resp.value.as_deref(), Some("from-dotenv"));

  let list_raw = env_svc.call_with_context(&plugin, "list_keys", vec![]).await.expect("list_keys with empty env_allow");
  let list_resp: EnvListResponse = decode_postcard(&list_raw).unwrap();
  assert_eq!(list_resp.keys, vec!["DOTENV_ONLY_KEY"]);

  rt.shutdown(None).await;

  // Case 2: Non-empty --env-allow intersects with manifest-allowed keys.
  let mut cfg2 = WorkerConfig { base_url: Some(dir.to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), ..WorkerConfig::default() };
  cfg2.env_allow = vec!["DOTENV_ONLY_KEY".into(), "EXTRA_HOST_KEY".into()];
  let rt2 = NativeRuntime::boot_with_env(&cfg2, &logger_svc.logger("cordis"), Some(&penv)).await.expect("boot runtime 2");
  let env_svc2 = rt2.ctx().service_named::<WasmRpcService>(SERVICE_ENV).expect("cordis:env service 2");
  let manifest_allowed2: Arc<HashSet<String>> = Arc::new(["DOTENV_ONLY_KEY".to_string(), "SECRET_KEY".to_string()].into_iter().collect());
  let plugin2 = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_allowed_env(manifest_allowed2);
  let list_raw2 = env_svc2.call_with_context(&plugin2, "list_keys", vec![]).await.expect("list_keys with env_allow");
  let list_resp2: EnvListResponse = decode_postcard(&list_raw2).unwrap();
  assert_eq!(list_resp2.keys, vec!["DOTENV_ONLY_KEY"]);

  rt2.shutdown(None).await;
  let _ = std::fs::remove_dir_all(&dir);
}
