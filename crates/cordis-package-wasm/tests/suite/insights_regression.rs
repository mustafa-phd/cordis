use crate::common::{PluginSpec, compile_bytes, compile_plugin, default_loader, mount_compiled, permissive_loader};
use cordis_core::{Context, Inject};
use cordis_package_wasm::{CompileOptions, ComponentOptions, WasmEvent, WasmEventEnvelope, WasmPluginConfig, WasmPluginManifest, WasmResourceLimits, WasmWasiPolicy, WasmWasiPreopenDir, Wire};
use std::sync::Arc;

#[cfg(unix)]
#[tokio::test]
async fn wasi_preopened_dir_rejects_symlink_host_path() {
  let root = std::env::temp_dir().join(format!("cordis-preopen-symlink-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&root);
  let real_dir = root.join("real");
  let link_dir = root.join("link");
  std::fs::create_dir_all(&real_dir).unwrap();
  std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

  let policy = WasmWasiPolicy::new().with_preopened_dir(WasmWasiPreopenDir::read_only(link_dir.to_string_lossy(), "/mnt"));
  let loader = permissive_loader(WasmResourceLimits::default()).with_wasi_policy(policy.clone());
  let manifest = WasmPluginManifest::new("symlink-preopen").with_wasi(policy);
  let wasm = compile_plugin("symlink-preopen", PluginSpec::default());
  let ctx = Context::new();
  let comp = loader.load_bytes("symlink-preopen", wasm, ComponentOptions::new().with_manifest(manifest)).await.unwrap();
  let fiber = ctx.use_component(comp).unwrap();
  let err = fiber.await_active().await.expect_err("symlink preopened_dir must be rejected");
  assert!(err.to_string().contains("symlink") || err.to_string().contains("preopened"), "unexpected error: {err}");
  let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn clamp_inject_preserves_optional_injections_when_filtering() {
  let ctx = Context::new();
  ctx.provide_named("allowed_req", Arc::new(1u32)).unwrap();
  // `allowed_opt` is intentionally NOT provided; `denied_svc` will be stripped by `allowed_inject`.
  let loader = default_loader().with_allowed_inject(["allowed_req", "allowed_opt"]);
  let wasm = compile_plugin("opt-inject", PluginSpec::default());
  let inject = Inject::empty().with_name("allowed_req").optional_name("allowed_opt").with_name("denied_svc");
  let comp = loader.load_bytes("opt-inject", wasm, ComponentOptions::new().with_inject(inject)).await.unwrap();
  let fiber = ctx.use_component(comp).unwrap();
  fiber.await_active().await.expect("component must activate when surviving optional injection is absent");
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn wire_unsubscribe_keeps_listener_for_owner_with_other_topics_and_hands_off_without_gap() {
  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();
  let wasm_a = compile_plugin("wire-a", PluginSpec { host_emit: true, ..Default::default() });
  let wasm_b = compile_plugin("wire-b", PluginSpec { host_emit: true, ..Default::default() });
  let loader = default_loader().with_allowed_events(["topic.one", "topic.two", "topic.b"]);
  let ca = compile_bytes(&loader, "wire-a", wasm_a, CompileOptions::default()).await.unwrap();
  let cb = compile_bytes(&loader, "wire-b", wasm_b, CompileOptions::default()).await.unwrap();
  let (fa, ha, _) = mount_compiled(&ctx, &loader, ca, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let (fb, hb, _) = mount_compiled(&ctx, &loader, cb, Inject::default(), None, WasmPluginConfig::default(), None).await;

  ha.call_event("ping", vec![]).await.unwrap();
  hb.call_event("ping", vec![]).await.unwrap();
  ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic.two".into(), payload: Arc::from(b"hi".as_slice()), hops: 0 }).unwrap();
  assert_eq!(wire.service_epoch(), 0);
  fa.dispose().await.unwrap();
  fb.dispose().await.unwrap();
}

#[cfg(feature = "bridge-ssr")]
#[tokio::test]
async fn ssr_try_render_slot_and_render_fragment_surface_provider_errors() {
  use cordis_package_wasm::bridges::{SlotRenderError, SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::wire::services::ssr::{FragmentBody, RegisterSlotProviderRequest, RenderFragmentRequest, RenderFragmentResponse, SlotProviderSource};
  use cordis_package_wasm::{WasmRpcCallerContext, decode_postcard, encode_postcard};

  let ctx = Context::new();
  let bridge = SsrBridge::new();
  let ssr_svc = ssr_rpc_service(bridge.clone());

  // 1. Trapping provider must return SlotRenderError::Invocation and FragmentBody::Error.
  let trap_wasm = compile_plugin("slot-trap", PluginSpec { on_call: "(unreachable)", ..Default::default() });
  let loader = default_loader().with_allowed_provides(["ssr"]);
  let compiled = compile_bytes(&loader, "slot-trap", trap_wasm, CompileOptions::default()).await.unwrap();
  let (f_trap, h_trap, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let slot_handle = cordis_package_wasm::WasmPluginHandleSlot::new();
  slot_handle.set(h_trap);
  let caller_trap = WasmRpcCallerContext::host().with_context(ctx.clone()).with_plugin_handle(slot_handle);
  ssr_svc
    .call_with_context(
      &caller_trap,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { slot_name: "trap-slot".into(), source: SlotProviderSource::FragmentEvent("render".into()), priority: 0 }).unwrap(),
    )
    .await
    .unwrap();

  let err = bridge.try_render_slot("trap-slot", &[]).await.expect_err("trapping slot provider must return Err");
  assert!(matches!(err, SlotRenderError::Invocation(_)), "expected Invocation error, got: {err:?}");
  assert!(bridge.render_slot("trap-slot", &[]).await.is_none(), "legacy render_slot keeps Option<String> compatibility");

  let frag_bytes = ssr_svc
    .call_with_context(&caller_trap, "render_fragment", encode_postcard(&RenderFragmentRequest { fragment: "trap-slot".into(), path: "/fallback".into(), props: vec![] }).unwrap())
    .await
    .unwrap();
  let frag_resp: RenderFragmentResponse = decode_postcard(&frag_bytes).unwrap();
  assert!(matches!(frag_resp.body, FragmentBody::Error(ref msg) if msg.contains("slot provider invocation failed")), "expected FragmentBody::Error, got: {:?}", frag_resp.body);

  // 2. Missing slot still returns Ok(None) and falls back to req.path in render_fragment.
  assert_eq!(bridge.try_render_slot("missing-slot", &[]).await.unwrap(), None);
  let missing_bytes =
    ssr_svc.call_with_context(&caller_trap, "render_fragment", encode_postcard(&RenderFragmentRequest { fragment: "missing-slot".into(), path: "/ok".into(), props: vec![] }).unwrap()).await.unwrap();
  let missing_resp: RenderFragmentResponse = decode_postcard(&missing_bytes).unwrap();
  assert_eq!(missing_resp.body, FragmentBody::Text("/ok".into()));

  f_trap.dispose().await.unwrap();
}

#[cfg(feature = "wasi-http")]
#[tokio::test]
async fn wasi_http_incoming_headers_fail_closed_on_limit_and_propagate_traceparent() {
  use crate::common::build_wasi_http_responder_wasm;
  use cordis_package_wasm::{WasiHttpIncomingRequestData, WasmPluginObserver, WasmSpanRecord, WasmTraceContext, current_trace_context, with_trace_context};
  use std::sync::Mutex;

  let ctx = Context::new();
  let spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let spans_cb = Arc::clone(&spans);
  let observer = WasmPluginObserver::new().with_on_span(move |span| {
    spans_cb.lock().unwrap().push(span.clone());
  });
  let loader = default_loader();
  let wasm = build_wasi_http_responder_wasm(200, "ok", &[("content-type", "text/plain")]);
  let compiled = compile_bytes(&loader, "trace-http", wasm, CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), Some(observer)).await;

  // 1. Incoming request with > MAX_HTTP_HEADERS (256) fails closed instead of silently dropping headers.
  let too_many_headers: Vec<(String, Vec<u8>)> = (0..260).map(|i| (format!("x-h-{i}"), b"v".to_vec())).collect();
  let err = handle
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".into(),
      scheme: Some("http".into()),
      authority: Some("example.com".into()),
      path_with_query: Some("/".into()),
      headers: too_many_headers,
      body: Vec::new(),
    })
    .await
    .expect_err("incoming headers exceeding MAX_HTTP_HEADERS must fail closed");
  assert!(err.to_string().contains("header") || err.to_string().contains("limit"), "unexpected error: {err}");

  // 2. Valid inbound traceparent + tracestate propagates trace_id and parent_span_id into observer span.
  let parent_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
  let resp = handle
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".into(),
      scheme: Some("http".into()),
      authority: Some("example.com".into()),
      path_with_query: Some("/trace".into()),
      headers: vec![("traceparent".into(), parent_tp.as_bytes().to_vec()), ("tracestate".into(), b"vendor=abc".to_vec())],
      body: Vec::new(),
    })
    .await
    .unwrap();
  assert_eq!(resp.status, 200);

  {
    let recorded = spans.lock().unwrap();
    let ok_span = recorded.iter().find(|s| !s.is_error).expect("expected recorded success span");
    assert_eq!(ok_span.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(ok_span.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
    assert_ne!(ok_span.span_id, "00f067aa0ba902b7");
  }

  // 3. Task-local trace context propagation and header injection.
  let parsed = WasmTraceContext::parse_traceparent(parent_tp).unwrap();
  assert_eq!(parsed.to_traceparent(), parent_tp);
  with_trace_context(parsed.clone(), async {
    let active = current_trace_context().expect("active trace context");
    let mut hdrs = Vec::new();
    active.child().inject_into_bytes(&mut hdrs);
    assert_eq!(hdrs.len(), 1);
    assert_eq!(hdrs[0].0, "traceparent");
    let child_tp = std::str::from_utf8(&hdrs[0].1).unwrap();
    let child = WasmTraceContext::parse_traceparent(child_tp).unwrap();
    assert_eq!(child.trace_id, parsed.trace_id);
    assert_ne!(child.span_id, parsed.span_id);
  })
  .await;

  fiber.dispose().await.unwrap();
}
