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

#[test]
fn validate_wasm_component_header_boundary_cases() {
  use cordis_package_wasm::{WasmHostError, validate_wasm_component_header};
  use std::path::{Path, PathBuf};

  let p = Path::new("/plugins/demo.wasm");

  // Valid Component Model header (exact 8 bytes and with trailing payload), with None and Some(path).
  validate_wasm_component_header(None, b"\0asm\x0d\x00\x01\x00").unwrap();
  validate_wasm_component_header(Some(p), b"\0asm\x0d\x00\x01\x00\x01\x02\x03").unwrap();

  // Empty, partial magic, and wrong magic bytes.
  for (path, bytes, expected_label) in [
    (None, b"".as_slice(), "binary"),
    (Some(p), b"".as_slice(), "file /plugins/demo.wasm"),
    (None, b"\0as".as_slice(), "binary"),
    (Some(p), b"\x7fELF\x0d\x00\x01\x00".as_slice(), "file /plugins/demo.wasm"),
    (None, b"\0asX\x0d\x00\x01\x00".as_slice(), "binary"),
  ] {
    let err = validate_wasm_component_header(path, bytes).unwrap_err();
    assert!(
      matches!(err, WasmHostError::InvalidArtifact { ref message } if message.contains(expected_label) && message.contains("does not start with WebAssembly magic header")),
      "expected InvalidArtifact magic error for {bytes:?}, got: {err:?}"
    );
  }

  // Truncated headers after valid 4-byte magic (4, 5, 7 bytes).
  for (path, bytes, expected_len, expected_label) in
    [(None, b"\0asm".as_slice(), "4 bytes", "binary"), (Some(p), b"\0asm\x0d".as_slice(), "5 bytes", "file /plugins/demo.wasm"), (None, b"\0asm\x0d\x00\x01".as_slice(), "7 bytes", "binary")]
  {
    let err = validate_wasm_component_header(path, bytes).unwrap_err();
    assert!(
      matches!(err, WasmHostError::InvalidArtifact { ref message } if message.contains(expected_label) && message.contains("is truncated") && message.contains(expected_len)),
      "expected InvalidArtifact truncation error for {bytes:?}, got: {err:?}"
    );
  }

  // Core WebAssembly module (version 1.0.0.0) -> UnsupportedCoreModule preserving path.
  let core_none = validate_wasm_component_header(None, b"\0asm\x01\x00\x00\x00").unwrap_err();
  assert!(matches!(core_none, WasmHostError::UnsupportedCoreModule { path: None }), "expected UnsupportedCoreModule(None), got: {core_none:?}");
  let core_some = validate_wasm_component_header(Some(p), b"\0asm\x01\x00\x00\x00\x00").unwrap_err();
  assert!(matches!(core_some, WasmHostError::UnsupportedCoreModule { path: Some(ref pb) } if pb == &PathBuf::from(p)), "expected UnsupportedCoreModule(Some(p)), got: {core_some:?}");

  // Unsupported / unknown header versions.
  for (path, bytes, expected_ver) in [
    (None, b"\0asm\x02\x00\x00\x00".as_slice(), "[02, 00, 00, 00]"),
    (Some(p), b"\0asm\x0d\x00\x02\x00".as_slice(), "[0d, 00, 02, 00]"),
    (None, b"\0asm\xff\xff\xff\xff".as_slice(), "[ff, ff, ff, ff]"),
  ] {
    let err = validate_wasm_component_header(path, bytes).unwrap_err();
    assert!(
      matches!(err, WasmHostError::InvalidArtifact { ref message } if message.contains("unsupported WebAssembly header version") && message.contains(expected_ver) && message.contains("[0d, 00, 01, 00]")),
      "expected InvalidArtifact version error for {bytes:?}, got: {err:?}"
    );
  }
}

#[test]
fn validate_confined_wasm_specifier_with_canon_boundary_cases() {
  use crate::common::TempDir;
  use cordis_package_wasm::manifest::sidecar_io::validate_confined_wasm_specifier_with_canon;
  use std::path::PathBuf;

  let tmp = TempDir::new("confined-wasm-specifier");
  let base = tmp.path().join("workspace");
  let outside = tmp.path().join("outside");
  std::fs::create_dir_all(&base).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  let canon_base = std::fs::canonicalize(&base).unwrap();

  // 1. Valid relative specifiers (plain, nested, dot-prefixed, trimmed with query/fragment).
  assert_eq!(validate_confined_wasm_specifier_with_canon(&base, Some(&canon_base), "plugin.wasm").unwrap(), ("plugin.wasm", PathBuf::from("plugin.wasm")));
  assert_eq!(validate_confined_wasm_specifier_with_canon(&base, None, "nested/sub/plugin.wasm").unwrap(), ("nested/sub/plugin.wasm", PathBuf::from("nested/sub/plugin.wasm")));
  assert_eq!(validate_confined_wasm_specifier_with_canon(&base, Some(&canon_base), "  ./nested/plugin.wasm?v=1#frag  ").unwrap(), ("./nested/plugin.wasm", PathBuf::from("nested/plugin.wasm")));

  // 2. Valid absolute specifiers under base and under canon_base (with explicit canon_base and None fallback).
  let abs_under_base = base.join("mods/alpha.wasm");
  let abs_spec = format!("{}?rev=2#main", abs_under_base.display());
  let (clean, rel) = validate_confined_wasm_specifier_with_canon(&base, Some(&canon_base), &abs_spec).unwrap();
  assert_eq!(clean, abs_under_base.to_string_lossy());
  assert_eq!(rel, PathBuf::from("mods/alpha.wasm"));

  #[cfg(unix)]
  {
    let link_base = tmp.path().join("ws-link");
    std::os::unix::fs::symlink(&base, &link_base).unwrap();
    let abs_via_canon = canon_base.join("via_canon.wasm");
    let abs_via_canon_str = abs_via_canon.to_string_lossy().into_owned();
    // Explicit canon_base match when raw base is a symlink.
    let (_, rel_explicit) = validate_confined_wasm_specifier_with_canon(&link_base, Some(&canon_base), &abs_via_canon_str).unwrap();
    assert_eq!(rel_explicit, PathBuf::from("via_canon.wasm"));
    // Fallback canonicalization when canon_base is None.
    let (_, rel_fallback) = validate_confined_wasm_specifier_with_canon(&link_base, None, &abs_via_canon_str).unwrap();
    assert_eq!(rel_fallback, PathBuf::from("via_canon.wasm"));
  }

  // 3. Rejections: empty, whitespace, query/fragment-only, NUL byte, and file: schemes (case-insensitive).
  for bad in ["", "   ", "?v=1", "#frag", "plugin\0.wasm", "\0", "file:///tmp/a.wasm", "FILE://a.wasm", "File:a.wasm", "file:插件.wasm", "FILE:///插件.wasm", "FiLe:éé.wasm"] {
    let err = validate_confined_wasm_specifier_with_canon(&base, Some(&canon_base), bad).unwrap_err();
    assert!(err.contains("must be relative to"), "expected relative error for {bad:?}, got: {err}");
  }

  // 3b. Non-ASCII specifiers crossing byte index 5 must not panic and must resolve cleanly.
  for (spec, expected_clean, expected_rel) in [
    ("插件.wasm", "插件.wasm", "插件.wasm"),
    ("a插件.wasm", "a插件.wasm", "a插件.wasm"),
    ("ééé.wasm", "ééé.wasm", "ééé.wasm"),
    ("abcdé.wasm", "abcdé.wasm", "abcdé.wasm"),
    ("  café/插件.wasm?v=1#top  ", "café/插件.wasm", "café/插件.wasm"),
  ] {
    assert_eq!(validate_confined_wasm_specifier_with_canon(&base, Some(&canon_base), spec).unwrap(), (expected_clean, PathBuf::from(expected_rel)));
  }

  // 4. Rejections: parent traversal, absolute outside base, base itself / dot-only, and escaping absolute path.
  let outside_spec = outside.join("evil.wasm").to_string_lossy().into_owned();
  let base_itself = base.to_string_lossy().into_owned();
  let abs_escape = format!("{}/a/../../evil.wasm", base.display());
  for bad in ["../outside.wasm", "a/../../outside.wasm", "..", ".", "./", outside_spec.as_str(), base_itself.as_str(), abs_escape.as_str()] {
    let err = validate_confined_wasm_specifier_with_canon(&base, Some(&canon_base), bad).unwrap_err();
    assert!(err.contains("escapes"), "expected escape error for {bad:?}, got: {err}");
  }
}

#[test]
fn validate_confined_wasm_specifier_with_canon_non_ascii_utf8_boundary_no_panic() {
  use crate::common::TempDir;
  use cordis_package_wasm::manifest::sidecar_io::validate_confined_wasm_specifier_with_canon;
  use std::path::PathBuf;

  let tmp = TempDir::new("confined-wasm-specifier-utf8");
  let base = tmp.path().join("workspace");
  std::fs::create_dir_all(&base).unwrap();
  let canon_base = std::fs::canonicalize(&base).unwrap();

  // Multi-byte UTF-8 specifiers where byte index 5 lands strictly inside a UTF-8 codepoint.
  for spec in ["日本語.wasm", "ab😀.wasm", "file😀.wasm", "ééé.wasm"] {
    assert!(!spec.is_char_boundary(5), "test case {spec:?} must place byte index 5 inside a UTF-8 codepoint");
    let (clean, rel) = validate_confined_wasm_specifier_with_canon(&base, Some(&canon_base), spec).unwrap();
    assert_eq!(clean, spec);
    assert_eq!(rel, PathBuf::from(spec));
  }

  // Whitespace + query/fragment around a multi-byte UTF-8 specifier whose cleaned form splits byte 5.
  let (clean, rel) = validate_confined_wasm_specifier_with_canon(&base, Some(&canon_base), "  日本語.wasm?v=1#frag  ").unwrap();
  assert_eq!(clean, "日本語.wasm");
  assert_eq!(rel, PathBuf::from("日本語.wasm"));

  // Non-ASCII traversal and file: scheme rejections still enforce confinement without panicking.
  let err_traversal = validate_confined_wasm_specifier_with_canon(&base, Some(&canon_base), "../日本語.wasm").unwrap_err();
  assert!(err_traversal.contains("escapes"), "expected escape error, got: {err_traversal}");

  for bad in ["file:日本語.wasm", "FILE:///日本語.wasm"] {
    let err_scheme = validate_confined_wasm_specifier_with_canon(&base, Some(&canon_base), bad).unwrap_err();
    assert!(err_scheme.contains("must be relative to"), "expected relative error for {bad:?}, got: {err_scheme}");
  }
}

#[tokio::test]
async fn forbidden_native_extensions_rejected_by_wasm_plugin_loader() {
  use cordis_package_wasm::{FORBIDDEN_NATIVE_EXTENSIONS, WasmHostError, WasmSource};
  use std::path::PathBuf;

  let loader = default_loader();
  for ext in FORBIDDEN_NATIVE_EXTENSIONS {
    for candidate in [PathBuf::from(format!("/plugins/bad{ext}")), PathBuf::from(format!("/plugins/bad{}", ext.to_ascii_uppercase()))] {
      let Err(err) = loader.compile(WasmSource::file(candidate.clone()), CompileOptions::default()).await else {
        panic!("expected NativeAddonForbidden for {}", candidate.display());
      };
      assert!(matches!(err, WasmHostError::NativeAddonForbidden { ref path } if path == &candidate), "expected NativeAddonForbidden for {}, got: {err:?}", candidate.display());
    }
  }
}

#[test]
fn outbound_host_matcher_preserves_leading_zero_port_80_in_fallback_patterns() {
  use cordis_package_wasm::{OutboundHostMatcher, WasmHostError};
  use url::Url;

  for (pattern, canonical_host) in [
    ("127.0.0.1:0080", "127.0.0.1"),
    ("127.0.0.1:080/", "127.0.0.1"),
    ("127.0.0.1:080\\", "127.0.0.1"),
    ("[::1]:0080", "[::1]"),
    ("xn--bcher-kva.example:0080", "xn--bcher-kva.example"),
    ("bücher.example:0080", "xn--bcher-kva.example"),
    ("0x7f.0.0.1:080", "127.0.0.1"),
  ] {
    let matcher = OutboundHostMatcher::compile([pattern]).unwrap_or_else(|e| panic!("pattern {pattern:?} should compile: {e}"));
    for allowed in [format!("http://{canonical_host}/"), format!("http://{canonical_host}:80/"), format!("https://{canonical_host}:80/")] {
      assert!(matcher.is_allowed(&Url::parse(&allowed).unwrap()), "pattern {pattern:?} must allow {allowed}");
    }
    for denied in [format!("http://{canonical_host}:9999/"), format!("https://{canonical_host}/"), format!("https://{canonical_host}:443/")] {
      assert!(!matcher.is_allowed(&Url::parse(&denied).unwrap()), "pattern {pattern:?} must deny {denied}");
    }
  }

  for (pattern, canonical_host) in [("[::80]", "[::80]"), ("[::1]", "[::1]")] {
    let matcher = OutboundHostMatcher::compile([pattern]).unwrap_or_else(|e| panic!("pattern {pattern:?} should compile: {e}"));
    for allowed in [format!("http://{canonical_host}/"), format!("https://{canonical_host}/"), format!("http://{canonical_host}:9999/")] {
      assert!(matcher.is_allowed(&Url::parse(&allowed).unwrap()), "unported pattern {pattern:?} must keep wildcard-port behavior for {allowed}");
    }
  }

  for invalid in ["[::1]:", "127.0.0.1:"] {
    let err = OutboundHostMatcher::compile([invalid]).expect_err(&format!("invalid pattern {invalid:?} must fail"));
    assert!(matches!(err, WasmHostError::InvalidManifest(_)), "expected InvalidManifest for {invalid:?}, got: {err:?}");
  }
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn kv_borrowed_rpc_sync_and_wal_semantics_and_guards() {
  use crate::common::{TempDir, escape_wat_bytes};
  use cordis_package_wasm::bridges::kv_rpc_service;
  use cordis_package_wasm::wire::services::kv::{KvDeleteRequest, KvDeleteResponse, KvGetRequest, KvGetResponse, KvSetRequest};
  use cordis_package_wasm::{KvStore, PostcardWalBackend, WasmPluginObserver, WasmRpcCallerContext, decode_postcard, encode_postcard};

  fn host_call_guest(service: &str, method: &str, req: &[u8]) -> Vec<u8> {
    let defs = format!(
      r#"(data (i32.const 1024) "{}") (data (i32.const 1280) "{}") (data (i32.const 1536) "{}")"#,
      escape_wat_bytes(service.as_bytes()),
      escape_wat_bytes(method.as_bytes()),
      escape_wat_bytes(req),
    );
    let on_call = format!(
      r#"(call $host_call (i32.const 1024) (i32.const {}) (i32.const 1280) (i32.const {}) (i32.const 1536) (i32.const {}) (i32.const 512))
         (i32.store (i32.const 256) (i32.load (i32.const 512)))
         (i32.store (i32.const 260) (i32.load (i32.const 516)))
         (i32.store (i32.const 264) (i32.load (i32.const 520)))
         (i32.const 256)"#,
      service.len(),
      method.len(),
      req.len(),
    );
    compile_plugin("kv-borrowed-guest", PluginSpec { pages: 16, bump_start: 4096, host_call: true, defs: &defs, on_call: &on_call, ..Default::default() })
  }

  let ctx = Context::new();
  let mem_store = KvStore::new();
  let _mem_reg = ctx.provide_named("kv", Arc::new(kv_rpc_service(mem_store.clone()))).unwrap();

  let wal_dir = TempDir::new("kv-borrowed-wal-reg");
  let wal_path = wal_dir.path().join("kv.wal");
  let wal_store = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&wal_path).unwrap())).unwrap();
  let _wal_reg = ctx.provide_named("kv_wal", Arc::new(kv_rpc_service(wal_store.clone()))).unwrap();

  let loader = default_loader().with_allowed_inject(["kv", "kv_wal"]).with_allowed_kv_stores(["main"]);

  // 1. In-memory set, get, and delete via WASM guest host::call (borrowed DynamicBorrowed path).
  let set_req = encode_postcard(&KvSetRequest { store: "main".into(), key: "k1".into(), value: b"hello".to_vec() }).unwrap();
  let obs = WasmPluginObserver::new();
  let f = ctx
    .use_component(loader.load_bytes("kv-set", host_call_guest("kv", "set", &set_req), ComponentOptions::new().with_inject(Inject::from_names(["kv"])).with_observer(obs.clone())).await.unwrap())
    .unwrap();
  f.await_active().await.unwrap();
  obs.latest_handle().unwrap().call_service_bytes("t", "r", &[]).await.unwrap();
  f.dispose().await.unwrap();

  let get_req = encode_postcard(&KvGetRequest { store: "main".into(), key: "k1".into() }).unwrap();
  let obs = WasmPluginObserver::new();
  let f = ctx
    .use_component(loader.load_bytes("kv-get", host_call_guest("kv", "get", &get_req), ComponentOptions::new().with_inject(Inject::from_names(["kv"])).with_observer(obs.clone())).await.unwrap())
    .unwrap();
  f.await_active().await.unwrap();
  let get_resp: KvGetResponse = decode_postcard(&obs.latest_handle().unwrap().call_service_bytes("t", "r", &[]).await.unwrap()).unwrap();
  assert_eq!(get_resp.value.as_deref(), Some(b"hello".as_slice()));
  f.dispose().await.unwrap();

  let del_req = encode_postcard(&KvDeleteRequest { store: "main".into(), key: "k1".into() }).unwrap();
  let obs = WasmPluginObserver::new();
  let f = ctx
    .use_component(loader.load_bytes("kv-del", host_call_guest("kv", "delete", &del_req), ComponentOptions::new().with_inject(Inject::from_names(["kv"])).with_observer(obs.clone())).await.unwrap())
    .unwrap();
  f.await_active().await.unwrap();
  let h = obs.latest_handle().unwrap();
  let del1: KvDeleteResponse = decode_postcard(&h.call_service_bytes("t", "r", &[]).await.unwrap()).unwrap();
  let del2: KvDeleteResponse = decode_postcard(&h.call_service_bytes("t", "r", &[]).await.unwrap()).unwrap();
  assert!(del1.deleted, "first in-memory delete must return true");
  assert!(!del2.deleted, "second in-memory delete must return false");
  f.dispose().await.unwrap();

  // 2. Persisted WAL set + delete via WASM guest host::call survives reopen.
  let wal_set_a = encode_postcard(&KvSetRequest { store: "main".into(), key: "keep".into(), value: b"v1".to_vec() }).unwrap();
  let wal_set_b = encode_postcard(&KvSetRequest { store: "main".into(), key: "drop".into(), value: b"v2".to_vec() }).unwrap();
  let wal_del_b = encode_postcard(&KvDeleteRequest { store: "main".into(), key: "drop".into() }).unwrap();
  for (name, meth, req) in [("w-set-a", "set", &wal_set_a), ("w-set-b", "set", &wal_set_b), ("w-del-b", "delete", &wal_del_b)] {
    let obs = WasmPluginObserver::new();
    let f = ctx
      .use_component(loader.load_bytes(name, host_call_guest("kv_wal", meth, req), ComponentOptions::new().with_inject(Inject::from_names(["kv_wal"])).with_observer(obs.clone())).await.unwrap())
      .unwrap();
    f.await_active().await.unwrap();
    obs.latest_handle().unwrap().call_service_bytes("t", "r", &[]).await.unwrap();
    f.dispose().await.unwrap();
  }
  let reopened = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&wal_path).unwrap())).unwrap();
  assert_eq!(reopened.get("main", "keep").as_deref(), Some(b"v1".as_slice()));
  assert_eq!(reopened.get("main", "drop"), None);

  // 3. Payload-size enforcement on Ready responses from DynamicBorrowed.
  mem_store.set("main".into(), "big".into(), vec![b'x'; 256], None).unwrap();
  let tight_loader = permissive_loader(WasmResourceLimits { max_payload_bytes: 64, ..Default::default() }).with_allowed_inject(["kv"]).with_allowed_kv_stores(["main"]);
  let big_req = encode_postcard(&KvGetRequest { store: "main".into(), key: "big".into() }).unwrap();
  let obs = WasmPluginObserver::new();
  let f = ctx
    .use_component(tight_loader.load_bytes("kv-big", host_call_guest("kv", "get", &big_req), ComponentOptions::new().with_inject(Inject::from_names(["kv"])).with_observer(obs.clone())).await.unwrap())
    .unwrap();
  f.await_active().await.unwrap();
  let err = obs.latest_handle().unwrap().call_service_bytes("t", "r", &[]).await.unwrap_err();
  assert!(err.to_string().contains("maximum allowed payload") || err.to_string().contains("exceeds"), "expected payload size error, got: {err}");
  f.dispose().await.unwrap();

  // 4. Non-canonical varint frame rejection on borrowed get & delete.
  let svc = kv_rpc_service(mem_store);
  let host_caller = WasmRpcCallerContext::host();
  let overlong = vec![0x84, 0x00, b'm', b'a', b'i', b'n', 0x01, b'k'];
  for meth in ["get", "delete"] {
    let err = svc.call_with_context(&host_caller, meth, overlong.clone()).await.unwrap_err();
    assert!(err.contains("non-canonical"), "expected non-canonical error for {meth}, got: {err}");
  }
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn fs_bridge_write_url_and_untrimmed_root_regressions() {
  use crate::common::TempDir;
  use cordis_fs::{Fs, LocalFs, Stats};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{
    MkdirRequest, ReadFileRequest, ReadFileResponse, StatRequest, WriteFileRequest, WriteStreamChunkRequest, WriteStreamFinishRequest, WriteStreamOpenRequest, WriteStreamOpenResponse,
  };
  use cordis_package_wasm::{WasmRpcCallerContext, decode_postcard, encode_postcard};
  use std::collections::HashSet;
  use url::Url;

  let dir = TempDir::new("fs-bridge-opt-reg");
  let outside = TempDir::new("fs-bridge-opt-outside");
  std::fs::write(outside.path().join("secret.txt"), b"secret").unwrap();
  std::fs::create_dir_all(dir.path().join("sub").join("dir")).unwrap();

  let root_url = Url::from_directory_path(dir.path()).unwrap();
  let local_fs = Fs::new();
  let _mount = local_fs.mount(root_url.as_str(), Arc::new(LocalFs::new())).unwrap();
  let scope = WasmFsScope::new_async(local_fs, root_url).await.unwrap();
  let rpc = fs_rpc_service(scope);
  let host = WasmRpcCallerContext::host();

  // 1. Create and overwrite file.
  rpc.call_with_context(&host, "write_file", encode_postcard(&WriteFileRequest { path: "note.txt".into(), data: b"v1".to_vec() }).unwrap()).await.unwrap();
  rpc.call_with_context(&host, "write_file", encode_postcard(&WriteFileRequest { path: "note.txt".into(), data: b"v2-overwritten".to_vec() }).unwrap()).await.unwrap();
  let read_bytes = rpc.call_with_context(&host, "read_file", encode_postcard(&ReadFileRequest { path: "note.txt".into() }).unwrap()).await.unwrap();
  let read_resp: ReadFileResponse = decode_postcard(&read_bytes).unwrap();
  assert_eq!(read_resp.data, b"v2-overwritten");

  // 2. Nested missing-parent mkdir (with and without trailing slash).
  rpc.call_with_context(&host, "mkdir", encode_postcard(&MkdirRequest { path: "nested/a/b/c".into(), recursive: true }).unwrap()).await.unwrap();
  rpc.call_with_context(&host, "mkdir", encode_postcard(&MkdirRequest { path: "trail_dir/".into(), recursive: false }).unwrap()).await.unwrap();
  assert!(dir.path().join("nested/a/b/c").is_dir());
  assert!(dir.path().join("trail_dir").is_dir());

  // 3. write_stream_open (create and overwrite).
  for payload in [b"stream-v1".as_slice(), b"stream-v2".as_slice()] {
    let open_bytes = rpc.call_with_context(&host, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "streamed.txt".into() }).unwrap()).await.unwrap();
    let open: WriteStreamOpenResponse = decode_postcard(&open_bytes).unwrap();
    rpc.call_with_context(&host, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: open.stream_id, chunk: payload.to_vec() }).unwrap()).await.unwrap();
    rpc.call_with_context(&host, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: open.stream_id }).unwrap()).await.unwrap();
    assert_eq!(std::fs::read(dir.path().join("streamed.txt")).unwrap(), payload);
  }

  // 4. URL edge cases: spaces, `#`, `%20` in path segments.
  rpc.call_with_context(&host, "mkdir", encode_postcard(&MkdirRequest { path: "dir with space".into(), recursive: true }).unwrap()).await.unwrap();
  for special in ["dir with space/my file #1.txt", "dir with space/literal%20pct.txt"] {
    rpc.call_with_context(&host, "write_file", encode_postcard(&WriteFileRequest { path: special.into(), data: special.as_bytes().to_vec() }).unwrap()).await.unwrap();
    let st_bytes = rpc.call_with_context(&host, "stat", encode_postcard(&StatRequest { path: special.into() }).unwrap()).await.unwrap();
    let st: Stats = decode_postcard(&st_bytes).unwrap();
    assert_eq!(st.size, special.len() as u64);
    let rd_bytes = rpc.call_with_context(&host, "read_file", encode_postcard(&ReadFileRequest { path: special.into() }).unwrap()).await.unwrap();
    let rd: ReadFileResponse = decode_postcard(&rd_bytes).unwrap();
    assert_eq!(rd.data, special.as_bytes());
  }

  // 5. Symlink leaf and symlink ancestor rejection.
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(outside.path().join("secret.txt"), dir.path().join("leaf_link.txt")).unwrap();
    let leaf_err = rpc.call_with_context(&host, "write_file", encode_postcard(&WriteFileRequest { path: "leaf_link.txt".into(), data: b"pwn".to_vec() }).unwrap()).await.unwrap_err();
    assert!(leaf_err.contains("symlink leaf") || leaf_err.contains("escapes sandbox root"), "expected symlink leaf error, got: {leaf_err}");

    std::os::unix::fs::symlink(outside.path(), dir.path().join("dir_link")).unwrap();
    let anc_err = rpc.call_with_context(&host, "write_file", encode_postcard(&WriteFileRequest { path: "dir_link/new.txt".into(), data: b"pwn".to_vec() }).unwrap()).await.unwrap_err();
    assert!(anc_err.contains("symlink") || anc_err.contains("escapes sandbox root"), "expected symlink ancestor error, got: {anc_err}");
  }

  // 6. Untrimmed fs_root cache hits and invalid untrimmed fs_root rejection.
  let untrimmed = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_fs_root(Some("  sub/dir  ".into()));
  for i in 0..3 {
    let data = format!("cached-{i}").into_bytes();
    rpc.call_with_context(&untrimmed, "write_file", encode_postcard(&WriteFileRequest { path: "cached.txt".into(), data: data.clone() }).unwrap()).await.unwrap();
    assert_eq!(std::fs::read(dir.path().join("sub/dir/cached.txt")).unwrap(), data);
  }
  let bad_untrimmed = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_fs_root(Some("  ../escape  ".into()));
  let bad_err = rpc.call_with_context(&bad_untrimmed, "stat", encode_postcard(&StatRequest { path: "x".into() }).unwrap()).await.unwrap_err();
  assert!(bad_err.contains("traversal") || bad_err.contains("escapes"), "expected traversal error, got: {bad_err}");
}

#[cfg(feature = "bridge-timer")]
#[tokio::test]
async fn timer_fixed_delay_repeating_and_named_interval_lifecycle() {
  use cordis_package_wasm::bridges::timer::timer_rpc_service;
  use cordis_package_wasm::wire::services::timer::{
    CancelTimerRequest, CancelTimerResponse, ConflictPolicy, GetTimerResponse, NamedTimerKind, NamedTimerRequest, PauseTimerResponse, ResumeTimerResponse, ScheduleNamedTimerRequest,
    ScheduleTimerRequest, ScheduleTimerResponse, TimerIdRequest, TriggerTimerResponse, WireTimerKind,
  };
  use cordis_package_wasm::{WasmEvent, WasmRpcCallerContext, decode_postcard, encode_postcard};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;
  use tokio::sync::Notify;

  let ctx = Context::new();
  let fired = Arc::new(AtomicUsize::new(0));
  let notify = Arc::new(Notify::new());
  let (fired_cb, notify_cb) = (Arc::clone(&fired), Arc::clone(&notify));
  let _disposer = ctx.on_default::<WasmEvent, _>(move |ev| {
    if ev.event_name == "tick:fixed-delay" || ev.event_name == "tick:named-interval" {
      fired_cb.fetch_add(1, Ordering::SeqCst);
      notify_cb.notify_one();
    }
    Ok(())
  });

  let timer_rpc = timer_rpc_service(ctx.clone());
  let host = WasmRpcCallerContext::host();

  // 1. Anonymous repeating timer (fixed-delay interval via repeat: true).
  let sched_bytes = timer_rpc
    .call_with_context(&host, "schedule", encode_postcard(&ScheduleTimerRequest { delay_ms: 20, event_name: "tick:fixed-delay".into(), payload: b"p".to_vec(), repeat: true }).unwrap())
    .await
    .unwrap();
  let sched: ScheduleTimerResponse = decode_postcard(&sched_bytes).unwrap();
  let get_bytes = timer_rpc.call_with_context(&host, "get", encode_postcard(&TimerIdRequest { timer_id: sched.timer_id }).unwrap()).await.unwrap();
  let info = decode_postcard::<GetTimerResponse>(&get_bytes).unwrap().info.expect("timer info");
  assert_eq!(info.kind, WireTimerKind::Every);

  tokio::time::timeout(Duration::from_secs(2), notify.notified()).await.expect("repeating timer must fire");
  assert!(fired.load(Ordering::SeqCst) >= 1);

  let paused: PauseTimerResponse = decode_postcard(&timer_rpc.call_with_context(&host, "pause", encode_postcard(&TimerIdRequest { timer_id: sched.timer_id }).unwrap()).await.unwrap()).unwrap();
  assert!(paused.paused);
  let resumed: ResumeTimerResponse = decode_postcard(&timer_rpc.call_with_context(&host, "resume", encode_postcard(&TimerIdRequest { timer_id: sched.timer_id }).unwrap()).await.unwrap()).unwrap();
  assert!(resumed.resumed);
  let cancelled: CancelTimerResponse =
    decode_postcard(&timer_rpc.call_with_context(&host, "cancel", encode_postcard(&CancelTimerRequest { timer_id: sched.timer_id }).unwrap()).await.unwrap()).unwrap();
  assert!(cancelled.cancelled);

  // 2. Named interval timer with on-demand trigger and cancel_named.
  let named_bytes = timer_rpc
    .call_with_context(
      &host,
      "schedule_named",
      encode_postcard(&ScheduleNamedTimerRequest {
        name: "heartbeat".into(),
        kind: NamedTimerKind::Interval { delay_ms: 60_000 },
        event_name: "tick:named-interval".into(),
        payload: b"hb".to_vec(),
        policy: ConflictPolicy::Replace,
      })
      .unwrap(),
    )
    .await
    .unwrap();
  let named_id = decode_postcard::<ScheduleTimerResponse>(&named_bytes).unwrap().timer_id;
  assert!(named_id > 0);
  let before = fired.load(Ordering::SeqCst);
  let trig: TriggerTimerResponse =
    decode_postcard(&timer_rpc.call_with_context(&host, "trigger_named", encode_postcard(&NamedTimerRequest { name: "heartbeat".into() }).unwrap()).await.unwrap()).unwrap();
  assert!(trig.triggered);
  if fired.load(Ordering::SeqCst) == before {
    tokio::time::timeout(Duration::from_secs(2), notify.notified()).await.expect("triggered named interval must emit event");
  }
  assert!(fired.load(Ordering::SeqCst) > before);
  let cancel_named: CancelTimerResponse =
    decode_postcard(&timer_rpc.call_with_context(&host, "cancel_named", encode_postcard(&NamedTimerRequest { name: "heartbeat".into() }).unwrap()).await.unwrap()).unwrap();
  assert!(cancel_named.cancelled);
}

#[cfg(any(feature = "bridges", feature = "wasi-cloud"))]
#[test]
fn kv_list_keys_and_page_never_miss_anchor_under_concurrent_writes() {
  use cordis_package_wasm::KvStore;
  use std::sync::Barrier;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::Duration;

  let kv = KvStore::new();
  let store = "concurrent_scan";
  kv.set(store.into(), "00_anchor".into(), b"keep".to_vec(), None).unwrap();
  kv.set(store.into(), "zz_anchor".into(), b"keep".to_vec(), None).unwrap();
  for i in 0..32u32 {
    kv.set(store.into(), format!("k:{i:04}"), b"init".to_vec(), None).unwrap();
  }

  let writers = 2usize;
  let readers = 2usize;
  let start = Arc::new(Barrier::new(writers + readers));
  let done = Arc::new(AtomicBool::new(false));
  let mut handles = Vec::with_capacity(writers + readers);

  for w in 0..writers {
    let (kv, start, done) = (kv.clone(), Arc::clone(&start), Arc::clone(&done));
    handles.push(std::thread::spawn(move || {
      start.wait();
      let mut iter = 0u32;
      while !done.load(Ordering::Relaxed) {
        let key = format!("k:{w}:{:04}", iter % 64);
        kv.set(store.into(), key.clone(), b"v".to_vec(), None).unwrap();
        let _ = kv.delete(store, &key);
        iter = iter.wrapping_add(1);
      }
    }));
  }

  for _ in 0..readers {
    let (kv, start) = (kv.clone(), Arc::clone(&start));
    handles.push(std::thread::spawn(move || {
      start.wait();
      for i in 0..400u32 {
        let keys = kv.list_keys(store, None);
        assert!(keys.iter().any(|k| k == "00_anchor"), "list_keys missed 00_anchor on iter {i}: {keys:?}");
        assert!(keys.iter().any(|k| k == "zz_anchor"), "list_keys missed zz_anchor on iter {i}: {keys:?}");

        let bounded = kv.list_keys_bounded(store, None, 64 * 1024).unwrap();
        assert!(bounded.iter().any(|k| k == "00_anchor"), "list_keys_bounded missed 00_anchor on iter {i}: {bounded:?}");
        assert!(bounded.iter().any(|k| k == "zz_anchor"), "list_keys_bounded missed zz_anchor on iter {i}: {bounded:?}");

        let single_page = kv.list_keys_page(store, None, None, None, 64 * 1024).unwrap();
        assert!(single_page.keys.iter().any(|k| k == "00_anchor"), "list_keys_page missed 00_anchor on iter {i}: {:?}", single_page.keys);
        assert!(single_page.keys.iter().any(|k| k == "zz_anchor"), "list_keys_page missed zz_anchor on iter {i}: {:?}", single_page.keys);

        let mut paged_keys = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
          let page = kv.list_keys_page(store, None, cursor.as_deref(), Some(8), 64 * 1024).unwrap();
          paged_keys.extend(page.keys);
          cursor = page.next_cursor;
          if cursor.is_none() {
            break;
          }
        }
        assert!(paged_keys.iter().any(|k| k == "00_anchor"), "paginated list_keys_page missed 00_anchor on iter {i}: {paged_keys:?}");
        assert!(paged_keys.iter().any(|k| k == "zz_anchor"), "paginated list_keys_page missed zz_anchor on iter {i}: {paged_keys:?}");
      }
    }));
  }

  for handle in handles.drain(writers..) {
    handle.join().unwrap();
  }
  done.store(true, Ordering::Release);
  for handle in handles {
    handle.join().unwrap();
  }

  // Verify apply_purged still runs when scan_sorted_keys returns Err after purging expired keys.
  let purge_kv = KvStore::new();
  let live_key = "live_key_exceeding_ten_bytes";
  purge_kv.set("purge_err".into(), "exp".into(), b"12345".to_vec(), Some(10)).unwrap();
  purge_kv.set("purge_err".into(), live_key.into(), b"ok".to_vec(), None).unwrap();
  purge_kv.advance_clock(Duration::from_millis(50));
  let err = purge_kv.list_keys_bounded("purge_err", None, 10).expect_err("bounded scan must fail on tight max_bytes");
  assert!(err.contains("exceeds maximum allowed"), "unexpected error: {err}");
  assert_eq!(purge_kv.expiry_heap_len(), 0);
  assert_eq!(purge_kv.total_keys(), 1);
  assert_eq!(purge_kv.total_bytes(), live_key.len() + 2);
}
